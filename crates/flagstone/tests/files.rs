//! Files in records: uploading, listing them in a `files` field, reading them back at any
//! revision, who may do each, and cleaning up.

mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use flagstone::{FileEntry, ListQuery, Principal, files};
use serde_json::{Value, json};
use support::{Harness, Resp, person};
use uuid::Uuid;

const COLLECTIONS: &str = r#"
[collections.docs.fields]
title = { type = "string", required = true }
files = { type = "files", max_items = 3 }
extra = { type = "json" }
[collections.docs.access]
create = ["authenticated"]

[collections.latest]
revisions = false
[collections.latest.fields]
files = { type = "files" }
[collections.latest.access]
create = ["authenticated"]
"#;

/// Flagstone with a files folder of its own, deleted afterwards.
struct Site {
    h: Harness,
    dir: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn site() -> Site {
    let dir = std::env::temp_dir().join(format!("flagstone-files-{}", Uuid::now_v7()));
    let extra = format!(
        "[files]\ndir = \"{}\"\nmax_file_bytes = 3000000",
        dir.display()
    );
    let h = support::start_with(COLLECTIONS, &extra).await;
    Site { h, dir }
}

impl Site {
    async fn send(&self, headers: &[(&str, &str)], contents: &[u8]) -> Resp {
        let mut req = self.h.http.post(format!("{}/api/files", self.h.url));
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let r = req.body(contents.to_vec()).send().await.unwrap();
        Resp {
            status: axum::http::StatusCode::from_u16(r.status().as_u16()).unwrap(),
            headers: r.headers().clone(),
            body: r.json().await.unwrap(),
        }
    }

    async fn upload(&self, token: &str, contents: &[u8]) -> Value {
        self.send(&[("authorization", &format!("Bearer {token}"))], contents)
            .await
            .ok(201)
    }

    /// Reads a file: the status, and the contents if it's there.
    async fn read(&self, path: &str, header: (&str, &str)) -> (u16, Vec<u8>) {
        let r = self
            .h
            .http
            .get(format!("{}{path}", self.h.url))
            .header(header.0, header.1)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    }

    async fn create(&self, token: &str, files: Value) -> Resp {
        self.h
            .post(
                "/api/c/docs",
                Some(token),
                json!({"title": "Doc", "files": files}),
            )
            .await
    }

    fn on_disk(&self, entry: &Value) -> PathBuf {
        let sha = entry["sha256"].as_str().unwrap();
        self.dir.join(&sha[..2]).join(&sha[2..])
    }

    /// Makes every upload so far more than 24 hours old.
    async fn a_day_later(&self) {
        sqlx::query("update file_uploads set at = at - interval '25 hours'")
            .execute(&self.h.db)
            .await
            .unwrap();
    }
}

fn bearer(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
}

fn count_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| {
            if e.file_type().unwrap().is_dir() {
                count_files(&e.path())
            } else {
                1
            }
        })
        .sum()
}

#[tokio::test]
async fn each_revision_keeps_its_own_files() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let (k, v) = bearer(&ann);
    // Bigger than server.max_body_bytes, which doesn't apply, and than one chunk.
    let big: Vec<u8> = (0..2_500_000u32).map(|n| (n % 251) as u8).collect();
    let mut first = s.upload(&ann, &big).await;
    first["type"] = json!("image/png");
    let second = s.upload(&ann, b"second").await;

    let doc = s
        .create(&ann, json!({"figures/rig 1.png": first, "copy.png": first}))
        .await
        .ok(201);
    let url = format!("/api/c/docs/{}", doc["id"].as_str().unwrap());
    s.h.patch(
        &url,
        Some(&ann),
        json!({"files": {"figures/rig 1.png": second, "copy.png": null}}),
    )
    .await
    .ok(200);

    let fig = format!("{url}/files/files/figures/rig%201.png");
    assert_eq!(s.read(&fig, (k, &v)).await, (200, b"second".to_vec()));
    let old = s.read(&format!("{fig}?revision=1"), (k, &v)).await;
    assert!(old == (200, big), "revision 1 has its own file");
    let copy = format!("{url}/files/files/copy.png");
    assert_eq!(s.read(&copy, (k, &v)).await.0, 404, "not in this revision");
    assert_eq!(s.read(&format!("{copy}?revision=1"), (k, &v)).await.0, 200);
    assert_eq!(s.read(&format!("{fig}?revision=9"), (k, &v)).await.0, 404);

    let r =
        s.h.get(&format!("{fig}?revision=1"), Some(&ann))
            .await
            .headers;
    assert_eq!(r["content-type"], "image/png");
    assert_eq!(r["content-length"], "2500000");
    assert_eq!(r["content-disposition"], "attachment");
    assert_eq!(r["x-content-type-options"], "nosniff");
    assert!(
        r["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("sandbox")
    );
    assert!(r["cache-control"].to_str().unwrap().contains("private"));

    // The same contents again are the same file.
    assert_eq!(s.upload(&ann, b"second").await, second);
    assert_eq!(count_files(&s.dir), 2, "and nothing is left in tmp");
}

#[tokio::test]
async fn knowing_a_hash_isnt_enough() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let ben = s.h.sign_in(person("ben", &[])).await;
    let secret = s.upload(&ann, b"ann's drawing").await;
    let doc = s.create(&ann, json!({"a.png": secret})).await.ok(201);
    let file = format!(
        "/api/c/docs/{}/files/files/a.png",
        doc["id"].as_str().unwrap()
    );

    let (k, v) = bearer(&ben);
    assert_eq!(s.read(&file, (k, &v)).await.0, 404);
    let stolen = s.create(&ben, json!({"a.png": secret})).await.ok(422);
    let unknown = s
        .create(
            &ben,
            json!({"a.png": {"sha256": "0".repeat(64), "size": 13}}),
        )
        .await
        .ok(422);
    assert_eq!(stolen, unknown, "the answer doesn't say whether it exists");
    let wrong_size = json!({"sha256": secret["sha256"], "size": 1});
    assert_eq!(
        s.create(&ben, json!({"a.png": wrong_size})).await.ok(422),
        stolen,
        "nor how big it is"
    );
    // Nor by changing a record of his own, or an admin's word for it.
    let his = s.create(&ben, json!({})).await.ok(201);
    let his = format!("/api/c/docs/{}", his["id"].as_str().unwrap());
    s.h.patch(&his, Some(&ben), json!({"files": {"a.png": secret}}))
        .await
        .ok(422);
    let admin = s.h.sign_in(person("admin", &[])).await;
    s.create(&admin, json!({"a.png": secret})).await.ok(422);
    // A field that isn't a files field can't be read as one.
    s.h.patch(&his, Some(&ben), json!({"extra": {"a.png": secret}}))
        .await
        .ok(200);
    assert_eq!(
        s.read(&format!("{his}/files/extra/a.png"), (k, &v)).await.0,
        404
    );

    // Someone who has the contents can use them.
    s.upload(&ben, b"ann's drawing").await;
    s.create(&ben, json!({"a.png": secret})).await.ok(201);
}

#[tokio::test]
async fn an_editor_can_keep_and_restore_a_records_files() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let ben = s.h.sign_in(person("ben", &[])).await;
    let fig = s.upload(&ann, b"figure").await;
    for (collection, restored) in [("docs", 200), ("latest", 422)] {
        let mut body = json!({"files": {"a.png": fig}});
        if collection == "docs" {
            body["title"] = json!("Doc");
        }
        s.upload(&ann, b"figure").await;
        let doc =
            s.h.post(&format!("/api/c/{collection}"), Some(&ann), body)
                .await
                .ok(201);
        let url = format!("/api/c/{collection}/{}", doc["id"].as_str().unwrap());
        s.h.post(
            &format!("{url}/grants"),
            Some(&ann),
            json!({"subject": "user:ben@example.com", "role": "editor"}),
        )
        .await
        .ok(201);
        s.a_day_later().await;
        // ben never uploaded it. Renaming it keeps it.
        s.h.patch(
            &url,
            Some(&ben),
            json!({"files": {"a.png": null, "b.png": fig}}),
        )
        .await
        .ok(200);
        s.h.patch(&url, Some(&ben), json!({"files": {"b.png": null}}))
            .await
            .ok(200);
        // It can come back only if its old revision can still be read.
        s.h.patch(&url, Some(&ben), json!({"files": {"a.png": fig}}))
            .await
            .ok(restored);
    }
}

#[tokio::test]
async fn share_links_reach_only_their_own_records_files() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let fig = s.upload(&ann, b"figure").await;
    let mut urls = vec![];
    for _ in 0..2 {
        let doc = s.create(&ann, json!({"a.png": fig})).await.ok(201);
        urls.push(format!("/api/c/docs/{}", doc["id"].as_str().unwrap()));
    }
    let mut links = vec![];
    for role in ["viewer", "editor"] {
        let link =
            s.h.post(
                &format!("{}/links", urls[0]),
                Some(&ann),
                json!({"role": role}),
            )
            .await
            .ok(201);
        links.push(link["token"].as_str().unwrap().to_string());
    }
    let (viewer, editor) = (&links[0], &links[1]);
    let file = |n: usize| format!("{}/files/files/a.png", urls[n]);
    let share = "x-flagstone-share";
    assert_eq!(
        s.read(&file(0), (share, viewer)).await,
        (200, b"figure".to_vec())
    );
    assert_eq!(s.read(&file(1), (share, viewer)).await.0, 404);

    // Uploading takes someone signed in, or an editor's link.
    assert_eq!(s.send(&[], b"x").await.status, 401);
    assert_eq!(s.send(&[(share, viewer)], b"x").await.status, 401);
    let new = s.send(&[(share, editor)], b"from a guest").await.ok(201);
    let body = json!({"files": {"b.png": new}});
    s.h.shared(reqwest::Method::PATCH, &urls[0], editor, Some(body.clone()))
        .await
        .ok(200);
    // It's the link's upload, not everyone's.
    s.h.patch(&urls[1], Some(&ann), body).await.ok(422);
    assert_eq!(count_files(&s.dir), 2, "refused uploads leave nothing");
}

#[tokio::test]
async fn bad_entries_and_big_files_are_refused() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let ok = s.upload(&ann, b"figure").await;
    let with = |key: &str, value: Value| {
        let mut e = ok.clone();
        e[key] = value;
        e
    };
    for bad in [
        json!({"../a.png": ok}),
        json!({"/a.png": ok}),
        json!({"a//b.png": ok}),
        json!({"a\\b.png": ok}),
        json!({"a.png": "figure"}),
        json!({"a.png": {"size": 6}}),
        json!({"a.png": with("size", json!(7))}),
        json!({"a.png": with("sha256", json!("../../etc/passwd"))}),
        json!({"a.png": with("sha256", json!(ok["sha256"].as_str().unwrap().to_uppercase()))}),
        json!({"a.png": with("type", json!("image/png\r\nx: y"))}),
        json!({"a.png": with("other", json!(1))}),
        json!({"1": ok, "2": ok, "3": ok, "4": ok}),
        json!([ok]),
    ] {
        let r = s.create(&ann, bad.clone()).await;
        assert_eq!(r.status, 422, "{bad}");
        assert_eq!(r.body["error"]["fields"][0]["field"], "files", "{bad}");
    }

    let r = s
        .send(&[("authorization", &bearer(&ann).1)], &vec![0u8; 3_000_001])
        .await;
    assert_eq!((r.status.as_u16(), r.code()), (413, "too_large"));
    assert_eq!(count_files(&s.dir), 1, "what had arrived is deleted");
    // An empty file is fine.
    let empty = s.upload(&ann, b"").await;
    s.create(&ann, json!({"empty.txt": empty})).await.ok(201);
}

#[tokio::test]
async fn only_files_no_record_ever_listed_are_cleaned_up() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let unused = s.upload(&ann, b"never listed").await;
    let current = s.upload(&ann, b"current").await;
    let old = s.upload(&ann, b"only in revision 1").await;
    let deleted = s.upload(&ann, b"in a deleted record").await;
    let doc = s.create(&ann, json!({"a.png": old})).await.ok(201);
    let url = format!("/api/c/docs/{}", doc["id"].as_str().unwrap());
    s.h.patch(&url, Some(&ann), json!({"files": {"a.png": current}}))
        .await
        .ok(200);
    let gone = s.create(&ann, json!({"a.png": deleted})).await.ok(201);
    s.h.delete(
        &format!("/api/c/docs/{}", gone["id"].as_str().unwrap()),
        Some(&ann),
    )
    .await
    .ok(204);

    assert_eq!(files::tidy(&s.h.fs).await.unwrap(), 0, "it's too soon");
    s.a_day_later().await;
    s.create(&ann, json!({"a.png": unused})).await.ok(422);
    assert_eq!(files::tidy(&s.h.fs).await.unwrap(), 1);
    assert!(!s.on_disk(&unused).exists());
    for kept in [&current, &old, &deleted] {
        assert!(s.on_disk(kept).exists());
    }
    let (k, v) = bearer(&ann);
    assert_eq!(
        s.read(&format!("{url}/files/files/a.png?revision=1"), (k, &v))
            .await,
        (200, b"only in revision 1".to_vec())
    );
    // Sent again, it's back.
    assert_eq!(s.upload(&ann, b"never listed").await, unused);
    s.create(&ann, json!({"a.png": unused})).await.ok(201);
    assert!(s.on_disk(&unused).exists());
}

#[tokio::test]
async fn cleaning_up_waits_for_a_record_being_saved() {
    let s = site().await;
    let system = Principal::system();
    let docs = s.h.fs.records("docs").unwrap();
    for commits in [true, false] {
        let contents = format!("commits: {commits}");
        let store = s.h.fs.files().unwrap();
        let entry: FileEntry = store.put(&system, contents.clone()).await.unwrap();
        let on_disk = s.on_disk(&json!(entry));
        let mut tx = s.h.fs.begin().await.unwrap();
        docs.create_in(
            &mut tx,
            &system,
            json!({"title": contents, "files": {"a.txt": entry}}),
        )
        .await
        .unwrap();
        s.a_day_later().await;

        let fs = s.h.fs.clone();
        let tidying = tokio::spawn(async move { files::tidy(&fs).await.unwrap() });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!tidying.is_finished(), "it waits for the transaction");
        assert!(on_disk.exists());
        if commits {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let removed = tidying.await.unwrap();
        assert_eq!(
            (removed, on_disk.exists()),
            (usize::from(!commits), commits)
        );
    }
    let saved = docs.list(&system, &ListQuery::new()).await.unwrap().items;
    assert_eq!(saved.len(), 1);
    let found = docs
        .file(&system, saved[0].id(), None, "files", "a.txt")
        .await
        .unwrap();
    let body = axum::body::to_bytes(found.into_body(), 100).await.unwrap();
    assert_eq!(&body[..], b"commits: true");
}

#[tokio::test]
async fn storing_and_cleaning_up_at_once_never_loses_a_file() {
    let s = site().await;
    let system = Principal::system();
    for round in 0..15 {
        let contents = format!("round {round}");
        s.h.fs
            .files()
            .unwrap()
            .put(&system, contents.clone())
            .await
            .unwrap();
        s.a_day_later().await;
        let fs = s.h.fs.clone();
        let tidying = tokio::spawn(async move { files::tidy(&fs).await.unwrap() });
        let again =
            s.h.fs
                .files()
                .unwrap()
                .put(&system, contents)
                .await
                .unwrap();
        tidying.await.unwrap();
        assert!(s.on_disk(&json!(again)).exists(), "round {round}");
        s.h.fs
            .records("docs")
            .unwrap()
            .create(&system, json!({"title": "x", "files": {"a": again}}))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn someone_who_can_read_a_record_can_copy_its_files() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let ben = s.h.sign_in(person("ben", &[])).await;
    let fig = s.upload(&ann, b"figure").await;
    // A record whose field only says it has the file, from before it was a files field.
    let fake = s.create(&ben, json!({})).await.ok(201);
    let doc = s.create(&ann, json!({"a.png": fig})).await.ok(201);
    let id = |r: &Value| r["id"].as_str().unwrap().parse::<Uuid>().unwrap();
    sqlx::query("update records set data = jsonb_set(data, '{files}', $1) where id = $2")
        .bind(json!({"a.png": fig}))
        .bind(id(&fake))
        .execute(&s.h.db)
        .await
        .unwrap();
    let p = s.h.fs.authenticate(Some(&ben), None, None).await.unwrap();
    let docs = s.h.fs.records("docs").unwrap();
    let copy = json!({"title": "Copy", "files": {"b.png": fig}});

    let mut tx = s.h.fs.begin().await.unwrap();
    assert!(docs.reuse_files_in(&mut tx, &p, id(&doc)).await.is_err());
    drop(tx);
    let mut tx = s.h.fs.begin().await.unwrap();
    docs.reuse_files_in(&mut tx, &p, id(&fake)).await.unwrap();
    assert!(docs.create_in(&mut tx, &p, copy.clone()).await.is_err());
    drop(tx);

    s.h.post(
        &format!("/api/c/docs/{}/grants", id(&doc)),
        Some(&ann),
        json!({"subject": "user:ben@example.com", "role": "viewer"}),
    )
    .await
    .ok(201);
    let mut tx = s.h.fs.begin().await.unwrap();
    docs.reuse_files_in(&mut tx, &p, id(&doc)).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(
        docs.create(&p, copy.clone()).await.is_err(),
        "it was undone"
    );
    let mut tx = s.h.fs.begin().await.unwrap();
    docs.reuse_files_in(&mut tx, &p, id(&doc)).await.unwrap();
    docs.create_in(&mut tx, &p, copy).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn without_a_files_folder_there_are_no_files() {
    let h = support::start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    assert_eq!(
        h.post("/api/files", Some(&ann), json!({})).await.status,
        404
    );
}

#[tokio::test]
async fn checking_the_files_finds_missing_and_damaged_ones() {
    let s = site().await;
    let ann = s.h.sign_in(person("ann", &[])).await;
    let mut entries = vec![];
    for text in [
        "kept",
        "gone",
        "cut short",
        "changed",
        "only in an old revision",
    ] {
        entries.push(s.upload(&ann, text.as_bytes()).await);
    }
    for entry in &entries[..4] {
        s.create(&ann, json!({"a.txt": entry})).await.ok(201);
    }
    let old = s.create(&ann, json!({"a.txt": entries[4]})).await.ok(201);
    let path = format!("/api/c/docs/{}", old["id"].as_str().unwrap());
    let change = json!({"files": {"a.txt": null}});
    s.h.patch(&path, Some(&ann), change).await.ok(200);
    // No record needs this one.
    let unused = s.upload(&ann, b"never listed").await;
    std::fs::remove_file(s.on_disk(&unused)).unwrap();

    let good = s.h.fs.verify_files().await.unwrap();
    assert!(good.ok(), "{good:?}");
    assert_eq!((good.files, good.bytes), (5, 4 + 4 + 9 + 7 + 23));

    std::fs::remove_file(s.on_disk(&entries[1])).unwrap();
    std::fs::write(s.on_disk(&entries[2]), "cut").unwrap();
    std::fs::write(s.on_disk(&entries[3]), "CHANGED").unwrap();
    std::fs::remove_file(s.on_disk(&entries[4])).unwrap();
    let sha = |n: usize| entries[n]["sha256"].as_str().unwrap().to_string();
    let sorted = |mut list: Vec<String>| {
        list.sort();
        list
    };
    let bad = s.h.fs.verify_files().await.unwrap();
    assert!(!bad.ok());
    assert_eq!(bad.files, 1);
    assert_eq!(sorted(bad.missing), sorted(vec![sha(1), sha(4)]));
    assert_eq!(sorted(bad.damaged), sorted(vec![sha(2), sha(3)]));

    // Uploading the same contents again puts a missing file back.
    s.upload(&ann, b"gone").await;
    let better = s.h.fs.verify_files().await.unwrap();
    assert_eq!(better.missing, [sha(4)]);
}
