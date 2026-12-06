//! Search: who finds what, and keeping it up to date. And paging through lists with a cursor.

mod support;

use flagstone::{ListQuery, NewGrant, Principal, Role};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const DOCS: &str = r#"
[collections.spaces]
[collections.spaces.fields]
name = { type = "string" }
[collections.spaces.access]
create = ["authenticated"]

[collections.docs]
[collections.docs.fields]
title = { type = "string", searchable = true }
body = { type = "text", searchable = true }
kind = { type = "enum", values = ["spec", "note"], searchable = true }
tags = { type = "array", items = "string", searchable = true }
hidden = { type = "text" }
space = { type = "uuid" }
n = { type = "number" }
[collections.docs.access]
create = ["authenticated"]
[collections.docs.access.parents.space]
collection = "spaces"
max_role = "viewer"

[collections.plain]
[collections.plain.fields]
title = { type = "string" }
[collections.plain.access]
create = ["authenticated"]
"#;

async fn add(h: &Harness, token: &str, doc: Value) -> String {
    let made = h.post("/api/c/docs", Some(token), doc).await.ok(201);
    made["id"].as_str().unwrap().to_string()
}

async fn search(h: &Harness, token: Option<&str>, query: &str) -> Value {
    let path = format!("/api/c/docs/search?{query}");
    h.get(&path, token).await.ok(200)
}

fn titles(found: &Value) -> Vec<&str> {
    let items = found["items"].as_array().unwrap().iter();
    items
        .map(|i| i["data"]["title"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn words_are_found_best_first_with_previews() {
    let h = start_with(DOCS, "").await;
    let ann = h.sign_in(person("ann", &[])).await;
    let token = ann.as_str();
    let ann = Some(token);
    let filler = "Nothing much happens here. ".repeat(60);
    let body = format!("{filler} The <b>harness</b> \u{e000}was\u{e001} tested twice. {filler}");
    add(&h, token, json!({"title": "Report", "body": body})).await;
    add(
        &h,
        token,
        json!({"title": "Harness", "kind": "spec", "tags": ["wiring loom", "can-bus"]}),
    )
    .await;
    add(&h, token, json!({"title": "Other", "hidden": "harness"})).await;

    let found = search(&h, ann, "q=harnesses").await;
    assert_eq!(titles(&found), ["Harness", "Report"]);
    assert_eq!(found["total"], 2);
    let preview = found["items"][1]["preview"].as_array().unwrap();
    let text: String = preview
        .iter()
        .map(|p| p["text"].as_str().unwrap())
        .collect();
    assert!(text.contains("was tested") && text.len() < 600, "{text}");
    assert!(!text.contains(['\u{e000}', '\u{e001}']));
    let hits: Vec<_> = preview.iter().filter(|p| p["matched"] == true).collect();
    assert_eq!((hits.len(), &hits[0]["text"]), (1, &json!("harness")));

    for (query, want) in [
        ("q=%22tested+twice%22", vec!["Report"]),
        ("q=%22twice+tested%22", vec![]),
        ("q=harness+-tested", vec!["Harness"]),
        ("q=loom", vec!["Harness"]),
        ("q=can-bus", vec!["Harness"]),
        ("q=spec", vec!["Harness"]),
        ("q=harness&kind=spec", vec!["Harness"]),
        ("q=harness&kind=note", vec![]),
        ("q=the", vec![]),
        ("q=%27%29%3B+drop+%26+%7C+%21+%3A*+%28%5C", vec![]),
    ] {
        assert_eq!(titles(&search(&h, ann, query).await), want, "{query}");
    }
    let page = search(&h, ann, "q=harness&limit=1").await;
    assert_eq!(
        (&page["total"], &page["next_offset"]),
        (&json!(2), &json!(1))
    );
    let last = search(&h, ann, "q=harness&limit=1&offset=1").await;
    assert_eq!(
        (titles(&last), &last["next_offset"]),
        (vec!["Report"], &Value::Null)
    );
    let past = search(&h, ann, "q=harness&offset=9").await;
    assert_eq!((titles(&past), &past["total"]), (vec![], &json!(2)));

    let long = format!("q={}", "a".repeat(501));
    for bad in [
        "",
        "q=",
        "q=+",
        "q=a%00b",
        "q=a&sort=title",
        "q=a&limit=51",
        "q=a&cursor=x",
        "q=a&nope=1",
        &long,
    ] {
        h.get(&format!("/api/c/docs/search?{bad}"), ann)
            .await
            .ok(400);
    }
    h.get("/api/c/plain/search?q=a", ann).await.ok(400);
    h.get("/api/c/nope/search?q=a", ann).await.ok(404);
}

#[tokio::test]
async fn nobody_finds_counts_or_previews_what_they_cant_read() {
    let h = start_with(DOCS, "").await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &["staff"])).await;
    let space = h
        .post("/api/c/spaces", Some(&ann), json!({"name": "s"}))
        .await
        .ok(201);
    let space: Uuid = space["id"].as_str().unwrap().parse().unwrap();
    let doc = |title: &str| json!({"title": title, "body": "secret plans"});
    // Better matches than any of the ones ben can read.
    for n in 0..5 {
        let title = format!("secret plans {n}");
        add(
            &h,
            &ann,
            json!({"title": title, "body": "secret plans secret plans"}),
        )
        .await;
    }
    let direct = add(&h, &ann, doc("direct")).await;
    let group = add(&h, &ann, doc("group")).await;
    let link = add(&h, &ann, doc("link")).await;
    add(
        &h,
        &ann,
        json!({"title": "space", "body": "secret plans", "space": space}),
    )
    .await;

    let seen = async |token: Option<&str>| {
        let found = search(&h, token, "q=secret+plans&limit=2").await;
        let mut all = titles(&found).len();
        let mut next = found["next_offset"].as_i64();
        while let Some(offset) = next {
            let page = search(
                &h,
                token,
                &format!("q=secret+plans&limit=2&offset={offset}"),
            )
            .await;
            assert_eq!(page["total"], found["total"]);
            all += titles(&page).len();
            next = page["next_offset"].as_i64();
        }
        assert_eq!(found["total"], all);
        all
    };
    assert_eq!(seen(Some(&ann)).await, 9);
    assert_eq!(seen(Some(&ben)).await, 0);
    // Not signed in, with no part in it, the collection isn't there for them.
    let r = h.get("/api/c/docs/search?q=secret+plans", None).await;
    assert_eq!(r.status, 401);
    for (id, subject) in [(&direct, "user:ben@example.com"), (&group, "group:staff")] {
        let grant = json!({"subject": subject, "role": "viewer"});
        h.post(&format!("/api/c/docs/{id}/grants"), Some(&ann), grant)
            .await
            .ok(201);
    }
    assert_eq!(seen(Some(&ben)).await, 2);
    let spaces = h.fs.records("spaces").unwrap().sharing(space);
    let grant = NewGrant::new("user:ben@example.com", Role::Viewer);
    let grant = spaces.grant(&Principal::system(), &grant).await.unwrap();
    assert_eq!(seen(Some(&ben)).await, 3);
    spaces
        .remove_grant(&Principal::system(), grant.id)
        .await
        .unwrap();
    assert_eq!(seen(Some(&ben)).await, 2);

    let made = h
        .post(&format!("/api/c/docs/{link}/links"), Some(&ann), json!({}))
        .await
        .ok(201);
    let token = made["token"].as_str().unwrap();
    let path = "/api/c/docs/search?q=secret";
    let found = h
        .shared(reqwest::Method::GET, path, token, None)
        .await
        .ok(200);
    assert_eq!((titles(&found), &found["total"]), (vec!["link"], &json!(1)));
}

#[tokio::test]
async fn search_follows_changes_and_never_matches_old_words() {
    let h = start_with(DOCS, "").await;
    let system = Principal::system();
    let docs = h.fs.records("docs").unwrap();
    let count = async |text: &str| {
        let found = docs.search(&system, text, &ListQuery::new()).await;
        found.unwrap().total
    };
    let refresh = || flagstone::search::refresh(&h.db, &h.config);
    let doc = docs
        .create(&system, json!({"title": "alpha"}))
        .await
        .unwrap();
    let mut tx = h.fs.begin().await.unwrap();
    docs.patch_in(&mut tx, &system, doc.id(), json!({"title": "beta"}), None)
        .await
        .unwrap();
    let query = ListQuery::new();
    let inside = docs
        .search_in(&mut tx, &system, "beta", &query)
        .await
        .unwrap();
    assert_eq!(
        (inside.total, count("beta").await, count("alpha").await),
        (1, 0, 1)
    );
    tx.rollback().await.unwrap();
    assert_eq!((count("beta").await, count("alpha").await), (0, 1));
    docs.replace(&system, doc.id(), json!({"title": "beta"}), None)
        .await
        .unwrap();
    assert_eq!((count("beta").await, count("alpha").await), (1, 0));

    // Changed by a server that doesn't know about search.
    sqlx::query("update records set data = '{\"title\": \"gamma\"}', revision = revision + 1")
        .execute(&h.db)
        .await
        .unwrap();
    assert_eq!((count("beta").await, count("gamma").await), (0, 0));
    assert_eq!(refresh().await.unwrap(), 1);
    assert_eq!((count("beta").await, count("gamma").await), (0, 1));
    assert_eq!(refresh().await.unwrap(), 0);

    // Made with other settings.
    sqlx::query("update record_search set spec = 'old'")
        .execute(&h.db)
        .await
        .unwrap();
    assert_eq!(count("gamma").await, 0);
    flagstone::prepare(&h.config, &h.db).await.unwrap();
    assert_eq!(count("gamma").await, 1);

    // More than one batch, and then one that's being changed is left for that change.
    for n in 0..230 {
        docs.create(&system, json!({"title": format!("many {n}")}))
            .await
            .unwrap();
    }
    sqlx::query("delete from record_search")
        .execute(&h.db)
        .await
        .unwrap();
    let mut tx = h.fs.begin().await.unwrap();
    docs.lock_in(&mut tx, &system, doc.id(), Role::Owner)
        .await
        .unwrap();
    assert_eq!(refresh().await.unwrap(), 230);
    tx.rollback().await.unwrap();
    assert_eq!(refresh().await.unwrap(), 1);

    docs.delete(&system, doc.id(), None).await.unwrap();
    assert_eq!(count("gamma").await, 0);
    let left: i64 = sqlx::query_scalar("select count(*) from record_search")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(left, 230);
}

#[tokio::test]
async fn huge_or_awkward_text_can_always_be_saved() {
    let h = start_with(DOCS, "").await;
    let system = Principal::system();
    let docs = h.fs.records("docs").unwrap();
    let c = |n: u32| char::from_u32(0x20000 + n % 40000).unwrap();
    let hyphens = |n: u32| -> String {
        (0..n)
            .map(|i| format!("{}-{} ", c(i), c(i / 40000 + i % 77)))
            .collect()
    };
    let triples: String = (0..60_000)
        .map(|i| format!("{}-{}-{} ", c(i), c(i * 7), c(i * 13)))
        .collect();
    let urls: String = (0..80_000)
        .map(|i| format!("{}.co/{} ", c(i), c(i * 3)))
        .collect();
    let unbroken: String = (0..300_000).map(c).collect();
    for body in [hyphens(200_000), triples, urls, unbroken] {
        let tags: Vec<String> = hyphens(3000).split(' ').map(str::to_string).collect();
        let doc = json!({"title": "t", "body": body, "tags": tags});
        docs.create(&system, doc).await.unwrap();
    }
    let body = format!("{} needle {}", "hay ".repeat(20_000), "hay ".repeat(20_000));
    let end = format!("{} lastword", "hay ".repeat(40_000));
    docs.create(&system, json!({"title": "a", "body": body}))
        .await
        .unwrap();
    docs.create(&system, json!({"title": "b", "body": end}))
        .await
        .unwrap();
    let find = async |text| docs.search(&system, text, &ListQuery::new()).await.unwrap();
    let found = find("needle").await;
    assert_eq!(found.total, 1);
    assert!(
        found.items[0]
            .preview
            .iter()
            .any(|p| p.matched && p.text == "needle")
    );
    assert_eq!(find("lastword").await.total, 0, "past the limit");
}

#[test]
fn only_words_can_be_searchable() {
    let config = |field: &str, search: &str| {
        flagstone::config::Config::parse(&format!(
            "[server]\npublic_url = \"http://x.test\"\n{search}\n[collections.a.fields]\nf = {{ {field}, searchable = true }}"
        ))
    };
    config("type = \"text\"", "").unwrap();
    config(
        "type = \"array\", items = \"text\"",
        "[search]\nlanguage = \"simple\"",
    )
    .unwrap();
    config("type = \"json\"", "").unwrap_err();
    config("type = \"array\", items = \"integer\"", "").unwrap_err();
    config("type = \"text\"", "[search]\nlanguage = \"x'; drop\"").unwrap_err();
}

// Cursors -----------------------------------------------------------------------------------------

#[tokio::test]
async fn a_cursor_goes_through_everything_once_in_the_same_order() {
    let h = start_with(DOCS, "").await;
    let system = Principal::system();
    let docs = h.fs.records("docs").unwrap();
    for n in 0..23 {
        // Repeats, gaps, and numbers that are easy to round.
        let mut doc = json!({"title": format!("\"t\\{}", n % 4)});
        if n % 5 != 0 {
            doc["n"] = [
                json!(0.1 + 0.2),
                json!(-1.5e-7),
                json!(9007199254740993i64),
                json!(5),
            ][n % 4]
                .clone();
        }
        docs.create(&system, doc).await.unwrap();
    }
    for sort in ["created_at", "updated_at", "revision", "n", "title"] {
        for sort in [sort.to_string(), format!("-{sort}")] {
            let all = ListQuery::new().sort(&sort).limit(100);
            let all = docs.list(&system, &all).await.unwrap();
            assert!(all.next_cursor.is_none());
            let want: Vec<Uuid> = all.items.iter().map(|r| r.id()).collect();
            let (mut got, mut query) = (vec![], ListQuery::new().sort(&sort).limit(3));
            loop {
                let page = docs.list(&system, &query).await.unwrap();
                assert!(query.cursor.is_none() || page.next_offset.is_none());
                got.extend(page.items.iter().map(|r| r.id()));
                let Some(next) = page.next_cursor else { break };
                query = query.cursor(next);
            }
            assert_eq!(got, want, "{sort}");
        }
    }

    // Records that come and go don't move the others, as they would with an offset.
    let query = ListQuery::new().sort("-created_at").limit(5);
    let first = docs.list(&system, &query).await.unwrap();
    docs.create(&system, json!({"title": "new"})).await.unwrap();
    docs.delete(&system, first.items[4].id(), None)
        .await
        .unwrap();
    let next = query.clone().cursor(first.next_cursor.unwrap());
    let next = docs.list(&system, &next).await.unwrap();
    let query = ListQuery::new().sort("-created_at").limit(100);
    let all = docs.list(&system, &query).await;
    let all: Vec<Uuid> = all.unwrap().items.iter().map(|r| r.id()).collect();
    assert_eq!(next.items[0].id(), all[5]);
}

#[tokio::test]
async fn a_changed_cursor_shows_nothing_more_and_breaks_nothing() {
    use base64::Engine;
    let h = start_with(DOCS, "").await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    for n in 0..3 {
        add(&h, &ann, json!({"title": "ann's", "n": n})).await;
    }
    let list = async |token: &str, query: String| {
        h.get(&format!("/api/c/docs?{query}"), Some(token)).await
    };
    let page = list(&ann, "limit=1&sort=n".into()).await.ok(200);
    let cursor = page["next_cursor"].as_str().unwrap();
    let rest = list(&ann, format!("sort=n&cursor={cursor}")).await.ok(200);
    assert_eq!(rest["items"].as_array().unwrap().len(), 2);
    let bens = list(&ben, format!("sort=n&cursor={cursor}")).await.ok(200);
    assert_eq!(bens["items"], json!([]));

    list(&ann, format!("sort=-n&cursor={cursor}")).await.ok(400);
    list(&ann, format!("sort=n&offset=1&cursor={cursor}"))
        .await
        .ok(400);
    let id = Uuid::nil();
    for (sort, value) in [
        ("n", json!("1; drop")),
        ("n", json!("\"a\\u0000b\"")),
        ("n", json!("{\"a\\u0000\": 1}")),
        ("n", json!("1e999999")),
        ("revision", json!("x")),
        ("revision", Value::Null),
        ("created_at", json!("then")),
        ("created_at", json!("+262000-01-01T00:00:00Z")),
        ("n", json!(1)),
    ] {
        let forged = json!({"sort": sort, "value": value, "id": id}).to_string();
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(forged);
        let r = list(&ann, format!("sort={sort}&cursor={forged}")).await;
        assert_eq!(r.status.as_u16(), 400, "{sort} {value}: {}", r.body);
    }
    list(&ann, "cursor=!".into()).await.ok(400);
}

#[tokio::test]
async fn records_without_their_search_words_get_them_at_start_up() {
    let h = start_with(DOCS, "").await;
    let system = Principal::system();
    let docs = h.fs.records("docs").unwrap();
    let doc = docs
        .create(&system, json!({"title": "older"}))
        .await
        .unwrap();
    // As if it were written before its fields were searchable, or by a server without search.
    sqlx::query("delete from record_search")
        .execute(&h.db)
        .await
        .unwrap();
    let found = docs.search(&system, "older", &ListQuery::new()).await;
    assert!(found.unwrap().items.is_empty());
    flagstone::prepare(&h.config, &h.db).await.unwrap();
    let found = docs.search(&system, "older", &ListQuery::new()).await;
    assert_eq!(found.unwrap().items[0].record.id(), doc.id());
    docs.delete(&system, doc.id(), None).await.unwrap();
}
