//! The API end to end: sign-in through a stand-in provider, then records, access, sharing and admin.

mod support;

use reqwest::Method;
use serde_json::{Value, json};
use support::{Harness, person, query_param, start, start_with};

async fn deck(h: &Harness, token: &str, title: &str) -> Value {
    h.post("/api/c/decks", Some(token), json!({"title": title}))
        .await
        .ok(201)
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap().to_string()
}

// Sign-in ---------------------------------------------------------------------------------------

#[tokio::test]
async fn signing_in_gives_a_session_with_the_providers_groups() {
    let h = start().await;
    let token = h.sign_in(person("ana", &["staff", "editors"])).await;
    assert!(token.starts_with("fss_"));
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    assert_eq!(me["user"]["email"], "ana@example.com");
    assert_eq!(me["user"]["email_verified"], true);
    assert_eq!(me["is_admin"], false);
    let groups: Vec<&str> = me["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    assert_eq!(groups, ["editors", "staff"]);

    // The next sign-in replaces the provider's groups; the old session keeps working.
    let token2 = h.sign_in(person("ana", &["staff"])).await;
    let me = h.get("/auth/me", Some(&token2)).await.ok(200);
    assert_eq!(me["groups"].as_array().unwrap().len(), 1);
    assert_eq!(h.get("/auth/me", Some(&token)).await.status, 200);
    let users: i64 = sqlx::query_scalar("select count(*) from users")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(users, 1, "the same person by issuer and subject");
}

#[tokio::test]
async fn admins_come_from_the_config_by_email_or_group() {
    let h = start().await;
    let by_email = h.sign_in(person("admin", &[])).await;
    assert_eq!(
        h.get("/auth/me", Some(&by_email)).await.ok(200)["is_admin"],
        true
    );
    let by_group = h.sign_in(person("ops", &["fs-admins"])).await;
    assert_eq!(
        h.get("/auth/me", Some(&by_group)).await.ok(200)["is_admin"],
        true
    );

    // An unverified email doesn't make someone an admin.
    let mut fake = person("admin", &[]);
    fake.sub = "someone-else".into();
    fake.email_verified = false;
    let unverified = h.sign_in(fake).await;
    assert_eq!(
        h.get("/auth/me", Some(&unverified)).await.ok(200)["is_admin"],
        false
    );
}

#[tokio::test]
async fn the_code_needs_the_apps_verifier_and_works_once() {
    let h = start().await;
    let (app_url, verifier) = h.browser_sign_in(Some(person("bo", &[]))).await;
    assert!(app_url.starts_with(support::APP));
    let code = query_param(&app_url, "fs_code").unwrap();
    let wrong = h
        .post(
            "/auth/exchange",
            None,
            json!({"code": code, "code_verifier": "x".repeat(50)}),
        )
        .await;
    assert_eq!(wrong.status, 400);
    // A wrong verifier burns the code, so a stolen code is no use even with retries.
    let again = h
        .post(
            "/auth/exchange",
            None,
            json!({"code": code, "code_verifier": verifier}),
        )
        .await;
    assert_eq!(again.status, 400);

    let (app_url, verifier) = h.browser_sign_in(Some(person("bo", &[]))).await;
    let code = query_param(&app_url, "fs_code").unwrap();
    h.post(
        "/auth/exchange",
        None,
        json!({"code": code, "code_verifier": verifier}),
    )
    .await
    .ok(200);
    let reuse = h
        .post(
            "/auth/exchange",
            None,
            json!({"code": code, "code_verifier": verifier}),
        )
        .await;
    assert_eq!(reuse.status, 400);
}

#[tokio::test]
async fn login_refuses_other_redirects_and_missing_pkce() {
    let h = start().await;
    let challenge = flagstone::tokens::s256(&"v".repeat(43));
    for target in [
        "http://evil.test/cb",
        "http://app.test.evil.test/cb",
        "https://app.test/cb",
        "not a url",
    ] {
        let r = h
            .http
            .get(format!("{}/auth/login", h.url))
            .query(&[
                ("redirect_to", target),
                ("code_challenge", challenge.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{target}");
    }
    let r = h
        .http
        .get(format!("{}/auth/login", h.url))
        .query(&[("redirect_to", support::APP), ("code_challenge", "short")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn a_refused_sign_in_goes_back_to_the_app_with_a_reason() {
    let h = start().await;
    // No one is set to sign in, so the stand-in provider answers access_denied.
    let (app_url, _) = h.browser_sign_in(None).await;
    assert_eq!(
        query_param(&app_url, "fs_error").as_deref(),
        Some("access_denied")
    );
    assert!(query_param(&app_url, "fs_code").is_none());
}

#[tokio::test]
async fn bad_tokens_are_401_and_signing_out_ends_the_session() {
    let h = start().await;
    assert_eq!(h.get("/auth/me", None).await.status, 401);
    assert_eq!(h.get("/auth/me", Some("fss_nonsense")).await.status, 401);
    assert_eq!(
        h.get("/api/collections", Some("nonsense")).await.status,
        401
    );
    let token = h.sign_in(person("cy", &[])).await;
    assert_eq!(
        h.post("/auth/logout", Some(&token), json!({})).await.status,
        204
    );
    assert_eq!(h.get("/auth/me", Some(&token)).await.status, 401);
}

// Records ---------------------------------------------------------------------------------------

#[tokio::test]
async fn records_are_checked_against_their_collection() {
    let h = start().await;
    let t = h.sign_in(person("di", &[])).await;
    let bad = h
        .post(
            "/api/c/decks",
            Some(&t),
            json!({"status": "gone", "pages": 0, "nope": 1}),
        )
        .await;
    assert_eq!(bad.status, 422);
    let fields: Vec<&str> = bad.body["error"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["field"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["pages", "status", "title", "nope"]);
    assert_eq!(
        h.post("/api/c/nothing", Some(&t), json!({})).await.status,
        404
    );
    assert_eq!(
        h.post("/api/c/decks", None, json!({"title": "x"}))
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn create_read_replace_patch_delete_with_revisions() {
    let h = start().await;
    let t = h.sign_in(person("ed", &[])).await;
    let md = "---\nid: DOC-7\nrevision: A-draft.1\n---\n\n# Q4 review\n\nTrailing spaces stay.  \n";
    let r = h
        .post(
            "/api/c/decks",
            Some(&t),
            json!({"title": "Q4", "source": md, "tags": ["q4"]}),
        )
        .await;
    assert_eq!(r.headers["etag"], "\"1\"");
    assert!(
        r.headers["location"]
            .to_str()
            .unwrap()
            .ends_with(&format!("/api/c/decks/{}", r.body["id"].as_str().unwrap()))
    );
    let rec = r.ok(201);
    let path = format!("/api/c/decks/{}", id(&rec));
    assert_eq!(rec["role"], "owner");
    assert_eq!(rec["revision"], 1);

    let got = h.get(&path, Some(&t)).await.ok(200);
    assert_eq!(got["data"]["source"], md, "text comes back exactly as sent");

    let patched = h
        .patch(&path, Some(&t), json!({"status": "draft", "tags": null}))
        .await
        .ok(200);
    assert_eq!(patched["revision"], 2);
    assert_eq!(patched["data"]["status"], "draft");
    assert!(patched["data"].get("tags").is_none());
    assert_eq!(patched["data"]["source"], md);

    // Optimistic locking: an old revision in If-Match is refused with the current one.
    let stale = h
        .call(
            Method::PUT,
            &path,
            Some(&t),
            Some(json!({"title": "Q4 v2"})),
            &[("if-match", "\"1\"")],
        )
        .await;
    assert_eq!(stale.status, 412);
    assert_eq!(stale.body["error"]["revision"], 2);
    let replaced = h
        .call(
            Method::PUT,
            &path,
            Some(&t),
            Some(json!({"title": "Q4 v2"})),
            &[("if-match", "\"2\"")],
        )
        .await
        .ok(200);
    assert_eq!(replaced["revision"], 3);
    assert!(
        replaced["data"].get("source").is_none(),
        "PUT replaces the whole record"
    );

    // An edit that changes nothing doesn't make a revision.
    assert_eq!(
        h.put(&path, Some(&t), json!({"title": "Q4 v2"}))
            .await
            .ok(200)["revision"],
        3
    );

    let revs = h.get(&format!("{path}/revisions"), Some(&t)).await.ok(200);
    let ops: Vec<&str> = revs["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["op"].as_str().unwrap())
        .collect();
    assert_eq!(ops, ["update", "update", "create"]);
    let first = h
        .get(&format!("{path}/revisions/1"), Some(&t))
        .await
        .ok(200);
    assert_eq!(first["data"]["source"], md);

    assert_eq!(h.delete(&path, Some(&t)).await.status, 204);
    assert_eq!(h.get(&path, Some(&t)).await.status, 404);
    assert_eq!(h.delete(&path, Some(&t)).await.status, 404);
    let ops: Vec<String> = sqlx::query_scalar("select op from record_revisions order by revision")
        .fetch_all(&h.db)
        .await
        .unwrap();
    assert_eq!(ops.last().unwrap(), "delete");
}

#[tokio::test]
async fn unique_fields_conflict_until_the_other_record_is_deleted() {
    let h = start().await;
    let t = h.sign_in(person("fi", &[])).await;
    let a = h
        .post(
            "/api/c/decks",
            Some(&t),
            json!({"title": "A", "slug": "q4"}),
        )
        .await
        .ok(201);
    let dup = h
        .post(
            "/api/c/decks",
            Some(&t),
            json!({"title": "B", "slug": "q4"}),
        )
        .await;
    assert_eq!(dup.status, 409);
    assert!(
        dup.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("slug")
    );
    // Unset optional fields don't collide.
    h.post("/api/c/decks", Some(&t), json!({"title": "C"}))
        .await
        .ok(201);
    h.post(
        "/api/c/decks",
        Some(&t),
        json!({"title": "D", "slug": null}),
    )
    .await
    .ok(201);
    h.delete(&format!("/api/c/decks/{}", id(&a)), Some(&t))
        .await
        .ok(204);
    h.post(
        "/api/c/decks",
        Some(&t),
        json!({"title": "B", "slug": "q4"}),
    )
    .await
    .ok(201);
}

#[tokio::test]
async fn lists_filter_sort_and_page() {
    let h = start().await;
    let t = h.sign_in(person("gu", &[])).await;
    for (title, pages, status, tags) in [
        ("one", 3, "draft", vec!["a"]),
        ("two", 1, "issued", vec!["a", "b"]),
        ("three", 2, "draft", vec!["b"]),
    ] {
        h.post(
            "/api/c/decks",
            Some(&t),
            json!({"title": title, "pages": pages, "status": status, "tags": tags}),
        )
        .await
        .ok(201);
    }
    let titles = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["data"]["title"].as_str().unwrap().to_string())
            .collect()
    };
    let all = h.get("/api/c/decks?sort=pages", Some(&t)).await.ok(200);
    assert_eq!(titles(&all), ["two", "three", "one"]);
    assert_eq!(
        titles(&h.get("/api/c/decks?sort=-pages", Some(&t)).await.ok(200)),
        ["one", "three", "two"]
    );
    assert_eq!(
        titles(
            &h.get("/api/c/decks?status=draft&sort=title", Some(&t))
                .await
                .ok(200)
        ),
        ["one", "three"]
    );
    assert_eq!(
        titles(
            &h.get("/api/c/decks?tags=b&sort=title", Some(&t))
                .await
                .ok(200)
        ),
        ["three", "two"]
    );
    assert_eq!(
        titles(&h.get("/api/c/decks?pages=2", Some(&t)).await.ok(200)),
        ["three"]
    );
    let page = h
        .get("/api/c/decks?sort=pages&limit=2", Some(&t))
        .await
        .ok(200);
    assert_eq!(titles(&page), ["two", "three"]);
    assert_eq!(page["next_offset"], 2);
    let page = h
        .get("/api/c/decks?sort=pages&limit=2&offset=2", Some(&t))
        .await
        .ok(200);
    assert_eq!(titles(&page), ["one"]);
    assert!(page["next_offset"].is_null());
    assert_eq!(h.get("/api/c/decks?nope=1", Some(&t)).await.status, 400);
    assert_eq!(h.get("/api/c/decks?pages=lots", Some(&t)).await.status, 400);
    assert_eq!(h.get("/api/c/decks?sort=tags", Some(&t)).await.status, 400);
    assert_eq!(
        h.get("/api/c/decks?owner=me", Some(&t)).await.ok(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

// Access ----------------------------------------------------------------------------------------

#[tokio::test]
async fn collection_rules_give_roles_to_groups() {
    let h = start().await;
    let owner = h.sign_in(person("ha", &[])).await;
    let staff = h.sign_in(person("io", &["staff"])).await;
    let editor = h.sign_in(person("jo", &["editors"])).await;
    let outsider = h.sign_in(person("ku", &[])).await;
    let rec = deck(&h, &owner, "rules").await;
    let path = format!("/api/c/decks/{}", id(&rec));

    assert_eq!(h.get(&path, Some(&staff)).await.ok(200)["role"], "viewer");
    assert_eq!(
        h.patch(&path, Some(&staff), json!({"status": "draft"}))
            .await
            .status,
        403
    );
    assert_eq!(
        h.patch(&path, Some(&editor), json!({"status": "draft"}))
            .await
            .ok(200)["role"],
        "editor"
    );
    assert_eq!(
        h.delete(&path, Some(&editor)).await.status,
        403,
        "deleting needs owner"
    );
    assert_eq!(
        h.get(&path, Some(&outsider)).await.status,
        404,
        "unreadable records aren't admitted to"
    );
    assert_eq!(
        h.get("/api/c/decks", Some(&outsider)).await.ok(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        h.get("/api/c/decks", Some(&staff)).await.ok(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Not signed in, with no part in decks: sign in first.
    assert_eq!(h.get(&path, None).await.status, 401);
}

#[tokio::test]
async fn private_records_are_shared_by_grants() {
    let h = start().await;
    let ann = h.sign_in(person("la", &[])).await;
    let ben = h.sign_in(person("mo", &[])).await;
    let cat = h.sign_in(person("ny", &["reviewers"])).await;
    let note = h
        .post("/api/c/notes", Some(&ann), json!({"body": "secret"}))
        .await
        .ok(201);
    let path = format!("/api/c/notes/{}", id(&note));
    h.post("/api/c/notes", Some(&ben), json!({"body": "ben's own"}))
        .await
        .ok(201);

    assert_eq!(h.get(&path, Some(&ben)).await.status, 404);
    let listed = h.get("/api/c/notes", Some(&ben)).await.ok(200);
    assert_eq!(
        listed["items"].as_array().unwrap().len(),
        1,
        "ben sees only his own"
    );

    // Only the owner manages grants.
    assert_eq!(
        h.post(
            &format!("{path}/grants"),
            Some(&ben),
            json!({"subject": "user:mo@example.com", "role": "owner"})
        )
        .await
        .status,
        404
    );
    let g = h
        .post(
            &format!("{path}/grants"),
            Some(&ann),
            json!({"subject": "user:mo@example.com", "role": "viewer"}),
        )
        .await
        .ok(201);
    assert_eq!(g["subject"]["label"], "mo@example.com");
    assert_eq!(h.get(&path, Some(&ben)).await.ok(200)["role"], "viewer");
    assert_eq!(
        h.patch(&path, Some(&ben), json!({"body": "changed"}))
            .await
            .status,
        403
    );
    assert_eq!(
        h.get(&format!("{path}/grants"), Some(&ben)).await.status,
        403
    );

    // Granting again changes the role rather than adding a second grant.
    h.post(
        &format!("{path}/grants"),
        Some(&ann),
        json!({"subject": "user:mo@example.com", "role": "editor"}),
    )
    .await
    .ok(201);
    assert_eq!(
        h.get(&format!("{path}/grants"), Some(&ann)).await.ok(200)["grants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    h.patch(&path, Some(&ben), json!({"body": "edited by ben"}))
        .await
        .ok(200);

    // A group grant reaches everyone in the group.
    assert_eq!(h.get(&path, Some(&cat)).await.status, 404);
    h.post(
        &format!("{path}/grants"),
        Some(&ann),
        json!({"subject": "group:reviewers", "role": "viewer"}),
    )
    .await
    .ok(201);
    assert_eq!(h.get(&path, Some(&cat)).await.ok(200)["role"], "viewer");
    assert_eq!(
        h.get("/api/c/notes", Some(&cat)).await.ok(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Removing a grant takes the access away.
    let grants = h.get(&format!("{path}/grants"), Some(&ann)).await.ok(200);
    let ben_grant = grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["subject"]["kind"] == "user")
        .unwrap();
    h.delete(&format!("{path}/grants/{}", id(ben_grant)), Some(&ann))
        .await
        .ok(204);
    assert_eq!(h.get(&path, Some(&ben)).await.status, 404);

    // Unknown subjects are refused with a reason.
    let r = h
        .post(
            &format!("{path}/grants"),
            Some(&ann),
            json!({"subject": "group:nobody", "role": "viewer"}),
        )
        .await;
    assert_eq!(r.status, 400);
    let r = h
        .post(
            &format!("{path}/grants"),
            Some(&ann),
            json!({"subject": "mo", "role": "viewer"}),
        )
        .await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn expired_grants_give_nothing() {
    let h = start().await;
    let ann = h.sign_in(person("oz", &[])).await;
    let ben = h.sign_in(person("pi", &[])).await;
    let note = h
        .post("/api/c/notes", Some(&ann), json!({"body": "soon gone"}))
        .await
        .ok(201);
    let path = format!("/api/c/notes/{}", id(&note));
    h.post(
        &format!("{path}/grants"),
        Some(&ann),
        json!({"subject": "user:pi@example.com", "role": "viewer", "expires_in": "1h"}),
    )
    .await
    .ok(201);
    assert_eq!(h.get(&path, Some(&ben)).await.status, 200);
    sqlx::query("update grants set expires_at = now() - interval '1 second'")
        .execute(&h.db)
        .await
        .unwrap();
    assert_eq!(h.get(&path, Some(&ben)).await.status, 404);
    assert_eq!(
        h.get("/api/c/notes", Some(&ben)).await.ok(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let past = h.post(&format!("{path}/grants"), Some(&ann), json!({"subject": "user:pi@example.com", "role": "viewer", "expires_at": "2020-01-01T00:00:00Z"})).await;
    assert_eq!(past.status, 400);
}

#[tokio::test]
async fn collection_grants_and_ownership_transfer() {
    let h = start().await;
    let admin = h.sign_in(person("admin", &[])).await;
    let ann = h.sign_in(person("qi", &[])).await;
    let ben = h.sign_in(person("ra", &[])).await;
    let note = h
        .post("/api/c/notes", Some(&ann), json!({"body": "ann's"}))
        .await
        .ok(201);
    let path = format!("/api/c/notes/{}", id(&note));

    // Only an owner of the whole collection grants on it: here, a Flagstone admin.
    assert_eq!(
        h.post(
            "/api/c/notes/grants",
            Some(&ann),
            json!({"subject": "user:ra@example.com", "role": "viewer"})
        )
        .await
        .status,
        403
    );
    h.post(
        "/api/c/notes/grants",
        Some(&admin),
        json!({"subject": "user:ra@example.com", "role": "viewer"}),
    )
    .await
    .ok(201);
    assert_eq!(h.get(&path, Some(&ben)).await.ok(200)["role"], "viewer");
    let cols = h.get("/api/collections", Some(&ben)).await.ok(200);
    let notes = cols["collections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "notes")
        .unwrap();
    assert_eq!(notes["role"], "viewer");

    let me: Value = h.get("/auth/me", Some(&ben)).await.ok(200);
    let ben_id = me["user"]["id"].as_str().unwrap();
    let moved = h
        .post(
            &format!("{path}/owner"),
            Some(&ann),
            json!({"user_id": ben_id}),
        )
        .await
        .ok(200);
    assert_eq!(moved["owner_id"], ben_id);
    assert_eq!(h.get(&path, Some(&ben)).await.ok(200)["role"], "owner");
    assert_eq!(
        h.get(&path, Some(&ann)).await.status,
        404,
        "the old owner has no grant of their own"
    );
}

#[tokio::test]
async fn config_rules_by_email_and_public_read() {
    let h = start().await;
    let editor = h.sign_in(person("editor", &[])).await;
    let page = h
        .post(
            "/api/c/pages",
            Some(&editor),
            json!({"title": "Home", "anything": {"goes": true}}),
        )
        .await
        .ok(201);
    let path = format!("/api/c/pages/{}", id(&page));
    let anon = h.get(&path, None).await.ok(200);
    assert_eq!(anon["role"], "viewer");
    assert_eq!(
        anon["data"]["anything"]["goes"], true,
        "additional_fields keeps undeclared fields"
    );
    assert_eq!(
        h.get("/api/c/pages", None).await.ok(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        h.patch(&path, None, json!({"title": "x"})).await.status,
        403
    );
    assert_eq!(
        h.get(&format!("{path}/revisions"), None).await.status,
        400,
        "pages keep no revisions"
    );
    let anon_cols = h.get("/api/collections", None).await.ok(200);
    let names: Vec<&str> = anon_cols["collections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["pages"]);
}

// Share links -----------------------------------------------------------------------------------

#[tokio::test]
async fn share_links_open_one_record_until_revoked() {
    let h = start().await;
    let ann = h.sign_in(person("sa", &[])).await;
    let a = h
        .post("/api/c/notes", Some(&ann), json!({"body": "shared"}))
        .await
        .ok(201);
    let b = h
        .post("/api/c/notes", Some(&ann), json!({"body": "not shared"}))
        .await
        .ok(201);
    let (pa, pb) = (
        format!("/api/c/notes/{}", id(&a)),
        format!("/api/c/notes/{}", id(&b)),
    );

    assert_eq!(
        h.post(&format!("{pa}/links"), Some(&ann), json!({"role": "owner"}))
            .await
            .status,
        400
    );
    let link = h
        .post(
            &format!("{pa}/links"),
            Some(&ann),
            json!({"label": "for the review"}),
        )
        .await
        .ok(201);
    let token = link["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("fsl_"));
    assert_eq!(link["role"], "viewer");

    let seen = h.shared(Method::GET, &pa, &token, None).await.ok(200);
    assert_eq!(seen["role"], "viewer");
    assert_eq!(
        h.get(&format!("{pa}?share={token}"), None).await.status,
        200,
        "or in the query string"
    );
    assert_eq!(h.shared(Method::GET, &pb, &token, None).await.status, 404);
    assert_eq!(
        h.shared(Method::PATCH, &pa, &token, Some(json!({"body": "x"})))
            .await
            .status,
        403
    );
    let listed = h
        .shared(Method::GET, "/api/c/notes", &token, None)
        .await
        .ok(200);
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);

    let listing = h.get(&format!("{pa}/links"), Some(&ann)).await.ok(200);
    assert!(
        listing["links"][0].get("token").is_none(),
        "tokens are shown once"
    );
    h.delete(&format!("{pa}/links/{}", id(&link)), Some(&ann))
        .await
        .ok(204);
    assert_eq!(h.shared(Method::GET, &pa, &token, None).await.status, 401);
}

#[tokio::test]
async fn editor_links_edit_and_deleting_a_record_kills_its_links() {
    let h = start().await;
    let ann = h.sign_in(person("te", &[])).await;
    let rec = h
        .post("/api/c/notes", Some(&ann), json!({"body": "draft"}))
        .await
        .ok(201);
    let path = format!("/api/c/notes/{}", id(&rec));
    let link = h
        .post(
            &format!("{path}/links"),
            Some(&ann),
            json!({"role": "editor", "expires_in": "7d"}),
        )
        .await
        .ok(201);
    let token = link["token"].as_str().unwrap();
    assert!(link["expires_at"].is_string());
    let edited = h
        .shared(
            Method::PATCH,
            &path,
            token,
            Some(json!({"body": "edited by a guest"})),
        )
        .await
        .ok(200);
    assert_eq!(edited["data"]["body"], "edited by a guest");
    assert!(edited["updated_by"].is_null(), "a guest has no user id");
    assert_eq!(
        h.shared(
            Method::POST,
            "/api/c/notes",
            token,
            Some(json!({"body": "new"}))
        )
        .await
        .status,
        401
    );
    assert_eq!(
        h.shared(Method::DELETE, &path, token, None).await.status,
        403
    );
    h.delete(&path, Some(&ann)).await.ok(204);
    assert_eq!(h.shared(Method::GET, &path, token, None).await.status, 401);
}

// Admin -----------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_needs_an_admin() {
    let h = start().await;
    let t = h.sign_in(person("ul", &[])).await;
    for path in [
        "/admin/users",
        "/admin/groups",
        "/admin/audit",
        "/admin/api-keys",
        "/admin/sessions",
    ] {
        assert_eq!(h.get(path, Some(&t)).await.status, 403, "{path}");
        assert_eq!(h.get(path, None).await.status, 401, "{path}");
    }
}

#[tokio::test]
async fn service_accounts_use_api_keys() {
    let h = start().await;
    let admin = h.sign_in(person("admin", &[])).await;
    let sa = h
        .post(
            "/admin/service-accounts",
            Some(&admin),
            json!({"name": "ci"}),
        )
        .await
        .ok(201);
    let sa_id = sa["user"]["id"].as_str().unwrap();
    assert_eq!(
        h.post(
            "/admin/service-accounts",
            Some(&admin),
            json!({"name": "ci"})
        )
        .await
        .status,
        409
    );
    assert_eq!(
        h.post(
            "/admin/service-accounts",
            Some(&admin),
            json!({"name": "Not OK"})
        )
        .await
        .status,
        400
    );
    let key = h
        .post(
            &format!("/admin/users/{sa_id}/api-keys"),
            Some(&admin),
            json!({"name": "pipeline"}),
        )
        .await
        .ok(201);
    let token = key["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("fsk_"));

    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    assert_eq!(me["user"]["kind"], "service");
    assert_eq!(me["via"]["kind"], "api_key");
    let rec = h
        .post("/api/c/decks", Some(&token), json!({"title": "from CI"}))
        .await
        .ok(201);
    assert_eq!(rec["created_by"], sa_id);
    assert_eq!(
        h.post("/auth/logout", Some(&token), json!({})).await.status,
        400
    );

    let keys = h.get("/admin/api-keys", Some(&admin)).await.ok(200);
    assert_eq!(keys["api_keys"][0]["prefix"], &token[..10]);
    assert!(keys["api_keys"][0]["last_used_at"].is_string());
    h.delete(&format!("/admin/api-keys/{}", id(&key)), Some(&admin))
        .await
        .ok(204);
    assert_eq!(h.get("/auth/me", Some(&token)).await.status, 401);
}

#[tokio::test]
async fn disabling_someone_ends_their_sessions() {
    let h = start().await;
    let admin = h.sign_in(person("admin", &[])).await;
    let victim = h.sign_in(person("vi", &[])).await;
    let vid = h.get("/auth/me", Some(&victim)).await.ok(200)["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let aid = h.get("/auth/me", Some(&admin)).await.ok(200)["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        h.patch(
            &format!("/admin/users/{aid}"),
            Some(&admin),
            json!({"disabled": true})
        )
        .await
        .status,
        400
    );
    h.patch(
        &format!("/admin/users/{vid}"),
        Some(&admin),
        json!({"disabled": true}),
    )
    .await
    .ok(200);
    assert_eq!(h.get("/auth/me", Some(&victim)).await.status, 401);
    let (app_url, _) = h.browser_sign_in(Some(person("vi", &[]))).await;
    assert_eq!(
        query_param(&app_url, "fs_error").as_deref(),
        Some("account_disabled")
    );
    let users = h.get("/admin/users?q=vi%40", Some(&admin)).await.ok(200);
    assert_eq!(users["users"].as_array().unwrap().len(), 1);
    assert_eq!(users["users"][0]["disabled"], true);
}

#[tokio::test]
async fn local_groups_grant_access_and_survive_sign_in() {
    let h = start().await;
    let admin = h.sign_in(person("admin", &[])).await;
    let wu = h.sign_in(person("wu", &[])).await;
    let wid = h.get("/auth/me", Some(&wu)).await.ok(200)["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let owner = h.sign_in(person("xa", &[])).await;
    let rec = deck(&h, &owner, "staff only").await;
    let path = format!("/api/c/decks/{}", id(&rec));
    assert_eq!(h.get(&path, Some(&wu)).await.status, 404);

    let g = h
        .post("/admin/groups", Some(&admin), json!({"name": "staff"}))
        .await
        .ok(201);
    h.call(
        Method::PUT,
        &format!("/admin/groups/{}/members/{wid}", id(&g)),
        Some(&admin),
        None,
        &[],
    )
    .await
    .ok(204);
    assert_eq!(h.get(&path, Some(&wu)).await.ok(200)["role"], "viewer");
    // Signing in again with no provider groups leaves the local membership alone.
    let wu2 = h.sign_in(person("wu", &[])).await;
    assert_eq!(h.get(&path, Some(&wu2)).await.status, 200);
    let group = h
        .get(&format!("/admin/groups/{}", id(&g)), Some(&admin))
        .await
        .ok(200);
    assert_eq!(group["members"][0]["source"], "local");
    h.delete(
        &format!("/admin/groups/{}/members/{wid}", id(&g)),
        Some(&admin),
    )
    .await
    .ok(204);
    assert_eq!(h.get(&path, Some(&wu2)).await.status, 404);
}

#[tokio::test]
async fn the_audit_log_records_who_did_what() {
    let h = start().await;
    let admin = h.sign_in(person("admin", &[])).await;
    let ann = h.sign_in(person("yo", &[])).await;
    let rec = h
        .post("/api/c/notes", Some(&ann), json!({"body": "v1"}))
        .await
        .ok(201);
    let path = format!("/api/c/notes/{}", id(&rec));
    h.patch(&path, Some(&ann), json!({"body": "v2"}))
        .await
        .ok(200);
    h.post(&format!("{path}/links"), Some(&ann), json!({}))
        .await
        .ok(201);
    let log = h
        .get(
            &format!("/admin/audit?record_id={}", id(&rec)),
            Some(&admin),
        )
        .await
        .ok(200);
    let actions: Vec<&str> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["link.add", "record.update", "record.create"]);
    assert_eq!(log["entries"][1]["actor"], "yo@example.com");
    assert_eq!(log["entries"][1]["detail"]["fields"], json!(["body"]));
    assert!(
        log["entries"][0]["ip"]
            .as_str()
            .unwrap()
            .starts_with("127.")
    );
    let sign_ins = h
        .get("/admin/audit?action=auth.sign_in", Some(&admin))
        .await
        .ok(200);
    assert_eq!(sign_ins["entries"].as_array().unwrap().len(), 2);
}

// Indexes ---------------------------------------------------------------------------------------

#[tokio::test]
async fn indexes_follow_the_config_and_say_why_a_unique_one_fails() {
    let h = start().await;
    let mut names: Vec<String> =
        sqlx::query_scalar("select indexname::text from pg_indexes where indexname like 'fs\\_%'")
            .fetch_all(&h.db)
            .await
            .unwrap();
    names.sort();
    assert_eq!(
        names,
        [
            "fs_decks__data",
            "fs_decks__pages__idx",
            "fs_decks__slug__uniq",
            "fs_notes__data",
            "fs_pages__data"
        ]
    );

    let t = h.sign_in(person("za", &[])).await;
    h.post("/api/c/decks", Some(&t), json!({"title": "same"}))
        .await
        .ok(201);
    h.post("/api/c/decks", Some(&t), json!({"title": "same"}))
        .await
        .ok(201);
    let text = support::COLLECTIONS
        .replace(
            "title = { type = \"string\", required = true, max_length = 200 }",
            "title = { type = \"string\", required = true, unique = true }",
        )
        .replace(
            "slug = { type = \"string\", unique = true }",
            "slug = { type = \"string\" }",
        );
    let config = flagstone::config::Config::parse(&format!(
        "[server]\npublic_url = \"http://127.0.0.1:1\"\n{text}"
    ))
    .unwrap();
    let err = flagstone::db::sync_indexes(&h.db, &config)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("can't make decks.title unique"), "{err}");
    let names: Vec<String> = sqlx::query_scalar(
        "select indexname::text from pg_indexes where indexname like 'fs\\_decks%'",
    )
    .fetch_all(&h.db)
    .await
    .unwrap();
    assert!(
        !names.contains(&"fs_decks__slug__uniq".to_string()),
        "the dropped unique index is gone: {names:?}"
    );
}

#[tokio::test]
async fn an_unreachable_provider_is_a_503_and_api_keys_still_work() {
    let oidc = "[[oidc]]\nid = \"down\"\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"x\"\n";
    let h = support::start_custom(support::COLLECTIONS, "", Some(oidc)).await;
    let challenge = flagstone::tokens::s256(&"v".repeat(43));
    let r = h
        .http
        .get(format!("{}/auth/login", h.url))
        .query(&[
            ("redirect_to", support::APP),
            ("code_challenge", challenge.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503);
    let sa = flagstone::api::admin::create_service_account(&h.db, "offline", false)
        .await
        .unwrap();
    let (_, key) = flagstone::api::admin::issue_api_key(&h.db, sa, "k", None, None)
        .await
        .unwrap();
    h.post("/api/c/decks", Some(&key), json!({"title": "made offline"}))
        .await
        .ok(201);
}

#[tokio::test]
async fn the_collections_list_shows_only_those_you_have_a_part_in() {
    let h = start_with(
        r#"
[collections.secret.fields]
title = { type = "string" }
[collections.secret.access]
read = ["group:staff"]

[collections.inbox.fields]
title = { type = "string" }

[collections.drafts.fields]
title = { type = "string" }
[collections.drafts.access]
create = ["authenticated"]

[collections.library]
description = "Ask to borrow"
discoverable = true
[collections.library.fields]
title = { type = "string" }
"#,
        "",
    )
    .await;
    let names = |cols: &Value| -> Vec<(String, Value)> {
        let mut v: Vec<(String, Value)> = cols["collections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["name"].as_str().unwrap().to_string(), c["role"].clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };
    let admin = h.sign_in(person("admin", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let sue = h.sign_in(person("sue", &["staff"])).await;

    // Ben may only add drafts, and learns the library is there; Sue may also read secrets;
    // nobody signed out sees anything.
    let cols = h.get("/api/collections", Some(&ben)).await.ok(200);
    assert_eq!(
        names(&cols),
        [
            ("drafts".to_string(), Value::Null),
            ("library".to_string(), Value::Null)
        ]
    );
    let library = cols["collections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "library")
        .unwrap();
    assert_eq!(
        *library,
        json!({"name": "library", "description": "Ask to borrow", "role": null, "can_create": false})
    );
    let cols = h.get("/api/collections", Some(&sue)).await.ok(200);
    assert_eq!(
        names(&cols),
        [
            ("drafts".to_string(), Value::Null),
            ("library".to_string(), Value::Null),
            ("secret".to_string(), json!("viewer"))
        ]
    );
    let cols = h.get("/api/collections", None).await.ok(200);
    assert_eq!(names(&cols), []);

    // A grant on one record in a collection shows it, with no role on the whole collection.
    let note = h
        .post("/api/c/inbox", Some(&admin), json!({"title": "for ben"}))
        .await
        .ok(201);
    h.post(
        &format!("/api/c/inbox/{}/grants", note["id"].as_str().unwrap()),
        Some(&admin),
        json!({"subject": "user:ben@example.com", "role": "viewer"}),
    )
    .await
    .ok(201);
    let cols = h.get("/api/collections", Some(&ben)).await.ok(200);
    assert_eq!(
        names(&cols),
        [
            ("drafts".to_string(), Value::Null),
            ("inbox".to_string(), Value::Null),
            ("library".to_string(), Value::Null)
        ]
    );
    // Admins see everything.
    let cols = h.get("/api/collections", Some(&admin)).await.ok(200);
    assert_eq!(names(&cols).len(), 4);
}

#[tokio::test]
async fn a_collection_you_have_no_part_in_answers_as_if_it_isnt_there() {
    let h = start_with(
        r#"
[collections.secret.fields]
title = { type = "string" }
[collections.secret.access]
read = ["group:staff"]

[collections.library]
discoverable = true
[collections.library.fields]
title = { type = "string" }
"#,
        "",
    )
    .await;
    let admin = h.sign_in(person("admin", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let sue = h.sign_in(person("sue", &["staff"])).await;
    let record = h
        .post("/api/c/secret", Some(&admin), json!({"title": "plans"}))
        .await
        .ok(201);
    let id = record["id"].as_str().unwrap();
    let elsewhere = uuid::Uuid::new_v4();
    let ask = async |method: Method, collection: &str, rest: &str, token: Option<&str>| {
        let path = format!("/api/c/{collection}{rest}");
        let r = h
            .call(method, &path, token, Some(json!({"title": "x"})), &[])
            .await;
        (r.status.as_u16(), r.body)
    };
    let routes = [
        (Method::GET, String::new()),
        (Method::POST, String::new()),
        (Method::GET, "/search?q=plans".to_string()),
        (Method::GET, "/grants".to_string()),
        (Method::POST, "/links".to_string()),
        (Method::GET, format!("/{id}")),
        (Method::PATCH, format!("/{elsewhere}")),
        (Method::GET, format!("/{id}/revisions")),
        (Method::GET, format!("/{id}/permissions")),
    ];
    for (method, rest) in &routes {
        // Signed in: the same 404 as a collection that doesn't exist.
        let hidden = ask(method.clone(), "secret", rest, Some(&ben)).await;
        let missing = ask(method.clone(), "nothing", rest, Some(&ben)).await;
        assert_eq!(hidden.0, 404, "{method} {rest}: {}", hidden.1);
        assert_eq!(hidden, missing, "{method} {rest}");
        // Not signed in: the same 401.
        let hidden = ask(method.clone(), "secret", rest, None).await;
        let missing = ask(method.clone(), "nothing", rest, None).await;
        assert_eq!(hidden.0, 401, "{method} {rest}: {}", hidden.1);
        assert_eq!(hidden, missing, "{method} {rest}");
        // A discoverable one is there, but not for them.
        let library = ask(method.clone(), "library", rest, Some(&ben)).await;
        assert_eq!(library.0, 403, "{method} {rest}: {}", library.1);
    }
    // Someone with a part gets the usual answers.
    h.get(&format!("/api/c/secret/{id}"), Some(&sue))
        .await
        .ok(200);
    assert_eq!(
        h.post("/api/c/secret", Some(&sue), json!({"title": "x"}))
            .await
            .status,
        403
    );
}

#[tokio::test]
async fn datetimes_are_kept_as_moments_in_one_form() {
    let h = start_with(
        r#"
[collections.events.fields]
title = { type = "string" }
at = { type = "datetime", unique = true }
seen = { type = "array", items = "datetime" }
[collections.events.access]
create = ["authenticated"]
"#,
        "",
    )
    .await;
    let ann = h.sign_in(person("ann", &[])).await;
    let add = async |title: &str, at: &str| {
        h.post(
            "/api/c/events",
            Some(&ann),
            json!({"title": title, "at": at, "seen": [at]}),
        )
        .await
    };
    // 09:30, 09:30 and a half, and 10:00 UTC, sent with three different offsets.
    let a = add("a", "2026-11-28T11:30:00+02:00").await.ok(201);
    assert_eq!(a["data"]["at"], "2026-11-28T09:30:00.000000000Z");
    assert_eq!(a["data"]["seen"], json!(["2026-11-28T09:30:00.000000000Z"]));
    add("b", "2026-11-28T09:30:00.5Z").await.ok(201);
    add("c", "2026-11-28T05:00:00-05:00").await.ok(201);

    // Sorted by moment, not by how they were written.
    let listed = h.get("/api/c/events?sort=at", Some(&ann)).await.ok(200);
    let order: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["data"]["title"].as_str().unwrap())
        .collect();
    assert_eq!(order, ["a", "b", "c"]);

    // The same moment with another offset is the same value.
    let found = h
        .get("/api/c/events?at=2026-11-28T04:30:00-05:00", Some(&ann))
        .await
        .ok(200);
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["data"]["title"], "a");
    let found = h
        .get("/api/c/events?seen=2026-11-28T10:00:00Z", Some(&ann))
        .await
        .ok(200);
    assert_eq!(found["items"][0]["data"]["title"], "c");
    assert_eq!(add("again", "2026-11-28T09:30:00Z").await.status, 409);

    // Not RFC 3339, or before the year 0: refused.
    for at in ["2026-11-28", "-000001-01-01T00:00:00Z", "yesterday"] {
        assert_eq!(add("bad", at).await.status, 422, "{at}");
    }
    assert_eq!(
        h.get("/api/c/events?at=2026-11-28", Some(&ann))
            .await
            .status,
        400
    );
    add("first", "0000-01-01T00:00:00Z").await.ok(201);
}
