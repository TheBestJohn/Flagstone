//! Access through a parent record, what a record's creator gets, and checking roles again after
//! waiting for a record.

mod support;

use std::time::Duration;

use flagstone::config::Config;
use flagstone::{Principal, Role};
use reqwest::Method;
use serde_json::{Value, json};
use support::{Harness, person, start_with};
use uuid::Uuid;

/// `items` can be in a desk, which passes on any role. `views` have the same desk capped at each
/// role, and an item. `desks` have an `area` of their own, to check that it's one step only.
const COLLECTIONS: &str = r#"
[collections.areas.fields]
name = { type = "string" }
[collections.areas.access]
create = ["authenticated"]

[collections.desks.fields]
name = { type = "string" }
area = { type = "uuid" }
[collections.desks.access]
create = ["authenticated"]
creator = "grant"
[collections.desks.access.parents]
area = { collection = "areas", max_role = "owner" }

[collections.items.fields]
title = { type = "string" }
desk = { type = "uuid" }
[collections.items.access]
create = ["authenticated"]
creator = "none"
[collections.items.access.parents]
desk = { collection = "desks", max_role = "owner" }

[collections.views.fields]
as_viewer = { type = "uuid" }
as_editor = { type = "uuid" }
as_owner = { type = "uuid" }
item = { type = "uuid" }
[collections.views.access]
create = ["authenticated"]
[collections.views.access.parents]
as_viewer = { collection = "areas", max_role = "viewer" }
as_editor = { collection = "areas", max_role = "editor" }
as_owner = { collection = "areas", max_role = "owner" }
item = { collection = "items", max_role = "owner" }
"#;

async fn start() -> Harness {
    start_with(COLLECTIONS, "").await
}

async fn user_id(h: &Harness, token: &str) -> Uuid {
    let me = h.get("/auth/me", Some(token)).await.ok(200);
    me["user"]["id"].as_str().unwrap().parse().unwrap()
}

/// Makes a record as someone, and gives its id.
async fn make(h: &Harness, token: &str, collection: &str, data: Value) -> String {
    let rec = h
        .post(&format!("/api/c/{collection}"), Some(token), data)
        .await
        .ok(201);
    rec["id"].as_str().unwrap().to_string()
}

/// Makes a record as the system, and gives its id.
async fn seed(h: &Harness, collection: &str, data: Value) -> Uuid {
    let records = h.fs.records(collection).unwrap();
    records
        .create(&Principal::system(), data)
        .await
        .unwrap()
        .id()
}

/// Gives a role as the Flagstone admin, on a record or (with `on` empty) a whole collection.
async fn grant(h: &Harness, collection: &str, on: &str, subject: &str, role: &str) -> Value {
    let admin = h.sign_in(person("admin", &[])).await;
    let path = match on {
        "" => format!("/api/c/{collection}/grants"),
        id => format!("/api/c/{collection}/{id}/grants"),
    };
    h.post(
        &path,
        Some(&admin),
        json!({"subject": subject, "role": role}),
    )
    .await
    .ok(201)
}

/// The role someone has on a record, checking that reading it and listing it agree.
async fn role(h: &Harness, token: &str, collection: &str, id: &str) -> Option<String> {
    let got = h
        .get(&format!("/api/c/{collection}/{id}"), Some(token))
        .await;
    let read = match got.status.as_u16() {
        404 => None,
        _ => Some(got.ok(200)["role"].as_str().unwrap().to_string()),
    };
    let page = h
        .get(&format!("/api/c/{collection}?limit=200"), Some(token))
        .await
        .ok(200);
    let listed = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .map(|r| r["role"].as_str().unwrap().to_string());
    assert_eq!(read, listed, "reading and listing {collection}/{id}");
    read
}

#[tokio::test]
async fn a_role_on_a_parent_reaches_its_records_up_to_the_limit() {
    let h = start().await;
    let names = ["none", "viewer", "editor", "owner"];
    let fields = ["as_viewer", "as_editor", "as_owner"];
    let mut n = 0;
    for source in ["user", "group", "owner", "collection"] {
        for level in 1..=3usize {
            if source == "owner" && level != 3 {
                continue;
            }
            // A grant on all of `areas` reaches every area, so each case has someone new.
            n += 1;
            let (who, group) = (format!("case{n}"), format!("group{n}"));
            let token = h.sign_in(person(&who, &[&group])).await;
            let other = h.sign_in(person("other", &[])).await;
            let area = seed(&h, "areas", json!({"name": who})).await;
            let user = format!("user:{who}@example.com");
            match source {
                "user" => {
                    grant(&h, "areas", &area.to_string(), &user, names[level]).await;
                }
                "group" => {
                    let group = format!("group:{group}");
                    grant(&h, "areas", &area.to_string(), &group, names[level]).await;
                }
                "collection" => {
                    grant(&h, "areas", "", &user, names[level]).await;
                }
                _ => {
                    let uid = user_id(&h, &token).await;
                    h.fs.records("areas")
                        .unwrap()
                        .transfer(&Principal::system(), area, uid)
                        .await
                        .unwrap();
                }
            }
            for (limit, field) in (1..).zip(fields) {
                let view = seed(&h, "views", json!({field: area})).await.to_string();
                let reached = level.min(limit);
                let case = format!("{source} {} through {field}", names[level]);
                assert_eq!(
                    role(&h, &token, "views", &view).await.as_deref(),
                    Some(names[reached]),
                    "{case}"
                );
                assert_eq!(role(&h, &other, "views", &view).await, None, "{case}");
                // Their own role on the record counts if it's higher, and lowers nothing.
                for own in 1..=3usize {
                    grant(&h, "views", &view, &user, names[own]).await;
                    assert_eq!(
                        role(&h, &token, "views", &view).await.as_deref(),
                        Some(names[reached.max(own)]),
                        "{case}, and {} on it",
                        names[own]
                    );
                }
            }
            // The highest of several parents counts.
            let low = seed(&h, "areas", json!({})).await;
            let both = seed(&h, "views", json!({"as_viewer": area, "as_owner": low})).await;
            let expected = if source == "collection" { level } else { 1 };
            assert_eq!(
                role(&h, &token, "views", &both.to_string())
                    .await
                    .as_deref(),
                Some(names[expected]),
                "{source} {}: several parents",
                names[level]
            );
        }
    }
}

#[tokio::test]
async fn some_things_about_a_parent_give_nothing() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;

    // One step only: the area gives ann the desk, but not what's in it.
    let area = seed(&h, "areas", json!({})).await;
    let desk = seed(&h, "desks", json!({"area": area})).await;
    let item = seed(&h, "items", json!({"desk": desk})).await.to_string();
    grant(
        &h,
        "areas",
        &area.to_string(),
        "user:ann@example.com",
        "owner",
    )
    .await;
    let desk = desk.to_string();
    assert_eq!(
        role(&h, &ann, "desks", &desk).await.as_deref(),
        Some("owner")
    );
    assert_eq!(role(&h, &ann, "items", &item).await, None);

    // Nor does a share link for the desk, or for all of them.
    let admin = h.sign_in(person("admin", &[])).await;
    for on in [format!("/api/c/desks/{desk}"), "/api/c/desks".into()] {
        let link = h
            .post(
                &format!("{on}/links"),
                Some(&admin),
                json!({"role": "editor"}),
            )
            .await
            .ok(201);
        let link = link["token"].as_str().unwrap();
        h.shared(Method::GET, &format!("/api/c/desks/{desk}"), link, None)
            .await
            .ok(200);
        // It gives no part in items, so they aren't there for whoever holds it.
        let r = h
            .shared(Method::GET, &format!("/api/c/items/{item}"), link, None)
            .await;
        assert_eq!(r.status, 401);
        let list = h.shared(Method::GET, "/api/c/items", link, None).await;
        assert_eq!(list.status, 401);
        // Someone signed in can't use it to put things on the desk either.
        let ben = h.sign_in(person("ben", &[])).await;
        let r = h
            .call(
                Method::POST,
                "/api/c/items",
                Some(&ben),
                Some(json!({"desk": desk})),
                &[("x-flagstone-share", link)],
            )
            .await;
        assert_eq!(r.status, 422);
    }

    // An expired grant, then a deleted parent.
    let g = grant(&h, "desks", &desk, "user:ann@example.com", "editor").await;
    assert_eq!(
        role(&h, &ann, "items", &item).await.as_deref(),
        Some("editor")
    );
    let expire = "update grants set expires_at = now() + $1::interval where id = $2::uuid";
    for (when, expected) in [("-1 second", None), ("1 hour", Some("editor"))] {
        sqlx::query(expire)
            .bind(when)
            .bind(g["id"].as_str().unwrap())
            .execute(&h.db)
            .await
            .unwrap();
        assert_eq!(role(&h, &ann, "items", &item).await.as_deref(), expected);
    }
    h.delete(&format!("/api/c/desks/{desk}"), Some(&admin))
        .await
        .ok(204);
    assert_eq!(role(&h, &ann, "items", &item).await, None);

    // Values from before the field was a parent: not ids, not in the form that's written now, or
    // a record in another collection. They give nothing, and lists still work.
    let mine = make(&h, &ann, "desks", json!({})).await;
    let ok = make(&h, &ann, "items", json!({"desk": mine})).await;
    for old in [
        json!("not an id"),
        json!(""),
        json!(7),
        json!({"a": 1}),
        json!(mine.to_uppercase()),
        json!(format!("{{{mine}}}")),
        json!(format!("{mine}\n")),
        json!(area),
    ] {
        sqlx::query(
            "update records set data = jsonb_build_object('desk', $1::jsonb) where id = $2::uuid",
        )
        .bind(&old)
        .bind(&item)
        .execute(&h.db)
        .await
        .unwrap();
        assert_eq!(role(&h, &ann, "items", &item).await, None, "{old}");
        assert_eq!(
            role(&h, &ann, "items", &ok).await.as_deref(),
            Some("owner"),
            "{old}"
        );
    }
}

#[tokio::test]
async fn naming_a_parent_needs_editor_on_it() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let desk = make(&h, &ann, "desks", json!({})).await;
    let missing = Uuid::now_v7();

    let unknown = h
        .post("/api/c/items", Some(&ben), json!({"desk": missing}))
        .await
        .ok(422);
    assert_eq!(unknown["error"]["fields"][0]["field"], "desk");
    for level in ["", "viewer"] {
        if !level.is_empty() {
            grant(&h, "desks", &desk, "user:ben@example.com", level).await;
        }
        let refused = h
            .post("/api/c/items", Some(&ben), json!({"desk": desk}))
            .await
            .ok(422);
        assert_eq!(
            refused, unknown,
            "the same answer whether or not it exists ({level:?})"
        );
    }
    // Not even an admin can name one that isn't there.
    let admin = h.sign_in(person("admin", &[])).await;
    h.post("/api/c/items", Some(&admin), json!({"desk": missing}))
        .await
        .ok(422);

    grant(&h, "desks", &desk, "user:ben@example.com", "editor").await;
    let made = h
        .post(
            "/api/c/items",
            Some(&ben),
            json!({"desk": desk.to_uppercase()}),
        )
        .await
        .ok(201);
    assert_eq!(made["data"]["desk"], desk, "ids are stored in one form");
    assert_eq!(
        (&made["role"], &made["owner_id"]),
        (&json!("editor"), &Value::Null)
    );

    // Editor through the desk's own parent is enough to add to it, but not to see what's added.
    let cat = h.sign_in(person("cat", &[])).await;
    let area = seed(&h, "areas", json!({})).await;
    let inner = seed(&h, "desks", json!({"area": area})).await;
    grant(
        &h,
        "areas",
        &area.to_string(),
        "user:cat@example.com",
        "editor",
    )
    .await;
    let before: i64 = sqlx::query_scalar("select count(*) from records")
        .fetch_one(&h.db)
        .await
        .unwrap();
    for data in [json!({"desk": inner}), json!({})] {
        let r = h.post("/api/c/items", Some(&cat), data).await;
        assert_eq!(r.status, 403, "they'd have no role on it");
    }
    let after: i64 = sqlx::query_scalar("select count(*) from records")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(before, after, "nothing is left behind");
}

#[tokio::test]
async fn an_editor_cant_take_a_record_over_by_moving_it() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let desk = make(&h, &ann, "desks", json!({})).await;
    let bens = make(&h, &ben, "desks", json!({})).await;
    grant(&h, "desks", &desk, "user:ben@example.com", "editor").await;

    let item = make(&h, &ann, "items", json!({"title": "x", "desk": desk})).await;
    let loose = seed(&h, "items", json!({"title": "x"})).await.to_string();
    grant(&h, "items", &loose, "user:ben@example.com", "editor").await;
    let (url, loose_url) = (
        format!("/api/c/items/{item}"),
        format!("/api/c/items/{loose}"),
    );
    for (what, r) in [
        (
            "changing",
            h.patch(&url, Some(&ben), json!({"desk": bens})).await,
        ),
        (
            "clearing",
            h.patch(&url, Some(&ben), json!({"desk": null})).await,
        ),
        (
            "replacing",
            h.put(&url, Some(&ben), json!({"title": "x", "desk": bens}))
                .await,
        ),
        (
            "leaving out",
            h.put(&url, Some(&ben), json!({"title": "x"})).await,
        ),
        (
            "setting",
            h.patch(&loose_url, Some(&ben), json!({"desk": bens})).await,
        ),
    ] {
        assert_eq!(r.status, 403, "{what} a parent needs owner");
    }
    let system = Principal::system();
    let items = h.fs.records("items").unwrap();
    assert_eq!(
        role(&h, &ben, "items", &item).await.as_deref(),
        Some("editor")
    );
    assert_eq!(
        role(&h, &ben, "items", &loose).await.as_deref(),
        Some("editor")
    );

    // Sending the same parent back, in any form, isn't a change.
    h.patch(
        &url,
        Some(&ben),
        json!({"title": "y", "desk": desk.to_uppercase()}),
    )
    .await
    .ok(200);

    // An owner needs editor where it's going.
    let r = h.patch(&url, Some(&ann), json!({"desk": bens})).await;
    assert_eq!(r.status, 422);
    grant(&h, "desks", &bens, "user:ann@example.com", "editor").await;
    let moved = h
        .patch(&url, Some(&ann), json!({"desk": bens}))
        .await
        .ok(200);
    assert_eq!(moved["role"], "editor", "ann's role is the one she has now");
    assert_eq!(
        role(&h, &ben, "items", &item).await.as_deref(),
        Some("owner")
    );

    // Someone whose role comes from elsewhere can edit it without a role on its desk.
    let cat = h.sign_in(person("cat", &[])).await;
    grant(&h, "items", &item, "user:cat@example.com", "editor").await;
    h.patch(&url, Some(&cat), json!({"title": "z"}))
        .await
        .ok(200);

    // Clearing it can cost the owner their role. They still see what they did.
    let cleared = h
        .patch(&url, Some(&ben), json!({"desk": null}))
        .await
        .ok(200);
    assert_eq!(cleared["role"], "viewer");
    assert_eq!(role(&h, &ben, "items", &item).await, None);
    let kept = items.get(&system, item.parse().unwrap()).await.unwrap();
    assert_eq!(kept.data(), &json!({"title": "z"}));
}

#[tokio::test]
async fn a_creators_grant_can_be_removed() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &["team"])).await;
    let made = h.post("/api/c/desks", Some(&ann), json!({})).await.ok(201);
    assert_eq!(
        (&made["role"], &made["owner_id"]),
        (&json!("owner"), &Value::Null)
    );
    let desk = made["id"].as_str().unwrap();
    let url = format!("/api/c/desks/{desk}");
    let item = make(&h, &ann, "items", json!({"desk": desk})).await;

    let grants = h.get(&format!("{url}/grants"), Some(&ann)).await.ok(200);
    assert_eq!(grants["grants"].as_array().unwrap().len(), 1);
    let first = &grants["grants"][0];
    assert_eq!(
        (&first["role"], &first["subject"]["label"]),
        (&json!("owner"), &json!("ann@example.com"))
    );
    let to = user_id(&h, &ben).await;
    let r = h
        .post(&format!("{url}/owner"), Some(&ann), json!({"user_id": to}))
        .await;
    assert_eq!(r.status, 400, "there's no personal owner to change");

    // A group can own it, and then its maker needn't.
    grant(&h, "desks", desk, "group:team", "owner").await;
    h.delete(
        &format!("{url}/grants/{}", first["id"].as_str().unwrap()),
        Some(&ben),
    )
    .await
    .ok(204);
    assert_eq!(role(&h, &ann, "desks", desk).await, None);
    assert_eq!(role(&h, &ann, "items", &item).await, None);
    assert_eq!(
        role(&h, &ben, "items", &item).await.as_deref(),
        Some("owner")
    );
}

#[tokio::test]
async fn an_edit_that_waited_uses_the_role_its_author_has_by_then() {
    let h = start().await;
    let system = Principal::system();
    let items = h.fs.records("items").unwrap();
    let ben = h.sign_in(person("ben", &[])).await;
    let from = seed(&h, "desks", json!({})).await;
    let to = seed(&h, "desks", json!({})).await;
    grant(
        &h,
        "desks",
        &from.to_string(),
        "user:ben@example.com",
        "owner",
    )
    .await;

    for (method, body) in [
        (Method::PATCH, Some(json!({"title": "ben's"}))),
        (Method::DELETE, None),
    ] {
        let id = seed(&h, "items", json!({"title": "first", "desk": from})).await;
        let mut tx = h.fs.begin().await.unwrap();
        items
            .lock_in(&mut tx, &system, id, Role::Owner)
            .await
            .unwrap();

        let req = h
            .http
            .request(method.clone(), format!("{}/api/c/items/{id}", h.url))
            .bearer_auth(&ben);
        let req = match &body {
            Some(b) => req.json(b),
            None => req,
        };
        let waiting = tokio::spawn(async move { req.send().await.unwrap().status().as_u16() });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!waiting.is_finished(), "{method} waits for the record");

        items
            .edit_in(&mut tx, &system, id, None, |d| {
                let mut d = d.clone();
                d["desk"] = json!(to);
                d
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(waiting.await.unwrap(), 404, "{method}");
        let now = items.get(&system, id).await.unwrap();
        assert_eq!((now.revision(), &now.data()["title"]), (2, &json!("first")));
    }
}

#[test]
fn parents_are_checked_in_the_config() {
    let parse = |field: &str, rule: &str| {
        Config::parse(&format!(
            "[server]\npublic_url = \"http://127.0.0.1:8090\"\n\
             [collections.desks]\n\
             [collections.items.fields]\ndesk = {{ type = \"{field}\" }}\n\
             [collections.items.access.parents]\n{rule}\n"
        ))
        .map_err(|e| format!("{e:#}"))
    };
    let rule = "desk = { collection = \"desks\", max_role = \"editor\" }";
    let ok = parse("uuid", rule).unwrap();
    let parent = &ok.collections["items"].access.parents["desk"];
    assert_eq!(parent.max_role, Role::Editor);
    for (field, rule, says) in [
        ("string", rule, "uuid field"),
        ("uuid", &*rule.replace("desk =", "other ="), "uuid field"),
        ("uuid", &*rule.replace("desks", "shelves"), "shelves"),
        ("uuid", "desk = { collection = \"desks\" }", "max_role"),
    ] {
        let e = parse(field, rule).unwrap_err();
        assert!(e.contains(says), "{e}");
    }
}
