//! Keeping a permanent owner, sharing from code, permissions on grants, and teams.

mod support;

use std::collections::BTreeSet;

use flagstone::config::Config;
use flagstone::{ApiError, NewGrant, NewLink, Principal, Role};
use reqwest::Method;
use serde_json::{Value, json};
use support::{Harness, person, start_custom, start_with};
use uuid::Uuid;

const COLLECTIONS: &str = r#"
[collections.desks.fields]
name = { type = "string" }
[collections.desks.access]
create = ["authenticated"]
creator = "grant"
permissions = ["release", "present"]

[collections.items.fields]
desk = { type = "uuid" }
[collections.items.access]
create = ["authenticated"]
creator = "none"
permissions = ["release", "present"]
[collections.items.access.parents]
desk = { collection = "desks", max_role = "editor", permissions = ["release"] }
"#;

async fn start() -> Harness {
    start_with(COLLECTIONS, "[teams]\ncreate = [\"group:staff\"]").await
}

async fn user_id(h: &Harness, token: &str) -> Uuid {
    let me = h.get("/auth/me", Some(token)).await.ok(200);
    me["user"]["id"].as_str().unwrap().parse().unwrap()
}

async fn make(h: &Harness, token: &str, collection: &str, data: Value) -> String {
    let url = format!("/api/c/{collection}");
    let rec = h.post(&url, Some(token), data).await.ok(201);
    rec["id"].as_str().unwrap().to_string()
}

/// Someone signed in, as a principal, the way a host with its own cookie would get it.
async fn principal(h: &Harness, token: &str) -> Principal {
    h.fs.authenticate(Some(token), None, None).await.unwrap()
}

async fn permissions(h: &Harness, token: &str, collection: &str, id: &str) -> Value {
    let url = format!("/api/c/{collection}/{id}/permissions");
    h.get(&url, Some(token)).await.ok(200)["permissions"].clone()
}

#[tokio::test]
async fn a_record_keeps_a_permanent_owner() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let admin = h.sign_in(person("admin", &[])).await;
    let desk = make(&h, &ann, "desks", json!({})).await;
    let grants = format!("/api/c/desks/{desk}/grants");
    let list = h.get(&grants, Some(&ann)).await.ok(200);
    let first = format!("{grants}/{}", list["grants"][0]["id"].as_str().unwrap());
    let give =
        |who: &str, role: &str| json!({"subject": format!("user:{who}@example.com"), "role": role});
    let mut brief = give("ann", "owner");
    brief["expires_in"] = json!("7d");

    // An owner that expires isn't enough.
    let mut later = give("ben", "owner");
    later["expires_in"] = json!("7d");
    h.post(&grants, Some(&ann), later).await.ok(201);
    for by in [&ann, &admin] {
        assert_eq!(h.delete(&first, Some(by)).await.status, 409);
        for body in [give("ann", "editor"), brief.clone()] {
            assert_eq!(h.post(&grants, Some(by), body).await.status, 409);
        }
    }
    let ann_id = user_id(&h, &ann).await;
    let ben_id = user_id(&h, &ben).await;
    let delete_ann = format!("/admin/users/{ann_id}");
    assert_eq!(h.delete(&delete_ann, Some(&admin)).await.status, 409);
    assert_eq!(
        h.get(&format!("/api/c/desks/{desk}"), Some(&ann))
            .await
            .ok(200)["role"],
        "owner",
        "nothing that was refused took effect"
    );

    // Nor is one who's disabled.
    h.post(&grants, Some(&ann), give("ben", "owner"))
        .await
        .ok(201);
    let ben_url = format!("/admin/users/{ben_id}");
    for (disabled, status) in [(true, 409), (false, 204)] {
        h.patch(&ben_url, Some(&admin), json!({"disabled": disabled}))
            .await
            .ok(200);
        assert_eq!(h.delete(&first, Some(&ann)).await.status, status);
    }

    // A group counts, and can't then be deleted.
    let ben = h.sign_in(person("ben", &[])).await;
    let group = h
        .post("/admin/groups", Some(&admin), json!({"name": "crew"}))
        .await
        .ok(201);
    h.post(
        &grants,
        Some(&ben),
        json!({"subject": "group:crew", "role": "owner"}),
    )
    .await
    .ok(201);
    h.delete(&ben_url, Some(&admin)).await.ok(204);
    let group = format!("/admin/groups/{}", group["id"].as_str().unwrap());
    assert_eq!(h.delete(&group, Some(&admin)).await.status, 409);
    h.delete(&format!("/api/c/desks/{desk}"), Some(&admin))
        .await
        .ok(204);
    h.delete(&group, Some(&admin)).await.ok(204);

    // Where owners come from a parent, the last grant can go.
    let desk = make(&h, &ann, "desks", json!({})).await;
    let item = make(&h, &ann, "items", json!({"desk": desk})).await;
    let grants = format!("/api/c/items/{item}/grants");
    let g = h
        .post(&grants, Some(&admin), give("ann", "owner"))
        .await
        .ok(201);
    h.delete(
        &format!("{grants}/{}", g["id"].as_str().unwrap()),
        Some(&ann),
    )
    .await
    .ok(204);
}

#[tokio::test]
async fn two_owners_removing_each_other_leave_one() {
    let h = start().await;
    for round in 0..10 {
        let (a, b) = (format!("a{round}"), format!("b{round}"));
        let (ann, ben) = (
            h.sign_in(person(&a, &[])).await,
            h.sign_in(person(&b, &[])).await,
        );
        let desk: Uuid = make(&h, &ann, "desks", json!({})).await.parse().unwrap();
        let (pa, pb) = (principal(&h, &ann).await, principal(&h, &ben).await);
        let sharing = || h.fs.records("desks").unwrap().sharing(desk);
        let new = NewGrant::new(format!("user:{b}@example.com"), Role::Owner);
        let bens = sharing().grant(&pa, &new).await.unwrap().id;
        let all = sharing().grants(&pa).await.unwrap();
        let anns = all.iter().find(|g| g.id != bens).unwrap().id;
        let (sa, sb) = (sharing(), sharing());
        let (x, y) = tokio::join!(sa.remove_grant(&pa, bens), sb.remove_grant(&pb, anns));
        assert_eq!(
            x.is_ok() as u8 + y.is_ok() as u8,
            1,
            "round {round}: {x:?} {y:?}"
        );
    }
}

#[tokio::test]
async fn sharing_works_from_code_and_in_a_transaction() {
    let h = start().await;
    let ann_token = h.sign_in(person("ann", &[])).await;
    let ann = principal(&h, &ann_token).await;
    let ben = principal(&h, &h.sign_in(person("ben", &[])).await).await;
    let desks = || h.fs.records("desks").unwrap();

    let new = NewGrant::new("user:ben@example.com", Role::Viewer).permissions(["present"]);
    let mut kept = None;
    for commit in [false, true] {
        let mut tx = h.fs.begin().await.unwrap();
        let desk = desks().create_in(&mut tx, &ann, json!({})).await.unwrap();
        let sharing = desks().sharing(desk.id());
        sharing.grant_in(&mut tx, &ann, &new).await.unwrap();
        let link = sharing
            .add_link_in(&mut tx, &ann, &NewLink::new(Role::Viewer).label("x"))
            .await
            .unwrap();
        let all = sharing.grants_in(&mut tx, &ann).await.unwrap();
        assert_eq!(all.len(), 2);
        if commit {
            tx.commit().await.unwrap();
            kept = Some((desk.id(), link));
        } else {
            tx.rollback().await.unwrap();
            assert!(matches!(
                sharing.grants(&ann).await,
                Err(ApiError::NotFound)
            ));
            let gone = h.fs.authenticate(None, Some(&link.token), None).await;
            assert!(matches!(gone, Err(ApiError::Unauthorized(_))));
        }
    }
    let (id, link) = kept.unwrap();
    let sharing = desks().sharing(id);
    assert_eq!(desks().get(&ben, id).await.unwrap().role, Role::Viewer);
    assert!(matches!(
        sharing.grants(&ben).await,
        Err(ApiError::Forbidden(_))
    ));
    assert!(matches!(
        sharing.grant(&ben, &new).await,
        Err(ApiError::Forbidden(_))
    ));

    // A link's token makes a principal that can read the record, until it's revoked.
    let guest =
        h.fs.authenticate(None, Some(&link.token), None)
            .await
            .unwrap();
    assert_eq!(desks().get(&guest, id).await.unwrap().role, Role::Viewer);
    assert!(desks().permissions(&guest, id).await.unwrap().is_empty());
    let listed = sharing.links(&ann).await.unwrap();
    assert_eq!((listed.len(), listed[0].active), (1, true));
    assert_eq!(listed[0].label.as_deref(), Some("x"));
    sharing.revoke_link(&ann, link.link.id).await.unwrap();
    assert!(!sharing.links(&ann).await.unwrap()[0].active);
    for (token, share) in [
        (None, Some(link.token.as_str())),
        (Some("fss_no"), None),
        (Some("no"), None),
    ] {
        let r = h.fs.authenticate(token, share, None).await;
        assert!(matches!(r, Err(ApiError::Unauthorized(_))), "{token:?}");
    }

    // A refused change spends the transaction.
    let mine = sharing.grants(&ann).await.unwrap();
    let owner = mine
        .iter()
        .find(|g| g.role == Some(Role::Owner))
        .unwrap()
        .id;
    let mut tx = h.fs.begin().await.unwrap();
    let r = sharing.remove_grant_in(&mut tx, &ann, owner).await;
    assert!(matches!(r, Err(ApiError::Conflict(_))));
    assert!(tx.commit().await.is_err());
    assert_eq!(sharing.grants(&ann).await.unwrap().len(), 2);
}

#[tokio::test]
async fn permissions_come_from_grants_and_the_parents_that_pass_them_on() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &["approvers"])).await;
    let admin = h.sign_in(person("admin", &[])).await;
    let desk = make(&h, &ann, "desks", json!({})).await;
    let item = make(&h, &ann, "items", json!({"desk": desk})).await;
    let on_desk = format!("/api/c/desks/{desk}/grants");
    let on_item = format!("/api/c/items/{item}/grants");
    let none = json!([]);

    // An owner has them all. Through a parent, an owner has the ones it passes on.
    assert_eq!(
        permissions(&h, &ann, "desks", &desk).await,
        json!(["present", "release"])
    );
    assert_eq!(
        permissions(&h, &ann, "items", &item).await,
        json!(["release"])
    );
    let r = h
        .get(&format!("/api/c/items/{item}/permissions"), Some(&ben))
        .await;
    assert_eq!(r.status, 404, "they can't read it");

    let give = |names: Value| json!({"subject": "group:approvers", "role": "viewer", "permissions": names});
    let g = h
        .post(&on_desk, Some(&ann), give(json!(["release", "present"])))
        .await
        .ok(201);
    assert_eq!(g["permissions"], json!(["present", "release"]));
    assert_eq!(
        permissions(&h, &ben, "desks", &desk).await,
        json!(["present", "release"])
    );
    assert_eq!(
        permissions(&h, &ben, "items", &item).await,
        json!(["release"])
    );

    // Host code checks them, and they don't change the role.
    let p = principal(&h, &ben).await;
    let items = h.fs.records("items").unwrap();
    let id: Uuid = item.parse().unwrap();
    let found = items.require_permission(&p, id, "release").await.unwrap();
    assert_eq!(found.role, Role::Viewer);
    let mut tx = h.fs.begin().await.unwrap();
    items
        .lock_permitted_in(&mut tx, &p, id, "release")
        .await
        .unwrap();
    let r = items.lock_permitted_in(&mut tx, &p, id, "present").await;
    assert!(matches!(r, Err(ApiError::Forbidden(_))));
    tx.commit().await.unwrap();
    let r = items.require_permission(&p, id, "typo").await;
    assert!(matches!(r, Err(ApiError::Internal(_))));

    // One on the item, or on every item, adds to it. An expired one doesn't count.
    h.post(&on_item, Some(&admin), give(json!(["present"])))
        .await
        .ok(201);
    let both = json!(["present", "release"]);
    assert_eq!(permissions(&h, &ben, "items", &item).await, both);
    h.post(&on_item, Some(&admin), give(none.clone()))
        .await
        .ok(201);
    assert_eq!(
        permissions(&h, &ben, "items", &item).await,
        json!(["release"])
    );
    let all = h
        .post(
            "/api/c/items/grants",
            Some(&admin),
            give(json!(["present"])),
        )
        .await
        .ok(201);
    assert_eq!(permissions(&h, &ben, "items", &item).await, both);
    sqlx::query("update grants set expires_at = now() - interval '1 second' where id = $1::uuid")
        .bind(all["id"].as_str().unwrap())
        .execute(&h.db)
        .await
        .unwrap();
    assert_eq!(
        permissions(&h, &ben, "items", &item).await,
        json!(["release"])
    );

    // Granting again without any takes them away, and unknown ones are refused.
    let r = h.post(&on_desk, Some(&ann), give(json!(["typo"]))).await;
    assert_eq!(r.status, 400);
    h.post(
        &on_desk,
        Some(&ann),
        json!({"subject": "group:approvers", "role": "viewer"}),
    )
    .await
    .ok(201);
    assert_eq!(permissions(&h, &ben, "items", &item).await, none);

    // A deleted parent passes nothing on.
    h.post(&on_desk, Some(&ann), give(json!(["release"])))
        .await
        .ok(201);
    h.delete(&format!("/api/c/desks/{desk}"), Some(&admin))
        .await
        .ok(204);
    assert_eq!(permissions(&h, &ben, "items", &item).await, none);
    let system = items.permissions(&Principal::system(), id).await.unwrap();
    assert_eq!(
        system,
        BTreeSet::from(["present".to_string(), "release".into()])
    );
}

#[tokio::test]
async fn a_teams_managers_run_it() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &["staff"])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let cat = h.sign_in(person("cat", &[])).await;
    let admin = h.sign_in(person("admin", &[])).await;
    let make_team = |name: &str| json!({ "name": name });

    assert_eq!(h.post("/api/teams", None, make_team("x")).await.status, 401);
    assert_eq!(
        h.post("/api/teams", Some(&ben), make_team("x"))
            .await
            .status,
        403
    );
    for bad in ["", "Design", "a b", "team:x", "é", &"x".repeat(61)] {
        let r = h.post("/api/teams", Some(&ann), make_team(bad)).await;
        assert_eq!(r.status, 400, "{bad:?}");
    }
    let team = h
        .post("/api/teams", Some(&ann), make_team("design"))
        .await
        .ok(201);
    assert_eq!(
        (&team["name"], &team["manager"]),
        (&json!("team:design"), &json!(true))
    );
    let r = h.post("/api/teams", Some(&ann), make_team("design")).await;
    assert_eq!(r.status, 409);
    let url = format!("/api/teams/{}", team["id"].as_str().unwrap());
    let members = format!("{url}/members");
    let (ann_id, ben_id) = (user_id(&h, &ann).await, user_id(&h, &ben).await);
    let set = |who: &str, manager: bool| json!({"user": format!("user:{who}@example.com"), "manager": manager});

    // Outsiders can't see it. Members can, but only managers change it.
    assert_eq!(h.get(&url, Some(&ben)).await.status, 404);
    for who in ["cat", "nobody"] {
        let r = h.put(&members, Some(&ben), set(who, false)).await;
        assert_eq!(r.status, 404);
    }
    h.put(&members, Some(&ann), set("ben", false)).await.ok(204);
    let seen = h.get(&url, Some(&ben)).await.ok(200);
    assert_eq!(
        (
            &seen["team"]["manager"],
            seen["members"].as_array().unwrap().len()
        ),
        (&json!(false), 2)
    );
    for who in ["ben", "cat", "nobody"] {
        let r = h.put(&members, Some(&ben), set(who, true)).await;
        assert_eq!(
            r.status, 403,
            "the same whether or not {who} has an account"
        );
    }
    let remove_ann = format!("{members}/{ann_id}");
    assert_eq!(h.delete(&remove_ann, Some(&ben)).await.status, 403);
    assert_eq!(h.delete(&url, Some(&ben)).await.status, 403);

    // It gives access like any group, which goes when someone leaves.
    let desk = make(&h, &cat, "desks", json!({})).await;
    let desk_url = format!("/api/c/desks/{desk}");
    h.post(
        &format!("{desk_url}/grants"),
        Some(&cat),
        json!({"subject": "group:team:design", "role": "editor"}),
    )
    .await
    .ok(201);
    assert_eq!(h.get(&desk_url, Some(&ben)).await.ok(200)["role"], "editor");
    let remove_ben = format!("{members}/{ben_id}");
    h.delete(&remove_ben, Some(&ben)).await.ok(204);
    assert_eq!(h.get(&desk_url, Some(&ben)).await.status, 404);

    // It always has a manager who can sign in, whoever asks.
    h.put(&members, Some(&ann), set("ben", true)).await.ok(204);
    let ben_url = format!("/admin/users/{ben_id}");
    h.patch(&ben_url, Some(&admin), json!({"disabled": true}))
        .await
        .ok(200);
    let group = url.replace("/api/teams", "/admin/groups");
    for by in [&ann, &admin] {
        assert_eq!(h.delete(&remove_ann, Some(by)).await.status, 409);
        let r = h.put(&members, Some(by), set("ann", false)).await;
        assert_eq!(r.status, 409);
    }
    for path in [
        format!("{group}/members/{ann_id}"),
        format!("/admin/users/{ann_id}"),
    ] {
        assert_eq!(h.delete(&path, Some(&admin)).await.status, 409, "{path}");
    }
    h.patch(&ben_url, Some(&admin), json!({"disabled": false}))
        .await
        .ok(200);
    h.delete(&remove_ann, Some(&ann)).await.ok(204);
    assert_eq!(h.get(&url, Some(&ann)).await.status, 404);

    // Signing in again leaves the team alone. Deleting it takes its access away.
    let ben = h.sign_in(person("ben", &[])).await;
    assert_eq!(
        h.get("/api/teams", Some(&ben)).await.ok(200)["teams"][0]["manager"],
        true
    );
    h.delete(&url, Some(&ben)).await.ok(204);
    assert_eq!(h.get(&desk_url, Some(&ben)).await.status, 404);
    let again = h
        .post("/api/teams", Some(&ann), make_team("design"))
        .await
        .ok(201);
    assert_ne!(again["id"], team["id"]);
    assert_eq!(h.get(&desk_url, Some(&ann)).await.status, 404);

    // Ordinary groups aren't teams.
    let plain = h
        .post("/admin/groups", Some(&admin), json!({"name": "plain"}))
        .await
        .ok(201);
    let plain = format!("/api/teams/{}", plain["id"].as_str().unwrap());
    assert_eq!(h.get(&plain, Some(&admin)).await.status, 404);
    assert_eq!(h.delete(&plain, Some(&admin)).await.status, 404);
}

#[tokio::test]
async fn nothing_else_can_have_a_teams_name() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &["staff"])).await;
    let admin = h.sign_in(person("admin", &[])).await;
    h.post("/api/teams", Some(&ann), json!({"name": "design"}))
        .await
        .ok(201);

    // A provider can't put people in one, or take its name first.
    let eve = h
        .sign_in(person("eve", &["team:design", "team:next", "other"]))
        .await;
    let me = h.get("/auth/me", Some(&eve)).await.ok(200);
    let names: Vec<_> = me["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["other"]);
    h.post("/api/teams", Some(&ann), json!({"name": "next"}))
        .await
        .ok(201);
    for name in ["team:x", " team:x"] {
        let r = h
            .call(
                Method::POST,
                "/admin/groups",
                Some(&admin),
                Some(json!({ "name": name })),
                &[],
            )
            .await;
        assert_eq!(r.status, 400);
    }
}

#[test]
fn group_settings_are_checked_in_the_config() {
    let parse = |text: &str| {
        let server = "[server]\npublic_url = \"http://127.0.0.1:8090\"\n";
        Config::parse(&format!("{server}{text}")).map_err(|e| format!("{e:#}"))
    };
    parse("[teams]\ncreate = [\"authenticated\"]").unwrap();
    parse(COLLECTIONS).unwrap();
    for bad in [
        "[auth]\nadmin_groups = [\"team:x\"]".to_string(),
        "[teams]\ncreate = [\"group:team:x\"]".into(),
        "[collections.a.access]\nread = [\"group:team:x\"]".into(),
        "[collections.a.access]\nadmin = [\"group:team:x\"]".into(),
        "[[oidc]]\nid = \"a\"\nissuer = \"https://id.example.com\"\nclient_id = \"a\"\ngroup_prefix = \"team:\"".into(),
    ] {
        let e = parse(&bad).unwrap_err();
        assert!(e.contains("team"), "{bad}: {e}");
    }
    let e = parse(&COLLECTIONS.replacen("\"release\", \"present\"", "\"present\"", 1));
    assert!(e.unwrap_err().contains("need the permission \"release\""));
    let e = parse("[collections.a.access]\npermissions = [\"Not OK\"]");
    assert!(e.unwrap_err().contains("permissions"));
}

#[tokio::test]
async fn roles_for_this_app_become_groups_that_groups_cannot_pose_as() {
    let h = start().await;
    let mut ann = person("ann", &["staff", "role:admin"]);
    ann.roles = vec!["admin".into(), "editor".into()];
    let token = h.sign_in(ann).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    let names = |me: &serde_json::Value| {
        let mut names: Vec<String> = me["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&me), ["role:admin", "role:editor", "staff"], "{me}");

    // Without the role, a group of that name doesn't give it.
    let token = h.sign_in(person("ben", &["staff", "role:admin"])).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    assert_eq!(names(&me), ["staff"], "{me}");
}

#[tokio::test]
async fn userinfo_groups_cannot_pose_as_application_roles() {
    let h = start_with(
        r#"[collections.guarded.access]
create = ["group:role:admin"]
"#,
        "groups_from_userinfo = true",
    )
    .await;
    let token = h.sign_in(person("ben", &["staff", "role:admin"])).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    let groups = me["groups"].as_array().unwrap();
    assert!(groups.iter().any(|g| g["name"] == "staff"));
    assert!(groups.iter().all(|g| g["name"] != "role:admin"), "{me}");
    assert_eq!(
        h.post("/api/c/guarded", Some(&token), json!({}))
            .await
            .status,
        // With no part in it, it isn't there for them.
        404
    );

    let mut ann = person("ann", &["staff"]);
    ann.roles = vec!["admin".into()];
    let token = h.sign_in(ann).await;
    h.post("/api/c/guarded", Some(&token), json!({}))
        .await
        .ok(201);
}

const GUARDED: &str = r#"[collections.guarded.access]
create = ["group:role:admin"]
"#;

/// The names of someone's groups, sorted.
async fn group_names(h: &Harness, token: &str) -> Vec<String> {
    let me = h.get("/auth/me", Some(token)).await.ok(200);
    let mut names: Vec<String> = me["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn role_names_are_kept_for_roles_even_where_a_provider_gives_none() {
    let h = start_custom(GUARDED, "", Some("[[oidc]]\n{test_provider}\n")).await;
    let token = h.sign_in(person("ben", &["staff", "role:admin"])).await;
    assert_eq!(group_names(&h, &token).await, ["staff"]);
    assert_eq!(
        h.post("/api/c/guarded", Some(&token), json!({}))
            .await
            .status,
        // With no part in it, it isn't there for them.
        404
    );
}

/// The issuer Flagstone recorded for someone.
async fn issuer_of(h: &Harness, token: &str) -> String {
    let id = user_id(h, token).await;
    sqlx::query_scalar("select issuer from users where id = $1")
        .bind(id)
        .fetch_one(&h.db)
        .await
        .unwrap()
}

async fn put_group(h: &Harness, name: &str, issuer: &str, kind: &str) -> Uuid {
    sqlx::query_scalar(
        "insert into groups (id, name, source, issuer, kind) values ($1, $2, 'oidc', $3, $4) returning id",
    )
    .bind(Uuid::now_v7())
    .bind(name)
    .bind(issuer)
    .bind(kind)
    .fetch_one(&h.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn sign_in_joins_only_groups_from_the_same_provider_and_kind() {
    let h = start_with(GUARDED, "").await;
    let first = h.sign_in(person("cy", &[])).await;
    let issuer = issuer_of(&h, &first).await;
    let admin = h.sign_in(person("admin", &[])).await;
    // Another provider's role and group, a role of this provider's with an ordinary group's
    // name, and a group made here.
    put_group(&h, "role:admin", "https://other.example", "role").await;
    put_group(&h, "staff", "https://other.example", "group").await;
    put_group(&h, "ops", &issuer, "role").await;
    h.post("/admin/groups", Some(&admin), json!({"name": "crew"}))
        .await
        .ok(201);

    let mut ann = person("ann", &["staff", "ops", "crew", "design"]);
    ann.roles = vec!["admin".into()];
    let token = h.sign_in(ann).await;
    assert_eq!(group_names(&h, &token).await, ["design"]);
    assert_eq!(
        h.post("/api/c/guarded", Some(&token), json!({}))
            .await
            .status,
        // With no part in it, it isn't there for them.
        404
    );
    let refused: serde_json::Value = sqlx::query_scalar(
        "select detail->'refused' from audit where action = 'auth.sign_in' order by id desc limit 1",
    )
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(refused, json!(["crew", "ops", "staff", "role:admin"]));

    // Names in a provider's range aren't for groups made here.
    let r = h
        .post(
            "/admin/groups",
            Some(&admin),
            json!({"name": "role:auditor"}),
        )
        .await;
    assert_eq!(r.status, 400, "{}", r.body);
}

#[tokio::test]
async fn group_origins_are_required_only_for_provider_groups() {
    let h = start_with(GUARDED, "").await;
    let invalid = [
        ("oidc", None, None),
        ("oidc", Some("https://id.example"), None),
        ("oidc", None, Some("group")),
        ("oidc", Some(""), Some("group")),
        ("local", Some("https://id.example"), Some("group")),
        ("team", Some("https://id.example"), Some("role")),
    ];
    for (i, (source, issuer, kind)) in invalid.into_iter().enumerate() {
        let error = sqlx::query(
            "insert into groups (id, name, source, issuer, kind) values ($1, $2, $3, $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(format!("invalid-origin-{i}"))
        .bind(source)
        .bind(issuer)
        .bind(kind)
        .execute(&h.db)
        .await
        .expect_err("a group with missing or inappropriate origin must be rejected");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("23514")
        );
    }
}

#[tokio::test]
async fn userinfo_groups_must_match_the_id_token_subject() {
    let h = start_with("", "groups_from_userinfo = true").await;
    for (i, subject) in [
        None,
        Some(json!(null)),
        Some(json!(42)),
        Some(json!("another-user")),
        Some(json!("SUB-BEN")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut ben = person("ben", &[]);
        ben.userinfo = Some(json!({"groups": ["fs-admins"]}));
        if let Some(sub) = subject {
            ben.userinfo.as_mut().unwrap()["sub"] = sub;
        }
        let (back, _) = h.browser_sign_in(Some(ben)).await;
        assert_eq!(
            support::query_param(&back, "fs_error").as_deref(),
            Some("sign_in_failed"),
            "case {i}: {back}"
        );
        assert!(support::query_param(&back, "fs_code").is_none());
    }
    let mut ann = person("ann", &[]);
    ann.userinfo = Some(json!({"sub": ann.sub, "groups": ["fs-admins"]}));
    let token = h.sign_in(ann).await;
    h.get("/admin/users", Some(&token)).await.ok(200);
}

#[tokio::test]
async fn owning_a_record_through_a_parent_gives_only_the_permissions_it_passes_on() {
    let h = start_with(
        r#"
[collections.shelves.access]
create = ["authenticated"]
creator = "grant"
permissions = ["release", "present"]

[collections.boxes.fields]
shelf = { type = "uuid" }
cupboard = { type = "uuid" }
[collections.boxes.access]
create = ["authenticated"]
creator = "none"
permissions = ["release", "present"]
[collections.boxes.access.parents]
shelf = { collection = "shelves", max_role = "owner" }
cupboard = { collection = "cupboards", max_role = "owner", permissions = ["release"] }

[collections.cupboards.access]
create = ["authenticated"]
creator = "grant"
permissions = ["release", "present"]
"#,
        "",
    )
    .await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    let shelf = make(&h, &ann, "shelves", json!({})).await;
    let cupboard = make(&h, &ann, "cupboards", json!({})).await;
    let on_shelf = make(&h, &ann, "boxes", json!({"shelf": shelf})).await;
    let in_cupboard = make(&h, &ann, "boxes", json!({"cupboard": cupboard})).await;
    let role = async |id: &str| {
        let r = h.get(&format!("/api/c/boxes/{id}"), Some(&ann)).await;
        r.ok(200)["role"].clone()
    };

    // Owner of both boxes through their parents, with only what each parent passes on.
    assert_eq!(role(&on_shelf).await, "owner");
    assert_eq!(permissions(&h, &ann, "boxes", &on_shelf).await, json!([]));
    assert_eq!(role(&in_cupboard).await, "owner");
    assert_eq!(
        permissions(&h, &ann, "boxes", &in_cupboard).await,
        json!(["release"])
    );

    // An owner grant on the box itself gives them all.
    h.post(
        &format!("/api/c/boxes/{on_shelf}/grants"),
        Some(&ann),
        json!({"subject": "user:ben@example.com", "role": "owner"}),
    )
    .await
    .ok(201);
    assert_eq!(
        permissions(&h, &ben, "boxes", &on_shelf).await,
        json!(["present", "release"])
    );
    // And so does being a Flagstone admin.
    let admin = h.sign_in(person("admin", &[])).await;
    assert_eq!(
        permissions(&h, &admin, "boxes", &in_cupboard).await,
        json!(["present", "release"])
    );
}
