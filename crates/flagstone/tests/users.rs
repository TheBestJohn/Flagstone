//! Managing people from the host: disabling, groups, and a provider's address changing.

mod support;

use flagstone::api::admin;
use flagstone::audit::AuditQuery;
use flagstone::users::UserQuery;
use flagstone::{ApiError, Principal, UserChange, users};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

async fn id_of(h: &Harness, token: &str) -> Uuid {
    let me = h.get("/auth/me", Some(token)).await.ok(200);
    me["user"]["id"].as_str().unwrap().parse().unwrap()
}

fn disabled(yes: bool) -> UserChange {
    UserChange {
        disabled: Some(yes),
        ..UserChange::default()
    }
}

async fn audited(h: &Harness, action: &str) -> i64 {
    sqlx::query_scalar("select count(*) from audit where action = $1 and actor = 'system'")
        .bind(action)
        .fetch_one(&h.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn disabling_ends_sessions_and_sign_ins_under_way_for_good() {
    let h = start().await;
    let system = Principal::system();
    let token = h.sign_in(person("ann", &[])).await;
    let ann = id_of(&h, &token).await;
    // Signed in, but the app hasn't swapped the code yet.
    let (url, verifier) = h.browser_sign_in(Some(person("ann", &[]))).await;
    let code = query_param(&url, "fs_code").unwrap();

    let users = h.fs.users();
    let user = users.update(&system, ann, disabled(true)).await.unwrap();
    assert!(user.disabled);
    h.get("/auth/me", Some(&token)).await.ok(401);
    let swap = json!({"code": code, "code_verifier": verifier});
    users.update(&system, ann, disabled(false)).await.unwrap();
    h.post("/auth/exchange", None, swap).await.ok(400);
    h.get("/auth/me", Some(&token)).await.ok(401);
    assert_eq!(audited(&h, "user.update").await, 2);

    // A code that's left over doesn't work for someone who's disabled either.
    let (url, verifier) = h.browser_sign_in(Some(person("ann", &[]))).await;
    let code = query_param(&url, "fs_code").unwrap();
    sqlx::query("update users set disabled = true where id = $1")
        .bind(ann)
        .execute(&h.db)
        .await
        .unwrap();
    let swap = json!({"code": code, "code_verifier": verifier});
    h.post("/auth/exchange", None, swap).await.ok(401);
}

#[tokio::test]
async fn swapping_a_code_waits_for_someone_being_disabled() {
    let h = start().await;
    let token = h.sign_in(person("ann", &[])).await;
    let ann = id_of(&h, &token).await;
    let (url, verifier) = h.browser_sign_in(Some(person("ann", &[]))).await;
    let code = query_param(&url, "fs_code").unwrap();
    let mut tx = h.db.begin().await.unwrap();
    sqlx::query("update users set disabled = true where id = $1")
        .bind(ann)
        .execute(&mut *tx)
        .await
        .unwrap();
    let swap = json!({"code": code, "code_verifier": verifier});
    let wait = std::time::Duration::from_millis(400);
    let (swapped, ()) = tokio::join!(h.post("/auth/exchange", None, swap), async {
        tokio::time::sleep(wait).await;
        tx.commit().await.unwrap();
    });
    swapped.ok(401);
}

#[tokio::test]
async fn groups_can_change_between_sign_ins() {
    let h = start().await;
    let system = Principal::system();
    let token = h.sign_in(person("ann", &["staff", "old"])).await;
    let ann = id_of(&h, &token).await;
    let admin = h.sign_in(person("admin", &[])).await;
    let local = json!({"name": "local"});
    let local = h.post("/admin/groups", Some(&admin), local).await.ok(201);
    let path = format!(
        "/admin/groups/{}/members/{ann}",
        local["id"].as_str().unwrap()
    );
    h.put(&path, Some(&admin), Value::Null).await.ok(204);

    let users = h.fs.users();
    let new = ["staff".to_string(), "new".into(), "new".into()];
    users.set_groups(&system, ann, &new).await.unwrap();
    users.set_groups(&system, ann, &new).await.unwrap();
    assert_eq!(audited(&h, "user.groups").await, 1, "only when it changes");
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    let names: Vec<_> = me["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| &g["name"])
        .collect();
    assert_eq!(names, ["local", "new", "staff"]);

    for bad in ["team:x", " ", " team:x"] {
        let refused = users.set_groups(&system, ann, &[bad.to_string()]).await;
        assert!(matches!(refused, Err(ApiError::BadRequest(_))), "{bad}");
    }
    // A group made here isn't the provider's to fill.
    let taken = users.set_groups(&system, ann, &["local".to_string()]).await;
    assert!(matches!(taken, Err(ApiError::Conflict(_))), "{taken:?}");
    let nobody = users.set_groups(&system, Uuid::now_v7(), &[]).await;
    assert!(matches!(nobody, Err(ApiError::NotFound)));
}

#[tokio::test]
async fn active_lists_those_who_could_still_get_in() {
    let h = start().await;
    let system = Principal::system();
    let mut ids = vec![];
    for name in ["ann", "ben", "cat", "dan"] {
        let token = h.sign_in(person(name, &[])).await;
        ids.push(id_of(&h, &token).await);
        if name == "ben" || name == "cat" {
            h.post("/auth/logout", Some(&token), Value::Null)
                .await
                .ok(204);
        }
    }
    // cat has no session, but has a key. dan is disabled.
    flagstone::api::admin::issue_api_key(&h.db, ids[2], "k", None, None)
        .await
        .unwrap();
    let users = h.fs.users();
    users.update(&system, ids[3], disabled(true)).await.unwrap();
    let first = users.active(&system, None, 1).await.unwrap();
    assert_eq!(first[0].id, ids[0]);
    let rest = users.active(&system, Some(first[0].id), 10).await.unwrap();
    assert_eq!(rest.iter().map(|u| u.id).collect::<Vec<_>>(), [ids[2]]);
}

#[tokio::test]
async fn a_provider_can_move_without_anyone_losing_their_account() {
    let h = start().await;
    let system = Principal::system();
    let ann = id_of(&h, &h.sign_in(person("ann", &[])).await).await;
    flagstone::api::admin::create_service_account(&h.db, "bot", false)
        .await
        .unwrap();
    let users = h.fs.users();
    let (old, new) = ("https://old.test", h.issuer.url.as_str());
    users.change_issuer(&system, new, old).await.unwrap();
    assert_eq!(users.find(&system, old, "sub-ann").await.unwrap().id, ann);
    assert_eq!(users.change_issuer(&system, old, new).await.unwrap(), 1);
    assert_eq!(id_of(&h, &h.sign_in(person("ann", &[])).await).await, ann);

    // Once someone has both, it's too late, and nobody else moves either.
    h.sign_in(person("ben", &[])).await;
    users.change_issuer(&system, new, old).await.unwrap();
    assert_ne!(id_of(&h, &h.sign_in(person("ann", &[])).await).await, ann);
    let refused = users.change_issuer(&system, old, new).await;
    assert!(matches!(refused, Err(ApiError::Conflict(_))));
    users.find(&system, old, "sub-ben").await.unwrap();
    for (from, to) in [("flagstone", old), (old, "flagstone"), (old, old)] {
        let refused = users.change_issuer(&system, from, to).await;
        assert!(matches!(
            refused,
            Err(ApiError::BadRequest(_) | ApiError::Conflict(_))
        ));
    }

    // A tool without a Flagstone can find both accounts.
    let mut conn = h.db.acquire().await.unwrap();
    let both = users::with_subject(&mut conn, "sub-ann").await.unwrap();
    assert_eq!(both.len(), 2);
}

#[tokio::test]
async fn another_provider_can_take_over_people_matched_by_email() {
    let h = start().await;
    let system = Principal::system();
    let users = h.fs.users();
    let mut ids = vec![];
    for name in ["ann", "ben", "cat"] {
        ids.push(id_of(&h, &h.sign_in(person(name, &[])).await).await);
    }
    // They signed in with the app's own provider, which is now replaced by a shared one.
    let (old, new) = ("https://app-sign-in.test", h.issuer.url.as_str());
    users.change_issuer(&system, new, old).await.unwrap();
    let list = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(e, s)| (e.to_string(), s.to_string()))
            .collect()
    };

    for bad in [
        list(&[("ann@example.com", "a"), ("ANN@example.com", "b")]),
        list(&[("ann@example.com", "")]),
    ] {
        let refused = users.move_provider(&system, old, new, &bad).await;
        assert!(
            matches!(refused, Err(ApiError::BadRequest(_))),
            "{refused:?}"
        );
    }
    let refused = users
        .move_provider(&Principal::anonymous(), old, new, &list(&[]))
        .await;
    assert!(matches!(refused, Err(ApiError::Unauthorized(_))));

    let subjects = list(&[
        ("ANN@example.com", "idp-ann"),
        ("ben@example.com", "idp-ben"),
        ("dan@example.com", "idp-dan"),
    ]);
    let moved = users
        .move_provider(&system, old, new, &subjects)
        .await
        .unwrap();
    assert_eq!(moved.moved, ["ann@example.com", "ben@example.com"]);
    assert_eq!(moved.left, ["cat@example.com"]);
    assert_eq!(audited(&h, "user.provider").await, 1);
    let mut ann = person("ann", &[]);
    ann.sub = "idp-ann".into();
    assert_eq!(id_of(&h, &h.sign_in(ann).await).await, ids[0]);
    users.find(&system, old, "sub-cat").await.unwrap();

    // Cat is added to the new provider later, and moved by running it again. But once someone
    // has signed in with it, nobody moves.
    let mut cat = person("cat", &[]);
    cat.sub = "idp-cat".into();
    let fresh = id_of(&h, &h.sign_in(cat).await).await;
    assert_ne!(fresh, ids[2]);
    let again = list(&[("cat@example.com", "idp-cat")]);
    let refused = users.move_provider(&system, old, new, &again).await;
    assert!(matches!(refused, Err(ApiError::Conflict(_))), "{refused:?}");
    users.find(&system, old, "sub-cat").await.unwrap();
}

#[tokio::test]
async fn only_admins_and_the_host_can_manage_people() {
    let h = start().await;
    let token = h.sign_in(person("ann", &[])).await;
    let ann = id_of(&h, &token).await;
    let users = h.fs.users();
    let anyone = Principal::anonymous();
    macro_rules! refused {
        ($($call:expr),+) => {$(
            assert!(matches!($call.await, Err(ApiError::Unauthorized(_))));
        )+};
    }
    refused!(
        users.get(&anyone, ann),
        users.find(&anyone, "a", "b"),
        users.active(&anyone, None, 10),
        users.update(&anyone, ann, disabled(true)),
        users.set_groups(&anyone, ann, &[]),
        users.change_issuer(&anyone, "a", "https://b.test")
    );
    let path = format!("/admin/users/{ann}");
    h.patch(&path, Some(&token), json!({"is_admin": true}))
        .await
        .ok(403);
    let admin = h.sign_in(person("admin", &[])).await;
    let own = format!("/admin/users/{}", id_of(&h, &admin).await);
    h.patch(&own, Some(&admin), json!({"disabled": true}))
        .await
        .ok(400);
    h.patch(&path, Some(&admin), json!({"disabled": true}))
        .await
        .ok(200);
    h.get("/auth/me", Some(&token)).await.ok(401);
}

#[tokio::test]
async fn admins_can_see_what_is_kept_about_someone() {
    let h = start().await;
    let system = Principal::system();
    let token = h.sign_in(person("ann", &["staff"])).await;
    let ann = id_of(&h, &token).await;
    let boss = h.sign_in(person("admin", &[])).await;
    let boss_id = id_of(&h, &boss).await;
    let (key, secret) = admin::issue_api_key(&h.db, ann, "laptop", None, None)
        .await
        .unwrap();

    let users = h.fs.users();
    let all = users.list(&system, &UserQuery::default()).await.unwrap();
    let admins: Vec<_> = all.iter().filter(|u| u.admin).map(|u| u.user.id).collect();
    assert_eq!(admins, [boss_id], "an admin by the config, not by is_admin");
    assert!(!all.iter().any(|u| u.user.is_admin));
    let find = |text: &str| UserQuery {
        text: Some(text.into()),
        ..UserQuery::default()
    };
    let found = users.list(&system, &find("ANN")).await.unwrap();
    assert_eq!((found.len(), found[0].user.id), (1, ann));
    assert!(users.list(&system, &find("a%n")).await.unwrap().is_empty());

    let details = users.details(&system, ann).await.unwrap();
    assert!(!details.listed.admin);
    assert_eq!(details.groups[0].name, "staff");
    assert_eq!((details.sessions.len(), details.keys[0].id), (1, key));
    let text = serde_json::to_string(&details).unwrap();
    assert!(!text.contains("hash") && !text.contains(&token) && !text.contains(&secret));

    let by_ann = AuditQuery {
        actor_id: Some(ann),
        ..AuditQuery::default()
    };
    let entries = h.fs.audit(&system, &by_ann).await.unwrap();
    assert_eq!(entries[0].action, "auth.sign_in");

    let p = h.fs.authenticate(Some(&token), None, None).await.unwrap();
    let no = |e| matches!(e, ApiError::Forbidden(_));
    assert!(no(users.list(&p, &UserQuery::default()).await.unwrap_err()));
    assert!(no(users.details(&p, ann).await.unwrap_err()));
    assert!(no(h.fs.audit(&p, &by_ann).await.unwrap_err()));
    let nobody = users.details(&system, Uuid::now_v7()).await;
    assert!(matches!(nobody, Err(ApiError::NotFound)));
}

#[tokio::test]
async fn granting_admin_by_email_reaches_only_confirmed_accounts() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ann = id_of(&h, &ann).await;
    // Someone else, at another subject, claiming ann's address without confirming it.
    let mut other = person("ann", &[]);
    other.sub = "someone-else".into();
    other.email_verified = false;
    let other = h.sign_in(other).await;
    let other = id_of(&h, &other).await;
    let mut conn = h.db.acquire().await.unwrap();

    let made = users::set_admin_by_email(&mut conn, "ANN@example.com", true)
        .await
        .unwrap();
    assert_eq!(made, [ann]);
    let admins: Vec<Uuid> = sqlx::query_scalar("select id from users where is_admin")
        .fetch_all(&h.db)
        .await
        .unwrap();
    assert_eq!(admins, [ann]);

    // Revoking reaches both, whatever they confirmed.
    sqlx::query("update users set is_admin = true")
        .execute(&h.db)
        .await
        .unwrap();
    let mut unmade = users::set_admin_by_email(&mut conn, "ann@example.com", false)
        .await
        .unwrap();
    unmade.sort();
    let mut both = vec![ann, other];
    both.sort();
    assert_eq!(unmade, both);
}

#[tokio::test]
async fn signing_in_through_a_provider_records_the_address() {
    let h = start().await;
    h.sign_in(person("ann", &[])).await;
    let ip: Option<String> =
        sqlx::query_scalar("select ip from audit where action = 'auth.sign_in'")
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(ip.as_deref(), Some("127.0.0.1"));
}

#[tokio::test]
async fn nobody_loses_a_group_while_its_people_move_provider() {
    let h = start().await;
    let system = Principal::system();
    let users = h.fs.users();
    let (old, new) = ("https://app-sign-in.test", h.issuer.url.as_str());
    let groups = async |token: &str| -> Vec<String> {
        let me = h.get("/auth/me", Some(token)).await.ok(200);
        let mut names: Vec<String> = me["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    h.sign_in(person("ann", &["staff", "design"])).await;
    h.sign_in(person("ben", &["design"])).await;
    h.sign_in(person("cat", &["staff"])).await;
    // They signed in with the app's own provider, which is now replaced by a shared one.
    users.change_issuer(&system, new, old).await.unwrap();
    let pair = |email: &str, subject: &str| vec![(email.to_string(), subject.to_string())];

    // Ann and Ben move; Cat, still with the old provider, is in staff, so it stays with it.
    let mut both = pair("ann@example.com", "idp-ann");
    both.extend(pair("ben@example.com", "idp-ben"));
    let moved = users.move_provider(&system, old, new, &both).await.unwrap();
    assert_eq!(moved.groups_left, ["staff"]);
    // Meanwhile Ann, signing in with the new provider, keeps it.
    let mut ann = person("ann", &["staff", "design"]);
    ann.sub = "idp-ann".into();
    let token = h.sign_in(ann).await;
    assert_eq!(groups(&token).await, ["design", "staff"]);
    let moving: i64 = sqlx::query_scalar("select count(*) from provider_moves")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(moving, 1);
    // And Cat's membership with the old provider is untouched.
    let cat_groups: Vec<String> = sqlx::query_scalar(
        "select g.name from group_members m join groups g on g.id = m.group_id
         join users u on u.id = m.user_id where u.subject = 'sub-cat'",
    )
    .fetch_all(&h.db)
    .await
    .unwrap();
    assert_eq!(cat_groups, ["staff"]);

    // Once Cat moves too, so does staff, and Ann still has it without signing in again.
    let moved = users
        .move_provider(&system, old, new, &pair("cat@example.com", "idp-cat"))
        .await
        .unwrap();
    assert_eq!(moved.moved, ["cat@example.com"]);
    assert!(moved.groups_left.is_empty());
    assert_eq!(groups(&token).await, ["design", "staff"]);
    let moving: i64 = sqlx::query_scalar("select count(*) from provider_moves")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(moving, 0);
}
