//! People's own API keys, and keys that only work for one audience.

mod support;

use flagstone::keys::NewKey;
use flagstone::{ApiError, Principal};
use serde_json::json;
use support::*;

fn key(name: &str, audience: Option<&str>) -> NewKey {
    NewKey {
        name: name.into(),
        audience: audience.map(Into::into),
        expires_in: None,
    }
}

async fn bearer(h: &Harness, token: &str) -> Result<Principal, ApiError> {
    h.fs.authenticate(Some(token), None, None).await
}

#[tokio::test]
async fn people_manage_their_own_keys_only_when_signed_in() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &["staff"])).await;
    let ann = bearer(&h, &ann).await.unwrap();
    let ben = h.sign_in(person("ben", &[])).await;
    let ben = bearer(&h, &ben).await.unwrap();
    let keys = h.fs.keys();

    let made = keys.create(&ann, &key(" laptop ", None)).await.unwrap();
    assert_eq!(made.key.name, "laptop");
    let with_key = bearer(&h, &made.token).await.unwrap();
    assert_eq!(with_key.user_id(), ann.user_id());
    assert_eq!(with_key.groups, ann.groups);
    let listed = keys.list(&ann).await.unwrap();
    assert!(listed[0].last_used_at.is_some());
    assert!(!json!(listed).to_string().contains(&made.token));

    // A key can't make, see or revoke keys, so a stolen one can't outlive being revoked.
    for p in [&with_key, &Principal::anonymous(), &Principal::system()] {
        assert!(keys.create(p, &key("more", None)).await.is_err());
        assert!(keys.list(p).await.is_err());
        assert!(keys.revoke(p, made.key.id).await.is_err());
    }
    assert!(keys.list(&ben).await.unwrap().is_empty());
    let other = keys.revoke(&ben, made.key.id).await;
    assert!(matches!(other, Err(ApiError::NotFound)));
    assert!(bearer(&h, &made.token).await.is_ok());

    keys.revoke(&ann, made.key.id).await.unwrap();
    assert!(bearer(&h, &made.token).await.is_err());
    assert!(keys.list(&ann).await.unwrap().is_empty());

    for (name, expires_in) in [("", None), ("x", Some("soon")), (&"x".repeat(101), None)] {
        let mut new = key(name, None);
        new.expires_in = expires_in.map(Into::into);
        let made = keys.create(&ann, &new).await;
        assert!(matches!(made, Err(ApiError::BadRequest(_))), "{name}");
    }
    for n in 0..50 {
        keys.create(&ann, &key(&n.to_string(), None)).await.unwrap();
    }
    let over = keys.create(&ann, &key("over", None)).await;
    assert!(matches!(over, Err(ApiError::Conflict(_))));
    let audit: i64 = sqlx::query_scalar(
        "select count(*) from audit where action like 'api_key.%' and actor_id = $1",
    )
    .bind(ann.user_id())
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(audit, 52);
}

#[tokio::test]
async fn a_key_with_an_audience_works_nowhere_else() {
    let h = start().await;
    let ann = h.sign_in(person("ann", &["staff"])).await;
    let session = ann.clone();
    let ann = bearer(&h, &ann).await.unwrap();
    let keys = h.fs.keys();
    let tool = keys.create(&ann, &key("tool", Some("mcp"))).await.unwrap();
    let plain = keys.create(&ann, &key("plain", None)).await.unwrap();

    let ask =
        async |token: &str, audiences: &[&str]| h.fs.authenticate_key(token, audiences, None).await;
    let (p, audience) = ask(&tool.token, &["other", "mcp"]).await.unwrap();
    assert_eq!((p.user_id(), audience.as_str()), (ann.user_id(), "mcp"));
    assert_eq!(p.groups, ann.groups);
    for (token, audiences) in [
        (&tool.token, &["other"][..]),
        (&tool.token, &[]),
        (&plain.token, &["mcp"]),
        (&plain.token, &[]),
        (&session, &["mcp"]),
    ] {
        let refused = ask(token, audiences).await;
        assert!(matches!(refused, Err(ApiError::Unauthorized(_))));
    }
    assert!(bearer(&h, &tool.token).await.is_err());
    h.get("/auth/me", Some(&tool.token)).await.ok(401);
    h.get("/auth/me", Some(&plain.token)).await.ok(200);

    // It ends with its expiry, or its owner's account.
    for (seconds, works) in [(-1.0, false), (3600.0, true)] {
        sqlx::query(
            "update api_keys set expires_at = now() + make_interval(secs => $2) where id = $1",
        )
        .bind(tool.key.id)
        .bind(seconds)
        .execute(&h.db)
        .await
        .unwrap();
        assert_eq!(ask(&tool.token, &["mcp"]).await.is_ok(), works);
    }
    sqlx::query("update users set disabled = true where id = $1")
        .bind(ann.user_id())
        .execute(&h.db)
        .await
        .unwrap();
    assert!(ask(&tool.token, &["mcp"]).await.is_err());
    assert!(bearer(&h, &plain.token).await.is_err());
    assert!(keys.create(&ann, &key("late", None)).await.is_err());
}

#[tokio::test]
async fn keys_can_need_a_recent_sign_in() {
    let h = start().await;
    let mut config = h.config.clone();
    config.auth.keys_need_sign_in = Some(std::time::Duration::from_secs(7 * 86400));
    let strict = flagstone::Flagstone::builder(config).pool(h.db.clone());
    let strict = strict.tidy(false).build().await.unwrap();
    let session = h.sign_in(person("ann", &[])).await;
    let ann = bearer(&h, &session).await.unwrap();
    let keys = h.fs.keys();
    let plain = keys.create(&ann, &key("plain", None)).await.unwrap().token;
    let tool = keys.create(&ann, &key("tool", Some("mcp"))).await.unwrap();
    let works = async || {
        let tool = strict.authenticate_key(&tool.token, &["mcp"], None).await;
        let plain = strict.authenticate(Some(&plain), None, None).await;
        [plain.is_ok(), tool.is_ok()]
    };
    let signed_in = async |days: i32| {
        sqlx::query("update users set last_seen_at = now() - make_interval(days => $1)")
            .bind(days)
            .execute(&h.db)
            .await
            .unwrap();
    };

    signed_in(6).await;
    assert_eq!(works().await, [true, true]);
    // Using them doesn't count.
    signed_in(8).await;
    assert_eq!(works().await, [false, false]);
    assert_eq!(works().await, [false, false]);
    // It's off unless it's set.
    assert!(bearer(&h, &plain).await.is_ok());
    // Nor does using a session. Signing in does.
    assert!(
        strict
            .authenticate(Some(&session), None, None)
            .await
            .is_ok()
    );
    assert_eq!(works().await, [false, false]);
    h.sign_in(person("ann", &[])).await;
    assert_eq!(works().await, [true, true]);

    // Service accounts never sign in.
    signed_in(8).await;
    sqlx::query("update users set kind = 'service', last_seen_at = null")
        .execute(&h.db)
        .await
        .unwrap();
    assert_eq!(works().await, [true, true]);
}

#[tokio::test]
async fn every_way_of_making_a_key_checks_its_name_and_audience() {
    let h = start().await;
    let token = h.sign_in(person("ann", &[])).await;
    let ann = bearer(&h, &token).await.unwrap();
    let keys = h.fs.keys();
    let long = "x".repeat(101);
    let bad = [
        ("tool", Some("MCP")),
        ("tool", Some("")),
        ("tool", Some("has space")),
        ("  ", None),
        (long.as_str(), None),
    ];
    for (name, audience) in bad {
        let r = keys.create(&ann, &key(name, audience)).await;
        assert!(
            matches!(r, Err(ApiError::BadRequest(_))),
            "{name:?} {audience:?}: {:?}",
            r.err()
        );
        let r = flagstone::keys::issue_key_for(
            &h.db,
            ann.user_id().unwrap(),
            name,
            audience,
            None,
            None,
        )
        .await;
        assert!(
            matches!(r, Err(ApiError::BadRequest(_))),
            "{name:?} {audience:?}: {r:?}"
        );
    }
    let admin = h.sign_in(person("admin", &[])).await;
    let id = ann.user_id().unwrap();
    let r = h
        .post(
            &format!("/admin/users/{id}/api-keys"),
            Some(&admin),
            json!({"name": "tool", "audience": "MCP"}),
        )
        .await;
    assert_eq!(r.status, 400, "{}", r.body);
    // Names are kept trimmed, whichever way the key is made.
    let made = h
        .post(
            &format!("/admin/users/{id}/api-keys"),
            Some(&admin),
            json!({"name": "  tool  ", "audience": "mcp"}),
        )
        .await
        .ok(201);
    assert_eq!(made["name"], "tool");
    let made = keys.create(&ann, &key(" own ", None)).await.unwrap();
    assert_eq!(made.key.name, "own");
}
