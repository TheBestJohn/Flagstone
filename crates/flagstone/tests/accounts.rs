//! Flagstone's own accounts: signing up, signing in, confirming an address, passwords and invites.

mod support;

use std::sync::{Arc, Mutex};

use flagstone::accounts::{Mail, MailKind, Mailer};
use flagstone::api::admin::{create_service_account, issue_api_key};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use support::*;

const PASSWORD: &str = "correct horse battery";

/// Keeps what would have been emailed.
#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<Mail>>>);

impl Mailer for Outbox {
    fn send(&self, mail: Mail) -> BoxFuture<'static, anyhow::Result<()>> {
        self.0.lock().unwrap().push(mail);
        Box::pin(async { Ok(()) })
    }
}

impl Outbox {
    /// The token in the last email of this kind to this address.
    fn token(&self, kind: MailKind, to: &str) -> String {
        let mails = self.0.lock().unwrap();
        let mail = mails
            .iter()
            .rev()
            .find(|m| m.kind == kind && m.to == to)
            .unwrap_or_else(|| panic!("no {kind:?} email to {to}"));
        mail.token.clone()
    }
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// Flagstone with no identity provider, so with its own accounts, and `extra` for the config.
async fn start_local(extra: &str, mailer: Option<Outbox>) -> Harness {
    start_host(
        "",
        extra,
        Some(""),
        "",
        |b| match mailer {
            Some(m) => b.mailer(m),
            None => b,
        },
        |fs| fs.router(),
    )
    .await
}

/// An admin's API key.
async fn admin_key(h: &Harness) -> String {
    let id = create_service_account(&h.db, "ops", true).await.unwrap();
    issue_api_key(&h.db, id, "test", None, None)
        .await
        .unwrap()
        .1
}

async fn sign_up(h: &Harness, email: &str, extra: Value) -> Resp {
    let mut body = json!({"email": email, "password": PASSWORD, "name": "Ann"});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    h.post("/auth/local/sign-up", None, body).await
}

async fn sign_in(h: &Harness, email: &str, password: &str) -> Resp {
    h.post(
        "/auth/local/sign-in",
        None,
        json!({"email": email, "password": password}),
    )
    .await
}

fn token(body: &Value) -> String {
    body["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn open_sign_up_without_a_mailer_signs_straight_in() {
    let h = start_local("[accounts]\nsign_up = \"open\"", None).await;
    let body = sign_up(&h, "ann@example.com", json!({})).await.ok(201);
    assert_eq!(body["token_type"], "Bearer");
    let me = h.get("/auth/me", Some(&token(&body))).await.ok(200);
    assert_eq!(me["user"]["email"], "ann@example.com");

    // The same address again, in any case.
    let again = sign_up(&h, "ANN@example.com", json!({})).await;
    assert_eq!(again.status, 409);

    assert_eq!(
        sign_in(&h, "ann@example.com", "wrong password!!")
            .await
            .status,
        401
    );
    assert_eq!(
        sign_in(&h, "nobody@example.com", PASSWORD).await.status,
        401
    );
    let body = sign_in(&h, " Ann@Example.com", PASSWORD).await.ok(200);
    h.get("/auth/me", Some(&token(&body))).await.ok(200);

    // Too short.
    let short = h
        .post(
            "/auth/local/sign-up",
            None,
            json!({"email": "bo@example.com", "password": "short"}),
        )
        .await;
    assert_eq!(short.status, 400);
}

#[tokio::test]
async fn an_unconfirmed_address_on_the_admin_list_isnt_an_admin() {
    let h = start_local("[accounts]\nsign_up = \"open\"", None).await;
    let body = sign_up(&h, "admin@example.com", json!({})).await.ok(201);
    let t = token(&body);
    assert_eq!(h.get("/admin/users", Some(&t)).await.status, 403);

    // Until an admin confirms it.
    let key = admin_key(&h).await;
    let id = h.get("/auth/me", Some(&t)).await.ok(200)["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    h.patch(
        &format!("/admin/users/{id}"),
        Some(&key),
        json!({"email_verified": true}),
    )
    .await
    .ok(200);
    h.get("/admin/users", Some(&t)).await.ok(200);
}

#[tokio::test]
async fn sign_up_needs_an_invite_by_default() {
    let h = start_local("", None).await;
    let refused = sign_up(&h, "ann@example.com", json!({})).await;
    assert_eq!(refused.status, 403);

    let key = admin_key(&h).await;
    // An invite for anyone, used once.
    let invite = h
        .post("/admin/invites", Some(&key), json!({}))
        .await
        .ok(201);
    let code = invite["token"].as_str().unwrap();
    assert!(code.starts_with("fsa_"));
    let listed = h.get("/admin/invites", Some(&key)).await.ok(200);
    assert_eq!(listed["invites"].as_array().unwrap().len(), 1);
    sign_up(&h, "ann@example.com", json!({"invite": code}))
        .await
        .ok(201);
    let reused = sign_up(&h, "bo@example.com", json!({"invite": code})).await;
    assert_eq!(reused.status, 400);

    // One for an address works only for that address.
    let invite = h
        .post(
            "/admin/invites",
            Some(&key),
            json!({"email": "cy@example.com"}),
        )
        .await
        .ok(201);
    let code = invite["token"].as_str().unwrap();
    let wrong = sign_up(&h, "bo@example.com", json!({"invite": code})).await;
    assert_eq!(wrong.status, 400);
    sign_up(&h, "cy@example.com", json!({"invite": code}))
        .await
        .ok(201);

    // Revoking one.
    let invite = h
        .post("/admin/invites", Some(&key), json!({}))
        .await
        .ok(201);
    let listed = h.get("/admin/invites", Some(&key)).await.ok(200);
    let id = listed["invites"][0]["id"].as_str().unwrap();
    h.delete(&format!("/admin/invites/{id}"), Some(&key))
        .await
        .ok(204);
    let code = invite["token"].as_str().unwrap();
    let revoked = sign_up(&h, "di@example.com", json!({"invite": code})).await;
    assert_eq!(revoked.status, 400);
}

#[tokio::test]
async fn approval_keeps_new_accounts_out_until_an_admin_enables_them() {
    let h = start_local("[accounts]\nsign_up = \"approval\"", None).await;
    let body = sign_up(&h, "ann@example.com", json!({})).await.ok(202);
    assert_eq!(body["status"], "pending_approval");
    let waiting = sign_in(&h, "ann@example.com", PASSWORD).await;
    assert_eq!(waiting.status, 403);

    let key = admin_key(&h).await;
    let users = h.get("/admin/users?q=ann", Some(&key)).await.ok(200);
    let user = &users["users"][0];
    assert_eq!(user["pending"], true);
    let id = user["id"].as_str().unwrap();
    let after = h
        .patch(
            &format!("/admin/users/{id}"),
            Some(&key),
            json!({"disabled": false}),
        )
        .await
        .ok(200);
    assert_eq!(after["user"]["pending"], false);
    sign_in(&h, "ann@example.com", PASSWORD).await.ok(200);

    // An invite skips the wait.
    let invite = h
        .post("/admin/invites", Some(&key), json!({}))
        .await
        .ok(201);
    sign_up(&h, "bo@example.com", json!({"invite": invite["token"]}))
        .await
        .ok(201);
}

#[tokio::test]
async fn with_a_mailer_addresses_are_confirmed_before_signing_in() {
    let outbox = Outbox::default();
    let h = start_local("[accounts]\nsign_up = \"open\"", Some(outbox.clone())).await;
    let body = sign_up(&h, "ann@example.com", json!({})).await.ok(202);
    assert_eq!(body["status"], "verify_email");
    let unconfirmed = sign_in(&h, "ann@example.com", PASSWORD).await;
    assert_eq!(unconfirmed.status, 403);

    // Signing up again doesn't say the account exists, or send another email.
    let sent = outbox.count();
    let again = sign_up(&h, "ann@example.com", json!({})).await.ok(202);
    assert_eq!(again["status"], "verify_email");
    assert_eq!(outbox.count(), sent);

    // Asking again sends a new one and the old one stops working.
    let first = outbox.token(MailKind::Verify, "ann@example.com");
    h.post(
        "/auth/local/verify/resend",
        None,
        json!({"email": "ann@example.com"}),
    )
    .await
    .ok(202);
    let second = outbox.token(MailKind::Verify, "ann@example.com");
    assert_ne!(first, second);
    let old = h
        .post("/auth/local/verify", None, json!({"token": first}))
        .await;
    assert_eq!(old.status, 400);
    h.post("/auth/local/verify", None, json!({"token": second}))
        .await
        .ok(204);
    sign_in(&h, "ann@example.com", PASSWORD).await.ok(200);
}

#[tokio::test]
async fn resetting_a_password_by_email_ends_every_session() {
    let outbox = Outbox::default();
    let h = start_local(
        "[accounts]\nsign_up = \"open\"\nverify_email = false\nreset_url = \"https://app.example.com/reset\"",
        Some(outbox.clone()),
    )
    .await;
    let old = token(&sign_up(&h, "ann@example.com", json!({})).await.ok(201));

    // The same answer whether there's an account or not.
    for email in ["ann@example.com", "nobody@example.com"] {
        let r = h
            .post("/auth/local/password/forgot", None, json!({"email": email}))
            .await
            .ok(202);
        assert_eq!(r["status"], "sent_if_account");
    }
    assert_eq!(outbox.count(), 1);
    let mail = outbox.0.lock().unwrap()[0].clone();
    let link = mail.link.expect("a link to the app's page");
    assert!(
        link.as_str()
            .starts_with("https://app.example.com/reset?token=fsa_")
    );

    let reset = json!({"token": mail.token, "password": "a whole new password"});
    h.post("/auth/local/password/reset", None, reset.clone())
        .await
        .ok(204);
    assert_eq!(h.get("/auth/me", Some(&old)).await.status, 401);
    let used = h.post("/auth/local/password/reset", None, reset).await;
    assert_eq!(used.status, 400);
    assert_eq!(sign_in(&h, "ann@example.com", PASSWORD).await.status, 401);
    sign_in(&h, "ann@example.com", "a whole new password")
        .await
        .ok(200);
}

#[tokio::test]
async fn without_a_mailer_an_admin_hands_over_reset_links() {
    let h = start_local("[accounts]\nsign_up = \"open\"", None).await;
    let t = token(&sign_up(&h, "ann@example.com", json!({})).await.ok(201));
    let forgot = h
        .post(
            "/auth/local/password/forgot",
            None,
            json!({"email": "ann@example.com"}),
        )
        .await;
    assert_eq!(forgot.status, 503);

    let key = admin_key(&h).await;
    let id = h.get("/auth/me", Some(&t)).await.ok(200)["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let link = h
        .post(
            &format!("/admin/users/{id}/password-reset"),
            Some(&key),
            json!({}),
        )
        .await
        .ok(200);
    assert_eq!(link["mailed"], false);
    h.post(
        "/auth/local/password/reset",
        None,
        json!({"token": link["token"], "password": "a whole new password"}),
    )
    .await
    .ok(204);
    sign_in(&h, "ann@example.com", "a whole new password")
        .await
        .ok(200);
}

#[tokio::test]
async fn changing_a_password_keeps_only_this_session() {
    let h = start_local("[accounts]\nsign_up = \"open\"", None).await;
    let here = token(&sign_up(&h, "ann@example.com", json!({})).await.ok(201));
    let elsewhere = token(&sign_in(&h, "ann@example.com", PASSWORD).await.ok(200));

    let wrong = h
        .post(
            "/auth/local/password",
            Some(&here),
            json!({"current_password": "not my password", "new_password": "a whole new password"}),
        )
        .await;
    assert_eq!(wrong.status, 403);
    h.post(
        "/auth/local/password",
        Some(&here),
        json!({"current_password": PASSWORD, "new_password": "a whole new password"}),
    )
    .await
    .ok(204);
    h.get("/auth/me", Some(&here)).await.ok(200);
    assert_eq!(h.get("/auth/me", Some(&elsewhere)).await.status, 401);
}

#[tokio::test]
async fn an_emailed_invite_confirms_the_address() {
    let outbox = Outbox::default();
    let h = start_local("", Some(outbox.clone())).await;
    let key = admin_key(&h).await;
    let invite = h
        .post(
            "/admin/invites",
            Some(&key),
            json!({"email": "admin@example.com", "send": true}),
        )
        .await
        .ok(201);
    assert_eq!(invite["mailed"], true);
    let code = outbox.token(MailKind::Invite, "admin@example.com");
    let body = sign_up(&h, "admin@example.com", json!({"invite": code}))
        .await
        .ok(201);
    // Confirmed, so on the admin list.
    h.get("/admin/users", Some(&token(&body))).await.ok(200);
}

#[tokio::test]
async fn accounts_are_off_beside_an_identity_provider_unless_turned_on() {
    let h = start().await;
    let r = sign_in(&h, "ann@example.com", PASSWORD).await;
    assert_eq!(r.status, 404);

    let h = start_with("", "[accounts]\nenabled = true\nsign_up = \"open\"").await;
    sign_up(&h, "ann@example.com", json!({})).await.ok(201);
    // Someone from the provider has no password here.
    let t = h.sign_in(person("bo", &[])).await;
    let r = h
        .post(
            "/auth/local/password",
            Some(&t),
            json!({"current_password": PASSWORD, "new_password": "a whole new password"}),
        )
        .await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn api_keys_cant_change_a_password() {
    let h = start_local("[accounts]\nsign_up = \"open\"", None).await;
    sign_up(&h, "ann@example.com", json!({})).await.ok(201);
    let id: uuid::Uuid = sqlx::query_scalar("select id from users where email = 'ann@example.com'")
        .fetch_one(&h.db)
        .await
        .unwrap();
    let key = issue_api_key(&h.db, id, "k", None, None).await.unwrap().1;
    let r = h
        .post(
            "/auth/local/password",
            Some(&key),
            json!({"current_password": PASSWORD, "new_password": "a whole new password"}),
        )
        .await;
    assert_eq!(r.status, 403);
}

#[cfg(feature = "passkeys")]
#[tokio::test]
async fn passkey_ceremonies_start_and_refuse_what_doesnt_check_out() {
    let h = start_local(
        "[accounts]\nsign_up = \"open\"\n[accounts.passkeys]\norigins = [\"https://app.example.com\"]",
        None,
    )
    .await;
    let t = token(&sign_up(&h, "ann@example.com", json!({})).await.ok(201));
    let start = h
        .post(
            "/auth/local/passkeys/register/start",
            Some(&t),
            json!({"name": "Laptop"}),
        )
        .await
        .ok(200);
    assert_eq!(start["options"]["publicKey"]["rp"]["id"], "app.example.com");
    assert_eq!(
        start["options"]["publicKey"]["user"]["name"],
        "ann@example.com"
    );
    assert!(start["ceremony"].is_string());

    let start = h
        .post("/auth/local/passkeys/sign-in/start", None, json!({}))
        .await
        .ok(200);
    assert!(start["options"]["publicKey"]["challenge"].is_string());
    // A ceremony that doesn't exist.
    let bogus = h
        .post(
            "/auth/local/passkeys/sign-in/finish",
            None,
            json!({"ceremony": uuid::Uuid::now_v7(), "credential": {
                "id": "AA", "rawId": "AA", "type": "public-key",
                "response": {"authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA", "userHandle": "AA"},
                "extensions": {}
            }}),
        )
        .await;
    assert_eq!(bogus.status, 400, "{}", bogus.body);
    let list = h.get("/auth/local/passkeys", Some(&t)).await.ok(200);
    assert_eq!(list["passkeys"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn concurrent_sign_ups_cannot_reuse_an_invite() {
    let h = start_local("", None).await;
    let key = admin_key(&h).await;
    let invite = h
        .post("/admin/invites", Some(&key), json!({}))
        .await
        .ok(201);
    let code = invite["token"].as_str().unwrap();
    let (ann, ben) = tokio::join!(
        sign_up(&h, "ann@example.com", json!({"invite": code})),
        sign_up(&h, "ben@example.com", json!({"invite": code})),
    );
    let mut statuses = [ann.status, ben.status];
    statuses.sort();
    assert_eq!(statuses, [201, 400]);
    let accounts: i64 = sqlx::query_scalar(
        "select count(*) from users where email in ('ann@example.com', 'ben@example.com')",
    )
    .fetch_one(&h.db)
    .await
    .unwrap();
    assert_eq!(accounts, 1);
}

#[tokio::test]
async fn concurrent_resets_cannot_reuse_a_token() {
    let outbox = Outbox::default();
    let h = start_local(
        "[accounts]\nsign_up = \"open\"\nverify_email = false",
        Some(outbox.clone()),
    )
    .await;
    sign_up(&h, "ann@example.com", json!({})).await.ok(201);
    h.post(
        "/auth/local/password/forgot",
        None,
        json!({"email": "ann@example.com"}),
    )
    .await
    .ok(202);
    let code = outbox.token(MailKind::Reset, "ann@example.com");
    let (first, second) = tokio::join!(
        h.post(
            "/auth/local/password/reset",
            None,
            json!({"token": code, "password": "first replacement password"})
        ),
        h.post(
            "/auth/local/password/reset",
            None,
            json!({"token": code, "password": "second replacement password"})
        ),
    );
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [204, 400]);
    let password = if first.status == 204 {
        "first replacement password"
    } else {
        "second replacement password"
    };
    sign_in(&h, "ann@example.com", password).await.ok(200);
    assert_eq!(sign_in(&h, "ann@example.com", PASSWORD).await.status, 401);
}

#[tokio::test]
async fn deleting_a_reset_issuer_does_not_confirm_the_targets_email() {
    let h = start_local("[accounts]\nsign_up = \"open\"", None).await;
    let session = token(&sign_up(&h, "admin@example.com", json!({})).await.ok(201));
    let me = h.get("/auth/me", Some(&session)).await.ok(200);
    assert_eq!(me["user"]["email_verified"], false);
    assert_eq!(me["is_admin"], false);
    let target = me["user"]["id"].as_str().unwrap();
    let issuer = admin_key(&h).await;
    let issuer_id = h.get("/auth/me", Some(&issuer)).await.ok(200)["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reset = h
        .post(
            &format!("/admin/users/{target}/password-reset"),
            Some(&issuer),
            json!({}),
        )
        .await
        .ok(200);
    assert_eq!(reset["mailed"], false);

    let cleanup = create_service_account(&h.db, "cleanup", true)
        .await
        .unwrap();
    let cleanup_key = issue_api_key(&h.db, cleanup, "test", None, None)
        .await
        .unwrap()
        .1;
    h.delete(&format!("/admin/users/{issuer_id}"), Some(&cleanup_key))
        .await
        .ok(204);
    h.post(
        "/auth/local/password/reset",
        None,
        json!({"token": reset["token"], "password": "a replacement password"}),
    )
    .await
    .ok(204);
    let session = token(
        &sign_in(&h, "admin@example.com", "a replacement password")
            .await
            .ok(200),
    );
    let me = h.get("/auth/me", Some(&session)).await.ok(200);
    assert_eq!(me["user"]["email_verified"], false);
    assert_eq!(me["is_admin"], false);
}

/// A mail server that's down.
struct Down;

impl Mailer for Down {
    fn send(&self, _mail: Mail) -> BoxFuture<'static, anyhow::Result<()>> {
        Box::pin(async { Err(anyhow::anyhow!("connection refused")) })
    }
}

#[tokio::test]
async fn an_invite_whose_email_fails_still_gives_back_its_link() {
    let h = start_host("", "", Some(""), "", |b| b.mailer(Down), |fs| fs.router()).await;
    let key = admin_key(&h).await;
    let made = h
        .post(
            "/admin/invites",
            Some(&key),
            json!({"email": "new@example.com", "send": true}),
        )
        .await
        .ok(201);
    assert_eq!(made["mailed"], false);
    assert!(!made["token"].as_str().unwrap().is_empty());
    let listed = h.get("/admin/invites", Some(&key)).await.ok(200);
    assert_eq!(listed["invites"].as_array().unwrap().len(), 1, "{listed}");
}
