//! Flagstone's own accounts exist only in a build with the `accounts` feature, so that a config
//! can't add password sign-in beside an identity provider. These run in both kinds of build.

mod support;

use flagstone::config::Config;
use serde_json::json;
use support::*;

fn config(extra: &str) -> anyhow::Result<Config> {
    Config::parse(&format!(
        "[server]\npublic_url = \"http://127.0.0.1:8090\"\n{extra}"
    ))
}

#[test]
fn accounts_are_on_without_providers_only_in_a_build_with_them() {
    let c = config("").unwrap();
    assert_eq!(c.accounts_enabled(), cfg!(feature = "accounts"));
    let warnings = c.check().unwrap();
    if cfg!(feature = "accounts") {
        assert!(warnings.is_empty(), "{warnings:?}");
    } else {
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("built without the accounts feature")),
            "{warnings:?}"
        );
    }
}

#[test]
fn turning_them_on_needs_the_feature() {
    let on = config("[accounts]\nenabled = true");
    if cfg!(feature = "accounts") {
        assert!(on.unwrap().accounts_enabled());
    } else {
        let e = on.unwrap_err().to_string();
        assert!(e.contains("accounts feature"), "{e}");
    }
    // Off is always allowed, and other settings are harmless without the feature.
    let off = config("[accounts]\nenabled = false\nsign_up = \"open\"").unwrap();
    assert!(!off.accounts_enabled());
}

#[tokio::test]
async fn switched_off_in_the_config_their_routes_are_404s() {
    let h = start_with(COLLECTIONS, "[accounts]\nenabled = false").await;
    let admin = h.sign_in(person("admin", &[])).await;
    // Off in the config: the routes answer 404 either way.
    let r = h
        .post(
            "/auth/local/sign-in",
            None,
            json!({"email": "ann@example.com", "password": "correct horse battery"}),
        )
        .await;
    assert_eq!(r.status, 404, "{}", r.body);
    assert_eq!(h.get("/admin/invites", Some(&admin)).await.status, 404);
}

#[tokio::test]
async fn a_build_without_them_has_no_account_routes_at_all() {
    // The account routes take POST, so in a build with them GET is a 405. In a build without
    // them there's no such route, so it's a 404.
    let h = start_with(COLLECTIONS, "").await;
    let want = if cfg!(feature = "accounts") { 405 } else { 404 };
    for path in [
        "/auth/local/sign-in",
        "/auth/local/sign-up",
        "/auth/local/password/reset",
    ] {
        assert_eq!(h.get(path, None).await.status, want, "{path}");
    }
}
