//! Cookie sessions: signing in as a browser does, and what other sites can't do with the cookie.

mod support;

use axum::Json;
use axum::routing::{get, post};
use flagstone::Browser;
use flagstone::api::admin::{create_service_account, issue_api_key};
use reqwest::Response;
use serde_json::{Value, json};
use support::*;

async fn whoami(p: Browser) -> Json<Value> {
    Json(json!({"email": p.user.as_ref().and_then(|u| u.email.clone())}))
}

async fn host() -> Harness {
    start_host(
        COLLECTIONS,
        "",
        None,
        "",
        |b| b,
        |fs| {
            axum::Router::new()
                .route("/whoami", get(whoami))
                .route("/change", post(whoami))
                .with_state(fs.clone())
                .merge(fs.auth_router())
                .merge(fs.browser_router())
        },
    )
    .await
}

fn header(r: &Response, name: &str) -> String {
    let value = r.headers().get(name).expect(name);
    value.to_str().unwrap().to_string()
}

/// The `name=value` a response sets for a cookie.
fn set(r: &Response, name: &str) -> Option<String> {
    let all = r.headers().get_all("set-cookie");
    let mut found = all.iter().map(|v| v.to_str().unwrap());
    let cookie = found.find(|v| v.starts_with(&format!("{name}=")))?;
    assert!(cookie.contains("; HttpOnly; SameSite=Lax"), "{cookie}");
    Some(cookie.split(';').next().unwrap().to_string())
}

async fn fetch(h: &Harness, url: &str, cookie: &str) -> Response {
    let r = h.http.get(url).header("cookie", cookie);
    r.send().await.unwrap()
}

/// Starts a sign-in and goes through the provider. Returns the browser's flow cookie, and the
/// address with the code that it's sent to.
async fn begin(h: &Harness, next: &str, who: Option<Person>) -> (String, String) {
    if let Some(p) = who {
        h.issuer.next(p);
    }
    let login = h.http.get(format!("{}/auth/browser/login", h.url));
    let r = login.query(&[("next", next)]).send().await.unwrap();
    assert_eq!(r.status(), 303);
    let flow = set(&r, "fs_flow").unwrap();
    let r = fetch(h, &header(&r, "location"), "").await;
    let r = fetch(h, &header(&r, "location"), &flow).await;
    let done = header(&r, "location");
    assert!(done.starts_with(&format!("{}/auth/browser/done?", h.url)));
    (flow, done)
}

#[tokio::test]
async fn a_browser_signs_in_and_out() {
    let h = host().await;
    let who = format!("{}/whoami", h.url);
    let (flow, done) = begin(&h, "/d/x?tab=2", Some(person("ann", &[]))).await;
    let r = fetch(&h, &done, &flow).await;
    assert_eq!(header(&r, "location"), format!("{}/d/x?tab=2", h.url));
    assert_eq!(header(&r, "cache-control"), "no-store");
    assert_eq!(set(&r, "fs_flow").unwrap(), "fs_flow=");
    let session = set(&r, "fs_session").unwrap();

    let body: Value = fetch(&h, &who, &session).await.json().await.unwrap();
    assert_eq!(body["email"], "ann@example.com");
    let body: Value = fetch(&h, &who, "other=1").await.json().await.unwrap();
    assert_eq!(body["email"], Value::Null);
    // The code works once.
    let r = fetch(&h, &done, &flow).await;
    assert!(set(&r, "fs_session").is_none());
    assert!(header(&r, "location").contains("sign_in_error=expired"));

    let logout = |origin: &str| {
        let r = h.http.post(format!("{}/auth/browser/logout", h.url));
        r.header("cookie", &session).header("origin", origin).send()
    };
    assert_eq!(logout("http://evil.test").await.unwrap().status(), 403);
    assert_eq!(fetch(&h, &who, &session).await.status(), 200);
    for _ in 0..2 {
        let r = logout(&h.url).await.unwrap();
        assert_eq!(r.status(), 204);
        assert_eq!(set(&r, "fs_session").unwrap(), "fs_session=");
    }
    assert_eq!(fetch(&h, &who, &session).await.status(), 401);
}

#[tokio::test]
async fn only_the_browser_that_started_can_finish() {
    let h = host().await;
    let (mine, _) = begin(&h, "/", None).await;
    let (theirs, done) = begin(&h, "/", Some(person("mallory", &[]))).await;
    // Someone else's link, opened with no sign-in under way, then with one.
    for cookie in ["", &mine] {
        let r = fetch(&h, &done, cookie).await;
        assert!(set(&r, "fs_session").is_none());
        assert!(header(&r, "location").ends_with("/?sign_in_error=expired"));
    }
    assert_ne!(mine, theirs);

    // A sign-in that's refused says so, and only with reasons Flagstone gives.
    let (flow, done) = begin(&h, "/d", None).await;
    let r = fetch(&h, &done, &flow).await;
    let to = header(&r, "location");
    assert_eq!(to, format!("{}/d?sign_in_error=access_denied", h.url));
    let odd = format!("{}/auth/browser/done?fs_error=call-this-number", h.url);
    let r = fetch(&h, &odd, &flow).await;
    assert!(header(&r, "location").ends_with("sign_in_error=provider_error"));
    for next in ["//evil.test", "http://evil.test/", "/\\evil.test", "d"] {
        let login = h.http.get(format!("{}/auth/browser/login", h.url));
        let r = login.query(&[("next", next)]).send().await.unwrap();
        assert_eq!(r.status(), 400, "{next}");
    }
}

#[tokio::test]
async fn other_sites_cant_change_anything_with_the_cookie() {
    let h = host().await;
    let (flow, done) = begin(&h, "/", Some(person("ann", &[]))).await;
    let session = set(&fetch(&h, &done, &flow).await, "fs_session").unwrap();
    let token = session.split_once('=').unwrap().1;
    let change = || h.http.post(format!("{}/change", h.url));
    for (name, value, status) in [
        ("origin", h.url.as_str(), 200),
        ("origin", "http://evil.test", 403),
        ("origin", "null", 403),
        ("sec-fetch-site", "same-origin", 200),
        ("sec-fetch-site", "same-site", 403),
        ("sec-fetch-site", "cross-site", 403),
        ("x-nothing", "1", 403),
    ] {
        let r = change().header("cookie", &session).header(name, value);
        assert_eq!(r.send().await.unwrap().status(), status, "{name}: {value}");
    }
    // Other sites can't add a token, so scripts that send one don't need an origin.
    let r = change().bearer_auth(token).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = change().header("cookie", &session).bearer_auth("fss_wrong");
    assert_eq!(
        r.send().await.unwrap().status(),
        401,
        "the cookie is ignored"
    );
    // An API key works as a token, but not in the cookie.
    let account = create_service_account(&h.db, "ci", false).await.unwrap();
    let key = issue_api_key(&h.db, account, "test", None, None).await;
    let (_, key) = key.unwrap();
    let r = change().bearer_auth(&key).send().await.unwrap();
    assert_eq!(r.status(), 200);
    sqlx::query("update users set email = 'ci@example.com' where id = $1")
        .bind(account)
        .execute(&h.db)
        .await
        .unwrap();
    let whoami = format!("{}/whoami", h.url);
    let r = fetch(&h, &whoami, &format!("fs_session={key}")).await;
    let seen: Value = r.json().await.unwrap();
    assert_eq!(seen["email"], Value::Null);
    let r = h.http.get(&whoami).bearer_auth(&key).send().await.unwrap();
    let seen: Value = r.json().await.unwrap();
    assert_eq!(seen["email"], "ci@example.com");
    // Flagstone's own routes don't take the cookie at all.
    let me = format!("{}/auth/me", h.url);
    assert_eq!(fetch(&h, &me, &session).await.status(), 401);
}
