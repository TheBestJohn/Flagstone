//! What the integration tests run against: a fresh Postgres database per test (in the server
//! `FLAGSTONE_TEST_DATABASE_URL` points at; `scripts/test.sh` starts one), a stand-in OIDC
//! provider in the test process, and Flagstone itself on a random local port.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use flagstone::Flagstone;
use flagstone::config::Config;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sqlx::PgPool;

pub const APP: &str = "http://app.test/cb";
pub const CLIENT_ID: &str = "flagstone-test";

/// The collections most tests use.
pub const COLLECTIONS: &str = r#"
[collections.decks]
description = "Slide decks"
[collections.decks.fields]
title = { type = "string", required = true, max_length = 200 }
slug = { type = "string", unique = true }
status = { type = "enum", values = ["draft", "issued"] }
pages = { type = "integer", min = 1, indexed = true }
tags = { type = "array", items = "string" }
source = { type = "text" }
[collections.decks.access]
read = ["group:staff"]
write = ["group:editors"]
create = ["authenticated"]

[collections.notes]
[collections.notes.fields]
body = { type = "text", required = true }
[collections.notes.access]
create = ["authenticated"]

[collections.pages]
additional_fields = true
revisions = false
[collections.pages.fields]
title = { type = "string" }
[collections.pages.access]
public_read = true
admin = ["user:editor@example.com"]
"#;

// The stand-in identity provider ----------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Person {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub groups: Vec<String>,
    /// For the provider's `roles_claim`, which is `roles`.
    pub roles: Vec<String>,
    pub email_verified: bool,
    /// Overrides the UserInfo response for identity-binding tests.
    pub userinfo: Option<Value>,
}

pub fn person(name: &str, groups: &[&str]) -> Person {
    Person {
        sub: format!("sub-{name}"),
        email: format!("{name}@example.com"),
        name: name.to_string(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        roles: vec![],
        email_verified: true,
        userinfo: None,
    }
}

struct Pending {
    person: Person,
    nonce: String,
    challenge: String,
    redirect_uri: String,
}

pub struct Issuer {
    pub url: String,
    next: Mutex<Option<Person>>,
    codes: Mutex<HashMap<String, Pending>>,
    access: Mutex<HashMap<String, Person>>,
    secret: Option<String>,
}

fn key() -> &'static (String, String, String) {
    static KEY: OnceLock<(String, String, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).expect("an RSA key");
        let pem = key
            .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
            .expect("PEM")
            .to_string();
        let n = URL_SAFE_NO_PAD.encode(key.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(key.e().to_bytes_be());
        (pem, n, e)
    })
}

fn random(prefix: &str) -> String {
    flagstone::tokens::new(prefix)
}

impl Issuer {
    /// Who the next sign-in is, as if they had typed their password at the provider.
    pub fn next(&self, p: Person) {
        *self.next.lock().unwrap() = Some(p);
    }

    fn sign(&self, claims: &Value) -> String {
        let (pem, _, _) = key();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("test".into());
        jsonwebtoken::encode(
            &header,
            claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }
}

async fn discovery(State(i): State<Arc<Issuer>>) -> Json<Value> {
    Json(json!({
        "issuer": i.url,
        "authorization_endpoint": format!("{}/authorize", i.url),
        "token_endpoint": format!("{}/token", i.url),
        "jwks_uri": format!("{}/jwks", i.url),
        "userinfo_endpoint": format!("{}/userinfo", i.url),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
        "code_challenge_methods_supported": ["S256"],
    }))
}

async fn jwks() -> Json<Value> {
    let (_, n, e) = key();
    Json(
        json!({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test", "n": n, "e": e}]}),
    )
}

async fn authorize(
    State(i): State<Arc<Issuer>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let redirect = q["redirect_uri"].clone();
    let state = q["state"].clone();
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["response_type"], "code");
    assert_eq!(
        q.get("code_challenge_method").map(String::as_str),
        Some("S256"),
        "Flagstone uses PKCE with the provider"
    );
    let Some(person) = i.next.lock().unwrap().take() else {
        return Redirect::to(&format!("{redirect}?error=access_denied&state={state}"))
            .into_response();
    };
    let code = random("idpcode");
    i.codes.lock().unwrap().insert(
        code.clone(),
        Pending {
            person,
            nonce: q["nonce"].clone(),
            challenge: q["code_challenge"].clone(),
            redirect_uri: redirect.clone(),
        },
    );
    Redirect::to(&format!("{redirect}?code={code}&state={state}")).into_response()
}

async fn token(
    State(i): State<Arc<Issuer>>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let fail = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    if let Some(secret) = &i.secret {
        let want = format!("Basic {}", STANDARD.encode(format!("{CLIENT_ID}:{secret}")));
        if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(want.as_str()) {
            return fail("invalid_client");
        }
    }
    let Some(p) = i.codes.lock().unwrap().remove(&f["code"]) else {
        return fail("invalid_grant");
    };
    if f.get("redirect_uri") != Some(&p.redirect_uri) {
        return fail("invalid_grant");
    }
    if flagstone::tokens::s256(f.get("code_verifier").map(String::as_str).unwrap_or(""))
        != p.challenge
    {
        return fail("invalid_grant");
    }
    let now = jiff::Timestamp::now().as_second();
    let id_token = i.sign(&json!({
        "iss": i.url, "sub": p.person.sub, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": p.nonce,
        "email": p.person.email, "email_verified": p.person.email_verified, "name": p.person.name,
        "groups": p.person.groups, "roles": p.person.roles,
    }));
    let access = random("idpaccess");
    i.access.lock().unwrap().insert(access.clone(), p.person);
    Json(json!({"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": id_token})).into_response()
}

async fn userinfo(State(i): State<Arc<Issuer>>, headers: HeaderMap) -> Response {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match token.and_then(|t| i.access.lock().unwrap().get(t).cloned()) {
        Some(p) => Json(
            p.userinfo
                .unwrap_or_else(|| json!({"sub": p.sub, "groups": p.groups})),
        )
        .into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn start_issuer() -> Arc<Issuer> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let issuer = Arc::new(Issuer {
        url,
        next: Mutex::new(None),
        codes: Mutex::default(),
        access: Mutex::default(),
        secret: std::env::var("FLAGSTONE_TEST_CLIENT_SECRET").ok(),
    });
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(issuer.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

// The database ----------------------------------------------------------------------------------

async fn fresh_database() -> (PgPool, String) {
    let base = std::env::var("FLAGSTONE_TEST_DATABASE_URL")
        .expect("set FLAGSTONE_TEST_DATABASE_URL to a Postgres server the tests may make databases in (scripts/test.sh does)");
    let admin = PgPool::connect(&base)
        .await
        .expect("connecting to the test Postgres");
    let name = format!("fs_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("create database {name}")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let mut url = url::Url::parse(&base).unwrap();
    url.set_path(&format!("/{name}"));
    (
        PgPool::connect(url.as_str()).await.unwrap(),
        url.to_string(),
    )
}

// Flagstone -------------------------------------------------------------------------------------

pub struct Harness {
    /// Where Flagstone's routes are.
    pub url: String,
    /// The host server's root (the same as `url` unless Flagstone is mounted under a path).
    pub root: String,
    pub fs: Flagstone,
    pub issuer: Arc<Issuer>,
    pub http: reqwest::Client,
    pub db: PgPool,
    pub config: Config,
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub body: Value,
}

impl Resp {
    pub fn ok(self, want: u16) -> Value {
        assert_eq!(
            self.status.as_u16(),
            want,
            "unexpected status; body: {}",
            self.body
        );
        self.body
    }
    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("")
    }
}

pub async fn start() -> Harness {
    start_with(COLLECTIONS, "").await
}

/// Starts Flagstone with these collections and anything else for the config (`extra`, TOML put
/// after the generated `[auth]` and `[[oidc]]` tables).
pub async fn start_with(collections: &str, extra: &str) -> Harness {
    start_custom(collections, extra, None).await
}

/// As start_with, with `oidc` (an `[[oidc]]` table, where `{public_url}` is Flagstone's own
/// address, and `{test_provider}` the stand-in provider's id, issuer and client) in place of the
/// stand-in provider.
pub async fn start_custom(collections: &str, extra: &str, oidc: Option<&str>) -> Harness {
    start_host(collections, extra, oidc, "", |b| b, |fs| fs.router()).await
}

/// The general case: Flagstone's config from `collections`, `extra` and `oidc` (as above), with
/// `customise` adding to its builder (collections in code, say), served by the router `host`
/// makes from it. `prefix` is where the host mounts Flagstone: `Harness::url` includes it, and
/// `Harness::root` is the host's own root.
pub async fn start_host(
    collections: &str,
    extra: &str,
    oidc: Option<&str>,
    prefix: &str,
    customise: impl FnOnce(flagstone::Builder) -> flagstone::Builder,
    host: impl FnOnce(Flagstone) -> Router,
) -> Harness {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_env_filter("flagstone=warn")
        .try_init();
    let issuer = start_issuer().await;
    let (db, _) = fresh_database().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let url = format!("{root}{prefix}");
    let secret = if issuer.secret.is_some() {
        "client_secret_env = \"FLAGSTONE_TEST_CLIENT_SECRET\""
    } else {
        ""
    };
    // The stand-in provider's own settings, which a test's `oidc` can use as `{test_provider}`.
    let stand_in = format!(
        "id = \"test\"\nissuer = \"{}\"\nclient_id = \"{CLIENT_ID}\"\n{secret}",
        issuer.url
    );
    let fake = format!("[[oidc]]\n{stand_in}\nroles_claim = \"roles\"");
    let oidc = oidc
        .map(|o| {
            o.replace("{public_url}", &url)
                .replace("{test_provider}", &stand_in)
        })
        .unwrap_or(fake);
    let text = format!(
        r#"
        [server]
        public_url = "{url}"
        [auth]
        allowed_redirects = ["http://app.test/"]
        admins = ["admin@example.com"]
        admin_groups = ["fs-admins"]
        {oidc}
        {extra}
        {collections}
        "#
    );
    let config = Config::parse(&text).expect("the test config parses");
    let fs = customise(Flagstone::builder(config).pool(db.clone()).tidy(false))
        .build()
        .await
        .expect("Flagstone builds");
    let app = host(fs.clone());
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let config = fs.config.clone();
    Harness {
        url,
        root,
        issuer,
        http,
        db,
        config,
        fs,
    }
}

fn location(r: &reqwest::Response) -> String {
    r.headers()
        .get("location")
        .expect("a redirect")
        .to_str()
        .unwrap()
        .to_string()
}

pub fn query_param(url: &str, key: &str) -> Option<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

impl Harness {
    /// Goes through the provider as a browser would, up to the app getting its `fs_code` (or
    /// `fs_error`) back. Returns the URL the app was sent to and the PKCE verifier.
    pub async fn browser_sign_in(&self, who: Option<Person>) -> (String, String) {
        if let Some(p) = who {
            self.issuer.next(p);
        }
        let verifier = random("verifier");
        let challenge = flagstone::tokens::s256(&verifier);
        let r = self
            .http
            .get(format!("{}/auth/login", self.url))
            .query(&[("redirect_to", APP), ("code_challenge", challenge.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303, "login: {}", r.text().await.unwrap());
        let to_idp = location(&r);
        assert!(to_idp.starts_with(&self.issuer.url));
        let r = self.http.get(&to_idp).send().await.unwrap();
        let back = location(&r);
        assert!(back.starts_with(&format!("{}/auth/callback", self.url)));
        let r = self.http.get(&back).send().await.unwrap();
        assert_eq!(r.status(), 303, "callback: {}", r.text().await.unwrap());
        (location(&r), verifier)
    }

    /// Signs someone in and returns their session token.
    pub async fn sign_in(&self, who: Person) -> String {
        let (app_url, verifier) = self.browser_sign_in(Some(who)).await;
        let code =
            query_param(&app_url, "fs_code").unwrap_or_else(|| panic!("no fs_code in {app_url}"));
        let body = self
            .post(
                "/auth/exchange",
                None,
                json!({"code": code, "code_verifier": verifier}),
            )
            .await
            .ok(200);
        body["token"].as_str().unwrap().to_string()
    }

    pub async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> Resp {
        let mut req = self.http.request(method, format!("{}{path}", self.url));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let r = req.send().await.unwrap();
        let status = StatusCode::from_u16(r.status().as_u16()).unwrap();
        let headers = r.headers().clone();
        let text = r.text().await.unwrap();
        let body = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Resp {
            status,
            headers,
            body,
        }
    }

    pub async fn get(&self, path: &str, token: Option<&str>) -> Resp {
        self.call(reqwest::Method::GET, path, token, None, &[])
            .await
    }
    pub async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call(reqwest::Method::POST, path, token, Some(body), &[])
            .await
    }
    pub async fn put(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call(reqwest::Method::PUT, path, token, Some(body), &[])
            .await
    }
    pub async fn patch(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call(reqwest::Method::PATCH, path, token, Some(body), &[])
            .await
    }
    pub async fn delete(&self, path: &str, token: Option<&str>) -> Resp {
        self.call(reqwest::Method::DELETE, path, token, None, &[])
            .await
    }
    /// A request carrying a share link.
    pub async fn shared(
        &self,
        method: reqwest::Method,
        path: &str,
        link: &str,
        body: Option<Value>,
    ) -> Resp {
        self.call(method, path, None, body, &[("x-flagstone-share", link)])
            .await
    }
}
