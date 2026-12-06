//! Signing in through a real provider, Ory Hydra. `scripts/hydra-test.sh` starts Hydra and runs
//! this; it's ignored otherwise. The test is Hydra's login and consent app: it accepts whoever
//! the test says is signing in, and hands Hydra their email and groups for the ID token.

mod support;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Query, State};
use axum::response::Redirect;
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};
use support::{APP, Person, person, query_param};

struct Idp {
    admin: String,
    http: reqwest::Client,
    next: Mutex<Option<Person>>,
}

#[derive(Deserialize)]
struct Challenge {
    login_challenge: Option<String>,
    consent_challenge: Option<String>,
}

async fn login(State(idp): State<Arc<Idp>>, Query(q): Query<Challenge>) -> Redirect {
    let challenge = q.login_challenge.unwrap();
    let who = idp
        .next
        .lock()
        .unwrap()
        .clone()
        .expect("someone set to sign in");
    let r: Value = idp
        .http
        .put(format!(
            "{}/admin/oauth2/auth/requests/login/accept",
            idp.admin
        ))
        .query(&[("login_challenge", challenge)])
        .json(&json!({"subject": who.sub, "remember": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    Redirect::to(r["redirect_to"].as_str().expect("Hydra accepted the login"))
}

async fn consent(State(idp): State<Arc<Idp>>, Query(q): Query<Challenge>) -> Redirect {
    let challenge = q.consent_challenge.unwrap();
    let who = idp.next.lock().unwrap().clone().unwrap();
    let request: Value = idp
        .http
        .get(format!("{}/admin/oauth2/auth/requests/consent", idp.admin))
        .query(&[("consent_challenge", &challenge)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r: Value = idp
        .http
        .put(format!("{}/admin/oauth2/auth/requests/consent/accept", idp.admin))
        .query(&[("consent_challenge", &challenge)])
        .json(&json!({
            "grant_scope": request["requested_scope"],
            "grant_access_token_audience": request["requested_access_token_audience"],
            "remember": false,
            "session": {"id_token": {
                "email": who.email, "email_verified": who.email_verified, "name": who.name, "groups": who.groups,
            }},
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    Redirect::to(
        r["redirect_to"]
            .as_str()
            .expect("Hydra accepted the consent"),
    )
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} isn't set; run scripts/hydra-test.sh"))
}

#[tokio::test]
#[ignore = "needs Hydra: scripts/hydra-test.sh"]
async fn signs_in_through_hydra() {
    let public = env("FLAGSTONE_TEST_HYDRA_PUBLIC");
    let admin = env("FLAGSTONE_TEST_HYDRA_ADMIN");
    let login_port = env("FLAGSTONE_TEST_LOGIN_PORT");

    let idp = Arc::new(Idp {
        admin: admin.clone(),
        http: reqwest::Client::new(),
        next: Mutex::new(None),
    });
    let app = Router::new()
        .route("/login", get(login))
        .route("/consent", get(consent))
        .with_state(idp.clone());
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{login_port}"))
        .await
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let oidc = format!(
        "[[oidc]]\nid = \"hydra\"\nissuer = \"{public}\"\nclient_id = \"flagstone-e2e\"\nclient_secret_env = \"FLAGSTONE_TEST_HYDRA_SECRET\"\n"
    );
    let h = support::start_custom(support::COLLECTIONS, "", Some(&oidc)).await;

    // Register Flagstone with Hydra, now its callback address is known.
    let secret = env("FLAGSTONE_TEST_HYDRA_SECRET");
    let r = idp
        .http
        .post(format!("{admin}/admin/clients"))
        .json(&json!({
            "client_id": "flagstone-e2e",
            "client_secret": secret,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "scope": "openid email profile",
            "redirect_uris": [format!("{}/auth/callback", h.url)],
            "token_endpoint_auth_method": "client_secret_basic",
        }))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success(),
        "registering the client: {}",
        r.text().await.unwrap()
    );

    // A browser with a cookie jar: Hydra checks its CSRF cookies on the way back from login and consent.
    let browser = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let ana = person("ana", &["staff", "editors"]);
    *idp.next.lock().unwrap() = Some(ana.clone());
    let verifier = flagstone::tokens::new("verifier");
    let challenge = flagstone::tokens::s256(&verifier);
    let mut url = format!(
        "{}/auth/login?redirect_to={}&code_challenge={challenge}",
        h.url,
        url::form_urlencoded::byte_serialize(APP.as_bytes()).collect::<String>()
    );
    let mut hops = vec![];
    while !url.starts_with(APP) {
        assert!(hops.len() < 12, "too many redirects: {hops:#?}");
        let r = browser.get(&url).send().await.unwrap();
        assert!(
            r.status().is_redirection(),
            "{url} answered {}: {}",
            r.status(),
            r.text().await.unwrap()
        );
        let next = r.headers()["location"].to_str().unwrap().to_string();
        // Hydra sends relative redirects for its own pages.
        url = if next.starts_with('/') {
            format!("{}{next}", public.trim_end_matches('/'))
        } else {
            next
        };
        hops.push(url.clone());
    }
    let code = query_param(&url, "fs_code").unwrap_or_else(|| panic!("no fs_code: {hops:#?}"));
    let session = h
        .post(
            "/auth/exchange",
            None,
            json!({"code": code, "code_verifier": verifier}),
        )
        .await
        .ok(200);
    let token = session["token"].as_str().unwrap();
    let me = h.get("/auth/me", Some(token)).await.ok(200);
    assert_eq!(me["user"]["email"], "ana@example.com");
    assert_eq!(me["user"]["email_verified"], true);
    let groups: Vec<&str> = me["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    assert_eq!(groups, ["editors", "staff"]);
    let issuer: String = sqlx::query_scalar("select issuer from users")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(issuer.trim_end_matches('/'), public.trim_end_matches('/'));

    // The groups from Hydra count in the collection rules: decks' `write = ["group:editors"]`.
    let cols = h.get("/api/collections", Some(token)).await.ok(200);
    let decks = cols["collections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "decks")
        .unwrap();
    assert_eq!(decks["role"], "editor");
    let deck = h
        .post("/api/c/decks", Some(token), json!({"title": "made by ana"}))
        .await
        .ok(201);
    assert_eq!(deck["role"], "owner");
}
