//! Flagstone inside another axum server: collections defined in code, Flagstone mounted under
//! `/fs`, and the host's own routes using its extractors and records with the same access rules.

mod support;

use axum::extract::{FromRef, Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use flagstone::config::{Collection, Config, Field, Subject};
use flagstone::{ApiResult, Flagstone, ListQuery, Principal, SignedIn};
use serde::Deserialize;
use serde_json::{Value, json};
use support::{Harness, person};
use uuid::Uuid;

/// The host's own state, with Flagstone in it.
#[derive(Clone)]
struct App {
    fs: Flagstone,
    name: &'static str,
}

impl FromRef<App> for Flagstone {
    fn from_ref(app: &App) -> Flagstone {
        app.fs.clone()
    }
}

#[derive(Deserialize)]
struct Task {
    title: String,
    done: Option<bool>,
}

fn tasks() -> Collection {
    Collection::new()
        .describe("To-dos, private to whoever made them")
        .field("title", Field::string().required().max_length(100))
        .field("done", Field::boolean())
        .field("priority", Field::integer().min(1.0).max(5.0).indexed())
        .create([Subject::authenticated()])
}

async fn hello(State(app): State<App>, who: SignedIn) -> String {
    format!(
        "{} says hello to {}",
        app.name,
        who.user.as_ref().unwrap().email.as_deref().unwrap_or("?")
    )
}

/// A feature of the host's own: finishing a task. Flagstone decides who may.
async fn finish(
    State(app): State<App>,
    p: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let rec = app
        .fs
        .records("tasks")?
        .patch(&p, id, json!({"done": true}), None)
        .await?;
    let task: Task = rec.data_as().map_err(anyhow::Error::from)?;
    Ok(Json(
        json!({"title": task.title, "done": task.done, "revision": rec.revision()}),
    ))
}

async fn open(State(app): State<App>, p: Principal) -> ApiResult<Json<Value>> {
    let page = app
        .fs
        .records("tasks")?
        .list(&p, &ListQuery::new().filter("done", false).sort("priority"))
        .await?;
    let titles: Vec<Value> = page
        .items
        .iter()
        .map(|r| r.data()["title"].clone())
        .collect();
    Ok(Json(json!(titles)))
}

/// Server-side work with no one signed in: the system principal.
async fn seed(State(app): State<App>) -> ApiResult<Json<Value>> {
    let rec = app
        .fs
        .records("tasks")?
        .create(&Principal::system(), json!({"title": "made by the server"}))
        .await?;
    Ok(Json(json!({"id": rec.id(), "owner": rec.row.owner_id})))
}

async fn host() -> Harness {
    support::start_host(
        support::COLLECTIONS,
        "",
        None,
        "/fs",
        |b| b.collection("tasks", tasks()),
        |fs| {
            Router::new()
                .route("/hello", get(hello))
                .route("/tasks/open", get(open))
                .route("/tasks/{id}/finish", post(finish))
                .route("/seed", post(seed))
                .with_state(App {
                    fs: fs.clone(),
                    name: "host",
                })
                .nest("/fs", fs.router())
        },
    )
    .await
}

#[tokio::test]
async fn a_host_mounts_flagstone_and_uses_its_access_rules() {
    let h = host().await;
    // Signing in goes through the nested routes: the callback is under /fs.
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    assert_eq!(
        h.get("/auth/me", Some(&ann)).await.ok(200)["user"]["email"],
        "ann@example.com"
    );

    let r = h
        .http
        .get(format!("{}/hello", h.root))
        .bearer_auth(&ann)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.text().await.unwrap(),
        "host says hello to ann@example.com"
    );
    let r = h
        .http
        .get(format!("{}/hello", h.root))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "SignedIn turns anonymous callers away");

    // Collections defined in code work through the REST API like the TOML ones.
    let mut ids = vec![];
    for (title, priority) in [
        ("write the brief", 2),
        ("book the room", 1),
        ("send the deck", 3),
    ] {
        let rec = h
            .post(
                "/api/c/tasks",
                Some(&ann),
                json!({"title": title, "priority": priority, "done": false}),
            )
            .await
            .ok(201);
        ids.push(rec["id"].as_str().unwrap().to_string());
    }
    assert_eq!(
        h.post(
            "/api/c/tasks",
            Some(&ann),
            json!({"title": "x", "priority": 9})
        )
        .await
        .status,
        422
    );
    let loc = h
        .post("/api/c/tasks", Some(&ann), json!({"title": "where"}))
        .await
        .headers["location"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        loc.starts_with(&format!("{}/api/c/tasks/", h.url)),
        "Location carries the /fs prefix: {loc}"
    );

    // The host's own route acts for the caller, with Flagstone's rules.
    let finish = |id: &str, token: &str| {
        h.http
            .post(format!("{}/tasks/{id}/finish", h.root))
            .bearer_auth(token.to_string())
            .send()
    };
    let r = finish(&ids[1], &ann).await.unwrap();
    assert_eq!(r.status(), 200);
    let done: Value = r.json().await.unwrap();
    assert_eq!(
        done,
        json!({"title": "book the room", "done": true, "revision": 2})
    );
    assert_eq!(
        finish(&ids[0], &ben).await.unwrap().status(),
        404,
        "ben can't see ann's task"
    );

    // Filters and sorts from the host's code: ann's open tasks by priority. "where" has no done
    // field, so `done = false` doesn't match it.
    let r = h
        .http
        .get(format!("{}/tasks/open", h.root))
        .bearer_auth(&ann)
        .send()
        .await
        .unwrap();
    let open: Value = r.json().await.unwrap();
    assert_eq!(open, json!(["write the brief", "send the deck"]));
}

#[tokio::test]
async fn the_system_principal_works_without_anyone_signed_in() {
    let h = host().await;
    let r = h
        .http
        .post(format!("{}/seed", h.root))
        .send()
        .await
        .unwrap();
    let made: Value = r.json().await.unwrap();
    assert!(made["owner"].is_null());
    let id = made["id"].as_str().unwrap();
    let ann = h.sign_in(person("ann", &[])).await;
    assert_eq!(
        h.get(&format!("/api/c/tasks/{id}"), Some(&ann))
            .await
            .status,
        404
    );
    let admin = h.sign_in(person("admin", &[])).await;
    assert_eq!(
        h.get(&format!("/api/c/tasks/{id}"), Some(&admin))
            .await
            .ok(200)["data"]["title"],
        "made by the server"
    );
    let log = h
        .get(&format!("/admin/audit?record_id={id}"), Some(&admin))
        .await
        .ok(200);
    assert_eq!(log["entries"][0]["actor"], "system");
    // Records are reachable from Rust directly too.
    let rec =
        h.fs.records("tasks")
            .unwrap()
            .get(&Principal::system(), id.parse().unwrap())
            .await
            .unwrap();
    assert_eq!(rec.data()["title"], "made by the server");
    assert_eq!(
        h.fs.records("tasks")
            .unwrap()
            .get(&Principal::anonymous(), rec.id())
            .await
            .unwrap_err()
            .to_string(),
        "not found"
    );
}

#[tokio::test]
async fn mounting_only_sign_in() {
    let h = support::start_host(
        support::COLLECTIONS,
        "",
        None,
        "/fs",
        |b| b,
        |fs| Router::new().nest("/fs", fs.auth_router()),
    )
    .await;
    let t = h.sign_in(person("cy", &[])).await;
    assert_eq!(h.get("/auth/me", Some(&t)).await.status, 200);
    assert_eq!(h.get("/api/collections", Some(&t)).await.status, 404);
    assert_eq!(h.get("/admin/users", Some(&t)).await.status, 404);
}

#[test]
fn a_collection_cant_be_defined_twice() {
    let config = Config::parse(&format!(
        "[server]\npublic_url = \"http://127.0.0.1:1\"\n{}",
        support::COLLECTIONS
    ))
    .unwrap();
    let err = Flagstone::builder(config.clone())
        .collection("decks", tasks())
        .config()
        .unwrap_err()
        .to_string();
    assert!(err.contains("decks is defined twice"), "{err}");
    let bad = Flagstone::builder(config)
        .collection("Bad-Name", tasks())
        .config()
        .unwrap_err();
    assert!(
        format!("{bad:#}").contains("names are"),
        "code-defined collections are checked like TOML ones"
    );
    let code_only = Flagstone::builder(Config::new("http://127.0.0.1:1".parse().unwrap()))
        .collection("tasks", tasks())
        .provider(
            flagstone::config::OidcProvider::new(
                "id",
                "https://id.example".parse().unwrap(),
                "app",
            )
            .client_secret("s"),
        )
        .config()
        .unwrap();
    assert_eq!(code_only.collections["tasks"].fields.len(), 3);
    assert_eq!(code_only.oidc.len(), 1);
}

#[tokio::test]
async fn a_prepared_database_still_requires_valid_configuration() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused")
        .unwrap();
    let mut config = Config::new("http://localhost".parse().unwrap());
    config.oidc = ["first", "second"]
        .into_iter()
        .map(|id| {
            flagstone::config::OidcProvider::new(
                id,
                format!("https://{id}.example").parse().unwrap(),
                "app",
            )
        })
        .collect();
    let error = Flagstone::new(config, pool.clone())
        .err()
        .expect("overlapping provider namespaces must be rejected");
    assert!(error.to_string().contains("group_prefix"), "{error}");
    for workers in [0, 65] {
        let mut config = Config::new("http://localhost".parse().unwrap());
        config.accounts.password_workers = workers;
        let error = Flagstone::new(config, pool.clone())
            .err()
            .expect("invalid password-work bounds must be rejected");
        assert!(error.to_string().contains("password_workers"), "{error}");
    }
}

#[tokio::test]
async fn jiff_timestamps_round_trip_through_postgres() {
    use jiff::Timestamp;
    use jiff_sqlx::ToSqlx;
    let base = std::env::var("FLAGSTONE_TEST_DATABASE_URL").unwrap();
    let db = flagstone::testing::database(&base, 1).await.unwrap();
    let config = Config::new("http://localhost".parse().unwrap());
    flagstone::db::migrate(&db).await.unwrap();
    let fs = Flagstone::new(config, db.clone()).unwrap();
    let principal = Principal::system();
    let user = flagstone::api::admin::create_service_account(&db, "timestamp-test", false)
        .await
        .unwrap();
    for input in [
        "2027-01-01T00:00:00.123456Z",
        "1969-12-31T23:59:59.123456Z",
        "2000-01-01T01:30:00+01:30",
    ] {
        let at: Timestamp = input.parse().unwrap();
        let row: (jiff_sqlx::Timestamp,) = sqlx::query_as("select $1::timestamptz")
            .bind(at.to_sqlx())
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(row.0.to_jiff(), at);
    }
    // Catalog names are quoted before removal, including embedded double quotes.
    sqlx::query("create index \"fs_odd\"\"name\" on records (created_at)")
        .execute(&db)
        .await
        .unwrap();
    let changes = flagstone::db::sync_indexes(&db, &fs.config).await.unwrap();
    assert!(changes.dropped.iter().any(|name| name == "fs_odd\"name"));
    // Public row types exercise SQLx's nullable conversion for both some and null.
    let expiry: Timestamp = "2090-01-01T00:00:00.123456Z".parse().unwrap();
    flagstone::api::admin::issue_api_key(&db, user, "dated", Some(expiry), None)
        .await
        .unwrap();
    flagstone::api::admin::issue_api_key(&db, user, "permanent", None, None)
        .await
        .unwrap();
    let keys = fs.users().details(&principal, user).await.unwrap().keys;
    assert_eq!(
        keys.iter().find(|k| k.name == "dated").unwrap().expires_at,
        Some(expiry)
    );
    assert!(
        keys.iter()
            .find(|k| k.name == "permanent")
            .unwrap()
            .expires_at
            .is_none()
    );
}
