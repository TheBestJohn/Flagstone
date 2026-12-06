//! A server of your own with Flagstone inside it: collections defined in code, Flagstone's API
//! under /fs, and a route of your own that uses its sign-in and access rules.
//!
//! ```sh
//! export DATABASE_URL=postgres://...  OIDC_ISSUER=https://id.example.com  OIDC_CLIENT_ID=...  OIDC_CLIENT_SECRET=...
//! cargo run -p flagstone --example custom_server
//! ```
//!
//! Register `http://127.0.0.1:8090/fs/auth/callback` with the provider. An app then signs in at
//! `/fs/auth/login`, and `GET /decks/issued` lists the issued decks the caller may read.

use flagstone::axum::extract::{FromRef, State};
use flagstone::axum::routing::get;
use flagstone::axum::{Json, Router};
use flagstone::config::{Collection, Config, Field, OidcProvider, Subject};
use flagstone::{ApiResult, Flagstone, ListQuery, Principal};
use serde_json::{Value, json};

#[derive(Clone)]
struct App {
    fs: Flagstone,
}

impl FromRef<App> for Flagstone {
    fn from_ref(app: &App) -> Flagstone {
        app.fs.clone()
    }
}

async fn issued(State(app): State<App>, p: Principal) -> ApiResult<Json<Value>> {
    let page = app
        .fs
        .records("decks")?
        .list(
            &p,
            &ListQuery::new().filter("status", "issued").sort("title"),
        )
        .await?;
    let titles: Vec<&Value> = page.items.iter().map(|r| &r.data()["title"]).collect();
    Ok(Json(json!({ "issued": titles })))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let env = |k: &str| std::env::var(k).map_err(|_| anyhow::anyhow!("set {k}"));
    let config = Config::new("http://127.0.0.1:8090/fs".parse()?)
        .allow_redirect("http://127.0.0.1:5173/".parse()?)
        .admin_group("flagstone-admins");
    let fs = Flagstone::builder(config)
        .provider(
            OidcProvider::new("main", env("OIDC_ISSUER")?.parse()?, env("OIDC_CLIENT_ID")?)
                .client_secret(env("OIDC_CLIENT_SECRET")?),
        )
        .collection(
            "decks",
            Collection::new()
                .describe("Slide decks")
                .field("title", Field::string().required().max_length(200))
                .field("status", Field::enumeration(["draft", "issued"]))
                .field("source", Field::text())
                .read([Subject::group("staff")])
                .write([Subject::group("presenters")])
                .create([Subject::group("presenters")]),
        )
        .database_url(&env("DATABASE_URL")?)
        .build()
        .await?;

    let app = Router::new()
        .route("/decks/issued", get(issued))
        .with_state(App { fs: fs.clone() })
        .nest("/fs", fs.router());
    flagstone::serve("127.0.0.1:8090".parse()?, app).await
}
