//! Sign-in and access-controlled storage for [axum](https://docs.rs/axum) apps.
//!
//! Flagstone handles what most apps need before their first feature: people signing in through an
//! OIDC provider or (with the `accounts` feature) with accounts of its own, records that only the
//! right people can see or change, their history, and an audit log. Mount it in your own axum
//! server, or run `flagstone-server` from a config file and call its REST API.
//!
//! ```no_run
//! use axum::{Json, Router, extract::State, routing::get};
//! use flagstone::config::{Collection, Config, Field, OidcProvider, Subject};
//! use flagstone::{ApiResult, Flagstone, ListQuery, Principal};
//!
//! # async fn run() -> anyhow::Result<()> {
//! let fs = Flagstone::builder(Config::new("http://127.0.0.1:8090/fs".parse()?))
//!     .provider(OidcProvider::new("main", "https://id.example.com".parse()?, "my-app"))
//!     .collection("documents", Collection::new()
//!         .field("title", Field::string().required())
//!         .field("status", Field::enumeration(["draft", "published"]))
//!         .read([Subject::group("staff")])
//!         .create([Subject::authenticated()]))
//!     .database_url(&std::env::var("DATABASE_URL")?)
//!     .build() // connects, migrates, makes the indexes
//!     .await?;
//!
//! // Your own route, under the same access rules as Flagstone's API.
//! async fn published(State(fs): State<Flagstone>, p: Principal) -> ApiResult<Json<serde_json::Value>> {
//!     let page = fs.records("documents")?.list(&p, &ListQuery::new().filter("status", "published")).await?;
//!     Ok(Json(serde_json::to_value(page).unwrap()))
//! }
//!
//! let app = Router::new()
//!     .route("/published", get(published))
//!     .with_state(fs.clone())
//!     .nest("/fs", fs.router()); // sign-in, the REST API, admin, health
//! flagstone::serve("127.0.0.1:8090".parse()?, app).await
//! # }
//! ```
//!
//! # Where things are
//!
//! | Module | Covers |
//! | --- | --- |
//! | [`config`] | The config file, or building it in code; collections and their fields |
//! | [`access`] | Roles, rules, grants, owners, parents and permissions |
//! | [`permissions`] | Permissions on your application's own resources and operations, such as deploying: tenants, inheritance, delegation |
//! | [`records`] | [`Records`]: everything you can do to a record, as a [`Principal`]; [`Tx`] for several at once |
//! | [`files`], [`search`] | Files in records, and full-text search |
//! | [`sharing`], [`teams`], [`keys`] | Grants and share links, teams that run themselves, people's own API keys |
//! | [`users`] | People and service accounts between sign-ins |
//! | `accounts` | With the `accounts` feature: Flagstone's own accounts, with passwords, passkeys (the `passkeys` feature), confirming emails, invites, and the `Mailer` that sends them (`SmtpMailer` with the `smtp` feature). Without it, the build has no password sign-in |
//! | [`principal`], [`browser`] | Who is asking: bearer tokens, share links, or a cookie on your own origin |
//! | [`jobs`], [`limits`], [`health`] | Background jobs and events, rate limits, health checks and metrics |
//! | [`api`] | The REST API, and signing in from an app |
//! | `testing` | Databases and sessions for your app's tests (the `testing` feature) |
//!
//! # Cargo features
//!
//! None are on by default.
//!
//! | Feature | Adds |
//! | --- | --- |
//! | `accounts` | Flagstone's own accounts: sign-up and sign-in with a password, invites, confirming emails and resetting passwords. Without it the build has no password sign-in, and `accounts.enabled = true` stops Flagstone at start-up, so a config can't add one beside your identity providers |
//! | `otel` | The `telemetry` module, which sets up `tracing` and sends traces, logs and HTTP request metrics to an OpenTelemetry collector over OTLP, when the standard `OTEL_*` variables name one |
//! | `passkeys` | Passkeys for those accounts. Turns on `accounts` |
//! | `smtp` | `SmtpMailer`, which sends the accounts' emails through `[smtp]`. Turns on `accounts` |
//! | `testing` | Helpers for your app's tests that can make a session for anyone: `[dev-dependencies]` only |
//!
//! `flagstone-server` turns on `accounts`, `passkeys` and `smtp` unless it's built with
//! `--no-default-features`.
//!
//! # Serving
//!
//! [`serve`] serves a router with client addresses, for the audit log, and stops cleanly on Ctrl-C or
//! SIGTERM. If you serve it yourself, use `into_make_service_with_connect_info::<SocketAddr>()`. When
//! you nest the routes under a path, `public_url` must include it. [`axum`] is the axum Flagstone is
//! built with.
//!
//! # Upgrading and backing up
//!
//! Back up before upgrading: **once a newer version has run its migrations, an older one won't start.**
//!
//! Back up the database first, then copy `files.dir` without its `tmp` folder. A file a record has
//! ever listed is never removed, so everything the database needs is still there. It can be done while
//! the app runs. Restore both, then call [`Flagstone::verify_files`] to check nothing is missing. Keep
//! your app's own tables in a schema of their own in the same database, and one backup covers both.
//!
//! # Testing your app
//!
//! Turn on the `testing` feature in `[dev-dependencies]` only: it can make a session for anyone.
//! `testing::database` makes an empty database, `testing::sign_in` signs someone in without a
//! provider, and [`Workers::run_due`] runs the jobs that are due.

pub mod access;
#[cfg(feature = "accounts")]
pub mod accounts;
pub mod api;
pub mod audit;
pub mod browser;
pub mod config;
pub mod db;
pub mod error;
pub mod files;
pub mod health;
pub mod jobs;
pub mod keys;
pub mod limits;
pub mod oidc;
#[cfg(feature = "passkeys")]
pub mod passkeys;
pub mod permissions;
pub mod principal;
pub mod records;
pub mod schema;
pub mod search;
pub mod sharing;
pub mod teams;
#[cfg(feature = "otel")]
pub mod telemetry;
#[cfg(feature = "testing")]
pub mod testing;
mod timestamps;
pub mod tokens;
pub mod users;

use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;

use anyhow::{Context, bail};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::from_fn_with_state;
use sqlx::PgPool;
use tower_http::cors::CorsLayer;

pub use crate::access::Role;
pub use crate::browser::Browser;
use crate::config::{Collection, Config, OidcProvider};
pub use crate::error::{ApiError, ApiResult};
pub use crate::files::{Attachment, FileCheck, FileEntry, Files};
pub use crate::jobs::{Event, Job, Jobs, NewJob, Workers};
pub use crate::limits::Limit;
pub use crate::principal::{Principal, SignedIn};
pub use crate::records::{ListQuery, Page, Record, Records, Tx};
pub use crate::sharing::{NewGrant, NewLink, Sharing};
pub use crate::teams::Teams;
pub use crate::users::{UserChange, UserInfo, Users};
pub use axum;

/// The mailer for Flagstone's own accounts, when it's built with them.
#[cfg(feature = "accounts")]
type MailerSlot = Option<Arc<dyn accounts::Mailer>>;
#[cfg(not(feature = "accounts"))]
type MailerSlot = ();

pub struct Inner {
    pub config: Config,
    pub db: PgPool,
    pub oidc: oidc::Providers,
    pub(crate) store: Option<files::Store>,
    pub(crate) counts: health::Counts,
    #[cfg(feature = "accounts")]
    pub(crate) mailer: Option<Arc<dyn accounts::Mailer>>,
    #[cfg(feature = "accounts")]
    pub(crate) password_work: accounts::PasswordWork,
    #[cfg(feature = "passkeys")]
    pub(crate) passkeys: Option<passkeys::Passkeys>,
    pub(crate) registry: permissions::Registry,
}

/// A running Flagstone: its config, database and identity providers. Cheap to clone; put it in
/// your app's state (implement `FromRef<YourState> for Flagstone`) and the extractors work there.
#[derive(Clone)]
pub struct Flagstone(Arc<Inner>);

impl Deref for Flagstone {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl Flagstone {
    /// Starts from a config, from a file ([`Config::load`]) or made in code ([`Config::new`]).
    pub fn builder(config: Config) -> Builder {
        Builder {
            config,
            collections: vec![],
            providers: vec![],
            pool: None,
            database_url: None,
            tidy: true,
            #[cfg(feature = "accounts")]
            mailer: None,
            resource_types: vec![],
            permissions: vec![],
        }
    }

    /// Validates the config and wraps an already prepared database without migrating it.
    /// [`Builder::build`] is usually what you want.
    pub fn new(config: Config, db: PgPool) -> anyhow::Result<Self> {
        #[cfg(feature = "accounts")]
        let mailer = accounts::mailer_from_config(&config)?;
        #[cfg(not(feature = "accounts"))]
        let mailer = ();
        Flagstone::assemble(config, db, mailer, permissions::Registry::default())
    }

    fn assemble(
        config: Config,
        db: PgPool,
        mailer: MailerSlot,
        registry: permissions::Registry,
    ) -> anyhow::Result<Self> {
        config.check()?;
        #[cfg(feature = "accounts")]
        if config.accounts.verify_email == Some(true) && mailer.is_none() {
            bail!("accounts.verify_email needs a mailer: [smtp], or Builder::mailer");
        }
        #[cfg(not(feature = "accounts"))]
        let () = mailer;
        let oidc = oidc::Providers::new(&config)?;
        let store = config.files.as_ref().map(files::Store::open).transpose()?;
        #[cfg(feature = "passkeys")]
        let passkeys = passkeys::Passkeys::new(&config)?;
        #[cfg(feature = "accounts")]
        let password_work = accounts::PasswordWork::new(config.accounts.password_workers);
        Ok(Flagstone(Arc::new(Inner {
            config,
            db,
            oidc,
            store,
            counts: health::Counts::default(),
            #[cfg(feature = "accounts")]
            mailer,
            #[cfg(feature = "accounts")]
            password_work,
            #[cfg(feature = "passkeys")]
            passkeys,
            registry,
        })))
    }

    pub fn collection(&self, name: &str) -> ApiResult<&Collection> {
        self.config.collections.get(name).ok_or(ApiError::NotFound)
    }

    /// Records in one collection, for your own handlers. Every call takes the [`Principal`] it
    /// acts for and applies the same access rules as the REST API.
    pub fn records<'a>(&'a self, collection: &'a str) -> ApiResult<Records<'a>> {
        Records::new(self, collection)
    }

    /// Uploading files, to list in records' `files` fields. Not found if the config has no
    /// `files`. Read them with [`Records::file`].
    pub fn files(&self) -> ApiResult<Files<'_>> {
        Files::new(self)
    }

    /// Teams: groups that their own managers run.
    pub fn teams(&self) -> Teams<'_> {
        Teams::new(self)
    }

    /// People's own API keys.
    pub fn keys(&self) -> keys::Keys<'_> {
        keys::Keys::new(self)
    }

    /// Who a key made for one of these audiences belongs to, and which audience. Nothing else is
    /// accepted: not a session, an ordinary API key, or a key for another audience.
    pub async fn authenticate_key(
        &self,
        token: &str,
        audiences: &[&str],
        ip: Option<String>,
    ) -> ApiResult<(Principal, String)> {
        principal::authenticate_key(self, token, audiences, ip).await
    }

    /// Who some credentials belong to, for a server that takes them from somewhere the
    /// [`Principal`] extractor doesn't look, such as a cookie. `token` is a session's or API
    /// key's, `share` a share link's. One that isn't valid is [`ApiError::Unauthorized`].
    ///
    /// A browser sends cookies with requests other sites make, so check where any request that
    /// changes something came from.
    pub async fn authenticate(
        &self,
        token: Option<&str>,
        share: Option<&str>,
        ip: Option<String>,
    ) -> ApiResult<Principal> {
        principal::authenticate(self, token, share, ip).await
    }

    /// People and service accounts, for Flagstone admins and your own code.
    pub fn users(&self) -> Users<'_> {
        Users::new(self)
    }

    /// The audit log, newest first. For Flagstone admins, and your own code as
    /// [`Principal::system`].
    pub async fn audit(
        &self,
        p: &Principal,
        query: &audit::AuditQuery,
    ) -> ApiResult<Vec<audit::AuditRow>> {
        p.require_admin_or_system()?;
        Ok(audit::read(&self.db, query).await?)
    }

    /// Whether the database and the files folder can be used, within a few seconds. If not,
    /// it's [`ApiError::Unavailable`], and the log says why.
    pub async fn ready(&self) -> ApiResult<()> {
        health::check(self).await
    }

    /// The metrics, in Prometheus's text format, to put with your own. Whoever asks isn't checked.
    pub async fn metrics(&self) -> ApiResult<String> {
        health::write(self).await
    }

    /// Adding background jobs. [`Workers`] run them.
    pub fn jobs(&self) -> Jobs<'_> {
        Jobs::new(self)
    }

    /// Adds an entry to the audit log, with the changes in the transaction, and gives it to the
    /// event handlers for its action. The action has to start with `app.`, so that it can't pass
    /// for one of Flagstone's. Who may do this, and what they can see in it, is up to you.
    pub async fn record_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        entry: audit::Entry<'_>,
    ) -> ApiResult<()> {
        if !entry.action.starts_with("app.") {
            return Err(anyhow::anyhow!("{:?} should start with app.", entry.action).into());
        }
        audit::write(tx.start()?, p, entry).await?;
        tx.wrote();
        Ok(())
    }

    /// Counts one use of something against a limit, or refuses it with [`ApiError::TooMany`], a 429
    /// that says when to try again. Each `key` has its own count, such as a user's id, or
    /// [`limits::address`] for a [`Principal`]'s `ip`. Only a hash of it is kept. `name` is what's
    /// limited, and shouldn't start with `fs:`. It counts even if what it's for then fails. Don't
    /// call it while you have a [`Tx`], as it needs a connection of its own.
    pub async fn limit(&self, name: &str, key: &str, limit: Limit) -> ApiResult<()> {
        limits::take(&self.db, name, key, limit).await
    }

    /// Reads every file that a record lists, or ever has, and checks its size and SHA-256. Run it
    /// after restoring a backup, or now and then to find damage. It can take a while. It finds
    /// nothing wrong if there are no files because the config has no `[files]`.
    pub async fn verify_files(&self) -> anyhow::Result<files::FileCheck> {
        files::verify(self).await
    }

    /// Starts a transaction, for changes that must all happen or not at all. Use it with the
    /// `_in` methods of [`Records`], on any of the collections, then [`Tx::commit`] it.
    /// Dropping it undoes everything.
    pub async fn begin(&self) -> ApiResult<Tx> {
        Tx::begin(self).await
    }

    /// Every route: sign-in (`/auth`), the collections (`/api`), admin (`/admin`), and health
    /// (`/healthz`, `/readyz` and `/metrics`).
    /// Merge it into your router, or nest it under a path that `server.public_url` includes.
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(api::routes())
    }

    /// Just `/auth`: sign-in, for an app that keeps its own data but wants Flagstone's sessions.
    pub fn auth_router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(api::auth_routes())
    }

    /// `/auth/browser`: cookie sessions, for a host whose own pages are on this origin (see
    /// [`browser`]). It needs [`Flagstone::auth_router`] (or [`Flagstone::router`]) beside it.
    pub fn browser_router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(browser::routes())
    }

    /// Just `/api`: the collections, grants and share links.
    pub fn api_router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(api::collection_routes())
    }

    /// Just `/admin`.
    pub fn admin_router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(api::admin::routes())
    }

    /// `/healthz`, `/readyz` and `/metrics` (see [`health`]).
    pub fn health_router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(health::routes())
    }

    fn finish<S: Clone + Send + Sync + 'static>(&self, routes: Router<Flagstone>) -> Router<S> {
        let mut app = routes
            .layer(DefaultBodyLimit::max(self.config.server.max_body_bytes))
            .route_layer(from_fn_with_state(self.clone(), api::records::keep_out));
        let limits = &self.config.limits;
        if limits.sign_in.is_some() || limits.requests.is_some() {
            app = app.route_layer(from_fn_with_state(self.clone(), limits::apply));
        }
        app = app.route_layer(from_fn_with_state(self.clone(), health::count));
        let origins: Vec<HeaderValue> = self
            .config
            .server
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o.trim_end_matches('/')).ok())
            .collect();
        if !origins.is_empty() {
            app = app.layer(
                CorsLayer::new()
                    .allow_origin(origins)
                    .allow_methods([
                        Method::GET,
                        Method::POST,
                        Method::PUT,
                        Method::PATCH,
                        Method::DELETE,
                    ])
                    .allow_headers([
                        header::AUTHORIZATION,
                        header::CONTENT_TYPE,
                        header::IF_MATCH,
                        HeaderName::from_static("x-flagstone-share"),
                    ])
                    .expose_headers([header::ETAG, header::LOCATION, header::RETRY_AFTER]),
            );
        }
        app.with_state(self.clone())
    }
}

/// Puts a [`Flagstone`] together: collections and providers from code beside the config's, the
/// database, then migrations and indexes.
pub struct Builder {
    config: Config,
    collections: Vec<(String, Collection)>,
    providers: Vec<OidcProvider>,
    pool: Option<PgPool>,
    database_url: Option<String>,
    tidy: bool,
    #[cfg(feature = "accounts")]
    mailer: Option<Arc<dyn accounts::Mailer>>,
    resource_types: Vec<permissions::ResourceType>,
    permissions: Vec<permissions::PermissionDef>,
}

impl Builder {
    /// Declares a type of your application's resources (see [`permissions`]).
    pub fn resource_type(mut self, resource_type: permissions::ResourceType) -> Self {
        self.resource_types.push(resource_type);
        self
    }

    /// Declares a permission your application checks (see [`permissions`]).
    pub fn permission(mut self, permission: permissions::PermissionDef) -> Self {
        self.permissions.push(permission);
        self
    }

    /// Declares the resource type of a `#[derive(Resource)]` type. One that needs a resolver
    /// goes through [`resource_type`](Self::resource_type) instead:
    /// `.resource_type(Project::resource_type().resolver(...))`.
    pub fn asset<A: permissions::Asset>(self) -> Self {
        self.resource_type(A::resource_type())
    }

    /// Declares a permission defined as a type, with [`permissions::Permission`].
    pub fn declare<P: permissions::Permission>(self) -> Self {
        self.permission(P::definition())
    }

    /// Sends the emails for Flagstone's own accounts (see [`accounts`]), in place of `[smtp]`.
    #[cfg(feature = "accounts")]
    pub fn mailer(mut self, mailer: impl accounts::Mailer) -> Self {
        self.mailer = Some(Arc::new(mailer));
        self
    }

    /// Adds a collection defined in code. A name already in the config is an error at build.
    pub fn collection(mut self, name: impl Into<String>, collection: Collection) -> Self {
        self.collections.push((name.into(), collection));
        self
    }

    /// Adds an identity provider defined in code.
    pub fn provider(mut self, provider: OidcProvider) -> Self {
        self.providers.push(provider);
        self
    }

    /// Uses this pool, rather than connecting with the URL in `database.url_env`.
    pub fn pool(mut self, pool: PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Connects to this database, rather than the URL in `database.url_env`.
    pub fn database_url(mut self, url: &str) -> Self {
        self.database_url = Some(url.to_string());
        self
    }

    /// Whether to clear out expired sign-ins and sessions, and files no record ever listed, every
    /// ten minutes (on by default).
    pub fn tidy(mut self, on: bool) -> Self {
        self.tidy = on;
        self
    }

    /// The config with everything added in code, checked.
    pub fn config(&self) -> anyhow::Result<Config> {
        let mut config = self.config.clone();
        for (name, c) in &self.collections {
            if config.collections.insert(name.clone(), c.clone()).is_some() {
                bail!(
                    "collection {name} is defined twice (in the config and in code, or twice in code)"
                );
            }
        }
        config.oidc.extend(self.providers.iter().cloned());
        config.check()?;
        Ok(config)
    }

    /// Connects, runs the migrations and makes the collection indexes match.
    pub async fn build(self) -> anyhow::Result<Flagstone> {
        let config = self.config()?;
        let registry = permissions::Registry::new(self.resource_types, self.permissions)?;
        for w in config.check()? {
            tracing::warn!("{w}");
        }
        let pool = match (self.pool, &self.database_url) {
            (Some(p), _) => p,
            (None, Some(url)) => sqlx::postgres::PgPoolOptions::new()
                .max_connections(config.database.max_connections)
                .connect(url)
                .await
                .context("connecting to the database")?,
            (None, None) => db::connect(&config).await?,
        };
        prepare(&config, &pool).await?;
        if self.tidy {
            db::spawn_tidy(pool.clone(), config.clone());
        }
        #[cfg(feature = "accounts")]
        let mailer = match self.mailer {
            Some(m) => Some(m),
            None => accounts::mailer_from_config(&config)?,
        };
        #[cfg(not(feature = "accounts"))]
        let mailer = ();
        let fs = Flagstone::assemble(config, pool, mailer, registry)?;
        if self.tidy && fs.store.is_some() {
            files::spawn_tidy(fs.clone());
        }
        Ok(fs)
    }
}

/// Migrations, the collection indexes and the search words: everything the database needs before serving.
pub async fn prepare(config: &Config, pool: &PgPool) -> anyhow::Result<()> {
    db::migrate(pool).await?;
    let changes = db::sync_indexes(pool, config).await?;
    for name in &changes.created {
        tracing::info!(index = name, "created index");
    }
    for name in &changes.dropped {
        tracing::info!(index = name, "dropped index no longer in the config");
    }
    let made = search::refresh(pool, config)
        .await
        .context("updating the search words")?;
    if made > 0 {
        tracing::info!(records = made, "updated search words");
    }
    Ok(())
}

/// Serves a router with what Flagstone wants: client addresses (for the audit log) and a clean
/// stop on Ctrl-C or SIGTERM.
pub async fn serve(listen: SocketAddr, app: Router) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("listening on {listen}"))?;
    tracing::info!(%listen, "serving");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down");
}
