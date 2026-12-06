//! For your app's tests: a database for each one, and people who are signed in without a provider.
//! Only with the `testing` feature. Turn it on in `[dev-dependencies]` and never in
//! `[dependencies]`, as it makes sessions for anyone.
//!
//! ```no_run
//! # async fn test() -> anyhow::Result<()> {
//! use flagstone::{Flagstone, config::Config, testing};
//!
//! let db = testing::database(&std::env::var("TEST_DATABASE_URL")?, 1).await?;
//! let fs = Flagstone::builder(Config::new("http://127.0.0.1".parse()?))
//!     .pool(db)
//!     .tidy(false)
//!     .build()
//!     .await?;
//! let ann = testing::sign_in(&fs, "ann@example.com", &["staff"]).await?;
//! // `ann.principal` is for your functions, and `ann.token` is for requests.
//! # Ok(())
//! # }
//! ```
//!
//! To run background jobs in a test, use [`Workers::run_due`](crate::Workers::run_due).

use anyhow::Context;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

use crate::principal::Principal;
use crate::{Flagstone, tokens, users};

/// Makes an empty database on this server, for one test. It isn't removed, so use a throwaway
/// server. With one connection, anything that needs a second while a [`Tx`](crate::Tx) is open
/// fails, after 5 seconds. In production, that's a deadlock when the pool is busy.
pub async fn database(server: &str, connections: u32) -> anyhow::Result<PgPool> {
    let options: PgConnectOptions = server.parse().context("the test server's URL")?;
    let name = format!("test_{}", Uuid::new_v4().simple());
    let mut conn = PgConnection::connect_with(&options).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("create database {name}")))
        .execute(&mut conn)
        .await?;
    conn.close().await?;
    Ok(PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(options.database(&name))
        .await?)
}

/// Someone signed in by [`sign_in`].
#[derive(Debug, Clone)]
pub struct Person {
    pub principal: Principal,
    /// Their session, for `Authorization: Bearer`.
    pub token: String,
}

/// Signs someone in, as a provider that had verified their email and gave these groups would.
/// Signing in again with the same email is the same person, with these groups instead. The
/// config decides whether they're an admin, as usual.
pub async fn sign_in(fs: &Flagstone, email: &str, groups: &[&str]) -> anyhow::Result<Person> {
    let token = tokens::new(tokens::SESSION);
    let groups: Vec<crate::oidc::ProviderGroup> = groups
        .iter()
        .map(|g| crate::oidc::ProviderGroup::named(None, g))
        .collect();
    let mut tx = fs.db.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "insert into users (id, kind, issuer, subject, email, email_verified, name, last_seen_at)
         values ($1, 'person', 'test', $2, $2, true, split_part($2, '@', 1), now())
         on conflict (issuer, subject) do update set last_seen_at = now()
         returning id",
    )
    .bind(Uuid::now_v7())
    .bind(email)
    .fetch_one(&mut *tx)
    .await?;
    let put = users::put_groups(&mut tx, id, "test", &groups).await?;
    anyhow::ensure!(
        put.refused.is_empty(),
        "these names belong to something else: {:?}",
        put.refused
    );
    sqlx::query(
        "insert into sessions (id, token_hash, user_id, provider, expires_at)
         values ($1, $2, $3, 'test', now() + interval '1 hour')",
    )
    .bind(Uuid::now_v7())
    .bind(tokens::hash(&token))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let principal = fs.authenticate(Some(&token), None, None).await?;
    Ok(Person { principal, token })
}
