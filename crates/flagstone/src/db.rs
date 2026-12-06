//! The database: connecting, Flagstone's own migrations, and the per-collection indexes, which
//! are made from the config each start rather than by migrations.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, bail};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::config::Config;

pub async fn connect(config: &Config) -> anyhow::Result<PgPool> {
    let env = &config.database.url_env;
    let url = std::env::var(env).with_context(|| format!("set {env} to the Postgres URL"))?;
    PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&url)
        .await
        .with_context(|| format!("connecting to the database in {env}"))
}

pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .context("running migrations")?;
    Ok(())
}

/// The indexes the config asks for: per collection, a GIN index on its data for equality filters,
/// plus one btree index per `indexed` field and one unique index per `unique` field. Live records only.
pub fn wanted_indexes(config: &Config) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (c, coll) in &config.collections {
        // Names were checked by valid_name: lowercase letters, digits and _, so safe to inline.
        let only = format!("where collection = '{c}' and deleted_at is null");
        let name = format!("fs_{c}__data");
        out.insert(
            name.clone(),
            format!("create index {name} on records using gin (data jsonb_path_ops) {only}"),
        );
        for (f, field) in &coll.fields {
            if field.indexed {
                let name = format!("fs_{c}__{f}__idx");
                out.insert(
                    name.clone(),
                    format!("create index {name} on records ((data -> '{f}'), id) {only}"),
                );
            }
            if field.unique {
                let name = format!("fs_{c}__{f}__uniq");
                out.insert(
                    name.clone(),
                    format!("create unique index {name} on records ((data -> '{f}')) {only}"),
                );
            }
        }
    }
    out
}

#[derive(Debug, Default)]
pub struct IndexChanges {
    pub created: Vec<String>,
    pub dropped: Vec<String>,
}

/// Makes the database's collection indexes match the config. Dropping an index never loses data;
/// a unique index that can't be made (two records share a value) stops start-up and says which.
pub async fn sync_indexes(pool: &PgPool, config: &Config) -> anyhow::Result<IndexChanges> {
    config.check()?;
    let wanted = wanted_indexes(config);
    let have: Vec<String> = sqlx::query_scalar(
        r"select indexname::text from pg_indexes
          where schemaname = current_schema() and tablename = 'records' and indexname like 'fs\_%'",
    )
    .fetch_all(pool)
    .await?;
    let mut changes = IndexChanges::default();
    for name in &have {
        if !wanted.contains_key(name) {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "drop index if exists \"{}\"",
                name.replace('"', "\"\"")
            )))
            .execute(pool)
            .await?;
            changes.dropped.push(name.clone());
        }
    }
    for (name, sql) in &wanted {
        if have.contains(name) {
            continue;
        }
        if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .execute(pool)
            .await
        {
            if let Some((c, f)) = name
                .strip_suffix("__uniq")
                .and_then(|n| n.strip_prefix("fs_"))
                .and_then(|n| n.split_once("__"))
                && matches!(&e, sqlx::Error::Database(d) if d.code().as_deref() == Some("23505"))
            {
                bail!(
                    "can't make {c}.{f} unique: some live records share a value. Find them with \
                         select data->'{f}', count(*) from records where collection = '{c}' and deleted_at is null \
                         group by 1 having count(*) > 1"
                );
            }
            return Err(e).with_context(|| format!("creating index {name}"));
        }
        changes.created.push(name.clone());
    }
    Ok(changes)
}

/// Clears out sign-ins that never finished, used codes, long-expired sessions, expired account
/// links and passkey sign-ins, failed jobs over 30 days old, and unused limits.
pub async fn tidy(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::query("delete from login_states where created_at < now() - interval '15 minutes'")
        .execute(pool)
        .await?;
    sqlx::query("delete from account_tokens where expires_at < now()")
        .execute(pool)
        .await?;
    sqlx::query("delete from passkey_ceremonies where expires_at < now()")
        .execute(pool)
        .await?;
    sqlx::query("delete from exchange_codes where expires_at < now()")
        .execute(pool)
        .await?;
    sqlx::query("delete from sessions where expires_at < now() - interval '7 days'")
        .execute(pool)
        .await?;
    crate::limits::tidy(pool).await?;
    sqlx::query("delete from jobs where failed_at < now() - interval '30 days'")
        .execute(pool)
        .await?;
    Ok(())
}

pub fn spawn_tidy(pool: PgPool, config: Config) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(600));
        loop {
            every.tick().await;
            if let Err(e) = tidy(&pool).await {
                tracing::warn!(error = format!("{e:#}"), "tidying the database failed");
            }
            if let Err(e) = crate::search::refresh(&pool, &config).await {
                tracing::warn!(error = format!("{e:#}"), "updating the search words failed");
            }
        }
    });
}
