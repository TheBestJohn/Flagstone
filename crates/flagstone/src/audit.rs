//! The audit log: one row per change, written in the same transaction as the change. Handlers for
//! that kind of change (see [`crate::jobs`]) each get a job, in that transaction too.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgExecutor, PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::principal::Principal;

pub struct Entry<'a> {
    pub action: &'a str,
    pub collection: Option<&'a str>,
    pub record_id: Option<Uuid>,
    pub detail: Value,
}

impl<'a> Entry<'a> {
    pub fn new(action: &'a str) -> Self {
        Entry {
            action,
            collection: None,
            record_id: None,
            detail: Value::Object(Default::default()),
        }
    }
    pub fn on(mut self, collection: &'a str, record_id: Option<Uuid>) -> Self {
        self.collection = Some(collection);
        self.record_id = record_id;
        self
    }
    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }
}

/// Which entries to read, newest first. Those that are `None` don't matter.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    /// Up to 1000. 100 if it isn't set.
    pub limit: Option<i64>,
    /// Entries older than this id, to page back.
    pub before: Option<i64>,
    pub action: Option<String>,
    pub collection: Option<String>,
    pub record_id: Option<Uuid>,
    pub actor_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AuditRow {
    pub id: i64,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub at: Timestamp,
    pub actor_id: Option<Uuid>,
    pub actor: String,
    pub action: String,
    pub collection: Option<String>,
    pub record_id: Option<Uuid>,
    pub detail: Value,
    pub ip: Option<String>,
}

pub(crate) async fn read(db: &PgPool, q: &AuditQuery) -> Result<Vec<AuditRow>, sqlx::Error> {
    let mut b: QueryBuilder<Postgres> = QueryBuilder::new(
        "select id, at, actor_id, actor, action, collection, record_id, detail, ip from audit where true",
    );
    if let Some(v) = q.before {
        b.push(" and id < ").push_bind(v);
    }
    if let Some(v) = &q.action {
        b.push(" and action = ").push_bind(v.clone());
    }
    if let Some(v) = &q.collection {
        b.push(" and collection = ").push_bind(v.clone());
    }
    if let Some(v) = q.record_id {
        b.push(" and record_id = ").push_bind(v);
    }
    if let Some(v) = q.actor_id {
        b.push(" and actor_id = ").push_bind(v);
    }
    b.push(" order by id desc limit ")
        .push_bind(q.limit.unwrap_or(100).clamp(1, 1000));
    b.build_query_as().fetch_all(db).await
}

pub async fn write<'e, E: PgExecutor<'e>>(
    db: E,
    p: &Principal,
    e: Entry<'_>,
) -> Result<(), sqlx::Error> {
    write_as(db, p.user_id(), &p.label(), p.ip.as_deref(), e).await
}

pub async fn write_as<'e, E: PgExecutor<'e>>(
    db: E,
    actor_id: Option<Uuid>,
    actor: &str,
    ip: Option<&str>,
    e: Entry<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "with entry as (
           insert into audit (actor_id, actor, action, collection, record_id, detail, ip)
           values ($1, $2, $3, $4, $5, $6, $7)
           returning id, at, actor_id, action, collection, record_id, detail)
         insert into jobs (id, kind, payload, max_attempts)
         select gen_random_uuid(), 'on:' || h.name, to_jsonb(entry), h.max_attempts
         from entry join event_handlers h on exists (
           select 1 from unnest(h.actions) a
           where a = entry.action
              or (right(a, 1) = '*' and starts_with(entry.action, left(a, -1))))",
    )
    .bind(actor_id)
    .bind(actor)
    .bind(e.action)
    .bind(e.collection)
    .bind(e.record_id)
    .bind(e.detail)
    .bind(ip)
    .execute(db)
    .await?;
    Ok(())
}
