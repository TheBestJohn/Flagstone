//! Background jobs, jobs that repeat, and handlers for changes.
//!
//! ```no_run
//! use std::time::Duration;
//! use flagstone::{Flagstone, NewJob, Workers};
//!
//! # async fn run(fs: Flagstone) -> flagstone::ApiResult<()> {
//! let workers = Workers::new(fs.clone())
//!     .job("email", |job| async move {
//!         let to = job.payload["to"].as_str();
//!         println!("sending to {to:?}");
//!         Ok(())
//!     })
//!     .every("check-people", Duration::from_secs(3600), |_| async { Ok(()) })
//!     .on("reindex", ["record.*"], |event| async move {
//!         println!("{} on {:?}", event.action, event.record_id);
//!         Ok(())
//!     })
//!     .start()
//!     .await?;
//! fs.jobs().add(&NewJob::new("email", serde_json::json!({"to": "ann@example.com"}))).await?;
//! // When the server stops:
//! workers.stop(Duration::from_secs(20)).await;
//! # Ok(())
//! # }
//! ```
//!
//! **A job can run more than once**, such as when a server stops part way, so running it again has
//! to be safe. One that fails is tried again, later each time. Jobs can run at the same time, and
//! in any order, and events are no different: to know how a record is now, read it.
//!
//! Handlers share the server's threads, so use `tokio::task::spawn_blocking` for slow work that
//! doesn't await, or the job can't say it's still running. Jobs that failed every time are kept for
//! 30 days, for admins to try again, at `/admin/jobs/failed`. Their payloads are shown there.
//!
//! **Events** are entries in the audit log. Each change queues its handlers' jobs in its own
//! transaction, so they can't be lost, and changes that are undone have none. A handler gets
//! changes from when workers first start with it. They carry on being queued while there are
//! no workers. An event has what its audit entry has, not the record's data.
//!
//! Every process with workers on the same database needs the same events and schedules: starting
//! workers forgets any that they don't have. A process without workers changes neither.

use std::collections::BTreeMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::Flagstone;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::records::Tx;

/// A job to do.
#[derive(Debug, Clone)]
pub struct NewJob {
    kind: String,
    payload: Value,
    unique: Option<String>,
    run_at: Option<Timestamp>,
    attempts: i32,
}

impl NewJob {
    /// `kind` is the name its handler was given. It's tried up to 10 times, over about an hour and a half.
    pub fn new(kind: impl Into<String>, payload: Value) -> NewJob {
        NewJob {
            kind: kind.into(),
            payload,
            unique: None,
            run_at: None,
            attempts: ATTEMPTS,
        }
    }
    /// Does nothing if a job of this kind with the same key is already waiting to run or be tried
    /// again. That one keeps its payload, so the key has to say what the work is. If it's
    /// running, this one waits its turn.
    pub fn unique(mut self, key: impl Into<String>) -> Self {
        self.unique = Some(key.into());
        self
    }
    pub fn run_at(mut self, at: Timestamp) -> Self {
        self.run_at = Some(at);
        self
    }
    /// How many times to try it, at least 1.
    pub fn attempts(mut self, n: u16) -> Self {
        self.attempts = i32::from(n.max(1));
        self
    }
}

const ATTEMPTS: i32 = 10;

/// A job, as its handler gets it.
#[derive(Debug, Clone)]
pub struct Job {
    pub id: Uuid,
    pub payload: Value,
    /// 1 the first time.
    pub attempt: i32,
    pub last_attempt: bool,
}

/// A change, as its handler gets it: an entry in the audit log.
#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    pub id: i64,
    pub at: Timestamp,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub collection: Option<String>,
    pub record_id: Option<Uuid>,
    pub detail: Value,
}

/// A job that failed every time.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct FailedJob {
    pub id: Uuid,
    /// With `job:`, `every:` or `on:` in front.
    pub kind: String,
    pub payload: Value,
    pub attempts: i32,
    pub error: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub failed_at: Timestamp,
}

/// Get one with [`Flagstone::jobs`].
pub struct Jobs<'a> {
    db: &'a PgPool,
}

impl<'a> Jobs<'a> {
    pub(crate) fn new(fs: &'a Flagstone) -> Self {
        Jobs { db: &fs.db }
    }

    /// Adds a job. `None` if one with its unique key is waiting already.
    pub async fn add(&self, job: &NewJob) -> ApiResult<Option<Uuid>> {
        let mut conn = self.db.acquire().await?;
        add(&mut conn, "job", job).await
    }

    /// Adds a job that only exists if the transaction is committed.
    pub async fn add_in(&self, tx: &mut Tx, job: &NewJob) -> ApiResult<Option<Uuid>> {
        let added = add(tx.start()?, "job", job).await?;
        tx.wrote();
        Ok(added)
    }

    /// Jobs that failed every time, newest first, for admins.
    pub async fn failed(&self, p: &Principal, limit: i64) -> ApiResult<Vec<FailedJob>> {
        p.require_admin_or_system()?;
        Ok(sqlx::query_as(
            "select id, kind, payload, attempts, error, created_at, failed_at
             from jobs where failed_at is not null order by failed_at desc, id desc limit $1",
        )
        .bind(limit.clamp(1, 500))
        .fetch_all(self.db)
        .await?)
    }

    /// Tries a failed job again from the start, for admins.
    pub async fn retry(&self, p: &Principal, id: Uuid) -> ApiResult<()> {
        let sql = "update jobs set failed_at = null, attempts = 0, run_at = now()
                   where id = $1 and failed_at is not null";
        match self.change_failed(p, id, sql, "job.retry").await {
            Err(ApiError::Conflict(_)) => Err(ApiError::Conflict(
                "the same job is waiting to run already; remove this one".into(),
            )),
            other => other,
        }
    }

    /// Removes a failed job, for admins.
    pub async fn remove(&self, p: &Principal, id: Uuid) -> ApiResult<()> {
        let sql = "delete from jobs where id = $1 and failed_at is not null";
        self.change_failed(p, id, sql, "job.remove").await
    }

    async fn change_failed(
        &self,
        p: &Principal,
        id: Uuid,
        sql: &'static str,
        action: &str,
    ) -> ApiResult<()> {
        p.require_admin_or_system()?;
        let mut tx = self.db.begin().await?;
        let changed = sqlx::query(sql).bind(id).execute(&mut *tx).await?;
        if changed.rows_affected() == 0 {
            return Err(ApiError::NotFound);
        }
        let entry = Entry::new(action).detail(json!({"job": id}));
        audit::write(&mut *tx, p, entry).await?;
        Ok(tx.commit().await?)
    }
}

async fn add(conn: &mut PgConnection, prefix: &str, job: &NewJob) -> ApiResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "insert into jobs (id, kind, payload, unique_key, run_at, max_attempts)
         values ($1, $2, $3, $4, coalesce($5, now()), $6)
         on conflict (kind, unique_key)
           where unique_key is not null and lease is null and failed_at is null
           do nothing
         returning id",
    )
    .bind(Uuid::now_v7())
    .bind(format!("{prefix}:{}", job.kind))
    .bind(&job.payload)
    .bind(&job.unique)
    .bind(job.run_at.map(jiff_sqlx::ToSqlx::to_sqlx))
    .bind(job.attempts)
    .fetch_optional(conn)
    .await?)
}

// Workers -----------------------------------------------------------------------------------------

type Done = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;
type Handler = Arc<dyn Fn(Job) -> Done + Send + Sync>;

/// Runs jobs. Add the handlers, then [`Workers::start`] it.
#[derive(Clone)]
pub struct Workers {
    fs: Flagstone,
    /// By kind, with its prefix.
    handlers: BTreeMap<String, Handler>,
    schedules: BTreeMap<String, Duration>,
    events: BTreeMap<String, Vec<String>>,
    at_once: usize,
    poll: Duration,
    lease: Duration,
    mistake: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Claimed {
    id: Uuid,
    kind: String,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
}

impl Workers {
    pub fn new(fs: Flagstone) -> Workers {
        Workers {
            fs,
            handlers: BTreeMap::new(),
            schedules: BTreeMap::new(),
            events: BTreeMap::new(),
            at_once: 4,
            poll: Duration::from_secs(1),
            lease: Duration::from_secs(60),
            mistake: None,
        }
    }

    fn handle(&mut self, kind: String, handler: Handler) {
        if self.handlers.contains_key(&kind) {
            self.mistake = Some(format!("{kind} has two handlers"));
        }
        self.handlers.insert(kind, handler);
    }

    /// Handles jobs of a kind. An error, or a panic, means it's tried again. Its text is logged
    /// and kept, so it shouldn't have secrets in it.
    pub fn job<F, R>(mut self, kind: &str, handler: F) -> Self
    where
        F: Fn(Job) -> R + Send + Sync + 'static,
        R: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |job| Box::pin(handler(job)));
        self.handle(format!("job:{kind}"), handler);
        self
    }

    /// Does something when workers first start with it, then this often, once across all the
    /// servers. If it was missed, such as when none were running, it's done once, not once for each
    /// time. Another can start before a slow one has finished. Each is tried up to 3 times.
    pub fn every<F, R>(mut self, name: &str, period: Duration, handler: F) -> Self
    where
        F: Fn(Job) -> R + Send + Sync + 'static,
        R: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        if period < Duration::from_secs(1) || period > Duration::from_secs(366 * 86400) {
            self.mistake = Some(format!("{name} should be from every second to every year"));
        }
        self.schedules.insert(name.into(), period);
        self.handle(
            format!("every:{name}"),
            Arc::new(move |job| Box::pin(handler(job))),
        );
        self
    }

    /// Handles changes. Each action is all of one, such as `record.update`, or the start of one
    /// and then `*`, such as `record.*`. A handler that makes changes it's also for would go
    /// round forever.
    pub fn on<F, R, S>(
        mut self,
        name: &str,
        actions: impl IntoIterator<Item = S>,
        handler: F,
    ) -> Self
    where
        F: Fn(Event) -> R + Send + Sync + 'static,
        R: Future<Output = anyhow::Result<()>> + Send + 'static,
        S: Into<String>,
    {
        let actions = actions.into_iter().map(Into::into).collect();
        self.events.insert(name.into(), actions);
        let handler = Arc::new(handler);
        let run = move |job: Job| -> Done {
            let handler = handler.clone();
            Box::pin(async move { handler(serde_json::from_value(job.payload)?).await })
        };
        self.handle(format!("on:{name}"), Arc::new(run));
        self
    }

    /// How many jobs each process runs at once: 4, if not set. Handlers and the workers themselves
    /// use the pool, so keep this below `database.max_connections`.
    pub fn at_once(mut self, n: usize) -> Self {
        self.at_once = n.max(1);
        self
    }

    /// How often to look for jobs when there aren't any: every second, if not set.
    pub fn poll(mut self, every: Duration) -> Self {
        self.poll = every.max(Duration::from_millis(10));
        self
    }

    /// How long after a server stops suddenly before its jobs are tried again: a minute, if not
    /// set. Jobs can take longer than this, as a running one keeps saying so.
    pub fn lease(mut self, lease: Duration) -> Self {
        self.lease = lease.max(Duration::from_millis(100));
        self
    }

    /// Saves the events and schedules, so that they're queued from now on, without running
    /// anything. [`Workers::start`] does this too.
    pub async fn register(&self) -> ApiResult<()> {
        if let Some(mistake) = &self.mistake {
            return Err(anyhow::anyhow!("{mistake}").into());
        }
        let mut tx = self.fs.db.begin().await?;
        // One at a time, so that two starting at once can't deadlock.
        sqlx::query("select pg_advisory_xact_lock(hashtextextended('flagstone.workers', 0))")
            .execute(&mut *tx)
            .await?;
        let events: Vec<&String> = self.events.keys().collect();
        sqlx::query("delete from event_handlers where not (name = any($1))")
            .bind(&events)
            .execute(&mut *tx)
            .await?;
        for (name, actions) in &self.events {
            sqlx::query(
                "insert into event_handlers (name, actions, max_attempts) values ($1, $2, $3)
                 on conflict (name) do update
                   set actions = excluded.actions, max_attempts = excluded.max_attempts",
            )
            .bind(name)
            .bind(actions)
            .bind(ATTEMPTS)
            .execute(&mut *tx)
            .await?;
        }
        let schedules: Vec<&String> = self.schedules.keys().collect();
        sqlx::query("delete from job_schedules where not (name = any($1))")
            .bind(&schedules)
            .execute(&mut *tx)
            .await?;
        for (name, period) in &self.schedules {
            // If it's more often now, it doesn't wait for when it was next due before.
            sqlx::query(
                "insert into job_schedules as s (name, seconds, next_at) values ($1, $2, now())
                 on conflict (name) do update set seconds = excluded.seconds,
                   next_at = least(s.next_at, now() + make_interval(secs => excluded.seconds))",
            )
            .bind(name)
            .bind(period.as_secs_f64())
            .execute(&mut *tx)
            .await?;
        }
        // Nothing would ever run these. Another server may still be finishing one.
        sqlx::query(
            "delete from jobs where (starts_with(kind, 'on:') or starts_with(kind, 'every:'))
               and not (kind = any($1)) and (lease is null or leased_until < now())",
        )
        .bind(self.handlers.keys().collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
        Ok(tx.commit().await?)
    }

    /// Starts running jobs, until the result is stopped or dropped.
    pub async fn start(self) -> ApiResult<Running> {
        self.register().await?;
        let (stop, stopping) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for _ in 0..self.at_once {
            tasks.spawn(self.clone().work(stopping.clone()));
        }
        Ok(Running { stop, tasks })
    }

    /// Runs everything that's due, one at a time, including what those add, then returns how many
    /// it ran. For tests, and for a server that has something else to call it.
    pub async fn run_due(&self) -> ApiResult<usize> {
        self.register().await?;
        let mut ran = 0;
        while self.next().await? {
            ran += 1;
        }
        Ok(ran)
    }

    async fn work(self, mut stopping: watch::Receiver<bool>) {
        while !*stopping.borrow() {
            match self.next().await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::warn!(error = format!("{e:?}"), "looking for jobs failed"),
            }
            tokio::select! {
                _ = tokio::time::sleep(self.poll) => {}
                _ = stopping.changed() => {}
            }
        }
    }

    /// Runs one job, if any is due.
    async fn next(&self) -> ApiResult<bool> {
        self.queue_schedules().await?;
        let lease = Uuid::now_v7();
        let started = Instant::now();
        let Some(job) = self.claim(lease).await? else {
            return Ok(false);
        };
        // One span for each go at a job: what it logs and the requests it makes are one trace.
        let span = tracing::info_span!(
            "job",
            // "job:email" is named "job email", "every:check" "every check", "on:reindex" "on reindex".
            otel.name = %job.kind.replacen(':', " ", 1),
            otel.kind = "consumer",
            otel.status_code = tracing::field::Empty,
            job.kind = %job.kind,
            job.id = %job.id,
            job.attempt = job.attempts,
        );
        self.finish(job, lease, started).instrument(span).await
    }

    /// Runs a claimed job, then deletes it, or records how it failed.
    async fn finish(&self, job: Claimed, lease: Uuid, started: Instant) -> ApiResult<bool> {
        let (id, kind) = (job.id, job.kind.clone());
        let error = if job.attempts > job.max_attempts {
            // It never said how its last go went.
            Some("the server stopped, or lost the database, every time it was tried".into())
        } else {
            match self.run(&job, lease, started).await {
                Some(Ok(())) => None,
                Some(Err(e)) => Some(e),
                None => {
                    tracing::warn!(%id, kind, "stopped a job, as it may have been started elsewhere");
                    return Ok(true);
                }
            }
        };
        let Some(error) = error else {
            sqlx::query("delete from jobs where id = $1 and lease = $2")
                .bind(id)
                .bind(lease)
                .execute(&self.fs.db)
                .await?;
            return Ok(true);
        };
        tracing::Span::current().record("otel.status_code", "ERROR");
        tracing::warn!(%id, kind, attempt = job.attempts, error, "a job failed");
        self.failed(&job, lease, &error).await?;
        Ok(true)
    }

    async fn queue_schedules(&self) -> ApiResult<()> {
        if self.schedules.is_empty() {
            return Ok(());
        }
        let names: Vec<&String> = self.schedules.keys().collect();
        let due: bool = sqlx::query_scalar(
            "select exists (select 1 from job_schedules where name = any($1) and next_at <= now())",
        )
        .bind(&names)
        .fetch_one(&self.fs.db)
        .await?;
        if !due {
            return Ok(());
        }
        let mut tx = self.fs.db.begin().await?;
        let due: Vec<String> = sqlx::query_scalar(
            "update job_schedules set next_at = now() + make_interval(secs => seconds)
             where name in (select name from job_schedules where name = any($1) and next_at <= now()
                            order by name for update skip locked)
             returning name",
        )
        .bind(&names)
        .fetch_all(&mut *tx)
        .await?;
        for name in due {
            let job = NewJob::new(&name, Value::Null).unique("").attempts(3);
            add(&mut tx, "every", &job).await?;
        }
        Ok(tx.commit().await?)
    }

    async fn claim(&self, lease: Uuid) -> ApiResult<Option<Claimed>> {
        let kinds: Vec<&String> = self.handlers.keys().collect();
        Ok(sqlx::query_as(
            "update jobs set lease = $1, attempts = attempts + 1,
                    leased_until = clock_timestamp() + make_interval(secs => $2)
             where id = (select id from jobs
                         where failed_at is null and kind = any($3)
                           and coalesce(leased_until, run_at) <= clock_timestamp()
                         order by coalesce(leased_until, run_at), id
                         limit 1 for update skip locked)
             returning id, kind, payload, attempts, max_attempts",
        )
        .bind(lease)
        .bind(self.lease.as_secs_f64())
        .bind(&kinds)
        .fetch_optional(&self.fs.db)
        .await?)
    }

    /// What the handler said, or `None` if the job isn't this run's any more.
    async fn run(
        &self,
        claimed: &Claimed,
        lease: Uuid,
        started: Instant,
    ) -> Option<Result<(), String>> {
        let job = Job {
            id: claimed.id,
            payload: claimed.payload.clone(),
            attempt: claimed.attempts,
            last_attempt: claimed.attempts >= claimed.max_attempts,
        };
        // Claimed, so there is one. A handler can also panic before it gives its future.
        let handler = self.handlers[&claimed.kind].clone();
        let work = AssertUnwindSafe(async move { handler(job).await }).catch_unwind();
        tokio::select! {
            result = work => Some(match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("{e:#}")),
                Err(_) => Err("it panicked; the log says where".into()),
            }),
            () = self.keep(claimed.id, lease, started) => None,
        }
    }

    /// Keeps saying the job is running. Returns only once it's lost, so that it's stopped before
    /// another server can start it, even if the database can't be reached.
    async fn keep(&self, id: Uuid, lease: Uuid, started: Instant) {
        // Timed from before each request was sent, which is earlier than the database's time.
        let mut until = started + self.lease;
        loop {
            tokio::time::sleep(self.lease / 4).await;
            let asked = Instant::now();
            let renew = sqlx::query(
                "update jobs set leased_until = clock_timestamp() + make_interval(secs => $3)
                 where id = $1 and lease = $2",
            )
            .bind(id)
            .bind(lease)
            .bind(self.lease.as_secs_f64())
            .execute(&self.fs.db);
            match tokio::time::timeout_at(until, renew).await {
                Ok(Ok(done)) if done.rows_affected() == 1 => until = asked + self.lease,
                Ok(Ok(_)) | Err(_) => return,
                Ok(Err(e)) => {
                    tracing::warn!(%id, error = %e, "couldn't say that a job is still running");
                }
            }
            if Instant::now() >= until {
                return;
            }
        }
    }

    async fn failed(&self, job: &Claimed, lease: Uuid, error: &str) -> ApiResult<()> {
        // Postgres text can't have these.
        let error: String = error.replace('\0', "").chars().take(2000).collect();
        if job.attempts >= job.max_attempts && job.kind.starts_with("every:") {
            // One that keeps failing only needs to say so once.
            sqlx::query("delete from jobs where kind = $1 and failed_at is not null")
                .bind(&job.kind)
                .execute(&self.fs.db)
                .await?;
        }
        let again = sqlx::query(
            "update jobs set lease = null, leased_until = null, error = $3,
                    attempts = least(attempts, max_attempts),
                    failed_at = case when attempts >= max_attempts then now() end,
                    run_at = now() + make_interval(secs => $4)
             where id = $1 and lease = $2",
        )
        .bind(job.id)
        .bind(lease)
        .bind(&error)
        .bind(backoff(job.attempts).as_secs_f64())
        .execute(&self.fs.db)
        .await
        .map_err(ApiError::from);
        match again {
            // The same work was added while this ran, and will do instead.
            Err(ApiError::Conflict(_)) => {
                sqlx::query("delete from jobs where id = $1 and lease = $2")
                    .bind(job.id)
                    .bind(lease)
                    .execute(&self.fs.db)
                    .await?;
                Ok(())
            }
            other => other.map(|_| ()),
        }
    }
}

/// 10 seconds after the first time, then twice as long each time, up to an hour.
fn backoff(attempts: i32) -> Duration {
    let doubled = 10u64 << attempts.clamp(1, 10).saturating_sub(1);
    Duration::from_secs(doubled.min(3600))
}

/// Workers that have started. Dropping it stops them at once, part way through any job, and those
/// jobs run again later.
#[must_use = "dropping this stops the workers"]
pub struct Running {
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl Running {
    /// Starts nothing new, and waits this long for what's running. Says whether it all finished.
    /// Anything that didn't is stopped, and runs again later.
    pub async fn stop(mut self, wait: Duration) -> bool {
        let _ = self.stop.send(true);
        let all = async { while self.tasks.join_next().await.is_some() {} };
        tokio::time::timeout(wait, all).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_try_waits_longer_up_to_an_hour() {
        let waits: Vec<_> = (1..=11).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(
            waits,
            [10, 20, 40, 80, 160, 320, 640, 1280, 2560, 3600, 3600]
        );
        assert_eq!(backoff(i32::MAX).as_secs(), 3600);
        // What NewJob::new says: 9 waits before the 10th try.
        let total: u64 = waits[..9].iter().sum();
        assert!(total.abs_diff(5110) < 1, "{total}");
    }
}
