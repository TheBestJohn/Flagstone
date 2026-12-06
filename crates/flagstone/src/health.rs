//! Whether Flagstone is working, for load balancers and monitoring: `/healthz` (it's running),
//! `/readyz` (its database and files folder work too) and `/metrics`.
//!
//! Metrics are in Prometheus's text format. They're for Flagstone admins, and service accounts
//! with a key for the audience `metrics`, which can't do anything else:
//! `flagstone api-key create <account> --audience metrics`. Counts of requests, since it started,
//! and the database connection gauges are for this process. The rest is the same from every
//! server.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::Flagstone;
use crate::error::{ApiError, ApiResult};
use crate::principal::{self, Principal};

/// The audience of keys that can only read the metrics.
pub const AUDIENCE: &str = "metrics";

/// How long the database has to answer.
const WAIT: Duration = Duration::from_secs(3);

/// Requests to Flagstone's own routes, by the first digit of their status.
#[derive(Default)]
pub struct Counts {
    by_status: [AtomicU64; 6],
    micros: AtomicU64,
}

pub(crate) fn routes() -> Router<Flagstone> {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
}

pub(crate) async fn count(State(fs): State<Flagstone>, req: Request, next: Next) -> Response {
    let started = Instant::now();
    let response = next.run(req).await;
    let digit = usize::from(response.status().as_u16() / 100);
    if let Some(count) = fs.counts.by_status.get(digit) {
        count.fetch_add(1, Ordering::Relaxed);
    }
    let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(0);
    fs.counts.micros.fetch_add(micros, Ordering::Relaxed);
    response
}

async fn ready(State(fs): State<Flagstone>) -> ApiResult<&'static str> {
    check(&fs).await?;
    Ok("ready")
}

/// The reason is only logged, as anyone can ask.
pub(crate) async fn check(fs: &Flagstone) -> ApiResult<()> {
    let found = async {
        // A table, as a database that's up but has been emptied isn't ready.
        sqlx::query("select 1 from users limit 1")
            .execute(&fs.db)
            .await?;
        if let Some(files) = &fs.config.files {
            anyhow::ensure!(
                tokio::fs::metadata(&files.dir).await?.is_dir(),
                "files.dir isn't a folder"
            );
        }
        anyhow::Ok(())
    };
    let problem = match tokio::time::timeout(WAIT, found).await {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(e)) => format!("{e:#}"),
        Err(_) => "it took too long".into(),
    };
    tracing::warn!(problem, "not ready");
    Err(ApiError::Unavailable("not ready".into()))
}

async fn metrics(
    State(fs): State<Flagstone>,
    headers: HeaderMap,
    req: Request,
) -> ApiResult<Response> {
    let (mut parts, _) = req.into_parts();
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim());
    let ip = principal::client_ip(&parts, fs.config.server.trust_proxy);
    let scraper = match token {
        Some(token) => fs.authenticate_key(token, &[AUDIENCE], ip).await.ok(),
        None => None,
    };
    // People can make their own keys, so one of theirs isn't enough.
    let service = |p: &Principal| p.user.as_ref().is_some_and(|u| u.kind == "service");
    if !scraper.is_some_and(|(p, _)| service(&p)) {
        let p = Principal::from_request_parts(&mut parts, &fs).await?;
        p.require_admin()?;
    }
    let text = write(&fs).await?;
    let kind = [(header::CONTENT_TYPE, "text/plain; version=0.0.4")];
    Ok((kind, text).into_response())
}

#[derive(sqlx::FromRow)]
struct Numbers {
    waiting: i64,
    running: i64,
    failed: i64,
    /// How long the job that's been due the longest has been waiting.
    late: f64,
    sessions: i64,
    users: i64,
}

pub(crate) async fn write(fs: &Flagstone) -> ApiResult<String> {
    let query = sqlx::query_as(
        "select
           (select count(*) from jobs where failed_at is null
              and (lease is null or leased_until <= now())) as waiting,
           (select count(*) from jobs where failed_at is null and leased_until > now()) as running,
           (select count(*) from jobs where failed_at is not null) as failed,
           (select coalesce(greatest(extract(epoch from now() - min(coalesce(leased_until, run_at))), 0), 0)
              from jobs where failed_at is null)::float8 as late,
           (select count(*) from sessions s join users u on u.id = s.user_id
              where s.revoked_at is null and s.expires_at > now() and not u.disabled) as sessions,
           (select count(*) from users where not disabled) as users",
    );
    let n: Numbers = tokio::time::timeout(WAIT, query.fetch_one(&fs.db))
        .await
        .map_err(|_| ApiError::Unavailable("the database took too long".into()))??;
    let mut out = String::new();
    let mut add = |name: &str, kind: &str, help: &str, values: &[(String, f64)]| {
        let _ = writeln!(out, "# HELP flagstone_{name} {help}");
        let _ = writeln!(out, "# TYPE flagstone_{name} {kind}");
        for (labels, value) in values {
            let _ = writeln!(out, "flagstone_{name}{labels} {value}");
        }
    };
    let one = |value: f64| [(String::new(), value)];
    let requests: Vec<_> = (1..6)
        .map(|digit| {
            let count = fs.counts.by_status[digit].load(Ordering::Relaxed);
            (format!("{{status=\"{digit}xx\"}}"), count as f64)
        })
        .collect();
    let seconds = fs.counts.micros.load(Ordering::Relaxed) as f64 / 1e6;
    let jobs = [
        ("waiting", n.waiting),
        ("running", n.running),
        ("failed", n.failed),
    ];
    let jobs = jobs.map(|(state, count)| (format!("{{state=\"{state}\"}}"), count as f64));
    let (open, idle) = (fs.db.size(), fs.db.num_idle());
    add(
        "requests_total",
        "counter",
        "Requests to Flagstone's routes.",
        &requests,
    );
    add(
        "request_seconds_total",
        "counter",
        "Time spent on them.",
        &one(seconds),
    );
    add("jobs", "gauge", "Background jobs.", &jobs);
    add(
        "job_late_seconds",
        "gauge",
        "How long the oldest job that's due has waited.",
        &one(n.late),
    );
    add(
        "sessions",
        "gauge",
        "Sessions that haven't ended.",
        &one(n.sessions as f64),
    );
    add(
        "users",
        "gauge",
        "People and service accounts that aren't disabled.",
        &one(n.users as f64),
    );
    add(
        "database_connections",
        "gauge",
        "This process's open connections.",
        &one(f64::from(open)),
    );
    add(
        "database_connections_idle",
        "gauge",
        "Those not in use.",
        &one(idle as f64),
    );
    Ok(out)
}
