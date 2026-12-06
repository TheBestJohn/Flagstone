//! Rate limits, kept in the database so that every server shares them.
//!
//! A limit of 10 a minute lets someone do 10 things at once, then gives one back every 6 seconds.
//! So it's 10 a minute over time, but up to twice that in the first minute. Things that are
//! refused don't count.
//!
//! `[limits] sign_in` counts per address; `[limits] requests` covers `/api`, `/admin` and `/auth/me`,
//! per user, or per address for anyone not signed in. Over a limit is a 429 with `Retry-After`. They
//! only cover Flagstone's own routes: use [`Flagstone::limit`](crate::Flagstone::limit) in yours.
//!
//! **Behind a proxy, set `server.trust_proxy`.** Without it, everyone counts as one address. The
//! address is the last one in `X-Forwarded-For`, which the proxy in front adds, so a client can't
//! choose their own by sending the header. With more than one proxy in front, have the outermost
//! replace the header rather than add to it, or the address is the inner proxy's.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::{FromRequestParts, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sqlx::PgPool;

use crate::Flagstone;
use crate::error::{ApiError, ApiResult};
use crate::principal::{self, Principal};
use crate::tokens;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub count: u32,
    #[serde(with = "crate::timestamps::duration")]
    pub per: Duration,
}

impl Limit {
    pub const fn new(count: u32, per: Duration) -> Limit {
        Limit { count, per }
    }

    /// How long one takes to come back, and all of them, in microseconds.
    pub(crate) fn times(self) -> Option<(i64, i64)> {
        // Rounded down, so that all of them fit in `per`.
        let per = i64::try_from(self.per.as_micros()).ok()?;
        let each = per.checked_div(i64::from(self.count))?;
        (each > 0 && self.per <= Duration::from_secs(366 * 86400)).then_some((each, per))
    }
}

/// Counts one, or refuses it. It's a single statement, so it holds however many arrive at once.
pub(crate) async fn take(db: &PgPool, name: &str, key: &str, limit: Limit) -> ApiResult<()> {
    let (each, all) = limit.times().ok_or_else(|| {
        anyhow::anyhow!(
            "the limit {name:?} needs a count, and up to a year, not too short to share"
        )
    })?;
    let key = tokens::hash(key);
    // clock_timestamp, as now() would be from before any wait for someone else's count.
    let taken: Option<bool> = sqlx::query_scalar(
        "insert into rate_limits as r (name, key, full_at)
         values ($1, $2, clock_timestamp() + $3 * interval '1 microsecond')
         on conflict (name, key) do update
           set full_at = greatest(r.full_at, clock_timestamp()) + $3 * interval '1 microsecond'
           where greatest(r.full_at, clock_timestamp()) + $3 * interval '1 microsecond'
                 <= clock_timestamp() + $4 * interval '1 microsecond'
         returning true",
    )
    .bind(name)
    .bind(&key)
    .bind(each)
    .bind(all)
    .fetch_optional(db)
    .await?;
    if taken.is_some() {
        return Ok(());
    }
    let wait: Option<f64> = sqlx::query_scalar(
        "select extract(epoch from full_at - clock_timestamp())::float8
         from rate_limits where name = $1 and key = $2",
    )
    .bind(name)
    .bind(&key)
    .fetch_optional(db)
    .await?;
    let wait = wait.unwrap_or(0.0) - (all - each) as f64 / 1e6;
    Err(ApiError::TooMany(wait.ceil().max(1.0) as u64))
}

pub(crate) async fn tidy(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("delete from rate_limits where full_at < clock_timestamp()")
        .execute(db)
        .await?;
    Ok(())
}

/// What to count an address as. One customer usually has a whole IPv6 /64, so that counts as one.
/// Anything that isn't an address counts as the same one.
pub fn address(ip: Option<&str>) -> String {
    let parsed = ip.and_then(|ip| {
        let ip = ip.trim();
        ip.parse::<IpAddr>()
            .or_else(|_| ip.parse::<SocketAddr>().map(|a| a.ip()))
            .ok()
    });
    match parsed.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(ip)) => format!("ip:{ip}"),
        Some(IpAddr::V6(ip)) => {
            let s = ip.segments();
            format!("ip:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        None => "ip:unknown".into(),
    }
}

/// Whether `path` starts a sign-in to, or sends an email for, Flagstone's own accounts.
fn account_sign_in(path: &str) -> bool {
    #[cfg(feature = "accounts")]
    return crate::accounts::SIGN_IN_PATHS.contains(&path);
    #[cfg(not(feature = "accounts"))]
    return {
        let _ = path;
        false
    };
}

/// Applies the config's limits to Flagstone's own routes.
pub(crate) async fn apply(State(fs): State<Flagstone>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let limits = &fs.config.limits;
    let path = parts.uri.path();
    let result = if ["/auth/login", "/auth/exchange", "/auth/browser/login"].contains(&path)
        || account_sign_in(path)
    {
        let ip = principal::client_ip(&parts, fs.config.server.trust_proxy);
        match limits.sign_in {
            Some(limit) => fs.limit("fs:sign_in", &address(ip.as_deref()), limit).await,
            None => Ok(()),
        }
    } else if path.starts_with("/api/") || path.starts_with("/admin/") || path == "/auth/me" {
        match limits.requests {
            Some(limit) => {
                let ip = principal::client_ip(&parts, fs.config.server.trust_proxy);
                let found = Principal::from_request_parts(&mut parts, &fs).await;
                let key = match found.as_ref().ok().and_then(Principal::user_id) {
                    Some(user) => format!("user:{user}"),
                    None => address(ip.as_deref()),
                };
                // A credential that isn't valid still counts.
                let counted = fs.limit("fs:requests", &key, limit).await;
                counted.and(found.map(|_| ()))
            }
            None => Ok(()),
        }
    } else {
        Ok(())
    };
    match result {
        Ok(()) => next.run(Request::from_parts(parts, body)).await,
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_grouped_by_customer() {
        let at = |ip| address(Some(ip));
        assert_eq!(at("192.0.2.1"), "ip:192.0.2.1");
        assert_eq!(at(" 192.0.2.1:5000"), "ip:192.0.2.1");
        assert_eq!(at("::ffff:192.0.2.1"), "ip:192.0.2.1");
        assert_eq!(at("2001:db8:1:2::9"), at("[2001:db8:1:2:ff::1]:80"));
        assert_ne!(at("2001:db8:1:2::9"), at("2001:db8:1:3::9"));
        assert_eq!(at("made up"), address(None));
    }

    #[test]
    fn a_limit_has_to_make_sense() {
        let second = Duration::from_secs(1);
        assert_eq!(Limit::new(3, second).times(), Some((333_333, 1_000_000)));
        for (count, per) in [
            (0, second),
            (1, Duration::ZERO),
            (2, Duration::from_micros(1)),
            (1, Duration::MAX),
        ] {
            assert_eq!(Limit::new(count, per).times(), None);
        }
    }
}
