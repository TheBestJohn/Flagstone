//! Rate limits: the host's own, and the ones in the config.

mod support;

use std::time::Duration;

use flagstone::{ApiError, Limit, limits};
use support::*;

const HOUR: Duration = Duration::from_secs(3600);

#[tokio::test]
async fn a_limit_holds_however_many_come_at_once() {
    let h = start().await;
    let limit = Limit::new(7, HOUR);
    let all = (0..40).map(|_| {
        let fs = h.fs.clone();
        tokio::spawn(async move { fs.limit("try", "ann", limit).await })
    });
    let mut allowed = 0;
    for one in all.collect::<Vec<_>>() {
        match one.await.unwrap() {
            Ok(()) => allowed += 1,
            // One comes back every 514 seconds.
            Err(ApiError::TooMany(wait)) => assert!((500..=515).contains(&wait), "{wait}"),
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(allowed, 7);
    h.fs.limit("try", "ben", limit).await.unwrap();
    h.fs.limit("other", "ann", limit).await.unwrap();
    let keys: Vec<Vec<u8>> = sqlx::query_scalar("select key from rate_limits")
        .fetch_all(&h.db)
        .await
        .unwrap();
    assert!(keys.iter().all(|k| k.len() == 32), "only hashes are kept");
    let wrong = h.fs.limit("try", "ann", Limit::new(0, HOUR)).await;
    assert!(matches!(wrong, Err(ApiError::Internal(_))));
}

#[tokio::test]
async fn what_was_used_comes_back_bit_by_bit() {
    let h = start().await;
    let limit = Limit::new(2, Duration::from_secs(2));
    let take = || h.fs.limit("try", "ann", limit);
    take().await.unwrap();
    take().await.unwrap();
    assert!(matches!(take().await, Err(ApiError::TooMany(1))));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    take().await.unwrap();
    assert!(take().await.is_err());

    // Only what's been given back in full is cleared out.
    h.fs.limit("try", "ben", Limit::new(1, HOUR)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    flagstone::db::tidy(&h.db).await.unwrap();
    let left: i64 = sqlx::query_scalar("select count(*) from rate_limits")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(left, 1);
    let ben = h.fs.limit("try", "ben", Limit::new(1, HOUR)).await;
    assert!(ben.is_err());
}

#[tokio::test]
async fn requests_are_counted_by_user_or_else_by_address() {
    let extra = "[limits]\nrequests = { count = 3, per = \"1h\" }";
    let h = start_with(COLLECTIONS, extra).await;
    let ann = h.sign_in(person("ann", &[])).await;
    let ben = h.sign_in(person("ben", &[])).await;
    for _ in 0..3 {
        h.get("/auth/me", Some(&ann)).await.ok(200);
    }
    let over = h.get("/api/c/notes", Some(&ann)).await;
    assert_eq!((over.status.as_u16(), over.code()), (429, "too_many"));
    let wait: u64 = over.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1100..=1200).contains(&wait), "{wait}");
    h.get("/auth/me", Some(&ben)).await.ok(200);

    // Tokens that aren't valid count for the address. It isn't anyone's when they're signed in.
    h.get("/auth/me", Some("fss_wrong")).await.ok(401);
    h.get("/auth/me", Some("wrong")).await.ok(401);
    h.get("/api/c/pages", None).await.ok(200);
    h.get("/auth/me", Some("fss_wrong")).await.ok(429);
    h.get("/api/c/pages", None).await.ok(429);
    h.get("/auth/me", Some(&ben)).await.ok(200);
    h.get("/healthz", None).await.ok(200);
}

#[tokio::test]
async fn sign_ins_are_counted_by_address_wherever_its_mounted() {
    let extra = "[limits]\nsign_in = { count = 2, per = \"1h\" }";
    let nest = |fs: flagstone::Flagstone| {
        axum::Router::new().nest("/fs", fs.auth_router().merge(fs.browser_router()))
    };
    let h = start_host(COLLECTIONS, extra, None, "/fs", |b| b, nest).await;
    h.sign_in(person("ann", &[])).await;
    for path in [
        "/auth/login?redirect_to=x&code_challenge=x",
        "/auth/browser/login",
    ] {
        h.get(path, None).await.ok(429);
    }
    // Another address, if there were a proxy to say so. There isn't, so it's ignored.
    let forged = [("x-forwarded-for", "192.0.2.9")];
    let get = reqwest::Method::GET;
    h.call(get, "/auth/browser/login", None, None, &forged)
        .await
        .ok(429);
    assert_ne!(limits::address(Some("192.0.2.9")), limits::address(None));
}

#[test]
fn a_limit_that_cant_work_stops_it_starting() {
    let config = |limit: &str| {
        flagstone::config::Config::parse(&format!(
            "[server]\npublic_url = \"http://x.test\"\n[limits]\nsign_in = {limit}"
        ))
    };
    config("{ count = 5, per = \"1m\" }").unwrap();
    config("{ count = 0, per = \"1m\" }").unwrap_err();
    config("{ count = 5, per = \"0s\" }").unwrap_err();
}
