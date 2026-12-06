//! A request's span is sent even when the last thing on its thread was a `tracing::enabled!` check
//! that nothing wanted, as sqlx makes before every query, and stderr logs requests too. Both made
//! tracing-subscriber read a stale filter verdict and drop the span. Its own binary: telemetry is
//! set up once per process.
#![cfg(feature = "otel")]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::Request;
use axum::routing::{get, post};
use flagstone::telemetry;
use tower::ServiceExt as _;

type Received = Arc<Mutex<Vec<Bytes>>>;

async fn collector() -> (String, Received) {
    let received = Received::default();
    let keep = received.clone();
    let app = Router::new().route(
        "/v1/traces",
        post(move |body: Bytes| async move {
            keep.lock().unwrap().push(body);
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, received)
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

// One thread, so the check and the request's span meet on it, as they did on a busy server.
#[tokio::test(flavor = "current_thread")]
async fn a_check_nothing_wanted_doesnt_lose_the_next_span() {
    let (url, received) = collector().await;
    // SAFETY: this binary's only test, before anything else reads the environment.
    unsafe {
        std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", &url);
        std::env::set_var("OTEL_LOGS_EXPORTER", "none");
        std::env::set_var("OTEL_METRICS_EXPORTER", "none");
        std::env::remove_var("OTEL_SDK_DISABLED");
        // stderr logs requests as well, as with an app's usual filter.
        std::env::set_var("RUST_LOG", "flagstone=info");
        std::env::remove_var("FLAGSTONE_OTEL_FILTER");
    }
    let otel = telemetry::init("stale-filter-test", "0.0.1", "flagstone=info").unwrap();

    let app = Router::new()
        .route("/ping", get(|| async { "ok" }))
        .layer(telemetry::Http);
    let requests = 5;
    for _ in 0..requests {
        // What sqlx asks before each query. Nothing here wants its debug events, but the answer
        // is yes all the same (some filter might), and the event that would have used up the
        // verdicts is then skipped, as it's below every filter's level.
        let _ = tracing::enabled!(target: "sqlx::query", tracing::Level::DEBUG);
        app.clone()
            .oneshot(Request::get("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
    }

    tokio::task::spawn_blocking(move || otel.shutdown())
        .await
        .unwrap();
    let traces: Vec<u8> = received.lock().unwrap().concat();
    assert_eq!(
        count(&traces, b"GET /ping"),
        requests,
        "every request's span is sent"
    );
}
