//! Each go at a job is a span, sent even when the app's filter keeps Flagstone's info quiet, and
//! what the job logs is sent with it. Its own binary: telemetry is set up once per process.
#![cfg(all(feature = "otel", feature = "testing"))]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::routing::post;
use flagstone::config::Config;
use flagstone::{Flagstone, NewJob, Workers, telemetry};
use serde_json::json;

type Received = Arc<Mutex<Vec<(String, Bytes)>>>;

async fn collector() -> (String, Received) {
    let received = Received::default();
    let app = Router::new()
        .route(
            "/v1/{signal}",
            post(
                |State(r): State<Received>, Path(signal): Path<String>, body: Bytes| async move {
                    r.lock().unwrap().push((signal, body));
                },
            ),
        )
        .with_state(received.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, received)
}

fn sent(received: &Received, signal: &str) -> Vec<u8> {
    let all = received.lock().unwrap();
    all.iter()
        .filter(|(s, _)| s == signal)
        .flat_map(|(_, b)| b.to_vec())
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(flavor = "multi_thread")]
async fn each_job_is_a_span() {
    let (url, received) = collector().await;
    // SAFETY: this binary's only test, before anything else reads the environment.
    unsafe {
        std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", &url);
        std::env::set_var("OTEL_METRICS_EXPORTER", "none");
        std::env::remove_var("OTEL_SDK_DISABLED");
        std::env::set_var("RUST_LOG", "warn");
        std::env::remove_var("FLAGSTONE_OTEL_FILTER");
    }
    // Only warnings are sent, as an app might choose; the job spans go all the same.
    let otel = telemetry::init("jobs-test", "0.0.1", "warn").unwrap();

    let base = std::env::var("FLAGSTONE_TEST_DATABASE_URL").unwrap();
    let db = flagstone::testing::database(&base, 2).await.unwrap();
    flagstone::db::migrate(&db).await.unwrap();
    let fs = Flagstone::new(Config::new("http://localhost".parse().unwrap()), db).unwrap();
    let workers = Workers::new(fs.clone())
        .job("telemetry-works", |_| async {
            tracing::warn!("said inside the job");
            Ok(())
        })
        .job("telemetry-fails", |_| async {
            anyhow::bail!("it went wrong")
        });
    for kind in ["telemetry-works", "telemetry-fails"] {
        fs.jobs().add(&NewJob::new(kind, json!({}))).await.unwrap();
    }
    assert_eq!(workers.run_due().await.unwrap(), 2);

    tokio::task::spawn_blocking(move || otel.shutdown())
        .await
        .unwrap();
    let traces = sent(&received, "traces");
    let logs = sent(&received, "logs");
    assert!(
        contains(&traces, b"job telemetry-works"),
        "a job's span is named by its kind"
    );
    assert!(contains(&traces, b"job telemetry-fails"));
    assert!(
        contains(&logs, b"said inside the job"),
        "what it logs is sent"
    );
    assert!(contains(&logs, b"a job failed"));
}
