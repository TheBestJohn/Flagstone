//! The `otel` feature: what `telemetry::init` sends a collector. It sets up the process's
//! `tracing`, so this file is its own test binary, with one test.
#![cfg(feature = "otel")]

use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Router, extract::State};
use flagstone::telemetry;
use tower::ServiceExt as _;

type Received = Arc<Mutex<Vec<(String, Bytes)>>>;

/// A collector that keeps what it's sent, by path.
async fn collector() -> (String, Received) {
    let received: Received = Arc::default();
    let keep = |path: &'static str| {
        post(move |State(r): State<Received>, body: Bytes| async move {
            r.lock().unwrap().push((path.to_string(), body));
            StatusCode::OK
        })
    };
    let app = Router::new()
        .route("/v1/traces", keep("traces"))
        .route("/v1/logs", keep("logs"))
        .route("/v1/metrics", keep("metrics"))
        .with_state(received.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, received)
}

fn sent(received: &Received, signal: &str) -> Vec<u8> {
    let received = received.lock().unwrap();
    received
        .iter()
        .filter(|(path, _)| path == signal)
        .flat_map(|(_, body)| body.to_vec())
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_are_sent_as_traces_logs_and_metrics() {
    let (url, received) = collector().await;
    // SAFETY: this binary's only test, before anything else reads the environment.
    unsafe {
        std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", &url);
        std::env::set_var("OTEL_SERVICE_NAME", "telemetry-test");
        std::env::remove_var("OTEL_SDK_DISABLED");
        // Quiet on stderr, which mustn't quieten what's sent.
        std::env::set_var("RUST_LOG", "warn");
        std::env::remove_var("FLAGSTONE_OTEL_FILTER");
    }
    let otel = telemetry::init("unused", "0.0.1", "info").unwrap();
    assert!(otel.exporting());

    let app = Router::new()
        .route(
            "/items/{id}",
            get(|| async {
                tracing::info!("looking the item up");
                "ok"
            }),
        )
        .route("/boom", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
        .layer(telemetry::Http);

    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let response = app
        .clone()
        .oneshot(
            Request::get("/items/42?token=sekrit-in-the-query")
                .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Inside a request's span, the headers to pass on carry its trace.
    let span = tracing::info_span!("outgoing");
    let headers = {
        let _entered = span.enter();
        telemetry::trace_headers()
    };
    assert!(headers.contains_key("traceparent"), "{headers:?}");

    tokio::task::spawn_blocking(move || otel.shutdown())
        .await
        .unwrap();

    let traces = sent(&received, "traces");
    let logs = sent(&received, "logs");
    let metrics = sent(&received, "metrics");
    let id: Vec<u8> = (0..trace_id.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&trace_id[i..i + 2], 16).unwrap())
        .collect();

    assert!(contains(&traces, &id), "the caller's trace is continued");
    assert!(
        contains(&traces, b"GET /items/{id}"),
        "spans are named by route"
    );
    assert!(
        contains(&traces, b"telemetry-test"),
        "OTEL_SERVICE_NAME names the service"
    );
    assert!(contains(&logs, b"looking the item up"));
    assert!(contains(&logs, &id), "logs carry the request's trace");
    assert!(contains(&logs, b"the response was a server error"));
    assert!(contains(&metrics, b"http.server.request.duration"));
    assert!(contains(&metrics, b"/items/{id}"));
    for (signal, body) in [("traces", &traces), ("logs", &logs), ("metrics", &metrics)] {
        assert!(
            !contains(body, b"sekrit"),
            "the query string isn't in the {signal}"
        );
        assert!(
            !contains(body, b"/items/42"),
            "nor the path, in the {signal}"
        );
    }
}
