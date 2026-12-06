//! OpenTelemetry for a Flagstone app: traces, logs and HTTP request metrics, sent over OTLP.
//!
//! [`init`] sets up `tracing` for the process. Logs always go to stderr, filtered by `RUST_LOG`
//! (or the app's default). When an OTLP endpoint is set, spans, log events and metrics are also
//! sent there, over HTTP with protobuf. What's sent has its own filter, so quietening stderr
//! doesn't lose the traces. The standard variables configure it:
//!
//! | Variable | |
//! |---|---|
//! | `FLAGSTONE_OTEL_FILTER` | Which spans and logs are sent, as `RUST_LOG` says it. The app's default if not set. Each request's span is always sent. |
//! | `OTEL_EXPORTER_OTLP_ENDPOINT` | The collector, such as `http://collector:4318`. Unset, nothing is sent. |
//! | `OTEL_EXPORTER_OTLP_{TRACES,LOGS,METRICS}_ENDPOINT` | One signal's endpoint, which turns that signal on by itself. |
//! | `OTEL_{TRACES,LOGS,METRICS}_EXPORTER=none` | Turns one signal off. |
//! | `OTEL_SDK_DISABLED=true` | Turns them all off. |
//! | `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | What the process is called, and anything else to say about it. |
//! | `OTEL_EXPORTER_OTLP_HEADERS`, `_TIMEOUT`, `_COMPRESSION` | As the OTLP exporter defines them. |
//! | `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | Which traces to keep. All of them by default. |
//!
//! [`Http`] is a layer for the app's router. It gives each request a server span named after its
//! route, continues the caller's trace if a `traceparent` header came with it, and records
//! `http.server.request.duration`. [`trace_headers`] carries the current trace on to a service
//! the app calls.
//!
//! Spans keep the method, route and status, not the URL: a path or query can hold a token.
//!
//! ```no_run
//! # async fn run(app: axum::Router) -> anyhow::Result<()> {
//! let telemetry = flagstone::telemetry::init(
//!     "my-app",
//!     env!("CARGO_PKG_VERSION"),
//!     "my_app=info,flagstone=info",
//! )?;
//! let app = app.layer(flagstone::telemetry::Http);
//! flagstone::serve("0.0.0.0:8080".parse()?, app).await?;
//! telemetry.shutdown();
//! # Ok(()) }
//! ```

use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::extract::MatchedPath;
use axum::http::{HeaderMap, Request, Response};
use futures_util::future::BoxFuture;
use opentelemetry::metrics::Histogram;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::{KeyValue, global};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_http::{HeaderExtractor, HeaderInjector};
use opentelemetry_otlp::{LogExporter, MetricExporter, SpanExporter};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tower::{Layer, Service};
use tracing::Instrument as _;
use tracing::Subscriber;
use tracing::field::Empty;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::filter::{EnvFilter, FilterExt as _, filter_fn};
use tracing_subscriber::layer::Filter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{Layer as _, Registry};

/// The providers [`init`] started. Call [`Telemetry::shutdown`] before the process ends, so
/// what's still waiting is sent. Dropping it does the same.
#[must_use = "dropping it stops sending telemetry"]
pub struct Telemetry {
    traces: Option<SdkTracerProvider>,
    logs: Option<SdkLoggerProvider>,
    metrics: Option<SdkMeterProvider>,
}

impl Telemetry {
    /// Whether anything is being sent.
    pub fn exporting(&self) -> bool {
        self.traces.is_some() || self.logs.is_some() || self.metrics.is_some()
    }

    /// Sends what's waiting and stops. A collector that can't be reached is logged to stderr,
    /// not returned: it mustn't stop the process ending.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let results = [
            self.traces.take().map(|p| ("traces", p.shutdown())),
            self.logs.take().map(|p| ("logs", p.shutdown())),
            self.metrics.take().map(|p| ("metrics", p.shutdown())),
        ];
        for (signal, result) in results.into_iter().flatten() {
            if let Err(e) = result {
                eprintln!("couldn't send the last {signal}: {e}");
            }
        }
    }
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Sets up `tracing` for the process: stderr always, OTLP when configured (see the module's
/// comment). `service` is the name used when `OTEL_SERVICE_NAME` isn't set, `version` the
/// `service.version` unless `OTEL_RESOURCE_ATTRIBUTES` gives one, and `default_filter` the filter
/// used when `RUST_LOG` (for stderr) or `FLAGSTONE_OTEL_FILTER` (for OTLP) isn't set. Call it
/// once, before anything logs.
pub fn init(service: &str, version: &str, default_filter: &str) -> anyhow::Result<Telemetry> {
    // The exporter's client uses the process's rustls provider. Ring is the one Flagstone's other
    // clients use. If the app installed one already, that one stays. rustls 0.23.48 deprecates
    // ring for having no post-quantum key exchange; moving to aws-lc-rs is for all of them at once.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(Asked(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| default_filter.into()),
        ));

    // The builder reads OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES; what they give wins.
    let resource = {
        let mut builder = Resource::builder();
        if !set("OTEL_SERVICE_NAME") {
            builder = builder.with_service_name(service.to_string());
        }
        if !resource_attribute("service.version") {
            builder = builder.with_attribute(KeyValue::new("service.version", version.to_string()));
        }
        builder.build()
    };

    let traces = match on("TRACES") {
        true => Some(
            SdkTracerProvider::builder()
                .with_batch_exporter(SpanExporter::builder().with_http().build()?)
                .with_resource(resource.clone())
                .build(),
        ),
        false => None,
    };
    let logs = match on("LOGS") {
        true => Some(
            SdkLoggerProvider::builder()
                .with_batch_exporter(LogExporter::builder().with_http().build()?)
                .with_resource(resource.clone())
                .build(),
        ),
        false => None,
    };
    let metrics = match on("METRICS") {
        true => Some(
            SdkMeterProvider::builder()
                .with_reader(
                    PeriodicReader::builder(MetricExporter::builder().with_http().build()?).build(),
                )
                .with_resource(resource)
                .build(),
        ),
        false => None,
    };

    // A trace is continued from, and passed on in, W3C `traceparent` headers.
    global::set_text_map_propagator(TraceContextPropagator::new());
    if let Some(p) = &traces {
        global::set_tracer_provider(p.clone());
    }
    if let Some(p) = &metrics {
        global::set_meter_provider(p.clone());
    }

    let span_layer = traces.as_ref().map(|p| {
        tracing_opentelemetry::layer()
            .with_tracer(p.tracer("flagstone"))
            .with_filter(Asked(sent(default_filter)))
    });
    let log_layer = logs
        .as_ref()
        .map(|p| OpenTelemetryTracingBridge::new(p).with_filter(Asked(sent(default_filter))));

    Registry::default()
        .with(stderr)
        .with(span_layer)
        .with(log_layer)
        .try_init()?;

    let telemetry = Telemetry {
        traces,
        logs,
        metrics,
    };
    if telemetry.exporting() {
        let on: Vec<_> = [
            ("traces", telemetry.traces.is_some()),
            ("logs", telemetry.logs.is_some()),
            ("metrics", telemetry.metrics.is_some()),
        ]
        .into_iter()
        .filter_map(|(s, on)| on.then_some(s))
        .collect();
        tracing::info!(signals = %on.join(", "), "sending telemetry over OTLP");
    }
    Ok(telemetry)
}

/// Asks its filter about every span and event, rather than letting tracing-subscriber remember an
/// "always". With per-layer filters, each `enabled` pass leaves a note of which filters said no,
/// for the span or event that follows to use up. A check with nothing after it leaves its note
/// behind: sqlx asks `tracing::enabled!` before every query, and the event it then makes is
/// skipped for being below every filter's level. A callsite remembered as "always" skips the pass
/// that would replace the note, so reads the stale one, and on a server running job workers most
/// request spans were never exported. Asking every time keeps every note fresh, for one filter
/// check per span and event.
struct Asked<F>(F);

impl<S, F: Filter<S>> Filter<S> for Asked<F> {
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.0.enabled(meta, cx)
    }

    fn callsite_enabled(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        let interest = self.0.callsite_enabled(meta);
        match interest.is_always() {
            true => tracing::subscriber::Interest::sometimes(),
            false => interest,
        }
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.0.event_enabled(event, cx)
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        self.0.max_level_hint()
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        cx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_new_span(attrs, id, cx)
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        cx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_record(id, values, cx)
    }

    fn on_enter(&self, id: &tracing::span::Id, cx: tracing_subscriber::layer::Context<'_, S>) {
        self.0.on_enter(id, cx)
    }

    fn on_exit(&self, id: &tracing::span::Id, cx: tracing_subscriber::layer::Context<'_, S>) {
        self.0.on_exit(id, cx)
    }

    fn on_close(&self, id: tracing::span::Id, cx: tracing_subscriber::layer::Context<'_, S>) {
        self.0.on_close(id, cx)
    }
}

/// What's sent: what `FLAGSTONE_OTEL_FILTER` (or the app's default) lets through, and each
/// request's and each job's span. Never what the exporters' own HTTP clients log, as sending that would make more
/// of it, forever.
fn sent<S>(default_filter: &str) -> impl Filter<S> + use<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let filter = std::env::var("FLAGSTONE_OTEL_FILTER")
        .ok()
        .filter(|f| !f.trim().is_empty())
        .unwrap_or_else(|| default_filter.to_string());
    let filter = EnvFilter::new(filter).add_directive(
        "flagstone::http=info"
            .parse()
            .expect("a directive that parses"),
    );
    let filter = filter.add_directive(
        "flagstone::jobs=info"
            .parse()
            .expect("a directive that parses"),
    );
    let not_ours = filter_fn(|m| {
        let t = m.target();
        ![
            "opentelemetry",
            "reqwest",
            "hyper",
            "h2",
            "rustls",
            "tower",
            "want",
        ]
        .iter()
        .any(|p| t == *p || t.starts_with(&format!("{p}_")) || t.starts_with(&format!("{p}::")))
    });
    filter.and(not_ours)
}

/// Whether `OTEL_RESOURCE_ATTRIBUTES` gives `key`.
fn resource_attribute(key: &str) -> bool {
    std::env::var("OTEL_RESOURCE_ATTRIBUTES").is_ok_and(|attrs| {
        attrs
            .split(',')
            .any(|kv| kv.split_once('=').is_some_and(|(k, _)| k.trim() == key))
    })
}

/// Whether an environment variable has something in it.
fn set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| !v.trim().is_empty())
}

/// Whether a signal is sent: there's an endpoint for it, and it isn't turned off.
fn on(signal: &str) -> bool {
    let is = |name: &str, value: &str| {
        std::env::var(name).is_ok_and(|v| v.trim().eq_ignore_ascii_case(value))
    };
    !is("OTEL_SDK_DISABLED", "true")
        && !is(&format!("OTEL_{signal}_EXPORTER"), "none")
        && (set("OTEL_EXPORTER_OTLP_ENDPOINT")
            || set(&format!("OTEL_EXPORTER_OTLP_{signal}_ENDPOINT")))
}

/// The headers that carry the current span's trace to another service: add them to an outgoing
/// request. Empty if there's no trace.
pub fn trace_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    let cx = tracing::Span::current().context();
    global::get_text_map_propagator(|p| p.inject_context(&cx, &mut HeaderInjector(&mut headers)));
    headers
}

/// A layer for an app's router: a server span for each request, continuing the caller's trace,
/// and the `http.server.request.duration` histogram. Add it with `Router::layer`, which puts it
/// on each route, so it knows the route a request matched.
///
/// Responses with a 5xx status are logged as errors, as tower-http's `TraceLayer` did.
#[derive(Clone, Copy, Debug, Default)]
pub struct Http;

impl<S> Layer<S> for Http {
    type Service = HttpService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        HttpService { inner }
    }
}

/// The service [`Http`] makes.
#[derive(Clone, Debug)]
pub struct HttpService<S> {
    inner: S,
}

impl<S, B, R> Service<Request<B>> for HttpService<S>
where
    S: Service<Request<B>, Response = Response<R>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let start = Instant::now();
        let method = req.method().as_str().to_string();
        let route = req
            .extensions()
            .get::<MatchedPath>()
            .map(|p| p.as_str().to_string());
        let name = match &route {
            Some(route) => format!("{method} {route}"),
            None => method.clone(),
        };
        let span = tracing::info_span!(
            target: "flagstone::http",
            "request",
            otel.name = %name,
            otel.kind = "server",
            otel.status_code = Empty,
            http.request.method = %method,
            http.route = route.as_deref(),
            http.response.status_code = Empty,
        );
        let parent =
            global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(req.headers())));
        // A span the filter turned off has nothing to attach the parent to, which is fine.
        let _ = span.set_parent(parent);

        let future = {
            let _entered = span.enter();
            self.inner.call(req)
        };
        Box::pin(
            async move {
                let result = future.await;
                let span = tracing::Span::current();
                let mut attributes = vec![KeyValue::new("http.request.method", method)];
                if let Some(route) = route {
                    attributes.push(KeyValue::new("http.route", route));
                }
                if let Ok(response) = &result {
                    let status = response.status();
                    span.record("http.response.status_code", status.as_u16());
                    attributes.push(KeyValue::new(
                        "http.response.status_code",
                        i64::from(status.as_u16()),
                    ));
                    if status.is_server_error() {
                        span.record("otel.status_code", "ERROR");
                        tracing::error!(
                            target: "flagstone::http",
                            status = status.as_u16(),
                            latency_ms = start.elapsed().as_millis() as u64,
                            "the response was a server error"
                        );
                    }
                }
                duration().record(start.elapsed().as_secs_f64(), &attributes);
                result
            }
            .instrument(span),
        )
    }
}

/// `http.server.request.duration`, with the buckets the semantic conventions advise. It's made
/// at the first request, so after [`init`] has set the meter provider.
fn duration() -> &'static Histogram<f64> {
    static DURATION: OnceLock<Histogram<f64>> = OnceLock::new();
    DURATION.get_or_init(|| {
        global::meter("flagstone")
            .f64_histogram("http.server.request.duration")
            .with_unit("s")
            .with_description("How long the server took to answer each request.")
            .with_boundaries(vec![
                0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
            ])
            .build()
    })
}
