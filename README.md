# Flagstone

Sign-in and access-controlled storage for [axum](https://github.com/tokio-rs/axum) apps.

Most apps need the same things before their first real feature: people signing in, data that only
the right people can see or change, a record of who changed what, and somewhere to keep files.
Flagstone is those things, done once and tested, on Postgres:

- **Sign-in** through any OIDC provider, or, with the `accounts` feature, Flagstone's own accounts
  (password, passkeys, invites and email confirmation), with sessions, API keys and cookie sign-in
  for your own pages.
- **Collections** of records you declare in code or TOML, checked against their fields, with
  revisions, optimistic locking and full-text search.
- **Access rules** that read like a policy: roles from groups, grants, owners, parent records, teams
  and share links, applied the same way to the REST API and your own handlers.
- **Permissions on your own operations**, such as deploying or chatting, on resources your app
  keeps itself: scoped to a tenant, inherited only where you say, and checked by `#[requires]`
  before the function's body runs.
- **An audit log**, plus background jobs and events written in the same transaction as each change.
- **OpenTelemetry**, with the `otel` feature: a span and a duration metric for each request,
  continuing the caller's trace, and your logs, sent to a collector over OTLP.

Use it as a library inside your own server, or run it on its own and call its REST API.

## In your own server

```rust
use flagstone::axum::{Json, Router, extract::State, routing::get};
use flagstone::config::{Collection, Config, Field, OidcProvider, Subject};
use flagstone::{Flagstone, ListQuery, Principal};
use serde_json::Value;

let fs = Flagstone::builder(Config::new("https://app.example.com/fs".parse()?))
    .provider(OidcProvider::new("main", "https://id.example.com".parse()?, "my-app"))
    .collection("documents", Collection::new()
        .field("title", Field::string().required())
        .field("status", Field::enumeration(["draft", "published"]))
        .read([Subject::group("staff")])
        .create([Subject::group("writers")]))
    .database_url(&database_url)
    .build()
    .await?;

// In your own handlers, as whoever is calling, under the same rules:
async fn published(State(fs): State<Flagstone>, p: Principal) -> flagstone::ApiResult<Json<Value>> {
    let page = fs.records("documents")?
        .list(&p, &ListQuery::new().filter("status", "published"))
        .await?;
    Ok(Json(serde_json::to_value(page).unwrap()))
}

let app = Router::new()
    .route("/published", get(published))
    .with_state(fs.clone())
    .nest("/fs", fs.router()); // sign-in, the REST API, admin and health checks
flagstone::serve("0.0.0.0:8090".parse()?, app).await?;
```

[`examples/custom_server.rs`](crates/flagstone/examples/custom_server.rs) is a complete version:
`cargo run -p flagstone --example custom_server`.

## On its own

Describe your collections in a config file:

```toml
[server]
public_url = "https://records.example.com"

[[oidc]]
id = "main"
issuer = "https://id.example.com"
client_id = "flagstone"
client_secret_env = "FLAGSTONE_OIDC_SECRET"

[collections.documents.fields]
title = { type = "string", required = true, searchable = true }
status = { type = "enum", values = ["draft", "published"] }

[collections.documents.access]
read = ["group:staff"]
create = ["group:writers"]
```

Then run it, and call it from any app:

```sh
flagstone --config flagstone.toml serve

curl -H "Authorization: Bearer $TOKEN" \
  'https://records.example.com/api/c/documents?status=published'
```

See [`flagstone-server`](crates/flagstone-server) for its commands.

## Documentation

The library's documentation covers the config, the access rules, the REST API and running it in
production. Until it's on docs.rs, build it with:

```sh
cargo doc -p flagstone --open
```

## Status

Version 0.1. It isn't on crates.io yet, and it hasn't had an outside security review. It needs
Rust 1.94 or newer and Postgres; files are kept in a folder beside it.

To run the tests you need podman or docker: `scripts/test.sh` runs them all against a throwaway
Postgres.

Before a release, run `scripts/check.sh`. It checks the Rust 1.94 minimum, separate feature builds,
formatting, clippy and documentation, then runs the minimal and full test suites, a real-provider
sign-in through Hydra, and `cargo audit`. Install the minimum toolchain with
`rustup toolchain install 1.94` and the advisory checker with `cargo install cargo-audit --locked` first.
`.cargo/audit.toml` ignores one advisory, with the reason beside it; a passing test suite alone is
not release sign-off.

Timestamps in the Rust API use `jiff::Timestamp`; JSON timestamps remain RFC 3339 strings and
PostgreSQL columns remain `timestamptz`. Duration settings and `expires_in` accept fixed periods
such as `12h`, `7d`, `2w`, or `1h 30m`. Days mean 24 hours and weeks mean seven days; calendar
months and years are rejected because they do not have a fixed length.

## Licence

Flagstone is licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you say otherwise, any contribution you submit
for inclusion in Flagstone is licensed the same way, without any additional terms or conditions.
