# flagstone-server

The `flagstone` command: runs [Flagstone](../../README.md) on its own from a config file, for apps
that just call its REST API, and administers it.

```sh
cargo install --path crates/flagstone-server   # or: cargo build --release -p flagstone-server
# Signing in only through identity providers, with no password sign-in in the binary:
cargo install --path crates/flagstone-server --no-default-features

export FLAGSTONE_DATABASE_URL=postgres://flagstone:...@127.0.0.1:5432/flagstone
export FLAGSTONE_OIDC_SECRET=...                # whatever the config's client_secret_env names
flagstone --config flagstone.toml check-config
flagstone --config flagstone.toml serve
```

At start-up, `serve` runs the migrations and makes the collection indexes match the config. It finds
the identity provider at the first sign-in, so it starts, and API keys work, while the provider is
unreachable. It listens on `127.0.0.1:8090` unless `server.listen` says otherwise.

Without any `[[oidc]]` providers, people sign up and sign in with Flagstone's own accounts, by
invite unless `accounts.sign_up` says otherwise, with passkeys (`[accounts.passkeys]`) and email
through `[smtp]`. They come from the `accounts` feature, which is on by default. A deployment that
signs in only through providers can build with `--no-default-features`: that binary has no password
sign-in at all, and a config with `accounts.enabled = true` stops it at start-up.

| Command | Does |
| --- | --- |
| `serve` | Runs the server |
| `check-config` | Checks the config and lists its collections and indexes, without touching the database |
| `migrate` | Runs the migrations and syncs the indexes, then stops |
| `admin grant <email>` / `revoke <email>` / `list` | Flagstone admins in the users table (the person must have signed in once; `grant` reaches only accounts with that email confirmed) |
| `service-account create <name> [--admin]` | A user that signs in with API keys only |
| `api-key create <account> [--name <label>] [--audience metrics] [--expires 90d]` | Prints a new key for a service account, once |
| `user disable <id>` / `enable <id>` | Disables someone and ends their sessions, or enables them again |
| `user change-issuer <from> <to>` | Keeps everyone's accounts when a provider's address changes |

`--config` defaults to `flagstone.toml`, or `FLAGSTONE_CONFIG` if set. `RUST_LOG` sets the logging,
for example `flagstone=debug`.

[`examples/flagstone.toml`](../flagstone/examples/flagstone.toml) has every config section. The
library's documentation (`cargo doc -p flagstone --open`) describes each one, the access rules and
the REST API.
