use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use flagstone::audit::{self, Entry};
use flagstone::config::Config;
use flagstone::db;
use flagstone::users::{self, UserChange};
use serde_json::json;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    version,
    about = "Sign-in and access-controlled collections for your apps"
)]
struct Cli {
    /// The config file.
    #[arg(
        long,
        short,
        env = "FLAGSTONE_CONFIG",
        default_value = "flagstone.toml",
        global = true
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve,
    /// Check the config and say what it declares. Doesn't touch the database.
    CheckConfig,
    /// Run the migrations and make the collection indexes match the config, then stop.
    Migrate,
    /// Flagstone admins in the users table.
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// People who have signed in, and service accounts.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Service accounts, which sign in with API keys.
    ServiceAccount {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// API keys.
    ApiKey {
        #[command(subcommand)]
        action: KeyAction,
    },
}

#[derive(Subcommand)]
enum AdminAction {
    /// Make someone who has signed in an admin, by email. Only accounts with the email confirmed.
    Grant { email: String },
    /// Stop someone being an admin through the users table (config admins stay admins).
    Revoke { email: String },
    /// List the admins in the users table.
    List,
}

#[derive(Subcommand)]
enum UserAction {
    /// Disable someone, by id, and end their sessions. Their keys stop until they're enabled.
    Disable { id: Uuid },
    /// Enable someone again, by id.
    Enable { id: Uuid },
    /// Keep everyone's accounts when a provider's address changes. Stop Flagstone, run this,
    /// change the config, then start it again. Both have to be exactly what its tokens say.
    ChangeIssuer { from: String, to: String },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Make a service account.
    Create {
        name: String,
        /// Make it a Flagstone admin.
        #[arg(long)]
        admin: bool,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Issue an API key for a service account and print it (it's shown this once).
    Create {
        /// The service account's name.
        account: String,
        /// A label for the key.
        #[arg(long, default_value = "cli")]
        name: String,
        /// What it's for, such as metrics. It then works for nothing else.
        #[arg(long)]
        audience: Option<String>,
        /// How long until it expires, such as 90d. Never, if left out.
        #[arg(long)]
        expires: Option<jiff::Span>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "flagstone=info,tower_http=info".into()),
        )
        .init();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Serve => {
            let listen = config.server.listen;
            let fs = flagstone::Flagstone::builder(config).build().await?;
            let app: flagstone::axum::Router = fs
                .router()
                .layer(tower_http::trace::TraceLayer::new_for_http());
            flagstone::serve(listen, app).await
        }
        Command::CheckConfig => check(&config),
        Command::Migrate => {
            let pool = db::connect(&config).await?;
            flagstone::prepare(&config, &pool).await?;
            println!("the database is up to date");
            Ok(())
        }
        Command::Admin { action } => {
            let pool = db::connect(&config).await?;
            db::migrate(&pool).await?;
            match action {
                AdminAction::Grant { email } => set_admin(&pool, &email, true).await,
                AdminAction::Revoke { email } => set_admin(&pool, &email, false).await,
                AdminAction::List => {
                    let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
                        "select kind, email, name from users where is_admin order by email, name",
                    )
                    .fetch_all(&pool)
                    .await?;
                    for (kind, email, name) in rows {
                        println!("{kind}\t{}", email.or(name).unwrap_or_default());
                    }
                    if !config.auth.admins.is_empty() || !config.auth.admin_groups.is_empty() {
                        println!(
                            "and from the config: {} by email, members of {}",
                            config.auth.admins.join(", "),
                            config.auth.admin_groups.join(", ")
                        );
                    }
                    Ok(())
                }
            }
        }
        Command::User { action } => {
            let pool = db::connect(&config).await?;
            db::migrate(&pool).await?;
            let system = flagstone::Principal::system();
            let mut tx = pool.begin().await?;
            let done = match action {
                UserAction::Disable { id } | UserAction::Enable { id } => {
                    let disabled = matches!(action, UserAction::Disable { .. });
                    let change = UserChange {
                        disabled: Some(disabled),
                        ..UserChange::default()
                    };
                    users::update(&mut tx, &system, id, change).await?;
                    let now = if disabled { "disabled" } else { "enabled" };
                    format!("{id} is {now}")
                }
                UserAction::ChangeIssuer { from, to } => {
                    let moved = users::change_issuer(&mut tx, &system, &from, &to).await?;
                    format!("moved {moved} people to {to}")
                }
            };
            tx.commit().await?;
            println!("{done}");
            Ok(())
        }
        Command::ServiceAccount {
            action:
                ServiceAction::Create {
                    name,
                    admin: is_admin,
                },
        } => {
            let pool = db::connect(&config).await?;
            db::migrate(&pool).await?;
            let id = users::create_service_account(&pool, &name, is_admin)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            audit::write_as(
                &pool,
                None,
                "cli",
                None,
                Entry::new("service_account.add")
                    .detail(json!({"user": id, "name": name, "is_admin": is_admin})),
            )
            .await?;
            println!("made service account {name} ({id})");
            Ok(())
        }
        Command::ApiKey {
            action:
                KeyAction::Create {
                    account,
                    name,
                    audience,
                    expires,
                },
        } => {
            let pool = db::connect(&config).await?;
            db::migrate(&pool).await?;
            let user: Option<Uuid> =
                sqlx::query_scalar("select id from users where kind = 'service' and issuer = 'flagstone' and subject = $1")
                    .bind(&account)
                    .fetch_optional(&pool)
                    .await?;
            let user = user.with_context(|| {
                format!(
                    "no service account {account}; make it with `flagstone service-account create`"
                )
            })?;
            let expires_at = expires
                .map(|d| -> anyhow::Result<_> {
                    let d = d.to_duration(jiff::SpanRelativeTo::days_are_24_hours())?;
                    anyhow::ensure!(d.is_positive(), "expiry must be positive");
                    Ok(jiff::Timestamp::now().checked_add(d)?)
                })
                .transpose()?;
            let (id, token) = flagstone::keys::issue_key_for(
                &pool,
                user,
                &name,
                audience.as_deref(),
                expires_at,
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            audit::write_as(
                &pool,
                None,
                "cli",
                None,
                Entry::new("api_key.add")
                    .detail(json!({"key": id, "user": user, "name": name, "audience": audience})),
            )
            .await?;
            eprintln!("API key {id} for {account}; it's shown only now:");
            println!("{token}");
            Ok(())
        }
    }
}

async fn set_admin(pool: &sqlx::PgPool, email: &str, on: bool) -> anyhow::Result<()> {
    let ids = users::set_admin_by_email(&mut *pool.acquire().await?, email, on).await?;
    match ids.len() {
        0 if on => bail!("no one has signed in with {email} confirmed yet"),
        0 => bail!("no one with {email} has signed in yet"),
        n => {
            let action = if on {
                "user.admin.grant"
            } else {
                "user.admin.revoke"
            };
            audit::write_as(
                pool,
                None,
                "cli",
                None,
                Entry::new(action).detail(json!({"email": email, "users": ids})),
            )
            .await?;
            println!(
                "{} {email} ({n} account{})",
                if on {
                    "made an admin:"
                } else {
                    "no longer an admin:"
                },
                if n == 1 { "" } else { "s" }
            );
            Ok(())
        }
    }
}

fn check(config: &Config) -> anyhow::Result<()> {
    let warnings = config.check()?;
    println!(
        "listens on {}, public at {}",
        config.server.listen, config.server.public_url
    );
    for p in &config.oidc {
        println!("sign-in: {} at {}", p.id, p.issuer);
    }
    if config.accounts_enabled() {
        let a = &config.accounts;
        let passkeys = if a.passkeys.origins.is_empty() {
            "off"
        } else {
            "on"
        };
        let email = match &config.smtp {
            Some(smtp) => format!("emails through {}", smtp.host),
            None => "no emails: admins confirm addresses and reset passwords".into(),
        };
        println!(
            "sign-in: Flagstone's own accounts, sign-up {}, passkeys {passkeys}, {email}",
            format!("{:?}", a.sign_up).to_lowercase()
        );
    }
    for (name, c) in &config.collections {
        let fields: Vec<String> = c
            .fields
            .iter()
            .map(|(n, f)| {
                let mut s = format!("{n}: {}", f.kind.name());
                if f.required {
                    s.push('!');
                }
                if f.unique {
                    s.push_str(" unique");
                }
                s
            })
            .collect();
        println!("collection {name}: {}", fields.join(", "));
    }
    for (name, _) in db::wanted_indexes(config) {
        println!("index {name}");
    }
    for w in warnings {
        println!("warning: {w}");
    }
    Ok(())
}
