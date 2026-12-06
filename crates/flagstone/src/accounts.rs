//! Flagstone's own accounts, for apps without an identity provider: sign-up and sign-in with an
//! email and password, passkeys (with the `passkeys` feature), confirming emails, and resetting
//! passwords. Only with the `accounts` feature, which is off by default: a build without it has no
//! password sign-in, whatever the config says. With it, they're on when
//! `[accounts] enabled = true`, or when there are no `[[oidc]]` providers.
//!
//! It's an API for your app's own pages; Flagstone has no pages of its own.
//!
//! | Route | Does |
//! | --- | --- |
//! | `POST /auth/local/sign-up` | `{"email", "password", "name", "invite"}`. Gives back a session (201), or `{"status": "verify_email"}` or `{"status": "pending_approval"}` (202) |
//! | `POST /auth/local/sign-in` | `{"email", "password"}`. Gives back a session, as `/auth/exchange` does. 401 for a wrong password or a disabled account; 403 for one awaiting approval or confirmation |
//! | `POST /auth/local/verify` | `{"token"}` from the confirmation email. 204 |
//! | `POST /auth/local/verify/resend` | `{"email"}`. 202 `{"status": "sent_if_unconfirmed"}` whether or not there's such an account; 404 when addresses aren't confirmed |
//! | `POST /auth/local/password/forgot` | `{"email"}`. Sends a reset link if there's such an account, and it isn't disabled. 202 `{"status": "sent_if_account"}` either way; 503 without a mailer |
//! | `POST /auth/local/password/reset` | `{"token", "password"}`. Ends every session the account has. 204 |
//! | `POST /auth/local/password` | `{"current_password", "new_password"}`, with a session (403 with an API key, or a wrong current password). Ends its other sessions. 204 |
//! | `POST /auth/local/passkeys/register/start`, `.../finish` | Adds a passkey to the signed-in account: `start` takes `{"name"}`, `finish` takes `{"ceremony", "credential"}` and gives back 201 `{"id", "name"}`. Up to 20 an account |
//! | `POST /auth/local/passkeys/sign-in/start`, `.../finish` | Signs in with a passkey; `finish` takes `{"ceremony", "credential"}` and gives back a session |
//! | `GET /auth/local/passkeys`, `DELETE /auth/local/passkeys/{id}` | The signed-in account's passkeys |
//! | `POST /admin/invites`, `GET /admin/invites`, `DELETE /admin/invites/{id}` | Invites, for admins. `POST` takes `{"email", "send"}` and gives back 201 `{"token", "link", "expires_at", "mailed"}`; `mailed` is false if the email didn't go, and the invite still stands |
//! | `POST /admin/users/{id}/password-reset` | A reset link, for an admin to send or hand over |
//!
//! **Who may sign up** is `accounts.sign_up`: `invite` (the default) needs an invite from an
//! admin; `approval` lets anyone sign up, but an admin enables each account
//! (`PATCH /admin/users/{id}` with `{"disabled": false}`) before it can sign in; `open` lets
//! anyone in.
//!
//! **Email** goes through a [`Mailer`]: your own, given to
//! [`Builder::mailer`](crate::Builder::mailer), or `SmtpMailer` from the config's `[smtp]`, with the
//! `smtp` feature. With a mailer, accounts confirm their address before they can sign in, and
//! people can reset their own passwords. Without one, nothing is emailed: admins confirm addresses
//! (`{"email_verified": true}`) and hand over reset links themselves.
//!
//! An account's email only counts towards `auth.admins` once it's confirmed. Passwords are kept as
//! Argon2id hashes. Sign-ins are limited per address (`[limits] sign_in`), per account from one
//! address (10 in 15 minutes), and per account (100 an hour). Sign-ups are 5 an hour for each
//! email, and confirmation and reset emails 3 an hour. The answers don't say whether an account
//! exists, except to a sign-up when addresses aren't confirmed, which answers 409.
//!
//! The passkey routes need the `passkeys` feature and `accounts.passkeys.origins`; without them
//! they're 404s.
//!
//! Password work is also capped by `accounts.password_workers` (4 by default, 1-64). When every
//! slot is busy, requests get 503 instead of adding more blocking threads or queueing more hashes.
//! A cancelled request keeps its slot until the underlying password work stops. Hashing holds no
//! database connection; invite and reset tokens are rechecked and consumed afterwards.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use axum::{Json, Router};
use futures_util::future::BoxFuture;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use url::Url;
use uuid::Uuid;

use crate::Flagstone;
use crate::api::auth::{no_store, open_session};
use crate::audit::{self, Entry};
use crate::config::SignUp;
use crate::error::{ApiError, ApiResult};
use crate::limits::Limit;
use crate::principal::{ClientIp, Principal, Via};
use crate::tokens;

/// The issuer of Flagstone's own accounts in the users table. Their subject is their user id.
pub const ISSUER: &str = "local";

const VERIFY_FOR: Duration = Duration::from_secs(48 * 3600);
const RESET_FOR: Duration = Duration::from_secs(3600);
const MAX_PASSWORD_BYTES: usize = 1024;

// Mail -------------------------------------------------------------------------------------------

/// What an email is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MailKind {
    /// Confirming the address an account signed up with.
    Verify,
    /// Resetting a password.
    Reset,
    /// An invite to make an account.
    Invite,
}

/// An email for a [`Mailer`] to send. [`Mail::subject`] and [`Mail::text`] are a plain default.
#[derive(Debug, Clone)]
pub struct Mail {
    pub kind: MailKind,
    pub to: String,
    /// The one-time token. It's in `link`, if there is one.
    pub token: String,
    /// The page in your app that takes the token (`accounts.verify_url` and the others), with
    /// `?token=` added.
    pub link: Option<Url>,
    pub expires_at: Timestamp,
    /// Where Flagstone is, `server.public_url`'s host, to say what the email is about.
    pub site: String,
}

impl Mail {
    pub fn subject(&self) -> String {
        match self.kind {
            MailKind::Verify => format!("Confirm your email for {}", self.site),
            MailKind::Reset => format!("Reset your password for {}", self.site),
            MailKind::Invite => format!("You're invited to {}", self.site),
        }
    }

    pub fn text(&self) -> String {
        let how = match &self.link {
            Some(link) => format!("Open this link:\n\n{link}\n"),
            None => format!("Use this code:\n\n{}\n", self.token),
        };
        let until = self.expires_at.strftime("%Y-%m-%d %H:%M UTC");
        match self.kind {
            MailKind::Verify => format!(
                "To confirm this address for your account at {}, {how}\nIt works until {until}. If you didn't make an account, you can ignore this email.\n",
                self.site
            ),
            MailKind::Reset => format!(
                "To choose a new password for your account at {}, {how}\nIt works once, until {until}. If you didn't ask for this, you can ignore this email; your password hasn't changed.\n",
                self.site
            ),
            MailKind::Invite => format!(
                "You've been invited to make an account at {}. To make it, {how}\nIt works until {until}.\n",
                self.site
            ),
        }
    }
}

/// Sends Flagstone's emails. Implement it with your own email service, or use `SmtpMailer` (the
/// `smtp` feature). A failure is logged; people can ask again.
pub trait Mailer: Send + Sync + 'static {
    fn send(&self, mail: Mail) -> BoxFuture<'static, anyhow::Result<()>>;
}

#[cfg(feature = "smtp")]
pub use smtp::SmtpMailer;

#[cfg(feature = "smtp")]
mod smtp {
    use super::{Mail, Mailer};
    use crate::config::{Smtp, SmtpTls};
    use anyhow::Context;
    use futures_util::future::BoxFuture;
    use lettre::message::Mailbox;
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    /// A [`Mailer`] that sends through an SMTP server, from the config's `[smtp]`.
    pub struct SmtpMailer {
        transport: AsyncSmtpTransport<Tokio1Executor>,
        from: Mailbox,
    }

    impl SmtpMailer {
        pub fn new(smtp: &Smtp) -> anyhow::Result<Self> {
            let host = smtp.host.as_str();
            let mut builder = match smtp.tls {
                SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host)?,
                SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?,
                SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
            };
            if let Some(port) = smtp.port {
                builder = builder.port(port);
            }
            if let (Some(user), Some(env)) = (&smtp.username, &smtp.password_env) {
                let password = std::env::var(env)
                    .with_context(|| format!("smtp.password_env names {env}, which isn't set"))?;
                builder = builder.credentials(Credentials::new(user.clone(), password));
            }
            let from = smtp
                .from
                .parse()
                .with_context(|| format!("smtp.from {:?} isn't an address", smtp.from))?;
            Ok(SmtpMailer {
                transport: builder.build(),
                from,
            })
        }
    }

    impl Mailer for SmtpMailer {
        fn send(&self, mail: Mail) -> BoxFuture<'static, anyhow::Result<()>> {
            let message = mail
                .to
                .parse::<Mailbox>()
                .map_err(anyhow::Error::from)
                .and_then(|to| {
                    Ok(Message::builder()
                        .from(self.from.clone())
                        .to(to)
                        .subject(mail.subject())
                        .header(ContentType::TEXT_PLAIN)
                        .body(mail.text())?)
                });
            let transport = self.transport.clone();
            Box::pin(async move {
                transport.send(message?).await?;
                Ok(())
            })
        }
    }
}

// Routes -----------------------------------------------------------------------------------------

/// `/auth/local`: sign-up, sign-in, passwords and passkeys. Not found when accounts are off.
pub fn routes() -> Router<Flagstone> {
    let r = Router::new()
        .route("/auth/local/sign-up", post(sign_up))
        .route("/auth/local/sign-in", post(sign_in))
        .route("/auth/local/verify", post(verify))
        .route("/auth/local/verify/resend", post(resend))
        .route("/auth/local/password/forgot", post(forgot))
        .route("/auth/local/password/reset", post(reset))
        .route("/auth/local/password", post(change_password));
    #[cfg(feature = "passkeys")]
    let r = r.merge(crate::passkeys::routes());
    r
}

/// Invites and reset links, under `/admin`.
pub fn admin_routes() -> Router<Flagstone> {
    Router::new()
        .route("/admin/invites", post(add_invite).get(list_invites))
        .route("/admin/invites/{id}", delete(remove_invite))
        .route("/admin/users/{id}/password-reset", post(admin_reset))
}

/// The routes that start a sign-in or send an email, for `[limits] sign_in`.
pub(crate) const SIGN_IN_PATHS: &[&str] = &[
    "/auth/local/sign-up",
    "/auth/local/sign-in",
    "/auth/local/verify",
    "/auth/local/verify/resend",
    "/auth/local/password/forgot",
    "/auth/local/password/reset",
    "/auth/local/passkeys/sign-in/start",
    "/auth/local/passkeys/sign-in/finish",
];

pub(crate) fn require_on(fs: &Flagstone) -> ApiResult<()> {
    if fs.config.accounts_enabled() {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

/// Whether accounts must confirm their email before signing in.
pub(crate) fn verify_needed(fs: &Flagstone) -> bool {
    fs.mailer.is_some() && fs.config.accounts.verify_email.unwrap_or(true)
}

fn normal_email(email: &str) -> ApiResult<String> {
    let email = email.trim();
    let ok = email.len() <= 254
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        && !email.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(email.to_string())
    } else {
        Err(ApiError::bad("that isn't an email address"))
    }
}

fn check_password(fs: &Flagstone, password: &str) -> ApiResult<()> {
    let min = fs.config.accounts.min_password_length;
    if password.chars().count() < min {
        return Err(ApiError::bad(format!(
            "the password needs at least {min} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::bad("the password is too long"));
    }
    Ok(())
}

/// Bounds the memory and blocking threads used by password work. The permit lives inside the
/// blocking job, so cancelling an HTTP request cannot free a slot while its Argon2 work continues.
#[derive(Clone)]
pub(crate) struct PasswordWork {
    slots: Arc<tokio::sync::Semaphore>,
}

impl PasswordWork {
    pub(crate) fn new(workers: usize) -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(workers)),
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> ApiResult<T> + Send + 'static,
    ) -> ApiResult<T> {
        let permit = self.slots.clone().try_acquire_owned().map_err(|_| {
            ApiError::Unavailable("password processing is busy; try again shortly".into())
        })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(anyhow::Error::from)?
    }
}

async fn hash_password(fs: &Flagstone, password: String) -> ApiResult<String> {
    fs.password_work
        .run(move || {
            let salt = SaltString::generate(&mut OsRng);
            Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| ApiError::from(anyhow::anyhow!("hashing a password: {e}")))
        })
        .await
}

/// Checks a password against a hash. Without a hash, it checks against a made-up one, so that an
/// account that doesn't exist takes as long as a wrong password.
async fn password_matches(
    fs: &Flagstone,
    password: String,
    hash: Option<String>,
) -> ApiResult<bool> {
    static DUMMY: OnceLock<String> = OnceLock::new();
    fs.password_work
        .run(move || {
            let hash = hash.unwrap_or_else(|| {
                DUMMY
                    .get_or_init(|| {
                        let salt = SaltString::generate(&mut OsRng);
                        Argon2::default()
                            .hash_password(b"not anyone's password", &salt)
                            .expect("hashing works")
                            .to_string()
                    })
                    .clone()
            });
            let Ok(parsed) = PasswordHash::new(&hash) else {
                return Ok(false);
            };
            Ok(Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok())
        })
        .await
}

/// Makes a one-time token for an account, keeping only its hash.
async fn new_token(
    conn: &mut PgConnection,
    kind: MailKind,
    user_id: Option<Uuid>,
    email: Option<&str>,
    created_by: Option<Uuid>,
    lasts: Duration,
) -> ApiResult<(String, Timestamp)> {
    let token = tokens::new(tokens::ACCOUNT);
    let expires_at = Timestamp::now()
        .checked_add(jiff::SignedDuration::try_from(lasts).map_err(anyhow::Error::from)?)
        .map_err(anyhow::Error::from)?;
    let kind = match kind {
        MailKind::Verify => "verify",
        MailKind::Reset => "reset",
        MailKind::Invite => "invite",
    };
    sqlx::query(
        "insert into account_tokens (token_hash, kind, user_id, email, created_by, confirms_email, expires_at)
         values ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tokens::hash(&token))
    .bind(kind)
    .bind(user_id)
    .bind(email)
    .bind(created_by)
    .bind(kind == "reset" && created_by.is_none())
    .bind(jiff_sqlx::ToSqlx::to_sqlx(expires_at))
    .execute(&mut *conn)
    .await?;
    Ok((token, expires_at))
}

fn mail(fs: &Flagstone, kind: MailKind, to: &str, token: String, expires_at: Timestamp) -> Mail {
    let page = match kind {
        MailKind::Verify => &fs.config.accounts.verify_url,
        MailKind::Reset => &fs.config.accounts.reset_url,
        MailKind::Invite => &fs.config.accounts.invite_url,
    };
    let link = page.clone().map(|mut u| {
        u.query_pairs_mut().append_pair("token", &token);
        u
    });
    Mail {
        kind,
        to: to.to_string(),
        token,
        link,
        expires_at,
        site: fs
            .config
            .server
            .public_url
            .host_str()
            .unwrap_or("Flagstone")
            .to_string(),
    }
}

/// Sends an email, logging a failure. Returns whether it went.
async fn send(fs: &Flagstone, mail: Mail) -> bool {
    let Some(mailer) = fs.mailer.clone() else {
        return false;
    };
    let kind = mail.kind;
    match mailer.send(mail).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), ?kind, "sending an email failed");
            false
        }
    }
}

/// Limits how often something is done for one account, whoever does it.
async fn limit_account(fs: &Flagstone, what: &str, email: &str, limit: Limit) -> ApiResult<()> {
    fs.limit(what, &format!("email:{}", email.to_lowercase()), limit)
        .await
}

fn accepted(status: &str) -> Response {
    (StatusCode::ACCEPTED, Json(json!({ "status": status }))).into_response()
}

// Sign-up and sign-in ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct SignUpIn {
    email: String,
    password: String,
    name: Option<String>,
    invite: Option<String>,
}

async fn sign_up(
    State(fs): State<Flagstone>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(body): Json<SignUpIn>,
) -> ApiResult<Response> {
    require_on(&fs)?;
    let email = normal_email(&body.email)?;
    check_password(&fs, &body.password)?;
    let name = body
        .name
        .map(|n| n.trim().chars().take(200).collect::<String>())
        .filter(|n| !n.is_empty());
    limit_account(
        &fs,
        "fs:sign_up",
        &email,
        Limit::new(5, Duration::from_secs(3600)),
    )
    .await?;

    let mode = fs.config.accounts.sign_up;
    if let Some(token) = &body.invite {
        let invite: Option<(Option<String>,)> = sqlx::query_as(
            "select email from account_tokens where token_hash = $1 and kind = 'invite' and expires_at > now()",
        )
        .bind(tokens::hash(token))
        .fetch_optional(&fs.db)
        .await?;
        let Some((for_email,)) = invite else {
            return Err(ApiError::bad("that invite has expired or was already used"));
        };
        if for_email.is_some_and(|e| !e.eq_ignore_ascii_case(&email)) {
            return Err(ApiError::bad("that invite is for another email address"));
        }
    } else if mode == SignUp::Invite {
        return Err(ApiError::forbidden("signing up needs an invite"));
    }
    // The preflight releases its connection before hashing. The transaction below rechecks and
    // consumes the invite, so a concurrent use or expiry during hashing still refuses sign-up.
    let hash = hash_password(&fs, body.password).await?;

    let mut tx = fs.db.begin().await?;
    // An invite is used up by the account it makes.
    let invite: Option<(Option<String>, bool)> = match &body.invite {
        Some(token) => {
            let found = sqlx::query_as(
                "delete from account_tokens where token_hash = $1 and kind = 'invite' and expires_at > now()
                 returning email, mailed",
            )
            .bind(tokens::hash(token))
            .fetch_optional(&mut *tx)
            .await?;
            match found {
                Some(invite) => Some(invite),
                None => return Err(ApiError::bad("that invite has expired or was already used")),
            }
        }
        None => None,
    };
    if let Some((Some(for_email), _)) = &invite
        && !for_email.eq_ignore_ascii_case(&email)
    {
        return Err(ApiError::bad("that invite is for another email address"));
    }
    if invite.is_none() && mode == SignUp::Invite {
        return Err(ApiError::forbidden("signing up needs an invite"));
    }
    let pending = invite.is_none() && mode == SignUp::Approval;
    // An invite emailed to this address shows that it's theirs.
    let verified = matches!(&invite, Some((Some(_), true)));
    let must_verify = verify_needed(&fs) && !verified;

    let taken: bool = sqlx::query_scalar(
        "select exists (select 1 from users where issuer = $1 and lower(email) = lower($2))",
    )
    .bind(ISSUER)
    .bind(&email)
    .fetch_one(&mut *tx)
    .await?;
    if taken {
        if must_verify {
            // Don't say that there's an account: the address's owner can sign in or reset.
            return Ok(accepted("verify_email"));
        }
        return Err(ApiError::Conflict(
            "there's already an account with this email".into(),
        ));
    }
    let id = Uuid::now_v7();
    sqlx::query(
        "insert into users (id, kind, issuer, subject, email, email_verified, name, disabled, pending)
         values ($1, 'person', $2, $3, $4, $5, $6, $7, $7)",
    )
    .bind(id)
    .bind(ISSUER)
    .bind(id.to_string())
    .bind(&email)
    .bind(verified)
    .bind(&name)
    .bind(pending)
    .execute(&mut *tx)
    .await?;
    sqlx::query("insert into passwords (user_id, hash) values ($1, $2)")
        .bind(id)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
    let confirm = if must_verify {
        Some(new_token(&mut tx, MailKind::Verify, Some(id), None, None, VERIFY_FOR).await?)
    } else {
        None
    };
    let detail = json!({"invited": invite.is_some(), "pending": pending});
    audit::write_as(
        &mut *tx,
        Some(id),
        &email,
        ip.as_deref(),
        Entry::new("auth.sign_up").detail(detail),
    )
    .await?;
    tx.commit().await?;

    if let Some((token, expires_at)) = confirm {
        send(&fs, mail(&fs, MailKind::Verify, &email, token, expires_at)).await;
        return Ok(accepted("verify_email"));
    }
    if pending {
        return Ok(accepted("pending_approval"));
    }
    let session = open_session(&fs, id, ISSUER, &headers).await?;
    Ok(no_store(
        (StatusCode::CREATED, Json(session)).into_response(),
    ))
}

#[derive(Deserialize)]
struct SignInIn {
    email: String,
    password: String,
}

async fn sign_in(
    State(fs): State<Flagstone>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(body): Json<SignInIn>,
) -> ApiResult<Response> {
    require_on(&fs)?;
    let email = body.email.trim().to_string();
    // Tight from one address, looser from all of them, so that guessing is slow but a stranger
    // can't easily lock someone out.
    let key = format!("{}|{}", email.to_lowercase(), ip.as_deref().unwrap_or("?"));
    fs.limit(
        "fs:local_sign_in",
        &key,
        Limit::new(10, Duration::from_secs(900)),
    )
    .await?;
    limit_account(
        &fs,
        "fs:local_sign_in_any",
        &email,
        Limit::new(100, Duration::from_secs(3600)),
    )
    .await?;
    let found: Option<(Uuid, String)> = sqlx::query_as(
        "select u.id, p.hash from users u join passwords p on p.user_id = u.id
         where u.issuer = $1 and lower(u.email) = lower($2)",
    )
    .bind(ISSUER)
    .bind(&email)
    .fetch_optional(&fs.db)
    .await?;
    let (id, hash) = found
        .map(|(i, h)| (Some(i), Some(h)))
        .unwrap_or((None, None));
    let matches = password_matches(&fs, body.password, hash).await?;
    let Some(id) = id.filter(|_| matches) else {
        return Err(ApiError::Unauthorized(
            "the email or password is wrong".into(),
        ));
    };
    let session = finish_sign_in(&fs, id, "local", ip.as_deref(), &headers).await?;
    Ok(no_store(Json(session).into_response()))
}

/// After a password or passkey checks out: refuses an account that isn't ready, or gives a session.
pub(crate) async fn finish_sign_in(
    fs: &Flagstone,
    id: Uuid,
    method: &str,
    ip: Option<&str>,
    headers: &HeaderMap,
) -> ApiResult<crate::api::auth::SessionOut> {
    let (email, disabled, pending, verified): (Option<String>, bool, bool, bool) = sqlx::query_as(
        "update users set last_seen_at = case when disabled or pending then last_seen_at else now() end
         where id = $1 returning email, disabled, pending, email_verified",
    )
    .bind(id)
    .fetch_one(&fs.db)
    .await?;
    if pending {
        return Err(ApiError::forbidden(
            "an admin hasn't approved this account yet",
        ));
    }
    if disabled {
        return Err(ApiError::Unauthorized("this account is disabled".into()));
    }
    if verify_needed(fs) && !verified {
        return Err(ApiError::forbidden(
            "confirm your email address first: the link is in the email we sent",
        ));
    }
    audit::write_as(
        &fs.db,
        Some(id),
        email.as_deref().unwrap_or("?"),
        ip,
        Entry::new("auth.sign_in").detail(json!({"provider": ISSUER, "method": method})),
    )
    .await?;
    open_session(fs, id, ISSUER, headers).await
}

// Confirming an address --------------------------------------------------------------------------

#[derive(Deserialize)]
struct TokenIn {
    token: String,
}

async fn verify(
    State(fs): State<Flagstone>,
    ClientIp(ip): ClientIp,
    Json(body): Json<TokenIn>,
) -> ApiResult<StatusCode> {
    require_on(&fs)?;
    let mut tx = fs.db.begin().await?;
    let user: Option<Uuid> = sqlx::query_scalar(
        "delete from account_tokens where token_hash = $1 and kind = 'verify' and expires_at > now()
         returning user_id",
    )
    .bind(tokens::hash(&body.token))
    .fetch_optional(&mut *tx)
    .await?
    .flatten();
    let Some(id) = user else {
        return Err(ApiError::bad("that link has expired or was already used"));
    };
    let email: Option<String> =
        sqlx::query_scalar("update users set email_verified = true where id = $1 returning email")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    audit::write_as(
        &mut *tx,
        Some(id),
        email.as_deref().unwrap_or("?"),
        ip.as_deref(),
        Entry::new("auth.verify_email"),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct EmailIn {
    email: String,
}

async fn resend(State(fs): State<Flagstone>, Json(body): Json<EmailIn>) -> ApiResult<Response> {
    require_on(&fs)?;
    if !verify_needed(&fs) {
        return Err(ApiError::NotFound);
    }
    let email = body.email.trim().to_string();
    limit_account(
        &fs,
        "fs:mail",
        &email,
        Limit::new(3, Duration::from_secs(3600)),
    )
    .await?;
    let mut tx = fs.db.begin().await?;
    let user: Option<(Uuid, String)> = sqlx::query_as(
        "select id, email from users where issuer = $1 and lower(email) = lower($2) and not email_verified",
    )
    .bind(ISSUER)
    .bind(&email)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, to)) = user else {
        return Ok(accepted("sent_if_unconfirmed"));
    };
    sqlx::query("delete from account_tokens where user_id = $1 and kind = 'verify'")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let (token, expires_at) =
        new_token(&mut tx, MailKind::Verify, Some(id), None, None, VERIFY_FOR).await?;
    tx.commit().await?;
    send(&fs, mail(&fs, MailKind::Verify, &to, token, expires_at)).await;
    Ok(accepted("sent_if_unconfirmed"))
}

// Passwords --------------------------------------------------------------------------------------

async fn forgot(State(fs): State<Flagstone>, Json(body): Json<EmailIn>) -> ApiResult<Response> {
    require_on(&fs)?;
    if fs.mailer.is_none() {
        return Err(ApiError::Unavailable(
            "this server can't send email: ask an admin to reset your password".into(),
        ));
    }
    let email = body.email.trim().to_string();
    limit_account(
        &fs,
        "fs:mail",
        &email,
        Limit::new(3, Duration::from_secs(3600)),
    )
    .await?;
    let mut tx = fs.db.begin().await?;
    let user: Option<(Uuid, String)> = sqlx::query_as(
        "select id, email from users where issuer = $1 and lower(email) = lower($2) and not disabled",
    )
    .bind(ISSUER)
    .bind(&email)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, to)) = user else {
        return Ok(accepted("sent_if_account"));
    };
    let (token, expires_at) = reset_token(&mut tx, id, None).await?;
    tx.commit().await?;
    send(&fs, mail(&fs, MailKind::Reset, &to, token, expires_at)).await;
    Ok(accepted("sent_if_account"))
}

/// A new reset token for someone, replacing any they had.
async fn reset_token(
    tx: &mut PgConnection,
    id: Uuid,
    by: Option<Uuid>,
) -> ApiResult<(String, Timestamp)> {
    sqlx::query("delete from account_tokens where user_id = $1 and kind = 'reset'")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    new_token(tx, MailKind::Reset, Some(id), None, by, RESET_FOR).await
}

#[derive(Deserialize)]
struct ResetIn {
    token: String,
    password: String,
}

async fn reset(
    State(fs): State<Flagstone>,
    ClientIp(ip): ClientIp,
    Json(body): Json<ResetIn>,
) -> ApiResult<StatusCode> {
    require_on(&fs)?;
    check_password(&fs, &body.password)?;
    let valid: bool = sqlx::query_scalar(
        "select exists (select 1 from account_tokens where token_hash = $1 and kind = 'reset'
                        and expires_at > now() and user_id is not null)",
    )
    .bind(tokens::hash(&body.token))
    .fetch_one(&fs.db)
    .await?;
    if !valid {
        return Err(ApiError::bad("that link has expired or was already used"));
    }
    // No connection or row lock is held during hashing. Consume and revalidate afterwards.
    let hash = hash_password(&fs, body.password).await?;
    let mut tx = fs.db.begin().await?;
    let user: Option<(Option<Uuid>, bool)> = sqlx::query_as(
        "delete from account_tokens where token_hash = $1 and kind = 'reset' and expires_at > now()
         returning user_id, confirms_email",
    )
    .bind(tokens::hash(&body.token))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((Some(id), confirms_email)) = user else {
        return Err(ApiError::bad("that link has expired or was already used"));
    };
    set_password(&mut tx, id, &hash).await?;
    // Only a link that was emailed shows the address is theirs; one from an admin doesn't.
    let email: Option<String> = sqlx::query_scalar(
        "update users set email_verified = email_verified or $2 where id = $1 returning email",
    )
    .bind(id)
    .bind(confirms_email)
    .fetch_one(&mut *tx)
    .await?;
    end_sessions(&mut tx, id, None).await?;
    audit::write_as(
        &mut *tx,
        Some(id),
        email.as_deref().unwrap_or("?"),
        ip.as_deref(),
        Entry::new("auth.password_reset"),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ChangeIn {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(fs): State<Flagstone>,
    p: Principal,
    Json(body): Json<ChangeIn>,
) -> ApiResult<StatusCode> {
    require_on(&fs)?;
    let (id, session) = own_session(&p)?;
    check_password(&fs, &body.new_password)?;
    let hash: Option<String> = sqlx::query_scalar(
        "select p.hash from passwords p join users u on u.id = p.user_id where u.id = $1 and u.issuer = $2",
    )
    .bind(id)
    .bind(ISSUER)
    .fetch_optional(&fs.db)
    .await?;
    if hash.is_none() {
        return Err(ApiError::bad(
            "this account signs in with a provider, not a password",
        ));
    }
    if !password_matches(&fs, body.current_password, hash).await? {
        return Err(ApiError::forbidden("the current password is wrong"));
    }
    let hash = hash_password(&fs, body.new_password).await?;
    let mut tx = fs.db.begin().await?;
    set_password(&mut tx, id, &hash).await?;
    end_sessions(&mut tx, id, Some(session)).await?;
    audit::write(&mut *tx, &p, Entry::new("auth.password_change")).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The account and session of someone signed in to one of Flagstone's own accounts with a session
/// (not an API key, which could otherwise be used to take the account over).
pub(crate) fn own_session(p: &Principal) -> ApiResult<(Uuid, Uuid)> {
    let user = p.require_user()?;
    match p.via {
        Via::Session(session) => Ok((user.id, session)),
        _ => Err(ApiError::forbidden("this needs a session, not an API key")),
    }
}

async fn set_password(tx: &mut PgConnection, id: Uuid, hash: &str) -> ApiResult<()> {
    sqlx::query(
        "insert into passwords (user_id, hash) values ($1, $2)
         on conflict (user_id) do update set hash = excluded.hash, set_at = now()",
    )
    .bind(id)
    .bind(hash)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Ends someone's sessions, except `keep`.
async fn end_sessions(tx: &mut PgConnection, id: Uuid, keep: Option<Uuid>) -> ApiResult<()> {
    sqlx::query(
        "update sessions set revoked_at = now()
         where user_id = $1 and revoked_at is null and id is distinct from $2",
    )
    .bind(id)
    .bind(keep)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

// Admin ------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct InviteIn {
    /// The address it's for. Only that address can use it.
    email: Option<String>,
    /// Email it there now (needs a mailer).
    #[serde(default)]
    send: bool,
}

#[derive(Serialize)]
struct LinkOut {
    token: String,
    link: Option<Url>,
    expires_at: Timestamp,
    mailed: bool,
}

async fn add_invite(
    State(fs): State<Flagstone>,
    p: Principal,
    Json(body): Json<InviteIn>,
) -> ApiResult<Response> {
    require_on(&fs)?;
    let me = p.require_admin()?.id;
    let email = body.email.as_deref().map(normal_email).transpose()?;
    if body.send && (email.is_none() || fs.mailer.is_none()) {
        return Err(ApiError::bad(
            "sending an invite needs an email address and a mailer",
        ));
    }
    let mut tx = fs.db.begin().await?;
    let (token, expires_at) = new_token(
        &mut tx,
        MailKind::Invite,
        None,
        email.as_deref(),
        Some(me),
        fs.config.accounts.invite_ttl,
    )
    .await?;
    audit::write(
        &mut *tx,
        &p,
        Entry::new("admin.invite").detail(json!({"email": email, "send": body.send})),
    )
    .await?;
    tx.commit().await?;
    let message = mail(
        &fs,
        MailKind::Invite,
        email.as_deref().unwrap_or(""),
        token,
        expires_at,
    );
    let link = message.link.clone();
    let token = message.token.clone();
    // If the email doesn't go, the invite still stands: `mailed` is false, and the admin hands
    // the link over themselves.
    let mailed = body.send && send(&fs, message).await;
    if mailed {
        sqlx::query("update account_tokens set mailed = true where token_hash = $1")
            .bind(tokens::hash(&token))
            .execute(&fs.db)
            .await?;
    }
    let out = LinkOut {
        token,
        link,
        expires_at,
        mailed,
    };
    Ok(no_store((StatusCode::CREATED, Json(out)).into_response()))
}

async fn list_invites(State(fs): State<Flagstone>, p: Principal) -> ApiResult<Json<Value>> {
    require_on(&fs)?;
    p.require_admin()?;
    // The id is the start of the token's hash, which is safe to show.
    let invites: Vec<Invite> = sqlx::query_as(
        "select encode(substring(token_hash from 1 for 12), 'hex') as id, email, mailed, created_by,
                created_at, expires_at
         from account_tokens where kind = 'invite' and expires_at > now() order by created_at desc",
    )
    .fetch_all(&fs.db)
    .await?;
    Ok(Json(json!({ "invites": invites })))
}

#[derive(Serialize, sqlx::FromRow)]
struct Invite {
    id: String,
    email: Option<String>,
    mailed: bool,
    created_by: Option<Uuid>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    expires_at: Timestamp,
}

async fn remove_invite(
    State(fs): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_on(&fs)?;
    p.require_admin()?;
    if id.len() != 24 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::NotFound);
    }
    let mut tx = fs.db.begin().await?;
    let n = sqlx::query(
        "delete from account_tokens where kind = 'invite' and encode(substring(token_hash from 1 for 12), 'hex') = lower($1)",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::write(
        &mut *tx,
        &p,
        Entry::new("admin.invite_revoke").detail(json!({"id": id})),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct AdminResetIn {
    #[serde(default)]
    send: bool,
}

async fn admin_reset(
    State(fs): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
    body: Option<Json<AdminResetIn>>,
) -> ApiResult<Response> {
    require_on(&fs)?;
    let me = p.require_admin()?.id;
    let id = crate::api::records::parse_id(&id)?;
    let send_it = body.map(|b| b.0.send).unwrap_or(false);
    if send_it && fs.mailer.is_none() {
        return Err(ApiError::bad("sending it needs a mailer"));
    }
    let mut tx = fs.db.begin().await?;
    let email: Option<Option<String>> =
        sqlx::query_scalar("select email from users where id = $1 and issuer = $2 for update")
            .bind(id)
            .bind(ISSUER)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(email) = email else {
        return Err(ApiError::NotFound);
    };
    let (token, expires_at) = reset_token(&mut tx, id, Some(me)).await?;
    audit::write(
        &mut *tx,
        &p,
        Entry::new("admin.password_reset").detail(json!({"user": id, "send": send_it})),
    )
    .await?;
    tx.commit().await?;
    let message = mail(
        &fs,
        MailKind::Reset,
        email.as_deref().unwrap_or(""),
        token,
        expires_at,
    );
    let link = message.link.clone();
    let token = message.token.clone();
    let mailed = send_it && email.is_some() && send(&fs, message).await;
    let out = LinkOut {
        token,
        link,
        expires_at,
        mailed,
    };
    Ok(no_store(Json(out).into_response()))
}

/// The mailer to use when none was given: SMTP from the config, if it has `[smtp]`.
pub(crate) fn mailer_from_config(
    config: &crate::config::Config,
) -> anyhow::Result<Option<Arc<dyn Mailer>>> {
    match &config.smtp {
        #[cfg(feature = "smtp")]
        Some(smtp) => Ok(Some(Arc::new(SmtpMailer::new(smtp)?))),
        #[cfg(not(feature = "smtp"))]
        Some(_) => anyhow::bail!("[smtp] needs Flagstone built with the smtp feature"),
        None => Ok(None),
    }
}

#[cfg(test)]
mod password_work_tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_password_work_keeps_its_slot_until_the_blocking_job_stops() {
        let work = PasswordWork::new(1);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let first = tokio::spawn({
            let work = work.clone();
            async move {
                work.run(move || {
                    started.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok(())
                })
                .await
            }
        });
        ready.await.unwrap();
        first.abort();
        let busy = tokio::time::timeout(Duration::from_millis(250), work.run(|| Ok(()))).await;
        // Release before asserting, including the failing case, so a regression can't hang shutdown.
        release.send(()).unwrap();
        assert!(matches!(busy, Ok(Err(ApiError::Unavailable(_)))));
        let permit = tokio::time::timeout(Duration::from_secs(5), work.slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        assert!(work.run(|| Ok(true)).await.unwrap());
    }
}
