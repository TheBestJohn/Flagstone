//! Passkeys for Flagstone's own accounts (the `passkeys` feature): see [`crate::accounts`].
//!
//! Each step is two requests. Your page calls `.../start`, hands its `options` to the browser
//! (`navigator.credentials.create({publicKey: options.publicKey})` to add a passkey, or
//! `navigator.credentials.get(...)` to sign in), and sends what the browser gives back to
//! `.../finish` with the `ceremony` id from `start`. Signing in uses discoverable passkeys, so
//! nobody types their email; with the browser's autofill (`mediation: "conditional"`), passkeys
//! show up in the email field's suggestions.
//!
//! Only someone signed in to one of these accounts with a session can add a passkey, and a passkey
//! signs in to the account that added it. Disabled, unapproved and unconfirmed accounts can't sign
//! in with one any more than with a password.

use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

use crate::Flagstone;
use crate::accounts::{ISSUER, finish_sign_in, own_session, require_on};
use crate::api::auth::no_store;
use crate::audit::{self, Entry};
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::principal::{ClientIp, Principal};

/// How long someone has between `start` and `finish`.
const CEREMONY_FOR: Duration = Duration::from_secs(300);
const MAX_PASSKEYS: i64 = 20;

/// The relying party: who passkeys are for, from `[accounts.passkeys]`.
pub(crate) struct Passkeys {
    webauthn: Webauthn,
}

impl Passkeys {
    /// `None` when there are no `origins`.
    pub(crate) fn new(config: &Config) -> anyhow::Result<Option<Self>> {
        let cfg = &config.accounts.passkeys;
        let Some(first) = cfg.origins.first() else {
            return Ok(None);
        };
        let rp_id = match &cfg.rp_id {
            Some(id) => id.clone(),
            None => first
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("accounts.passkeys.origins needs a host"))?
                .to_string(),
        };
        let rp_name = cfg.rp_name.clone().unwrap_or_else(|| rp_id.clone());
        let mut builder = WebauthnBuilder::new(&rp_id, first)
            .map_err(|e| anyhow::anyhow!("accounts.passkeys: {e}"))?
            .rp_name(&rp_name);
        for origin in &cfg.origins[1..] {
            builder = builder.append_allowed_origin(origin);
        }
        let webauthn = builder
            .build()
            .map_err(|e| anyhow::anyhow!("accounts.passkeys: {e}"))?;
        Ok(Some(Passkeys { webauthn }))
    }
}

pub(crate) fn routes() -> Router<Flagstone> {
    Router::new()
        .route("/auth/local/passkeys", get(list))
        .route("/auth/local/passkeys/{id}", delete(remove))
        .route("/auth/local/passkeys/register/start", post(register_start))
        .route(
            "/auth/local/passkeys/register/finish",
            post(register_finish),
        )
        .route("/auth/local/passkeys/sign-in/start", post(sign_in_start))
        .route("/auth/local/passkeys/sign-in/finish", post(sign_in_finish))
}

fn webauthn(fs: &Flagstone) -> ApiResult<&Webauthn> {
    require_on(fs)?;
    fs.passkeys
        .as_ref()
        .map(|p| &p.webauthn)
        .ok_or(ApiError::NotFound)
}

fn refused(e: impl std::fmt::Display) -> ApiError {
    tracing::debug!(error = %e, "a passkey was refused");
    ApiError::bad("the passkey didn't check out")
}

fn expires() -> Timestamp {
    Timestamp::now() + jiff::SignedDuration::try_from(CEREMONY_FOR).expect("a few minutes")
}

/// Takes a ceremony, so that it's only used once.
async fn take_ceremony(
    fs: &Flagstone,
    id: Uuid,
    kind: &str,
    user: Option<Uuid>,
) -> ApiResult<Value> {
    let state: Option<Value> = sqlx::query_scalar(
        "delete from passkey_ceremonies
         where id = $1 and kind = $2 and user_id is not distinct from $3 and expires_at > now()
         returning state",
    )
    .bind(id)
    .bind(kind)
    .bind(user)
    .fetch_optional(&fs.db)
    .await?;
    state.ok_or_else(|| ApiError::bad("that has expired; start again"))
}

// Adding a passkey -------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct RegisterStartIn {
    /// What to call it, such as "Work laptop".
    name: Option<String>,
}

async fn register_start(
    State(fs): State<Flagstone>,
    p: Principal,
    body: Option<Json<RegisterStartIn>>,
) -> ApiResult<Response> {
    let wa = webauthn(&fs)?;
    let (id, _) = own_session(&p)?;
    let user = p.require_user()?;
    let (issuer, count): (String, i64) = sqlx::query_as(
        "select u.issuer, (select count(*) from passkeys k where k.user_id = u.id)
         from users u where u.id = $1",
    )
    .bind(id)
    .fetch_one(&fs.db)
    .await?;
    if issuer != ISSUER {
        return Err(ApiError::bad(
            "this account signs in with a provider, so it can't have passkeys here",
        ));
    }
    if count >= MAX_PASSKEYS {
        return Err(ApiError::bad(format!(
            "an account can have up to {MAX_PASSKEYS} passkeys"
        )));
    }
    let existing: Vec<Vec<u8>> =
        sqlx::query_scalar("select credential_id from passkeys where user_id = $1")
            .bind(id)
            .fetch_all(&fs.db)
            .await?;
    let login = user.email.clone().unwrap_or_else(|| id.to_string());
    let display = user.name.clone().unwrap_or_else(|| login.clone());
    let (options, state) = wa
        .start_passkey_registration(id, &login, &display, Some(existing))
        .map_err(refused)?;
    let name = body
        .and_then(|b| b.0.name)
        .map(|n| n.trim().chars().take(100).collect::<String>())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Passkey".into());
    let ceremony = Uuid::now_v7();
    sqlx::query(
        "insert into passkey_ceremonies (id, user_id, kind, state, expires_at)
         values ($1, $2, 'register', $3, $4)",
    )
    .bind(ceremony)
    .bind(id)
    .bind(json!({"name": name, "state": state}))
    .bind(jiff_sqlx::ToSqlx::to_sqlx(expires()))
    .execute(&fs.db)
    .await?;
    Ok(no_store(
        Json(json!({"ceremony": ceremony, "options": options})).into_response(),
    ))
}

#[derive(Deserialize)]
struct RegisterFinishIn {
    ceremony: Uuid,
    credential: RegisterPublicKeyCredential,
}

async fn register_finish(
    State(fs): State<Flagstone>,
    p: Principal,
    Json(body): Json<RegisterFinishIn>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let wa = webauthn(&fs)?;
    let (id, _) = own_session(&p)?;
    let saved = take_ceremony(&fs, body.ceremony, "register", Some(id)).await?;
    let name = saved["name"].as_str().unwrap_or("Passkey").to_string();
    let state: PasskeyRegistration =
        serde_json::from_value(saved["state"].clone()).map_err(anyhow::Error::from)?;
    let passkey: Passkey = wa
        .finish_passkey_registration(&body.credential, &state)
        .map_err(refused)?;
    let key_id = Uuid::now_v7();
    let mut tx = fs.db.begin().await?;
    let added = sqlx::query(
        "insert into passkeys (id, user_id, credential_id, passkey, name) values ($1, $2, $3, $4, $5)
         on conflict (credential_id) do nothing",
    )
    .bind(key_id)
    .bind(id)
    .bind(passkey.cred_id().to_vec())
    .bind(serde_json::to_value(&passkey).map_err(anyhow::Error::from)?)
    .bind(&name)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if added == 0 {
        return Err(ApiError::Conflict("that passkey is already added".into()));
    }
    audit::write(
        &mut *tx,
        &p,
        Entry::new("auth.passkey_add").detail(json!({"passkey": key_id, "name": name})),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": key_id, "name": name})),
    ))
}

#[derive(Serialize, sqlx::FromRow)]
struct Key {
    id: Uuid,
    name: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    last_used_at: Option<Timestamp>,
}

async fn list(State(fs): State<Flagstone>, p: Principal) -> ApiResult<Json<Value>> {
    webauthn(&fs)?;
    let id = p.require_user()?.id;
    let keys: Vec<Key> = sqlx::query_as(
        "select id, name, created_at, last_used_at from passkeys where user_id = $1 order by created_at",
    )
    .bind(id)
    .fetch_all(&fs.db)
    .await?;
    Ok(Json(json!({ "passkeys": keys })))
}

async fn remove(
    State(fs): State<Flagstone>,
    p: Principal,
    Path(key): Path<String>,
) -> ApiResult<StatusCode> {
    webauthn(&fs)?;
    let (id, _) = own_session(&p)?;
    let key = crate::api::records::parse_id(&key)?;
    let mut tx = fs.db.begin().await?;
    let n = sqlx::query("delete from passkeys where id = $1 and user_id = $2")
        .bind(key)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::write(
        &mut *tx,
        &p,
        Entry::new("auth.passkey_remove").detail(json!({"passkey": key})),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// Signing in -------------------------------------------------------------------------------------

async fn sign_in_start(State(fs): State<Flagstone>) -> ApiResult<Response> {
    let wa = webauthn(&fs)?;
    let (options, state) = wa.start_discoverable_authentication().map_err(refused)?;
    let ceremony = Uuid::now_v7();
    sqlx::query(
        "insert into passkey_ceremonies (id, kind, state, expires_at) values ($1, 'sign_in', $2, $3)",
    )
    .bind(ceremony)
    .bind(serde_json::to_value(&state).map_err(anyhow::Error::from)?)
    .bind(jiff_sqlx::ToSqlx::to_sqlx(expires()))
    .execute(&fs.db)
    .await?;
    Ok(no_store(
        Json(json!({"ceremony": ceremony, "options": options})).into_response(),
    ))
}

#[derive(Deserialize)]
struct SignInFinishIn {
    ceremony: Uuid,
    credential: PublicKeyCredential,
}

async fn sign_in_finish(
    State(fs): State<Flagstone>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(body): Json<SignInFinishIn>,
) -> ApiResult<Response> {
    let wa = webauthn(&fs)?;
    let saved = take_ceremony(&fs, body.ceremony, "sign_in", None).await?;
    let state: DiscoverableAuthentication =
        serde_json::from_value(saved).map_err(anyhow::Error::from)?;
    let (user, cred_id) = wa
        .identify_discoverable_authentication(&body.credential)
        .map_err(refused)?;
    let found: Option<(Uuid, Value)> = sqlx::query_as(
        "select k.id, k.passkey from passkeys k join users u on u.id = k.user_id
         where k.credential_id = $1 and k.user_id = $2 and u.issuer = $3",
    )
    .bind(cred_id)
    .bind(user)
    .bind(ISSUER)
    .fetch_optional(&fs.db)
    .await?;
    let Some((key_id, stored)) = found else {
        return Err(ApiError::Unauthorized(
            "that passkey isn't known here".into(),
        ));
    };
    let mut passkey: Passkey = serde_json::from_value(stored).map_err(anyhow::Error::from)?;
    let result = wa
        .finish_discoverable_authentication_v2(&body.credential, state, &passkey)
        .map_err(|e| {
            tracing::debug!(error = %e, "a passkey sign-in was refused");
            ApiError::Unauthorized("the passkey didn't check out".into())
        })?;
    // Its counter, so that a cloned authenticator shows up.
    let changed = passkey.update_credential(&result) == Some(true);
    sqlx::query(
        "update passkeys set last_used_at = now(), passkey = case when $2 then $3 else passkey end
         where id = $1",
    )
    .bind(key_id)
    .bind(changed)
    .bind(serde_json::to_value(&passkey).map_err(anyhow::Error::from)?)
    .execute(&fs.db)
    .await?;
    let session = finish_sign_in(&fs, user, "passkey", ip.as_deref(), &headers).await?;
    Ok(no_store(Json(session).into_response()))
}
