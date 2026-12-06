//! Signing in, for apps.
//!
//! 1. The app sends the browser to `/auth/login?redirect_to=<url>&code_challenge=<S256 of a verifier>`.
//! 2. Flagstone signs them in with the provider and sends them to `redirect_to?fs_code=<code>`
//!    (or `?fs_error=<reason>`).
//! 3. The app posts `{code, code_verifier}` to `/auth/exchange` and gets a session token.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::Flagstone;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::principal::{ClientIp, Principal, Via};
use crate::{tokens, users};

#[derive(Deserialize)]
pub struct LoginQuery {
    redirect_to: String,
    code_challenge: String,
    #[serde(default = "s256")]
    code_challenge_method: String,
    provider: Option<String>,
}

fn s256() -> String {
    "S256".into()
}

pub async fn login(State(s): State<Flagstone>, Query(q): Query<LoginQuery>) -> ApiResult<Response> {
    let target = Url::parse(&q.redirect_to)
        .map_err(|_| ApiError::bad("redirect_to should be a full URL"))?;
    if !s.config.redirect_allowed(&target) {
        return Err(ApiError::bad("redirect_to isn't in auth.allowed_redirects"));
    }
    if q.code_challenge_method != "S256" || !tokens::valid_challenge(&q.code_challenge) {
        return Err(ApiError::bad(
            "send code_challenge, the S256 PKCE challenge of a verifier you keep",
        ));
    }
    start(&s, q.provider.as_deref(), &target, &q.code_challenge).await
}

/// Sends the browser to the provider. `target`, where it ends up, must already be checked.
pub(crate) async fn start(
    s: &Flagstone,
    provider: Option<&str>,
    target: &Url,
    challenge: &str,
) -> ApiResult<Response> {
    let provider = s
        .config
        .provider(provider)
        .ok_or_else(|| ApiError::bad("no such sign-in provider"))?
        .id
        .clone();
    let started = s.oidc.start(&provider).await.map_err(|e| {
        tracing::error!(error = format!("{e:#}"), provider, "can't start a sign-in");
        ApiError::Unavailable("the sign-in provider can't be reached; try again shortly".into())
    })?;
    sqlx::query(
        "insert into login_states (state, provider, nonce, pkce_verifier, redirect_to, app_challenge)
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&started.state)
    .bind(&provider)
    .bind(&started.nonce)
    .bind(&started.pkce_verifier)
    .bind(target.as_str())
    .bind(challenge)
    .execute(&s.db)
    .await?;
    Ok(no_store(Redirect::to(started.url.as_str()).into_response()))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(s): State<Flagstone>,
    ClientIp(ip): ClientIp,
    Query(q): Query<CallbackQuery>,
) -> ApiResult<Response> {
    let state = q
        .state
        .ok_or_else(|| ApiError::bad("the provider sent no state"))?;
    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "delete from login_states where state = $1 and created_at > now() - interval '10 minutes'
         returning provider, nonce, pkce_verifier, redirect_to, app_challenge",
    )
    .bind(&state)
    .fetch_optional(&s.db)
    .await?;
    let Some((provider, nonce, verifier, redirect_to, challenge)) = row else {
        return Err(ApiError::bad(
            "this sign-in has expired or was already used; start again from the app",
        ));
    };
    let back = |key: &str, value: &str| -> Response {
        let mut url = Url::parse(&redirect_to).expect("stored redirect parses");
        url.query_pairs_mut().append_pair(key, value);
        no_store(Redirect::to(url.as_str()).into_response())
    };
    if let Some(error) = q.error {
        let reason = if error == "access_denied" {
            "access_denied"
        } else {
            "provider_error"
        };
        return Ok(back("fs_error", reason));
    }
    let Some(code) = q.code else {
        return Ok(back("fs_error", "provider_error"));
    };
    let identity = match s.oidc.finish(&provider, &code, &verifier, &nonce).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = format!("{e:#}"), provider, "sign-in failed");
            return Ok(back("fs_error", "sign_in_failed"));
        }
    };

    let mut tx = s.db.begin().await?;
    let (user_id, disabled): (Uuid, bool) = sqlx::query_as(
        "insert into users (id, kind, issuer, subject, email, email_verified, name, last_seen_at)
         values ($1, 'person', $2, $3, $4, $5, $6, now())
         on conflict (issuer, subject) do update
           set email = excluded.email, email_verified = excluded.email_verified, name = excluded.name, last_seen_at = now()
         returning id, disabled",
    )
    .bind(Uuid::now_v7())
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(&identity.email)
    .bind(identity.email_verified)
    .bind(&identity.name)
    .fetch_one(&mut *tx)
    .await?;
    if disabled {
        tx.commit().await?;
        return Ok(back("fs_error", "account_disabled"));
    }

    // The provider's groups replace the provider memberships Flagstone had; local ones stay.
    let put = users::put_groups(&mut tx, user_id, &identity.issuer, &identity.groups).await?;
    if !put.refused.is_empty() {
        tracing::warn!(
            provider = %provider,
            refused = ?put.refused,
            "left out groups from the provider whose names belong to something else"
        );
    }

    let code = tokens::new(tokens::CODE);
    sqlx::query(
        "insert into exchange_codes (code_hash, user_id, provider, app_challenge, expires_at)
         values ($1, $2, $3, $4, now() + interval '60 seconds')",
    )
    .bind(tokens::hash(&code))
    .bind(user_id)
    .bind(&provider)
    .bind(&challenge)
    .execute(&mut *tx)
    .await?;
    let who = identity
        .email
        .clone()
        .or(identity.name.clone())
        .unwrap_or_else(|| identity.subject.clone());
    audit::write_as(
        &mut *tx,
        Some(user_id),
        &who,
        ip.as_deref(),
        Entry::new("auth.sign_in").detail(json!({
            "provider": provider,
            "groups": identity.groups,
            "refused": put.refused,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(back("fs_code", &code))
}

#[derive(Deserialize)]
pub struct ExchangeIn {
    code: String,
    code_verifier: String,
}

#[derive(Serialize)]
pub struct SessionOut {
    pub(crate) token: String,
    token_type: &'static str,
    pub(crate) expires_at: Timestamp,
    user_id: Uuid,
}

pub async fn exchange(
    State(s): State<Flagstone>,
    headers: HeaderMap,
    Json(body): Json<ExchangeIn>,
) -> ApiResult<Response> {
    let out = redeem(&s, &body.code, &body.code_verifier, &headers).await?;
    Ok(no_store(Json(out).into_response()))
}

/// Swaps a one-time code for a session, for whoever holds the verifier its sign-in started with.
pub(crate) async fn redeem(
    s: &Flagstone,
    code: &str,
    verifier: &str,
    headers: &HeaderMap,
) -> ApiResult<SessionOut> {
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        "delete from exchange_codes where code_hash = $1 and expires_at > now() returning user_id, provider, app_challenge",
    )
    .bind(tokens::hash(code))
    .fetch_optional(&s.db)
    .await?;
    let Some((user_id, provider, challenge)) = row else {
        return Err(ApiError::bad("that code has expired or was already used"));
    };
    if !tokens::verifier_matches(verifier, &challenge) {
        return Err(ApiError::bad(
            "code_verifier doesn't match the code_challenge sent to /auth/login",
        ));
    }
    open_session(s, user_id, &provider, headers).await
}

/// Starts a session for someone who has just signed in, unless they're disabled.
pub(crate) async fn open_session(
    s: &Flagstone,
    user_id: Uuid,
    provider: &str,
    headers: &HeaderMap,
) -> ApiResult<SessionOut> {
    let token = tokens::new(tokens::SESSION);
    let ttl =
        jiff::SignedDuration::try_from(s.config.auth.session_ttl).map_err(anyhow::Error::from)?;
    let expires_at = Timestamp::now()
        .checked_add(ttl)
        .map_err(anyhow::Error::from)?;
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(300).collect::<String>());
    let mut tx = s.db.begin().await?;
    // Held, so that disabling them either comes first, and stops this, or ends this session too.
    let open: Option<Uuid> =
        sqlx::query_scalar("select id from users where id = $1 and not disabled for share")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if open.is_none() {
        return Err(ApiError::Unauthorized("this account is disabled".into()));
    }
    sqlx::query(
        "insert into sessions (id, token_hash, user_id, provider, expires_at, user_agent) values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::now_v7())
    .bind(tokens::hash(&token))
    .bind(user_id)
    .bind(provider)
    .bind(jiff_sqlx::ToSqlx::to_sqlx(expires_at))
    .bind(agent)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(SessionOut {
        token,
        token_type: "Bearer",
        expires_at,
        user_id,
    })
}

pub async fn me(p: Principal) -> ApiResult<Json<serde_json::Value>> {
    let user = p.require_user()?;
    Ok(Json(json!({
        "user": user,
        "groups": p.groups.iter().map(|(id, name)| json!({"id": id, "name": name})).collect::<Vec<_>>(),
        "is_admin": p.is_admin,
        "via": p.via,
    })))
}

pub async fn logout(State(s): State<Flagstone>, p: Principal) -> ApiResult<StatusCode> {
    p.require_user()?;
    let Via::Session(id) = p.via else {
        return Err(ApiError::bad(
            "only a session can sign out; revoke API keys at /admin/api-keys",
        ));
    };
    end_session(&s, &p, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn end_session(s: &Flagstone, p: &Principal, id: Uuid) -> ApiResult<()> {
    let mut tx = s.db.begin().await?;
    sqlx::query("update sessions set revoked_at = now() where id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit::write(&mut *tx, p, Entry::new("auth.sign_out")).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}
