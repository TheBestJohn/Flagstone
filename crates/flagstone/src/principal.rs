//! Who is asking: from a session or API key in `Authorization: Bearer`, and/or a share link in
//! `X-Flagstone-Share` (or `?share=`). No credentials at all is an anonymous principal; a
//! credential that doesn't check out is a 401, so apps can tell "signed out" from "not allowed".

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRef, FromRequestParts};
use axum::http::request::Parts;
use serde::Serialize;
use uuid::Uuid;

use crate::Flagstone;
use crate::access::Role;
use crate::error::{ApiError, ApiResult};
use crate::tokens;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub kind: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    /// Admin by the users table itself (the API or the command line), not by config.
    #[serde(skip)]
    pub is_admin: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Via {
    Session(Uuid),
    ApiKey(Uuid),
    Anonymous,
    /// Your own server code, acting as Flagstone itself (see [`Principal::system`]).
    System,
    /// Your own server code acting for someone, such as a job they queued (see
    /// [`Flagstone::principal_for`]).
    OnBehalf,
}

#[derive(Debug, Clone)]
pub struct Share {
    pub id: Uuid,
    pub collection: String,
    pub record_id: Option<Uuid>,
    pub role: Role,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub user: Option<User>,
    /// Group ids and names.
    pub groups: Vec<(Uuid, String)>,
    pub is_admin: bool,
    pub via: Via,
    pub share: Option<Share>,
    pub ip: Option<String>,
}

impl Principal {
    /// Your server acting as itself: owner of everything, for background jobs, imports and
    /// seeding. Records it creates have no owner. It never comes from a request, so it can't
    /// reach `/admin`; the audit log names it `system`.
    pub fn system() -> Principal {
        Principal {
            user: None,
            groups: vec![],
            is_admin: true,
            via: Via::System,
            share: None,
            ip: None,
        }
    }

    /// No credentials: what a request without any gets.
    pub fn anonymous() -> Principal {
        Principal {
            user: None,
            groups: vec![],
            is_admin: false,
            via: Via::Anonymous,
            share: None,
            ip: None,
        }
    }

    pub fn is_signed_in(&self) -> bool {
        self.user.is_some()
    }

    pub fn user_id(&self) -> Option<Uuid> {
        self.user.as_ref().map(|u| u.id)
    }

    pub fn group_ids(&self) -> Vec<Uuid> {
        self.groups.iter().map(|(id, _)| *id).collect()
    }

    pub fn require_user(&self) -> ApiResult<&User> {
        self.user.as_ref().ok_or_else(ApiError::signed_out)
    }

    pub fn require_admin(&self) -> ApiResult<&User> {
        let user = self.require_user()?;
        if self.is_admin {
            Ok(user)
        } else {
            Err(ApiError::forbidden("this needs a Flagstone admin"))
        }
    }

    /// For calls that only Flagstone admins, and your own code as [`Principal::system`], can make.
    pub(crate) fn require_admin_or_system(&self) -> ApiResult<()> {
        match self.via {
            Via::System => Ok(()),
            _ => self.require_admin().map(|_| ()),
        }
    }

    /// How the audit log names whoever did something.
    pub fn label(&self) -> String {
        match (&self.user, &self.share) {
            (Some(u), _) if u.kind == "service" => {
                format!("service:{}", u.name.as_deref().unwrap_or("?"))
            }
            (Some(u), _) => u
                .email
                .clone()
                .or_else(|| u.name.clone())
                .unwrap_or_else(|| u.id.to_string()),
            (None, Some(s)) => format!("share:{}", s.id),
            (None, None) if matches!(self.via, Via::System) => "system".into(),
            (None, None) => "anonymous".into(),
        }
    }
}

/// A signed-in principal (session or API key): rejects anyone else with a 401.
#[derive(Debug, Clone)]
pub struct SignedIn(pub Principal);

impl std::ops::Deref for SignedIn {
    type Target = Principal;
    fn deref(&self) -> &Principal {
        &self.0
    }
}

impl<S> FromRequestParts<S> for SignedIn
where
    S: Send + Sync,
    Flagstone: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let p = Principal::from_request_parts(parts, state).await?;
        p.require_user()?;
        Ok(SignedIn(p))
    }
}

/// Works in any router whose state gives a [`Flagstone`] (`Flagstone: FromRef<YourState>`), so
/// your own handlers can take a `Principal` too. Looked up once per request.
impl<S> FromRequestParts<S> for Principal
where
    S: Send + Sync,
    Flagstone: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(p) = parts.extensions.get::<Principal>() {
            return Ok(p.clone());
        }
        let state = &Flagstone::from_ref(state);
        let ip = client_ip(parts, state.config.server.trust_proxy);
        let bearer = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(str::trim)
            .filter(|t| !t.is_empty());

        let share_token = share_token(parts);
        let principal = authenticate(state, bearer, share_token.as_deref(), ip).await?;
        parts.extensions.insert(principal.clone());
        Ok(principal)
    }
}

impl Flagstone {
    /// Someone as they are now, for your own code acting for them, such as a job they queued:
    /// their groups and admin status are loaded afresh. `None` if they're gone or disabled.
    pub async fn principal_for(&self, user_id: Uuid) -> ApiResult<Option<Principal>> {
        let user: Option<User> = sqlx::query_as(
            "select id, kind, email, email_verified, name, is_admin from users
             where id = $1 and not disabled",
        )
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;
        match user {
            None => Ok(None),
            Some(user) => Ok(Some(
                principal(self, Some(user), Via::OnBehalf, None, None).await?,
            )),
        }
    }
}

pub(crate) async fn authenticate(
    state: &Flagstone,
    token: Option<&str>,
    share: Option<&str>,
    ip: Option<String>,
) -> ApiResult<Principal> {
    let (user, via) = match token {
        None => (None, Via::Anonymous),
        Some(token) => {
            let (user, via) = lookup_bearer(state, token).await?;
            (Some(user), via)
        }
    };

    let share = match share {
        None => None,
        Some(token) => Some(lookup_share(state, token).await?),
    };
    principal(state, user, via, share, ip).await
}

pub(crate) async fn authenticate_key(
    state: &Flagstone,
    token: &str,
    audiences: &[&str],
    ip: Option<String>,
) -> ApiResult<(Principal, String)> {
    let (user, via, audience) = lookup_key(state, token, Some(audiences)).await?;
    let audience = audience.ok_or_else(|| anyhow::anyhow!("a key matched without an audience"))?;
    let p = principal(state, Some(user), via, None, ip).await?;
    Ok((p, audience))
}

/// Adds the groups, and whether they're an admin.
async fn principal(
    state: &Flagstone,
    user: Option<User>,
    via: Via,
    share: Option<Share>,
    ip: Option<String>,
) -> ApiResult<Principal> {
    let groups: Vec<(Uuid, String)> = match &user {
        None => vec![],
        Some(u) => sqlx::query_as(
            "select distinct g.id, g.name from group_members m join groups g on g.id = m.group_id
                 where m.user_id = $1 order by g.name",
        )
        .bind(u.id)
        .fetch_all(&state.db)
        .await?,
    };

    let is_admin = user.as_ref().is_some_and(|u| {
        let auth = &state.config.auth;
        u.is_admin
            || groups
                .iter()
                .any(|(_, name)| auth.admin_groups.contains(name))
            || (u.kind == "person"
                && u.email_verified
                && u.email
                    .as_deref()
                    .is_some_and(|e| auth.admins.iter().any(|a| a.eq_ignore_ascii_case(e))))
    });

    Ok(Principal {
        user,
        groups,
        is_admin,
        via,
        share,
        ip,
    })
}

/// A session's or API key's id, with the user it belongs to.
#[derive(sqlx::FromRow)]
struct Credential {
    via_id: Uuid,
    #[sqlx(flatten)]
    user: User,
}

async fn lookup_bearer(state: &Flagstone, token: &str) -> ApiResult<(User, Via)> {
    let hash = tokens::hash(token);
    let expired =
        || ApiError::Unauthorized("that token isn't valid any more; sign in again".into());
    if token.starts_with("fss_") {
        let row: Option<Credential> = sqlx::query_as(
            "select s.id as via_id, u.id, u.kind, u.email, u.email_verified, u.name, u.is_admin
             from sessions s join users u on u.id = s.user_id
             where s.token_hash = $1 and s.revoked_at is null and s.expires_at > now() and not u.disabled",
        )
        .bind(&hash)
        .fetch_optional(&state.db)
        .await?;
        let Credential { via_id: sid, user } = row.ok_or_else(expired)?;
        sqlx::query(
            "update sessions set last_used_at = now()
             where id = $1 and (last_used_at is null or last_used_at < now() - interval '1 minute')",
        )
        .bind(sid)
        .execute(&state.db)
        .await?;
        return Ok((user, Via::Session(sid)));
    }
    if token.starts_with("fsk_") {
        let (user, via, _) = lookup_key(state, token, None).await?;
        return Ok((user, via));
    }
    Err(ApiError::Unauthorized(
        "that isn't a Flagstone token".into(),
    ))
}

/// A key for one of these audiences or, with `None`, one that has no audience.
async fn lookup_key(
    state: &Flagstone,
    token: &str,
    audiences: Option<&[&str]>,
) -> ApiResult<(User, Via, Option<String>)> {
    #[derive(sqlx::FromRow)]
    struct Found {
        audience: Option<String>,
        #[sqlx(flatten)]
        credential: Credential,
    }
    let row: Option<Found> = sqlx::query_as(
        "select k.audience, k.id as via_id, u.id, u.kind, u.email, u.email_verified, u.name, u.is_admin
         from api_keys k join users u on u.id = k.user_id
         where k.token_hash = $1 and k.revoked_at is null
           and (k.expires_at is null or k.expires_at > now()) and not u.disabled
           -- last_seen_at is when they last signed in.
           and ($3::float8 is null or u.kind <> 'person'
                or u.last_seen_at > now() - make_interval(secs => $3))
           and case when $2::text[] is null then k.audience is null else k.audience = any($2) end",
    )
    .bind(tokens::hash(token))
    .bind(audiences)
    .bind(
        state
            .config
            .auth
            .keys_need_sign_in
            .map(|d| d.as_secs_f64()),
    )
    .fetch_optional(&state.db)
    .await?;
    let found = row.ok_or_else(|| ApiError::Unauthorized("that API key isn't valid".into()))?;
    let Credential { via_id: kid, user } = found.credential;
    sqlx::query(
        "update api_keys set last_used_at = now()
         where id = $1 and (last_used_at is null or last_used_at < now() - interval '1 minute')",
    )
    .bind(kid)
    .execute(&state.db)
    .await?;
    Ok((user, Via::ApiKey(kid), found.audience))
}

async fn lookup_share(state: &Flagstone, token: &str) -> ApiResult<Share> {
    let row: Option<(Uuid, String, Option<Uuid>, i16)> = sqlx::query_as(
        "select id, collection, record_id, role from share_links
         where token_hash = $1 and revoked_at is null and (expires_at is null or expires_at > now())",
    )
    .bind(tokens::hash(token))
    .fetch_optional(&state.db)
    .await?;
    let (id, collection, record_id, role) =
        row.ok_or_else(|| ApiError::Unauthorized("that share link isn't valid any more".into()))?;
    let role =
        Role::from_i16(role).ok_or_else(|| anyhow::anyhow!("share link {id} has role {role}"))?;
    Ok(Share {
        id,
        collection,
        record_id,
        role,
    })
}

pub(crate) fn share_token(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get("x-flagstone-share")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
                .find(|(k, _)| k == "share")
                .map(|(_, v)| v.into_owned())
        })
}

/// The client's address: with `server.trust_proxy`, the last one in `X-Forwarded-For`, which is
/// the one the proxy in front adds (anything before it came from the client, who can write what
/// they like); otherwise the connection's.
/// The client's address, as Flagstone's limits and audit log see it: with `server.trust_proxy`,
/// the last address in `X-Forwarded-For`, the one the proxy in front adds; otherwise the
/// connection's, when the server was started with
/// [`into_make_service_with_connect_info`](axum::Router::into_make_service_with_connect_info).
pub struct ClientIp(pub Option<String>);

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
    Flagstone: FromRef<S>,
{
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let trust_proxy = Flagstone::from_ref(state).config.server.trust_proxy;
        Ok(ClientIp(client_ip(parts, trust_proxy)))
    }
}

pub(crate) fn client_ip(parts: &Parts, trust_proxy: bool) -> Option<String> {
    // A proxy adds its entry to the end of the last field, or as a field of its own after the
    // client's, so the last entry of the last field is its, either way.
    if trust_proxy
        && let Some(last) = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    {
        return Some(last.to_string());
    }
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(forwarded: Option<&str>) -> Parts {
        fields(forwarded.as_slice())
    }

    /// With each of `forwarded` as a header field of its own, in order.
    fn fields(forwarded: &[&str]) -> Parts {
        let mut b = axum::http::Request::builder();
        for f in forwarded {
            b = b.header("x-forwarded-for", *f);
        }
        let mut parts = b.body(()).unwrap().into_parts().0;
        let peer: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        parts.extensions.insert(ConnectInfo(peer));
        parts
    }

    #[test]
    fn the_address_is_the_one_the_proxy_adds() {
        // The client wrote the first; the proxy added the last.
        let forged = parts(Some("192.0.2.9, 203.0.113.7"));
        assert_eq!(client_ip(&forged, true).as_deref(), Some("203.0.113.7"));
        assert_eq!(client_ip(&forged, false).as_deref(), Some("10.0.0.2"));
        let one = parts(Some(" 203.0.113.7 "));
        assert_eq!(client_ip(&one, true).as_deref(), Some("203.0.113.7"));
        // The proxy's own field, after the client's.
        let separate = fields(&["192.0.2.9", "198.51.100.4, 203.0.113.7"]);
        assert_eq!(client_ip(&separate, true).as_deref(), Some("203.0.113.7"));
        let separate = fields(&["192.0.2.9, 198.51.100.4", "203.0.113.7"]);
        assert_eq!(client_ip(&separate, true).as_deref(), Some("203.0.113.7"));
        // Nothing usable from the proxy: the connection's, never an earlier field.
        let blank = fields(&["192.0.2.9", ""]);
        assert_eq!(client_ip(&blank, true).as_deref(), Some("10.0.0.2"));
        // Nothing usable from the proxy: the connection's.
        for header in [None, Some(""), Some("192.0.2.9, ")] {
            assert_eq!(client_ip(&parts(header), true).as_deref(), Some("10.0.0.2"));
        }
    }
}
