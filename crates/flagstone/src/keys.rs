//! People's own API keys, for a settings page. A key acts as whoever made it.
//!
//! Only a session can make, list or revoke them, so a stolen key can't be used to make another.
//! A key with an audience, such as `mcp`, isn't accepted as an ordinary bearer token. It only
//! works with [`Flagstone::authenticate_key`], in handlers that ask for that audience.

use jiff::Timestamp;
use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::Flagstone;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::principal::{Principal, Via};
use crate::sharing::expiry;
use crate::tokens;
use crate::users::valid_account_name;

/// How many working keys one person can have.
const MOST: i64 = 50;

/// A key to make. It doesn't expire unless `expires_in`, a duration such as `90d`, says so.
#[derive(Debug, Clone, Default)]
pub struct NewKey {
    pub name: String,
    pub audience: Option<String>,
    pub expires_in: Option<String>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Key {
    pub id: Uuid,
    pub name: String,
    /// The start of the token, to tell keys apart.
    pub prefix: String,
    pub audience: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub expires_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub last_used_at: Option<Timestamp>,
}

/// A key just made. This is the only time its token is given.
#[derive(Clone, Serialize)]
pub struct CreatedKey {
    #[serde(flatten)]
    pub key: Key,
    pub token: String,
}

const COLUMNS: &str = "id, name, prefix, audience, created_at, expires_at, last_used_at";
const WORKING: &str = "revoked_at is null and (expires_at is null or expires_at > now())";

/// A key's name, trimmed: 1-100 characters. An audience is 1-64 characters of a-z, 0-9, - and _.
fn check<'n>(name: &'n str, audience: Option<&str>) -> ApiResult<&'n str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad("a key needs a name of up to 100 characters"));
    }
    if audience.is_some_and(|a| !valid_account_name(a)) {
        return Err(ApiError::bad(
            "an audience is 1-64 characters of a-z, 0-9, - and _",
        ));
    }
    Ok(name)
}

/// Stores a new key, checking its name and audience. Every way of making a key comes here. The
/// token is given back once and never stored.
pub(crate) async fn insert(
    conn: &mut PgConnection,
    user: Uuid,
    name: &str,
    audience: Option<&str>,
    expires_at: Option<Timestamp>,
    created_by: Option<Uuid>,
) -> ApiResult<(Key, String)> {
    let name = check(name, audience)?;
    let token = tokens::new(tokens::API_KEY);
    let key: Key = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "insert into api_keys (id, user_id, name, prefix, token_hash, created_by, expires_at, audience)
         values ($1, $2, $3, $4, $5, $6, $7, $8) returning {COLUMNS}"
    )))
    .bind(Uuid::now_v7())
    .bind(user)
    .bind(name)
    .bind(tokens::shown(&token))
    .bind(tokens::hash(&token))
    .bind(created_by)
    .bind(expires_at.map(jiff_sqlx::ToSqlx::to_sqlx))
    .bind(audience)
    .fetch_one(conn)
    .await?;
    Ok((key, token))
}

/// Issues an API key for a user, without checking who's asking. The token is returned once and
/// never stored. Also at `flagstone::api::admin::issue_api_key`.
pub async fn issue_api_key(
    db: &PgPool,
    user_id: Uuid,
    name: &str,
    expires_at: Option<Timestamp>,
    created_by: Option<Uuid>,
) -> ApiResult<(Uuid, String)> {
    issue_key_for(db, user_id, name, None, expires_at, created_by).await
}

/// [`issue_api_key`], for one that only works for an audience, such as [`crate::health::AUDIENCE`].
/// Also at `flagstone::api::admin::issue_key_for`.
pub async fn issue_key_for(
    db: &PgPool,
    user_id: Uuid,
    name: &str,
    audience: Option<&str>,
    expires_at: Option<Timestamp>,
    created_by: Option<Uuid>,
) -> ApiResult<(Uuid, String)> {
    let mut conn = db.acquire().await?;
    let (key, token) = insert(&mut conn, user_id, name, audience, expires_at, created_by).await?;
    Ok((key.id, token))
}

/// Get one with [`Flagstone::keys`].
pub struct Keys<'a> {
    db: &'a PgPool,
}

fn in_session(p: &Principal) -> ApiResult<Uuid> {
    let user = p.require_user()?.id;
    match p.via {
        Via::Session(_) => Ok(user),
        _ => Err(ApiError::forbidden(
            "keys can only be managed by signing in, not with a key",
        )),
    }
}

impl<'a> Keys<'a> {
    pub(crate) fn new(fs: &'a Flagstone) -> Self {
        Keys { db: &fs.db }
    }

    /// Someone's own working keys, newest first. Never their tokens.
    pub async fn list(&self, p: &Principal) -> ApiResult<Vec<Key>> {
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select {COLUMNS} from api_keys where user_id = $1 and {WORKING} order by created_at desc, id desc"
        )))
        .bind(in_session(p)?)
        .fetch_all(self.db)
        .await?)
    }

    pub async fn create(&self, p: &Principal, new: &NewKey) -> ApiResult<CreatedKey> {
        let user = in_session(p)?;
        let expires_at = expiry(None, new.expires_in.as_deref())?;
        check(&new.name, new.audience.as_deref())?;
        let mut tx = self.db.begin().await?;
        // Held, so that the limit holds too, and so does their account being open.
        let open: Option<Uuid> =
            sqlx::query_scalar("select id from users where id = $1 and not disabled for update")
                .bind(user)
                .fetch_optional(&mut *tx)
                .await?;
        open.ok_or_else(ApiError::signed_out)?;
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "select count(*) from api_keys where user_id = $1 and {WORKING}"
        )))
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
        if count >= MOST {
            return Err(ApiError::Conflict(format!(
                "you have {MOST} keys already; revoke one first"
            )));
        }
        let (key, token) = insert(
            &mut tx,
            user,
            &new.name,
            new.audience.as_deref(),
            expires_at,
            Some(user),
        )
        .await?;
        let detail =
            json!({"key": key.id, "user": user, "name": key.name, "audience": key.audience});
        audit::write(&mut *tx, p, Entry::new("api_key.add").detail(detail)).await?;
        tx.commit().await?;
        Ok(CreatedKey { key, token })
    }

    /// Revokes one of someone's own keys, at once.
    pub async fn revoke(&self, p: &Principal, id: Uuid) -> ApiResult<()> {
        let user = in_session(p)?;
        let mut tx = self.db.begin().await?;
        let n = sqlx::query(
            "update api_keys set revoked_at = now() where id = $1 and user_id = $2 and revoked_at is null",
        )
        .bind(id)
        .bind(user)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(ApiError::NotFound);
        }
        let entry = Entry::new("api_key.revoke").detail(json!({"key": id}));
        audit::write(&mut *tx, p, entry).await?;
        tx.commit().await?;
        Ok(())
    }
}
