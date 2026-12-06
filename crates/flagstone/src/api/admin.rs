//! `/admin`: users, service accounts, API keys, groups, sessions, the audit log and failed jobs,
//! plus invites and password resets with the `accounts` feature. Flagstone admins only. The
//! command line's `flagstone service-account create` and `flagstone api-key create` use the same
//! functions, which live in [`crate::users`] and [`crate::keys`].

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::Flagstone;
use crate::api::records::parse_id;
use crate::audit::AuditQuery;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::users::{COLUMNS, UserChange, UserInfo};
use crate::{keys, sharing, teams, users};

pub fn routes() -> Router<Flagstone> {
    let routes = Router::new()
        .route("/admin/users", get(list_users))
        .route(
            "/admin/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/admin/users/{id}/api-keys", post(add_api_key))
        .route("/admin/service-accounts", post(add_service_account))
        .route("/admin/api-keys", get(list_api_keys))
        .route("/admin/api-keys/{id}", delete(revoke_api_key))
        .route("/admin/groups", get(list_groups).post(add_group))
        .route("/admin/groups/{id}", get(get_group).delete(delete_group))
        .route(
            "/admin/groups/{id}/members/{user}",
            put(add_member).delete(remove_member),
        )
        .route("/admin/sessions", get(list_sessions))
        .route("/admin/sessions/{id}", delete(revoke_session))
        .route("/admin/audit", get(list_audit))
        .route("/admin/jobs/failed", get(failed_jobs))
        .route("/admin/jobs/failed/{id}", delete(remove_job))
        .route("/admin/jobs/failed/{id}/retry", post(retry_job));
    #[cfg(feature = "accounts")]
    let routes = routes.merge(crate::accounts::admin_routes());
    routes
}

#[derive(Deserialize)]
struct Page {
    limit: Option<i64>,
    offset: Option<i64>,
}

impl Page {
    fn limit(&self) -> i64 {
        self.limit.unwrap_or(100).clamp(1, 500)
    }
    fn offset(&self) -> i64 {
        self.offset.unwrap_or(0).max(0)
    }
}

#[derive(Deserialize)]
struct UserQuery {
    kind: Option<String>,
    q: Option<String>,
    #[serde(flatten)]
    page: Page,
}

async fn list_users(
    State(s): State<Flagstone>,
    p: Principal,
    Query(q): Query<UserQuery>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let query = users::UserQuery {
        limit: q.page.limit(),
        offset: q.page.offset(),
        text: q.q,
        kind: q.kind,
    };
    let rows = s.users().list(&p, &query).await?;
    Ok(Json(json!({ "users": rows })))
}

async fn get_user(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let id = parse_id(&id)?;
    let user: UserInfo = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "select {COLUMNS} from users where id = $1"
    )))
    .bind(id)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    let groups: Vec<(Uuid, String, String)> = sqlx::query_as(
        "select g.id, g.name, m.source from group_members m join groups g on g.id = m.group_id
         where m.user_id = $1 order by g.name, m.source",
    )
    .bind(id)
    .fetch_all(&s.db)
    .await?;
    let sessions: i64 = sqlx::query_scalar(
        "select count(*) from sessions where user_id = $1 and revoked_at is null and expires_at > now()",
    )
    .bind(id)
    .fetch_one(&s.db)
    .await?;
    Ok(Json(json!({
        "user": user,
        "groups": groups.into_iter().map(|(id, name, source)| json!({"id": id, "name": name, "source": source})).collect::<Vec<_>>(),
        "active_sessions": sessions,
    })))
}

async fn update_user(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
    Json(body): Json<UserChange>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let user = s.users().update(&p, parse_id(&id)?, body).await?;
    Ok(Json(json!({ "user": user })))
}

async fn delete_user(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let me = p.require_admin()?.id;
    let id = parse_id(&id)?;
    if id == me {
        return Err(ApiError::bad("you can't delete yourself"));
    }
    let mut tx = s.db.begin().await?;
    // Held first, so nothing new can be given to them.
    sqlx::query("select 1 from users where id = $1 for update")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    teams::forget_user(&mut tx, id).await?;
    sharing::forget_subject(&mut tx, &s.config, "user", id).await?;
    let n = sqlx::query("delete from users where id = $1")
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
        Entry::new("user.delete").detail(json!({"user": id})),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub use crate::keys::{issue_api_key, issue_key_for};
pub use crate::users::create_service_account;

#[derive(Deserialize)]
struct ServiceAccountIn {
    name: String,
    #[serde(default)]
    is_admin: bool,
}

async fn add_service_account(
    State(s): State<Flagstone>,
    p: Principal,
    Json(body): Json<ServiceAccountIn>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    p.require_admin()?;
    let id = create_service_account(&s.db, &body.name, body.is_admin).await?;
    audit::write(
        &s.db,
        &p,
        Entry::new("service_account.add")
            .detail(json!({"user": id, "name": body.name, "is_admin": body.is_admin})),
    )
    .await?;
    let row: UserInfo = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "select {COLUMNS} from users where id = $1"
    )))
    .bind(id)
    .fetch_one(&s.db)
    .await?;
    Ok((StatusCode::CREATED, Json(json!({ "user": row }))))
}

#[derive(Deserialize)]
struct ApiKeyIn {
    name: String,
    /// If set, it only works for this, and not as a bearer token everywhere.
    audience: Option<String>,
    expires_in: Option<String>,
}

async fn add_api_key(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
    Json(body): Json<ApiKeyIn>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let me = p.require_admin()?.id;
    let user = parse_id(&id)?;
    let exists: Option<bool> = sqlx::query_scalar("select true from users where id = $1")
        .bind(user)
        .fetch_optional(&s.db)
        .await?;
    exists.ok_or(ApiError::NotFound)?;
    let expires_at = crate::sharing::expiry(None, body.expires_in.as_deref())?;
    let audience = body.audience.as_deref();
    let mut conn = s.db.acquire().await?;
    let (key, token) =
        keys::insert(&mut conn, user, &body.name, audience, expires_at, Some(me)).await?;
    audit::write(
        &mut *conn,
        &p,
        Entry::new("api_key.add").detail(
            json!({"key": key.id, "user": user, "name": key.name, "audience": key.audience}),
        ),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": key.id, "user_id": user, "name": key.name, "audience": key.audience, "token": token, "expires_at": key.expires_at}),
        ),
    ))
}

#[derive(Serialize, sqlx::FromRow)]
struct KeyRow {
    id: Uuid,
    user_id: Uuid,
    user_name: Option<String>,
    name: String,
    prefix: String,
    audience: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    expires_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    revoked_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    last_used_at: Option<Timestamp>,
}

#[derive(Deserialize)]
struct ForUser {
    user_id: Option<Uuid>,
}

async fn list_api_keys(
    State(s): State<Flagstone>,
    p: Principal,
    Query(q): Query<ForUser>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let rows: Vec<KeyRow> = sqlx::query_as(
        "select k.id, k.user_id, coalesce(u.email, u.name) as user_name, k.name, k.prefix, k.audience, k.created_at,
                k.expires_at, k.revoked_at, k.last_used_at
         from api_keys k join users u on u.id = k.user_id
         where $1::uuid is null or k.user_id = $1 order by k.created_at",
    )
    .bind(q.user_id)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({ "api_keys": rows })))
}

async fn revoke_api_key(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    let id = parse_id(&id)?;
    let n =
        sqlx::query("update api_keys set revoked_at = coalesce(revoked_at, now()) where id = $1")
            .bind(id)
            .execute(&s.db)
            .await?
            .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::write(
        &s.db,
        &p,
        Entry::new("api_key.revoke").detail(json!({"key": id})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
struct GroupRow {
    id: Uuid,
    name: String,
    source: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    members: i64,
}

async fn list_groups(State(s): State<Flagstone>, p: Principal) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let rows: Vec<GroupRow> = sqlx::query_as(
        "select g.id, g.name, g.source, g.created_at, count(distinct m.user_id) as members
         from groups g left join group_members m on m.group_id = g.id group by g.id order by g.name",
    )
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({ "groups": rows })))
}

#[derive(Deserialize)]
struct GroupIn {
    name: String,
}

async fn add_group(
    State(s): State<Flagstone>,
    p: Principal,
    Json(body): Json<GroupIn>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    p.require_admin()?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(ApiError::bad("a group name is 1-200 characters"));
    }
    if teams::reserved(name) {
        return Err(ApiError::bad(format!(
            "names starting with {} are for teams; make one at /api/teams",
            teams::PREFIX
        )));
    }
    // Names a provider sends are its own: a group made here with one would only shut its
    // members out. With one provider and no prefix, that's just its role names.
    let theirs = s.config.oidc.iter().find_map(|o| {
        let roles = format!("{}{}", o.group_prefix, crate::oidc::ROLE_PREFIX);
        if name.starts_with(&roles) {
            Some((o, roles))
        } else if !o.group_prefix.is_empty() && name.starts_with(&o.group_prefix) {
            Some((o, o.group_prefix.clone()))
        } else {
            None
        }
    });
    if let Some((provider, prefix)) = theirs {
        return Err(ApiError::bad(format!(
            "names starting with {prefix:?} are provider {}'s groups and roles",
            provider.id
        )));
    }
    let id: Option<Uuid> = sqlx::query_scalar(
        "insert into groups (id, name, source) values ($1, $2, 'local') on conflict (name) do nothing returning id",
    )
    .bind(Uuid::now_v7())
    .bind(name)
    .fetch_optional(&s.db)
    .await?;
    let id =
        id.ok_or_else(|| ApiError::Conflict(format!("there's already a group called {name}")))?;
    audit::write(
        &s.db,
        &p,
        Entry::new("group.add").detail(json!({"group": id, "name": name})),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "source": "local"})),
    ))
}

async fn get_group(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let id = parse_id(&id)?;
    let group: Option<(String, String)> =
        sqlx::query_as("select name, source from groups where id = $1")
            .bind(id)
            .fetch_optional(&s.db)
            .await?;
    let (name, source) = group.ok_or(ApiError::NotFound)?;
    let members: Vec<(Uuid, Option<String>, String)> = sqlx::query_as(
        "select u.id, coalesce(u.email, u.name), m.source from group_members m join users u on u.id = m.user_id
         where m.group_id = $1 order by 2, 3",
    )
    .bind(id)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({
        "id": id, "name": name, "source": source,
        "members": members.into_iter().map(|(id, label, source)| json!({"user_id": id, "label": label, "source": source})).collect::<Vec<_>>(),
    })))
}

async fn delete_group(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    let id = parse_id(&id)?;
    let mut tx = s.db.begin().await?;
    sqlx::query("select 1 from groups where id = $1 for update")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sharing::forget_subject(&mut tx, &s.config, "group", id).await?;
    let n = sqlx::query("delete from groups where id = $1")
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
        Entry::new("group.delete").detail(json!({"group": id})),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_member(
    State(s): State<Flagstone>,
    p: Principal,
    Path((group, user)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    let (group, user) = (parse_id(&group)?, parse_id(&user)?);
    let r = sqlx::query("insert into group_members (group_id, user_id, source) values ($1, $2, 'local') on conflict do nothing")
        .bind(group)
        .bind(user)
        .execute(&s.db)
        .await;
    match r {
        Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some("23503") => {
            return Err(ApiError::NotFound);
        }
        other => {
            other?;
        }
    }
    audit::write(
        &s.db,
        &p,
        Entry::new("group.member.add").detail(json!({"group": group, "user": user})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(
    State(s): State<Flagstone>,
    p: Principal,
    Path((group, user)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    let (group, user) = (parse_id(&group)?, parse_id(&user)?);
    let source: Option<String> = sqlx::query_scalar("select source from groups where id = $1")
        .bind(group)
        .fetch_optional(&s.db)
        .await?;
    if source.as_deref() == Some("team") {
        // A team has to keep a manager.
        s.teams().remove_member(&p, group, user).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let n = sqlx::query(
        "delete from group_members where group_id = $1 and user_id = $2 and source = 'local'",
    )
    .bind(group)
    .bind(user)
    .execute(&s.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::bad(
            "no local membership to remove (provider memberships change at the provider)",
        ));
    }
    audit::write(
        &s.db,
        &p,
        Entry::new("group.member.remove").detail(json!({"group": group, "user": user})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    user_name: Option<String>,
    provider: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    expires_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    last_used_at: Option<Timestamp>,
    user_agent: Option<String>,
}

async fn list_sessions(
    State(s): State<Flagstone>,
    p: Principal,
    Query(q): Query<ForUser>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let rows: Vec<SessionRow> = sqlx::query_as(
        "select s.id, s.user_id, coalesce(u.email, u.name) as user_name, s.provider, s.created_at, s.expires_at,
                s.last_used_at, s.user_agent
         from sessions s join users u on u.id = s.user_id
         where s.revoked_at is null and s.expires_at > now() and ($1::uuid is null or s.user_id = $1)
         order by s.created_at desc limit 500",
    )
    .bind(q.user_id)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({ "sessions": rows })))
}

async fn revoke_session(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    let id = parse_id(&id)?;
    let n =
        sqlx::query("update sessions set revoked_at = coalesce(revoked_at, now()) where id = $1")
            .bind(id)
            .execute(&s.db)
            .await?
            .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::write(
        &s.db,
        &p,
        Entry::new("session.revoke").detail(json!({"session": id})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_audit(
    State(s): State<Flagstone>,
    p: Principal,
    Query(mut q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    q.limit = Some(limit);
    let rows = s.audit(&p, &q).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| r.id))
        .flatten();
    Ok(Json(json!({ "entries": rows, "before": next })))
}

async fn failed_jobs(
    State(s): State<Flagstone>,
    p: Principal,
    Query(q): Query<Page>,
) -> ApiResult<Json<Value>> {
    p.require_admin()?;
    let jobs = s.jobs().failed(&p, q.limit()).await?;
    Ok(Json(json!({ "jobs": jobs })))
}

async fn retry_job(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    s.jobs().retry(&p, parse_id(&id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_job(
    State(s): State<Flagstone>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    p.require_admin()?;
    s.jobs().remove(&p, parse_id(&id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}
