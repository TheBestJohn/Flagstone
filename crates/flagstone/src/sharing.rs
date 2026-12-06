//! Grants and share links, on a whole collection or one record, for the REST API and your own
//! handlers alike. Only an owner of the thing can see or change them.
//!
//! In a collection whose `creator` rule is `grant`, owners come from grants. There, a record that
//! has a permanent owner keeps one: the last can't be removed, lowered or made to expire.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::access::Role;
use crate::audit::{self, Entry};
use crate::config::{Config, Creator};
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::records::{Records, Tx};
use crate::tokens;

/// A grant to make. Granting to the same subject again replaces its role, permissions and expiry.
#[derive(Debug, Clone, Deserialize)]
pub struct NewGrant {
    /// `user:<id>`, `user:<email>` or `group:<name>`. An email matches only someone who has
    /// confirmed it; if two people have, use their id.
    pub subject: String,
    pub role: Role,
    /// From the collection's `permissions`. Owners have them all anyway.
    #[serde(default)]
    pub permissions: Vec<String>,
    pub expires_at: Option<Timestamp>,
    /// A duration such as `7d`, instead of `expires_at`.
    pub expires_in: Option<String>,
}

impl NewGrant {
    pub fn new(subject: impl Into<String>, role: Role) -> Self {
        NewGrant {
            subject: subject.into(),
            role,
            permissions: vec![],
            expires_at: None,
            expires_in: None,
        }
    }
    pub fn permissions<I: IntoIterator<Item = S>, S: Into<String>>(mut self, names: I) -> Self {
        self.permissions = names.into_iter().map(Into::into).collect();
        self
    }
    pub fn expires_at(mut self, at: Timestamp) -> Self {
        self.expires_at = Some(at);
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GrantSubject {
    /// `user` or `group`.
    pub kind: String,
    pub id: Uuid,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Grant {
    pub id: Uuid,
    pub collection: String,
    pub record_id: Option<Uuid>,
    pub subject: GrantSubject,
    pub role: Option<Role>,
    pub permissions: Vec<String>,
    pub created_by: Option<Uuid>,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

#[derive(sqlx::FromRow)]
struct GrantRow {
    id: Uuid,
    collection: String,
    record_id: Option<Uuid>,
    subject_kind: String,
    subject_id: Uuid,
    subject_label: Option<String>,
    role: i16,
    permissions: Vec<String>,
    created_by: Option<Uuid>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    expires_at: Option<Timestamp>,
}

impl From<GrantRow> for Grant {
    fn from(g: GrantRow) -> Grant {
        Grant {
            id: g.id,
            collection: g.collection,
            record_id: g.record_id,
            subject: GrantSubject {
                kind: g.subject_kind,
                id: g.subject_id,
                label: g.subject_label,
            },
            role: Role::from_i16(g.role),
            permissions: g.permissions,
            created_by: g.created_by,
            created_at: g.created_at,
            expires_at: g.expires_at,
        }
    }
}

const GRANT_SELECT: &str = "select g.id, g.collection, g.record_id, g.subject_kind, g.subject_id,
      case when g.subject_kind = 'user' then coalesce(u.email, u.name) else gr.name end as subject_label,
      g.role, g.permissions, g.created_by, g.created_at, g.expires_at
    from grants g
    left join users u on g.subject_kind = 'user' and u.id = g.subject_id
    left join groups gr on g.subject_kind = 'group' and gr.id = g.subject_id";

/// A share link to make: viewer, with no expiry, unless it says otherwise.
#[derive(Debug, Clone, Deserialize)]
pub struct NewLink {
    #[serde(default = "viewer")]
    pub role: Role,
    /// What it's for, up to 200 characters (more is cut).
    pub label: Option<String>,
    pub expires_at: Option<Timestamp>,
    /// A fixed period, such as `7d` or `12h`, in place of `expires_at`. Months and years aren't
    /// accepted, since their length varies.
    pub expires_in: Option<String>,
}

fn viewer() -> Role {
    Role::Viewer
}

impl NewLink {
    pub fn new(role: Role) -> Self {
        NewLink {
            role,
            label: None,
            expires_at: None,
            expires_in: None,
        }
    }
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
    pub fn expires_at(mut self, at: Timestamp) -> Self {
        self.expires_at = Some(at);
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Link {
    #[serde(flatten)]
    row: LinkRow,
    pub role: Option<Role>,
    /// Neither revoked nor expired.
    pub active: bool,
}

impl std::ops::Deref for Link {
    type Target = LinkRow;
    fn deref(&self) -> &LinkRow {
        &self.row
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LinkRow {
    pub id: Uuid,
    pub collection: String,
    pub record_id: Option<Uuid>,
    #[serde(skip)]
    #[sqlx(rename = "role")]
    level: i16,
    pub label: Option<String>,
    pub created_by: Option<Uuid>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub expires_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub revoked_at: Option<Timestamp>,
}

impl From<LinkRow> for Link {
    fn from(row: LinkRow) -> Link {
        Link {
            role: Role::from_i16(row.level),
            active: row.revoked_at.is_none() && row.expires_at.is_none_or(|e| e > Timestamp::now()),
            row,
        }
    }
}

/// A link just made. This is the only time its token is given.
#[derive(Clone, Serialize)]
pub struct CreatedLink {
    #[serde(flatten)]
    pub link: Link,
    pub token: String,
}

const LINK_COLUMNS: &str =
    "id, collection, record_id, role, label, created_by, created_at, expires_at, revoked_at";

/// An owner that stays one: no expiry, and not a disabled user. `g` is the grant.
const PERMANENT_OWNER: &str = "g.role = 3 and g.expires_at is null
    and (g.subject_kind = 'group' or exists (select 1 from users u where u.id = g.subject_id and not u.disabled))";

/// The grants and share links on one record, or on a whole collection. Get one with
/// [`Records::sharing`] or [`Records::collection_sharing`].
///
/// As with [`Records`], the methods ending in `_in` work inside a [`Tx`].
pub struct Sharing<'a> {
    records: Records<'a>,
    record: Option<Uuid>,
}

impl<'a> Sharing<'a> {
    pub(crate) fn new(records: Records<'a>, record: Option<Uuid>) -> Self {
        Sharing { records, record }
    }

    async fn require_owner(&self, conn: &mut PgConnection, p: &Principal) -> ApiResult<()> {
        if let Some(id) = self.record {
            self.records.require_on(conn, p, id, Role::Owner).await?;
            return Ok(());
        }
        if self.records.collection_role_on(conn, p).await? == Some(Role::Owner) {
            return Ok(());
        }
        Err(if p.user.is_none() {
            ApiError::signed_out()
        } else {
            ApiError::forbidden(format!("this needs owner on all of {}", self.records.name))
        })
    }

    /// [`Self::require_owner`], holding the record so that its grants change one at a time.
    async fn lock(&self, conn: &mut PgConnection, p: &Principal) -> ApiResult<()> {
        match self.record {
            Some(id) => {
                self.records.lock_on(conn, p, id, Role::Owner).await?;
                Ok(())
            }
            None => self.require_owner(conn, p).await,
        }
    }

    pub async fn grants(&self, p: &Principal) -> ApiResult<Vec<Grant>> {
        let mut conn = self.records.fs.db.acquire().await?;
        self.grants_on(&mut conn, p).await
    }

    pub async fn grants_in(&self, tx: &mut Tx, p: &Principal) -> ApiResult<Vec<Grant>> {
        let found = self.grants_on(tx.start()?, p).await;
        tx.read(found)
    }

    async fn grants_on(&self, conn: &mut PgConnection, p: &Principal) -> ApiResult<Vec<Grant>> {
        self.require_owner(&mut *conn, p).await?;
        let rows: Vec<GrantRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{GRANT_SELECT} where g.collection = $1 and g.record_id is not distinct from $2 order by g.created_at"
        )))
        .bind(self.records.name)
        .bind(self.record)
        .fetch_all(conn)
        .await?;
        Ok(rows.into_iter().map(Grant::from).collect())
    }

    pub async fn grant(&self, p: &Principal, new: &NewGrant) -> ApiResult<Grant> {
        let mut tx = self.records.fs.begin().await?;
        let grant = self.grant_in(&mut tx, p, new).await?;
        tx.commit().await?;
        Ok(grant)
    }

    pub async fn grant_in(&self, tx: &mut Tx, p: &Principal, new: &NewGrant) -> ApiResult<Grant> {
        let grant = self.grant_on(tx.start()?, p, new).await?;
        tx.wrote();
        Ok(grant)
    }

    async fn grant_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        new: &NewGrant,
    ) -> ApiResult<Grant> {
        // The subject is held before the record, the order deleting a user or group uses.
        self.require_owner(&mut *conn, p).await?;
        let (kind, subject) = resolve_subject(&mut *conn, &new.subject).await?;
        self.lock(&mut *conn, p).await?;
        let declared = &self.records.c.access.permissions;
        let mut permissions = new.permissions.clone();
        permissions.sort();
        permissions.dedup();
        if let Some(unknown) = permissions.iter().find(|n| !declared.contains(*n)) {
            return Err(ApiError::bad(format!(
                "{} has no permission called {unknown:?}",
                self.records.name
            )));
        }
        let expires_at = expiry(new.expires_at, new.expires_in.as_deref())?;
        let owned = self.permanently_owned(&mut *conn).await?;
        let id: Uuid = sqlx::query_scalar(
            "insert into grants (id, collection, record_id, subject_kind, subject_id, role, permissions, created_by, expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             on conflict (collection, (coalesce(record_id, '00000000-0000-0000-0000-000000000000'::uuid)), subject_kind, subject_id)
             do update set role = excluded.role, permissions = excluded.permissions, expires_at = excluded.expires_at,
                           created_by = excluded.created_by, created_at = now()
             returning id",
        )
        .bind(Uuid::now_v7())
        .bind(self.records.name)
        .bind(self.record)
        .bind(kind)
        .bind(subject)
        .bind(new.role.as_i16())
        .bind(&permissions)
        .bind(p.user_id())
        .bind(expires_at.map(jiff_sqlx::ToSqlx::to_sqlx))
        .fetch_one(&mut *conn)
        .await?;
        self.keep_an_owner(&mut *conn, owned).await?;
        audit::write(
            &mut *conn,
            p,
            Entry::new("grant.add")
                .on(self.records.name, self.record)
                .detail(
                    json!({"grant": id, "subject": new.subject, "role": new.role,
                               "permissions": permissions, "expires_at": expires_at}),
                ),
        )
        .await?;
        let row: GrantRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{GRANT_SELECT} where g.id = $1"
        )))
        .bind(id)
        .fetch_one(conn)
        .await?;
        Ok(row.into())
    }

    pub async fn remove_grant(&self, p: &Principal, grant: Uuid) -> ApiResult<()> {
        let mut tx = self.records.fs.begin().await?;
        self.remove_grant_in(&mut tx, p, grant).await?;
        tx.commit().await
    }

    pub async fn remove_grant_in(&self, tx: &mut Tx, p: &Principal, grant: Uuid) -> ApiResult<()> {
        self.remove_grant_on(tx.start()?, p, grant).await?;
        tx.wrote();
        Ok(())
    }

    async fn remove_grant_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        grant: Uuid,
    ) -> ApiResult<()> {
        self.lock(&mut *conn, p).await?;
        let owned = self.permanently_owned(&mut *conn).await?;
        let gone = sqlx::query("delete from grants where id = $1 and collection = $2 and record_id is not distinct from $3")
            .bind(grant)
            .bind(self.records.name)
            .bind(self.record)
            .execute(&mut *conn)
            .await?
            .rows_affected();
        if gone == 0 {
            return Err(ApiError::NotFound);
        }
        self.keep_an_owner(&mut *conn, owned).await?;
        audit::write(
            conn,
            p,
            Entry::new("grant.remove")
                .on(self.records.name, self.record)
                .detail(json!({"grant": grant})),
        )
        .await?;
        Ok(())
    }

    /// Whether this is a record that has to keep a permanent owner, and has one.
    async fn permanently_owned(&self, conn: &mut PgConnection) -> ApiResult<bool> {
        let Some(id) = self.record else {
            return Ok(false);
        };
        if self.records.c.access.creator != Creator::Grant {
            return Ok(false);
        }
        Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "select exists (select 1 from grants g where g.record_id = $1 and {PERMANENT_OWNER})"
        )))
        .bind(id)
        .fetch_one(conn)
        .await?)
    }

    async fn keep_an_owner(&self, conn: &mut PgConnection, owned: bool) -> ApiResult<()> {
        if owned && !self.permanently_owned(conn).await? {
            return Err(ApiError::Conflict(
                "this would leave the record without a permanent owner; add another first".into(),
            ));
        }
        Ok(())
    }

    pub async fn links(&self, p: &Principal) -> ApiResult<Vec<Link>> {
        let mut conn = self.records.fs.db.acquire().await?;
        self.links_on(&mut conn, p).await
    }

    pub async fn links_in(&self, tx: &mut Tx, p: &Principal) -> ApiResult<Vec<Link>> {
        let found = self.links_on(tx.start()?, p).await;
        tx.read(found)
    }

    async fn links_on(&self, conn: &mut PgConnection, p: &Principal) -> ApiResult<Vec<Link>> {
        self.require_owner(&mut *conn, p).await?;
        let rows: Vec<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select {LINK_COLUMNS} from share_links where collection = $1 and record_id is not distinct from $2 order by created_at"
        )))
        .bind(self.records.name)
        .bind(self.record)
        .fetch_all(conn)
        .await?;
        Ok(rows.into_iter().map(Link::from).collect())
    }

    pub async fn add_link(&self, p: &Principal, new: &NewLink) -> ApiResult<CreatedLink> {
        let mut tx = self.records.fs.begin().await?;
        let link = self.add_link_in(&mut tx, p, new).await?;
        tx.commit().await?;
        Ok(link)
    }

    pub async fn add_link_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        new: &NewLink,
    ) -> ApiResult<CreatedLink> {
        let link = self.add_link_on(tx.start()?, p, new).await?;
        tx.wrote();
        Ok(link)
    }

    async fn add_link_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        new: &NewLink,
    ) -> ApiResult<CreatedLink> {
        self.lock(&mut *conn, p).await?;
        if new.role == Role::Owner {
            return Err(ApiError::bad(
                "a share link can give viewer or editor, not owner",
            ));
        }
        let expires_at = expiry(new.expires_at, new.expires_in.as_deref())?;
        let label: Option<String> = new.label.as_ref().map(|l| l.chars().take(200).collect());
        let token = tokens::new(tokens::SHARE);
        let row: LinkRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "insert into share_links (id, token_hash, collection, record_id, role, label, created_by, expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8) returning {LINK_COLUMNS}"
        )))
        .bind(Uuid::now_v7())
        .bind(tokens::hash(&token))
        .bind(self.records.name)
        .bind(self.record)
        .bind(new.role.as_i16())
        .bind(&label)
        .bind(p.user_id())
        .bind(expires_at.map(jiff_sqlx::ToSqlx::to_sqlx))
        .fetch_one(&mut *conn)
        .await?;
        audit::write(
            conn,
            p,
            Entry::new("link.add")
                .on(self.records.name, self.record)
                .detail(json!({"link": row.id, "role": new.role, "expires_at": expires_at})),
        )
        .await?;
        Ok(CreatedLink {
            link: row.into(),
            token,
        })
    }

    pub async fn revoke_link(&self, p: &Principal, link: Uuid) -> ApiResult<()> {
        let mut tx = self.records.fs.begin().await?;
        self.revoke_link_in(&mut tx, p, link).await?;
        tx.commit().await
    }

    pub async fn revoke_link_in(&self, tx: &mut Tx, p: &Principal, link: Uuid) -> ApiResult<()> {
        self.revoke_link_on(tx.start()?, p, link).await?;
        tx.wrote();
        Ok(())
    }

    async fn revoke_link_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        link: Uuid,
    ) -> ApiResult<()> {
        self.lock(&mut *conn, p).await?;
        let n = sqlx::query(
            "update share_links set revoked_at = coalesce(revoked_at, now())
             where id = $1 and collection = $2 and record_id is not distinct from $3",
        )
        .bind(link)
        .bind(self.records.name)
        .bind(self.record)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(ApiError::NotFound);
        }
        audit::write(
            conn,
            p,
            Entry::new("link.revoke")
                .on(self.records.name, self.record)
                .detail(json!({"link": link})),
        )
        .await?;
        Ok(())
    }
}

pub(crate) fn expiry(at: Option<Timestamp>, within: Option<&str>) -> ApiResult<Option<Timestamp>> {
    match (at, within) {
        (Some(_), Some(_)) => Err(ApiError::bad("send expires_at or expires_in, not both")),
        (Some(at), None) if at <= Timestamp::now() => {
            Err(ApiError::bad("expires_at is in the past"))
        }
        (Some(at), None) => Ok(Some(at)),
        (None, Some(d)) => {
            let d = crate::timestamps::parse_duration(d)
                .map_err(|_| ApiError::bad("expires_in is a duration such as 7d or 12h"))?;
            let d = jiff::SignedDuration::try_from(d)
                .map_err(|_| ApiError::bad("expires_in is too long"))?;
            Timestamp::now()
                .checked_add(d)
                .map(Some)
                .map_err(|_| ApiError::bad("expires_in is too long"))
        }
        (None, None) => Ok(None),
    }
}

/// Finds a user, by `<id>` or verified `<email>`, and keeps them from being deleted until the
/// transaction ends.
pub(crate) async fn resolve_user(conn: &mut PgConnection, who: &str) -> ApiResult<Uuid> {
    let ids: Vec<Uuid> = if let Ok(id) = Uuid::parse_str(who) {
        sqlx::query_scalar("select id from users where id = $1 for key share")
            .bind(id)
            .fetch_all(conn)
            .await?
    } else {
        sqlx::query_scalar(
            "select id from users where lower(email) = lower($1) and email_verified for key share",
        )
        .bind(who)
        .fetch_all(conn)
        .await?
    };
    match ids.as_slice() {
        [id] => Ok(*id),
        [] => Err(ApiError::bad(format!(
            "no user {who}; people appear once they've signed in"
        ))),
        _ => Err(ApiError::bad(format!(
            "several users have {who}; use user:<id>"
        ))),
    }
}

async fn resolve_subject(
    conn: &mut PgConnection,
    subject: &str,
) -> ApiResult<(&'static str, Uuid)> {
    if let Some(who) = subject.strip_prefix("user:") {
        return Ok(("user", resolve_user(conn, who).await?));
    }
    if let Some(name) = subject.strip_prefix("group:") {
        let id: Option<Uuid> =
            sqlx::query_scalar("select id from groups where name = $1 for key share")
                .bind(name)
                .fetch_optional(conn)
                .await?;
        return id.map(|id| ("group", id)).ok_or_else(|| {
            ApiError::bad(format!(
                "no group {name}; groups appear when a member signs in, or someone makes one"
            ))
        });
    }
    Err(ApiError::bad(
        "subject is user:<id>, user:<email> or group:<name>",
    ))
}

/// Removes a user's or group's grants, before it's deleted. Refused if that would leave a record
/// that has to keep a permanent owner without one. The user's or group's row must be held first.
pub(crate) async fn forget_subject(
    conn: &mut PgConnection,
    config: &Config,
    kind: &str,
    id: Uuid,
) -> ApiResult<()> {
    let collections: Vec<&str> = config
        .collections
        .iter()
        .filter(|(_, c)| c.access.creator == Creator::Grant)
        .map(|(name, _)| name.as_str())
        .collect();
    let owned: Vec<Uuid> = sqlx::query_scalar(
        "select r.id from records r where r.collection = any($1) and r.deleted_at is null
           and exists (select 1 from grants g where g.record_id = r.id and g.role = 3
                       and g.expires_at is null and g.subject_kind = $2 and g.subject_id = $3)
         order by r.id for update",
    )
    .bind(&collections)
    .bind(kind)
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query("delete from grants where subject_kind = $1 and subject_id = $2")
        .bind(kind)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("delete from resource_grants where subject_kind = $1 and subject_id = $2")
        .bind(kind)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select count(*) from unnest($1::uuid[]) r (id)
         where not exists (select 1 from grants g where g.record_id = r.id and {PERMANENT_OWNER})"
    )))
    .bind(&owned)
    .fetch_one(conn)
    .await?;
    if left > 0 {
        return Err(ApiError::Conflict(format!(
            "this {kind} is the only permanent owner of {left} record(s); give them another first"
        )));
    }
    Ok(())
}
