//! Records in a collection, for the REST API and for your own handlers alike. Every call acts for
//! a [`Principal`] and checks their role: a record they can't read is [`ApiError::NotFound`], so
//! its existence doesn't leak, and one they can read but not change is [`ApiError::Forbidden`].

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::Flagstone;
use crate::access::{self, Role, Roles};
use crate::audit::{self, Entry};
use crate::config::{Collection, Creator};
use crate::error::{ApiError, ApiResult, FieldError};
use crate::files::{self, Attachment};
use crate::principal::Principal;
use crate::schema;
use crate::search::{self, Hit, Hits, Search};
use crate::sharing::Sharing;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RecordRow {
    pub id: Uuid,
    pub collection: String,
    pub owner_id: Option<Uuid>,
    pub revision: i32,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub updated_at: Timestamp,
    pub created_by: Option<Uuid>,
    pub updated_by: Option<Uuid>,
    pub data: Value,
}

/// A record, with the role of whoever asked for it.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    #[serde(flatten)]
    pub row: RecordRow,
    pub role: Role,
}

impl Record {
    pub fn id(&self) -> Uuid {
        self.row.id
    }
    pub fn revision(&self) -> i32 {
        self.row.revision
    }
    pub fn data(&self) -> &Value {
        &self.row.data
    }
    /// The data as your own type.
    pub fn data_as<T: DeserializeOwned>(&self) -> serde_json::Result<T> {
        T::deserialize(&self.row.data)
    }
}

#[derive(sqlx::FromRow)]
struct ListedRow {
    #[sqlx(flatten)]
    row: RecordRow,
    role: i16,
}

#[derive(sqlx::FromRow)]
struct SortedRow {
    #[sqlx(flatten)]
    listed: ListedRow,
    /// As JSON, exactly as Postgres has it. `None` if the record doesn't have the field.
    sort_value: Option<String>,
}

#[derive(sqlx::FromRow)]
struct HitRow {
    #[sqlx(flatten)]
    listed: ListedRow,
    total: i64,
    preview: String,
}

impl ListedRow {
    /// The record, if there's a role on it.
    fn readable(self) -> Option<Record> {
        Some(Record {
            role: Role::from_i16(self.role)?,
            row: self.row,
        })
    }
}

/// What to list: equality filters on declared fields (on an array field, "contains"), an owner,
/// a sort and a page.
#[derive(Debug, Clone, Default)]
pub struct ListQuery {
    pub filters: Vec<(String, String)>,
    pub owner: Option<Uuid>,
    /// `created_at`, `updated_at`, `revision` or a single-value field, `-` first for descending.
    /// `-updated_at` if not set.
    pub sort: Option<String>,
    /// 1 to 200; 50 if not set.
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Carries on from a page's `next_cursor`, with the same sort and filters, instead of an
    /// offset. Records that are added, changed or deleted meanwhile don't move the others, and
    /// it's as fast however far it goes. One whose own sort value changes can be missed, or
    /// listed twice, so sort by `created_at` to list everything.
    pub cursor: Option<String>,
}

impl ListQuery {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn filter(mut self, field: impl Into<String>, value: impl ToString) -> Self {
        self.filters.push((field.into(), value.to_string()));
        self
    }
    pub fn owner(mut self, user: Uuid) -> Self {
        self.owner = Some(user);
        self
    }
    pub fn sort(mut self, sort: impl Into<String>) -> Self {
        self.sort = Some(sort.into());
        self
    }
    pub fn limit(mut self, n: i64) -> Self {
        self.limit = Some(n);
        self
    }
    pub fn offset(mut self, n: i64) -> Self {
        self.offset = Some(n);
        self
    }
    pub fn cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub items: Vec<Record>,
    pub limit: i64,
    pub offset: i64,
    /// Where the next page starts, or `None` on the last, or if this page came from a cursor.
    pub next_offset: Option<i64>,
    /// For the next page, or `None` on the last.
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RevisionInfo {
    pub revision: i32,
    pub op: String,
    pub author_id: Option<Uuid>,
    pub author: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Revision {
    pub revision: i32,
    pub op: String,
    pub author_id: Option<Uuid>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    pub data: Value,
}

pub const COLUMNS: &str =
    "id, collection, owner_id, revision, created_at, updated_at, created_by, updated_by, data";

/// Changes to records, in any collections, that all happen or don't. Start one with
/// [`Flagstone::begin`].
///
/// If a write in it fails, or the database fails a read (a lock timeout or a deadlock, say), or
/// either is cancelled part way, the whole transaction is spent: every later call on it,
/// [`Tx::commit`] included, is an error. (Postgres would otherwise answer the commit with a
/// rollback that looks like success.) To try again, start a new one. A read that finds nothing,
/// or isn't allowed, doesn't spend it.
pub struct Tx {
    inner: sqlx::Transaction<'static, Postgres>,
    spent: bool,
    fs: Flagstone,
}

impl Tx {
    pub(crate) async fn begin(fs: &Flagstone) -> ApiResult<Tx> {
        Ok(Tx {
            inner: fs.db.begin().await?,
            spent: false,
            fs: fs.clone(),
        })
    }

    /// The Flagstone it was started from.
    pub fn flagstone(&self) -> &Flagstone {
        &self.fs
    }

    pub async fn commit(self) -> ApiResult<()> {
        self.usable()?;
        Ok(self.inner.commit().await?)
    }

    pub async fn rollback(self) -> ApiResult<()> {
        Ok(self.inner.rollback().await?)
    }

    fn usable(&self) -> ApiResult<()> {
        if self.spent {
            return Err(anyhow::anyhow!(
                "something in this transaction failed, so none of it can be saved; start another"
            )
            .into());
        }
        Ok(())
    }

    /// Spent until `read` or `wrote` says otherwise, so a call that's dropped leaves it so.
    pub(crate) fn start(&mut self) -> ApiResult<&mut PgConnection> {
        self.usable()?;
        self.spent = true;
        Ok(&mut self.inner)
    }

    /// After a read: usable again, unless the database itself failed.
    pub(crate) fn read<T>(&mut self, result: ApiResult<T>) -> ApiResult<T> {
        self.spent = matches!(result, Err(ApiError::Internal(_)));
        result
    }

    /// After a write that worked.
    pub(crate) fn wrote(&mut self) {
        self.spent = false;
    }
}

/// One collection's records. Get one with [`Flagstone::records`].
///
/// Each method is a transaction of its own. The ones ending in `_in` work inside a [`Tx`] instead,
/// under the same access rules, and see its uncommitted changes.
pub struct Records<'a> {
    pub(crate) fs: &'a Flagstone,
    pub(crate) name: &'a str,
    pub(crate) c: &'a Collection,
}

impl<'a> Records<'a> {
    pub(crate) fn new(fs: &'a Flagstone, name: &'a str) -> ApiResult<Self> {
        Ok(Records {
            fs,
            name,
            c: fs.collection(name)?,
        })
    }

    pub fn name(&self) -> &str {
        self.name
    }

    pub fn collection(&self) -> &Collection {
        self.c
    }

    /// The principal's role on every record here (rules, collection grants, a collection link).
    pub async fn collection_role(&self, p: &Principal) -> ApiResult<Option<Role>> {
        let mut conn = self.fs.db.acquire().await?;
        self.collection_role_on(&mut conn, p).await
    }

    pub(crate) async fn collection_role_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
    ) -> ApiResult<Option<Role>> {
        access::collection_role(conn, self.name, self.c, p).await
    }

    /// The grants and share links on one record.
    pub fn sharing(self, id: Uuid) -> Sharing<'a> {
        Sharing::new(self, Some(id))
    }

    /// The grants and share links on the whole collection.
    pub fn collection_sharing(self) -> Sharing<'a> {
        Sharing::new(self, None)
    }

    pub async fn may_create(&self, p: &Principal) -> ApiResult<bool> {
        let mut conn = self.fs.db.acquire().await?;
        access::may_create(&mut conn, self.name, self.c, p).await
    }

    /// Whether the principal has any part in the collection: a role on all of it, leave to add to
    /// it, or a record they can read. To anyone else its routes answer as if it didn't exist (or
    /// 403, when it's `discoverable` and they're signed in).
    pub async fn has_part(&self, p: &Principal) -> ApiResult<bool> {
        let mut conn = self.fs.db.acquire().await?;
        if self.collection_role_on(&mut conn, p).await?.is_some()
            || access::may_create(&mut conn, self.name, self.c, p).await?
        {
            return Ok(true);
        }
        self.sees_a_record_on(&mut conn, p).await
    }

    /// Whether the principal can read at least one record here, however they came by it.
    pub(crate) async fn sees_a_record(&self, p: &Principal) -> ApiResult<bool> {
        let mut conn = self.fs.db.acquire().await?;
        self.sees_a_record_on(&mut conn, p).await
    }

    async fn sees_a_record_on(&self, conn: &mut PgConnection, p: &Principal) -> ApiResult<bool> {
        let roles = Roles::load(&mut *conn, &self.fs.config, self.name, self.c, p).await?;
        let mut q = QueryBuilder::new("select exists (select 1 from (");
        self.push_select(&mut q, &roles);
        q.push(") x where x.role > 0)");
        Ok(q.build_query_scalar().fetch_one(conn).await?)
    }

    /// Selects this collection's live records, each with its `role`.
    fn push_select(&self, q: &mut QueryBuilder<Postgres>, roles: &Roles<'_>) {
        q.push("select ");
        for column in COLUMNS.split(", ") {
            q.push(format!("r.{column}, "));
        }
        roles.push(q);
        // A literal, so Postgres can match the collection's partial indexes; safe because
        // config::valid_name allows only a-z, 0-9 and _.
        q.push(format!(
            " as role from records r where r.collection = '{}' and r.deleted_at is null",
            self.name
        ));
    }

    /// Loads a record the principal has any role on.
    async fn find_on(&self, conn: &mut PgConnection, p: &Principal, id: Uuid) -> ApiResult<Record> {
        let roles = Roles::load(&mut *conn, &self.fs.config, self.name, self.c, p).await?;
        self.find_with(conn, &roles, id).await
    }

    async fn find_with(
        &self,
        conn: &mut PgConnection,
        roles: &Roles<'_>,
        id: Uuid,
    ) -> ApiResult<Record> {
        let mut q = QueryBuilder::new("");
        self.push_select(&mut q, roles);
        q.push(" and r.id = ");
        q.push_bind(id);
        let found: Option<ListedRow> = q.build_query_as().fetch_optional(conn).await?;
        found
            .and_then(ListedRow::readable)
            .ok_or(ApiError::NotFound)
    }

    /// Loads a record, checking the principal has at least `need` on it.
    pub async fn require(&self, p: &Principal, id: Uuid, need: Role) -> ApiResult<Record> {
        let mut conn = self.fs.db.acquire().await?;
        self.require_on(&mut conn, p, id, need).await
    }

    pub(crate) async fn require_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        need: Role,
    ) -> ApiResult<Record> {
        let found = self.find_on(conn, p, id).await?;
        if found.role < need {
            return Err(ApiError::forbidden(
                format!("this needs {need:?} on the record").to_lowercase(),
            ));
        }
        Ok(found)
    }

    /// The permissions the principal has on a record they can read: all of the collection's for
    /// an owner, or those from grants, and from the parents that pass them on.
    pub async fn permissions(&self, p: &Principal, id: Uuid) -> ApiResult<BTreeSet<String>> {
        let mut conn = self.fs.db.acquire().await?;
        Ok(self.permissions_on(&mut conn, p, id).await?.1)
    }

    pub async fn permissions_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
    ) -> ApiResult<BTreeSet<String>> {
        let found = self.permissions_on(tx.start()?, p, id).await;
        Ok(tx.read(found)?.1)
    }

    async fn permissions_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
    ) -> ApiResult<(Record, BTreeSet<String>)> {
        let declared = &self.c.access.permissions;
        let record = self.find_on(&mut *conn, p, id).await?;
        // Owning the record itself gives every permission. Being owner through a parent is a role,
        // not a permission: the parent passes on only what its rule lists, below.
        if record.role == Role::Owner && self.owns_directly(&mut *conn, p, id).await? {
            return Ok((record, declared.clone()));
        }
        let mut has = access::granted_permissions(&mut *conn, self.name, id, p).await?;
        for (field, parent) in &self.c.access.parents {
            let value = record.row.data.get(field).and_then(Value::as_str);
            // Only the form check_parents writes counts, as for roles.
            let parent_id = value
                .and_then(|s| Uuid::parse_str(s).ok())
                .filter(|id| Some(id.to_string().as_str()) == value);
            let Some(parent_id) = parent_id.filter(|_| !parent.permissions.is_empty()) else {
                continue;
            };
            let parents = Records::new(self.fs, &parent.collection)?;
            let roles = Roles::passed_on(&mut *conn, parents.name, parents.c, p).await?;
            let found = match parents.find_with(&mut *conn, &roles, parent_id).await {
                Ok(found) => found,
                Err(ApiError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            if found.role == Role::Owner {
                has.extend(parent.permissions.iter().cloned());
            } else {
                let granted =
                    access::granted_permissions(&mut *conn, parents.name, parent_id, p).await?;
                has.extend(granted.intersection(&parent.permissions).cloned());
            }
        }
        has.retain(|name| declared.contains(name));
        Ok((record, has))
    }

    /// Whether the principal is owner of the record without its parents: owning it, an owner grant
    /// on it, or owner of the whole collection (the `admin` rule, a grant on all of it, or being a
    /// Flagstone admin).
    async fn owns_directly(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
    ) -> ApiResult<bool> {
        let roles = Roles::passed_on(&mut *conn, self.name, self.c, p).await?;
        match self.find_with(conn, &roles, id).await {
            Ok(found) => Ok(found.role == Role::Owner),
            Err(ApiError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Loads a record, checking the principal has a permission on it. Naming one the collection
    /// doesn't have is an internal error.
    pub async fn require_permission(
        &self,
        p: &Principal,
        id: Uuid,
        permission: &str,
    ) -> ApiResult<Record> {
        let mut conn = self.fs.db.acquire().await?;
        self.permitted_on(&mut conn, p, id, permission).await
    }

    async fn permitted_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        permission: &str,
    ) -> ApiResult<Record> {
        if !self.c.access.permissions.contains(permission) {
            return Err(
                anyhow::anyhow!("{} has no permission called {permission:?}", self.name).into(),
            );
        }
        let (record, has) = self.permissions_on(conn, p, id).await?;
        if !has.contains(permission) {
            return Err(ApiError::forbidden(format!(
                "this needs the {permission} permission on the record"
            )));
        }
        Ok(record)
    }

    pub async fn get(&self, p: &Principal, id: Uuid) -> ApiResult<Record> {
        self.require(p, id, Role::Viewer).await
    }

    pub async fn list(&self, p: &Principal, query: &ListQuery) -> ApiResult<Page> {
        let mut conn = self.fs.db.acquire().await?;
        self.list_on(&mut conn, p, query).await
    }

    async fn list_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        query: &ListQuery,
    ) -> ApiResult<Page> {
        let name = self.name;
        let limit = query.limit.unwrap_or(50);
        if !(1..=200).contains(&limit) {
            return Err(ApiError::bad("limit is 1 to 200"));
        }
        let offset = query.offset.unwrap_or(0);
        if !(0..=100_000).contains(&offset) {
            return Err(ApiError::bad("offset is 0 to 100000"));
        }
        let sort = Sort::parse(self.c, query.sort.as_deref().unwrap_or("-updated_at"))?;
        let cursor = query.cursor.as_deref().map(|c| sort.read(c)).transpose()?;
        if cursor.is_some() && query.offset.is_some() {
            return Err(ApiError::bad("send cursor or offset, not both"));
        }
        let roles = Roles::load(&mut *conn, &self.fs.config, name, self.c, p).await?;

        let mut q: QueryBuilder<Postgres> =
            QueryBuilder::new(format!("select *, {} as sort_value from (", sort.value()));
        self.push_select(&mut q, &roles);
        self.push_filters(&mut q, query)?;
        q.push(") x where x.role > 0");
        if let Some(cursor) = &cursor {
            sort.push_after(&mut q, cursor);
        }
        q.push(format!(" order by {} limit ", sort.order()));
        q.push_bind(limit + 1);
        q.push(" offset ");
        q.push_bind(offset);

        let mut rows: Vec<SortedRow> = q.build_query_as().fetch_all(conn).await?;
        let more = rows.len() as i64 > limit;
        rows.truncate(limit as usize);
        let last = rows.last().filter(|_| more);
        let next_cursor = last.map(|row| sort.write(row));
        let items = rows
            .into_iter()
            .filter_map(|row| row.listed.readable())
            .collect();
        Ok(Page {
            items,
            limit,
            offset,
            next_offset: (more && cursor.is_none()).then_some(offset + limit),
            next_cursor,
        })
    }

    fn push_filters(&self, q: &mut QueryBuilder<Postgres>, query: &ListQuery) -> ApiResult<()> {
        let name = self.name;
        for (key, raw) in &query.filters {
            let field = self
                .c
                .fields
                .get(key)
                .ok_or_else(|| ApiError::bad(format!("{key} isn't a field of {name}")))?;
            let value = schema::filter_value(field, raw)
                .map_err(|m| ApiError::bad(format!("{key} {m}")))?;
            q.push(" and r.data @> ");
            q.push_bind(json!({ key.as_str(): value }));
        }
        if let Some(owner) = query.owner {
            q.push(" and r.owner_id = ");
            q.push_bind(owner);
        }
        Ok(())
    }

    /// Finds records by the words in their `searchable` fields, best first: see
    /// [`crate::search`]. `query` can have filters, an owner, a limit up to 50 (20 if not set)
    /// and an offset up to 10,000, but no sort or cursor.
    pub async fn search(&self, p: &Principal, text: &str, query: &ListQuery) -> ApiResult<Hits> {
        let mut conn = self.fs.db.acquire().await?;
        self.search_on(&mut conn, p, text, query).await
    }

    async fn search_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        text: &str,
        query: &ListQuery,
    ) -> ApiResult<Hits> {
        let search = Search::new(&self.fs.config, self.c)
            .ok_or_else(|| ApiError::bad(format!("{} can't be searched", self.name)))?;
        let text = text.trim();
        if text.is_empty() || text.chars().count() > 500 || text.contains('\0') {
            return Err(ApiError::bad("search for 1 to 500 characters"));
        }
        if query.sort.is_some() || query.cursor.is_some() {
            return Err(ApiError::bad("a search has no sort or cursor"));
        }
        let limit = query.limit.unwrap_or(20);
        if !(1..=50).contains(&limit) {
            return Err(ApiError::bad("limit is 1 to 50 for a search"));
        }
        let offset = query.offset.unwrap_or(0);
        if !(0..=10_000).contains(&offset) {
            return Err(ApiError::bad("offset is 0 to 10000 for a search"));
        }
        let roles = Roles::load(&mut *conn, &self.fs.config, self.name, self.c, p).await?;
        // What they can read comes first, so that nothing else is counted, ranked or shown.
        let mut q: QueryBuilder<Postgres> = QueryBuilder::new("with query as (select ");
        q.push(format!("websearch_to_tsquery({}, ", search.language));
        q.push_bind(text);
        q.push(") as q), found as (select x.* from (");
        self.push_select(&mut q, &roles);
        self.push_filters(&mut q, query)?;
        q.push(
            " and exists (select 1 from record_search s, query where s.record_id = r.id
               and s.revision = r.revision and s.words @@ query.q and s.spec = ",
        );
        q.push_bind(&search.spec);
        q.push(
            ")) x where x.role > 0), page as (
               select found.*, ts_rank(s.words, query.q) as rank
               from found join record_search s on s.record_id = found.id, query
               order by rank desc, found.id desc limit ",
        );
        q.push_bind(limit);
        q.push(" offset ");
        q.push_bind(offset);
        q.push(format!(
            ") select r.*, (select count(*) from found) as total, {} as preview
               from page r, query order by r.rank desc, r.id desc",
            search.preview()
        ));
        let rows: Vec<HitRow> = q.build_query_as().fetch_all(&mut *conn).await?;
        let total = match rows.first() {
            Some(row) => row.total,
            None if offset == 0 => 0,
            // It comes with a match, and there are none this far on.
            None => {
                let first = query.clone().limit(1).offset(0);
                Box::pin(self.search_on(conn, p, text, &first)).await?.total
            }
        };
        let items = rows
            .into_iter()
            .filter_map(|row| {
                Some(Hit {
                    record: row.listed.readable()?,
                    preview: search::pieces(&row.preview),
                })
            })
            .collect();
        Ok(Hits {
            items,
            total,
            limit,
            offset,
            next_offset: (offset + limit < total).then_some(offset + limit),
        })
    }

    pub async fn create(&self, p: &Principal, data: Value) -> ApiResult<Record> {
        let mut tx = self.fs.begin().await?;
        let rec = self.create_in(&mut tx, p, data).await?;
        tx.commit().await?;
        Ok(rec)
    }

    async fn create_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        data: Value,
    ) -> ApiResult<Record> {
        if !access::may_create(&mut *conn, self.name, self.c, p).await? {
            return Err(if p.user.is_none() && !p.is_admin {
                ApiError::signed_out()
            } else {
                ApiError::forbidden(format!("you can't add to {}", self.name))
            });
        }
        let mut data = Value::Object(schema::check(self.c, data).map_err(ApiError::Invalid)?);
        self.check_parents(&mut *conn, p, None, &mut data).await?;
        let files = files::check(&mut *conn, self.c, p, None, &data).await?;
        let uid = p.user_id();
        let creator = self.c.access.creator;
        let id = Uuid::now_v7();
        sqlx::query(
            "insert into records (id, collection, owner_id, data, revision, created_by, updated_by)
             values ($1, $2, $3, $4, 1, $5, $5)",
        )
        .bind(id)
        .bind(self.name)
        .bind(uid.filter(|_| creator == Creator::Owner))
        .bind(&data)
        .bind(uid)
        .execute(&mut *conn)
        .await?;
        if self.c.revisions {
            add_revision(&mut *conn, id, 1, "create", &data, uid).await?;
        }
        files::link(&mut *conn, id, &files).await?;
        self.save_search(&mut *conn, id).await?;
        audit::write(
            &mut *conn,
            p,
            Entry::new("record.create").on(self.name, Some(id)),
        )
        .await?;
        if let Some(uid) = uid.filter(|_| creator == Creator::Grant) {
            self.grant_to_creator(&mut *conn, p, id, uid).await?;
        }
        match self.find_on(conn, p, id).await {
            Err(ApiError::NotFound) => Err(ApiError::forbidden(format!(
                "you'd have no role on this record in {}",
                self.name
            ))),
            found => found,
        }
    }

    async fn save_search(&self, conn: &mut PgConnection, id: Uuid) -> ApiResult<()> {
        if let Some(search) = Search::new(&self.fs.config, self.c) {
            search.save(conn, id).await?;
        }
        Ok(())
    }

    async fn grant_to_creator(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        user: Uuid,
    ) -> ApiResult<()> {
        let grant = Uuid::now_v7();
        sqlx::query(
            "insert into grants (id, collection, record_id, subject_kind, subject_id, role, created_by)
             values ($1, $2, $3, 'user', $4, $5, $4)",
        )
        .bind(grant)
        .bind(self.name)
        .bind(id)
        .bind(user)
        .bind(Role::Owner.as_i16())
        .execute(&mut *conn)
        .await?;
        audit::write(
            conn,
            p,
            Entry::new("grant.add").on(self.name, Some(id)).detail(
                json!({"grant": grant, "subject": format!("user:{user}"), "role": Role::Owner}),
            ),
        )
        .await?;
        Ok(())
    }

    /// Checks the parents in `data`, and writes their ids in the one form that counts. `record`
    /// is the record being changed, with the principal's role on it.
    ///
    /// Naming a parent needs editor on it. On a record that exists, any change of parent needs
    /// owner too: an editor could otherwise put the record under a parent of their own, and so
    /// become its owner. Everything that writes a record's data has to call this.
    async fn check_parents(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        record: Option<&Record>,
        data: &mut Value,
    ) -> ApiResult<()> {
        // A share link isn't passed on to records, so it doesn't let anyone add them either.
        let p = &Principal {
            share: None,
            ..p.clone()
        };
        let mut errors = vec![];
        for (field, parent) in &self.c.access.parents {
            let before = record.and_then(|r| r.row.data.get(field));
            if data.get(field) == before {
                continue;
            }
            let id = data
                .get(field)
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok());
            if let Some(id) = id {
                data[field.as_str()] = json!(id);
                if data.get(field) == before {
                    continue;
                }
            }
            if record.is_some_and(|r| r.role < Role::Owner) {
                return Err(ApiError::forbidden(format!(
                    "changing {field} needs owner on the record"
                )));
            }
            let Some(id) = id else { continue };
            let found = Records::new(self.fs, &parent.collection)?
                .find_on(&mut *conn, p, id)
                .await;
            match found {
                Ok(found) if found.role >= Role::Editor => {}
                // The same answer whether or not it exists.
                Ok(_) | Err(ApiError::NotFound) => errors.push(FieldError {
                    field: field.clone(),
                    message: format!("should be one of {} that you can edit", parent.collection),
                }),
                Err(e) => return Err(e),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ApiError::Invalid(errors))
        }
    }

    /// Replaces all of a record's data. `if_match` is the revision the change was made from.
    pub async fn replace(
        &self,
        p: &Principal,
        id: Uuid,
        data: Value,
        if_match: Option<i32>,
    ) -> ApiResult<Record> {
        self.edit(p, id, if_match, |_| data).await
    }

    /// Applies an RFC 7386 merge patch: `null` removes a field.
    pub async fn patch(
        &self,
        p: &Principal,
        id: Uuid,
        patch: Value,
        if_match: Option<i32>,
    ) -> ApiResult<Record> {
        let mut tx = self.fs.begin().await?;
        let rec = self.patch_in(&mut tx, p, id, patch, if_match).await?;
        tx.commit().await?;
        Ok(rec)
    }

    /// Changes a record with a function of its current data, under a row lock, so concurrent
    /// edits can't lose each other. An edit that changes nothing makes no revision.
    pub async fn edit(
        &self,
        p: &Principal,
        id: Uuid,
        if_match: Option<i32>,
        change: impl FnOnce(&Value) -> Value,
    ) -> ApiResult<Record> {
        let mut tx = self.fs.begin().await?;
        let rec = self.edit_in(&mut tx, p, id, if_match, change).await?;
        tx.commit().await?;
        Ok(rec)
    }

    async fn edit_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        if_match: Option<i32>,
        change: impl FnOnce(&Value) -> Value,
    ) -> ApiResult<Record> {
        let before = self.lock_on(&mut *conn, p, id, Role::Editor).await?;
        let current = &before.row;
        if let Some(rev) = if_match
            && rev != current.revision
        {
            return Err(ApiError::PreconditionFailed(current.revision));
        }
        let mut data =
            Value::Object(schema::check(self.c, change(&current.data)).map_err(ApiError::Invalid)?);
        self.check_parents(&mut *conn, p, Some(&before), &mut data)
            .await?;
        if data == current.data {
            return Ok(before);
        }
        let files = files::check(&mut *conn, self.c, p, Some((id, &current.data)), &data).await?;
        let changed = changed_fields(&current.data, &data);
        let uid = p.user_id();
        let moved = self
            .c
            .access
            .parents
            .keys()
            .any(|f| data.get(f) != current.data.get(f));
        let row: RecordRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "update records set data = $1, revision = revision + 1, updated_at = now(), updated_by = $2
             where id = $3 returning {COLUMNS}"
        )))
        .bind(&data)
        .bind(uid)
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        if self.c.revisions {
            add_revision(&mut *conn, id, row.revision, "update", &data, uid).await?;
        }
        files::link(&mut *conn, id, &files).await?;
        self.save_search(&mut *conn, id).await?;
        audit::write(
            &mut *conn,
            p,
            Entry::new("record.update")
                .on(self.name, Some(id))
                .detail(json!({"revision": row.revision, "fields": changed})),
        )
        .await?;
        let mut role = before.role;
        if moved {
            role = self.role_left(conn, p, id).await?;
        }
        Ok(Record { row, role })
    }

    /// The role after a change that may have cost someone theirs. They can still be shown what
    /// they just did, as a viewer.
    async fn role_left(&self, conn: &mut PgConnection, p: &Principal, id: Uuid) -> ApiResult<Role> {
        match self.find_on(conn, p, id).await {
            Ok(found) => Ok(found.role),
            Err(ApiError::NotFound) => Ok(Role::Viewer),
            Err(e) => Err(e),
        }
    }

    /// Deletes a record. It stays in the database with its revisions, gone from the API, and its
    /// share links are revoked.
    pub async fn delete(&self, p: &Principal, id: Uuid, if_match: Option<i32>) -> ApiResult<()> {
        let mut tx = self.fs.begin().await?;
        self.delete_in(&mut tx, p, id, if_match).await?;
        tx.commit().await
    }

    async fn delete_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        if_match: Option<i32>,
    ) -> ApiResult<()> {
        let before = self.lock_on(&mut *conn, p, id, Role::Owner).await?;
        let RecordRow { revision, data, .. } = before.row;
        if let Some(rev) = if_match
            && rev != revision
        {
            return Err(ApiError::PreconditionFailed(revision));
        }
        let uid = p.user_id();
        sqlx::query(
            "update records set deleted_at = now(), revision = revision + 1, updated_at = now(), updated_by = $1 where id = $2",
        )
        .bind(uid)
        .bind(id)
        .execute(&mut *conn)
        .await?;
        if self.c.revisions {
            add_revision(&mut *conn, id, revision + 1, "delete", &data, uid).await?;
        }
        sqlx::query(
            "update share_links set revoked_at = now() where record_id = $1 and revoked_at is null",
        )
        .bind(id)
        .execute(&mut *conn)
        .await?;
        sqlx::query("delete from record_search where record_id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
        audit::write(
            &mut *conn,
            p,
            Entry::new("record.delete").on(self.name, Some(id)),
        )
        .await?;
        Ok(())
    }

    pub async fn revisions(&self, p: &Principal, id: Uuid) -> ApiResult<Vec<RevisionInfo>> {
        let mut conn = self.fs.db.acquire().await?;
        self.revisions_on(&mut conn, p, id).await
    }

    async fn revisions_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
    ) -> ApiResult<Vec<RevisionInfo>> {
        self.require_on(&mut *conn, p, id, Role::Viewer).await?;
        if !self.c.revisions {
            return Err(ApiError::bad(format!(
                "{} doesn't keep revisions",
                self.name
            )));
        }
        Ok(sqlx::query_as(
            "select v.revision, v.op, v.author_id, coalesce(u.email, u.name) as author, v.created_at
             from record_revisions v left join users u on u.id = v.author_id
             where v.record_id = $1 order by v.revision desc",
        )
        .bind(id)
        .fetch_all(conn)
        .await?)
    }

    pub async fn revision(&self, p: &Principal, id: Uuid, n: i32) -> ApiResult<Revision> {
        let mut conn = self.fs.db.acquire().await?;
        self.revision_on(&mut conn, p, id, n).await
    }

    async fn revision_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        n: i32,
    ) -> ApiResult<Revision> {
        self.require_on(&mut *conn, p, id, Role::Viewer).await?;
        sqlx::query_as(
            "select revision, op, data, author_id, created_at from record_revisions where record_id = $1 and revision = $2",
        )
        .bind(id)
        .bind(n)
        .fetch_optional(conn)
        .await?
        .ok_or(ApiError::NotFound)
    }

    /// A file the record lists in a `files` field, now or at a revision. A file that revision
    /// doesn't list isn't found, even if another one does.
    pub async fn file(
        &self,
        p: &Principal,
        id: Uuid,
        revision: Option<i32>,
        field: &str,
        path: &str,
    ) -> ApiResult<Attachment> {
        let data = match revision {
            None => self.get(p, id).await?.row.data,
            Some(n) => self.revision(p, id, n).await?.data,
        };
        self.open_file(&data, field, path).await
    }

    async fn open_file(&self, data: &Value, field: &str, path: &str) -> ApiResult<Attachment> {
        let entry = files::find(self.c, data, field, path).ok_or(ApiError::NotFound)?;
        self.fs.files()?.open(entry).await
    }

    /// Hands a record to another (active) user. Only where creating a record makes you its owner;
    /// elsewhere, owners come from grants and parents.
    pub async fn transfer(&self, p: &Principal, id: Uuid, to: Uuid) -> ApiResult<Record> {
        let mut tx = self.fs.begin().await?;
        let rec = self.transfer_in(&mut tx, p, id, to).await?;
        tx.commit().await?;
        Ok(rec)
    }

    async fn transfer_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        to: Uuid,
    ) -> ApiResult<Record> {
        self.require_on(&mut *conn, p, id, Role::Owner).await?;
        if self.c.access.creator != Creator::Owner {
            return Err(ApiError::bad(format!(
                "records in {} have no personal owner; use grants",
                self.name
            )));
        }
        // The user is held before the record, as for grants, and can't be disabled until it's done.
        let active: Option<Uuid> =
            sqlx::query_scalar("select id from users where id = $1 and not disabled for share")
                .bind(to)
                .fetch_optional(&mut *conn)
                .await?;
        if active.is_none() {
            return Err(ApiError::bad("no active user with that id"));
        }
        // Held, so that two transfers at once can't both be from the same owner.
        let before = self.lock_on(&mut *conn, p, id, Role::Owner).await?;
        let row: RecordRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "update records set owner_id = $1 where id = $2 returning {COLUMNS}"
        )))
        .bind(to)
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        audit::write(
            &mut *conn,
            p,
            Entry::new("record.owner")
                .on(self.name, Some(id))
                .detail(json!({"from": before.row.owner_id, "to": to})),
        )
        .await?;
        let role = self.role_left(conn, p, id).await?;
        Ok(Record { row, role })
    }

    // Inside a transaction ----------------------------------------------------------------------

    pub async fn get_in(&self, tx: &mut Tx, p: &Principal, id: Uuid) -> ApiResult<Record> {
        let found = self.require_on(tx.start()?, p, id, Role::Viewer).await;
        tx.read(found)
    }

    pub async fn list_in(&self, tx: &mut Tx, p: &Principal, query: &ListQuery) -> ApiResult<Page> {
        let page = self.list_on(tx.start()?, p, query).await;
        tx.read(page)
    }

    pub async fn search_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        text: &str,
        query: &ListQuery,
    ) -> ApiResult<Hits> {
        let hits = self.search_on(tx.start()?, p, text, query).await;
        tx.read(hits)
    }

    pub async fn collection_role_in(&self, tx: &mut Tx, p: &Principal) -> ApiResult<Option<Role>> {
        let role = self.collection_role_on(tx.start()?, p).await;
        tx.read(role)
    }

    pub async fn may_create_in(&self, tx: &mut Tx, p: &Principal) -> ApiResult<bool> {
        let may = access::may_create(tx.start()?, self.name, self.c, p).await;
        tx.read(may)
    }

    /// Without holding the record: see [`Records::lock_in`].
    pub async fn require_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        need: Role,
    ) -> ApiResult<Record> {
        let found = self.require_on(tx.start()?, p, id, need).await;
        tx.read(found)
    }

    /// Without holding the record: see [`Records::lock_permitted_in`].
    pub async fn require_permission_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        permission: &str,
    ) -> ApiResult<Record> {
        let found = self.permitted_on(tx.start()?, p, id, permission).await;
        tx.read(found)
    }

    pub async fn revisions_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
    ) -> ApiResult<Vec<RevisionInfo>> {
        let found = self.revisions_on(tx.start()?, p, id).await;
        tx.read(found)
    }

    pub async fn revision_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        n: i32,
    ) -> ApiResult<Revision> {
        let found = self.revision_on(tx.start()?, p, id, n).await;
        tx.read(found)
    }

    pub async fn file_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        revision: Option<i32>,
        field: &str,
        path: &str,
    ) -> ApiResult<Attachment> {
        let data = match revision {
            None => self.get_in(tx, p, id).await?.row.data,
            Some(n) => self.revision_in(tx, p, id, n).await?.data,
        };
        self.open_file(&data, field, path).await
    }

    /// Loads a record, checking the principal has at least `need` on it, and holds it until the
    /// transaction ends, so nothing else can change it while you decide what to do.
    pub async fn lock_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        need: Role,
    ) -> ApiResult<Record> {
        let locked = self.lock_on(tx.start()?, p, id, need).await;
        tx.read(locked)
    }

    pub(crate) async fn lock_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        need: Role,
    ) -> ApiResult<Record> {
        // Checked before locking, so someone without the role can't hold up those who have it.
        self.require_on(&mut *conn, p, id, need).await?;
        hold(&mut *conn, id).await?;
        // And after, in case the record was moved, handed over or deleted while this waited.
        self.require_on(conn, p, id, need).await
    }

    /// [`Records::lock_in`], for someone with a permission rather than a role.
    pub async fn lock_permitted_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        permission: &str,
    ) -> ApiResult<Record> {
        let locked = self.lock_permitted_on(tx.start()?, p, id, permission).await;
        tx.read(locked)
    }

    async fn lock_permitted_on(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        permission: &str,
    ) -> ApiResult<Record> {
        // Checked before and after, as in lock_on.
        self.permitted_on(&mut *conn, p, id, permission).await?;
        hold(&mut *conn, id).await?;
        self.permitted_on(conn, p, id, permission).await
    }

    /// Lets the principal list a record's current files in other records, as if they'd just
    /// uploaded them, for copying between records. They need to be able to read it.
    pub async fn reuse_files_in(&self, tx: &mut Tx, p: &Principal, id: Uuid) -> ApiResult<Record> {
        let conn = tx.start()?;
        let found = self.require_on(&mut *conn, p, id, Role::Viewer).await?;
        files::reuse(conn, self.c, p, id, &found.row.data).await?;
        tx.wrote();
        Ok(found)
    }

    pub async fn create_in(&self, tx: &mut Tx, p: &Principal, data: Value) -> ApiResult<Record> {
        let rec = self.create_on(tx.start()?, p, data).await?;
        tx.wrote();
        Ok(rec)
    }

    pub async fn replace_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        data: Value,
        if_match: Option<i32>,
    ) -> ApiResult<Record> {
        self.edit_in(tx, p, id, if_match, |_| data).await
    }

    pub async fn patch_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        patch: Value,
        if_match: Option<i32>,
    ) -> ApiResult<Record> {
        let conn = tx.start()?;
        if !patch.is_object() {
            return Err(ApiError::bad("a merge patch is a JSON object"));
        }
        let change = |current: &Value| {
            let mut doc = current.clone();
            schema::merge_patch(&mut doc, &patch);
            doc
        };
        let rec = self.edit_on(conn, p, id, if_match, change).await?;
        tx.wrote();
        Ok(rec)
    }

    pub async fn transfer_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        to: Uuid,
    ) -> ApiResult<Record> {
        let rec = self.transfer_on(tx.start()?, p, id, to).await?;
        tx.wrote();
        Ok(rec)
    }

    pub async fn edit_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        if_match: Option<i32>,
        change: impl FnOnce(&Value) -> Value,
    ) -> ApiResult<Record> {
        let rec = self.edit_on(tx.start()?, p, id, if_match, change).await?;
        tx.wrote();
        Ok(rec)
    }

    pub async fn delete_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        id: Uuid,
        if_match: Option<i32>,
    ) -> ApiResult<()> {
        self.delete_on(tx.start()?, p, id, if_match).await?;
        tx.wrote();
        Ok(())
    }
}

/// Keeps a record as it is until the transaction ends.
async fn hold(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("select 1 from records where id = $1 for update")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// What a list is sorted by, then by id the same way round. Fields that aren't set come last.
struct Sort<'a> {
    given: &'a str,
    desc: bool,
    key: Key<'a>,
}

enum Key<'a> {
    Time(&'a str),
    Revision,
    /// A declared field, so its name passed config::valid_name.
    Field(&'a str),
}

/// The last record on a page: what it's sorted by, and its id. It goes to clients as base64url
/// JSON, and has nothing in it that the page didn't. They can change it, so it's checked, and only
/// ever decides where in their own list to start.
#[derive(Serialize, Deserialize)]
struct Cursor {
    sort: String,
    value: Option<String>,
    id: Uuid,
}

impl<'a> Sort<'a> {
    fn parse(c: &Collection, given: &'a str) -> ApiResult<Sort<'a>> {
        let (desc, key) = match given.strip_prefix('-') {
            Some(key) => (true, key),
            None => (false, given),
        };
        let key = match key {
            "created_at" | "updated_at" => Key::Time(key),
            "revision" => Key::Revision,
            field => match c.fields.get(field) {
                Some(f) if f.kind.is_scalar() => Key::Field(field),
                Some(_) => return Err(ApiError::bad(format!("{field} can't be sorted on"))),
                None => {
                    return Err(ApiError::bad(
                        "sort is created_at, updated_at, revision or a field, with - for descending",
                    ));
                }
            },
        };
        Ok(Sort { given, desc, key })
    }

    fn key(&self) -> String {
        match self.key {
            Key::Time(column) => format!("x.{column}"),
            Key::Revision => "x.revision".into(),
            Key::Field(field) => format!("x.data -> '{field}'"),
        }
    }

    /// Only for fields. The rest are in the record.
    fn value(&self) -> String {
        match self.key {
            Key::Field(_) => format!("({})::text", self.key()),
            _ => "null::text".into(),
        }
    }

    fn order(&self) -> String {
        let dir = if self.desc { "desc" } else { "asc" };
        let last = match self.key {
            Key::Field(_) => " nulls last",
            _ => "",
        };
        format!("{} {dir}{last}, x.id {dir}", self.key())
    }

    fn write(&self, row: &SortedRow) -> String {
        let record = &row.listed.row;
        let value = match self.key {
            Key::Time("created_at") => Some(record.created_at.to_string()),
            Key::Time(_) => Some(record.updated_at.to_string()),
            Key::Revision => Some(record.revision.to_string()),
            Key::Field(_) => row.sort_value.clone(),
        };
        let cursor = Cursor {
            sort: self.given.into(),
            value,
            id: record.id,
        };
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&cursor).expect("it's strings"))
    }

    fn read(&self, cursor: &str) -> ApiResult<Cursor> {
        let read = || -> Option<Cursor> {
            let json = URL_SAFE_NO_PAD.decode(cursor).ok()?;
            let cursor: Cursor = serde_json::from_slice(&json).ok()?;
            let value = cursor.value.as_deref();
            let ok = match self.key {
                Key::Time(_) => value?.parse::<Timestamp>().is_ok(),
                Key::Revision => value?.parse::<i32>().is_ok(),
                // Postgres can't have \u0000 in JSON.
                Key::Field(_) => value.is_none_or(|v| {
                    !v.contains('\0')
                        && serde_json::from_str::<Value>(v).is_ok_and(|v| match v {
                            Value::String(s) => !s.contains('\0'),
                            Value::Array(_) | Value::Object(_) => false,
                            _ => true,
                        })
                }),
            };
            (ok && cursor.sort == self.given).then_some(cursor)
        };
        read().ok_or_else(|| ApiError::bad("cursor should be a next_cursor, with the same sort"))
    }

    /// Adds a condition for what comes after the cursor, in the same order as [`Self::order`].
    fn push_after(&self, q: &mut QueryBuilder<Postgres>, cursor: &Cursor) {
        let after = if self.desc { "<" } else { ">" };
        let key = self.key();
        let cast = match self.key {
            Key::Time(_) => "timestamptz",
            Key::Revision => "integer",
            Key::Field(_) => {
                let Some(value) = &cursor.value else {
                    q.push(format!(" and {key} is null and x.id {after} "));
                    q.push_bind(cursor.id);
                    return;
                };
                q.push(format!(" and ({key} {after} "));
                q.push_bind(value.clone());
                q.push(format!("::jsonb or {key} is null or ({key} = "));
                q.push_bind(value.clone());
                q.push(format!("::jsonb and x.id {after} "));
                q.push_bind(cursor.id);
                q.push("))");
                return;
            }
        };
        q.push(format!(" and ({key}, x.id) {after} ("));
        q.push_bind(cursor.value.clone());
        q.push(format!("::{cast}, "));
        q.push_bind(cursor.id);
        q.push(")");
    }
}

fn changed_fields(old: &Value, new: &Value) -> Vec<String> {
    let (Some(a), Some(b)) = (old.as_object(), new.as_object()) else {
        return vec![];
    };
    let mut keys: Vec<String> = a
        .keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

async fn add_revision(
    conn: &mut PgConnection,
    id: Uuid,
    revision: i32,
    op: &str,
    data: &Value,
    author: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("insert into record_revisions (record_id, revision, op, data, author_id) values ($1, $2, $3, $4, $5)")
        .bind(id)
        .bind(revision)
        .bind(op)
        .bind(data)
        .bind(author)
        .execute(conn)
        .await?;
    Ok(())
}
