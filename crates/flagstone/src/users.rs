//! People and service accounts, for your own handlers, jobs and tools: finding them, disabling
//! them, updating their groups, and keeping them when a provider's address changes or another
//! provider takes over.
//!
//! A provider only says who someone is as they sign in. If your app can ask it between sign-ins,
//! page through [`Users::active`], and use [`Users::update`] and [`Users::set_groups`] for what
//! changed. When checking a directory, only enable people again if it was the check that disabled
//! them, so that it can't undo what an admin did. And leave everyone as they are if it can't answer.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};
use url::Url;
use uuid::Uuid;

use crate::Flagstone;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::oidc::ProviderGroup;
use crate::principal::Principal;
use crate::teams;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct UserInfo {
    pub id: Uuid,
    /// `person` or `service`.
    pub kind: String,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub is_admin: bool,
    pub disabled: bool,
    /// Waiting for an admin to approve their account (and disabled until then).
    pub pending: bool,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    /// When they last signed in.
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub last_seen_at: Option<Timestamp>,
}

pub(crate) const COLUMNS: &str = "id, kind, issuer, subject, email, email_verified, name, is_admin, disabled, pending, created_at, last_seen_at";

/// Someone, and whether they're an admin for any reason: `is_admin` is only whether it was set on
/// them here, and the config can make people admins by email or group too.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Listed {
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub user: UserInfo,
    pub admin: bool,
}

/// Which people to list, oldest first.
#[derive(Debug, Clone, Default)]
pub struct UserQuery {
    /// Part of their email or name.
    pub text: Option<String>,
    /// `person` or `service`.
    pub kind: Option<String>,
    /// Up to 500. 100 if it's 0.
    pub limit: i64,
    pub offset: i64,
}

/// What's kept about someone, without the hashes of their tokens or anything in their records.
#[derive(Debug, Clone, Serialize)]
pub struct UserDetails {
    #[serde(flatten)]
    pub listed: Listed,
    pub groups: Vec<Membership>,
    /// Those that haven't ended.
    pub sessions: Vec<SessionInfo>,
    /// The newest 100, including those that have ended.
    pub keys: Vec<KeyInfo>,
    /// How many records they own in each collection, without deleted ones.
    pub owns: Vec<Count>,
    /// What they've been given themselves, not through a group. The newest 200 that haven't ended.
    pub grants: Vec<GrantInfo>,
    /// How many working share links they've made.
    pub links: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Membership {
    pub name: String,
    /// `oidc` if it's from their provider, or `local`.
    pub source: String,
    /// Whether they manage it, if it's a team.
    pub manager: bool,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SessionInfo {
    pub id: Uuid,
    pub provider: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub expires_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub last_used_at: Option<Timestamp>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct KeyInfo {
    pub id: Uuid,
    pub name: String,
    /// The start of it, to tell it from others.
    pub prefix: String,
    pub audience: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub expires_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub revoked_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub last_used_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Count {
    pub collection: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct GrantInfo {
    pub collection: String,
    /// `None` if it's on the whole collection.
    pub record_id: Option<Uuid>,
    /// 1 viewer, 2 editor, 3 owner.
    pub role: i16,
    pub permissions: Vec<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub expires_at: Option<Timestamp>,
}

/// What to change about someone. `None` leaves it as it is.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct UserChange {
    pub is_admin: Option<bool>,
    /// Disabling also ends their sessions. Their keys stop too, until they're enabled again.
    /// Enabling an account that's waiting for approval approves it.
    pub disabled: Option<bool>,
    /// Whether their email is confirmed, for one of Flagstone's own accounts when there's no
    /// mailer to confirm it. A provider's account gets it from the provider at each sign-in.
    pub email_verified: Option<bool>,
}

/// For Flagstone admins, and your own code as [`Principal::system`]. Get one with
/// [`Flagstone::users`].
pub struct Users<'a> {
    fs: &'a Flagstone,
}

impl<'a> Users<'a> {
    pub(crate) fn new(fs: &'a Flagstone) -> Self {
        Users { fs }
    }

    pub async fn get(&self, p: &Principal, id: Uuid) -> ApiResult<UserInfo> {
        p.require_admin_or_system()?;
        let found = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select {COLUMNS} from users where id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.fs.db)
        .await?;
        found.ok_or(ApiError::NotFound)
    }

    /// [`UserInfo`], with whether they're an admin. The same rules as `principal.rs`.
    fn listed(&self) -> QueryBuilder<Postgres> {
        let auth = &self.fs.config.auth;
        let emails: Vec<String> = auth.admins.iter().map(|e| e.to_lowercase()).collect();
        let mut b = QueryBuilder::new(format!("select {COLUMNS}, (is_admin"));
        b.push(" or (kind = 'person' and email_verified and lower(email) = any(")
            .push_bind(emails)
            .push("::text[])) or exists (select 1 from group_members m join groups g on g.id = m.group_id where m.user_id = users.id and g.name = any(")
            .push_bind(auth.admin_groups.clone())
            .push("::text[]))) is true as admin from users where true");
        b
    }

    pub async fn list(&self, p: &Principal, query: &UserQuery) -> ApiResult<Vec<Listed>> {
        p.require_admin_or_system()?;
        let limit = if query.limit == 0 { 100 } else { query.limit };
        if !(1..=500).contains(&limit) || query.offset < 0 {
            return Err(ApiError::bad("limit is 1 to 500, and offset is 0 or more"));
        }
        let mut b = self.listed();
        if let Some(kind) = &query.kind {
            b.push(" and kind = ").push_bind(kind.clone());
        }
        if let Some(text) = query.text.as_deref().filter(|t| !t.is_empty()) {
            let text = text
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let like = format!("%{text}%");
            b.push(" and (email ilike ")
                .push_bind(like.clone())
                .push(" or name ilike ")
                .push_bind(like)
                .push(")");
        }
        b.push(" order by created_at, id limit ")
            .push_bind(limit)
            .push(" offset ")
            .push_bind(query.offset);
        Ok(b.build_query_as().fetch_all(&self.fs.db).await?)
    }

    /// Everything that's kept about someone: see [`UserDetails`]. What they've done is in
    /// [`Flagstone::audit`].
    pub async fn details(&self, p: &Principal, id: Uuid) -> ApiResult<UserDetails> {
        p.require_admin_or_system()?;
        let db = &self.fs.db;
        let mut b = self.listed();
        b.push(" and id = ").push_bind(id);
        let listed: Option<Listed> = b.build_query_as().fetch_optional(db).await?;
        let listed = listed.ok_or(ApiError::NotFound)?;
        let groups = sqlx::query_as(
            "select g.name, m.source, m.manager from group_members m join groups g on g.id = m.group_id
             where m.user_id = $1 order by g.name, m.source",
        );
        let sessions = sqlx::query_as(
            "select id, provider, created_at, expires_at, last_used_at, user_agent from sessions
             where user_id = $1 and revoked_at is null and expires_at > now()
             order by created_at desc",
        );
        let keys = sqlx::query_as(
            "select id, name, prefix, audience, created_at, expires_at, revoked_at, last_used_at
             from api_keys where user_id = $1 order by created_at desc limit 100",
        );
        let owns = sqlx::query_as(
            "select collection, count(*) as count from records
             where owner_id = $1 and deleted_at is null group by collection order by collection",
        );
        let grants = sqlx::query_as(
            "select g.collection, g.record_id, g.role, g.permissions, g.created_at, g.expires_at
             from grants g left join records r on r.id = g.record_id
             where g.subject_kind = 'user' and g.subject_id = $1 and r.deleted_at is null
               and (g.expires_at is null or g.expires_at > now())
             order by g.created_at desc limit 200",
        );
        let links = sqlx::query_scalar(
            "select count(*) from share_links
             where created_by = $1 and revoked_at is null and (expires_at is null or expires_at > now())",
        );
        Ok(UserDetails {
            listed,
            groups: groups.bind(id).fetch_all(db).await?,
            sessions: sessions.bind(id).fetch_all(db).await?,
            keys: keys.bind(id).fetch_all(db).await?,
            owns: owns.bind(id).fetch_all(db).await?,
            grants: grants.bind(id).fetch_all(db).await?,
            links: links.bind(id).fetch_one(db).await?,
        })
    }

    /// Who a provider means by this subject. `issuer` has to be exactly what its tokens say.
    pub async fn find(&self, p: &Principal, issuer: &str, subject: &str) -> ApiResult<UserInfo> {
        p.require_admin_or_system()?;
        let found = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select {COLUMNS} from users where issuer = $1 and subject = $2"
        )))
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.fs.db)
        .await?;
        found.ok_or(ApiError::NotFound)
    }

    /// People who aren't disabled and have a session or key that hasn't ended, in order of id, to
    /// check between sign-ins. For the next page, pass the last one's id as `after`.
    pub async fn active(
        &self,
        p: &Principal,
        after: Option<Uuid>,
        limit: i64,
    ) -> ApiResult<Vec<UserInfo>> {
        p.require_admin_or_system()?;
        if !(1..=1000).contains(&limit) {
            return Err(ApiError::bad("limit is 1 to 1000"));
        }
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select {COLUMNS} from users u
             where kind = 'person' and not disabled and ($1::uuid is null or id > $1)
               and (exists (select 1 from sessions s where s.user_id = u.id
                            and s.revoked_at is null and s.expires_at > now())
                 or exists (select 1 from api_keys k where k.user_id = u.id
                            and k.revoked_at is null and (k.expires_at is null or k.expires_at > now())))
             order by id limit $2"
        )))
        .bind(after)
        .bind(limit)
        .fetch_all(&self.fs.db)
        .await?)
    }

    pub async fn update(&self, p: &Principal, id: Uuid, change: UserChange) -> ApiResult<UserInfo> {
        p.require_admin_or_system()?;
        if p.user_id() == Some(id)
            && (change.disabled == Some(true) || change.is_admin == Some(false))
        {
            return Err(ApiError::bad(
                "you can't disable yourself or take away your own admin",
            ));
        }
        let mut tx = self.fs.db.begin().await?;
        let user = update(&mut tx, p, id, change).await?;
        tx.commit().await?;
        Ok(user)
    }

    /// Replaces the groups someone has from their provider, as signing in does. `groups` are
    /// full names, with the provider's `group_prefix`; those starting `<group_prefix>role:` are
    /// roles. A blank name, a team's name, or one outside their provider's `group_prefix` is a 400;
    /// a name that belongs to something else, such as another provider's group or a group made
    /// here, is a 409. Either way nothing changes. For someone whose provider isn't configured,
    /// such as Flagstone's own accounts, any other names are accepted. Groups they were added to
    /// here, and their teams, stay. It takes effect on their next request.
    pub async fn set_groups(&self, p: &Principal, id: Uuid, groups: &[String]) -> ApiResult<()> {
        p.require_admin_or_system()?;
        if let Some(name) = groups
            .iter()
            .find(|g| g.trim().is_empty() || teams::reserved(g))
        {
            return Err(ApiError::bad(format!(
                "{name:?} can't be a provider's group"
            )));
        }
        let mut tx = self.fs.db.begin().await?;
        let person: Option<(bool, String)> =
            sqlx::query_as("select kind = 'person', issuer from users where id = $1 for update")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let issuer = match person {
            None => return Err(ApiError::NotFound),
            Some((false, _)) => return Err(ApiError::bad("a service account has no provider")),
            Some((true, issuer)) => issuer,
        };
        // A provider's issuer may be written with or without a trailing slash.
        let provider = self
            .fs
            .config
            .oidc
            .iter()
            .find(|p| p.issuer.as_str().trim_end_matches('/') == issuer.trim_end_matches('/'));
        if let Some(p) = provider
            && let Some(name) = groups.iter().find(|g| !g.starts_with(&p.group_prefix))
        {
            return Err(ApiError::bad(format!(
                "{name:?} isn't one of provider {}'s groups: they start with {:?}",
                p.id, p.group_prefix
            )));
        }
        let groups: Vec<ProviderGroup> = groups
            .iter()
            .map(|g| ProviderGroup::named(provider, g))
            .collect();
        let put = put_groups(&mut tx, id, &issuer, &groups).await?;
        if !put.refused.is_empty() {
            return Err(ApiError::Conflict(format!(
                "these names belong to something else, such as another provider's group: {}",
                put.refused.join(", ")
            )));
        }
        if put.changed {
            let detail = json!({"user": id, "groups": groups});
            audit::write(&mut *tx, p, Entry::new("user.groups").detail(detail)).await?;
        }
        Ok(tx.commit().await?)
    }

    /// Keeps everyone's accounts when a provider's address changes: see [`change_issuer`].
    pub async fn change_issuer(&self, p: &Principal, from: &str, to: &str) -> ApiResult<u64> {
        p.require_admin_or_system()?;
        let mut tx = self.fs.db.begin().await?;
        let moved = change_issuer(&mut tx, p, from, to).await?;
        tx.commit().await?;
        Ok(moved)
    }
    /// Moves people to another provider, matched by email: see [`move_provider`].
    pub async fn move_provider(
        &self,
        p: &Principal,
        from: &str,
        to: &str,
        subjects: &[(String, String)],
    ) -> ApiResult<Moved> {
        p.require_admin_or_system()?;
        let mut tx = self.fs.db.begin().await?;
        let moved = move_provider(&mut tx, p, from, to, subjects).await?;
        tx.commit().await?;
        Ok(moved)
    }
}

// For tools that only have a connection to the database, without a Flagstone. They don't check who
// is asking, and nothing is saved unless the caller commits. --------------------------------------

/// A service account's name, or a key's audience: 1-64 characters of a-z, 0-9, - and _.
pub(crate) fn valid_account_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// Makes a service account, a user that signs in with API keys only. Its name is 1-64 characters
/// of a-z, 0-9, - and _, and unique among service accounts. Also at
/// `flagstone::api::admin::create_service_account`.
pub async fn create_service_account(db: &PgPool, name: &str, is_admin: bool) -> ApiResult<Uuid> {
    if !valid_account_name(name) {
        return Err(ApiError::bad(
            "a service account name is 1-64 characters of a-z, 0-9, - and _",
        ));
    }
    let id: Option<Uuid> = sqlx::query_scalar(
        "insert into users (id, kind, issuer, subject, name, is_admin) values ($1, 'service', 'flagstone', $2, $2, $3)
         on conflict (issuer, subject) do nothing returning id",
    )
    .bind(Uuid::now_v7())
    .bind(name)
    .bind(is_admin)
    .fetch_optional(db)
    .await?;
    id.ok_or_else(|| ApiError::Conflict(format!("there's already a service account called {name}")))
}

/// Makes the people with this email Flagstone admins, or stops them being admins through the users
/// table, as `flagstone admin grant` and `revoke` do. Granting reaches only accounts whose email is
/// confirmed, so someone who signs up with another person's address isn't made an admin with
/// them; revoking reaches every account with it. Gives back the accounts changed. Admins from
/// `auth.admins` stay admins.
pub async fn set_admin_by_email(
    conn: &mut PgConnection,
    email: &str,
    on: bool,
) -> ApiResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "update users set is_admin = $2
         where lower(email) = lower($1) and kind = 'person' and (email_verified or not $2)
         returning id",
    )
    .bind(email)
    .bind(on)
    .fetch_all(conn)
    .await?)
}

/// People with this subject, whichever provider it's from. Only for subjects that are unique
/// everywhere, such as random ids your own provider gives out.
pub async fn with_subject(conn: &mut PgConnection, subject: &str) -> ApiResult<Vec<UserInfo>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "select {COLUMNS} from users where kind = 'person' and subject = $1 order by id"
    )))
    .bind(subject)
    .fetch_all(conn)
    .await?)
}

/// What [`move_provider`] did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Moved {
    /// Everyone moved, as their email.
    pub moved: Vec<String>,
    /// People left with the old provider, because the new one has nobody with their email (or
    /// they have none). They can be moved later, by running it again.
    pub left: Vec<String>,
    /// The old provider's groups that stay with it, because someone left with it is in them. Until
    /// everyone in one has moved, the new provider's sign-ins can join it as well as the old
    /// provider's, so nobody loses it part way through. Then it moves to the new provider.
    pub groups_left: Vec<String>,
}

/// Moves people from one provider to another that knows them by different subjects, such as when
/// an app's own sign-in is replaced by a shared one. `subjects` is the new provider's list of
/// emails and the subject it gives each one. Each person with the old issuer whose email is in it
/// (in any case) gets the new issuer and that subject, keeping their account. Nothing is changed if
/// two people here, or two in the list, share an email, or if anyone already has an account with
/// the new provider under a subject being given out. The old provider's groups move too, once
/// nobody left with it is in them; meanwhile both providers' sign-ins can join them (see
/// [`Moved::groups_left`]). Do it before people sign in with the new provider. Run it in a
/// transaction.
pub async fn move_provider(
    conn: &mut PgConnection,
    p: &Principal,
    from: &str,
    to: &str,
    subjects: &[(String, String)],
) -> ApiResult<Moved> {
    if !Url::parse(to).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) || from == to {
        return Err(ApiError::bad("the new issuer should be a different URL"));
    }
    let mut by_email = std::collections::HashMap::new();
    for (email, subject) in subjects {
        let (email, subject) = (email.trim().to_lowercase(), subject.trim());
        if email.is_empty() || subject.is_empty() {
            return Err(ApiError::bad("each line needs an email and a subject"));
        }
        if by_email.insert(email.clone(), subject.to_owned()).is_some() {
            return Err(ApiError::bad(format!("{email} is in the list twice")));
        }
    }
    // So that nobody can sign in, and get a new account, meanwhile.
    sqlx::query("lock table users in share row exclusive mode")
        .execute(&mut *conn)
        .await?;
    let people: Vec<(Uuid, Option<String>)> = sqlx::query_as(
        "select id, lower(email) from users where issuer = $1 and kind = 'person' order by email, id",
    )
    .bind(from)
    .fetch_all(&mut *conn)
    .await?;
    if people.is_empty() {
        return Err(ApiError::bad(format!("nobody has the issuer {from}")));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Moved::default();
    let mut moves = vec![];
    for (id, email) in people {
        let Some(email) = email.filter(|e| !e.is_empty()) else {
            out.left.push(format!("(no email: {id})"));
            continue;
        };
        if !seen.insert(email.clone()) {
            return Err(ApiError::Conflict(format!(
                "two people here have the email {email}, so nobody was moved"
            )));
        }
        match by_email.get(&email) {
            Some(subject) => moves.push((id, email, subject.clone())),
            None => out.left.push(email),
        }
    }
    let new_subjects: Vec<String> = moves.iter().map(|m| m.2.clone()).collect();
    let taken: i64 =
        sqlx::query_scalar("select count(*) from users where issuer = $1 and subject = any($2)")
            .bind(to)
            .bind(&new_subjects)
            .fetch_one(&mut *conn)
            .await?;
    if taken > 0 {
        return Err(ApiError::Conflict(format!(
            "{taken} of these people already have an account with the new provider, so nobody was moved"
        )));
    }
    for (id, email, subject) in moves {
        sqlx::query("update users set issuer = $2, subject = $3 where id = $1")
            .bind(id)
            .bind(to)
            .bind(&subject)
            .execute(&mut *conn)
            .await?;
        out.moved.push(email);
    }
    // Groups go with their people: each moves once nobody still with the old provider is in it.
    let groups_moved = sqlx::query(
        "update groups g set issuer = $2 where g.source = 'oidc' and g.issuer = $1
         and not exists (select 1 from group_members m join users u on u.id = m.user_id
                         where m.group_id = g.id and u.issuer = $1)",
    )
    .bind(from)
    .bind(to)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    out.groups_left = sqlx::query_scalar(
        "select name from groups where source = 'oidc' and issuer = $1 order by name",
    )
    .bind(from)
    .fetch_all(&mut *conn)
    .await?;
    // While it has groups left, the new provider may join them too.
    let record = if out.groups_left.is_empty() {
        "delete from provider_moves where from_issuer = $1"
    } else {
        "insert into provider_moves (from_issuer, to_issuer) values ($1, $2) on conflict do nothing"
    };
    sqlx::query(record)
        .bind(from)
        .bind(to)
        .execute(&mut *conn)
        .await?;
    let detail = json!({
        "from": from, "to": to, "moved": out.moved.len(), "left": out.left.len(),
        "groups_moved": groups_moved, "groups_left": out.groups_left.len(),
    });
    audit::write(conn, p, Entry::new("user.provider").detail(detail)).await?;
    Ok(out)
}

/// Changes someone, and adds it to the audit log as done by `p`. Run it in a transaction.
pub async fn update(
    conn: &mut PgConnection,
    p: &Principal,
    id: Uuid,
    change: UserChange,
) -> ApiResult<UserInfo> {
    let user: Option<UserInfo> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "update users set is_admin = coalesce($2, is_admin), disabled = coalesce($3, disabled),
           pending = pending and coalesce($3, true),
           email_verified = coalesce($4, email_verified)
         where id = $1 returning {COLUMNS}"
    )))
    .bind(id)
    .bind(change.is_admin)
    .bind(change.disabled)
    .bind(change.email_verified)
    .fetch_optional(&mut *conn)
    .await?;
    let user = user.ok_or(ApiError::NotFound)?;
    if change.disabled == Some(true) {
        sqlx::query(
            "update sessions set revoked_at = now() where user_id = $1 and revoked_at is null",
        )
        .bind(id)
        .execute(&mut *conn)
        .await?;
        // Or a sign-in under way could still become a session once they're enabled again.
        sqlx::query("delete from exchange_codes where user_id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    let detail = json!({"user": id, "is_admin": change.is_admin, "disabled": change.disabled, "email_verified": change.email_verified});
    audit::write(conn, p, Entry::new("user.update").detail(detail)).await?;
    Ok(user)
}

/// Keeps everyone's accounts when a provider's address changes. People are known by the provider's
/// issuer and their subject, so without this they'd get new, empty accounts. Both have to be
/// exactly what the provider's tokens say. Do it before anyone signs in with the new address: if
/// anyone already has an account under both, nothing is changed. Returns how many people moved.
/// Run it in a transaction. Only use it if the subjects still mean the same people.
pub async fn change_issuer(
    conn: &mut PgConnection,
    p: &Principal,
    from: &str,
    to: &str,
) -> ApiResult<u64> {
    if !Url::parse(to).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) || from == to {
        return Err(ApiError::bad("the new issuer should be a different URL"));
    }
    // So that nobody can sign in, and get a new account, meanwhile.
    sqlx::query("lock table users in share row exclusive mode")
        .execute(&mut *conn)
        .await?;
    let both: i64 = sqlx::query_scalar(
        "select count(*) from users a join users b on b.subject = a.subject
         where a.issuer = $1 and b.issuer = $2 and a.kind = 'person'",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&mut *conn)
    .await?;
    if both > 0 {
        return Err(ApiError::Conflict(format!(
            "{both} of these people already have an account with the new issuer, so nobody was moved"
        )));
    }
    let moved = sqlx::query("update users set issuer = $2 where issuer = $1 and kind = 'person'")
        .bind(from)
        .bind(to)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    // Their provider's groups move with them, and so does any move between providers under way.
    sqlx::query("update groups set issuer = $2 where issuer = $1")
        .bind(from)
        .bind(to)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "insert into provider_moves (from_issuer, to_issuer)
         select case when from_issuer = $1 then $2 else from_issuer end,
                case when to_issuer = $1 then $2 else to_issuer end
         from provider_moves where from_issuer = $1 or to_issuer = $1
         on conflict do nothing",
    )
    .bind(from)
    .bind(to)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "delete from provider_moves where from_issuer = $1 or to_issuer = $1 or from_issuer = to_issuer",
    )
    .bind(from)
    .execute(&mut *conn)
    .await?;
    if moved == 0 {
        return Err(ApiError::bad(format!("nobody has the issuer {from}")));
    }
    let detail = json!({"from": from, "to": to, "users": moved});
    audit::write(conn, p, Entry::new("user.issuer").detail(detail)).await?;
    Ok(moved)
}

/// What [`put_groups`] did.
pub(crate) struct PutGroups {
    /// Whether anyone's memberships changed.
    pub changed: bool,
    /// Names already taken by something else: another provider's group, a role or ordinary
    /// group where the other was sent, a team or a group made here. Nobody joins those.
    pub refused: Vec<String>,
}

/// Makes these the groups someone has from their provider, `issuer`. Each is joined only if it
/// came from the same issuer as the same kind (group or role); a name alone gets nobody in.
pub(crate) async fn put_groups(
    conn: &mut PgConnection,
    user: Uuid,
    issuer: &str,
    groups: &[ProviderGroup],
) -> Result<PutGroups, sqlx::Error> {
    let mut ids = vec![];
    let mut refused = vec![];
    for g in groups {
        match own_group(conn, issuer, g).await? {
            Some(id) => ids.push(id),
            None => refused.push(g.name.clone()),
        }
    }
    let gone = sqlx::query(
        "delete from group_members where user_id = $1 and source = 'oidc' and not (group_id = any($2))",
    )
    .bind(user)
    .bind(&ids)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let added = sqlx::query(
        "insert into group_members (group_id, user_id, source) select distinct g, $1, 'oidc' from unnest($2::uuid[]) g
         on conflict do nothing",
    )
    .bind(user)
    .bind(&ids)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(PutGroups {
        changed: gone + added > 0,
        refused,
    })
}

/// The group `g` from `issuer`: the one it made before, one from a provider whose people are
/// moving to it (see [`move_provider`]), or a new one. `None` if the name is taken by anything
/// else.
async fn own_group(
    conn: &mut PgConnection,
    issuer: &str,
    g: &ProviderGroup,
) -> Result<Option<Uuid>, sqlx::Error> {
    let kind = g.kind.as_str();
    let mine = "select id from groups where name = $1 and source = 'oidc' and kind = $3
         and (issuer = $2
              or issuer in (select from_issuer from provider_moves where to_issuer = $2))";
    if let Some(id) = sqlx::query_scalar(mine)
        .bind(&g.name)
        .bind(issuer)
        .bind(kind)
        .fetch_optional(&mut *conn)
        .await?
    {
        return Ok(Some(id));
    }
    let made: Option<Uuid> = sqlx::query_scalar(
        "insert into groups (id, name, source, issuer, kind) values ($1, $2, 'oidc', $3, $4)
         on conflict do nothing returning id",
    )
    .bind(Uuid::now_v7())
    .bind(&g.name)
    .bind(issuer)
    .bind(kind)
    .fetch_optional(&mut *conn)
    .await?;
    if made.is_some() {
        return Ok(made);
    }
    // Someone signing in at the same moment may just have made it.
    sqlx::query_scalar(mine)
        .bind(&g.name)
        .bind(issuer)
        .bind(kind)
        .fetch_optional(conn)
        .await
}
