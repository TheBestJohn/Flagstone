//! Teams: groups that their own managers run, without being Flagstone admins. Grants name one as
//! `group:team:<name>`.
//!
//! Rules in the config match groups by name, so a team's name must never pass for another
//! group's. Every team's starts with [`PREFIX`], and nothing else's can: providers' groups that
//! do are ignored, and it's refused for other local groups and in the config's rules.

use serde::Serialize;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::Flagstone;
use crate::access;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::sharing;

pub const PREFIX: &str = "team:";

/// Whether only a team may have this group name.
pub(crate) fn reserved(name: &str) -> bool {
    name.trim_start().starts_with(PREFIX)
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Team {
    pub id: Uuid,
    /// The group's name, with the prefix.
    pub name: String,
    /// Whether whoever asked is one of its managers.
    pub manager: bool,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Member {
    pub user_id: Uuid,
    pub label: Option<String>,
    pub manager: bool,
    pub disabled: bool,
}

/// Teams, for someone. Members can see their team and leave it; its managers and Flagstone admins
/// can change it; to anyone else it isn't found. Get one with [`Flagstone::teams`].
pub struct Teams<'a> {
    fs: &'a Flagstone,
}

impl<'a> Teams<'a> {
    pub(crate) fn new(fs: &'a Flagstone) -> Self {
        Teams { fs }
    }

    /// Whether someone may make teams: those in the config's `teams.create`, and admins.
    pub fn may_create(&self, p: &Principal) -> bool {
        p.user.is_some()
            && (p.is_admin
                || self
                    .fs
                    .config
                    .teams
                    .create
                    .iter()
                    .any(|s| access::matches(s, p)))
    }

    /// The teams someone is in, or all of them for an admin.
    pub async fn list(&self, p: &Principal) -> ApiResult<Vec<Team>> {
        Ok(sqlx::query_as(
            "select g.id, g.name, coalesce(bool_or(m.manager), false) as manager
             from groups g left join group_members m on m.group_id = g.id and m.user_id = $1
             where g.source = 'team' and ($2 or m.user_id is not null)
             group by g.id order by g.name",
        )
        .bind(p.user_id())
        .bind(p.is_admin)
        .fetch_all(&self.fs.db)
        .await?)
    }

    /// Makes a team, with whoever asked as its manager. `name` is without the prefix.
    pub async fn create(&self, p: &Principal, name: &str) -> ApiResult<Team> {
        p.require_user()?;
        if !self.may_create(p) {
            return Err(ApiError::forbidden("you can't make teams"));
        }
        self.create_unchecked(p, name).await
    }

    /// [`Teams::create`] for anyone signed in, whatever `teams.create` says. Only for a host that
    /// has its own rule for who may make teams, and has checked it.
    pub async fn create_unchecked(&self, p: &Principal, name: &str) -> ApiResult<Team> {
        let user = p.require_user()?.id;
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
        if name.is_empty() || name.len() > 60 || !name.bytes().all(ok) {
            return Err(ApiError::bad(
                "a team name is 1-60 of a-z, 0-9, - and _, without team: in front",
            ));
        }
        let name = format!("{PREFIX}{name}");
        let mut tx = self.fs.db.begin().await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "insert into groups (id, name, source) values ($1, $2, 'team')
             on conflict (name) do nothing returning id",
        )
        .bind(Uuid::now_v7())
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?;
        let id =
            id.ok_or_else(|| ApiError::Conflict(format!("there's already a group called {name}")))?;
        put_member(&mut tx, id, user, true).await?;
        let entry = Entry::new("team.add").detail(json!({"group": id, "name": name}));
        audit::write(&mut *tx, p, entry).await?;
        tx.commit().await?;
        Ok(Team {
            id,
            name,
            manager: true,
        })
    }

    async fn find(&self, conn: &mut PgConnection, p: &Principal, id: Uuid) -> ApiResult<Team> {
        sqlx::query_as(
            "select g.id, g.name, coalesce(bool_or(m.manager), false) as manager
             from groups g left join group_members m on m.group_id = g.id and m.user_id = $2
             where g.id = $1 and g.source = 'team' and ($3 or m.user_id is not null)
             group by g.id",
        )
        .bind(id)
        .bind(p.user_id())
        .bind(p.is_admin)
        .fetch_optional(conn)
        .await?
        .ok_or(ApiError::NotFound)
    }

    /// Finds a team and holds it, so it changes one step at a time. Checked again once it's held,
    /// in case whoever asked was removed while this waited.
    async fn lock(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: Uuid,
        leaving: bool,
    ) -> ApiResult<Team> {
        for held in [false, true] {
            let team = self.find(&mut *conn, p, id).await?;
            if !(team.manager || p.is_admin || leaving) {
                return Err(ApiError::forbidden("this needs a manager of the team"));
            }
            if held {
                return Ok(team);
            }
            sqlx::query("select 1 from groups where id = $1 for update")
                .bind(id)
                .execute(&mut *conn)
                .await?;
        }
        unreachable!("the second pass returns")
    }

    pub async fn get(&self, p: &Principal, id: Uuid) -> ApiResult<(Team, Vec<Member>)> {
        let mut conn = self.fs.db.acquire().await?;
        let team = self.find(&mut conn, p, id).await?;
        let members = sqlx::query_as(
            "select u.id as user_id, coalesce(u.email, u.name) as label,
                    bool_or(m.manager) as manager, u.disabled
             from group_members m join users u on u.id = m.user_id
             where m.group_id = $1 group by u.id order by 2, 1",
        )
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
        Ok((team, members))
    }

    /// Adds someone (`user:<id>`, or `user:<email>` for a confirmed email), or changes whether
    /// they're a manager.
    pub async fn set_member(
        &self,
        p: &Principal,
        id: Uuid,
        who: &str,
        manager: bool,
    ) -> ApiResult<()> {
        let mut tx = self.fs.db.begin().await?;
        // Only a manager may find out who has an account. The user is held before the team, the
        // order deleting a user uses.
        let team = self.find(&mut tx, p, id).await?;
        if !(team.manager || p.is_admin) {
            return Err(ApiError::forbidden("this needs a manager of the team"));
        }
        let who = who
            .strip_prefix("user:")
            .ok_or_else(|| ApiError::bad("a member is user:<id> or user:<email>"))?;
        let user = sharing::resolve_user(&mut tx, who).await?;
        self.lock(&mut tx, p, id, false).await?;
        put_member(&mut tx, id, user, manager).await?;
        keep_a_manager(&mut tx, id).await?;
        let entry = Entry::new("team.member.set")
            .detail(json!({"group": id, "user": user, "manager": manager}));
        audit::write(&mut *tx, p, entry).await?;
        Ok(tx.commit().await?)
    }

    /// Removes someone. Anyone can remove themselves.
    pub async fn remove_member(&self, p: &Principal, id: Uuid, user: Uuid) -> ApiResult<()> {
        let mut tx = self.fs.db.begin().await?;
        self.lock(&mut tx, p, id, p.user_id() == Some(user)).await?;
        let n = sqlx::query("delete from group_members where group_id = $1 and user_id = $2")
            .bind(id)
            .bind(user)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(ApiError::NotFound);
        }
        keep_a_manager(&mut tx, id).await?;
        let entry = Entry::new("team.member.remove").detail(json!({"group": id, "user": user}));
        audit::write(&mut *tx, p, entry).await?;
        Ok(tx.commit().await?)
    }

    /// Deletes a team and its grants. Refused if it's the only permanent owner of something.
    pub async fn delete(&self, p: &Principal, id: Uuid) -> ApiResult<()> {
        let mut tx = self.fs.db.begin().await?;
        let team = self.lock(&mut tx, p, id, false).await?;
        sharing::forget_subject(&mut tx, &self.fs.config, "group", id).await?;
        sqlx::query("delete from groups where id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let entry = Entry::new("team.delete").detail(json!({"group": id, "name": team.name}));
        audit::write(&mut *tx, p, entry).await?;
        Ok(tx.commit().await?)
    }
}

async fn put_member(
    conn: &mut PgConnection,
    team: Uuid,
    user: Uuid,
    manager: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "insert into group_members (group_id, user_id, source, manager) values ($1, $2, 'local', $3)
         on conflict (group_id, user_id, source) do update set manager = excluded.manager",
    )
    .bind(team)
    .bind(user)
    .bind(manager)
    .execute(conn)
    .await?;
    Ok(())
}

async fn keep_a_manager(conn: &mut PgConnection, team: Uuid) -> ApiResult<()> {
    let managed: bool = sqlx::query_scalar(
        "select exists (select 1 from group_members m join users u on u.id = m.user_id
                        where m.group_id = $1 and m.manager and not u.disabled)",
    )
    .bind(team)
    .fetch_one(conn)
    .await?;
    if managed {
        Ok(())
    } else {
        Err(ApiError::Conflict(
            "a team needs a manager; make someone else one first".into(),
        ))
    }
}

/// Takes someone out of every team, before they're deleted. Refused if they're a team's only manager.
pub(crate) async fn forget_user(conn: &mut PgConnection, user: Uuid) -> ApiResult<()> {
    let managed: Vec<Uuid> = sqlx::query_scalar(
        "select g.id from groups g where g.source = 'team' and exists
           (select 1 from group_members m where m.group_id = g.id and m.user_id = $1 and m.manager)
         order by g.id for update",
    )
    .bind(user)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query("delete from group_members where user_id = $1")
        .bind(user)
        .execute(&mut *conn)
        .await?;
    for team in managed {
        keep_a_manager(&mut *conn, team).await?;
    }
    Ok(())
}
