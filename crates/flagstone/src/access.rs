//! Roles and who has them. Roles go viewer, then editor, then owner:
//!
//! | Role | Allows |
//! | --- | --- |
//! | Viewer | List, read, read revisions |
//! | Editor | Also replace and patch |
//! | Owner | Also delete, transfer ownership, and manage grants and share links |
//!
//! Someone's role on a record is the highest of:
//!
//! - the collection's rules: `read`, `write` and `admin` give viewer, editor and owner on every
//!   record, to a list of `authenticated`, `group:<name>` or `user:<email>` (which matches only
//!   someone whose email is confirmed). `public_read` lets anyone
//!   read, signed in or not;
//! - a grant on the collection, or on the record, to them or one of their groups. A grant can expire;
//! - owning the record: whoever creates a record owns it, unless `creator` says otherwise;
//! - their role on one of its parents, up to that parent's limit;
//! - a share link for the record, or the collection, if the request carries one.
//!
//! Flagstone admins are owner everywhere. A record you can't read answers 404, so its existence
//! doesn't leak; one you can read but not change answers 403. A whole collection you have no
//! part in answers as one that doesn't exist, unless it's `discoverable` (see
//! [`Collection`]). To create a record, someone must be
//! signed in, and either named in the collection's `create` rule or an editor of the whole collection.
//!
//! # Creators
//!
//! | `creator` | Whoever creates a record gets |
//! | --- | --- |
//! | `owner` (the default) | Ownership, until it's transferred |
//! | `grant` | An owner grant, which can be removed like any other |
//! | `none` | Nothing. Without a role from somewhere else, such as a parent, they can't create it |
//!
//! With `grant` and `none`, new records have no personal owner, and owners come from grants, parents
//! and the collection's rules. With `grant`, a record that has a permanent owner keeps one: removing,
//! lowering or adding an expiry to the last owner grant is a 409, and so is deleting the user or
//! group that holds it. Disabled users don't count as permanent owners.
//!
//! # Parents
//!
//! Records can get their access from another record, such as a folder:
//!
//! ```toml
//! [collections.documents.access.parents]
//! folder = { collection = "folders", max_role = "editor" }
//! ```
//!
//! A role on the folder is also a role on the documents in it, but never above `max_role`. A parent
//! counts for one step only: what someone gets on it from its own parents, or from a share link, isn't
//! passed on. Naming a parent needs editor on it; changing the parent of an existing record needs
//! owner on the record too.
//!
//! # Permissions
//!
//! A collection can list `permissions`, such as `release`, which a grant can carry beside its role.
//! Flagstone keeps them and your handlers check them, with
//! [`Records::require_permission`](crate::Records::require_permission). An owner of the record
//! itself has them all: its creator, an owner grant on it or on the whole collection, the `admin`
//! rule, or a Flagstone admin. A parent passes on only those in its rule's `permissions`, whatever
//! role it gives: even with `max_role = "owner"`, being owner through a parent is a role, and
//! brings only the permissions the parent passes on. Share links give none.
//!
//! The checks run on the connection they're given, so inside a transaction they see its own changes
//! and don't need a second connection from the pool.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::config::{Collection, Config, Parent, Subject};
use crate::error::ApiResult;
use crate::principal::Principal;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer = 1,
    Editor = 2,
    Owner = 3,
}

impl Role {
    pub fn from_i16(n: i16) -> Option<Role> {
        match n {
            1 => Some(Role::Viewer),
            2 => Some(Role::Editor),
            3 => Some(Role::Owner),
            _ => None,
        }
    }

    pub fn as_i16(self) -> i16 {
        self as i16
    }
}

pub(crate) fn matches(subject: &Subject, p: &Principal) -> bool {
    match subject {
        Subject::Authenticated => p.user.is_some(),
        Subject::Group(g) => p.groups.iter().any(|(_, name)| name == g),
        Subject::User(email) => p.user.as_ref().is_some_and(|u| {
            u.email_verified
                && u.email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(email))
        }),
    }
}

/// The role the config alone gives on every record of a collection.
pub fn rule_role(c: &Collection, p: &Principal) -> Option<Role> {
    if p.is_admin {
        return Some(Role::Owner);
    }
    let any = |list: &[Subject]| list.iter().any(|s| matches(s, p));
    if any(&c.access.admin) {
        Some(Role::Owner)
    } else if any(&c.access.write) {
        Some(Role::Editor)
    } else if any(&c.access.read) || c.access.public_read {
        Some(Role::Viewer)
    } else {
        None
    }
}

const SUBJECT_MATCH: &str = "(expires_at is null or expires_at > now())
    and ((subject_kind = 'user' and subject_id = $2) or (subject_kind = 'group' and subject_id = any($3)))";

/// The role on every record of a collection: rules, collection grants, a collection share link.
pub async fn collection_role(
    db: &mut PgConnection,
    name: &str,
    c: &Collection,
    p: &Principal,
) -> ApiResult<Option<Role>> {
    let best = own_collection_role(db, name, c, p).await?;
    let link = p
        .share
        .as_ref()
        .filter(|s| s.collection == name && s.record_id.is_none())
        .map(|s| s.role);
    Ok(best.max(link))
}

/// [`collection_role`] without share links.
async fn own_collection_role(
    db: &mut PgConnection,
    name: &str,
    c: &Collection,
    p: &Principal,
) -> ApiResult<Option<Role>> {
    let mut best = rule_role(c, p);
    if best == Some(Role::Owner) {
        return Ok(best);
    }
    if let Some(uid) = p.user_id() {
        let granted: Option<i16> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "select max(role) from grants where collection = $1 and record_id is null and {SUBJECT_MATCH}"
        )))
        .bind(name)
        .bind(uid)
        .bind(p.group_ids())
        .fetch_one(&mut *db)
        .await?;
        best = best.max(granted.and_then(Role::from_i16));
    }
    Ok(best)
}

/// The permissions grants give someone on one record: grants on it, and on its whole collection.
pub(crate) async fn granted_permissions(
    db: &mut PgConnection,
    name: &str,
    id: Uuid,
    p: &Principal,
) -> ApiResult<BTreeSet<String>> {
    let Some(uid) = p.user_id() else {
        return Ok(BTreeSet::new());
    };
    let names: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select distinct unnest(permissions) from grants
         where (record_id = $1 or (record_id is null and collection = $4)) and {SUBJECT_MATCH}"
    )))
    .bind(id)
    .bind(uid)
    .bind(p.group_ids())
    .bind(name)
    .fetch_all(db)
    .await?;
    Ok(names.into_iter().collect())
}

/// What decides someone's role on each record of a collection. Reading one record and listing
/// many both use its SQL, so they can't disagree.
pub(crate) struct Roles<'a> {
    everywhere: Option<Role>,
    /// Each parent's field, its rule, and the role on all of its collection.
    parents: Vec<(&'a str, &'a Parent, Option<Role>)>,
    user: Option<Uuid>,
    groups: Vec<Uuid>,
    share: Option<(Uuid, Role)>,
}

impl<'a> Roles<'a> {
    pub(crate) async fn load(
        db: &mut PgConnection,
        config: &'a Config,
        name: &str,
        c: &'a Collection,
        p: &Principal,
    ) -> ApiResult<Roles<'a>> {
        let everywhere = collection_role(&mut *db, name, c, p).await?;
        let mut parents = vec![];
        if everywhere != Some(Role::Owner) {
            for (field, parent) in &c.access.parents {
                // Config::check makes sure it's there.
                if let Some(pc) = config.collections.get(&parent.collection) {
                    let role = own_collection_role(&mut *db, &parent.collection, pc, p).await?;
                    parents.push((field.as_str(), parent, role));
                }
            }
        }
        let share = p.share.as_ref().filter(|s| s.collection == name);
        Ok(Roles {
            everywhere,
            parents,
            user: p.user_id(),
            groups: p.group_ids(),
            share: share.and_then(|s| Some((s.record_id?, s.role))),
        })
    }

    /// The role on a record from itself alone: its collection, its owner and its grants, without
    /// parents or share links. It's what a parent passes on.
    pub(crate) async fn passed_on(
        db: &mut PgConnection,
        name: &str,
        c: &Collection,
        p: &Principal,
    ) -> ApiResult<Roles<'a>> {
        Ok(Roles {
            everywhere: own_collection_role(db, name, c, p).await?,
            parents: vec![],
            user: p.user_id(),
            groups: p.group_ids(),
            share: None,
        })
    }

    /// Adds an expression for the role on the record `r`, as a smallint: 0 for none.
    ///
    /// Names go in as literals; `config::valid_name` allows only a-z, 0-9 and _ in them.
    pub(crate) fn push(&self, q: &mut QueryBuilder<Postgres>) {
        q.push("greatest(");
        self.push_own(q, "r", self.everywhere);
        if let Some((record, role)) = self.share {
            q.push(", case when r.id = ");
            q.push_bind(record);
            q.push(format!(" then {} else 0 end", role.as_i16()));
        }
        for (field, parent, everywhere) in &self.parents {
            q.push(format!(
                ", coalesce((select least({}, ",
                parent.max_role.as_i16()
            ));
            self.push_own(q, "parent", *everywhere);
            // The case keeps a value that isn't an id, from before the field was a parent, from
            // failing the whole query. Only lowercase ids with hyphens count, as check_parents writes.
            q.push(format!(
                ") from records parent where parent.collection = '{}' and parent.deleted_at is null
                 and parent.id = case when r.data ->> '{field}' ~
                   '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                   then (r.data ->> '{field}')::uuid end), 0)",
                parent.collection
            ));
        }
        q.push(")::smallint");
    }

    /// The role on one row from its collection, its owner and its grants.
    fn push_own(&self, q: &mut QueryBuilder<Postgres>, row: &str, everywhere: Option<Role>) {
        q.push(format!(
            "greatest({}, case when {row}.owner_id = ",
            everywhere.map_or(0, Role::as_i16)
        ));
        q.push_bind(self.user);
        q.push(format!(
            " then 3 else 0 end, coalesce((select max(g.role) from grants g where g.record_id = {row}.id
             and (g.expires_at is null or g.expires_at > now())
             and ((g.subject_kind = 'user' and g.subject_id = "
        ));
        q.push_bind(self.user);
        q.push(") or (g.subject_kind = 'group' and g.subject_id = any(");
        q.push_bind(self.groups.clone());
        q.push(")))), 0))");
    }
}

/// Whether someone may add a record to a collection: an admin (or the system principal), or
/// someone signed in who is named in its `create` rule or is an editor of the whole collection.
pub async fn may_create(
    db: &mut PgConnection,
    name: &str,
    c: &Collection,
    p: &Principal,
) -> ApiResult<bool> {
    if p.is_admin {
        return Ok(true);
    }
    if p.user.is_none() {
        return Ok(false);
    }
    if c.access.create.iter().any(|s| matches(s, p)) {
        return Ok(true);
    }
    Ok(collection_role(db, name, c, p).await? >= Some(Role::Editor))
}
