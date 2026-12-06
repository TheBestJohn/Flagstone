//! Permissions on your application's own operations and resources: editing a document your app
//! keeps, chatting in a conversation, deploying to an environment. Flagstone doesn't need to store
//! the resources; it stores who may do what to them, and answers one question:
//!
//! > May this principal perform this permission on this resource?
//!
//! Permissions on records Flagstone stores itself are a collection's `permissions` instead (see
//! [`crate::access`]).
//!
//! # Declaring
//!
//! ```no_run
//! # use flagstone::config::Config;
//! use flagstone::permissions::{PermissionDef, ResourceType};
//! # fn f(config: Config) {
//! let builder = flagstone::Flagstone::builder(config)
//!     .resource_type(ResourceType::new("project"))
//!     .resource_type(ResourceType::new("environment"))
//!     // Granted on an environment, or on its project, which then covers all its environments.
//!     .permission(PermissionDef::new("environment.deploy", "environment").inherit_from(["project"]))
//!     // Granted on each production environment itself, never through its project.
//!     .permission(PermissionDef::new("environment.deploy_protected", "environment"));
//! # }
//! ```
//!
//! Declaring a permission gives nobody anything. Mistakes, such as two declarations with one id
//! or a permission for a type that isn't declared, stop [`Builder::build`](crate::Builder::build).
//!
//! # With macros
//!
//! The same, with types standing for the resources and permissions, so a misspelt one doesn't
//! compile, and a guard on the operation itself:
//!
//! ```no_run
//! use flagstone::permissions::{Resource, permission, requires};
//! use flagstone::{ApiError, Flagstone, Principal, Tx};
//! use uuid::Uuid;
//!
//! #[derive(Resource)]
//! #[asset(type = "project")]
//! struct Project {
//!     #[asset(tenant)]
//!     org: String,
//!     #[asset(id)]
//!     id: Uuid,
//! }
//!
//! #[derive(Resource)]
//! #[asset(type = "environment")]
//! struct Environment {
//!     #[asset(tenant)]
//!     org: String,
//!     #[asset(id)]
//!     id: Uuid,
//!     #[asset(parent = Project)]
//!     project: Uuid,
//! }
//!
//! #[permission(name = "environment.deploy", resource = Environment, inherit_from = [Project])]
//! struct Deploy;
//!
//! #[permission(name = "environment.deploy_protected", resource = Environment)]
//! struct DeployProtected;
//!
//! // Checked before any of the body runs, however it's called: from a route, a job or other code.
//! #[requires(permission = DeployProtected, principal = actor, resource = env, authorizer = tx)]
//! async fn deploy(tx: &mut Tx, actor: &Principal, env: &Environment) -> Result<(), ApiError> {
//!     // ...
//!     Ok(())
//! }
//!
//! # struct Projects;
//! # impl flagstone::permissions::Resolver for Projects {
//! #     fn resolve<'a>(&'a self, _: &'a mut sqlx::PgConnection, _: &'a flagstone::permissions::ResourceRef)
//! #         -> futures_util::future::BoxFuture<'a, anyhow::Result<Option<flagstone::permissions::Resolved>>> {
//! #         Box::pin(async { Ok(None) })
//! #     }
//! # }
//! # fn f(config: flagstone::config::Config) {
//! use flagstone::permissions::Asset;
//! let builder = Flagstone::builder(config)
//!     // Projects are parents, so Flagstone needs to look them up.
//!     .resource_type(Project::resource_type().resolver(Projects))
//!     .asset::<Environment>()
//!     .declare::<Deploy>()
//!     .declare::<DeployProtected>();
//! # }
//! ```
//!
//! - `#[derive(Resource)]` reads `#[asset(...)]`. On the struct: `type`, and optionally
//!   `tenant = "..."` for a fixed tenant, `view = SomePermission` and `label_key`. On fields: `id`
//!   and `tenant`, and optionally `parent = Type` and `owner`. Keys can be strings, UUIDs or
//!   integers ([`AssetKey`]). **It only reads the fields**: whether they came from your own state
//!   rather than a request is up to you.
//! - `#[permission(...)]` turns a unit struct into a permission: `name` and `resource`, and
//!   optionally `inherit_from = [...]`, `owner_implies`, `admin_implies = false`, `delegated_by`,
//!   `label_key`, `description_key` and `description`.
//! - `#[requires(...)]` names the `permission` (or `all(A, B)`, or `any(A, B)`), and which of the
//!   function's arguments are the `principal`, the `resource` and the `authorizer`: a
//!   [`Flagstone`], or a [`Tx`] to check through. It inserts the check as the first statement of an
//!   async function, and returns its error with `?`, so the function's error type must convert
//!   from [`ApiError`]. No unchecked copy of the function exists. It doesn't cover what the caller
//!   does while working out the arguments, and the check isn't atomic with what the function does
//!   next (see Transactions below).
//! - The generated code finds Flagstone under whatever name your `Cargo.toml` gives it, renamed
//!   or not. If you reach it through a re-export, say where: `crate = "my_platform::flagstone"`, in
//!   any of the three.
//!
//! # Resources
//!
//! A resource is known by its tenant, type and id ([`ResourceRef`]), all three exact. The tenant is
//! whatever your application uses to keep customers apart, such as an organisation's id; a
//! single-tenant app uses one constant. Nothing reaches across tenants. `tenant` is a built-in
//! type whose id is the tenant itself, for permissions on a whole tenant ([`Tenant`]).
//!
//! Your types implement [`Resource`], giving their reference, and optionally their parent and
//! owner. **A check trusts what [`Resource`] says**, so pass values loaded from your own state,
//! never ones filled from a request.
//!
//! # Deciding
//!
//! Someone has a permission on a resource when any of these hold:
//!
//! - they're a Flagstone admin (or [`Principal::system`]), unless the permission sets
//!   `admin_implies(false)`;
//! - they own that resource, and the permission sets `owner_implies(true)`. Owning a parent
//!   doesn't count;
//! - a grant gives it to them, or to one of their groups, on that resource, or on an ancestor whose
//!   type the permission lists in `inherit_from`. Grants can expire.
//!
//! Ancestors come from [`Resource::parent`], then from the [`Resolver`] registered for each
//! parent's type, so a permission that inherits from a type other than `tenant` needs resolvers
//! for the types above its resource. A parent in another tenant, a chain deeper than 8, a cycle, or
//! a missing resolver is a fault: the check fails with a 500, and nothing is allowed. A parent its
//! resolver says doesn't exist isn't a fault: nothing is passed on from it or above it.
//!
//! [`Permissions::require`] answers 401 to someone not signed in, 403 to someone who may see the
//! resource but not do this, and 404 when they may not see it either: when the resource's type
//! names a `view` permission they don't have. Without a `view` permission, a denial is a 403.
//! Denials to someone signed in are written to the audit log.
//!
//! For pages that hide what someone can't do, [`Permissions::preview`] answers several permissions
//! at once, as `POST /api/permissions/check` does over HTTP, and `GET /api/permissions` lists what's
//! declared with its translation keys. Both are for people signed in; neither shows who has what.
//! A preview is only that: the operation still checks.
//!
//! # Granting
//!
//! Flagstone admins, and [`Principal::system`](crate::Principal::system), grant and revoke
//! ([`Permissions::grant`], [`Permissions::revoke`]). A
//! permission can name another that lets people manage it (`delegated_by`): whoever holds that one
//! on the grant's target, directly or through the target's ancestors, can grant, change and revoke
//! it there, and nowhere else. Holding a permission never by itself lets you grant it.
//!
//! **When you delete a resource, call [`Permissions::forget`]**, or a later resource with the same
//! tenant, type and id gets its grants back. Ids that are never reused, such as UUIDs, are safer
//! still. Moving a resource to another tenant is deleting it and making a new one.
//!
//! # Queued work
//!
//! Check when the work is queued, and again when it runs, as the person who asked:
//! [`Flagstone::principal_for`](crate::Flagstone::principal_for) loads them again, so a revoked
//! grant or a disabled account stops the job. Don't switch to [`Principal::system`].
//!
//! # Transactions
//!
//! A check uses one connection, and gives it to your resolvers, so it never waits for a second.
//! [`Permissions::require_in`] checks through your [`Tx`], resolvers included, consistent with its
//! other reads. That doesn't stop a revocation committed meanwhile from landing after the check,
//! and it can't make an outside effect, such as a deployment, atomic with the database. A denial
//! is written to the audit log after the check lets its connection go; inside a transaction, once
//! a connection is free, so that a rollback doesn't lose it.
//!
//! # Translation keys
//!
//! Labels and descriptions are translation keys your UI looks up, by default
//! `flagstone.permissions.<id>.label`, `flagstone.permissions.<id>.description` and
//! `flagstone.assets.<type>.label`. These defaults are a stable convention; a declaration can set
//! its own. Ids, not labels, are what grants refer to.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::Flagstone;
use crate::audit::{self, Entry};
use crate::error::{ApiError, ApiResult};
use crate::principal::{Principal, Via};
use crate::records::Tx;

pub use flagstone_macros::{Resource, permission, requires};

/// The built-in resource type of a whole tenant. Its id is the tenant.
pub const TENANT: &str = "tenant";

/// How far up a chain of parents a check goes.
const MAX_DEPTH: usize = 8;
const MAX_PART: usize = 200;

// References -------------------------------------------------------------------------------------

/// Which resource: its tenant, type and id, compared exactly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceRef {
    pub tenant: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
}

impl ResourceRef {
    pub fn new(tenant: impl Into<String>, kind: impl Into<String>, id: impl Into<String>) -> Self {
        ResourceRef {
            tenant: tenant.into(),
            kind: kind.into(),
            id: id.into(),
        }
    }

    /// A whole tenant, as a resource.
    pub fn tenant(tenant: impl Into<String>) -> Self {
        let tenant = tenant.into();
        ResourceRef {
            id: tenant.clone(),
            tenant,
            kind: TENANT.into(),
        }
    }

    fn check(&self) -> Result<(), String> {
        let part_ok =
            |s: &str| !s.is_empty() && s.len() <= MAX_PART && !s.chars().any(char::is_control);
        if !part_ok(&self.tenant) || !part_ok(&self.id) {
            return Err(format!(
                "{self}: a tenant and an id are 1-{MAX_PART} bytes, without control characters"
            ));
        }
        if self.kind == TENANT && self.id != self.tenant {
            return Err(format!("{self}: a tenant's id is the tenant"));
        }
        Ok(())
    }
}

impl fmt::Display for ResourceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}:{}", self.tenant, self.kind, self.id)
    }
}

/// Something permissions apply to. Implement it on your own types, loaded from your own state:
/// a check trusts what it says.
pub trait Resource: Send + Sync {
    fn reference(&self) -> ResourceRef;
    /// The resource it belongs to, in the same tenant, such as an environment's project. Grants on
    /// the parent reach it only for permissions that `inherit_from` the parent's type.
    fn parent(&self) -> Option<ResourceRef> {
        None
    }
    /// Who owns it, for permissions that set `owner_implies(true)`.
    fn owner(&self) -> Option<Uuid> {
        None
    }
}

impl<T: Resource + ?Sized> Resource for &T {
    fn reference(&self) -> ResourceRef {
        (**self).reference()
    }
    fn parent(&self) -> Option<ResourceRef> {
        (**self).parent()
    }
    fn owner(&self) -> Option<Uuid> {
        (**self).owner()
    }
}

/// A [`Resource`] whose type is fixed, as `#[derive(Resource)]` makes. Declare its type with
/// [`Builder::asset`](crate::Builder::asset), and name it in `#[permission]`.
pub trait Asset: Resource {
    /// Its resource type.
    const TYPE: &'static str;
    /// The declaration of its type, from `#[asset(...)]`: add a resolver with
    /// [`ResourceType::resolver`] if it needs one.
    fn resource_type() -> ResourceType;
}

/// What `#[derive(Resource)]` accepts as a tenant, id or parent: strings, UUIDs and integers,
/// and `Option`s of them for a parent. `None` means there's no value.
pub trait AssetKey {
    fn asset_key(&self) -> Option<String>;
}

impl AssetKey for str {
    fn asset_key(&self) -> Option<String> {
        Some(self.to_string())
    }
}

impl AssetKey for String {
    fn asset_key(&self) -> Option<String> {
        Some(self.clone())
    }
}

impl AssetKey for Uuid {
    fn asset_key(&self) -> Option<String> {
        Some(self.to_string())
    }
}

macro_rules! integer_keys {
    ($($t:ty),*) => {$(
        impl AssetKey for $t {
            fn asset_key(&self) -> Option<String> {
                Some(self.to_string())
            }
        }
    )*};
}
integer_keys!(i16, i32, i64, u16, u32, u64, usize);

impl<T: AssetKey + ?Sized> AssetKey for &T {
    fn asset_key(&self) -> Option<String> {
        (**self).asset_key()
    }
}

impl<T: AssetKey> AssetKey for Option<T> {
    fn asset_key(&self) -> Option<String> {
        self.as_ref().and_then(AssetKey::asset_key)
    }
}

/// What `#[derive(Resource)]` accepts as an owner: a user's id, or an `Option` of one.
pub trait AssetOwner {
    fn asset_owner(&self) -> Option<Uuid>;
}

impl AssetOwner for Uuid {
    fn asset_owner(&self) -> Option<Uuid> {
        Some(*self)
    }
}

impl AssetOwner for Option<Uuid> {
    fn asset_owner(&self) -> Option<Uuid> {
        *self
    }
}

/// A whole tenant, for permissions on all of it, such as using a feature.
#[derive(Debug, Clone)]
pub struct Tenant(pub String);

impl Resource for Tenant {
    fn reference(&self) -> ResourceRef {
        ResourceRef::tenant(self.0.clone())
    }
}

impl Asset for Tenant {
    const TYPE: &'static str = TENANT;
    fn resource_type() -> ResourceType {
        ResourceType::new(TENANT)
    }
}

/// What a [`Resolver`] knows about a resource.
#[derive(Debug, Clone, Default)]
pub struct Resolved {
    pub parent: Option<ResourceRef>,
    pub owner: Option<Uuid>,
}

/// Looks up a resource of one type in your own state, for following parents up a chain and for
/// checks given only a [`ResourceRef`]. `None` when there's no such resource.
///
/// It's given the connection the check is using: inside
/// [`Permissions::require_in`] that's your transaction, so it sees the transaction's own changes.
/// Use it rather than taking another connection from the pool, which can wait for ever when the
/// pool is busy, or has one connection your own transaction holds.
pub trait Resolver: Send + Sync + 'static {
    fn resolve<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        r: &'a ResourceRef,
    ) -> BoxFuture<'a, anyhow::Result<Option<Resolved>>>;
}

/// A resource given by reference and resolved, for checks that start from one.
struct Looked {
    reference: ResourceRef,
    found: Resolved,
}

impl Resource for Looked {
    fn reference(&self) -> ResourceRef {
        self.reference.clone()
    }
    fn parent(&self) -> Option<ResourceRef> {
        self.found.parent.clone()
    }
    fn owner(&self) -> Option<Uuid> {
        self.found.owner
    }
}

// Declarations -----------------------------------------------------------------------------------

/// A type of resource your application has.
#[derive(Clone)]
pub struct ResourceType {
    pub name: String,
    /// The permission that lets someone see one, so that a denial to someone without it is a 404.
    pub view: Option<String>,
    pub label_key: String,
    resolver: Option<Arc<dyn Resolver>>,
}

impl fmt::Debug for ResourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceType")
            .field("name", &self.name)
            .field("view", &self.view)
            .field("label_key", &self.label_key)
            .field("resolver", &self.resolver.is_some())
            .finish()
    }
}

impl ResourceType {
    /// `name` is a-z, 0-9, `_` and `.`.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        ResourceType {
            label_key: format!("flagstone.assets.{name}.label"),
            name,
            view: None,
            resolver: None,
        }
    }

    pub fn view(mut self, permission: impl PermissionId) -> Self {
        self.view = Some(permission.permission_id().to_string());
        self
    }

    pub fn label_key(mut self, key: impl Into<String>) -> Self {
        self.label_key = key.into();
        self
    }

    /// Looks up resources of this type: needed to follow a chain of parents through it, and to
    /// check one given only its reference.
    pub fn resolver(mut self, resolver: impl Resolver) -> Self {
        self.resolver = Some(Arc::new(resolver));
        self
    }
}

/// A permission your application checks.
#[derive(Debug, Clone, Serialize)]
pub struct PermissionDef {
    /// A stable, namespaced id, such as `environment.deploy`. Grants refer to it.
    pub id: String,
    /// The type of resource it's checked on.
    pub resource: String,
    /// Types whose grants reach down to it through a resource's parents.
    pub inherit_from: Vec<String>,
    pub owner_implies: bool,
    pub admin_implies: bool,
    /// The permission that lets someone grant and revoke this one.
    pub delegated_by: Option<String>,
    pub label_key: String,
    pub description_key: String,
    /// For developers, not people: documentation, not a decision input.
    pub description: Option<String>,
}

impl PermissionDef {
    pub fn new(id: impl Into<String>, resource: impl Into<String>) -> Self {
        let id = id.into();
        PermissionDef {
            label_key: format!("flagstone.permissions.{id}.label"),
            description_key: format!("flagstone.permissions.{id}.description"),
            id,
            resource: resource.into(),
            inherit_from: vec![],
            owner_implies: false,
            admin_implies: true,
            delegated_by: None,
            description: None,
        }
    }

    pub fn inherit_from<S: Into<String>>(mut self, types: impl IntoIterator<Item = S>) -> Self {
        self.inherit_from = types.into_iter().map(Into::into).collect();
        self
    }

    pub fn owner_implies(mut self, yes: bool) -> Self {
        self.owner_implies = yes;
        self
    }

    pub fn admin_implies(mut self, yes: bool) -> Self {
        self.admin_implies = yes;
        self
    }

    pub fn delegated_by(mut self, permission: impl PermissionId) -> Self {
        self.delegated_by = Some(permission.permission_id().to_string());
        self
    }

    pub fn label_key(mut self, key: impl Into<String>) -> Self {
        self.label_key = key.into();
        self
    }

    pub fn description_key(mut self, key: impl Into<String>) -> Self {
        self.description_key = key.into();
        self
    }

    pub fn description(mut self, text: impl Into<String>) -> Self {
        self.description = Some(text.into());
        self
    }
}

/// A permission declared as a type, so that a misspelt one doesn't compile.
pub trait Permission {
    const ID: &'static str;
    fn definition() -> PermissionDef;
}

/// A permission's id: a `&str`, or a type that implements [`Permission`].
pub trait PermissionId {
    fn permission_id(&self) -> &str;
}

impl PermissionId for &str {
    fn permission_id(&self) -> &str {
        self
    }
}

impl PermissionId for String {
    fn permission_id(&self) -> &str {
        self
    }
}

impl<T: Permission> PermissionId for T {
    fn permission_id(&self) -> &str {
        T::ID
    }
}

/// Everything declared, checked once at start-up.
#[derive(Default)]
pub(crate) struct Registry {
    types: BTreeMap<String, ResourceType>,
    permissions: BTreeMap<String, PermissionDef>,
}

fn valid_type(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.')
}

fn valid_permission(id: &str) -> bool {
    id.len() <= 100
        && id.split('.').count() >= 2
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

impl Registry {
    pub(crate) fn new(
        types: Vec<ResourceType>,
        permissions: Vec<PermissionDef>,
    ) -> anyhow::Result<Registry> {
        use anyhow::bail;
        let mut r = Registry::default();
        r.types.insert(
            TENANT.into(),
            ResourceType::new(TENANT).label_key("flagstone.assets.tenant.label"),
        );
        for t in types {
            if !valid_type(&t.name) {
                bail!("resource type {:?}: use 1-64 of a-z, 0-9, _ and .", t.name);
            }
            if r.types.contains_key(&t.name) {
                bail!(
                    "resource type {:?} is declared twice (or is built in)",
                    t.name
                );
            }
            r.types.insert(t.name.clone(), t);
        }
        for p in permissions {
            if !valid_permission(&p.id) {
                bail!(
                    "permission {:?}: use a namespaced id such as \"document.edit\": a-z, 0-9 and _, joined by dots",
                    p.id
                );
            }
            if r.permissions.contains_key(&p.id) {
                bail!("permission {:?} is declared twice", p.id);
            }
            r.permissions.insert(p.id.clone(), p);
        }
        for p in r.permissions.values() {
            r.check_permission(p)?;
        }
        for t in r.types.values() {
            r.check_view(t)?;
        }
        Ok(r)
    }

    /// What one permission names: its resource type, the types it's inherited from, and the
    /// permission that delegates it.
    fn check_permission(&self, p: &PermissionDef) -> anyhow::Result<()> {
        use anyhow::bail;
        if !self.types.contains_key(&p.resource) {
            bail!("permission {}: no resource type {:?}", p.id, p.resource);
        }
        let mut seen = BTreeSet::new();
        for t in &p.inherit_from {
            if !self.types.contains_key(t) {
                bail!(
                    "permission {}: inherit_from has no resource type {t:?}",
                    p.id
                );
            }
            if *t == p.resource || !seen.insert(t) {
                bail!(
                    "permission {}: inherit_from lists {t:?} more than once",
                    p.id
                );
            }
        }
        if let Some(d) = &p.delegated_by {
            let Some(dp) = self.permissions.get(d) else {
                bail!(
                    "permission {}: delegated_by names no permission {d:?}",
                    p.id
                );
            };
            if dp.resource != p.resource {
                bail!(
                    "permission {}: delegated_by {d} is for {}, not {}",
                    p.id,
                    dp.resource,
                    p.resource
                );
            }
            if let Some(t) = p.inherit_from.iter().find(|t| !dp.inherit_from.contains(t)) {
                bail!(
                    "permission {}: it can be granted on {t}, but {d}, which delegates it, doesn't inherit from {t}",
                    p.id
                );
            }
        }
        Ok(())
    }

    /// A type's `view` permission is one for that type.
    fn check_view(&self, t: &ResourceType) -> anyhow::Result<()> {
        use anyhow::bail;
        if let Some(v) = &t.view {
            match self.permissions.get(v) {
                None => bail!("resource type {}: view names no permission {v:?}", t.name),
                Some(p) if p.resource != t.name => {
                    bail!(
                        "resource type {}: its view permission {v} is for {}",
                        t.name,
                        p.resource
                    )
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    fn permission(&self, id: &str) -> ApiResult<&PermissionDef> {
        self.permissions
            .get(id)
            .ok_or_else(|| fault(format!("no permission {id:?} is declared")))
    }
}

fn fault(msg: impl Into<String>) -> ApiError {
    ApiError::Internal(anyhow::anyhow!(msg.into()))
}

// Checking ---------------------------------------------------------------------------------------

/// Who a grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Grantee {
    User(Uuid),
    Group(Uuid),
}

impl Grantee {
    fn parts(self) -> (&'static str, Uuid) {
        match self {
            Grantee::User(id) => ("user", id),
            Grantee::Group(id) => ("group", id),
        }
    }
}

/// A grant on one resource.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ResourceGrant {
    pub id: Uuid,
    pub permission: String,
    pub subject_kind: String,
    pub subject_id: Uuid,
    pub created_by: Option<Uuid>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub created_at: Timestamp,
    #[sqlx(try_from = "crate::timestamps::NullableTimestamp")]
    pub expires_at: Option<Timestamp>,
}

/// The resource being checked, with its parent and owner as it says.
struct Target {
    reference: ResourceRef,
    parent: Option<ResourceRef>,
    owner: Option<Uuid>,
}

impl Target {
    fn of(r: &(impl Resource + ?Sized)) -> ApiResult<Target> {
        let reference = r.reference();
        reference.check().map_err(fault)?;
        Ok(Target {
            reference,
            parent: r.parent(),
            owner: r.owner(),
        })
    }
}

/// A permission, and the resources whose grants of it would do.
struct Wanted<'r> {
    def: &'r PermissionDef,
    reached: Vec<ResourceRef>,
}

/// What a denial answers.
enum View<'r> {
    /// 403: the resource's type has no `view` permission.
    Shown,
    /// 404: the permission checked is the `view` permission.
    Hidden,
    /// 403 with the `view` permission, 404 without.
    Needs(Wanted<'r>),
}

/// A check with its resolving done.
struct Prepared<'r> {
    target: Target,
    wanted: Wanted<'r>,
    view: View<'r>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Allowed,
    Denied { visible: bool },
}

/// When to write a denial to the audit log: now, with no connection held, or in the background
/// while the caller's transaction holds one.
enum Audit {
    Now,
    Later,
}

async fn write_denial(fs: Flagstone, p: Principal, detail: serde_json::Value) {
    let entry = Entry::new("permission.denied").detail(detail);
    if let Err(e) = audit::write(&fs.db, &p, entry).await {
        tracing::warn!(error = %e, "couldn't write a denial to the audit log");
    }
}

/// Checks and grants. Get one with [`Flagstone::permissions`].
pub struct Permissions<'a> {
    fs: &'a Flagstone,
}

impl Flagstone {
    /// Permissions on your application's resources.
    pub fn permissions(&self) -> Permissions<'_> {
        Permissions { fs: self }
    }
}

impl<'a> Permissions<'a> {
    fn registry(&self) -> &'a Registry {
        &self.fs.registry
    }

    /// Every declared permission.
    pub fn definitions(&self) -> impl Iterator<Item = &'a PermissionDef> {
        self.registry().permissions.values()
    }

    /// Every declared resource type, with `tenant`.
    pub fn resource_types(&self) -> impl Iterator<Item = &'a ResourceType> {
        self.registry().types.values()
    }

    /// Succeeds if `p` has `permission` on `resource`; otherwise 401, 403 or 404 (see the module
    /// docs), or 500 for a fault. It uses one connection, which resolvers are given too, and
    /// writes a denial to the audit log after giving it back.
    pub async fn require(
        &self,
        p: &Principal,
        permission: impl PermissionId,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<()> {
        let (check, outcome) = {
            let mut conn = self.fs.db.acquire().await?;
            self.decide(&mut conn, p, permission.permission_id(), resource)
                .await?
        };
        self.answer(p, &check, outcome, Audit::Now).await
    }

    /// [`require`](Self::require), through a transaction: the decision, and resolvers, use your
    /// transaction's connection and see its changes. A denial is written to the audit log
    /// separately, once a connection is free, so that it's kept even if you roll back.
    pub async fn require_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        permission: impl PermissionId,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<()> {
        let found = self
            .decide(tx.start()?, p, permission.permission_id(), resource)
            .await;
        let (check, outcome) = tx.read(found)?;
        self.answer(p, &check, outcome, Audit::Later).await
    }

    /// Succeeds if `p` has any of `permissions` on `resource`. A denial is answered as for the
    /// last one.
    pub async fn require_any(
        &self,
        p: &Principal,
        permissions: &[&str],
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<()> {
        let mut last = None;
        {
            let mut conn = self.fs.db.acquire().await?;
            for id in permissions {
                let (check, outcome) = self.decide(&mut conn, p, id, resource).await?;
                if outcome == Outcome::Allowed {
                    return Ok(());
                }
                last = Some((check, outcome));
            }
        }
        let Some((check, outcome)) = last else {
            return Err(fault("require_any needs at least one permission"));
        };
        self.answer(p, &check, outcome, Audit::Now).await
    }

    /// [`require_any`](Self::require_any), through a transaction, as
    /// [`require_in`](Self::require_in) does.
    pub async fn require_any_in(
        &self,
        tx: &mut Tx,
        p: &Principal,
        permissions: &[&str],
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<()> {
        let mut last = None;
        for id in permissions {
            let found = self.decide(tx.start()?, p, id, resource).await;
            let (check, outcome) = tx.read(found)?;
            if outcome == Outcome::Allowed {
                return Ok(());
            }
            last = Some((check, outcome));
        }
        let Some((check, outcome)) = last else {
            return Err(fault("require_any needs at least one permission"));
        };
        self.answer(p, &check, outcome, Audit::Later).await
    }

    /// Whether `p` has `permission` on `resource`, for showing or hiding things. Faults are still
    /// errors. Nothing is written to the audit log.
    pub async fn allowed(
        &self,
        p: &Principal,
        permission: impl PermissionId,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<bool> {
        let mut conn = self.fs.db.acquire().await?;
        let (_, outcome) = self
            .decide(&mut conn, p, permission.permission_id(), resource)
            .await?;
        Ok(outcome == Outcome::Allowed)
    }

    /// [`require`](Self::require) for a resource given only by reference, such as from a request.
    /// Its type's [`Resolver`] says whether it exists, and what its parent and owner are. One
    /// that doesn't exist is a 404.
    pub async fn require_ref(
        &self,
        p: &Principal,
        permission: impl PermissionId,
        resource: &ResourceRef,
    ) -> ApiResult<()> {
        let (check, outcome) = {
            let mut conn = self.fs.db.acquire().await?;
            let looked = self
                .look_up(&mut conn, resource)
                .await?
                .ok_or(ApiError::NotFound)?;
            self.decide(&mut conn, p, permission.permission_id(), &looked)
                .await?
        };
        self.answer(p, &check, outcome, Audit::Now).await
    }

    /// Which of `permissions` `p` has on a resource given by reference, for showing or hiding
    /// things: a point-in-time preview, not a ticket. Each operation still checks.
    ///
    /// The resource's type needs a [`Resolver`]. A resource that doesn't exist, and one `p` may not
    /// see (its type's `view` permission), are both a 404, so the answer doesn't say which. An
    /// unknown permission, one for another type, or a type without a resolver is a 400. Nothing is
    /// written to the audit log.
    pub async fn preview(
        &self,
        p: &Principal,
        resource: &ResourceRef,
        permissions: &[String],
    ) -> ApiResult<BTreeMap<String, bool>> {
        p.require_user()?;
        resource.check().map_err(ApiError::bad)?;
        if permissions.is_empty() || permissions.len() > 50 {
            return Err(ApiError::bad("ask about 1 to 50 permissions"));
        }
        let kind = self.registry().types.get(&resource.kind).ok_or_else(|| {
            ApiError::bad(format!("there's no resource type {:?}", resource.kind))
        })?;
        if kind.name != TENANT && kind.resolver.is_none() {
            return Err(ApiError::bad(format!(
                "{} resources can't be looked up by reference",
                kind.name
            )));
        }
        for id in permissions {
            match self.registry().permissions.get(id) {
                None => return Err(ApiError::bad(format!("there's no permission {id:?}"))),
                Some(def) if def.resource != resource.kind => {
                    return Err(ApiError::bad(format!(
                        "{id} is for {}, not {}",
                        def.resource, resource.kind
                    )));
                }
                Some(_) => {}
            }
        }
        let mut conn = self.fs.db.acquire().await?;
        let looked = self
            .look_up(&mut conn, resource)
            .await?
            .ok_or(ApiError::NotFound)?;
        if let Some(view) = &kind.view {
            let (_, seen) = self.decide(&mut conn, p, view, &looked).await?;
            if seen != Outcome::Allowed {
                return Err(ApiError::NotFound);
            }
        }
        let mut answers = BTreeMap::new();
        for id in permissions {
            let (_, outcome) = self.decide(&mut conn, p, id, &looked).await?;
            answers.insert(id.clone(), outcome == Outcome::Allowed);
        }
        Ok(answers)
    }

    /// Resolves a reference through its type's resolver.
    async fn look_up(&self, conn: &mut PgConnection, r: &ResourceRef) -> ApiResult<Option<Looked>> {
        r.check().map_err(fault)?;
        if r.kind == TENANT {
            return Ok(Some(Looked {
                reference: r.clone(),
                found: Resolved::default(),
            }));
        }
        let t = self
            .registry()
            .types
            .get(&r.kind)
            .ok_or_else(|| fault(format!("no resource type {:?} is declared", r.kind)))?;
        let resolver = t.resolver.as_ref().ok_or_else(|| {
            fault(format!(
                "resource type {} has no resolver, so Flagstone can't look one up",
                t.name
            ))
        })?;
        let found = resolver
            .resolve(conn, r)
            .await
            .map_err(ApiError::Internal)?;
        Ok(found.map(|found| Looked {
            reference: r.clone(),
            found,
        }))
    }

    fn check_type(&self, def: &PermissionDef, target: &Target) -> ApiResult<()> {
        if target.reference.kind != def.resource {
            return Err(fault(format!(
                "{} is checked on {}, not on {}",
                def.id, def.resource, target.reference
            )));
        }
        Ok(())
    }

    /// A whole check on one connection: resolving, then deciding.
    async fn decide(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: &str,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<(Prepared<'a>, Outcome)> {
        let check = self.prepare(&mut *conn, p, id, resource).await?;
        let outcome = self.evaluate(&mut *conn, p, &check).await?;
        Ok((check, outcome))
    }

    /// Everything a check needs from the application's resolvers.
    async fn prepare(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        id: &str,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<Prepared<'a>> {
        let def = self.registry().permission(id)?;
        let target = Target::of(resource)?;
        self.check_type(def, &target)?;
        let wanted = self.wanted(&mut *conn, p, def, &target).await?;
        let view = match self
            .registry()
            .types
            .get(&def.resource)
            .and_then(|t| t.view.as_deref())
        {
            None => View::Shown,
            Some(v) if v == def.id => View::Hidden,
            Some(v) => {
                let vdef = self.registry().permission(v)?;
                View::Needs(self.wanted(&mut *conn, p, vdef, &target).await?)
            }
        };
        Ok(Prepared {
            target,
            wanted,
            view,
        })
    }

    /// A permission, and the resources whose grants of it would do.
    async fn wanted(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        def: &'a PermissionDef,
        target: &Target,
    ) -> ApiResult<Wanted<'a>> {
        // Nothing to look up when the answer won't come from grants.
        let from_grants = !(p.is_admin && def.admin_implies) && p.user_id().is_some();
        let reached = if from_grants {
            self.reached_from(conn, def, target).await?
        } else {
            vec![]
        };
        Ok(Wanted { def, reached })
    }

    /// The decision, on one connection.
    async fn evaluate(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        check: &Prepared<'_>,
    ) -> ApiResult<Outcome> {
        if self
            .holds(&mut *conn, p, &check.target, &check.wanted)
            .await?
        {
            return Ok(Outcome::Allowed);
        }
        let visible = match &check.view {
            View::Shown => true,
            View::Hidden => false,
            View::Needs(view) => self.holds(&mut *conn, p, &check.target, view).await?,
        };
        Ok(Outcome::Denied { visible })
    }

    /// Turns an outcome into the answer, writing a denial to the audit log.
    async fn answer(
        &self,
        p: &Principal,
        check: &Prepared<'_>,
        outcome: Outcome,
        audit: Audit,
    ) -> ApiResult<()> {
        let Outcome::Denied { visible } = outcome else {
            return Ok(());
        };
        if p.user.is_none() && !matches!(p.via, Via::System) {
            return Err(ApiError::signed_out());
        }
        let detail = json!({"permission": check.wanted.def.id, "resource": check.target.reference});
        match audit {
            Audit::Now => write_denial(self.fs.clone(), p.clone(), detail).await,
            Audit::Later => {
                tokio::spawn(write_denial(self.fs.clone(), p.clone(), detail));
            }
        }
        if visible {
            Err(ApiError::forbidden(format!(
                "this needs the {} permission",
                check.wanted.def.id
            )))
        } else {
            Err(ApiError::NotFound)
        }
    }

    /// Whether `p` has the permission on `target`, from its admin status, ownership or grants.
    async fn holds(
        &self,
        conn: &mut PgConnection,
        p: &Principal,
        target: &Target,
        wanted: &Wanted<'_>,
    ) -> ApiResult<bool> {
        let def = wanted.def;
        if p.is_admin && def.admin_implies {
            return Ok(true);
        }
        let Some(uid) = p.user_id() else {
            return Ok(false);
        };
        if def.owner_implies && target.owner == Some(uid) {
            return Ok(true);
        }
        let (kinds, ids): (Vec<&str>, Vec<&str>) = wanted
            .reached
            .iter()
            .map(|r| (r.kind.as_str(), r.id.as_str()))
            .unzip();
        let granted: bool = sqlx::query_scalar(
            "select exists (
               select 1 from resource_grants g
               join unnest($3::text[], $4::text[]) as t (kind, id)
                 on g.resource_type = t.kind and g.resource_id = t.id
               where g.tenant = $1 and g.permission = $2
                 and (g.expires_at is null or g.expires_at > now())
                 and ((g.subject_kind = 'user' and g.subject_id = $5)
                      or (g.subject_kind = 'group' and g.subject_id = any($6))))",
        )
        .bind(&target.reference.tenant)
        .bind(&def.id)
        .bind(&kinds)
        .bind(&ids)
        .bind(uid)
        .bind(p.group_ids())
        .fetch_one(&mut *conn)
        .await?;
        Ok(granted)
    }

    /// The resources whose grants of `def` reach `target`: itself, and its ancestors of the types
    /// `def` inherits from. An ancestor counts only once its type's resolver says it exists.
    async fn reached_from(
        &self,
        conn: &mut PgConnection,
        def: &PermissionDef,
        target: &Target,
    ) -> ApiResult<Vec<ResourceRef>> {
        let mut reached = vec![target.reference.clone()];
        if def.inherit_from.is_empty() {
            return Ok(reached);
        }
        let tenant = &target.reference.tenant;
        let inherits = |kind: &str| def.inherit_from.iter().any(|t| t == kind);
        if let Some(parent) = &target.parent
            && &parent.tenant != tenant
        {
            return Err(fault(format!(
                "{} says its parent is {parent}, in another tenant",
                target.reference
            )));
        }
        let mut seen = BTreeSet::from([target.reference.clone()]);
        // Inheriting only from the tenant needs no walk: every resource is in its tenant.
        let walk = def.inherit_from.iter().any(|t| t != TENANT);
        let mut next = target.parent.clone().filter(|_| walk);
        let mut depth = 0;
        while let Some(parent) = next {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(fault(format!(
                    "{} has more than {MAX_DEPTH} ancestors",
                    target.reference
                )));
            }
            parent.check().map_err(fault)?;
            if &parent.tenant != tenant {
                return Err(fault(format!(
                    "{} says its parent is {parent}, in another tenant",
                    target.reference
                )));
            }
            if !seen.insert(parent.clone()) {
                return Err(fault(format!("{} is its own ancestor", parent)));
            }
            if parent.kind == TENANT {
                break;
            }
            // A parent that doesn't exist (any more) passes nothing on: not its own grants, which
            // may outlive it, nor its ancestors'.
            let Some(looked) = self.look_up(&mut *conn, &parent).await? else {
                break;
            };
            if inherits(&parent.kind) {
                reached.push(parent);
            }
            next = looked.found.parent;
        }
        let whole = ResourceRef::tenant(tenant.clone());
        if inherits(TENANT) && !reached.contains(&whole) {
            reached.push(whole);
        }
        Ok(reached)
    }

    // Granting -----------------------------------------------------------------------------------

    /// Whether `by` may manage grants of `def` on `target`: an admin or the system, or someone
    /// holding its `delegated_by` permission on that target. On the change's own connection.
    async fn may_manage(
        &self,
        conn: &mut PgConnection,
        by: &Principal,
        def: &PermissionDef,
        target: &Target,
    ) -> ApiResult<()> {
        if by.require_admin_or_system().is_ok() {
            return Ok(());
        }
        by.require_user()?;
        if let Some(d) = &def.delegated_by {
            let ddef = self.registry().permission(d)?;
            let wanted = self.wanted(&mut *conn, by, ddef, target).await?;
            if self.holds(&mut *conn, by, target, &wanted).await? {
                return Ok(());
            }
        }
        Err(ApiError::forbidden(format!(
            "granting {} here needs a Flagstone admin{}",
            def.id,
            def.delegated_by
                .as_ref()
                .map(|d| format!(" or the {d} permission"))
                .unwrap_or_default()
        )))
    }

    /// Where a grant of `def` may go: its own type, or one it inherits from.
    fn grant_target(
        &self,
        def: &PermissionDef,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<Target> {
        let target = Target::of(resource)?;
        let kind = &target.reference.kind;
        if *kind != def.resource && !def.inherit_from.contains(kind) {
            return Err(ApiError::bad(format!(
                "{} can be granted on {}{}, not on {kind}",
                def.id,
                def.resource,
                def.inherit_from
                    .iter()
                    .map(|t| format!(" or {t}"))
                    .collect::<String>()
            )));
        }
        Ok(target)
    }

    /// Gives `to` a permission on `resource`, or changes when an existing grant expires. Returns
    /// the grant's id.
    pub async fn grant(
        &self,
        by: &Principal,
        permission: impl PermissionId,
        resource: &(impl Resource + ?Sized),
        to: Grantee,
        expires_at: Option<Timestamp>,
    ) -> ApiResult<Uuid> {
        let def = self.registry().permission(permission.permission_id())?;
        let target = self.grant_target(def, resource)?;
        if expires_at.is_some_and(|t| t <= Timestamp::now()) {
            return Err(ApiError::bad("expires_at should be in the future"));
        }
        let mut tx = self.fs.db.begin().await?;
        self.may_manage(&mut tx, by, def, &target).await?;
        let (kind, subject) = to.parts();
        let exists: bool = match to {
            Grantee::User(id) => {
                sqlx::query_scalar("select exists (select 1 from users where id = $1)")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?
            }
            Grantee::Group(id) => {
                sqlx::query_scalar("select exists (select 1 from groups where id = $1)")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?
            }
        };
        if !exists {
            return Err(ApiError::bad(format!("there's no such {kind}")));
        }
        let r = &target.reference;
        let id: Uuid = sqlx::query_scalar(
            "insert into resource_grants
               (id, tenant, resource_type, resource_id, permission, subject_kind, subject_id, created_by, expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             on conflict (tenant, resource_type, resource_id, permission, subject_kind, subject_id)
             do update set expires_at = excluded.expires_at
             returning id",
        )
        .bind(Uuid::now_v7())
        .bind(&r.tenant)
        .bind(&r.kind)
        .bind(&r.id)
        .bind(&def.id)
        .bind(kind)
        .bind(subject)
        .bind(by.user_id())
        .bind(expires_at.map(jiff_sqlx::ToSqlx::to_sqlx))
        .fetch_one(&mut *tx)
        .await?;
        let detail = json!({"grant": id, "permission": def.id, "resource": r,
                            "to": to, "expires_at": expires_at});
        audit::write(&mut *tx, by, Entry::new("permission.grant").detail(detail)).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Takes a permission on `resource` away from `to`. 404 if they didn't have that grant.
    pub async fn revoke(
        &self,
        by: &Principal,
        permission: impl PermissionId,
        resource: &(impl Resource + ?Sized),
        to: Grantee,
    ) -> ApiResult<()> {
        let def = self.registry().permission(permission.permission_id())?;
        let target = self.grant_target(def, resource)?;
        let mut tx = self.fs.db.begin().await?;
        self.may_manage(&mut tx, by, def, &target).await?;
        let (kind, subject) = to.parts();
        let r = &target.reference;
        let gone: Option<Uuid> = sqlx::query_scalar(
            "delete from resource_grants
             where tenant = $1 and resource_type = $2 and resource_id = $3 and permission = $4
               and subject_kind = $5 and subject_id = $6
             returning id",
        )
        .bind(&r.tenant)
        .bind(&r.kind)
        .bind(&r.id)
        .bind(&def.id)
        .bind(kind)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await?;
        let id = gone.ok_or(ApiError::NotFound)?;
        let detail = json!({"grant": id, "permission": def.id, "resource": r, "to": to});
        audit::write(&mut *tx, by, Entry::new("permission.revoke").detail(detail)).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The grants of `permission` on exactly this resource (not its ancestors), for whoever may
    /// manage them.
    pub async fn grants_on(
        &self,
        by: &Principal,
        permission: impl PermissionId,
        resource: &(impl Resource + ?Sized),
    ) -> ApiResult<Vec<ResourceGrant>> {
        let def = self.registry().permission(permission.permission_id())?;
        let target = self.grant_target(def, resource)?;
        let mut conn = self.fs.db.acquire().await?;
        self.may_manage(&mut conn, by, def, &target).await?;
        let r = &target.reference;
        Ok(sqlx::query_as(
            "select id, permission, subject_kind, subject_id, created_by, created_at, expires_at
             from resource_grants
             where tenant = $1 and resource_type = $2 and resource_id = $3 and permission = $4
             order by created_at",
        )
        .bind(&r.tenant)
        .bind(&r.kind)
        .bind(&r.id)
        .bind(&def.id)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Deletes every grant on exactly this resource. Call it when you delete the resource, so that a
    /// later one with the same tenant, type and id doesn't get them back. Your own code, as
    /// [`Principal::system`], or an admin. Returns how many grants went.
    pub async fn forget(&self, by: &Principal, resource: &ResourceRef) -> ApiResult<u64> {
        by.require_admin_or_system()?;
        resource.check().map_err(ApiError::bad)?;
        let mut tx = self.fs.db.begin().await?;
        let n = sqlx::query(
            "delete from resource_grants where tenant = $1 and resource_type = $2 and resource_id = $3",
        )
        .bind(&resource.tenant)
        .bind(&resource.kind)
        .bind(&resource.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n > 0 {
            let detail = json!({"resource": resource, "grants": n});
            audit::write(&mut *tx, by, Entry::new("permission.forget").detail(detail)).await?;
        }
        tx.commit().await?;
        Ok(n)
    }
}

/// What `#[requires]` expands to. Not for use by hand: call [`Permissions`] instead.
#[doc(hidden)]
pub mod __private {
    use super::*;

    pub use uuid::Uuid;

    /// Checks through a [`Flagstone`] (`authorizer = fs`).
    pub trait CheckThroughFlagstone {
        fn __flagstone_require<'a>(
            &'a self,
            p: &'a Principal,
            all: &'a [&'a str],
            any: &'a [&'a str],
            resource: &'a (dyn Resource + 'a),
        ) -> BoxFuture<'a, ApiResult<()>>;
    }

    impl CheckThroughFlagstone for Flagstone {
        fn __flagstone_require<'a>(
            &'a self,
            p: &'a Principal,
            all: &'a [&'a str],
            any: &'a [&'a str],
            resource: &'a (dyn Resource + 'a),
        ) -> BoxFuture<'a, ApiResult<()>> {
            Box::pin(async move {
                let perms = self.permissions();
                for id in all {
                    perms.require(p, *id, resource).await?;
                }
                if !any.is_empty() {
                    perms.require_any(p, any, resource).await?;
                }
                Ok(())
            })
        }
    }

    /// Checks through a [`Tx`] (`authorizer = tx`), which it needs the [`Flagstone`] for.
    pub trait CheckThroughTx {
        fn __flagstone_require<'a>(
            &'a mut self,
            p: &'a Principal,
            all: &'a [&'a str],
            any: &'a [&'a str],
            resource: &'a (dyn Resource + 'a),
        ) -> BoxFuture<'a, ApiResult<()>>;
    }

    impl CheckThroughTx for Tx {
        fn __flagstone_require<'a>(
            &'a mut self,
            p: &'a Principal,
            all: &'a [&'a str],
            any: &'a [&'a str],
            resource: &'a (dyn Resource + 'a),
        ) -> BoxFuture<'a, ApiResult<()>> {
            Box::pin(async move {
                let fs = self.flagstone().clone();
                let perms = fs.permissions();
                for id in all {
                    perms.require_in(self, p, *id, resource).await?;
                }
                if !any.is_empty() {
                    perms.require_any_in(self, p, any, resource).await?;
                }
                Ok(())
            })
        }
    }

    /// A permission's id, typed or not.
    pub fn id<P: PermissionId>(p: &P) -> &str {
        p.permission_id()
    }
}
