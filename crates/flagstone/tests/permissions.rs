//! Permissions on the application's own resources: tenants, inheritance, owners, admins,
//! delegation, and what a denial answers.

mod support;

use flagstone::config::Config;
use flagstone::permissions::{
    Grantee, PermissionDef, Resolved, Resolver, Resource, ResourceRef, ResourceType, Tenant,
};
use flagstone::{ApiError, Flagstone, Principal};
use futures_util::future::BoxFuture;
use jiff::Timestamp;
use sqlx::PgConnection;
use support::*;
use uuid::Uuid;

// The application's resources -------------------------------------------------------------------

#[derive(Clone)]
struct Project {
    tenant: String,
    id: String,
    owner: Option<Uuid>,
}

impl Resource for Project {
    fn reference(&self) -> ResourceRef {
        ResourceRef::new(&self.tenant, "project", &self.id)
    }
    fn owner(&self) -> Option<Uuid> {
        self.owner
    }
}

#[derive(Clone)]
struct Env {
    tenant: String,
    id: String,
    /// The project's tenant and id, as the application stores them.
    project: (String, String),
}

impl Resource for Env {
    fn reference(&self) -> ResourceRef {
        ResourceRef::new(&self.tenant, "environment", &self.id)
    }
    fn parent(&self) -> Option<ResourceRef> {
        Some(ResourceRef::new(
            &self.project.0,
            "project",
            &self.project.1,
        ))
    }
}

fn project(tenant: &str, id: &str) -> Project {
    Project {
        tenant: tenant.into(),
        id: id.into(),
        owner: None,
    }
}

fn env(tenant: &str, project: &str, id: &str) -> Env {
    Env {
        tenant: tenant.into(),
        id: format!("{project}/{id}"),
        project: (tenant.into(), project.into()),
    }
}

/// Every project exists but `gone`, and has no parent of its own.
struct Projects;

impl Resolver for Projects {
    fn resolve<'a>(
        &'a self,
        _conn: &'a mut PgConnection,
        r: &'a ResourceRef,
    ) -> BoxFuture<'a, anyhow::Result<Option<Resolved>>> {
        let exists = r.id != "gone";
        Box::pin(async move { Ok(exists.then(Resolved::default)) })
    }
}

fn declare(b: flagstone::Builder) -> flagstone::Builder {
    declare_using(b, Projects)
}

fn declare_using(b: flagstone::Builder, projects: impl Resolver) -> flagstone::Builder {
    b.resource_type(ResourceType::new("project").resolver(projects))
        .resource_type(ResourceType::new("environment"))
        .resource_type(ResourceType::new("conversation").view("conversation.read"))
        .permission(
            PermissionDef::new("environment.deploy", "environment")
                .inherit_from(["project"])
                .delegated_by("environment.manage_access"),
        )
        .permission(
            PermissionDef::new("environment.manage_access", "environment")
                .inherit_from(["project"]),
        )
        .permission(
            PermissionDef::new("environment.deploy_protected", "environment").admin_implies(false),
        )
        .permission(PermissionDef::new("project.rename", "project").owner_implies(true))
        .permission(PermissionDef::new("conversation.read", "conversation"))
        .permission(PermissionDef::new("conversation.chat", "conversation"))
        .permission(PermissionDef::new("application.chat", "tenant"))
}

async fn start_app() -> Harness {
    start_host(COLLECTIONS, "", None, "", declare, |fs| fs.router()).await
}

/// Someone signed in through the provider, as a Principal.
async fn who(h: &Harness, name: &str, groups: &[&str]) -> Principal {
    let token = h.sign_in(person(name, groups)).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    let id: Uuid = me["user"]["id"].as_str().unwrap().parse().unwrap();
    h.fs.principal_for(id).await.unwrap().unwrap()
}

fn user(p: &Principal) -> Grantee {
    Grantee::User(p.user_id().unwrap())
}

async fn group(h: &Harness, name: &str) -> Grantee {
    let id = sqlx::query_scalar("select id from groups where name = $1")
        .bind(name)
        .fetch_one(&h.db)
        .await
        .unwrap();
    Grantee::Group(id)
}

fn status(r: Result<(), ApiError>) -> u16 {
    match r {
        Ok(()) => 200,
        Err(ApiError::Unauthorized(_)) => 401,
        Err(ApiError::Forbidden(_)) => 403,
        Err(ApiError::NotFound) => 404,
        Err(ApiError::Internal(_)) => 500,
        Err(e) => panic!("unexpected {e:?}"),
    }
}

// Declarations ----------------------------------------------------------------------------------

async fn build_error(b: impl FnOnce(flagstone::Builder) -> flagstone::Builder) -> String {
    let config = Config::new("http://127.0.0.1:1/".parse().unwrap());
    let err = b(Flagstone::builder(config))
        .database_url("postgres://nowhere.invalid/none")
        .build()
        .await
        .err()
        .expect("the declarations are refused");
    format!("{err:#}")
}

#[tokio::test]
async fn mistakes_in_declarations_stop_the_build() {
    let e = build_error(|b| b.permission(PermissionDef::new("doc.edit", "document"))).await;
    assert!(e.contains("no resource type \"document\""), "{e}");

    let e = build_error(|b| {
        b.resource_type(ResourceType::new("document"))
            .permission(PermissionDef::new("doc.edit", "document"))
            .permission(PermissionDef::new("doc.edit", "document"))
    })
    .await;
    assert!(e.contains("declared twice"), "{e}");

    let e = build_error(|b| b.resource_type(ResourceType::new("tenant"))).await;
    assert!(e.contains("declared twice (or is built in)"), "{e}");

    let e = build_error(|b| {
        b.resource_type(ResourceType::new("document"))
            .permission(PermissionDef::new("edit", "document"))
    })
    .await;
    assert!(e.contains("namespaced"), "{e}");

    // The delegating permission has to reach every target of the one it delegates.
    let e = build_error(|b| {
        b.resource_type(ResourceType::new("project"))
            .resource_type(ResourceType::new("environment"))
            .permission(
                PermissionDef::new("environment.deploy", "environment")
                    .inherit_from(["project"])
                    .delegated_by("environment.manage"),
            )
            .permission(PermissionDef::new("environment.manage", "environment"))
    })
    .await;
    assert!(e.contains("doesn't inherit from project"), "{e}");

    let e = build_error(|b| {
        b.resource_type(ResourceType::new("document").view("project.read"))
            .resource_type(ResourceType::new("project"))
            .permission(PermissionDef::new("project.read", "project"))
    })
    .await;
    assert!(
        e.contains("its view permission project.read is for project"),
        "{e}"
    );
}

// Deciding --------------------------------------------------------------------------------------

#[tokio::test]
async fn grants_stay_in_their_tenant() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    let a = env("acme", "web", "prod");
    let b = env("globex", "web", "prod");
    perms
        .grant(&system, "environment.deploy", &a, user(&ann), None)
        .await
        .unwrap();
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &a).await),
        200
    );
    // The same project and environment ids, in another tenant.
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &b).await),
        403
    );
}

#[tokio::test]
async fn inheritance_is_only_what_a_permission_declares() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    let web = project("acme", "web");
    for permission in ["environment.deploy", "environment.deploy_protected"] {
        let r = perms
            .grant(&system, permission, &web, user(&ann), None)
            .await;
        if permission == "environment.deploy" {
            r.unwrap();
        } else {
            // Not inherited, so it can't be granted on a project at all.
            assert!(matches!(r, Err(ApiError::BadRequest(_))), "{r:?}");
        }
    }
    let staging = env("acme", "web", "staging");
    let prod = env("acme", "web", "prod");
    let other = env("acme", "api", "staging");
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &staging).await),
        200
    );
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &prod).await),
        200
    );
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &other).await),
        403
    );
    // The protected deploy isn't reached through the project.
    assert_eq!(
        status(
            perms
                .require(&ann, "environment.deploy_protected", &prod)
                .await
        ),
        403
    );
    // Nor does one permission become another.
    assert_eq!(
        status(
            perms
                .require(&ann, "environment.manage_access", &prod)
                .await
        ),
        403
    );
}

#[tokio::test]
async fn groups_tenants_and_expiry() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &["chatters"]).await;
    let bo = who(&h, "bo", &[]).await;
    let system = Principal::system();
    let acme = Tenant("acme".into());
    perms
        .grant(
            &system,
            "application.chat",
            &acme,
            group(&h, "chatters").await,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        status(perms.require(&ann, "application.chat", &acme).await),
        200
    );
    assert_eq!(
        status(perms.require(&bo, "application.chat", &acme).await),
        403
    );
    let globex = Tenant("globex".into());
    assert_eq!(
        status(perms.require(&ann, "application.chat", &globex).await),
        403
    );

    // Expired grants don't count.
    let soon = Timestamp::now() + jiff::SignedDuration::from_millis(300);
    perms
        .grant(&system, "application.chat", &acme, user(&bo), Some(soon))
        .await
        .unwrap();
    assert_eq!(
        status(perms.require(&bo, "application.chat", &acme).await),
        200
    );
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        status(perms.require(&bo, "application.chat", &acme).await),
        403
    );
}

#[tokio::test]
async fn owners_only_of_the_resource_itself() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let mine = Project {
        owner: ann.user_id(),
        ..project("acme", "web")
    };
    assert_eq!(
        status(perms.require(&ann, "project.rename", &mine).await),
        200
    );
    // Owning the project gives nothing on its environments.
    let prod = env("acme", "web", "prod");
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &prod).await),
        403
    );
}

#[tokio::test]
async fn admins_pass_unless_a_permission_says_otherwise() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let admin = who(&h, "admin", &[]).await;
    assert!(admin.is_admin);
    let prod = env("acme", "web", "prod");
    assert_eq!(
        status(perms.require(&admin, "environment.deploy", &prod).await),
        200
    );
    assert_eq!(
        status(
            perms
                .require(&admin, "environment.deploy_protected", &prod)
                .await
        ),
        403
    );
    // It's not separation of duties: an admin can still grant it to themselves.
    perms
        .grant(
            &admin,
            "environment.deploy_protected",
            &prod,
            user(&admin),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        status(
            perms
                .require(&admin, "environment.deploy_protected", &prod)
                .await
        ),
        200
    );
    let denied: i64 =
        sqlx::query_scalar("select count(*) from audit where action = 'permission.denied'")
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(denied, 1);
}

#[tokio::test]
async fn denials_answer_401_403_or_404() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    let room = ResourceRef::new("acme", "conversation", "general");
    let room = Looked(room);
    assert_eq!(
        status(
            perms
                .require(&Principal::anonymous(), "conversation.chat", &room)
                .await
        ),
        401
    );
    // Can't see it, so it might as well not exist.
    assert_eq!(
        status(perms.require(&ann, "conversation.chat", &room).await),
        404
    );
    assert_eq!(
        status(perms.require(&ann, "conversation.read", &room).await),
        404
    );
    perms
        .grant(&system, "conversation.read", &room, user(&ann), None)
        .await
        .unwrap();
    assert_eq!(
        status(perms.require(&ann, "conversation.chat", &room).await),
        403
    );
    // A type without a view permission: always 403.
    let prod = env("acme", "web", "prod");
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &prod).await),
        403
    );
}

/// A conversation that exists, in tests that don't need more.
struct Looked(ResourceRef);

impl Resource for Looked {
    fn reference(&self) -> ResourceRef {
        self.0.clone()
    }
}

#[tokio::test]
async fn faults_fail_closed() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let admin = who(&h, "admin", &[]).await;
    let ann = who(&h, "ann", &[]).await;
    // A parent in another tenant.
    let odd = Env {
        tenant: "acme".into(),
        id: "x".into(),
        project: ("globex".into(), "web".into()),
    };
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &odd).await),
        500
    );
    // A permission that isn't declared, or checked on the wrong type.
    let prod = env("acme", "web", "prod");
    assert_eq!(
        status(perms.require(&ann, "environment.delete", &prod).await),
        500
    );
    assert_eq!(
        status(perms.require(&ann, "project.rename", &prod).await),
        500
    );
    // Even for an admin.
    assert_eq!(
        status(perms.require(&admin, "environment.delete", &prod).await),
        500
    );
    // By reference, a type with no resolver can't be checked.
    let by_ref = ResourceRef::new("acme", "environment", "web/prod");
    assert_eq!(
        status(perms.require_ref(&ann, "environment.deploy", &by_ref).await),
        500
    );
}

#[tokio::test]
async fn delegation_is_bound_to_the_grants_target() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let lead = who(&h, "lead", &[]).await;
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    let web = project("acme", "web");
    perms
        .grant(
            &system,
            "environment.manage_access",
            &web,
            user(&lead),
            None,
        )
        .await
        .unwrap();
    let prod = env("acme", "web", "prod");
    // On project web and its environments, the lead can grant, change and revoke.
    perms
        .grant(&lead, "environment.deploy", &prod, user(&ann), None)
        .await
        .unwrap();
    perms
        .grant(&lead, "environment.deploy", &web, user(&ann), None)
        .await
        .unwrap();
    let listed = perms
        .grants_on(&lead, "environment.deploy", &prod)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    let later = Timestamp::now() + jiff::SignedDuration::from_hours(24);
    perms
        .grant(&lead, "environment.deploy", &prod, user(&ann), Some(later))
        .await
        .unwrap();
    perms
        .revoke(&lead, "environment.deploy", &prod, user(&ann))
        .await
        .unwrap();
    // Not on another project, or its environments.
    let api = project("acme", "api");
    let api_prod = env("acme", "api", "prod");
    for r in [
        perms
            .grant(&lead, "environment.deploy", &api, user(&ann), None)
            .await,
        perms
            .grant(&lead, "environment.deploy", &api_prod, user(&ann), None)
            .await,
    ] {
        assert!(matches!(r, Err(ApiError::Forbidden(_))), "{r:?}");
    }
    // Not a permission it doesn't delegate.
    let r = perms
        .grant(
            &lead,
            "environment.deploy_protected",
            &prod,
            user(&ann),
            None,
        )
        .await;
    assert!(matches!(r, Err(ApiError::Forbidden(_))), "{r:?}");
    // And having a permission doesn't let you hand it on.
    let r = perms
        .grant(&ann, "environment.deploy", &web, user(&lead), None)
        .await;
    assert!(matches!(r, Err(ApiError::Forbidden(_))), "{r:?}");
    assert!(
        perms
            .grants_on(&ann, "environment.deploy", &web)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn forgetting_a_resource_keeps_its_grants_from_coming_back() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    let prod = env("acme", "web", "prod");
    perms
        .grant(&system, "environment.deploy", &prod, user(&ann), None)
        .await
        .unwrap();
    // Deleted, then made again with the same id.
    let n = perms.forget(&system, &prod.reference()).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &prod).await),
        403
    );
    assert!(perms.forget(&ann, &prod.reference()).await.is_err());
}

#[tokio::test]
async fn queued_work_is_checked_as_the_person_who_asked_as_they_are_now() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &["deployers"]).await;
    let system = Principal::system();
    let prod = env("acme", "web", "prod");
    perms
        .grant(
            &system,
            "environment.deploy",
            &prod,
            group(&h, "deployers").await,
            None,
        )
        .await
        .unwrap();
    let id = ann.user_id().unwrap();
    let later = h.fs.principal_for(id).await.unwrap().unwrap();
    assert_eq!(
        status(perms.require(&later, "environment.deploy", &prod).await),
        200
    );

    h.fs.users()
        .update(
            &system,
            id,
            flagstone::UserChange {
                disabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(h.fs.principal_for(id).await.unwrap().is_none());
}

#[tokio::test]
async fn deleting_someone_deletes_their_grants() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let bo = who(&h, "bo", &[]).await;
    let admin = h.sign_in(person("admin", &[])).await;
    let prod = env("acme", "web", "prod");
    perms
        .grant(
            &Principal::system(),
            "environment.deploy",
            &prod,
            user(&bo),
            None,
        )
        .await
        .unwrap();
    let id = bo.user_id().unwrap();
    h.delete(&format!("/admin/users/{id}"), Some(&admin))
        .await
        .ok(204);
    let n: i64 = sqlx::query_scalar("select count(*) from resource_grants where subject_id = $1")
        .bind(id)
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn checks_inside_a_transaction() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    let prod = env("acme", "web", "prod");
    let mut tx = h.fs.begin().await.unwrap();
    let r = perms
        .require_in(&mut tx, &ann, "environment.deploy", &prod)
        .await;
    assert_eq!(status(r), 403);
    perms
        .grant(&system, "environment.deploy", &prod, user(&ann), None)
        .await
        .unwrap();
    perms
        .require_in(&mut tx, &ann, "environment.deploy", &prod)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[cfg(feature = "accounts")]
#[tokio::test]
async fn local_accounts_and_provider_accounts_are_checked_alike() {
    let h = start_host(
        COLLECTIONS,
        "[accounts]\nenabled = true\nsign_up = \"open\"",
        None,
        "",
        declare,
        |fs| fs.router(),
    )
    .await;
    let perms = h.fs.permissions();
    let system = Principal::system();
    let body = h
        .post(
            "/auth/local/sign-up",
            None,
            serde_json::json!({"email": "cy@example.com", "password": "correct horse battery"}),
        )
        .await
        .ok(201);
    let me = h
        .get("/auth/me", Some(body["token"].as_str().unwrap()))
        .await
        .ok(200);
    let local =
        h.fs.principal_for(me["user"]["id"].as_str().unwrap().parse().unwrap())
            .await
            .unwrap()
            .unwrap();
    let remote = who(&h, "ann", &[]).await;
    let prod = env("acme", "web", "prod");
    for p in [&local, &remote] {
        assert_eq!(
            status(perms.require(p, "environment.deploy", &prod).await),
            403
        );
        perms
            .grant(&system, "environment.deploy", &prod, user(p), None)
            .await
            .unwrap();
        assert_eq!(
            status(perms.require(p, "environment.deploy", &prod).await),
            200
        );
    }
}

#[tokio::test]
async fn a_parent_that_no_longer_exists_passes_nothing_on() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let ann = who(&h, "ann", &[]).await;
    let system = Principal::system();
    // A grant left on a project that has since been deleted (and not forgotten).
    let gone = project("acme", "gone");
    perms
        .grant(&system, "environment.deploy", &gone, user(&ann), None)
        .await
        .unwrap();
    let orphan = env("acme", "gone", "prod");
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &orphan).await),
        403
    );
    // While a project that exists still passes its grants on.
    perms
        .grant(
            &system,
            "environment.deploy",
            &project("acme", "web"),
            user(&ann),
            None,
        )
        .await
        .unwrap();
    let prod = env("acme", "web", "prod");
    assert_eq!(
        status(perms.require(&ann, "environment.deploy", &prod).await),
        200
    );
}

/// With one connection in the pool, nothing may wait for a second while holding the first: not
/// the audit log, and not a resolver that uses the database, even inside a transaction.
#[tokio::test]
async fn one_connection_is_enough() {
    let h = start_app().await;
    let ann = who(&h, "ann", &[]).await;
    let lead = who(&h, "lead", &[]).await;
    let opts = (*h.db.connect_options()).clone();
    let one = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect_with(opts)
        .await
        .unwrap();
    // A resolver that looks projects up in the database.
    let resolver = DbProjects;
    let fs = declare_using(Flagstone::builder(h.config.clone()), resolver)
        .pool(one.clone())
        .tidy(false)
        .build()
        .await
        .unwrap();
    let perms = fs.permissions();
    let system = Principal::system();
    let web = project("acme", "web");
    let prod = env("acme", "web", "prod");
    let denials = || async {
        sqlx::query_scalar::<_, i64>(
            "select count(*) from audit where action = 'permission.denied'",
        )
        .fetch_one(&h.db)
        .await
        .unwrap()
    };

    // A denial, with its audit entry, walking the parents through the resolver.
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        perms.require(&ann, "environment.deploy", &prod),
    )
    .await
    .expect("no waiting for a second connection");
    assert_eq!(status(r), 403);
    assert_eq!(denials().await, 1);
    let r = perms
        .require_any(
            &ann,
            &["environment.deploy", "environment.manage_access"],
            &prod,
        )
        .await;
    assert_eq!(status(r), 403);
    assert_eq!(denials().await, 2);

    // Inside a transaction, which holds the only connection.
    let mut tx = fs.begin().await.unwrap();
    let r = perms
        .require_in(&mut tx, &ann, "environment.deploy", &prod)
        .await;
    assert_eq!(status(r), 403);
    tx.rollback().await.unwrap();
    // Written once the transaction lets the connection go, and kept despite the rollback.
    let mut waited = 0;
    while denials().await < 3 {
        waited += 1;
        assert!(waited < 100, "the denial was never written");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Granting by delegation resolves the target's parents on the change's connection.
    perms
        .grant(
            &system,
            "environment.manage_access",
            &web,
            user(&lead),
            None,
        )
        .await
        .unwrap();
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        perms.grant(&lead, "environment.deploy", &prod, user(&ann), None),
    )
    .await
    .expect("no waiting for a second connection");
    r.unwrap();
    perms
        .require(&ann, "environment.deploy", &prod)
        .await
        .unwrap();
}

/// Projects looked up in the database, on the connection the check gives it.
struct DbProjects;

impl Resolver for DbProjects {
    fn resolve<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        r: &'a ResourceRef,
    ) -> BoxFuture<'a, anyhow::Result<Option<Resolved>>> {
        Box::pin(async move {
            sqlx::query("select 1").execute(&mut *conn).await?;
            Ok((r.id != "gone").then(Resolved::default))
        })
    }
}
