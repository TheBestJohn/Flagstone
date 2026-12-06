//! The permission macros: #[derive(Resource)], #[permission] and #[requires].

mod support;

use std::sync::Mutex;

use flagstone::permissions::{
    Asset, Grantee, Permission, Resolved, Resolver, Resource, ResourceRef, Tenant, permission,
    requires,
};
use flagstone::{ApiError, Flagstone, Principal, Tx};
use futures_util::future::BoxFuture;
use sqlx::PgConnection;
use support::*;
use uuid::Uuid;

// The application's types -----------------------------------------------------------------------

#[derive(Resource, Clone)]
#[asset(type = "project")]
struct Project {
    #[asset(tenant)]
    org: String,
    #[asset(id)]
    id: Uuid,
    #[asset(owner)]
    lead: Option<Uuid>,
}

#[derive(Resource, Clone)]
#[asset(type = "environment", view = SeeEnvironment)]
struct Environment {
    #[asset(tenant)]
    org: String,
    #[asset(id)]
    slug: String,
    #[asset(parent = Project)]
    project: Uuid,
}

/// A single-tenant app's resource.
#[derive(Resource)]
#[asset(type = "note", tenant = "default", label_key = "app.note")]
struct Note(#[asset(id)] i64);

#[permission(name = "environment.see", resource = Environment, inherit_from = [Project])]
struct SeeEnvironment;

#[permission(
    name = "environment.manage_access",
    resource = Environment,
    inherit_from = [Project]
)]
struct ManageAccess;

#[permission(
    name = "environment.deploy",
    resource = Environment,
    inherit_from = [Project],
    delegated_by = ManageAccess,
    description = "Start a deployment"
)]
struct Deploy;

#[permission(name = "environment.deploy_protected", resource = Environment, admin_implies = false)]
struct DeployProtected;

#[permission(name = "project.rename", resource = Project, owner_implies)]
struct Rename;

#[permission(name = "application.chat", resource = Tenant, label_key = "app.chat")]
struct Chat;

/// Every project exists.
struct Projects;

impl Resolver for Projects {
    fn resolve<'a>(
        &'a self,
        _conn: &'a mut PgConnection,
        _r: &'a ResourceRef,
    ) -> BoxFuture<'a, anyhow::Result<Option<Resolved>>> {
        Box::pin(async { Ok(Some(Resolved::default())) })
    }
}

fn declare(b: flagstone::Builder) -> flagstone::Builder {
    b.resource_type(Project::resource_type().resolver(Projects))
        .asset::<Environment>()
        .asset::<Note>()
        .declare::<SeeEnvironment>()
        .declare::<ManageAccess>()
        .declare::<Deploy>()
        .declare::<DeployProtected>()
        .declare::<Rename>()
        .declare::<Chat>()
}

async fn start_app() -> Harness {
    start_host(COLLECTIONS, "", None, "", declare, |fs| fs.router()).await
}

async fn who(h: &Harness, name: &str) -> Principal {
    let token = h.sign_in(person(name, &[])).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    let id: Uuid = me["user"]["id"].as_str().unwrap().parse().unwrap();
    h.fs.principal_for(id).await.unwrap().unwrap()
}

fn user(p: &Principal) -> Grantee {
    Grantee::User(p.user_id().unwrap())
}

fn web() -> Project {
    Project {
        org: "acme".into(),
        id: Uuid::from_u128(1),
        lead: None,
    }
}

fn prod() -> Environment {
    Environment {
        org: "acme".into(),
        slug: "web-prod".into(),
        project: Uuid::from_u128(1),
    }
}

/// An application's own error, which Flagstone's convert into.
#[derive(Debug)]
enum AppError {
    Flagstone(ApiError),
}

impl From<ApiError> for AppError {
    fn from(e: ApiError) -> Self {
        AppError::Flagstone(e)
    }
}

fn code(r: &Result<(), AppError>) -> u16 {
    match r {
        Ok(()) => 200,
        Err(AppError::Flagstone(ApiError::Forbidden(_))) => 403,
        Err(AppError::Flagstone(ApiError::NotFound)) => 404,
        Err(AppError::Flagstone(ApiError::Unauthorized(_))) => 401,
        Err(e) => panic!("unexpected {e:?}"),
    }
}

// Guarded operations ----------------------------------------------------------------------------

#[requires(permission = Deploy, principal = actor, resource = env, authorizer = fs)]
async fn deploy(
    fs: &Flagstone,
    actor: &Principal,
    env: &Environment,
    log: &Mutex<Vec<String>>,
) -> Result<(), AppError> {
    let _ = fs;
    log.lock().unwrap().push(format!("deployed {}", env.slug));
    Ok(())
}

#[requires(permission = DeployProtected, principal = actor, resource = env, authorizer = tx)]
async fn deploy_protected(
    tx: &mut Tx,
    actor: &Principal,
    env: &Environment,
    log: &Mutex<Vec<String>>,
) -> Result<(), AppError> {
    // The transaction is still usable after the check.
    let _ = tx.flagstone();
    log.lock()
        .unwrap()
        .push(format!("deployed {} (protected)", env.slug));
    Ok(())
}

#[requires(permission = all(Deploy, DeployProtected), principal = p, resource = env, authorizer = fs)]
async fn both(fs: Flagstone, p: Principal, env: Environment) -> Result<(), AppError> {
    let _ = (fs, p, env);
    Ok(())
}

#[requires(permission = any("environment.deploy", DeployProtected), principal = p, resource = env, authorizer = fs)]
async fn either(fs: &Flagstone, p: &Principal, env: &Environment) -> Result<(), AppError> {
    Ok(())
}

struct Deployer {
    fs: Flagstone,
}

impl Deployer {
    #[requires(permission = Deploy, principal = actor, resource = env, authorizer = self.fs)]
    async fn run(&self, actor: &Principal, env: &Environment) -> Result<(), AppError> {
        Ok(())
    }
}

/// An axum handler, with the authorizer and principal from extractors.
#[requires(permission = Rename, principal = p, resource = project, authorizer = fs)]
async fn rename(
    axum::extract::State(fs): axum::extract::State<Flagstone>,
    p: Principal,
    project: Project,
) -> flagstone::ApiResult<&'static str> {
    Ok("renamed")
}

// Tests -----------------------------------------------------------------------------------------

#[test]
fn derived_references() {
    let env = prod();
    assert_eq!(
        env.reference(),
        ResourceRef::new("acme", "environment", "web-prod")
    );
    assert_eq!(
        env.parent(),
        Some(ResourceRef::new(
            "acme",
            "project",
            Uuid::from_u128(1).to_string()
        ))
    );
    assert_eq!(env.owner(), None);
    let lead = Uuid::from_u128(7);
    let p = Project {
        lead: Some(lead),
        ..web()
    };
    assert_eq!(p.owner(), Some(lead));
    assert_eq!(
        Note(5).reference(),
        ResourceRef::new("default", "note", "5")
    );
    assert_eq!(Note::resource_type().label_key, "app.note");
    assert_eq!(
        Environment::resource_type().view.as_deref(),
        Some("environment.see")
    );
}

#[test]
fn derived_definitions() {
    assert_eq!(Deploy::ID, "environment.deploy");
    let d = Deploy::definition();
    assert_eq!(d.resource, "environment");
    assert_eq!(d.inherit_from, ["project"]);
    assert_eq!(d.delegated_by.as_deref(), Some("environment.manage_access"));
    assert!(d.admin_implies && !d.owner_implies);
    // The documented translation-key convention.
    assert_eq!(
        d.label_key,
        "flagstone.permissions.environment.deploy.label"
    );
    assert_eq!(
        d.description_key,
        "flagstone.permissions.environment.deploy.description"
    );
    assert_eq!(d.description.as_deref(), Some("Start a deployment"));
    assert!(!DeployProtected::definition().admin_implies);
    assert!(Rename::definition().owner_implies);
    let chat = Chat::definition();
    assert_eq!(
        (chat.resource.as_str(), chat.label_key.as_str()),
        ("tenant", "app.chat")
    );
}

#[tokio::test]
async fn a_denied_call_runs_none_of_its_body() {
    let h = start_app().await;
    let ann = who(&h, "ann").await;
    let log = Mutex::new(vec![]);
    let env = prod();
    // Called directly, not through a route.
    let r = deploy(&h.fs, &ann, &env, &log).await;
    // Ann may see neither the environment nor its project: 404.
    assert_eq!(code(&r), 404);
    assert!(log.lock().unwrap().is_empty());

    h.fs.permissions()
        .grant(
            &Principal::system(),
            SeeEnvironment,
            &web(),
            user(&ann),
            None,
        )
        .await
        .unwrap();
    let r = deploy(&h.fs, &ann, &env, &log).await;
    assert_eq!(code(&r), 403);
    assert!(log.lock().unwrap().is_empty());

    h.fs.permissions()
        .grant(&Principal::system(), Deploy, &web(), user(&ann), None)
        .await
        .unwrap();
    deploy(&h.fs, &ann, &env, &log).await.unwrap();
    assert_eq!(*log.lock().unwrap(), ["deployed web-prod"]);
}

#[tokio::test]
async fn the_macro_and_the_explicit_check_agree() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let system = Principal::system();
    let admin = who(&h, "admin").await;
    let ann = who(&h, "ann").await;
    let bo = who(&h, "bo").await;
    perms
        .grant(&system, Deploy, &prod(), user(&ann), None)
        .await
        .unwrap();
    perms
        .grant(&system, DeployProtected, &prod(), user(&bo), None)
        .await
        .unwrap();
    let log = Mutex::new(vec![]);
    let env = prod();
    for p in [&admin, &ann, &bo, &Principal::anonymous()] {
        let explicit = perms.allowed(p, Deploy, &env).await.unwrap();
        let by_macro = deploy(&h.fs, p, &env, &log).await.is_ok();
        assert_eq!(explicit, by_macro, "{:?}", p.user_id());

        let explicit = perms.allowed(p, DeployProtected, &env).await.unwrap();
        let mut tx = h.fs.begin().await.unwrap();
        let by_macro = deploy_protected(&mut tx, p, &env, &log).await.is_ok();
        tx.rollback().await.unwrap();
        assert_eq!(explicit, by_macro, "{:?}", p.user_id());
    }
    // Ann and the admin may deploy; only Bo may deploy the protected way.
    let r = Deployer { fs: h.fs.clone() }.run(&ann, &env).await;
    assert_eq!(code(&r), 200);

    // all() needs both, any() either. Only the admin can see the environment, so the others'
    // denials are 404s.
    for (p, all, any) in [(&ann, 404, 200), (&bo, 404, 200), (&admin, 403, 200)] {
        assert_eq!(code(&both(h.fs.clone(), p.clone(), env.clone()).await), all);
        assert_eq!(code(&either(&h.fs, p, &env).await), any);
    }
    perms
        .grant(&system, DeployProtected, &prod(), user(&ann), None)
        .await
        .unwrap();
    assert_eq!(
        code(&both(h.fs.clone(), ann.clone(), env.clone()).await),
        200
    );
    let r = either(&h.fs, &Principal::anonymous(), &env).await;
    assert_eq!(code(&r), 401);
}

#[tokio::test]
async fn handlers_check_too() {
    let h = start_app().await;
    let ann = who(&h, "ann").await;
    let state = || axum::extract::State(h.fs.clone());
    let theirs = web();
    let r = rename(state(), ann.clone(), theirs).await;
    assert!(matches!(r, Err(ApiError::Forbidden(_))), "{r:?}");
    let mine = Project {
        lead: ann.user_id(),
        ..web()
    };
    assert_eq!(rename(state(), ann, mine).await.unwrap(), "renamed");
}
