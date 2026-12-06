//! The permissions routes: what's declared, and what someone may do on one resource.

mod support;

use flagstone::Principal;
use flagstone::permissions::{
    Grantee, PermissionDef, Resolved, Resolver, ResourceRef, ResourceType, Tenant,
};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use sqlx::PgConnection;
use support::*;
use uuid::Uuid;

/// Conversations `general` and `secret` exist; no others do.
struct Conversations;

impl Resolver for Conversations {
    fn resolve<'a>(
        &'a self,
        _conn: &'a mut PgConnection,
        r: &'a ResourceRef,
    ) -> BoxFuture<'a, anyhow::Result<Option<Resolved>>> {
        let exists = ["general", "secret"].contains(&r.id.as_str());
        Box::pin(async move { Ok(exists.then(Resolved::default)) })
    }
}

fn declare(b: flagstone::Builder) -> flagstone::Builder {
    b.resource_type(
        ResourceType::new("conversation")
            .view("conversation.read")
            .resolver(Conversations),
    )
    .resource_type(ResourceType::new("project"))
    .permission(PermissionDef::new("conversation.read", "conversation"))
    .permission(
        PermissionDef::new("conversation.chat", "conversation")
            .delegated_by("conversation.moderate")
            .description("Post a message"),
    )
    .permission(PermissionDef::new("conversation.moderate", "conversation").owner_implies(true))
    .permission(PermissionDef::new("project.deploy", "project"))
    .permission(PermissionDef::new("application.chat", "tenant").label_key("app.chat"))
}

async fn start_app() -> Harness {
    start_host(COLLECTIONS, "", None, "", declare, |fs| fs.router()).await
}

async fn signed_in(h: &Harness, name: &str) -> (String, Principal) {
    let token = h.sign_in(person(name, &[])).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    let id: Uuid = me["user"]["id"].as_str().unwrap().parse().unwrap();
    (token, h.fs.principal_for(id).await.unwrap().unwrap())
}

fn conversation(id: &str) -> ResourceRef {
    ResourceRef::new("acme", "conversation", id)
}

async fn check(h: &Harness, token: Option<&str>, resource: Value, permissions: &[&str]) -> Resp {
    h.post(
        "/api/permissions/check",
        token,
        json!({"resource": resource, "permissions": permissions}),
    )
    .await
}

fn reference(tenant: &str, kind: &str, id: &str) -> Value {
    json!({"tenant": tenant, "type": kind, "id": id})
}

#[tokio::test]
async fn definitions_are_for_people_signed_in_and_show_no_policy() {
    let h = start_app().await;
    assert_eq!(h.get("/api/permissions", None).await.status, 401);
    let (token, _) = signed_in(&h, "ann").await;
    let body = h.get("/api/permissions", Some(&token)).await.ok(200);
    let types: Vec<&str> = body["resource_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["conversation", "project", "tenant"]);
    let chat = body["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "conversation.chat")
        .unwrap();
    assert_eq!(
        *chat,
        json!({
            "id": "conversation.chat",
            "resource_type": "conversation",
            "label_key": "flagstone.permissions.conversation.chat.label",
            "description_key": "flagstone.permissions.conversation.chat.description",
        })
    );
    let app_chat = body["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "application.chat")
        .unwrap();
    assert_eq!(app_chat["label_key"], "app.chat");
}

#[tokio::test]
async fn checking_what_you_may_do() {
    let h = start_app().await;
    let perms = h.fs.permissions();
    let system = Principal::system();
    let (token, ann) = signed_in(&h, "ann").await;
    let grant = |permission: &'static str, id: &'static str| {
        let ann = Grantee::User(ann.user_id().unwrap());
        let perms = h.fs.permissions();
        let system = system.clone();
        async move {
            let r = conversation(id);
            let looked = Ref(r);
            perms
                .grant(&system, permission, &looked, ann, None)
                .await
                .unwrap();
        }
    };
    let general = reference("acme", "conversation", "general");
    let asked = &["conversation.chat", "conversation.read"];

    // Not signed in.
    assert_eq!(check(&h, None, general.clone(), asked).await.status, 401);
    // Can't see it, doesn't exist: the same answer.
    let hidden = check(&h, Some(&token), general.clone(), asked).await;
    let missing = check(
        &h,
        Some(&token),
        reference("acme", "conversation", "nowhere"),
        asked,
    )
    .await;
    assert_eq!(
        (hidden.status.as_u16(), missing.status.as_u16()),
        (404, 404)
    );
    assert_eq!(hidden.body, missing.body);

    grant("conversation.read", "general").await;
    let r = check(&h, Some(&token), general.clone(), asked).await;
    assert_eq!(r.headers["cache-control"], "no-store");
    let body = r.ok(200);
    assert_eq!(
        body["permissions"],
        json!({"conversation.chat": false, "conversation.read": true})
    );
    grant("conversation.chat", "general").await;
    let body = check(&h, Some(&token), general.clone(), asked)
        .await
        .ok(200);
    assert_eq!(
        body["permissions"],
        json!({"conversation.chat": true, "conversation.read": true})
    );
    // The same id in another tenant is another conversation.
    let elsewhere = check(
        &h,
        Some(&token),
        reference("globex", "conversation", "general"),
        asked,
    )
    .await;
    assert_eq!(elsewhere.status, 404);

    // A whole tenant needs no resolver.
    perms
        .grant(
            &system,
            "application.chat",
            &Tenant("acme".into()),
            Grantee::User(ann.user_id().unwrap()),
            None,
        )
        .await
        .unwrap();
    let body = check(
        &h,
        Some(&token),
        reference("acme", "tenant", "acme"),
        &["application.chat"],
    )
    .await
    .ok(200);
    assert_eq!(body["permissions"]["application.chat"], true);

    // Nothing previewed is audited.
    let audited: i64 =
        sqlx::query_scalar("select count(*) from audit where action = 'permission.denied'")
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert_eq!(audited, 0);
}

#[tokio::test]
async fn questions_that_dont_make_sense_are_400s() {
    let h = start_app().await;
    let (token, _) = signed_in(&h, "ann").await;
    let general = reference("acme", "conversation", "general");
    for (resource, asked) in [
        (general.clone(), vec!["conversation.delete"]),
        (general.clone(), vec!["project.deploy"]),
        (general.clone(), vec![]),
        (reference("acme", "folder", "x"), vec!["conversation.read"]),
        // Projects have no resolver, so they can't be looked up from a request.
        (reference("acme", "project", "web"), vec!["project.deploy"]),
        (
            reference("acme", "tenant", "globex"),
            vec!["application.chat"],
        ),
    ] {
        let r = check(&h, Some(&token), resource.clone(), &asked).await;
        assert_eq!(r.status, 400, "{resource} {asked:?}: {}", r.body);
    }
}

/// A resource given by reference, for granting in tests.
struct Ref(ResourceRef);

impl flagstone::permissions::Resource for Ref {
    fn reference(&self) -> ResourceRef {
        self.0.clone()
    }
}
