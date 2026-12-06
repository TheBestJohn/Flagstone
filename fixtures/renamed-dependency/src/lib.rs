//! Flagstone's macros, with the dependency renamed to `auth_store`, and reached through a
//! re-export with `crate = "..."`. That this compiles is most of the test.

use auth_store::permissions::{Resource, permission, requires};
use auth_store::{ApiResult, Flagstone, Principal, Tx};

#[derive(Resource)]
#[asset(type = "project")]
pub struct Project {
    #[asset(tenant)]
    pub org: String,
    #[asset(id)]
    pub id: i64,
}

#[derive(Resource)]
#[asset(type = "environment", view = SeeEnvironment)]
pub struct Environment {
    #[asset(tenant)]
    pub org: String,
    #[asset(id)]
    pub id: String,
    #[asset(parent = Project)]
    pub project: i64,
}

#[permission(name = "environment.see", resource = Environment, inherit_from = [Project])]
pub struct SeeEnvironment;

#[permission(name = "environment.deploy", resource = Environment, delegated_by = SeeEnvironment, inherit_from = [Project])]
pub struct Deploy;

#[requires(permission = Deploy, principal = actor, resource = env, authorizer = fs)]
pub async fn deploy(fs: &Flagstone, actor: &Principal, env: &Environment) -> ApiResult<()> {
    Ok(())
}

#[requires(permission = any(Deploy, SeeEnvironment), principal = actor, resource = env, authorizer = tx)]
pub async fn look(tx: &mut Tx, actor: &Principal, env: &Environment) -> ApiResult<()> {
    Ok(())
}

/// Flagstone reached through a re-export, which Cargo.toml doesn't show.
pub mod platform {
    pub use auth_store as auth;
}

pub mod through_reexport {
    use crate::platform::auth::permissions::{Resource, permission, requires};
    use crate::platform::auth::{ApiResult, Flagstone, Principal};

    #[derive(Resource)]
    #[asset(crate = "crate::platform::auth", type = "note", tenant = "default")]
    pub struct Note(#[asset(id)] pub u64);

    #[permission(crate = "crate::platform::auth", name = "note.edit", resource = Note)]
    pub struct Edit;

    #[requires(crate = "crate::platform::auth", permission = Edit, principal = p, resource = note, authorizer = fs)]
    pub async fn edit(fs: &Flagstone, p: &Principal, note: &Note) -> ApiResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_store::permissions::{Asset, Permission, ResourceRef};

    #[test]
    fn renamed() {
        let env = Environment {
            org: "acme".into(),
            id: "web-prod".into(),
            project: 7,
        };
        assert_eq!(
            env.reference(),
            ResourceRef::new("acme", "environment", "web-prod")
        );
        assert_eq!(env.parent(), Some(ResourceRef::new("acme", "project", "7")));
        assert_eq!(
            Environment::resource_type().view.as_deref(),
            Some("environment.see")
        );
        let d = Deploy::definition();
        assert_eq!(
            (Deploy::ID, d.resource.as_str()),
            ("environment.deploy", "environment")
        );
        assert_eq!(d.inherit_from, ["project"]);
        assert_eq!(d.delegated_by.as_deref(), Some("environment.see"));
    }

    #[test]
    fn through_a_reexport() {
        use through_reexport::{Edit, Note};
        assert_eq!(
            Note(3).reference(),
            ResourceRef::new("default", "note", "3")
        );
        assert_eq!(Edit::definition().resource, "note");
    }
}
