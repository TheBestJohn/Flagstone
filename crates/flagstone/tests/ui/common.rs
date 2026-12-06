// Shared by the compile-fail cases: a resource and a permission that do compile.
use flagstone::permissions::{Resource, permission};

#[derive(Resource)]
#[asset(type = "environment", tenant = "default")]
pub struct Environment {
    #[asset(id)]
    pub id: String,
}

#[permission(name = "environment.deploy", resource = Environment)]
pub struct Deploy;
