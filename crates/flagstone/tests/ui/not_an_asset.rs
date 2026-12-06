use flagstone::permissions::permission;

pub struct Environment;

#[permission(name = "environment.deploy", resource = Environment)]
pub struct Deploy;

fn main() {}
