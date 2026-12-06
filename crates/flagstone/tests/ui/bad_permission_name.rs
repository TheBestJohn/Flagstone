use flagstone::permissions::permission;

#[permission(name = "deploy", resource = "environment")]
pub struct Deploy;

fn main() {}
