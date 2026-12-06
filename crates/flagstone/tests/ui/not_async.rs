use flagstone::permissions::requires;
use flagstone::{ApiResult, Flagstone, Principal};
include!("common.rs");

#[requires(permission = Deploy, principal = p, resource = env, authorizer = fs)]
fn deploy(fs: &Flagstone, p: &Principal, env: &Environment) -> ApiResult<()> {
    Ok(())
}

fn main() {}
