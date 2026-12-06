use flagstone::permissions::requires;
use flagstone::{ApiResult, Flagstone, Principal};
include!("common.rs");

#[requires(permission = [Deploy, Deploy], principal = p, resource = env, authorizer = fs)]
async fn deploy(fs: &Flagstone, p: &Principal, env: &Environment) -> ApiResult<()> {
    Ok(())
}

fn main() {}
