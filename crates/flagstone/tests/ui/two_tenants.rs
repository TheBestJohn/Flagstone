use flagstone::permissions::Resource;

#[derive(Resource)]
#[asset(type = "environment", tenant = "default")]
pub struct Environment {
    #[asset(tenant)]
    pub org: String,
    #[asset(id)]
    pub id: String,
}

fn main() {}
