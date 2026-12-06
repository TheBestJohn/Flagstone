use flagstone::permissions::Resource;

#[derive(Resource)]
#[asset(type = "environment", tenant = "default")]
pub struct Environment {
    pub id: String,
}

fn main() {}
