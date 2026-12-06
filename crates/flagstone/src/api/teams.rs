//! The teams routes: HTTP over [`crate::teams::Teams`].

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Flagstone;
use crate::api::records::parse_id;
use crate::error::ApiResult;
use crate::principal::SignedIn;
use crate::teams::Team;

pub async fn list(State(s): State<Flagstone>, p: SignedIn) -> ApiResult<Json<Value>> {
    let teams = s.teams();
    Ok(Json(
        json!({ "teams": teams.list(&p).await?, "can_create": teams.may_create(&p) }),
    ))
}

#[derive(Deserialize)]
pub struct TeamIn {
    name: String,
}

pub async fn create(
    State(s): State<Flagstone>,
    p: SignedIn,
    Json(body): Json<TeamIn>,
) -> ApiResult<(StatusCode, Json<Team>)> {
    let team = s.teams().create(&p, &body.name).await?;
    Ok((StatusCode::CREATED, Json(team)))
}

pub async fn get(
    State(s): State<Flagstone>,
    Path(id): Path<String>,
    p: SignedIn,
) -> ApiResult<Json<Value>> {
    let (team, members) = s.teams().get(&p, parse_id(&id)?).await?;
    Ok(Json(json!({ "team": team, "members": members })))
}

pub async fn delete(
    State(s): State<Flagstone>,
    Path(id): Path<String>,
    p: SignedIn,
) -> ApiResult<StatusCode> {
    s.teams().delete(&p, parse_id(&id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct MemberIn {
    /// `user:<id>` or `user:<email>`.
    user: String,
    #[serde(default)]
    manager: bool,
}

pub async fn set_member(
    State(s): State<Flagstone>,
    Path(id): Path<String>,
    p: SignedIn,
    Json(body): Json<MemberIn>,
) -> ApiResult<StatusCode> {
    s.teams()
        .set_member(&p, parse_id(&id)?, &body.user, body.manager)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_member(
    State(s): State<Flagstone>,
    Path((id, user)): Path<(String, String)>,
    p: SignedIn,
) -> ApiResult<StatusCode> {
    s.teams()
        .remove_member(&p, parse_id(&id)?, parse_id(&user)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
