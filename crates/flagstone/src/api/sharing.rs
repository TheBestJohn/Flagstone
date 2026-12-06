//! The grants and share link routes: HTTP over [`crate::sharing::Sharing`].

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::Flagstone;
use crate::api::records::parse_id;
use crate::error::ApiResult;
use crate::principal::Principal;
use crate::sharing::{CreatedLink, Grant, NewGrant, NewLink};

pub async fn collection_grants(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let grants = s.records(&name)?.collection_sharing().grants(&p).await?;
    Ok(Json(json!({ "grants": grants })))
}
pub async fn add_collection_grant(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
    Json(body): Json<NewGrant>,
) -> ApiResult<(StatusCode, Json<Grant>)> {
    let grant = s
        .records(&name)?
        .collection_sharing()
        .grant(&p, &body)
        .await?;
    Ok((StatusCode::CREATED, Json(grant)))
}
pub async fn remove_collection_grant(
    State(s): State<Flagstone>,
    Path((name, item)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<StatusCode> {
    s.records(&name)?
        .collection_sharing()
        .remove_grant(&p, parse_id(&item)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn collection_links(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let links = s.records(&name)?.collection_sharing().links(&p).await?;
    Ok(Json(json!({ "links": links })))
}
pub async fn add_collection_link(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
    Json(body): Json<NewLink>,
) -> ApiResult<(StatusCode, Json<CreatedLink>)> {
    let link = s
        .records(&name)?
        .collection_sharing()
        .add_link(&p, &body)
        .await?;
    Ok((StatusCode::CREATED, Json(link)))
}
pub async fn revoke_collection_link(
    State(s): State<Flagstone>,
    Path((name, item)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<StatusCode> {
    s.records(&name)?
        .collection_sharing()
        .revoke_link(&p, parse_id(&item)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn record_grants(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let grants = s.records(&name)?.sharing(parse_id(&id)?).grants(&p).await?;
    Ok(Json(json!({ "grants": grants })))
}
pub async fn add_record_grant(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
    Json(body): Json<NewGrant>,
) -> ApiResult<(StatusCode, Json<Grant>)> {
    let grant = s
        .records(&name)?
        .sharing(parse_id(&id)?)
        .grant(&p, &body)
        .await?;
    Ok((StatusCode::CREATED, Json(grant)))
}
pub async fn remove_record_grant(
    State(s): State<Flagstone>,
    Path((name, id, item)): Path<(String, String, String)>,
    p: Principal,
) -> ApiResult<StatusCode> {
    s.records(&name)?
        .sharing(parse_id(&id)?)
        .remove_grant(&p, parse_id(&item)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn record_links(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let links = s.records(&name)?.sharing(parse_id(&id)?).links(&p).await?;
    Ok(Json(json!({ "links": links })))
}
pub async fn add_record_link(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
    Json(body): Json<NewLink>,
) -> ApiResult<(StatusCode, Json<CreatedLink>)> {
    let link = s
        .records(&name)?
        .sharing(parse_id(&id)?)
        .add_link(&p, &body)
        .await?;
    Ok((StatusCode::CREATED, Json(link)))
}
pub async fn revoke_record_link(
    State(s): State<Flagstone>,
    Path((name, id, item)): Path<(String, String, String)>,
    p: Principal,
) -> ApiResult<StatusCode> {
    s.records(&name)?
        .sharing(parse_id(&id)?)
        .revoke_link(&p, parse_id(&item)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
