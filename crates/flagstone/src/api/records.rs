//! The records routes: HTTP over [`crate::records::Records`].

use axum::extract::{FromRequestParts, RawPathParams, Request};
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, RequestPartsExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::Flagstone;
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::records::{ListQuery, Record};

/// Query parameters that aren't field filters.
const RESERVED: [&str; 6] = ["limit", "offset", "cursor", "sort", "share", "owner"];

pub fn parse_id(s: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| ApiError::NotFound)
}

fn respond(status: StatusCode, out: Record) -> Response {
    let etag = HeaderValue::from_str(&format!("\"{}\"", out.row.revision)).expect("digits");
    let mut r = (status, Json(out)).into_response();
    r.headers_mut().insert(header::ETAG, etag);
    r
}

fn if_match(headers: &HeaderMap) -> ApiResult<Option<i32>> {
    let Some(v) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let v = v
        .to_str()
        .map_err(|_| ApiError::bad("If-Match isn't readable"))?
        .trim();
    if v == "*" {
        return Ok(None);
    }
    let v = v.trim_start_matches("W/").trim_matches('"');
    v.parse()
        .map(Some)
        .map_err(|_| ApiError::bad("If-Match should be a revision, as the ETag gives it"))
}

#[derive(Serialize)]
struct FieldOut<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    required: bool,
    unique: bool,
    indexed: bool,
    searchable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    values: &'a Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<&'static str>,
    /// The collection this field's parent is in.
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<&'a str>,
}

/// The collections you have a part in (see [`Records::has_part`](crate::records::Records::has_part)), with their fields, your role on
/// all of each, and whether you may add to it. Someone signed in also gets the name and
/// description of each discoverable collection they have no part in; other collections aren't
/// listed.
/// Stands in front of every `/api/c/{collection}` route. To someone signed in with no part in the
/// collection it answers as for one that doesn't exist (404), or 403 when it's discoverable. To
/// anyone else with no part in it, it's 401, as it is for a collection that doesn't exist. The
/// caller is signed in first, so a bad token is a 401 either way.
pub(crate) async fn keep_out(
    State(fs): State<Flagstone>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let name = parts
        .extract::<RawPathParams>()
        .await
        .ok()
        .and_then(|params| {
            params
                .iter()
                .find(|(key, _)| *key == "collection")
                .map(|(_, value)| value.to_string())
        });
    if let Some(name) = name
        && let Err(e) = admit(&fs, &mut parts, &name).await
    {
        return e.into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

async fn admit(fs: &Flagstone, parts: &mut Parts, name: &str) -> ApiResult<()> {
    let p = Principal::from_request_parts(parts, fs).await?;
    let records = match fs.records(name) {
        Ok(records) => records,
        Err(_) if p.user.is_none() => return Err(ApiError::signed_out()),
        Err(e) => return Err(e),
    };
    if records.has_part(&p).await? {
        return Ok(());
    }
    if p.user.is_none() {
        return Err(ApiError::signed_out());
    }
    if records.collection().discoverable {
        return Err(ApiError::forbidden(format!("you have no access to {name}")));
    }
    Err(ApiError::NotFound)
}

pub async fn collections(State(s): State<Flagstone>, p: Principal) -> ApiResult<Json<Value>> {
    let mut out = vec![];
    for (name, c) in &s.config.collections {
        let records = s.records(name)?;
        let role = records.collection_role(&p).await?;
        let can_create = records.may_create(&p).await?;
        if role.is_none() && !can_create && !records.sees_a_record(&p).await? {
            // Signed-in people learn that a discoverable collection is there, and no more.
            if c.discoverable && p.user.is_some() {
                out.push(json!({
                    "name": name,
                    "description": c.description,
                    "role": null,
                    "can_create": false,
                }));
            }
            continue;
        }
        let fields: Vec<FieldOut> = c
            .fields
            .iter()
            .map(|(n, f)| FieldOut {
                name: n,
                kind: f.kind.name(),
                required: f.required,
                unique: f.unique,
                indexed: f.indexed,
                searchable: f.searchable,
                values: &f.values,
                items: f.items.map(|i| i.name()),
                parent: c.access.parents.get(n).map(|p| p.collection.as_str()),
            })
            .collect();
        out.push(json!({
            "name": name,
            "description": c.description,
            "fields": fields,
            "additional_fields": c.additional_fields,
            "revisions": c.revisions,
            "permissions": c.access.permissions,
            "role": role,
            "can_create": can_create,
        }));
    }
    Ok(Json(json!({ "collections": out })))
}

pub async fn list(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
    Query(params): Query<Vec<(String, String)>>,
) -> ApiResult<Json<Value>> {
    let page = s
        .records(&name)?
        .list(&p, &query(&p, &params, &[])?)
        .await?;
    Ok(Json(
        serde_json::to_value(page).map_err(anyhow::Error::from)?,
    ))
}

pub async fn search(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
    Query(params): Query<Vec<(String, String)>>,
) -> ApiResult<Json<Value>> {
    let text = params.iter().find(|(key, _)| key == "q");
    let text = text.map_or("", |(_, text)| text.as_str());
    let query = query(&p, &params, &["q"])?;
    let hits = s.records(&name)?.search(&p, text, &query).await?;
    Ok(Json(
        serde_json::to_value(hits).map_err(anyhow::Error::from)?,
    ))
}

/// `others` are parameters that aren't filters either.
fn query(p: &Principal, params: &[(String, String)], others: &[&str]) -> ApiResult<ListQuery> {
    let get = |k: &str| {
        params
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    };
    let number = |k: &str| -> ApiResult<Option<i64>> {
        get(k)
            .map(|v| {
                v.parse()
                    .map_err(|_| ApiError::bad(format!("{k} is a whole number")))
            })
            .transpose()
    };
    let owner = match get("owner") {
        None => None,
        Some("me") => Some(p.require_user()?.id),
        Some(other) => {
            Some(Uuid::parse_str(other).map_err(|_| ApiError::bad("owner is me or a user id"))?)
        }
    };
    Ok(ListQuery {
        filters: params
            .iter()
            .filter(|(k, _)| !RESERVED.contains(&k.as_str()) && !others.contains(&k.as_str()))
            .cloned()
            .collect(),
        owner,
        sort: get("sort").map(str::to_string),
        limit: number("limit")?,
        offset: number("offset")?,
        cursor: get("cursor").map(str::to_string),
    })
}

pub async fn create(
    State(s): State<Flagstone>,
    Path(name): Path<String>,
    p: Principal,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let rec = s.records(&name)?.create(&p, body).await?;
    let location = crate::oidc::public_url(&s.config, &format!("api/c/{name}/{}", rec.id()));
    let mut r = respond(StatusCode::CREATED, rec);
    r.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(location.as_str()).expect("a URL"),
    );
    Ok(r)
}

pub async fn get(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<Response> {
    let rec = s.records(&name)?.get(&p, parse_id(&id)?).await?;
    Ok(respond(StatusCode::OK, rec))
}

pub async fn replace(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let rec = s
        .records(&name)?
        .replace(&p, parse_id(&id)?, body, if_match(&headers)?)
        .await?;
    Ok(respond(StatusCode::OK, rec))
}

pub async fn patch(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let rec = s
        .records(&name)?
        .patch(&p, parse_id(&id)?, body, if_match(&headers)?)
        .await?;
    Ok(respond(StatusCode::OK, rec))
}

pub async fn delete(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    s.records(&name)?
        .delete(&p, parse_id(&id)?, if_match(&headers)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revisions(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let rows = s.records(&name)?.revisions(&p, parse_id(&id)?).await?;
    Ok(Json(json!({ "revisions": rows })))
}

pub async fn revision(
    State(s): State<Flagstone>,
    Path((name, id, n)): Path<(String, String, i32)>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let rev = s.records(&name)?.revision(&p, parse_id(&id)?, n).await?;
    Ok(Json(
        serde_json::to_value(rev).map_err(anyhow::Error::from)?,
    ))
}

pub async fn permissions(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
) -> ApiResult<Json<Value>> {
    let has = s.records(&name)?.permissions(&p, parse_id(&id)?).await?;
    Ok(Json(json!({ "permissions": has })))
}

#[derive(Deserialize)]
pub struct OwnerIn {
    user_id: Uuid,
}

pub async fn transfer(
    State(s): State<Flagstone>,
    Path((name, id)): Path<(String, String)>,
    p: Principal,
    Json(body): Json<OwnerIn>,
) -> ApiResult<Response> {
    let rec = s
        .records(&name)?
        .transfer(&p, parse_id(&id)?, body.user_id)
        .await?;
    Ok(respond(StatusCode::OK, rec))
}
