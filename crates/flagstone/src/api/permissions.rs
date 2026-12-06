//! The permissions routes: what the application declared, and what you may do on one of its
//! resources. See [`crate::permissions`].

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::Flagstone;
use crate::api::auth::no_store;
use crate::error::ApiResult;
use crate::permissions::ResourceRef;
use crate::principal::SignedIn;

/// `GET /api/permissions`: the declared resource types and permissions, with their translation
/// keys, for building pages. It doesn't show who has what, or how they're decided.
pub async fn definitions(State(fs): State<Flagstone>, _p: SignedIn) -> ApiResult<Response> {
    let perms = fs.permissions();
    let types: Vec<_> = perms
        .resource_types()
        .map(|t| json!({"type": t.name, "label_key": t.label_key}))
        .collect();
    let permissions: Vec<_> = perms
        .definitions()
        .map(|d| {
            json!({"id": d.id, "resource_type": d.resource, "label_key": d.label_key,
                   "description_key": d.description_key})
        })
        .collect();
    Ok(Json(json!({"resource_types": types, "permissions": permissions})).into_response())
}

#[derive(Deserialize)]
pub struct CheckIn {
    resource: ResourceRef,
    permissions: Vec<String>,
}

/// `POST /api/permissions/check`: which of some permissions you have on one resource, right now.
pub async fn check(
    State(fs): State<Flagstone>,
    p: SignedIn,
    Json(body): Json<CheckIn>,
) -> ApiResult<Response> {
    let answers = fs
        .permissions()
        .preview(&p, &body.resource, &body.permissions)
        .await?;
    Ok(no_store(
        Json(json!({"resource": body.resource, "permissions": answers})).into_response(),
    ))
}
