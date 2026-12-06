//! The file routes: HTTP over [`crate::files::Files`] and [`crate::records::Records::file`].

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::Flagstone;
use crate::api::records::parse_id;
use crate::error::ApiResult;
use crate::files::{Attachment, FileEntry};
use crate::principal::Principal;

/// The request's body is the file. It isn't held in memory, so `files.max_file_bytes` limits it,
/// not `server.max_body_bytes`.
pub async fn upload(
    State(s): State<Flagstone>,
    p: Principal,
    body: Body,
) -> ApiResult<(StatusCode, Json<FileEntry>)> {
    let entry = s.files()?.put(&p, body).await?;
    Ok((StatusCode::CREATED, Json(entry)))
}

#[derive(Deserialize)]
pub struct At {
    revision: Option<i32>,
}

pub async fn download(
    State(s): State<Flagstone>,
    Path((name, id, field, path)): Path<(String, String, String, String)>,
    Query(at): Query<At>,
    p: Principal,
) -> ApiResult<Response> {
    let found = s
        .records(&name)?
        .file(&p, parse_id(&id)?, at.revision, &field, &path)
        .await?;
    Ok(found.into_response())
}

impl IntoResponse for Attachment {
    fn into_response(self) -> Response {
        let kind = self
            .entry
            .content_type
            .as_deref()
            .and_then(|t| HeaderValue::from_str(t).ok())
            .unwrap_or(HeaderValue::from_static("application/octet-stream"));
        let etag = HeaderValue::from_str(&format!("\"{}\"", self.entry.sha256)).expect("hex");
        let fixed = HeaderValue::from_static;
        // The uploader chose the contents and the type, so it's never run as a page of this site.
        let headers = [
            (header::CONTENT_TYPE, kind),
            (header::CONTENT_LENGTH, HeaderValue::from(self.entry.size)),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, fixed("private, no-cache")),
            (header::CONTENT_DISPOSITION, fixed("attachment")),
            (header::X_CONTENT_TYPE_OPTIONS, fixed("nosniff")),
            (
                header::CONTENT_SECURITY_POLICY,
                fixed("default-src 'none'; sandbox"),
            ),
        ];
        (headers, self.into_body()).into_response()
    }
}
