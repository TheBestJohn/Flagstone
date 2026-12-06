//! Every error the API returns: `{"error": {"code": "...", "message": "..."}}`, with `fields` on a
//! 422 and `revision` on a 412. A 429 also has a `Retry-After` header.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;

#[derive(Debug, Clone, Serialize)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

/// An error, and the status and `code` it answers with.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// 400, `bad_request`.
    #[error("{0}")]
    BadRequest(String),
    /// 401, `unauthorized`.
    #[error("{0}")]
    Unauthorized(String),
    /// 403, `forbidden`.
    #[error("{0}")]
    Forbidden(String),
    /// 404, `not_found`. Also what you get for something you may not see.
    #[error("not found")]
    NotFound,
    /// 409, `conflict`.
    #[error("{0}")]
    Conflict(String),
    /// 412, `revision_mismatch`, with the record's current `revision`.
    #[error("the record has changed since revision {0}")]
    PreconditionFailed(i32),
    /// 503, `unavailable`.
    #[error("{0}")]
    Unavailable(String),
    /// 413, `too_large`.
    #[error("the file is over the limit of {0} bytes")]
    TooLarge(u64),
    /// 429, `too_many`: over a limit, with how many seconds until it's worth trying again
    /// (`Retry-After`).
    #[error("too many requests; try again in {0} seconds")]
    TooMany(u64),
    /// 422, `invalid`, with the `fields` that are wrong.
    #[error("the record doesn't match its collection")]
    Invalid(Vec<FieldError>),
    /// 500, `internal`. The message is logged, not sent.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        ApiError::BadRequest(msg.into())
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        ApiError::Forbidden(msg.into())
    }
    pub fn signed_out() -> Self {
        ApiError::Unauthorized("sign in first".into())
    }

    fn parts(&self) -> (StatusCode, &'static str) {
        match self {
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            ApiError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            ApiError::PreconditionFailed(_) => {
                (StatusCode::PRECONDITION_FAILED, "revision_mismatch")
            }
            ApiError::Invalid(_) => (StatusCode::UNPROCESSABLE_ENTITY, "invalid"),
            ApiError::TooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            ApiError::TooMany(_) => (StatusCode::TOO_MANY_REQUESTS, "too_many"),
            ApiError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e
            && db.code().as_deref() == Some("23505")
        {
            let what = db
                .constraint()
                .and_then(|c| c.strip_suffix("__uniq"))
                .and_then(|c| c.rsplit_once("__"))
                .map(|(_, field)| format!("another record already has this {field}"))
                .unwrap_or_else(|| "that already exists".into());
            return ApiError::Conflict(what);
        }
        ApiError::Internal(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.parts();
        let message = match &self {
            ApiError::Internal(e) => {
                tracing::error!(error = format!("{e:#}"), "request failed");
                "something went wrong on the server".to_string()
            }
            other => other.to_string(),
        };
        let mut body = json!({ "error": { "code": code, "message": message } });
        if let ApiError::Invalid(fields) = &self {
            body["error"]["fields"] = json!(fields);
        }
        if let ApiError::PreconditionFailed(rev) = &self {
            body["error"]["revision"] = json!(rev);
        }
        let mut response = (status, Json(body)).into_response();
        if let ApiError::TooMany(seconds) = &self {
            let headers = response.headers_mut();
            headers.insert(header::RETRY_AFTER, HeaderValue::from(*seconds));
        }
        response
    }
}
