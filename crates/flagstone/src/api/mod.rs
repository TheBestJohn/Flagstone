//! The REST API's routes, in parts that can be mounted separately: see
//! [`Flagstone::router`](crate::Flagstone::router) and the routers beside it.
//!
//! # Signing in from an app
//!
//! 1. The app makes a PKCE pair: a random `verifier` of 43-128 characters, and
//!    `challenge = base64url(sha256(verifier))`, and keeps the verifier with that browser's session.
//! 2. It sends the browser to
//!    `GET /auth/login?redirect_to=<an allowed URL>&code_challenge=<challenge>[&provider=<id>]`.
//! 3. Flagstone signs the person in with the provider and sends them back to
//!    `redirect_to?fs_code=<code>`, or `?fs_error=` with `access_denied`, `sign_in_failed`,
//!    `account_disabled` or `provider_error`.
//! 4. The app swaps the code, once and within 60 seconds, for a session:
//!    `POST /auth/exchange` with `{"code", "code_verifier"}` gives `{"token": "fss_...", ...}`.
//! 5. It sends `Authorization: Bearer fss_...` from then on. `GET /auth/me` says who that is;
//!    `POST /auth/logout` ends the session.
//!
//! Pages on Flagstone's own origin can use a cookie instead: see [`crate::browser`].
//!
//! # Routes
//!
//! | Route | Does |
//! | --- | --- |
//! | `GET /healthz`, `/readyz`, `/metrics` | See [`crate::health`] |
//! | `GET /api/collections` | The collections you have a part in (a role on all of it, leave to add to it, or a record you can read), with their fields, your role on each (`null` where you have none), and `can_create`. Someone signed in also gets the name and description of each `discoverable` collection |
//! | `GET /api/c/{c}` | List, with `?field=value` filters, `owner=me` or `owner=<user id>`, `sort` (`created_at`, `updated_at`, `revision` or a single-value field; `-` for descending; default `-updated_at`), `limit` (1 to 200, default 50), and `cursor` or `offset` (up to 100000), not both |
//! | `GET /api/c/{c}/search?q=` | Search for 1 to 500 characters, with `limit` (1 to 50, default 20) and `offset` (up to 10000); 400 for a collection with no `searchable` field. See [`crate::search`] |
//! | `POST /api/c/{c}` | Create. Gives back 201 with `Location` and `ETag` |
//! | `GET`, `PUT`, `PATCH`, `DELETE /api/c/{c}/{id}` | Read, replace, merge-patch (RFC 7386), delete |
//! | `GET /api/c/{c}/{id}/revisions[/{n}]` | The history, and one revision's data. With `revisions = false`, 400 for the history and 404 for a revision |
//! | `POST /api/files`; `GET /api/c/{c}/{id}/files/{field}/{path}[?revision=n]` | Upload a file; read one a record lists |
//! | `POST /api/c/{c}/{id}/owner` | `{"user_id"}`: hand the record to someone active. Needs owner on it; 400 where the collection's `creator` isn't `owner` |
//! | `GET`, `POST .../grants`, `.../links`; `DELETE .../grants/{grant}`, `.../links/{link}` | Grants and share links, on a record or (on `/api/c/{c}`) the whole collection. A deleted link is revoked, and still listed |
//! | `GET /api/c/{c}/{id}/permissions` | Your permissions on the record |
//! | `/api/teams`, `/api/teams/{id}/members` | Teams; see [`crate::teams`] |
//! | `GET /api/permissions` | The resource types and permissions your app declared, with translation keys; see [`crate::permissions`] |
//! | `POST /api/permissions/check` | `{"resource": {"tenant", "type", "id"}, "permissions": [...]}` (1 to 50): which of them you have on it now, as `{"resource", "permissions": {"<id>": true}}`, not cached. 401 signed out; 404 if it doesn't exist or you can't see it; 400 for an unknown permission, one for another type, or a type without a resolver |
//! | `/admin/users`, `/admin/service-accounts`, `/admin/api-keys`, `/admin/groups`, `/admin/sessions`, `/admin/audit`, `/admin/jobs/failed`, and with the `accounts` feature `/admin/invites` | Administration, for Flagstone admins only |
//!
//! Every answer with one record (reading, creating, replacing, patching, handing over) carries
//! `ETag: "<revision>"`; lists, searches and revisions don't. Send it back as `If-Match` on `PUT`,
//! `PATCH` or `DELETE`, and a change made in between gets a 412. A weak `W/"<revision>"` works too,
//! and `If-Match: *` is ignored. Lists page with `next_cursor`, which stays correct while records
//! come and go.
//!
//! A collection you have no part in answers every `/api/c/{c}` route as one that doesn't exist:
//! 404 when you're signed in, 401 when you aren't. A `discoverable` one answers someone signed in
//! 403 instead (see [`Collection::discoverable`](crate::config::Collection#structfield.discoverable)).
//!
//! Errors are `{"error": {"code", "message"}}`, with `fields: [{field, message}]` on a 422 and
//! `revision` on a 412: see [`ApiError`](crate::ApiError) for every code.

pub mod admin;
pub mod auth;
pub mod files;
pub mod permissions;
pub mod records;
pub mod sharing;
pub mod teams;

use axum::Router;
use axum::routing::{delete, get, post};

use crate::Flagstone;

/// Everything: sign-in, collections, admin and health.
pub fn routes() -> Router<Flagstone> {
    crate::health::routes()
        .merge(auth_routes())
        .merge(collection_routes())
        .merge(admin::routes())
}

/// `/auth`: signing in, the session, signing out.
pub fn auth_routes() -> Router<Flagstone> {
    let routes = Router::new()
        .route("/auth/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .route("/auth/exchange", post(auth::exchange))
        .route("/auth/me", get(auth::me))
        .route("/auth/logout", post(auth::logout));
    #[cfg(feature = "accounts")]
    let routes = routes.merge(crate::accounts::routes());
    routes
}

/// `/api`: collections, records, files, grants, share links, teams and permissions.
pub fn collection_routes() -> Router<Flagstone> {
    Router::new()
        .route("/api/collections", get(records::collections))
        .route("/api/permissions", get(permissions::definitions))
        .route("/api/permissions/check", post(permissions::check))
        .route("/api/files", post(files::upload))
        .route("/api/teams", get(teams::list).post(teams::create))
        .route("/api/teams/{id}", get(teams::get).delete(teams::delete))
        .route(
            "/api/teams/{id}/members",
            axum::routing::put(teams::set_member),
        )
        .route(
            "/api/teams/{id}/members/{user}",
            delete(teams::remove_member),
        )
        .route(
            "/api/c/{collection}/{id}/permissions",
            get(records::permissions),
        )
        .route(
            "/api/c/{collection}/{id}/files/{field}/{*path}",
            get(files::download),
        )
        .route(
            "/api/c/{collection}",
            get(records::list).post(records::create),
        )
        .route("/api/c/{collection}/search", get(records::search))
        .route(
            "/api/c/{collection}/grants",
            get(sharing::collection_grants).post(sharing::add_collection_grant),
        )
        .route(
            "/api/c/{collection}/grants/{grant}",
            delete(sharing::remove_collection_grant),
        )
        .route(
            "/api/c/{collection}/links",
            get(sharing::collection_links).post(sharing::add_collection_link),
        )
        .route(
            "/api/c/{collection}/links/{link}",
            delete(sharing::revoke_collection_link),
        )
        .route(
            "/api/c/{collection}/{id}",
            get(records::get)
                .put(records::replace)
                .patch(records::patch)
                .delete(records::delete),
        )
        .route(
            "/api/c/{collection}/{id}/revisions",
            get(records::revisions),
        )
        .route(
            "/api/c/{collection}/{id}/revisions/{n}",
            get(records::revision),
        )
        .route("/api/c/{collection}/{id}/owner", post(records::transfer))
        .route(
            "/api/c/{collection}/{id}/grants",
            get(sharing::record_grants).post(sharing::add_record_grant),
        )
        .route(
            "/api/c/{collection}/{id}/grants/{grant}",
            delete(sharing::remove_record_grant),
        )
        .route(
            "/api/c/{collection}/{id}/links",
            get(sharing::record_links).post(sharing::add_record_link),
        )
        .route(
            "/api/c/{collection}/{id}/links/{link}",
            delete(sharing::revoke_record_link),
        )
}
