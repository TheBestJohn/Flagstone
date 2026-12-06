//! Cookie sessions, for a host whose own pages are on Flagstone's origin. The browser never holds
//! a token its scripts can read. They sign in through an `[[oidc]]` provider only: Flagstone's own
//! accounts and passkeys give back bearer tokens, not cookies.
//!
//! 1. A page links to `/auth/browser/login?next=/where/to/return`. The PKCE verifier goes in a
//!    short-lived cookie, so only the browser that started a sign-in can finish it.
//! 2. After the provider, `/auth/browser/done` swaps the code for a session, in an `HttpOnly`
//!    cookie, and returns to `next` (with `?sign_in_error=<reason>` if it failed).
//! 3. Handlers take [`Browser`]. `POST /auth/browser/logout` signs out.
//!
//! Browsers send cookies with requests that other sites make, so [`Browser`] only lets a cookie
//! change something when the request came from `server.public_url`'s origin. A request with
//! `Authorization` is treated as [`Principal`] treats it, and its cookies are ignored.

use axum::Router;
use axum::extract::{FromRef, FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use url::Url;

use crate::Flagstone;
use crate::api::auth;
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::oidc::public_url;
use crate::principal::{self, Principal, Via};
use crate::tokens;

const SESSION: &str = "session";
const FLOW: &str = "flow";
const FLOW_SECONDS: i64 = 600;

pub(crate) fn routes() -> Router<Flagstone> {
    Router::new()
        .route("/auth/browser/login", get(login))
        .route("/auth/browser/done", get(done))
        .route("/auth/browser/logout", post(logout))
}

fn secure(config: &Config) -> bool {
    config.server.public_url.scheme() == "https"
}

/// `<cookie_prefix>_<name>`. Over HTTPS, `__Host-` stops other hosts on the domain setting the
/// cookie. Browsers don't keep cookies apart by port, so two apps on one host need different prefixes.
fn cookie_name(config: &Config, name: &str) -> String {
    let prefix = &config.server.cookie_prefix;
    if secure(config) {
        format!("__Host-{prefix}_{name}")
    } else {
        format!("{prefix}_{name}")
    }
}

/// A cookie for this origin only. `Lax`, because the browser comes back from the provider's site.
fn cookie(config: &Config, name: &str, value: &str, seconds: i64) -> HeaderValue {
    let name = cookie_name(config, name);
    let secure = if secure(config) { "; Secure" } else { "" };
    let text = format!("{name}={value}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Lax{secure}");
    HeaderValue::from_str(&text).expect("cookie values are base64url")
}

fn read_cookie<'a>(config: &Config, headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let name = cookie_name(config, name);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, v)| *n == name && !v.is_empty())
        .map(|(_, v)| v)
}

/// Where to return to: a path on this origin, as a full URL. A relative one could be read as
/// another host's (`//host`), even after it's been checked.
fn local(config: &Config, next: &str) -> Option<Url> {
    let base = &config.server.public_url;
    let url = base.join(next).ok()?;
    (next.starts_with('/') && url.origin() == base.origin()).then_some(url)
}

fn home(config: &Config) -> Url {
    local(config, "/").expect("a root path joins")
}

fn same_origin(config: &Config, headers: &HeaderMap) -> bool {
    let text = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or(""));
    match text("origin") {
        Some(origin) => origin == config.server.public_url.origin().ascii_serialization(),
        None => text("sec-fetch-site") == Some("same-origin"),
    }
}

fn cross_site() -> ApiError {
    ApiError::forbidden("this request has to come from the site's own pages")
}

/// Who a browser's request is from, by its session cookie, or by `Authorization` if it has one.
/// No cookie is an anonymous principal; one that isn't valid any more is a 401. A change that
/// doesn't come from the site's own pages is a 403.
#[derive(Debug, Clone)]
pub struct Browser(pub Principal);

impl std::ops::Deref for Browser {
    type Target = Principal;
    fn deref(&self) -> &Principal {
        &self.0
    }
}

impl<S> FromRequestParts<S> for Browser
where
    S: Send + Sync,
    Flagstone: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(Browser(Principal::from_request_parts(parts, state).await?));
        }
        let fs = &Flagstone::from_ref(state);
        let reads = [Method::GET, Method::HEAD, Method::OPTIONS];
        if !reads.contains(&parts.method) && !same_origin(&fs.config, &parts.headers) {
            return Err(cross_site());
        }
        let ip = principal::client_ip(parts, fs.config.server.trust_proxy);
        let share = principal::share_token(parts);
        let session = session_cookie(fs, &parts.headers);
        fs.authenticate(session, share.as_deref(), ip)
            .await
            .map(Browser)
    }
}

/// Only sessions: an API key put in the cookie doesn't count.
fn session_cookie<'a>(fs: &Flagstone, headers: &'a HeaderMap) -> Option<&'a str> {
    read_cookie(&fs.config, headers, SESSION).filter(|t| t.starts_with(tokens::SESSION))
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
    provider: Option<String>,
}

async fn login(State(s): State<Flagstone>, Query(q): Query<LoginQuery>) -> ApiResult<Response> {
    let next = q.next.as_deref().unwrap_or("/");
    if next.len() > 1500 || local(&s.config, next).is_none() {
        return Err(ApiError::bad("next should be a path on this site"));
    }
    let verifier = tokens::new("fsv");
    let target = public_url(&s.config, "auth/browser/done");
    let challenge = tokens::s256(&verifier);
    let mut out = auth::start(&s, q.provider.as_deref(), &target, &challenge).await?;
    let flow = format!("{verifier}.{}", URL_SAFE_NO_PAD.encode(next));
    out.headers_mut().append(
        header::SET_COOKIE,
        cookie(&s.config, FLOW, &flow, FLOW_SECONDS),
    );
    Ok(out)
}

#[derive(Deserialize)]
struct DoneQuery {
    fs_code: Option<String>,
    fs_error: Option<String>,
}

async fn done(
    State(s): State<Flagstone>,
    headers: HeaderMap,
    Query(q): Query<DoneQuery>,
) -> ApiResult<Response> {
    let flow = read_cookie(&s.config, &headers, FLOW).and_then(|v| {
        let (verifier, next) = v.split_once('.')?;
        let next = String::from_utf8(URL_SAFE_NO_PAD.decode(next).ok()?).ok()?;
        Some((verifier.to_string(), local(&s.config, &next)?))
    });
    // Anyone can send a browser here. Without its own sign-in under way, nothing changes.
    let Some((verifier, mut next)) = flow else {
        return Ok(failed(home(&s.config), "expired"));
    };
    let result = match (&q.fs_code, &q.fs_error) {
        (Some(code), None) => auth::redeem(&s, code, &verifier, &headers).await,
        (_, error) => {
            let known = ["access_denied", "account_disabled", "sign_in_failed"];
            let reason = known.iter().find(|k| error.as_deref() == Some(**k));
            next = failed_url(next, reason.unwrap_or(&"provider_error"));
            return Ok(finish(&s.config, next, None));
        }
    };
    match result {
        Ok(session) => {
            let seconds = (session.expires_at - jiff::Timestamp::now()).as_secs();
            let session = cookie(&s.config, SESSION, &session.token, seconds);
            Ok(finish(&s.config, next, Some(session)))
        }
        // Not this browser's code. Its own sign-in may still be under way, so that's kept.
        Err(ApiError::BadRequest(_)) => Ok(failed(next, "expired")),
        Err(e) => Err(e),
    }
}

fn failed_url(mut url: Url, reason: &str) -> Url {
    url.query_pairs_mut().append_pair("sign_in_error", reason);
    url
}

fn failed(next: Url, reason: &str) -> Response {
    auth::no_store(Redirect::to(failed_url(next, reason).as_str()).into_response())
}

fn finish(config: &Config, next: Url, session: Option<HeaderValue>) -> Response {
    let mut out = auth::no_store(Redirect::to(next.as_str()).into_response());
    let cleared = cookie(config, FLOW, "", 0);
    for value in [Some(cleared), session].into_iter().flatten() {
        out.headers_mut().append(header::SET_COOKIE, value);
    }
    out
}

/// Signs out and clears the cookie, even if the session had already ended.
async fn logout(State(s): State<Flagstone>, headers: HeaderMap) -> ApiResult<Response> {
    if !same_origin(&s.config, &headers) {
        return Err(cross_site());
    }
    if let Some(token) = session_cookie(&s, &headers) {
        match s.authenticate(Some(token), None, None).await {
            Ok(p) => {
                if let Via::Session(id) = p.via {
                    auth::end_session(&s, &p, id).await?;
                }
            }
            Err(ApiError::Unauthorized(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let mut out = auth::no_store(StatusCode::NO_CONTENT.into_response());
    out.headers_mut()
        .append(header::SET_COOKIE, cookie(&s.config, SESSION, "", 0));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_on_this_origin() {
        let config = Config::new("https://h.example/fs".parse().unwrap());
        for (next, want) in [
            ("/", "https://h.example/"),
            ("/d/x?y=1#z", "https://h.example/d/x?y=1#z"),
            ("/.//evil.example", "https://h.example//evil.example"),
        ] {
            assert_eq!(local(&config, next).unwrap().as_str(), want);
        }
        for next in [
            "",
            "x",
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "https://evil.example/",
            "javascript:alert(1)",
        ] {
            assert!(local(&config, next).is_none(), "{next:?}");
        }
    }

    #[test]
    fn https_cookies_are_locked_to_the_host() {
        let config = Config::new("https://h.example".parse().unwrap());
        let set = cookie(&config, SESSION, "fss_x", 60);
        assert_eq!(
            set.to_str().unwrap(),
            "__Host-fs_session=fss_x; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure"
        );
        let mut headers = HeaderMap::new();
        headers.append("cookie", HeaderValue::from_static("fs_session=fss_planted"));
        assert_eq!(read_cookie(&config, &headers, SESSION), None);
    }

    #[test]
    fn another_app_on_the_host_has_its_own_cookies() {
        let mut config = Config::new("https://h.example".parse().unwrap());
        config.server.cookie_prefix = "idp".into();
        let set = cookie(&config, SESSION, "fss_x", 60);
        assert!(
            set.to_str()
                .unwrap()
                .starts_with("__Host-idp_session=fss_x;")
        );
        let mut headers = HeaderMap::new();
        headers.append(
            "cookie",
            HeaderValue::from_static("__Host-fs_session=fss_other"),
        );
        assert_eq!(read_cookie(&config, &headers, SESSION), None);
        headers.append(
            "cookie",
            HeaderValue::from_static("__Host-idp_session=fss_mine"),
        );
        assert_eq!(read_cookie(&config, &headers, SESSION), Some("fss_mine"));
    }
}
