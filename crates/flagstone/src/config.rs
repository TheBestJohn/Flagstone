//! The config: the server, the database, sign-in, and the collections Flagstone serves. Load it from
//! a TOML file with [`Config::load`], or build it in code with [`Config::new`] and
//! [`Builder`](crate::Builder). Secrets never go in the file: each one is named as an
//! environment variable.
//!
//! [`examples/flagstone.toml`](https://github.com/TheBestJohn/Flagstone/blob/main/crates/flagstone/examples/flagstone.toml)
//! has every section.
//!
//! | Section | Holds |
//! | --- | --- |
//! | `[server]` | `listen` (default `127.0.0.1:8090`), `public_url` (the provider's callback is `<public_url>/auth/callback`), `trust_proxy` (take the client address from `X-Forwarded-For`: the last one, which the proxy adds), `cors_origins`, `max_body_bytes` (default 2 MiB), `cookie_prefix` (default `fs`; browsers send a host's cookies to every port, so each Flagstone app on one host needs its own) |
//! | `[database]` | `url_env` (default `FLAGSTONE_DATABASE_URL`), `max_connections` (default 10) |
//! | `[auth]` | `session_ttl` (default `12h`), `keys_need_sign_in` (people's API keys stop this long after they last signed in; off by default), `allowed_redirects`, `admins` (by verified email), `admin_groups` |
//! | `[files]` | `dir`, the folder for files' contents, and `max_file_bytes` (default 50 MB). Needed by any `files` field |
//! | `[limits]` | `sign_in` and `requests`, each such as `{ count = 30, per = "1m" }`; see [`limits`](crate::limits). Off by default |
//! | `[search]` | `language`, a Postgres text search configuration (default `english`) |
//! | `[teams]` | `create`, who may make teams ([`crate::teams`]), besides Flagstone admins |
//! | `[[oidc]]` | One table per provider: `id`, `issuer`, `client_id`, `client_secret_env` (leave it out for a public client), `scopes`, `ca_file`, `groups_claim`, `groups_from_userinfo`, `group_prefix` (needed by each provider when there's more than one), `roles_claim`, `trust_email`. See [`OidcProvider`] |
//! | `[accounts]` | With the `accounts` feature: `enabled`, `sign_up` (`open`, `invite` or `approval`), `min_password_length`, `password_workers`, `verify_email`, `verify_url`, `reset_url`, `invite_url`, `invite_ttl`; see [`Accounts`] and `crate::accounts` |
//! | `[accounts.passkeys]` | With the `passkeys` feature: `origins` (passkeys are off without them), `rp_id`, `rp_name`; see [`Passkeys`] |
//! | `[smtp]` | With the `smtp` feature: the server that sends the accounts' emails; see [`Smtp`] |
//! | `[collections.<name>]` | `description`, `fields`, `additional_fields`, `revisions` (default on), `discoverable`, `access`; see [`Collection`] and [`crate::access`] |
//!
//! **Allowed redirects** are full URLs. A redirect has to match the scheme, host and port, and fall
//! under the path: `https://app.example.com/library/` allows `https://app.example.com/library/admin`
//! but not `https://app.example.com/librarything`.
//!
//! # Fields
//!
//! | Type | Holds | Options |
//! | --- | --- | --- |
//! | `string` | A short string, up to 1000 characters unless `max_length` says otherwise | `min_length`, `max_length` |
//! | `text` | Long text kept exactly as sent, such as Markdown with frontmatter | `min_length`, `max_length` |
//! | `integer`, `number` | | `min`, `max` |
//! | `boolean` | | |
//! | `datetime` | An RFC 3339 timestamp from the year 0 on, with any offset. It's kept in UTC to the nanosecond, such as `2026-11-28T09:30:00.000000000Z`, so sorting and filters compare moments, and the same moment is a duplicate in a unique field | |
//! | `enum` | One of `values` | `values` |
//! | `uuid` | | |
//! | `array` | Items of one type, `items` (not arrays or enums) | `items`, `max_items` |
//! | `object`, `json` | Any JSON object, or any JSON at all | |
//! | `files` | Files by path; see [`crate::files`] | `max_items` |
//!
//! Every field can also be `required`. Single-value types can be `unique` (among live records) or
//! `indexed` (for sorting). Strings, text, enums, and arrays of strings or text can be `searchable`.
//! Collection and field names are 1-24 characters of `a-z`, `0-9` and `_`, starting with a letter,
//! with no `__` and not ending in `_`.
//! Optional fields sent as `null` are dropped, so "not set" is stored one way.
//!
//! A collection doesn't get a table of its own. Every record is a row in `records`, with its fields as
//! JSONB. Each collection has a GIN index for equality filters, plus partial indexes for its `unique`
//! and `indexed` fields. Changing the config changes the indexes at the next start; no record is
//! rewritten. Removing a field or a collection leaves the data where it is. If you make a field unique
//! when live records already share values, start-up stops and gives the query that finds them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use serde::Deserialize;
use url::Url;

use crate::access::Role;
use crate::limits::Limit;
use crate::teams;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: Server,
    #[serde(default)]
    pub database: Database,
    #[serde(default)]
    pub auth: Auth,
    /// Where files are kept. Needed by any collection with a `files` field.
    pub files: Option<FileStore>,
    #[serde(default)]
    pub teams: Teams,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub search: Search,
    /// The identity providers people sign in with, `[[oidc]]` tables. The first is the default.
    #[serde(default)]
    pub oidc: Vec<OidcProvider>,
    /// Flagstone's own accounts, with a password and passkeys (see `crate::accounts`). Only with
    /// the `accounts` feature, and then on by default when there are no `[[oidc]]` providers.
    #[serde(default)]
    pub accounts: Accounts,
    /// The SMTP server that sends Flagstone's own accounts their emails (the `smtp` feature).
    pub smtp: Option<Smtp>,
    #[serde(default)]
    pub collections: BTreeMap<String, Collection>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Where apps and browsers reach Flagstone; the provider's callback is `<public_url>/auth/callback`.
    pub public_url: Url,
    /// Take the client address from `X-Forwarded-For` (only behind a proxy you run). It's the last
    /// address there, the one the proxy adds; anything before it came from the client.
    #[serde(default)]
    pub trust_proxy: bool,
    /// Origins allowed to call the API from a browser (CORS). Empty allows none.
    #[serde(default)]
    pub cors_origins: Vec<String>,
    /// The largest request body, in bytes.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// Starts the browser sign-in's cookie names: `fs_session`, or `__Host-fs_session` when
    /// `public_url` is HTTPS. Browsers send a host's cookies to every port on it, so each
    /// Flagstone app on the same host needs its own.
    #[serde(default = "default_cookie_prefix")]
    pub cookie_prefix: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    /// The environment variable holding the Postgres URL.
    #[serde(default = "default_db_env")]
    pub url_env: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

impl Default for Database {
    fn default() -> Self {
        Self {
            url_env: default_db_env(),
            max_connections: default_max_connections(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// How long a session lasts after sign-in.
    #[serde(default = "default_session_ttl", with = "crate::timestamps::duration")]
    pub session_ttl: Duration,
    /// If set, people's API keys only work for this long after they last signed in. Signing in
    /// again makes them work again. For when a provider can't say that someone has left.
    /// Service accounts' keys aren't affected.
    #[serde(default, with = "crate::timestamps::duration::optional")]
    pub keys_need_sign_in: Option<Duration>,
    /// Where `/auth/login` may send people back to: full URLs, matched on scheme, host, port and
    /// path prefix.
    #[serde(default)]
    pub allowed_redirects: Vec<Url>,
    /// People who are Flagstone admins, by verified email.
    #[serde(default)]
    pub admins: Vec<String>,
    /// Groups whose members are Flagstone admins.
    #[serde(default)]
    pub admin_groups: Vec<String>,
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            session_ttl: default_session_ttl(),
            keys_need_sign_in: None,
            allowed_redirects: vec![],
            admins: vec![],
            admin_groups: vec![],
        }
    }
}

/// Flagstone's own accounts (see `crate::accounts`, with the `accounts` feature).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accounts {
    /// Whether people can have accounts that Flagstone keeps itself. When it isn't set, they can
    /// if there are no `[[oidc]]` providers. Only with the `accounts` feature: without it, there
    /// are none, and `true` is an error.
    pub enabled: Option<bool>,
    /// Who may make an account.
    #[serde(default)]
    pub sign_up: SignUp,
    /// The shortest password allowed, in characters: 8 to 256, default 12. Passwords can be up to
    /// 1024 bytes whatever this is.
    #[serde(default = "default_min_password")]
    pub min_password_length: usize,
    /// Concurrent password hashes or checks per Flagstone instance, 1 to 64. Defaults to 4 (about
    /// 76 MiB of Argon2 working memory). Excess requests get 503 rather than waiting in an unbounded
    /// queue.
    #[serde(default = "default_password_workers")]
    pub password_workers: usize,
    /// Whether an account's email has to be confirmed before it can sign in. It needs a mailer, so
    /// it's on by default when there is one, and can't be on without one.
    pub verify_email: Option<bool>,
    /// The pages in your app that links in emails open, each given `?token=`. Without one, the
    /// email has the token for people to paste.
    pub verify_url: Option<Url>,
    pub reset_url: Option<Url>,
    pub invite_url: Option<Url>,
    /// How long an invite lasts: a minute to 90 days, default `7d`.
    #[serde(default = "default_invite_ttl", with = "crate::timestamps::duration")]
    pub invite_ttl: Duration,
    /// Passkeys, with the `passkeys` feature. Off unless `origins` is set.
    #[serde(default)]
    pub passkeys: Passkeys,
}

impl Default for Accounts {
    fn default() -> Self {
        Accounts {
            enabled: None,
            sign_up: SignUp::default(),
            min_password_length: default_min_password(),
            password_workers: default_password_workers(),
            verify_email: None,
            verify_url: None,
            reset_url: None,
            invite_url: None,
            invite_ttl: default_invite_ttl(),
            passkeys: Passkeys::default(),
        }
    }
}

/// Who may make one of Flagstone's own accounts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignUp {
    /// Anyone who can reach Flagstone.
    Open,
    /// Only people with an invite from an admin.
    #[default]
    Invite,
    /// Anyone, but an admin approves each new account before it can sign in. An invite skips that.
    Approval,
}

/// Passkeys for Flagstone's own accounts.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passkeys {
    /// The origins of the pages that call the browser's WebAuthn API, such as
    /// `https://app.example.com`. Empty turns passkeys off.
    #[serde(default)]
    pub origins: Vec<Url>,
    /// The domain passkeys belong to: the first origin's host, or a domain it's under, such as
    /// `example.com` so that passkeys work across its subdomains. Never change it once people have
    /// passkeys, as theirs stop working.
    pub rp_id: Option<String>,
    /// The name browsers show beside a passkey. Defaults to `rp_id`.
    pub rp_name: Option<String>,
}

/// An SMTP server, for `SmtpMailer` in `crate::accounts` (the `smtp` feature).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    pub host: String,
    /// Defaults to 465 with `tls = "tls"`, 587 with `starttls`, and 25 with `none`.
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: SmtpTls,
    pub username: Option<String>,
    /// The environment variable holding the password.
    pub password_env: Option<String>,
    /// Who the emails come from, such as `Example <no-reply@example.com>`.
    pub from: String,
}

/// How to reach the SMTP server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// TLS from the start (usually port 465).
    Tls,
    /// Plain, then upgraded with STARTTLS, which has to work (usually port 587).
    #[default]
    Starttls,
    /// No encryption. Only for a server on the same machine or a test.
    None,
}

fn default_password_workers() -> usize {
    4
}

fn default_min_password() -> usize {
    12
}

fn default_invite_ttl() -> Duration {
    Duration::from_secs(7 * 24 * 3600)
}

/// Teams: groups that their own managers run (see [`crate::teams`]).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Teams {
    /// Who may make one. Flagstone admins always can.
    #[serde(default)]
    pub create: Vec<Subject>,
}

/// Rate limits on Flagstone's own routes, such as `{ count = 30, per = "1m" }` (see
/// [`crate::limits`]). These are off unless they're set; Flagstone's own accounts also have fixed
/// limits for each email address (see `crate::accounts`). Use [`crate::Flagstone::limit`] for your
/// own routes. Behind a proxy, set `server.trust_proxy`, or everyone counts as one address.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// For each address: `/auth/login`, `/auth/exchange` and `/auth/browser/login`, and the
    /// account routes that sign in or send an email. A sign-in from an app, or with a passkey,
    /// counts two; one through the browser routes, or with a password, counts one.
    pub sign_in: Option<Limit>,
    /// `/api`, `/admin` and `/auth/me`, for each user, or each address if they aren't signed in.
    pub requests: Option<Limit>,
}

/// How `searchable` fields are searched (see [`crate::search`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    /// A Postgres text search configuration, such as `english`, `french`, or `simple` to match
    /// whole words in any language.
    #[serde(default = "default_language")]
    pub language: String,
}

impl Default for Search {
    fn default() -> Self {
        Search {
            language: default_language(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileStore {
    /// The folder for the files' contents. Back it up with the database.
    pub dir: PathBuf,
    /// The largest file, in bytes.
    #[serde(default = "default_max_file")]
    pub max_file_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProvider {
    /// A short name, used as `/auth/login?provider=<id>`.
    pub id: String,
    pub issuer: Url,
    /// A PEM file with the provider's certificate, or its CA's, if it isn't publicly trusted.
    /// Nothing else is then trusted for this provider.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    pub client_id: String,
    /// The environment variable holding the client secret. Leave it out for a public client.
    pub client_secret_env: Option<String>,
    /// The client secret itself, for a provider set up in code. Never read from a file.
    #[serde(skip)]
    pub client_secret: Option<Secret>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// The claim listing someone's groups: an array of names, an object whose keys are names
    /// (as Zitadel's roles claim is), or one name. Names starting `role:` are left out, since
    /// those are for `roles_claim`, and so are empty names, names over 200 bytes and teams' names.
    /// At most 500 groups are kept.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Also read the groups claim from the userinfo endpoint. Its `sub` must be exactly the ID
    /// token's, and if the endpoint is missing, fails, or answers about someone else, the sign-in
    /// fails (`fs_error=sign_in_failed`).
    #[serde(default)]
    pub groups_from_userinfo: bool,
    /// Put before each group name from this provider, to keep two providers' groups apart. With
    /// more than one provider, each needs one, and none may start with another's. It can't start
    /// with `team:`. Admins can't make groups of their own in a provider's names: under its prefix,
    /// or under `role:` when it has none.
    #[serde(default)]
    pub group_prefix: String,
    /// A claim with the roles the provider gives people in this app only, such as a per-app
    /// `roles` claim. Each becomes a group, `<group_prefix>role:<name>`, so `admin_groups` can
    /// name one, such as `role:admin` (or `corp:role:admin` with the prefix `corp:`). Read from the
    /// ID token. At most 500 are kept.
    #[serde(default)]
    pub roles_claim: Option<String>,
    /// Treat this provider's emails as verified even without `email_verified: true`.
    #[serde(default)]
    pub trust_email: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, Field>,
    /// Accept fields the config doesn't declare (stored as they come, not checked).
    #[serde(default)]
    pub additional_fields: bool,
    /// Keep every revision of each record.
    #[serde(default = "yes")]
    pub revisions: bool,
    /// Let everyone signed in know the collection is there. Off, its routes answer someone signed
    /// in with no part in it (no role on all of it, no leave to add to it, no record they can
    /// read) exactly as they answer for a collection that doesn't exist: 404. On, they get 403
    /// instead, and `GET /api/collections` gives them its name and description, but not its
    /// fields or permissions. Either way, someone not signed in with no part in it gets 401, as
    /// for a collection that doesn't exist.
    #[serde(default)]
    pub discoverable: bool,
    #[serde(default)]
    pub access: Access,
}

/// Who gets a role on every record of a collection. Each entry is `authenticated`,
/// `group:<name>` or `user:<email>`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// Viewer on every record.
    #[serde(default)]
    pub read: Vec<Subject>,
    /// Editor on every record.
    #[serde(default)]
    pub write: Vec<Subject>,
    /// Owner on every record.
    #[serde(default)]
    pub admin: Vec<Subject>,
    /// May create records. Empty: only those with editor on the collection.
    #[serde(default)]
    pub create: Vec<Subject>,
    /// What creating a record gives whoever did it.
    #[serde(default)]
    pub creator: Creator,
    /// Anyone, signed in or not, may read.
    #[serde(default)]
    pub public_read: bool,
    /// `uuid` fields that hold a parent record's id. A role on the parent is also a role on the
    /// record, up to `max_role`.
    #[serde(default)]
    pub parents: BTreeMap<String, Parent>,
    /// What grants here can allow beside their role, such as `release`. Flagstone keeps them, and
    /// your own handlers check them. Owners have them all.
    #[serde(default)]
    pub permissions: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Creator {
    /// They own it, until it's transferred.
    #[default]
    Owner,
    /// An owner grant, which can be removed like any other. The record has no personal owner.
    Grant,
    /// Nothing. They need a role from somewhere else, such as a parent, or they can't create it.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parent {
    pub collection: String,
    /// The highest role the parent can give.
    pub max_role: Role,
    /// The permissions on the parent that are passed on. Both collections have to have them. These
    /// are all a parent passes on, even when `max_role` is owner.
    #[serde(default)]
    pub permissions: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Subject {
    Authenticated,
    Group(String),
    User(String),
}

impl TryFrom<String> for Subject {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        if s == "authenticated" {
            return Ok(Subject::Authenticated);
        }
        if let Some(g) = s.strip_prefix("group:").filter(|g| !g.is_empty()) {
            return Ok(Subject::Group(g.to_string()));
        }
        if let Some(u) = s.strip_prefix("user:").filter(|u| u.contains('@')) {
            return Ok(Subject::User(u.to_lowercase()));
        }
        Err(format!(
            "{s:?} isn't a subject: use \"authenticated\", \"group:<name>\" or \"user:<email>\""
        ))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    #[serde(rename = "type")]
    pub kind: FieldType,
    #[serde(default)]
    pub required: bool,
    /// No two live records may share a value.
    #[serde(default)]
    pub unique: bool,
    /// Index it for sorting (equality filters use the collection's own index).
    #[serde(default)]
    pub indexed: bool,
    /// Include it in searches. For strings, text, enums, and arrays of strings or text.
    #[serde(default)]
    pub searchable: bool,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    /// For `enum`: the values allowed.
    #[serde(default)]
    pub values: Vec<String>,
    /// For `array`: the type of each item.
    pub items: Option<FieldType>,
    pub max_items: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    /// A short string: names, titles, slugs.
    String,
    /// Long text kept exactly as sent, such as Markdown with frontmatter.
    Text,
    Integer,
    Number,
    Boolean,
    /// An RFC 3339 timestamp.
    Datetime,
    /// A string from `values`.
    Enum,
    Uuid,
    Array,
    Object,
    /// Any JSON value.
    Json,
    /// Files by path: `{"<path>": {"sha256", "size", "type"}}` (see [`crate::files`]).
    Files,
}

impl FieldType {
    pub fn name(self) -> &'static str {
        match self {
            FieldType::String => "string",
            FieldType::Text => "text",
            FieldType::Integer => "integer",
            FieldType::Number => "number",
            FieldType::Boolean => "boolean",
            FieldType::Datetime => "datetime",
            FieldType::Enum => "enum",
            FieldType::Uuid => "uuid",
            FieldType::Array => "array",
            FieldType::Object => "object",
            FieldType::Json => "json",
            FieldType::Files => "files",
        }
    }

    /// A type a single value can be indexed, sorted or filtered on.
    pub fn is_scalar(self) -> bool {
        matches!(
            self,
            FieldType::String
                | FieldType::Integer
                | FieldType::Number
                | FieldType::Boolean
                | FieldType::Datetime
                | FieldType::Enum
                | FieldType::Uuid
        )
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8090".parse().unwrap()
}
fn default_max_body() -> usize {
    2 * 1024 * 1024
}
fn default_max_file() -> u64 {
    50 * 1024 * 1024
}
fn default_language() -> String {
    "english".into()
}
fn default_db_env() -> String {
    "FLAGSTONE_DATABASE_URL".into()
}
fn default_max_connections() -> u32 {
    10
}
fn default_cookie_prefix() -> String {
    "fs".into()
}

fn default_session_ttl() -> Duration {
    Duration::from_secs(12 * 3600)
}
fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "email".into(), "profile".into()]
}
fn default_groups_claim() -> String {
    "groups".into()
}
fn yes() -> bool {
    true
}

/// Collection and field names: they end up in index names, which Postgres limits to 63 bytes.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 24
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && !name.contains("__")
        && !name.ends_with('_')
}

impl Config {
    /// Whether Flagstone's own accounts are on. Never without the `accounts` feature; with it,
    /// `accounts.enabled`, or when that isn't set, whether there are no `[[oidc]]` providers.
    pub fn accounts_enabled(&self) -> bool {
        cfg!(feature = "accounts") && self.accounts.enabled.unwrap_or(self.oidc.is_empty())
    }

    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    /// Everything the types can't say. Returns warnings worth showing at start-up.
    pub fn check(&self) -> anyhow::Result<Vec<String>> {
        let mut warnings = vec![];
        self.check_server()?;
        self.check_provider_ids()?;
        self.check_accounts(&mut warnings)?;
        self.check_smtp(&mut warnings)?;
        if !self.oidc.is_empty() && self.auth.allowed_redirects.is_empty() {
            warnings.push("auth.allowed_redirects is empty: no app can receive a sign-in, only the browser routes on Flagstone's own origin".into());
        }
        self.check_team_names()?;
        self.check_group_prefixes()?;
        for (name, c) in &self.collections {
            self.check_collection(name, c, &mut warnings)?;
        }
        Ok(warnings)
    }

    /// `[server]`, `[limits]` and `[search]`.
    fn check_server(&self) -> anyhow::Result<()> {
        if self.server.public_url.cannot_be_a_base() {
            bail!("server.public_url must be an http(s) URL");
        }
        for (name, limit) in [
            ("sign_in", self.limits.sign_in),
            ("requests", self.limits.requests),
        ] {
            if limit.is_some_and(|l| l.times().is_none()) {
                bail!("limits.{name}: it needs a count, and up to a year, not too short to share");
            }
        }
        let language = &self.search.language;
        if language.is_empty()
            || !language
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c == b'_')
        {
            bail!(
                "search.language should be a Postgres text search configuration, such as english"
            );
        }
        let prefix = &self.server.cookie_prefix;
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            bail!("server.cookie_prefix {prefix:?} should be letters, digits and _");
        }
        Ok(())
    }

    fn check_provider_ids(&self) -> anyhow::Result<()> {
        let mut ids = BTreeSet::new();
        for p in &self.oidc {
            if !ids.insert(p.id.as_str()) {
                bail!("two [[oidc]] providers are called {:?}", p.id);
            }
            if !p
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                || p.id.is_empty()
            {
                bail!(
                    "oidc provider id {:?} should be letters, digits, - and _",
                    p.id
                );
            }
        }
        Ok(())
    }

    /// `[accounts]`: whether they can be on, and their settings.
    fn check_accounts(&self, warnings: &mut Vec<String>) -> anyhow::Result<()> {
        if !cfg!(feature = "accounts") && self.accounts.enabled == Some(true) {
            bail!("accounts.enabled needs Flagstone built with the accounts feature");
        }
        if self.oidc.is_empty() && !self.accounts_enabled() {
            warnings.push(if cfg!(feature = "accounts") {
                "no [[oidc]] providers and accounts.enabled is false: only API keys can sign in"
                    .into()
            } else {
                "no [[oidc]] providers, and Flagstone is built without the accounts feature: only API keys can sign in"
                    .into()
            });
        }
        let acc = &self.accounts;
        if !(1..=64).contains(&acc.password_workers) {
            bail!("accounts.password_workers should be from 1 to 64");
        }
        if acc.min_password_length < 8 || acc.min_password_length > 256 {
            bail!("accounts.min_password_length should be from 8 to 256");
        }
        if acc.invite_ttl < Duration::from_secs(60)
            || acc.invite_ttl > Duration::from_secs(90 * 86400)
        {
            bail!("accounts.invite_ttl should be from a minute to 90 days");
        }
        for (name, url) in [
            ("verify_url", &acc.verify_url),
            ("reset_url", &acc.reset_url),
            ("invite_url", &acc.invite_url),
        ] {
            if let Some(u) = url
                && (u.cannot_be_a_base() || u.query().is_some())
            {
                bail!("accounts.{name} should be an http(s) URL without a query");
            }
        }
        if !acc.passkeys.origins.is_empty() {
            if !cfg!(feature = "passkeys") {
                bail!("accounts.passkeys needs Flagstone built with the passkeys feature");
            }
            if acc.passkeys.origins.iter().any(|o| o.host_str().is_none()) {
                bail!(
                    "accounts.passkeys.origins should be origins, such as https://app.example.com"
                );
            }
        }
        Ok(())
    }

    fn check_smtp(&self, warnings: &mut Vec<String>) -> anyhow::Result<()> {
        if let Some(smtp) = &self.smtp {
            if !cfg!(feature = "smtp") {
                bail!("[smtp] needs Flagstone built with the smtp feature");
            }
            if smtp.username.is_some() != smtp.password_env.is_some() {
                bail!("smtp.username and smtp.password_env go together");
            }
            if smtp.tls == SmtpTls::None && smtp.password_env.is_some() {
                warnings.push("smtp: sending a password without TLS".into());
            }
        }
        Ok(())
    }

    /// Rules go by name, and people choose their teams' names, so no rule, admin group or
    /// provider's groups may name a team.
    fn check_team_names(&self) -> anyhow::Result<()> {
        let mut rules: Vec<(String, &[Subject])> =
            vec![("teams.create".into(), &self.teams.create)];
        for (name, c) in &self.collections {
            let a = &c.access;
            for (rule, who) in [
                ("read", &a.read),
                ("write", &a.write),
                ("admin", &a.admin),
                ("create", &a.create),
            ] {
                rules.push((format!("collections.{name}.access.{rule}"), who));
            }
        }
        for (at, who) in rules {
            for subject in who {
                if let Subject::Group(g) = subject
                    && teams::reserved(g)
                {
                    bail!("{at}: {g:?} is a team; give teams access with grants");
                }
            }
        }
        if let Some(g) = self.auth.admin_groups.iter().find(|g| teams::reserved(g)) {
            bail!("auth.admin_groups: {g:?} is a team, and teams can't be admins");
        }
        if let Some(p) = self.oidc.iter().find(|p| teams::reserved(&p.group_prefix)) {
            bail!(
                "oidc provider {:?}: group_prefix can't start with {:?}, which is for teams",
                p.id,
                teams::PREFIX
            );
        }
        Ok(())
    }

    fn check_group_prefixes(&self) -> anyhow::Result<()> {
        // Each provider's groups and roles are named within its group_prefix. With more than one
        // provider, those ranges must not overlap, or one provider could send a name that is
        // another's group or role.
        if self.oidc.len() > 1 {
            if let Some(p) = self.oidc.iter().find(|p| p.group_prefix.is_empty()) {
                bail!(
                    "oidc provider {:?}: with more than one provider, each needs its own group_prefix, such as \"{}:\", so that one provider's groups and roles can't take another's names",
                    p.id,
                    p.id
                );
            }
            for a in &self.oidc {
                for b in self.oidc.iter().filter(|b| b.id != a.id) {
                    if a.group_prefix.starts_with(&b.group_prefix) {
                        bail!(
                            "oidc providers {:?} and {:?}: group_prefix {:?} starts with {:?}, so one provider's groups and roles could take the other's names",
                            a.id,
                            b.id,
                            a.group_prefix,
                            b.group_prefix
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn check_collection(
        &self,
        name: &str,
        c: &Collection,
        warnings: &mut Vec<String>,
    ) -> anyhow::Result<()> {
        if !valid_name(name) {
            bail!(
                "collection {name:?}: names are 1-24 characters of a-z, 0-9 and _, starting with a letter, with no __ and not ending in _"
            );
        }
        for (field, f) in &c.fields {
            self.check_field(&format!("collections.{name}.fields.{field}"), field, f)?;
        }
        if let Some(bad) = c.access.permissions.iter().find(|p| !valid_name(p)) {
            bail!(
                "collections.{name}.access.permissions: {bad:?} should be 1-24 characters of a-z, 0-9 and _, starting with a letter, with no __ and not ending in _"
            );
        }
        for (field, parent) in &c.access.parents {
            let at = format!("collections.{name}.access.parents.{field}");
            if c.fields.get(field).map(|f| f.kind) != Some(FieldType::Uuid) {
                bail!("{at}: a parent is a declared uuid field");
            }
            let Some(pc) = self.collections.get(&parent.collection) else {
                bail!("{at}: there's no collection {:?}", parent.collection);
            };
            for permission in &parent.permissions {
                if !c.access.permissions.contains(permission)
                    || !pc.access.permissions.contains(permission)
                {
                    bail!(
                        "{at}: both {name} and {} need the permission {permission:?}",
                        parent.collection
                    );
                }
            }
        }
        if c.access.create.is_empty() && c.access.write.is_empty() && c.access.admin.is_empty() {
            warnings.push(format!(
                "collection {name}: no one is given create, write or admin, so only Flagstone admins and collection grants can add records"
            ));
        }
        Ok(())
    }

    /// One field, `at` its place in the config.
    fn check_field(&self, at: &str, field: &str, f: &Field) -> anyhow::Result<()> {
        if !valid_name(field) {
            bail!(
                "{at}: field names are 1-24 characters of a-z, 0-9 and _, starting with a letter, with no __ and not ending in _"
            );
        }
        if (f.unique || f.indexed) && !f.kind.is_scalar() {
            bail!(
                "{at}: only single values can be unique or indexed, not {}",
                f.kind.name()
            );
        }
        let words = match f.kind {
            FieldType::Array => f.items.unwrap_or(FieldType::Json),
            kind => kind,
        };
        if f.searchable && !matches!(words, FieldType::String | FieldType::Text | FieldType::Enum) {
            bail!("{at}: only strings, text, enums, and arrays of them can be searchable");
        }
        match f.kind {
            FieldType::Files if self.files.is_none() => {
                bail!("{at}: a files field needs [files] dir, where the files are kept")
            }
            FieldType::Enum if f.values.is_empty() => bail!("{at}: an enum needs values"),
            FieldType::Array => match f.items {
                None => bail!("{at}: an array needs items, the type of each item"),
                Some(FieldType::Array) => {
                    bail!("{at}: arrays of arrays aren't supported; use json")
                }
                Some(FieldType::Files) => {
                    bail!("{at}: arrays of files aren't supported; a files field holds many")
                }
                Some(FieldType::Enum) => {
                    bail!("{at}: arrays of enums aren't supported yet; use string")
                }
                _ => {}
            },
            _ => {}
        }
        if f.items.is_some() && f.kind != FieldType::Array {
            bail!("{at}: items only applies to arrays");
        }
        if !f.values.is_empty() && f.kind != FieldType::Enum {
            bail!("{at}: values only applies to enums");
        }
        Ok(())
    }

    pub fn provider(&self, id: Option<&str>) -> Option<&OidcProvider> {
        match id {
            Some(id) => self.oidc.iter().find(|p| p.id == id),
            None => self.oidc.first(),
        }
    }

    /// Whether `/auth/login` may send someone back to `target`.
    pub fn redirect_allowed(&self, target: &Url) -> bool {
        self.auth.allowed_redirects.iter().any(|allowed| {
            allowed.scheme() == target.scheme()
                && allowed.host_str() == target.host_str()
                && allowed.port_or_known_default() == target.port_or_known_default()
                && target.username().is_empty()
                && target.password().is_none()
                && path_within(allowed.path(), target.path())
        })
    }
}

fn path_within(allowed: &str, path: &str) -> bool {
    if allowed == path {
        return true;
    }
    let base = if allowed.ends_with('/') {
        allowed.to_string()
    } else {
        format!("{allowed}/")
    };
    path.starts_with(&base)
}

/// A secret that doesn't show in `Debug` output or logs.
#[derive(Clone, Default)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

// Building a config in code ---------------------------------------------------------------------

impl Config {
    /// A config with nothing in it but where Flagstone is reached: no providers, no collections,
    /// and the defaults for everything else. Fill it in, or hand it to `Flagstone::builder`.
    pub fn new(public_url: Url) -> Config {
        Config {
            server: Server {
                listen: default_listen(),
                public_url,
                trust_proxy: false,
                cors_origins: vec![],
                max_body_bytes: default_max_body(),
                cookie_prefix: default_cookie_prefix(),
            },
            database: Database::default(),
            auth: Auth::default(),
            files: None,
            teams: Teams::default(),
            limits: Limits::default(),
            search: Search::default(),
            oidc: vec![],
            accounts: Accounts::default(),
            smtp: None,
            collections: BTreeMap::new(),
        }
    }

    /// Flagstone's own accounts: who may sign up, and the rest of `[accounts]`.
    pub fn accounts(mut self, accounts: Accounts) -> Self {
        self.accounts = accounts;
        self
    }

    /// Where sign-ins may return to.
    pub fn allow_redirect(mut self, url: Url) -> Self {
        self.auth.allowed_redirects.push(url);
        self
    }

    /// Where files are kept, with the default size limit (50 MB).
    pub fn files_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.files = Some(FileStore {
            dir: dir.into(),
            max_file_bytes: default_max_file(),
        });
        self
    }

    /// Who may make teams.
    pub fn team_creators(mut self, who: impl IntoIterator<Item = Subject>) -> Self {
        self.teams.create.extend(who);
        self
    }

    pub fn admin_email(mut self, email: impl Into<String>) -> Self {
        self.auth.admins.push(email.into());
        self
    }

    pub fn admin_group(mut self, group: impl Into<String>) -> Self {
        self.auth.admin_groups.push(group.into());
        self
    }
}

impl OidcProvider {
    /// A provider with the default scopes (`openid email profile`) and groups claim (`groups`).
    pub fn new(id: impl Into<String>, issuer: Url, client_id: impl Into<String>) -> Self {
        OidcProvider {
            id: id.into(),
            issuer,
            ca_file: None,
            client_id: client_id.into(),
            client_secret_env: None,
            client_secret: None,
            scopes: default_scopes(),
            groups_claim: default_groups_claim(),
            groups_from_userinfo: false,
            group_prefix: String::new(),
            roles_claim: None,
            trust_email: false,
        }
    }
    pub fn client_secret(mut self, secret: impl Into<String>) -> Self {
        self.client_secret = Some(Secret::new(secret));
        self
    }
    pub fn client_secret_env(mut self, env: impl Into<String>) -> Self {
        self.client_secret_env = Some(env.into());
        self
    }
    pub fn scopes<I: IntoIterator<Item = S>, S: Into<String>>(mut self, scopes: I) -> Self {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }
    pub fn groups_claim(mut self, claim: impl Into<String>) -> Self {
        self.groups_claim = claim.into();
        self
    }
    pub fn groups_from_userinfo(mut self) -> Self {
        self.groups_from_userinfo = true;
        self
    }
    pub fn group_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.group_prefix = prefix.into();
        self
    }
    pub fn roles_claim(mut self, claim: impl Into<String>) -> Self {
        self.roles_claim = Some(claim.into());
        self
    }
    pub fn trust_email(mut self) -> Self {
        self.trust_email = true;
        self
    }
}

impl Subject {
    pub fn authenticated() -> Subject {
        Subject::Authenticated
    }
    pub fn group(name: impl Into<String>) -> Subject {
        Subject::Group(name.into())
    }
    pub fn user(email: impl Into<String>) -> Subject {
        Subject::User(email.into().to_lowercase())
    }
}

impl Default for Collection {
    fn default() -> Self {
        Collection {
            description: None,
            fields: BTreeMap::new(),
            additional_fields: false,
            revisions: true,
            discoverable: false,
            access: Access::default(),
        }
    }
}

impl Collection {
    /// A collection with no fields, keeping revisions, that no one but admins can use until its
    /// access is set.
    pub fn new() -> Self {
        Self::default()
    }
    pub fn describe(mut self, text: impl Into<String>) -> Self {
        self.description = Some(text.into());
        self
    }
    pub fn field(mut self, name: impl Into<String>, field: Field) -> Self {
        self.fields.insert(name.into(), field);
        self
    }
    /// Makes it [discoverable](#structfield.discoverable).
    pub fn discoverable(mut self) -> Self {
        self.discoverable = true;
        self
    }
    /// Accept fields that aren't declared, stored as they come.
    pub fn additional_fields(mut self) -> Self {
        self.additional_fields = true;
        self
    }
    pub fn without_revisions(mut self) -> Self {
        self.revisions = false;
        self
    }
    /// Viewer on every record.
    pub fn read(mut self, who: impl IntoIterator<Item = Subject>) -> Self {
        self.access.read.extend(who);
        self
    }
    /// Editor on every record.
    pub fn write(mut self, who: impl IntoIterator<Item = Subject>) -> Self {
        self.access.write.extend(who);
        self
    }
    /// Owner on every record.
    pub fn admin(mut self, who: impl IntoIterator<Item = Subject>) -> Self {
        self.access.admin.extend(who);
        self
    }
    /// May add records. What that gives them is up to [`Collection::creator`].
    pub fn create(mut self, who: impl IntoIterator<Item = Subject>) -> Self {
        self.access.create.extend(who);
        self
    }
    /// What creating a record gives whoever did it: owning it, if not set.
    pub fn creator(mut self, creator: Creator) -> Self {
        self.access.creator = creator;
        self
    }
    /// Makes a `uuid` field hold a parent's id: a role on the parent is also a role on the
    /// record, up to `max_role`.
    pub fn parent(
        mut self,
        field: impl Into<String>,
        collection: impl Into<String>,
        max_role: Role,
    ) -> Self {
        let parent = Parent {
            collection: collection.into(),
            max_role,
            permissions: BTreeSet::new(),
        };
        self.access.parents.insert(field.into(), parent);
        self
    }
    /// What grants here can allow beside their role, for your own handlers to check.
    pub fn permissions<I: IntoIterator<Item = S>, S: Into<String>>(mut self, names: I) -> Self {
        self.access
            .permissions
            .extend(names.into_iter().map(Into::into));
        self
    }
    /// Passes on these permissions from a parent already set with [`Collection::parent`].
    ///
    /// # Panics
    ///
    /// If `field` isn't a parent yet.
    pub fn parent_permissions<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        field: &str,
        names: I,
    ) -> Self {
        let parent = self.access.parents.get_mut(field);
        let parent = parent.unwrap_or_else(|| panic!("{field} isn't a parent; call parent first"));
        parent.permissions.extend(names.into_iter().map(Into::into));
        self
    }
    /// Anyone may read, signed in or not.
    pub fn public_read(mut self) -> Self {
        self.access.public_read = true;
        self
    }
}

impl Field {
    pub fn of(kind: FieldType) -> Field {
        Field {
            kind,
            required: false,
            unique: false,
            indexed: false,
            searchable: false,
            min_length: None,
            max_length: None,
            min: None,
            max: None,
            values: vec![],
            items: None,
            max_items: None,
        }
    }
    pub fn string() -> Field {
        Field::of(FieldType::String)
    }
    /// Long text kept exactly as sent.
    pub fn text() -> Field {
        Field::of(FieldType::Text)
    }
    pub fn integer() -> Field {
        Field::of(FieldType::Integer)
    }
    pub fn number() -> Field {
        Field::of(FieldType::Number)
    }
    pub fn boolean() -> Field {
        Field::of(FieldType::Boolean)
    }
    pub fn datetime() -> Field {
        Field::of(FieldType::Datetime)
    }
    pub fn uuid() -> Field {
        Field::of(FieldType::Uuid)
    }
    pub fn object() -> Field {
        Field::of(FieldType::Object)
    }
    pub fn json() -> Field {
        Field::of(FieldType::Json)
    }
    /// Files by path. Needs `Config::files_dir`, or `[files]` in TOML.
    pub fn files() -> Field {
        Field::of(FieldType::Files)
    }
    pub fn enumeration<I: IntoIterator<Item = S>, S: Into<String>>(values: I) -> Field {
        Field {
            values: values.into_iter().map(Into::into).collect(),
            ..Field::of(FieldType::Enum)
        }
    }
    pub fn array(items: FieldType) -> Field {
        Field {
            items: Some(items),
            ..Field::of(FieldType::Array)
        }
    }
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }
    pub fn unique(mut self) -> Self {
        self.unique = true;
        self
    }
    pub fn indexed(mut self) -> Self {
        self.indexed = true;
        self
    }
    pub fn searchable(mut self) -> Self {
        self.searchable = true;
        self
    }
    pub fn min_length(mut self, n: usize) -> Self {
        self.min_length = Some(n);
        self
    }
    pub fn max_length(mut self, n: usize) -> Self {
        self.max_length = Some(n);
        self
    }
    pub fn min(mut self, n: f64) -> Self {
        self.min = Some(n);
        self
    }
    pub fn max(mut self, n: f64) -> Self {
        self.max = Some(n);
        self
    }
    pub fn max_items(mut self, n: usize) -> Self {
        self.max_items = Some(n);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
        [server]
        public_url = "http://127.0.0.1:8090"
        [auth]
        allowed_redirects = ["https://app.example.com/library/"]
    "#;

    #[test]
    fn providers_names_cannot_overlap() {
        let with = |prefixes: &[&str]| {
            let providers: String = prefixes
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    format!(
                        "[[oidc]]\nid = \"p{i}\"\nissuer = \"https://id{i}.example\"\nclient_id = \"c\"\ngroup_prefix = \"{p}\"\n"
                    )
                })
                .collect();
            Config::parse(&format!("{BASE}\n{providers}"))
        };
        // One provider may use the whole range.
        with(&[""]).unwrap();
        with(&["corp:", "partner:"]).unwrap();
        for bad in [
            &["", "partner:"][..],
            &["corp:", "corp:"],
            &["corp:", "corp:eu:"],
            &["corp:eu:", "corp:"],
        ] {
            let e = with(bad).unwrap_err().to_string();
            assert!(e.contains("group_prefix"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn code_and_toml_agree() {
        let from_toml = Config::parse(&format!(
            "{BASE}\n[collections.decks]\nfields.title = {{ type = \"string\", required = true, max_length = 20 }}\n\
             fields.tags = {{ type = \"array\", items = \"string\" }}\naccess.read = [\"group:staff\"]\naccess.create = [\"authenticated\"]"
        ))
        .unwrap();
        let from_code = Collection::new()
            .field("title", Field::string().required().max_length(20))
            .field("tags", Field::array(FieldType::String))
            .read([Subject::group("staff")])
            .create([Subject::authenticated()]);
        assert_eq!(
            format!("{:?}", from_toml.collections["decks"]),
            format!("{from_code:?}")
        );
        let p = OidcProvider::new("x", Url::parse("https://id.example").unwrap(), "c")
            .client_secret("hush");
        assert!(!format!("{p:?}").contains("hush"));
    }

    #[test]
    fn redirects_match_origin_and_path() {
        let c = Config::parse(BASE).unwrap();
        let ok = |s: &str| c.redirect_allowed(&Url::parse(s).unwrap());
        assert!(ok("https://app.example.com/library/"));
        assert!(ok("https://app.example.com/library/admin?x=1"));
        assert!(!ok("https://app.example.com/librarything"));
        assert!(!ok("https://app.example.com.evil.test/library/"));
        assert!(!ok("http://app.example.com/library/"));
        assert!(!ok("https://app.example.com:8443/library/"));
        assert!(!ok("https://user@app.example.com/library/"));
    }

    #[test]
    fn names_and_fields_are_checked() {
        let err = |extra: &str| {
            format!(
                "{:#}",
                Config::parse(&format!("{BASE}\n{extra}")).unwrap_err()
            )
        };
        assert!(err("[collections.Decks]").contains("names are"));
        assert!(
            err("[collections.d.fields.body]\ntype = \"text\"\nunique = true")
                .contains("only single values")
        );
        assert!(err("[collections.d.fields.s]\ntype = \"enum\"").contains("needs values"));
        assert!(err("[collections.d.access]\nread = [\"staff\"]").contains("isn't a subject"));
        assert!(err("[collections.d.fields.t]\ntype = \"array\"").contains("needs items"));
        assert!(err("[collections.d.fields.f]\ntype = \"files\"").contains("needs [files] dir"));
    }
}
