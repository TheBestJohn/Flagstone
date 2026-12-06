//! Signing in with the identity providers: discovery (lazy, so Flagstone starts while a provider
//! is unreachable), the authorisation code flow with PKCE, and reading who someone is from the
//! verified ID token (and the userinfo endpoint, if the config asks).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AccessToken, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, SubjectIdentifier, TokenResponse, reqwest,
};
use serde_json::Value;
use tokio::sync::RwLock;
use url::Url;

use crate::config::{Config, OidcProvider};

pub type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// How long discovery (and so the provider's signing keys) is trusted before fetching again.
const REDISCOVER: Duration = Duration::from_secs(3600);

pub struct Providers {
    callback: RedirectUrl,
    by_id: HashMap<String, Provider>,
}

struct Provider {
    http: reqwest::Client,
    config: OidcProvider,
    secret: Option<ClientSecret>,
    client: RwLock<Option<(Arc<OidcClient>, Instant)>>,
}

/// Where a sign-in starts: the provider's URL to send the browser to, and what to keep until the callback.
pub struct Started {
    pub url: Url,
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub groups: Vec<ProviderGroup>,
}

/// A group someone has from their provider: its name in Flagstone (with the provider's
/// `group_prefix`), and whether it's one of the provider's groups or a role it gives in this
/// application. Signing in joins only groups with the same issuer and kind, so a name alone
/// can't get anyone into another provider's group, or an ordinary group into a role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct ProviderGroup {
    pub name: String,
    pub kind: GroupKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupKind {
    Group,
    Role,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupKind::Group => "group",
            GroupKind::Role => "role",
        }
    }
}

impl ProviderGroup {
    /// A group by its full name, as an admin or a test gives it: a role if it's in the
    /// provider's role names (`<group_prefix>role:`), else a group. `None` for a provider
    /// Flagstone isn't configured with, such as Flagstone's own accounts.
    pub fn named(provider: Option<&OidcProvider>, name: &str) -> ProviderGroup {
        let prefix = provider.map_or("", |p| p.group_prefix.as_str());
        let role = name
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(ROLE_PREFIX));
        ProviderGroup {
            name: name.to_string(),
            kind: if role {
                GroupKind::Role
            } else {
                GroupKind::Group
            },
        }
    }
}

/// An address under `server.public_url`, which may itself have a path.
pub fn public_url(config: &Config, path: &str) -> Url {
    let mut base = config.server.public_url.clone();
    if !base.path().ends_with('/') {
        let p = format!("{}/", base.path());
        base.set_path(&p);
    }
    base.join(path.trim_start_matches('/'))
        .expect("a relative path joins")
}

fn http(p: &OidcProvider) -> anyhow::Result<reqwest::Client> {
    let mut http = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15));
    if let Some(path) = &p.ca_file {
        let what = || format!("oidc provider {}: ca_file {}", p.id, path.display());
        let pem = std::fs::read(path).with_context(what)?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).with_context(what)?;
        if certs.is_empty() {
            bail!("{} has no certificate in it", what());
        }
        http = http.tls_built_in_root_certs(false);
        for cert in certs {
            http = http.add_root_certificate(cert);
        }
    }
    Ok(http.build()?)
}

impl Providers {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let callback = RedirectUrl::new(public_url(config, "auth/callback").to_string())?;
        let mut by_id = HashMap::new();
        for p in &config.oidc {
            let secret = match (&p.client_secret, &p.client_secret_env) {
                (Some(secret), _) => Some(ClientSecret::new(secret.expose().to_string())),
                (None, None) => None,
                (None, Some(env)) => Some(ClientSecret::new(std::env::var(env).with_context(
                    || format!("oidc provider {}: set {env} to its client secret", p.id),
                )?)),
            };
            by_id.insert(
                p.id.clone(),
                Provider {
                    http: http(p)?,
                    config: p.clone(),
                    secret,
                    client: RwLock::new(None),
                },
            );
        }
        Ok(Providers { callback, by_id })
    }

    async fn client(&self, id: &str) -> anyhow::Result<(Arc<OidcClient>, &Provider)> {
        let p = self
            .by_id
            .get(id)
            .ok_or_else(|| anyhow!("no provider {id}"))?;
        if let Some((c, at)) = &*p.client.read().await
            && at.elapsed() < REDISCOVER
        {
            return Ok((c.clone(), p));
        }
        let mut slot = p.client.write().await;
        let issuer = IssuerUrl::new(p.config.issuer.as_str().trim_end_matches('/').to_string())?;
        let metadata = match CoreProviderMetadata::discover_async(issuer.clone(), &p.http).await {
            Ok(m) => m,
            // Some issuers are written with a trailing slash, and discovery compares exactly.
            Err(_) if p.config.issuer.as_str().ends_with('/') => {
                CoreProviderMetadata::discover_async(
                    IssuerUrl::new(p.config.issuer.to_string())?,
                    &p.http,
                )
                .await
                .with_context(|| format!("discovering {}", p.config.issuer))?
            }
            Err(e) => return Err(anyhow!(e).context(format!("discovering {}", p.config.issuer))),
        };
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(p.config.client_id.clone()),
            p.secret.clone(),
        )
        .set_redirect_uri(self.callback.clone());
        let client = Arc::new(client);
        *slot = Some((client.clone(), Instant::now()));
        Ok((client, p))
    }

    pub async fn start(&self, id: &str) -> anyhow::Result<Started> {
        let (client, provider) = self.client(id).await?;
        let config = &provider.config;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        for s in config.scopes.iter().filter(|s| *s != "openid") {
            req = req.add_scope(Scope::new(s.clone()));
        }
        let (url, state, nonce) = req.url();
        Ok(Started {
            url,
            state: state.secret().clone(),
            nonce: nonce.secret().clone(),
            pkce_verifier: verifier.secret().clone(),
        })
    }

    pub async fn finish(
        &self,
        id: &str,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> anyhow::Result<Identity> {
        let (client, provider) = self.client(id).await?;
        let config = &provider.config;
        let tokens = client
            .exchange_code(AuthorizationCode::new(code.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_string()))
            .request_async(&provider.http)
            .await
            .map_err(|e| anyhow!("the provider refused the code: {e}"))?;
        let id_token = tokens
            .id_token()
            .ok_or_else(|| anyhow!("the provider sent no ID token"))?;
        let claims = id_token
            .claims(&client.id_token_verifier(), &Nonce::new(nonce.to_string()))
            .map_err(|e| anyhow!("the ID token didn't verify: {e}"))?;

        // The signature is verified above, so the payload can be read for claims the typed
        // claims don't carry, such as groups.
        let raw = id_token.to_string();
        let payload = raw
            .split('.')
            .nth(1)
            .ok_or_else(|| anyhow!("the ID token isn't a JWT"))?;
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload.trim_end_matches('='))?)?;
        let mut groups = groups_from(payload.get(&config.groups_claim));
        if config.groups_from_userinfo {
            groups.extend(
                self.userinfo_groups(&client, tokens.access_token(), provider, claims.subject())
                    .await?,
            );
        }
        // Role names are only for roles, whether or not this provider gives any: neither
        // ID-token nor UserInfo groups may have one.
        groups.retain(|g| !g.starts_with(ROLE_PREFIX));
        let mut roles = match &config.roles_claim {
            Some(claim) => groups_from(payload.get(claim)),
            None => vec![],
        };
        let groups = named(&mut groups, config, "", GroupKind::Group)
            .chain(named(&mut roles, config, ROLE_PREFIX, GroupKind::Role))
            .collect();

        let verified = claims.email_verified().unwrap_or(false) || config.trust_email;
        Ok(Identity {
            issuer: claims.issuer().to_string(),
            subject: claims.subject().to_string(),
            email: claims.email().map(|e| e.to_string().to_lowercase()),
            email_verified: verified && claims.email().is_some(),
            name: claims
                .name()
                .and_then(|n| n.get(None))
                .map(|n| n.to_string())
                .or_else(|| claims.preferred_username().map(|u| u.to_string())),
            groups,
        })
    }

    async fn userinfo_groups(
        &self,
        client: &OidcClient,
        token: &AccessToken,
        provider: &Provider,
        subject: &SubjectIdentifier,
    ) -> anyhow::Result<Vec<String>> {
        let config = &provider.config;
        let Some(url) = client.user_info_url() else {
            bail!(
                "provider {} has no userinfo endpoint, but groups_from_userinfo is set",
                config.id
            )
        };
        let bytes = provider
            .http
            .get(url.url().clone())
            .bearer_auth(token.secret())
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let body: Value =
            serde_json::from_slice(&bytes).context("the userinfo response isn't JSON")?;
        // OpenID Connect Core 5.3.2: a userinfo response is only about this person if its `sub`
        // is exactly the ID token's. Otherwise its groups may be someone else's.
        if body.get("sub").and_then(Value::as_str) != Some(subject.as_str()) {
            bail!(
                "provider {}'s userinfo response isn't about the person who signed in: its sub doesn't match the ID token's",
                config.id
            );
        }
        Ok(groups_from(body.get(&config.groups_claim)))
    }
}

/// What a role from `roles_claim` starts with, as a group.
pub const ROLE_PREFIX: &str = "role:";

/// Up to 500 of a provider's groups or roles, as groups: named with `group_prefix` (and `role:`
/// for roles), leaving out empty and overlong names and teams' names.
fn named<'a>(
    names: &'a mut Vec<String>,
    config: &'a OidcProvider,
    before: &'static str,
    kind: GroupKind,
) -> impl Iterator<Item = ProviderGroup> + 'a {
    names.sort();
    names.dedup();
    names
        .drain(..)
        .filter(|g| !g.is_empty() && g.len() <= 200)
        .take(500)
        .map(move |g| format!("{}{before}{g}", config.group_prefix))
        // Only teams may have these names.
        .filter(|g| !crate::teams::reserved(g))
        .map(move |name| ProviderGroup { name, kind })
}

/// Group names from a claim: an array of names, an object keyed by name, or a single name.
fn groups_from(claim: Option<&Value>) -> Vec<String> {
    match claim {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_bad_ca_file_is_an_error_not_ignored() {
        let mut p = OidcProvider::new("x", Url::parse("https://id.example").unwrap(), "c");
        assert!(http(&p).is_ok());
        // There's no such file, and then one with no certificate in it.
        for path in [
            "/nonexistent.pem",
            concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
        ] {
            p.ca_file = Some(path.into());
            assert!(http(&p).is_err(), "{path}");
        }
    }

    #[test]
    fn group_claims_in_their_shapes() {
        assert_eq!(groups_from(Some(&json!(["a", "b", 3]))), ["a", "b"]);
        assert_eq!(
            groups_from(Some(&json!({"editor": {"123": "acme"}, "viewer": {}}))),
            ["editor", "viewer"]
        );
        assert_eq!(groups_from(Some(&json!("solo"))), ["solo"]);
        assert!(groups_from(None).is_empty());
    }

    #[test]
    fn public_urls_keep_a_base_path() {
        let c = Config::parse("[server]\npublic_url = \"https://h.example/fs\"").unwrap();
        assert_eq!(
            public_url(&c, "/auth/callback").as_str(),
            "https://h.example/fs/auth/callback"
        );
        let c = Config::parse("[server]\npublic_url = \"https://h.example\"").unwrap();
        assert_eq!(
            public_url(&c, "auth/callback").as_str(),
            "https://h.example/auth/callback"
        );
    }
}
