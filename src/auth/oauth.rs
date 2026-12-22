//! OpenID Connect bearer-token validation backed by a remote JWKS.
//!
//! [`OAuthProvider`] discovers the signing keys of the configured issuer via
//! `/.well-known/openid-configuration`, caches the JWKS, and validates RS256
//! access tokens. The cache refreshes when its TTL expires or when a token
//! names a `kid` the cache does not know, with a cooldown so unknown `kid`
//! values cannot force a fetch on every request.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::HeaderMap;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use super::{
    AuthError, AuthProvider, JwtClaims, Principal, ProtectedResourceMetadata, ScopeClaim,
    bearer_token, ensure_email_allowed,
};

/// How long a fetched JWKS is trusted without a refresh.
const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(3600);

/// How long after `jwks_ttl` known cached keys may still be served while a
/// single-flight background refresh updates the JWKS.
const DEFAULT_JWKS_MAX_STALE: Duration = Duration::from_secs(3600);

/// Minimum time between refreshes triggered by an unknown `kid`.
const UNKNOWN_KID_COOLDOWN: Duration = Duration::from_secs(30);

/// Shorter backoff after a failed refresh when no valid (non-expired) JWKS is cached.
const FAILED_FETCH_BACKOFF: Duration = Duration::from_secs(5);

/// Per-request timeout for discovery and JWKS fetches.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum size in bytes for OIDC discovery and JWKS JSON responses (1 MiB).
pub const MAX_OIDC_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    jwks_uri: String,
}

/// Signing keys indexed by `kid`, with the discovered `jwks_uri` and the time they were fetched.
struct KeyCache {
    keys: HashMap<String, DecodingKey>,
    jwks_uri: String,
    fetched_at: Instant,
}

/// Shared cache state protected by a read-mostly lock (never held across `.await`).
#[derive(Default)]
struct CacheState {
    entry: Option<KeyCache>,
    last_refresh_attempt: Option<Instant>,
    last_refresh_failed: bool,
}

enum CacheLookup {
    Hit(DecodingKey),
    StaleHit {
        key: DecodingKey,
        cached_jwks_uri: String,
    },
    MissCooldown,
    FailedCooldown,
    NeedsRefresh {
        cached_jwks_uri: Option<String>,
    },
}

impl CacheState {
    fn lookup(
        &self,
        kid: &str,
        jwks_ttl: Duration,
        jwks_max_stale: Duration,
        unknown_kid_cooldown: Duration,
    ) -> CacheLookup {
        let failed_backoff = unknown_kid_cooldown.min(FAILED_FETCH_BACKOFF);
        let in_failed_backoff = self.last_refresh_failed
            && self
                .last_refresh_attempt
                .is_some_and(|attempt| attempt.elapsed() < failed_backoff);

        if let Some(entry) = self.entry.as_ref() {
            let elapsed = entry.fetched_at.elapsed();
            let stale_ceiling = jwks_ttl.saturating_add(jwks_max_stale);

            if elapsed < jwks_ttl {
                if let Some(key) = entry.keys.get(kid) {
                    return CacheLookup::Hit(key.clone());
                }
                if self
                    .last_refresh_attempt
                    .is_some_and(|attempt| attempt.elapsed() < unknown_kid_cooldown)
                {
                    return CacheLookup::MissCooldown;
                }
                return CacheLookup::NeedsRefresh {
                    cached_jwks_uri: Some(entry.jwks_uri.clone()),
                };
            }

            if elapsed < stale_ceiling
                && let Some(key) = entry.keys.get(kid)
            {
                if in_failed_backoff {
                    return CacheLookup::Hit(key.clone());
                }
                return CacheLookup::StaleHit {
                    key: key.clone(),
                    cached_jwks_uri: entry.jwks_uri.clone(),
                };
            }
        }

        if in_failed_backoff {
            return CacheLookup::FailedCooldown;
        }

        CacheLookup::NeedsRefresh {
            cached_jwks_uri: self.entry.as_ref().map(|entry| entry.jwks_uri.clone()),
        }
    }

    fn record_failure(&mut self, at: Instant) {
        self.last_refresh_attempt = Some(at);
        self.last_refresh_failed = true;
    }

    fn record_success(
        &mut self,
        keys: HashMap<String, DecodingKey>,
        jwks_uri: String,
        at: Instant,
    ) {
        self.entry = Some(KeyCache {
            keys,
            jwks_uri,
            fetched_at: at,
        });
        self.last_refresh_attempt = Some(at);
        self.last_refresh_failed = false;
    }
}

/// Records a failed refresh attempt if an in-flight fetch future is cancelled/dropped.
struct RefreshAttemptGuard<'a> {
    cache: &'a RwLock<CacheState>,
    completed: bool,
}

impl Drop for RefreshAttemptGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let mut state = self.cache.write().unwrap_or_else(|e| e.into_inner());
            state.record_failure(Instant::now());
        }
    }
}

/// Shared JWKS fetch and cache state that can be cloned into background refresh tasks.
struct OAuthInner {
    client: reqwest::Client,
    issuer: String,
    issuer_url: reqwest::Url,
    cache: RwLock<CacheState>,
    refresh_lock: Arc<Mutex<()>>,
}

impl OAuthInner {
    /// Fetch the JWKS, reusing `cached_jwks_uri` when available and falling back
    /// to OIDC discovery if the cached endpoint fails or has not been discovered yet.
    async fn fetch_keys(
        &self,
        cached_jwks_uri: Option<&str>,
    ) -> Result<(HashMap<String, DecodingKey>, String), AuthError> {
        if let Some(uri) = cached_jwks_uri {
            match self.fetch_jwks(uri).await {
                Ok(keys) => return Ok((keys, uri.to_string())),
                Err(cached_err) => {
                    let discovered_uri = self.discover_jwks_uri().await?;
                    if discovered_uri == uri {
                        return Err(cached_err);
                    }
                    let keys = self.fetch_jwks(&discovered_uri).await?;
                    return Ok((keys, discovered_uri));
                }
            }
        }

        let discovered_uri = self.discover_jwks_uri().await?;
        let keys = self.fetch_jwks(&discovered_uri).await?;
        Ok((keys, discovered_uri))
    }

    /// Fetch and validate the issuer's OIDC discovery document, returning its `jwks_uri`.
    async fn discover_jwks_uri(&self) -> Result<String, AuthError> {
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let discovery: DiscoveryDocument = self.get_json(&discovery_url).await?;
        if discovery.issuer != self.issuer {
            return Err(AuthError::Backend(format!(
                "discovery issuer `{}` does not match configured issuer `{}`",
                discovery.issuer, self.issuer
            )));
        }
        let jwks_url = validate_jwks_url(&self.issuer_url, &discovery.jwks_uri)?;
        Ok(jwks_url.into())
    }

    /// Fetch and parse a JWKS document from a validated `jwks_uri`.
    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<HashMap<String, DecodingKey>, AuthError> {
        let jwks: jsonwebtoken::jwk::JwkSet = self.get_json(jwks_uri).await?;

        let mut keys = HashMap::new();
        for jwk in &jwks.keys {
            let Some(kid) = jwk.common.key_id.as_ref() else {
                continue;
            };
            let key = DecodingKey::from_jwk(jwk)
                .map_err(|error| AuthError::Backend(format!("unusable JWK `{kid}`: {error}")))?;
            keys.insert(kid.clone(), key);
        }
        Ok(keys)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T, AuthError> {
        let response = self
            .client
            .get(url)
            .timeout(FETCH_TIMEOUT)
            .send()
            .await
            .map_err(|error| AuthError::Backend(format!("GET {url} failed: {error}")))?;
        if response.status().is_redirection() {
            return Err(AuthError::Backend(format!(
                "GET {url} failed: redirects are not allowed ({})",
                response.status()
            )));
        }
        let mut response = response
            .error_for_status()
            .map_err(|error| AuthError::Backend(format!("GET {url} failed: {error}")))?;

        if let Some(content_length) = response.content_length()
            && content_length > MAX_OIDC_RESPONSE_BYTES as u64
        {
            return Err(AuthError::Backend(format!(
                "GET {url} failed: response exceeded maximum size of {MAX_OIDC_RESPONSE_BYTES} bytes"
            )));
        }

        let initial_capacity = response
            .content_length()
            .and_then(|len| usize::try_from(len).ok())
            .map(|len| len.min(MAX_OIDC_RESPONSE_BYTES))
            .unwrap_or(0)
            .min(64 * 1024);
        let mut body = Vec::with_capacity(initial_capacity);

        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| AuthError::Backend(format!("GET {url} failed: {error}")))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_OIDC_RESPONSE_BYTES {
                return Err(AuthError::Backend(format!(
                    "GET {url} failed: response exceeded maximum size of {MAX_OIDC_RESPONSE_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }

        serde_json::from_slice(&body)
            .map_err(|error| AuthError::Backend(format!("invalid JSON from {url}: {error}")))
    }
}

/// Validates OIDC access tokens signed with RS256 keys from the issuer's JWKS.
pub struct OAuthProvider {
    inner: Arc<OAuthInner>,
    validation: Validation,
    allowed_emails: Vec<String>,
    resource: String,
    jwks_ttl: Duration,
    jwks_max_stale: Duration,
    unknown_kid_cooldown: Duration,
}

impl OAuthProvider {
    /// Create a validator for tokens issued by `issuer` for `audience`.
    ///
    /// An empty `audience` skips the `aud` check. An empty `allowed_emails`
    /// list permits any email. `resource` is the public URL of this gateway,
    /// advertised through protected resource metadata. The issuer must use
    /// `https`, or `http` on a loopback host for local development.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        allowed_emails: Vec<String>,
        resource: impl Into<String>,
    ) -> Result<Self, AuthError> {
        let issuer = issuer.into();
        let issuer_url = validate_issuer_url(&issuer)?;

        let audience = audience.into();
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[issuer.as_str()]);
        let mut required = vec!["exp", "iss"];
        if audience.is_empty() {
            validation.validate_aud = false;
        } else {
            validation.set_audience(&[audience.as_str()]);
            required.push("aud");
        }
        validation.set_required_spec_claims(&required);

        let inner = Arc::new(OAuthInner {
            client: oidc_http_client()?,
            issuer,
            issuer_url,
            cache: RwLock::new(CacheState::default()),
            refresh_lock: Arc::new(Mutex::new(())),
        });

        Ok(Self {
            inner,
            validation,
            allowed_emails,
            resource: resource.into(),
            jwks_ttl: DEFAULT_JWKS_TTL,
            jwks_max_stale: DEFAULT_JWKS_MAX_STALE,
            unknown_kid_cooldown: UNKNOWN_KID_COOLDOWN,
        })
    }

    /// Override how long a fetched JWKS is cached before it is refreshed.
    pub fn with_jwks_ttl(mut self, ttl: Duration) -> Self {
        self.jwks_ttl = ttl;
        self
    }

    /// Override how long past `jwks_ttl` known cached keys may still be served
    /// while a background refresh runs. Setting `Duration::ZERO` disables stale
    /// serving and forces a synchronous refresh once `jwks_ttl` expires.
    pub fn with_jwks_max_stale(mut self, max_stale: Duration) -> Self {
        self.jwks_max_stale = max_stale;
        self
    }

    /// Override the minimum time between refreshes triggered by an unknown `kid`.
    pub fn with_unknown_kid_cooldown(mut self, cooldown: Duration) -> Self {
        self.unknown_kid_cooldown = cooldown;
        self
    }

    fn lookup_cache(&self, kid: &str) -> CacheLookup {
        let state = self.inner.cache.read().unwrap_or_else(|e| e.into_inner());
        state.lookup(
            kid,
            self.jwks_ttl,
            self.jwks_max_stale,
            self.unknown_kid_cooldown,
        )
    }

    /// Spawn a single-flight background JWKS refresh if no refresh is already running.
    fn trigger_background_refresh(&self, cached_jwks_uri: String) {
        let Ok(refresh_guard) = self.inner.refresh_lock.clone().try_lock_owned() else {
            return;
        };

        let inner = Arc::clone(&self.inner);
        let jwks_ttl = self.jwks_ttl;
        let failed_backoff = self.unknown_kid_cooldown.min(FAILED_FETCH_BACKOFF);

        tokio::spawn(async move {
            let _refresh_guard = refresh_guard;

            let effective_jwks_uri = {
                let state = inner.cache.read().unwrap_or_else(|e| e.into_inner());
                let already_fresh = state
                    .entry
                    .as_ref()
                    .is_some_and(|entry| entry.fetched_at.elapsed() < jwks_ttl);
                let in_failed_backoff = state.last_refresh_failed
                    && state
                        .last_refresh_attempt
                        .is_some_and(|attempt| attempt.elapsed() < failed_backoff);
                if already_fresh || in_failed_backoff {
                    return;
                }
                state
                    .entry
                    .as_ref()
                    .map(|entry| entry.jwks_uri.clone())
                    .unwrap_or(cached_jwks_uri)
            };

            let mut attempt_guard = RefreshAttemptGuard {
                cache: &inner.cache,
                completed: false,
            };
            let fetch_result = inner.fetch_keys(Some(&effective_jwks_uri)).await;
            attempt_guard.completed = true;

            let now = Instant::now();
            match fetch_result {
                Ok((keys, jwks_uri)) => {
                    let mut state = inner.cache.write().unwrap_or_else(|e| e.into_inner());
                    state.record_success(keys, jwks_uri, now);
                }
                Err(error) => {
                    tracing::warn!(
                        issuer = %inner.issuer,
                        error = %error,
                        "background JWKS refresh failed; continuing to serve cached keys within stale window"
                    );
                    let mut state = inner.cache.write().unwrap_or_else(|e| e.into_inner());
                    state.record_failure(now);
                }
            }
        });
    }

    /// Return the decoding key for `kid`, serving known keys immediately during
    /// the stale grace window while refreshing in the background, and fetching
    /// synchronously when the cache is cold, past `jwks_max_stale`, or missing
    /// the key after cooldown.
    async fn signing_key(&self, kid: &str) -> Result<DecodingKey, AuthError> {
        match self.lookup_cache(kid) {
            CacheLookup::Hit(key) => return Ok(key),
            CacheLookup::StaleHit {
                key,
                cached_jwks_uri,
            } => {
                self.trigger_background_refresh(cached_jwks_uri);
                return Ok(key);
            }
            CacheLookup::MissCooldown => return Err(unknown_kid(kid)),
            CacheLookup::FailedCooldown => return Err(refresh_backoff_error()),
            CacheLookup::NeedsRefresh { .. } => {}
        }

        // Coalesce concurrent refreshes without blocking cached reads.
        let _refresh_guard = self.inner.refresh_lock.lock().await;

        let cached_jwks_uri = match self.lookup_cache(kid) {
            CacheLookup::Hit(key) | CacheLookup::StaleHit { key, .. } => return Ok(key),
            CacheLookup::MissCooldown => return Err(unknown_kid(kid)),
            CacheLookup::FailedCooldown => return Err(refresh_backoff_error()),
            CacheLookup::NeedsRefresh { cached_jwks_uri } => cached_jwks_uri,
        };

        let mut attempt_guard = RefreshAttemptGuard {
            cache: &self.inner.cache,
            completed: false,
        };
        let fetch_result = self.inner.fetch_keys(cached_jwks_uri.as_deref()).await;
        attempt_guard.completed = true;

        let now = Instant::now();
        match fetch_result {
            Ok((keys, jwks_uri)) => {
                let key = keys.get(kid).cloned();
                let mut state = self.inner.cache.write().unwrap_or_else(|e| e.into_inner());
                state.record_success(keys, jwks_uri, now);
                key.ok_or_else(|| unknown_kid(kid))
            }
            Err(error) => {
                let mut state = self.inner.cache.write().unwrap_or_else(|e| e.into_inner());
                state.record_failure(now);
                Err(error)
            }
        }
    }
}

#[async_trait]
impl AuthProvider for OAuthProvider {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError> {
        let token = bearer_token(headers)?;
        let header = jsonwebtoken::decode_header(token)
            .map_err(|error| AuthError::InvalidCredentials(error.to_string()))?;
        let kid = header
            .kid
            .ok_or_else(|| AuthError::InvalidCredentials("token has no `kid`".to_string()))?;

        let key = self.signing_key(&kid).await?;
        let data = jsonwebtoken::decode::<JwtClaims>(token, &key, &self.validation)
            .map_err(|error| AuthError::InvalidCredentials(error.to_string()))?;
        let claims = data.claims;

        ensure_email_allowed(
            &self.allowed_emails,
            claims.email.as_deref(),
            claims.email_verified,
        )?;

        let scopes = claims
            .scope
            .map(ScopeClaim::into_scopes)
            .unwrap_or_default();

        Ok(Principal {
            subject: claims.sub,
            email: claims.email,
            scopes,
        })
    }

    fn protected_resource_metadata(&self) -> Option<ProtectedResourceMetadata> {
        let mut metadata = ProtectedResourceMetadata::new(self.resource.clone());
        metadata.authorization_servers = vec![self.inner.issuer.clone()];
        Some(metadata)
    }
}

fn unknown_kid(kid: &str) -> AuthError {
    AuthError::InvalidCredentials(format!("unknown signing key `{kid}`"))
}

fn refresh_backoff_error() -> AuthError {
    AuthError::Backend("JWKS refresh is temporarily backed off after a recent failure".to_string())
}

/// Build a dedicated HTTP client for OIDC discovery and JWKS fetches with
/// redirects disabled so responses cannot steer requests across schemes or hosts.
fn oidc_http_client() -> Result<reqwest::Client, AuthError> {
    reqwest::Client::builder()
        .user_agent(concat!("mcpgate/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| AuthError::Backend(error.to_string()))
}

fn validate_oidc_scheme(url: &reqwest::Url, label: &str, raw: &str) -> Result<(), AuthError> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if url.host_str().is_some_and(crate::config::is_loopback_host) => Ok(()),
        _ => Err(AuthError::Backend(format!(
            "{label} `{raw}` must use https (http is only allowed on loopback)"
        ))),
    }
}

/// Accept `https` issuers, and `http` only for loopback hosts used in tests
/// and local development.
fn validate_issuer_url(issuer: &str) -> Result<reqwest::Url, AuthError> {
    let url = reqwest::Url::parse(issuer)
        .map_err(|error| AuthError::Backend(format!("invalid issuer URL `{issuer}`: {error}")))?;
    validate_oidc_scheme(&url, "issuer", issuer)?;
    Ok(url)
}

/// Validate `jwks_uri` from the OIDC discovery document against the configured
/// issuer: enforce the HTTPS-or-loopback policy, forbid scheme downgrades, and
/// require the same origin as the configured issuer.
fn validate_jwks_url(issuer_url: &reqwest::Url, jwks_uri: &str) -> Result<reqwest::Url, AuthError> {
    let url = reqwest::Url::parse(jwks_uri)
        .map_err(|error| AuthError::Backend(format!("invalid jwks_uri `{jwks_uri}`: {error}")))?;
    validate_oidc_scheme(&url, "jwks_uri", jwks_uri)?;
    if url.scheme() != issuer_url.scheme() {
        return Err(AuthError::Backend(format!(
            "jwks_uri `{jwks_uri}` scheme `{}` does not match issuer scheme `{}`",
            url.scheme(),
            issuer_url.scheme()
        )));
    }
    if url.origin() != issuer_url.origin() {
        return Err(AuthError::Backend(format!(
            "jwks_uri `{jwks_uri}` must share origin with issuer `{issuer_url}`"
        )));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_same_origin_https_jwks_uri() {
        let issuer = validate_issuer_url("https://auth.example.com/tenant").unwrap();
        let jwks = validate_jwks_url(&issuer, "https://auth.example.com/oauth2/v1/keys").unwrap();
        assert_eq!(jwks.as_str(), "https://auth.example.com/oauth2/v1/keys");

        let explicit_port =
            validate_jwks_url(&issuer, "https://auth.example.com:443/jwks").unwrap();
        assert_eq!(explicit_port.as_str(), "https://auth.example.com/jwks");
    }

    #[test]
    fn accepts_same_origin_loopback_http_jwks_uri() {
        let issuer = validate_issuer_url("http://127.0.0.1:8080").unwrap();
        let jwks = validate_jwks_url(&issuer, "http://127.0.0.1:8080/jwks").unwrap();
        assert_eq!(jwks.as_str(), "http://127.0.0.1:8080/jwks");
    }

    #[test]
    fn rejects_non_https_remote_jwks_uri() {
        let issuer = validate_issuer_url("https://auth.example.com").unwrap();
        let err = validate_jwks_url(&issuer, "http://auth.example.com/jwks").unwrap_err();
        assert!(matches!(err, AuthError::Backend(_)), "{err:?}");
    }

    #[test]
    fn rejects_https_to_http_loopback_downgrade() {
        let issuer = validate_issuer_url("https://auth.example.com").unwrap();
        let err = validate_jwks_url(&issuer, "http://127.0.0.1:8080/jwks").unwrap_err();
        assert!(matches!(err, AuthError::Backend(_)), "{err:?}");
    }

    #[test]
    fn rejects_cross_origin_https_jwks_uri() {
        let issuer = validate_issuer_url("https://auth.example.com").unwrap();
        for bad in [
            "https://evil.example.com/jwks",
            "https://auth.example.com:8443/jwks",
            "https://127.0.0.1/jwks",
            "https://169.254.169.254/latest/meta-data",
        ] {
            let err = validate_jwks_url(&issuer, bad).unwrap_err();
            assert!(
                matches!(err, AuthError::Backend(_)),
                "expected Backend error for {bad}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_cross_port_loopback_jwks_uri() {
        let issuer = validate_issuer_url("http://127.0.0.1:8080").unwrap();
        let err = validate_jwks_url(&issuer, "http://127.0.0.1:9090/jwks").unwrap_err();
        assert!(matches!(err, AuthError::Backend(_)), "{err:?}");
    }
}
