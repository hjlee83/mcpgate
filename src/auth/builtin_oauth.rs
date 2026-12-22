//! Self-hosted built-in OAuth 2.1 authorization server and token validator.
//!
//! When `[auth] mode = "builtin_oauth"` is enabled, `mcpgate` serves:
//! - `GET /.well-known/oauth-protected-resource` (RFC 9728)
//! - `GET /.well-known/oauth-authorization-server` (RFC 8414)
//! - `POST /oauth/register` (RFC 7591 stateless dynamic client registration)
//! - `GET /oauth/authorize` and `GET /oauth/callback/google` (PKCE S256 + Google SSO + `allowed_emails`)
//! - `POST /oauth/token` (`authorization_code` and `refresh_token` grants)
//! - `POST /oauth/revoke` (RFC 7009 token revocation)
//!
//! Access tokens, refresh tokens, and dynamically registered client identifiers
//! are stateless HMAC/JWT artifacts signed with domain-separated keys derived from
//! `signing_secret_env`. Pending Google OAuth nonces, authorization codes, and
//! revoked token `jti`s live in bounded in-memory maps.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::extract::rejection::{FormRejection, JsonRejection, QueryRejection};
use axum::extract::{Form, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, LOCATION, PRAGMA, REFERRER_POLICY,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;

use super::{
    AuthError, AuthProvider, AuthorizationServerMetadata, Principal, ProtectedResourceMetadata,
    bearer_token,
};
use crate::config::is_loopback_host;
use crate::proxy::ProxyState;

/// Default Google OAuth 2.0 authorization endpoint.
pub const DEFAULT_GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// Default Google OAuth 2.0 token endpoint.
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Default Google OpenID Connect userinfo endpoint.
pub const DEFAULT_GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";

/// Lifetime of an issued one-time authorization code (5 minutes).
const AUTH_CODE_TTL: Duration = Duration::from_secs(300);

/// Lifetime of the HMAC-signed Google OAuth `state` parameter (10 minutes).
const STATE_TOKEN_TTL_SECS: i64 = 600;

/// Lifetime of a pending one-time Google OAuth login nonce (10 minutes).
const PENDING_STATE_TTL: Duration = Duration::from_secs(600);

/// Maximum number of active pending Google OAuth login nonces kept in memory.
const MAX_PENDING_STATES: usize = 1_024;

/// Maximum number of active authorization codes kept in memory.
const MAX_AUTH_CODES: usize = 1_024;

/// Maximum number of revoked token `jti` entries kept in memory.
const MAX_REVOKED_JTIS: usize = 10_000;

/// Per-request timeout for Google OAuth token and userinfo HTTP calls.
const GOOGLE_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Prefix for stateless RFC 7591 dynamically registered client identifiers.
const DCR_ID_PREFIX: &str = "dcr.";

/// Schema version embedded in signed DCR client identifiers.
const DCR_PAYLOAD_VERSION: u8 = 1;

/// Maximum number of redirect URIs accepted during dynamic client registration.
const MAX_DCR_REDIRECT_URIS: usize = 8;

/// Maximum length of an optional DCR `client_name`, in Unicode scalar values.
const MAX_DCR_CLIENT_NAME_CHARS: usize = 128;

/// Message displayed on `403 Forbidden` when a Google account is unverified or not allow-listed.
const ACCESS_DENIED_MESSAGE: &str =
    "Access denied: this Google account is not authorized for this mcpgate instance.";

/// Content-Security-Policy applied to authorization HTML error pages.
const AUTHORIZE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";

/// Runtime configuration for [`BuiltinOAuthProvider`].
#[derive(Debug, Clone)]
pub struct BuiltinOAuthConfig {
    /// Canonical public base URL (`https://...`, or loopback `http://...`).
    pub public_url: String,
    /// Optional static OAuth client identifier.
    pub client_id: Option<String>,
    /// Optional static OAuth client secret (required when `client_id` is `Some`).
    pub client_secret: Option<String>,
    /// Google OAuth 2.0 client identifier (loaded from environment).
    pub google_client_id: String,
    /// Google OAuth 2.0 client secret (loaded from environment).
    pub google_client_secret: String,
    /// Required allow-list of authorized Google account email addresses (case-insensitive).
    pub allowed_emails: Vec<String>,
    /// Master HMAC secret used to derive JWT, OAuth state, and DCR signing keys.
    pub signing_secret: Vec<u8>,
    /// Optional allow-list of exact redirect URIs.
    pub allowed_redirect_uris: Vec<String>,
    /// Access token TTL in seconds.
    pub access_token_ttl_secs: u64,
    /// Refresh token TTL in seconds.
    pub refresh_token_ttl_secs: u64,
    /// Whether stateless RFC 7591 dynamic client registration (`POST /oauth/register`) is enabled.
    pub registration_enabled: bool,
    /// Google OAuth 2.0 authorization endpoint (defaults to [`DEFAULT_GOOGLE_AUTH_URL`]).
    pub google_auth_url: Option<String>,
    /// Google OAuth 2.0 token endpoint (defaults to [`DEFAULT_GOOGLE_TOKEN_URL`]).
    pub google_token_url: Option<String>,
    /// Google OpenID Connect userinfo endpoint (defaults to [`DEFAULT_GOOGLE_USERINFO_URL`]).
    pub google_userinfo_url: Option<String>,
}

struct StaticClient {
    client_id: String,
    client_secret: String,
}

struct AuthCodeEntry {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: Option<String>,
    subject: String,
    expires_at: Instant,
}

struct BuiltinOAuthInner {
    public_url: String,
    static_client: Option<StaticClient>,
    google_client_id: String,
    google_client_secret: String,
    google_auth_url: String,
    google_token_url: String,
    google_userinfo_url: String,
    allowed_emails: HashSet<String>,
    allowed_redirect_uris: Vec<String>,
    access_token_ttl_secs: u64,
    refresh_token_ttl_secs: u64,
    registration_enabled: bool,
    http_client: reqwest::Client,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    validation: Validation,
    state_key: hmac::Key,
    dcr_id_key: hmac::Key,
    dcr_secret_key: hmac::Key,
    pending_states: Mutex<HashMap<String, Instant>>,
    auth_codes: Mutex<HashMap<String, AuthCodeEntry>>,
    revoked_jtis: Mutex<HashMap<String, i64>>,
}

/// Self-hosted OAuth 2.1 authorization server and bearer token validator.
#[derive(Clone)]
pub struct BuiltinOAuthProvider {
    inner: Arc<BuiltinOAuthInner>,
}

impl BuiltinOAuthProvider {
    /// Build a provider from explicit runtime configuration.
    pub fn new(config: BuiltinOAuthConfig) -> Result<Self, AuthError> {
        let public_url = validate_and_normalize_public_url(&config.public_url)?;

        let static_client = match (config.client_id, config.client_secret) {
            (Some(client_id), Some(client_secret)) => {
                if client_id.trim().is_empty() {
                    return Err(AuthError::Backend(
                        "builtin_oauth `client_id` must not be empty".to_string(),
                    ));
                }
                if client_secret.is_empty() {
                    return Err(AuthError::Backend(
                        "builtin_oauth client secret must not be empty".to_string(),
                    ));
                }
                Some(StaticClient {
                    client_id,
                    client_secret,
                })
            }
            (Some(_), None) => {
                return Err(AuthError::Backend(
                    "builtin_oauth client secret must not be empty".to_string(),
                ));
            }
            (None, Some(_)) => {
                return Err(AuthError::Backend(
                    "builtin_oauth `client_id` must be set when `client_secret` is provided"
                        .to_string(),
                ));
            }
            (None, None) => None,
        };
        if static_client.is_none() && !config.registration_enabled {
            return Err(AuthError::Backend(
                "builtin_oauth must configure either `client_id` or `registration_enabled = true`"
                    .to_string(),
            ));
        }
        if config.google_client_id.trim().is_empty() {
            return Err(AuthError::Backend(
                "builtin_oauth `google_client_id` must not be empty".to_string(),
            ));
        }
        if config.google_client_secret.is_empty() {
            return Err(AuthError::Backend(
                "builtin_oauth `google_client_secret` must not be empty".to_string(),
            ));
        }
        if config.allowed_emails.is_empty() {
            return Err(AuthError::Backend(
                "builtin_oauth `allowed_emails` must contain at least one email address"
                    .to_string(),
            ));
        }
        let mut allowed_emails = HashSet::with_capacity(config.allowed_emails.len());
        for email in &config.allowed_emails {
            if !is_valid_email_entry(email) {
                return Err(AuthError::Backend(format!(
                    "invalid builtin_oauth `allowed_emails` entry `{email}`"
                )));
            }
            allowed_emails.insert(normalize_email(email));
        }
        if config.signing_secret.is_empty() {
            return Err(AuthError::Backend(
                "builtin_oauth signing secret must not be empty".to_string(),
            ));
        }
        if config.access_token_ttl_secs == 0 || config.refresh_token_ttl_secs == 0 {
            return Err(AuthError::Backend(
                "builtin_oauth token TTLs must be greater than zero".to_string(),
            ));
        }
        for uri in &config.allowed_redirect_uris {
            validate_redirect_uri_url(uri).map_err(|reason| {
                AuthError::Backend(format!(
                    "invalid allowed_redirect_uris entry `{uri}`: {reason}"
                ))
            })?;
        }
        let google_auth_url = validate_google_endpoint_url(
            "google_auth_url",
            config
                .google_auth_url
                .as_deref()
                .unwrap_or(DEFAULT_GOOGLE_AUTH_URL),
        )?;
        let google_token_url = validate_google_endpoint_url(
            "google_token_url",
            config
                .google_token_url
                .as_deref()
                .unwrap_or(DEFAULT_GOOGLE_TOKEN_URL),
        )?;
        let google_userinfo_url = validate_google_endpoint_url(
            "google_userinfo_url",
            config
                .google_userinfo_url
                .as_deref()
                .unwrap_or(DEFAULT_GOOGLE_USERINFO_URL),
        )?;

        let http_client = reqwest::Client::builder()
            .user_agent(concat!("mcpgate/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(GOOGLE_HTTP_TIMEOUT)
            .build()
            .map_err(|error| AuthError::Backend(error.to_string()))?;

        // Derive domain-separated subkeys so JWTs, OAuth state tokens, and DCR artifacts cannot substitute for each other.
        let master = hmac::Key::new(hmac::HMAC_SHA256, &config.signing_secret);
        let jwt_key = hmac::sign(&master, b"mcpgate:builtin_oauth:jwt:v1");
        let state_key_bytes = hmac::sign(&master, b"mcpgate:builtin_oauth:google_state:v1");
        let dcr_id_key_bytes = hmac::sign(&master, b"mcpgate-builtin-oauth-dcr-v1");
        let dcr_secret_key_bytes = hmac::sign(&master, b"mcpgate-builtin-oauth-dcr-secret-v1");

        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[public_url.as_str()]);
        validation.validate_aud = false;
        validation.leeway = 0;
        validation.set_required_spec_claims(&["exp", "iss", "sub", "jti"]);

        Ok(Self {
            inner: Arc::new(BuiltinOAuthInner {
                public_url,
                static_client,
                google_client_id: config.google_client_id.trim().to_string(),
                google_client_secret: config.google_client_secret,
                google_auth_url,
                google_token_url,
                google_userinfo_url,
                allowed_emails,
                allowed_redirect_uris: config.allowed_redirect_uris,
                access_token_ttl_secs: config.access_token_ttl_secs,
                refresh_token_ttl_secs: config.refresh_token_ttl_secs,
                registration_enabled: config.registration_enabled,
                http_client,
                encoding_key: EncodingKey::from_secret(jwt_key.as_ref()),
                decoding_key: DecodingKey::from_secret(jwt_key.as_ref()),
                validation,
                state_key: hmac::Key::new(hmac::HMAC_SHA256, state_key_bytes.as_ref()),
                dcr_id_key: hmac::Key::new(hmac::HMAC_SHA256, dcr_id_key_bytes.as_ref()),
                dcr_secret_key: hmac::Key::new(hmac::HMAC_SHA256, dcr_secret_key_bytes.as_ref()),
                pending_states: Mutex::new(HashMap::new()),
                auth_codes: Mutex::new(HashMap::new()),
                revoked_jtis: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Build a provider by loading secrets from the configured environment variables.
    ///
    /// `client_secret_env` is only read when `client_id` is `Some`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_env(
        public_url: impl Into<String>,
        client_id: Option<&str>,
        client_secret_env: &str,
        google_client_id_env: &str,
        google_client_secret_env: &str,
        allowed_emails: Vec<String>,
        signing_secret_env: &str,
        allowed_redirect_uris: Vec<String>,
        access_token_ttl_secs: u64,
        refresh_token_ttl_secs: u64,
        registration_enabled: bool,
    ) -> Result<Self, AuthError> {
        let (client_id, client_secret) = match client_id {
            Some(id) => (
                Some(id.to_string()),
                Some(read_non_empty_env(client_secret_env)?),
            ),
            None => (None, None),
        };
        let google_client_id = read_non_empty_env(google_client_id_env)?;
        let google_client_secret = read_non_empty_env(google_client_secret_env)?;
        let signing_secret = read_non_empty_env(signing_secret_env)?.into_bytes();

        Self::new(BuiltinOAuthConfig {
            public_url: public_url.into(),
            client_id,
            client_secret,
            google_client_id,
            google_client_secret,
            allowed_emails,
            signing_secret,
            allowed_redirect_uris,
            access_token_ttl_secs,
            refresh_token_ttl_secs,
            registration_enabled,
            google_auth_url: None,
            google_token_url: None,
            google_userinfo_url: None,
        })
    }

    /// Whether `email` matches the configured `allowed_emails` allow-list (case-insensitive).
    fn is_email_allowed(&self, email: &str) -> bool {
        self.inner.allowed_emails.contains(&normalize_email(email))
    }

    /// Canonical public base URL used as `issuer` and `resource`.
    pub fn public_url(&self) -> &str {
        &self.inner.public_url
    }

    /// Check whether `redirect_uri` is permitted by safety rules and the optional allow-list.
    fn is_redirect_uri_allowed(&self, redirect_uri: &str) -> Result<(), &'static str> {
        validate_redirect_uri_url(redirect_uri)?;
        if !self.inner.allowed_redirect_uris.is_empty()
            && !self
                .inner
                .allowed_redirect_uris
                .iter()
                .any(|allowed| allowed == redirect_uri)
        {
            return Err("redirect_uri is not in allowed_redirect_uris");
        }
        Ok(())
    }

    fn issue_dcr_client(
        &self,
        redirect_uris: Vec<String>,
        auth_method: String,
        client_name: Option<String>,
    ) -> Result<RegisterResponse, AuthError> {
        let now = now_secs();
        let payload = DcrPayload {
            v: DCR_PAYLOAD_VERSION,
            r: redirect_uris.clone(),
            m: auth_method.clone(),
            n: client_name.clone(),
            i: random_nonce_16()?,
            iat: now,
        };
        let json_bytes = serde_json::to_vec(&payload).map_err(|error| {
            AuthError::Backend(format!("failed to encode DCR payload: {error}"))
        })?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(json_bytes);
        let signature = hmac::sign(&self.inner.dcr_id_key, payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.as_ref());
        let client_id = format!("{DCR_ID_PREFIX}{payload_b64}.{sig_b64}");

        let (client_secret, client_secret_expires_at) = if auth_method == "none" {
            (None, None)
        } else {
            (Some(self.derive_dcr_secret(&client_id)), Some(0))
        };

        Ok(RegisterResponse {
            client_id,
            client_secret,
            client_id_issued_at: now,
            client_secret_expires_at,
            redirect_uris,
            token_endpoint_auth_method: auth_method,
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            client_name,
        })
    }

    fn verify_dcr_client(&self, client_id: &str) -> Option<DcrPayload> {
        if !self.inner.registration_enabled {
            return None;
        }
        let rest = client_id.strip_prefix(DCR_ID_PREFIX)?;
        let (payload_b64, sig_b64) = rest.split_once('.')?;
        if sig_b64.contains('.') {
            return None;
        }
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        hmac::verify(&self.inner.dcr_id_key, payload_b64.as_bytes(), &sig_bytes).ok()?;
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let payload: DcrPayload = serde_json::from_slice(&payload_bytes).ok()?;
        if payload.v != DCR_PAYLOAD_VERSION
            || payload.r.is_empty()
            || payload.r.len() > MAX_DCR_REDIRECT_URIS
            || !is_valid_dcr_auth_method(&payload.m)
        {
            return None;
        }
        Some(payload)
    }

    fn derive_dcr_secret(&self, client_id: &str) -> String {
        let signature = hmac::sign(&self.inner.dcr_secret_key, client_id.as_bytes());
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    }

    /// Validate `client_id` and `redirect_uri` for `/oauth/authorize` and `/oauth/callback/google`.
    fn validate_authorize_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<(), (&'static str, &'static str)> {
        if let Some(static_client) = &self.inner.static_client
            && ct_eq_secret(client_id, &static_client.client_id)
        {
            self.is_redirect_uri_allowed(redirect_uri)
                .map_err(|reason| ("invalid_request", reason))?;
            return Ok(());
        }

        if let Some(dcr) = self.verify_dcr_client(client_id) {
            self.is_redirect_uri_allowed(redirect_uri)
                .map_err(|reason| ("invalid_request", reason))?;
            if !dcr.r.iter().any(|allowed| allowed == redirect_uri) {
                return Err((
                    "invalid_request",
                    "redirect_uri is not registered for this client.",
                ));
            }
            return Ok(());
        }

        Err(("invalid_client", "Unknown client_id."))
    }

    fn sign_google_state(&self, payload: &GoogleStatePayload) -> Result<String, AuthError> {
        let json_bytes = serde_json::to_vec(payload).map_err(|error| {
            AuthError::Backend(format!("failed to encode Google OAuth state: {error}"))
        })?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(json_bytes);
        let signature = hmac::sign(&self.inner.state_key, payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.as_ref());
        Ok(format!("{payload_b64}.{sig_b64}"))
    }

    fn verify_google_state(&self, token: &str) -> Option<GoogleStatePayload> {
        let (payload_b64, sig_b64) = token.split_once('.')?;
        if sig_b64.contains('.') {
            return None;
        }
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        hmac::verify(&self.inner.state_key, payload_b64.as_bytes(), &sig_bytes).ok()?;
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let payload: GoogleStatePayload = serde_json::from_slice(&payload_bytes).ok()?;
        if payload.exp <= now_secs() || payload.nonce.is_empty() {
            return None;
        }
        Some(payload)
    }

    fn store_pending_state(&self, nonce: String) {
        let now = Instant::now();
        let mut store = self
            .inner
            .pending_states
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.retain(|_, expires_at| *expires_at > now);
        if store.len() >= MAX_PENDING_STATES
            && let Some(oldest_key) = store
                .iter()
                .min_by_key(|(_, expires_at)| **expires_at)
                .map(|(k, _)| k.clone())
        {
            store.remove(&oldest_key);
        }
        store.insert(nonce, now + PENDING_STATE_TTL);
    }

    /// Atomically check and consume a pending Google OAuth nonce so each callback runs once.
    fn consume_pending_state(&self, nonce: &str) -> bool {
        let now = Instant::now();
        let mut store = self
            .inner
            .pending_states
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.retain(|_, expires_at| *expires_at > now);
        store.remove(nonce).is_some()
    }

    fn issue_auth_code(
        &self,
        client_id: String,
        redirect_uri: String,
        code_challenge: String,
        scope: Option<String>,
        subject: String,
    ) -> Result<String, AuthError> {
        let code = random_token()?;
        let now = Instant::now();
        let entry = AuthCodeEntry {
            client_id,
            redirect_uri,
            code_challenge,
            scope,
            subject,
            expires_at: now + AUTH_CODE_TTL,
        };

        let mut store = self
            .inner
            .auth_codes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.retain(|_, existing| existing.expires_at > now);
        if store.len() >= MAX_AUTH_CODES
            && let Some(oldest_key) = store
                .iter()
                .min_by_key(|(_, existing)| existing.expires_at)
                .map(|(k, _)| k.clone())
        {
            store.remove(&oldest_key);
        }
        store.insert(code.clone(), entry);
        Ok(code)
    }

    fn consume_auth_code(&self, code: &str) -> Option<AuthCodeEntry> {
        let now = Instant::now();
        let mut store = self
            .inner
            .auth_codes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.retain(|_, existing| existing.expires_at > now);
        store.remove(code)
    }

    fn issue_token_pair(
        &self,
        client_id: &str,
        subject: &str,
        scope: Option<&str>,
    ) -> Result<TokenResponse, AuthError> {
        let now = now_secs();
        let access_exp = now + self.inner.access_token_ttl_secs as i64;
        let refresh_exp = now + self.inner.refresh_token_ttl_secs as i64;

        let access_claims = TokenClaims {
            iss: self.inner.public_url.clone(),
            sub: subject.to_string(),
            client_id: client_id.to_string(),
            typ: "access".to_string(),
            jti: random_token()?,
            iat: now,
            exp: access_exp,
            scope: scope.map(ToString::to_string),
        };
        let refresh_claims = TokenClaims {
            iss: self.inner.public_url.clone(),
            sub: subject.to_string(),
            client_id: client_id.to_string(),
            typ: "refresh".to_string(),
            jti: random_token()?,
            iat: now,
            exp: refresh_exp,
            scope: scope.map(ToString::to_string),
        };

        let header = Header::new(Algorithm::HS256);
        let access_token = jsonwebtoken::encode(&header, &access_claims, &self.inner.encoding_key)
            .map_err(|error| AuthError::Backend(format!("failed to sign access token: {error}")))?;
        let refresh_token =
            jsonwebtoken::encode(&header, &refresh_claims, &self.inner.encoding_key).map_err(
                |error| AuthError::Backend(format!("failed to sign refresh token: {error}")),
            )?;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.inner.access_token_ttl_secs,
            refresh_token,
            scope: scope.map(ToString::to_string),
        })
    }

    fn verify_token(
        &self,
        token: &str,
        expected_type: Option<&str>,
    ) -> Result<TokenClaims, AuthError> {
        let data = jsonwebtoken::decode::<TokenClaims>(
            token,
            &self.inner.decoding_key,
            &self.inner.validation,
        )
        .map_err(|error| AuthError::InvalidCredentials(error.to_string()))?;
        let claims = data.claims;

        if let Some(expected) = expected_type
            && claims.typ != expected
        {
            return Err(AuthError::InvalidCredentials(format!(
                "expected `{expected}` token type"
            )));
        }
        Ok(claims)
    }

    fn is_revoked(&self, jti: &str) -> bool {
        let now = now_secs();
        let store = self
            .inner
            .revoked_jtis
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.get(jti).is_some_and(|&exp| exp > now)
    }

    fn revoke_jti(&self, jti: String, exp: i64) {
        let now = now_secs();
        if exp <= now {
            return;
        }
        let mut store = self
            .inner
            .revoked_jtis
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        prune_and_insert_revoked(&mut store, jti, exp, now);
    }

    /// Atomically verify a refresh token `jti` is unrevoked and mark it revoked for rotation.
    fn claim_refresh_jti(&self, jti: String, exp: i64) -> bool {
        let now = now_secs();
        if exp <= now {
            return false;
        }
        let mut store = self
            .inner
            .revoked_jtis
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.retain(|_, &mut entry_exp| entry_exp > now);
        if store.contains_key(&jti) {
            return false;
        }
        prune_and_insert_revoked(&mut store, jti, exp, now);
        true
    }

    /// Authenticate a static confidential client or a stateless DCR client.
    ///
    /// Clients such as Google/Gemini may send HTTP Basic credentials alongside
    /// redundant `client_id` (and optionally `client_secret`) form fields. Matching
    /// non-empty form values are accepted; conflicting values return `invalid_request`.
    /// Public DCR clients (`token_endpoint_auth_method == "none"`) authenticate with
    /// their signed `client_id` in the form body and must not present a Basic header
    /// or `client_secret`.
    fn authenticate_client(
        &self,
        headers: &HeaderMap,
        form_client_id: Option<&str>,
        form_client_secret: Option<&str>,
    ) -> Result<String, OAuthHttpError> {
        let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
        let first_auth = auth_headers.next();
        if auth_headers.next().is_some() {
            return Err(OAuthHttpError::bad_request(
                "invalid_request",
                "multiple Authorization headers are not permitted",
            ));
        }

        let form_id = form_client_id.filter(|s| !s.is_empty());
        let form_secret = form_client_secret.filter(|s| !s.is_empty());

        let (presented_id, presented_secret, used_basic) = match first_auth {
            Some(header_value) => {
                let raw = header_value.to_str().map_err(|_| {
                    OAuthHttpError::invalid_client("Authorization header is not valid UTF-8")
                })?;
                let (basic_id, basic_secret) = parse_basic_auth(raw).ok_or_else(|| {
                    OAuthHttpError::invalid_client("invalid HTTP Basic credentials")
                })?;
                if let Some(id) = form_id
                    && !ct_eq_secret(id, &basic_id)
                {
                    return Err(OAuthHttpError::bad_request(
                        "invalid_request",
                        "conflicting client_id in Authorization header and form body",
                    ));
                }
                if let Some(secret) = form_secret
                    && !ct_eq_secret(secret, &basic_secret)
                {
                    return Err(OAuthHttpError::bad_request(
                        "invalid_request",
                        "conflicting client_secret in Authorization header and form body",
                    ));
                }
                (basic_id, Some(basic_secret), true)
            }
            None => {
                let id = form_id
                    .ok_or_else(|| OAuthHttpError::invalid_client("missing client credentials"))?;
                (id.to_string(), form_secret.map(ToString::to_string), false)
            }
        };

        if let Some(static_client) = &self.inner.static_client
            && ct_eq_secret(&presented_id, &static_client.client_id)
        {
            let secret = presented_secret
                .ok_or_else(|| OAuthHttpError::invalid_client("missing client credentials"))?;
            return if ct_eq_secret(&secret, &static_client.client_secret) {
                Ok(presented_id)
            } else {
                Err(OAuthHttpError::invalid_client("invalid client credentials"))
            };
        }

        let Some(dcr) = self.verify_dcr_client(&presented_id) else {
            return Err(OAuthHttpError::invalid_client("invalid client credentials"));
        };

        match dcr.m.as_str() {
            "none" => {
                if used_basic || presented_secret.is_some() {
                    return Err(OAuthHttpError::invalid_client(
                        "public client must not present client credentials",
                    ));
                }
                Ok(presented_id)
            }
            "client_secret_basic" | "client_secret_post" => {
                let secret = presented_secret
                    .ok_or_else(|| OAuthHttpError::invalid_client("missing client credentials"))?;
                let expected = self.derive_dcr_secret(&presented_id);
                if ct_eq_secret(&secret, &expected) {
                    Ok(presented_id)
                } else {
                    Err(OAuthHttpError::invalid_client("invalid client credentials"))
                }
            }
            _ => Err(OAuthHttpError::invalid_client("invalid client credentials")),
        }
    }
}

#[async_trait]
impl AuthProvider for BuiltinOAuthProvider {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError> {
        let token = bearer_token(headers)?;
        let claims = self.verify_token(token, Some("access"))?;

        if self.is_revoked(&claims.jti) {
            return Err(AuthError::InvalidCredentials(
                "access token has been revoked".to_string(),
            ));
        }

        // Defense in depth: reject existing tokens if the email was removed from allowed_emails.
        if !self.is_email_allowed(&claims.sub) {
            return Err(AuthError::Forbidden(
                "account is not permitted for this gateway".to_string(),
            ));
        }

        let scopes = claims
            .scope
            .map(|s| s.split_whitespace().map(ToString::to_string).collect())
            .unwrap_or_default();

        Ok(Principal {
            subject: claims.sub.clone(),
            email: Some(claims.sub),
            scopes,
        })
    }

    fn protected_resource_metadata(&self) -> Option<ProtectedResourceMetadata> {
        let mut metadata = ProtectedResourceMetadata::new(self.inner.public_url.clone());
        metadata.authorization_servers = vec![self.inner.public_url.clone()];
        Some(metadata)
    }

    fn authorization_server_metadata(&self) -> Option<AuthorizationServerMetadata> {
        let base = &self.inner.public_url;
        let (registration_endpoint, token_endpoint_auth_methods_supported) =
            if self.inner.registration_enabled {
                (
                    Some(format!("{base}/oauth/register")),
                    vec![
                        "client_secret_basic".to_string(),
                        "client_secret_post".to_string(),
                        "none".to_string(),
                    ],
                )
            } else {
                (
                    None,
                    vec![
                        "client_secret_basic".to_string(),
                        "client_secret_post".to_string(),
                    ],
                )
            };
        Some(AuthorizationServerMetadata {
            issuer: base.clone(),
            authorization_endpoint: format!("{base}/oauth/authorize"),
            token_endpoint: format!("{base}/oauth/token"),
            revocation_endpoint: format!("{base}/oauth/revoke"),
            registration_endpoint,
            response_types_supported: vec!["code".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            code_challenge_methods_supported: vec!["S256".to_string()],
            token_endpoint_auth_methods_supported,
        })
    }

    fn builtin_oauth(&self) -> Option<BuiltinOAuthProvider> {
        Some(self.clone())
    }
}

/// Mount the OAuth 2.1 registration, authorization, Google SSO callback, token, and revocation endpoints.
pub(crate) fn routes() -> Router<Arc<ProxyState>> {
    Router::new()
        .route("/oauth/register", post(register_post))
        .route("/oauth/authorize", get(authorize_get))
        .route("/oauth/callback/google", get(google_callback_get))
        .route("/oauth/token", post(token_post))
        .route("/oauth/revoke", post(revoke_post))
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DcrPayload {
    /// Schema version (`1`).
    v: u8,
    /// Registered exact redirect URIs.
    r: Vec<String>,
    /// Token endpoint authentication method.
    m: String,
    /// Optional trimmed client display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<String>,
    /// Random 16-byte nonce encoded as base64url (no padding).
    i: String,
    /// Issued-at Unix timestamp in seconds.
    iat: i64,
}

#[derive(Debug, Serialize)]
struct RegisterResponse {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<i64>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    grant_types: [&'static str; 2],
    response_types: [&'static str; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GoogleCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoogleStatePayload {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: Option<String>,
    nonce: String,
    exp: i64,
}

#[derive(Debug, Deserialize)]
struct GoogleTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GoogleUserInfoResponse {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    refresh_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RevokeForm {
    #[serde(default)]
    token: String,
    #[serde(default)]
    #[allow(dead_code)]
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenClaims {
    iss: String,
    sub: String,
    client_id: String,
    typ: String,
    jti: String,
    iat: i64,
    exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
}

struct OAuthHttpError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
    www_authenticate_basic: bool,
}

impl OAuthHttpError {
    fn bad_request(error: &'static str, description: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error,
            description,
            www_authenticate_basic: false,
        }
    }

    fn invalid_client(description: &'static str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "invalid_client",
            description,
            www_authenticate_basic: true,
        }
    }

    fn into_logged_response(self, endpoint: &'static str, grant_type: Option<&str>) -> Response {
        match grant_type {
            Some(grant_type) => tracing::warn!(
                endpoint,
                grant_type,
                status = self.status.as_u16(),
                error = self.error,
                error_description = self.description,
                "OAuth request failed"
            ),
            None => tracing::warn!(
                endpoint,
                status = self.status.as_u16(),
                error = self.error,
                error_description = self.description,
                "OAuth request failed"
            ),
        }
        self.into_response()
    }

    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({
                "error": self.error,
                "error_description": self.description,
            })),
        )
            .into_response();
        apply_no_store(response.headers_mut());
        if self.www_authenticate_basic {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"mcpgate\""),
            );
        }
        response
    }
}

/// `POST /oauth/register`: stateless RFC 7591 dynamic client registration.
async fn register_post(
    State(state): State<Arc<ProxyState>>,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> Response {
    const ENDPOINT: &str = "POST /oauth/register";
    let Some(oauth) = state.auth.builtin_oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !oauth.inner.registration_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Json(req) = match body {
        Ok(body) => body,
        Err(_) => {
            return OAuthHttpError::bad_request(
                "invalid_client_metadata",
                "expected valid application/json body",
            )
            .into_logged_response(ENDPOINT, None);
        }
    };

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
        return OAuthHttpError::bad_request(
            "invalid_client_metadata",
            "redirect_uris must contain between 1 and 8 entries",
        )
        .into_logged_response(ENDPOINT, None);
    }
    for uri in &req.redirect_uris {
        if uri.trim().len() != uri.len() {
            return OAuthHttpError::bad_request(
                "invalid_client_metadata",
                "redirect_uri must not contain leading or trailing whitespace",
            )
            .into_logged_response(ENDPOINT, None);
        }
        if let Err(reason) = oauth.is_redirect_uri_allowed(uri) {
            return OAuthHttpError::bad_request("invalid_client_metadata", reason)
                .into_logged_response(ENDPOINT, None);
        }
    }

    let client_name = match req.client_name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > MAX_DCR_CLIENT_NAME_CHARS {
                return OAuthHttpError::bad_request(
                    "invalid_client_metadata",
                    "client_name must not exceed 128 characters",
                )
                .into_logged_response(ENDPOINT, None);
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    let auth_method = match req.token_endpoint_auth_method {
        Some(raw) => {
            let method = raw.trim();
            if is_valid_dcr_auth_method(method) {
                method.to_string()
            } else {
                return OAuthHttpError::bad_request(
                    "invalid_client_metadata",
                    "unsupported token_endpoint_auth_method",
                )
                .into_logged_response(ENDPOINT, None);
            }
        }
        None => "none".to_string(),
    };

    if let Some(ref grant_types) = req.grant_types
        && (grant_types.is_empty()
            || !grant_types.iter().any(|g| g == "authorization_code")
            || grant_types
                .iter()
                .any(|g| !matches!(g.as_str(), "authorization_code" | "refresh_token")))
    {
        return OAuthHttpError::bad_request(
            "invalid_client_metadata",
            "unsupported grant_types; supported values are authorization_code and refresh_token",
        )
        .into_logged_response(ENDPOINT, None);
    }
    if let Some(ref response_types) = req.response_types
        && (response_types.is_empty() || response_types.iter().any(|r| r != "code"))
    {
        return OAuthHttpError::bad_request(
            "invalid_client_metadata",
            "unsupported response_types; only `code` is supported",
        )
        .into_logged_response(ENDPOINT, None);
    }

    match oauth.issue_dcr_client(req.redirect_uris, auth_method, client_name) {
        Ok(body) => {
            let mut response = (StatusCode::CREATED, Json(body)).into_response();
            apply_no_store(response.headers_mut());
            response
        }
        Err(_) => OAuthHttpError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: "failed to register client",
            www_authenticate_basic: false,
        }
        .into_logged_response(ENDPOINT, None),
    }
}

/// `GET /oauth/authorize`: validate query parameters and redirect to Google SSO.
async fn authorize_get(
    State(state): State<Arc<ProxyState>>,
    query: Result<Query<AuthorizeQuery>, QueryRejection>,
) -> Response {
    const ENDPOINT: &str = "GET /oauth/authorize";
    let Some(oauth) = state.auth.builtin_oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Query(params) = match query {
        Ok(query) => query,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid authorization request parameters.",
            );
        }
    };

    if params.response_type != "code" {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "Unsupported response_type; expected `code`.",
        );
    }
    if let Err((error, description)) =
        oauth.validate_authorize_client(&params.client_id, &params.redirect_uri)
    {
        return logged_html_error_response(ENDPOINT, StatusCode::BAD_REQUEST, error, description);
    }
    if params.code_challenge_method != "S256" {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Unsupported code_challenge_method; expected `S256`.",
        );
    }
    if !is_valid_pkce_param(&params.code_challenge) {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid or missing code_challenge.",
        );
    }

    let nonce = match random_nonce_16() {
        Ok(nonce) => nonce,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to initialize authorization session.",
            );
        }
    };
    let payload = GoogleStatePayload {
        client_id: params.client_id,
        redirect_uri: params.redirect_uri,
        code_challenge: params.code_challenge,
        state: params.state,
        scope: params.scope.filter(|s| !s.trim().is_empty()),
        nonce: nonce.clone(),
        exp: now_secs() + STATE_TOKEN_TTL_SECS,
    };
    let google_state = match oauth.sign_google_state(&payload) {
        Ok(token) => token,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to sign authorization state.",
            );
        }
    };

    let callback_uri = format!("{}/oauth/callback/google", oauth.inner.public_url);
    let Ok(google_url) = build_google_authorize_url(
        &oauth.inner.google_auth_url,
        &oauth.inner.google_client_id,
        &callback_uri,
        &google_state,
    ) else {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to build Google authorization URL.",
        );
    };

    oauth.store_pending_state(nonce);

    redirect_response(google_url.as_str(), ENDPOINT)
}

/// `GET /oauth/callback/google`: verify state, exchange code with Google, check `allowed_emails`,
/// and redirect back to the client with a one-time authorization code.
async fn google_callback_get(
    State(state): State<Arc<ProxyState>>,
    query: Result<Query<GoogleCallbackQuery>, QueryRejection>,
) -> Response {
    const ENDPOINT: &str = "GET /oauth/callback/google";
    let Some(oauth) = state.auth.builtin_oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Query(params) = match query {
        Ok(query) => query,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid Google callback parameters.",
            );
        }
    };

    let Some(raw_state) = params.state.as_deref().filter(|s| !s.is_empty()) else {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing OAuth state parameter.",
        );
    };
    let Some(payload) = oauth.verify_google_state(raw_state) else {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid or expired authorization state. Restart the login flow.",
        );
    };
    if !oauth.consume_pending_state(&payload.nonce) {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization state has already been used or expired. Restart the login flow.",
        );
    }

    // Re-check client and redirect URI invariants against active configuration.
    if oauth
        .validate_authorize_client(&payload.client_id, &payload.redirect_uri)
        .is_err()
    {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization request is no longer valid.",
        );
    }

    if params.error.is_some() {
        tracing::warn!(
            endpoint = ENDPOINT,
            status = StatusCode::FOUND.as_u16(),
            error = "access_denied",
            error_description = "google_login_error_or_cancelled",
            "OAuth request failed"
        );
        return match build_client_redirect_url(
            &payload.redirect_uri,
            &[("error", "access_denied")],
            payload.state.as_deref(),
        ) {
            Ok(url) => redirect_response(url.as_str(), ENDPOINT),
            Err(_) => logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid redirect_uri.",
            ),
        };
    }

    let Some(google_code) = params.code.as_deref().filter(|s| !s.trim().is_empty()) else {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing authorization code from Google.",
        );
    };

    let callback_uri = format!("{}/oauth/callback/google", oauth.inner.public_url);
    let token_resp = match oauth
        .inner
        .http_client
        .post(&oauth.inner.google_token_url)
        .form(&[
            ("code", google_code),
            ("client_id", oauth.inner.google_client_id.as_str()),
            ("client_secret", oauth.inner.google_client_secret.as_str()),
            ("redirect_uri", callback_uri.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp,
        Ok(resp) => {
            tracing::warn!(
                endpoint = ENDPOINT,
                upstream_status = resp.status().as_u16(),
                error = "google_token_exchange_failed",
                "OAuth request failed"
            );
            return html_error_response(
                StatusCode::BAD_GATEWAY,
                "Failed to exchange authorization code with Google.",
            );
        }
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_GATEWAY,
                "google_token_exchange_error",
                "Failed to contact Google token endpoint.",
            );
        }
    };

    let token_body: GoogleTokenResponse = match token_resp.json().await {
        Ok(body) => body,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_GATEWAY,
                "google_token_invalid_json",
                "Invalid response from Google token endpoint.",
            );
        }
    };
    let Some(google_access_token) = token_body.access_token.filter(|s| !s.is_empty()) else {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_GATEWAY,
            "google_token_missing_access_token",
            "Google token response did not include an access token.",
        );
    };

    let userinfo_resp = match oauth
        .inner
        .http_client
        .get(&oauth.inner.google_userinfo_url)
        .bearer_auth(&google_access_token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp,
        Ok(resp) => {
            tracing::warn!(
                endpoint = ENDPOINT,
                upstream_status = resp.status().as_u16(),
                error = "google_userinfo_failed",
                "OAuth request failed"
            );
            return html_error_response(
                StatusCode::BAD_GATEWAY,
                "Failed to retrieve Google account information.",
            );
        }
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_GATEWAY,
                "google_userinfo_error",
                "Failed to contact Google userinfo endpoint.",
            );
        }
    };

    let userinfo: GoogleUserInfoResponse = match userinfo_resp.json().await {
        Ok(body) => body,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::BAD_GATEWAY,
                "google_userinfo_invalid_json",
                "Invalid response from Google userinfo endpoint.",
            );
        }
    };

    if userinfo.email_verified != Some(true) {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::FORBIDDEN,
            "unverified_email",
            ACCESS_DENIED_MESSAGE,
        );
    }

    let Some(raw_email) = userinfo
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::FORBIDDEN,
            "missing_email",
            ACCESS_DENIED_MESSAGE,
        );
    };

    let normalized_email = normalize_email(raw_email);
    if !oauth.is_email_allowed(&normalized_email) {
        return logged_html_error_response(
            ENDPOINT,
            StatusCode::FORBIDDEN,
            "email_not_allowed",
            ACCESS_DENIED_MESSAGE,
        );
    }

    let code = match oauth.issue_auth_code(
        payload.client_id,
        payload.redirect_uri.clone(),
        payload.code_challenge,
        payload.scope,
        normalized_email,
    ) {
        Ok(code) => code,
        Err(_) => {
            return logged_html_error_response(
                ENDPOINT,
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to issue authorization code.",
            );
        }
    };

    match build_client_redirect_url(
        &payload.redirect_uri,
        &[("code", &code)],
        payload.state.as_deref(),
    ) {
        Ok(url) => redirect_response(url.as_str(), ENDPOINT),
        Err(_) => logged_html_error_response(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid redirect_uri.",
        ),
    }
}

/// `POST /oauth/token`: exchange an authorization code or refresh token for fresh tokens.
async fn token_post(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    const ENDPOINT: &str = "POST /oauth/token";
    let Some(oauth) = state.auth.builtin_oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Form(form) = match form {
        Ok(form) => form,
        Err(_) => {
            return OAuthHttpError::bad_request(
                "invalid_request",
                "expected application/x-www-form-urlencoded body",
            )
            .into_logged_response(ENDPOINT, None);
        }
    };
    let grant_type = form.grant_type.as_str();

    let client_id = match oauth.authenticate_client(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    ) {
        Ok(id) => id,
        Err(error) => return error.into_logged_response(ENDPOINT, Some(grant_type)),
    };

    let tokens = match grant_type {
        "authorization_code" => {
            let Some(code) = form.code.as_deref().filter(|s| !s.is_empty()) else {
                return OAuthHttpError::bad_request("invalid_request", "missing `code`")
                    .into_logged_response(ENDPOINT, Some(grant_type));
            };
            let Some(redirect_uri) = form.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
                return OAuthHttpError::bad_request("invalid_request", "missing `redirect_uri`")
                    .into_logged_response(ENDPOINT, Some(grant_type));
            };
            let Some(code_verifier) = form.code_verifier.as_deref() else {
                return OAuthHttpError::bad_request("invalid_request", "missing `code_verifier`")
                    .into_logged_response(ENDPOINT, Some(grant_type));
            };
            if !is_valid_pkce_param(code_verifier) {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "invalid PKCE `code_verifier` format",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            }

            let Some(entry) = oauth.consume_auth_code(code) else {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "authorization code is invalid or expired",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            };
            if !ct_eq_secret(&entry.client_id, &client_id) || entry.redirect_uri != redirect_uri {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "authorization code does not match client_id or redirect_uri",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            }
            let expected_challenge =
                URL_SAFE_NO_PAD.encode(digest(&SHA256, code_verifier.as_bytes()));
            if !ct_eq_secret(&expected_challenge, &entry.code_challenge) {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "PKCE code_verifier does not match code_challenge",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            }

            oauth.issue_token_pair(&client_id, &entry.subject, entry.scope.as_deref())
        }
        "refresh_token" => {
            let Some(refresh_token) = form.refresh_token.as_deref().filter(|s| !s.is_empty())
            else {
                return OAuthHttpError::bad_request("invalid_request", "missing `refresh_token`")
                    .into_logged_response(ENDPOINT, Some(grant_type));
            };
            let claims = match oauth.verify_token(refresh_token, Some("refresh")) {
                Ok(claims) => claims,
                Err(_) => {
                    return OAuthHttpError::bad_request(
                        "invalid_grant",
                        "refresh token is invalid or expired",
                    )
                    .into_logged_response(ENDPOINT, Some(grant_type));
                }
            };
            if !ct_eq_secret(&claims.client_id, &client_id) {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "refresh token was not issued to this client",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            }
            if !oauth.is_email_allowed(&claims.sub) {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "account is no longer authorized",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            }
            // Atomically rotate the refresh token so concurrent reuse fails.
            if !oauth.claim_refresh_jti(claims.jti, claims.exp) {
                return OAuthHttpError::bad_request(
                    "invalid_grant",
                    "refresh token has been revoked",
                )
                .into_logged_response(ENDPOINT, Some(grant_type));
            }
            oauth.issue_token_pair(&client_id, &claims.sub, claims.scope.as_deref())
        }
        _ => {
            return OAuthHttpError::bad_request(
                "unsupported_grant_type",
                "supported grant types are authorization_code and refresh_token",
            )
            .into_logged_response(ENDPOINT, Some(grant_type));
        }
    };

    match tokens {
        Ok(body) => {
            let mut response = (StatusCode::OK, Json(body)).into_response();
            apply_no_store(response.headers_mut());
            response
        }
        Err(_) => OAuthHttpError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: "failed to issue tokens",
            www_authenticate_basic: false,
        }
        .into_logged_response(ENDPOINT, Some(grant_type)),
    }
}

/// `POST /oauth/revoke`: revoke an access or refresh token per RFC 7009.
async fn revoke_post(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    form: Result<Form<RevokeForm>, FormRejection>,
) -> Response {
    const ENDPOINT: &str = "POST /oauth/revoke";
    let Some(oauth) = state.auth.builtin_oauth() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Form(form) = match form {
        Ok(form) => form,
        Err(_) => {
            return OAuthHttpError::bad_request(
                "invalid_request",
                "expected application/x-www-form-urlencoded body",
            )
            .into_logged_response(ENDPOINT, None);
        }
    };

    let client_id = match oauth.authenticate_client(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    ) {
        Ok(id) => id,
        Err(error) => return error.into_logged_response(ENDPOINT, None),
    };

    if form.token.is_empty() {
        return OAuthHttpError::bad_request("invalid_request", "missing `token`")
            .into_logged_response(ENDPOINT, None);
    }

    // Per RFC 7009 Section 2.2, unknown/expired/invalid tokens still return 200 OK.
    if let Ok(claims) = oauth.verify_token(&form.token, None)
        && ct_eq_secret(&claims.client_id, &client_id)
    {
        oauth.revoke_jti(claims.jti, claims.exp);
    }

    let mut response = StatusCode::OK.into_response();
    apply_no_store(response.headers_mut());
    response
}

/// Validate a redirect URI against the safety policy (no unsafe schemes, no userinfo,
/// no fragment; `https://` or loopback `http://` only).
pub fn validate_redirect_uri_url(uri: &str) -> Result<reqwest::Url, &'static str> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err("redirect_uri must not be empty");
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| "redirect_uri is not a valid URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("redirect_uri must not include userinfo");
    }
    if url.fragment().is_some() {
        return Err("redirect_uri must not include a fragment");
    }
    let host = url.host_str().ok_or("redirect_uri must include a host")?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_host(host) => Ok(url),
        _ => Err("redirect_uri must use https (http is only allowed on localhost/127.0.0.1/::1)"),
    }
}

fn validate_and_normalize_public_url(public_url: &str) -> Result<String, AuthError> {
    let trimmed = public_url.trim();
    let url = reqwest::Url::parse(trimmed)
        .map_err(|error| AuthError::Backend(format!("invalid public_url `{trimmed}`: {error}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::Backend(
            "public_url must not include userinfo".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AuthError::Backend(
            "public_url must not include a query or fragment".to_string(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| AuthError::Backend("public_url must include a host".to_string()))?;
    match url.scheme() {
        "https" => Ok(trimmed.trim_end_matches('/').to_string()),
        "http" if is_loopback_host(host) => Ok(trimmed.trim_end_matches('/').to_string()),
        _ => Err(AuthError::Backend(
            "public_url must use https (http is only allowed on loopback)".to_string(),
        )),
    }
}

fn read_non_empty_env(variable: &str) -> Result<String, AuthError> {
    let value = std::env::var(variable)
        .map_err(|_| AuthError::Backend(format!("environment variable `{variable}` is not set")))?;
    if value.is_empty() {
        return Err(AuthError::Backend(format!(
            "environment variable `{variable}` is empty"
        )));
    }
    Ok(value)
}

fn random_token() -> Result<String, AuthError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| AuthError::Backend("CSPRNG failure".to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Check whether an email string is a non-empty valid-looking address containing `@`.
pub(crate) fn is_valid_email_entry(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
}

fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

fn validate_google_endpoint_url(label: &str, raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    let url = reqwest::Url::parse(trimmed)
        .map_err(|error| AuthError::Backend(format!("invalid {label} `{trimmed}`: {error}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::Backend(format!(
            "{label} must not include userinfo"
        )));
    }
    if url.fragment().is_some() {
        return Err(AuthError::Backend(format!(
            "{label} must not include a fragment"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| AuthError::Backend(format!("{label} must include a host")))?;
    match url.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" if is_loopback_host(host) => Ok(trimmed.to_string()),
        _ => Err(AuthError::Backend(format!(
            "{label} must use https (http is only allowed on loopback)"
        ))),
    }
}

fn build_google_authorize_url(
    google_auth_url: &str,
    google_client_id: &str,
    callback_uri: &str,
    google_state: &str,
) -> Result<reqwest::Url, ()> {
    let mut url = reqwest::Url::parse(google_auth_url).map_err(|_| ())?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("client_id", google_client_id);
        pairs.append_pair("redirect_uri", callback_uri);
        pairs.append_pair("response_type", "code");
        pairs.append_pair("scope", "openid email");
        pairs.append_pair("state", google_state);
    }
    // Encode the space in `openid email` as `%20` rather than `+`.
    let normalized = url
        .as_str()
        .replace("scope=openid+email", "scope=openid%20email");
    reqwest::Url::parse(&normalized).map_err(|_| ())
}

fn build_client_redirect_url(
    redirect_uri: &str,
    extra_params: &[(&str, &str)],
    state: Option<&str>,
) -> Result<reqwest::Url, ()> {
    let mut url = reqwest::Url::parse(redirect_uri).map_err(|_| ())?;
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in extra_params {
            pairs.append_pair(key, value);
        }
        if let Some(state_param) = state {
            pairs.append_pair("state", state_param);
        }
    }
    Ok(url)
}

fn redirect_response(location_str: &str, endpoint: &'static str) -> Response {
    let Ok(location) = HeaderValue::from_str(location_str) else {
        return logged_html_error_response(
            endpoint,
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to build redirect location.",
        );
    };
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(LOCATION, location);
    apply_authorize_security_headers(response.headers_mut());
    response
}

fn random_nonce_16() -> Result<String, AuthError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| AuthError::Backend("CSPRNG failure".to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn is_valid_dcr_auth_method(method: &str) -> bool {
    matches!(
        method,
        "none" | "client_secret_basic" | "client_secret_post"
    )
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Hash both inputs before constant-time comparison so secret length is not leaked.
fn ct_eq_secret(a: &str, b: &str) -> bool {
    let ha = digest(&SHA256, a.as_bytes());
    let hb = digest(&SHA256, b.as_bytes());
    ha.as_ref().ct_eq(hb.as_ref()).into()
}

/// RFC 7636 Sections 4.1 and 4.2: 43..=128 unreserved URI characters.
fn is_valid_pkce_param(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn prune_and_insert_revoked(store: &mut HashMap<String, i64>, jti: String, exp: i64, now: i64) {
    store.retain(|_, &mut entry_exp| entry_exp > now);
    if store.len() >= MAX_REVOKED_JTIS
        && !store.contains_key(&jti)
        && let Some(soonest) = store
            .iter()
            .min_by_key(|(_, entry_exp)| **entry_exp)
            .map(|(k, _)| k.clone())
    {
        store.remove(&soonest);
    }
    store.insert(jti, exp);
}

/// Parse `Authorization: Basic <base64(form_encode(id):form_encode(secret))>` per RFC 6749 Section 2.3.1.
fn parse_basic_auth(raw: &str) -> Option<(String, String)> {
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded_bytes = BASE64_STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded_bytes).ok()?;
    let (raw_id, raw_secret) = decoded.split_once(':')?;
    let id = decode_form_component(raw_id)?;
    let secret = decode_form_component(raw_secret)?;
    Some((id, secret))
}

/// Decode an `application/x-www-form-urlencoded` component (`+` and `%HH`).
fn decode_form_component(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_digit(bytes[i + 1])?;
                let lo = hex_digit(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn apply_no_store(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

fn apply_authorize_security_headers(headers: &mut HeaderMap) {
    apply_no_store(headers);
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(AUTHORIZE_CSP),
    );
}

fn logged_html_error_response(
    endpoint: &'static str,
    status: StatusCode,
    error: &'static str,
    description: &'static str,
) -> Response {
    tracing::warn!(
        endpoint,
        status = status.as_u16(),
        error,
        error_description = description,
        "OAuth request failed"
    );
    html_error_response(status, description)
}

fn html_error_response(status: StatusCode, message: &str) -> Response {
    let escaped = escape_html(message);
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorization Error</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#f6f7f9;color:#111;margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem}}
main{{background:#fff;border:1px solid #e2e5ea;border-radius:10px;padding:1.75rem;width:100%;max-width:400px;box-sizing:border-box}}
h1{{font-size:1.2rem;margin:0 0 .5rem}}
p{{font-size:.9rem;color:#991b1b;margin:0}}
</style>
</head>
<body>
<main>
<h1>Authorization Error</h1>
<p>{escaped}</p>
</main>
</body>
</html>"#
    );

    let mut response = (status, Html(html)).into_response();
    apply_authorize_security_headers(response.headers_mut());
    response
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_validation_enforces_safe_schemes() {
        for valid in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://gemini.google.com/oauth/callback",
            "http://localhost:8080/callback",
            "http://127.0.0.1:12345/cb",
            "http://[::1]:9000/cb",
        ] {
            assert!(
                validate_redirect_uri_url(valid).is_ok(),
                "expected `{valid}` to be allowed"
            );
        }

        for invalid in [
            "",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "http://evil.example/callback",
            "ftp://example.com/cb",
            "https://user:pass@example.com/cb",
            "https://example.com/cb#fragment",
        ] {
            assert!(
                validate_redirect_uri_url(invalid).is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn basic_auth_decodes_rfc6749_form_encoded_credentials() {
        let encoded = BASE64_STANDARD.encode("my%20client:sec%2Bret%2F1");
        let parsed = parse_basic_auth(&format!("Basic {encoded}")).expect("basic auth");
        assert_eq!(parsed, ("my client".to_string(), "sec+ret/1".to_string()));
        assert!(parse_basic_auth("Bearer token").is_none());
        assert!(parse_basic_auth("Basic not-valid-base64!").is_none());
    }

    #[test]
    fn html_escaping_neutralizes_special_characters() {
        assert_eq!(
            escape_html("<script>\"x\"&'y'</script>"),
            "&lt;script&gt;&quot;x&quot;&amp;&#x27;y&#x27;&lt;/script&gt;"
        );
    }

    #[test]
    fn google_state_round_trip_nonce_replay_and_tamper_rejection() {
        let provider = BuiltinOAuthProvider::new(BuiltinOAuthConfig {
            public_url: "https://gateway.example.com".to_string(),
            client_id: Some("cid".to_string()),
            client_secret: Some("csecret".to_string()),
            google_client_id: "google-cid".to_string(),
            google_client_secret: "google-secret".to_string(),
            allowed_emails: vec!["Owner@Example.com".to_string()],
            signing_secret: b"signing-secret-key".to_vec(),
            allowed_redirect_uris: Vec::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 86400,
            registration_enabled: true,
            google_auth_url: None,
            google_token_url: None,
            google_userinfo_url: None,
        })
        .unwrap();

        assert!(provider.is_email_allowed("owner@example.com"));
        assert!(provider.is_email_allowed("OWNER@EXAMPLE.COM"));
        assert!(!provider.is_email_allowed("other@example.com"));

        let payload = GoogleStatePayload {
            client_id: "cid".to_string(),
            redirect_uri: "https://claude.ai/cb".to_string(),
            code_challenge: "a".repeat(43),
            state: Some("xyz".to_string()),
            scope: Some("mcp".to_string()),
            nonce: "n1".to_string(),
            exp: now_secs() + 60,
        };
        let token = provider.sign_google_state(&payload).unwrap();
        let verified = provider
            .verify_google_state(&token)
            .expect("valid Google OAuth state");
        assert_eq!(verified.client_id, "cid");
        assert_eq!(verified.state.as_deref(), Some("xyz"));

        provider.store_pending_state("n1".to_string());
        assert!(provider.consume_pending_state("n1"));
        assert!(!provider.consume_pending_state("n1"));

        let mut tampered = token.clone();
        tampered.push('x');
        assert!(provider.verify_google_state(&tampered).is_none());
        assert!(
            provider
                .verify_google_state(&format!("{token}.extra"))
                .is_none()
        );

        let expired = GoogleStatePayload {
            exp: now_secs() - 1,
            ..payload
        };
        let expired_token = provider.sign_google_state(&expired).unwrap();
        assert!(provider.verify_google_state(&expired_token).is_none());
    }

    #[test]
    fn dcr_round_trip_tamper_rejection_and_restart_survival() {
        let make = |signing_secret: &[u8], registration_enabled: bool| {
            BuiltinOAuthProvider::new(BuiltinOAuthConfig {
                public_url: "https://gateway.example.com".to_string(),
                client_id: Some("static-cid".to_string()),
                client_secret: Some("static-secret".to_string()),
                google_client_id: "google-cid".to_string(),
                google_client_secret: "google-secret".to_string(),
                allowed_emails: vec!["owner@example.com".to_string()],
                signing_secret: signing_secret.to_vec(),
                allowed_redirect_uris: Vec::new(),
                access_token_ttl_secs: 3600,
                refresh_token_ttl_secs: 86400,
                registration_enabled,
                google_auth_url: None,
                google_token_url: None,
                google_userinfo_url: None,
            })
            .unwrap()
        };

        let provider_a = make(b"shared-signing-secret", true);
        let provider_b = make(b"shared-signing-secret", true);
        let wrong_key_provider = make(b"different-signing-secret", true);
        let disabled_provider = make(b"shared-signing-secret", false);

        // Public client registration omits client_secret and client_secret_expires_at.
        let public = provider_a
            .issue_dcr_client(
                vec!["https://claude.ai/api/mcp/auth_callback".to_string()],
                "none".to_string(),
                Some("Claude Desktop".to_string()),
            )
            .expect("issue public DCR client");
        assert!(public.client_id.starts_with("dcr."));
        assert!(public.client_secret.is_none());
        assert!(public.client_secret_expires_at.is_none());

        let verified_pub = provider_b
            .verify_dcr_client(&public.client_id)
            .expect("provider B should verify public client");
        assert_eq!(verified_pub.v, 1);
        assert_eq!(verified_pub.m, "none");
        assert_eq!(verified_pub.n.as_deref(), Some("Claude Desktop"));
        assert_eq!(
            verified_pub.r,
            vec!["https://claude.ai/api/mcp/auth_callback"]
        );

        // Confidential client derives deterministic HMAC secret across instances.
        let conf = provider_a
            .issue_dcr_client(
                vec!["https://gemini.google.com/oauth/callback".to_string()],
                "client_secret_basic".to_string(),
                None,
            )
            .expect("issue confidential DCR client");
        let secret_a = conf.client_secret.as_deref().expect("client_secret");
        assert_eq!(conf.client_secret_expires_at, Some(0));
        assert_eq!(provider_b.derive_dcr_secret(&conf.client_id), secret_a);
        assert_ne!(
            wrong_key_provider.derive_dcr_secret(&conf.client_id),
            secret_a
        );

        // Reject wrong key, disabled registration, tampered payload/signature, and extra segments.
        assert!(
            wrong_key_provider
                .verify_dcr_client(&public.client_id)
                .is_none()
        );
        assert!(
            disabled_provider
                .verify_dcr_client(&public.client_id)
                .is_none()
        );

        let parts: Vec<&str> = public.client_id.split('.').collect();
        assert_eq!(parts.len(), 3);
        let tampered_sig = format!("{}.{}.{}x", parts[0], parts[1], parts[2]);
        assert!(provider_a.verify_dcr_client(&tampered_sig).is_none());
        let tampered_payload = format!("{}.{}x.{}", parts[0], parts[1], parts[2]);
        assert!(provider_a.verify_dcr_client(&tampered_payload).is_none());
        let extra_segment = format!("{}.extra", public.client_id);
        assert!(provider_a.verify_dcr_client(&extra_segment).is_none());

        // Pure DCR provider (no static client) rejects disabled registration.
        assert!(
            BuiltinOAuthProvider::new(BuiltinOAuthConfig {
                public_url: "https://gateway.example.com".to_string(),
                client_id: None,
                client_secret: None,
                google_client_id: "google-cid".to_string(),
                google_client_secret: "google-secret".to_string(),
                allowed_emails: vec!["owner@example.com".to_string()],
                signing_secret: b"shared-signing-secret".to_vec(),
                allowed_redirect_uris: Vec::new(),
                access_token_ttl_secs: 3600,
                refresh_token_ttl_secs: 86400,
                registration_enabled: false,
                google_auth_url: None,
                google_token_url: None,
                google_userinfo_url: None,
            })
            .is_err()
        );
    }
}
