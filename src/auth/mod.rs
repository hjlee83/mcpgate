//! Authentication primitives shared by every listener.
//!
//! [`AuthProvider`] turns HTTP headers into a [`Principal`]. Implementations
//! for the four authentication modes live in this module: [`NoneAuth`],
//! [`BearerAuth`], [`OAuthProvider`], and [`BuiltinOAuthProvider`].

pub mod bearer;
pub mod builtin_oauth;
pub mod none;
pub mod oauth;

pub use bearer::BearerAuth;
pub use builtin_oauth::{BuiltinOAuthConfig, BuiltinOAuthProvider};
pub use none::NoneAuth;
pub use oauth::OAuthProvider;

use async_trait::async_trait;
use axum::http::{HeaderMap, header::AUTHORIZATION};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Stable subject identifier (token subject or provider name).
    pub subject: String,
    /// Email address, when the credential carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Granted scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

impl Principal {
    /// Create a principal with the given subject and no email or scopes.
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            email: None,
            scopes: Vec::new(),
        }
    }
}

/// Authentication failures.
#[derive(Debug, Error)]
pub enum AuthError {
    /// No credential was supplied.
    #[error("missing authentication credentials")]
    MissingCredentials,
    /// The credential was supplied but is not valid.
    #[error("invalid authentication credentials: {0}")]
    InvalidCredentials(String),
    /// The credential is valid but the principal is not permitted.
    #[error("principal is not permitted: {0}")]
    Forbidden(String),
    /// The authentication backend could not complete the check.
    #[error("authentication backend error: {0}")]
    Backend(String),
}

/// OAuth 2.0 Protected Resource Metadata (RFC 9728).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    /// Canonical URL of this protected resource.
    pub resource: String,
    /// Authorization servers that issue acceptable tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    /// Supported bearer token presentation methods.
    #[serde(default)]
    pub bearer_methods_supported: Vec<String>,
    /// Scopes advertised to clients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
}

impl ProtectedResourceMetadata {
    /// Build metadata for `resource` supporting the `Authorization` header.
    pub fn new(resource: impl Into<String>) -> Self {
        Self {
            resource: resource.into(),
            authorization_servers: Vec::new(),
            bearer_methods_supported: vec!["header".to_string()],
            scopes_supported: Vec::new(),
        }
    }
}

/// OAuth 2.0 Authorization Server Metadata (RFC 8414).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    /// Canonical issuer identifier (`server.public_url`).
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// Token revocation endpoint URL (RFC 7009).
    pub revocation_endpoint: String,
    /// Dynamic client registration endpoint URL (RFC 7591).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// Supported response types (`["code"]`).
    pub response_types_supported: Vec<String>,
    /// Supported grant types (`["authorization_code", "refresh_token"]`).
    pub grant_types_supported: Vec<String>,
    /// Supported PKCE code challenge methods (`["S256"]`).
    pub code_challenge_methods_supported: Vec<String>,
    /// Supported token endpoint client authentication methods.
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

/// Validates request credentials and identifies the caller.
#[async_trait]
pub trait AuthProvider: Send + Sync {
    /// Authenticate a request from its headers.
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError>;

    /// Metadata to serve at the protected resource metadata endpoint, when the
    /// provider supports OAuth discovery.
    fn protected_resource_metadata(&self) -> Option<ProtectedResourceMetadata>;

    /// Authorization server metadata (RFC 8414), when this gateway acts as its
    /// own OAuth 2.1 authorization server (`builtin_oauth` mode).
    fn authorization_server_metadata(&self) -> Option<AuthorizationServerMetadata> {
        None
    }

    /// `WWW-Authenticate` header value returned on `401 Unauthorized`.
    ///
    /// Includes `resource_metadata` for OAuth modes per RFC 9728 so MCP clients
    /// can discover the authorization server automatically.
    fn www_authenticate_header(&self) -> String {
        match self.protected_resource_metadata() {
            Some(meta) => {
                let base = meta.resource.trim().trim_end_matches('/');
                if !base.is_empty() && !base.contains(['"', '\r', '\n']) {
                    format!(
                        "Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\""
                    )
                } else {
                    "Bearer".to_string()
                }
            }
            None => "Bearer".to_string(),
        }
    }

    /// Built-in OAuth 2.1 server handle, when running in `builtin_oauth` mode.
    fn builtin_oauth(&self) -> Option<BuiltinOAuthProvider> {
        None
    }
}

#[derive(Debug, Clone, Deserialize)]
struct JwtClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    scope: Option<ScopeClaim>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ScopeClaim {
    SpaceDelimited(String),
    List(Vec<String>),
}

impl ScopeClaim {
    fn into_scopes(self) -> Vec<String> {
        match self {
            Self::SpaceDelimited(value) => {
                value.split_whitespace().map(ToString::to_string).collect()
            }
            Self::List(values) => values,
        }
    }
}

/// Reject the principal unless `email` is verified and on a non-empty allow-list.
///
/// An empty `allowed_emails` list permits any caller, including tokens
/// without `email` or `email_verified` claims.
fn ensure_email_allowed(
    allowed_emails: &[String],
    email: Option<&str>,
    email_verified: Option<bool>,
) -> Result<(), AuthError> {
    if allowed_emails.is_empty() {
        return Ok(());
    }
    let email =
        email.ok_or_else(|| AuthError::Forbidden("token has no email claim".to_string()))?;
    if email_verified != Some(true) {
        return Err(AuthError::Forbidden(
            "token email is not verified".to_string(),
        ));
    }
    let allowed = allowed_emails
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(email));
    if allowed {
        Ok(())
    } else {
        Err(AuthError::Forbidden(format!(
            "email `{email}` is not allowed"
        )))
    }
}

/// Extract the token from an `Authorization: Bearer ...` header.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Result<&str, AuthError> {
    let value = headers
        .get(AUTHORIZATION)
        .ok_or(AuthError::MissingCredentials)?
        .to_str()
        .map_err(|_| {
            AuthError::InvalidCredentials("authorization header is not valid UTF-8".to_string())
        })?;

    let (scheme, token) = value.split_once(' ').ok_or_else(|| {
        AuthError::InvalidCredentials("expected a `Bearer` authorization scheme".to_string())
    })?;

    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AuthError::InvalidCredentials(format!(
            "unsupported authorization scheme `{scheme}`"
        )));
    }

    let token = token.trim();
    if token.is_empty() {
        return Err(AuthError::MissingCredentials);
    }

    Ok(token)
}
