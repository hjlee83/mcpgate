//! Static bearer-token authentication.

use async_trait::async_trait;
use axum::http::HeaderMap;
use subtle::ConstantTimeEq;

use super::{AuthError, AuthProvider, Principal, ProtectedResourceMetadata, bearer_token};

/// Validates a single static bearer token in constant time.
#[derive(Debug, Clone)]
pub struct BearerAuth {
    expected_token: String,
    subject: String,
}

impl BearerAuth {
    /// Create a provider that accepts exactly `token`.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            expected_token: token.into(),
            subject: "bearer".to_string(),
        }
    }

    /// Read the expected token from `variable`.
    pub fn from_env(variable: &str) -> Result<Self, AuthError> {
        let token = std::env::var(variable).map_err(|_| {
            AuthError::Backend(format!("environment variable `{variable}` is not set"))
        })?;
        if token.is_empty() {
            return Err(AuthError::Backend(format!(
                "environment variable `{variable}` is empty"
            )));
        }
        Ok(Self::new(token))
    }
}

#[async_trait]
impl AuthProvider for BearerAuth {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError> {
        let presented = bearer_token(headers)?;
        let matches: bool = self
            .expected_token
            .as_bytes()
            .ct_eq(presented.as_bytes())
            .into();

        if matches {
            Ok(Principal::new(self.subject.clone()))
        } else {
            Err(AuthError::InvalidCredentials(
                "bearer token does not match".to_string(),
            ))
        }
    }

    fn protected_resource_metadata(&self) -> Option<ProtectedResourceMetadata> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, header::AUTHORIZATION};

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[tokio::test]
    async fn accepts_matching_token() {
        let principal = BearerAuth::new("s3cret")
            .authenticate(&headers("Bearer s3cret"))
            .await
            .unwrap();
        assert_eq!(principal.subject, "bearer");
    }

    #[tokio::test]
    async fn rejects_wrong_token() {
        let error = BearerAuth::new("s3cret")
            .authenticate(&headers("Bearer nope"))
            .await
            .unwrap_err();
        assert!(matches!(error, AuthError::InvalidCredentials(_)));
    }

    #[tokio::test]
    async fn requires_credentials() {
        let error = BearerAuth::new("s3cret")
            .authenticate(&HeaderMap::new())
            .await
            .unwrap_err();
        assert!(matches!(error, AuthError::MissingCredentials));
    }

    #[tokio::test]
    async fn rejects_other_schemes() {
        let error = BearerAuth::new("s3cret")
            .authenticate(&headers("Basic s3cret"))
            .await
            .unwrap_err();
        assert!(matches!(error, AuthError::InvalidCredentials(_)));
    }
}
