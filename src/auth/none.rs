//! Authentication provider for the `none` mode.

use async_trait::async_trait;
use axum::http::HeaderMap;

use super::{AuthError, AuthProvider, Principal, ProtectedResourceMetadata};

/// Authentication is disabled; every request becomes the `local` principal.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoneAuth;

#[async_trait]
impl AuthProvider for NoneAuth {
    async fn authenticate(&self, _headers: &HeaderMap) -> Result<Principal, AuthError> {
        Ok(Principal::new("local"))
    }

    fn protected_resource_metadata(&self) -> Option<ProtectedResourceMetadata> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_local_principal() {
        let principal = NoneAuth.authenticate(&HeaderMap::new()).await.unwrap();
        assert_eq!(principal.subject, "local");
    }
}
