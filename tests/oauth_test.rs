//! OIDC bearer-token validation against a mock issuer, using RSA keys generated
//! at runtime. No private key material is committed to the repository.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header::AUTHORIZATION};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mcpgate::auth::{AuthError, AuthProvider, NoneAuth, OAuthProvider};
use mcpgate::proxy::{ProxyState, RouteRegistry, build_router};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const KID: &str = "test-key-1";
const AUDIENCE: &str = "mcpgate";
const RESOURCE: &str = "https://gateway.example.com";

struct KeyMaterial {
    private_pem: String,
    modulus: String,
    exponent: String,
}

/// Generate one RSA key per test binary run.
fn key_material() -> &'static KeyMaterial {
    static MATERIAL: OnceLock<KeyMaterial> = OnceLock::new();
    MATERIAL.get_or_init(|| {
        let private =
            rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).expect("generate RSA key");
        let public = private.to_public_key();
        KeyMaterial {
            private_pem: private
                .to_pkcs8_pem(LineEnding::LF)
                .expect("encode private key as PKCS#8 PEM")
                .to_string(),
            modulus: URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
            exponent: URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
        }
    })
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the epoch")
        .as_secs() as i64
}

/// Sign an access token with the test key. `exp_offset` is relative to now.
fn sign(issuer: &str, audience: &str, kid: &str, exp_offset: i64, email: Option<&str>) -> String {
    sign_with_email_verified(issuer, audience, kid, exp_offset, email, Some(true))
}

/// Sign an access token with explicit control over `email_verified`.
fn sign_with_email_verified(
    issuer: &str,
    audience: &str,
    kid: &str,
    exp_offset: i64,
    email: Option<&str>,
    email_verified: Option<bool>,
) -> String {
    let mut claims = json!({
        "iss": issuer,
        "aud": audience,
        "sub": "user-123",
        "exp": now_secs() + exp_offset,
        "email": email,
        "scope": "tools:call tools:list",
    });
    if let Some(verified) = email_verified {
        claims["email_verified"] = Value::Bool(verified);
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let key = EncodingKey::from_rsa_pem(key_material().private_pem.as_bytes())
        .expect("parse private key");
    jsonwebtoken::encode(&header, &claims, &key).expect("sign token")
}

fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    headers
}

/// Start a mock OpenID provider on loopback and return its issuer URL.
async fn start_issuer() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));

    let discovery = json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/jwks"),
    });
    let keys = key_material();
    let jwks = json!({
        "keys": [{
            "kty": "RSA",
            "kid": KID,
            "alg": "RS256",
            "use": "sig",
            "n": keys.modulus,
            "e": keys.exponent,
        }]
    });

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let body = discovery.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/jwks",
            get(move || {
                let body = jwks.clone();
                async move { Json(body) }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });
    issuer
}

fn provider(issuer: &str, allowed_emails: Vec<String>) -> OAuthProvider {
    OAuthProvider::new(issuer, AUDIENCE, allowed_emails, RESOURCE).expect("build provider")
}

#[tokio::test]
async fn valid_token_yields_principal_with_scopes() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let principal = provider
        .authenticate(&bearer(&token))
        .await
        .expect("valid token should authenticate");

    assert_eq!(principal.subject, "user-123");
    assert_eq!(principal.email.as_deref(), Some("ops@example.com"));
    assert_eq!(principal.scopes, ["tools:call", "tools:list"]);
}

#[tokio::test]
async fn expired_token_is_rejected() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, -3600, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("expired token must be rejected");

    assert!(
        matches!(error, AuthError::InvalidCredentials(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn disallowed_email_is_forbidden() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, vec!["ops@example.com".to_string()]);
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("intruder@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("email outside the allow-list must be rejected");

    assert!(matches!(error, AuthError::Forbidden(_)), "{error:?}");
}

#[tokio::test]
async fn allowed_email_matches_case_insensitively() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, vec!["ops@example.com".to_string()]);
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("OPS@Example.com"));

    provider
        .authenticate(&bearer(&token))
        .await
        .expect("allow-list match should ignore case");
}

#[tokio::test]
async fn token_without_email_is_forbidden_when_allow_list_is_set() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, vec!["ops@example.com".to_string()]);
    let token = sign(&issuer, AUDIENCE, KID, 300, None);

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("token without an email must not pass an email allow-list");

    assert!(matches!(error, AuthError::Forbidden(_)), "{error:?}");
}

#[tokio::test]
async fn unverified_email_false_is_forbidden_when_allow_list_is_set() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, vec!["ops@example.com".to_string()]);
    let token = sign_with_email_verified(
        &issuer,
        AUDIENCE,
        KID,
        300,
        Some("ops@example.com"),
        Some(false),
    );

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("token with email_verified=false must not pass an email allow-list");

    assert!(matches!(error, AuthError::Forbidden(_)), "{error:?}");
}

#[tokio::test]
async fn omitted_email_verified_is_forbidden_when_allow_list_is_set() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, vec!["ops@example.com".to_string()]);
    let token =
        sign_with_email_verified(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"), None);

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("token omitting email_verified must not pass an email allow-list");

    assert!(matches!(error, AuthError::Forbidden(_)), "{error:?}");
}

#[tokio::test]
async fn unverified_email_is_allowed_when_allow_list_is_empty() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, Vec::new());

    for (email, verified) in [
        (Some("ops@example.com"), Some(false)),
        (Some("ops@example.com"), None),
        (None, None),
    ] {
        let token = sign_with_email_verified(&issuer, AUDIENCE, KID, 300, email, verified);
        let principal = provider
            .authenticate(&bearer(&token))
            .await
            .expect("empty allow-list should not require verified email");
        assert_eq!(principal.subject, "user-123");
    }
}

#[tokio::test]
async fn wrong_audience_is_rejected() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, "someone-else", KID, 300, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("token for another audience must be rejected");

    assert!(
        matches!(error, AuthError::InvalidCredentials(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn unknown_kid_is_rejected() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, Vec::new());
    let token = sign(
        &issuer,
        AUDIENCE,
        "rotated-away",
        300,
        Some("ops@example.com"),
    );

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("token signed by an unknown key must be rejected");

    assert!(
        matches!(error, AuthError::InvalidCredentials(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn missing_bearer_header_is_reported_as_missing() {
    let issuer = start_issuer().await;
    let provider = provider(&issuer, Vec::new());

    let error = provider
        .authenticate(&HeaderMap::new())
        .await
        .expect_err("request without credentials must fail");

    assert!(matches!(error, AuthError::MissingCredentials), "{error:?}");
}

#[test]
fn non_https_remote_issuer_is_rejected() {
    let error = OAuthProvider::new("http://auth.example.com", AUDIENCE, Vec::new(), RESOURCE)
        .err()
        .expect("plain http issuer on a public host must be rejected");

    assert!(matches!(error, AuthError::Backend(_)), "{error:?}");
}

/// Serve `auth` through the gateway router and return the base URL.
async fn serve_gateway(auth: Arc<dyn AuthProvider>) -> String {
    let app = build_router(Arc::new(ProxyState::new(auth, RouteRegistry::new())));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway listener");
    let base = format!("http://{}", listener.local_addr().expect("local address"));
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("gateway server");
    });
    base
}

#[tokio::test]
async fn protected_resource_metadata_is_served_without_auth() {
    let issuer = start_issuer().await;
    let base = serve_gateway(Arc::new(provider(&issuer, Vec::new()))).await;

    let response = reqwest::get(format!("{base}/.well-known/oauth-protected-resource"))
        .await
        .expect("metadata request");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("JSON body");
    assert_eq!(body["resource"], RESOURCE);
    assert_eq!(body["authorization_servers"], json!([issuer]));
    assert_eq!(body["bearer_methods_supported"], json!(["header"]));
}

#[tokio::test]
async fn unauthorized_oauth_response_includes_resource_metadata_header() {
    let issuer = start_issuer().await;
    let base = serve_gateway(Arc::new(provider(&issuer, Vec::new()))).await;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("{base}/mcp"))
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .expect("unauthenticated MCP request");

    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some(
            format!("Bearer resource_metadata=\"{RESOURCE}/.well-known/oauth-protected-resource\"")
                .as_str()
        )
    );
}

#[tokio::test]
async fn protected_resource_metadata_is_404_without_oauth() {
    let base = serve_gateway(Arc::new(NoneAuth)).await;

    let response = reqwest::get(format!("{base}/.well-known/oauth-protected-resource"))
        .await
        .expect("metadata request");

    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
}

fn jwks_body() -> Value {
    let keys = key_material();
    json!({
        "keys": [{
            "kty": "RSA",
            "kid": KID,
            "alg": "RS256",
            "use": "sig",
            "n": keys.modulus,
            "e": keys.exponent,
        }]
    })
}

#[tokio::test]
async fn non_https_remote_jwks_uri_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));
    let discovery = json!({
        "issuer": issuer,
        "jwks_uri": "http://jwks.example.com/jwks",
    });

    let app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let body = discovery.clone();
            async move { Json(body) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });

    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("plain http remote jwks_uri must be rejected");

    assert!(matches!(error, AuthError::Backend(_)), "{error:?}");
}

#[tokio::test]
async fn cross_origin_jwks_uri_is_rejected_without_fetching_target() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target listener");
    let target_base = format!(
        "http://{}",
        target_listener.local_addr().expect("target address")
    );
    let target_app = Router::new().route(
        "/jwks",
        get(move || {
            target_hits_clone.fetch_add(1, Ordering::SeqCst);
            async move { Json(jwks_body()) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(target_listener, target_app)
            .await
            .expect("target server");
    });

    let issuer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!(
        "http://{}",
        issuer_listener.local_addr().expect("issuer address")
    );
    let discovery = json!({
        "issuer": issuer,
        "jwks_uri": format!("{target_base}/jwks"),
    });
    let issuer_app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let body = discovery.clone();
            async move { Json(body) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(issuer_listener, issuer_app)
            .await
            .expect("issuer server");
    });

    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("cross-origin jwks_uri must be rejected");

    assert!(matches!(error, AuthError::Backend(_)), "{error:?}");
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "cross-origin jwks_uri must never be fetched"
    );
}

#[tokio::test]
async fn redirect_on_discovery_endpoint_is_rejected_without_following() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));
    let discovery = json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/jwks"),
    });
    let redirect_target = format!("{issuer}/redirected-discovery");

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let target = redirect_target.clone();
                async move { Redirect::temporary(&target) }
            }),
        )
        .route(
            "/redirected-discovery",
            get(move || {
                target_hits_clone.fetch_add(1, Ordering::SeqCst);
                let body = discovery.clone();
                async move { Json(body) }
            }),
        )
        .route("/jwks", get(|| async { Json(jwks_body()) }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });

    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("302 redirect on discovery endpoint must be rejected");

    assert!(matches!(error, AuthError::Backend(_)), "{error:?}");
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "discovery redirect target must never be requested"
    );
}

#[tokio::test]
async fn redirect_on_jwks_endpoint_is_rejected_without_following() {
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_hits_clone = Arc::clone(&redirect_hits);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));
    let discovery = json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/jwks"),
    });
    let redirect_target = format!("{issuer}/jwks-after-redirect");

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let body = discovery.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/jwks",
            get(move || {
                let target = redirect_target.clone();
                async move {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, target)],
                        Json(jwks_body()),
                    )
                }
            }),
        )
        .route(
            "/jwks-after-redirect",
            get(move || {
                redirect_hits_clone.fetch_add(1, Ordering::SeqCst);
                async move { Json(jwks_body()) }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });

    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("302 redirect on jwks_uri must be rejected even if response has JSON body");

    assert!(matches!(error, AuthError::Backend(_)), "{error:?}");
    assert_eq!(
        redirect_hits.load(Ordering::SeqCst),
        0,
        "jwks redirect target must never be requested"
    );
}

#[tokio::test]
async fn mismatched_discovery_issuer_is_rejected() {
    let jwks_hits = Arc::new(AtomicUsize::new(0));
    let jwks_hits_clone = Arc::clone(&jwks_hits);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));
    let discovery = json!({
        "issuer": "https://other-issuer.example.com",
        "jwks_uri": format!("{issuer}/jwks"),
    });

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let body = discovery.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/jwks",
            get(move || {
                jwks_hits_clone.fetch_add(1, Ordering::SeqCst);
                async move { Json(jwks_body()) }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });

    let provider = provider(&issuer, Vec::new());
    let token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let error = provider
        .authenticate(&bearer(&token))
        .await
        .expect_err("mismatched discovery issuer must be rejected");

    assert!(matches!(error, AuthError::Backend(_)), "{error:?}");
    assert_eq!(
        jwks_hits.load(Ordering::SeqCst),
        0,
        "jwks_uri must not be fetched when discovery issuer mismatches"
    );
}

struct MockIssuerControls {
    issuer: String,
    discovery_hits: Arc<AtomicUsize>,
    jwks_hits: Arc<AtomicUsize>,
    fail_discovery: Arc<AtomicBool>,
    fail_jwks: Arc<AtomicBool>,
    jwks_delay_ms: Arc<AtomicU64>,
    jwks_entered: Arc<tokio::sync::Notify>,
    serve_rotated_key: Arc<AtomicBool>,
}

async fn start_controllable_issuer() -> MockIssuerControls {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));

    let discovery_hits = Arc::new(AtomicUsize::new(0));
    let jwks_hits = Arc::new(AtomicUsize::new(0));
    let fail_discovery = Arc::new(AtomicBool::new(false));
    let fail_jwks = Arc::new(AtomicBool::new(false));
    let jwks_delay_ms = Arc::new(AtomicU64::new(0));
    let jwks_entered = Arc::new(tokio::sync::Notify::new());
    let serve_rotated_key = Arc::new(AtomicBool::new(false));

    let discovery = json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/jwks"),
    });

    let d_hits = Arc::clone(&discovery_hits);
    let d_fail = Arc::clone(&fail_discovery);

    let j_hits = Arc::clone(&jwks_hits);
    let j_fail = Arc::clone(&fail_jwks);
    let j_delay = Arc::clone(&jwks_delay_ms);
    let j_entered = Arc::clone(&jwks_entered);
    let j_rotated = Arc::clone(&serve_rotated_key);

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let body = discovery.clone();
                let hits = Arc::clone(&d_hits);
                let fail = Arc::clone(&d_fail);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if fail.load(Ordering::SeqCst) {
                        StatusCode::INTERNAL_SERVER_ERROR.into_response()
                    } else {
                        Json(body).into_response()
                    }
                }
            }),
        )
        .route(
            "/jwks",
            get(move || {
                let hits = Arc::clone(&j_hits);
                let fail = Arc::clone(&j_fail);
                let delay = Arc::clone(&j_delay);
                let entered = Arc::clone(&j_entered);
                let rotated = Arc::clone(&j_rotated);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    entered.notify_waiters();
                    let ms = delay.load(Ordering::SeqCst);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    if fail.load(Ordering::SeqCst) {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                    let keys = key_material();
                    let mut list = vec![json!({
                        "kty": "RSA",
                        "kid": KID,
                        "alg": "RS256",
                        "use": "sig",
                        "n": keys.modulus,
                        "e": keys.exponent,
                    })];
                    if rotated.load(Ordering::SeqCst) {
                        list.push(json!({
                            "kty": "RSA",
                            "kid": "rotated-key-2",
                            "alg": "RS256",
                            "use": "sig",
                            "n": keys.modulus,
                            "e": keys.exponent,
                        }));
                    }
                    Json(json!({ "keys": list })).into_response()
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });

    MockIssuerControls {
        issuer,
        discovery_hits,
        jwks_hits,
        fail_discovery,
        fail_jwks,
        jwks_delay_ms,
        jwks_entered,
        serve_rotated_key,
    }
}

#[tokio::test]
async fn unknown_kid_refresh_does_not_block_cached_valid_requests() {
    let mock = start_controllable_issuer().await;
    let provider = Arc::new(
        provider(&mock.issuer, Vec::new()).with_unknown_kid_cooldown(Duration::from_millis(50)),
    );

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    let unknown_token = sign(
        &mock.issuer,
        AUDIENCE,
        "unknown-1",
        300,
        Some("ops@example.com"),
    );

    // Warm the JWKS cache.
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial valid token should warm cache");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // Wait past the unknown-kid cooldown, then make the cached JWKS endpoint slow.
    tokio::time::sleep(Duration::from_millis(70)).await;
    mock.jwks_delay_ms.store(600, Ordering::SeqCst);

    let entered = mock.jwks_entered.notified();
    let provider_bg = Arc::clone(&provider);
    let unknown_task =
        tokio::spawn(async move { provider_bg.authenticate(&bearer(&unknown_token)).await });

    // Wait until the slow unknown-kid refresh is actively in flight.
    entered.await;

    // Concurrent requests with a valid cached kid must complete immediately without waiting on the fetch.
    let started = Instant::now();
    let mut valid_handles = Vec::new();
    for _ in 0..20 {
        let p = Arc::clone(&provider);
        let token = valid_token.clone();
        valid_handles.push(tokio::spawn(async move {
            p.authenticate(&bearer(&token)).await
        }));
    }
    for handle in valid_handles {
        handle
            .await
            .expect("valid request task should not panic")
            .expect("cached valid token must not stall on in-flight refresh");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(250),
        "cached valid requests stalled for {elapsed:?} during slow unknown-kid refresh"
    );

    let unknown_err = unknown_task
        .await
        .expect("unknown-kid task should not panic")
        .expect_err("unknown kid must be rejected after refresh");
    assert!(
        matches!(unknown_err, AuthError::InvalidCredentials(_)),
        "{unknown_err:?}"
    );
    assert_eq!(
        mock.discovery_hits.load(Ordering::SeqCst),
        1,
        "steady-state unknown-kid refresh should reuse cached jwks_uri without rediscovery"
    );
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn failed_discovery_and_jwks_fetches_engage_unknown_kid_cooldown() {
    let mock = start_controllable_issuer().await;
    let provider =
        provider(&mock.issuer, Vec::new()).with_unknown_kid_cooldown(Duration::from_millis(150));

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial valid token should warm cache");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // Part 1: Cached JWKS returns HTTP 500 and fallback discovery also returns HTTP 500.
    tokio::time::sleep(Duration::from_millis(170)).await;
    mock.fail_jwks.store(true, Ordering::SeqCst);
    mock.fail_discovery.store(true, Ordering::SeqCst);

    let err1 = provider
        .authenticate(&bearer(&sign(
            &mock.issuer,
            AUDIENCE,
            "unknown-disc-1",
            300,
            Some("ops@example.com"),
        )))
        .await
        .expect_err("failing discovery fallback should return Backend error");
    assert!(matches!(err1, AuthError::Backend(_)), "{err1:?}");
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 2);
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 2);

    // Immediate follow-up with another unknown kid must hit cooldown and not re-fetch.
    let err2 = provider
        .authenticate(&bearer(&sign(
            &mock.issuer,
            AUDIENCE,
            "unknown-disc-2",
            300,
            Some("ops@example.com"),
        )))
        .await
        .expect_err("second unknown kid must be rejected by cooldown");
    assert!(matches!(err2, AuthError::InvalidCredentials(_)), "{err2:?}");
    assert_eq!(
        mock.discovery_hits.load(Ordering::SeqCst),
        2,
        "discovery failure must engage UNKNOWN_KID_COOLDOWN"
    );
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 2);

    // Cached valid token continues to authenticate while discovery is failing.
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("cached key should remain usable after failed refresh");

    // Part 2: Cached JWKS returns HTTP 500, fallback discovery succeeds with the same jwks_uri.
    tokio::time::sleep(Duration::from_millis(170)).await;
    mock.fail_discovery.store(false, Ordering::SeqCst);
    mock.fail_jwks.store(true, Ordering::SeqCst);

    let err3 = provider
        .authenticate(&bearer(&sign(
            &mock.issuer,
            AUDIENCE,
            "unknown-jwks-1",
            300,
            Some("ops@example.com"),
        )))
        .await
        .expect_err("failing JWKS should return Backend error");
    assert!(matches!(err3, AuthError::Backend(_)), "{err3:?}");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 3);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 3);

    let err4 = provider
        .authenticate(&bearer(&sign(
            &mock.issuer,
            AUDIENCE,
            "unknown-jwks-2",
            300,
            Some("ops@example.com"),
        )))
        .await
        .expect_err("second unknown kid after JWKS failure must be rejected by cooldown");
    assert!(matches!(err4, AuthError::InvalidCredentials(_)), "{err4:?}");
    assert_eq!(
        mock.discovery_hits.load(Ordering::SeqCst),
        3,
        "JWKS failure must engage UNKNOWN_KID_COOLDOWN"
    );
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn concurrent_unknown_kid_requests_coalesce_to_single_refresh() {
    let mock = start_controllable_issuer().await;
    let provider = Arc::new(
        provider(&mock.issuer, Vec::new()).with_unknown_kid_cooldown(Duration::from_millis(50)),
    );

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial valid token should warm cache");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(70)).await;
    mock.jwks_delay_ms.store(200, Ordering::SeqCst);
    mock.fail_jwks.store(true, Ordering::SeqCst);
    mock.fail_discovery.store(true, Ordering::SeqCst);

    let mut handles = Vec::new();
    for i in 0..5 {
        let p = Arc::clone(&provider);
        let token = sign(
            &mock.issuer,
            AUDIENCE,
            &format!("concurrent-unknown-{i}"),
            300,
            Some("ops@example.com"),
        );
        handles.push(tokio::spawn(async move {
            p.authenticate(&bearer(&token)).await
        }));
    }

    let mut backend_errors = 0;
    let mut invalid_cred_errors = 0;
    for handle in handles {
        match handle.await.expect("task should not panic") {
            Err(AuthError::Backend(_)) => backend_errors += 1,
            Err(AuthError::InvalidCredentials(_)) => invalid_cred_errors += 1,
            other => panic!("unexpected result: {other:?}"),
        }
    }

    assert_eq!(
        mock.jwks_hits.load(Ordering::SeqCst),
        2,
        "concurrent unknown-kid requests must coalesce into one refresh"
    );
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 2);
    assert_eq!(backend_errors, 1);
    assert_eq!(invalid_cred_errors, 4);
}

#[tokio::test]
async fn cold_start_failure_backs_off_and_recovers() {
    let mock = start_controllable_issuer().await;
    mock.fail_discovery.store(true, Ordering::SeqCst);

    let provider =
        provider(&mock.issuer, Vec::new()).with_unknown_kid_cooldown(Duration::from_millis(100));
    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    let err1 = provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect_err("initial failing fetch must return Backend error");
    assert!(matches!(err1, AuthError::Backend(_)), "{err1:?}");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);

    // Immediate retry is backed off without hitting the issuer again.
    let err2 = provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect_err("backed-off retry must return Backend error");
    assert!(matches!(err2, AuthError::Backend(_)), "{err2:?}");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);

    // Once the issuer recovers and backoff elapses, authentication succeeds.
    mock.fail_discovery.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("provider should recover after cold-start backoff elapses");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn rotated_kid_refreshes_and_succeeds_after_cooldown() {
    let mock = start_controllable_issuer().await;
    let provider =
        provider(&mock.issuer, Vec::new()).with_unknown_kid_cooldown(Duration::from_millis(50));

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial valid token should warm cache");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    mock.serve_rotated_key.store(true, Ordering::SeqCst);
    let rotated_token = sign(
        &mock.issuer,
        AUDIENCE,
        "rotated-key-2",
        300,
        Some("ops@example.com"),
    );

    // Still within cooldown: rejected without refetching.
    let err = provider
        .authenticate(&bearer(&rotated_token))
        .await
        .expect_err("rotated key within cooldown should not trigger immediate refresh");
    assert!(matches!(err, AuthError::InvalidCredentials(_)), "{err:?}");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // After cooldown elapses: refreshes directly via cached jwks_uri and accepts the rotated key.
    tokio::time::sleep(Duration::from_millis(70)).await;
    provider
        .authenticate(&bearer(&rotated_token))
        .await
        .expect("rotated key should succeed once cooldown elapses");
    assert_eq!(
        mock.discovery_hits.load(Ordering::SeqCst),
        1,
        "steady-state rotated-kid refresh should skip OIDC discovery"
    );
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 2);
}

async fn wait_for_condition<F: Fn() -> bool>(timeout: Duration, condition: F) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for background refresh condition"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn concurrent_expired_cache_triggers_single_jwks_fetch_without_rediscovery() {
    let mock = start_controllable_issuer().await;
    let provider =
        Arc::new(provider(&mock.issuer, Vec::new()).with_jwks_ttl(Duration::from_millis(80)));

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    // Warm the cache (1 discovery + 1 JWKS fetch).
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial valid token should warm cache");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // Wait for jwks_ttl to expire, then add latency to JWKS so all 20 callers overlap.
    tokio::time::sleep(Duration::from_millis(100)).await;
    mock.jwks_delay_ms.store(150, Ordering::SeqCst);

    let started = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..20 {
        let p = Arc::clone(&provider);
        let token = valid_token.clone();
        handles.push(tokio::spawn(async move {
            p.authenticate(&bearer(&token)).await
        }));
    }

    for handle in handles {
        handle
            .await
            .expect("concurrent task should not panic")
            .expect("stale-while-revalidate should succeed for all concurrent callers");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(25),
        "20 concurrent stale-window requests took {elapsed:?}, expected < 25ms"
    );

    // Wait for the single background refresh to start and finish cleanly.
    wait_for_condition(Duration::from_secs(2), || {
        mock.jwks_hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(
        mock.jwks_hits.load(Ordering::SeqCst),
        2,
        "20 concurrent calls on an expired cache must trigger exactly one background JWKS refresh"
    );
    assert_eq!(
        mock.discovery_hits.load(Ordering::SeqCst),
        1,
        "steady-state expired-cache refresh must not trigger redundant OIDC discovery"
    );
}

#[tokio::test]
async fn failing_cached_jwks_uri_falls_back_to_discovery_and_updates_cached_uri() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind issuer listener");
    let issuer = format!("http://{}", listener.local_addr().expect("local address"));

    let discovery_hits = Arc::new(AtomicUsize::new(0));
    let jwks_v1_hits = Arc::new(AtomicUsize::new(0));
    let jwks_v2_hits = Arc::new(AtomicUsize::new(0));
    let migrated = Arc::new(AtomicBool::new(false));

    let d_hits = Arc::clone(&discovery_hits);
    let d_migrated = Arc::clone(&migrated);
    let d_issuer = issuer.clone();

    let v1_hits = Arc::clone(&jwks_v1_hits);
    let v1_migrated = Arc::clone(&migrated);

    let v2_hits = Arc::clone(&jwks_v2_hits);

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let hits = Arc::clone(&d_hits);
                let is_migrated = Arc::clone(&d_migrated);
                let issuer = d_issuer.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let path = if is_migrated.load(Ordering::SeqCst) {
                        "/jwks-v2"
                    } else {
                        "/jwks-v1"
                    };
                    Json(json!({
                        "issuer": issuer,
                        "jwks_uri": format!("{issuer}{path}"),
                    }))
                }
            }),
        )
        .route(
            "/jwks-v1",
            get(move || {
                let hits = Arc::clone(&v1_hits);
                let is_migrated = Arc::clone(&v1_migrated);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if is_migrated.load(Ordering::SeqCst) {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    Json(jwks_body()).into_response()
                }
            }),
        )
        .route(
            "/jwks-v2",
            get(move || {
                let hits = Arc::clone(&v2_hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let keys = key_material();
                    Json(json!({
                        "keys": [
                            {
                                "kty": "RSA",
                                "kid": KID,
                                "alg": "RS256",
                                "use": "sig",
                                "n": keys.modulus,
                                "e": keys.exponent,
                            },
                            {
                                "kty": "RSA",
                                "kid": "migrated-key-2",
                                "alg": "RS256",
                                "use": "sig",
                                "n": keys.modulus,
                                "e": keys.exponent,
                            }
                        ]
                    }))
                    .into_response()
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("issuer server");
    });

    let provider = provider(&issuer, Vec::new()).with_jwks_ttl(Duration::from_millis(80));
    let v1_token = sign(&issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    let v2_token = sign(
        &issuer,
        AUDIENCE,
        "migrated-key-2",
        300,
        Some("ops@example.com"),
    );

    // 1. Warm the cache against /jwks-v1.
    provider
        .authenticate(&bearer(&v1_token))
        .await
        .expect("initial token should authenticate via /jwks-v1");
    assert_eq!(discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(jwks_v1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(jwks_v2_hits.load(Ordering::SeqCst), 0);

    // 2. Provider rotates its JWKS endpoint from /jwks-v1 (now 404) to /jwks-v2.
    migrated.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;

    provider
        .authenticate(&bearer(&v2_token))
        .await
        .expect("provider should fall back to discovery and recover via /jwks-v2");
    assert_eq!(
        jwks_v1_hits.load(Ordering::SeqCst),
        2,
        "refresh should try cached /jwks-v1 first"
    );
    assert_eq!(
        discovery_hits.load(Ordering::SeqCst),
        2,
        "failing cached jwks_uri should trigger OIDC discovery fallback"
    );
    assert_eq!(
        jwks_v2_hits.load(Ordering::SeqCst),
        1,
        "discovery fallback should fetch the new /jwks-v2 endpoint"
    );

    // 3. Subsequent refresh after TTL expiry uses the newly cached /jwks-v2 directly
    // via a background refresh while serving the cached key immediately.
    tokio::time::sleep(Duration::from_millis(100)).await;
    provider
        .authenticate(&bearer(&v2_token))
        .await
        .expect("subsequent refresh should serve cached key and trigger background refresh");
    wait_for_condition(Duration::from_secs(2), || {
        jwks_v2_hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(
        jwks_v1_hits.load(Ordering::SeqCst),
        2,
        "old /jwks-v1 must not be requested after jwks_uri update"
    );
    assert_eq!(
        discovery_hits.load(Ordering::SeqCst),
        2,
        "updated jwks_uri must be cached to avoid redundant discovery"
    );
    assert_eq!(jwks_v2_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stale_while_revalidate_serves_known_kid_immediately_and_refreshes_in_background() {
    let mock = start_controllable_issuer().await;
    let provider =
        Arc::new(provider(&mock.issuer, Vec::new()).with_jwks_ttl(Duration::from_millis(80)));

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    let rotated_token = sign(
        &mock.issuer,
        AUDIENCE,
        "rotated-key-2",
        300,
        Some("ops@example.com"),
    );

    // Warm the cache.
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial token should warm cache");
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // Let TTL expire and configure a 100ms JWKS response that includes a rotated key.
    tokio::time::sleep(Duration::from_millis(100)).await;
    mock.jwks_delay_ms.store(100, Ordering::SeqCst);
    mock.serve_rotated_key.store(true, Ordering::SeqCst);

    let mut handles = Vec::new();
    for _ in 0..20 {
        let p = Arc::clone(&provider);
        let token = valid_token.clone();
        handles.push(tokio::spawn(async move {
            let started = Instant::now();
            let result = p.authenticate(&bearer(&token)).await;
            (started.elapsed(), result)
        }));
    }

    let mut latencies = Vec::with_capacity(20);
    for handle in handles {
        let (elapsed, result) = handle.await.expect("task should not panic");
        result.expect("known kid within stale window must authenticate immediately");
        latencies.push(elapsed);
    }
    latencies.sort();
    let p99 = latencies[latencies.len() - 1];
    assert!(
        p99 < Duration::from_millis(25),
        "stale-while-revalidate concurrent p99 was {p99:?}, expected < 25ms"
    );

    // Once the single background refresh finishes, the rotated key is already cached.
    wait_for_condition(Duration::from_secs(2), || {
        mock.jwks_hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(140)).await;

    provider
        .authenticate(&bearer(&rotated_token))
        .await
        .expect("background refresh should populate rotated key into cache");
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 2);
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stale_window_survives_transient_jwks_failure_and_backs_off() {
    let mock = start_controllable_issuer().await;
    let provider = provider(&mock.issuer, Vec::new())
        .with_jwks_ttl(Duration::from_millis(60))
        .with_jwks_max_stale(Duration::from_secs(5))
        .with_unknown_kid_cooldown(Duration::from_millis(120));

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    let rotated_token = sign(
        &mock.issuer,
        AUDIENCE,
        "rotated-key-2",
        300,
        Some("ops@example.com"),
    );

    // Warm the cache.
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial token should warm cache");
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // Expire TTL while upstream JWKS and discovery both fail.
    tokio::time::sleep(Duration::from_millis(80)).await;
    mock.fail_jwks.store(true, Ordering::SeqCst);
    mock.fail_discovery.store(true, Ordering::SeqCst);

    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("known kid must continue authenticating during upstream outage in stale window");

    // Wait for the background refresh attempt (cached JWKS + discovery fallback) to fail.
    wait_for_condition(Duration::from_secs(2), || {
        mock.jwks_hits.load(Ordering::SeqCst) >= 2
            && mock.discovery_hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Repeated requests during failure backoff keep succeeding without hammering upstream.
    for _ in 0..5 {
        provider
            .authenticate(&bearer(&valid_token))
            .await
            .expect("cached key must remain usable during failed-fetch backoff");
    }
    assert_eq!(
        mock.jwks_hits.load(Ordering::SeqCst),
        2,
        "failed background refresh must engage backoff and prevent retry storms"
    );
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 2);

    // Once upstream recovers and backoff elapses, a subsequent stale hit refreshes in background.
    mock.fail_jwks.store(false, Ordering::SeqCst);
    mock.fail_discovery.store(false, Ordering::SeqCst);
    mock.serve_rotated_key.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(150)).await;

    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("stale hit after backoff should succeed and trigger recovery refresh");
    wait_for_condition(Duration::from_secs(2), || {
        mock.jwks_hits.load(Ordering::SeqCst) >= 3
    })
    .await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    provider
        .authenticate(&bearer(&rotated_token))
        .await
        .expect("recovered background refresh should update cache with rotated key");
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 3);
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn expired_past_max_stale_blocks_synchronously_and_disables_stale_when_zero() {
    // Part 1: Past jwks_ttl + jwks_max_stale, a failing upstream surfaces AuthError::Backend.
    let mock = start_controllable_issuer().await;
    let provider_bounded = provider(&mock.issuer, Vec::new())
        .with_jwks_ttl(Duration::from_millis(50))
        .with_jwks_max_stale(Duration::from_millis(60));
    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));

    provider_bounded
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial token should warm cache");

    tokio::time::sleep(Duration::from_millis(130)).await;
    mock.fail_jwks.store(true, Ordering::SeqCst);
    mock.fail_discovery.store(true, Ordering::SeqCst);

    let err = provider_bounded
        .authenticate(&bearer(&valid_token))
        .await
        .expect_err("requests past jwks_max_stale must not serve stale keys");
    assert!(matches!(err, AuthError::Backend(_)), "{err:?}");

    // Part 2: Setting jwks_max_stale to Duration::ZERO disables stale serving completely.
    let mock_zero = start_controllable_issuer().await;
    let provider_zero = provider(&mock_zero.issuer, Vec::new())
        .with_jwks_ttl(Duration::from_millis(50))
        .with_jwks_max_stale(Duration::ZERO);
    let token_zero = sign(
        &mock_zero.issuer,
        AUDIENCE,
        KID,
        300,
        Some("ops@example.com"),
    );

    provider_zero
        .authenticate(&bearer(&token_zero))
        .await
        .expect("initial token should warm cache");

    tokio::time::sleep(Duration::from_millis(70)).await;
    mock_zero.jwks_delay_ms.store(100, Ordering::SeqCst);

    let started = Instant::now();
    provider_zero
        .authenticate(&bearer(&token_zero))
        .await
        .expect("synchronous refresh should succeed");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(80),
        "with_jwks_max_stale(Duration::ZERO) must refresh synchronously, took {elapsed:?}"
    );
    assert_eq!(mock_zero.jwks_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unknown_kid_during_stale_window_blocks_synchronously_and_coalesces() {
    let mock = start_controllable_issuer().await;
    let provider = Arc::new(
        provider(&mock.issuer, Vec::new())
            .with_jwks_ttl(Duration::from_millis(60))
            .with_jwks_max_stale(Duration::from_secs(5))
            .with_unknown_kid_cooldown(Duration::from_millis(150)),
    );

    let valid_token = sign(&mock.issuer, AUDIENCE, KID, 300, Some("ops@example.com"));
    let rotated_token = sign(
        &mock.issuer,
        AUDIENCE,
        "rotated-key-2",
        300,
        Some("ops@example.com"),
    );

    // Warm the cache with KID only.
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("initial token should warm cache");
    assert_eq!(mock.jwks_hits.load(Ordering::SeqCst), 1);

    // Enter stale window and configure a delayed refresh that returns rotated-key-2.
    tokio::time::sleep(Duration::from_millis(80)).await;
    mock.jwks_delay_ms.store(120, Ordering::SeqCst);
    mock.serve_rotated_key.store(true, Ordering::SeqCst);

    // Trigger background refresh with a known kid and wait until the fetch is in flight.
    let entered = mock.jwks_entered.notified();
    provider
        .authenticate(&bearer(&valid_token))
        .await
        .expect("known kid should succeed immediately and start background refresh");
    entered.await;

    // An unknown kid arriving during the stale window must coalesce behind the in-flight
    // background refresh instead of issuing a second JWKS fetch.
    let started = Instant::now();
    provider
        .authenticate(&bearer(&rotated_token))
        .await
        .expect("unknown kid should coalesce behind in-flight background refresh and succeed");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(60),
        "unknown kid should wait for in-flight refresh, completed in {elapsed:?}"
    );
    assert_eq!(
        mock.jwks_hits.load(Ordering::SeqCst),
        2,
        "unknown kid during in-flight background refresh must not trigger a duplicate fetch"
    );
    assert_eq!(mock.discovery_hits.load(Ordering::SeqCst), 1);
}
