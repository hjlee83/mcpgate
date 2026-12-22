//! End-to-end tests for self-hosted built-in OAuth 2.1 mode (`builtin_oauth`) with Google SSO.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use mcpgate::auth::{
    AuthError, AuthProvider, BearerAuth, BuiltinOAuthConfig, BuiltinOAuthProvider, NoneAuth,
};
use mcpgate::cli::init::{
    GOOGLE_CLIENT_ID_ENV, GOOGLE_CLIENT_SECRET_ENV, OAUTH_SIGNING_SECRET_ENV, Preset,
    write_builtin_oauth_preset,
};
use mcpgate::config::{AuthConfig, GatewayConfig, ServerConfig};
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::HttpTransport;
use reqwest::StatusCode;
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, ORIGIN, PRAGMA,
    REFERRER_POLICY, WWW_AUTHENTICATE, X_FRAME_OPTIONS,
};
use reqwest::redirect::Policy;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const CLIENT_ID: &str = "mcpgate-test-client";
const CLIENT_SECRET: &str = "test-client-secret-value";
const GOOGLE_CLIENT_ID: &str = "google-test-client-id.apps.googleusercontent.com";
const GOOGLE_CLIENT_SECRET: &str = "google-test-client-secret";
const GOOGLE_ACCESS_TOKEN: &str = "google-mock-access-token";
const ALLOWED_EMAIL: &str = "owner@example.com";
const ALLOWED_EMAIL_MIXED: &str = "Owner@Example.COM";
const SIGNING_SECRET: &[u8] = b"test-signing-secret-with-plenty-of-entropy";
const REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";
const CODE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const TOOLS_LIST_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

#[derive(Debug, Clone)]
struct MockGoogleBehavior {
    email: Option<String>,
    email_verified: Option<bool>,
    expected_callback_uri: Option<String>,
}

impl Default for MockGoogleBehavior {
    fn default() -> Self {
        Self {
            email: Some(ALLOWED_EMAIL_MIXED.to_string()),
            email_verified: Some(true),
            expected_callback_uri: None,
        }
    }
}

#[derive(Clone, Default)]
struct MockGoogle {
    behavior: Arc<Mutex<MockGoogleBehavior>>,
}

impl MockGoogle {
    fn set_user(&self, email: Option<&str>, email_verified: Option<bool>) {
        let mut guard = self.behavior.lock().expect("lock mock google");
        guard.email = email.map(ToString::to_string);
        guard.email_verified = email_verified;
    }

    fn set_expected_callback_uri(&self, uri: String) {
        self.behavior
            .lock()
            .expect("lock mock google")
            .expected_callback_uri = Some(uri);
    }
}

struct MockGoogleEndpoints {
    auth_url: String,
    token_url: String,
    userinfo_url: String,
    handle: MockGoogle,
}

async fn spawn_mock_google() -> MockGoogleEndpoints {
    let handle = MockGoogle::default();
    let state = handle.clone();

    let app = Router::new()
        .route(
            "/token",
            post(
                |State(mock): State<MockGoogle>, Form(form): Form<HashMap<String, String>>| async move {
                    let expected_cb = mock
                        .behavior
                        .lock()
                        .expect("lock mock google")
                        .expected_callback_uri
                        .clone();
                    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
                        || form.get("client_id").map(String::as_str) != Some(GOOGLE_CLIENT_ID)
                        || form.get("client_secret").map(String::as_str)
                            != Some(GOOGLE_CLIENT_SECRET)
                        || form.get("code").is_none_or(String::is_empty)
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_grant"})),
                        );
                    }
                    if let Some(expected) = expected_cb
                        && form.get("redirect_uri").map(String::as_str) != Some(expected.as_str())
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "redirect_uri_mismatch"})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": GOOGLE_ACCESS_TOKEN,
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })),
                    )
                },
            ),
        )
        .route(
            "/userinfo",
            get(|State(mock): State<MockGoogle>, headers: HeaderMap| async move {
                let auth = headers
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth != format!("Bearer {GOOGLE_ACCESS_TOKEN}") {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "invalid_token"})),
                    );
                }
                let behavior = mock.behavior.lock().expect("lock mock google").clone();
                let mut body = serde_json::Map::new();
                if let Some(email) = behavior.email {
                    body.insert("email".to_string(), Value::String(email));
                }
                if let Some(verified) = behavior.email_verified {
                    body.insert("email_verified".to_string(), Value::Bool(verified));
                }
                (StatusCode::OK, Json(Value::Object(body)))
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock google");
    let addr = listener.local_addr().expect("mock google addr");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock google server");
    });
    let base = format!("http://{addr}");
    MockGoogleEndpoints {
        auth_url: format!("{base}/o/oauth2/v2/auth"),
        token_url: format!("{base}/token"),
        userinfo_url: format!("{base}/userinfo"),
        handle,
    }
}

fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()))
}

fn decode_jwt_payload(token: &str) -> Value {
    let mut parts = token.split('.');
    let _header = parts.next().expect("jwt header");
    let payload_b64 = parts.next().expect("jwt payload");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("decode jwt payload");
    serde_json::from_slice(&bytes).expect("parse jwt payload JSON")
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("build reqwest client")
}

async fn spawn_echo_upstream() -> String {
    let app = Router::new().route(
        "/mcp",
        post(|Json(req): Json<Value>| async move {
            Json(json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "tools": [{"name": "echo", "description": "echo back"}]
                }
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo upstream");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("echo upstream");
    });
    format!("http://{addr}/mcp")
}

fn make_provider_with_options(
    public_url: &str,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    allowed_redirect_uris: Vec<String>,
    registration_enabled: bool,
    allowed_emails: Vec<String>,
    google: &MockGoogleEndpoints,
) -> BuiltinOAuthProvider {
    BuiltinOAuthProvider::new(BuiltinOAuthConfig {
        public_url: public_url.to_string(),
        client_id: client_id.map(ToString::to_string),
        client_secret: client_secret.map(ToString::to_string),
        google_client_id: GOOGLE_CLIENT_ID.to_string(),
        google_client_secret: GOOGLE_CLIENT_SECRET.to_string(),
        allowed_emails,
        signing_secret: SIGNING_SECRET.to_vec(),
        allowed_redirect_uris,
        access_token_ttl_secs: 3600,
        refresh_token_ttl_secs: 86_400,
        registration_enabled,
        google_auth_url: Some(google.auth_url.clone()),
        google_token_url: Some(google.token_url.clone()),
        google_userinfo_url: Some(google.userinfo_url.clone()),
    })
    .expect("build builtin oauth provider")
}

struct TestGateway {
    base: String,
    google: MockGoogleEndpoints,
}

async fn spawn_gateway_with_provider(
    allowed_redirect_uris: Vec<String>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    registration_enabled: bool,
    fixed_public_url: Option<&str>,
) -> TestGateway {
    let google = spawn_mock_google().await;
    let upstream = spawn_echo_upstream().await;
    let transport = HttpTransport::new(&upstream, 5_000).expect("build transport");
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "echo",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway listener");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{addr}");
    let public_url = fixed_public_url.unwrap_or(base.as_str()).to_string();
    google
        .handle
        .set_expected_callback_uri(format!("{public_url}/oauth/callback/google"));

    let provider = make_provider_with_options(
        &public_url,
        client_id,
        client_secret,
        allowed_redirect_uris,
        registration_enabled,
        vec![ALLOWED_EMAIL.to_string()],
        &google,
    );
    let server = ServerConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        public_url: Some(public_url),
        allowed_hosts: Vec::new(),
        allowed_origins: Vec::new(),
        ..ServerConfig::default()
    };
    let state = Arc::new(ProxyState::new(Arc::new(provider), registry).with_server_config(&server));
    let app = build_router(state);

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("gateway server");
    });
    TestGateway { base, google }
}

async fn spawn_builtin_oauth_gateway(allowed_redirect_uris: Vec<String>) -> TestGateway {
    spawn_gateway_with_provider(
        allowed_redirect_uris,
        Some(CLIENT_ID),
        Some(CLIENT_SECRET),
        true,
        None,
    )
    .await
}

async fn spawn_plain_gateway(auth: Arc<dyn AuthProvider>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain gateway");
    let addr = listener.local_addr().expect("local addr");
    let state = Arc::new(ProxyState::new(auth, RouteRegistry::new()));
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("plain gateway");
    });
    format!("http://{addr}")
}

fn extract_query_param(location: &str, key: &str) -> Option<String> {
    let url = reqwest::Url::parse(location).expect("valid redirect location");
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn assert_authorize_security_headers(resp: &reqwest::Response) {
    assert_eq!(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        resp.headers().get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        resp.headers()
            .get(X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        resp.headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    let csp = resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .expect("Content-Security-Policy header");
    assert!(csp.contains("default-src 'none'"), "unexpected CSP: {csp}");
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "unexpected CSP: {csp}"
    );
}

async fn start_google_authorize(
    client: &reqwest::Client,
    gw: &TestGateway,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> (String, String) {
    let mut authorize_url =
        reqwest::Url::parse(&format!("{}/oauth/authorize", gw.base)).expect("parse authorize url");
    authorize_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .append_pair("scope", "mcp:tools");

    let resp = client
        .get(authorize_url)
        .send()
        .await
        .expect("GET /oauth/authorize");
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_authorize_security_headers(&resp);

    let location = resp
        .headers()
        .get(LOCATION)
        .expect("Location header")
        .to_str()
        .expect("UTF-8 Location")
        .to_string();
    assert!(
        location.starts_with(&gw.google.auth_url),
        "expected redirect to mock Google auth URL, got: {location}"
    );
    assert!(
        location.contains("scope=openid%20email"),
        "expected scope=openid%20email in redirect URL: {location}"
    );
    assert_eq!(
        extract_query_param(&location, "client_id").as_deref(),
        Some(GOOGLE_CLIENT_ID)
    );
    assert_eq!(
        extract_query_param(&location, "response_type").as_deref(),
        Some("code")
    );
    assert_eq!(extract_query_param(&location, "prompt").as_deref(), None);
    assert_eq!(
        extract_query_param(&location, "scope").as_deref(),
        Some("openid email")
    );
    let google_state =
        extract_query_param(&location, "state").expect("state query param for Google");
    (location, google_state)
}

async fn run_authorize_flow(
    client: &reqwest::Client,
    gw: &TestGateway,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> (String, String) {
    run_authorize_flow_for_client(client, gw, CLIENT_ID, redirect_uri, code_challenge, state).await
}

async fn run_authorize_flow_for_client(
    client: &reqwest::Client,
    gw: &TestGateway,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> (String, String) {
    let (_location, google_state) =
        start_google_authorize(client, gw, client_id, redirect_uri, code_challenge, state).await;

    let mut callback_url = reqwest::Url::parse(&format!("{}/oauth/callback/google", gw.base))
        .expect("parse callback url");
    callback_url
        .query_pairs_mut()
        .append_pair("code", "mock-google-auth-code")
        .append_pair("state", &google_state);

    let cb_resp = client
        .get(callback_url)
        .send()
        .await
        .expect("GET /oauth/callback/google");
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    assert_authorize_security_headers(&cb_resp);

    let client_location = cb_resp
        .headers()
        .get(LOCATION)
        .expect("client Location header")
        .to_str()
        .expect("UTF-8 client Location")
        .to_string();
    let code = extract_query_param(&client_location, "code").expect("code query param");
    let returned_state = extract_query_param(&client_location, "state").expect("state query param");
    assert_eq!(returned_state, state);
    (code, google_state)
}

fn basic_auth_header(id: &str, secret: &str) -> String {
    let encoded = BASE64_STANDARD.encode(format!("{id}:{secret}"));
    format!("Basic {encoded}")
}

#[tokio::test]
async fn discovery_and_401_www_authenticate_headers() {
    let gw = spawn_builtin_oauth_gateway(Vec::new()).await;
    let base = &gw.base;
    let client = no_redirect_client();

    let prm = client
        .get(format!("{base}/.well-known/oauth-protected-resource"))
        .send()
        .await
        .expect("PRM request");
    assert_eq!(prm.status(), StatusCode::OK);
    let prm_json: Value = prm.json().await.expect("PRM JSON");
    assert_eq!(prm_json["resource"], *base);
    assert_eq!(prm_json["authorization_servers"], json!([base]));
    assert_eq!(prm_json["bearer_methods_supported"], json!(["header"]));

    let asm = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .expect("ASM request");
    assert_eq!(asm.status(), StatusCode::OK);
    let asm_json: Value = asm.json().await.expect("ASM JSON");
    assert_eq!(asm_json["issuer"], *base);
    assert_eq!(
        asm_json["authorization_endpoint"],
        format!("{base}/oauth/authorize")
    );
    assert_eq!(asm_json["token_endpoint"], format!("{base}/oauth/token"));
    assert_eq!(
        asm_json["revocation_endpoint"],
        format!("{base}/oauth/revoke")
    );
    assert_eq!(asm_json["response_types_supported"], json!(["code"]));
    assert_eq!(
        asm_json["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        asm_json["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        asm_json["registration_endpoint"],
        format!("{base}/oauth/register")
    );
    assert_eq!(
        asm_json["token_endpoint_auth_methods_supported"],
        json!(["client_secret_basic", "client_secret_post", "none"])
    );

    // When registration_enabled is false, discovery omits registration_endpoint and "none".
    let disabled_gw = spawn_gateway_with_provider(
        Vec::new(),
        Some(CLIENT_ID),
        Some(CLIENT_SECRET),
        false,
        None,
    )
    .await;
    let disabled_asm: Value = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            disabled_gw.base
        ))
        .send()
        .await
        .expect("disabled ASM request")
        .json()
        .await
        .expect("disabled ASM JSON");
    assert!(
        disabled_asm.get("registration_endpoint").is_none(),
        "expected registration_endpoint to be omitted: {disabled_asm}"
    );
    assert_eq!(
        disabled_asm["token_endpoint_auth_methods_supported"],
        json!(["client_secret_basic", "client_secret_post"])
    );

    let expected_header =
        format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\"");
    for path in ["/mcp", "/echo"] {
        let resp = client
            .post(format!("{base}{path}"))
            .header(CONTENT_TYPE, "application/json")
            .body(TOOLS_LIST_BODY)
            .send()
            .await
            .expect("unauth MCP request");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(expected_header.as_str()),
            "unexpected WWW-Authenticate header on {path}"
        );
    }

    // Non-OAuth gateways do not expose AS metadata or OAuth endpoints and keep plain Bearer.
    let bearer_base = spawn_plain_gateway(Arc::new(BearerAuth::new("tok"))).await;
    assert_eq!(
        client
            .get(format!(
                "{bearer_base}/.well-known/oauth-authorization-server"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .get(format!("{bearer_base}/oauth/authorize"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let bearer_401 = client
        .post(format!("{bearer_base}/mcp"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_401.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        bearer_401
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );

    let none_base = spawn_plain_gateway(Arc::new(NoneAuth)).await;
    assert_eq!(
        client
            .get(format!(
                "{none_base}/.well-known/oauth-authorization-server"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn full_pkce_flow_basic_and_post_auth_refresh_and_revoke() {
    let gw = spawn_builtin_oauth_gateway(vec![REDIRECT_URI.to_string()]).await;
    let base = &gw.base;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // 1. Authorize via Google SSO -> exchange using client_secret_basic.
    let (code, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "state-1").await;
    let token_resp = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .expect("token exchange basic");
    assert_eq!(token_resp.status(), StatusCode::OK);
    assert_eq!(
        token_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let tokens: Value = token_resp.json().await.expect("token JSON");
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 3600);
    assert_eq!(tokens["scope"], "mcp:tools");
    let access_token = tokens["access_token"].as_str().expect("access_token");
    let refresh_token = tokens["refresh_token"].as_str().expect("refresh_token");
    assert_eq!(decode_jwt_payload(access_token)["sub"], ALLOWED_EMAIL);
    assert_eq!(decode_jwt_payload(refresh_token)["sub"], ALLOWED_EMAIL);

    // 2. Call both /mcp and /echo with the access token.
    for path in ["/mcp", "/echo"] {
        let resp = client
            .post(format!("{base}{path}"))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .body(TOOLS_LIST_BODY)
            .send()
            .await
            .expect("authenticated MCP call");
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 on {path}");
    }

    // 3. Refresh token must NOT work as a Bearer access token.
    let rt_as_bearer = client
        .post(format!("{base}/mcp"))
        .header(AUTHORIZATION, format!("Bearer {refresh_token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .expect("refresh token as bearer");
    assert_eq!(rt_as_bearer.status(), StatusCode::UNAUTHORIZED);

    // 4. Refresh flow rotates the refresh token and preserves the verified email subject.
    let refresh_resp = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLIENT_ID),
            ("client_secret", CLIENT_SECRET),
        ])
        .send()
        .await
        .expect("refresh token exchange");
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refreshed: Value = refresh_resp.json().await.expect("refreshed JSON");
    let new_access = refreshed["access_token"]
        .as_str()
        .expect("new access_token");
    let new_refresh = refreshed["refresh_token"]
        .as_str()
        .expect("new refresh_token");
    assert_eq!(decode_jwt_payload(new_access)["sub"], ALLOWED_EMAIL);
    assert_eq!(decode_jwt_payload(new_refresh)["sub"], ALLOWED_EMAIL);

    // Reusing the old rotated refresh token must fail.
    let reuse_resp = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLIENT_ID),
            ("client_secret", CLIENT_SECRET),
        ])
        .send()
        .await
        .expect("reused refresh token");
    assert_eq!(reuse_resp.status(), StatusCode::BAD_REQUEST);

    // 5. Revoke the new access token and verify /mcp immediately rejects it.
    let revoke_resp = client
        .post(format!("{base}/oauth/revoke"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[("token", new_access)])
        .send()
        .await
        .expect("revoke access token");
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let revoked_call = client
        .post(format!("{base}/mcp"))
        .header(AUTHORIZATION, format!("Bearer {new_access}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .expect("revoked token call");
    assert_eq!(revoked_call.status(), StatusCode::UNAUTHORIZED);

    // Revoking the new refresh token prevents refreshing again.
    assert_eq!(
        client
            .post(format!("{base}/oauth/revoke"))
            .form(&[
                ("token", new_refresh),
                ("client_id", CLIENT_ID),
                ("client_secret", CLIENT_SECRET),
            ])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/oauth/token"))
            .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", new_refresh)
            ])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Revoking an unknown token still returns 200 OK per RFC 7009.
    assert_eq!(
        client
            .post(format!("{base}/oauth/revoke"))
            .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
            .form(&[("token", "not-a-real-token")])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 6. Exchange using client_secret_post works too.
    let (code2, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "state-2").await;
    let post_tokens = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", CLIENT_ID),
            ("client_secret", CLIENT_SECRET),
        ])
        .send()
        .await
        .expect("token exchange post");
    assert_eq!(post_tokens.status(), StatusCode::OK);
}

#[tokio::test]
async fn rejects_unauthorized_email_unverified_email_bad_state_replay_and_cancel() {
    let gw = spawn_builtin_oauth_gateway(vec![REDIRECT_URI.to_string()]).await;
    let base = &gw.base;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // Disallowed / unsafe redirect URIs rejected on GET /oauth/authorize.
    for bad_redirect in [
        "https://evil.example/cb",
        "javascript:alert(1)",
        "data:text/html,hi",
        "http://evil.example/cb",
    ] {
        let mut url = reqwest::Url::parse(&format!("{base}/oauth/authorize")).unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", CLIENT_ID)
            .append_pair("redirect_uri", bad_redirect)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let resp = client.get(url).send().await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for redirect_uri={bad_redirect}"
        );
    }

    // POST /oauth/authorize is no longer mounted (passcode form removed).
    let post_auth = client
        .post(format!("{base}/oauth/authorize"))
        .header(ORIGIN, base.as_str())
        .form(&[("passcode", "anything")])
        .send()
        .await
        .unwrap();
    assert_eq!(post_auth.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Tampered and missing state on /oauth/callback/google -> 400.
    let bad_state = client
        .get(format!(
            "{base}/oauth/callback/google?code=abc&state=tampered.token"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_state.status(), StatusCode::BAD_REQUEST);

    let missing_state = client
        .get(format!("{base}/oauth/callback/google?code=abc"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_state.status(), StatusCode::BAD_REQUEST);

    // Unauthorized email -> 403 Forbidden.
    gw.google
        .handle
        .set_user(Some("other@example.com"), Some(true));
    let (_, state_unauth) = start_google_authorize(
        &client,
        &gw,
        CLIENT_ID,
        REDIRECT_URI,
        &challenge,
        "s-unauth",
    )
    .await;
    let unauth_resp = client
        .get(format!(
            "{base}/oauth/callback/google?code=abc&state={state_unauth}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::FORBIDDEN);
    assert!(
        unauth_resp
            .text()
            .await
            .unwrap()
            .contains("Access denied: this Google account is not authorized")
    );

    // Replaying the consumed state -> 400.
    let replay_state = client
        .get(format!(
            "{base}/oauth/callback/google?code=abc&state={state_unauth}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_state.status(), StatusCode::BAD_REQUEST);

    // Unverified email -> 403 Forbidden.
    gw.google.handle.set_user(Some(ALLOWED_EMAIL), Some(false));
    let (_, state_unverified) = start_google_authorize(
        &client,
        &gw,
        CLIENT_ID,
        REDIRECT_URI,
        &challenge,
        "s-unverified",
    )
    .await;
    let unverified_resp = client
        .get(format!(
            "{base}/oauth/callback/google?code=abc&state={state_unverified}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unverified_resp.status(), StatusCode::FORBIDDEN);

    // Cancelled Google login (?error=access_denied&state=...) -> 302 back to client with error=access_denied.
    let (_, state_cancel) = start_google_authorize(
        &client,
        &gw,
        CLIENT_ID,
        REDIRECT_URI,
        &challenge,
        "s-cancel",
    )
    .await;
    let cancel_resp = client
        .get(format!(
            "{base}/oauth/callback/google?error=access_denied&state={state_cancel}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::FOUND);
    assert_authorize_security_headers(&cancel_resp);
    let cancel_loc = cancel_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cancel_loc.starts_with(REDIRECT_URI));
    assert_eq!(
        extract_query_param(cancel_loc, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        extract_query_param(cancel_loc, "state").as_deref(),
        Some("s-cancel")
    );

    // Restore allowed verified user and check token/PKCE/replay errors.
    gw.google
        .handle
        .set_user(Some(ALLOWED_EMAIL_MIXED), Some(true));
    let (code, used_google_state) =
        run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "s").await;

    // Replaying a successful Google callback state -> 400.
    let replay_cb = client
        .get(format!(
            "{base}/oauth/callback/google?code=abc&state={used_google_state}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_cb.status(), StatusCode::BAD_REQUEST);

    // Wrong client_secret -> 401 invalid_client.
    let wrong_secret = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, "wrong-secret"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_secret.status(), StatusCode::UNAUTHORIZED);

    // Combining Basic with conflicting form client credentials -> 400 invalid_request.
    let conflicting_id = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", "other-client"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(conflicting_id.status(), StatusCode::BAD_REQUEST);
    let err_json: Value = conflicting_id.json().await.unwrap();
    assert_eq!(err_json["error"], "invalid_request");

    let conflicting_secret = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", CLIENT_ID),
            ("client_secret", "other-secret"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(conflicting_secret.status(), StatusCode::BAD_REQUEST);
    let err_json: Value = conflicting_secret.json().await.unwrap();
    assert_eq!(err_json["error"], "invalid_request");

    // Wrong PKCE verifier consumes the one-time code and returns 400 invalid_grant.
    let wrong_pkce = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            (
                "code_verifier",
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pkce.status(), StatusCode::BAD_REQUEST);

    // Replaying the consumed code with the correct verifier must now fail.
    let replay = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

    // Revocation with wrong client credentials -> 401.
    let bad_revoke = client
        .post(format!("{base}/oauth/revoke"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, "bad"))
        .form(&[("token", "anything")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_revoke.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_existing_token_after_email_removed_from_allowlist() {
    let gw = spawn_builtin_oauth_gateway(vec![REDIRECT_URI.to_string()]).await;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    let (code, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "rm-1").await;
    let tokens: Value = client
        .post(format!("{}/oauth/token", gw.base))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = tokens["access_token"].as_str().unwrap();

    let restarted = make_provider_with_options(
        &gw.base,
        Some(CLIENT_ID),
        Some(CLIENT_SECRET),
        vec![REDIRECT_URI.to_string()],
        true,
        vec!["someone-else@example.com".to_string()],
        &gw.google,
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {access_token}").parse().unwrap(),
    );
    let err = restarted.authenticate(&headers).await.unwrap_err();
    assert!(matches!(err, AuthError::Forbidden(_)), "{err:?}");
}

#[tokio::test]
async fn basic_auth_with_matching_and_conflicting_form_credentials() {
    let gw = spawn_builtin_oauth_gateway(vec![REDIRECT_URI.to_string()]).await;
    let base = &gw.base;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // 1. Authorization: Basic + matching form client_id succeeds (Gemini pattern).
    let (code1, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "dual-1").await;
    let resp1 = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code1.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", CLIENT_ID),
        ])
        .send()
        .await
        .expect("token exchange basic + matching client_id");
    assert_eq!(resp1.status(), StatusCode::OK);
    let tokens1: Value = resp1.json().await.expect("tokens JSON");
    assert!(tokens1["access_token"].as_str().is_some());
    assert!(tokens1["refresh_token"].as_str().is_some());

    // 2. Authorization: Basic + matching form client_id and client_secret succeeds.
    let (code2, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "dual-2").await;
    let resp2 = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", CLIENT_ID),
            ("client_secret", CLIENT_SECRET),
        ])
        .send()
        .await
        .expect("token exchange basic + matching client_id and client_secret");
    assert_eq!(resp2.status(), StatusCode::OK);
    let tokens2: Value = resp2.json().await.expect("tokens JSON");
    assert!(tokens2["access_token"].as_str().is_some());
    assert!(tokens2["refresh_token"].as_str().is_some());

    // 3. Authorization: Basic + empty optional form client fields succeeds.
    let (code3, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "dual-3").await;
    let resp3 = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code3.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", ""),
            ("client_secret", ""),
        ])
        .send()
        .await
        .expect("token exchange basic + empty form fields");
    assert_eq!(resp3.status(), StatusCode::OK);

    // 4. Authorization: Basic + conflicting form client_id or client_secret fails with 400 invalid_request.
    let (code4, _) = run_authorize_flow(&client, &gw, REDIRECT_URI, &challenge, "dual-4").await;
    let bad_id = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code4.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", "wrong-client"),
        ])
        .send()
        .await
        .expect("conflicting client_id");
    assert_eq!(bad_id.status(), StatusCode::BAD_REQUEST);
    let bad_id_json: Value = bad_id.json().await.expect("error JSON");
    assert_eq!(bad_id_json["error"], "invalid_request");

    let bad_secret = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(CLIENT_ID, CLIENT_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code4.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", CLIENT_ID),
            ("client_secret", "wrong-secret"),
        ])
        .send()
        .await
        .expect("conflicting client_secret");
    assert_eq!(bad_secret.status(), StatusCode::BAD_REQUEST);
    let bad_secret_json: Value = bad_secret.json().await.expect("error JSON");
    assert_eq!(bad_secret_json["error"], "invalid_request");
}

#[test]
fn cli_init_vps_oauth_writes_valid_config_without_secrets() {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("mcpgate-builtin-oauth-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("mcpgate.toml");

    let secrets = write_builtin_oauth_preset(&path, false).expect("write vps-oauth preset");
    assert_eq!(secrets.signing_secret.len(), 64);

    let contents = std::fs::read_to_string(&path).expect("read config");
    assert!(contents.contains(GOOGLE_CLIENT_ID_ENV));
    assert!(contents.contains(GOOGLE_CLIENT_SECRET_ENV));
    assert!(contents.contains(OAUTH_SIGNING_SECRET_ENV));
    assert!(contents.contains("allowed_emails"));
    assert!(contents.contains("registration_enabled = true"));
    assert!(!contents.contains(&secrets.signing_secret));
    assert!(!contents.contains("passcode_env"));

    let config = GatewayConfig::load(&path).expect("parse vps-oauth config");
    config.validate().expect("validate vps-oauth config");
    assert_eq!(config.auth.mode(), "builtin_oauth");
    match &config.auth {
        AuthConfig::BuiltinOauth {
            client_id,
            registration_enabled,
            allowed_emails,
            ..
        } => {
            assert_eq!(*client_id, None);
            assert!(*registration_enabled);
            assert!(!allowed_emails.is_empty());
        }
        other => panic!("expected BuiltinOauth, got {other:?}"),
    }

    // Static template is also valid TOML.
    let template_cfg =
        GatewayConfig::from_toml_str(Preset::VpsOauth.template()).expect("parse template");
    template_cfg.validate().expect("validate template");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dcr_public_client_full_pkce_flow_refresh_and_revoke() {
    let gw = spawn_gateway_with_provider(Vec::new(), None, None, true, None).await;
    let base = &gw.base;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // Register a public client with extra RFC 7591 unknown metadata fields.
    let reg_resp = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "redirect_uris": [REDIRECT_URI],
            "client_name": "Claude <MCP>",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "software_id": "ignored-unknown-field"
        }))
        .send()
        .await
        .expect("POST /oauth/register");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    assert_eq!(
        reg_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        reg_resp.headers().get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    let reg_json: Value = reg_resp.json().await.expect("register JSON");
    let client_id = reg_json["client_id"].as_str().expect("dcr client_id");
    assert!(client_id.starts_with("dcr."));
    assert!(reg_json.get("client_secret").is_none());
    assert!(reg_json.get("client_secret_expires_at").is_none());
    assert!(reg_json["client_id_issued_at"].as_i64().is_some());
    assert_eq!(reg_json["redirect_uris"], json!([REDIRECT_URI]));
    assert_eq!(reg_json["token_endpoint_auth_method"], "none");
    assert_eq!(
        reg_json["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(reg_json["response_types"], json!(["code"]));
    assert_eq!(reg_json["client_name"], "Claude <MCP>");

    // Authorize via Google SSO.
    let (code, _) = run_authorize_flow_for_client(
        &client,
        &gw,
        client_id,
        REDIRECT_URI,
        &challenge,
        "dcr-pub-1",
    )
    .await;

    // Public client must NOT present Basic auth or client_secret.
    let bad_basic = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(client_id, "unexpected"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .expect("public client with Basic header");
    assert_eq!(bad_basic.status(), StatusCode::UNAUTHORIZED);

    let bad_secret = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", client_id),
            ("client_secret", "unexpected"),
        ])
        .send()
        .await
        .expect("public client with client_secret");
    assert_eq!(bad_secret.status(), StatusCode::UNAUTHORIZED);

    // Exchange without Authorization header or client_secret.
    let token_resp = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", client_id),
        ])
        .send()
        .await
        .expect("public DCR token exchange");
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tokens: Value = token_resp.json().await.expect("tokens JSON");
    let access_token = tokens["access_token"].as_str().expect("access_token");
    let refresh_token = tokens["refresh_token"].as_str().expect("refresh_token");
    assert_eq!(decode_jwt_payload(access_token)["sub"], ALLOWED_EMAIL);

    // Call /mcp with issued access token.
    let mcp_resp = client
        .post(format!("{base}/mcp"))
        .header(AUTHORIZATION, format!("Bearer {access_token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .expect("authenticated /mcp");
    assert_eq!(mcp_resp.status(), StatusCode::OK);

    // Refresh token rotation works for public DCR clients and preserves verified email.
    let refresh_resp = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ])
        .send()
        .await
        .expect("public DCR refresh");
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refreshed: Value = refresh_resp.json().await.expect("refreshed JSON");
    let new_access = refreshed["access_token"]
        .as_str()
        .expect("new access_token");
    assert_eq!(decode_jwt_payload(new_access)["sub"], ALLOWED_EMAIL);

    // Revoke works for public DCR clients without client_secret.
    let revoke_resp = client
        .post(format!("{base}/oauth/revoke"))
        .form(&[("token", new_access), ("client_id", client_id)])
        .send()
        .await
        .expect("public DCR revoke");
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let revoked_call = client
        .post(format!("{base}/mcp"))
        .header(AUTHORIZATION, format!("Bearer {new_access}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .expect("revoked token call");
    assert_eq!(revoked_call.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn dcr_confidential_clients_basic_and_post_flows() {
    let gw = spawn_gateway_with_provider(Vec::new(), None, None, true, None).await;
    let base = &gw.base;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // 1. client_secret_basic.
    let reg_basic: Value = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "client_secret_basic"
        }))
        .send()
        .await
        .expect("register basic client")
        .json()
        .await
        .expect("basic register JSON");
    let basic_id = reg_basic["client_id"].as_str().expect("basic client_id");
    let basic_secret = reg_basic["client_secret"]
        .as_str()
        .expect("basic client_secret");
    assert_eq!(reg_basic["client_secret_expires_at"], 0);

    let (code_b, _) = run_authorize_flow_for_client(
        &client,
        &gw,
        basic_id,
        REDIRECT_URI,
        &challenge,
        "dcr-basic",
    )
    .await;

    let basic_tok_resp = client
        .post(format!("{base}/oauth/token"))
        .header(AUTHORIZATION, basic_auth_header(basic_id, basic_secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_b.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .expect("basic token exchange");
    assert_eq!(basic_tok_resp.status(), StatusCode::OK);
    let basic_tokens: Value = basic_tok_resp.json().await.expect("basic tokens JSON");
    let basic_access = basic_tokens["access_token"].as_str().expect("access_token");
    assert_eq!(
        client
            .post(format!("{base}/mcp"))
            .header(AUTHORIZATION, format!("Bearer {basic_access}"))
            .header(CONTENT_TYPE, "application/json")
            .body(TOOLS_LIST_BODY)
            .send()
            .await
            .expect("mcp with basic DCR token")
            .status(),
        StatusCode::OK
    );

    // 2. client_secret_post.
    let reg_post: Value = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "redirect_uris": [REDIRECT_URI],
            "client_name": "Gemini Connector",
            "token_endpoint_auth_method": "client_secret_post"
        }))
        .send()
        .await
        .expect("register post client")
        .json()
        .await
        .expect("post register JSON");
    let post_id = reg_post["client_id"].as_str().expect("post client_id");
    let post_secret = reg_post["client_secret"]
        .as_str()
        .expect("post client_secret");
    assert_eq!(reg_post["client_secret_expires_at"], 0);

    let (code_p, _) =
        run_authorize_flow_for_client(&client, &gw, post_id, REDIRECT_URI, &challenge, "dcr-post")
            .await;

    // Wrong secret rejected.
    assert_eq!(
        client
            .post(format!("{base}/oauth/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code_p.as_str()),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", CODE_VERIFIER),
                ("client_id", post_id),
                ("client_secret", "wrong-secret"),
            ])
            .send()
            .await
            .expect("wrong secret")
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let post_tok_resp = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_p.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", post_id),
            ("client_secret", post_secret),
        ])
        .send()
        .await
        .expect("post token exchange");
    assert_eq!(post_tok_resp.status(), StatusCode::OK);
    let post_tokens: Value = post_tok_resp.json().await.expect("post tokens JSON");
    let post_access = post_tokens["access_token"].as_str().expect("access_token");
    assert_eq!(
        client
            .post(format!("{base}/mcp"))
            .header(AUTHORIZATION, format!("Bearer {post_access}"))
            .header(CONTENT_TYPE, "application/json")
            .body(TOOLS_LIST_BODY)
            .send()
            .await
            .expect("mcp with post DCR token")
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dcr_survives_stateless_server_restart() {
    let shared_public_url = "https://gateway.example.com";
    let gw_a =
        spawn_gateway_with_provider(Vec::new(), None, None, true, Some(shared_public_url)).await;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // Register confidential client on server A.
    let reg_resp = client
        .post(format!("{}/oauth/register", gw_a.base))
        .json(&json!({
            "redirect_uris": [REDIRECT_URI],
            "client_name": "Restart Safe Client",
            "token_endpoint_auth_method": "client_secret_basic"
        }))
        .send()
        .await
        .expect("register on server A");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg: Value = reg_resp.json().await.expect("register JSON");
    let client_id = reg["client_id"].as_str().expect("client_id");
    let client_secret = reg["client_secret"].as_str().expect("client_secret");

    // Complete authorize + Google SSO + token + /mcp on a fresh server B with the same signing_secret.
    let gw_b =
        spawn_gateway_with_provider(Vec::new(), None, None, true, Some(shared_public_url)).await;
    let (code, _) = run_authorize_flow_for_client(
        &client,
        &gw_b,
        client_id,
        REDIRECT_URI,
        &challenge,
        "restart-state",
    )
    .await;

    let tok_resp = client
        .post(format!("{}/oauth/token", gw_b.base))
        .header(AUTHORIZATION, basic_auth_header(client_id, client_secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ])
        .send()
        .await
        .expect("token exchange on server B");
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tokens: Value = tok_resp.json().await.expect("tokens JSON");
    let access_token = tokens["access_token"].as_str().expect("access_token");

    let mcp_resp = client
        .post(format!("{}/mcp", gw_b.base))
        .header(AUTHORIZATION, format!("Bearer {access_token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .expect("/mcp on server B");
    assert_eq!(mcp_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn dcr_rejects_invalid_requests_tampering_unregistered_redirect_and_disabled() {
    let gw = spawn_gateway_with_provider(
        vec![REDIRECT_URI.to_string()],
        Some(CLIENT_ID),
        Some(CLIENT_SECRET),
        true,
        None,
    )
    .await;
    let base = &gw.base;
    let client = no_redirect_client();
    let challenge = s256_challenge(CODE_VERIFIER);

    // Invalid JSON body -> 400 invalid_client_metadata.
    let bad_json = client
        .post(format!("{base}/oauth/register"))
        .header(CONTENT_TYPE, "application/json")
        .body("{not-json")
        .send()
        .await
        .expect("bad JSON register");
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    let err: Value = bad_json.json().await.expect("error JSON");
    assert_eq!(err["error"], "invalid_client_metadata");

    // Insecure, disallowed, empty, too many URIs, bad auth method, long name, bad grant/response types.
    let nine_uris: Vec<String> = (0..9)
        .map(|i| format!("https://example.com/cb-{i}"))
        .collect();
    let long_name = "a".repeat(129);
    for bad_body in [
        json!({"redirect_uris": []}),
        json!({"redirect_uris": nine_uris}),
        json!({"redirect_uris": ["http://evil.example/cb"]}),
        json!({"redirect_uris": ["javascript:alert(1)"]}),
        json!({"redirect_uris": ["https://other.example/cb"]}),
        json!({"redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "private_key_jwt"}),
        json!({"redirect_uris": [REDIRECT_URI], "client_name": long_name}),
        json!({"redirect_uris": [REDIRECT_URI], "grant_types": ["client_credentials"]}),
        json!({"redirect_uris": [REDIRECT_URI], "response_types": ["token"]}),
    ] {
        let resp = client
            .post(format!("{base}/oauth/register"))
            .json(&bad_body)
            .send()
            .await
            .expect("invalid register request");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for body {bad_body}"
        );
        let err_json: Value = resp.json().await.expect("error JSON");
        assert_eq!(err_json["error"], "invalid_client_metadata");
    }

    // Register a valid client, then try tampered client_id and unregistered redirect_uri.
    let open_gw = spawn_gateway_with_provider(Vec::new(), None, None, true, None).await;
    let open_base = &open_gw.base;
    let reg: Value = client
        .post(format!("{open_base}/oauth/register"))
        .json(&json!({"redirect_uris": [REDIRECT_URI]}))
        .send()
        .await
        .expect("register valid client")
        .json()
        .await
        .expect("register JSON");
    let client_id = reg["client_id"].as_str().expect("client_id");

    let mut wrong_redirect = reqwest::Url::parse(&format!("{open_base}/oauth/authorize")).unwrap();
    wrong_redirect
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", "https://different.example/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    assert_eq!(
        client.get(wrong_redirect).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    let tampered_id = format!("{client_id}x");
    let mut tampered_auth = reqwest::Url::parse(&format!("{open_base}/oauth/authorize")).unwrap();
    tampered_auth
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &tampered_id)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    assert_eq!(
        client.get(tampered_auth).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // Disabled registration returns 404 on POST /oauth/register.
    let disabled_gw = spawn_gateway_with_provider(
        Vec::new(),
        Some(CLIENT_ID),
        Some(CLIENT_SECRET),
        false,
        None,
    )
    .await;
    let disabled_resp = client
        .post(format!("{}/oauth/register", disabled_gw.base))
        .json(&json!({"redirect_uris": [REDIRECT_URI]}))
        .send()
        .await
        .expect("disabled /oauth/register");
    assert_eq!(disabled_resp.status(), StatusCode::NOT_FOUND);

    // Pure DCR Google SSO config validates cleanly.
    let pure_dcr_toml = r#"
[server]
host = "0.0.0.0"
port = 8443
public_url = "https://gateway.example.com"

[auth]
mode = "builtin_oauth"
allowed_emails = ["owner@example.com"]
registration_enabled = true

[routes.echo]
transport = "http"
url = "https://echo.example.com/mcp"
"#;
    let cfg = GatewayConfig::from_toml_str(pure_dcr_toml).expect("parse pure DCR TOML");
    cfg.validate().expect("validate pure DCR config");
}
