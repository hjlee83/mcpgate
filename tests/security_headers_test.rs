//! End-to-end tests for Host, Origin, and Content-Type validation middleware
//! and audit logging on rejected requests.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_TYPE, HOST, ORIGIN};
use axum::routing::post;
use axum::{Json, Router};
use mcpgate::auth::NoneAuth;
use mcpgate::config::ServerConfig;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::HttpTransport;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing_subscriber::fmt::MakeWriter;

const TOOLS_LIST_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

async fn spawn_upstream() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let app = Router::new().route(
        "/mcp",
        post(move |Json(req): Json<Value>| {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "tools": [{"name": "echo", "description": "echo tool"}]
                    }
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/mcp"), hits)
}

async fn spawn_gateway(upstream_url: &str, server: ServerConfig) -> (String, u16) {
    let transport = HttpTransport::new(upstream_url, 5_000).unwrap();
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "echo",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let state = Arc::new(ProxyState::new(Arc::new(NoneAuth), registry).with_server_config(&server));
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), addr.port())
}

#[tokio::test]
async fn loopback_gateway_rejects_untrusted_host_origin_and_content_type() {
    let (upstream, hits) = spawn_upstream().await;
    let (base, port) = spawn_gateway(&upstream, ServerConfig::default()).await;
    let client = reqwest::Client::new();
    let url = format!("{base}/echo");

    // 1. Combined untrusted Host + untrusted Origin + text/plain -> rejected (421).
    let combined = client
        .post(&url)
        .header(HOST, format!("untrusted.example:{port}"))
        .header(ORIGIN, "https://untrusted.example")
        .header(CONTENT_TYPE, "text/plain")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(combined.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(
        combined
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    // 2. Untrusted Host alone -> 421.
    let bad_host = client
        .post(&url)
        .header(HOST, format!("untrusted.example:{port}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::MISDIRECTED_REQUEST);

    // 3. Untrusted Origin alone -> 403.
    let bad_origin = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(ORIGIN, "https://untrusted.example")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 4. Null Origin -> 403.
    let null_origin = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(ORIGIN, "null")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(null_origin.status(), StatusCode::FORBIDDEN);

    // 5. Different-port loopback Origin -> 403.
    let wrong_port_origin = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(ORIGIN, "http://127.0.0.1:3000")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_port_origin.status(), StatusCode::FORBIDDEN);

    // 6. Content-Type: text/plain -> 415.
    let text_plain = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(CONTENT_TYPE, "text/plain")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(text_plain.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 7. Missing Content-Type -> 415.
    let missing_ct = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "rejected requests must never reach the upstream MCP server"
    );

    // 8. Legitimate non-browser requests with application/json and charset parameter succeed.
    for (host, content_type) in [
        (format!("127.0.0.1:{port}"), "application/json"),
        (
            format!("localhost:{port}"),
            "application/json; charset=utf-8",
        ),
        (format!("[::1]:{port}"), "application/json; charset=UTF-8"),
    ] {
        let ok = client
            .post(&url)
            .header(HOST, &host)
            .header(CONTENT_TYPE, content_type)
            .body(TOOLS_LIST_BODY)
            .send()
            .await
            .unwrap();
        assert_eq!(
            ok.status(),
            StatusCode::OK,
            "expected 200 for Host={host} Content-Type={content_type}"
        );
        assert!(ok.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    // 9. Same-host loopback Origin succeeds.
    let same_origin = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(ORIGIN, format!("http://127.0.0.1:{port}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(same_origin.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn healthz_and_metadata_endpoints_validate_host_and_origin() {
    let (upstream, _hits) = spawn_upstream().await;
    let (base, port) = spawn_gateway(&upstream, ServerConfig::default()).await;
    let client = reqwest::Client::new();

    for path in ["/healthz", "/.well-known/oauth-protected-resource"] {
        let url = format!("{base}{path}");

        let bad_host = client
            .get(&url)
            .header(HOST, format!("untrusted.example:{port}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_host.status(),
            StatusCode::MISDIRECTED_REQUEST,
            "expected 421 for untrusted Host on {path}"
        );

        let bad_origin = client
            .get(&url)
            .header(HOST, format!("127.0.0.1:{port}"))
            .header(ORIGIN, "https://untrusted.example")
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_origin.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for untrusted Origin on {path}"
        );
    }

    // Valid loopback Host on /healthz succeeds.
    let ok = client
        .get(format!("{base}/healthz"))
        .header(HOST, format!("127.0.0.1:{port}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn public_url_and_explicit_allowlists_permit_reverse_proxy_traffic() {
    let (upstream, _hits) = spawn_upstream().await;
    let server = ServerConfig {
        host: "0.0.0.0".to_string(),
        port: 8443,
        public_url: Some("https://gateway.example.com".to_string()),
        allowed_hosts: vec!["alt.example.com".to_string()],
        allowed_origins: vec!["https://console.example.com".to_string()],
        ..ServerConfig::default()
    };
    let (base, _port) = spawn_gateway(&upstream, server).await;
    let client = reqwest::Client::new();
    let url = format!("{base}/echo");

    // Host and Origin matching public_url succeed.
    let via_public = client
        .post(&url)
        .header(HOST, "gateway.example.com")
        .header(ORIGIN, "https://gateway.example.com")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(via_public.status(), StatusCode::OK);

    // Explicit allowed_hosts and allowed_origins succeed.
    let via_overrides = client
        .post(&url)
        .header(HOST, "alt.example.com")
        .header(ORIGIN, "https://console.example.com")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(via_overrides.status(), StatusCode::OK);

    // Untrusted Host and Origin remain rejected.
    let bad_host = client
        .post(&url)
        .header(HOST, "evil.example")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::MISDIRECTED_REQUEST);

    let bad_origin = client
        .post(&url)
        .header(HOST, "gateway.example.com")
        .header(ORIGIN, "https://evil.example")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);
}

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

#[tokio::test]
async fn rejected_proxy_requests_emit_deny_audit_events() {
    static AUDIT_BUFFER: std::sync::OnceLock<SharedBuffer> = std::sync::OnceLock::new();
    let buffer = AUDIT_BUFFER
        .get_or_init(|| {
            let buf = SharedBuffer::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(buf.clone())
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            buf
        })
        .clone();

    let (upstream, _hits) = spawn_upstream().await;
    let transport = HttpTransport::new(&upstream, 5_000).unwrap();
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "audit_echo",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let state = Arc::new(
        ProxyState::new(Arc::new(NoneAuth), registry).with_server_config(&ServerConfig::default()),
    );
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/audit_echo");

    // Host rejection -> 421
    let r_host = client
        .post(&url)
        .header(HOST, format!("untrusted.example:{port}"))
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(r_host.status(), StatusCode::MISDIRECTED_REQUEST);

    // Origin rejection -> 403
    let r_origin = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(ORIGIN, "https://untrusted.example")
        .header(CONTENT_TYPE, "application/json")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(r_origin.status(), StatusCode::FORBIDDEN);

    // Content-Type rejection -> 415
    let r_ct = client
        .post(&url)
        .header(HOST, format!("127.0.0.1:{port}"))
        .header(CONTENT_TYPE, "text/plain")
        .body(TOOLS_LIST_BODY)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    for expected_status in [421u16, 403u16, 415u16] {
        let needle = format!(
            "\"route\":\"audit_echo\",\"principal\":\"unauthenticated\",\"method\":\"\",\"decision\":\"deny\",\"status\":{expected_status}"
        );
        assert!(
            logs.contains(&needle),
            "expected audit log containing `{needle}`, got:\n{logs}"
        );
    }
}
