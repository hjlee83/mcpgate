//! End-to-end tests verifying that `AuditEvent` log output neutralizes
//! newlines and control characters across HTTP and JSON-RPC inputs.

use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::routing::post;
use axum::{Json, Router};
use mcpgate::auth::BearerAuth;
use mcpgate::config::ServerConfig;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::HttpTransport;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing_subscriber::fmt::MakeWriter;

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

fn init_log_capture() -> SharedBuffer {
    static AUDIT_BUFFER: OnceLock<SharedBuffer> = OnceLock::new();
    AUDIT_BUFFER
        .get_or_init(|| {
            let buf = SharedBuffer::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(buf.clone())
                .with_ansi(false)
                .with_target(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            buf
        })
        .clone()
}

async fn spawn_upstream() -> String {
    let app = Router::new().route(
        "/mcp",
        post(|Json(req): Json<Value>| async move {
            Json(json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": { "ok": true }
            }))
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}/mcp")
}

#[tokio::test]
async fn proxy_audit_logs_neutralize_injected_route_method_and_tool_control_chars() {
    let buffer = init_log_capture();
    let start_offset = buffer.0.lock().unwrap().len();

    let upstream = spawn_upstream().await;
    let transport = HttpTransport::new(&upstream, 5_000).unwrap();
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "echo",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let token = "test-bearer-token-for-audit-sanitization";
    let state = Arc::new(
        ProxyState::new(Arc::new(BearerAuth::new(token)), registry)
            .with_server_config(&ServerConfig::default()),
    );
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. Unauthenticated request with percent-encoded newline in route path.
    let unauth_resp = client
        .post(format!(
            "http://{addr}/test%0aFORGED_AUDIT_LINE_MARKER%0d%1b[31m"
        ))
        .header(CONTENT_TYPE, "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Authenticated request with control chars in JSON-RPC method.
    let method_resp = client
        .post(format!("http://{addr}/echo"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list\nFORGED_METHOD_LINE\r\u001b[31m"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(method_resp.status(), StatusCode::OK);

    // 3. Authenticated tools/call request with control chars in tool_name.
    let tool_resp = client
        .post(format!("http://{addr}/echo"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tool\nFORGED_TOOL_LINE\u001b[0m"}}"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(tool_resp.status(), StatusCode::OK);

    let captured = {
        let guard = buffer.0.lock().unwrap();
        String::from_utf8(guard[start_offset..].to_vec()).unwrap()
    };

    let audit_lines: Vec<&str> = captured
        .lines()
        .filter(|line| line.contains("audit event"))
        .collect();
    assert_eq!(
        audit_lines.len(),
        3,
        "expected exactly 3 audit event lines, got:\n{captured}"
    );

    for line in captured.lines() {
        assert!(
            !line.starts_with("FORGED_AUDIT_LINE_MARKER")
                && !line.starts_with("FORGED_METHOD_LINE")
                && !line.starts_with("FORGED_TOOL_LINE"),
            "injected forged line detected in log output:\n{captured}"
        );
        assert!(
            !line.chars().any(char::is_control),
            "raw control character found in log line: {line:?}"
        );
    }

    assert!(
        audit_lines[0].contains(r"route=test\nFORGED_AUDIT_LINE_MARKER\r\u{1b}[31m"),
        "expected escaped route field in audit log, got:\n{}",
        audit_lines[0]
    );
    assert!(
        audit_lines[1].contains(r"method=tools/list\nFORGED_METHOD_LINE\r\u{1b}[31m"),
        "expected escaped method field in audit log, got:\n{}",
        audit_lines[1]
    );
    assert!(
        audit_lines[2].contains(r"FORGED_TOOL_LINE"),
        "expected tool_name marker in audit log, got:\n{}",
        audit_lines[2]
    );
}
