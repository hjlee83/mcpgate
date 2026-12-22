//! Hybrid fault-isolation tests.
//!
//! The gateway must keep serving healthy routes when an `optional = true`
//! upstream is unreachable: the offline route stays registered and answers
//! `503`, while `/healthz` reports it as offline without failing overall
//! health.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use mcpgate::auth::{BearerAuth, NoneAuth};
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::{StdioTransport, UnixTransport};
use serde_json::{Value, json};

const MOCK_SERVER: &str = r#"
import json
import sys


def respond(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


while True:
    line = sys.stdin.readline()
    if not line:
        break
    line = line.strip()
    if not line:
        continue
    try:
        request = json.loads(line)
    except ValueError:
        continue
    request_id = request.get("id")
    if request_id is None:
        continue
    if request.get("method") == "tools/list":
        result = {"tools": [{"name": "echo", "description": "echo"}]}
    else:
        result = {"content": [{"type": "text", "text": "ok"}]}
    respond({"jsonrpc": "2.0", "id": request_id, "result": result})
"#;

fn unique_path(prefix: &str, extension: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "{prefix}-{}-{nanos}.{extension}",
        std::process::id()
    ))
}

fn write_mock_server() -> PathBuf {
    let path = unique_path("mcpgate-hybrid", "py");
    std::fs::write(&path, MOCK_SERVER).expect("write mock server");
    path
}

async fn spawn_gateway(script: PathBuf, missing_socket: PathBuf) -> String {
    let healthy = StdioTransport::new(
        "python3",
        vec![script.to_string_lossy().into_owned()],
        BTreeMap::new(),
        5_000,
    );
    let offline = UnixTransport::new(missing_socket, "/mcp", 1_000);

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "healthy",
        Arc::new(healthy),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    registry.insert(RouteEntry::new(
        "offline_local",
        Arc::new(offline),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));

    let state = Arc::new(ProxyState::new(Arc::new(NoneAuth), registry));
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}")
}

#[tokio::test]
async fn optional_offline_route_does_not_break_the_gateway() {
    let script = write_mock_server();
    let missing_socket = unique_path("mg-hybrid", "sock");
    assert!(!missing_socket.exists());
    let gateway = spawn_gateway(script, missing_socket).await;
    let client = reqwest::Client::new();

    let offline = client
        .post(format!("{gateway}/offline_local"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(offline.status(), StatusCode::SERVICE_UNAVAILABLE);
    let offline_body: Value = offline.json().await.unwrap();
    assert_eq!(offline_body["jsonrpc"], "2.0");
    assert!(
        offline_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unavailable"),
        "unexpected offline body: {offline_body}"
    );

    let healthy = client
        .post(format!("{gateway}/healthy"))
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(healthy.status(), StatusCode::OK);
    let healthy_body: Value = healthy.json().await.unwrap();
    assert_eq!(healthy_body["result"]["tools"][0]["name"], "echo");

    let health = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        health.status(),
        StatusCode::OK,
        "only optional routes are down, so overall health stays 200"
    );

    let health_body: Value = health.json().await.unwrap();
    assert_eq!(health_body["status"], "ok");
    assert_eq!(health_body["routes"]["offline_local"]["healthy"], false);
    assert_eq!(health_body["routes"]["offline_local"]["optional"], true);
    assert_eq!(health_body["routes"]["offline_local"]["status"], "offline");
    assert!(health_body["routes"]["offline_local"]["error"].is_string());
    assert_eq!(health_body["routes"]["healthy"]["healthy"], true);
    assert_eq!(health_body["routes"]["healthy"]["status"], "ok");
}

#[tokio::test]
async fn bearer_healthz_omits_details_sanitizes_errors_and_avoids_stdio_spawns() {
    let spawn_log = unique_path("mcpgate-crash-spawns", "log");
    let crash_script = unique_path("mcpgate-crash", "py");
    std::fs::write(
        &crash_script,
        format!(
            "import sys\nwith open({:?}, 'a') as f:\n    f.write('spawn\\n')\nsys.exit(1)\n",
            spawn_log.to_string_lossy()
        ),
    )
    .expect("write crash script");

    let missing_command = "/nonexistent/mcpgate-canary-bin-path";
    let missing_socket = unique_path("mg-canary-socket", "sock");
    assert!(!missing_socket.exists());

    let crashing = StdioTransport::new(
        "python3",
        vec![crash_script.to_string_lossy().into_owned()],
        BTreeMap::new(),
        2_000,
    );
    let missing_stdio = StdioTransport::new(missing_command, Vec::new(), BTreeMap::new(), 2_000);
    let offline_unix = UnixTransport::new(missing_socket.clone(), "/mcp", 1_000);

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "crashing_stdio",
        Arc::new(crashing),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));
    registry.insert(RouteEntry::new(
        "missing_stdio",
        Arc::new(missing_stdio),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));
    registry.insert(RouteEntry::new(
        "offline_unix",
        Arc::new(offline_unix),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));

    let state = Arc::new(
        ProxyState::new(Arc::new(BearerAuth::new("secret")), registry)
            .with_health_cache_ttl(Duration::from_millis(150)),
    );
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let gateway = format!("http://{addr}");
    let client = reqwest::Client::new();
    let spawn_count = || -> usize {
        std::fs::read_to_string(&spawn_log)
            .map(|content| content.lines().count())
            .unwrap_or(0)
    };

    // Unauthenticated /healthz must omit routes and never spawn stdio children.
    for _ in 0..3 {
        let resp = client
            .get(format!("{gateway}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw = resp.text().await.unwrap();
        assert!(!raw.contains("crashing_stdio"), "leaked route name: {raw}");
        assert!(!raw.contains("missing_stdio"), "leaked route name: {raw}");
        assert!(!raw.contains("offline_unix"), "leaked route name: {raw}");
        assert!(!raw.contains(missing_command), "leaked command path: {raw}");
        let body: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body, json!({"status": "ok"}));
    }
    assert_eq!(
        spawn_count(),
        0,
        "healthz must not spawn idle stdio child processes"
    );

    // Trigger failures via authenticated proxy calls.
    let missing_post = client
        .post(format!("{gateway}/missing_stdio"))
        .bearer_auth("secret")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_post.status(), StatusCode::SERVICE_UNAVAILABLE);

    let crash_post = client
        .post(format!("{gateway}/crashing_stdio"))
        .bearer_auth("secret")
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(crash_post.status(), StatusCode::SERVICE_UNAVAILABLE);

    let spawns_after_post = spawn_count();
    assert!(
        spawns_after_post >= 1,
        "POST to crashing_stdio should have attempted to spawn the child"
    );

    // Wait for health cache TTL to expire, then poll /healthz repeatedly.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..3 {
        let resp = client
            .get(format!("{gateway}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let auth_resp = client
        .get(format!("{gateway}/healthz"))
        .bearer_auth("secret")
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_raw = auth_resp.text().await.unwrap();
    assert!(
        !auth_raw.contains(missing_command),
        "authenticated healthz must not leak stdio command path: {auth_raw}"
    );
    assert!(
        !auth_raw.contains(&missing_socket.to_string_lossy().into_owned()),
        "authenticated healthz must not leak unix socket path: {auth_raw}"
    );

    let auth_body: Value = serde_json::from_str(&auth_raw).unwrap();
    assert_eq!(auth_body["routes"]["missing_stdio"]["healthy"], false);
    assert_eq!(auth_body["routes"]["missing_stdio"]["status"], "offline");
    assert_eq!(
        auth_body["routes"]["missing_stdio"]["error"],
        "upstream unavailable"
    );
    assert_eq!(auth_body["routes"]["crashing_stdio"]["healthy"], false);
    assert_eq!(auth_body["routes"]["crashing_stdio"]["status"], "offline");
    assert_eq!(
        auth_body["routes"]["crashing_stdio"]["error"],
        "upstream unavailable"
    );
    assert_eq!(auth_body["routes"]["offline_unix"]["healthy"], false);
    assert_eq!(auth_body["routes"]["offline_unix"]["status"], "offline");
    assert_eq!(
        auth_body["routes"]["offline_unix"]["error"],
        "upstream unavailable"
    );

    assert_eq!(
        spawn_count(),
        spawns_after_post,
        "healthz must not respawn crashed stdio child processes"
    );
}
