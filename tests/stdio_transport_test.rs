//! End-to-end tests for the stdio upstream transport.
//!
//! A small Python script plays the role of an MCP server. Requests flow
//! through the real gateway router so policy filtering and error mapping are
//! exercised as well.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use mcpgate::auth::NoneAuth;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::StdioTransport;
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
    method = request.get("method")
    if method == "tools/list":
        result = {"tools": [
            {"name": "echo", "description": "echo arguments"},
            {"name": "crash", "description": "terminate the server"},
            {"name": "hidden", "description": "never exposed"},
        ]}
    elif method == "tools/call":
        params = request.get("params") or {}
        name = params.get("name")
        if name == "crash":
            sys.exit(1)
        result = {"content": [{"type": "text", "text": str(name)}]}
    else:
        result = {}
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
    let path = unique_path("mcpgate-stdio", "py");
    std::fs::write(&path, MOCK_SERVER).expect("write mock server");
    path
}

async fn spawn_gateway(script: PathBuf, policy: GlobToolPolicy) -> String {
    let transport = StdioTransport::new(
        "python3",
        vec![script.to_string_lossy().into_owned()],
        BTreeMap::new(),
        5_000,
    );

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "mock",
        Arc::new(transport),
        Arc::new(policy),
        false,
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

async fn post(client: &reqwest::Client, url: &str, body: Value) -> (StatusCode, Value) {
    let response = client.post(url).json(&body).send().await.unwrap();
    let status = response.status();
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body)
}

fn tools_list_request() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
}

fn tools_call_request(name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": name, "arguments": {}}
    })
}

fn tool_names(body: &Value) -> Vec<String> {
    body["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn tools_list_is_forwarded_and_filtered_by_policy() {
    let script = write_mock_server();
    let gateway = spawn_gateway(
        script,
        GlobToolPolicy::new(Some(vec!["echo".to_string()]), Vec::new()),
    )
    .await;
    let client = reqwest::Client::new();

    let (status, body) = post(&client, &format!("{gateway}/mock"), tools_list_request()).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(tool_names(&body), vec!["echo".to_string()]);
}

#[tokio::test]
async fn tools_call_is_forwarded_to_the_child_process() {
    let script = write_mock_server();
    let gateway = spawn_gateway(
        script,
        GlobToolPolicy::new(Some(vec!["echo".to_string()]), Vec::new()),
    )
    .await;
    let client = reqwest::Client::new();

    let (status, body) = post(
        &client,
        &format!("{gateway}/mock"),
        tools_call_request("echo"),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["content"][0]["text"], "echo");
}

#[tokio::test]
async fn policy_denied_tool_call_is_not_forwarded() {
    let script = write_mock_server();
    let gateway = spawn_gateway(
        script,
        GlobToolPolicy::new(Some(vec!["echo".to_string()]), Vec::new()),
    )
    .await;
    let client = reqwest::Client::new();

    let (status, body) = post(
        &client,
        &format!("{gateway}/mock"),
        tools_call_request("hidden"),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32003);
    assert_eq!(
        body["error"]["message"],
        "Tool not permitted by gateway policy"
    );
}

#[tokio::test]
async fn crashed_child_is_restarted_on_the_next_request() {
    let script = write_mock_server();
    let gateway = spawn_gateway(script, GlobToolPolicy::new(None, Vec::new())).await;
    let client = reqwest::Client::new();
    let url = format!("{gateway}/mock");

    let (status, _body) = post(&client, &url, tools_call_request("crash")).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "a crashed upstream must surface as 503"
    );

    let (status, body) = post(&client, &url, tools_list_request()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the transport should respawn lazily"
    );
    assert!(tool_names(&body).contains(&"echo".to_string()));
}

#[tokio::test]
async fn stalled_child_returns_503_when_notification_queue_fills() {
    let transport =
        StdioTransport::new("/bin/sleep", vec!["60".to_string()], BTreeMap::new(), 5_000);

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "slow",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::new(None, Vec::new())),
        false,
    ));

    let state = Arc::new(ProxyState::new(Arc::new(NoneAuth), registry));
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let url = format!("http://{address}/slow");
    let payload = json!({
        "jsonrpc": "2.0",
        "method": "notifications/ping",
        "params": { "pad": "A".repeat(512 * 1024) }
    });

    let mut ok_count = 0usize;
    let mut service_unavailable_count = 0usize;
    for _ in 0..32 {
        let (status, _body) = post(&client, &url, payload.clone()).await;
        match status {
            StatusCode::OK => ok_count += 1,
            StatusCode::SERVICE_UNAVAILABLE => service_unavailable_count += 1,
            other => panic!("unexpected HTTP status {other}"),
        }
    }

    assert!(ok_count > 0, "initial notifications should succeed");
    assert!(
        service_unavailable_count > 0,
        "excess notifications to a stalled child must return 503 Service Unavailable"
    );
}

#[test]
fn stdio_inspect_isolates_child_env_from_parent_secrets() {
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("mcpgate-stdio-env-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");

    let script = dir.join("probe.py");
    let report_path = dir.join("stdio-env.json");
    std::fs::write(
        &script,
        format!(
            r#"
import json
import os
import sys

report = {{
    "has_path": bool(os.environ.get("PATH")),
    "has_mcpgate_token": "MCPGATE_TOKEN" in os.environ,
    "has_custom_xdg_token": "XDG_CUSTOM_AUTH_TOKEN" in os.environ,
    "has_other_route_secret": "OTHER_ROUTE_API_KEY" in os.environ,
    "has_parent_route_secret": "ROUTE_ALLOWED_SECRET" in os.environ,
    "route_api_key": os.environ.get("ROUTE_API_KEY"),
    "route_literal": os.environ.get("ROUTE_LITERAL"),
}}
with open({report:?}, "w", encoding="utf-8") as fh:
    json.dump(report, fh)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    if req.get("id") is None:
        continue
    sys.stdout.write(json.dumps({{
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {{"tools": [{{"name": "probe"}}]}},
    }}) + "\n")
    sys.stdout.flush()
"#,
            report = report_path.to_string_lossy()
        ),
    )
    .expect("write probe script");

    let config_path = dir.join("mcpgate.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "bearer"
token_env = "XDG_CUSTOM_AUTH_TOKEN"

[routes.probe]
transport = "stdio"
command = "python3"
args = [{script:?}]
env = {{ ROUTE_API_KEY = "${{ROUTE_ALLOWED_SECRET}}", ROUTE_LITERAL = "kept" }}
"#,
            script = script.to_string_lossy()
        ),
    )
    .expect("write config");

    let output = Command::new(env!("CARGO_BIN_EXE_mcpgate"))
        .args(["inspect", "-c"])
        .arg(&config_path)
        .env("MCPGATE_TOKEN", "canary-mcpgate-token")
        .env("XDG_CUSTOM_AUTH_TOKEN", "canary-custom-xdg-token")
        .env("OTHER_ROUTE_API_KEY", "canary-other-route-secret")
        .env("ROUTE_ALLOWED_SECRET", "expected-route-secret")
        .output()
        .expect("run mcpgate inspect");

    assert!(
        output.status.success(),
        "inspect failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value = serde_json::from_str(
        &std::fs::read_to_string(&report_path).expect("read stdio env report"),
    )
    .expect("parse stdio env report");

    assert_eq!(report["has_path"], true);
    assert_eq!(report["has_mcpgate_token"], false);
    assert_eq!(report["has_custom_xdg_token"], false);
    assert_eq!(report["has_other_route_secret"], false);
    assert_eq!(report["has_parent_route_secret"], false);
    assert_eq!(report["route_api_key"], "expected-route-secret");
    assert_eq!(report["route_literal"], "kept");

    let _ = std::fs::remove_dir_all(&dir);
}
