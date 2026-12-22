//! Integration tests for `init`, `inspect`, and the tunnel helpers.

use std::path::{Path, PathBuf};

use axum::Json;
use axum::Router;
use axum::routing::post;
use mcpgate::cli::init::{Preset, TOKEN_ENV, generate_token, write_preset};
use mcpgate::cli::inspect::{RouteState, has_failures, probe, render};
use mcpgate::config::GatewayConfig;
use mcpgate::tunnel::{TunnelKind, extract_public_url, find_on_path};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mcpgate-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch directory");
    dir
}

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

#[test]
fn init_presets_write_valid_configs() {
    let dir = scratch_dir("presets");
    let cases = [
        (Preset::Local, "none"),
        (Preset::Vps, "bearer"),
        (Preset::Hybrid, "bearer"),
    ];

    for (preset, expected_mode) in cases {
        let path = dir.join(format!("{preset:?}.toml").to_lowercase());
        let token = write_preset(&path, preset, false).expect("preset should write");

        assert_eq!(token.len(), 48, "token length for {preset:?}");
        assert!(token.chars().all(|c| c.is_ascii_alphanumeric()));

        let contents = std::fs::read_to_string(&path).expect("read written config");
        assert!(
            !contents.contains(&token),
            "the token must not be written to disk for {preset:?}"
        );

        let config = GatewayConfig::load(&path).expect("preset should load");
        config.validate().expect("preset should validate");
        assert_eq!(
            config.auth.mode(),
            expected_mode,
            "auth mode for {preset:?}"
        );
    }

    let oauth_path = dir.join("vps-oauth.toml");
    let signing_secret =
        write_preset(&oauth_path, Preset::VpsOauth, false).expect("vps-oauth preset should write");
    assert_eq!(signing_secret.len(), 64);
    assert!(signing_secret.chars().all(|c| c.is_ascii_alphanumeric()));
    let oauth_contents = std::fs::read_to_string(&oauth_path).expect("read vps-oauth config");
    assert!(!oauth_contents.contains(&signing_secret));
    assert!(oauth_contents.contains("MCPGATE_GOOGLE_CLIENT_ID"));
    assert!(oauth_contents.contains("MCPGATE_GOOGLE_CLIENT_SECRET"));
    assert!(oauth_contents.contains("MCPGATE_OAUTH_SIGNING_SECRET"));
    let oauth_config = GatewayConfig::load(&oauth_path).expect("vps-oauth preset should load");
    oauth_config
        .validate()
        .expect("vps-oauth preset should validate");
    assert_eq!(oauth_config.auth.mode(), "builtin_oauth");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_refuses_to_overwrite_without_force() {
    let dir = scratch_dir("overwrite");
    let path = dir.join("mcpgate.toml");

    write_preset(&path, Preset::Local, false).expect("first write");
    let error = write_preset(&path, Preset::Vps, false).expect_err("second write needs --force");
    assert!(error.to_string().contains("--force"), "{error}");

    write_preset(&path, Preset::Vps, true).expect("forced overwrite");
    let config = GatewayConfig::load(&path).expect("overwritten config should load");
    assert_eq!(config.auth.mode(), "bearer");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn generated_tokens_are_unique() {
    assert_ne!(generate_token(), generate_token());
    assert_eq!(TOKEN_ENV, "MCPGATE_TOKEN");
}

#[test]
fn shipped_examples_load_and_validate() {
    for name in ["local", "vps", "hybrid"] {
        let path = manifest_path(&format!("examples/{name}.toml"));
        let config = GatewayConfig::load(&path)
            .unwrap_or_else(|error| panic!("{name}.toml should load: {error}"));
        config
            .validate()
            .unwrap_or_else(|error| panic!("{name}.toml should validate: {error}"));
    }
}

/// Mock MCP HTTP upstream that answers `tools/list` with three tools.
async fn start_mock_upstream() -> String {
    async fn handle(Json(request): Json<Value>) -> Json<Value> {
        assert_eq!(request["method"], "tools/list");
        Json(json!({
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": {
                "tools": [
                    { "name": "read_file" },
                    { "name": "write_file" },
                    { "name": "list_dir" },
                ]
            }
        }))
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let base = format!("http://{}", listener.local_addr().expect("local address"));
    tokio::spawn(async move {
        axum::serve(listener, Router::new().route("/mcp", post(handle)))
            .await
            .expect("mock upstream server");
    });
    base
}

fn inspect_config(upstream: &str, extra_route: &str) -> GatewayConfig {
    GatewayConfig::from_toml_str(&format!(
        r#"
[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "none"

[routes.mock]
transport = "http"
url = "{upstream}/mcp"
allowed_tools = ["read_*", "list_*"]
denied_tools = ["write_*"]

{extra_route}
"#
    ))
    .expect("inspect config should parse")
}

#[tokio::test]
async fn inspect_marks_allowed_blocked_and_offline_optional_routes() {
    let upstream = start_mock_upstream().await;
    let config = inspect_config(
        &upstream,
        r#"
[routes.files]
transport = "unix"
socket = "/nonexistent/mcpgate-inspect-test.sock"
optional = true
"#,
    );
    config.validate().expect("config should validate");

    let reports = probe(&config).await;
    let mock = reports
        .iter()
        .find(|report| report.route == "mock")
        .unwrap();
    let RouteState::Listed(verdicts) = &mock.state else {
        panic!("mock upstream should list tools, got {:?}", mock.state);
    };
    let verdict = |name: &str| {
        verdicts
            .iter()
            .find(|verdict| verdict.name == name)
            .unwrap_or_else(|| panic!("missing verdict for {name}"))
            .allowed
    };
    assert!(verdict("read_file"));
    assert!(verdict("list_dir"));
    assert!(!verdict("write_file"));

    let files = reports
        .iter()
        .find(|report| report.route == "files")
        .unwrap();
    assert!(
        matches!(files.state, RouteState::Offline(_)),
        "{:?}",
        files.state
    );
    assert!(
        !has_failures(&reports),
        "an offline optional route is not a failure"
    );

    let table = render(&reports);
    assert!(table.contains("ALLOWED"), "{table}");
    assert!(table.contains("BLOCKED"), "{table}");
    assert!(table.contains("OFFLINE"), "{table}");
}

#[tokio::test]
async fn inspect_reports_required_unreachable_route_as_failure() {
    let upstream = start_mock_upstream().await;
    let config = inspect_config(
        &upstream,
        r#"
[routes.files]
transport = "unix"
socket = "/nonexistent/mcpgate-inspect-test.sock"
"#,
    );

    let reports = probe(&config).await;

    assert!(has_failures(&reports));
    assert!(render(&reports).contains("FAILED"));
}

/// Mock MCP HTTP upstream that sleeps for `delay` before answering `tools/list`
/// and tracks the peak number of concurrent in-flight requests.
async fn start_delayed_mock_upstream(
    delay: std::time::Duration,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::State;

    #[derive(Clone)]
    struct DelayedState {
        delay: std::time::Duration,
        in_flight: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
    }

    async fn handle(State(state): State<DelayedState>, Json(request): Json<Value>) -> Json<Value> {
        assert_eq!(request["method"], "tools/list");
        let active = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        state.peak_in_flight.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(state.delay).await;
        state.in_flight.fetch_sub(1, Ordering::SeqCst);

        Json(json!({
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": {
                "tools": [
                    { "name": "read_file" },
                ]
            }
        }))
    }

    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let state = DelayedState {
        delay,
        in_flight: Arc::new(AtomicUsize::new(0)),
        peak_in_flight: peak_in_flight.clone(),
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind delayed mock upstream");
    let base = format!("http://{}", listener.local_addr().expect("local address"));
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/mcp", post(handle)).with_state(state),
        )
        .await
        .expect("delayed mock upstream server");
    });
    (base, peak_in_flight)
}

#[tokio::test]
async fn inspect_probes_routes_concurrently_and_preserves_route_order() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    let (upstream, peak_in_flight) = start_delayed_mock_upstream(Duration::from_millis(100)).await;
    // Deliberately list routes in non-alphabetical order in TOML.
    let route_names = ["zeta", "beta", "delta", "alpha", "gamma"];
    let mut routes_toml = String::new();
    for name in route_names {
        routes_toml.push_str(&format!(
            r#"
[routes.{name}]
transport = "http"
url = "{upstream}/mcp"
"#
        ));
    }
    let config = GatewayConfig::from_toml_str(&format!(
        r#"
[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "none"
{routes_toml}
"#
    ))
    .expect("delayed inspect config should parse");
    config.validate().expect("config should validate");

    let started = Instant::now();
    let reports = probe(&config).await;
    let elapsed = started.elapsed();

    assert!(!has_failures(&reports));
    let returned_names: Vec<&str> = reports.iter().map(|r| r.route.as_str()).collect();
    assert_eq!(
        returned_names,
        vec!["alpha", "beta", "delta", "gamma", "zeta"],
        "probe must preserve deterministic BTreeMap route order"
    );
    for report in &reports {
        assert!(
            matches!(report.state, RouteState::Listed(ref verdicts) if verdicts.len() == 1),
            "unexpected state for {}: {:?}",
            report.route,
            report.state
        );
    }

    let peak = peak_in_flight.load(Ordering::SeqCst);
    assert!(
        peak > 1,
        "expected concurrent probes, observed peak in-flight = {peak}"
    );
    assert!(
        elapsed < Duration::from_millis(350),
        "expected 5x100ms probes to finish concurrently well under 500ms, took {elapsed:?}"
    );
}

#[tokio::test]
async fn inspect_bounds_concurrency_and_handles_empty_routes() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let empty_config = GatewayConfig::from_toml_str(
        r#"
[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "none"
"#,
    )
    .expect("empty routes config should parse");
    assert!(probe(&empty_config).await.is_empty());

    let (upstream, peak_in_flight) = start_delayed_mock_upstream(Duration::from_millis(40)).await;
    let mut routes_toml = String::new();
    let mut expected_names = Vec::new();
    for i in (0..24).rev() {
        let name = format!("route_{i:02}");
        expected_names.push(name.clone());
        routes_toml.push_str(&format!(
            r#"
[routes.{name}]
transport = "http"
url = "{upstream}/mcp"
"#
        ));
    }
    expected_names.sort();

    let config = GatewayConfig::from_toml_str(&format!(
        r#"
[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "none"
{routes_toml}
"#
    ))
    .expect("bounded inspect config should parse");

    let reports = probe(&config).await;
    assert!(!has_failures(&reports));
    let returned_names: Vec<String> = reports.into_iter().map(|r| r.route).collect();
    assert_eq!(returned_names, expected_names);

    let peak = peak_in_flight.load(Ordering::SeqCst);
    assert!(
        peak > 1 && peak <= 16,
        "expected bounded concurrency in (1..=16], observed peak = {peak}"
    );
}

#[test]
fn tunnel_helpers_build_expected_arguments() {
    assert_eq!(TunnelKind::Tailscale.binary(), "tailscale");
    assert_eq!(TunnelKind::Tailscale.args(8787), ["funnel", "8787"]);

    assert_eq!(TunnelKind::Cloudflared.binary(), "cloudflared");
    assert_eq!(
        TunnelKind::Cloudflared.args(8787),
        ["tunnel", "--url", "http://127.0.0.1:8787"]
    );
}

#[test]
fn tunnel_url_is_extracted_from_helper_output() {
    assert_eq!(
        extract_public_url(
            TunnelKind::Tailscale,
            "Available on the internet: https://node.tailnet.ts.net/"
        ),
        Some("https://node.tailnet.ts.net/".to_string())
    );
    assert_eq!(
        extract_public_url(
            TunnelKind::Cloudflared,
            "2026-12-11T10:00:00Z INF |  https://quiet-fox-1234.trycloudflare.com  |"
        ),
        Some("https://quiet-fox-1234.trycloudflare.com".to_string())
    );
    assert_eq!(
        extract_public_url(
            TunnelKind::Cloudflared,
            "see https://quiet-fox-1234.trycloudflare.com."
        ),
        Some("https://quiet-fox-1234.trycloudflare.com".to_string())
    );
    assert_eq!(
        extract_public_url(TunnelKind::Cloudflared, "starting tunnel"),
        None
    );
    assert_eq!(
        extract_public_url(TunnelKind::Cloudflared, "https://"),
        None
    );
}

#[test]
fn tunnel_url_ignores_unrelated_links_from_helper_output() {
    // `cloudflared` prints its own website in banners; that is not the tunnel.
    assert_eq!(
        extract_public_url(
            TunnelKind::Cloudflared,
            "Learn more: https://www.cloudflare.com/website-terms/"
        ),
        None
    );
    assert_eq!(
        extract_public_url(
            TunnelKind::Tailscale,
            "https://quiet-fox-1234.trycloudflare.com"
        ),
        None
    );
}

#[test]
fn missing_tunnel_binary_is_not_found_on_path() {
    assert!(find_on_path("mcpgate-no-such-tunnel-binary").is_none());
    assert!(
        find_on_path("sh").is_some(),
        "sh should be discoverable on PATH"
    );
}

#[cfg(unix)]
#[test]
fn serve_rejects_none_auth_with_tunnel_before_spawning_helper() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let dir = scratch_dir("serve-none-auth-tunnel");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("create stub bin directory");

    let args_file = dir.join("tunnel-args.txt");
    for binary in ["cloudflared", "tailscale"] {
        let stub = bin_dir.join(binary);
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\necho 'https://inert-marker.trycloudflare.com'\n",
            args_file.display()
        );
        std::fs::write(&stub, script).expect("write tunnel stub");
        let mut perms = std::fs::metadata(&stub)
            .expect("stat tunnel stub")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&stub, perms).expect("chmod tunnel stub");
    }

    let original_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![bin_dir.clone()];
    path_entries.extend(std::env::split_paths(&original_path));
    let combined_path = std::env::join_paths(path_entries).expect("join PATH");

    for host in ["127.0.0.1", "::1", "[::1]", "localhost"] {
        let config_path = dir.join(format!(
            "mcpgate-{}.toml",
            host.replace([':', '[', ']', '.'], "_")
        ));
        std::fs::write(
            &config_path,
            format!(
                r#"
[server]
host = "{host}"
port = 0

[auth]
mode = "none"

[routes.echo]
transport = "unix"
socket = "/nonexistent/mcpgate-tunnel-test.sock"
optional = true
"#
            ),
        )
        .expect("write config");

        for tunnel in ["cloudflared", "tailscale"] {
            let output = Command::new(env!("CARGO_BIN_EXE_mcpgate"))
                .args(["serve", "-c"])
                .arg(&config_path)
                .args(["--tunnel", tunnel])
                .env("PATH", &combined_path)
                .output()
                .expect("run mcpgate serve");

            assert!(
                !output.status.success(),
                "serve should fail for host={host} tunnel={tunnel}"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("auth mode `none` cannot be used with `--tunnel`"),
                "unexpected stderr for host={host} tunnel={tunnel}: {stderr}"
            );
            assert!(
                !args_file.exists(),
                "tunnel helper must not be invoked for host={host} tunnel={tunnel}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serve_rejects_none_auth_with_tunnel_before_locating_helper() {
    use std::process::Command;

    let dir = scratch_dir("serve-none-auth-missing-bin");
    let config_path = dir.join("mcpgate.toml");
    std::fs::write(
        &config_path,
        r#"
[server]
host = "127.0.0.1"
port = 0

[auth]
mode = "none"

[routes.echo]
transport = "unix"
socket = "/nonexistent/mcpgate-tunnel-test.sock"
optional = true
"#,
    )
    .expect("write config");

    for tunnel in ["cloudflared", "tailscale"] {
        let output = Command::new(env!("CARGO_BIN_EXE_mcpgate"))
            .args(["serve", "-c"])
            .arg(&config_path)
            .args(["--tunnel", tunnel])
            .env("PATH", "")
            .output()
            .expect("run mcpgate serve with empty PATH");

        assert!(
            !output.status.success(),
            "serve should fail for tunnel={tunnel} with empty PATH"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("auth mode `none` cannot be used with `--tunnel`"),
            "expected auth/tunnel error before binary lookup for tunnel={tunnel}, got: {stderr}"
        );
        assert!(
            !stderr.contains("was not found on PATH"),
            "should fail on auth validation before checking PATH for tunnel={tunnel}, got: {stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn serve_isolates_stdio_and_tunnel_child_environments() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let dir = scratch_dir("serve-env-isolation");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("create stub bin directory");

    let tunnel_report_path = dir.join("tunnel-env.json");
    let stub_cloudflared = bin_dir.join("cloudflared");
    std::fs::write(
        &stub_cloudflared,
        format!(
            r#"#!/usr/bin/env python3
import json
import os
import time

report = {{
    "has_path": bool(os.environ.get("PATH")),
    "inherited_mcpgate_token": "MCPGATE_TOKEN" in os.environ,
    "inherited_other_route_secret": "OTHER_ROUTE_API_KEY" in os.environ,
    "inherited_route_secret": "ROUTE_ALLOWED_SECRET" in os.environ,
    "inherited_route_api_key": "ROUTE_API_KEY" in os.environ,
}}
with open({report:?}, "w", encoding="utf-8") as fh:
    json.dump(report, fh)

print("https://inert-marker.trycloudflare.com", flush=True)
time.sleep(30)
"#,
            report = tunnel_report_path.to_string_lossy()
        ),
    )
    .expect("write stub cloudflared");
    let mut perms = std::fs::metadata(&stub_cloudflared)
        .expect("stat stub cloudflared")
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&stub_cloudflared, perms).expect("chmod stub cloudflared");

    let probe_script = dir.join("probe_stdio.py");
    std::fs::write(
        &probe_script,
        r#"
import json
import os
import sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    if req.get("id") is None:
        continue
    report = {
        "has_path": bool(os.environ.get("PATH")),
        "inherited_mcpgate_token": "MCPGATE_TOKEN" in os.environ,
        "inherited_other_route_secret": "OTHER_ROUTE_API_KEY" in os.environ,
        "inherited_route_secret": "ROUTE_ALLOWED_SECRET" in os.environ,
        "route_api_key": os.environ.get("ROUTE_API_KEY"),
    }
    sys.stdout.write(json.dumps({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "tools": [{"name": "env_probe", "description": json.dumps(report)}]
        },
    }) + "\n")
    sys.stdout.flush()
"#,
    )
    .expect("write probe stdio script");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let config_path = dir.join("mcpgate.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[server]
host = "127.0.0.1"
port = {port}

[auth]
mode = "bearer"
token_env = "MCPGATE_TOKEN"

[routes.probe]
transport = "stdio"
command = "python3"
args = [{script:?}]
env = {{ ROUTE_API_KEY = "${{ROUTE_ALLOWED_SECRET}}" }}
"#,
            script = probe_script.to_string_lossy()
        ),
    )
    .expect("write config");

    let original_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![bin_dir.clone()];
    path_entries.extend(std::env::split_paths(&original_path));
    let combined_path = std::env::join_paths(path_entries).expect("join PATH");

    let canary_token = "canary-mcpgate-token-inert";
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcpgate"))
        .args(["serve", "-c"])
        .arg(&config_path)
        .args(["--tunnel", "cloudflared"])
        .env("PATH", &combined_path)
        .env("MCPGATE_TOKEN", canary_token)
        .env("OTHER_ROUTE_API_KEY", "canary-other-route-secret-inert")
        .env("ROUTE_ALLOWED_SECRET", "expected-route-secret-value")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcpgate serve");

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/probe");
    let mut response_body = None;

    for _ in 0..50 {
        if let Ok(resp) = client
            .post(&url)
            .header("Authorization", format!("Bearer {canary_token}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
            .send()
            .await
            && resp.status().is_success()
        {
            response_body = Some(resp.json::<Value>().await.expect("parse tools/list JSON"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Wait briefly for the stub tunnel helper to finish writing its report.
    for _ in 0..30 {
        if tunnel_report_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let _ = child.kill();
    let _ = child.wait();

    let body = response_body.expect("mcpgate serve should answer tools/list");
    let desc = body["result"]["tools"][0]["description"]
        .as_str()
        .expect("probe tool description");
    let stdio_report: Value = serde_json::from_str(desc).expect("parse stdio report JSON");

    assert_eq!(stdio_report["has_path"], true);
    assert_eq!(stdio_report["inherited_mcpgate_token"], false);
    assert_eq!(stdio_report["inherited_other_route_secret"], false);
    assert_eq!(stdio_report["inherited_route_secret"], false);
    assert_eq!(stdio_report["route_api_key"], "expected-route-secret-value");

    let tunnel_report: Value = serde_json::from_str(
        &std::fs::read_to_string(&tunnel_report_path).expect("read tunnel env report"),
    )
    .expect("parse tunnel env report JSON");

    assert_eq!(tunnel_report["has_path"], true);
    assert_eq!(tunnel_report["inherited_mcpgate_token"], false);
    assert_eq!(tunnel_report["inherited_other_route_secret"], false);
    assert_eq!(tunnel_report["inherited_route_secret"], false);
    assert_eq!(tunnel_report["inherited_route_api_key"], false);

    let _ = std::fs::remove_dir_all(&dir);
}
