//! `mcpgate inspect`: ask every route for its tools and show what the policy
//! would allow.

use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::cli::build_transport_excluding;
use crate::config::{GatewayConfig, RouteConfig, TransportKind};
use crate::policy::GlobToolPolicy;
use crate::transport::JsonRpcRequest;

/// Maximum number of routes probed in parallel by [`probe`].
const MAX_CONCURRENT_PROBES: usize = 16;

/// Policy verdict for one tool advertised by a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolVerdict {
    /// Tool name as advertised by the upstream.
    pub name: String,
    /// Whether the route policy lets clients call it.
    pub allowed: bool,
}

/// Outcome of probing one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteState {
    /// The upstream answered `tools/list`.
    Listed(Vec<ToolVerdict>),
    /// An optional route could not be reached; this is not a failure.
    Offline(String),
    /// A required route could not be probed.
    Failed(String),
}

/// Probe result for one configured route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteReport {
    /// Route name from the configuration.
    pub route: String,
    /// Whether the route is marked `optional`.
    pub optional: bool,
    /// What the probe found.
    pub state: RouteState,
}

impl RouteReport {
    /// Whether this route should make `inspect` exit with an error.
    pub fn is_failure(&self) -> bool {
        matches!(self.state, RouteState::Failed(_))
    }
}

/// Call `tools/list` on every route and apply its policy.
pub async fn probe(config: &GatewayConfig) -> Vec<RouteReport> {
    if config.routes.is_empty() {
        return Vec::new();
    }

    let excluded_env: Option<Arc<str>> = config.auth.token_env().map(Arc::from);
    let has_http_routes = config
        .routes
        .values()
        .any(|route| route.transport == TransportKind::Http);
    let shared_http: Option<Result<reqwest::Client, Arc<str>>> = if has_http_routes {
        Some(crate::transport::http_client().map_err(|error| Arc::<str>::from(error.to_string())))
    } else {
        None
    };
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
    let mut join_set = JoinSet::new();

    for (index, (name, route)) in config.routes.iter().enumerate() {
        let name = name.clone();
        let route = route.clone();
        let excluded_env = excluded_env.clone();
        let http_client = match route.transport {
            TransportKind::Http => shared_http.clone(),
            TransportKind::Stdio | TransportKind::Unix => None,
        };
        let semaphore = semaphore.clone();

        join_set.spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                let state =
                    unreachable_state(&route, "probe concurrency semaphore closed".to_string());
                return (
                    index,
                    RouteReport {
                        route: name,
                        optional: route.optional,
                        state,
                    },
                );
            };

            let state = probe_route(&name, &route, excluded_env.as_deref(), http_client).await;
            (
                index,
                RouteReport {
                    route: name,
                    optional: route.optional,
                    state,
                },
            )
        });
    }

    let mut slots: Vec<Option<RouteReport>> = vec![None; config.routes.len()];
    let mut join_errors = Vec::new();
    while let Some(result) = join_set.join_next().await {
        match result {
            Ok((index, report)) => slots[index] = Some(report),
            Err(error) => join_errors.push(error.to_string()),
        }
    }

    let mut join_errors = join_errors.into_iter();
    config
        .routes
        .iter()
        .zip(slots)
        .map(|((name, route), slot)| {
            slot.unwrap_or_else(|| {
                let reason = join_errors
                    .next()
                    .unwrap_or_else(|| "probe task terminated unexpectedly".to_string());
                RouteReport {
                    route: name.clone(),
                    optional: route.optional,
                    state: RouteState::Failed(format!("probe task failed: {reason}")),
                }
            })
        })
        .collect()
}

async fn probe_route(
    name: &str,
    route: &RouteConfig,
    excluded_env: Option<&str>,
    http_client: Option<Result<reqwest::Client, Arc<str>>>,
) -> RouteState {
    let transport_result = match http_client {
        Some(Err(reason)) => Err(anyhow::anyhow!("{reason}")),
        Some(Ok(client)) => build_transport_excluding(name, route, excluded_env, Some(&client)),
        None => build_transport_excluding(name, route, excluded_env, None),
    };
    let transport = match transport_result {
        Ok(transport) => transport,
        Err(error) => return unreachable_state(route, error.to_string()),
    };

    let response = match transport.send(JsonRpcRequest::new(1, "tools/list")).await {
        Ok(response) => response,
        Err(error) => return unreachable_state(route, error.to_string()),
    };

    if let Some(error) = response.error {
        return RouteState::Failed(error.message);
    }

    let Some(tools) = response
        .result
        .as_ref()
        .and_then(|result| result.get("tools"))
        .and_then(|tools| tools.as_array())
    else {
        return RouteState::Failed("tools/list result has no `tools` array".to_string());
    };

    let policy = GlobToolPolicy::new(route.allowed_tools.clone(), route.denied_tools.clone());
    let verdicts = tools
        .iter()
        .filter_map(|tool| tool.get("name").and_then(|name| name.as_str()))
        .map(|tool| ToolVerdict {
            name: tool.to_string(),
            allowed: policy.is_allowed(tool),
        })
        .collect();
    RouteState::Listed(verdicts)
}

fn unreachable_state(route: &RouteConfig, reason: String) -> RouteState {
    if route.optional {
        RouteState::Offline(reason)
    } else {
        RouteState::Failed(reason)
    }
}

/// Render probe results as a fixed-width table, followed by the reasons for
/// any offline or failed routes.
pub fn render(reports: &[RouteReport]) -> String {
    let mut rows = vec![[
        "ROUTE".to_string(),
        "TOOL".to_string(),
        "STATUS".to_string(),
    ]];
    let mut notes = Vec::new();

    for report in reports {
        let route = report.route.clone();
        match &report.state {
            RouteState::Listed(verdicts) if verdicts.is_empty() => {
                rows.push([route, "-".to_string(), "NO TOOLS".to_string()]);
            }
            RouteState::Listed(verdicts) => {
                for verdict in verdicts {
                    let status = if verdict.allowed {
                        "ALLOWED"
                    } else {
                        "BLOCKED"
                    };
                    rows.push([route.clone(), verdict.name.clone(), status.to_string()]);
                }
            }
            RouteState::Offline(reason) => {
                rows.push([route.clone(), "-".to_string(), "OFFLINE".to_string()]);
                notes.push(format!("{route}: optional route is offline ({reason})"));
            }
            RouteState::Failed(reason) => {
                rows.push([route.clone(), "-".to_string(), "FAILED".to_string()]);
                notes.push(format!("{route}: {reason}"));
            }
        }
    }

    let widths: Vec<usize> = (0..3)
        .map(|column| rows.iter().map(|row| row[column].len()).max().unwrap_or(0))
        .collect();

    let mut lines: Vec<String> = rows
        .iter()
        .map(|row| {
            format!(
                "{:<w0$}  {:<w1$}  {}",
                row[0],
                row[1],
                row[2],
                w0 = widths[0],
                w1 = widths[1],
            )
        })
        .collect();

    if !notes.is_empty() {
        lines.push(String::new());
        lines.extend(notes.into_iter().map(|note| format!("note: {note}")));
    }

    lines.join("\n") + "\n"
}

/// Whether any required route failed its probe.
pub fn has_failures(reports: &[RouteReport]) -> bool {
    reports.iter().any(RouteReport::is_failure)
}
