//! Operator-facing helpers behind the `mcpgate` subcommands.
//!
//! Route construction lives here so `serve` and `inspect` build upstreams the
//! same way.

pub mod init;
pub mod inspect;

use std::sync::Arc;

use anyhow::anyhow;
use async_trait::async_trait;

use crate::config::{GatewayConfig, RouteConfig, TransportKind};
use crate::policy::GlobToolPolicy;
use crate::proxy::{RouteEntry, RouteRegistry};
use crate::transport::{
    DEFAULT_SOCKET_PATH, HttpTransport, JsonRpcRequest, JsonRpcResponse, StdioTransport,
    TransportError, UnixTransport, UpstreamTransport,
};

/// Build the route registry for every configured route.
///
/// An optional route whose transport cannot be constructed is kept as an
/// offline placeholder instead of failing the whole gateway.
pub fn build_registry(config: &GatewayConfig) -> anyhow::Result<RouteRegistry> {
    build_registry_with_http_client(config).map(|(registry, _)| registry)
}

/// Build the route registry for every configured route and return any shared
/// HTTP client constructed for startup HTTP routes.
///
/// An optional route whose transport cannot be constructed is kept as an
/// offline placeholder instead of failing the whole gateway.
pub fn build_registry_with_http_client(
    config: &GatewayConfig,
) -> anyhow::Result<(RouteRegistry, Option<reqwest::Client>)> {
    let excluded_env = config.auth.token_env();
    let mut shared_http: Option<Result<reqwest::Client, String>> = None;
    let mut registry = RouteRegistry::new();
    for (name, route) in &config.routes {
        let http_client = match route.transport {
            TransportKind::Http => {
                let result = shared_http.get_or_insert_with(|| {
                    crate::transport::http_client().map_err(|error| error.to_string())
                });
                Some(result.as_ref().map_err(String::as_str))
            }
            TransportKind::Stdio | TransportKind::Unix => None,
        };
        registry.insert(route_entry_with_http_client(
            name,
            route,
            excluded_env,
            http_client,
        )?);
    }
    let shared_client = shared_http.and_then(Result::ok);
    Ok((registry, shared_client))
}

/// Build one route entry with its transport and tool policy.
///
/// An optional route whose transport cannot be constructed becomes an offline
/// placeholder instead of an error.
pub fn route_entry(
    name: &str,
    route: &RouteConfig,
    excluded_env: Option<&str>,
) -> anyhow::Result<RouteEntry> {
    route_entry_with_http_client(name, route, excluded_env, None)
}

pub(crate) fn route_entry_with_http_client(
    name: &str,
    route: &RouteConfig,
    excluded_env: Option<&str>,
    http_client: Option<Result<&reqwest::Client, &str>>,
) -> anyhow::Result<RouteEntry> {
    let transport_result = match http_client {
        Some(Err(reason)) => Err(anyhow!("{reason}")),
        Some(Ok(client)) => build_transport_excluding(name, route, excluded_env, Some(client)),
        None => build_transport_excluding(name, route, excluded_env, None),
    };
    let transport: Arc<dyn UpstreamTransport> = match transport_result {
        Ok(transport) => transport,
        Err(error) if route.optional => {
            tracing::warn!(
                route = %name,
                %error,
                "optional upstream is offline; keeping the route registered"
            );
            Arc::new(OfflineTransport {
                reason: error.to_string(),
            })
        }
        Err(error) => return Err(error),
    };
    let policy = GlobToolPolicy::new(route.allowed_tools.clone(), route.denied_tools.clone());

    Ok(
        RouteEntry::new(name, transport, Arc::new(policy), route.optional)
            .with_transport_label(transport_label(&route.transport)),
    )
}

/// Configuration spelling of a transport kind, as admin listings report it.
fn transport_label(kind: &TransportKind) -> &'static str {
    match kind {
        TransportKind::Http => "http",
        TransportKind::Stdio => "stdio",
        TransportKind::Unix => "unix",
    }
}

/// Build the upstream transport described by one route.
///
/// Stdio and Unix transports connect lazily, so this only fails for invalid
/// configuration or when the HTTP client cannot be constructed.
pub(crate) fn build_transport_excluding(
    name: &str,
    route: &RouteConfig,
    excluded_env: Option<&str>,
    http_client: Option<&reqwest::Client>,
) -> anyhow::Result<Arc<dyn UpstreamTransport>> {
    Ok(match route.transport {
        TransportKind::Http => {
            let url = route
                .url
                .clone()
                .ok_or_else(|| anyhow!("route `{name}` has no url"))?;
            let transport = match http_client {
                Some(client) => HttpTransport::with_client(client.clone(), url, route.timeout_ms),
                None => HttpTransport::new(url, route.timeout_ms)?,
            };
            Arc::new(
                transport
                    .with_max_response_bytes(route.max_response_bytes)
                    .with_headers(route.headers.clone()),
            )
        }
        TransportKind::Stdio => {
            let command = route
                .command
                .clone()
                .ok_or_else(|| anyhow!("route `{name}` has no command"))?;
            let mut transport = StdioTransport::new(
                command,
                route.args.clone(),
                route.env.clone(),
                route.timeout_ms,
            )
            .with_max_response_bytes(route.max_response_bytes);
            if let Some(excluded) = excluded_env {
                transport = transport.with_excluded_env(excluded);
            }
            Arc::new(transport)
        }
        TransportKind::Unix => {
            let socket = route
                .socket
                .clone()
                .ok_or_else(|| anyhow!("route `{name}` has no socket"))?;
            let path = route
                .path
                .clone()
                .unwrap_or_else(|| DEFAULT_SOCKET_PATH.to_string());
            Arc::new(
                UnixTransport::new(socket, path, route.timeout_ms)
                    .with_max_response_bytes(route.max_response_bytes)
                    .with_headers(route.headers.clone()),
            )
        }
    })
}

/// Placeholder transport for an optional route whose constructor failed.
struct OfflineTransport {
    reason: String,
}

#[async_trait]
impl UpstreamTransport for OfflineTransport {
    async fn send(&self, _request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError> {
        Err(TransportError::Unavailable(self.reason.clone()))
    }

    async fn health_check(&self) -> Result<(), TransportError> {
        Err(TransportError::Unavailable(self.reason.clone()))
    }
}
