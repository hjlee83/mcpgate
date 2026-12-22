//! Runtime route management under `/admin/*`.
//!
//! The API exists only when `MCPGATE_ADMIN_TOKEN` is set. Changes live in
//! memory and are never written back to the configuration file. Listings omit
//! headers, environment variables, URLs, and socket paths because they can
//! carry secrets.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header::WWW_AUTHENTICATE};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::AuthProvider;
use crate::cli;
use crate::config::{GatewayConfig, RouteConfig, TransportKind};
use crate::proxy::meta::{MCP_ROUTE_NAME, ServiceStatus, ToolRegistry};
use crate::proxy::{ProxyState, RequestSecurityPolicy, health_error_label};

/// Environment variable holding the admin API bearer token. Child processes never receive it.
pub const ADMIN_TOKEN_ENV: &str = "MCPGATE_ADMIN_TOKEN";

/// Route names that admin cannot create because they belong to fixed endpoints.
const RESERVED_ADMIN_NAMES: [&str; 3] = ["admin", "healthz", MCP_ROUTE_NAME];

/// Every key a route body may carry besides `name`. Mirrors `RouteConfig`,
/// because a flattened struct cannot reject unknown fields by itself.
const ROUTE_FIELDS: [&str; 13] = [
    "transport",
    "allowed_tools",
    "denied_tools",
    "optional",
    "url",
    "command",
    "args",
    "env",
    "socket",
    "path",
    "headers",
    "timeout_ms",
    "max_response_bytes",
];

/// Body of `POST /admin/routes`: a route name plus the `RouteConfig` fields.
#[derive(Debug, Deserialize)]
struct AddRouteRequest {
    name: String,
    #[serde(flatten)]
    route: RouteConfig,
}

/// The `/admin/*` routes. Merged into the router only when the admin token is set.
pub(crate) fn routes() -> Router<Arc<ProxyState>> {
    Router::new()
        .route("/admin/routes", get(list_routes).post(add_route))
        .route("/admin/routes/{name}", delete(remove_route))
        .route("/admin/routes/{name}/health", get(route_health))
}

/// Check the admin bearer token. Every failure answers 401 without saying why.
async fn authorize(state: &ProxyState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(auth) = &state.admin_auth else {
        return Err(api_error(StatusCode::NOT_FOUND, "not found"));
    };
    auth.authenticate(headers).await.map(|_| ()).map_err(|_| {
        let mut response = api_error(StatusCode::UNAUTHORIZED, "unauthorized");
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        response
    })
}

fn api_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

/// Admin view of one route. `status` and `tools` appear once the catalog has listed the route.
fn summary(name: &str, transport: &str, optional: bool, tools: &ToolRegistry) -> Value {
    let mut view = json!({"name": name, "transport": transport, "optional": optional});
    if let Some(status) = tools.service_status(name) {
        view["status"] = json!(match status {
            ServiceStatus::Ok => "ok",
            ServiceStatus::Degraded(_) => "degraded",
        });
        view["tools"] = json!(tools.tool_count(name));
    }
    view
}

/// `GET /admin/routes`
async fn list_routes(State(state): State<Arc<ProxyState>>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers).await {
        return response;
    }

    let routes = state.route_snapshot().await;
    let tools = state.tool_registry.read().await;
    let views: Vec<Value> = routes
        .iter()
        .map(|route| summary(&route.name, route.transport_label, route.optional, &tools))
        .collect();
    Json(json!({"routes": views})).into_response()
}

/// `POST /admin/routes`
async fn add_route(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers).await {
        return response;
    }
    if let Err(rejection) = RequestSecurityPolicy::validate_content_type(&headers) {
        return api_error(rejection.status, rejection.message);
    }

    let AddRouteRequest { name, route } = match parse_add_request(&body) {
        Ok(request) => request,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, &message),
    };
    if let Err(message) = validate_admin_route(&name, &route) {
        return api_error(StatusCode::BAD_REQUEST, &message);
    }
    // Admin routes are never stdio, so no config-level secret is excluded from a child environment.
    let shared_http = match route.transport {
        TransportKind::Http => Some(state.shared_http_client().await),
        TransportKind::Stdio | TransportKind::Unix => None,
    };
    let http_client = match &shared_http {
        Some(Ok(client)) => Some(Ok(*client)),
        Some(Err(reason)) => Some(Err(reason.as_str())),
        None => None,
    };
    let entry = match cli::route_entry_with_http_client(&name, &route, None, http_client) {
        Ok(entry) => entry,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let (transport, optional) = (entry.transport_label, entry.optional);
    let entry = Arc::new(entry);

    {
        let mut routes = state.routes.write().await;
        if routes.contains(&name) {
            return api_error(StatusCode::CONFLICT, "route name is already registered");
        }
        routes.insert_shared(Arc::clone(&entry));
    }

    // Refresh only the newly inserted route so unrelated upstreams are not probed
    // and a degraded route cannot stall this registration.
    state.refresh_route(&entry).await;
    state.invalidate_health().await;
    tracing::info!(route = %name, transport, "admin registered route");

    let tools = state.tool_registry.read().await;
    (
        StatusCode::CREATED,
        Json(summary(&name, transport, optional, &tools)),
    )
        .into_response()
}

/// `DELETE /admin/routes/{name}`
async fn remove_route(
    State(state): State<Arc<ProxyState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authorize(&state, &headers).await {
        return response;
    }

    {
        let mut routes = state.routes.write().await;
        if routes.remove(&name).is_none() {
            return api_error(StatusCode::NOT_FOUND, "unknown route");
        }
        // Lock order: `routes` before `tool_registry`. The route lock is still
        // held, so no catalog pass can interleave with this removal.
        state.tool_registry.write().await.remove_service(&name);
    }

    state.invalidate_health().await;
    tracing::info!(route = %name, "admin removed route");
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /admin/routes/{name}/health`
async fn route_health(
    State(state): State<Arc<ProxyState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authorize(&state, &headers).await {
        return response;
    }

    let Some(route) = state.route(&name).await else {
        return api_error(StatusCode::NOT_FOUND, "unknown route");
    };
    // Probed directly rather than through the cache, so the answer reflects this moment.
    match route.transport.health_check().await {
        Ok(()) => Json(json!({"name": name, "healthy": true})).into_response(),
        Err(error) => {
            tracing::warn!(route = %name, %error, "admin health check failed");
            Json(json!({
                "name": name,
                "healthy": false,
                "error": health_error_label(&error),
            }))
            .into_response()
        }
    }
}

/// Parse a `POST /admin/routes` body, rejecting any field a route does not accept.
fn parse_add_request(body: &[u8]) -> Result<AddRouteRequest, String> {
    let value: Value =
        serde_json::from_slice(body).map_err(|error| format!("invalid JSON body: {error}"))?;
    let Some(fields) = value.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };
    if let Some(field) = fields
        .keys()
        .find(|key| key.as_str() != "name" && !ROUTE_FIELDS.contains(&key.as_str()))
    {
        return Err(format!("unknown field `{field}`"));
    }
    serde_json::from_value(value).map_err(|error| format!("invalid route: {error}"))
}

/// Checks for runtime routes, applied on top of the configuration rules.
fn validate_admin_route(name: &str, route: &RouteConfig) -> Result<(), String> {
    if name.is_empty()
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
    {
        return Err(
            "route name must be non-empty and use only ASCII letters, digits, `-`, or `_`"
                .to_string(),
        );
    }
    if RESERVED_ADMIN_NAMES.contains(&name) {
        return Err(format!("route name `{name}` is reserved"));
    }
    GatewayConfig::validate_route_name(name).map_err(|error| error.to_string())?;

    if matches!(route.transport, TransportKind::Stdio) {
        return Err("stdio routes cannot be added at runtime".to_string());
    }
    GatewayConfig::validate_route(name, route).map_err(|error| error.to_string())?;

    match (&route.transport, &route.url, &route.socket) {
        (TransportKind::Http, Some(url), _) => validate_http_url(url),
        (TransportKind::Unix, _, Some(socket)) => {
            validate_unix_socket(socket, route.path.as_deref())
        }
        _ => Ok(()),
    }
}

fn validate_http_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|error| format!("invalid url: {error}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => return Err(format!("url scheme `{scheme}` is not http or https")),
    }
    if parsed.host_str().is_none() {
        return Err("url has no host".to_string());
    }
    Ok(())
}

fn validate_unix_socket(socket: &str, path: Option<&str>) -> Result<(), String> {
    if !std::path::Path::new(socket).is_absolute() {
        return Err("socket must be an absolute path".to_string());
    }
    match path {
        Some(path) if !path.starts_with('/') => Err("path must start with `/`".to_string()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_fields_match_route_config() {
        let route: RouteConfig = serde_json::from_value(json!({
            "transport": "http",
            "url": "https://example.com/mcp",
        }))
        .unwrap();
        let mut keys: Vec<String> = serde_json::to_value(&route)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();

        let mut expected: Vec<&str> = ROUTE_FIELDS.to_vec();
        expected.sort();
        assert_eq!(keys, expected);
    }
}
