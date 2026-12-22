//! Single-connector meta tools served at `POST /mcp`.
//!
//! The gateway caches every policy-allowed upstream tool under its qualified
//! name `<route>__<tool>`. Clients find tools with `search_tools` and invoke
//! them with `call_tool`, so one endpoint reaches every route.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::{ProxyState, RouteEntry, health_error_label};
use crate::policy::ToolPolicy;
use crate::transport::{JsonRpcRequest, UpstreamTransport};

/// Route name that owns the single-connector endpoint; `/mcp` shadows it.
pub const MCP_ROUTE_NAME: &str = "mcp";

/// Separator between the route name and the upstream tool name.
pub const NAMESPACE_SEPARATOR: &str = "__";

/// Name of the search meta tool.
pub const SEARCH_TOOLS: &str = "search_tools";

/// Name of the invocation meta tool.
pub const CALL_TOOL: &str = "call_tool";

/// Maximum number of upstream `tools/list` requests in flight during a refresh.
pub const MAX_CONCURRENT_TOOL_REFRESHES: usize = 16;

/// Number of results `search_tools` returns when `limit` is absent.
pub const DEFAULT_SEARCH_LIMIT: usize = 10;

/// Largest number of results `search_tools` returns.
pub const MAX_SEARCH_LIMIT: usize = 50;

const INVALID_TOOLS_LIST: &str = "invalid tools/list response";
const MALFORMED_ENTRIES: &str = "skipped malformed tool entries";
const UPSTREAM_ERROR: &str = "upstream returned an error";

/// One cached upstream tool.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolEntry {
    /// Gateway-wide name, `<route>__<tool>`.
    pub qualified: String,
    /// Route that serves the tool.
    pub service: String,
    /// Upstream tool name.
    pub tool: String,
    /// Upstream description; empty when the upstream omits it.
    pub description: String,
    /// JSON Schema for the tool's arguments.
    pub input_schema: Value,
    /// Precomputed lowercased `<qualified> <description>` haystack for search.
    search_text: String,
}

impl ToolEntry {
    /// Parse one upstream tool object, or `None` when it is malformed.
    fn from_value(service: &str, tool: &Value) -> Option<Self> {
        let name = tool.get("name")?.as_str()?;
        if name.is_empty() {
            return None;
        }
        let description = match tool.get("description") {
            None => String::new(),
            Some(description) => description.as_str()?.to_string(),
        };
        let input_schema = match tool.get("inputSchema") {
            None => json!({"type": "object"}),
            Some(schema) if schema.is_object() => schema.clone(),
            Some(_) => return None,
        };
        let qualified = format!("{service}{NAMESPACE_SEPARATOR}{name}");
        let search_text = format!("{qualified} {description}").to_lowercase();
        Some(Self {
            qualified,
            service: service.to_string(),
            tool: name.to_string(),
            description,
            input_schema,
            search_text,
        })
    }
}

/// Last refresh outcome of one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceStatus {
    /// The last `tools/list` completed with every entry well formed.
    Ok,
    /// The last `tools/list` failed or skipped entries; the label is sanitized.
    Degraded(&'static str),
}

/// Result of listing one route, ready to apply to a [`ToolRegistry`].
#[derive(Debug)]
pub struct Listing {
    service: String,
    /// Replacement entries; `None` keeps the previously cached entries.
    entries: Option<Vec<ToolEntry>>,
    status: ServiceStatus,
}

impl Listing {
    /// A failed listing that keeps the route's previous entries.
    pub fn failed(service: String, error: &'static str) -> Self {
        Self {
            service,
            entries: None,
            status: ServiceStatus::Degraded(error),
        }
    }
}

/// Cached tool catalog and per-route status.
#[derive(Debug, Default)]
pub struct ToolRegistry {
    loaded: bool,
    tools: BTreeMap<String, ToolEntry>,
    services: BTreeMap<String, ServiceStatus>,
}

impl ToolRegistry {
    /// Create an empty registry that has not been loaded yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether at least one refresh has completed.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// Whether `qualified` names a cached tool.
    pub fn contains(&self, qualified: &str) -> bool {
        self.tools.contains_key(qualified)
    }

    /// Last refresh outcome of `service`, when it has been listed.
    pub(crate) fn service_status(&self, service: &str) -> Option<&ServiceStatus> {
        self.services.get(service)
    }

    /// Number of cached tools served by `service`.
    pub(crate) fn tool_count(&self, service: &str) -> usize {
        self.tools
            .values()
            .filter(|entry| entry.service == service)
            .count()
    }

    /// Drop every tool and status of `service`.
    pub(crate) fn remove_service(&mut self, service: &str) {
        self.retain_services(|name| name != service);
    }

    /// Keep only the tools and statuses of services for which `keep` holds.
    pub(crate) fn retain_services(&mut self, keep: impl Fn(&str) -> bool) {
        self.tools.retain(|_, entry| keep(&entry.service));
        self.services.retain(|name, _| keep(name));
    }

    /// Apply listings from one refresh.
    ///
    /// A successful listing replaces its route's entries. A failed listing
    /// keeps them and is marked degraded.
    pub fn apply(&mut self, listings: Vec<Listing>) {
        for listing in listings {
            self.apply_listing(listing);
        }
        self.loaded = true;
    }

    /// Apply one route's listing without marking the full catalog as loaded.
    ///
    /// A successful listing replaces its route's entries. A failed listing
    /// keeps them and is marked degraded.
    pub fn apply_listing(&mut self, listing: Listing) {
        if let Some(entries) = listing.entries {
            self.tools
                .retain(|_, entry| entry.service != listing.service);
            self.tools.extend(
                entries
                    .into_iter()
                    .map(|entry| (entry.qualified.clone(), entry)),
            );
        }
        self.services.insert(listing.service, listing.status);
    }

    /// Rank tools whose qualified name or description contains a query token.
    ///
    /// The score is the number of distinct query tokens that match, compared
    /// case-insensitively. Ties sort by qualified name.
    fn search(&self, query: &str, service: Option<&str>, limit: usize) -> Vec<&ToolEntry> {
        let mut tokens: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        if tokens.is_empty() {
            return Vec::new();
        }
        tokens.sort_unstable();
        tokens.dedup();

        let score_entry = |entry: &ToolEntry| -> usize {
            tokens
                .iter()
                .filter(|token| entry.search_text.contains(token.as_str()))
                .count()
        };

        let mut scored: Vec<(usize, &ToolEntry)> = match service {
            Some(wanted) => {
                let prefix = format!("{wanted}{NAMESPACE_SEPARATOR}");
                self.tools
                    .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
                    .take_while(|(key, _)| key.starts_with(prefix.as_str()))
                    .map(|(_, entry)| entry)
                    .filter(|entry| entry.service == wanted)
                    .filter_map(|entry| {
                        let score = score_entry(entry);
                        (score > 0).then_some((score, entry))
                    })
                    .collect()
            }
            None => self
                .tools
                .values()
                .filter_map(|entry| {
                    let score = score_entry(entry);
                    (score > 0).then_some((score, entry))
                })
                .collect(),
        };
        scored.sort_by(|(left_score, left), (right_score, right)| {
            right_score
                .cmp(left_score)
                .then_with(|| left.qualified.cmp(&right.qualified))
        });
        scored
            .into_iter()
            .take(limit)
            .map(|(_, entry)| entry)
            .collect()
    }

    /// Degraded routes as `{service, error}` objects, optionally limited to one route.
    fn degraded(&self, service: Option<&str>) -> Vec<Value> {
        self.services
            .iter()
            .filter_map(|(name, status)| match status {
                ServiceStatus::Degraded(error)
                    if service.is_none_or(|wanted| wanted == name.as_str()) =>
                {
                    Some(json!({"service": name, "error": error}))
                }
                _ => None,
            })
            .collect()
    }
}

impl ProxyState {
    /// Reload the tool catalog from every route, even when it was loaded before.
    pub async fn refresh_tools(&self) {
        let _refresh = self.tool_refresh_lock.lock().await;
        self.load_tools().await;
    }

    /// Refresh the tool catalog entry for one route without acquiring
    /// `tool_refresh_lock` or marking the full catalog as loaded.
    ///
    /// The listing is collected before either lock is taken. Lock order
    /// invariant: acquire `routes` before `tool_registry`, never the reverse.
    /// If `route` is no longer the active entry for its name, the listing is
    /// discarded so a concurrent removal or replacement cannot be overwritten.
    pub(crate) async fn refresh_route(&self, route: &Arc<RouteEntry>) {
        let listing = list_route(route.name.clone(), &*route.transport, &*route.policy).await;

        let routes = self.routes.read().await;
        let is_active = routes
            .get_shared(&route.name)
            .is_some_and(|current| Arc::ptr_eq(&current, route));
        if !is_active {
            return;
        }
        let mut registry = self.tool_registry.write().await;
        registry.apply_listing(listing);
    }

    /// Load the tool catalog once. Concurrent callers wait for the first load
    /// instead of probing every upstream again.
    pub async fn ensure_tools_loaded(&self) {
        if self.tool_registry.read().await.is_loaded() {
            return;
        }
        let _refresh = self.tool_refresh_lock.lock().await;
        if self.tool_registry.read().await.is_loaded() {
            return;
        }
        self.load_tools().await;
    }

    /// List every route without holding the registry lock, then swap the results in.
    ///
    /// The route lock stays held while the listings are applied. An admin
    /// removal therefore waits for this pass, and a route removed during the
    /// listing cannot have its stale tools written back.
    ///
    /// Lock order invariant: acquire `routes` before `tool_registry`, never the
    /// reverse, and never hold `routes` across upstream I/O. The listings are
    /// collected before either lock is taken.
    async fn load_tools(&self) {
        let listings = list_routes(self.route_snapshot().await).await;

        let routes = self.routes.read().await;
        let mut registry = self.tool_registry.write().await;
        registry.apply(listings);
        registry.retain_services(|service| routes.contains(service));
    }
}

/// List every route concurrently, bounded by [`MAX_CONCURRENT_TOOL_REFRESHES`].
async fn list_routes(routes: Vec<Arc<RouteEntry>>) -> Vec<Listing> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TOOL_REFRESHES));
    let mut join_set = JoinSet::new();
    let route_count = routes.len();
    let mut pending = HashMap::with_capacity(route_count);

    for route in routes {
        let service = route.name.clone();
        let task_service = service.clone();
        let semaphore = Arc::clone(&semaphore);

        let abort_handle = join_set.spawn(async move {
            let _permit = match semaphore.acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => {
                    return Listing::failed(task_service, "tool refresh semaphore closed");
                }
            };
            list_route(task_service, &*route.transport, &*route.policy).await
        });
        pending.insert(abort_handle.id(), service);
    }

    let mut listings = Vec::with_capacity(route_count);
    while let Some(join_result) = join_set.join_next().await {
        match join_result {
            Ok(listing) => listings.push(listing),
            Err(join_error) => {
                if let Some(service) = pending.remove(&join_error.id()) {
                    tracing::warn!(
                        route = %service,
                        error = %join_error,
                        "tool refresh task failed"
                    );
                    listings.push(Listing::failed(service, "tool refresh task failed"));
                }
            }
        }
    }
    listings
}

/// Run `tools/list` against one route and turn the reply into a listing.
async fn list_route(
    service: String,
    transport: &dyn UpstreamTransport,
    policy: &dyn ToolPolicy,
) -> Listing {
    let response = match transport.send(JsonRpcRequest::new(1, "tools/list")).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(route = %service, %error, "tool refresh failed");
            return Listing::failed(service, health_error_label(&error));
        }
    };
    if response.is_error() {
        return Listing::failed(service, UPSTREAM_ERROR);
    }

    match parse_tools(&service, policy, response.result) {
        Ok((entries, skipped)) => Listing {
            service,
            entries: Some(entries),
            status: if skipped {
                ServiceStatus::Degraded(MALFORMED_ENTRIES)
            } else {
                ServiceStatus::Ok
            },
        },
        Err(error) => Listing::failed(service, error),
    }
}

/// Build the allowed entries of a `tools/list` result.
///
/// Malformed entries are skipped and reported through the returned flag. A
/// result without a `tools` array is an error.
fn parse_tools(
    service: &str,
    policy: &dyn ToolPolicy,
    result: Option<Value>,
) -> Result<(Vec<ToolEntry>, bool), &'static str> {
    let Some(Value::Array(tools)) =
        result.and_then(|mut result| result.get_mut("tools").map(Value::take))
    else {
        return Err(INVALID_TOOLS_LIST);
    };

    let total = tools.len();
    let entries: Vec<ToolEntry> = tools
        .iter()
        .filter_map(|tool| ToolEntry::from_value(service, tool))
        .collect();
    let skipped = entries.len() != total;
    let allowed = entries
        .into_iter()
        .filter(|entry| policy.is_allowed(&entry.tool))
        .collect();
    Ok((allowed, skipped))
}

/// The two meta tools advertised by `tools/list` at `/mcp`.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": SEARCH_TOOLS,
            "description": "Search upstream tools by keyword. Returns qualified names (<service>__<tool>) that call_tool accepts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Whitespace-separated keywords, matched case-insensitively."},
                    "service": {"type": "string", "description": "Limit the search to one route."},
                    "limit": {"type": "integer", "description": "Maximum results, clamped to 1-50. Defaults to 10."}
                },
                "required": ["query"]
            }
        },
        {
            "name": CALL_TOOL,
            "description": "Call an upstream tool by its qualified name (<service>__<tool>).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string", "description": "Qualified tool name, <service>__<tool>."},
                    "arguments": {"type": "object", "description": "Arguments for the upstream tool."}
                },
                "required": ["tool_name"]
            }
        }
    ])
}

/// Wrap a meta tool payload as an MCP tool result.
pub fn tool_result(payload: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": payload.to_string()}],
        "structuredContent": payload,
    })
}

/// Run `search_tools` against the catalog and build its payload.
///
/// Returns the invalid-params message when the arguments are malformed.
pub fn search_tools(registry: &ToolRegistry, arguments: &Value) -> Result<Value, &'static str> {
    let query = arguments
        .get("query")
        .and_then(Value::as_str)
        .ok_or("search_tools requires a string `query`")?;
    let service = match arguments.get("service") {
        None => None,
        Some(service) => Some(service.as_str().ok_or("`service` must be a string")?),
    };
    let limit = match arguments.get("limit") {
        None => DEFAULT_SEARCH_LIMIT,
        Some(limit) => limit
            .as_i64()
            .ok_or("`limit` must be an integer")?
            .clamp(1, MAX_SEARCH_LIMIT as i64) as usize,
    };

    let results: Vec<Value> = registry
        .search(query, service, limit)
        .into_iter()
        .map(|entry| {
            json!({
                "name": entry.qualified,
                "description": entry.description,
                "inputSchema": entry.input_schema,
            })
        })
        .collect();
    Ok(json!({
        "results": results,
        "degraded": registry.degraded(service),
    }))
}

/// A validated `call_tool` request.
#[derive(Debug, PartialEq)]
pub struct CallTarget {
    /// Gateway-wide name, `<service>__<tool>`.
    pub qualified: String,
    /// Route that serves the tool.
    pub service: String,
    /// Upstream tool name.
    pub tool: String,
    /// Arguments forwarded to the upstream tool.
    pub arguments: Value,
}

/// Validate `call_tool` arguments.
///
/// The qualified name splits on its first `__`, and `arguments` must be an
/// object when present.
pub fn parse_call_tool(arguments: &Value) -> Result<CallTarget, &'static str> {
    let qualified = arguments
        .get("tool_name")
        .and_then(Value::as_str)
        .ok_or("call_tool requires a string `tool_name`")?;
    let (service, tool) = qualified
        .split_once(NAMESPACE_SEPARATOR)
        .filter(|(service, tool)| !service.is_empty() && !tool.is_empty())
        .ok_or("`tool_name` must be `<service>__<tool>`")?;
    let arguments = match arguments.get("arguments") {
        None => json!({}),
        Some(value) if value.is_object() => value.clone(),
        Some(_) => return Err("`arguments` must be an object"),
    };
    Ok(CallTarget {
        qualified: qualified.to_string(),
        service: service.to_string(),
        tool: tool.to_string(),
        arguments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::GlobToolPolicy;

    fn listing(service: &str, policy: &GlobToolPolicy, payload: Value) -> Listing {
        match parse_tools(service, policy, Some(payload)) {
            Ok((entries, skipped)) => Listing {
                service: service.to_string(),
                entries: Some(entries),
                status: if skipped {
                    ServiceStatus::Degraded(MALFORMED_ENTRIES)
                } else {
                    ServiceStatus::Ok
                },
            },
            Err(error) => Listing::failed(service.to_string(), error),
        }
    }

    #[test]
    fn parse_tools_keeps_allowed_entries_and_skips_malformed_ones() {
        let policy = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());
        let payload = json!({"tools": [
            {"name": "read_file", "description": "read", "inputSchema": {"type": "object"}},
            {"name": "write_file"},
            42,
            {"description": "no name"},
            {"name": "read_bad", "inputSchema": "not an object"},
        ]});

        let (entries, skipped) = parse_tools("fs", &policy, Some(payload)).unwrap();

        assert!(skipped);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].qualified, "fs__read_file");
        assert_eq!(entries[0].tool, "read_file");
        assert_eq!(entries[0].description, "read");
    }

    #[test]
    fn parse_tools_rejects_results_without_a_tools_array() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        assert_eq!(
            parse_tools("fs", &policy, Some(json!({"tools": "nope"}))).unwrap_err(),
            INVALID_TOOLS_LIST
        );
        assert_eq!(
            parse_tools("fs", &policy, Some(json!({}))).unwrap_err(),
            INVALID_TOOLS_LIST
        );
        assert_eq!(
            parse_tools("fs", &policy, None).unwrap_err(),
            INVALID_TOOLS_LIST
        );
    }

    #[test]
    fn failed_listing_keeps_previous_entries_and_marks_degraded() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let mut registry = ToolRegistry::new();
        registry.apply(vec![listing(
            "fs",
            &policy,
            json!({"tools": [{"name": "read_file"}]}),
        )]);
        assert!(registry.contains("fs__read_file"));

        registry.apply(vec![Listing::failed("fs".to_string(), UPSTREAM_ERROR)]);

        assert!(registry.contains("fs__read_file"));
        assert_eq!(
            registry.degraded(None),
            vec![json!({"service": "fs", "error": UPSTREAM_ERROR})]
        );
    }

    #[test]
    fn search_ranks_by_matched_tokens_then_name() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let mut registry = ToolRegistry::new();
        registry.apply(vec![
            listing(
                "fs",
                &policy,
                json!({"tools": [
                    {"name": "read_file", "description": "Read a file from disk"},
                    {"name": "list_dir", "description": "List a directory"},
                ]}),
            ),
            listing(
                "web",
                &policy,
                json!({"tools": [{"name": "fetch", "description": "Fetch a FILE over HTTP"}]}),
            ),
        ]);

        let payload = search_tools(&registry, &json!({"query": "READ file"})).unwrap();
        let names: Vec<&str> = payload["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["name"].as_str().unwrap())
            .collect();

        assert_eq!(names, vec!["fs__read_file", "web__fetch"]);
    }

    #[test]
    fn search_respects_service_filter_and_clamps_limit() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let tools: Vec<Value> = (0..60)
            .map(|index| json!({"name": format!("tool_{index}")}))
            .collect();
        let mut registry = ToolRegistry::new();
        registry.apply(vec![
            listing("fs", &policy, json!({"tools": tools})),
            listing("web", &policy, json!({"tools": [{"name": "tool_x"}]})),
        ]);

        let clamped = search_tools(&registry, &json!({"query": "tool", "limit": 500})).unwrap();
        assert_eq!(
            clamped["results"].as_array().unwrap().len(),
            MAX_SEARCH_LIMIT
        );

        let zero = search_tools(&registry, &json!({"query": "tool", "limit": 0})).unwrap();
        assert_eq!(zero["results"].as_array().unwrap().len(), 1);

        let scoped = search_tools(&registry, &json!({"query": "tool", "service": "web"})).unwrap();
        assert_eq!(scoped["results"].as_array().unwrap().len(), 1);
        assert_eq!(scoped["results"][0]["name"], "web__tool_x");
    }

    #[test]
    fn search_reports_degraded_routes_for_the_requested_service() {
        let mut registry = ToolRegistry::new();
        registry.apply(vec![
            Listing::failed("dead".to_string(), "upstream unavailable"),
            Listing::failed("other".to_string(), "upstream timed out"),
        ]);

        let all = search_tools(&registry, &json!({"query": "anything"})).unwrap();
        assert_eq!(all["degraded"].as_array().unwrap().len(), 2);

        let scoped = search_tools(&registry, &json!({"query": "x", "service": "dead"})).unwrap();
        assert_eq!(
            scoped["degraded"],
            json!([{"service": "dead", "error": "upstream unavailable"}])
        );
    }

    #[test]
    fn search_rejects_malformed_arguments() {
        let registry = ToolRegistry::new();
        assert!(search_tools(&registry, &json!({})).is_err());
        assert!(search_tools(&registry, &json!({"query": 5})).is_err());
        assert!(search_tools(&registry, &json!({"query": "x", "service": 1})).is_err());
        assert!(search_tools(&registry, &json!({"query": "x", "limit": "3"})).is_err());
        assert!(search_tools(&registry, &json!({"query": "x", "limit": 2.5})).is_err());
    }

    #[test]
    fn call_tool_splits_on_first_separator_and_defaults_arguments() {
        let target = parse_call_tool(&json!({"tool_name": "fs__read__v2"})).unwrap();
        assert_eq!(
            target,
            CallTarget {
                qualified: "fs__read__v2".to_string(),
                service: "fs".to_string(),
                tool: "read__v2".to_string(),
                arguments: json!({}),
            }
        );
    }

    #[test]
    fn call_tool_rejects_missing_separator_empty_parts_and_non_object_arguments() {
        assert!(parse_call_tool(&json!({"tool_name": "read_file"})).is_err());
        assert!(parse_call_tool(&json!({"tool_name": "__read_file"})).is_err());
        assert!(parse_call_tool(&json!({"tool_name": "fs__"})).is_err());
        assert!(parse_call_tool(&json!({})).is_err());
        assert!(parse_call_tool(&json!({"tool_name": "fs__read", "arguments": "x"})).is_err());
        assert!(parse_call_tool(&json!({"tool_name": "fs__read", "arguments": null})).is_err());
    }

    #[test]
    fn search_empty_and_whitespace_queries_return_empty_results_with_degraded() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let mut registry = ToolRegistry::new();
        registry.apply(vec![
            listing(
                "fs",
                &policy,
                json!({"tools": [{"name": "read_file", "description": "Read a file"}]}),
            ),
            Listing::failed("dead".to_string(), "upstream unavailable"),
        ]);

        for query in ["", "   ", "\t\n  "] {
            let payload = search_tools(&registry, &json!({"query": query})).unwrap();
            assert_eq!(payload["results"], json!([]));
            assert_eq!(
                payload["degraded"],
                json!([{"service": "dead", "error": "upstream unavailable"}])
            );
        }
    }

    #[test]
    fn search_matches_unicode_case_folding() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let mut registry = ToolRegistry::new();
        registry.apply(vec![listing(
            "intl",
            &policy,
            json!({"tools": [
                {"name": "Café_Lookup", "description": "Find Über items in München"},
                {"name": "plain", "description": "Regular ASCII tool"},
            ]}),
        )]);

        let payload = search_tools(&registry, &json!({"query": "CAFÉ über MÜNCHEN"})).unwrap();
        let names: Vec<&str> = payload["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["intl__Café_Lookup"]);
    }

    #[test]
    fn search_service_filter_isolates_adjacent_underscore_service_names() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let mut registry = ToolRegistry::new();
        // Key ordering: "a__Alpha" ('A'=65) < "a___tool" ('_'=95) < "a__beta" ('b'=98)
        registry.apply(vec![
            listing(
                "a",
                &policy,
                json!({"tools": [
                    {"name": "Alpha", "description": "shared keyword"},
                    {"name": "beta", "description": "shared keyword"},
                ]}),
            ),
            listing(
                "a_",
                &policy,
                json!({"tools": [
                    {"name": "tool", "description": "shared keyword"},
                ]}),
            ),
            listing(
                "b",
                &policy,
                json!({"tools": [
                    {"name": "gamma", "description": "shared keyword"},
                ]}),
            ),
        ]);

        let scoped_a =
            search_tools(&registry, &json!({"query": "shared", "service": "a"})).unwrap();
        let names_a: Vec<&str> = scoped_a["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["name"].as_str().unwrap())
            .collect();
        assert_eq!(names_a, vec!["a__Alpha", "a__beta"]);

        let scoped_a_underscore =
            search_tools(&registry, &json!({"query": "shared", "service": "a_"})).unwrap();
        let names_a_underscore: Vec<&str> = scoped_a_underscore["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["name"].as_str().unwrap())
            .collect();
        assert_eq!(names_a_underscore, vec!["a___tool"]);
    }

    #[test]
    fn apply_listing_updates_single_service_without_marking_loaded() {
        let policy = GlobToolPolicy::new(None, Vec::new());
        let mut registry = ToolRegistry::new();
        assert!(!registry.is_loaded());

        registry.apply_listing(listing(
            "docs",
            &policy,
            json!({"tools": [{"name": "read_file", "description": "Read a file"}]}),
        ));

        assert!(!registry.is_loaded());
        assert!(registry.contains("docs__read_file"));
        assert_eq!(registry.service_status("docs"), Some(&ServiceStatus::Ok));
        assert_eq!(registry.tool_count("docs"), 1);

        // A failed single-route listing keeps previous tools and marks degraded
        // without flipping `loaded`.
        registry.apply_listing(Listing::failed("docs".to_string(), UPSTREAM_ERROR));
        assert!(!registry.is_loaded());
        assert!(registry.contains("docs__read_file"));
        assert_eq!(
            registry.service_status("docs"),
            Some(&ServiceStatus::Degraded(UPSTREAM_ERROR))
        );
    }
}
