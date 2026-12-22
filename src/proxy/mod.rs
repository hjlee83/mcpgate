//! Proxy state and routing registry.

pub mod admin;
pub mod audit;
mod inline;
pub mod meta;
pub mod router;
pub mod security;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, OnceCell, RwLock, Semaphore};
use tokio::task::JoinSet;

use crate::auth::{AuthProvider, BearerAuth};
use crate::config::{DEFAULT_INLINE_RESOURCE_MAX_BYTES, ServerConfig};
use crate::policy::ToolPolicy;
use crate::transport::{TransportError, UpstreamTransport};

pub use audit::AuditEvent;
pub use meta::ToolRegistry;
pub use router::build_router;
pub use security::RequestSecurityPolicy;

/// Default time-to-live for cached `/healthz` probe results.
pub const DEFAULT_HEALTH_CACHE_TTL: Duration = Duration::from_secs(5);

/// Maximum number of route health checks executed concurrently.
pub const MAX_CONCURRENT_HEALTH_CHECKS: usize = 16;

/// Transport label reported for routes built without a known configuration kind.
const UNKNOWN_TRANSPORT_LABEL: &str = "unknown";

/// One configured upstream route and its policy.
pub struct RouteEntry {
    /// Route name as it appears in the URL and configuration.
    pub name: String,
    /// Upstream transport for this route.
    pub transport: Arc<dyn UpstreamTransport>,
    /// Tool policy applied to requests and `tools/list` responses.
    pub policy: Arc<dyn ToolPolicy>,
    /// Whether an unhealthy upstream should degrade without failing health.
    pub optional: bool,
    /// Configured transport kind (`"http"`, `"stdio"`, or `"unix"`) for admin listings.
    pub transport_label: &'static str,
}

impl RouteEntry {
    /// Build a route entry.
    pub fn new(
        name: impl Into<String>,
        transport: Arc<dyn UpstreamTransport>,
        policy: Arc<dyn ToolPolicy>,
        optional: bool,
    ) -> Self {
        Self {
            name: name.into(),
            transport,
            policy,
            optional,
            transport_label: UNKNOWN_TRANSPORT_LABEL,
        }
    }

    /// Record the configured transport kind reported by admin listings.
    pub fn with_transport_label(mut self, label: &'static str) -> Self {
        self.transport_label = label;
        self
    }
}

/// Named collection of routes.
#[derive(Default)]
pub struct RouteRegistry {
    routes: BTreeMap<String, Arc<RouteEntry>>,
}

impl RouteRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a route.
    pub fn insert(&mut self, entry: RouteEntry) {
        self.insert_shared(Arc::new(entry));
    }

    /// Insert or replace a route using an already-shared handle.
    pub(crate) fn insert_shared(&mut self, entry: Arc<RouteEntry>) {
        self.routes.insert(entry.name.clone(), entry);
    }

    /// Remove a route, returning it when it existed.
    pub fn remove(&mut self, name: &str) -> Option<Arc<RouteEntry>> {
        self.routes.remove(name)
    }

    /// Look up a route by name.
    pub fn get(&self, name: &str) -> Option<&RouteEntry> {
        self.routes.get(name).map(Arc::as_ref)
    }

    /// Look up a route by name, returning a handle that outlives the registry lock.
    pub fn get_shared(&self, name: &str) -> Option<Arc<RouteEntry>> {
        self.routes.get(name).cloned()
    }

    /// Whether a route with `name` is registered.
    pub fn contains(&self, name: &str) -> bool {
        self.routes.contains_key(name)
    }

    /// Clone every route handle so the registry lock can be released before any await.
    pub fn snapshot(&self) -> Vec<Arc<RouteEntry>> {
        self.routes.values().cloned().collect()
    }

    /// Iterate over routes.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &RouteEntry)> {
        self.routes
            .iter()
            .map(|(name, entry)| (name.as_str(), entry.as_ref()))
    }

    /// Number of routes.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

/// Cached health status for a single route.
#[derive(Debug, Clone)]
pub struct RouteHealth {
    /// Whether the route's upstream probe succeeded.
    pub healthy: bool,
    /// Whether an unhealthy upstream degrades without failing overall health.
    pub optional: bool,
    /// Coarse route status label (`"ok"`, `"offline"`, or `"degraded"`).
    pub status: &'static str,
    /// Sanitized error label when the route is unhealthy.
    pub error: Option<&'static str>,
}

/// Cached aggregate and per-route health snapshot.
#[derive(Debug, Clone)]
pub struct HealthSnapshot {
    /// Whether all required (non-optional) routes are healthy.
    pub all_healthy: bool,
    /// Per-route health details in deterministic route-name order.
    pub routes: BTreeMap<String, RouteHealth>,
}

struct HealthCache {
    ttl: Duration,
    /// Serializes probe refreshes so concurrent callers coalesce onto one probe pass.
    refresh_lock: Mutex<()>,
    /// Most recent snapshot, guarded together with its invalidation generation.
    state: RwLock<CacheState>,
}

#[derive(Default)]
struct CacheState {
    /// Bumped by every invalidation so a probe that started earlier cannot store its result.
    generation: u64,
    /// Most recent snapshot and the instant it was recorded.
    entry: Option<(Instant, HealthSnapshot)>,
}

impl HealthCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            refresh_lock: Mutex::new(()),
            state: RwLock::new(CacheState::default()),
        }
    }

    async fn fresh_snapshot(&self) -> Option<HealthSnapshot> {
        if self.ttl.is_zero() {
            return None;
        }
        let state = self.state.read().await;
        state
            .entry
            .as_ref()
            .filter(|(recorded_at, _)| recorded_at.elapsed() < self.ttl)
            .map(|(_, snapshot)| snapshot.clone())
    }

    async fn invalidate(&self) {
        let mut state = self.state.write().await;
        state.generation += 1;
        state.entry = None;
    }
}

fn health_error_label(error: &TransportError) -> &'static str {
    match error {
        TransportError::Timeout(_) => "upstream timed out",
        TransportError::Unavailable(_) => "upstream unavailable",
        TransportError::NotConnected => "upstream not connected",
        TransportError::Protocol(_) => "invalid upstream response",
        TransportError::Io(_) => "upstream I/O error",
        TransportError::ResponseTooLarge(_) => "upstream response too large",
        TransportError::Upstream(_) => "upstream error",
    }
}

/// Shared state handed to the axum router.
pub struct ProxyState {
    /// Authenticator applied to every request.
    pub auth: Arc<dyn AuthProvider>,
    /// Routes available for proxying. Admin mutations change this at runtime.
    pub routes: RwLock<RouteRegistry>,
    /// HTTP `Host`, `Origin`, and `Content-Type` validation policy.
    pub security: RequestSecurityPolicy,
    /// Tool catalog served by the `/mcp` meta tools.
    pub tool_registry: Arc<RwLock<ToolRegistry>>,
    /// Resource text budget of one `call_tool` result; `0` disables inlining.
    inline_resource_max_bytes: usize,
    /// Bearer token for `/admin/*`; `None` disables the admin API entirely.
    admin_auth: Option<BearerAuth>,
    health_cache: HealthCache,
    /// Serializes catalog refreshes so concurrent callers share one `tools/list` pass.
    tool_refresh_lock: Mutex<()>,
    /// Shared HTTP client reused by runtime-registered HTTP routes.
    http_client: OnceCell<reqwest::Client>,
}

impl ProxyState {
    /// Build proxy state from an authenticator and route registry.
    pub fn new(auth: Arc<dyn AuthProvider>, routes: RouteRegistry) -> Self {
        Self {
            auth,
            routes: RwLock::new(routes),
            security: RequestSecurityPolicy::default(),
            tool_registry: Arc::new(RwLock::new(ToolRegistry::new())),
            inline_resource_max_bytes: DEFAULT_INLINE_RESOURCE_MAX_BYTES,
            admin_auth: None,
            health_cache: HealthCache::new(DEFAULT_HEALTH_CACHE_TTL),
            tool_refresh_lock: Mutex::new(()),
            http_client: OnceCell::new(),
        }
    }

    /// Apply `server`: HTTP `Host` and `Origin` rules and resource inlining.
    pub fn with_server_config(mut self, server: &ServerConfig) -> Self {
        self.security = RequestSecurityPolicy::from_server_config(server);
        self.inline_resource_max_bytes = server.inline_resource_max_bytes;
        self
    }

    /// Override the TTL used for caching `/healthz` probe results.
    pub fn with_health_cache_ttl(mut self, ttl: Duration) -> Self {
        self.health_cache = HealthCache::new(ttl);
        self
    }

    /// Enable the `/admin/*` API, accepting only `auth`. `None` keeps it disabled.
    pub fn with_admin_auth(mut self, auth: Option<BearerAuth>) -> Self {
        self.admin_auth = auth;
        self
    }

    /// Reuse `client` for runtime-registered HTTP routes.
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = OnceCell::from(client);
        self
    }

    /// Return the shared HTTP client, initializing it lazily off the worker
    /// thread at most once.
    pub(crate) async fn shared_http_client(&self) -> Result<&reqwest::Client, String> {
        self.http_client
            .get_or_try_init(|| async {
                tokio::task::spawn_blocking(crate::transport::http_client)
                    .await
                    .map_err(|error| format!("failed to build shared HTTP client: {error}"))?
                    .map_err(|error| error.to_string())
            })
            .await
    }

    /// Look up one route, releasing the registry lock before returning.
    pub(crate) async fn route(&self, name: &str) -> Option<Arc<RouteEntry>> {
        self.routes.read().await.get_shared(name)
    }

    /// Clone every route handle, releasing the registry lock before returning.
    pub(crate) async fn route_snapshot(&self) -> Vec<Arc<RouteEntry>> {
        self.routes.read().await.snapshot()
    }

    /// Drop every cached health result so the next check probes the current routes.
    pub(crate) async fn invalidate_health(&self) {
        self.health_cache.invalidate().await;
    }

    /// Return a cached health snapshot if fresh, otherwise run a single
    /// coalesced probe pass across all configured routes.
    pub async fn health_snapshot(&self) -> HealthSnapshot {
        if let Some(snapshot) = self.health_cache.fresh_snapshot().await {
            return snapshot;
        }

        let _refresh_guard = self.health_cache.refresh_lock.lock().await;
        if let Some(snapshot) = self.health_cache.fresh_snapshot().await {
            return snapshot;
        }

        let generation = self.health_cache.state.read().await.generation;
        let snapshot = self.probe_health().await;
        if !self.health_cache.ttl.is_zero() {
            let mut state = self.health_cache.state.write().await;
            // A route change or invalidation during the probe makes this result stale.
            if state.generation == generation {
                state.entry = Some((Instant::now(), snapshot.clone()));
            }
        }
        snapshot
    }

    async fn probe_health(&self) -> HealthSnapshot {
        let mut routes = BTreeMap::new();
        let mut all_healthy = true;

        let entries = self.route_snapshot().await;
        if entries.is_empty() {
            return HealthSnapshot {
                all_healthy,
                routes,
            };
        }

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HEALTH_CHECKS));
        let mut join_set = JoinSet::new();
        let mut pending = HashMap::with_capacity(entries.len());

        for route in entries {
            let route_name = route.name.clone();
            let task_route_name = route_name.clone();
            let optional = route.optional;
            let semaphore = Arc::clone(&semaphore);

            let abort_handle = join_set.spawn(async move {
                let _permit = match semaphore.acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        return (
                            task_route_name,
                            optional,
                            Err(TransportError::Unavailable(
                                "health check semaphore closed".to_string(),
                            )),
                        );
                    }
                };
                let result = route.transport.health_check().await;
                (task_route_name, optional, result)
            });

            pending.insert(abort_handle.id(), (route_name, optional));
        }

        while let Some(join_result) = join_set.join_next().await {
            match join_result {
                Ok((name, optional, result)) => {
                    let healthy = result.is_ok();
                    if !healthy && !optional {
                        all_healthy = false;
                    }

                    let route_status = match (healthy, optional) {
                        (true, _) => "ok",
                        (false, true) => "offline",
                        (false, false) => "degraded",
                    };

                    let error = match result {
                        Ok(()) => None,
                        Err(error) => {
                            tracing::warn!(
                                route = %name,
                                optional,
                                %error,
                                "upstream health check failed"
                            );
                            Some(health_error_label(&error))
                        }
                    };

                    routes.insert(
                        name,
                        RouteHealth {
                            healthy,
                            optional,
                            status: route_status,
                            error,
                        },
                    );
                }
                Err(join_error) => {
                    if let Some((name, optional)) = pending.remove(&join_error.id()) {
                        if !optional {
                            all_healthy = false;
                        }
                        let route_status = if optional { "offline" } else { "degraded" };
                        tracing::warn!(
                            route = %name,
                            optional,
                            error = %join_error,
                            "upstream health check task failed"
                        );
                        routes.insert(
                            name,
                            RouteHealth {
                                healthy: false,
                                optional,
                                status: route_status,
                                error: Some("health check task failed"),
                            },
                        );
                    }
                }
            }
        }

        HealthSnapshot {
            all_healthy,
            routes,
        }
    }
}
