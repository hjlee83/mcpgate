//! Concurrency, fan-out bound, and panic-isolation tests for `/healthz`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::StatusCode;
use mcpgate::auth::NoneAuth;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{
    MAX_CONCURRENT_HEALTH_CHECKS, ProxyState, RouteEntry, RouteRegistry, build_router,
};
use mcpgate::transport::{JsonRpcRequest, JsonRpcResponse, TransportError, UpstreamTransport};
use serde_json::Value;

enum ProbeOutcome {
    Ok,
    Timeout(u64),
    Unavailable(&'static str),
    Panic(&'static str),
}

struct MockHealthTransport {
    delay: Duration,
    outcome: ProbeOutcome,
    in_flight: Option<Arc<AtomicUsize>>,
    peak: Option<Arc<AtomicUsize>>,
}

impl MockHealthTransport {
    fn sleeping(delay: Duration, outcome: ProbeOutcome) -> Self {
        Self {
            delay,
            outcome,
            in_flight: None,
            peak: None,
        }
    }

    fn tracked(delay: Duration, in_flight: Arc<AtomicUsize>, peak: Arc<AtomicUsize>) -> Self {
        Self {
            delay,
            outcome: ProbeOutcome::Ok,
            in_flight: Some(in_flight),
            peak: Some(peak),
        }
    }
}

#[async_trait]
impl UpstreamTransport for MockHealthTransport {
    async fn send(&self, _request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError> {
        Err(TransportError::NotConnected)
    }

    async fn health_check(&self) -> Result<(), TransportError> {
        if let (Some(in_flight), Some(peak)) = (&self.in_flight, &self.peak) {
            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(active, Ordering::SeqCst);
        }

        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }

        if let Some(in_flight) = &self.in_flight {
            in_flight.fetch_sub(1, Ordering::SeqCst);
        }

        match self.outcome {
            ProbeOutcome::Ok => Ok(()),
            ProbeOutcome::Timeout(ms) => Err(TransportError::Timeout(ms)),
            ProbeOutcome::Unavailable(msg) => Err(TransportError::Unavailable(msg.to_string())),
            ProbeOutcome::Panic(msg) => panic!("{msg}"),
        }
    }
}

async fn spawn_gateway(registry: RouteRegistry) -> String {
    let state = Arc::new(
        ProxyState::new(Arc::new(NoneAuth), registry).with_health_cache_ttl(Duration::ZERO),
    );
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}")
}

#[tokio::test]
async fn healthz_probes_five_routes_concurrently_under_200ms() {
    let mut registry = RouteRegistry::new();
    for index in (0..5).rev() {
        registry.insert(RouteEntry::new(
            format!("route_{index}"),
            Arc::new(MockHealthTransport::sleeping(
                Duration::from_millis(100),
                ProbeOutcome::Ok,
            )),
            Arc::new(GlobToolPolicy::default()),
            false,
        ));
    }

    let gateway = spawn_gateway(registry).await;
    let client = reqwest::Client::new();

    let started = Instant::now();
    let response = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        elapsed < Duration::from_millis(200),
        "expected concurrent 5x100ms healthz to complete in < 200ms, took {elapsed:?}"
    );

    let body: Value = response.json().await.unwrap();
    assert_eq!(body["status"], "ok");

    let routes = body["routes"].as_object().unwrap();
    let keys: Vec<&str> = routes.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        vec!["route_0", "route_1", "route_2", "route_3", "route_4"],
        "route keys must remain in deterministic lexicographical order"
    );

    for key in keys {
        assert_eq!(routes[key]["healthy"], true);
        assert_eq!(routes[key]["optional"], false);
        assert_eq!(routes[key]["status"], "ok");
        assert!(routes[key]["error"].is_null());
    }
}

#[tokio::test]
async fn healthz_probes_slow_optional_failures_concurrently_and_stays_ok() {
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "healthy_required",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(10),
            ProbeOutcome::Ok,
        )),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    registry.insert(RouteEntry::new(
        "slow_optional_a",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(150),
            ProbeOutcome::Timeout(150),
        )),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));
    registry.insert(RouteEntry::new(
        "slow_optional_b",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(150),
            ProbeOutcome::Timeout(150),
        )),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));

    let gateway = spawn_gateway(registry).await;
    let client = reqwest::Client::new();

    let started = Instant::now();
    let response = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        elapsed < Duration::from_millis(260),
        "expected concurrent optional timeouts to complete within one timeout window, took {elapsed:?}"
    );

    let body: Value = response.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["routes"]["healthy_required"]["healthy"], true);
    assert_eq!(body["routes"]["healthy_required"]["status"], "ok");
    for optional_route in ["slow_optional_a", "slow_optional_b"] {
        assert_eq!(body["routes"][optional_route]["healthy"], false);
        assert_eq!(body["routes"][optional_route]["optional"], true);
        assert_eq!(body["routes"][optional_route]["status"], "offline");
        assert_eq!(
            body["routes"][optional_route]["error"],
            "upstream timed out"
        );
    }
}

#[tokio::test]
async fn healthz_marks_failed_required_route_degraded_with_503() {
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "healthy",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(20),
            ProbeOutcome::Ok,
        )),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    registry.insert(RouteEntry::new(
        "failing_required",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(20),
            ProbeOutcome::Unavailable("connection refused"),
        )),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let gateway = spawn_gateway(registry).await;
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let body: Value = response.json().await.unwrap();
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["routes"]["healthy"]["healthy"], true);
    assert_eq!(body["routes"]["healthy"]["status"], "ok");
    assert_eq!(body["routes"]["failing_required"]["healthy"], false);
    assert_eq!(body["routes"]["failing_required"]["optional"], false);
    assert_eq!(body["routes"]["failing_required"]["status"], "degraded");
    assert_eq!(
        body["routes"]["failing_required"]["error"],
        "upstream unavailable"
    );
}

#[tokio::test]
async fn healthz_bounds_concurrent_probes_to_max_concurrency() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let total_routes = MAX_CONCURRENT_HEALTH_CHECKS + 8;

    let mut registry = RouteRegistry::new();
    for index in 0..total_routes {
        registry.insert(RouteEntry::new(
            format!("route_{index:02}"),
            Arc::new(MockHealthTransport::tracked(
                Duration::from_millis(50),
                Arc::clone(&in_flight),
                Arc::clone(&peak),
            )),
            Arc::new(GlobToolPolicy::default()),
            false,
        ));
    }

    let gateway = spawn_gateway(registry).await;
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let observed_peak = peak.load(Ordering::SeqCst);
    assert!(
        observed_peak > 1,
        "expected concurrent execution, observed peak {observed_peak}"
    );
    assert!(
        observed_peak <= MAX_CONCURRENT_HEALTH_CHECKS,
        "peak concurrency {observed_peak} exceeded cap {MAX_CONCURRENT_HEALTH_CHECKS}"
    );
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);

    let body: Value = response.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["routes"].as_object().unwrap().len(), total_routes);
}

#[tokio::test]
async fn healthz_records_panicking_probe_without_aborting_request() {
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "healthy",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(10),
            ProbeOutcome::Ok,
        )),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    registry.insert(RouteEntry::new(
        "panicking_required",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(5),
            ProbeOutcome::Panic("sensitive internal panic payload"),
        )),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    registry.insert(RouteEntry::new(
        "panicking_optional",
        Arc::new(MockHealthTransport::sleeping(
            Duration::from_millis(5),
            ProbeOutcome::Panic("optional panic payload"),
        )),
        Arc::new(GlobToolPolicy::default()),
        true,
    ));

    let gateway = spawn_gateway(registry).await;
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let raw = response.text().await.unwrap();
    assert!(
        !raw.contains("sensitive internal panic payload"),
        "healthz must not leak panic payloads: {raw}"
    );

    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["routes"]["healthy"]["healthy"], true);
    assert_eq!(body["routes"]["healthy"]["status"], "ok");

    assert_eq!(body["routes"]["panicking_required"]["healthy"], false);
    assert_eq!(body["routes"]["panicking_required"]["optional"], false);
    assert_eq!(body["routes"]["panicking_required"]["status"], "degraded");
    assert_eq!(
        body["routes"]["panicking_required"]["error"],
        "health check task failed"
    );

    assert_eq!(body["routes"]["panicking_optional"]["healthy"], false);
    assert_eq!(body["routes"]["panicking_optional"]["optional"], true);
    assert_eq!(body["routes"]["panicking_optional"]["status"], "offline");
    assert_eq!(
        body["routes"]["panicking_optional"]["error"],
        "health check task failed"
    );
}
