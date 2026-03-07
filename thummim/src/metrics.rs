//! Prometheus Metrics for Thummim
//!
//! Exposes metrics for monitoring detector triggers, enforcement actions,
//! and system health via an HTTP endpoint.

#[cfg(feature = "metrics")]
use lazy_static::lazy_static;
#[cfg(feature = "metrics")]
use prometheus::{
    Counter, CounterVec, Gauge, GaugeVec, Histogram, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder,
};
#[cfg(feature = "metrics")]
use std::sync::OnceLock;

#[cfg(feature = "metrics")]
lazy_static! {
    /// Global metrics registry
    pub static ref REGISTRY: Registry = Registry::new();

    /// Total anomalies detected by severity
    pub static ref ANOMALIES_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("thummim_anomalies_total", "Total anomalies detected by detector and severity"),
        &["detector", "severity"]
    ).expect("Failed to create ANOMALIES_TOTAL counter");

    /// Total enforcement actions taken
    pub static ref ENFORCEMENT_ACTIONS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("thummim_enforcement_actions_total", "Total enforcement actions by type"),
        &["action"]
    ).expect("Failed to create ENFORCEMENT_ACTIONS_TOTAL counter");

    /// Current container status
    pub static ref CONTAINER_STATUS: IntGauge = IntGauge::new(
        "thummim_container_status",
        "Current container status (0=stopped, 1=running, 2=frozen, 3=error)"
    ).expect("Failed to create CONTAINER_STATUS gauge");

    /// Container CPU usage percentage
    pub static ref CONTAINER_CPU_PERCENT: Gauge = Gauge::new(
        "thummim_container_cpu_percent",
        "Container CPU usage percentage"
    ).expect("Failed to create CONTAINER_CPU_PERCENT gauge");

    /// Container memory usage bytes
    pub static ref CONTAINER_MEMORY_BYTES: IntGauge = IntGauge::new(
        "thummim_container_memory_bytes",
        "Container memory usage in bytes"
    ).expect("Failed to create CONTAINER_MEMORY_BYTES gauge");

    /// Container process count
    pub static ref CONTAINER_PROCESS_COUNT: IntGauge = IntGauge::new(
        "thummim_container_process_count",
        "Number of processes in container"
    ).expect("Failed to create CONTAINER_PROCESS_COUNT gauge");

    /// Detection cycle duration
    pub static ref DETECTION_CYCLE_DURATION: Histogram = Histogram::with_opts(
        prometheus::HistogramOpts::new(
            "thummim_detection_cycle_duration_seconds",
            "Time taken for a complete detection cycle"
        )
    ).expect("Failed to create DETECTION_CYCLE_DURATION histogram");

    /// Thummim uptime
    pub static ref UPTIME_SECONDS: IntGauge = IntGauge::new(
        "thummim_uptime_seconds",
        "Thummim uptime in seconds"
    ).expect("Failed to create UPTIME_SECONDS gauge");

    /// Network connections blocked
    pub static ref NETWORK_BLOCKED_TOTAL: IntCounter = IntCounter::new(
        "thummim_network_blocked_total",
        "Total number of blocked network connections"
    ).expect("Failed to create NETWORK_BLOCKED_TOTAL counter");

    /// Injection attempts detected
    pub static ref INJECTION_ATTEMPTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("thummim_injection_attempts_total", "Total injection attempts by pattern type"),
        &["pattern_type"]
    ).expect("Failed to create INJECTION_ATTEMPTS_TOTAL counter");

    /// Filesystem violations
    pub static ref FILESYSTEM_VIOLATIONS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("thummim_filesystem_violations_total", "Total filesystem violations by type"),
        &["violation_type"]
    ).expect("Failed to create FILESYSTEM_VIOLATIONS_TOTAL counter");

    /// Process kills
    pub static ref PROCESSES_KILLED_TOTAL: IntCounter = IntCounter::new(
        "thummim_processes_killed_total",
        "Total number of processes killed"
    ).expect("Failed to create PROCESSES_KILLED_TOTAL counter");

    /// Snapshots created
    pub static ref SNAPSHOTS_CREATED_TOTAL: IntCounter = IntCounter::new(
        "thummim_snapshots_created_total",
        "Total number of forensic snapshots created"
    ).expect("Failed to create SNAPSHOTS_CREATED_TOTAL counter");
}

#[cfg(feature = "metrics")]
fn register_metrics() {
    REGISTRY.register(Box::new(ANOMALIES_TOTAL.clone())).expect("Failed to register ANOMALIES_TOTAL");
    REGISTRY.register(Box::new(ENFORCEMENT_ACTIONS_TOTAL.clone())).expect("Failed to register ENFORCEMENT_ACTIONS_TOTAL");
    REGISTRY.register(Box::new(CONTAINER_STATUS.clone())).expect("Failed to register CONTAINER_STATUS");
    REGISTRY.register(Box::new(CONTAINER_CPU_PERCENT.clone())).expect("Failed to register CONTAINER_CPU_PERCENT");
    REGISTRY.register(Box::new(CONTAINER_MEMORY_BYTES.clone())).expect("Failed to register CONTAINER_MEMORY_BYTES");
    REGISTRY.register(Box::new(CONTAINER_PROCESS_COUNT.clone())).expect("Failed to register CONTAINER_PROCESS_COUNT");
    REGISTRY.register(Box::new(DETECTION_CYCLE_DURATION.clone())).expect("Failed to register DETECTION_CYCLE_DURATION");
    REGISTRY.register(Box::new(UPTIME_SECONDS.clone())).expect("Failed to register UPTIME_SECONDS");
    REGISTRY.register(Box::new(NETWORK_BLOCKED_TOTAL.clone())).expect("Failed to register NETWORK_BLOCKED_TOTAL");
    REGISTRY.register(Box::new(INJECTION_ATTEMPTS_TOTAL.clone())).expect("Failed to register INJECTION_ATTEMPTS_TOTAL");
    REGISTRY.register(Box::new(FILESYSTEM_VIOLATIONS_TOTAL.clone())).expect("Failed to register FILESYSTEM_VIOLATIONS_TOTAL");
    REGISTRY.register(Box::new(PROCESSES_KILLED_TOTAL.clone())).expect("Failed to register PROCESSES_KILLED_TOTAL");
    REGISTRY.register(Box::new(SNAPSHOTS_CREATED_TOTAL.clone())).expect("Failed to register SNAPSHOTS_CREATED_TOTAL");
}

#[cfg(feature = "metrics")]
static METRICS_INITIALIZED: OnceLock<()> = OnceLock::new();

/// Initialize metrics (registers all metrics with the registry)
#[cfg(feature = "metrics")]
pub fn init() {
    METRICS_INITIALIZED.get_or_init(|| {
        register_metrics();
        tracing::info!("Prometheus metrics initialized");
    });
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn init() {}

/// Get metrics output in Prometheus text format
#[cfg(feature = "metrics")]
pub fn gather() -> String {
    use prometheus::Encoder;
    let encoder = TextEncoder::new();
    let metric_families = REGISTRY.gather();
    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer).expect("Failed to encode metrics");
    String::from_utf8(buffer).expect("Failed to convert metrics to string")
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn gather() -> String {
    "# Metrics feature not enabled\n".to_string()
}

/// Record an anomaly detection
#[cfg(feature = "metrics")]
pub fn record_anomaly(detector: &str, severity: &str) {
    ANOMALIES_TOTAL.with_label_values(&[detector, severity]).inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_anomaly(_detector: &str, _severity: &str) {}

/// Record an enforcement action
#[cfg(feature = "metrics")]
pub fn record_enforcement(action: &str) {
    ENFORCEMENT_ACTIONS_TOTAL.with_label_values(&[action]).inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_enforcement(_action: &str) {}

/// Update container status
#[cfg(feature = "metrics")]
pub fn set_container_status(status: i64) {
    CONTAINER_STATUS.set(status);
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn set_container_status(_status: i64) {}

/// Update container resource metrics
#[cfg(feature = "metrics")]
pub fn update_container_resources(cpu_percent: f64, memory_bytes: i64, process_count: i64) {
    CONTAINER_CPU_PERCENT.set(cpu_percent);
    CONTAINER_MEMORY_BYTES.set(memory_bytes);
    CONTAINER_PROCESS_COUNT.set(process_count);
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn update_container_resources(_cpu_percent: f64, _memory_bytes: i64, _process_count: i64) {}

/// Record detection cycle duration
#[cfg(feature = "metrics")]
pub fn record_detection_cycle(duration_secs: f64) {
    DETECTION_CYCLE_DURATION.observe(duration_secs);
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_detection_cycle(_duration_secs: f64) {}

/// Update uptime
#[cfg(feature = "metrics")]
pub fn set_uptime(seconds: i64) {
    UPTIME_SECONDS.set(seconds);
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn set_uptime(_seconds: i64) {}

/// Record network block
#[cfg(feature = "metrics")]
pub fn record_network_block() {
    NETWORK_BLOCKED_TOTAL.inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_network_block() {}

/// Record injection attempt
#[cfg(feature = "metrics")]
pub fn record_injection_attempt(pattern_type: &str) {
    INJECTION_ATTEMPTS_TOTAL.with_label_values(&[pattern_type]).inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_injection_attempt(_pattern_type: &str) {}

/// Record filesystem violation
#[cfg(feature = "metrics")]
pub fn record_filesystem_violation(violation_type: &str) {
    FILESYSTEM_VIOLATIONS_TOTAL.with_label_values(&[violation_type]).inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_filesystem_violation(_violation_type: &str) {}

/// Record process kill
#[cfg(feature = "metrics")]
pub fn record_process_kill() {
    PROCESSES_KILLED_TOTAL.inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_process_kill() {}

/// Record snapshot creation
#[cfg(feature = "metrics")]
pub fn record_snapshot() {
    SNAPSHOTS_CREATED_TOTAL.inc();
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub fn record_snapshot() {}

/// Start the metrics HTTP server
#[cfg(feature = "metrics")]
pub async fn start_server(port: u16) -> anyhow::Result<()> {
    use warp::Filter;

    let metrics_route = warp::path("metrics")
        .map(|| gather());

    let health_route = warp::path("health")
        .map(|| "OK\n");

    tracing::info!("Starting metrics server on port {}", port);

    warp::serve(metrics_route.or(health_route))
        .run(([0, 0, 0, 0], port))
        .await;

    Ok(())
}

/// No-op when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub async fn start_server(_port: u16) -> anyhow::Result<()> {
    tracing::warn!("Metrics feature not enabled, server not started");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "metrics")]
    fn test_metrics_initialization() {
        init();
        // Should not panic on second init
        init();
    }

    #[test]
    fn test_record_anomaly_no_panic() {
        // Should not panic even without feature
        record_anomaly("test", "high");
    }

    #[test]
    #[cfg(feature = "metrics")]
    fn test_gather_returns_string() {
        // Initialize metrics first
        init();
        let output = gather();
        // Should have some metrics output
        assert!(!output.is_empty() || output == "# Metrics feature not enabled\n");
    }
}
