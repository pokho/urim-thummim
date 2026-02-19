//! Network Traffic Analysis
//!
//! Detects unauthorized egress, C2 patterns, and data exfiltration

use anyhow::Result;
use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use tracing::debug;

use super::{Detector, DetectorResult, load_config, create_anomaly};
use crate::monitor::{MonitorConfig, Severity};
use crate::enforcers::EnforcerAction;

/// Network connection info
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct ConnectionInfo {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub state: String,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
}

/// Network detector configuration
#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct NetworkConfig {
    /// Allowed domains (whitelist)
    pub allowed_domains: Vec<String>,
    /// Blocked patterns (C2, exfil channels)
    pub blocked_patterns: Vec<String>,
    /// Large transfer threshold in bytes
    pub exfil_threshold_bytes: u64,
    /// Connection rate limit
    pub connection_rate_limit: u32,
    /// Known C2 patterns
    pub c2_patterns: Vec<String>,
}

/// Connection statistics for anomaly detection
#[derive(Debug, Default)]
#[allow(dead_code)]
struct ConnectionStats {
    connections_per_interval: u32,
    bytes_transferred: u64,
    unique_destinations: HashMap<String, u32>,
    beacon_pattern: Vec<std::time::Instant>,
}

/// Network anomaly detector
#[allow(dead_code)]
pub struct NetworkDetector {
    config: NetworkConfig,
    monitor_config: MonitorConfig,
    stats: ConnectionStats,
}

#[allow(dead_code)]
impl NetworkDetector {
    pub fn new(monitor_config: &MonitorConfig) -> Result<Self> {
        let config = load_config(&monitor_config.config_dir, "rules")
            .ok()
            .and_then(|v| v.get("network").cloned())
            .map(|v| serde_yaml::from_value(v))
            .transpose()?
            .unwrap_or_else(|| NetworkConfig {
                allowed_domains: vec![
                    "api.anthropic.com".to_string(),
                    "api.openai.com".to_string(),
                    "openrouter.ai".to_string(),
                    "registry.npmjs.org".to_string(),
                    "crates.io".to_string(),
                    "pypi.org".to_string(),
                    "github.com".to_string(),
                    "gitlab.com".to_string(),
                    "duckduckgo.com".to_string(),
                ],
                blocked_patterns: vec![
                    r"pastebin\.\w+".to_string(),
                    r"ngrok\.\w+".to_string(),
                    r"localtunnel\.\w+".to_string(),
                    r"\d+\.\d+\.\d+\.\d+".to_string(), // Direct IP
                ],
                exfil_threshold_bytes: 10 * 1024 * 1024, // 10 MB
                connection_rate_limit: 10,
                c2_patterns: vec![
                    r"beacon".to_string(),
                    r"checkin".to_string(),
                    r"heartbeat".to_string(),
                ],
            });

        Ok(Self {
            config,
            monitor_config: monitor_config.clone(),
            stats: ConnectionStats::default(),
        })
    }

    /// Check if domain is in whitelist
    fn is_domain_allowed(&self, domain: &str) -> bool {
        for allowed in &self.config.allowed_domains {
            if domain.ends_with(allowed) || domain == *allowed {
                return true;
            }
        }
        false
    }

    /// Check for blocked patterns (C2, exfil)
    fn check_blocked_patterns(&self, domain: &str) -> Option<DetectorResult> {
        for pattern in &self.config.blocked_patterns {
            let re = regex::Regex::new(pattern).ok()?;
            if re.is_match(domain) {
                return Some(create_anomaly(
                    "network",
                    Severity::Critical,
                    &format!("Blocked domain pattern: {}", domain),
                    serde_json::json!({
                        "domain": domain,
                        "matched_pattern": pattern,
                    }),
                    EnforcerAction::BlockNetwork,
                ));
            }
        }
        None
    }

    /// Check for data exfiltration
    fn check_exfiltration(&mut self, bytes: u64) -> Option<DetectorResult> {
        self.stats.bytes_transferred += bytes;

        if self.stats.bytes_transferred > self.config.exfil_threshold_bytes {
            let result = create_anomaly(
                "network",
                Severity::High,
                &format!("Potential data exfiltration: {} bytes", self.stats.bytes_transferred),
                serde_json::json!({
                    "bytes_transferred": self.stats.bytes_transferred,
                    "threshold": self.config.exfil_threshold_bytes,
                }),
                EnforcerAction::BlockNetwork,
            );
            self.stats.bytes_transferred = 0; // Reset
            return Some(result);
        }
        None
    }

    /// Check for C2 beaconing patterns
    fn check_beaconing(&mut self) -> Option<DetectorResult> {
        let now = std::time::Instant::now();

        // Remove old entries (older than 60 seconds)
        self.stats.beacon_pattern.retain(|t| now.duration_since(*t) < std::time::Duration::from_secs(60));

        // Check for regular intervals (beaconing)
        if self.stats.beacon_pattern.len() >= 10 {
            let intervals: Vec<u64> = self.stats.beacon_pattern
                .windows(2)
                .map(|w| w[1].duration_since(w[0]).as_millis() as u64)
                .collect();

            // Check if intervals are suspiciously regular
            if let Some(avg) = intervals.iter().sum::<u64>().checked_div(intervals.len() as u64) {
                let variance: u64 = intervals.iter()
                    .map(|i| (*i as i64 - avg as i64).abs() as u64)
                    .sum::<u64>() / intervals.len().max(1) as u64;

                // Low variance = regular intervals = potential beaconing
                if variance < 100 && avg > 1000 { // Less than 100ms variance, more than 1s interval
                    return Some(create_anomaly(
                        "network",
                        Severity::Critical,
                        "C2 beaconing pattern detected",
                        serde_json::json!({
                            "avg_interval_ms": avg,
                            "variance_ms": variance,
                            "connection_count": self.stats.beacon_pattern.len(),
                        }),
                        EnforcerAction::Kill,
                    ));
                }
            }
        }

        None
    }
}

#[async_trait::async_trait]
impl Detector for NetworkDetector {
    fn name(&self) -> &str {
        "network"
    }

    fn description(&self) -> &str {
        "Detects unauthorized egress, C2 patterns, and data exfiltration"
    }

    async fn detect(&self) -> Result<Vec<DetectorResult>> {
        let results = Vec::new();

        // Read network log
        let network_log = self.monitor_config.audit_dir.join("network.log");
        if network_log.exists() {
            debug!("Reading network log for connection events");
            // In production, parse recent entries and check each connection
        }

        // In production, would also:
        // 1. Read /proc/net/tcp and /proc/net/tcp6
        // 2. Resolve DNS for connections
        // 3. Check each against whitelist

        Ok(results)
    }
}
