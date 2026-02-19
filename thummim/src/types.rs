//! Common types used throughout Thummim

use serde::{Serialize, Deserialize};

/// Severity level for anomalies
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Default for Severity {
    fn default() -> Self {
        Self::Low
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Audit event from Urim container
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: String,
    pub event_type: String,
    pub data: serde_json::Value,
}

/// Container status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerStatus {
    pub id: String,
    pub name: String,
    pub status: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub network_rx_bytes: u64,
    pub network_tx_bytes: u64,
    pub process_count: u32,
}

/// Detection rule definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    pub name: String,
    pub description: String,
    pub pattern: String,
    pub severity: Severity,
    pub action: String,
    pub enabled: bool,
}

/// Configuration for the monitor
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThummimConfig {
    pub monitoring: MonitoringConfig,
    pub detectors: DetectorConfigs,
    pub enforcers: EnforcerConfigs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoringConfig {
    pub interval_ms: u64,
    pub target_container: Option<String>,
    pub audit_dir: String,
    pub log_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorConfigs {
    pub process: bool,
    pub network: bool,
    pub filesystem: bool,
    pub memory: bool,
    pub injection: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcerConfigs {
    pub auto_respond: bool,
    pub escalation_timeout_ms: u64,
    pub notification_webhook: Option<String>,
}

impl Default for ThummimConfig {
    fn default() -> Self {
        Self {
            monitoring: MonitoringConfig {
                interval_ms: 1000,
                target_container: Some("urim".to_string()),
                audit_dir: "../shared/audit".to_string(),
                log_level: "info".to_string(),
            },
            detectors: DetectorConfigs {
                process: true,
                network: true,
                filesystem: true,
                memory: true,
                injection: true,
            },
            enforcers: EnforcerConfigs {
                auto_respond: true,
                escalation_timeout_ms: 5000,
                notification_webhook: None,
            },
        }
    }
}
