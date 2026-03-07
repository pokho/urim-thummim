//! Detectors - Anomaly detection modules
//!
//! Each detector monitors a specific aspect of the Urim container
//! and reports anomalies for enforcement action.

mod process;
mod network;
mod filesystem;
mod memory;
mod injection;
mod pairwise_tests;

pub use process::ProcessDetector;
pub use network::NetworkDetector;
pub use filesystem::FilesystemDetector;
pub use memory::MemoryDetector;
pub use injection::InjectionDetector;

use crate::monitor::{Anomaly, Severity};
use crate::enforcers::EnforcerAction;

/// Result from a detector check
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum DetectorResult {
    /// No anomaly detected
    Clean,
    /// Anomaly detected
    Anomaly(Anomaly),
}

/// Trait for all detectors
#[async_trait::async_trait]
#[allow(unused_variables, dead_code)]
pub trait Detector {
    /// Get the detector name
    fn name(&self) -> &str;

    /// Run detection check
    async fn detect(&self) -> anyhow::Result<Vec<DetectorResult>>;

    /// Get detector description
    fn description(&self) -> &str;
}

/// Helper to create an anomaly
pub fn create_anomaly(
    detector: &str,
    severity: Severity,
    message: &str,
    details: serde_json::Value,
    action: EnforcerAction,
) -> DetectorResult {
    DetectorResult::Anomaly(Anomaly {
        detector: detector.to_string(),
        severity,
        message: message.to_string(),
        details,
        timestamp: chrono::Utc::now(),
        recommended_action: action,
    })
}

/// Load configuration from YAML file
pub fn load_config(config_dir: &std::path::Path, name: &str) -> anyhow::Result<serde_yaml::Value> {
    let path = config_dir.join(format!("{}.yaml", name));
    if path.exists() {
        let content = std::fs::read_to_string(&path)?;
        let config: serde_yaml::Value = serde_yaml::from_str(&content)?;
        Ok(config)
    } else {
        Ok(serde_yaml::Value::Null)
    }
}
