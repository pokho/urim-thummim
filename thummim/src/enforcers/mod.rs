//! Enforcers - Action execution modules
//!
//! Each enforcer handles a specific type of response action
//! ordered by escalation: Log → Throttle → Block → Freeze → Snapshot → Kill

mod throttle;
mod block;
mod freeze;
mod snapshot;
mod kill;

pub use throttle::ThrottleEnforcer;
pub use block::BlockEnforcer;
pub use freeze::FreezeEnforcer;
pub use snapshot::SnapshotEnforcer;
pub use kill::KillEnforcer;

use crate::monitor::{Anomaly, MonitorConfig};
use serde::{Serialize, Deserialize};

/// Types of enforcement actions
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum EnforcerAction {
    /// Log the anomaly for review
    Log,
    /// Throttle resources to percentage
    Throttle(u32),
    /// Block network access
    BlockNetwork,
    /// Freeze container (pause)
    Freeze,
    /// Create forensic snapshot
    Snapshot,
    /// Kill a specific process
    KillProcess(u32),
    /// Kill the entire container
    Kill,
}

/// Trait for all enforcers
#[async_trait::async_trait]
#[allow(unused_variables, dead_code)]
pub trait Enforcer {
    /// Get the enforcer name
    fn name(&self) -> &str;

    /// Check if this enforcer can handle the action
    fn can_handle(&self, action: &EnforcerAction) -> bool;

    /// Execute the enforcement action
    async fn enforce(&self, anomaly: &Anomaly) -> anyhow::Result<()>;

    /// Get enforcer description
    fn description(&self) -> &str;
}

/// Simple logging enforcer (always available)
pub struct LogEnforcer {
    config: MonitorConfig,
}

impl LogEnforcer {
    pub fn new(config: &MonitorConfig) -> anyhow::Result<Self> {
        Ok(Self {
            config: config.clone(),
        })
    }
}

#[async_trait::async_trait]
impl Enforcer for LogEnforcer {
    fn name(&self) -> &str {
        "log"
    }

    fn can_handle(&self, action: &EnforcerAction) -> bool {
        matches!(action, EnforcerAction::Log)
    }

    async fn enforce(&self, anomaly: &Anomaly) -> anyhow::Result<()> {
        let log_entry = serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "action": "log",
            "detector": anomaly.detector,
            "severity": format!("{:?}", anomaly.severity),
            "message": anomaly.message,
            "details": anomaly.details,
        });

        // Append to enforcement log
        let log_path = self.config.audit_dir.join("enforcement.log");
        let log_line = format!("{}\n", serde_json::to_string(&log_entry)?);

        // Use OpenOptions to append
        use std::fs::OpenOptions;
        use std::io::Write;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        file.write_all(log_line.as_bytes())?;

        Ok(())
    }

    fn description(&self) -> &str {
        "Logs anomalies for review"
    }
}
