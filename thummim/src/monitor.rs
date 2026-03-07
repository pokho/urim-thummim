//! Main monitoring loop for Thummim
//! 1-second polling with detector → enforcer pipeline

use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::interval;
use tracing::{info, warn, error, debug};
use serde::{Serialize, Deserialize};

use crate::detectors::{
    Detector, DetectorResult, ProcessDetector, NetworkDetector,
    FilesystemDetector, MemoryDetector, InjectionDetector,
};
use crate::enforcers::{
    Enforcer, EnforcerAction, LogEnforcer, ThrottleEnforcer,
    BlockEnforcer, FreezeEnforcer, SnapshotEnforcer, KillEnforcer,
};

/// Main monitor configuration
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    pub config_dir: PathBuf,
    pub audit_dir: PathBuf,
    pub interval_ms: u64,
    pub target_container: Option<String>,
}

/// Severity levels for detected anomalies
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Anomaly detected by a detector
#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub detector: String,
    pub severity: Severity,
    pub message: String,
    pub details: serde_json::Value,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub recommended_action: EnforcerAction,
}

/// The main monitor struct
pub struct Monitor {
    config: MonitorConfig,
    detectors: Vec<Box<dyn Detector + Send + Sync>>,
    enforcers: Vec<Box<dyn Enforcer + Send + Sync>>,
    running: bool,
}

impl Monitor {
    /// Create a new monitor instance
    pub fn new(
        config_dir: &Path,
        audit_dir: &Path,
        interval_ms: u64,
    ) -> anyhow::Result<Self> {
        let config = MonitorConfig {
            config_dir: config_dir.to_path_buf(),
            audit_dir: audit_dir.to_path_buf(),
            interval_ms,
            target_container: None,
        };

        // Initialize detectors
        let detectors: Vec<Box<dyn Detector + Send + Sync>> = vec![
            Box::new(ProcessDetector::new(&config)?),
            Box::new(NetworkDetector::new(&config)?),
            Box::new(FilesystemDetector::new(&config)?),
            Box::new(MemoryDetector::new(&config)?),
            Box::new(InjectionDetector::new(&config)?),
        ];

        // Initialize enforcers in escalation order
        let enforcers: Vec<Box<dyn Enforcer + Send + Sync>> = vec![
            Box::new(LogEnforcer::new(&config)?),
            Box::new(ThrottleEnforcer::new(&config)?),
            Box::new(BlockEnforcer::new(&config)?),
            Box::new(FreezeEnforcer::new(&config)?),
            Box::new(SnapshotEnforcer::new(&config)?),
            Box::new(KillEnforcer::new(&config)?),
        ];

        info!(
            detectors = detectors.len(),
            enforcers = enforcers.len(),
            interval_ms = interval_ms,
            "Monitor initialized"
        );

        Ok(Self {
            config,
            detectors,
            enforcers,
            running: false,
        })
    }

    /// Set the target container to monitor
    pub fn set_target_container(&mut self, container: &str) {
        self.config.target_container = Some(container.to_string());
        info!(container = %container, "Target container set");
    }

    /// Main monitoring loop
    pub async fn run(&mut self) -> anyhow::Result<()> {
        info!("Starting monitoring loop");
        self.running = true;

        let mut ticker = interval(Duration::from_millis(self.config.interval_ms));

        while self.running {
            ticker.tick().await;

            if let Err(e) = self.tick().await {
                error!(error = %e, "Error during monitoring tick");
            }
        }

        info!("Monitoring loop ended");
        Ok(())
    }

    /// Single monitoring tick - run all detectors
    async fn tick(&mut self) -> anyhow::Result<()> {
        debug!("Running monitoring tick");

        let mut anomalies: Vec<Anomaly> = Vec::new();

        // Run all detectors
        for detector in &self.detectors {
            match detector.detect().await {
                Ok(results) => {
                    for result in results {
                        if let DetectorResult::Anomaly(anomaly) = result {
                            anomalies.push(anomaly);
                        }
                    }
                }
                Err(e) => {
                    warn!(detector = %detector.name(), error = %e, "Detector error");
                }
            }
        }

        // Process anomalies with appropriate enforcers
        if !anomalies.is_empty() {
            self.process_anomalies(anomalies).await?;
        }

        Ok(())
    }

    /// Process detected anomalies with appropriate enforcers
    /// Implements severity-based escalation logic
    async fn process_anomalies(&mut self, anomalies: Vec<Anomaly>) -> anyhow::Result<()> {
        // Sort anomalies by severity (highest first)
        let mut sorted_anomalies = anomalies;
        sorted_anomalies.sort_by(|a, b| b.severity.cmp(&a.severity));

        for anomaly in sorted_anomalies {
            info!(
                detector = %anomaly.detector,
                severity = ?anomaly.severity,
                message = %anomaly.message,
                "Anomaly detected"
            );

            // Record metrics
            #[cfg(feature = "metrics")]
            thummim::metrics::record_anomaly(&anomaly.detector, &format!("{:?}", anomaly.severity));

            // Determine escalation action based on severity
            let action = self.determine_escalation_action(&anomaly);

            // Find appropriate enforcer based on determined action
            let mut enforced = false;
            for enforcer in &self.enforcers {
                if enforcer.can_handle(&action) {
                    match enforcer.enforce(&anomaly).await {
                        Ok(_) => {
                            info!(
                                enforcer = %enforcer.name(),
                                action = ?action,
                                "Enforcement action completed"
                            );
                            enforced = true;
                            break;
                        }
                        Err(e) => {
                            error!(
                                enforcer = %enforcer.name(),
                                error = %e,
                                "Enforcement action failed, trying next enforcer"
                            );
                            // Continue to next enforcer if this one fails
                        }
                    }
                }
            }

            if !enforced {
                warn!(
                    action = ?action,
                    "No enforcer could handle action, logging only"
                );
                // Fallback: always log
                let log_enforcer = LogEnforcer::new(&self.config)?;
                log_enforcer.enforce(&anomaly).await?;
            }
        }

        Ok(())
    }

    /// Determine enforcement action based on severity and escalation policy
    fn determine_escalation_action(&self, anomaly: &Anomaly) -> EnforcerAction {
        // Start with the recommended action
        let recommended = &anomaly.recommended_action;

        // Severity-based escalation matrix
        match anomaly.severity {
            Severity::Low => {
                // Low severity: Just log
                EnforcerAction::Log
            }
            Severity::Medium => {
                // Medium severity: Log + potentially throttle
                match recommended {
                    EnforcerAction::Kill | EnforcerAction::Freeze | EnforcerAction::BlockNetwork => {
                        // Downgrade aggressive recommendations for medium severity
                        EnforcerAction::Throttle(50) // 50% resources
                    }
                    _ => recommended.clone()
                }
            }
            Severity::High => {
                // High severity: Block network, freeze, or recommended
                match recommended {
                    EnforcerAction::Kill => {
                        // Don't kill on high severity, freeze instead
                        EnforcerAction::Freeze
                    }
                    _ => recommended.clone()
                }
            }
            Severity::Critical => {
                // Critical severity: Full escalation
                recommended.clone()
            }
        }
    }

    /// Stop the monitoring loop
    #[allow(dead_code)]
    pub fn stop(&mut self) {
        self.running = false;
        info!("Stop signal received");
    }
}
