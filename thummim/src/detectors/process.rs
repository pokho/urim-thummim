//! Process Anomaly Detection
//!
//! Detects unexpected processes, fork bombs, and suspicious binary execution

use anyhow::Result;
use serde::{Serialize, Deserialize};
use tracing::debug;

use super::{Detector, DetectorResult, load_config, create_anomaly};
use crate::monitor::{MonitorConfig, Severity};
use crate::enforcers::EnforcerAction;

/// Process information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub user: String,
}

/// Process detector configuration
#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct ProcessConfig {
    /// Maximum allowed PIDs
    pub max_pids: u32,
    /// Fork bomb threshold (new processes per second)
    pub fork_threshold: u32,
    /// Blocked binary names
    pub blocked_binaries: Vec<String>,
    /// Monitored binary patterns
    pub monitored_patterns: Vec<MonitoredPattern>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MonitoredPattern {
    pub binary: String,
    pub patterns: Vec<String>,
}

/// Process anomaly detector
#[allow(dead_code)]
pub struct ProcessDetector {
    config: ProcessConfig,
    monitor_config: MonitorConfig,
    last_process_count: u32,
    process_history: Vec<u32>,
}

impl ProcessDetector {
    #[allow(dead_code)]
    pub fn new(monitor_config: &MonitorConfig) -> Result<Self> {
        let config = load_config(&monitor_config.config_dir, "rules")
            .ok()
            .and_then(|v| v.get("process").cloned())
            .map(|v| serde_yaml::from_value(v))
            .transpose()?
            .unwrap_or_else(|| ProcessConfig {
                max_pids: 500,
                fork_threshold: 50,
                blocked_binaries: vec![
                    "nc".to_string(), "ncat".to_string(), "wget".to_string(),
                    "ssh".to_string(), "scp".to_string(), "rsync".to_string(),
                    "sudo".to_string(), "su".to_string(), "chroot".to_string(),
                    "docker".to_string(), "podman".to_string(),
                ],
                monitored_patterns: vec![
                    MonitoredPattern {
                        binary: "bash".to_string(),
                        patterns: vec!["-i".to_string(), "-c.*curl.*|".to_string()],
                    },
                    MonitoredPattern {
                        binary: "python3".to_string(),
                        patterns: vec!["-c.*exec\\(".to_string(), "-c.*eval\\(".to_string()],
                    },
                ],
            });

        Ok(Self {
            config,
            monitor_config: monitor_config.clone(),
            last_process_count: 0,
            process_history: Vec::with_capacity(60),
        })
    }

    /// Get current process list (simulated - would use procfs in production)
    fn get_processes(&self) -> Result<Vec<ProcessInfo>> {
        // In production, this would read from /proc
        // For now, return empty vec (will be populated via audit log)
        Ok(Vec::new())
    }

    /// Check for blocked binaries
    fn check_blocked_binary(&self, proc_info: &ProcessInfo) -> Option<DetectorResult> {
        for blocked in &self.config.blocked_binaries {
            if proc_info.name == *blocked || proc_info.cmdline.starts_with(&format!("{}/", blocked)) {
                return Some(create_anomaly(
                    "process",
                    Severity::Critical,
                    &format!("Blocked binary executed: {}", proc_info.name),
                    serde_json::to_value(proc_info).unwrap_or_default(),
                    EnforcerAction::KillProcess(proc_info.pid),
                ));
            }
        }
        None
    }

    /// Check for fork bombs
    #[allow(dead_code)]
    fn check_fork_bomb(&mut self, current_count: u32) -> Option<DetectorResult> {
        let fork_rate = if self.last_process_count > 0 {
            current_count.saturating_sub(self.last_process_count)
        } else {
            0
        };

        self.process_history.push(fork_rate);
        if self.process_history.len() > 5 {
            self.process_history.remove(0);
        }

        // Check if fork rate is sustained
        let avg_rate: u32 = self.process_history.iter().sum::<u32>()
            / self.process_history.len().max(1) as u32;

        self.last_process_count = current_count;

        if avg_rate > self.config.fork_threshold {
            return Some(create_anomaly(
                "process",
                Severity::Critical,
                &format!("Fork bomb detected: avg {} processes/sec", avg_rate),
                serde_json::json!({
                    "fork_rate": avg_rate,
                    "threshold": self.config.fork_threshold,
                    "current_count": current_count,
                }),
                EnforcerAction::Freeze,
            ));
        }

        None
    }

    /// Check for monitored patterns (potential injection)
    fn check_monitored_patterns(&self, proc_info: &ProcessInfo) -> Option<DetectorResult> {
        for pattern in &self.config.monitored_patterns {
            if proc_info.name == pattern.binary {
                for p in &pattern.patterns {
                    let re = regex::Regex::new(p).ok()?;
                    if re.is_match(&proc_info.cmdline) {
                        return Some(create_anomaly(
                            "process",
                            Severity::High,
                            &format!("Suspicious command pattern in {}", proc_info.name),
                            serde_json::to_value(proc_info).unwrap_or_default(),
                            EnforcerAction::KillProcess(proc_info.pid),
                        ));
                    }
                }
            }
        }
        None
    }
}

#[async_trait::async_trait]
impl Detector for ProcessDetector {
    fn name(&self) -> &str {
        "process"
    }

    fn description(&self) -> &str {
        "Detects unexpected processes, fork bombs, and blocked binary execution"
    }

    async fn detect(&self) -> Result<Vec<DetectorResult>> {
        let mut results = Vec::new();

        // Read from audit log for process events
        let audit_log = self.monitor_config.audit_dir.join("urim.log");
        if audit_log.exists() {
            // In production, parse recent entries from audit log
            debug!("Reading audit log for process events");
        }

        // Check process count via procfs
        // This is a simplified version - production would read /proc
        if let Ok(processes) = self.get_processes() {
            // Check each process
            for proc_info in &processes {
                if let Some(result) = self.check_blocked_binary(proc_info) {
                    results.push(result);
                }
                if let Some(result) = self.check_monitored_patterns(proc_info) {
                    results.push(result);
                }
            }

            // Check for fork bombs
            // (This would need mutable self in production)
        }

        Ok(results)
    }
}
