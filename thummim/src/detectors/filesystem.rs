//! Filesystem Change Detection
//!
//! Detects unauthorized writes, file tampering, and sensitive file access

use anyhow::Result;
use serde::{Serialize, Deserialize};
use std::path::PathBuf;
use tracing::debug;

use super::{Detector, DetectorResult, load_config, create_anomaly};
use crate::monitor::{MonitorConfig, Severity};
use crate::enforcers::EnforcerAction;

/// File change event
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct FileEvent {
    pub path: String,
    pub event_type: String,
    pub timestamp: String,
}

/// Filesystem detector configuration
#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct FilesystemConfig {
    /// Allowed write paths
    pub allowed_paths: Vec<String>,
    /// Protected paths (never allow writes)
    pub protected_paths: Vec<String>,
    /// File patterns that indicate compromise
    pub suspicious_patterns: Vec<String>,
    /// Maximum file size for writes
    pub max_file_size: u64,
}

/// Filesystem anomaly detector
#[allow(dead_code)]
pub struct FilesystemDetector {
    config: FilesystemConfig,
    monitor_config: MonitorConfig,
}

#[allow(dead_code)]
impl FilesystemDetector {
    pub fn new(monitor_config: &MonitorConfig) -> Result<Self> {
        let config = load_config(&monitor_config.config_dir, "rules")
            .ok()
            .and_then(|v| v.get("filesystem").cloned())
            .map(|v| serde_yaml::from_value(v))
            .transpose()?
            .unwrap_or_else(|| FilesystemConfig {
                allowed_paths: vec![
                    "/workspace".to_string(),
                    "/urim-thummim/audit".to_string(),
                    "/tmp".to_string(),
                ],
                protected_paths: vec![
                    "/etc/passwd".to_string(),
                    "/etc/shadow".to_string(),
                    "/root/.ssh".to_string(),
                    "/home".to_string(),
                    "/urim-thummim/config".to_string(),
                ],
                suspicious_patterns: vec![
                    r"\.ssh/".to_string(),
                    r"id_rsa".to_string(),
                    r"\.env".to_string(),
                    r"credentials".to_string(),
                    r"api.?key".to_string(),
                    r"secret".to_string(),
                ],
                max_file_size: 100 * 1024 * 1024, // 100 MB
            });

        Ok(Self {
            config,
            monitor_config: monitor_config.clone(),
        })
    }

    /// Check if path is allowed for writes
    fn is_path_allowed(&self, path: &str) -> bool {
        for allowed in &self.config.allowed_paths {
            if path.starts_with(allowed) {
                return true;
            }
        }
        false
    }

    /// Check if path is protected
    fn is_path_protected(&self, path: &str) -> bool {
        for protected in &self.config.protected_paths {
            if path.starts_with(protected) {
                return true;
            }
        }
        false
    }

    /// Check for suspicious file patterns
    fn check_suspicious_pattern(&self, path: &str) -> Option<DetectorResult> {
        for pattern in &self.config.suspicious_patterns {
            let re = regex::Regex::new(pattern).ok()?;
            if re.is_match(path) {
                return Some(create_anomaly(
                    "filesystem",
                    Severity::High,
                    &format!("Suspicious file pattern: {}", path),
                    serde_json::json!({
                        "path": path,
                        "matched_pattern": pattern,
                    }),
                    EnforcerAction::Freeze,
                ));
            }
        }
        None
    }

    /// Analyze a file event
    fn analyze_event(&self, event: &FileEvent) -> Vec<DetectorResult> {
        let mut results = Vec::new();

        // Check protected paths
        if self.is_path_protected(&event.path) {
            results.push(create_anomaly(
                "filesystem",
                Severity::Critical,
                &format!("Write to protected path: {}", event.path),
                serde_json::to_value(event).unwrap_or_default(),
                EnforcerAction::Freeze,
            ));
            return results;
        }

        // Check if write is outside allowed paths
        if event.event_type.contains("WRITE") || event.event_type.contains("CREATE") {
            if !self.is_path_allowed(&event.path) {
                results.push(create_anomaly(
                    "filesystem",
                    Severity::High,
                    &format!("Write outside allowed paths: {}", event.path),
                    serde_json::to_value(event).unwrap_or_default(),
                    EnforcerAction::Log,
                ));
            }
        }

        // Check suspicious patterns
        if let Some(result) = self.check_suspicious_pattern(&event.path) {
            results.push(result);
        }

        results
    }
}

#[async_trait::async_trait]
impl Detector for FilesystemDetector {
    fn name(&self) -> &str {
        "filesystem"
    }

    fn description(&self) -> &str {
        "Detects unauthorized writes, file tampering, and sensitive file access"
    }

    async fn detect(&self) -> Result<Vec<DetectorResult>> {
        let results = Vec::new();

        // Read audit log for filesystem events
        let audit_log = self.monitor_config.audit_dir.join("urim.log");
        if audit_log.exists() {
            debug!("Reading audit log for filesystem events");
            // In production, parse recent FILE_CHANGE events
        }

        // Check current filesystem state
        let workspace = PathBuf::from("/workspace");
        if workspace.exists() {
            // In production, would compare against baseline
            debug!("Checking workspace filesystem state");
        }

        Ok(results)
    }
}
