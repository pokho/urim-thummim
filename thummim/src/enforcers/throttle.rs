//! Resource Throttling Enforcer
//!
//! Reduces container resources via cgroups v2

use anyhow::Result;
use tracing::{info, warn};

use super::{Enforcer, EnforcerAction, MonitorConfig};
use crate::monitor::Anomaly;

/// Throttles container resources
pub struct ThrottleEnforcer {
    config: MonitorConfig,
    cgroup_path: std::path::PathBuf,
}

impl ThrottleEnforcer {
    pub fn new(config: &MonitorConfig) -> Result<Self> {
        let cgroup_path = std::path::PathBuf::from("/sys/fs/cgroup");

        Ok(Self {
            config: config.clone(),
            cgroup_path,
        })
    }

    /// Set CPU quota (percentage of period)
    async fn set_cpu_quota(&self, container: &str, quota_percent: u32) -> Result<()> {
        info!(container = %container, quota = quota_percent, "Setting CPU quota");

        // Find container's cgroup
        let cgroup_dir = self.find_container_cgroup(container)?;

        // cgroups v2: cpu.max = "quota period"
        // quota = period * quota_percent / 100
        let period = 100000; // 100ms
        let quota = (period as u64 * quota_percent as u64 / 100) as i64;

        let cpu_max_path = cgroup_dir.join("cpu.max");
        let content = format!("{} {}", quota, period);

        // Write to cgroup (requires appropriate permissions)
        match std::fs::write(&cpu_max_path, &content) {
            Ok(_) => info!("CPU quota set successfully"),
            Err(e) => warn!(error = %e, "Failed to set CPU quota - may need elevated permissions"),
        }

        Ok(())
    }

    /// Set memory limit
    async fn set_memory_limit(&self, container: &str, limit_bytes: u64) -> Result<()> {
        info!(container = %container, limit = limit_bytes, "Setting memory limit");

        let cgroup_dir = self.find_container_cgroup(container)?;

        let memory_max_path = cgroup_dir.join("memory.max");
        std::fs::write(&memory_max_path, limit_bytes.to_string())?;

        Ok(())
    }

    /// Find container's cgroup directory
    fn find_container_cgroup(&self, container: &str) -> Result<std::path::PathBuf> {
        // For podman, cgroup is typically at:
        // /sys/fs/cgroup/machine.slice/libpod-<container-id>.scope/

        let base = &self.cgroup_path;

        // Try common locations
        let patterns = vec![
            format!("machine.slice/libpod-{}.scope", container),
            format!("libpod_parent/libpod-{}.scope", container),
            format!("pod_{}", container),
        ];

        for pattern in patterns {
            let path = base.join(&pattern);
            if path.exists() {
                return Ok(path);
            }
        }

        // Fallback: search for container ID
        if let Ok(entries) = std::fs::read_dir(base.join("machine.slice")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains(container) || name.starts_with("libpod-") {
                    return Ok(entry.path());
                }
            }
        }

        anyhow::bail!("Could not find cgroup for container: {}", container)
    }
}

#[async_trait::async_trait]
impl Enforcer for ThrottleEnforcer {
    fn name(&self) -> &str {
        "throttle"
    }

    fn can_handle(&self, action: &EnforcerAction) -> bool {
        matches!(action, EnforcerAction::Throttle(_))
    }

    async fn enforce(&self, anomaly: &Anomaly) -> Result<()> {
        let container = self.config.target_container.as_deref().unwrap_or("urim");

        if let EnforcerAction::Throttle(percent) = anomaly.recommended_action {
            self.set_cpu_quota(container, percent).await?;

            // Also reduce memory if throttling significantly
            if percent < 50 {
                self.set_memory_limit(container, 4 * 1024 * 1024 * 1024).await?; // 4GB
            }
        }

        Ok(())
    }

    fn description(&self) -> &str {
        "Reduces container resources via cgroups v2"
    }
}
