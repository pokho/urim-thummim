//! Container Freeze Enforcer
//!
//! Freezes container execution via cgroups freezer

use anyhow::Result;
use tracing::{info, warn};

use super::{Enforcer, EnforcerAction, MonitorConfig};
use crate::monitor::Anomaly;

/// Freezes container execution
pub struct FreezeEnforcer {
    config: MonitorConfig,
    cgroup_path: std::path::PathBuf,
}

impl FreezeEnforcer {
    pub fn new(config: &MonitorConfig) -> Result<Self> {
        let cgroup_path = std::path::PathBuf::from("/sys/fs/cgroup");

        Ok(Self {
            config: config.clone(),
            cgroup_path,
        })
    }

    /// Freeze container via podman
    async fn freeze_container(&self, container: &str) -> Result<()> {
        info!(container = %container, "Freezing container");

        let output = tokio::process::Command::new("podman")
            .args(["freeze", container])
            .output()
            .await;

        match output {
            Ok(o) if o.status.success() => {
                info!("Container frozen successfully");
                return Ok(());
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                warn!(stderr = %stderr, "Podman freeze failed, trying cgroup");
            }
            Err(e) => {
                warn!(error = %e, "Failed to execute podman freeze");
            }
        }

        // Fallback: use cgroup freezer
        self.freeze_via_cgroup(container).await
    }

    /// Freeze via cgroups v2 freezer
    async fn freeze_via_cgroup(&self, container: &str) -> Result<()> {
        info!(container = %container, "Freezing via cgroup");

        // Find container's cgroup
        let cgroup_dir = self.find_container_cgroup(container)?;
        let freezer_path = cgroup_dir.join("cgroup.freeze");

        if freezer_path.exists() {
            std::fs::write(&freezer_path, "1")?;
            info!("Container frozen via cgroup");
            Ok(())
        } else {
            anyhow::bail!("cgroup freezer not available")
        }
    }

    /// Find container's cgroup directory
    fn find_container_cgroup(&self, container: &str) -> Result<std::path::PathBuf> {
        let base = &self.cgroup_path;

        let patterns = vec![
            format!("machine.slice/libpod-{}.scope", container),
            format!("libpod_parent/libpod-{}.scope", container),
        ];

        for pattern in patterns {
            let path = base.join(&pattern);
            if path.exists() {
                return Ok(path);
            }
        }

        anyhow::bail!("Could not find cgroup for container: {}", container)
    }

    /// Unfreeze container (for recovery)
    #[allow(dead_code)]
    pub async fn unfreeze(&self, container: &str) -> Result<()> {
        info!(container = %container, "Unfreezing container");

        let output = tokio::process::Command::new("podman")
            .args(["unfreeze", container])
            .output()
            .await?;

        if !output.status.success() {
            // Try cgroup
            let cgroup_dir = self.find_container_cgroup(container)?;
            let freezer_path = cgroup_dir.join("cgroup.freeze");
            std::fs::write(&freezer_path, "0")?;
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl Enforcer for FreezeEnforcer {
    fn name(&self) -> &str {
        "freeze"
    }

    fn can_handle(&self, action: &EnforcerAction) -> bool {
        matches!(action, EnforcerAction::Freeze)
    }

    async fn enforce(&self, _anomaly: &Anomaly) -> Result<()> {
        let container = self.config.target_container.as_deref().unwrap_or("urim");
        self.freeze_container(container).await
    }

    fn description(&self) -> &str {
        "Freezes container execution via podman or cgroups"
    }
}
