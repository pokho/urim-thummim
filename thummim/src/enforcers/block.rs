//! Network Blocking Enforcer
//!
//! Blocks network access via iptables/podman network disconnect

use anyhow::Result;
use tracing::{info, warn};

use super::{Enforcer, EnforcerAction, MonitorConfig};
use crate::monitor::Anomaly;

/// Blocks container network access
pub struct BlockEnforcer {
    config: MonitorConfig,
}

impl BlockEnforcer {
    pub fn new(config: &MonitorConfig) -> Result<Self> {
        Ok(Self {
            config: config.clone(),
        })
    }

    /// Disconnect container from network
    async fn disconnect_network(&self, container: &str) -> Result<()> {
        info!(container = %container, "Disconnecting from network");

        // Use podman to disconnect from all networks
        let output = tokio::process::Command::new("podman")
            .args(["network", "disconnect", "urim-net", container])
            .output()
            .await;

        match output {
            Ok(o) if o.status.success() => {
                info!("Network disconnected successfully");
                Ok(())
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                warn!(stderr = %stderr, "Failed to disconnect network");

                // Try iptables fallback
                self.block_via_iptables(container).await
            }
            Err(e) => {
                warn!(error = %e, "Failed to execute podman command");
                self.block_via_iptables(container).await
            }
        }
    }

    /// Block via iptables (requires elevated permissions)
    async fn block_via_iptables(&self, container: &str) -> Result<()> {
        info!(container = %container, "Attempting iptables block");

        // Get container IP
        let inspect_output = tokio::process::Command::new("podman")
            .args(["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container])
            .output()
            .await?;

        let ip = String::from_utf8_lossy(&inspect_output.stdout).trim().to_string();

        if ip.is_empty() {
            anyhow::bail!("Could not get container IP address");
        }

        // Block all outgoing traffic from container
        let _ = tokio::process::Command::new("iptables")
            .args(["-I", "FORWARD", "-s", &ip, "-j", "DROP"])
            .output()
            .await;

        let _ = tokio::process::Command::new("iptables")
            .args(["-I", "FORWARD", "-d", &ip, "-j", "DROP"])
            .output()
            .await;

        info!(ip = %ip, "iptables rules added");
        Ok(())
    }

    /// Reconnect network (for recovery)
    #[allow(dead_code)]
    async fn reconnect_network(&self, container: &str) -> Result<()> {
        info!(container = %container, "Reconnecting to network");

        tokio::process::Command::new("podman")
            .args(["network", "connect", "urim-net", container])
            .output()
            .await?;

        Ok(())
    }
}

#[async_trait::async_trait]
impl Enforcer for BlockEnforcer {
    fn name(&self) -> &str {
        "block"
    }

    fn can_handle(&self, action: &EnforcerAction) -> bool {
        matches!(action, EnforcerAction::BlockNetwork)
    }

    async fn enforce(&self, _anomaly: &Anomaly) -> Result<()> {
        let container = self.config.target_container.as_deref().unwrap_or("urim");
        self.disconnect_network(container).await
    }

    fn description(&self) -> &str {
        "Blocks container network access via podman or iptables"
    }
}
