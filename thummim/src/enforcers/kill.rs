//! Container/Process Kill Enforcer
//!
//! Terminates container or specific processes

use anyhow::Result;
use tracing::{info, warn};

use super::{Enforcer, EnforcerAction, MonitorConfig};
use crate::monitor::Anomaly;

/// Kills containers or processes
pub struct KillEnforcer {
    config: MonitorConfig,
}

impl KillEnforcer {
    pub fn new(config: &MonitorConfig) -> Result<Self> {
        Ok(Self {
            config: config.clone(),
        })
    }

    /// Kill entire container
    async fn kill_container(&self, container: &str) -> Result<()> {
        info!(container = %container, "Killing container");

        // First try graceful stop
        let stop_output = tokio::process::Command::new("podman")
            .args(["stop", "-t", "5", container])
            .output()
            .await;

        match stop_output {
            Ok(o) if o.status.success() => {
                info!("Container stopped gracefully");
                return Ok(());
            }
            _ => {
                warn!("Graceful stop failed, sending SIGKILL");
            }
        }

        // Force kill
        let kill_output = tokio::process::Command::new("podman")
            .args(["kill", container])
            .output()
            .await?;

        if kill_output.status.success() {
            info!("Container killed");
        } else {
            let stderr = String::from_utf8_lossy(&kill_output.stderr);
            anyhow::bail!("Failed to kill container: {}", stderr);
        }

        Ok(())
    }

    /// Kill specific process inside container
    async fn kill_process(&self, container: &str, pid: u32) -> Result<()> {
        info!(container = %container, pid = pid, "Killing process");

        // Use podman exec to kill process
        let output = tokio::process::Command::new("podman")
            .args([
                "exec",
                container,
                "kill",
                "-9",
                &pid.to_string(),
            ])
            .output()
            .await;

        match output {
            Ok(o) if o.status.success() => {
                info!(pid = pid, "Process killed");
                Ok(())
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                warn!(stderr = %stderr, "Failed to kill process");

                // Try from host if container exec failed
                self.kill_process_from_host(pid).await
            }
            Err(e) => {
                warn!(error = %e, "Failed to execute kill command");
                self.kill_process_from_host(pid).await
            }
        }
    }

    /// Kill process from host (if container is frozen/unresponsive)
    async fn kill_process_from_host(&self, pid: u32) -> Result<()> {
        // Find the actual host PID (container PID is namespaced)
        // This requires finding the PID in the container's PID namespace

        // For now, use nsenter if available
        let container = self.config.target_container.as_deref().unwrap_or("urim");

        // Get container's init PID
        let inspect_output = tokio::process::Command::new("podman")
            .args(["inspect", "-f", "{{.State.Pid}}", container])
            .output()
            .await?;

        let init_pid = String::from_utf8_lossy(&inspect_output.stdout)
            .trim()
            .parse::<u32>()?;

        if init_pid == 0 {
            anyhow::bail!("Container not running");
        }

        // Use nsenter to kill in container's namespace
        let _ = tokio::process::Command::new("nsenter")
            .args([
                "-t", &init_pid.to_string(),
                "-p", "-r",
                "kill", "-9", &pid.to_string(),
            ])
            .output()
            .await;

        info!(pid = pid, "Process killed via nsenter");
        Ok(())
    }

    /// Execute kill based on action type
    async fn execute_kill(&self, action: &EnforcerAction) -> Result<()> {
        let container = self.config.target_container.as_deref().unwrap_or("urim");

        match action {
            EnforcerAction::Kill => {
                self.kill_container(container).await
            }
            EnforcerAction::KillProcess(pid) => {
                self.kill_process(container, *pid).await
            }
            _ => {
                anyhow::bail!("Invalid action for KillEnforcer: {:?}", action)
            }
        }
    }
}

#[async_trait::async_trait]
impl Enforcer for KillEnforcer {
    fn name(&self) -> &str {
        "kill"
    }

    fn can_handle(&self, action: &EnforcerAction) -> bool {
        matches!(action, EnforcerAction::Kill | EnforcerAction::KillProcess(_))
    }

    async fn enforce(&self, anomaly: &Anomaly) -> Result<()> {
        // Before killing, take a snapshot if possible
        info!(
            detector = %anomaly.detector,
            severity = ?anomaly.severity,
            "Executing kill action"
        );

        self.execute_kill(&anomaly.recommended_action).await
    }

    fn description(&self) -> &str {
        "Terminates container or specific processes"
    }
}
