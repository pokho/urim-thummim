//! Forensic Snapshot Enforcer
//!
//! Creates filesystem snapshot for forensic analysis

use anyhow::Result;
use std::path::PathBuf;
use tracing::{info, warn};

use super::{Enforcer, EnforcerAction, MonitorConfig};
use crate::monitor::Anomaly;

/// Creates forensic snapshots
pub struct SnapshotEnforcer {
    config: MonitorConfig,
    snapshot_dir: PathBuf,
}

impl SnapshotEnforcer {
    pub fn new(config: &MonitorConfig) -> Result<Self> {
        let snapshot_dir = config.audit_dir.join("snapshots");
        std::fs::create_dir_all(&snapshot_dir)?;

        Ok(Self {
            config: config.clone(),
            snapshot_dir,
        })
    }

    /// Create container image snapshot via podman commit
    async fn commit_container(&self, container: &str) -> Result<String> {
        let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        let image_name = format!("urim-forensic-{}", timestamp);

        info!(container = %container, image = %image_name, "Creating container commit");

        let output = tokio::process::Command::new("podman")
            .args([
                "commit",
                "--message", &format!("Forensic snapshot from Thummim"),
                container,
                &image_name,
            ])
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!(stderr = %stderr, "Failed to commit container");
            anyhow::bail!("Failed to commit container: {}", stderr);
        }

        Ok(image_name)
    }

    /// Export container filesystem as tar
    #[allow(dead_code)]
    async fn export_filesystem(&self, container: &str, output_path: &PathBuf) -> Result<()> {
        info!(container = %container, output = ?output_path, "Exporting filesystem");

        let output = tokio::process::Command::new("podman")
            .args([
                "export",
                container,
            ])
            .output()
            .await?;

        if !output.status.success() {
            anyhow::bail!("Failed to export container filesystem");
        }

        // Compress and save
        let compressed_path = output_path.with_extension("tar.gz");
        let mut encoder = flate2::write::GzEncoder::new(
            std::fs::File::create(&compressed_path)?,
            flate2::Compression::default(),
        );
        use std::io::Write;
        encoder.write_all(&output.stdout)?;

        info!(path = ?compressed_path, "Filesystem exported");
        Ok(())
    }

    /// Collect process information
    async fn collect_process_info(&self, container: &str) -> Result<serde_json::Value> {
        let output = tokio::process::Command::new("podman")
            .args(["top", container])
            .output()
            .await?;

        let top_output = String::from_utf8_lossy(&output.stdout).to_string();

        Ok(serde_json::json!({
            "top": top_output,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        }))
    }

    /// Collect network connections
    async fn collect_network_info(&self, container: &str) -> Result<serde_json::Value> {
        let output = tokio::process::Command::new("podman")
            .args(["exec", container, "netstat", "-tulpn"])
            .output()
            .await;

        let netstat = match output {
            Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
            Err(_) => "netstat not available".to_string(),
        };

        Ok(serde_json::json!({
            "connections": netstat,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        }))
    }

    /// Create complete forensic snapshot
    async fn create_snapshot(&self, anomaly: &Anomaly) -> Result<PathBuf> {
        let container = self.config.target_container.as_deref().unwrap_or("urim");
        let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        let snapshot_name = format!("snapshot_{}", timestamp);
        let snapshot_path = self.snapshot_dir.join(&snapshot_name);

        std::fs::create_dir_all(&snapshot_path)?;

        info!(snapshot = ?snapshot_path, "Creating forensic snapshot");

        // 1. Commit container image
        if let Ok(image_name) = self.commit_container(container).await {
            std::fs::write(
                snapshot_path.join("image_name.txt"),
                &image_name,
            )?;
        }

        // 2. Export filesystem (optional, large)
        // self.export_filesystem(container, &snapshot_path.join("filesystem.tar")).await?;

        // 3. Collect process info
        if let Ok(processes) = self.collect_process_info(container).await {
            std::fs::write(
                snapshot_path.join("processes.json"),
                serde_json::to_string_pretty(&processes)?,
            )?;
        }

        // 4. Collect network info
        if let Ok(network) = self.collect_network_info(container).await {
            std::fs::write(
                snapshot_path.join("network.json"),
                serde_json::to_string_pretty(&network)?,
            )?;
        }

        // 5. Save anomaly details
        std::fs::write(
            snapshot_path.join("anomaly.json"),
            serde_json::to_string_pretty(&anomaly)?,
        )?;

        // 6. Copy audit logs
        let audit_log = self.config.audit_dir.join("urim.log");
        if audit_log.exists() {
            std::fs::copy(&audit_log, snapshot_path.join("audit.log"))?;
        }

        // 7. Create manifest
        let manifest = serde_json::json!({
            "snapshot_name": snapshot_name,
            "created_at": chrono::Utc::now().to_rfc3339(),
            "container": container,
            "trigger": anomaly.detector,
            "severity": format!("{:?}", anomaly.severity),
        });
        std::fs::write(
            snapshot_path.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        info!(path = ?snapshot_path, "Forensic snapshot complete");
        Ok(snapshot_path)
    }
}

#[async_trait::async_trait]
impl Enforcer for SnapshotEnforcer {
    fn name(&self) -> &str {
        "snapshot"
    }

    fn can_handle(&self, action: &EnforcerAction) -> bool {
        matches!(action, EnforcerAction::Snapshot)
    }

    async fn enforce(&self, anomaly: &Anomaly) -> Result<()> {
        self.create_snapshot(anomaly).await?;
        Ok(())
    }

    fn description(&self) -> &str {
        "Creates forensic snapshot for analysis"
    }
}
