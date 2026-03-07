//! API Request Handlers
//!
//! Implements handlers for all dashboard API endpoints.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tokio::process::Command;
use tracing::{error, info, warn};
use warp::{http::StatusCode, reply, Rejection, Reply};

/// Container status response
#[derive(Debug, Serialize, Deserialize)]
pub struct ContainerStatusResponse {
    pub running: bool,
    pub status: String,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub memory_bytes: u64,
    pub process_count: u32,
}

/// Thummim status
#[derive(Debug, Serialize, Deserialize)]
pub struct ThummimStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub uptime_secs: Option<u64>,
}

/// Combined status response
#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub container: ContainerStatusResponse,
    pub thummim: ThummimStatus,
}

/// Audit log entry
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuditLogEntry {
    pub timestamp: String,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub detector: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

/// Network whitelist entry
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct NetworkWhitelistEntry {
    pub domain: String,
    pub ports: Vec<u16>,
    pub reason: String,
}

/// Network config response
#[derive(Debug, Serialize, Deserialize)]
pub struct NetworkConfigResponse {
    pub allowed: HashMap<String, Vec<NetworkWhitelistEntry>>,
}

/// Generic API response
#[derive(Debug, Serialize)]
pub struct ApiResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Network update request
#[derive(Debug, Deserialize)]
pub struct NetworkUpdateRequest {
    pub category: String,
    pub entry: NetworkWhitelistEntry,
}

/// Network remove request
#[derive(Debug, Deserialize)]
pub struct NetworkRemoveRequest {
    pub category: String,
    pub domain: String,
}

/// Helper to create a JSON response with status code
fn json_response<T: Serialize>(data: &T, status: StatusCode) -> Box<dyn Reply> {
    Box::new(reply::with_status(reply::json(data), status))
}

/// Get combined status
pub async fn get_status() -> Result<Box<dyn Reply>, Rejection> {
    let container_status = get_container_status().await;
    let thummim_status = get_thummim_status().await;

    let response = StatusResponse {
        container: container_status,
        thummim: thummim_status,
    };

    Ok(json_response(&response, StatusCode::OK))
}

/// Get container status
async fn get_container_status() -> ContainerStatusResponse {
    let inspect_output = Command::new("podman")
        .args(["inspect", "-f", "{{.State.Status}}", "urim"])
        .output()
        .await;

    let (running, status) = match inspect_output {
        Ok(output) if output.status.success() => {
            let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let is_running = s == "running";
            (is_running, s)
        }
        _ => (false, "not_found".to_string()),
    };

    // Get resource stats if running
    let (cpu_percent, memory_percent, memory_bytes, process_count) = if running {
        let stats_output = Command::new("podman")
            .args([
                "stats",
                "--no-stream",
                "--format",
                "{{.CPUPerc}}|{{.MemPerc}}|{{.MemUsage}}",
                "urim",
            ])
            .output()
            .await;

        match stats_output {
            Ok(output) if output.status.success() => {
                let stats_str = String::from_utf8_lossy(&output.stdout);
                let parts: Vec<&str> = stats_str.trim().split('|').collect();

                let cpu = parts
                    .first()
                    .and_then(|s| s.trim().trim_end_matches('%').parse::<f64>().ok())
                    .unwrap_or(0.0);

                let mem_pct = parts
                    .get(1)
                    .and_then(|s| s.trim().trim_end_matches('%').parse::<f64>().ok())
                    .unwrap_or(0.0);

                // Parse memory usage like "100MiB / 8GiB"
                let mem_bytes = parts
                    .get(2)
                    .and_then(|s| parse_memory_bytes(s.trim()))
                    .unwrap_or(0);

                // Get process count
                let proc_count = get_process_count().await;

                (cpu, mem_pct, mem_bytes, proc_count)
            }
            _ => (0.0, 0.0, 0, 0),
        }
    } else {
        (0.0, 0.0, 0, 0)
    };

    ContainerStatusResponse {
        running,
        status,
        cpu_percent,
        memory_percent,
        memory_bytes,
        process_count,
    }
}

/// Parse memory string like "100MiB / 8GiB" to bytes
fn parse_memory_bytes(s: &str) -> Option<u64> {
    let used = s.split('/').next()?.trim();
    let num_str: String = used.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let num: f64 = num_str.parse().ok()?;

    let unit = used.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.' || c == ' ');

    let multiplier = match unit.to_lowercase().as_str() {
        s if s.starts_with("ki") || s.starts_with("k") => 1024.0,
        s if s.starts_with("mi") || s.starts_with("m") && !s.contains("b") => 1024.0 * 1024.0,
        s if s.starts_with("gi") || s.starts_with("g") => 1024.0 * 1024.0 * 1024.0,
        s if s.starts_with("ti") || s.starts_with("t") => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };

    Some((num * multiplier) as u64)
}

/// Get process count from container
async fn get_process_count() -> u32 {
    let output = Command::new("podman")
        .args(["top", "urim"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => {
            // Count lines minus header
            let stdout = String::from_utf8_lossy(&o.stdout);
            stdout.lines().count().saturating_sub(1) as u32
        }
        _ => 0,
    }
}

/// Get Thummim daemon status
async fn get_thummim_status() -> ThummimStatus {
    let pid_file = Path::new("/tmp/thummim.pid");
    let alt_pid_file = Path::new("../shared/control/thummim.pid");

    let pid_content = fs::read_to_string(pid_file)
        .or_else(|_| fs::read_to_string(alt_pid_file))
        .ok();

    if let Some(pid_str) = pid_content {
        let pid = pid_str.trim().parse::<u32>().ok();
        let running = pid
            .and_then(|p| {
                let proc_path = format!("/proc/{}", p);
                Some(Path::new(&proc_path).exists())
            })
            .unwrap_or(false);

        // Try to get uptime from /proc
        let uptime_secs = if running {
            pid.and_then(|p| {
                let stat_path = format!("/proc/{}/stat", p);
                fs::read_to_string(stat_path).ok().and_then(|stat| {
                    // The 22nd field is starttime in clock ticks
                    let fields: Vec<&str> = stat.split_whitespace().collect();
                    fields
                        .get(21)
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|_ticks| {
                            // Simplified - would need to calculate from boot time
                            0
                        })
                })
            })
        } else {
            None
        };

        ThummimStatus {
            running,
            pid,
            uptime_secs,
        }
    } else {
        ThummimStatus {
            running: false,
            pid: None,
            uptime_secs: None,
        }
    }
}

/// Get recent audit logs
pub async fn get_logs() -> Result<Box<dyn Reply>, Rejection> {
    let audit_paths = [
        "../shared/audit/urim.log",
        "../shared/audit/enforcement.log",
        "shared/audit/urim.log",
        "shared/audit/enforcement.log",
    ];

    let mut entries: Vec<AuditLogEntry> = Vec::new();

    for path in &audit_paths {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines().rev().take(50) {
                if let Ok(mut entry) = serde_json::from_str::<AuditLogEntry>(line) {
                    // Try to extract common fields from data if not present
                    if entry.message.is_none() {
                        if let Some(ref data) = entry.data {
                            entry.message = data
                                .get("message")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                        }
                    }
                    entries.push(entry);
                } else {
                    // Try parsing as a simpler format
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(line) {
                        let entry = AuditLogEntry {
                            timestamp: json
                                .get("timestamp")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            event_type: json.get("type").and_then(|v| v.as_str()).map(|s| s.to_string()),
                            severity: json
                                .get("severity")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string()),
                            detector: json
                                .get("detector")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string()),
                            message: json
                                .get("message")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string()),
                            data: Some(json),
                        };
                        entries.push(entry);
                    }
                }
            }
        }
    }

    // Sort by timestamp (newest first) and limit
    entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    entries.truncate(100);

    Ok(json_response(&entries, StatusCode::OK))
}

/// Start container
pub async fn container_start() -> Result<Box<dyn Reply>, Rejection> {
    info!("Starting container urim");

    let output = Command::new("podman")
        .args(["start", "urim"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => Ok(json_response(
            &ApiResponse {
                status: "started".to_string(),
                message: None,
            },
            StatusCode::OK,
        )),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            error!("Failed to start container: {}", stderr);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(stderr.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
        Err(e) => {
            error!("Failed to execute podman: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(e.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}

/// Stop container
pub async fn container_stop() -> Result<Box<dyn Reply>, Rejection> {
    info!("Stopping container urim");

    let output = Command::new("podman")
        .args(["stop", "-t", "5", "urim"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => Ok(json_response(
            &ApiResponse {
                status: "stopped".to_string(),
                message: None,
            },
            StatusCode::OK,
        )),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            // It's ok if container is already stopped
            if stderr.contains("no such container") || stderr.contains("is not running") {
                Ok(json_response(
                    &ApiResponse {
                        status: "stopped".to_string(),
                        message: Some("Container was not running".to_string()),
                    },
                    StatusCode::OK,
                ))
            } else {
                error!("Failed to stop container: {}", stderr);
                Ok(json_response(
                    &ApiResponse {
                        status: "error".to_string(),
                        message: Some(stderr.to_string()),
                    },
                    StatusCode::INTERNAL_SERVER_ERROR,
                ))
            }
        }
        Err(e) => {
            error!("Failed to execute podman: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(e.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}

/// Freeze container
pub async fn container_freeze() -> Result<Box<dyn Reply>, Rejection> {
    info!("Freezing container urim");

    let output = Command::new("podman")
        .args(["pause", "urim"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => Ok(json_response(
            &ApiResponse {
                status: "frozen".to_string(),
                message: None,
            },
            StatusCode::OK,
        )),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            error!("Failed to freeze container: {}", stderr);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(stderr.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
        Err(e) => {
            error!("Failed to execute podman: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(e.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}

/// Unfreeze container
pub async fn container_unfreeze() -> Result<Box<dyn Reply>, Rejection> {
    info!("Unfreezing container urim");

    let output = Command::new("podman")
        .args(["unpause", "urim"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => Ok(json_response(
            &ApiResponse {
                status: "running".to_string(),
                message: None,
            },
            StatusCode::OK,
        )),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            error!("Failed to unfreeze container: {}", stderr);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(stderr.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
        Err(e) => {
            error!("Failed to execute podman: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(e.to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}

/// Get network whitelist configuration
pub async fn get_network_config() -> Result<Box<dyn Reply>, Rejection> {
    let config_path = "../urim/config/network-whitelist.json";
    let alt_path = "urim/config/network-whitelist.json";

    let content = fs::read_to_string(config_path)
        .or_else(|_| fs::read_to_string(alt_path));

    match content {
        Ok(c) => {
            // Parse and reformat for API
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&c) {
                let mut allowed: HashMap<String, Vec<NetworkWhitelistEntry>> = HashMap::new();

                if let Some(allowed_obj) = json.get("allowed") {
                    if let Some(obj) = allowed_obj.as_object() {
                        for (category, entries) in obj {
                            if let Some(arr) = entries.as_array() {
                                let entry_list: Vec<NetworkWhitelistEntry> = arr
                                    .iter()
                                    .filter_map(|e| {
                                        Some(NetworkWhitelistEntry {
                                            domain: e.get("domain")?.as_str()?.to_string(),
                                            ports: e
                                                .get("ports")?
                                                .as_array()?
                                                .iter()
                                                .filter_map(|p| p.as_u64().map(|n| n as u16))
                                                .collect(),
                                            reason: e
                                                .get("reason")
                                                .and_then(|r| r.as_str())
                                                .unwrap_or("")
                                                .to_string(),
                                        })
                                    })
                                    .collect();
                                allowed.insert(category.clone(), entry_list);
                            }
                        }
                    }
                }

                Ok(json_response(&NetworkConfigResponse { allowed }, StatusCode::OK))
            } else {
                Ok(json_response(
                    &ApiResponse {
                        status: "error".to_string(),
                        message: Some("Failed to parse config".to_string()),
                    },
                    StatusCode::INTERNAL_SERVER_ERROR,
                ))
            }
        }
        Err(e) => {
            warn!("Failed to read network config: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(format!("Failed to read config: {}", e)),
                },
                StatusCode::NOT_FOUND,
            ))
        }
    }
}

/// Add domain to network whitelist
pub async fn add_network_entry(body: NetworkUpdateRequest) -> Result<Box<dyn Reply>, Rejection> {
    info!(
        "Adding network entry: {} -> {}",
        body.category, body.entry.domain
    );

    let config_path = "../urim/config/network-whitelist.json";
    let alt_path = "urim/config/network-whitelist.json";

    let config_path = if Path::new(config_path).exists() {
        config_path
    } else {
        alt_path
    };

    let content = fs::read_to_string(config_path);
    match content {
        Ok(c) => {
            if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&c) {
                // Add the new entry
                if let Some(allowed) = json.get_mut("allowed") {
                    if let Some(allowed_obj) = allowed.as_object() {
                        if let Some(category_entries) = allowed_obj.get(&body.category) {
                            if let Some(arr) = category_entries.as_array() {
                                let mut entries = arr.clone();
                                entries.push(serde_json::to_value(&body.entry).unwrap());
                                if let Some(allowed_mut) = json.get_mut("allowed") {
                                    if let Some(allowed_obj) = allowed_mut.as_object_mut() {
                                        allowed_obj.insert(body.category.clone(), entries.into());
                                    }
                                }
                            }
                        } else {
                            // Category doesn't exist, create it
                            if let Some(allowed_mut) = json.get_mut("allowed") {
                                if let Some(allowed_obj) = allowed_mut.as_object_mut() {
                                    allowed_obj.insert(
                                        body.category.clone(),
                                        vec![serde_json::to_value(&body.entry).unwrap()].into(),
                                    );
                                }
                            }
                        }
                    }
                }

                // Write back
                let output = serde_json::to_string_pretty(&json);
                match output {
                    Ok(o) => {
                        if let Err(e) = fs::write(config_path, o) {
                            error!("Failed to write config: {}", e);
                            return Ok(json_response(
                                &ApiResponse {
                                    status: "error".to_string(),
                                    message: Some(format!("Failed to write: {}", e)),
                                },
                                StatusCode::INTERNAL_SERVER_ERROR,
                            ));
                        }
                        Ok(json_response(
                            &ApiResponse {
                                status: "added".to_string(),
                                message: None,
                            },
                            StatusCode::OK,
                        ))
                    }
                    Err(e) => {
                        error!("Failed to serialize config: {}", e);
                        Ok(json_response(
                            &ApiResponse {
                                status: "error".to_string(),
                                message: Some(format!("Failed to serialize: {}", e)),
                            },
                            StatusCode::INTERNAL_SERVER_ERROR,
                        ))
                    }
                }
            } else {
                Ok(json_response(
                    &ApiResponse {
                        status: "error".to_string(),
                        message: Some("Failed to parse config".to_string()),
                    },
                    StatusCode::INTERNAL_SERVER_ERROR,
                ))
            }
        }
        Err(e) => {
            error!("Failed to read config: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(format!("Failed to read: {}", e)),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}

/// Remove domain from network whitelist
pub async fn remove_network_entry(body: NetworkRemoveRequest) -> Result<Box<dyn Reply>, Rejection> {
    info!(
        "Removing network entry: {} -> {}",
        body.category, body.domain
    );

    let config_path = "../urim/config/network-whitelist.json";
    let alt_path = "urim/config/network-whitelist.json";

    let config_path = if Path::new(config_path).exists() {
        config_path
    } else {
        alt_path
    };

    let content = fs::read_to_string(config_path);
    match content {
        Ok(c) => {
            if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&c) {
                // Remove the entry
                if let Some(allowed) = json.get_mut("allowed") {
                    if let Some(allowed_obj) = allowed.as_object_mut() {
                        if let Some(category_entries) = allowed_obj.get_mut(&body.category) {
                            if let Some(arr) = category_entries.as_array_mut() {
                                arr.retain(|e| {
                                    e.get("domain")
                                        .and_then(|d| d.as_str())
                                        .map(|d| d != body.domain)
                                        .unwrap_or(true)
                                });
                            }
                        }
                    }
                }

                // Write back
                let output = serde_json::to_string_pretty(&json);
                match output {
                    Ok(o) => {
                        if let Err(e) = fs::write(config_path, o) {
                            error!("Failed to write config: {}", e);
                            return Ok(json_response(
                                &ApiResponse {
                                    status: "error".to_string(),
                                    message: Some(format!("Failed to write: {}", e)),
                                },
                                StatusCode::INTERNAL_SERVER_ERROR,
                            ));
                        }
                        Ok(json_response(
                            &ApiResponse {
                                status: "removed".to_string(),
                                message: None,
                            },
                            StatusCode::OK,
                        ))
                    }
                    Err(e) => {
                        error!("Failed to serialize config: {}", e);
                        Ok(json_response(
                            &ApiResponse {
                                status: "error".to_string(),
                                message: Some(format!("Failed to serialize: {}", e)),
                            },
                            StatusCode::INTERNAL_SERVER_ERROR,
                        ))
                    }
                }
            } else {
                Ok(json_response(
                    &ApiResponse {
                        status: "error".to_string(),
                        message: Some("Failed to parse config".to_string()),
                    },
                    StatusCode::INTERNAL_SERVER_ERROR,
                ))
            }
        }
        Err(e) => {
            error!("Failed to read config: {}", e);
            Ok(json_response(
                &ApiResponse {
                    status: "error".to_string(),
                    message: Some(format!("Failed to read: {}", e)),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}
