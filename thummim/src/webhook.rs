//! Webhook Support for External Alerting
//!
//! Sends alerts to external services when anomalies are detected.
//! Supports Slack, Discord, and generic webhooks.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// Webhook configuration
#[derive(Debug, Clone, Deserialize)]
pub struct WebhookConfig {
    /// Webhook URL
    pub url: String,
    /// Webhook type (slack, discord, generic)
    #[serde(default = "default_webhook_type")]
    pub webhook_type: WebhookType,
    /// Secret for signature verification (optional)
    pub secret: Option<String>,
    /// Minimum severity to trigger webhook
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    /// Timeout in seconds
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Whether webhook is enabled
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_webhook_type() -> WebhookType {
    WebhookType::Generic
}

fn default_min_severity() -> String {
    "high".to_string()
}

fn default_timeout() -> u64 {
    10
}

fn default_enabled() -> bool {
    true
}

/// Webhook type
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum WebhookType {
    Slack,
    Discord,
    Generic,
}

/// Webhook payload for alerts
#[derive(Debug, Clone, Serialize)]
pub struct AlertPayload {
    pub detector: String,
    pub severity: String,
    pub message: String,
    pub timestamp: String,
    pub details: serde_json::Value,
    pub container: String,
}

/// Slack-specific payload
#[derive(Debug, Clone, Serialize)]
struct SlackPayload {
    text: String,
    attachments: Vec<SlackAttachment>,
}

#[derive(Debug, Clone, Serialize)]
struct SlackAttachment {
    color: String,
    title: String,
    text: String,
    fields: Vec<SlackField>,
    footer: String,
    ts: i64,
}

#[derive(Debug, Clone, Serialize)]
struct SlackField {
    title: String,
    value: String,
    short: bool,
}

/// Discord-specific payload
#[derive(Debug, Clone, Serialize)]
struct DiscordPayload {
    content: String,
    embeds: Vec<DiscordEmbed>,
}

#[derive(Debug, Clone, Serialize)]
struct DiscordEmbed {
    title: String,
    description: String,
    color: u32,
    fields: Vec<DiscordField>,
    timestamp: String,
}

#[derive(Debug, Clone, Serialize)]
struct DiscordField {
    name: String,
    value: String,
    inline: bool,
}

/// Webhook sender
pub struct WebhookSender {
    config: WebhookConfig,
    client: reqwest::Client,
}

impl WebhookSender {
    /// Create a new webhook sender
    pub fn new(config: WebhookConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .build()?;

        Ok(Self { config, client })
    }

    /// Check if webhook should fire for given severity
    pub fn should_fire(&self, severity: &str) -> bool {
        if !self.config.enabled {
            return false;
        }

        let min_level = match self.config.min_severity.to_lowercase().as_str() {
            "low" => 0,
            "medium" => 1,
            "high" => 2,
            "critical" => 3,
            _ => 2,
        };

        let current_level = match severity.to_lowercase().as_str() {
            "low" => 0,
            "medium" => 1,
            "high" => 2,
            "critical" => 3,
            _ => 0,
        };

        current_level >= min_level
    }

    /// Send alert via webhook
    pub async fn send(&self, payload: &AlertPayload) -> Result<()> {
        if !self.should_fire(&payload.severity) {
            return Ok(());
        }

        match self.config.webhook_type {
            WebhookType::Slack => self.send_slack(payload).await,
            WebhookType::Discord => self.send_discord(payload).await,
            WebhookType::Generic => self.send_generic(payload).await,
        }
    }

    async fn send_slack(&self, payload: &AlertPayload) -> Result<()> {
        let color = match payload.severity.to_lowercase().as_str() {
            "low" => "#36a64f",
            "medium" => "#ff9800",
            "high" => "#ff5722",
            "critical" => "#d32f2f",
            _ => "#808080",
        };

        let slack_payload = SlackPayload {
            text: format!("🚨 Thummim Alert: {} severity anomaly detected", payload.severity),
            attachments: vec![SlackAttachment {
                color: color.to_string(),
                title: format!("{} Detector", payload.detector),
                text: payload.message.clone(),
                fields: vec![
                    SlackField {
                        title: "Detector".to_string(),
                        value: payload.detector.clone(),
                        short: true,
                    },
                    SlackField {
                        title: "Severity".to_string(),
                        value: payload.severity.clone(),
                        short: true,
                    },
                    SlackField {
                        title: "Container".to_string(),
                        value: payload.container.clone(),
                        short: true,
                    },
                    SlackField {
                        title: "Time".to_string(),
                        value: payload.timestamp.clone(),
                        short: true,
                    },
                ],
                footer: "Thummim Security Watchdog".to_string(),
                ts: chrono::Utc::now().timestamp(),
            }],
        };

        let response = self.client
            .post(&self.config.url)
            .json(&slack_payload)
            .send()
            .await?;

        if !response.status().is_success() {
            warn!(status = %response.status().as_u16(), "Slack webhook failed");
        } else {
            info!("Slack webhook sent successfully");
        }

        Ok(())
    }

    async fn send_discord(&self, payload: &AlertPayload) -> Result<()> {
        let color = match payload.severity.to_lowercase().as_str() {
            "low" => 0x36_a64f,
            "medium" => 0xFF_9800,
            "high" => 0xFF_5722,
            "critical" => 0xD3_2F2F,
            _ => 0x80_80_80,
        };

        let discord_payload = DiscordPayload {
            content: format!("🚨 **Thummim Alert**: {} severity anomaly detected", payload.severity),
            embeds: vec![DiscordEmbed {
                title: format!("{} Detector", payload.detector),
                description: payload.message.clone(),
                color,
                fields: vec![
                    DiscordField {
                        name: "Detector".to_string(),
                        value: payload.detector.clone(),
                        inline: true,
                    },
                    DiscordField {
                        name: "Severity".to_string(),
                        value: payload.severity.clone(),
                        inline: true,
                    },
                    DiscordField {
                        name: "Container".to_string(),
                        value: payload.container.clone(),
                        inline: true,
                    },
                ],
                timestamp: payload.timestamp.clone(),
            }],
        };

        let response = self.client
            .post(&self.config.url)
            .json(&discord_payload)
            .send()
            .await?;

        if !response.status().is_success() {
            warn!(status = %response.status().as_u16(), "Discord webhook failed");
        } else {
            info!("Discord webhook sent successfully");
        }

        Ok(())
    }

    async fn send_generic(&self, payload: &AlertPayload) -> Result<()> {
        let response = self.client
            .post(&self.config.url)
            .json(payload)
            .send()
            .await?;

        if !response.status().is_success() {
            warn!(status = %response.status().as_u16(), "Generic webhook failed");
        } else {
            info!("Generic webhook sent successfully");
        }

        Ok(())
    }
}

/// Load webhook configuration from file
pub fn load_config(path: &std::path::Path) -> Result<Option<WebhookConfig>> {
    if !path.exists() {
        return Ok(None);
    }

    let content = std::fs::read_to_string(path)?;
    let config: WebhookConfig = serde_yaml::from_str(&content)?;
    Ok(Some(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_webhook_should_fire() {
        let config = WebhookConfig {
            url: "https://example.com/webhook".to_string(),
            webhook_type: WebhookType::Generic,
            secret: None,
            min_severity: "high".to_string(),
            timeout_secs: 10,
            enabled: true,
        };

        let sender = WebhookSender::new(config).unwrap();

        assert!(!sender.should_fire("low"));
        assert!(!sender.should_fire("medium"));
        assert!(sender.should_fire("high"));
        assert!(sender.should_fire("critical"));
    }

    #[test]
    fn test_webhook_disabled() {
        let config = WebhookConfig {
            url: "https://example.com/webhook".to_string(),
            webhook_type: WebhookType::Generic,
            secret: None,
            min_severity: "low".to_string(),
            timeout_secs: 10,
            enabled: false,
        };

        let sender = WebhookSender::new(config).unwrap();

        assert!(!sender.should_fire("critical"));
    }
}
