//! Error types for Thummim

use thiserror::Error;

/// Result type alias for Thummim operations
pub type Result<T> = std::result::Result<T, ThummimError>;

/// Error types for Thummim
#[derive(Debug, Error)]
pub enum ThummimError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Detection error: {0}")]
    Detection(String),

    #[error("Enforcement error: {0}")]
    Enforcement(String),

    #[error("Container error: {0}")]
    Container(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),

    #[error("Process not found: {0}")]
    ProcessNotFound(u32),

    #[error("Container not found: {0}")]
    ContainerNotFound(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Timeout: {0}")]
    Timeout(String),

    #[error("Unknown error: {0}")]
    Unknown(String),
}

impl From<anyhow::Error> for ThummimError {
    fn from(err: anyhow::Error) -> Self {
        ThummimError::Unknown(err.to_string())
    }
}
