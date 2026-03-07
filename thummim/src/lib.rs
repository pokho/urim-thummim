//! Thummim Library - Common types and utilities

pub mod types;
pub mod error;
pub mod webhook;
#[cfg(feature = "metrics")]
pub mod metrics;
#[cfg(feature = "dashboard")]
pub mod api;

pub use types::*;
pub use error::{ThummimError, Result};

/// Re-exports for detector and enforcer modules
pub mod prelude {
    pub use crate::types::*;
    pub use crate::error::{ThummimError, Result};
    pub use tracing::{info, warn, error, debug, trace};
    pub use serde::{Serialize, Deserialize};
    pub use chrono::{DateTime, Utc};
}
