//! Web Control Interface for Urim ✠ Thummim
//!
//! Provides a web dashboard for monitoring and controlling the
//! Urim container and viewing audit logs.

mod handlers;
mod routes;

pub use routes::start_dashboard_server;
