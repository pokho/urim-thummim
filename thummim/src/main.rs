//! Thummim - "Truths & Perfections"
//! Security watchdog for the Urim AI agent container
//!
//! Based on Johann Rehberger's Agentic ProbLLMs research (39c3)

mod monitor;
mod detectors;
mod enforcers;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

/// Thummim - Security Watchdog for AI Coding Agents
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Path to configuration directory
    #[arg(short, long, default_value = "./config")]
    config_dir: PathBuf,

    /// Path to audit log directory (shared with Urim)
    #[arg(short, long, default_value = "../shared/audit")]
    audit_dir: PathBuf,

    /// Monitoring interval in milliseconds
    #[arg(short, long, default_value = "1000")]
    interval: u64,

    /// Log level
    #[arg(short, long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start monitoring Urim container
    Watch {
        /// Container name or ID to monitor
        #[arg(short, long, default_value = "urim")]
        container: String,
    },

    /// Run in foreground with live monitoring
    Daemon,

    /// Check status of monitored container
    Status,

    /// Run security audit on audit logs
    Audit {
        /// Path to specific log file
        #[arg(short, long)]
        file: Option<PathBuf>,
    },

    /// Test detection rules against sample data
    Test {
        /// Test all detectors
        #[arg(long)]
        all: bool,
    },

    /// Generate forensic report
    Forensics {
        /// Output directory for report
        #[arg(short, long, default_value = "./forensics")]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Initialize logging
    let level = match args.log_level.to_lowercase().as_str() {
        "trace" => Level::TRACE,
        "debug" => Level::DEBUG,
        "info" => Level::INFO,
        "warn" => Level::WARN,
        "error" => Level::ERROR,
        _ => Level::INFO,
    };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(false)
        .with_thread_ids(false)
        .json()
        .finish();

    tracing::subscriber::set_global_default(subscriber)
        .expect("Failed to set tracing subscriber");

    info!(
        component = "thummim",
        version = env!("CARGO_PKG_VERSION"),
        "Thummim starting"
    );

    // Handle commands
    match args.command {
        Some(Commands::Watch { ref container }) => {
            run_watch_mode(&args, container).await?;
        }
        Some(Commands::Daemon) => {
            run_daemon_mode(&args).await?;
        }
        Some(Commands::Status) => {
            run_status_check(&args).await?;
        }
        Some(Commands::Audit { ref file }) => {
            run_audit(&args, file.clone()).await?;
        }
        Some(Commands::Test { all }) => {
            run_tests(all)?;
        }
        Some(Commands::Forensics { ref output }) => {
            run_forensics(&args, output).await?;
        }
        None => {
            // Default: start daemon
            run_daemon_mode(&args).await?;
        }
    }

    Ok(())
}

async fn run_watch_mode(args: &Args, container: &str) -> anyhow::Result<()> {
    info!(container = %container, "Starting watch mode");

    let mut monitor = monitor::Monitor::new(
        &args.config_dir,
        &args.audit_dir,
        args.interval,
    )?;

    monitor.set_target_container(container);
    monitor.run().await?;

    Ok(())
}

async fn run_daemon_mode(args: &Args) -> anyhow::Result<()> {
    info!("Starting daemon mode");

    let mut monitor = monitor::Monitor::new(
        &args.config_dir,
        &args.audit_dir,
        args.interval,
    )?;

    monitor.run().await?;

    Ok(())
}

async fn run_status_check(_args: &Args) -> anyhow::Result<()> {
    info!("Checking container status");

    // TODO: Implement status check via podman API
    println!("Status check not yet implemented");

    Ok(())
}

async fn run_audit(args: &Args, file: Option<PathBuf>) -> anyhow::Result<()> {
    info!(file = ?file, "Running security audit");

    let audit_path = file.unwrap_or_else(|| args.audit_dir.join("urim.log"));

    if !audit_path.exists() {
        anyhow::bail!("Audit file not found: {:?}", audit_path);
    }

    // TODO: Implement audit analysis
    println!("Audit analysis not yet implemented for: {:?}", audit_path);

    Ok(())
}

fn run_tests(all: bool) -> anyhow::Result<()> {
    info!(all = all, "Running detector tests");

    // TODO: Implement test runner
    println!("Test runner not yet implemented");

    Ok(())
}

async fn run_forensics(_args: &Args, output: &PathBuf) -> anyhow::Result<()> {
    info!(output = ?output, "Generating forensic report");

    // TODO: Implement forensics report generation
    println!("Forensics report generation not yet implemented");

    Ok(())
}
