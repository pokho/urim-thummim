//! Unit tests for detector modules

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::{Anomaly, MonitorConfig, Severity};
    use crate::enforcers::EnforcerAction;

    fn create_test_config() -> MonitorConfig {
        MonitorConfig {
            config_dir: std::path::PathBuf::from("/tmp/test-config"),
            audit_dir: std::path::PathBuf::from("/tmp/test-audit"),
            interval_ms: 1000,
            target_container: Some("test-container".to_string()),
        }
    }

    fn setup_test_dirs(config: &MonitorConfig) -> std::io::Result<()> {
        std::fs::create_dir_all(&config.config_dir)?;
        std::fs::create_dir_all(&config.audit_dir)?;
        Ok(())
    }

    #[test]
    fn test_create_anomaly() {
        let anomaly = create_anomaly(
            "test_detector",
            Severity::High,
            "Test anomaly message",
            serde_json::json!({"test_key": "test_value"}),
            EnforcerAction::Log,
        );

        match anomaly {
            DetectorResult::Anomaly(a) => {
                assert_eq!(a.detector, "test_detector");
                assert_eq!(a.severity, Severity::High);
                assert_eq!(a.message, "Test anomaly message");
                assert_eq!(a.recommended_action, EnforcerAction::Log);
            }
            DetectorResult::Clean => panic!("Expected Anomaly"),
        }
    }

    #[test]
    fn test_load_config_missing_file() {
        let config = create_test_config();
        setup_test_dirs(&config).ok();

        // Should return Null for missing file
        let result = load_config(&config.config_dir, "nonexistent");
        assert!(result.is_ok());
        let value = result.unwrap();
        assert!(value.is_null());
    }

    #[test]
    fn test_severity_comparison() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low == Severity::Low);
    }

    #[test]
    fn test_enforcer_action_variants() {
        // Test that all action variants can be created
        let log = EnforcerAction::Log;
        let throttle = EnforcerAction::Throttle(50);
        let block = EnforcerAction::BlockNetwork;
        let freeze = EnforcerAction::Freeze;
        let snapshot = EnforcerAction::Snapshot;
        let kill_process = EnforcerAction::KillProcess(1234);
        let kill = EnforcerAction::Kill;

        // Test Debug formatting
        assert!(format!("{:?}", log).contains("Log"));
        assert!(format!("{:?}", throttle).contains("Throttle"));
        assert!(format!("{:?}", block).contains("BlockNetwork"));
    }
}
