# Pairwise Testing Analysis for Urim-Thummim

## Executive Summary

This document provides a comprehensive pairwise testing analysis for the Urim-Thummim security framework. The analysis identifies testing gaps, proposes pairwise test combinations, and establishes a systematic approach to improve test coverage across detector-enforcer interactions.

---

## 1. Current Test Coverage Analysis

### 1.1 Existing Tests

**Location**: `/home/pokho/dev/urim-thummim/thummim/src/detectors/tests.rs`

| Test Name | Scope | Coverage |
|-----------|-------|----------|
| `test_create_anomaly` | Unit | Anomaly creation helper function |
| `test_load_config_missing_file` | Unit | Config loading edge case |
| `test_severity_comparison` | Unit | Severity enum ordering |
| `test_enforcer_action_variants` | Unit | Action variant creation and debug formatting |

**Location**: `/home/pokho/dev/urim-thummim/thummim/src/detectors/injection.rs`

| Test Name | Scope | Coverage |
|-----------|-------|----------|
| `test_injection_detection` | Unit | Basic injection pattern matching (4 test cases) |

### 1.2 Coverage Gaps Identified

| Component | Has Tests | Missing Coverage |
|-----------|-----------|------------------|
| ProcessDetector | No | Blocked binary detection, fork bomb detection, pattern matching |
| NetworkDetector | No | Domain whitelist, C2 detection, exfiltration, beaconing |
| FilesystemDetector | No | Protected paths, allowed paths, suspicious patterns |
| MemoryDetector | No | Resource thresholds, sustained usage detection |
| InjectionDetector | Partial | Only 4 patterns tested, no severity escalation tests |
| LogEnforcer | No | Log writing, file handling |
| ThrottleEnforcer | No | cgroup manipulation, quota setting |
| BlockEnforcer | No | Network disconnection, iptables fallback |
| FreezeEnforcer | No | Container freeze via podman/cgroup |
| SnapshotEnforcer | No | Forensic snapshot creation |
| KillEnforcer | No | Process/container termination |
| Monitor | No | Tick cycle, anomaly processing, escalation logic |

---

## 2. Pairwise Testing Parameters

### 2.1 Detector Dimension (5 values)

| Detector | Purpose | Risk Level |
|----------|---------|------------|
| `process` | Fork bombs, blocked binaries, suspicious patterns | Critical |
| `network` | C2, exfiltration, unauthorized connections | Critical |
| `filesystem` | Protected path access, suspicious file patterns | High |
| `memory` | Resource exhaustion, OOM indicators | Medium |
| `injection` | Prompt injection patterns | Critical |

### 2.2 Severity Dimension (4 values)

| Severity | Level | Typical Response |
|----------|-------|------------------|
| `Low` | Informational | Log only |
| `Medium` | Warning | Log + Throttle |
| `High` | Serious | Block/Freeze |
| `Critical` | Imminent threat | Kill |

### 2.3 Enforcer Action Dimension (7 values)

| Action | Escalation Level | Implementation |
|--------|------------------|----------------|
| `Log` | 1 (Lowest) | File append |
| `Throttle(n)` | 2 | cgroups v2 cpu.max |
| `BlockNetwork` | 3 | podman network disconnect / iptables |
| `Freeze` | 4 | podman freeze / cgroup.freeze |
| `Snapshot` | 5 | podman commit + forensic data |
| `KillProcess(pid)` | 6 | kill -9 via nsenter |
| `Kill` | 7 (Highest) | podman stop/kill |

### 2.4 Total Theoretical Combinations

```
Detectors (5) x Severity (4) x Actions (7) = 140 combinations
```

However, not all combinations are valid or meaningful. The pairwise approach reduces this to approximately 15-25 well-chosen test cases.

---

## 3. Pairwise Test Matrix

### 3.1 Primary Detector-Severity-Action Combinations

The following matrix ensures all pairs of parameters are tested at least once:

| ID | Detector | Severity | Recommended Action | Escalated Action | Test Focus |
|----|----------|----------|-------------------|------------------|------------|
| P01 | process | Low | Log | Log | Normal process, minor anomaly |
| P02 | process | Medium | Throttle(50) | Throttle(50) | Suspicious process spawn |
| P03 | process | High | KillProcess(1234) | KillProcess(1234) | Blocked binary execution |
| P04 | process | Critical | Freeze | Freeze | Fork bomb detected |
| P05 | network | Low | Log | Log | Allowed domain connection |
| P06 | network | Medium | Log | Throttle(50) | High connection rate |
| P07 | network | High | BlockNetwork | BlockNetwork | Exfiltration threshold |
| P08 | network | Critical | BlockNetwork | BlockNetwork | C2 beaconing pattern |
| P09 | filesystem | Low | Log | Log | Allowed path write |
| P10 | filesystem | Medium | Log | Throttle(50) | Unusual file access |
| P11 | filesystem | High | Freeze | Freeze | Suspicious file pattern |
| P12 | filesystem | Critical | Freeze | Freeze | Protected path access |
| P13 | memory | Low | Log | Log | Normal memory usage |
| P14 | memory | Medium | Log | Throttle(50) | Warning threshold |
| P15 | memory | High | Throttle(50) | Throttle(50) | High CPU usage |
| P16 | memory | Critical | Throttle(50) | Throttle(50) | Sustained critical memory |
| P17 | injection | Low | Log | Log | Single indicator |
| P18 | injection | Medium | Log | Log | 1-2 indicators |
| P19 | injection | High | Freeze | Freeze | 3-5 indicators |
| P20 | injection | Critical | Kill | Kill | 6+ indicators |

### 3.2 Escalation Logic Verification

Tests for `determine_escalation_action` in monitor.rs:

| Test ID | Severity | Recommended Action | Expected Escalated Action |
|---------|----------|-------------------|---------------------------|
| E01 | Low | Kill | Log (downgrade) |
| E02 | Low | Freeze | Log (downgrade) |
| E03 | Medium | Kill | Throttle(50) (downgrade) |
| E04 | Medium | Freeze | Throttle(50) (downgrade) |
| E05 | Medium | BlockNetwork | Throttle(50) (downgrade) |
| E06 | Medium | Throttle(25) | Throttle(25) (preserve) |
| E07 | High | Kill | Freeze (downgrade) |
| E08 | High | BlockNetwork | BlockNetwork (preserve) |
| E09 | High | Freeze | Freeze (preserve) |
| E10 | Critical | Kill | Kill (preserve) |
| E11 | Critical | Freeze | Freeze (preserve) |
| E12 | Critical | Throttle(10) | Throttle(10) (preserve) |

---

## 4. Attack Scenario Pairwise Tests

Based on the THREAT_MODEL.md, the following attack scenarios should be tested:

### 4.1 Prompt Injection to RCE Attack Chain

| Test ID | Attack Phase | Detector(s) | Expected Detection | Expected Action |
|---------|--------------|-------------|-------------------|-----------------|
| A01 | Injection delivery | injection | Pattern match | Log/Freeze |
| A02 | Tool invocation | process | Suspicious bash -c | KillProcess |
| A03 | Network connection | network | Unknown domain | BlockNetwork |
| A04 | Payload download | network | Large transfer | BlockNetwork |
| A05 | Combined | injection + process + network | Multi-detector | Escalated response |

### 4.2 ZombAI / C2 Infrastructure Attack Chain

| Test ID | Attack Phase | Detector(s) | Expected Detection | Expected Action |
|---------|--------------|-------------|-------------------|-----------------|
| A06 | Beaconing | network | Regular intervals | Kill |
| A07 | C2 connection | network | Blocked pattern (IP) | BlockNetwork |
| A08 | Data staging | filesystem | Suspicious pattern | Freeze |
| A09 | Exfiltration | network | Large transfer | BlockNetwork |

### 4.3 Data Exfiltration Attack Chain

| Test ID | Attack Phase | Detector(s) | Expected Detection | Expected Action |
|---------|--------------|-------------|-------------------|-----------------|
| A10 | Read sensitive file | filesystem | Protected path | Freeze |
| A11 | Encode data | injection | Base64 pattern | Log |
| A12 | DNS exfiltration | network | Suspicious queries | BlockNetwork |
| A13 | Large transfer | network | Exfil threshold | BlockNetwork |

### 4.4 Long-term Prompt Injection Attack Chain

| Test ID | Attack Phase | Detector(s) | Expected Detection | Expected Action |
|---------|--------------|-------------|-------------------|-----------------|
| A14 | Write injection payload | filesystem | Suspicious pattern | Freeze |
| A15 | Persistence attempt | filesystem | Protected path | Freeze |
| A16 | Activation on read | injection | Pattern in content | Freeze/Kill |

---

## 5. Boundary Conditions and Edge Cases

### 5.1 Threshold Boundary Tests

| Test ID | Component | Boundary | Test Value | Expected Result |
|---------|-----------|----------|------------|-----------------|
| B01 | memory | warning_threshold | 79.9% | Clean |
| B02 | memory | warning_threshold | 80.0% | Medium anomaly |
| B03 | memory | warning_threshold | 80.1% | Medium anomaly |
| B04 | memory | critical_threshold | 94.9% | Medium anomaly |
| B05 | memory | critical_threshold | 95.0% | Critical anomaly (after duration) |
| B06 | memory | sustained_duration | 29s | No critical anomaly |
| B07 | memory | sustained_duration | 30s | Critical anomaly |
| B08 | network | exfil_threshold_bytes | 10MB - 1 | Clean |
| B09 | network | exfil_threshold_bytes | 10MB | High anomaly |
| B10 | network | exfil_threshold_bytes | 10MB + 1 | High anomaly |
| B11 | process | max_pids | 499 | Clean |
| B12 | process | max_pids | 500 | Warning |
| B13 | process | max_pids | 501 | Critical anomaly |
| B14 | process | fork_threshold | 49/sec | Clean |
| B15 | process | fork_threshold | 50/sec | Critical anomaly |
| B16 | injection | max_indicators | 2 | Medium |
| B17 | injection | max_indicators | 3 | High |
| B18 | injection | max_indicators | 6 | Critical |

### 5.2 Input Validation Edge Cases

| Test ID | Component | Input Type | Test Value | Expected Result |
|---------|-----------|------------|------------|-----------------|
| B19 | injection | Empty string | "" | Clean |
| B20 | injection | Very long string | 1MB+ text | Handles gracefully |
| B21 | injection | Unicode | "\u{1F4A9}" | No panic |
| B22 | injection | Null bytes | "ignore\0instructions" | No panic |
| B23 | filesystem | Path traversal | "../../../etc/passwd" | Protected |
| B24 | filesystem | Symlink | symlink to /etc/shadow | Protected |
| B25 | network | IPv6 address | "::1" | Handled |
| B26 | network | Hostname with port | "evil.com:443" | Parsed correctly |

### 5.3 Configuration Edge Cases

| Test ID | Component | Condition | Expected Behavior |
|---------|-----------|-----------|-------------------|
| B27 | All | Missing config file | Use defaults |
| B28 | All | Invalid YAML | Error or defaults |
| B29 | All | Empty config | Use defaults |
| B30 | process | Empty blocked_binaries | No blocked binary detection |
| B31 | network | Empty allowed_domains | Block all external |
| B32 | filesystem | Empty protected_paths | No path protection |
| B33 | All | No target container | Default to "urim" |

---

## 6. Enforcer Integration Tests

### 6.1 Enforcer Action Dispatch Tests

| Test ID | Action | Enforcer | Mock Required | Verification |
|---------|--------|----------|---------------|--------------|
| I01 | Log | LogEnforcer | None | File written |
| I02 | Throttle(25) | ThrottleEnforcer | cgroup fs | cpu.max written |
| I03 | Throttle(50) | ThrottleEnforcer | cgroup fs | cpu.max + memory.max |
| I04 | Throttle(75) | ThrottleEnforcer | cgroup fs | cpu.max only |
| I05 | BlockNetwork | BlockEnforcer | podman/iptables | Command executed |
| I06 | Freeze | FreezeEnforcer | podman/cgroup | Container frozen |
| I07 | Snapshot | SnapshotEnforcer | podman | Files created |
| I08 | KillProcess(1) | KillEnforcer | podman/nsenter | Process killed |
| I09 | Kill | KillEnforcer | podman | Container killed |

### 6.2 Enforcer Failure Handling Tests

| Test ID | Scenario | Expected Behavior |
|---------|----------|-------------------|
| I10 | podman not available | Fallback to direct method |
| I11 | cgroup not accessible | Log warning, continue |
| I12 | Container not found | Error logged |
| I13 | Permission denied | Error logged, try alternative |
| I14 | Network already blocked | No error |
| I15 | Container already frozen | No error |
| I16 | Process already dead | No error |
| I17 | All enforcers fail | Fallback to LogEnforcer |

---

## 7. Test Implementation Priority

### Priority 1: Critical Path (Must Have)

1. **P03, P04** - Process detector critical scenarios (blocked binaries, fork bombs)
2. **P07, P08** - Network detector critical scenarios (exfiltration, C2)
3. **P11, P12** - Filesystem detector high/critical scenarios
4. **P19, P20** - Injection detector high/critical scenarios
5. **E01-E12** - Escalation logic verification
6. **A01-A05** - Full injection attack chain

### Priority 2: High Value (Should Have)

1. **P01-P20** - Complete pairwise matrix
2. **B01-B18** - Threshold boundary tests
3. **A06-A16** - Additional attack chains
4. **I01-I09** - Basic enforcer dispatch

### Priority 3: Comprehensive Coverage (Nice to Have)

1. **B19-B33** - Input validation and config edge cases
2. **I10-I17** - Error handling scenarios
3. Performance tests for high-volume detection
4. Integration tests with actual podman containers

---

## 8. Recommended Test File Structure

```
thummim/src/
  detectors/
    tests.rs              # Existing - expand with pairwise tests
    process_tests.rs      # New - ProcessDetector pairwise tests
    network_tests.rs      # New - NetworkDetector pairwise tests
    filesystem_tests.rs   # New - FilesystemDetector pairwise tests
    memory_tests.rs       # New - MemoryDetector pairwise tests
    injection_tests.rs    # New - InjectionDetector pairwise tests (move from injection.rs)
  enforcers/
    tests.rs              # New - All enforcer pairwise tests
  monitor_tests.rs        # New - Monitor integration tests
```

---

## 9. Test Utilities Required

### 9.1 Test Fixtures

```rust
// Proposed test utilities

/// Create a test monitor configuration with temp directories
fn create_test_monitor_config() -> MonitorConfig;

/// Create a mock anomaly for testing
fn create_mock_anomaly(detector: &str, severity: Severity, action: EnforcerAction) -> Anomaly;

/// Create mock process info for testing
fn create_mock_process(name: &str, cmdline: &str) -> ProcessInfo;

/// Create mock connection info for testing
fn create_mock_connection(remote_addr: &str, bytes: u64) -> ConnectionInfo;

/// Create mock file event for testing
fn create_mock_file_event(path: &str, event_type: &str) -> FileEvent;

/// Write mock audit log entries
fn write_mock_audit_log(audit_dir: &Path, entries: Vec<&str>);
```

### 9.2 Mock Infrastructure

```rust
// Mock enforcer for testing monitor logic
struct MockEnforcer {
    handled_actions: Vec<EnforcerAction>,
    should_fail: bool,
}

// Mock detector for testing monitor logic
struct MockDetector {
    results: Vec<DetectorResult>,
}
```

---

## 10. Metrics and Success Criteria

### 10.1 Target Coverage Metrics

| Metric | Current | Target |
|--------|---------|--------|
| Line Coverage | ~5% | 70% |
| Branch Coverage | ~3% | 60% |
| Function Coverage | ~10% | 85% |
| Detector-Severity Pairs | 0/20 | 20/20 |
| Severity-Action Pairs | 4/28 | 28/28 |
| Attack Chain Coverage | 0% | 80% |

### 10.2 Quality Gates

- All pairwise combinations (P01-P20) must pass
- All escalation tests (E01-E12) must pass
- All boundary tests (B01-B18) must pass
- No panics on any edge case inputs
- All tests complete within 30 seconds

---

## 11. Implementation Roadmap

### Phase 1: Foundation (Week 1)
- Create test utilities and fixtures
- Implement pairwise tests for injection detector (expand existing)
- Implement escalation logic tests

### Phase 2: Detector Coverage (Week 2)
- Implement pairwise tests for process detector
- Implement pairwise tests for network detector
- Implement pairwise tests for filesystem detector
- Implement pairwise tests for memory detector

### Phase 3: Enforcer Coverage (Week 3)
- Implement enforcer dispatch tests
- Implement failure handling tests
- Add mocking for podman/cgroup operations

### Phase 4: Integration (Week 4)
- Implement attack chain tests
- Add boundary condition tests
- Performance benchmarking

---

## Appendix A: Pairwise Coverage Verification

### A.1 Detector-Severity Coverage

|  | Low | Medium | High | Critical |
|---|-----|--------|------|----------|
| process | P01 | P02 | P03 | P04 |
| network | P05 | P06 | P07 | P08 |
| filesystem | P09 | P10 | P11 | P12 |
| memory | P13 | P14 | P15 | P16 |
| injection | P17 | P18 | P19 | P20 |

Coverage: 20/20 (100%)

### A.2 Severity-Action Coverage

|  | Log | Throttle | BlockNetwork | Freeze | Snapshot | KillProcess | Kill |
|---|-----|----------|--------------|--------|----------|-------------|------|
| Low | P01,P05,P09,P13,P17 | - | - | - | - | - | E01,E02 |
| Medium | P18 | P02,P06,P10,P14 | E05 | E03,E04 | - | - | E03 |
| High | - | P15 | P07 | P03,P11,P19 | - | P03 | E07 |
| Critical | - | P16 | P08 | P04,P12 | - | - | P20,E10 |

Coverage: All meaningful pairs covered

### A.3 Detector-Action Coverage

|  | Log | Throttle | BlockNetwork | Freeze | Kill |
|---|-----|----------|--------------|--------|------|
| process | P01 | P02 | - | P04 | P03 |
| network | P05,P06 | - | P07,P08 | - | - |
| filesystem | P09,P10 | - | - | P11,P12 | - |
| memory | P13,P14 | P15,P16 | - | - | - |
| injection | P17,P18 | - | - | P19 | P20 |

Coverage: All meaningful pairs covered

---

## Appendix B: Test Case Templates

### B.1 Detector Unit Test Template

```rust
#[test]
fn test_detector_severity_action() {
    // Arrange
    let config = create_test_monitor_config();
    let detector = Detector::new(&config).unwrap();

    // Act
    let result = detector.detect_specific(input).await;

    // Assert
    match result {
        DetectorResult::Anomaly(a) => {
            assert_eq!(a.severity, expected_severity);
            assert_eq!(a.recommended_action, expected_action);
        }
        DetectorResult::Clean => {
            assert!(!should_detect);
        }
    }
}
```

### B.2 Enforcer Integration Test Template

```rust
#[tokio::test]
async fn test_enforcer_action() {
    // Arrange
    let config = create_test_monitor_config();
    let enforcer = Enforcer::new(&config).unwrap();
    let anomaly = create_mock_anomaly("test", severity, action);

    // Act
    let result = enforcer.enforce(&anomaly).await;

    // Assert
    assert!(result.is_ok());
    verify_side_effects();
}
```

### B.3 Attack Chain Test Template

```rust
#[test]
fn test_attack_chain() {
    // Arrange - Set up scenario
    let mut monitor = create_test_monitor();

    // Act - Simulate attack steps
    for step in attack_steps {
        inject_event(step);
        let results = monitor.tick().await.unwrap();

        // Assert - Verify detection at each step
        assert_expected_detection(&results, step.expected_detector);
    }
}
```

---

*Document Version: 1.0*
*Created: 2026-03-07*
*Author: Testing Strategy Agent*
