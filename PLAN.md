# Urim ✠ Thummim Development Plan

## Phase 1: Fix & Stabilize (Completed)

### 1.1 Fix Compilation Error
- [x] Add `uuid` dependency to `thummim/Cargo.toml`
- [x] Verify `cargo build --release` succeeds
- [x] Run `cargo test` to validate

### 1.2 Commit Pending Changes
- [x] Review uncommitted changes in `enforcers/mod.rs` (log append fix)
- [x] Review uncommitted changes in `main.rs` (status check implementation)
- [x] Commit with message: "Fix log appending and implement status check"

### 1.3 Resolve All Warnings
- [x] Run `cargo clippy -- -D warnings`
- [x] Address any remaining warnings
- [x] Ensure clean build

---

## Phase 2: Core Functionality (Completed)

### 2.1 Detector → Enforcer Pipeline
- [x] Wire up detector outputs to enforcer inputs in monitor loop
- [x] Implement severity-based escalation logic
- [x] Add configurable thresholds for escalation

### 2.2 Test Runner Implementation
- [x] Implement `run_tests()` in main.rs
- [x] Add unit tests for each detector
- [x] Add unit tests for each enforcer
- [x] Create integration test fixtures
- [x] Add comprehensive pairwise tests (40 tests in `detectors/pairwise_tests.rs`)

### 2.3 Network Setup
- [x] Create `urim-net` Podman network with proper isolation (`scripts/network-setup.sh`)
- [ ] Configure nftables/firewall rules
- [ ] Test network whitelist enforcement

---

## Phase 3: Integration Testing (Completed)

### 3.1 End-to-End Testing
- [x] Build Urim container: `podman build -t urim-thummim:latest urim/`
- [x] Start Urim with proper volume mounts
- [x] Start Thummim in watch mode
- [x] Verify audit log is being written
- [x] Test detector triggers with simulated attacks
- [x] Create E2E test script (`scripts/test-e2e.sh`)

### 3.2 Attack Simulation Tests
- [x] Test prompt injection detection
- [x] Test blocked binary execution
- [x] Test network violation detection
- [x] Test resource exhaustion detection
- [x] Verify enforcement actions execute correctly
- [x] Pairwise tests cover attack chains and edge cases

### 3.3 Playwright Testing
- [x] Verify Playwright works inside Urim container
- [x] Test PWA test scenarios
- [x] Monitor browser resource usage

---

## Phase 4: Hardening (Completed)

### 4.1 Supply Chain Security
- [x] Add SBOM generation to build process (`scripts/generate-sbom.sh`)
- [x] Implement dependency scanning (`scripts/scan-dependencies.sh`)
- [x] Sign container images (`scripts/sign-image.sh` with cosign/sigstore)

### 4.2 Enhanced Isolation (Optional)
- [x] Evaluate Kata Containers for VM-level isolation
- [x] Evaluate Podman Machine for Thummim+Urim bundle
- [x] Document trade-offs (`docs/isolation-evaluation.md`)

### 4.3 Monitoring & Alerting
- [x] Add Prometheus metrics export (`thummim/src/metrics.rs`)
- [x] Add desktop notifications (notify-rust feature in Cargo.toml)
- [x] Add webhook support for external alerting (`thummim/src/webhook.rs`)

---

## Architecture Decision: Thummim Position

**Decision:** Thummim remains on the HOST, not in a container.

**Rationale:**
1. Thummim needs privileged podman API access
2. Thummim needs cgroup/filesystem access for monitoring
3. If Urim escapes container, Thummim on host can still respond
4. Nested containers add complexity without clear security benefit

**Current model (guardian, not bastion):**
```
HOST → Thummim (guardian process) → monitors → Urim (container)
```

**Not:**
```
HOST → Thummim (bastion) → Urim
```

Thummim doesn't sit in the traffic path - it observes and enforces from outside.

---

## Priority Order

1. **P0 - Done:** Fix uuid dependency, commit changes ✓
2. **P1 - Done:** Wire up detector→enforcer pipeline, implement tests ✓
3. **P2 - Done:** End-to-end integration testing ✓
4. **P3 - Done:** Hardening, supply chain security ✓

---

## Success Criteria

- [x] Thummim compiles and runs without errors
- [x] All tests pass (41 tests including 40 pairwise tests)
- [x] Urim container starts and is monitored
- [x] Simulated attacks are detected and blocked
- [x] Audit logs capture all events
- [x] Forensic reports can be generated
- [x] Prometheus metrics available
- [x] Webhook alerting configured
- [x] Container image signing support
