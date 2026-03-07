# Urim ✠ Thummim Development Plan

## Phase 1: Fix & Stabilize (Immediate)

### 1.1 Fix Compilation Error
- [ ] Add `uuid` dependency to `thummim/Cargo.toml`
- [ ] Verify `cargo build --release` succeeds
- [ ] Run `cargo test` to validate

### 1.2 Commit Pending Changes
- [ ] Review uncommitted changes in `enforcers/mod.rs` (log append fix)
- [ ] Review uncommitted changes in `main.rs` (status check implementation)
- [ ] Commit with message: "Fix log appending and implement status check"

### 1.3 Resolve All Warnings
- [ ] Run `cargo clippy -- -D warnings`
- [ ] Address any remaining warnings
- [ ] Ensure clean build

---

## Phase 2: Core Functionality (Near-term)

### 2.1 Detector → Enforcer Pipeline
- [x] Wire up detector outputs to enforcer inputs in monitor loop
- [x] Implement severity-based escalation logic
- [x] Add configurable thresholds for escalation

### 2.2 Test Runner Implementation
- [x] Implement `run_tests()` in main.rs
- [x] Add unit tests for each detector
- [x] Add unit tests for each enforcer
- [x] Create integration test fixtures

### 2.3 Network Setup
- [ ] Create `urim-net` Podman network with proper isolation
- [ ] Configure nftables/firewall rules
- [ ] Test network whitelist enforcement

---

## Phase 3: Integration Testing (Medium-term)

### 3.1 End-to-End Testing
- [ ] Build Urim container: `podman build -t urim-thummim:latest urim/`
- [ ] Start Urim with proper volume mounts
- [ ] Start Thummim in watch mode
- [ ] Verify audit log is being written
- [ ] Test detector triggers with simulated attacks

### 3.2 Attack Simulation Tests
- [ ] Test prompt injection detection
- [ ] Test blocked binary execution
- [ ] Test network violation detection
- [ ] Test resource exhaustion detection
- [ ] Verify enforcement actions execute correctly

### 3.3 Playwright Testing
- [ ] Verify Playwright works inside Urim container
- [ ] Test PWA test scenarios
- [ ] Monitor browser resource usage

---

## Phase 4: Hardening (Future)

### 4.1 Supply Chain Security
- [ ] Add SBOM generation to build process
- [ ] Implement dependency scanning
- [ ] Sign container images

### 4.2 Enhanced Isolation (Optional)
- [ ] Evaluate Kata Containers for VM-level isolation
- [ ] Evaluate Podman Machine for Thummim+Urim bundle
- [ ] Document trade-offs

### 4.3 Monitoring & Alerting
- [ ] Add Prometheus metrics export
- [ ] Add desktop notifications (notify-rust feature)
- [ ] Add webhook support for external alerting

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

1. **P0 - Now:** Fix uuid dependency, commit changes
2. **P1 - This week:** Wire up detector→enforcer pipeline, implement tests
3. **P2 - Next week:** End-to-end integration testing
4. **P3 - Future:** Hardening, supply chain security

---

## Success Criteria

- [ ] Thummim compiles and runs without errors
- [ ] All tests pass
- [ ] Urim container starts and is monitored
- [ ] Simulated attacks are detected and blocked
- [ ] Audit logs capture all events
- [ ] Forensic reports can be generated
