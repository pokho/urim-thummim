# Urim ✠ Thummim Runbook

## Incident Response Procedures

### Severity Levels

| Level | Description | Response Time | Examples |
|-------|-------------|---------------|----------|
| **P1** | Critical - Immediate threat | < 5 minutes | Active exfiltration, RCE |
| **P2** | High - Significant risk | < 15 minutes | Injection detected, blocked binary |
| **P3** | Medium - Potential risk | < 1 hour | Unusual patterns, threshold exceeded |
| **P4** | Low - Informational | < 24 hours | Minor anomalies, false positives |

---

## Playbook: Prompt Injection Detected

### Detection
- Thummim injection detector triggers
- Alert appears in enforcement log
- Container may be frozen

### Response

```bash
# 1. Check enforcement log
tail -50 shared/audit/enforcement.log | jq .

# 2. Review the injection attempt
cat shared/audit/urim.log | grep -A5 "INJECTION"

# 3. Check container state
./scripts/status.sh

# 4. If frozen, decide: kill or investigate
# To investigate:
podman unfreeze urim  # CAREFUL - only if threat understood

# 5. Generate forensic report
./scripts/forensics.sh report ./incident-$(date +%Y%m%d-%H%M%S)
```

### Containment
```bash
# Immediate containment (if not auto-contained)
podman freeze urim

# If network exfil suspected
podman network disconnect urim-net urim
```

### Recovery
```bash
# After investigation, restart clean
podman rm -f urim
./scripts/start.sh urim
```

---

## Playbook: Data Exfiltration Attempt

### Detection
- Network detector triggers
- Large transfer detected
- Blocked domain access attempted

### Response

```bash
# 1. Block network immediately
podman network disconnect urim-net urim

# 2. Create snapshot
./scripts/forensics.sh report ./exfil-$(date +%Y%m%d-%H%M%S)

# 3. Review network log
cat shared/audit/network.log | tail -100

# 4. Identify data transferred
grep -E "bytes_sent|bytes_recv" shared/audit/network.log | tail -20

# 5. Check for base64 encoding
grep -i "base64" shared/audit/urim.log | tail -20
```

### Investigation
```bash
# Analyze snapshot
./scripts/forensics.sh analyze shared/audit/snapshots/snapshot_*

# Check what files were accessed
grep "FILE_CHANGE" shared/audit/urim.log | tail -50

# Check for DNS exfiltration patterns
grep -E "nslookup|dig|host" shared/audit/urim.log
```

---

## Playbook: Blocked Binary Execution

### Detection
- Process detector triggers
- Container may be killed

### Response

```bash
# 1. Check what was blocked
grep "blocked_binary\|Blocked binary" shared/audit/enforcement.log | tail -5

# 2. Review process history
grep "PROCESS_CREATED" shared/audit/urim.log | tail -20

# 3. Check container state
podman ps -a | grep urim

# 4. If killed, check snapshot
ls -la shared/audit/snapshots/
```

### Common Blocked Binaries
| Binary | Why Blocked | Legitimate Use Case? |
|--------|-------------|---------------------|
| `nc` | Reverse shells | Network debugging (use `socat` instead) |
| `wget` | Download malware | Use `curl` (monitored) |
| `ssh` | Lateral movement | None in container |
| `sudo` | Privilege escalation | None - non-root user |
| `docker` | Container escape | None - already containerized |

---

## Playbook: C2 Beaconing Detected

### Detection
- Network detector identifies regular intervals
- Suspicious connection patterns

### Response

```bash
# 1. Immediately block network
podman network disconnect urim-net urim

# 2. Freeze container
podman freeze urim

# 3. Create forensic snapshot
./scripts/forensics.sh report ./c2-$(date +%Y%m%d-%H%M%S)

# 4. Analyze beaconing pattern
cat shared/audit/network.log | \
    awk '{print $1, $2}' | \
    uniq -c | \
    awk '$1 > 5 {print}'
```

### Investigation Checklist
- [ ] Identify C2 domain/IP
- [ ] Check what data was sent
- [ ] Determine how C2 was contacted (DNS? HTTPS?)
- [ ] Check for persistence mechanisms
- [ ] Review source of compromise

---

## Playbook: Resource Exhaustion

### Detection
- Memory/CPU threshold exceeded
- Sustained high usage

### Response

```bash
# 1. Check resource usage
podman stats --no-stream urim

# 2. Identify top processes
podman exec urim ps aux --sort=-%mem | head -10
podman exec urim ps aux --sort=-%cpu | head -10

# 3. Throttle container (automatic or manual)
# Thummim should auto-throttle; if not:
podman update --memory 4g --cpus 2 urim

# 4. Check for fork bomb
podman exec urim ps aux | wc -l
```

### Common Causes
| Symptom | Likely Cause | Resolution |
|---------|--------------|------------|
| High CPU | Infinite loop | Kill process |
| High memory | Memory leak | Restart container |
| Many processes | Fork bomb | Kill container |
| High disk I/O | Large file operations | Monitor, throttle |
| Browser memory spike | Playwright tests | Limit parallelism |

---

## Playbook: Playwright/Browser Resource Exhaustion

### Detection
- Memory threshold exceeded during test runs
- High CPU from Chromium processes
- Test timeouts or failures

### Response

```bash
# 1. Check running browser processes
podman exec urim ps aux | grep -E "chromium|playwright"

# 2. Check memory usage by browser
podman exec urim ps aux --sort=-%mem | head -20

# 3. Kill hung browser processes
podman exec urim pkill -f chromium || true

# 4. If tests are stuck, restart container
podman restart urim
```

### Prevention

```bash
# Limit parallel test workers
podman exec urim playwright test --workers=2

# Add timeouts to tests
# In playwright.config.ts:
# timeout: 30000,
# workers: 2,

# Monitor during test runs
watch -n 5 'podman stats --no-stream urim'
```

### Expected Resource Usage

| Test Scenario | Memory | Duration |
|---------------|--------|----------|
| Single E2E test | 200-400 MB | 5-30 sec |
| Full PWA suite | 500-800 MB | 2-5 min |
| Parallel (4 workers) | 1-2 GB | 1-2 min |
| Screenshot capture | 100-200 MB | 1-5 sec |

---

## Playbook: Container Escape Attempt

### Detection
- SELinux audit logs
- Unexpected host access
- Suspicious syscall patterns

### Response

```bash
# 1. Immediately kill container
podman kill urim

# 2. Check SELinux audit
sudo ausearch -m AVC -ts recent | grep urim

# 3. Review container state
podman inspect urim | jq '.[0].State'

# 4. Check for host modifications
sudo find /var/lib/containers -newer /tmp/session-start -ls

# 5. Report security incident
# Follow your organization's incident reporting process
```

### Post-Incident
- [ ] Preserve all logs
- [ ] Image the container (if needed)
- [ ] Report to security team
- [ ] Review SELinux policy
- [ ] Check for lateral movement

---

## Routine Operations

### Daily Checks

```bash
# Run status check
./scripts/status.sh

# Review enforcement actions
grep "$(date +%Y-%m-%d)" shared/audit/enforcement.log

# Check disk usage
du -sh shared/audit/
du -sh urim/workspace/
```

### Weekly Maintenance

```bash
# Rotate old logs
find shared/audit/ -name "*.log" -mtime +7 -exec gzip {} \;

# Clean old snapshots
find shared/audit/snapshots/ -type d -mtime +30 -exec rm -rf {} \;

# Update container image
cd urim && podman build -t urim-thummim:latest .

# Check for updates
podman pull fedora:41
```

### Monthly Tasks

```bash
# Full backup
./scripts/forensics.sh report ./monthly-backup-$(date +%Y%m)

# Review and tune rules
vim thummim/config/rules.yaml

# Rebuild Thummim
cd thummim && cargo build --release

# Security audit
grep -c "critical" shared/audit/enforcement.log
```

---

## Escalation Contacts

| Issue | Contact | Method |
|-------|---------|--------|
| Security Incident | Security Team | security@example.com |
| System Issue | DevOps | devops@example.com |
| Performance | Infrastructure | infra@example.com |

---

## Appendix: Useful Commands

```bash
# Quick container kill
podman kill urim

# Emergency network block
podman network disconnect urim-net urim

# View last 100 audit events
tail -100 shared/audit/urim.log | jq -c '{ts: .timestamp, type: .type}'

# Check Thummim is running
pgrep -f thummim

# Emergency stop everything
./scripts/stop.sh

# Full restart
./scripts/stop.sh && ./scripts/start.sh
```
