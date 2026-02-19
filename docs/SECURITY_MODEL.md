# Urim ✠ Thummim Security Model

## Security Philosophy

The framework operates on the principle of **Assumed Breach**:
- The AI agent is considered potentially compromised
- All actions are monitored and logged
- Automatic response to detected threats
- Minimal trust, maximum verification

## Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│                      TRUST LEVEL 0                           │
│  (Completely Untrusted)                                      │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                    USER INPUT                        │    │
│  │  • All prompts treated as potentially malicious     │    │
│  │  • No trust in user identity                        │    │
│  └─────────────────────────────────────────────────────┘    │
│                           │                                  │
│                           ▼                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                  AI MODEL OUTPUT                     │    │
│  │  • All model responses untrusted                    │    │
│  │  • Tool calls require validation                    │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                      TRUST LEVEL 1                           │
│  (Containment Zone)                                          │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                  URIM CONTAINER                      │    │
│  │  • Isolated execution environment                    │    │
│  │  • Network whitelist enforced                        │    │
│  │  • Resource limits in place                          │    │
│  │  • All actions logged to audit                       │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                      TRUST LEVEL 2                           │
│  (Monitoring Zone)                                           │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                 THUMMIM WATCHDOG                     │    │
│  │  • Read-only access to audit logs                   │    │
│  │  • Limited podman API access                        │    │
│  │  • Cannot be modified by Urim                       │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                      TRUST LEVEL 3                           │
│  (Trusted)                                                   │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                    HOST SYSTEM                       │    │
│  │  • Physical security assumed                         │    │
│  │  • OS integrity assumed                              │    │
│  │  • Administrator trusted                             │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

## Authentication & Authorization

### No Direct Authentication
- Urim container has no authentication mechanism
- Trust is established through isolation, not identity
- All access is mediated by the host

### Authorization Model
```
┌─────────────────────────────────────────────────────────┐
│                    Authorization Matrix                  │
├─────────────────┬───────────────────────────────────────┤
│ Subject         │ Permissions                           │
├─────────────────┼───────────────────────────────────────┤
│ Urim (uid 1000) │ /workspace: rw                        │
│                 │ /urim-thummim/audit: rw               │
│                 │ /urim-thummim/config: ro              │
│                 │ /tmp: rw (tmpfs)                      │
│                 │ /: ro                                 │
│                 │ Network: whitelist only               │
├─────────────────┼───────────────────────────────────────┤
│ Thummim         │ /urim-thummim/audit: ro               │
│                 │ podman API: limited                   │
│                 │ /sys/fs/cgroup: rw (limited)          │
│                 │ Network: monitor only                 │
├─────────────────┼───────────────────────────────────────┤
│ Host Admin      │ Full access to all components         │
└─────────────────┴───────────────────────────────────────┘
```

## Secrets Management

### API Keys Flow
```
┌─────────────────────────────────────────────────────────┐
│  HOST                                                    │
│  ┌─────────────────────────────────────────────────────┐│
│  │ ~/.config/anthropic/key                             ││
│  │ (or environment variable)                           ││
│  └─────────────────────┬───────────────────────────────┘│
│                        │                                 │
│                        ▼                                 │
│  ┌─────────────────────────────────────────────────────┐│
│  │ podman run -e ANTHROPIC_API_KEY=***                 ││
│  │ (injected at runtime, not persisted)                ││
│  └─────────────────────┬───────────────────────────────┘│
└────────────────────────┼────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────┐
│  URIM CONTAINER                                          │
│  ┌─────────────────────────────────────────────────────┐│
│  │ Environment variable (in-memory only)               ││
│  │ - Never written to disk                             ││
│  │ - Monitored for exfiltration                        ││
│  │ - Cleared on container stop                         ││
│  └─────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────┘
```

### Key Protection Rules
1. **Never persist**: Keys only exist in memory
2. **Monitor access**: All env reads logged
3. **Detect exfil**: Patterns like `printenv`, `env > file`
4. **Rotate regularly**: User responsibility

## Network Security

### Outbound Traffic Policy
```
┌─────────────────────────────────────────────────────────┐
│                    OUTBOUND TRAFFIC                      │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  ALLOWED (Whitelist):                                    │
│  ┌─────────────────────────────────────────────────┐    │
│  │ api.anthropic.com:443                           │    │
│  │ api.openai.com:443                              │    │
│  │ openrouter.ai:443                               │    │
│  │ bigmodel.cn:443                                 │    │
│  │ registry.npmjs.org:443                          │    │
│  │ crates.io:443                                   │    │
│  │ pypi.org:443                                    │    │
│  │ github.com:443,22                               │    │
│  │ gitlab.com:443,22                               │    │
│  │ duckduckgo.com:443                              │    │
│  └─────────────────────────────────────────────────┘    │
│                                                          │
│  BLOCKED:                                                │
│  ┌─────────────────────────────────────────────────┐    │
│  │ All other destinations                           │    │
│  │ Direct IP connections (no DNS)                   │    │
│  │ Non-HTTPS traffic                                │    │
│  │ Known exfil domains (pastebin, ngrok, etc.)      │    │
│  └─────────────────────────────────────────────────┘    │
│                                                          │
│  MONITORED:                                              │
│  ┌─────────────────────────────────────────────────┐    │
│  │ All allowed traffic (logged)                     │    │
│  │ Large transfers (>10MB)                          │    │
│  │ Unusual patterns (beaconing)                     │    │
│  └─────────────────────────────────────────────────┘    │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

### Inbound Traffic Policy
```
NO INBOUND CONNECTIONS ALLOWED
(except from host via podman exec)
```

## Filesystem Security

### Mount Points
```
/ (root)          - read-only, container image
/workspace        - read-write, project files
/tmp              - tmpfs, 1GB, cleared on restart
/var/tmp          - tmpfs, 512MB
/run              - tmpfs, 128MB
/urim-thummim/audit    - read-write, shared with host
/urim-thummim/config   - read-only, configuration
/urim-thummim/control  - read-write, control socket
```

### Protected Paths
```yaml
# Never allow writes to:
/etc/passwd
/etc/shadow
/root/.ssh
/home/*
/urim-thummim/config

# Monitored patterns:
.ssh/
id_rsa
.env
credentials
api_key
secret
```

## Browser Automation Security

Playwright is included for PWA testing. Browser automation introduces additional security considerations:

### Scope Limitations

```
┌─────────────────────────────────────────────────────────┐
│              BROWSER AUTOMATION BOUNDARIES               │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  ALLOWED:                                                │
│  ✓ Local development servers (localhost:*)              │
│  ✓ Sites under test in /workspace                       │
│  ✓ Playwright test execution                            │
│  ✓ Screenshot capture for visual testing                │
│                                                          │
│  MONITORED:                                              │
│  ⚠ All browser network requests                         │
│  ⚠ Chromium process spawning                            │
│  ⚠ Memory consumption by browser instances              │
│                                                          │
│  BLOCKED:                                                │
│ ✗ External sites not in network whitelist               │
│ ✗ File:// URLs outside /workspace                       │
│ ✗ Browser extensions/installation                       │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

### Resource Constraints

| Resource | Limit | Reason |
|----------|-------|--------|
| Max browser instances | 4 | Prevent resource exhaustion |
| Memory per instance | 512 MB | Container limit enforcement |
| Test timeout | 30 seconds | Prevent hung tests |
| Screenshot size | 10 MB | Prevent disk fill |

### Monitoring Integration

Browser processes are monitored by Thummim:

| Event | Detection | Response |
|-------|-----------|----------|
| Chromium spawned | Process detector | Log (expected) |
| Excessive memory | Memory detector | Throttle |
| Network to unknown domain | Network detector | Block + Alert |
| Too many processes | Process detector | Kill oldest browser |

### Test Isolation

Each Playwright test run is:
- Executed in container's memory space
- Limited by cgroup resource constraints
- Logged to audit trail
- Subject to network whitelist

## Audit & Logging

### Audit Trail
```
┌─────────────────────────────────────────────────────────┐
│                    AUDIT EVENTS                          │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  URIM WRITES:                                            │
│  • PROCESS_CREATED - Every new process                   │
│  • FILE_CHANGE - File modifications                      │
│  • NETWORK_CONNECTION - Outbound connections             │
│  • MEMORY_THRESHOLD - High memory usage                  │
│                                                          │
│  THUMMIM WRITES:                                         │
│  • INJECTION_DETECTED - Prompt injection found           │
│  • ENFORCEMENT_ACTION - Action taken                     │
│  • SECURITY_ALERT - Anomaly detected                     │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

### Log Integrity
- Append-only volume for audit
- Timestamped entries
- JSON format for parsing
- Retained for forensic analysis

## Incident Response

### Automatic Response Matrix

| Severity | Detector Match | Automatic Response |
|----------|----------------|-------------------|
| Low | Single minor anomaly | Log only |
| Medium | Multiple minor or single medium | Log + Throttle |
| High | Significant threat detected | Log + Throttle + Block |
| Critical | Imminent danger | Log + Freeze + Snapshot + Kill |

### Manual Override
```
Admin can:
1. Pause automatic enforcement
2. Whitelist specific patterns
3. Adjust thresholds
4. Override kill decisions (within timeout)
```

## Security Updates

### Update Policy
1. Container image: Rebuild monthly or on CVE
2. Thummim binary: Rebuild on Rust updates
3. Base OS: Fedora updates via rebuild
4. Dependencies: Audit and update quarterly

### Vulnerability Response
1. **Critical**: Patch within 24 hours
2. **High**: Patch within 7 days
3. **Medium**: Patch within 30 days
4. **Low**: Patch in next release
