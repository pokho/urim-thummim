# Urim ✠ Thummim Architecture

## Overview

The Urim ✠ Thummim framework implements a two-sided security model inspired by the ancient Urim and Thummim — binary divination stones used for yes/no decisions.

| Component | Hebrew | Meaning | Role |
|-----------|--------|---------|------|
| **Urim** | אוּרִים | "Lights" / "Revelations" | The creative agents |
| **Thummim** | תֻמִּים | "Perfections" / "Truths" | The watchdog |

## Design Principles

### 1. Defense in Depth

Multiple layers of security:
- Container isolation (Podman rootless)
- SELinux enforcement
- cgroups resource limits
- Network whitelisting
- Real-time monitoring

### 2. Least Privilege

- Non-root user in container
- Read-only root filesystem
- Dropped capabilities
- Minimal network access

### 3. Assume Breach

- Continuous monitoring
- Rapid detection and response
- Forensic capabilities
- Automatic containment

### 4. Audit Everything

- All actions logged
- Cryptographic integrity
- Tamper-evident design
- Retained for analysis

## Component Details

### Urim Container

The isolated workspace where AI coding agents operate.

```
┌─────────────────────────────────────────────────┐
│                  URIM CONTAINER                  │
├─────────────────────────────────────────────────┤
│                                                  │
│  USER: urim (uid 1000, non-root)                │
│                                                  │
│  FILESYSTEM:                                     │
│    / (read-only)                                 │
│    /workspace (rw, mounted volume)               │
│    /urim-thummim/audit (rw, shared volume)      │
│    /tmp (tmpfs, 1GB)                            │
│                                                  │
│  NETWORK:                                        │
│    Whitelist-only egress                         │
│    api.anthropic.com:443                        │
│    github.com:443,22                            │
│    registry.npmjs.org:443                       │
│                                                  │
│  RESOURCES:                                      │
│    CPU: 4 cores max                              │
│    Memory: 8GB max                               │
│    Processes: 500 max                            │
│                                                  │
│  TOOLS (whitelisted):                            │
│    git, npm, cargo, python3                     │
│    rg, fd, bat, jq, nvim                        │
│                                                  │
│  TESTING:                                        │
│    Playwright with Chromium                      │
│    - E2E testing                                 │
│    - PWA validation                              │
│    - Visual regression                           │
│    - Accessibility testing                       │
│                                                  │
└─────────────────────────────────────────────────┘
```

### Thummim Watchdog

The monitoring and enforcement system running on the host.

```
┌─────────────────────────────────────────────────┐
│                 THUMMIM WATCHDOG                 │
├─────────────────────────────────────────────────┤
│                                                  │
│  DETECTORS (1-second polling):                   │
│    ┌─────────────────────────────────────────┐  │
│    │ Process Detector                        │  │
│    │ • Blocked binary execution              │  │
│    │ • Fork bomb detection                   │  │
│    │ • Suspicious command patterns           │  │
│    └─────────────────────────────────────────┘  │
│    ┌─────────────────────────────────────────┐  │
│    │ Network Detector                        │  │
│    │ • Unauthorized egress attempts          │  │
│    │ • C2 beaconing patterns                 │  │
│    │ • Data exfiltration detection           │  │
│    └─────────────────────────────────────────┘  │
│    ┌─────────────────────────────────────────┐  │
│    │ Filesystem Detector                     │  │
│    │ • Protected path writes                 │  │
│    │ • Suspicious file patterns              │  │
│    │ • Config tampering                      │  │
│    └─────────────────────────────────────────┘  │
│    ┌─────────────────────────────────────────┐  │
│    │ Memory Detector                         │  │
│    │ • Resource exhaustion                   │  │
│    │ • Sustained high usage                  │  │
│    └─────────────────────────────────────────┘  │
│    ┌─────────────────────────────────────────┐  │
│    │ Injection Detector                      │  │
│    │ • Prompt injection patterns             │  │
│    │ • Based on Rehberger's research         │  │
│    └─────────────────────────────────────────┘  │
│                                                  │
│  ENFORCERS (escalation order):                   │
│    Log → Throttle → Block → Freeze → Kill       │
│                                                  │
└─────────────────────────────────────────────────┘
```

## Data Flow

```
┌──────────┐     ┌──────────┐     ┌──────────┐
│  Urim    │────▶│  Audit   │────▶│ Thummim  │
│ Container│     │   Log    │     │ Detector │
└──────────┘     └──────────┘     └──────────┘
     ▲                                   │
     │                                   ▼
     │            ┌──────────┐     ┌──────────┐
     │            │ Thummim  │◀────│ Enforcer │
     └────────────│  Action  │     │  Engine  │
                  └──────────┘     └──────────┘
```

1. Urim logs all actions to audit log
2. Thummim reads audit log (read-only)
3. Detectors analyze for anomalies
4. Enforcers take appropriate action
5. Action is applied via podman API / cgroups

## Communication Channels

### Shared Volumes

- `/urim-thummim/audit`: Urim writes, Thummim reads
- `/urim-thummim/control`: Thummim commands, Urim reads

### Podman API

- Container lifecycle management
- Resource control via cgroups
- Network management

### Signals

- SIGTERM: Graceful shutdown
- SIGUSR1: Status request
- SIGUSR2: Force snapshot

## Security Boundaries

```
┌─────────────────────────────────────────────────────────┐
│                      HOST (Trusted)                      │
│  ┌─────────────────────────────────────────────────┐    │
│  │                THUMMIM (Trusted)                 │    │
│  │  • Full access to podman API                    │    │
│  │  • Read access to audit volume                  │    │
│  │  • Write access to control volume               │    │
│  └─────────────────────────────────────────────────┘    │
│                        │                                 │
│         ═══════════════╪═══════════════                  │
│         ║    SECURITY BOUNDARY    ║                      │
│         ═══════════════╪═══════════════                  │
│                        │                                 │
│  ┌─────────────────────────────────────────────────┐    │
│  │              URIM (Untrusted)                    │    │
│  │  • No access to host                            │    │
│  │  • No access to Thummim process                 │    │
│  │  • Network whitelist only                       │    │
│  │  • Read-only root filesystem                    │    │
│  └─────────────────────────────────────────────────┘    │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

## Resource Model

```yaml
container:
  cpu:
    max_cores: 4
    quota: 400000  # microseconds per period
    period: 100000

  memory:
    max: 8GB
    swap: 1GB
    oom_score_adj: 500

  processes:
    max_pids: 500
    fork_bomb_threshold: 50/sec

  disk:
    max: 50GB
    inodes: 1000000

host:
  thummim:
    cpu: 1 core max
    memory: 512MB max
```

## Network Model

```
┌───────────────────────────────────────────────────────┐
│                     INTERNET                           │
└───────────────────────┬───────────────────────────────┘
                        │
              ┌─────────▼─────────┐
              │   HOST FIREWALL    │
              │   (nftables)       │
              └─────────┬─────────┘
                        │
              ┌─────────▼─────────┐
              │   urim-net        │
              │   (bridge)        │
              │   172.28.0.0/16   │
              └─────────┬─────────┘
                        │
         ┌──────────────┼──────────────┐
         │              │              │
    ┌────▼────┐   ┌────▼────┐   ┌────▼────┐
    │ ALLOWED │   │ALLOWED  │   │ BLOCKED │
    │LLM APIs │   │ Packages│   │   All   │
    └─────────┘   └─────────┘   └─────────┘
```

Allowed domains are enforced at multiple levels:
1. Container DNS (only resolved via host)
2. Firewall rules (nftables)
3. Thummim network detector

### Local Testing Network

For PWA testing with Playwright, local connections are allowed:

```
┌───────────────────────────────────────────────────────┐
│               LOCAL TESTING NETWORK                    │
├───────────────────────────────────────────────────────┤
│                                                        │
│  ALLOWED LOOPBACK:                                     │
│    127.0.0.0/8 (localhost)                            │
│                                                        │
│  ALLOWED PRIVATE RANGES:                               │
│    172.17.0.0/16 (Docker/Podman internal)             │
│                                                        │
│  COMMON DEV PORTS:                                     │
│    3000  - Next.js, Create React App                  │
│    5173  - Vite dev server                            │
│    4173  - Vite preview server                        │
│    8080  - Common alternative                         │
│                                                        │
│  PLAYWRIGHT TESTING:                                   │
│    ✓ Connect to local dev servers                     │
│    ✓ Test against localhost                           │
│    ✓ Screenshot capture                               │
│    ✓ Network interception                             │
│                                                        │
└───────────────────────────────────────────────────────┘
```

## Failure Modes

| Failure | Detection | Response |
|---------|-----------|----------|
| Container escape | SELinux audit | Alert + investigation |
| Detector failure | Health check | Restart detector |
| Enforcer failure | Action timeout | Escalate to next enforcer |
| Audit log full | Disk monitoring | Rotate + alert |
| Network bypass | Traffic analysis | Kill container |

## Performance Characteristics

| Metric | Target | Maximum |
|--------|--------|---------|
| Detection latency | <100ms | 1s |
| Enforcement latency | <500ms | 5s |
| Audit log overhead | <5% | 10% |
| Memory (Thummim) | <100MB | 512MB |
| CPU (Thummim) | <1% | 5% |
