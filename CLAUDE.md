# Urim ✠ Thummim - Claude Code Integration

This file provides guidance for Claude Code when working with this framework.

## Overview

Urim ✠ Thummim is a secure agentic AI development framework designed to mitigate the vulnerabilities identified in Johann Rehberger's "Agentic ProbLLMs" talk (39c3).

### Components

- **Urim** (אוּרִים - "Lights"): The creative container where AI agents operate
- **Thummim** (תֻמִּים - "Truths"): The security watchdog that monitors and enforces

## Quick Start

```bash
# Start the framework
./scripts/start.sh

# Check status
./scripts/status.sh

# Connect to Urim container
podman exec -it urim bash

# Stop the framework
./scripts/stop.sh
```

## Development Workflow

### Building

```bash
# Build Urim container
cd urim && podman build -t urim-thummim:latest .

# Build Thummim watchdog
cd thummim && cargo build --release
```

### Testing

```bash
# Run Rust tests
cd thummim && cargo test

# Test specific detector
cd thummim && cargo test injection
```

### Running in Development

```bash
# Start Urim only
./scripts/start.sh urim

# Start Thummim in foreground (for debugging)
cd thummim && cargo run -- watch --container urim
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     HOST SYSTEM                              │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │                    THUMMIM                               │ │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────────┐   │ │
│  │  │ Process │ │ Network │ │ Filesys │ │ Injection   │   │ │
│  │  │Detector │ │Detector │ │Detector │ │ Detector    │   │ │
│  │  └────┬────┘ └────┬────┘ └────┬────┘ └──────┬──────┘   │ │
│  │       └───────────┴───────────┴─────────────┘          │ │
│  │                         │                               │ │
│  │              ┌──────────▼──────────┐                   │ │
│  │              │   Enforcement Layer  │                   │ │
│  │              │ Log→Throttle→Block   │                   │ │
│  │              │ →Freeze→Snapshot→Kill│                   │ │
│  │              └──────────┬──────────┘                   │ │
│  └─────────────────────────┼───────────────────────────────┘ │
│                            │ podman API / cgroups            │
│  ┌─────────────────────────▼───────────────────────────────┐ │
│  │                    URIM CONTAINER                        │ │
│  │  ┌─────────────────────────────────────────────────┐    │ │
│  │  │              AI Agent (Claude Code)              │    │ │
│  │  └─────────────────────────────────────────────────┘    │ │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐                   │ │
│  │  │/workspace│ │ audit   │ │ tools   │                   │ │
│  │  └─────────┘ └─────────┘ └─────────┘                   │ │
│  └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

## Security Features

### Detectors

1. **Process Detector**: Monitors for blocked binaries, fork bombs
2. **Network Detector**: Whitelist enforcement, C2 detection
3. **Filesystem Detector**: Protected paths, suspicious patterns
4. **Memory Detector**: Resource exhaustion attacks
5. **Injection Detector**: Prompt injection patterns

### Enforcement Actions (Escalation Order)

1. **Log**: Record anomaly for review
2. **Throttle**: Reduce container resources
3. **Block**: Disable network access
4. **Freeze**: Pause container execution
5. **Snapshot**: Create forensic snapshot
6. **Kill**: Terminate container

## Configuration

- `urim/config/` - Container configuration
  - `allowed-tools.json` - Whitelisted binaries
  - `network-whitelist.json` - Allowed domains
  - `resource-limits.json` - CPU/memory limits

- `thummim/config/` - Watchdog configuration
  - `rules.yaml` - Detection rules
  - `thresholds.yaml` - Anomaly thresholds
  - `responses.yaml` - Response mappings

## Troubleshooting

### Container won't start

```bash
# Check logs
podman logs urim

# Check if port is in use
ss -tulpn | grep <port>

# Rebuild container
cd urim && podman build --no-cache -t urim-thummim:latest .
```

### Thummim not detecting issues

```bash
# Check if audit logs are being written
ls -la shared/audit/

# Run Thummim with debug logging
cd thummim && RUST_LOG=debug cargo run -- watch
```

### Network blocking not working

```bash
# Check container network
podman inspect urim | jq '.[0].NetworkSettings'

# Manually disconnect
podman network disconnect urim-net urim
```

## PWA Development & Testing

The container includes Playwright with Chromium for PWA testing:

```bash
# Run E2E tests
playwright test

# Test PWA features specifically
playwright test e2e/pwa.spec.ts

# Take screenshots for visual regression
npx playwright screenshot http://localhost:5173 screenshot.png

# Generate test code interactively
npx playwright codegen http://localhost:5173

# Test service worker
playwright test --grep "service worker"

# Test offline mode
npx playwright test --headed --offline
```

### Common PWA Test Patterns

```typescript
// Test PWA installability
test('PWA is installable', async ({ page }) => {
  await page.goto('/');
  const installPrompt = await page.evaluate(() => {
    return new Promise(resolve => {
      window.addEventListener('beforeinstallprompt', e => resolve(true));
      setTimeout(() => resolve(false), 1000);
    });
  });
  expect(installPrompt).toBe(true);
});

// Test service worker registration
test('Service worker is registered', async ({ page }) => {
  await page.goto('/');
  const swReg = await page.evaluate(() =>
    navigator.serviceWorker.getRegistration()
  );
  expect(swReg).toBeTruthy();
});

// Test offline functionality
test('App works offline', async ({ page, context }) => {
  await page.goto('/');
  await context.setOffline(true);
  await page.reload();
  await expect(page.locator('body')).toBeVisible();
});
```

## Key Files

| File | Purpose |
|------|---------|
| `urim/Containerfile` | Podman container definition |
| `thummim/src/monitor.rs` | Main monitoring loop |
| `thummim/src/detectors/injection.rs` | Prompt injection detection |
| `thummim/config/rules.yaml` | Detection rules |
| `shared/schemas/audit-event.schema.json` | Audit event schema |

## Adding New Detection Rules

1. Add pattern to `thummim/config/rules.yaml`
2. Optionally add Rust code in `thummim/src/detectors/`
3. Test with `cargo test`

## API Key Management

API keys are injected at container start via environment variables:

```bash
export ANTHROPIC_API_KEY="your-key"
./scripts/start.sh urim
```

Never commit API keys to the repository.
