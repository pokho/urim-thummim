# Urim ✠ Thummim Deployment Guide

## Prerequisites

### System Requirements

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| OS | Fedora 40+ | Fedora 41 |
| CPU | 4 cores | 8 cores |
| RAM | 16 GB | 32 GB |
| Disk | 120 GB | 500 GB SSD |
| Kernel | 6.5+ | 6.8+ |

> **Note**: Disk requirement increased to account for Playwright Chromium browser (~400MB) and browser dependencies. RAM should accommodate headless browser instances during testing.

### Software Requirements

```bash
# Required
podman >= 5.0
rust >= 1.75
cargo

# Optional but recommended
selinux (enforcing)
firewalld
```

## Installation

### 1. Clone Repository

```bash
cd ~/dev
git clone <repo-url> urim-thummim
cd urim-thummim
```

### 2. Install Dependencies

```bash
# Fedora
sudo dnf install -y podman rust cargo selinux-policy-targeted

# Ensure podman is configured for rootless
podman info
```

### 3. Configure SELinux

```bash
# Ensure SELinux is enforcing
getenforce  # Should output: Enforcing

# If not, enable it
sudo setenforce 1
```

### 4. Build Components

```bash
# Build Urim container
cd urim
podman build -t urim-thummim:latest .

# Build Thummim watchdog
cd ../thummim
cargo build --release
```

### 5. Configure API Keys

```bash
# Option 1: Environment variables
export ANTHROPIC_API_KEY="your-key-here"

# Option 2: .env file (don't commit!)
cat > .env << EOF
ANTHROPIC_API_KEY=your-key-here
OPENAI_API_KEY=your-key-here
EOF
```

## Configuration

### Urim Configuration

Edit `urim/config/` files:

```bash
# Add allowed domains
vim urim/config/network-whitelist.json

# Adjust resource limits
vim urim/config/resource-limits.json

# Customize allowed tools
vim urim/config/allowed-tools.json
```

### Thummim Configuration

Edit `thummim/config/` files:

```bash
# Detection rules
vim thummim/config/rules.yaml

# Anomaly thresholds
vim thummim/config/thresholds.yaml

# Response mappings
vim thummim/config/responses.yaml
```

## Running

### Quick Start

```bash
# Start everything
./scripts/start.sh

# Or start components separately
./scripts/start.sh urim     # Just the container
./scripts/start.sh thummim  # Just the watchdog
```

### Manual Start

```bash
# Start Urim container
cd urim
podman run -d \
    --name urim \
    --user $(id -u):$(id -g) \
    -v ./workspace:/workspace:Z \
    -v ../shared/audit:/urim-thummim/audit:Z \
    -e ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY}" \
    urim-thummim:latest

# Start Thummim watchdog
cd ../thummim
./target/release/thummim watch --container urim
```

### Check Status

```bash
./scripts/status.sh
```

## Production Deployment

### Systemd Service

Create systemd user service for Thummim:

```bash
mkdir -p ~/.config/systemd/user

cat > ~/.config/systemd/user/thummim.service << EOF
[Unit]
Description=Thummim Security Watchdog
After=podman.service

[Service]
Type=simple
WorkingDirectory=/home/USER/dev/urim-thummim/thummim
ExecStart=/home/USER/dev/urim-thummim/thummim/target/release/thummim daemon
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF

# Enable and start
systemctl --user daemon-reload
systemctl --user enable thummim
systemctl --user start thummim
```

### Urim Container Auto-start

```bash
# Create systemd service for podman container
podman generate systemd --name urim --files --new
mv container-urim.service ~/.config/systemd/user/

systemctl --user enable container-urim
```

### Log Rotation

```bash
# Add to /etc/logrotate.d/urim-thummim
cat << 'EOF' | sudo tee /etc/logrotate.d/urim-thummim
/home/USER/dev/urim-thummim/shared/audit/*.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0640 USER USER
}
EOF
```

### Network Hardening

```bash
# Create dedicated network
podman network create \
    --driver bridge \
    --subnet 172.28.0.0/16 \
    --internal=false \
    urim-net

# Firewall rules (if using firewalld)
sudo firewall-cmd --permanent --zone=trusted \
    --add-source=172.28.0.0/16
sudo firewall-cmd --reload
```

## Monitoring

### Health Checks

```bash
# Container health
podman healthcheck run urim

# Thummim health (via status script)
./scripts/status.sh | grep -A5 "THUMMIM"
```

### Log Monitoring

```bash
# Watch audit log in real-time
tail -f shared/audit/urim.log | jq .

# Watch enforcement actions
tail -f shared/audit/enforcement.log | jq .

# Watch for critical events
grep -i "critical\|injection\|exfil" shared/audit/*.log
```

### Metrics (Optional)

```bash
# Export to Prometheus (if configured)
curl http://localhost:9090/metrics

# Container metrics
podman stats --no-stream urim
```

## Backup & Recovery

### Backup

```bash
# Backup configuration
tar -czvf urim-thummim-config-$(date +%Y%m%d).tar.gz \
    urim/config/ thummim/config/

# Backup workspace
tar -czvf urim-workspace-$(date +%Y%m%d).tar.gz \
    urim/workspace/

# Backup audit logs
tar -czvf urim-audit-$(date +%Y%m%d).tar.gz \
    shared/audit/
```

### Recovery

```bash
# Restore configuration
tar -xzvf urim-thummim-config-YYYYMMDD.tar.gz

# Restore workspace
tar -xzvf urim-workspace-YYYYMMDD.tar.gz

# Rebuild container
cd urim && podman build -t urim-thummim:latest .
```

## Troubleshooting

### Container won't start

```bash
# Check logs
podman logs urim

# Check for port conflicts
ss -tulpn

# Rebuild from scratch
podman build --no-cache -t urim-thummim:latest urim/
```

### Thummim not detecting

```bash
# Check audit log is being written
ls -la shared/audit/urim.log

# Run with debug logging
RUST_LOG=debug ./target/release/thummim watch

# Check permissions
ls -la shared/audit/
```

### Network blocked unexpectedly

```bash
# Check whitelist
cat urim/config/network-whitelist.json | jq .

# Check firewall
sudo iptables -L -n | grep urim

# Temporarily allow all (for debugging)
# WARNING: Not for production
podman network disconnect urim-net urim
podman network connect bridge urim
```

### High resource usage

```bash
# Check container stats
podman stats urim

# Reduce limits in podman-compose.yml
# Or rebuild with smaller resource limits
```

### Playwright issues

```bash
# Verify Playwright is installed
podman exec urim playwright --version

# Check browser installation
podman exec urim ls -la /usr/local/share/playwright/

# Reinstall browsers if needed
podman exec urim playwright install chromium

# Test headless mode
podman exec urim playwright test --headed=false

# Debug test failures
podman exec urim playwright test --debug
```

## Playwright Testing

### Available Capabilities

The Urim container includes Playwright with Chromium for comprehensive PWA testing:

| Feature | Command |
|---------|---------|
| E2E Tests | `playwright test` |
| UI Mode | `playwright test --ui` (requires X11) |
| Codegen | `npx playwright codegen <url>` |
| Screenshots | `playwright screenshot <url> <file>` |
| Trace Viewer | `playwright show-trace <trace.zip>` |

### PWA-Specific Testing

```bash
# Test service worker registration
podman exec urim playwright test --grep "service-worker"

# Test offline functionality
podman exec urim playwright test --grep "offline"

# Test installability
podman exec urim playwright test --grep "installable"

# Test with mobile viewport
podman exec urim playwright test --project="Mobile Chrome"
```

### Resource Considerations

Headless Chromium instances consume significant memory:

| Test Type | Memory per instance |
|-----------|---------------------|
| Simple test | ~100-200 MB |
| Complex app | ~300-500 MB |
| Parallel tests (4) | ~800 MB - 2 GB |

Consider adjusting container memory limits if running many parallel tests.
