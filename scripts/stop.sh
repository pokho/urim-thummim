#!/bin/bash
# Stop Urim ✠ Thummim Framework
# Gracefully shuts down both components

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SHARED_DIR="${PROJECT_DIR}/shared"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() { echo -e "${GREEN}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }

# Stop Thummim watchdog
stop_thummim() {
    local pid_file="${SHARED_DIR}/control/thummim.pid"

    if [[ -f "$pid_file" ]]; then
        local pid=$(cat "$pid_file")
        if kill -0 "$pid" 2>/dev/null; then
            log "Stopping Thummim (PID: $pid)..."
            kill -TERM "$pid" 2>/dev/null || true
            sleep 2
            kill -KILL "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
}

# Stop Dashboard server
stop_dashboard() {
    local pid_file="${SHARED_DIR}/control/dashboard.pid"

    if [[ -f "$pid_file" ]]; then
        local pid=$(cat "$pid_file")
        if kill -0 "$pid" 2>/dev/null; then
            log "Stopping Dashboard (PID: $pid)..."
            kill -TERM "$pid" 2>/dev/null || true
            sleep 1
            kill -KILL "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
}

# Stop Urim container
stop_urim() {
    if podman container exists urim 2>/dev/null; then
        log "Stopping Urim container..."
        podman stop -t 10 urim 2>/dev/null || true

        read -p "Remove container? [y/N] " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            podman rm urim 2>/dev/null || true
        fi
    fi
}

# Main
main() {
    log "Stopping Urim ✠ Thummim Framework..."

    stop_dashboard
    stop_thummim
    stop_urim

    log "Framework stopped"
}

main "$@"
