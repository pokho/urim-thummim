#!/bin/bash
# Check status of Urim ✠ Thummim Framework

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SHARED_DIR="${PROJECT_DIR}/shared"
URIM_DIR="${PROJECT_DIR}/urim"
THUMMIM_DIR="${PROJECT_DIR}/thummim"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Status indicators
OK="${GREEN}✓${NC}"
WARN="${YELLOW}!${NC}"
FAIL="${RED}✗${NC}"

echo -e "${BLUE}"
echo "  ╔═══════════════════════════════════════════════════════════╗"
echo "  ║                 URIM ✠ THUMMIM STATUS                     ║"
echo "  ╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Container status
echo ""
echo "=== URIM CONTAINER ==="
if podman container exists urim 2>/dev/null; then
    status=$(podman inspect -f '{{.State.Status}}' urim 2>/dev/null)
    case "$status" in
        running)
            echo -e "Status: ${OK} Running"
            ;;
        paused)
            echo -e "Status: ${WARN} Paused (frozen)"
            ;;
        exited)
            echo -e "Status: ${FAIL} Exited"
            ;;
        *)
            echo -e "Status: ${WARN} $status"
            ;;
    esac

    # Resource usage
    echo ""
    echo "Resource Usage:"
    podman stats --no-stream --format "table {{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}\t{{.PIDs}}" urim 2>/dev/null || echo "  Unable to get stats"

    # Container info
    echo ""
    echo "Container Info:"
    echo "  ID: $(podman inspect -f '{{.Id}}' urim 2>/dev/null | cut -c1-12)"
    echo "  Image: $(podman inspect -f '{{.Config.Image}}' urim 2>/dev/null)"
    echo "  Started: $(podman inspect -f '{{.State.StartedAt}}' urim 2>/dev/null)"
else
    echo -e "Status: ${FAIL} Not found"
fi

# Thummim status
echo ""
echo "=== THUMMIM WATCHDOG ==="
pid_file="${SHARED_DIR}/control/thummim.pid"
if [[ -f "$pid_file" ]]; then
    pid=$(cat "$pid_file")
    if kill -0 "$pid" 2>/dev/null; then
        echo -e "Status: ${OK} Running (PID: $pid)"
        # Show recent activity
        if [[ -f "${SHARED_DIR}/audit/enforcement.log" ]]; then
            echo ""
            echo "Recent Enforcement Actions:"
            tail -5 "${SHARED_DIR}/audit/enforcement.log" 2>/dev/null | while read line; do
                echo "  $line"
            done
        fi
    else
        echo -e "Status: ${FAIL} Not running (stale PID file)"
    fi
else
    echo -e "Status: ${WARN} Not started"
fi

# Audit log status
echo ""
echo "=== AUDIT LOGS ==="
audit_dir="${SHARED_DIR}/audit"
if [[ -d "$audit_dir" ]]; then
    for log in "$audit_dir"/*.log; do
        if [[ -f "$log" ]]; then
            size=$(du -h "$log" 2>/dev/null | cut -f1)
            lines=$(wc -l < "$log" 2>/dev/null || echo "0")
            name=$(basename "$log")
            echo -e "  ${OK} $name ($size, $lines lines)"
        fi
    done
else
    echo -e "  ${WARN} Audit directory not found"
fi

# Network status
echo ""
echo "=== NETWORK ==="
if podman container exists urim 2>/dev/null; then
    echo "Network Mode: $(podman inspect -f '{{.HostConfig.NetworkMode}}' urim 2>/dev/null)"
    ip=$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' urim 2>/dev/null)
    if [[ -n "$ip" ]]; then
        echo "Container IP: $ip"
    fi
fi

# Snapshots
echo ""
echo "=== FORENSIC SNAPSHOTS ==="
snapshot_dir="${SHARED_DIR}/audit/snapshots"
if [[ -d "$snapshot_dir" ]]; then
    count=$(find "$snapshot_dir" -maxdepth 1 -type d | wc -l)
    count=$((count - 1))  # Subtract the directory itself
    if [[ $count -gt 0 ]]; then
        echo -e "  ${OK} $count snapshot(s) available"
        ls -lt "$snapshot_dir" | head -5
    else
        echo "  No snapshots"
    fi
else
    echo "  No snapshot directory"
fi

echo ""
