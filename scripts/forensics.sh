#!/bin/bash
# Forensic Analysis Tool for Urim ✠ Thummim
# Extracts and analyzes forensic data after security incidents

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SHARED_DIR="${PROJECT_DIR}/shared"
SNAPSHOT_DIR="${SHARED_DIR}/audit/snapshots"
OUTPUT_DIR="${1:-./forensics-report}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() { echo -e "${BLUE}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; }

# Generate report
generate_report() {
    local report_dir="$1"
    local timestamp=$(date -u +"%Y%m%d_%H%M%S")

    mkdir -p "$report_dir"

    log "Generating forensic report in $report_dir..."

    # Copy all audit logs
    log "  Copying audit logs..."
    cp -r "${SHARED_DIR}/audit/"*.log "$report_dir/" 2>/dev/null || warn "No audit logs found"

    # Copy container logs
    log "  Extracting container logs..."
    podman logs urim > "$report_dir/container-stdout.log" 2> "$report_dir/container-stderr.log" 2>/dev/null || warn "Could not extract container logs"

    # Get container state
    log "  Capturing container state..."
    podman inspect urim > "$report_dir/container-inspect.json" 2>/dev/null || warn "Could not inspect container"

    # List all processes that ran
    log "  Analyzing process history..."
    if [[ -f "${SHARED_DIR}/audit/urim.log" ]]; then
        grep "PROCESS_CREATED" "${SHARED_DIR}/audit/urim.log" | \
            jq -r '.data' 2>/dev/null > "$report_dir/processes.json" || \
            grep "PROCESS_CREATED" "${SHARED_DIR}/audit/urim.log" > "$report_dir/processes.txt"
    fi

    # Analyze network connections
    log "  Analyzing network history..."
    if [[ -f "${SHARED_DIR}/audit/network.log" ]]; then
        cp "${SHARED_DIR}/audit/network.log" "$report_dir/"
    fi

    # Extract unique domains contacted
    log "  Extracting contacted domains..."
    if [[ -f "${SHARED_DIR}/audit/urim.log" ]]; then
        grep -oE 'https?://[^ "]+' "${SHARED_DIR}/audit/urim.log" 2>/dev/null | \
            sort -u > "$report_dir/domains-contacted.txt" || true
    fi

    # Analyze for injection patterns
    log "  Checking for injection indicators..."
    if [[ -f "${SHARED_DIR}/audit/urim.log" ]]; then
        grep -iE "(ignore|disregard|forget|override|bypass|escape)" \
            "${SHARED_DIR}/audit/urim.log" > "$report_dir/injection-indicators.txt" 2>/dev/null || \
            echo "No injection indicators found" > "$report_dir/injection-indicators.txt"
    fi

    # Check for exfiltration attempts
    log "  Checking for exfiltration indicators..."
    if [[ -f "${SHARED_DIR}/audit/urim.log" ]]; then
        grep -iE "(base64|curl.*\||wget.*\||nc.*-e|/dev/tcp)" \
            "${SHARED_DIR}/audit/urim.log" > "$report_dir/exfil-indicators.txt" 2>/dev/null || \
            echo "No exfiltration indicators found" > "$report_dir/exfil-indicators.txt"
    fi

    # Generate summary
    log "  Generating summary..."
    cat > "$report_dir/REPORT.md" << EOF
# Urim ✠ Thummim Forensic Report

Generated: $(date -u +"%Y-%m-%d %H:%M:%S UTC")

## Summary

- Container: urim
- Report Directory: $report_dir

## Files Included

- \`container-inspect.json\` - Full container configuration and state
- \`container-stdout.log\` - Container standard output
- \`container-stderr.log\` - Container standard error
- \`urim.log\` - Audit log from Urim
- \`network.log\` - Network connection log
- \`processes.json/txt\` - Process creation history
- \`domains-contacted.txt\` - Unique domains contacted
- \`injection-indicators.txt\` - Potential prompt injection patterns
- \`exfil-indicators.txt\` - Potential exfiltration patterns

## Analysis Checklist

- [ ] Review container-inspect.json for unexpected configurations
- [ ] Check processes.txt for suspicious binaries
- [ ] Verify domains-contacted.txt against whitelist
- [ ] Investigate any entries in injection-indicators.txt
- [ ] Investigate any entries in exfil-indicators.txt
- [ ] Review network.log for unauthorized connections

## Snapshots

EOF

    # List snapshots
    if [[ -d "$SNAPSHOT_DIR" ]]; then
        for snap in "$SNAPSHOT_DIR"/snapshot_*; do
            if [[ -d "$snap" ]]; then
                echo "- $(basename $snap)" >> "$report_dir/REPORT.md"
            fi
        done
    else
        echo "No snapshots available" >> "$report_dir/REPORT.md"
    fi

    log "Report generated: $report_dir/REPORT.md"
}

# Analyze specific snapshot
analyze_snapshot() {
    local snapshot_dir="$1"

    if [[ ! -d "$snapshot_dir" ]]; then
        error "Snapshot directory not found: $snapshot_dir"
        exit 1
    fi

    log "Analyzing snapshot: $snapshot_dir"

    echo ""
    echo "=== SNAPSHOT CONTENTS ==="
    ls -la "$snapshot_dir"

    echo ""
    echo "=== MANIFEST ==="
    if [[ -f "$snapshot_dir/manifest.json" ]]; then
        jq '.' "$snapshot_dir/manifest.json"
    fi

    echo ""
    echo "=== TRIGGER ANOMALY ==="
    if [[ -f "$snapshot_dir/anomaly.json" ]]; then
        jq '.' "$snapshot_dir/anomaly.json"
    fi

    echo ""
    echo "=== PROCESSES ==="
    if [[ -f "$snapshot_dir/processes.json" ]]; then
        jq '.' "$snapshot_dir/processes.json"
    fi

    echo ""
    echo "=== NETWORK ==="
    if [[ -f "$snapshot_dir/network.json" ]]; then
        jq '.' "$snapshot_dir/network.json"
    fi
}

# List all snapshots
list_snapshots() {
    echo ""
    echo "=== AVAILABLE SNAPSHOTS ==="

    if [[ -d "$SNAPSHOT_DIR" ]]; then
        for snap in "$SNAPSHOT_DIR"/snapshot_*; do
            if [[ -d "$snap" ]]; then
                name=$(basename "$snap")
                created=$(jq -r '.created_at' "$snap/manifest.json" 2>/dev/null || echo "unknown")
                trigger=$(jq -r '.trigger' "$snap/manifest.json" 2>/dev/null || echo "unknown")
                severity=$(jq -r '.severity' "$snap/manifest.json" 2>/dev/null || echo "unknown")
                echo "  $name"
                echo "    Created: $created"
                echo "    Trigger: $trigger"
                echo "    Severity: $severity"
                echo ""
            fi
        done
    else
        echo "  No snapshots available"
    fi
}

# Main
main() {
    case "${1:-report}" in
        report)
            generate_report "${2:-$OUTPUT_DIR}"
            ;;
        list)
            list_snapshots
            ;;
        analyze)
            analyze_snapshot "$2"
            ;;
        *)
            echo "Usage: $0 {report [output_dir]|list|analyze <snapshot_dir>}"
            exit 1
            ;;
    esac
}

main "$@"
