#!/bin/bash
# Start Urim ✠ Thummim Framework
# Launches both the container and the watchdog

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
URIM_DIR="${PROJECT_DIR}/urim"
THUMMIM_DIR="${PROJECT_DIR}/thummim"
SHARED_DIR="${PROJECT_DIR}/shared"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() { echo -e "${BLUE}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# Check dependencies
check_dependencies() {
    log "Checking dependencies..."

    # Podman
    if ! command -v podman &>/dev/null; then
        error "podman not found. Please install podman."
    fi

    # Rust (for Thummim)
    if ! command -v cargo &>/dev/null; then
        warn "cargo not found. Thummim will need to be built manually."
    fi
}

# Build Urim container
build_urim() {
    log "Building Urim container..."

    cd "${URIM_DIR}"

    podman build \
        --build-arg USER_ID=$(id -u) \
        --build-arg GROUP_ID=$(id -g) \
        -t urim-thummim:latest \
        . || error "Failed to build Urim container"

    log "Urim container built successfully"
}

# Build Thummim watchdog
build_thummim() {
    log "Building Thummim watchdog..."

    cd "${THUMMIM_DIR}"

    if command -v cargo &>/dev/null; then
        cargo build --release || warn "Failed to build Thummim (continuing anyway)"
    else
        warn "Skipping Thummim build - cargo not available"
    fi
}

# Start Urim container
start_urim() {
    log "Starting Urim container..."

    cd "${URIM_DIR}"

    # Create shared directories
    mkdir -p "${SHARED_DIR}/audit"
    mkdir -p "${SHARED_DIR}/control"

    # Check if container already exists
    if podman container exists urim 2>/dev/null; then
        warn "Container 'urim' already exists. Removing..."
        podman rm -f urim 2>/dev/null || true
    fi

    # Run container with environment variables
    podman run -d \
        --name urim \
        --user $(id -u):$(id -g) \
        --read-only \
        --tmpfs /tmp:size=1G,mode=1777 \
        --tmpfs /var/tmp:size=512M,mode=1777 \
        --tmpfs /run:size=128M,mode=755 \
        --cpus 4 \
        --memory 8g \
        --pids-limit 500 \
        --security-opt no-new-privileges=true \
        --cap-drop ALL \
        -v "${URIM_DIR}/workspace:/workspace:Z" \
        -v "${SHARED_DIR}/audit:/urim-thummim/audit:Z" \
        -v "${URIM_DIR}/config:/urim-thummim/config:ro,Z" \
        -v "${SHARED_DIR}/control:/urim-thummim/control:Z" \
        -e ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-}" \
        -e OPENAI_API_KEY="${OPENAI_API_KEY:-}" \
        -e OPENROUTER_API_KEY="${OPENROUTER_API_KEY:-}" \
        urim-thummim:latest \
        || error "Failed to start Urim container"

    log "Urim container started (ID: $(podman ps -q -f name=urim))"
}

# Start Thummim watchdog
start_thummim() {
    log "Starting Thummim watchdog..."

    cd "${THUMMIM_DIR}"

    # Check if binary exists
    if [[ -x "./target/release/thummim" ]]; then
        ./target/release/thummim watch --container urim &
        echo $! > "${SHARED_DIR}/control/thummim.pid"
        log "Thummim watchdog started (PID: $(cat ${SHARED_DIR}/control/thummim.pid))"
    else
        warn "Thummim binary not found. Running in dev mode..."
        cargo run --release -- watch --container urim &
        echo $! > "${SHARED_DIR}/control/thummim.pid"
    fi
}

# Build dashboard
build_dashboard() {
    log "Building Thummim with dashboard feature..."

    cd "${THUMMIM_DIR}"

    if command -v cargo &>/dev/null; then
        cargo build --release --features dashboard || warn "Failed to build dashboard (continuing anyway)"
    else
        warn "Skipping dashboard build - cargo not available"
    fi
}

# Start Dashboard server
start_dashboard() {
    log "Starting Dashboard server..."

    cd "${THUMMIM_DIR}"

    local port="${DASHBOARD_PORT:-8080}"

    # Check if binary exists with dashboard feature
    if [[ -x "./target/release/thummim" ]]; then
        ./target/release/thummim dashboard --port "$port" &
        echo $! > "${SHARED_DIR}/control/dashboard.pid"
        log "Dashboard started at http://localhost:$port/ (PID: $(cat ${SHARED_DIR}/control/dashboard.pid))"
    else
        warn "Dashboard binary not found. Building..."
        cargo build --release --features dashboard || error "Failed to build dashboard"
        ./target/release/thummim dashboard --port "$port" &
        echo $! > "${SHARED_DIR}/control/dashboard.pid"
        log "Dashboard started at http://localhost:$port/ (PID: $(cat ${SHARED_DIR}/control/dashboard.pid))"
    fi
}

# Print status
print_status() {
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}    Urim ✠ Thummim Framework Started${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    echo "Container: $(podman ps -f name=urim --format '{{.ID}}' 2>/dev/null || echo 'not running')"
    echo "Audit logs: ${SHARED_DIR}/audit/"

    if [[ -f "${SHARED_DIR}/control/dashboard.pid" ]]; then
        local dash_pid=$(cat "${SHARED_DIR}/control/dashboard.pid" 2>/dev/null)
        if kill -0 "$dash_pid" 2>/dev/null; then
            echo "Dashboard: http://localhost:${DASHBOARD_PORT:-8080}/ (PID: $dash_pid)"
        fi
    fi

    echo ""
    echo "To connect to Urim:"
    echo "  podman exec -it urim bash"
    echo ""
    echo "To check Thummim status:"
    echo "  cat ${SHARED_DIR}/audit/enforcement.log"
    echo ""
    echo "To stop:"
    echo "  ${SCRIPT_DIR}/stop.sh"
    echo ""
}

# Main
main() {
    echo -e "${GREEN}"
    echo "  ╔═══════════════════════════════════════════════════════════╗"
    echo "  ║                    URIM ✠ THUMMIM                         ║"
    echo "  ║                    Lights & Revelations                   ║"
    echo "  ╚═══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    check_dependencies

    case "${1:-all}" in
        urim)
            start_urim
            ;;
        thummim)
            start_thummim
            ;;
        dashboard)
            build_dashboard
            start_dashboard
            ;;
        build)
            build_urim
            build_thummim
            ;;
        all|*)
            build_urim
            start_urim
            start_thummim
            ;;
    esac

    print_status
}

main "$@"
