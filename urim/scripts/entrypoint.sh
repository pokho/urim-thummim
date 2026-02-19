#!/bin/bash
# Urim Entrypoint - Secure container initialization
# Part of the Urim ✠ Thummim Framework

set -euo pipefail

URIM_DIR="/urim-thummim"
AUDIT_LOG="${URIM_DIR}/audit/urim.log"
CONFIG_DIR="${URIM_DIR}/config"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log() {
    local level="$1"
    shift
    local message="$*"
    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    echo -e "${timestamp} [${level}] ${message}" >> "${AUDIT_LOG}"

    case "${level}" in
        INFO)  echo -e "${BLUE}[INFO]${NC} ${message}" ;;
        WARN)  echo -e "${YELLOW}[WARN]${NC} ${message}" ;;
        ERROR) echo -e "${RED}[ERROR]${NC} ${message}" ;;
        SECURITY) echo -e "${RED}[SECURITY]${NC} ${message}" ;;
    esac
}

check_api_keys() {
    log INFO "Checking API key configuration..."

    local keys_found=0

    if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
        log INFO "ANTHROPIC_API_KEY configured (${#ANTHROPIC_API_KEY} chars)"
        ((keys_found++))
    fi

    if [[ -n "${OPENAI_API_KEY:-}" ]]; then
        log INFO "OPENAI_API_KEY configured (${#OPENAI_API_KEY} chars)"
        ((keys_found++))
    fi

    if [[ -n "${OPENROUTER_API_KEY:-}" ]]; then
        log INFO "OPENROUTER_API_KEY configured (${#OPENROUTER_API_KEY} chars)"
        ((keys_found++))
    fi

    if [[ ${keys_found} -eq 0 ]]; then
        log WARN "No API keys configured. Agent functionality will be limited."
    fi
}

validate_environment() {
    log INFO "Validating container environment..."

    # Check we're running as non-root
    if [[ ${EUID} -eq 0 ]]; then
        log SECURITY "Running as root - this is not recommended!"
    else
        log INFO "Running as non-root user: $(whoami)"
    fi

    # Check workspace exists and is writable
    if [[ ! -d "/workspace" ]]; then
        log ERROR "Workspace directory missing!"
        exit 1
    fi

    if [[ ! -w "/workspace" ]]; then
        log ERROR "Workspace not writable!"
        exit 1
    fi

    # Check audit directory
    if [[ ! -d "${URIM_DIR}/audit" ]]; then
        log ERROR "Audit directory missing!"
        exit 1
    fi

    log INFO "Environment validation complete"
}

setup_audit() {
    log INFO "Initializing audit logging..."

    # Create audit log with proper permissions
    touch "${AUDIT_LOG}" 2>/dev/null || {
        log ERROR "Cannot create audit log at ${AUDIT_LOG}"
        exit 1
    }

    # Log startup event
    cat >> "${AUDIT_LOG}" << EOF
$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] ========== URIM CONTAINER STARTED ==========
$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] Container ID: $(hostname)
$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] User: $(whoami)
$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] Workspace: /workspace
$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] Config: ${CONFIG_DIR}
$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] =============================================
EOF
}

start_audit_logger() {
    # Start background process to monitor and log commands
    if [[ -x "${URIM_DIR}/scripts/audit-logger.sh" ]]; then
        log INFO "Starting audit logger..."
        "${URIM_DIR}/scripts/audit-logger.sh" &
        echo $! > "${URIM_DIR}/audit/audit-logger.pid"
        log INFO "Audit logger started (PID: $(cat ${URIM_DIR}/audit/audit-logger.pid))"
    fi
}

# Main entrypoint
main() {
    echo -e "${GREEN}"
    echo "  ╔═══════════════════════════════════════════════════════════╗"
    echo "  ║                    URIM ✠ THUMMIM                         ║"
    echo "  ║                    Lights & Revelations                   ║"
    echo "  ╠═══════════════════════════════════════════════════════════╣"
    echo "  ║  Secure Agentic AI Development Framework                  ║"
    echo "  ║  Based on Rehberger's Agentic ProbLLMs Research (39c3)    ║"
    echo "  ╚═══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    setup_audit
    validate_environment
    check_api_keys
    start_audit_logger

    log INFO "Urim container ready. Executing command: $*"

    # Execute the command passed to the container
    exec "$@"
}

main "$@"
