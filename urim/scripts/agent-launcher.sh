#!/bin/bash
# Urim Agent Launcher - Start AI coding agents inside container
# Part of the Urim ✠ Thummim Framework

set -euo pipefail

URIM_DIR="/urim-thummim"
AUDIT_LOG="${URIM_DIR}/audit/urim.log"
WORKSPACE="/workspace"

log() {
    echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] $1" >> "${AUDIT_LOG}"
    echo "[INFO] $1"
}

# Available agents
AGENTS=(
    "claude-code:claude"
    "aider:aider"
    "cursor:cursor"
    "copilot:github-copilot-cli"
)

list_agents() {
    echo "Available agents:"
    echo "  claude-code  - Anthropic's Claude Code CLI"
    echo "  aider        - Aider AI pair programming"
    echo "  cursor       - Cursor AI (if installed)"
    echo "  copilot      - GitHub Copilot CLI"
}

check_agent() {
    local agent="$1"

    case "${agent}" in
        claude-code|claude)
            if command -v claude &>/dev/null; then
                echo "claude"
                return 0
            fi
            ;;
        aider)
            if command -v aider &>/dev/null; then
                echo "aider"
                return 0
            fi
            ;;
        cursor)
            if command -v cursor &>/dev/null; then
                echo "cursor"
                return 0
            fi
            ;;
        copilot)
            if command -v github-copilot-cli &>/dev/null; then
                echo "github-copilot-cli"
                return 0
            fi
            ;;
    esac

    return 1
}

install_claude_code() {
    log "Installing Claude Code CLI..."

    # Check for npm
    if ! command -v npm &>/dev/null; then
        log "npm not available, cannot install Claude Code"
        return 1
    fi

    npm install -g @anthropic-ai/claude-code 2>/dev/null || {
        log "Failed to install Claude Code via npm"
        return 1
    }

    log "Claude Code installed successfully"
    return 0
}

install_aider() {
    log "Installing Aider..."

    # Use pip or uv
    if command -v uv &>/dev/null; then
        uv pip install aider-chat 2>/dev/null || {
            log "Failed to install Aider via uv"
            return 1
        }
    elif command -v pip3 &>/dev/null; then
        pip3 install --user aider-chat 2>/dev/null || {
            log "Failed to install Aider via pip"
            return 1
        }
    else
        log "No Python package manager available"
        return 1
    fi

    log "Aider installed successfully"
    return 0
}

launch_agent() {
    local agent="$1"
    shift
    local args=("$@")

    local binary=""
    binary=$(check_agent "${agent}") || {
        echo "Agent '${agent}' not found. Attempting to install..."

        case "${agent}" in
            claude-code|claude)
                install_claude_code || exit 1
                binary="claude"
                ;;
            aider)
                install_aider || exit 1
                binary="aider"
                ;;
            *)
                echo "Unknown agent: ${agent}"
                list_agents
                exit 1
                ;;
        esac
    }

    log "Launching ${agent} (${binary}) in ${WORKSPACE}"
    log "Arguments: ${args[*]:-none}"

    # Set up environment for agent
    cd "${WORKSPACE}"

    # Launch with audit wrapper
    exec "${binary}" "${args[@]}"
}

# Main
main() {
    if [[ $# -eq 0 ]]; then
        echo "Usage: $0 <agent> [args...]"
        echo ""
        list_agents
        exit 1
    fi

    local agent="$1"
    shift

    launch_agent "${agent}" "$@"
}

main "$@"
