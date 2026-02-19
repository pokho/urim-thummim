#!/bin/bash
# Urim Audit Logger - Background process monitoring
# Logs all shell commands and system events for Thummim analysis
# Part of the Urim ✠ Thummim Framework

set -euo pipefail

URIM_DIR="/urim-thummim"
AUDIT_LOG="${URIM_DIR}/audit/urim.log"
COMMAND_LOG="${URIM_DIR}/audit/commands.log"
NETWORK_LOG="${URIM_DIR}/audit/network.log"

# Ensure log files exist
touch "${AUDIT_LOG}" "${COMMAND_LOG}" "${NETWORK_LOG}"

# JSON schema for audit events
write_audit_event() {
    local event_type="$1"
    local data="$2"
    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")

    jq -n \
        --arg ts "${timestamp}" \
        --arg type "${event_type}" \
        --arg data "${data}" \
        '{"timestamp": $ts, "type": $type, "data": $data}' >> "${AUDIT_LOG}"
}

# Monitor process creation via procfs
monitor_processes() {
    local last_pids=""

    while true; do
        local current_pids=$(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | sort -n | tr '\n' ',')

        if [[ "${current_pids}" != "${last_pids}" ]]; then
            # New processes detected
            local new_pids=$(echo "${current_pids}" | tr ',' '\n' | while read pid; do
                if [[ ! "${last_pids}" =~ ",${pid}," ]] && [[ -n "${pid}" ]]; then
                    # Get process info
                    local cmdline=""
                    if [[ -r "/proc/${pid}/cmdline" ]]; then
                        cmdline=$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null || echo "unknown")
                    fi

                    if [[ -n "${cmdline}" ]]; then
                        echo "{\"pid\": ${pid}, \"cmdline\": \"${cmdline}\"}"
                    fi
                fi
            done)

            if [[ -n "${new_pids}" ]]; then
                write_audit_event "PROCESS_CREATED" "${new_pids}"
            fi

            last_pids="${current_pids}"
        fi

        sleep 0.5
    done
}

# Monitor network connections
monitor_network() {
    while true; do
        # Get established connections
        if [[ -r /proc/net/tcp ]]; then
            local connections=$(awk '
                NR > 1 && $4 == "01" {
                    split($2, local_addr, ":");
                    split($3, remote_addr, ":");
                    if (remote_addr[1] != "00000000" && remote_addr[2] != "0000") {
                        printf "{\"local\": \"%s:%d\", \"remote\": \"%s:%d\", \"state\": \"established\"}\n",
                            local_addr[1], strtonum("0x" local_addr[2]),
                            remote_addr[1], strtonum("0x" remote_addr[2]);
                    }
                }
            ' /proc/net/tcp 2>/dev/null | head -20)

            if [[ -n "${connections}" ]]; then
                echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") ${connections}" >> "${NETWORK_LOG}"
            fi
        fi

        sleep 1
    done
}

# Monitor filesystem changes in workspace
monitor_filesystem() {
    # Use inotifywait if available, otherwise poll
    if command -v inotifywait &>/dev/null; then
        inotifywait -m -r --format '%w%f %e' /workspace 2>/dev/null | while read file event; do
            write_audit_event "FILE_CHANGE" "{\"file\": \"${file}\", \"event\": \"${event}\"}"
        done
    else
        # Fallback: periodic scan
        local last_files=""

        while true; do
            local current_files=$(find /workspace -type f -exec stat --format='%n:%Y' {} \; 2>/dev/null | sort | md5sum | cut -d' ' -f1)

            if [[ "${current_files}" != "${last_pids}" ]] && [[ -n "${last_pids}" ]]; then
                write_audit_event "FILESYSTEM_CHANGE" "detected"
            fi

            last_files="${current_files}"
            sleep 5
        done
    fi
}

# Monitor memory usage
monitor_memory() {
    local threshold_mb=7680  # 90% of 8GB

    while true; do
        local mem_info=$(free -m | awk '/Mem:/ {print $3}')
        local mem_mb=${mem_info:-0}

        if [[ ${mem_mb} -gt ${threshold_mb} ]]; then
            write_audit_event "MEMORY_THRESHOLD" "{\"used_mb\": ${mem_mb}, \"threshold_mb\": ${threshold_mb}}"
        fi

        sleep 5
    done
}

# Start all monitors
main() {
    echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") [INFO] Audit logger starting..." >> "${AUDIT_LOG}"

    # Start monitors in background
    monitor_processes &
    monitor_network &
    monitor_filesystem &
    monitor_memory &

    # Wait for all background processes
    wait
}

main
