#!/bin/bash
# =============================================================================
# setup_slm_cpuset.sh - CPU Set Isolation Setup for SLM
# =============================================================================
#
# This script configures CPU and memory cpuset isolation for the SLM daemon.
# It reserves dedicated CPU cores and memory nodes for SLM inference to ensure
# it never impacts standard workloads.
#
# Usage:
#   ./setup_slm_cpuset.sh [--setup] [--cleanup] [--status]
#
# Requirements:
#   - Root privileges
#   - cgroup v2 (cgroup2 filesystem)
#   - Kernel configured with CONFIG_CPUSETS=y
#
# Author: SLM Kernel Team
# License: GPL v2
# Version: 1.0
# =============================================================================

set -e

# Configuration
SLM_CPUSET_NAME="slm"
SLM_CPUSET_PATH="/sys/fs/cgroup/cpuset/${SLM_CPUSET_NAME}"
CPUSET_MOUNT="/sys/fs/cgroup/cpuset"

# CPU cores to reserve for SLM (adjust based on your system)
# Default: CPU 8-15 (typical for many-core systems)
SLM_CPUS="${SLM_CPUS:-8-15}"
SLM_CPUS_LIST="8,9,10,11,12,13,14,15"

# Memory nodes for SLM (typically NUMA node 1 if available)
SLM_MEM_NODES="${SLM_MEM_NODES:-1}"

# Parent cpuset (typically root or system.slice)
PARENT_CPUSET="${PARENT_CPUSET:-/sys/fs/cgroup/cpuset/system.slice}"

# -----------------------------------------------------------------------------
# Functions
# -----------------------------------------------------------------------------

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

error() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ERROR: $*" >&2
}

die() {
    error "$*"
    exit 1
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        die "This script must be run as root"
    fi
}

check_cpuset_mount() {
    if [[ ! -d "${CPUSET_MOUNT}" ]]; then
        die "cgroup v2 cpuset not mounted at ${CPUSET_MOUNT}"
    fi
}

get_available_cpus() {
    # Get list of all online CPUs
    cat /sys/devices/system/cpu/online 2>/dev/null || echo "0-N"
}

get_online_cpus() {
    # Get list of all online CPUs
    cat /sys/devices/system/cpu/online 2>/dev/null || echo "0"
}

# -----------------------------------------------------------------------------
# Setup Function
# -----------------------------------------------------------------------------

do_setup() {
    log "Setting up SLM cpuset..."

    check_root
    check_cpuset_mount

    # Create SLM cpuset directory
    if [[ -d "${SLM_CPUSET_PATH}" ]]; then
        log "SLM cpuset already exists, recreating..."
        rmdir "${SLM_CPUSET_PATH}" 2>/dev/null || {
            # Kill any processes in the cpuset first
            if [[ -f "${SLM_CPUSET_PATH}/cgroup.procs" ]]; then
                local pids
                pids=$(cat "${SLM_CPUSET_PATH}/cgroup.procs" 2>/dev/null || true)
                if [[ -n "${pids}" ]]; then
                    log "Moving existing processes to parent cpuset..."
                    for pid in ${pids}; do
                        echo "${pid}" > "${PARENT_CPUSET}/cgroup.procs" 2>/dev/null || true
                    done
                fi
            fi
            rmdir "${SLM_CPUSET_PATH}" || die "Failed to remove existing cpuset"
        }
    fi

    # Create the cpuset
    mkdir -p "${SLM_CPUSET_PATH}" || die "Failed to create cpuset directory"

    # Configure CPU exclusive allocation
    # CPUs in this cpuset will be isolated from scheduler load balancing
    echo "${SLM_CPUS}" > "${SLM_CPUSET_PATH}/cpus.cpus.effective" 2>/dev/null || \
    echo "${SLM_CPUS_LIST}" > "${SLM_CPUSET_PATH}/cpus.cpus.effective"

    # Set memory nodes (if applicable)
    if [[ -f "${SLM_CPUSET_PATH}/mems.mems.effective" ]]; then
        echo "${SLM_MEM_NODES}" > "${SLM_CPUSET_PATH}/mems.mems.effective"
    fi

    # Disable CPU balancing for this cpuset
    # This prevents the scheduler from migrating processes in/out
    echo 0 > "${SLM_CPUSET_PATH}/cpuset.cpu_balanced" 2>/dev/null || true

    # Set scheduling flags
    # SCHED_LOAD_BALANCE: disable to prevent load balancing
    # MEM_MIGRATION: enable for memory locality
    echo 0 > "${SLM_CPUSET_PATH}/cpuset.sched_load_balance" 2>/dev/null || true
    echo 1 > "${SLM_CPUSET_PATH}/cpuset.memory_migrate" 2>/dev/null || true

    # Configure memory pressure
    if [[ -f "${SLM_CPUSET_PATH}/memory.pressure_level.enabled" ]]; then
        echo "yes" > "${SLM_CPUSET_PATH}/memory.pressure_level.enabled"
    fi

    # Set memory high watermark (prevent OOM within SLM cpuset)
    if [[ -f "${SLM_CPUSET_PATH}/memory.high" ]]; then
        # Set to 90% of available memory in this node
        echo $(( 90 * 1024 * 1024 * 1024 )) > "${SLM_CPUSET_PATH}/memory.high"
    fi

    # Disable memory swap for SLM (keep everything in RAM)
    if [[ -f "${SLM_CPUSET_PATH}/memory.swap.max" ]]; then
        echo 0 > "${SLM_CPUSET_PATH}/memory.swap.max"
    fi

    # Configure CPU scheduler
    if [[ -f "${SLM_CPUSET_PATH}/cpu.weight" ]]; then
        # Give SLM high priority
        echo 1024 > "${SLM_CPUSET_PATH}/cpu.weight"
    fi

    # Set up CPU quota if needed
    if [[ -f "${SLM_CPUSET_PATH}/cpu.max" ]]; then
        # Allow full use of reserved CPUs
        echo "max" > "${SLM_CPUSET_PATH}/cpu.max"
    fi

    # Create tasks file with proper permissions
    touch "${SLM_CPUSET_PATH}/cgroup.procs"
    chmod 0644 "${SLM_CPUSET_PATH}/cgroup.procs"

    log "SLM cpuset created successfully"
    log "  Path: ${SLM_CPUSET_PATH}"
    log "  CPUs: ${SLM_CPUS}"
    log "  Memory nodes: ${SLM_MEM_NODES}"

    # Verify configuration
    do_status
}

# -----------------------------------------------------------------------------
# Cleanup Function
# -----------------------------------------------------------------------------

do_cleanup() {
    log "Cleaning up SLM cpuset..."

    check_root

    if [[ ! -d "${SLM_CPUSET_PATH}" ]]; then
        log "SLM cpuset does not exist, nothing to clean"
        return 0
    fi

    # Move any remaining processes to parent
    if [[ -f "${SLM_CPUSET_PATH}/cgroup.procs" ]]; then
        local pids
        pids=$(cat "${SLM_CPUSET_PATH}/cgroup.procs" 2>/dev/null || true)
        if [[ -n "${pids}" ]]; then
            log "Moving ${pids} to parent cpuset..."
            for pid in ${pids}; do
                echo "${pid}" > "${PARENT_CPUSET}/cgroup.procs" 2>/dev/null || true
            done
        fi
    fi

    # Remove the cpuset
    rmdir "${SLM_CPUSET_PATH}" || die "Failed to remove cpuset"

    log "SLM cpuset cleaned up successfully"
}

# -----------------------------------------------------------------------------
# Status Function
# -----------------------------------------------------------------------------

do_status() {
    log "SLM cpuset status:"

    if [[ ! -d "${SLM_CPUSET_PATH}" ]]; then
        log "  SLM cpuset does not exist"
        return 1
    fi

    echo "  Path: ${SLM_CPUSET_PATH}"

    # CPU configuration
    if [[ -f "${SLM_CPUSET_PATH}/cpuset.cpus" ]]; then
        echo "  Configured CPUs: $(cat ${SLM_CPUSET_PATH}/cpuset.cpus)"
    fi
    if [[ -f "${SLM_CPUSET_PATH}/cpuset.cpus.effective" ]]; then
        echo "  Effective CPUs: $(cat ${SLM_CPUSET_PATH}/cpuset.cpus.effective)"
    fi

    # Memory configuration
    if [[ -f "${SLM_CPUSET_PATH}/cpuset.mems" ]]; then
        echo "  Configured Memory Nodes: $(cat ${SLM_CPUSET_PATH}/cpuset.mems)"
    fi
    if [[ -f "${SLM_CPUSET_PATH}/cpuset.mems.effective" ]]; then
        echo "  Effective Memory Nodes: $(cat ${SLM_CPUSET_PATH}/cpuset.mems.effective)"
    fi

    # Load balancing
    if [[ -f "${SLM_CPUSET_PATH}/cpuset.sched_load_balance" ]]; then
        echo "  Load Balancing: $(cat ${SLM_CPUSET_PATH}/cpuset.sched_load_balance)"
    fi

    # Process count
    if [[ -f "${SLM_CPUSET_PATH}/cgroup.procs" ]]; then
        local pids
        pids=$(cat "${SLM_CPUSET_PATH}/cgroup.procs" 2>/dev/null | wc -l || echo 0)
        echo "  Processes: ${pids}"
    fi

    return 0
}

# -----------------------------------------------------------------------------
# Add Process Function
# -----------------------------------------------------------------------------

do_add_process() {
    local pid="$1"

    if [[ -z "${pid}" ]]; then
        error "Usage: $0 --add-process <pid>"
        return 1
    fi

    if [[ ! -d "${SLM_CPUSET_PATH}" ]]; then
        die "SLM cpuset does not exist. Run with --setup first."
    fi

    # Verify PID exists
    if ! kill -0 "${pid}" 2>/dev/null; then
        die "Process ${pid} does not exist"
    fi

    # Move process to SLM cpuset
    echo "${pid}" > "${SLM_CPUSET_PATH}/cgroup.procs" || die "Failed to add process to cpuset"

    log "Process ${pid} added to SLM cpuset"
}

# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

main() {
    case "${1:-}" in
        --setup|-s)
            do_setup
            ;;
        --cleanup|-c)
            do_cleanup
            ;;
        --status|-t)
            do_status
            ;;
        --add-process|-a)
            shift
            do_add_process "$@"
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --setup, -s          Set up SLM cpuset"
            echo "  --cleanup, -c        Remove SLM cpuset"
            echo "  --status, -t        Show SLM cpuset status"
            echo "  --add-process, -a    Add a process to SLM cpuset"
            echo "  --help, -h           Show this help message"
            echo ""
            echo "Environment Variables:"
            echo "  SLM_CPUS            CPUs to reserve (default: 8-15)"
            echo "  SLM_MEM_NODES       Memory nodes to reserve (default: 1)"
            ;;
        *)
            echo "Usage: $0 [OPTIONS]"
            echo "Run '$0 --help' for more information"
            exit 1
            ;;
    esac
}

main "$@"
