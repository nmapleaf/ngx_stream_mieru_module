#!/usr/bin/env bash
# Bounded retry wrapper for asynchronous nginx stream access-log records.
# The validator receives the complete log, but filters ownership evidence to
# the recording/probe source ports supplied by its structured inputs.

WORKER_DISTRIBUTION_SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# check_replay_worker_distribution <access-log> <relay-counts> <probes> <workers>
check_replay_worker_distribution() {
    local access_log=$1 relay_counts=$2 probes=$3 workers=$4
    local output="" rc=1 i
    for i in $(seq 1 50); do
        if output=$(python3 "$WORKER_DISTRIBUTION_SCRIPT_DIR/worker_distribution.py" \
            --access-log "$access_log" --relay-counts "$relay_counts" \
            --probes "$probes" --workers "$workers" \
            --expected-probes 30 --min-cross-worker 5 2>&1); then
            printf '%s\n' "$output"
            return 0
        else
            rc=$?
        fi
        sleep 0.1
    done
    printf '%s\n' "$output"
    return "$rc"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    if [ "$#" -ne 4 ]; then
        printf 'usage: %s ACCESS_LOG RELAY_COUNTS PROBES WORKERS\n' "$0" >&2
        exit 2
    fi
    check_replay_worker_distribution "$@"
fi
