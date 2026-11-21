#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") [-h|--help]

Stop the openpgp-manager app started by scripts/start.sh (PID from the pid
file): SIGTERM, wait up to 10 seconds, then SIGKILL. Safe to run when the
app is not running.
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "${REPO_DIR}"

if ! pid="$(app_pid)"; then
    rm -f "${PID_FILE}"
    log "${APP_NAME} is not running."
    exit 0
fi

log "Stopping ${APP_NAME} (PID ${pid}) ..."
kill -TERM "${pid}" 2>/dev/null || true
for _ in $(seq 1 20); do
    kill -0 "${pid}" 2>/dev/null || break
    sleep 0.5
done
if kill -0 "${pid}" 2>/dev/null; then
    warn "Still running after 10 s, sending SIGKILL."
    kill -KILL "${pid}" 2>/dev/null || true
fi
rm -f "${PID_FILE}"
log "Stopped."
