#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") [--gnupghome DIR] [-h|--help]

Start the openpgp-manager desktop app on the host, detached from the terminal.
Uses ~/.local/bin/openpgp-manager if installed, otherwise dist/openpgp-manager.
There is no URL or port: it opens a window.

  --gnupghome DIR  Run with GNUPGHOME=DIR (e.g. a throwaway test keyring)
                   instead of your default ~/.gnupg.
  -h, --help       Show this help.
USAGE
}

GNUPGHOME_ARG=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --gnupghome)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            GNUPGHOME_ARG="$2"; shift ;;
        --gnupghome=*) GNUPGHOME_ARG="${1#*=}" ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "${REPO_DIR}"

if pid="$(app_pid)"; then
    log "${APP_NAME} is already running (PID ${pid})."
    exit 0
fi
rm -f "${PID_FILE}"

if [[ -x "${BIN_INSTALL}" ]]; then
    bin="${BIN_INSTALL}"
elif [[ -x "${DIST_BINARY}" ]]; then
    bin="${DIST_BINARY}"
else
    die "No binary found at ${BIN_INSTALL} or ${DIST_BINARY}. Run scripts/build.sh or scripts/install.sh."
fi

if [[ -n "${GNUPGHOME_ARG}" ]]; then
    [[ -d "${GNUPGHOME_ARG}" ]] || die "--gnupghome: directory not found: ${GNUPGHOME_ARG}"
    GNUPGHOME="$(cd "${GNUPGHOME_ARG}" && pwd)"
    export GNUPGHOME
fi

setsid "${bin}" </dev/null >/dev/null 2>&1 &
pid=$!
mkdir -p "$(dirname "${PID_FILE}")"
printf '%s\n' "${pid}" >"${PID_FILE}"

sleep 1
if ! kill -0 "${pid}" 2>/dev/null; then
    rm -f "${PID_FILE}"
    die "${APP_NAME} exited right after start. Run '${bin}' in a terminal to see errors."
fi

log "Started ${APP_NAME} (PID ${pid})"
log "  binary:    ${bin}"
log "  GNUPGHOME: ${GNUPGHOME:-default (~/.gnupg)}"
log "  pid file:  ${PID_FILE}"
log "Desktop app: no URL/port. Stop with scripts/stop.sh."
