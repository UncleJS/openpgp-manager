#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
#
# Shared names and helpers for the lifecycle scripts. Source it, don't run it.
# Expects the caller to have set: set -euo pipefail

# Repo root = parent of this scripts/ directory.
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_DIR

APP_NAME="openpgp-manager"
LABEL_KEY="app"
LABEL_VALUE="${APP_NAME}"
LABEL="${LABEL_KEY}=${LABEL_VALUE}"

IMAGE="localhost/${APP_NAME}-builder:latest"
BASE_IMAGE="registry.fedoraproject.org/fedora:45"
EXTRACT_CONTAINER="${APP_NAME}-extract"

# Quadlet build unit (repo copy -> user unit dir) and the service it generates.
BUILD_UNIT="${APP_NAME}-builder.build"
BUILD_UNIT_SRC="${REPO_DIR}/quadlet/${BUILD_UNIT}"
BUILD_SERVICE="${APP_NAME}-builder-build.service"
QUADLET_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/containers/systemd"
BUILD_UNIT_DST="${QUADLET_DIR}/${BUILD_UNIT}"

# Paths inside the builder image.
CTR_BINARY="/out/${APP_NAME}"
CTR_LOCKFILE="/src/Cargo.lock"

# Build output in the repo.
DIST_DIR="${REPO_DIR}/dist"
DIST_BINARY="${DIST_DIR}/${APP_NAME}"

# Install targets on the host (user level only).
BIN_INSTALL="${HOME}/.local/bin/${APP_NAME}"
DESKTOP_SRC="${REPO_DIR}/assets/${APP_NAME}.desktop"
DESKTOP_FILE="${XDG_DATA_HOME:-${HOME}/.local/share}/applications/${APP_NAME}.desktop"
# pid file: in $XDG_RUNTIME_DIR when the session has one, otherwise in a
# per-app state dir under $HOME (never /tmp). start.sh creates its parent dir;
# uninstall.sh removes STATE_DIR when it is empty or holds only the pid file.
STATE_DIR="${XDG_STATE_HOME:-${HOME}/.local/state}/${APP_NAME}"
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
    PID_FILE="${XDG_RUNTIME_DIR}/${APP_NAME}.pid"
else
    PID_FILE="${STATE_DIR}/${APP_NAME}.pid"
fi
SETTINGS_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/${APP_NAME}"

# ---- helpers ---------------------------------------------------------------
_ts() { date '+%Y-%m-%d %H:%M:%S'; }
log()  { printf '%s [INFO]  %s\n' "$(_ts)" "$*"; }
warn() { printf '%s [WARN]  %s\n' "$(_ts)" "$*" >&2; }
err()  { printf '%s [ERROR] %s\n' "$(_ts)" "$*" >&2; }
die()  { err "$*"; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

require_podman() {
    have podman || die "podman not found. Install rootless podman first."
}

# True when the Quadlet build unit is installed for this user.
build_unit_installed() {
    [[ -f "${BUILD_UNIT_DST}" ]]
}

# Prints the PID of the running app, or nothing. Returns 0 if running.
app_pid() {
    local pid
    [[ -f "${PID_FILE}" ]] || return 1
    pid="$(tr -dc '0-9' <"${PID_FILE}")"
    [[ -n "${pid}" ]] || return 1
    kill -0 "${pid}" 2>/dev/null || return 1
    # Guard against PID reuse: the process must be our binary.
    [[ "$(ps -p "${pid}" -o comm= 2>/dev/null)" == "${APP_NAME}"* ]] || return 1
    printf '%s\n' "${pid}"
}
