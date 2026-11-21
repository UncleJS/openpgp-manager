#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") [--skip-build] [-h|--help]

Check prerequisites, install the Quadlet build unit to the user unit dir,
build the app inside a container (scripts/build.sh), then install the binary
to ~/.local/bin and a desktop entry to ~/.local/share/applications.

  --skip-build   Install the existing dist/openpgp-manager without rebuilding.
  -h, --help     Show this help.
USAGE
}

SKIP_BUILD=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build) SKIP_BUILD=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "${REPO_DIR}"

# ---- prerequisites ---------------------------------------------------------
require_podman
[[ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" == "true" ]] \
    || die "podman is not running rootless. Run as a normal user (never sudo)."
log "Rootless podman: OK ($(podman --version))"

systemctl --user show-environment >/dev/null 2>&1 \
    || die "No systemd user session (systemctl --user). Log in to a full user session."
log "systemd user session: OK"

# Runtime deps of the app on the host. Only warn: installing them is the user's call.
if have gpg; then
    log "Host gpg: OK ($(gpg --version | head -n1))"
else
    warn "Host 'gpg' not found. The app needs GnuPG 2.x on the host (e.g. dnf install gnupg2)."
fi
if compgen -c pinentry >/dev/null 2>&1; then
    log "Host pinentry: OK"
else
    warn "No 'pinentry' program found. gpg-agent needs one to ask for passphrases (e.g. dnf install pinentry-gnome3 or pinentry-qt)."
fi

# Temp files written next to their targets; removed on any exit (success,
# failure or Ctrl-C) so nothing half-written is left behind.
tmp_unit=""
DESKTOP_TMP="${DESKTOP_FILE}.tmp"
cleanup() {
    [[ -n "${tmp_unit}" ]] && rm -f "${tmp_unit}"
    rm -f "${DESKTOP_TMP}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- Quadlet unit ----------------------------------------------------------
mkdir -p "${QUADLET_DIR}"
tmp_unit="$(mktemp "${QUADLET_DIR}/.${BUILD_UNIT}.XXXXXX")"
sed "s|@REPO_DIR@|${REPO_DIR}|g" "${BUILD_UNIT_SRC}" >"${tmp_unit}"
chmod 644 "${tmp_unit}"
mv -f "${tmp_unit}" "${BUILD_UNIT_DST}"
tmp_unit=""
log "Installed Quadlet unit: ${BUILD_UNIT_DST}"
systemctl --user daemon-reload
log "systemd user daemon reloaded (service: ${BUILD_SERVICE})"

# ---- build -----------------------------------------------------------------
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    "${REPO_DIR}/scripts/build.sh"
fi
[[ -x "${DIST_BINARY}" ]] || die "Missing ${DIST_BINARY}. Run scripts/build.sh."

# ---- install binary + desktop entry ----------------------------------------
install -Dm755 "${DIST_BINARY}" "${BIN_INSTALL}"
log "Installed binary: ${BIN_INSTALL}"

mkdir -p "$(dirname "${DESKTOP_FILE}")"
sed "s|^Exec=.*|Exec=${BIN_INSTALL}|" "${DESKTOP_SRC}" >"${DESKTOP_TMP}"
install -m644 "${DESKTOP_TMP}" "${DESKTOP_FILE}"
rm -f "${DESKTOP_TMP}"
log "Installed desktop entry: ${DESKTOP_FILE}"
if have update-desktop-database; then
    update-desktop-database -q "$(dirname "${DESKTOP_FILE}")" 2>/dev/null || true
fi

case ":${PATH}:" in
    *":$(dirname "${BIN_INSTALL}"):"*) ;;
    *) warn "$(dirname "${BIN_INSTALL}") is not in PATH; start it with scripts/start.sh or the full path." ;;
esac

log "Done. Start with: scripts/start.sh (or '${APP_NAME}' / the app menu)."
