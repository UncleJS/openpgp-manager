#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") [--no-cache] [-h|--help]

Build (and test) openpgp-manager inside the builder image, then extract:
  /out/openpgp-manager -> dist/openpgp-manager
  /src/Cargo.lock      -> ./Cargo.lock

If the Quadlet unit is installed (scripts/install.sh), the build runs via
'systemctl --user restart openpgp-manager-builder-build.service', which uses
the podman layer cache. Otherwise it falls back to a direct 'podman build'.

  --no-cache   Rebuild every layer. Always uses the direct 'podman build'
               path, because the Quadlet unit has no no-cache option.
  -h, --help   Show this help.
USAGE
}

NO_CACHE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-cache) NO_CACHE=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "${REPO_DIR}"
require_podman

# ---- build image -----------------------------------------------------------
if build_unit_installed && [[ "${NO_CACHE}" -eq 0 ]]; then
    log "Building ${IMAGE} via ${BUILD_SERVICE} (layer cache enabled; may take a while) ..."
    # The generated service is a oneshot with RemainAfterExit=yes: 'start' is a
    # no-op once it has succeeded, so 'restart' is what triggers a rebuild.
    systemctl --user reset-failed "${BUILD_SERVICE}" 2>/dev/null || true
    if ! systemctl --user restart "${BUILD_SERVICE}"; then
        err "Image build failed. See the log with:"
        err "  journalctl --user -u ${BUILD_SERVICE} -n 100 --no-pager"
        exit 1
    fi
else
    build_args=(build -t "${IMAGE}" --label "${LABEL}" -f Containerfile)
    [[ "${NO_CACHE}" -eq 1 ]] && build_args+=(--no-cache)
    if build_unit_installed; then
        log "--no-cache given: using direct podman build instead of ${BUILD_SERVICE}."
    else
        log "Quadlet unit not installed: using direct podman build."
    fi
    log "Building ${IMAGE} ..."
    podman "${build_args[@]}" . || die "Image build failed (see podman output above)."
fi
log "Image ready: ${IMAGE}"

# ---- extract artefacts -----------------------------------------------------
cleanup() { podman rm -f --ignore "${EXTRACT_CONTAINER}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup  # remove a stale one from an interrupted run

podman create --name "${EXTRACT_CONTAINER}" --label "${LABEL}" "${IMAGE}" >/dev/null
mkdir -p "${DIST_DIR}"
podman cp "${EXTRACT_CONTAINER}:${CTR_BINARY}" "${DIST_BINARY}"
chmod 755 "${DIST_BINARY}"
log "Binary:     ${DIST_BINARY}"
podman cp "${EXTRACT_CONTAINER}:${CTR_LOCKFILE}" "${REPO_DIR}/Cargo.lock"
log "Cargo.lock: ${REPO_DIR}/Cargo.lock"

log "Build finished. Install with scripts/install.sh --skip-build, run with scripts/start.sh."
