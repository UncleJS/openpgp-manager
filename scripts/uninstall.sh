#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") [--purge] [--remove-quadlets] [-h|--help]

Stop the app and remove everything this repo created to build and run it:
build service state, containers (including external buildah build containers
on this repo's images), the builder image and its cached layers, the Fedora
base image (unless something else uses it), the installed binary, desktop
entry (and mimeinfo.cache if nothing else is left in that dir), pid file and
its state dir, temp files left by an interrupted install.sh, and dist/.

By default it KEEPS the app settings dir and the Quadlet unit.

  --purge            Also remove the app settings (~/.local/share/openpgp-manager).
                     This repo uses no podman volumes. ~/.gnupg is NEVER touched.
  --remove-quadlets  Also remove the Quadlet unit from ~/.config/containers/systemd
                     and run 'systemctl --user daemon-reload'.
  -h, --help         Show this help.

Ends with a leftover check and exits non-zero if anything that should be
gone is still there.
USAGE
}

PURGE=0
REMOVE_QUADLETS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge) PURGE=1 ;;
        --remove-quadlets) REMOVE_QUADLETS=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "${REPO_DIR}"

HAVE_PODMAN=0
have podman && HAVE_PODMAN=1
HAVE_SYSTEMD=0
systemctl --user show-environment >/dev/null 2>&1 && HAVE_SYSTEMD=1

kept=()
BASE_REMOVED=0
APPS_DIR="$(dirname "${DESKTOP_FILE}")"

# Short (12 hex) image IDs of every image this repo built: the builder image
# and all labelled intermediate layers.
own_image_ids() {
    {
        podman images -a -q --no-trunc --filter "label=${LABEL}" 2>/dev/null || true
        podman image inspect --format '{{.Id}}' "${IMAGE}" 2>/dev/null || true
    } | sed 's/^sha256://' | cut -c1-12 | sort -u
}

# All containers, including external (buildah/storage) ones, as
# "<id>|<short image id>|<image>|<name>" ('|' so an empty field can't shift
# the columns). Podman applies --filter only to its own containers: with
# --external every buildah working container is listed whatever the filter
# says, so the matching is done here instead.
all_containers() {
    { podman ps -a --external --no-trunc \
        --format '{{.ID}}|{{.ImageID}}|{{.Image}}|{{.Names}}' 2>/dev/null || true; } \
        | awk -F'|' -v OFS='|' '{ sub(/^sha256:/, "", $2); $2 = substr($2, 1, 12); print }'
}

# IDs of the containers that belong to this repo: labelled or named after the
# app (podman's own containers, filters apply), plus any container - external
# buildah working containers included - that runs on one of our images or
# carries the app name.
repo_containers() {
    local ids
    ids="$(own_image_ids | paste -sd' ' -)"
    {
        podman ps -a -q --no-trunc --filter "label=${LABEL}" 2>/dev/null || true
        podman ps -a -q --no-trunc --filter "name=^${EXTRACT_CONTAINER}\$" 2>/dev/null || true
        all_containers | awk -F'|' -v ids=" ${ids} " -v img="${IMAGE}" -v app="${APP_NAME}" '
            ($2 != "" && index(ids, " " $2 " ")) || $3 == img || index($4, app) { print $1 }'
    } | sort -u
}

# External (buildah) working containers on the shared base image. They may be
# from an interrupted build of this repo or from another project, so they are
# reported, not deleted. Prints "<id> <name>" lines.
base_external_containers() {
    local base_id
    base_id="$({ podman image inspect --format '{{.Id}}' "${BASE_IMAGE}" 2>/dev/null || true; } \
        | sed 's/^sha256://' | cut -c1-12)"
    [[ -n "${base_id}" ]] || return 0
    local own
    own=" $(repo_containers | paste -sd' ' -) "
    all_containers | awk -F'|' -v bid="${base_id}" -v own="${own}" '
        $2 == bid && !index(own, " " $1 " ") { print $1, $4 }'
}

# ---- app -------------------------------------------------------------------
"${REPO_DIR}/scripts/stop.sh"

# ---- build service ---------------------------------------------------------
if [[ "${HAVE_SYSTEMD}" -eq 1 ]]; then
    systemctl --user stop "${BUILD_SERVICE}" 2>/dev/null || true
    systemctl --user reset-failed "${BUILD_SERVICE}" 2>/dev/null || true
    log "Stopped/reset ${BUILD_SERVICE}."
fi

# ---- podman objects --------------------------------------------------------
if [[ "${HAVE_PODMAN}" -eq 1 ]]; then
    # Containers: by label/name, plus external buildah working containers on
    # our images (left by an interrupted build). Must go before the images.
    mapfile -t ctrs < <(repo_containers)
    if [[ ${#ctrs[@]} -gt 0 ]]; then
        podman rm -f "${ctrs[@]}" >/dev/null 2>&1 \
            || warn "Some containers could not be removed (see the leftover check)."
        log "Removed ${#ctrs[@]} container(s) (including external build containers)."
    fi

    # Builder image, then every unused image with our label (intermediate
    # build-cache layers and dangling ones; the Containerfile labels them all).
    if podman image exists "${IMAGE}"; then
        podman rmi -f "${IMAGE}" >/dev/null
        log "Removed image ${IMAGE}."
    fi
    podman image prune -a -f --filter "label=${LABEL}" >/dev/null || true
    podman image prune -f --filter "dangling=true" --filter "label=${LABEL}" >/dev/null || true
    log "Pruned labelled intermediate/dangling build layers."
    # Unlabelled dangling images (e.g. from a build that failed before the
    # Containerfile's LABEL step) cannot be tied to this repo reliably, and
    # pruning them would risk other projects' images, so they are NOT removed.
    log "Note: no separate buildah build cache is used ('podman build' caches as"
    log "      labelled intermediate images, pruned above); 'podman system prune'"
    log "      is deliberately not used because it cannot be scoped to this repo."

    # Base image, unless another container uses it.
    if podman image exists "${BASE_IMAGE}"; then
        users="$(podman ps -a -q --filter "ancestor=${BASE_IMAGE}" | wc -l)"
        mapfile -t ext_users < <(base_external_containers)
        if [[ ${#ext_users[@]} -gt 0 ]]; then
            warn "External build container(s) on ${BASE_IMAGE} were NOT removed (they may"
            warn "belong to another project): ${ext_users[*]}"
            warn "If they are from an interrupted build of this repo, remove them with"
            warn "  podman rm -f <id>   and re-run this script."
            kept+=("external build container(s) on ${BASE_IMAGE}: ${ext_users[*]}")
        fi
        if [[ "${users}" -gt 0 || ${#ext_users[@]} -gt 0 ]]; then
            warn "Kept base image ${BASE_IMAGE}: used by $(( users + ${#ext_users[@]} )) other container(s)."
            kept+=("base image ${BASE_IMAGE} (in use by other containers)")
        elif podman rmi "${BASE_IMAGE}" >/dev/null 2>&1; then
            BASE_REMOVED=1
            log "Removed base image ${BASE_IMAGE}."
        else
            warn "Kept base image ${BASE_IMAGE}: other images are built on it."
            kept+=("base image ${BASE_IMAGE} (other images depend on it)")
        fi
    else
        BASE_REMOVED=1
    fi
else
    warn "podman not found; skipping container/image cleanup."
fi

# ---- host files ------------------------------------------------------------
# Includes temp files an interrupted install.sh may have left behind.
shopt -s nullglob dotglob
tmp_units=("${QUADLET_DIR}/.${BUILD_UNIT}."*)
shopt -u nullglob dotglob
for f in "${BIN_INSTALL}" "${DESKTOP_FILE}" "${DESKTOP_FILE}.tmp" "${PID_FILE}" \
         "${STATE_DIR}/${APP_NAME}.pid" "${tmp_units[@]}"; do
    if [[ -e "${f}" ]]; then
        rm -f "${f}"
        log "Removed ${f}"
    fi
done
# State dir (pid file fallback): only remove it when nothing else is in it.
if [[ -d "${STATE_DIR}" ]] && rmdir "${STATE_DIR}" 2>/dev/null; then
    log "Removed ${STATE_DIR}"
elif [[ -d "${STATE_DIR}" ]]; then
    kept+=("state dir ${STATE_DIR} (not empty)")
fi
# Desktop database: rebuild it so mimeinfo.cache no longer lists the app. If
# the cache is then the only thing in the dir, it was ours: remove it. The
# applications dir itself is left alone.
if [[ -d "${APPS_DIR}" ]]; then
    if have update-desktop-database; then
        update-desktop-database -q "${APPS_DIR}" 2>/dev/null || true
    fi
    shopt -s nullglob dotglob
    apps_entries=("${APPS_DIR}"/*)
    shopt -u nullglob dotglob
    if [[ ${#apps_entries[@]} -eq 1 && "${apps_entries[0]}" == "${APPS_DIR}/mimeinfo.cache" ]]; then
        rm -f "${APPS_DIR}/mimeinfo.cache"
        log "Removed ${APPS_DIR}/mimeinfo.cache (no other desktop entries left)"
    fi
fi
if [[ -d "${DIST_DIR}" ]]; then
    rm -rf "${DIST_DIR}"
    log "Removed ${DIST_DIR}"
fi

# ---- --purge ---------------------------------------------------------------
log "No podman volumes are used by this repo (nothing to purge there)."
if [[ "${PURGE}" -eq 1 ]]; then
    if [[ -d "${SETTINGS_DIR}" ]]; then
        rm -rf "${SETTINGS_DIR}"
        log "Removed app settings ${SETTINGS_DIR}"
    fi
else
    [[ -d "${SETTINGS_DIR}" ]] && kept+=("app settings ${SETTINGS_DIR} (use --purge)")
fi
log "~/.gnupg is never touched by this script."

# ---- --remove-quadlets -----------------------------------------------------
if [[ "${REMOVE_QUADLETS}" -eq 1 ]]; then
    if [[ -e "${BUILD_UNIT_DST}" ]]; then
        rm -f "${BUILD_UNIT_DST}"
        log "Removed ${BUILD_UNIT_DST}"
    fi
    if [[ "${HAVE_SYSTEMD}" -eq 1 ]]; then
        systemctl --user daemon-reload
        systemctl --user reset-failed "${BUILD_SERVICE}" 2>/dev/null || true
        log "systemd user daemon reloaded."
    fi
else
    [[ -e "${BUILD_UNIT_DST}" ]] && kept+=("Quadlet unit ${BUILD_UNIT_DST} (use --remove-quadlets)")
fi

# ---- leftover check --------------------------------------------------------
log "Checking for leftovers ..."
leftovers=()
add() { leftovers+=("$1"); }

if [[ "${HAVE_PODMAN}" -eq 1 ]]; then
    # repo_containers covers label, name and (external) build containers on
    # our images; see the note at all_containers about --external filters.
    out="$(repo_containers)"
    [[ -n "${out}" ]] && add "containers (incl. external build containers): ${out//$'\n'/ }"
    out="$(podman pod ls --filter "label=${LABEL}" --format '{{.Name}}'; podman pod ls --filter "name=${APP_NAME}" --format '{{.Name}}')"
    [[ -n "${out}" ]] && add "pods: ${out//$'\n'/ }"
    out="$(podman images --filter "label=${LABEL}" --format '{{.ID}} {{.Repository}}:{{.Tag}}')"
    [[ -n "${out}" ]] && add "images (label): ${out//$'\n'/, }"
    out="$(podman images --format '{{.Repository}}:{{.Tag}}' | grep -E "^localhost/${APP_NAME}-builder(:|$)" || true)"
    [[ -n "${out}" ]] && add "images (name): ${out//$'\n'/ }"
    if [[ "${BASE_REMOVED}" -eq 1 ]] && podman image exists "${BASE_IMAGE}"; then
        add "base image ${BASE_IMAGE}"
    fi
    out="$(podman volume ls --filter "label=${LABEL}" --format '{{.Name}}'; podman volume ls --filter "name=${APP_NAME}" --format '{{.Name}}')"
    [[ -n "${out}" ]] && add "volumes: ${out//$'\n'/ }"
    out="$(podman network ls --filter "label=${LABEL}" --format '{{.Name}}'; podman network ls --filter "name=${APP_NAME}" --format '{{.Name}}')"
    [[ -n "${out}" ]] && add "networks: ${out//$'\n'/ }"
    out="$(podman secret ls --filter "name=${APP_NAME}" --format '{{.Name}}')"
    [[ -n "${out}" ]] && add "secrets: ${out//$'\n'/ }"
fi

shopt -s nullglob dotglob
tmp_units=("${QUADLET_DIR}/.${BUILD_UNIT}."*)
shopt -u nullglob dotglob
for f in "${BIN_INSTALL}" "${DESKTOP_FILE}" "${DESKTOP_FILE}.tmp" "${PID_FILE}" \
         "${STATE_DIR}/${APP_NAME}.pid" "${DIST_DIR}" "${tmp_units[@]}"; do
    [[ -e "${f}" ]] && add "file: ${f}"
done
if [[ -f "${APPS_DIR}/mimeinfo.cache" ]] && grep -qF "${APP_NAME}.desktop" "${APPS_DIR}/mimeinfo.cache"; then
    add "desktop cache still lists the app: ${APPS_DIR}/mimeinfo.cache"
fi
if [[ "${PURGE}" -eq 1 && -e "${SETTINGS_DIR}" ]]; then
    add "settings dir: ${SETTINGS_DIR}"
fi
if [[ "${REMOVE_QUADLETS}" -eq 1 ]]; then
    for f in "${QUADLET_DIR}/${APP_NAME}"*; do
        [[ -e "${f}" ]] && add "quadlet unit: ${f}"
    done
    if [[ "${HAVE_SYSTEMD}" -eq 1 ]] \
        && systemctl --user list-units --all --no-legend "${BUILD_SERVICE}" 2>/dev/null | grep -q .; then
        add "systemd unit still loaded: ${BUILD_SERVICE}"
    fi
fi

if [[ ${#kept[@]} -gt 0 ]]; then
    log "Kept:"
    for k in "${kept[@]}"; do log "  - ${k}"; done
fi

if [[ ${#leftovers[@]} -gt 0 ]]; then
    err "Leftovers found:"
    for l in "${leftovers[@]}"; do err "  - ${l}"; done
    exit 1
fi
log "No leftovers. Uninstall complete."
