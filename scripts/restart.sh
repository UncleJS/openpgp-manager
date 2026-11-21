#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") [start.sh options] [-h|--help]

Stop the app (scripts/stop.sh), then start it again (scripts/start.sh).
All arguments are passed to start.sh, e.g. --gnupghome DIR.
USAGE
}

for arg in "$@"; do
    case "${arg}" in -h|--help) usage; exit 0 ;; esac
done

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPTS_DIR}/.."
"${SCRIPTS_DIR}/stop.sh"
"${SCRIPTS_DIR}/start.sh" "$@"
