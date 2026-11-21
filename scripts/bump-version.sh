#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
# The awk programs are single-quoted on purpose; values go in with -v.
# shellcheck disable=SC2016
set -euo pipefail

usage() {
    cat <<USAGE
Usage: $(basename "$0") <X.Y.Z> [-h|--help]

Cut a release: set the version to X.Y.Z (strict SemVer, no pre-release or
build suffix) and date the Unreleased changelog entries.

It updates, inside the repo only:
  Cargo.toml    [package] version
  Cargo.lock    version of the openpgp-manager package
  README.md     version badge
  CHANGELOG.md  version badge; moves the [Unreleased] entries under a new
                '## [X.Y.Z] - yyyy-MM-dd' heading (UTC date) and adds it
                to the table of contents

It refuses when X.Y.Z is not greater than the current Cargo.toml version,
when CHANGELOG.md already has a [X.Y.Z] section, or when the [Unreleased]
section has no '- ' entries. It never commits or tags.

  -h, --help   Show this help.
USAGE
}

NEW=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        -*) usage >&2; exit 2 ;;
        *)
            [[ -z "${NEW}" ]] || { usage >&2; exit 2; }
            NEW="$1"
            ;;
    esac
    shift
done
[[ -n "${NEW}" ]] || { usage >&2; exit 2; }

# shellcheck source=scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "${REPO_DIR}"

SEMVER_RE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
[[ "${NEW}" =~ ${SEMVER_RE} ]] || die "Not a strict SemVer version (X.Y.Z): '${NEW}'"

for f in Cargo.toml Cargo.lock README.md CHANGELOG.md; do
    [[ -f "${f}" ]] || die "Missing ${REPO_DIR}/${f}"
done

# ---- current version -------------------------------------------------------
OLD="$(awk '
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && /^version[[:space:]]*=/ {
        if (match($0, /"[^"]*"/)) { print substr($0, RSTART + 1, RLENGTH - 2); exit }
    }' Cargo.toml)"
[[ -n "${OLD}" ]] || die "Could not read the [package] version from Cargo.toml"
[[ "${OLD}" =~ ${SEMVER_RE} ]] || die "Current Cargo.toml version is not X.Y.Z: '${OLD}'"

# Returns 0 when $1 > $2 (numeric, field by field).
version_gt() {
    local -a a b
    local i
    IFS=. read -r -a a <<<"$1"
    IFS=. read -r -a b <<<"$2"
    for i in 0 1 2; do
        (( 10#${a[i]} > 10#${b[i]} )) && return 0
        (( 10#${a[i]} < 10#${b[i]} )) && return 1
    done
    return 1
}
version_gt "${NEW}" "${OLD}" \
    || die "New version ${NEW} must be greater than the current version ${OLD}"

# ---- changelog checks ------------------------------------------------------
grep -q '^## \[Unreleased\]' CHANGELOG.md || die "CHANGELOG.md has no '## [Unreleased]' section"
grep -qF "## [${NEW}]" CHANGELOG.md && die "CHANGELOG.md already has a [${NEW}] section"

ENTRIES="$(awk '
    /^## \[Unreleased\]/ { in_unrel = 1; next }
    in_unrel && /^## \[/ { exit }
    in_unrel && /^- / { n++ }
    END { print n + 0 }' CHANGELOG.md)"
[[ "${ENTRIES}" -gt 0 ]] \
    || die "The [Unreleased] section of CHANGELOG.md has no '- ' entries. Add them first."

DATE="$(date -u +%F)"
ANCHOR="${NEW//./}---${DATE}"
TOC_LINE="- [${NEW} - ${DATE}](#${ANCHOR})"
BACK='[↑ Back to TOC](#table-of-contents)'

# ---- apply (temp files in the repo, then mv) -------------------------------
TMP_FILES=()
cleanup() { [[ ${#TMP_FILES[@]} -eq 0 ]] || rm -f "${TMP_FILES[@]}"; }
trap cleanup EXIT

# rewrite FILE AWK_PROGRAM [awk -v args...]: run awk on FILE, replace FILE.
rewrite() {
    local file="$1" prog="$2" tmp
    shift 2
    tmp="$(mktemp "${file}.bump.XXXXXX")"
    TMP_FILES+=("${tmp}")
    awk "$@" "${prog}" "${file}" >"${tmp}"
    cat "${tmp}" >"${file}"   # keep the file's mode and inode
    rm -f "${tmp}"
}

# Cargo.toml: first version line under [package].
rewrite Cargo.toml '
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && !done && /^version[[:space:]]*=/ { print "version = \"" v "\""; done = 1; next }
    { print }' -v v="${NEW}"

# Cargo.lock: the version line right after name = "openpgp-manager".
rewrite Cargo.lock '
    prev_ours && /^version = / { print "version = \"" v "\""; prev_ours = 0; next }
    { prev_ours = ($0 == "name = \"" app "\""); print }' -v v="${NEW}" -v app="${APP_NAME}"

# Version badges.
BADGE_PROG='{ gsub(/badge\/version-[0-9]+\.[0-9]+\.[0-9]+-blue\.svg/, "badge/version-" v "-blue.svg"); print }'
rewrite README.md "${BADGE_PROG}" -v v="${NEW}"
rewrite CHANGELOG.md "${BADGE_PROG}" -v v="${NEW}"

# CHANGELOG.md: TOC line, and move the Unreleased entries under the new heading.
rewrite CHANGELOG.md '
    function flush(   i, first, last) {
        first = 1; last = n
        while (first <= n && buf[first] ~ /^[[:space:]]*$/) first++
        while (last >= first && buf[last] ~ /^[[:space:]]*$/) last--
        print "## [Unreleased]"; print ""; print back; print ""
        print "## [" v "] - " d; print ""
        for (i = first; i <= last; i++) print buf[i]
        print ""; print back; print ""
        in_unrel = 0; flushed = 1
    }
    $0 == "- [Unreleased](#unreleased)" { print; print toc; next }
    /^## \[Unreleased\]/ { in_unrel = 1; n = 0; next }
    in_unrel && /^## \[/ { flush(); print; next }
    in_unrel { if ($0 != back) buf[++n] = $0; next }
    { print }
    END { if (in_unrel) flush() }' \
    -v v="${NEW}" -v d="${DATE}" -v toc="${TOC_LINE}" -v back="${BACK}"

# ---- verify ----------------------------------------------------------------
grep -qx "version = \"${NEW}\"" Cargo.toml || die "Cargo.toml was not updated"
grep -A1 -x "name = \"${APP_NAME}\"" Cargo.lock | grep -qx "version = \"${NEW}\"" \
    || warn "Cargo.lock has no ${APP_NAME} entry updated; build.sh will refresh it."
grep -qF "## [${NEW}] - ${DATE}" CHANGELOG.md || die "CHANGELOG.md was not updated"
grep -qF "badge/version-${NEW}-blue.svg" README.md || warn "README.md has no version badge to update."

log "Version ${OLD} -> ${NEW} (${DATE} UTC)"
log "  Cargo.toml    [package] version = \"${NEW}\""
log "  Cargo.lock    ${APP_NAME} version = \"${NEW}\""
log "  README.md     version badge"
log "  CHANGELOG.md  version badge, TOC entry, ${ENTRIES} entries moved to '## [${NEW}] - ${DATE}'"
log "Next steps (nothing was committed or tagged):"
log "  1. scripts/build.sh                 # build and test in the container"
log "  2. git diff                         # review the changes"
log "  3. git commit -am \"Release ${NEW}\""
log "  4. git tag v${NEW}"
