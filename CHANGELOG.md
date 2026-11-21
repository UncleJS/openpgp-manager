# Changelog

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.2.0-blue.svg)](CHANGELOG.md)
[![Keep a Changelog](https://img.shields.io/badge/changelog-Keep%20a%20Changelog-E05735.svg)](https://keepachangelog.com/en/1.1.0/)
[![SemVer](https://img.shields.io/badge/versioning-SemVer-3f4551.svg)](https://semver.org/spec/v2.0.0.html)

All notable changes to OpenPGP Manager are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The version in `Cargo.toml` is the single source of truth; the build fails if it has no matching section here.

How to maintain: add every user-visible change under `[Unreleased]` in the matching `### Added`, `### Changed`, `### Fixed`, `### Removed` or `### Security` group. To release, run `scripts/bump-version.sh <X.Y.Z>`, which moves the Unreleased entries under a new dated version heading and updates the version everywhere.

## Table of Contents

- [Unreleased](#unreleased)
- [0.2.0 - 2026-11-21](#020---2026-11-21)
- [0.1.0 - 2026-11-21](#010---2026-11-21)

## [Unreleased]

[↑ Back to TOC](#table-of-contents)

## [0.2.0] - 2026-11-21

### Added

- The app version is shown in the top bar, the footer and the window title.
- About / What's new window (click the version in the top bar) with the full changelog.
- This changelog, and `scripts/bump-version.sh` to cut a release.
- Build-time check that `Cargo.toml` and the changelog agree on the version.

### Fixed

- Clicking a key in the Keys table now selects it and shows its details and actions. Selectable cell labels were swallowing the row click.

[↑ Back to TOC](#table-of-contents)

## [0.1.0] - 2026-11-21

### Added

- First release: native egui/eframe desktop app driving the host's GnuPG.
- Keys tab: keyring table, details, generate, import (file or pasted), export, change expiry, delete.
- Encrypt, Decrypt, Sign and Verify tabs for text and files.
- Checksums tab: create and confirm SHA digests.
- Dark theme by default with a light toggle.
- Podman/Quadlet build in a container and lifecycle scripts in `scripts/`.

[↑ Back to TOC](#table-of-contents)

---

© 2026 UncleJS — Licensed under [AGPL-3.0-or-later](https://www.gnu.org/licenses/agpl-3.0.txt)
