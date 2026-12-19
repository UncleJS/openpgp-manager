# Changelog

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.3.0-blue.svg)](CHANGELOG.md)
[![Keep a Changelog](https://img.shields.io/badge/changelog-Keep%20a%20Changelog-E05735.svg)](https://keepachangelog.com/en/1.1.0/)
[![SemVer](https://img.shields.io/badge/versioning-SemVer-3f4551.svg)](https://semver.org/spec/v2.0.0.html)

All notable changes to OpenPGP Manager are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The version in `Cargo.toml` is the single source of truth; the build fails if it has no matching section here.

How to maintain: add every user-visible change under `[Unreleased]` in the matching `### Added`, `### Changed`, `### Fixed`, `### Removed` or `### Security` group. To release, run `scripts/bump-version.sh <X.Y.Z>`, which moves the Unreleased entries under a new dated version heading and updates the version everywhere.

## Table of Contents

- [Unreleased](#unreleased)
- [0.3.0 - 2026-11-21](#030---2026-11-21)
- [0.2.0 - 2026-11-21](#020---2026-11-21)
- [0.1.0 - 2026-11-21](#010---2026-11-21)

## [Unreleased]

### Security

- Decrypt refuses a message whose integrity check fails (`DECRYPTION_FAILED` / `BADMDC`), even when it also carries a signature. Before, the tampered plaintext could be shown.
- Signature results are trust-aware: a good signature shows green only when the key is fully or ultimately trusted. Otherwise it shows a warning, or red for a never-trusted key.
- gpg status is read from a private `--status-file` instead of stderr, so log text can no longer be mistaken for status lines.
- File output is written to a temporary `.part` file and renamed when done. A failed operation no longer truncates an existing file or leaves partial plaintext behind.
- Decrypt refuses output that gpg could not write completely (e.g. a full disk), even when a signature problem also made gpg fail.
- Decrypted output files are created with mode 0600. Encrypted and signed output keeps the mode of the file it replaces, or gets 0644 (minus the umask) when new.
- A decrypt still running when you leave the Decrypt tab is discarded when it finishes, and data handed to Save is wiped from memory afterwards.
- The bcrypt, Argon2 and SHA-crypt cost caps parse the hash the same way the libraries do. Crafted hashes such as `$2b$031$…` can no longer bypass the cap.
- Checksum files escape and unescape file names the way GNU coreutils does, so a file name containing a newline cannot plant a forged line.
- User IDs from the keyring and from keyserver search results have control and bidi characters replaced.

### Fixed

- Keys whose primary secret key is offline (`sec#`) but which have secret subkeys can sign and be deleted.
- Verify clears its result when the input changes, and a running verify can no longer attach its result to a newer input.
- Imports started from the Keys tab finish even when another tab is shown, and a second import can't overwrite the first.
- Keyserver errors also appear as a notice, and the keys.openpgp.org verification panel survives a change of section.
- Closing the Export dialog while saving no longer loses the result.
- A detached signature without a data file is refused instead of silently checking a neighbouring file.
- Checksum files with a UTF-8 BOM, and names with leading or trailing spaces or asterisks, are read correctly.
- The expiry end of day is correct across DST gaps.
- The footer shows the GnuPG home only once.
- Error notices are no longer dropped before info notices.
- The top bar fits the minimum window width.
- Closing the window stops running gpg processes and removes leftover `.part` files and temporary directories.
- A message that is only signed, by a key you don't have or an expired one, shows its content again (with a warning) instead of an error.
- Output files with very long names work: the temporary name is shortened to fit.
- The overwrite prompt appears right after an operation wrote the output file.

### Changed

- gpg calls can be cancelled, and keyserver operations time out. gpg runs with English messages (`LC_MESSAGES=C`); the passphrase dialog keeps your language.
- The expiry date is entered as strict `yyyy-MM-dd` text, with a calendar whose header is `yyyy-MM` and that has no 10-year limit.
- Decrypt warns when the input was not encrypted. It has a Clear button, and decrypted text and Passwords tab secrets are wiped when you leave those tabs.
- Large text results are not displayed in full; use Save.
- Fetching or importing by a 64-bit key ID shows a warning. The keys.openpgp.org upload notes that it does not use dirmngr proxy or Tor settings, but it does use the proxy environment variables.
- Imported revocations are counted in the import summary.

[↑ Back to TOC](#table-of-contents)

## [0.3.0] - 2026-11-21

### Added

- Keyserver tab (default `hkps://keys.openpgp.org`, configurable): search and import results, fetch by fingerprint or key ID, send a public key, and refresh one or all keys.
- Sending to keys.openpgp.org uses its VKS API and can request the email verification that publishes your addresses.
- **🌐 Keyserver…** button in the Keys tab details opens the Keyserver tab for that key.
- Passwords tab, which works locally without gpg.
- Hash password: Argon2id, bcrypt, SHA-512-crypt and SHA-256-crypt hash strings with a random salt and adjustable cost, for apps, htpasswd and `/etc/shadow`.
- Verify password: check a phrase against an existing hash; the scheme is detected from its prefix.
- Text SHA: SHA-256/384/512 or SHA-1 digest of typed text.
- Derive password: a repeatable password from a master phrase, site, username and counter (Argon2id, spec v1 in the README), with a master-phrase check code.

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
