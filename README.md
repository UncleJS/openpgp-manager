# OpenPGP Manager

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.3.0-blue.svg)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/Rust-egui%2Feframe-orange.svg)](https://www.rust-lang.org)
[![egui](https://img.shields.io/badge/GUI-egui-blueviolet.svg)](https://github.com/emilk/egui)
[![GnuPG](https://img.shields.io/badge/GnuPG-2.2%2B-green.svg)](https://gnupg.org)
[![Podman](https://img.shields.io/badge/Podman-rootless-892ca0.svg)](https://podman.io)

OpenPGP Manager (`openpgp-manager`) is a native Rust desktop GUI built with egui/eframe. It runs on the host and drives the host's GnuPG (`gpg` binary and your real `~/.gnupg`). Key passphrases are entered in the normal gpg-agent pinentry dialog, so the application never sees them. The separate Passwords tab hashes, checks and derives passwords locally, without gpg.

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Scripts](#scripts)
  - [Script reference](#script-reference)
  - [Uninstall behaviour](#uninstall-behaviour)
- [Usage](#usage)
  - [Command line and environment](#command-line-and-environment)
  - [Keys](#keys)
  - [Keyserver](#keyserver)
  - [Encrypt](#encrypt)
  - [Decrypt](#decrypt)
  - [Sign](#sign)
  - [Verify](#verify)
  - [Checksums: Create SHA](#checksums-create-sha)
  - [Checksums: Confirm SHA](#checksums-confirm-sha)
  - [Passwords](#passwords)
  - [Password derivation spec v1](#password-derivation-spec-v1)
  - [Theme, dates and settings](#theme-dates-and-settings)
- [Architecture](#architecture)
  - [Runtime flow](#runtime-flow)
  - [Build flow](#build-flow)
- [Project layout](#project-layout)
- [Security notes](#security-notes)
- [Versioning and changelog](#versioning-and-changelog)
- [Development](#development)
- [License](#license)

## Features

- Tabs: Keys, Keyserver, Encrypt, Decrypt, Sign, Verify, Checksums, Passwords.
- Keys: list the keyring (public and secret, validity, algorithm, created, expiry; expired keys are red, keys expiring within 30 days are amber), generate key pairs (ed25519 + cv25519, RSA 3072 or 4096, with expiry), import (file or pasted armored text), export a public key (clipboard or `.asc`), extend or set the expiry of (expired) keys including subkeys, and remove keys with a confirmation (the secret key is removed too if present).
- Keyserver: search a keyserver and import the results, fetch a key by fingerprint, send your public key (with the email verification flow of keys.openpgp.org), and refresh one or all keys. The default server is `hkps://keys.openpgp.org`.
- Encrypt, Decrypt, Sign (clearsign, detached, inline) and Verify (clearsigned text, signed files, or a file plus a detached `.sig`/`.asc`), for both text and files.
- Checksums: create SHA digests and confirm them against an expected value. Hashing streams on a worker thread with progress and cancel.
- Passwords: hash a phrase as Argon2id, bcrypt, SHA-512-crypt or SHA-256-crypt (for apps, htpasswd and `/etc/shadow`), check a phrase against an existing hash, take the plain SHA of text, and derive a repeatable password from a master phrase and a site name.
- Dark theme by default with a toggle in the top bar; dates are shown in local time as `yyyy-MM-dd` (key table) and `yyyy-MM-dd HH:mm:ss` (key details).

[↑ Back to TOC](#table-of-contents)

## Requirements

- Runtime: `gpg` (GnuPG 2.2 or newer) and a pinentry program. File dialogs use the XDG desktop portal.
- Build and test: rootless Podman and a systemd user session. Everything is compiled inside a container; no Rust toolchain is needed on the host.

[↑ Back to TOC](#table-of-contents)

## Quick start

```bash
scripts/install.sh      # check prerequisites, install Quadlet unit, build, install binary
scripts/start.sh        # launch the app in the background
scripts/stop.sh         # stop it
```

To try the app with a throwaway keyring instead of your real one:

```bash
scripts/start.sh --gnupghome "$(mktemp -d)"
```

[↑ Back to TOC](#table-of-contents)

## Scripts

All scripts live in `scripts/`, work from any directory, are idempotent, and support `-h` / `--help`. Shared names (image, unit, paths) are in `scripts/common.sh`. The build and the tests run in a container (`podman`, `systemctl --user`). The app itself is a native desktop program that runs on the host, as a deliberate exception to the containers-only rule (a native desktop window needs the host display and the host's GnuPG keyring and agent): `start.sh` and `stop.sh` launch and stop it directly, and `install.sh` uses the host's `install`, `sed` and `update-desktop-database` to put the binary and desktop entry under `~/.local`.

[↑ Back to TOC](#table-of-contents)

### Script reference

| Script | What it does | Flags |
|--------|--------------|-------|
| `install.sh` | Checks rootless podman, the systemd user session and host `gpg`/pinentry; installs the Quadlet unit into `~/.config/containers/systemd/` (filling in `@REPO_DIR@`), runs `systemctl --user daemon-reload`, builds (skipped with `--skip-build`, which installs the existing `dist/openpgp-manager`), then installs the binary to `~/.local/bin/openpgp-manager` and a `.desktop` entry (from `assets/openpgp-manager.desktop`, `Exec=` set to the full binary path) to `~/.local/share/applications/`. | `--skip-build`, `-h`, `--help` |
| `build.sh` | (Re)builds the builder image (runs `cargo test` and `cargo build --release` in the container). If the Quadlet unit is installed it uses `systemctl --user restart openpgp-manager-builder-build.service` (with the layer cache); if the unit is not installed, or `--no-cache` is given, it runs `podman build` directly. Then it extracts the binary to `dist/openpgp-manager` and `Cargo.lock` to the repo root with `podman cp`. | `--no-cache`, `-h` |
| `start.sh` | Launches the app in the background, using `~/.local/bin/openpgp-manager` if installed, else `dist/openpgp-manager`. `--gnupghome DIR` (or `--gnupghome=DIR`) runs it with `GNUPGHOME=DIR`; the directory must exist. The pid file is `$XDG_RUNTIME_DIR/openpgp-manager.pid`, or `~/.local/state/openpgp-manager/openpgp-manager.pid` (`$XDG_STATE_HOME`) when there is no runtime dir. There is no URL or port: it opens a window. Running the GUI binary on the host is a deliberate exception to the containers-only rule: a native desktop window needs the host display and the host's GnuPG keyring and agent. | `--gnupghome DIR`, `--gnupghome=DIR`, `-h` |
| `stop.sh` | Stops the running app (SIGTERM, then SIGKILL after 10 s). | `-h` |
| `restart.sh` | Runs `stop.sh`, then `start.sh`, passing all options on to `start.sh` (e.g. `--gnupghome DIR`). | `start.sh` options, `-h` |
| `bump-version.sh` | Cuts a release: `scripts/bump-version.sh X.Y.Z` sets the version in `Cargo.toml`, `Cargo.lock` and the version badges in `README.md` and `CHANGELOG.md`, and moves the `[Unreleased]` changelog entries under a new `## [X.Y.Z] - yyyy-MM-dd` heading (UTC date) with a TOC entry. Refuses a version that is not strict SemVer or not greater than the current one, and an empty `[Unreleased]` section. Edits files in the repo only; never commits or tags. | `<X.Y.Z>`, `-h`, `--help` |
| `uninstall.sh` | Stops the app, stops and resets the builder service, and removes build containers (including external buildah containers on this repo's images), the builder image and its layers, the base image (if unused), the installed binary and desktop file, the pid file and its state dir, temp files left by an interrupted install, and `dist/`. No podman volumes are used. Ends with a leftover check and exits non-zero if something remains. | `--purge`, `--remove-quadlets`, `-h` |

The builder image is defined by the Quadlet unit `quadlet/openpgp-manager-builder.build`, which produces the service `openpgp-manager-builder-build.service`. The repo copy contains the placeholder `@REPO_DIR@`; `install.sh` replaces it with the absolute repo path when it copies the unit to `~/.config/containers/systemd/`. The service is a oneshot with `RemainAfterExit=yes`, so a plain `start` does nothing after the first successful build; use `restart` to rebuild:

```bash
systemctl --user status openpgp-manager-builder-build.service
systemctl --user restart openpgp-manager-builder-build.service
```

[↑ Back to TOC](#table-of-contents)

### Uninstall behaviour

- `uninstall.sh` always stops the app, stops and resets `openpgp-manager-builder-build.service`, and removes the pid file. This repo uses no podman volumes.
- After removing the desktop entry it re-runs `update-desktop-database`, and removes `~/.local/share/applications/mimeinfo.cache` only if nothing else is left in that directory.
- By default `uninstall.sh` keeps the Quadlet unit and your settings in `~/.local/share/openpgp-manager/`.
- `--remove-quadlets` also removes the unit from `~/.config/containers/systemd/` and runs `daemon-reload`.
- `--purge` also removes the settings and any other data.
- `~/.gnupg` is never touched.
- `uninstall.sh --purge --remove-quadlets` leaves nothing of the project on the host except the repository checkout.

[↑ Back to TOC](#table-of-contents)

## Usage

[↑ Back to TOC](#table-of-contents)

### Command line and environment

```bash
openpgp-manager --help                                   # print version, description and environment variables
GNUPGHOME=/path/to/keyring openpgp-manager               # use another GnuPG home instead of ~/.gnupg
OPENPGP_MANAGER_GPG=/usr/bin/gpg2 openpgp-manager        # path of the gpg binary (default: gpg from PATH)
```

- `GNUPGHOME`: the GnuPG home to use. Unset means `~/.gnupg`. `scripts/start.sh --gnupghome DIR` sets it for you.
- `OPENPGP_MANAGER_GPG`: the `gpg` program to run. Unset or empty means `gpg` from `PATH`.

The footer shows the app version, the gpg version, the GnuPG home in use and the number of keys. Click the `vX.Y.Z` button in the top bar to open the **About / What's new** window with the full changelog.

[↑ Back to TOC](#table-of-contents)

### Keys

Lists the keyring with validity, algorithm, created date and expiry. Use the buttons to generate a key pair (ed25519 + cv25519, RSA 3072/4096, with expiry), import from a file or pasted armored text, export a public key to the clipboard or an `.asc` file, extend or set the expiry (also for expired keys and their subkeys), or remove a key after confirming. **🌐 Keyserver…** in the key details opens the Keyserver tab with that key selected.

[↑ Back to TOC](#table-of-contents)

### Keyserver

The server field at the top defaults to `hkps://keys.openpgp.org` and is remembered. Leave it empty to use GnuPG's own setting (`keyserver` in `~/.gnupg/dirmngr.conf`). Search, fetch, send and refresh run through `gpg` and `dirmngr`, except the keys.openpgp.org upload described below.

- **Search**: enter a name, email address, fingerprint or key ID. The results show the key, user IDs, algorithm, created date and whether the key is revoked, expired or already in your keyring. Tick results and click **Import selected**. keys.openpgp.org only finds a key by email once its owner has verified that address, so search by the full email address or fingerprint.
- **Fetch**: type a fingerprint (40 or 64 hex digits) or a long key ID (16) to import that key directly.
- **Send**: pick a key and confirm. The confirmation lists what gets published.
  - On keys.openpgp.org the key is uploaded through its VKS API (`https://keys.openpgp.org/vks/v1/upload`). The key is then findable by fingerprint. Each email address stays unpublished until you click **Send verification email** and then the link in that email. The address status (unpublished, verification email sent, published) is shown after the upload. Keys on keys.openpgp.org can be removed again through its manage page.
  - On any other server the app runs `gpg --send-keys`. On SKS-style servers (for example `keyserver.ubuntu.com`) published keys and user IDs can never be deleted.
- **Refresh**: update one key or the whole keyring from the server (new expiry dates, user IDs and revocations).

[↑ Back to TOC](#table-of-contents)

### Encrypt

Encrypt text or a file to one or more recipients.

- **Also sign with**: optionally sign the message with one of your secret keys in the same step.
- **ASCII armor** (files): save as text `.asc` instead of binary `.gpg` (the default for files). Text input always gives armored text.
- **Trust recipient keys without validation** (`--trust-model always`): off by default; lets you encrypt to keys you have not certified (see [Security notes](#security-notes)).

[↑ Back to TOC](#table-of-contents)

### Decrypt

Decrypt pasted text or a file. If a passphrase is needed, the gpg-agent pinentry dialog appears.

[↑ Back to TOC](#table-of-contents)

### Sign

Sign text or a file using a secret key chosen from the keyring. Text is clearsigned. Files can be signed as a detached signature, inline (signed file) or clearsigned. For detached and inline signatures, **ASCII armor (.asc)** saves a text signature (`.asc`) instead of binary (`.sig` for detached, `.gpg` for inline); clearsigned output is always `.asc`.

[↑ Back to TOC](#table-of-contents)

### Verify

Verify, and see the signer and validity reported by `gpg`:

- pasted clearsigned text;
- a signed file (inline signature or clearsigned file);
- a detached signature (`.sig` or `.asc`) plus the signed data file. When you pick `x.sig` or `x.asc` and `x` exists next to it, `x` is selected as the data file automatically. An `.asc` that holds a clearsigned or inline-signed message gets no data file, because it contains the signed content itself.

For clearsigned and inline-signed input, the result also shows a **Signed content** box. It holds exactly the content the signature covers. Text pasted before or after the signature block is not signed and does not appear there.

[↑ Back to TOC](#table-of-contents)

### Checksums: Create SHA

1. Pick one or more files.
2. Choose the algorithm: SHA-256 (default), SHA-384, SHA-512, or SHA-1 (legacy).
3. Watch progress (cancel at any time), copy a single digest, or use **Copy all** to copy every result as checksum lines.
4. Save the checksums. For one file the suggested name is `<file>.sha256`, `.sha384`, `.sha512` or `.sha1`; for several files it is `SHA256SUMS`, `SHA384SUMS`, `SHA512SUMS` or `SHA1SUMS` in the folder of the first file.

The saved files use the GNU format (`<hex digest>  <file name>`), so they can be checked with `sha256sum -c`, `sha384sum -c`, `sha512sum -c` or `sha1sum -c`. You can sign the checksum file in the Sign tab.

[↑ Back to TOC](#table-of-contents)

### Checksums: Confirm SHA

1. Pick the file to check first.
2. Paste the expected hash (a bare hex digest or a checksum line), or load a checksum file (`.sha256`, `SHA256SUMS`, ... in GNU or BSD format). The entry is matched by the picked file's name; a checksum file with a single entry matches any file.
3. The algorithm (SHA-1, SHA-256, SHA-384 or SHA-512) is detected from the digest length. The result is shown as a large MATCH or MISMATCH.

[↑ Back to TOC](#table-of-contents)

### Passwords

Nothing typed in this tab is saved. **Clear** wipes every field, and switching modes wipes the phrases of the mode you leave. Copied text stays in the clipboard until you copy something else.

- **Hash password**: type the phrase twice, pick a scheme and click **Hash**. The result is a self-describing string with a random salt, so every run gives a different string; all of them verify. Which scheme to pick:

  | Scheme | Prefix | Use for |
  |---|---|---|
  | Argon2id (default 19 MiB, t=2, p=1) | `$argon2id$` | Applications and password databases (modern default) |
  | bcrypt (default cost 12) | `$2b$` | `htpasswd` (Apache/nginx) and many web apps; phrases over 72 bytes are refused |
  | SHA-512-crypt (default 5000 rounds) | `$6$` | Linux `/etc/shadow`, `chpasswd -e`, `usermod -p`, cloud-init |
  | SHA-256-crypt | `$5$` | Older shadow setups; prefer SHA-512-crypt |

  **Parameters** lets you raise the cost (Argon2 memory up to 1 GiB, iterations up to 10, parallelism up to 16; bcrypt cost up to 18; SHA-crypt rounds up to 10,000,000). Verify refuses pasted hashes above these limits, so a hostile hash cannot hang the app.
- **Verify password**: paste a hash (`$argon2id$`, `$argon2i$`, `$argon2d$`, `$2a$`/`$2b$`/`$2y$`, `$6$`, `$5$`) and type the phrase. The scheme is detected from the prefix and the result is a large MATCH or NO MATCH.
- **Text SHA**: the SHA-256/384/512 or SHA-1 hex digest of the text exactly as typed (UTF-8, including spaces and newlines). It is unsalted and fast, so it is fine for identifiers and checks but not for storing passwords; use **Hash password** for that.
- **Derive password**: enter a master phrase, a site or label, an optional username, a counter, a length (8 to 64) and the character classes. The same inputs always give the same password, so it never has to be stored. Raise the counter to get a new password for the same site. The 4-character code next to the master phrase is always the same for the same phrase, so an unfamiliar code means a typo.

[↑ Back to TOC](#table-of-contents)

### Password derivation spec v1

This is fixed, so derived passwords never change between versions (a unit test pins a known output).

1. `salt = SHA-256("openpgp-manager/derive/v1" ‖ 0x00 ‖ lowercase(trim(site)) ‖ 0x00 ‖ trim(username) ‖ 0x00 ‖ counter as 4-byte big-endian)`.
2. `seed = Argon2id(master phrase as UTF-8, salt, m = 65536 KiB, t = 3, p = 1, v = 0x13, 256 bytes)`.
3. Byte stream: the 256 seed bytes, then `SHA-512(seed ‖ n as 4-byte big-endian)` for n = 1, 2, ... when more bytes are needed.
4. A uniform index below `k` takes the next byte `b` and accepts it when `b < 256 - (256 mod k)`, giving `b mod k`; otherwise it takes the next byte.
5. Classes, in this order when enabled: `a-z`, `A-Z`, `0-9`, `!#$%&*+-=?@^_~`. Pick one character from each enabled class, then fill up to the length from all enabled classes joined in that order.
6. Shuffle with Fisher-Yates: for `i` from length-1 down to 1, swap position `i` with a uniform index below `i + 1`.
7. Master check code: first 2 bytes, as hex, of `Argon2id(master, salt = "openpgp-manager/master-check/v1", m = 19456 KiB, t = 2, p = 1, 32 bytes)`.

[↑ Back to TOC](#table-of-contents)

### Theme, dates and settings

The dark theme is the default; use the toggle in the top bar for light. Dates are shown in local time: the key table shows Created and Expires as `yyyy-MM-dd`, and the key details view shows `yyyy-MM-dd HH:mm:ss`. Settings are stored in `~/.local/share/openpgp-manager/`.

[↑ Back to TOC](#table-of-contents)

## Architecture

[↑ Back to TOC](#table-of-contents)

### Runtime flow

```mermaid
flowchart LR
    UI[egui UI] --> JOB[Background job thread]
    JOB --> GPG[gpg process]
    GPG --> AGENT[gpg-agent]
    AGENT --> PIN[pinentry dialog]
    GPG <--> RING[(~/.gnupg keyring)]
    GPG --> DIRMNGR[dirmngr]
    DIRMNGR --> KS[(Keyserver)]
    JOB -. VKS upload / verify .-> KS
    UI --> HASH[Hash worker: sha2 / sha1]
    HASH --> FILES[(Files)]
    HASH -. progress / cancel .-> UI
```

The UI never blocks: every `gpg` call and every hash runs on a worker thread and reports back to the UI.

[↑ Back to TOC](#table-of-contents)

### Build flow

```mermaid
flowchart LR
    CF[Containerfile] --> Q["Quadlet .build unit<br/>systemctl --user restart"]
    CF --> PB["podman build<br/>(unit not installed or --no-cache)"]
    Q --> IMG[Builder image: cargo test + cargo build --release]
    PB --> IMG
    IMG --> CP[podman cp]
    CP --> DIST[dist/openpgp-manager]
    CP --> LOCK[Cargo.lock in the repo root]
    DIST --> BIN[~/.local/bin/openpgp-manager]
    ASSET[assets/openpgp-manager.desktop] --> SED["sed: Exec= set to the full binary path"]
    BIN -.-> SED
    SED --> DESK[~/.local/share/applications/openpgp-manager.desktop]
```

The builder image is based on Fedora 45. `Cargo.lock` is produced in the container and copied back into the repository root. The desktop entry is installed from `assets/openpgp-manager.desktop` with `Exec=` rewritten to `~/.local/bin/openpgp-manager` (full path).

[↑ Back to TOC](#table-of-contents)

## Project layout

```
.
├── .containerignore      # keeps target/, dist/ and .git/ out of the build context
├── .gitignore
├── Cargo.toml
├── CHANGELOG.md          # release notes (Keep a Changelog)
├── Cargo.lock
├── Containerfile
├── LICENSE
├── README.md
├── assets/
│   └── openpgp-manager.desktop
├── quadlet/
│   └── openpgp-manager-builder.build
├── scripts/
│   ├── common.sh
│   ├── install.sh
│   ├── build.sh
│   ├── bump-version.sh   # release version bump + changelog
│   ├── start.sh
│   ├── stop.sh
│   ├── restart.sh
│   └── uninstall.sh
├── src/
│   ├── main.rs           # entry point, --help
│   ├── lib.rs
│   ├── app.rs            # main window, tabs, top bar and footer
│   ├── changelog.rs      # version + changelog parser for the About window
│   ├── hash.rs           # SHA digests, checksum file format/parsing
│   ├── keyserver.rs      # keyserver search parsing, keys.openpgp.org VKS client
│   ├── password.rs       # password hashing/verification and derivation
│   ├── task.rs           # background tasks
│   ├── theme.rs          # dark/light theme
│   ├── time.rs           # date formatting and expiry
│   ├── gpg/
│   │   ├── mod.rs        # gpg process wrapper
│   │   ├── colons.rs     # --with-colons key listing parser
│   │   ├── ops.rs        # encrypt, decrypt, sign, verify, key operations
│   │   └── status.rs     # --status-fd parser
│   └── ui/
│       ├── mod.rs
│       ├── keys.rs       # Keys tab
│       ├── generate.rs   # key generation dialog
│       ├── expiry.rs     # expiry dialog
│       ├── crypto.rs     # Encrypt, Decrypt, Sign, Verify tabs
│       ├── hash.rs       # Checksums tab
│       ├── keyserver.rs  # Keyserver tab
│       ├── password.rs   # Passwords tab
│       └── widgets.rs    # shared widgets
├── tests/
│   └── gpg_integration.rs
└── dist/                 # extracted binary (generated)
```

[↑ Back to TOC](#table-of-contents)

## Security notes

- Key passphrases are never handled by the app: gpg-agent shows the pinentry dialog.
- The Passwords tab does handle the phrases you type there. They stay in memory only, are never written to the settings file, and are wiped (zeroized) on **Clear** and when you switch modes. Copied passwords stay in the system clipboard until replaced.
- Text SHA is unsalted and fast; never use it to store passwords. Use Argon2id, bcrypt or SHA-512-crypt instead.
- Derived passwords are only as strong as the master phrase. Use a long, unique one.
- The `--trust-model always` option in Encrypt is a checkbox that is off by default. It lets you encrypt to keys you have not signed or marked trusted; enable it only when you have verified the recipient's fingerprint yourself.
- SHA-1 is offered for legacy checksums only. Prefer SHA-256 or stronger.
- Removing a key asks for confirmation, and deletes the secret key as well if one exists.
- The uninstall script never touches `~/.gnupg`.
- The Keyserver tab is the only part that uses the network. Searching sends your query, and refreshing sends the fingerprints of your keys, to the chosen server. Sending a key publishes it and its user IDs; on SKS-style servers that cannot be undone.

[↑ Back to TOC](#table-of-contents)

## Versioning and changelog

The project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`). The `version` in `Cargo.toml` is the single source of truth; everything else is derived from it at build time or updated by `scripts/bump-version.sh`.

Where the version shows:

- the `vX.Y.Z` button in the top bar, which opens the **About / What's new** window with the changelog;
- the footer;
- the window title;
- `openpgp-manager --help`.

Release notes are kept in [CHANGELOG.md](CHANGELOG.md) in the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. To make a release:

1. Add every user-visible change as a `- ` bullet under `## [Unreleased]` in `CHANGELOG.md` (grouped under `### Added`, `### Changed`, `### Fixed`, ...).
2. Run `scripts/bump-version.sh X.Y.Z`. It updates `Cargo.toml`, `Cargo.lock` and the version badges, and moves the Unreleased entries under `## [X.Y.Z] - yyyy-MM-dd`.
3. Run `scripts/build.sh` to build and test in the container.
4. Review `git diff`, then commit.
5. Tag the release: `git tag vX.Y.Z`.

```mermaid
flowchart LR
    E["Entries under<br/>## [Unreleased]"] --> B["scripts/bump-version.sh X.Y.Z"]
    B --> BLD[scripts/build.sh]
    BLD --> C[git commit]
    C --> T[git tag vX.Y.Z]
```

The build (and `cargo test`) fails if `CHANGELOG.md` has no `## [<version>]` section for the version in `Cargo.toml`, so a version bump without release notes cannot be built.

[↑ Back to TOC](#table-of-contents)

## Development

Edit the sources, then run:

```bash
scripts/build.sh              # use --no-cache for a clean rebuild
scripts/restart.sh            # relaunch the freshly built binary
```

Tests run inside the container as part of `build.sh` (`cargo test`), including gpg integration tests that use a temporary `GNUPGHOME`, so your real keyring is never used. Nothing is built or installed on the host toolchain-wise.

[↑ Back to TOC](#table-of-contents)

## License

Copyright (C) 2026 UncleJS. This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

See [LICENSE](LICENSE) for the full text.

[↑ Back to TOC](#table-of-contents)

---

© 2026 UncleJS — Licensed under [AGPL-3.0-or-later](https://www.gnu.org/licenses/agpl-3.0.txt)
