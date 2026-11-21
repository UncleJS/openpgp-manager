# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
#
# Build/test image for openpgp-manager. The GUI runs on the host; this image
# only compiles and tests it. The release binary ends up in /out and the
# resolved Cargo.lock in /src (extracted by scripts/build.sh via podman cp).

FROM registry.fedoraproject.org/fedora:45

# Label early so every intermediate layer carries it and uninstall.sh can
# prune the whole build cache with --filter label=app=openpgp-manager.
LABEL app=openpgp-manager

RUN dnf install -y \
        rust cargo gnupg2 pkgconf-pkg-config \
        libxkbcommon-devel wayland-devel gcc \
    && dnf clean all

WORKDIR /src

# --- Dependency cache layer -------------------------------------------------
# Cargo.* matches Cargo.toml and, when present, Cargo.lock (a plain
# "Cargo.lock*" source fails in some buildah versions when nothing matches).
COPY Cargo.* ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && touch src/lib.rs \
    && cargo build --release \
    && rm -rf src \
        target/release/.fingerprint/openpgp* \
        target/release/deps/openpgp* \
        target/release/deps/libopenpgp*

# --- Real sources ------------------------------------------------------------
COPY src ./src
COPY tests ./tests
COPY assets ./assets
COPY CHANGELOG.md ./

# COPY keeps the host mtimes, which can be older than the dummy build above;
# touch the sources (and CHANGELOG.md, embedded via include_str!) so cargo
# rebuilds the crate instead of reusing the stub.
# Tests create their own temporary GNUPGHOMEs and use the container's gpg-agent.
RUN find src tests CHANGELOG.md -type f -exec touch {} + \
    && cargo test --release \
    && cargo build --release \
    && mkdir -p /out \
    && cp target/release/openpgp-manager /out/
