// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! OpenPGP Manager: a desktop front-end for the host's GnuPG keyring,
//! plus file checksum creation and confirmation and password hashing.

pub mod app;
pub mod changelog;
pub mod gpg;
pub mod hash;
pub mod keyserver;
pub mod password;
pub mod task;
pub mod theme;
pub mod time;
pub mod ui;
