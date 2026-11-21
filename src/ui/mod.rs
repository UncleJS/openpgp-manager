// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Tabs and shared widgets.

pub mod crypto;
pub mod expiry;
pub mod generate;
pub mod hash;
pub mod keys;
pub mod keyserver;
pub mod password;
pub mod widgets;

use eframe::egui;

use crate::gpg::{Gpg, Key};

/// Things a tab asks the app to do.
#[derive(Debug, Clone)]
pub enum Event {
    RefreshKeys,
    Info(String),
    Error(String),
    /// Switch to the Keyserver tab with this key (fingerprint) preselected.
    OpenKeyserver(String),
}

/// What every tab gets each frame.
pub struct Env<'a> {
    pub gpg: &'a Gpg,
    pub keys: &'a [Key],
    pub keys_loading: bool,
    pub events: &'a mut Vec<Event>,
    pub ctx: egui::Context,
    pub now: i64,
}

impl Env<'_> {
    pub fn info(&mut self, msg: impl Into<String>) {
        self.events.push(Event::Info(msg.into()));
    }
    pub fn error(&mut self, msg: impl Into<String>) {
        self.events.push(Event::Error(msg.into()));
    }
    pub fn refresh_keys(&mut self) {
        self.events.push(Event::RefreshKeys);
    }
    pub fn open_keyserver(&mut self, fingerprint: impl Into<String>) {
        self.events.push(Event::OpenKeyserver(fingerprint.into()));
    }

    /// Keys usable as encryption recipients.
    pub fn recipients(&self) -> impl Iterator<Item = &Key> {
        let now = self.now;
        self.keys
            .iter()
            .filter(move |k| k.can_encrypt() && k.is_usable(now))
    }

    /// Own keys usable for signing.
    pub fn signers(&self) -> impl Iterator<Item = &Key> {
        let now = self.now;
        self.keys
            .iter()
            .filter(move |k| k.can_sign() && k.is_usable(now))
    }
}
