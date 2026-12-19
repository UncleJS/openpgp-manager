// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Keyserver tab: search a keyserver, fetch a key by fingerprint, publish a
//! public key (with the keys.openpgp.org email verification flow) and refresh
//! keys in the keyring.

use std::collections::BTreeMap;

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use super::widgets;
use super::Env;
use crate::gpg::colons::group4;
use crate::gpg::ops;
use crate::gpg::status::ImportSummary;
use crate::gpg::Key;
use crate::keyserver::{self, SearchHit, VksStatus};
use crate::task::{take_result, Task};
use crate::theme;
use crate::time;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Search,
    Fetch,
    Send,
    Refresh,
}

/// What a finished background job produced.
enum Outcome {
    Hits(Vec<SearchHit>),
    Imported(ImportSummary),
    Sent(String),
    Uploaded { fpr: String, uid: String, status: VksStatus },
    /// `fpr` is the key the verification was requested for.
    Verify { fpr: String, status: VksStatus },
}

/// The one keyserver job that may run at a time.
struct Job {
    /// Section that started it (errors are shown there).
    mode: Mode,
    /// Input generation at start; stale search results are discarded.
    gen: u64,
    /// Prefix of the info message for imports.
    what: &'static str,
    /// recv/refresh: the keyring may have changed even when gpg reports an error.
    imports: bool,
    task: Option<Task<Result<Outcome, String>>>,
}

/// Result of a keys.openpgp.org upload.
struct VksView {
    fpr: String,
    uid: String,
    status: VksStatus,
    /// address -> request a verification email for it.
    checked: BTreeMap<String, bool>,
}

impl VksView {
    /// Whether this view belongs to the key with fingerprint `fpr`.
    fn is_for(&self, fpr: &str) -> bool {
        self.fpr.eq_ignore_ascii_case(fpr) || self.status.key_fpr.eq_ignore_ascii_case(fpr)
    }

    fn sync_checked(&mut self) {
        for (addr, st) in &self.status.status {
            if st == "unpublished" {
                self.checked.entry(addr.clone()).or_insert(true);
            } else {
                self.checked.remove(addr);
            }
        }
    }
}

pub struct KeyserverTab {
    /// Keyserver URL; empty uses GnuPG's own configuration.
    pub server: String,
    mode: Mode,
    /// Bumped when the server or search query changes.
    gen: u64,
    job: Option<Job>,

    query: String,
    hits: Vec<SearchHit>,
    picked: Vec<bool>,
    /// The query the shown results belong to.
    searched: Option<String>,
    search_err: Option<String>,

    fetch_input: String,
    fetch_err: Option<String>,

    send_key: Option<String>,
    confirm_send: Option<Key>,
    vks: Option<VksView>,
    send_err: Option<String>,

    refresh_key: Option<String>,
    refresh_err: Option<String>,
}

impl Default for KeyserverTab {
    fn default() -> Self {
        Self {
            server: keyserver::DEFAULT_SERVER.to_string(),
            mode: Mode::default(),
            gen: 0,
            job: None,
            query: String::new(),
            hits: Vec::new(),
            picked: Vec::new(),
            searched: None,
            search_err: None,
            fetch_input: String::new(),
            fetch_err: None,
            send_key: None,
            confirm_send: None,
            vks: None,
            send_err: None,
            refresh_key: None,
            refresh_err: None,
        }
    }
}

/// Own keys first, then by user ID.
fn sorted_keys(keys: &[Key]) -> Vec<&Key> {
    let mut v: Vec<&Key> = keys.iter().collect();
    v.sort_by(|a, b| {
        b.has_secret
            .cmp(&a.has_secret)
            .then_with(|| a.primary_uid().to_lowercase().cmp(&b.primary_uid().to_lowercase()))
    });
    v
}

/// How a search hit's ID matches the local keyring.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyringMatch {
    No,
    /// The full fingerprint is in the keyring.
    Fingerprint,
    /// Only a (64-bit) key ID matches, which is not unique.
    KeyId,
}

fn in_keyring(keys: &[Key], id: &str) -> KeyringMatch {
    let id = id.to_ascii_uppercase();
    if id.is_empty() {
        return KeyringMatch::No;
    }
    if keys.iter().any(|k| k.fingerprint.eq_ignore_ascii_case(&id)) {
        KeyringMatch::Fingerprint
    } else if keys.iter().any(|k| k.fingerprint.to_ascii_uppercase().ends_with(&id)) {
        KeyringMatch::KeyId
    } else {
        KeyringMatch::No
    }
}

const LONG_ID_WARNING: &str = "⚠ A 64-bit key ID is not unique: anyone can make a key with the same ID. \
     Prefer the full fingerprint, and check the fingerprint of what you imported.";

fn busy_line(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label("Contacting keyserver…");
    });
}

impl KeyserverTab {
    /// A tab using `server` (e.g. restored from the settings).
    pub fn with_server(server: String) -> Self {
        Self {
            server,
            ..Self::default()
        }
    }

    /// Preselect a key (by fingerprint) for sending and refreshing.
    pub fn select_key(&mut self, fpr: String) {
        self.send_key = Some(fpr.clone());
        self.refresh_key = Some(fpr);
        self.mode = Mode::Send;
        self.drop_stale_vks();
    }

    /// Forget the keys.openpgp.org panel unless it belongs to the selected Send key.
    fn drop_stale_vks(&mut self) {
        let keep = match (&self.vks, &self.send_key) {
            (Some(v), Some(f)) => v.is_for(f),
            _ => false,
        };
        if !keep {
            self.vks = None;
        }
    }

    fn busy(&self) -> bool {
        self.job.is_some()
    }

    /// Human-readable name of the server in use.
    fn server_label(&self) -> String {
        let s = self.server.trim();
        if s.is_empty() {
            "GnuPG's configured keyserver".into()
        } else {
            s.to_string()
        }
    }

    fn err_slot(&mut self, m: Mode) -> &mut Option<String> {
        match m {
            Mode::Search => &mut self.search_err,
            Mode::Fetch => &mut self.fetch_err,
            Mode::Send => &mut self.send_err,
            Mode::Refresh => &mut self.refresh_err,
        }
    }

    fn start(
        &mut self,
        env: &Env,
        mode: Mode,
        what: &'static str,
        f: impl FnOnce() -> Result<Outcome, String> + Send + 'static,
    ) {
        self.spawn(env, mode, what, false, f);
    }

    /// Like [`Self::start`] for recv/refresh jobs, which may change the keyring.
    fn start_import(
        &mut self,
        env: &Env,
        mode: Mode,
        what: &'static str,
        f: impl FnOnce() -> Result<Outcome, String> + Send + 'static,
    ) {
        self.spawn(env, mode, what, true, f);
    }

    fn spawn(
        &mut self,
        env: &Env,
        mode: Mode,
        what: &'static str,
        imports: bool,
        f: impl FnOnce() -> Result<Outcome, String> + Send + 'static,
    ) {
        *self.err_slot(mode) = None;
        self.job = Some(Job {
            mode,
            gen: self.gen,
            what,
            imports,
            task: Some(Task::spawn(&env.ctx, f)),
        });
    }

    /// Collect a finished job. Call once per frame, whichever tab is shown.
    pub fn poll(&mut self, env: &mut Env) {
        let Some(job) = &mut self.job else { return };
        let Some(r) = take_result(&mut job.task) else { return };
        let (mode, gen, what, imports) = (job.mode, job.gen, job.what, job.imports);
        self.job = None;
        match r {
            Err(e) => {
                if imports {
                    // Some keys may have been imported before the failure.
                    env.refresh_keys();
                }
                // A search error is stale once the query or server changed.
                let stale = mode == Mode::Search && !imports && gen != self.gen;
                if !stale {
                    // Also tell the user app-wide: the section may not be on screen.
                    let action = match mode {
                        Mode::Search if imports => "import",
                        Mode::Search => "search",
                        Mode::Fetch => "fetch",
                        Mode::Send => "send",
                        Mode::Refresh => "refresh",
                    };
                    env.error(format!("Keyserver {action} failed: {e}"));
                    *self.err_slot(mode) = Some(e);
                }
            }
            Ok(Outcome::Hits(hits)) => {
                if gen == self.gen {
                    self.picked = vec![false; hits.len()];
                    self.hits = hits;
                    self.searched = Some(self.query.trim().to_string());
                }
            }
            Ok(Outcome::Imported(s)) => {
                env.refresh_keys();
                env.info(format!("{what}: {}", s.describe()));
            }
            Ok(Outcome::Sent(server)) => env.info(format!("Key sent to {server}.")),
            Ok(Outcome::Uploaded { fpr, uid, status }) => {
                let mut v = VksView {
                    fpr,
                    uid,
                    status,
                    checked: BTreeMap::new(),
                };
                v.sync_checked();
                if self.send_key.as_deref().is_some_and(|f| v.is_for(f)) {
                    self.vks = Some(v);
                }
                env.info("Key uploaded to keys.openpgp.org.");
            }
            Ok(Outcome::Verify { fpr, status }) => {
                if let Some(v) = self.vks.as_mut().filter(|v| v.is_for(&fpr)) {
                    v.status = status;
                    v.sync_checked();
                }
                env.info("Check your inbox and click the link to publish the address.");
            }
        }
    }

    fn bump(&mut self) {
        self.gen = self.gen.wrapping_add(1);
    }

    /// Draw the tab. Job results are collected by [`Self::poll`], which the
    /// app calls every frame.
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);

        ui.horizontal_wrapped(|ui| {
            ui.label("Keyserver:");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.server)
                    .hint_text("GnuPG default")
                    .desired_width(320.0),
            );
            let mut changed = r.changed();
            if ui.small_button("Reset").on_hover_text(keyserver::DEFAULT_SERVER).clicked() {
                self.server = keyserver::DEFAULT_SERVER.to_string();
                changed = true;
            }
            if changed {
                self.bump();
                self.hits.clear();
                self.picked.clear();
                self.searched = None;
                self.search_err = None;
            }
            ui.colored_label(
                theme::muted(dark),
                "Leave empty to use GnuPG's own setting (dirmngr.conf).",
            );
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            for (m, label) in [
                (Mode::Search, "🔍 Search"),
                (Mode::Fetch, "📥 Fetch"),
                (Mode::Send, "📤 Send"),
                (Mode::Refresh, "🔄 Refresh"),
            ] {
                ui.selectable_value(&mut self.mode, m, RichText::new(label).strong());
            }
        });
        ui.separator();
        if self.busy() {
            busy_line(ui);
            ui.add_space(4.0);
        }
        match self.mode {
            Mode::Search => self.search_ui(ui, env, dark),
            Mode::Fetch => self.fetch_ui(ui, env, dark),
            Mode::Send => self.send_ui(ui, env, dark),
            Mode::Refresh => self.refresh_ui(ui, env, dark),
        }
        self.confirm_dialog(env);
    }

    // ---------------------------------------------------------- search --

    fn search_ui(&mut self, ui: &mut egui::Ui, env: &mut Env, dark: bool) {
        let busy = self.busy();
        let mut go = false;
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("name, email, fingerprint or key ID")
                    .desired_width(360.0),
            );
            if r.changed() {
                self.gen = self.gen.wrapping_add(1);
                self.search_err = None;
            }
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                go = true;
            }
            if ui
                .add_enabled(!busy && !self.query.trim().is_empty(), theme::primary_button(ui, "🔍 Search"))
                .clicked()
            {
                go = true;
            }
        });
        if keyserver::is_keys_openpgp_org(&self.server) {
            ui.colored_label(
                theme::muted(dark),
                "keys.openpgp.org only finds keys by email address after the owner verified it; \
                 search by full email or fingerprint.",
            );
        }
        if go && !busy && !self.query.trim().is_empty() {
            let gpg = env.gpg.clone();
            let server = self.server.clone();
            let query = self.query.clone();
            self.start(env, Mode::Search, "Search", move || {
                ops::search_keys(&gpg, &server, &query).map(Outcome::Hits)
            });
        }
        if let Some(e) = &self.search_err {
            widgets::error_box(ui, e);
        }
        ui.add_space(6.0);

        let Some(searched) = self.searched.clone() else { return };
        if self.hits.is_empty() {
            ui.label(format!("No keys found for \"{searched}\"."));
            return;
        }
        ui.label(RichText::new(format!("{} result(s) for \"{searched}\"", self.hits.len())).strong());

        let keys: &[Key] = env.keys;
        let now = env.now;
        let hits = &self.hits;
        let picked = &mut self.picked;
        ui.push_id("ks_results", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .auto_shrink([false, true])
                .max_scroll_height(360.0)
                .column(Column::exact(28.0))
                .column(Column::initial(170.0).at_least(90.0).clip(true))
                .column(Column::initial(320.0).at_least(120.0).clip(true))
                .column(Column::initial(100.0).at_least(70.0))
                .column(Column::initial(90.0).at_least(80.0))
                .column(Column::remainder().at_least(120.0))
                .header(22.0, |mut h| {
                    for t in ["", "Key", "User IDs", "Algorithm", "Created", "Status"] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|mut body| {
                    for (hit, sel) in hits.iter().zip(picked.iter_mut()) {
                        body.row(22.0, |mut row| {
                            row.col(|ui| {
                                ui.checkbox(sel, "");
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(RichText::new(&hit.id).monospace()).truncate())
                                    .on_hover_text(group4(&hit.id));
                            });
                            row.col(|ui| {
                                let text = match hit.uids.len() {
                                    0 => "(no user IDs published)".to_string(),
                                    1 => hit.uids[0].clone(),
                                    n => format!("{} (+{} more)", hit.uids[0], n - 1),
                                };
                                let r = ui.add(egui::Label::new(text).truncate());
                                if !hit.uids.is_empty() {
                                    r.on_hover_text(hit.uids.join("\n"));
                                }
                            });
                            row.col(|ui| {
                                ui.label(match hit.bits {
                                    Some(b) => format!("{} {b}", hit.algo),
                                    None => hit.algo.clone(),
                                });
                            });
                            row.col(|ui| {
                                ui.label(hit.created.map(time::fmt_date).unwrap_or_else(|| "?".into()));
                            });
                            row.col(|ui| {
                                let expired = hit.expired || hit.expires.is_some_and(|e| e <= now);
                                if hit.revoked {
                                    ui.colored_label(theme::bad(dark), "revoked");
                                } else if expired {
                                    ui.colored_label(theme::bad(dark), "expired");
                                } else if hit.disabled {
                                    ui.colored_label(theme::warn(dark), "disabled");
                                } else {
                                    ui.colored_label(theme::muted(dark), "valid");
                                }
                                match in_keyring(keys, &hit.id) {
                                    KeyringMatch::Fingerprint => {
                                        ui.colored_label(theme::good(dark), "· in keyring");
                                    }
                                    KeyringMatch::KeyId => {
                                        ui.colored_label(theme::warn(dark), "· key ID matches")
                                            .on_hover_text(
                                                "A key in your keyring has this 64-bit key ID. Key IDs \
                                                 are not unique, so it may be a different key.",
                                            );
                                    }
                                    KeyringMatch::No => {}
                                }
                            });
                        });
                    }
                });
        });

        let selected: Vec<&SearchHit> = self
            .hits
            .iter()
            .zip(&self.picked)
            .filter(|(_, p)| **p)
            .map(|(h, _)| h)
            .collect();
        let long_ids = selected.iter().filter(|h| !h.is_fingerprint()).count();
        let ids: Vec<String> = selected.iter().map(|h| h.id.clone()).collect();
        ui.add_space(4.0);
        let mut import = false;
        ui.horizontal_wrapped(|ui| {
            import = ui
                .add_enabled(
                    !busy && !ids.is_empty(),
                    theme::primary_button(ui, &format!("📥 Import selected ({})", ids.len())),
                )
                .clicked();
            if long_ids > 0 {
                ui.colored_label(
                    theme::warn(dark),
                    format!(
                        "{long_ids} selected result(s) only have a 64-bit key ID, which is not unique."
                    ),
                )
                .on_hover_text(LONG_ID_WARNING);
            }
        });
        if import {
            let gpg = env.gpg.clone();
            let server = self.server.clone();
            self.start_import(env, Mode::Search, "Imported from keyserver", move || {
                ops::recv_keys(&gpg, &server, &ids).map(Outcome::Imported)
            });
        }
    }

    // ----------------------------------------------------------- fetch --

    fn fetch_ui(&mut self, ui: &mut egui::Ui, env: &mut Env, dark: bool) {
        let busy = self.busy();
        ui.label("Fetch a key by its fingerprint or long key ID.");
        let mut go = false;
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.fetch_input)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("fingerprint or key ID")
                    .desired_width(460.0),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                go = true;
            }
            let ok = keyserver::parse_key_id(&self.fetch_input).is_some();
            if ui.add_enabled(!busy && ok, theme::primary_button(ui, "📥 Fetch")).clicked() {
                go = true;
            }
        });
        let parsed = keyserver::parse_key_id(&self.fetch_input);
        if parsed.is_none() && !self.fetch_input.trim().is_empty() {
            ui.colored_label(
                theme::bad(dark),
                "Enter a 16-, 40- or 64-digit hex fingerprint or key ID.",
            );
        }
        if parsed.as_ref().is_some_and(|id| id.len() == 16) {
            ui.colored_label(theme::warn(dark), LONG_ID_WARNING);
        }
        if let (true, false, Some(id)) = (go, busy, parsed) {
            let gpg = env.gpg.clone();
            let server = self.server.clone();
            self.start_import(env, Mode::Fetch, "Fetched from keyserver", move || {
                ops::recv_keys(&gpg, &server, &[id]).map(Outcome::Imported)
            });
        }
        if let Some(e) = &self.fetch_err {
            widgets::error_box(ui, e);
        }
    }

    // ------------------------------------------------------------ send --

    fn send_ui(&mut self, ui: &mut egui::Ui, env: &mut Env, dark: bool) {
        let busy = self.busy();
        let keys: &[Key] = env.keys;
        if keys.is_empty() {
            ui.label("Your keyring is empty.");
            return;
        }
        let sorted = sorted_keys(keys);
        widgets::default_key(&mut self.send_key, sorted.iter().copied());
        ui.label("Publish a public key (your own keys are listed first).");
        ui.horizontal(|ui| {
            ui.label("Key:");
            widgets::key_combo(ui, "ks_send_key", &mut self.send_key, sorted.iter().copied(), "Choose a key");
        });
        self.drop_stale_vks();
        let key = self
            .send_key
            .as_ref()
            .and_then(|f| keys.iter().find(|k| &k.fingerprint == f));
        if let Some(k) = key {
            if !k.has_secret {
                ui.colored_label(
                    theme::warn(dark),
                    "This is not your key (no secret key). Usually only the owner publishes a key.",
                );
            }
        }
        ui.add_space(4.0);
        if ui
            .add_enabled(!busy && key.is_some(), theme::primary_button(ui, "📤 Send to keyserver…"))
            .clicked()
        {
            self.confirm_send = key.cloned();
        }
        if let Some(e) = &self.send_err {
            widgets::error_box(ui, e);
        }

        let mut verify: Option<(String, String, Vec<String>)> = None;
        if let Some(v) = &mut self.vks {
            ui.add_space(8.0);
            ui.separator();
            ui.label(RichText::new("keys.openpgp.org").strong().size(16.0));
            ui.label(&v.uid);
            ui.monospace(group4(&v.fpr));
            ui.colored_label(
                theme::muted(dark),
                "The key is now findable by fingerprint. Email addresses are searchable only \
                 after you click the verification link.",
            );
            ui.add_space(4.0);
            if v.status.status.is_empty() {
                ui.label("The server found no email addresses on this key.");
            } else {
                let VksView { status, checked, .. } = v;
                egui::Grid::new("ks_vks_status")
                    .num_columns(3)
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("");
                        ui.strong("Address");
                        ui.strong("Status");
                        ui.end_row();
                        for (addr, st) in &status.status {
                            match checked.get_mut(addr) {
                                Some(c) => {
                                    ui.checkbox(c, "");
                                }
                                None => {
                                    ui.label("");
                                }
                            }
                            ui.label(addr);
                            let color = match st.as_str() {
                                "published" => theme::good(dark),
                                "pending" => theme::warn(dark),
                                "revoked" => theme::bad(dark),
                                _ => theme::muted(dark),
                            };
                            ui.colored_label(color, keyserver::vks_status_label(st));
                            ui.end_row();
                        }
                    });
                let selected: Vec<String> = checked
                    .iter()
                    .filter(|(_, c)| **c)
                    .map(|(a, _)| a.clone())
                    .collect();
                if !checked.is_empty() {
                    ui.add_space(4.0);
                    if ui
                        .add_enabled(
                            !busy && !selected.is_empty(),
                            theme::primary_button(ui, "✉ Send verification email"),
                        )
                        .clicked()
                    {
                        verify = Some((status.key_fpr.clone(), status.token.clone(), selected));
                    }
                }
            }
        }
        if let Some((fpr, token, addrs)) = verify {
            self.start(env, Mode::Send, "Verify", move || {
                keyserver::vks_request_verify(&token, &addrs).map(|status| Outcome::Verify { fpr, status })
            });
        }
    }

    fn confirm_dialog(&mut self, env: &mut Env) {
        let Some(k) = &self.confirm_send else { return };
        let server_label = self.server_label();
        let vks = keyserver::is_keys_openpgp_org(&self.server);
        let mut publish = false;
        let mut close = false;
        let r = egui::Modal::new(egui::Id::new("ks_confirm_send")).show(&env.ctx, |ui| {
            ui.set_width(560.0);
            let dark = theme::is_dark(ui);
            ui.heading("Publish public key?");
            ui.label(format!(
                "This public key and its user IDs will be published on {server_label}:"
            ));
            ui.add_space(4.0);
            ui.monospace(group4(&k.fingerprint));
            for u in &k.uids {
                let mut t = RichText::new(format!("• {}", u.text));
                if u.validity == 'r' {
                    t = t.strikethrough().color(theme::muted(dark));
                }
                ui.label(t);
            }
            ui.add_space(6.0);
            ui.colored_label(
                theme::warn(dark),
                RichText::new(
                    "⚠ Published keys can be copied widely. On SKS-style keyservers they can never \
                     be removed again, only revoked.",
                )
                .strong(),
            );
            if vks {
                ui.colored_label(
                    theme::muted(dark),
                    "keys.openpgp.org publishes the key without user IDs; each email address is \
                     published only after you confirm it through a verification email.",
                );
                ui.colored_label(
                    theme::muted(dark),
                    "This upload goes directly to keys.openpgp.org over HTTPS. It does not use \
                     GnuPG's dirmngr, so dirmngr proxy and Tor settings do not apply to it \
                     (only proxy environment variables such as HTTPS_PROXY).",
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add(theme::primary_button(ui, "📤 Publish")).clicked() {
                    publish = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if publish {
            let k = self.confirm_send.take().expect("confirm key");
            let gpg = env.gpg.clone();
            let server = self.server.clone();
            let fpr = k.fingerprint.clone();
            let uid = k.primary_uid().to_string();
            if vks {
                self.start(env, Mode::Send, "Send", move || {
                    let armored = ops::export_public(&gpg, &fpr)?;
                    let status = keyserver::vks_upload(&armored)?;
                    Ok(Outcome::Uploaded { fpr, uid, status })
                });
            } else {
                self.start(env, Mode::Send, "Send", move || {
                    ops::send_key(&gpg, &server, &fpr).map(|()| Outcome::Sent(server_label))
                });
            }
        } else if close || r.should_close() {
            self.confirm_send = None;
        }
    }

    // --------------------------------------------------------- refresh --

    fn refresh_ui(&mut self, ui: &mut egui::Ui, env: &mut Env, dark: bool) {
        let busy = self.busy();
        let keys: &[Key] = env.keys;
        ui.label("Update keys from the keyserver: new expiry dates, user IDs, subkeys and revocations.");
        ui.colored_label(
            theme::muted(dark),
            "Refreshing contacts the keyserver with the fingerprints of your keys, so the server \
             learns which keys you have.",
        );
        ui.add_space(6.0);
        let mut run: Option<Vec<String>> = None;
        if ui
            .add_enabled(!busy && !keys.is_empty(), theme::primary_button(ui, "🔄 Refresh all keys"))
            .clicked()
        {
            run = Some(Vec::new());
        }
        ui.add_space(8.0);
        if keys.is_empty() {
            ui.label("Your keyring is empty.");
        } else {
            let sorted = sorted_keys(keys);
            widgets::default_key(&mut self.refresh_key, sorted.iter().copied());
            ui.horizontal(|ui| {
                ui.label("Key:");
                widgets::key_combo(
                    ui,
                    "ks_refresh_key",
                    &mut self.refresh_key,
                    sorted.iter().copied(),
                    "Choose a key",
                );
                if ui
                    .add_enabled(!busy && self.refresh_key.is_some(), egui::Button::new("🔄 Refresh selected key"))
                    .clicked()
                {
                    run = self.refresh_key.clone().map(|f| vec![f]);
                }
            });
        }
        if let Some(fprs) = run {
            let gpg = env.gpg.clone();
            let server = self.server.clone();
            self.start_import(env, Mode::Refresh, "Refreshed from keyserver", move || {
                ops::refresh_keys(&gpg, &server, &fprs).map(Outcome::Imported)
            });
        }
        if let Some(e) = &self.refresh_err {
            widgets::error_box(ui, e);
        }
    }
}
