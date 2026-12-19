// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Keys tab: keyring table, details, import/export, expiry, delete.

use std::path::PathBuf;

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use super::expiry::ExpiryDialog;
use super::generate::GenerateDialog;
use super::widgets;
use super::Env;
use crate::gpg::colons::{group4, usage_label, KeyState};
use crate::gpg::ops;
use crate::gpg::status::ImportSummary;
use crate::gpg::Key;
use crate::task::{take_result, Task};
use crate::theme;
use crate::time;

struct ExportView {
    key: Key,
    task: Option<Task<Result<String, String>>>,
    text: Option<Result<String, String>>,
    save: Option<Task<Result<Option<PathBuf>, String>>>,
    saved_to: Option<PathBuf>,
}

struct DeleteDialog {
    key: Key,
    understood: bool,
    task: Option<Task<Result<(), String>>>,
    error: Option<String>,
}

#[derive(Default)]
pub struct KeysTab {
    filter: String,
    secret_only: bool,
    selected: Option<String>,
    generate: Option<GenerateDialog>,
    expiry: Option<ExpiryDialog>,
    import_text: Option<String>,
    import_task: Option<Task<Result<ImportSummary, String>>>,
    import_file: Option<Task<Result<Option<(PathBuf, Vec<u8>)>, String>>>,
    export: Option<ExportView>,
    delete: Option<DeleteDialog>,
}

fn state_color(st: KeyState, dark: bool) -> egui::Color32 {
    match st {
        KeyState::Valid => theme::good(dark),
        KeyState::ExpiresSoon => theme::warn(dark),
        _ => theme::bad(dark),
    }
}

fn ownertrust_label(c: char) -> &'static str {
    match c {
        'u' => "ultimate",
        'f' => "full",
        'm' => "marginal",
        'n' => "never",
        _ => "unknown",
    }
}

/// Make `s` safe as a single file name component: no path separators,
/// control characters, `..` or leading dots. Empty if nothing usable is left.
fn sanitize_file_stem(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control() && !matches!(*c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    let mut out = cleaned;
    while out.contains("..") {
        out = out.replace("..", ".");
    }
    out.trim().trim_start_matches('.').trim().to_string()
}

fn export_file_name(k: &Key) -> String {
    let email = k
        .primary_uid()
        .rsplit_once('<')
        .and_then(|(_, r)| r.strip_suffix('>'))
        .map(sanitize_file_stem)
        .filter(|e| !e.is_empty());
    match email {
        Some(e) => format!("{e}.pub.asc"),
        None => {
            let fpr = sanitize_file_stem(&k.fingerprint);
            let id = if fpr.is_empty() { sanitize_file_stem(&k.keyid) } else { fpr };
            format!("{}.pub.asc", if id.is_empty() { "key" } else { id.as_str() })
        }
    }
}

impl KeysTab {
    /// Draw the tab. Background jobs are collected by [`Self::poll`], which
    /// the app calls every frame whichever tab is shown.
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);
        let ctx = env.ctx.clone();

        // Toolbar
        ui.horizontal_wrapped(|ui| {
            if ui.add(theme::primary_button(ui, "➕ Generate key…")).clicked() {
                self.generate = Some(GenerateDialog::default());
            }
            let importing = self.importing();
            if ui
                .add_enabled(!importing, egui::Button::new("📥 Import file…"))
                .clicked()
            {
                self.import_file = Some(widgets::open_and_read(&ctx, "Import keys from file"));
            }
            if ui
                .add_enabled(!importing, egui::Button::new("📋 Import pasted key…"))
                .clicked()
            {
                self.import_text = Some(String::new());
            }
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("🔎 search name, email, key ID")
                    .desired_width(240.0),
            );
            ui.checkbox(&mut self.secret_only, "Only my keys");
            if self.import_task.is_some() {
                ui.spinner();
                ui.label("Importing…");
            }
        });

        // Expired keys banner
        let expired_own: Vec<&Key> = env
            .keys
            .iter()
            .filter(|k| k.primary_has_secret && k.state(env.now) == KeyState::Expired)
            .collect();
        if !expired_own.is_empty() {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    theme::bad(dark),
                    format!(
                        "⚠ {} of your keys {} expired.",
                        expired_own.len(),
                        if expired_own.len() == 1 { "has" } else { "have" }
                    ),
                );
                for k in expired_own.iter().take(4) {
                    if ui
                        .button(format!("Extend {}", k.primary_uid()))
                        .clicked()
                    {
                        self.selected = Some(k.fingerprint.clone());
                        self.expiry = Some(ExpiryDialog::new((*k).clone()));
                    }
                }
            });
        }
        ui.add_space(4.0);

        // Table
        let needle = self.filter.to_lowercase();
        let mut rows: Vec<&Key> = env
            .keys
            .iter()
            .filter(|k| (!self.secret_only || k.has_secret) && k.matches(&needle))
            .collect();
        rows.sort_by(|a, b| {
            b.has_secret
                .cmp(&a.has_secret)
                .then_with(|| a.primary_uid().to_lowercase().cmp(&b.primary_uid().to_lowercase()))
        });

        if env.keys.is_empty() {
            ui.add_space(20.0);
            if env.keys_loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Loading keyring…");
                });
            } else {
                ui.label("Your keyring is empty. Generate a key pair or import keys to get started.");
            }
        } else {
            let table_h = (ui.available_height() * 0.5).max(160.0);
            let mut clicked: Option<String> = None;
            ui.push_id("keys_table", |ui| {
                // Selectable labels sense click-and-drag and would swallow the
                // row click, so the selection never changed.
                ui.style_mut().interaction.selectable_labels = false;
                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .sense(egui::Sense::click())
                    .max_scroll_height(table_h)
                    .auto_shrink([false, true])
                    .column(Column::exact(28.0))
                    .column(Column::initial(330.0).at_least(150.0).clip(true))
                    .column(Column::initial(170.0).at_least(80.0))
                    .column(Column::initial(90.0).at_least(60.0))
                    .column(Column::initial(90.0).at_least(80.0))
                    .column(Column::initial(90.0).at_least(80.0))
                    .column(Column::remainder().at_least(80.0))
                    .header(22.0, |mut h| {
                        for t in ["", "User ID", "Key ID", "Algorithm", "Created", "Expires", "Status"] {
                            h.col(|ui| {
                                ui.strong(t);
                            });
                        }
                    })
                    .body(|mut body| {
                        for k in &rows {
                            let st = k.state(env.now);
                            body.row(22.0, |mut row| {
                                row.set_selected(self.selected.as_deref() == Some(k.fingerprint.as_str()));
                                row.col(|ui| {
                                    ui.label(if k.has_secret { "🔑" } else { "👤" })
                                        .on_hover_text(if k.has_secret {
                                            "You have the secret key"
                                        } else {
                                            "Public key only"
                                        });
                                });
                                row.col(|ui| {
                                    ui.add(egui::Label::new(k.primary_uid()).truncate());
                                });
                                row.col(|ui| {
                                    ui.monospace(k.short_id());
                                });
                                row.col(|ui| {
                                    ui.label(k.algo_name());
                                });
                                row.col(|ui| {
                                    ui.label(time::fmt_date(k.created));
                                });
                                row.col(|ui| {
                                    ui.colored_label(
                                        if st == KeyState::Valid {
                                            ui.visuals().text_color()
                                        } else {
                                            state_color(st, dark)
                                        },
                                        time::fmt_expiry(k.expires),
                                    );
                                });
                                row.col(|ui| {
                                    ui.colored_label(state_color(st, dark), st.label());
                                });
                                if row.response().clicked() {
                                    clicked = Some(k.fingerprint.clone());
                                }
                            });
                        }
                    });
            });
            if let Some(c) = clicked {
                self.selected = Some(c);
            }
            if rows.is_empty() {
                ui.label("No keys match the filter.");
            }

            ui.separator();
            let sel = self
                .selected
                .as_ref()
                .and_then(|f| env.keys.iter().find(|k| &k.fingerprint == f))
                .cloned();
            match sel {
                Some(k) => {
                    egui::ScrollArea::vertical()
                        .id_salt("key_details")
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.details(ui, env, &k));
                }
                None => {
                    ui.colored_label(theme::muted(dark), "Select a key to see details and actions.");
                }
            }
        }

        self.dialogs(&ctx, env);
    }

    fn details(&mut self, ui: &mut egui::Ui, env: &mut Env, k: &Key) {
        let dark = theme::is_dark(ui);
        let st = k.state(env.now);
        ui.horizontal(|ui| {
            ui.label(RichText::new(k.primary_uid()).heading());
            ui.colored_label(state_color(st, dark), RichText::new(st.label()).strong());
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("📤 Export public key…").clicked() {
                let gpg = env.gpg.clone();
                let fpr = k.fingerprint.clone();
                self.export = Some(ExportView {
                    key: k.clone(),
                    task: Some(Task::spawn(&env.ctx, move || ops::export_public(&gpg, &fpr))),
                    text: None,
                    save: None,
                    saved_to: None,
                });
            }
            if ui
                .button("🌐 Keyserver…")
                .on_hover_text("Publish or refresh this key on a keyserver")
                .clicked()
            {
                env.open_keyserver(k.fingerprint.clone());
            }
            let label = if st == KeyState::Expired {
                "⏰ Extend expiry…"
            } else {
                "⏰ Change expiry…"
            };
            if ui
                .add_enabled(k.primary_has_secret, egui::Button::new(label))
                .on_disabled_hover_text("Needs the primary secret key (not available here, e.g. kept offline)")
                .clicked()
            {
                self.expiry = Some(ExpiryDialog::new(k.clone()));
            }
            if ui.button("🗑 Delete…").clicked() {
                self.delete = Some(DeleteDialog {
                    key: k.clone(),
                    understood: false,
                    task: None,
                    error: None,
                });
            }
        });
        ui.add_space(6.0);

        egui::Grid::new("key_info").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
            ui.label("Fingerprint:");
            ui.horizontal(|ui| {
                ui.monospace(group4(&k.fingerprint));
                if ui.small_button("📋").on_hover_text("Copy fingerprint").clicked() {
                    ui.ctx().copy_text(k.fingerprint.clone());
                }
            });
            ui.end_row();
            ui.label("Algorithm:");
            ui.label(k.algo_name());
            ui.end_row();
            ui.label("Usage:");
            ui.label(usage_label(&k.caps));
            ui.end_row();
            ui.label("Created:");
            ui.label(time::fmt_datetime(k.created));
            ui.end_row();
            ui.label("Expires:");
            ui.colored_label(
                state_color(st, dark),
                k.expires.map(time::fmt_datetime).unwrap_or_else(|| "never".into()),
            );
            ui.end_row();
            ui.label("Owner trust:");
            ui.label(ownertrust_label(k.ownertrust));
            ui.end_row();
            ui.label("Secret key:");
            ui.label(if k.has_secret { "yes — this is your key" } else { "no (public key only)" });
            ui.end_row();
        });

        ui.add_space(6.0);
        ui.label(RichText::new("User IDs").strong());
        for u in &k.uids {
            let revoked = u.validity == 'r';
            let mut t = RichText::new(&u.text);
            if revoked {
                t = t.strikethrough().color(theme::muted(dark));
            }
            ui.label(t);
        }

        if !k.subkeys.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("Subkeys").strong());
            egui::Grid::new("subkeys").num_columns(5).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                for t in ["Key ID", "Algorithm", "Usage", "Created", "Expires"] {
                    ui.strong(t);
                }
                ui.end_row();
                for s in &k.subkeys {
                    let sst = s.state(env.now);
                    ui.monospace(group4(&s.keyid));
                    ui.label(s.algo_name());
                    ui.label(s.usage());
                    ui.label(time::fmt_date(s.created));
                    ui.colored_label(
                        if sst == KeyState::Valid {
                            ui.visuals().text_color()
                        } else {
                            state_color(sst, dark)
                        },
                        format!("{} ({})", time::fmt_expiry(s.expires), sst.label()),
                    );
                    ui.end_row();
                }
            });
        }
    }

    /// An import (file dialog or gpg run) is in progress.
    fn importing(&self) -> bool {
        self.import_file.is_some() || self.import_task.is_some()
    }

    /// Collect finished background jobs. Call once per frame, whichever tab is shown.
    pub fn poll(&mut self, env: &mut Env) {
        if let Some(ex) = &mut self.export {
            if let Some(r) = take_result(&mut ex.task) {
                ex.text = Some(r);
            }
            match take_result(&mut ex.save) {
                Some(Ok(Some(p))) => ex.saved_to = Some(p),
                Some(Err(e)) => env.error(e),
                _ => {}
            }
        }
        match take_result(&mut self.import_file) {
            Some(Ok(Some((_path, data)))) => self.start_import(env, data),
            Some(Err(e)) => env.error(e),
            _ => {}
        }
        match take_result(&mut self.import_task) {
            Some(Ok(s)) => {
                env.info(format!("Import: {}", s.describe()));
                env.refresh_keys();
            }
            Some(Err(e)) => env.error(e),
            None => {}
        }
    }

    fn start_import(&mut self, env: &Env, data: Vec<u8>) {
        let gpg = env.gpg.clone();
        self.import_task = Some(Task::spawn(&env.ctx, move || ops::import(&gpg, &data)));
    }

    fn dialogs(&mut self, ctx: &egui::Context, env: &mut Env) {
        if let Some(g) = &mut self.generate {
            let mut open = true;
            if let Some(fpr) = g.show(ctx, env, &mut open) {
                self.selected = Some(fpr);
            }
            if !open {
                self.generate = None;
            }
        }

        if let Some(d) = &mut self.expiry {
            if !d.show(ctx, env) {
                self.expiry = None;
            }
        }

        let importing = self.importing();
        if let Some(text) = &mut self.import_text {
            let mut close = false;
            let mut submit = false;
            let r = egui::Modal::new(egui::Id::new("import_text")).show(ctx, |ui| {
                ui.set_width(600.0);
                ui.heading("Import pasted key");
                ui.label("Paste one or more ASCII-armored keys (public or secret).");
                widgets::input_text(ui, text, "-----BEGIN PGP PUBLIC KEY BLOCK-----", 14);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !importing && !text.trim().is_empty(),
                            theme::primary_button(ui, "Import"),
                        )
                        .clicked()
                    {
                        submit = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
            if submit && !importing {
                let data = text.clone().into_bytes();
                self.import_text = None;
                self.start_import(env, data);
            } else if close || r.should_close() {
                self.import_text = None;
            }
        }

        if let Some(ex) = &mut self.export {
            let saving = ex.save.is_some();
            let mut close = false;
            let r = egui::Modal::new(egui::Id::new("export_key")).show(ctx, |ui| {
                ui.set_width(640.0);
                ui.heading("Export public key");
                ui.label(ex.key.primary_uid());
                ui.add_space(4.0);
                match &ex.text {
                    None => {
                        ui.spinner();
                    }
                    Some(Err(e)) => widgets::error_box(ui, e),
                    Some(Ok(t)) => {
                        if widgets::output_text(ui, t, 16) && ex.save.is_none() {
                            let suggested = widgets::home_dir().join(export_file_name(&ex.key));
                            ex.save = Some(widgets::save_data(
                                ctx,
                                "Save public key",
                                suggested,
                                t.clone().into_bytes(),
                            ));
                        }
                        if let Some(p) = &ex.saved_to {
                            ui.colored_label(
                                theme::good(theme::is_dark(ui)),
                                format!("Saved to {}", p.display()),
                            );
                        }
                    }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!saving, egui::Button::new("Close"))
                        .on_disabled_hover_text("Waiting for the save to finish")
                        .clicked()
                    {
                        close = true;
                    }
                    if saving {
                        ui.spinner();
                        ui.label("Saving…");
                    }
                });
            });
            // Keep the dialog while a save runs, so its result or error is shown.
            if (close || r.should_close()) && !saving {
                self.export = None;
            }
        }

        if let Some(d) = &mut self.delete {
            match take_result(&mut d.task) {
                Some(Ok(())) => {
                    env.info(format!("Deleted {}.", d.key.primary_uid()));
                    env.refresh_keys();
                    if self.selected.as_deref() == Some(d.key.fingerprint.as_str()) {
                        self.selected = None;
                    }
                    self.delete = None;
                    return;
                }
                Some(Err(e)) => d.error = Some(e),
                None => {}
            }
            let running = d.task.is_some();
            let mut close = false;
            let r = egui::Modal::new(egui::Id::new("delete_key")).show(ctx, |ui| {
                ui.set_width(540.0);
                let dark = theme::is_dark(ui);
                ui.heading("Delete key");
                ui.label(RichText::new(d.key.primary_uid()).strong());
                ui.monospace(group4(&d.key.fingerprint));
                ui.add_space(6.0);
                let needs_ack = d.key.has_secret;
                if needs_ack {
                    ui.colored_label(
                        theme::bad(dark),
                        RichText::new(
                            "⚠ This also deletes your SECRET key. Anything encrypted to it can no longer \
                             be decrypted, and it cannot be undone unless you have a backup.",
                        )
                        .strong(),
                    );
                    ui.checkbox(&mut d.understood, "I understand, delete my secret key too");
                } else {
                    ui.label("The public key will be removed from your keyring.");
                }
                if let Some(e) = &d.error {
                    widgets::error_box(ui, e);
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if running {
                        ui.spinner();
                        ui.label("Deleting…");
                    } else {
                        if ui
                            .add_enabled(!needs_ack || d.understood, theme::danger_button(ui, "Delete"))
                            .clicked()
                        {
                            let gpg = env.gpg.clone();
                            let fpr = d.key.fingerprint.clone();
                            let secret = d.key.has_secret;
                            d.error = None;
                            d.task = Some(Task::spawn(ctx, move || ops::delete(&gpg, &fpr, secret)));
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    }
                });
            });
            if close || (r.should_close() && !running) {
                self.delete = None;
            }
        }
    }
}
