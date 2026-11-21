// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Encrypt, Decrypt, Sign and Verify tabs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use eframe::egui::{self, RichText};

use super::widgets::{self, FileIo, IoMode};
use super::Env;
use crate::gpg::ops::{self, EncryptOptions, OpResult, SignMode, Sink, Source};
use crate::gpg::Gpg;
use crate::task::{take_result, Task};
use crate::theme;

// ---------- shared operation runner / result view ----------

#[derive(Default)]
struct OpView {
    task: Option<Task<Result<OpResult, String>>>,
    result: Option<Result<OpResult, String>>,
    save: Option<Task<Result<Option<PathBuf>, String>>>,
    saved_to: Option<PathBuf>,
}

impl OpView {
    fn running(&self) -> bool {
        self.task.is_some()
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        gpg: &Gpg,
        f: impl FnOnce(&Gpg) -> Result<OpResult, String> + Send + 'static,
    ) {
        let gpg = gpg.clone();
        self.result = None;
        self.saved_to = None;
        self.task = Some(Task::spawn(ctx, move || f(&gpg)));
    }

    fn poll(&mut self, env: &mut Env) {
        if let Some(r) = take_result(&mut self.task) {
            self.result = Some(r);
        }
        match take_result(&mut self.save) {
            Some(Ok(Some(p))) => self.saved_to = Some(p),
            Some(Err(e)) => env.error(e),
            _ => {}
        }
    }

    /// Show the result. `save_name` is the suggested file name for text output.
    fn show(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, what: &str, save_name: &str) {
        if self.running() {
            widgets::busy(ui, what);
            return;
        }
        let Some(result) = &self.result else { return };
        let dark = theme::is_dark(ui);
        ui.add_space(6.0);
        match result {
            Err(e) => widgets::error_box(ui, e),
            Ok(r) => {
                if !r.signatures.is_empty() {
                    widgets::sig_cards(ui, &r.signatures);
                }
                if let Some(p) = &r.written {
                    widgets::banner(ui, theme::good(dark), "✔ Done", |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Written to");
                            ui.monospace(widgets::path_text(p));
                        });
                    });
                }
                if let Some(data) = &r.data {
                    let mut wants_save = false;
                    match std::str::from_utf8(data) {
                        Ok(text) => {
                            ui.label(RichText::new("Result").strong());
                            wants_save = widgets::output_text(ui, text, 14);
                        }
                        Err(_) => {
                            ui.horizontal(|ui| {
                                ui.label(format!(
                                    "The result is binary data ({} bytes).",
                                    data.len()
                                ));
                                wants_save = ui.button("💾 Save…").clicked();
                            });
                        }
                    }
                    if wants_save && self.save.is_none() {
                        let suggested = widgets::home_dir().join(save_name);
                        self.save = Some(widgets::save_data(ctx, "Save result", suggested, data.clone()));
                    }
                    if let Some(p) = &self.saved_to {
                        ui.colored_label(theme::good(dark), format!("Saved to {}", p.display()));
                    }
                }
            }
        }
    }
}

fn run_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    let b = theme::primary_button(ui, label);
    ui.add_enabled(enabled, b).clicked()
}

fn strip_pgp_ext(p: &Path) -> PathBuf {
    match p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase) {
        Some(e) if e == "gpg" || e == "pgp" || e == "asc" => p.with_extension(""),
        _ => widgets::with_added_ext(p, "out"),
    }
}

// ---------- Encrypt ----------

pub struct EncryptTab {
    mode: IoMode,
    text: String,
    file: FileIo,
    recipients: BTreeSet<String>,
    filter: String,
    armor: bool,
    trust_always: bool,
    sign: bool,
    signer: Option<String>,
    op: OpView,
}

impl Default for EncryptTab {
    fn default() -> Self {
        Self {
            mode: IoMode::Text,
            text: String::new(),
            file: FileIo::default(),
            recipients: BTreeSet::new(),
            filter: String::new(),
            armor: false,
            trust_always: false,
            sign: false,
            signer: None,
            op: OpView::default(),
        }
    }
}

impl EncryptTab {
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        self.op.poll(env);
        let dark = theme::is_dark(ui);
        ui.heading("Encrypt");
        ui.label("Encrypt text or a file so only the chosen recipients can read it.");
        ui.add_space(6.0);

        // Recipients
        let available: Vec<_> = env.recipients().cloned().collect();
        self.recipients
            .retain(|f| available.iter().any(|k| &k.fingerprint == f));
        ui.horizontal(|ui| {
            ui.label(RichText::new("Recipients").strong());
            ui.label(format!("({} selected)", self.recipients.len()));
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("filter by name, email, key ID")
                    .desired_width(260.0),
            );
        });
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical()
                .id_salt("enc_recipients")
                .max_height(150.0)
                .show(ui, |ui| {
                    if available.is_empty() {
                        ui.label(if env.keys_loading {
                            "Loading keys…"
                        } else {
                            "No keys that can encrypt. Import or generate a key in the Keys tab."
                        });
                    }
                    let needle = self.filter.to_lowercase();
                    for k in available.iter().filter(|k| k.matches(&needle)) {
                        let mut on = self.recipients.contains(&k.fingerprint);
                        let mut label = widgets::key_line(k);
                        if k.has_secret {
                            label.push_str("  (your key)");
                        }
                        if ui.checkbox(&mut on, label).changed() {
                            if on {
                                self.recipients.insert(k.fingerprint.clone());
                            } else {
                                self.recipients.remove(&k.fingerprint);
                            }
                        }
                    }
                });
        });
        if !self.recipients.is_empty()
            && !self
                .recipients
                .iter()
                .any(|f| available.iter().any(|k| &k.fingerprint == f && k.has_secret))
        {
            ui.colored_label(
                theme::muted(dark),
                "Tip: also tick one of your own keys if you want to be able to decrypt this later.",
            );
        }

        // Options
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.sign, "Also sign with");
            let signers: Vec<_> = env.signers().cloned().collect();
            widgets::default_key(&mut self.signer, signers.iter());
            ui.add_enabled_ui(self.sign, |ui| {
                widgets::key_combo(ui, "enc_signer", &mut self.signer, signers.iter(), "no signing key");
            });
        });
        ui.checkbox(
            &mut self.trust_always,
            "Trust recipient keys without validation (--trust-model always)",
        );
        if self.trust_always {
            ui.colored_label(
                theme::warn(dark),
                "⚠ Only use this if you have checked the recipients' fingerprints yourself.",
            );
        }

        ui.add_space(6.0);
        widgets::mode_toggle(ui, &mut self.mode);
        let ready_source: Option<(Source, Sink)> = match self.mode {
            IoMode::Text => {
                widgets::input_text(ui, &mut self.text, "Text to encrypt…", 8);
                (!self.text.is_empty())
                    .then(|| (Source::Text(self.text.as_bytes().to_vec()), Sink::Memory))
            }
            IoMode::File => {
                if ui
                    .checkbox(&mut self.armor, "ASCII armor (.asc text output instead of binary .gpg)")
                    .changed()
                {
                    self.file.reset_output();
                }
                let armor = self.armor;
                self.file
                    .ui(ui, &env.ctx, "File to encrypt:", |p| {
                        widgets::with_added_ext(p, if armor { "asc" } else { "gpg" })
                    })
                    .map(|(i, o)| (Source::File(i), Sink::File(o)))
            }
        };

        ui.add_space(6.0);
        let can_run = ready_source.is_some()
            && !self.recipients.is_empty()
            && (!self.sign || self.signer.is_some())
            && !self.op.running();
        if run_button(ui, "🔒 Encrypt", can_run) {
            if let Some((source, sink)) = ready_source {
                let opts = EncryptOptions {
                    recipients: self.recipients.iter().cloned().collect(),
                    armor: self.armor,
                    trust_always: self.trust_always,
                    sign_with: if self.sign { self.signer.clone() } else { None },
                };
                self.op
                    .start(&env.ctx, env.gpg, move |g| ops::encrypt(g, &source, &sink, &opts));
            }
        }
        self.op.show(ui, &env.ctx, "Encrypting", "message.asc");
    }
}

// ---------- Decrypt ----------

#[derive(Default)]
pub struct DecryptTab {
    mode: IoMode,
    text: String,
    file: FileIo,
    op: OpView,
}

impl DecryptTab {
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        self.op.poll(env);
        ui.heading("Decrypt");
        ui.label("Decrypt a message or file that was encrypted to one of your keys. Signatures inside are checked too.");
        ui.add_space(6.0);
        widgets::mode_toggle(ui, &mut self.mode);
        let ready = match self.mode {
            IoMode::Text => {
                widgets::input_text(ui, &mut self.text, "-----BEGIN PGP MESSAGE-----", 10);
                (!self.text.trim().is_empty())
                    .then(|| (Source::Text(self.text.as_bytes().to_vec()), Sink::Memory))
            }
            IoMode::File => self
                .file
                .ui(ui, &env.ctx, "Encrypted file:", strip_pgp_ext)
                .map(|(i, o)| (Source::File(i), Sink::File(o))),
        };
        ui.add_space(6.0);
        if run_button(ui, "🔓 Decrypt", ready.is_some() && !self.op.running()) {
            if let Some((source, sink)) = ready {
                self.op
                    .start(&env.ctx, env.gpg, move |g| ops::decrypt(g, &source, &sink));
            }
        }
        self.op.show(ui, &env.ctx, "Decrypting", "decrypted.txt");
    }
}

// ---------- Sign ----------

pub struct SignTab {
    mode: IoMode,
    text: String,
    file: FileIo,
    signer: Option<String>,
    file_mode: SignMode,
    armor: bool,
    op: OpView,
}

impl Default for SignTab {
    fn default() -> Self {
        Self {
            mode: IoMode::Text,
            text: String::new(),
            file: FileIo::default(),
            signer: None,
            file_mode: SignMode::Detached,
            armor: true,
            op: OpView::default(),
        }
    }
}

impl SignTab {
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        self.op.poll(env);
        ui.heading("Sign");
        ui.label("Sign text or a file with one of your secret keys so others can verify it came from you.");
        ui.add_space(6.0);

        let signers: Vec<_> = env.signers().cloned().collect();
        widgets::default_key(&mut self.signer, signers.iter());
        ui.horizontal(|ui| {
            ui.label(RichText::new("Signing key").strong());
            widgets::key_combo(ui, "sign_key", &mut self.signer, signers.iter(), "no usable secret key");
        });
        if signers.is_empty() && !env.keys_loading {
            ui.colored_label(
                theme::warn(theme::is_dark(ui)),
                "You have no valid secret key. Generate one in the Keys tab (or extend an expired one).",
            );
        }

        ui.add_space(6.0);
        widgets::mode_toggle(ui, &mut self.mode);
        let ready = match self.mode {
            IoMode::Text => {
                ui.label("Text is clearsigned: it stays readable, with the signature around it.");
                widgets::input_text(ui, &mut self.text, "Text to sign…", 8);
                (!self.text.is_empty()).then(|| {
                    (
                        Source::Text(self.text.as_bytes().to_vec()),
                        Sink::Memory,
                        SignMode::Clearsign,
                    )
                })
            }
            IoMode::File => {
                let before = (self.file_mode, self.armor);
                ui.horizontal(|ui| {
                    for m in [SignMode::Detached, SignMode::Inline, SignMode::Clearsign] {
                        ui.radio_value(&mut self.file_mode, m, m.label());
                    }
                });
                if self.file_mode != SignMode::Clearsign {
                    ui.checkbox(&mut self.armor, "ASCII armor (.asc)");
                }
                if before != (self.file_mode, self.armor) {
                    self.file.reset_output();
                }
                let (mode, armor) = (self.file_mode, self.armor);
                self.file
                    .ui(ui, &env.ctx, "File to sign:", |p| {
                        let ext = match (mode, armor) {
                            (SignMode::Clearsign, _) => "asc",
                            (SignMode::Detached, true) | (SignMode::Inline, true) => "asc",
                            (SignMode::Detached, false) => "sig",
                            (SignMode::Inline, false) => "gpg",
                        };
                        widgets::with_added_ext(p, ext)
                    })
                    .map(|(i, o)| (Source::File(i), Sink::File(o), mode))
            }
        };

        ui.add_space(6.0);
        let can_run = ready.is_some() && self.signer.is_some() && !self.op.running();
        if run_button(ui, "✍ Sign", can_run) {
            if let (Some((source, sink, mode)), Some(signer)) = (ready, self.signer.clone()) {
                let armor = self.armor;
                self.op.start(&env.ctx, env.gpg, move |g| {
                    ops::sign(g, &source, &sink, &signer, mode, armor)
                });
            }
        }
        self.op.show(ui, &env.ctx, "Signing", "signed.asc");
    }
}

// ---------- Verify ----------

#[derive(Default)]
pub struct VerifyTab {
    mode: IoMode,
    text: String,
    sig_file: Option<PathBuf>,
    data_file: Option<PathBuf>,
    pick_sig: Option<Task<Option<PathBuf>>>,
    pick_data: Option<Task<Option<PathBuf>>>,
    task: Option<Task<Result<ops::Verified, String>>>,
    result: Option<Result<ops::Verified, String>>,
}

/// For a detached `x.sig` / `x.asc` suggest `x` if it exists. Armored files
/// that hold the signed content themselves (clearsigned or inline) get none.
fn guess_data_file(sig: &Path) -> Option<PathBuf> {
    let ext = sig.extension()?.to_str()?.to_ascii_lowercase();
    if !matches!(ext.as_str(), "sig" | "asc" | "sign") {
        return None;
    }
    let data = sig.with_extension("");
    if !data.is_file() {
        return None;
    }
    if ext == "asc" && contains_embedded_content(sig) {
        return None;
    }
    Some(data)
}

fn contains_embedded_content(path: &Path) -> bool {
    use std::io::Read;
    let mut head = Vec::new();
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    if f.take(64 * 1024).read_to_end(&mut head).is_err() {
        return false;
    }
    let text = String::from_utf8_lossy(&head);
    text.contains("-----BEGIN PGP SIGNED MESSAGE-----") || text.contains("-----BEGIN PGP MESSAGE-----")
}

impl VerifyTab {
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        if let Some(r) = take_result(&mut self.task) {
            self.result = Some(r);
        }
        if let Some(Ok(Some(p))) = crate::task::take_done(&mut self.pick_sig) {
            // Always re-guess: a data file from a previous signature is wrong here.
            self.data_file = guess_data_file(&p);
            self.sig_file = Some(p);
            self.result = None;
        }
        if let Some(Ok(Some(p))) = crate::task::take_done(&mut self.pick_data) {
            self.data_file = Some(p);
            self.result = None;
        }
        let dark = theme::is_dark(ui);

        ui.heading("Verify");
        ui.label("Check a signature: clearsigned text, a signed file, or a file plus its detached signature.");
        ui.add_space(6.0);
        widgets::mode_toggle(ui, &mut self.mode);

        let ready: Option<(Source, Option<PathBuf>)> = match self.mode {
            IoMode::Text => {
                widgets::input_text(ui, &mut self.text, "-----BEGIN PGP SIGNED MESSAGE-----", 10);
                (!self.text.trim().is_empty())
                    .then(|| (Source::Text(self.text.as_bytes().to_vec()), None))
            }
            IoMode::File => {
                egui::Grid::new("verify_files")
                    .num_columns(4)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Signature or signed file:");
                        if ui
                            .add_enabled(self.pick_sig.is_none(), egui::Button::new("Pick file…"))
                            .clicked()
                        {
                            self.pick_sig =
                                Some(widgets::pick_open(&env.ctx, "Signature file", self.sig_file.as_deref()));
                        }
                        match &self.sig_file {
                            Some(p) => ui.monospace(widgets::path_text(p)),
                            None => ui.label(RichText::new("no file selected").color(theme::muted(dark))),
                        };
                        ui.label("");
                        ui.end_row();

                        ui.label("Signed data (detached only):");
                        if ui
                            .add_enabled(self.pick_data.is_none(), egui::Button::new("Pick file…"))
                            .clicked()
                        {
                            self.pick_data = Some(widgets::pick_open(
                                &env.ctx,
                                "File the signature belongs to",
                                self.sig_file.as_deref(),
                            ));
                        }
                        match &self.data_file {
                            Some(p) => ui.monospace(widgets::path_text(p)),
                            None => ui.label(
                                RichText::new("none — signature is clearsigned/inline").color(theme::muted(dark)),
                            ),
                        };
                        if self.data_file.is_some() && ui.small_button("✕ clear").clicked() {
                            self.data_file = None;
                        }
                        ui.end_row();
                    });
                self.sig_file
                    .clone()
                    .map(|s| (Source::File(s), self.data_file.clone()))
            }
        };

        ui.add_space(6.0);
        if run_button(ui, "🔍 Verify", ready.is_some() && self.task.is_none()) {
            if let Some((sig, data)) = ready {
                let gpg = env.gpg.clone();
                self.result = None;
                self.task = Some(Task::spawn(&env.ctx, move || {
                    ops::verify(&gpg, &sig, data.as_deref())
                }));
            }
        }
        if self.task.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Verifying…");
            });
        }
        match &self.result {
            Some(Ok(v)) => {
                ui.add_space(6.0);
                widgets::sig_cards(ui, &v.signatures);
                if let Some(data) = &v.signed_data {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Signed content").strong());
                    ui.colored_label(
                        theme::muted(dark),
                        "Only the text below is covered by the signature. Anything else in the input is not.",
                    );
                    const SHOW_MAX: usize = 256 * 1024;
                    match std::str::from_utf8(data) {
                        Ok(t) if data.len() <= SHOW_MAX => {
                            widgets::readonly_text(ui, t, 8);
                        }
                        _ => {
                            ui.label(format!("{} bytes of signed data (not shown).", data.len()));
                        }
                    }
                }
            }
            Some(Err(e)) => {
                ui.add_space(6.0);
                widgets::error_box(ui, e);
            }
            None => {}
        }
    }
}
