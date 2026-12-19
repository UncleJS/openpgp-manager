// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Encrypt, Decrypt, Sign and Verify tabs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use eframe::egui::{self, RichText};
use zeroize::Zeroize;

use super::widgets::{self, FileIo, IoMode};
use super::Env;
use crate::gpg::ops::{self, EncryptOptions, OpResult, SignMode, Sink, Source};
use crate::gpg::{Gpg, SigVerdict};
use crate::task::{take_result, Task};
use crate::theme;

// ---------- shared operation runner / result view ----------

/// Text results larger than this are not laid out on screen (only saved).
const SHOW_MAX: usize = 256 * 1024;

/// Multiline monospace input like [`widgets::input_text`], returning whether it was edited.
fn input_text_changed(ui: &mut egui::Ui, text: &mut String, hint: &str, rows: usize) -> bool {
    egui::ScrollArea::vertical()
        .id_salt(ui.next_auto_id())
        .max_height(rows as f32 * 16.0 + 10.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(text)
                    .font(egui::TextStyle::Monospace)
                    .hint_text(hint)
                    .desired_width(f32::INFINITY)
                    .desired_rows(rows),
            )
            .changed()
        })
        .inner
}

#[derive(Default)]
struct OpView {
    task: Option<Task<Result<OpResult, String>>>,
    result: Option<Result<OpResult, String>>,
    save: Option<Task<Result<Option<PathBuf>, String>>>,
    saved_to: Option<PathBuf>,
    /// Bumped by [`OpView::discard_running`]; a result from a run started
    /// under an older generation is wiped instead of shown.
    gen: u64,
    /// Generation the running task was started under.
    task_gen: u64,
}

/// Overwrite in-memory output data of a result that is being dropped.
fn wipe_result(r: Result<OpResult, String>) {
    if let Ok(mut r) = r {
        if let Some(d) = r.data.as_mut() {
            d.zeroize();
        }
    }
}

impl OpView {
    fn running(&self) -> bool {
        self.task.is_some()
    }

    /// Running, or a save of the current result is still pending. A new run
    /// waits for both, so a pending save never attaches to a newer result.
    fn busy(&self) -> bool {
        self.task.is_some() || self.save.is_some()
    }

    /// Whether there is in-memory output data to show.
    fn has_data(&self) -> bool {
        matches!(&self.result, Some(Ok(r)) if r.data.is_some())
    }

    /// Forget the result, overwriting in-memory output data first.
    fn clear(&mut self) {
        if let Some(Ok(r)) = self.result.as_mut() {
            if let Some(d) = r.data.as_mut() {
                d.zeroize();
            }
        }
        self.result = None;
        self.saved_to = None;
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        gpg: &Gpg,
        f: impl FnOnce(&Gpg) -> Result<OpResult, String> + Send + 'static,
    ) {
        let gpg = gpg.clone();
        self.clear();
        self.task_gen = self.gen;
        self.task = Some(Task::spawn(ctx, move || f(&gpg)));
    }

    /// The running task's result (if any) must not be shown: it is wiped
    /// when it arrives. The task itself keeps running, since killing gpg
    /// mid-write is worse than letting it finish.
    fn discard_running(&mut self) {
        self.gen = self.gen.wrapping_add(1);
    }

    /// Collect and wipe the result of a discarded run, if it has finished.
    /// Cheap; can be called every frame from any tab.
    fn drop_stale(&mut self) {
        if self.task.is_some() && self.task_gen != self.gen {
            if let Some(r) = take_result(&mut self.task) {
                wipe_result(r);
            }
        }
    }

    /// Collect finished work. Returns `true` when a run's result arrived
    /// (shown or discarded), e.g. so the caller can re-check output files.
    fn poll(&mut self, env: &mut Env) -> bool {
        let mut arrived = false;
        if let Some(r) = take_result(&mut self.task) {
            arrived = true;
            if self.task_gen == self.gen {
                self.result = Some(r);
            } else {
                wipe_result(r);
            }
        }
        match take_result(&mut self.save) {
            Some(Ok(Some(p))) => self.saved_to = Some(p),
            Some(Err(e)) => env.error(e),
            _ => {}
        }
        arrived
    }

    /// Show the result. `save_name` is the suggested file name for text output.
    /// `decrypt` adds a note when the input turned out not to be encrypted.
    fn show(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        what: &str,
        save_name: &str,
        decrypt: bool,
    ) {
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
                if decrypt && !r.was_encrypted {
                    widgets::banner(
                        ui,
                        theme::warn(dark),
                        "⚠ The input was not encrypted",
                        |ui| {
                            ui.label("It was only signed or plain OpenPGP data, so it was never confidential.");
                        },
                    );
                }
                let sigs_ok = r.signatures.iter().all(|s| s.verdict() == SigVerdict::Good);
                if let Some(p) = &r.written {
                    let (color, title) = if sigs_ok {
                        (theme::good(dark), "✔ Done")
                    } else {
                        (theme::warn(dark), "⚠ Done — check the signature above")
                    };
                    widgets::banner(ui, color, title, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Written to");
                            ui.monospace(widgets::path_text(p));
                        });
                    });
                }
                if let Some(data) = &r.data {
                    let mut wants_save = false;
                    let text = if data.len() <= SHOW_MAX {
                        std::str::from_utf8(data).ok()
                    } else {
                        None
                    };
                    match text {
                        Some(text) => {
                            ui.label(RichText::new("Result").strong());
                            wants_save = widgets::output_text(ui, text, 14);
                        }
                        None => {
                            ui.horizontal(|ui| {
                                ui.label(if data.len() > SHOW_MAX {
                                    format!("{} bytes — too large to display, use Save…", data.len())
                                } else {
                                    format!("The result is binary data ({} bytes).", data.len())
                                });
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

/// Source and sink for a run: the picked files, or the text in memory.
/// The text is copied only here, when the user clicks Run.
fn io_for(file: Option<(PathBuf, PathBuf)>, text: &str) -> (Source, Sink) {
    match file {
        Some((i, o)) => (Source::File(i), Sink::File(o)),
        None => (Source::Text(text.as_bytes().to_vec()), Sink::Memory),
    }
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
        if self.op.poll(env) {
            // The run may have written the output file: ask before overwriting it again.
            self.file.invalidate_checks();
        }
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
        // Only the file paths are prepared each frame; text is copied on Run.
        let ready_file: Option<(PathBuf, PathBuf)> = match self.mode {
            IoMode::Text => {
                widgets::input_text(ui, &mut self.text, "Text to encrypt…", 8);
                None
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
            }
        };
        let ready = match self.mode {
            IoMode::Text => !self.text.is_empty(),
            IoMode::File => ready_file.is_some(),
        };

        ui.add_space(6.0);
        let can_run = ready
            && !self.recipients.is_empty()
            && (!self.sign || self.signer.is_some())
            && !self.op.busy();
        if run_button(ui, "🔒 Encrypt", can_run) {
            let (source, sink) = io_for(ready_file, &self.text);
            let opts = EncryptOptions {
                recipients: self.recipients.iter().cloned().collect(),
                armor: self.armor,
                trust_always: self.trust_always,
                sign_with: if self.sign { self.signer.clone() } else { None },
            };
            self.op
                .start(&env.ctx, env.gpg, move |g| ops::encrypt(g, &source, &sink, &opts));
        }
        self.op.show(ui, &env.ctx, "Encrypting", "message.asc", false);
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
        if self.op.poll(env) {
            // The run may have written the output file: ask before overwriting it again.
            self.file.invalidate_checks();
        }
        ui.heading("Decrypt");
        ui.label("Decrypt a message or file that was encrypted to one of your keys. Signatures inside are checked too.");
        ui.add_space(6.0);
        widgets::mode_toggle(ui, &mut self.mode);
        let ready_file = match self.mode {
            IoMode::Text => {
                widgets::input_text(ui, &mut self.text, "-----BEGIN PGP MESSAGE-----", 10);
                None
            }
            IoMode::File => self.file.ui(ui, &env.ctx, "Encrypted file:", strip_pgp_ext),
        };
        let ready = match self.mode {
            IoMode::Text => !self.text.trim().is_empty(),
            IoMode::File => ready_file.is_some(),
        };
        ui.add_space(6.0);
        if run_button(ui, "🔓 Decrypt", ready && !self.op.busy()) {
            let (source, sink) = io_for(ready_file, &self.text);
            self.op
                .start(&env.ctx, env.gpg, move |g| ops::decrypt(g, &source, &sink));
        }
        self.op.show(ui, &env.ctx, "Decrypting", "decrypted.txt", true);
        if self.op.has_data() && !self.op.running() {
            ui.add_space(4.0);
            if ui
                .add_enabled(self.op.save.is_none(), egui::Button::new("🧹 Clear output"))
                .on_hover_text("Wipe the decrypted text from memory.")
                .on_disabled_hover_text("Waiting for the save to finish")
                .clicked()
            {
                self.op.clear();
            }
        }
    }

    /// Wipe decrypted output from memory (called when the user leaves the
    /// tab). A decrypt still running is discarded when it finishes.
    pub fn wipe_secrets(&mut self) {
        self.op.clear();
        self.op.discard_running();
    }

    /// Wipe the result of a decrypt discarded by [`Self::wipe_secrets`] as
    /// soon as it finishes, even while another tab is shown.
    pub fn drop_stale_results(&mut self) {
        self.op.drop_stale();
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
        if self.op.poll(env) {
            // The run may have written the output file: ask before overwriting it again.
            self.file.invalidate_checks();
        }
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
        let ready_file: Option<(PathBuf, PathBuf)> = match self.mode {
            IoMode::Text => {
                ui.label("Text is clearsigned: it stays readable, with the signature around it.");
                widgets::input_text(ui, &mut self.text, "Text to sign…", 8);
                None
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
            }
        };
        let ready = match self.mode {
            IoMode::Text => !self.text.is_empty(),
            IoMode::File => ready_file.is_some(),
        };

        ui.add_space(6.0);
        let can_run = ready && self.signer.is_some() && !self.op.busy();
        if run_button(ui, "✍ Sign", can_run) {
            let mode = match self.mode {
                IoMode::Text => SignMode::Clearsign,
                IoMode::File => self.file_mode,
            };
            let (source, sink) = io_for(ready_file, &self.text);
            if let Some(signer) = self.signer.clone() {
                let armor = self.armor;
                self.op.start(&env.ctx, env.gpg, move |g| {
                    ops::sign(g, &source, &sink, &signer, mode, armor)
                });
            }
        }
        self.op.show(ui, &env.ctx, "Signing", "signed.asc", false);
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
    /// Input generation the running task was started for.
    task_gen: u64,
    result: Option<Result<ops::Verified, String>>,
    /// Bumped on every input change; results of older inputs are dropped.
    gen: u64,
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
    /// The input changed: any shown or pending result no longer applies.
    fn input_changed(&mut self) {
        self.gen = self.gen.wrapping_add(1);
        self.result = None;
    }

    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        if let Some(r) = take_result(&mut self.task) {
            if self.task_gen == self.gen {
                self.result = Some(r);
            }
        }
        if let Some(Ok(Some(p))) = crate::task::take_done(&mut self.pick_sig) {
            // Always re-guess: a data file from a previous signature is wrong here.
            self.data_file = guess_data_file(&p);
            self.sig_file = Some(p);
            self.input_changed();
        }
        if let Some(Ok(Some(p))) = crate::task::take_done(&mut self.pick_data) {
            self.data_file = Some(p);
            self.input_changed();
        }
        let dark = theme::is_dark(ui);
        let running = self.task.is_some();

        ui.heading("Verify");
        ui.label("Check a signature: clearsigned text, a signed file, or a file plus its detached signature.");
        ui.add_space(6.0);
        let mode_before = self.mode;
        widgets::mode_toggle(ui, &mut self.mode);
        if self.mode != mode_before {
            self.input_changed();
        }

        // Only paths are prepared each frame; text is copied on Run.
        let ready: Option<Option<(PathBuf, Option<PathBuf>)>> = match self.mode {
            IoMode::Text => {
                if input_text_changed(ui, &mut self.text, "-----BEGIN PGP SIGNED MESSAGE-----", 10) {
                    self.input_changed();
                }
                (!self.text.trim().is_empty()).then_some(None)
            }
            IoMode::File => {
                let mut clear_data = false;
                egui::Grid::new("verify_files")
                    .num_columns(4)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Signature or signed file:");
                        if ui
                            .add_enabled(self.pick_sig.is_none() && !running, egui::Button::new("Pick file…"))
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
                            .add_enabled(self.pick_data.is_none() && !running, egui::Button::new("Pick file…"))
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
                        if self.data_file.is_some()
                            && ui.add_enabled(!running, egui::Button::new("✕ clear").small()).clicked()
                        {
                            self.data_file = None;
                            clear_data = true;
                        }
                        ui.end_row();
                    });
                if clear_data {
                    self.input_changed();
                }
                self.sig_file.clone().map(|s| Some((s, self.data_file.clone())))
            }
        };

        ui.add_space(6.0);
        if run_button(ui, "🔍 Verify", ready.is_some() && self.task.is_none()) {
            if let Some(files) = ready {
                let (sig, data) = match files {
                    Some((s, d)) => (Source::File(s), d),
                    None => (Source::Text(self.text.as_bytes().to_vec()), None),
                };
                let gpg = env.gpg.clone();
                self.result = None;
                self.task_gen = self.gen;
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
