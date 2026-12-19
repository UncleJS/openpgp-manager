// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Passwords tab: hash a password (Argon2id, bcrypt, SHA-crypt), verify a
//! password against an existing hash, compute a plain SHA digest of text, and
//! derive a site password from a master phrase.
//!
//! Nothing here is persisted. Secret fields are zeroized when they are
//! cleared, when the user leaves a mode or the tab, and when the tab is dropped.

use eframe::egui::{self, RichText};
use zeroize::Zeroize;

use super::widgets;
use super::Env;
use crate::hash::{hash_bytes, HashAlgo};
use crate::password::{
    derive_password, detect_scheme, hash_password, master_check, verify_password, DeriveInput,
    PwParams, PwScheme, ARGON_M_RANGE, ARGON_P_RANGE, ARGON_T_RANGE, BCRYPT_COST_RANGE,
    CRYPT_ROUNDS_RANGE, DERIVE_LEN_RANGE,
};
use crate::task::Task;
use crate::theme;

const ID_H_PHRASE: &str = "pw_h_phrase";
const ID_H_REPEAT: &str = "pw_h_repeat";
const ID_V_PHRASE: &str = "pw_v_phrase";
const ID_V_HASH: &str = "pw_v_hash";
const ID_T_TEXT: &str = "pw_t_text";
const ID_D_MASTER: &str = "pw_d_master";

/// Drop a TextEdit's stored state, including its undo history (which keeps
/// plain copies of earlier text).
fn forget_text_state(ctx: &egui::Context, id: &str) {
    let id = egui::Id::new(id);
    ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(id));
}

const CLIPBOARD_NOTE: &str = "Copied text stays in the clipboard until you copy something else.";

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Hash,
    Verify,
    TextSha,
    Derive,
}

/// A background job tagged with the input generation it was started for.
struct Job<T> {
    gen: u64,
    task: Task<Result<T, String>>,
}

impl<T: Send + 'static> Job<T> {
    fn spawn(ctx: &egui::Context, gen: u64, f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Self {
        Self {
            gen,
            task: Task::spawn(ctx, f),
        }
    }
}

impl<T> Job<T> {
    /// Whether this job was started for an older input (its result will be discarded).
    fn is_stale(&self, gen: u64) -> bool {
        self.gen != gen
    }
}

/// Poll a job slot; when finished, clear it and return its generation and result.
fn take_job<T>(slot: &mut Option<Job<T>>) -> Option<(u64, Result<T, String>)> {
    let r = slot.as_ref()?.task.poll()?;
    let gen = slot.take().map(|j| j.gen).unwrap_or_default();
    Some((gen, r.and_then(|x| x)))
}

fn wipe(s: &mut String) {
    s.zeroize();
}

fn wipe_opt(o: &mut Option<String>) {
    if let Some(s) = o.as_mut() {
        s.zeroize();
    }
    *o = None;
}

fn spinner_row(ui: &mut egui::Ui, what: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(what);
    });
}

/// Single-line phrase field, masked unless `show` is set. Returns true if edited.
fn phrase_field(ui: &mut egui::Ui, id: &str, text: &mut String, show: bool, hint: &str) -> bool {
    ui.add(
        egui::TextEdit::singleline(text)
            .id(egui::Id::new(id))
            .password(!show)
            .hint_text(hint)
            .desired_width(360.0),
    )
    .changed()
}

/// Selectable, wrapping monospace text.
fn mono_result(ui: &mut egui::Ui, text: &str) {
    ui.add(
        egui::Label::new(RichText::new(text).monospace())
            .wrap()
            .selectable(true),
    );
}

pub struct PasswordsTab {
    mode: Mode,
    /// Bumped on every input change; finished jobs from an older generation are discarded.
    gen: u64,

    // Hash password
    h_phrase: String,
    h_repeat: String,
    h_show: bool,
    scheme: PwScheme,
    params: PwParams,
    h_job: Option<Job<String>>,
    h_result: Option<String>,
    h_error: Option<String>,

    // Verify password
    v_phrase: String,
    v_hash: String,
    v_show: bool,
    v_job: Option<Job<bool>>,
    v_verdict: Option<bool>,
    v_error: Option<String>,

    // Text SHA
    t_text: String,
    t_mask: bool,
    t_algo: HashAlgo,
    /// Cached digest and the algorithm it was computed with.
    t_digest: Option<(HashAlgo, String)>,

    // Derive password
    d_master: String,
    d_show_master: bool,
    d_input: DeriveInput,
    d_job: Option<Job<String>>,
    d_result: Option<String>,
    d_show_result: bool,
    d_error: Option<String>,
    /// Master phrase the current/last check code was computed for.
    check_for: String,
    check_job: Option<Task<Result<String, String>>>,
    check_code: Option<String>,
}

impl Default for PasswordsTab {
    fn default() -> Self {
        Self {
            mode: Mode::Hash,
            gen: 0,
            h_phrase: String::new(),
            h_repeat: String::new(),
            h_show: false,
            scheme: PwScheme::Argon2id,
            params: PwParams::default(),
            h_job: None,
            h_result: None,
            h_error: None,
            v_phrase: String::new(),
            v_hash: String::new(),
            v_show: false,
            v_job: None,
            v_verdict: None,
            v_error: None,
            t_text: String::new(),
            t_mask: false,
            t_algo: HashAlgo::Sha256,
            t_digest: None,
            d_master: String::new(),
            d_show_master: false,
            d_input: DeriveInput::default(),
            d_job: None,
            d_result: None,
            d_show_result: false,
            d_error: None,
            check_for: String::new(),
            check_job: None,
            check_code: None,
        }
    }
}

impl Drop for PasswordsTab {
    fn drop(&mut self) {
        self.clear_all();
    }
}

impl PasswordsTab {
    /// Draw the tab. Jobs are collected by [`Self::poll`], which the app
    /// calls every frame (so stale results are wiped even off-tab).
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let prev = self.mode;
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.mode, Mode::Hash, RichText::new("Hash password").strong());
            ui.selectable_value(&mut self.mode, Mode::Verify, RichText::new("Verify password").strong());
            ui.selectable_value(&mut self.mode, Mode::TextSha, RichText::new("Text SHA").strong());
            ui.selectable_value(&mut self.mode, Mode::Derive, RichText::new("Derive password").strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("🧹 Clear")
                    .on_hover_text("Wipe all phrases and results in every mode.")
                    .clicked()
                {
                    clear = true;
                }
            });
        });
        ui.separator();
        if clear {
            self.clear_all();
            for m in [Mode::Hash, Mode::Verify, Mode::TextSha, Mode::Derive] {
                Self::forget_undo(ui.ctx(), m);
            }
            env.info("Passwords tab cleared.");
        } else if self.mode != prev {
            self.wipe_mode(prev);
            Self::forget_undo(ui.ctx(), prev);
        }
        match self.mode {
            Mode::Hash => self.hash_ui(ui, env),
            Mode::Verify => self.verify_ui(ui),
            Mode::TextSha => self.text_ui(ui, env),
            Mode::Derive => self.derive_ui(ui, env),
        }
    }

    fn bump(&mut self) {
        self.gen = self.gen.wrapping_add(1);
    }

    /// Wipe every phrase and result, e.g. when the user leaves the tab.
    pub fn wipe_secrets(&mut self, ctx: &egui::Context) {
        self.clear_all();
        for m in [Mode::Hash, Mode::Verify, Mode::TextSha, Mode::Derive] {
            Self::forget_undo(ctx, m);
        }
    }

    /// Collect finished jobs; results for older inputs are wiped and dropped.
    pub fn poll(&mut self) {
        let gen = self.gen;
        if let Some((g, r)) = take_job(&mut self.h_job) {
            match r {
                Ok(mut h) if g != gen => h.zeroize(),
                Ok(h) => self.h_result = Some(h),
                Err(e) if g == gen => self.h_error = Some(e),
                Err(_) => {}
            }
        }
        if let Some((g, r)) = take_job(&mut self.v_job) {
            if g == gen {
                match r {
                    Ok(ok) => self.v_verdict = Some(ok),
                    Err(e) => self.v_error = Some(e),
                }
            }
        }
        if let Some((g, r)) = take_job(&mut self.d_job) {
            match r {
                Ok(mut p) if g != gen => p.zeroize(),
                Ok(p) => self.d_result = Some(p),
                Err(e) if g == gen => self.d_error = Some(e),
                Err(_) => {}
            }
        }
        if let Some(Some(r)) = self.check_job.as_ref().map(|t| t.poll()) {
            self.check_job = None;
            // The code belongs to `check_for`; it is only shown while that equals the master.
            match r.and_then(|x| x) {
                // Wiped while the job ran: discard the code.
                Ok(mut c) if self.check_for.is_empty() => c.zeroize(),
                Ok(c) => self.check_code = Some(c),
                Err(_) => self.check_code = None,
            }
        }
    }

    /// Forget the TextEdit state (and undo history) of one mode's fields.
    fn forget_undo(ctx: &egui::Context, mode: Mode) {
        let ids: &[&str] = match mode {
            Mode::Hash => &[ID_H_PHRASE, ID_H_REPEAT],
            Mode::Verify => &[ID_V_PHRASE, ID_V_HASH],
            Mode::TextSha => &[ID_T_TEXT],
            Mode::Derive => &[ID_D_MASTER],
        };
        for id in ids {
            forget_text_state(ctx, id);
        }
    }

    /// Wipe the secret fields and results of one mode. Running jobs are kept
    /// until their thread finishes (so a new one cannot pile up behind them),
    /// but the generation bump makes [`Self::poll`] wipe and discard their results.
    fn wipe_mode(&mut self, mode: Mode) {
        self.bump();
        match mode {
            Mode::Hash => {
                wipe(&mut self.h_phrase);
                wipe(&mut self.h_repeat);
                wipe_opt(&mut self.h_result);
                self.h_error = None;
                self.h_show = false;
            }
            Mode::Verify => {
                wipe(&mut self.v_phrase);
                wipe(&mut self.v_hash);
                self.v_verdict = None;
                self.v_error = None;
                self.v_show = false;
            }
            Mode::TextSha => {
                wipe(&mut self.t_text);
                if let Some((_, d)) = self.t_digest.as_mut() {
                    d.zeroize();
                }
                self.t_digest = None;
            }
            Mode::Derive => {
                wipe(&mut self.d_master);
                wipe(&mut self.check_for);
                wipe_opt(&mut self.check_code);
                wipe(&mut self.d_input.site);
                wipe(&mut self.d_input.username);
                wipe_opt(&mut self.d_result);
                self.d_error = None;
                self.d_show_master = false;
                self.d_show_result = false;
            }
        }
    }

    fn clear_all(&mut self) {
        for m in [Mode::Hash, Mode::Verify, Mode::TextSha, Mode::Derive] {
            self.wipe_mode(m);
        }
    }

    // ---------------- Hash password ----------------

    fn hash_ui(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);
        ui.label("Hash a password for storing it: in an application database, an htpasswd file or /etc/shadow.");
        ui.add_space(6.0);
        let mut changed = false;

        egui::Grid::new("pw_hash_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Password:");
                ui.horizontal(|ui| {
                    changed |= phrase_field(ui, ID_H_PHRASE, &mut self.h_phrase, self.h_show, "password to hash");
                    ui.checkbox(&mut self.h_show, "👁 Show");
                });
                ui.end_row();
                ui.label("Repeat:");
                changed |= phrase_field(ui, ID_H_REPEAT, &mut self.h_repeat, self.h_show, "type it again");
                ui.end_row();
                ui.label("Scheme:");
                ui.vertical(|ui| {
                    let before = self.scheme;
                    egui::ComboBox::from_id_salt("pw_scheme")
                        .selected_text(self.scheme.label())
                        .show_ui(ui, |ui| {
                            for s in PwScheme::ALL {
                                ui.selectable_value(&mut self.scheme, s, s.label());
                            }
                        });
                    changed |= self.scheme != before;
                    ui.colored_label(theme::muted(dark), self.scheme.use_hint());
                });
                ui.end_row();
            });

        let mismatch = !self.h_repeat.is_empty() && self.h_phrase != self.h_repeat;
        if mismatch {
            ui.colored_label(theme::bad(dark), "The two entries do not match.");
        }
        if self.scheme == PwScheme::Bcrypt && self.h_phrase.len() > 72 {
            ui.colored_label(theme::warn(dark), "bcrypt only accepts phrases up to 72 bytes.");
        }

        ui.add_space(4.0);
        egui::CollapsingHeader::new("Parameters").show(ui, |ui| {
            let p = &mut self.params;
            egui::Grid::new("pw_params_grid")
                .num_columns(2)
                .spacing([10.0, 4.0])
                .show(ui, |ui| match self.scheme {
                    PwScheme::Argon2id => {
                        ui.label("Memory (KiB):");
                        changed |= ui
                            .add(egui::DragValue::new(&mut p.argon_m_kib).range(ARGON_M_RANGE).speed(256.0))
                            .changed();
                        ui.end_row();
                        ui.label("Iterations:");
                        changed |= ui
                            .add(egui::DragValue::new(&mut p.argon_t).range(ARGON_T_RANGE))
                            .changed();
                        ui.end_row();
                        ui.label("Parallelism:");
                        changed |= ui
                            .add(egui::DragValue::new(&mut p.argon_p).range(ARGON_P_RANGE))
                            .changed();
                        ui.end_row();
                    }
                    PwScheme::Bcrypt => {
                        ui.label("Cost:");
                        changed |= ui
                            .add(egui::DragValue::new(&mut p.bcrypt_cost).range(BCRYPT_COST_RANGE))
                            .on_hover_text("Each +1 doubles the work.")
                            .changed();
                        ui.end_row();
                    }
                    PwScheme::Sha512Crypt | PwScheme::Sha256Crypt => {
                        ui.label("Rounds:");
                        changed |= ui
                            .add(
                                egui::DragValue::new(&mut p.crypt_rounds)
                                    .range(CRYPT_ROUNDS_RANGE)
                                    .speed(100.0),
                            )
                            .changed();
                        ui.end_row();
                    }
                });
            if ui.button("Reset to defaults").clicked() {
                self.params = PwParams::default();
                changed = true;
            }
        });

        if changed {
            // A running job is left to finish; its stale result is wiped in poll.
            self.bump();
            wipe_opt(&mut self.h_result);
            self.h_error = None;
        }

        ui.add_space(8.0);
        let can_hash = self.h_job.is_none() && !self.h_phrase.is_empty() && self.h_phrase == self.h_repeat;
        if ui
            .add_enabled(can_hash, theme::primary_button(ui, "🔐 Hash"))
            .clicked()
        {
            wipe_opt(&mut self.h_result);
            self.h_error = None;
            let mut phrase = self.h_phrase.clone();
            let (scheme, params) = (self.scheme, self.params);
            self.h_job = Some(Job::spawn(&env.ctx, self.gen, move || {
                let r = hash_password(scheme, &params, &phrase);
                phrase.zeroize();
                r
            }));
        }
        ui.add_space(8.0);

        match &self.h_job {
            Some(j) if j.is_stale(self.gen) => spinner_row(ui, "Finishing the previous hash…"),
            Some(_) => spinner_row(ui, &format!("Hashing with {}…", self.scheme.name())),
            None => {}
        }
        if let Some(e) = &self.h_error {
            widgets::error_box(ui, e);
        }
        let mut copy = false;
        if let Some(h) = &self.h_result {
            ui.label(RichText::new("Hash").strong());
            mono_result(ui, h);
            ui.horizontal(|ui| {
                copy = ui.button("📋 Copy").clicked();
            });
            ui.colored_label(
                theme::muted(dark),
                "Each hash differs because of the random salt; that's expected. Any of them verifies the same password.",
            );
        }
        if copy {
            if let Some(h) = &self.h_result {
                ui.ctx().copy_text(h.clone());
                env.info("Hash copied to the clipboard.");
            }
        }
        ui.add_space(6.0);
        ui.colored_label(theme::muted(dark), CLIPBOARD_NOTE);
    }

    // ---------------- Verify password ----------------

    fn verify_ui(&mut self, ui: &mut egui::Ui) {
        let dark = theme::is_dark(ui);
        ui.label("Check whether a password matches an existing hash (Argon2id, bcrypt, SHA-512-crypt or SHA-256-crypt).");
        ui.add_space(6.0);
        let mut changed = false;

        egui::Grid::new("pw_verify_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Password:");
                ui.horizontal(|ui| {
                    changed |= phrase_field(ui, ID_V_PHRASE, &mut self.v_phrase, self.v_show, "password to check");
                    ui.checkbox(&mut self.v_show, "👁 Show");
                });
                ui.end_row();
                ui.label("Hash:");
                ui.vertical(|ui| {
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.v_hash)
                                .id(egui::Id::new(ID_V_HASH))
                                .font(egui::TextStyle::Monospace)
                                .hint_text("paste $argon2id$…, $2b$…, $6$… or $5$…")
                                .desired_width(f32::INFINITY),
                        )
                        .changed();
                    let h = self.v_hash.trim();
                    if !h.is_empty() {
                        match detect_scheme(h) {
                            Some(s) => {
                                ui.colored_label(theme::muted(dark), format!("Detected {}", s.name()));
                                if s == PwScheme::Bcrypt && self.v_phrase.len() > 72 {
                                    ui.colored_label(
                                        theme::muted(dark),
                                        "bcrypt only accepts phrases up to 72 bytes.",
                                    );
                                }
                            }
                            None => {
                                ui.colored_label(theme::bad(dark), "Unknown hash format");
                            }
                        }
                    }
                });
                ui.end_row();
            });

        if changed {
            self.bump();
            self.v_verdict = None;
            self.v_error = None;
        }

        ui.add_space(8.0);
        let can_verify = self.v_job.is_none() && !self.v_phrase.is_empty() && !self.v_hash.trim().is_empty();
        if ui
            .add_enabled(can_verify, theme::primary_button(ui, "✔ Verify"))
            .clicked()
        {
            self.v_verdict = None;
            self.v_error = None;
            let mut phrase = self.v_phrase.clone();
            let hash = self.v_hash.trim().to_owned();
            self.v_job = Some(Job::spawn(&ui.ctx().clone(), self.gen, move || {
                let r = verify_password(&phrase, &hash);
                phrase.zeroize();
                r
            }));
        }
        ui.add_space(8.0);

        match &self.v_job {
            Some(j) if j.is_stale(self.gen) => spinner_row(ui, "Finishing the previous check…"),
            Some(_) => spinner_row(ui, "Verifying…"),
            None => {}
        }
        if let Some(e) = &self.v_error {
            widgets::error_box(ui, e);
        }
        if let Some(ok) = self.v_verdict {
            let color = if ok { theme::good(dark) } else { theme::bad(dark) };
            let title = if ok { "✔ MATCH" } else { "✘ NO MATCH" };
            egui::Frame::group(ui.style())
                .stroke(egui::Stroke::new(2.0_f32, color))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).size(30.0).strong().color(color));
                    ui.label(if ok {
                        "The password matches this hash."
                    } else {
                        "The password does NOT match this hash."
                    });
                });
        }
    }

    // ---------------- Text SHA ----------------

    fn text_ui(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);
        ui.label("Compute a SHA digest of a piece of text.");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Algorithm:");
            egui::ComboBox::from_id_salt("pw_text_algo")
                .selected_text(self.t_algo.label())
                .show_ui(ui, |ui| {
                    for a in HashAlgo::ALL {
                        ui.selectable_value(&mut self.t_algo, a, a.label());
                    }
                });
            ui.checkbox(&mut self.t_mask, "Mask")
                .on_hover_text("Hide the text while typing (single line).");
        });
        ui.add_space(4.0);

        let changed = if self.t_mask {
            ui.add(
                egui::TextEdit::singleline(&mut self.t_text)
                    .id(egui::Id::new(ID_T_TEXT))
                    .password(true)
                    .hint_text("text to hash")
                    .desired_width(f32::INFINITY),
            )
            .changed()
        } else {
            ui.add(
                egui::TextEdit::multiline(&mut self.t_text)
                    .id(egui::Id::new(ID_T_TEXT))
                    .font(egui::TextStyle::Monospace)
                    .hint_text("text to hash")
                    .desired_width(f32::INFINITY)
                    .desired_rows(4),
            )
            .changed()
        };
        if changed {
            if let Some((_, d)) = self.t_digest.as_mut() {
                d.zeroize();
            }
            self.t_digest = None;
        }
        ui.colored_label(
            theme::muted(dark),
            "Text is hashed as UTF-8 exactly as typed (including spaces and newlines).",
        );
        ui.colored_label(
            theme::warn(dark),
            "Unsalted and fast: fine for checksums or identifiers, not for storing passwords. Use Hash password for that.",
        );

        if self.t_text.is_empty() {
            return;
        }
        let algo = self.t_algo;
        let stale = !matches!(&self.t_digest, Some((a, _)) if *a == algo);
        if stale {
            if let Some((_, d)) = self.t_digest.as_mut() {
                d.zeroize();
            }
            self.t_digest = Some((algo, hash_bytes(algo, self.t_text.as_bytes())));
        }
        ui.add_space(8.0);
        let mut copy = false;
        if let Some((a, d)) = &self.t_digest {
            ui.label(RichText::new(a.name()).strong());
            mono_result(ui, d);
            ui.horizontal(|ui| {
                copy = ui.button("📋 Copy").clicked();
            });
        }
        if copy {
            if let Some((_, d)) = &self.t_digest {
                ui.ctx().copy_text(d.clone());
                env.info("Digest copied to the clipboard.");
            }
        }
        ui.add_space(6.0);
        ui.colored_label(theme::muted(dark), CLIPBOARD_NOTE);
    }

    // ---------------- Derive password ----------------

    fn derive_ui(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);
        ui.label("Derive a site password from a master phrase. The same inputs always give the same password, so nothing needs to be stored.");
        ui.add_space(6.0);

        // Master check code: one job at a time, restarted when the master changed.
        if self.d_master.is_empty() {
            wipe(&mut self.check_for);
            wipe_opt(&mut self.check_code);
        } else if self.check_job.is_none() && self.d_master != self.check_for {
            wipe(&mut self.check_for);
            wipe_opt(&mut self.check_code);
            self.check_for = self.d_master.clone();
            let mut m = self.d_master.clone();
            self.check_job = Some(Task::spawn(&env.ctx, move || {
                let r = master_check(&m);
                m.zeroize();
                r
            }));
        }

        let mut changed = false;
        egui::Grid::new("pw_derive_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Master phrase:");
                ui.horizontal(|ui| {
                    changed |= phrase_field(ui, ID_D_MASTER, &mut self.d_master, self.d_show_master, "master phrase");
                    ui.checkbox(&mut self.d_show_master, "👁 Show");
                    if !self.d_master.is_empty() {
                        let text = match &self.check_code {
                            Some(c) if self.check_job.is_none() && self.check_for == self.d_master => {
                                format!("Check: {c}")
                            }
                            _ => "Check: …".to_owned(),
                        };
                        ui.label(RichText::new(text).monospace().strong()).on_hover_text(
                            "Same phrase → same code. If the code looks unfamiliar, you mistyped the master phrase.",
                        );
                    }
                });
                ui.end_row();

                let inp = &mut self.d_input;
                ui.label("Site / label:");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut inp.site)
                            .hint_text("example.com")
                            .desired_width(360.0),
                    )
                    .changed();
                ui.end_row();
                ui.label("Username:");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut inp.username)
                            .hint_text("optional")
                            .desired_width(360.0),
                    )
                    .changed();
                ui.end_row();
                ui.label("Counter:");
                changed |= ui
                    .add(egui::DragValue::new(&mut inp.counter).range(1..=9999))
                    .on_hover_text("Increase to get a new password for the same site")
                    .changed();
                ui.end_row();
                ui.label("Length:");
                changed |= ui.add(egui::Slider::new(&mut inp.length, DERIVE_LEN_RANGE)).changed();
                ui.end_row();
                ui.label("Characters:");
                ui.horizontal(|ui| {
                    changed |= ui.checkbox(&mut inp.lower, "lowercase").changed();
                    changed |= ui.checkbox(&mut inp.upper, "UPPERCASE").changed();
                    changed |= ui.checkbox(&mut inp.digits, "digits").changed();
                    changed |= ui.checkbox(&mut inp.symbols, "symbols").changed();
                });
                ui.end_row();
            });

        if changed {
            self.bump();
            wipe_opt(&mut self.d_result);
            self.d_error = None;
        }

        let any_class = self.d_input.lower || self.d_input.upper || self.d_input.digits || self.d_input.symbols;
        if !any_class {
            ui.colored_label(theme::bad(dark), "Pick at least one character set.");
        }

        ui.add_space(8.0);
        let can_derive =
            self.d_job.is_none() && !self.d_master.is_empty() && !self.d_input.site.trim().is_empty() && any_class;
        if ui
            .add_enabled(can_derive, theme::primary_button(ui, "⚙ Derive"))
            .clicked()
        {
            wipe_opt(&mut self.d_result);
            self.d_error = None;
            let mut master = self.d_master.clone();
            let input = self.d_input.clone();
            self.d_job = Some(Job::spawn(&env.ctx, self.gen, move || {
                let r = derive_password(&master, &input);
                master.zeroize();
                r
            }));
        }
        ui.add_space(8.0);

        match &self.d_job {
            Some(j) if j.is_stale(self.gen) => spinner_row(ui, "Finishing the previous derivation…"),
            Some(_) => spinner_row(ui, "Deriving…"),
            None => {}
        }
        if let Some(e) = &self.d_error {
            widgets::error_box(ui, e);
        }
        let mut copy = false;
        if let Some(p) = &self.d_result {
            ui.label(RichText::new("Password").strong());
            if self.d_show_result {
                mono_result(ui, p);
            } else {
                mono_result(ui, &"•".repeat(p.chars().count()));
            }
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.d_show_result, "👁 Show");
                copy = ui.button("📋 Copy").clicked();
            });
        }
        if copy {
            if let Some(p) = &self.d_result {
                ui.ctx().copy_text(p.clone());
                env.info("Password copied to the clipboard.");
            }
        }
        ui.add_space(6.0);
        ui.colored_label(theme::muted(dark), CLIPBOARD_NOTE);
    }
}
