// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Reusable widgets: file pickers, text/file I/O panel, key selectors,
//! signature result cards.

use std::path::{Path, PathBuf};

use eframe::egui::{self, RichText};

use crate::gpg::{SigInfo, SigVerdict};
use crate::task::{take_done, Task};
use crate::theme;
use crate::time;

// ---------- native file dialogs (on a worker thread) ----------

fn dialog(title: &str, start: Option<&Path>) -> rfd::FileDialog {
    let mut d = rfd::FileDialog::new().set_title(title);
    if let Some(dir) = start.and_then(|p| if p.is_dir() { Some(p) } else { p.parent() }) {
        if dir.is_dir() {
            d = d.set_directory(dir);
        }
    }
    d
}

pub fn pick_open(ctx: &egui::Context, title: &str, start: Option<&Path>) -> Task<Option<PathBuf>> {
    let d = dialog(title, start);
    Task::spawn(ctx, move || d.pick_file())
}

pub fn pick_open_many(
    ctx: &egui::Context,
    title: &str,
    start: Option<&Path>,
) -> Task<Option<Vec<PathBuf>>> {
    let d = dialog(title, start);
    Task::spawn(ctx, move || d.pick_files())
}

pub fn pick_save(ctx: &egui::Context, title: &str, suggested: Option<&Path>) -> Task<Option<PathBuf>> {
    let mut d = dialog(title, suggested);
    if let Some(name) = suggested.and_then(|p| p.file_name()) {
        d = d.set_file_name(name.to_string_lossy());
    }
    Task::spawn(ctx, move || d.save_file())
}

/// Ask for a file name, then write `data` there. `Ok(None)` = cancelled.
pub fn save_data(
    ctx: &egui::Context,
    title: &str,
    suggested: PathBuf,
    data: Vec<u8>,
) -> Task<Result<Option<PathBuf>, String>> {
    // The data may be secret (decrypted text): overwrite it when the task
    // is done with it, whether it was saved, cancelled or failed.
    let data = zeroize::Zeroizing::new(data);
    let mut d = dialog(title, Some(&suggested));
    if let Some(name) = suggested.file_name() {
        d = d.set_file_name(name.to_string_lossy());
    }
    Task::spawn(ctx, move || match d.save_file() {
        None => Ok(None),
        Some(p) => std::fs::write(&p, data.as_slice())
            .map(|_| Some(p.clone()))
            .map_err(|e| format!("Could not write {}: {e}", p.display())),
    })
}

/// Read a file chosen by the user. `Ok(None)` = cancelled.
pub fn open_and_read(
    ctx: &egui::Context,
    title: &str,
) -> Task<Result<Option<(PathBuf, Vec<u8>)>, String>> {
    let d = dialog(title, None);
    Task::spawn(ctx, move || match d.pick_file() {
        None => Ok(None),
        Some(p) => std::fs::read(&p)
            .map(|data| Some((p.clone(), data)))
            .map_err(|e| format!("Could not read {}: {e}", p.display())),
    })
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// `path` + `.ext` (keeps the existing extension: `a.tar` -> `a.tar.gpg`).
pub fn with_added_ext(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

pub fn path_text(p: &Path) -> String {
    p.display().to_string()
}

// ---------- text / file mode ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub enum IoMode {
    #[default]
    Text,
    File,
}

pub fn mode_toggle(ui: &mut egui::Ui, mode: &mut IoMode) {
    ui.horizontal(|ui| {
        ui.label("Input:");
        ui.selectable_value(mode, IoMode::Text, "📝 Text");
        ui.selectable_value(mode, IoMode::File, "📄 File");
    });
}

/// Input file + output file selection with an overwrite guard.
#[derive(Default)]
pub struct FileIo {
    pub input: Option<PathBuf>,
    /// User-chosen output; `None` means "use the default next to the input".
    custom_output: Option<PathBuf>,
    /// The output path the user agreed to overwrite (tied to that path, so
    /// changing the output asks again).
    overwrite_for: Option<PathBuf>,
    pick_in: Option<Task<Option<PathBuf>>>,
    pick_out: Option<Task<Option<PathBuf>>>,
    /// File-system checks for the current (input, output) pair, so they do
    /// not run on every frame.
    checks: Option<PathChecks>,
}

/// Cached results of the file-system checks in [`FileIo::ui`].
struct PathChecks {
    input: PathBuf,
    output: PathBuf,
    /// egui time (seconds) when the checks ran.
    at: f64,
    input_is_file: bool,
    same: bool,
    output_is_symlink: bool,
    output_exists: bool,
}

/// Re-check the file system at most this often (seconds) while the paths
/// stay the same, so e.g. an output file written meanwhile is noticed.
const PATH_CHECK_MAX_AGE: f64 = 1.0;

impl PathChecks {
    fn run(input: &Path, output: &Path, at: f64) -> Self {
        Self {
            input: input.to_path_buf(),
            output: output.to_path_buf(),
            at,
            input_is_file: input.is_file(),
            same: same_file(input, output),
            output_is_symlink: output.is_symlink(),
            output_exists: output.exists() || output.is_symlink(),
        }
    }

    fn is_fresh(&self, input: &Path, output: &Path, now: f64) -> bool {
        self.input == input && self.output == output && (now - self.at).abs() < PATH_CHECK_MAX_AGE
    }
}

impl FileIo {
    pub fn output(&self, default_out: impl Fn(&Path) -> PathBuf) -> Option<PathBuf> {
        self.custom_output
            .clone()
            .or_else(|| self.input.as_deref().map(default_out))
    }

    pub fn reset_output(&mut self) {
        self.custom_output = None;
        self.overwrite_for = None;
        self.checks = None;
    }

    /// Forget the cached file checks (e.g. after an operation wrote the
    /// output file), so the next frame looks at the file system again.
    pub fn invalidate_checks(&mut self) {
        self.checks = None;
    }

    /// Draws the rows. Returns `(input, output)` when both are valid.
    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        input_label: &str,
        default_out: impl Fn(&Path) -> PathBuf,
    ) -> Option<(PathBuf, PathBuf)> {
        if let Some(Ok(Some(p))) = take_done(&mut self.pick_in) {
            self.input = Some(p);
            self.reset_output();
        }
        if let Some(Ok(Some(p))) = take_done(&mut self.pick_out) {
            self.overwrite_for = Some(p.clone()); // the save dialog already asked
            self.custom_output = Some(p);
        }

        let dark = theme::is_dark(ui);
        egui::Grid::new(ui.next_auto_id())
            .num_columns(3)
            .spacing([10.0, 8.0])
            .show(ui, |ui| {
                ui.label(input_label);
                if ui
                    .add_enabled(self.pick_in.is_none(), egui::Button::new("Pick file…"))
                    .clicked()
                {
                    self.pick_in = Some(pick_open(ctx, input_label, self.input.as_deref()));
                }
                match &self.input {
                    Some(p) => ui.monospace(path_text(p)),
                    None => ui.label(RichText::new("no file selected").color(theme::muted(dark))),
                };
                ui.end_row();

                ui.label("Output file:");
                let out = self.output(&default_out);
                if ui
                    .add_enabled(
                        self.input.is_some() && self.pick_out.is_none(),
                        egui::Button::new("Change…"),
                    )
                    .clicked()
                {
                    self.pick_out = Some(pick_save(ctx, "Save output as", out.as_deref()));
                }
                match &out {
                    Some(p) => ui.monospace(path_text(p)),
                    None => ui.label(RichText::new("—").color(theme::muted(dark))),
                };
                ui.end_row();
            });

        let (input, output) = (self.input.clone()?, self.output(&default_out)?);
        let now = ui.input(|i| i.time);
        if !self
            .checks
            .as_ref()
            .is_some_and(|c| c.is_fresh(&input, &output, now))
        {
            self.checks = Some(PathChecks::run(&input, &output, now));
        }
        let Some(c) = self.checks.as_ref() else {
            return None;
        };
        let (input_is_file, same, output_is_symlink, output_exists) =
            (c.input_is_file, c.same, c.output_is_symlink, c.output_exists);
        if !input_is_file {
            ui.colored_label(theme::bad(dark), "The input file does not exist.");
            return None;
        }
        if same {
            ui.colored_label(theme::bad(dark), "Output file must differ from the input file.");
            return None;
        }
        if output_is_symlink {
            ui.colored_label(theme::bad(dark), "The output path is a symbolic link; choose another file.");
            return None;
        }
        if output_exists {
            let mut ok = self.overwrite_for.as_deref() == Some(output.as_path());
            ui.horizontal(|ui| {
                ui.colored_label(theme::warn(dark), "⚠ The output file already exists.");
                if ui.checkbox(&mut ok, "Overwrite it").changed() {
                    self.overwrite_for = ok.then(|| output.clone());
                }
            });
            if !ok {
                return None;
            }
        }
        Some((input, output))
    }
}

/// True if `a` and `b` name the same file (following symlinks and `..`).
fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let canon = |p: &Path| -> Option<PathBuf> {
        if let Ok(c) = std::fs::canonicalize(p) {
            return Some(c);
        }
        // Output may not exist yet: canonicalize its directory.
        let parent = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Some(std::fs::canonicalize(parent).ok()?.join(p.file_name()?))
    };
    match (canon(a), canon(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

// ---------- key selection ----------

/// One line describing a key: `uid · keyid`.
pub fn key_line(k: &crate::gpg::Key) -> String {
    format!("{}  ·  {}", k.primary_uid(), k.short_id())
}

/// Combo box choosing one key by fingerprint.
pub fn key_combo<'a>(
    ui: &mut egui::Ui,
    id: &str,
    selected: &mut Option<String>,
    keys: impl Iterator<Item = &'a crate::gpg::Key> + Clone,
    empty_text: &str,
) {
    let text = selected
        .as_ref()
        .and_then(|f| keys.clone().find(|k| &k.fingerprint == f))
        .map(key_line)
        .unwrap_or_else(|| empty_text.to_string());
    egui::ComboBox::from_id_salt(id)
        .selected_text(text)
        .width(460.0)
        .show_ui(ui, |ui| {
            for k in keys {
                ui.selectable_value(selected, Some(k.fingerprint.clone()), key_line(k));
            }
        });
}

/// If `selected` is empty or no longer valid, pick the first key.
pub fn default_key<'a>(
    selected: &mut Option<String>,
    mut keys: impl Iterator<Item = &'a crate::gpg::Key> + Clone,
) {
    let valid = selected
        .as_ref()
        .map(|f| keys.clone().any(|k| &k.fingerprint == f))
        .unwrap_or(false);
    if !valid {
        *selected = keys.next().map(|k| k.fingerprint.clone());
    }
}

// ---------- results ----------

/// A coloured frame with a heading and body.
pub fn banner(ui: &mut egui::Ui, color: egui::Color32, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::group(ui.style())
        .stroke(egui::Stroke::new(1.5_f32, color))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).color(color).strong().size(16.0));
            body(ui);
        });
}

pub fn error_box(ui: &mut egui::Ui, msg: &str) {
    let c = theme::bad(theme::is_dark(ui));
    banner(ui, c, "✘ Error", |ui| {
        ui.label(msg);
    });
}

/// One card per signature. Colour and headline are trust-aware: a good
/// signature is only green when the key is fully or ultimately trusted.
pub fn sig_cards(ui: &mut egui::Ui, sigs: &[SigInfo]) {
    let dark = theme::is_dark(ui);
    for s in sigs {
        let verdict = s.verdict();
        let color = match verdict {
            SigVerdict::Good => theme::good(dark),
            SigVerdict::Warning => theme::warn(dark),
            SigVerdict::Bad => theme::bad(dark),
        };
        banner(ui, color, &format!("{} {}", verdict.icon(), s.title()), |ui| {
            egui::Grid::new(ui.next_auto_id()).num_columns(2).show(ui, |ui| {
                if !s.uid.is_empty() {
                    ui.label("Signer:");
                    ui.label(&s.uid);
                    ui.end_row();
                }
                if !s.fingerprint.is_empty() {
                    ui.label("Fingerprint:");
                    ui.monospace(crate::gpg::colons::group4(&s.fingerprint));
                    ui.end_row();
                } else if !s.keyid.is_empty() {
                    ui.label("Key ID:");
                    ui.monospace(crate::gpg::colons::group4(&s.keyid));
                    ui.end_row();
                }
                if let Some(t) = s.created {
                    ui.label("Signed:");
                    ui.label(time::fmt_datetime(t));
                    ui.end_row();
                }
                if let Some(t) = &s.trust {
                    ui.label("Key trust:");
                    let txt = match t.as_str() {
                        "ULTIMATE" => "ultimate (your own key)",
                        "FULLY" => "full",
                        "MARGINAL" => "marginal",
                        "NEVER" => "never — do not trust",
                        _ => "unknown — key is not certified",
                    };
                    ui.label(txt);
                    ui.end_row();
                }
            });
        });
        ui.add_space(4.0);
    }
}

/// Read-only output box with Copy and Save buttons. Returns true if "Save…" was clicked.
pub fn output_text(ui: &mut egui::Ui, text: &str, rows: usize) -> bool {
    show_text(ui, text, rows, true)
}

/// Read-only text with a Copy button only.
pub fn readonly_text(ui: &mut egui::Ui, text: &str, rows: usize) {
    show_text(ui, text, rows, false);
}

fn show_text(ui: &mut egui::Ui, text: &str, rows: usize, with_save: bool) -> bool {
    let mut save = false;
    ui.horizontal(|ui| {
        if ui.button("📋 Copy").clicked() {
            ui.ctx().copy_text(text.to_string());
        }
        if with_save {
            save = ui.button("💾 Save…").clicked();
        }
    });
    egui::ScrollArea::vertical()
        .id_salt(ui.next_auto_id())
        .max_height(rows as f32 * 16.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut &*text)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(rows),
            );
        });
    save
}

/// Multiline monospace input.
pub fn input_text(ui: &mut egui::Ui, text: &mut String, hint: &str, rows: usize) {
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
            );
        });
}

pub fn busy(ui: &mut egui::Ui, what: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(format!("{what} — enter your passphrase if a dialog asks for it…"));
    });
}
