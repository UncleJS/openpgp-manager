// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Checksums tab: create SHA digests for files, or confirm a file against
//! an expected digest.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use super::widgets;
use super::Env;
use crate::hash::{self, HashAlgo};
use crate::task::{take_done, take_result, Task};
use crate::theme;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Create,
    Confirm,
}

struct FileHash {
    path: PathBuf,
    size: u64,
    digest: String,
}

/// A running hash job over one or more files.
struct HashJob {
    task: Task<Result<Option<Vec<FileHash>>, String>>,
    /// Bytes of files already finished.
    done: Arc<AtomicU64>,
    /// Bytes read so far from the file being hashed.
    current: Arc<AtomicU64>,
    total: u64,
    cancel: Arc<AtomicBool>,
}

impl HashJob {
    fn start(ctx: &egui::Context, algo: HashAlgo, files: Vec<PathBuf>) -> Self {
        let total: u64 = files
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .sum();
        let done = Arc::new(AtomicU64::new(0));
        let current = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let (d, cur, c) = (done.clone(), current.clone(), cancel.clone());
        let task = Task::spawn(ctx, move || {
            let mut out = Vec::new();
            for path in files {
                cur.store(0, Ordering::Relaxed);
                let read_err = |e: std::io::Error| format!("Could not read {}: {e}", path.display());
                let size = std::fs::metadata(&path).map_err(read_err)?.len();
                let digest = match hash::hash_file(algo, &path, &cur, &c).map_err(read_err)? {
                    Some(d) => d,
                    None => return Ok(None),
                };
                d.fetch_add(size, Ordering::Relaxed);
                cur.store(0, Ordering::Relaxed);
                out.push(FileHash { path, size, digest });
            }
            Ok(Some(out))
        });
        Self {
            task,
            done,
            current,
            total,
            cancel,
        }
    }

    fn processed(&self) -> u64 {
        self.done.load(Ordering::Relaxed) + self.current.load(Ordering::Relaxed)
    }

    fn fraction(&self) -> f32 {
        if self.total == 0 {
            0.0
        } else {
            (self.processed() as f64 / self.total as f64).min(1.0) as f32
        }
    }

    fn ui(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.add(
                egui::ProgressBar::new(self.fraction())
                    .show_percentage()
                    .desired_width(320.0),
            );
            ui.label(format!("{} / {}", fmt_size(self.processed()), fmt_size(self.total)));
            if ui.button("Cancel").clicked() {
                self.cancel.store(true, Ordering::Relaxed);
            }
        });
        // Keep the progress bar moving while the job runs.
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
    }
}

fn fmt_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

pub struct ChecksumsTab {
    mode: Mode,
    algo: HashAlgo,

    // Create
    pick_many: Option<Task<Option<Vec<PathBuf>>>>,
    create_job: Option<HashJob>,
    results: Vec<FileHash>,
    results_algo: HashAlgo,
    save: Option<Task<Result<Option<PathBuf>, String>>>,
    saved_to: Option<PathBuf>,

    // Confirm
    pick_one: Option<Task<Option<PathBuf>>>,
    confirm_file: Option<PathBuf>,
    expected: String,
    load_sums: Option<Task<Result<Option<(PathBuf, Vec<u8>)>, String>>>,
    sums_note: Option<String>,
    confirm_job: Option<HashJob>,
    confirm_algo: HashAlgo,
    /// The expected digest captured when the check started.
    confirm_expected: String,
    verdict: Option<Verdict>,
    error: Option<String>,
}

struct Verdict {
    file: PathBuf,
    algo: HashAlgo,
    expected: String,
    actual: String,
}

impl Default for ChecksumsTab {
    fn default() -> Self {
        Self {
            mode: Mode::Create,
            algo: HashAlgo::Sha256,
            pick_many: None,
            create_job: None,
            results: Vec::new(),
            results_algo: HashAlgo::Sha256,
            save: None,
            saved_to: None,
            pick_one: None,
            confirm_file: None,
            expected: String::new(),
            load_sums: None,
            sums_note: None,
            confirm_job: None,
            confirm_algo: HashAlgo::Sha256,
            confirm_expected: String::new(),
            verdict: None,
            error: None,
        }
    }
}

impl ChecksumsTab {
    pub fn show(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        self.poll(env);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.mode, Mode::Create, RichText::new("Create SHA").strong());
            ui.selectable_value(&mut self.mode, Mode::Confirm, RichText::new("Confirm SHA").strong());
        });
        ui.separator();
        match self.mode {
            Mode::Create => self.create_ui(ui, env),
            Mode::Confirm => self.confirm_ui(ui, env),
        }
    }

    fn poll(&mut self, env: &mut Env) {
        if let Some(Ok(Some(files))) = take_done(&mut self.pick_many) {
            if !files.is_empty() {
                self.results.clear();
                self.saved_to = None;
                self.results_algo = self.algo;
                self.create_job = Some(HashJob::start(&env.ctx, self.algo, files));
            }
        }
        if let Some(job) = &self.create_job {
            if let Some(r) = job.task.poll() {
                self.create_job = None;
                match r.and_then(|x| x) {
                    Ok(Some(v)) => self.results = v,
                    Ok(None) => env.info("Hashing cancelled."),
                    Err(e) => env.error(e),
                }
            }
        }
        match take_result(&mut self.save) {
            Some(Ok(Some(p))) => {
                env.info(format!("Checksum file saved to {}", p.display()));
                self.saved_to = Some(p);
            }
            Some(Err(e)) => env.error(e),
            _ => {}
        }

        if let Some(Ok(Some(p))) = take_done(&mut self.pick_one) {
            self.confirm_file = Some(p);
            self.verdict = None;
            self.error = None;
            // A digest loaded from a checksum file belonged to the old file.
            if self.sums_note.take().is_some() {
                self.expected.clear();
            }
        }
        match take_result(&mut self.load_sums) {
            Some(Ok(Some((path, data)))) => self.apply_sums_file(&path, &data),
            Some(Err(e)) => self.error = Some(e),
            _ => {}
        }
        if let Some(job) = &self.confirm_job {
            if let Some(r) = job.task.poll() {
                self.confirm_job = None;
                match r.and_then(|x| x) {
                    Ok(Some(mut v)) if !v.is_empty() => {
                        let fh = v.remove(0);
                        let expected = std::mem::take(&mut self.confirm_expected);
                        self.verdict = Some(Verdict {
                            file: fh.path,
                            algo: self.confirm_algo,
                            expected,
                            actual: fh.digest,
                        });
                    }
                    Ok(_) => env.info("Hashing cancelled."),
                    Err(e) => self.error = Some(e),
                }
            }
        }
    }

    fn algo_combo(ui: &mut egui::Ui, id: &str, algo: &mut HashAlgo) {
        egui::ComboBox::from_id_salt(id)
            .selected_text(algo.label())
            .show_ui(ui, |ui| {
                for a in HashAlgo::ALL {
                    ui.selectable_value(algo, a, a.label());
                }
            });
    }

    // ---------------- Create ----------------

    fn create_ui(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);
        ui.label("Compute a checksum for one or more files. You can save it as a checksum file and sign that file in the Sign tab.");
        ui.add_space(6.0);
        let busy = self.create_job.is_some() || self.pick_many.is_some();
        ui.horizontal(|ui| {
            ui.label("Algorithm:");
            ui.add_enabled_ui(!busy, |ui| Self::algo_combo(ui, "create_algo", &mut self.algo));
            if ui
                .add_enabled(!busy, theme::primary_button(ui, "📂 Pick file(s)…"))
                .clicked()
            {
                self.pick_many = Some(widgets::pick_open_many(&env.ctx, "Files to hash", None));
            }
        });
        ui.add_space(6.0);
        if let Some(job) = &self.create_job {
            job.ui(ui);
            return;
        }
        if self.results.is_empty() {
            ui.colored_label(theme::muted(dark), "No files hashed yet.");
            return;
        }

        let algo = self.results_algo;
        ui.label(RichText::new(format!("{} results", algo.name())).strong());
        let mut copy: Option<String> = None;
        ui.push_id("hash_results", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .auto_shrink([false, true])
                .max_scroll_height(320.0)
                .column(Column::initial(220.0).at_least(100.0).clip(true))
                .column(Column::initial(90.0).at_least(70.0))
                .column(Column::remainder().at_least(200.0).clip(true))
                .column(Column::exact(60.0))
                .header(22.0, |mut h| {
                    for t in ["File", "Size", "Digest", ""] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|mut body| {
                    for r in &self.results {
                        body.row(22.0, |mut row| {
                            row.col(|ui| {
                                ui.add(egui::Label::new(file_name(&r.path)).truncate())
                                    .on_hover_text(r.path.display().to_string());
                            });
                            row.col(|ui| {
                                ui.label(fmt_size(r.size));
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(RichText::new(&r.digest).monospace()).truncate())
                                    .on_hover_text(&r.digest);
                            });
                            row.col(|ui| {
                                if ui.small_button("📋 Copy").clicked() {
                                    copy = Some(r.digest.clone());
                                }
                            });
                        });
                    }
                });
        });
        if let Some(c) = copy {
            ui.ctx().copy_text(c);
            env.info("Digest copied to the clipboard.");
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(self.save.is_none(), egui::Button::new("💾 Save checksum file…"))
                .clicked()
            {
                let entries: Vec<(String, String)> = self
                    .results
                    .iter()
                    .map(|r| (r.digest.clone(), file_name(&r.path)))
                    .collect();
                let first = &self.results[0].path;
                let dir = first.parent().map(Path::to_path_buf).unwrap_or_else(widgets::home_dir);
                let suggested = if self.results.len() == 1 {
                    widgets::with_added_ext(first, algo.extension())
                } else {
                    dir.join(algo.sums_file_name())
                };
                self.save = Some(widgets::save_data(
                    &env.ctx,
                    "Save checksum file",
                    suggested,
                    hash::format_sums(&entries).into_bytes(),
                ));
            }
            if ui.button("📋 Copy all").clicked() {
                let entries: Vec<(String, String)> = self
                    .results
                    .iter()
                    .map(|r| (r.digest.clone(), file_name(&r.path)))
                    .collect();
                ui.ctx().copy_text(hash::format_sums(&entries));
                env.info("Checksum lines copied to the clipboard.");
            }
            if let Some(p) = &self.saved_to {
                ui.colored_label(theme::good(dark), format!("Saved to {}", p.display()));
            }
        });
        ui.colored_label(
            theme::muted(dark),
            format!(
                "The file uses the standard format, so `{}sum -c` can check it.",
                algo.name().to_lowercase().replace('-', "")
            ),
        );
    }

    // ---------------- Confirm ----------------

    fn apply_sums_file(&mut self, sums_path: &Path, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let entries = hash::parse_sums(&text);
        if entries.is_empty() {
            self.error = Some(format!(
                "No checksums found in {}.",
                sums_path.display()
            ));
            return;
        }
        let Some(file) = self.confirm_file.clone() else {
            self.error = Some("Pick the file to check first.".into());
            return;
        };
        match hash::find_entry(&entries, &file) {
            Some(e) => {
                self.expected = e.digest.clone();
                self.error = None;
                self.verdict = None;
                self.sums_note = Some(format!(
                    "Loaded {} for \"{}\" from {}.",
                    e.algo.name(),
                    e.file_name,
                    file_name(sums_path)
                ));
            }
            None => {
                self.error = Some(format!(
                    "{} has no entry for \"{}\".",
                    file_name(sums_path),
                    file_name(&file)
                ));
            }
        }
    }

    fn confirm_ui(&mut self, ui: &mut egui::Ui, env: &mut Env) {
        let dark = theme::is_dark(ui);
        ui.label("Check that a file matches the SHA checksum you were given.");
        ui.add_space(6.0);
        let busy = self.confirm_job.is_some();

        egui::Grid::new("confirm_grid")
            .num_columns(2)
            .spacing([10.0, 8.0])
            .show(ui, |ui| {
                ui.label("1. File:");
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy && self.pick_one.is_none(), egui::Button::new("📂 Pick file…"))
                        .clicked()
                    {
                        self.pick_one = Some(widgets::pick_open(&env.ctx, "File to check", None));
                    }
                    match &self.confirm_file {
                        Some(p) => {
                            ui.label(widgets::path_text(p));
                        }
                        None => {
                            ui.colored_label(theme::muted(dark), "no file selected");
                        }
                    }
                });
                ui.end_row();

                ui.label("2. Expected SHA:");
                ui.vertical(|ui| {
                    let changed = ui
                        .add_enabled(
                            !busy,
                            egui::TextEdit::singleline(&mut self.expected)
                                .hint_text("paste the hex digest or a checksum line")
                                .font(egui::TextStyle::Monospace)
                                .desired_width(560.0),
                        )
                        .changed();
                    if changed {
                        self.verdict = None;
                        self.sums_note = None;
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !busy && self.load_sums.is_none() && self.confirm_file.is_some(),
                                egui::Button::new("📄 Load checksum file…"),
                            )
                            .on_disabled_hover_text("Pick the file to check first")
                            .clicked()
                        {
                            self.load_sums =
                                Some(widgets::open_and_read(&env.ctx, "Checksum file (.sha256, SHA256SUMS …)"));
                        }
                        if let Some(n) = &self.sums_note {
                            ui.colored_label(theme::muted(dark), n);
                        }
                    });
                    match (self.expected.trim().is_empty(), hash::normalize_digest(&self.expected)) {
                        (true, _) => {}
                        (false, Some((_, a))) => {
                            ui.colored_label(theme::muted(dark), format!("Detected {}", a.label()));
                        }
                        (false, None) => {
                            ui.colored_label(
                                theme::bad(dark),
                                "Not a valid SHA-1, SHA-256, SHA-384 or SHA-512 hex digest.",
                            );
                        }
                    }
                });
                ui.end_row();
            });

        ui.add_space(8.0);
        let parsed = hash::normalize_digest(&self.expected);
        let can_check = !busy
            && self.pick_one.is_none()
            && self.load_sums.is_none()
            && self.confirm_file.is_some()
            && parsed.is_some();
        if ui
            .add_enabled(can_check, theme::primary_button(ui, "✔ Confirm SHA"))
            .clicked()
        {
            if let (Some(file), Some((digest, algo))) = (self.confirm_file.clone(), parsed) {
                self.error = None;
                self.verdict = None;
                self.confirm_algo = algo;
                self.confirm_expected = digest;
                self.confirm_job = Some(HashJob::start(&env.ctx, algo, vec![file]));
            }
        }
        ui.add_space(8.0);

        if let Some(job) = &self.confirm_job {
            job.ui(ui);
        }
        if let Some(e) = &self.error {
            widgets::error_box(ui, e);
        }
        if let Some(v) = &self.verdict {
            let ok = hash::digests_equal(&v.expected, &v.actual);
            let color = if ok { theme::good(dark) } else { theme::bad(dark) };
            let title = if ok { "✔ MATCH" } else { "✘ MISMATCH" };
            egui::Frame::group(ui.style())
                .stroke(egui::Stroke::new(2.0_f32, color))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).size(30.0).strong().color(color));
                    ui.label(if ok {
                        format!("{} matches the expected {} checksum.", file_name(&v.file), v.algo.name())
                    } else {
                        format!(
                            "{} does NOT match. The file may be corrupted, incomplete or tampered with.",
                            file_name(&v.file)
                        )
                    });
                    ui.add_space(6.0);
                    egui::Grid::new("verdict_grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                        ui.label("Expected:");
                        ui.monospace(&v.expected);
                        ui.end_row();
                        ui.label("Actual:");
                        ui.monospace(RichText::new(&v.actual).color(color));
                        ui.end_row();
                    });
                });
        }
    }
}
