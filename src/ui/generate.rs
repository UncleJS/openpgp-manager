// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! "Generate key pair" dialog.

use chrono::NaiveDate;
use eframe::egui;

use super::expiry::{default_custom_date, expiry_picker};
use super::widgets;
use super::Env;
use crate::gpg::ops::{self, KeyAlgo};
use crate::task::{take_result, Task};
use crate::theme;
use crate::time::{self, ExpiryChoice};

pub struct GenerateDialog {
    name: String,
    email: String,
    comment: String,
    algo: KeyAlgo,
    choice: ExpiryChoice,
    date: NaiveDate,
    task: Option<Task<Result<String, String>>>,
    error: Option<String>,
}

impl Default for GenerateDialog {
    fn default() -> Self {
        Self {
            name: String::new(),
            email: String::new(),
            comment: String::new(),
            algo: KeyAlgo::Ed25519,
            choice: ExpiryChoice::TwoYears,
            date: default_custom_date(),
            task: None,
            error: None,
        }
    }
}

impl GenerateDialog {
    /// Returns the new fingerprint once done (dialog closes), or `None`.
    /// Sets `*open = false` when the dialog should close.
    pub fn show(&mut self, ctx: &egui::Context, env: &mut Env, open: &mut bool) -> Option<String> {
        if let Some(r) = take_result(&mut self.task) {
            match r {
                Ok(fpr) => {
                    env.info(format!("New key created: {}", crate::gpg::colons::group4(&fpr)));
                    env.refresh_keys();
                    *open = false;
                    return Some(fpr);
                }
                Err(e) => {
                    // The primary key may exist even if a later step failed.
                    env.refresh_keys();
                    self.error = Some(e);
                }
            }
        }

        let running = self.task.is_some();
        let resp = egui::Modal::new(egui::Id::new("generate_dialog")).show(ctx, |ui| {
            ui.set_width(520.0);
            let dark = theme::is_dark(ui);
            ui.heading("Generate a new key pair");
            ui.add_space(6.0);
            ui.add_enabled_ui(!running, |ui| {
                egui::Grid::new("gen_grid")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Name:");
                        ui.add(egui::TextEdit::singleline(&mut self.name).hint_text("Jane Doe").desired_width(320.0));
                        ui.end_row();
                        ui.label("Email:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.email)
                                .hint_text("jane@example.org")
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("Comment:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.comment)
                                .hint_text("optional")
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("Algorithm:");
                        egui::ComboBox::from_id_salt("gen_algo")
                            .selected_text(self.algo.label())
                            .show_ui(ui, |ui| {
                                for a in KeyAlgo::ALL {
                                    ui.selectable_value(&mut self.algo, a, a.label());
                                }
                            });
                        ui.end_row();
                        ui.label("Expires:");
                        ui.vertical(|ui| expiry_picker(ui, "gen_expiry", &mut self.choice, &mut self.date));
                        ui.end_row();
                    });
            });

            match ops::build_uid(&self.name, &self.email, &self.comment) {
                Ok(uid) => {
                    ui.horizontal(|ui| {
                        ui.label("User ID:");
                        ui.monospace(uid);
                    });
                }
                Err(_) if self.name.is_empty() && self.email.is_empty() => {}
                Err(e) => {
                    ui.colored_label(theme::bad(dark), e);
                }
            }
            ui.colored_label(
                theme::muted(dark),
                "A passphrase dialog from GnuPG (pinentry) will ask you to protect the new secret key.",
            );
            if let Some(e) = &self.error {
                widgets::error_box(ui, e);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if running {
                    ui.spinner();
                    ui.label("Generating key — follow the passphrase dialog…");
                } else {
                    if ui.add(theme::primary_button(ui, "Generate")).clicked() {
                        self.start(ctx, env);
                    }
                    if ui.button("Cancel").clicked() {
                        *open = false;
                    }
                }
            });
        });
        if resp.should_close() && !running {
            *open = false;
        }
        None
    }

    fn start(&mut self, ctx: &egui::Context, env: &Env) {
        let uid = match ops::build_uid(&self.name, &self.email, &self.comment) {
            Ok(u) => u,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let expiry = match self.choice.resolve(self.date, time::now()) {
            Ok(x) => x,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        self.error = None;
        let gpg = env.gpg.clone();
        let algo = self.algo;
        self.task = Some(Task::spawn(ctx, move || ops::generate(&gpg, &uid, algo, expiry)));
    }
}
