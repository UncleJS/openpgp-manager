// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Expiry picker widget and the "Change expiry" dialog.

use chrono::NaiveDate;
use eframe::egui::{self, RichText};

use super::widgets;
use super::Env;
use crate::gpg::colons::KeyState;
use crate::gpg::{ops, Key};
use crate::task::{take_result, Task};
use crate::theme;
use crate::time::{self, ExpiryChoice};

/// Preset combo + optional date picker. Shows the resulting date.
pub fn expiry_picker(ui: &mut egui::Ui, id: &str, choice: &mut ExpiryChoice, date: &mut NaiveDate) {
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt(id)
            .selected_text(choice.label())
            .show_ui(ui, |ui| {
                for c in ExpiryChoice::ALL {
                    ui.selectable_value(choice, c, c.label());
                }
            });
        if *choice == ExpiryChoice::Date {
            ui.add(egui_extras::DatePickerButton::new(date).id_salt(id));
        }
    });
    let dark = theme::is_dark(ui);
    match choice.date(*date) {
        None => {
            ui.colored_label(
                theme::muted(dark),
                "The key will never expire. An expiry date is recommended; you can always extend it.",
            );
        }
        Some(d) => {
            let ok = time::end_of_local_day(d) > time::now();
            let color = if ok { theme::muted(dark) } else { theme::bad(dark) };
            ui.colored_label(
                color,
                if ok {
                    format!("Expires at the end of {} (local time).", d.format("%Y-%m-%d"))
                } else {
                    "Pick a date in the future.".to_string()
                },
            );
        }
    }
}

pub fn default_custom_date() -> NaiveDate {
    ExpiryChoice::OneYear
        .date(time::today())
        .unwrap_or_else(time::today)
}

pub struct ExpiryDialog {
    key: Key,
    choice: ExpiryChoice,
    date: NaiveDate,
    include_subkeys: bool,
    task: Option<Task<Result<(), String>>>,
    error: Option<String>,
}

impl ExpiryDialog {
    pub fn new(key: Key) -> Self {
        Self {
            key,
            choice: ExpiryChoice::TwoYears,
            date: default_custom_date(),
            include_subkeys: true,
            task: None,
            error: None,
        }
    }

    /// Returns false when the dialog should close.
    pub fn show(&mut self, ctx: &egui::Context, env: &mut Env) -> bool {
        if let Some(r) = take_result(&mut self.task) {
            match r {
                Ok(()) => {
                    env.info(format!(
                        "Expiry updated for {}.",
                        self.key.primary_uid()
                    ));
                    env.refresh_keys();
                    return false;
                }
                Err(e) => {
                    // The primary key may have been updated before a failure.
                    env.refresh_keys();
                    self.error = Some(e);
                }
            }
        }

        let mut keep = true;
        let running = self.task.is_some();
        let resp = egui::Modal::new(egui::Id::new("expiry_dialog")).show(ctx, |ui| {
            ui.set_width(560.0);
            let dark = theme::is_dark(ui);
            ui.heading("Change expiry date");
            ui.label(RichText::new(self.key.primary_uid()).strong());
            ui.monospace(crate::gpg::colons::group4(&self.key.fingerprint));
            ui.add_space(6.0);

            egui::Grid::new("expiry_current").num_columns(3).striped(true).show(ui, |ui| {
                ui.strong("Key");
                ui.strong("Current expiry");
                ui.strong("Status");
                ui.end_row();
                let row = |ui: &mut egui::Ui, name: String, exp: Option<i64>, st: KeyState| {
                    ui.label(name);
                    ui.label(time::fmt_expiry(exp));
                    let c = match st {
                        KeyState::Valid => theme::good(dark),
                        KeyState::ExpiresSoon => theme::warn(dark),
                        _ => theme::bad(dark),
                    };
                    ui.colored_label(c, st.label());
                    ui.end_row();
                };
                row(
                    ui,
                    format!("Primary ({})", self.key.algo_name()),
                    self.key.expires,
                    self.key.state(env.now),
                );
                for s in &self.key.subkeys {
                    row(
                        ui,
                        format!("Subkey {} ({})", s.usage(), s.algo_name()),
                        s.expires,
                        s.state(env.now),
                    );
                }
            });

            ui.add_space(8.0);
            ui.label(RichText::new("New expiry").strong());
            expiry_picker(ui, "expiry_new", &mut self.choice, &mut self.date);
            if !self.key.subkeys.is_empty() {
                ui.checkbox(
                    &mut self.include_subkeys,
                    "Also update all subkeys, including expired ones (recommended)",
                );
            }
            ui.colored_label(
                theme::muted(dark),
                "Your passphrase is needed. Afterwards, re-export and share your public key so others see the new date.",
            );

            if let Some(e) = &self.error {
                widgets::error_box(ui, e);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if running {
                    ui.spinner();
                    ui.label("Updating…");
                } else {
                    if ui.add(theme::primary_button(ui, "Apply")).clicked() {
                        match self.choice.resolve(self.date, time::now()) {
                            Err(e) => self.error = Some(e),
                            Ok(exp) => {
                                self.error = None;
                                let gpg = env.gpg.clone();
                                let fpr = self.key.fingerprint.clone();
                                let subs = if self.include_subkeys {
                                    self.key.renewable_subkeys()
                                } else {
                                    Vec::new()
                                };
                                self.task = Some(Task::spawn(ctx, move || {
                                    ops::set_expiry(&gpg, &fpr, &subs, exp)
                                }));
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                }
            });
        });
        if resp.should_close() && !running {
            keep = false;
        }
        keep
    }
}
