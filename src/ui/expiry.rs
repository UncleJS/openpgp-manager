// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Expiry picker widget and the "Change expiry" dialog.

use chrono::{Datelike, NaiveDate};
use eframe::egui::{self, RichText};

use super::widgets;
use super::Env;
use crate::gpg::colons::KeyState;
use crate::gpg::{ops, Key};
use crate::task::{take_result, Task};
use crate::theme;
use crate::time::{self, ExpiryChoice};

/// Placeholder date while the text field holds something invalid: always in
/// the past, so applying it fails instead of silently using a stale date.
fn invalid_date_sentinel() -> NaiveDate {
    NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid date")
}

/// UI state of the text input and calendar, kept in egui's temp memory.
#[derive(Clone)]
struct DateInputState {
    text: String,
    /// The date last written to / read from the caller's `date`.
    last: NaiveDate,
    open: bool,
    view_year: i32,
    view_month: u32,
}

const MIN_YEAR: i32 = 1970;
const MAX_YEAR: i32 = 9999;

/// `(year, month)` shifted by `delta` months, clamped to the supported years.
fn shift_month(year: i32, month: u32, delta: i32) -> (i32, u32) {
    let idx = year * 12 + (month as i32 - 1) + delta;
    let (y, m) = (idx.div_euclid(12), idx.rem_euclid(12) as u32 + 1);
    if y < MIN_YEAR {
        (MIN_YEAR, 1)
    } else if y > MAX_YEAR {
        (MAX_YEAR, 12)
    } else {
        (y, m)
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (ny, nm) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
    NaiveDate::from_ymd_opt(ny, nm, 1)
        .and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(31)
}

/// Preset combo + optional strict `yyyy-MM-dd` text input with a calendar.
/// Shows the resulting date.
pub fn expiry_picker(ui: &mut egui::Ui, id: &str, choice: &mut ExpiryChoice, date: &mut NaiveDate) {
    let sid = egui::Id::new(("expiry_date_input", id));
    let mut st: DateInputState = ui.data_mut(|d| d.get_temp(sid)).unwrap_or_else(|| DateInputState {
        text: time::fmt_naive_date(*date),
        last: *date,
        open: false,
        view_year: date.year().clamp(MIN_YEAR, MAX_YEAR),
        view_month: date.month(),
    });
    // The caller changed the date: follow it.
    if st.last != *date {
        st.text = time::fmt_naive_date(*date);
        st.last = *date;
        st.view_year = date.year().clamp(MIN_YEAR, MAX_YEAR);
        st.view_month = date.month();
    }

    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt(id)
            .selected_text(choice.label())
            .show_ui(ui, |ui| {
                for c in ExpiryChoice::ALL {
                    ui.selectable_value(choice, c, c.label());
                }
            });
        if *choice == ExpiryChoice::Date {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut st.text)
                    .id_salt((id, "expiry_text"))
                    .hint_text("yyyy-MM-dd")
                    .char_limit(10)
                    .desired_width(90.0),
            );
            if resp.changed() {
                *date = time::parse_date_strict(&st.text).unwrap_or_else(invalid_date_sentinel);
                st.last = *date;
                if let Some(d) = time::parse_date_strict(&st.text) {
                    st.view_year = d.year().clamp(MIN_YEAR, MAX_YEAR);
                    st.view_month = d.month();
                }
            }
            if ui.button("📅").on_hover_text("Pick from a calendar").clicked() {
                st.open = !st.open;
            }
        }
    });

    let text_valid = time::parse_date_strict(&st.text).is_some();

    if *choice == ExpiryChoice::Date && st.open {
        let today = time::today();
        let cur = *date;
        let mut picked: Option<NaiveDate> = None;
        ui.group(|ui| {
            ui.horizontal(|ui| {
                if ui.small_button("«").on_hover_text("Previous year").clicked() {
                    (st.view_year, st.view_month) = shift_month(st.view_year, st.view_month, -12);
                }
                if ui.small_button("◀").on_hover_text("Previous month").clicked() {
                    (st.view_year, st.view_month) = shift_month(st.view_year, st.view_month, -1);
                }
                ui.monospace(format!("{:04}-{:02}", st.view_year, st.view_month));
                if ui.small_button("▶").on_hover_text("Next month").clicked() {
                    (st.view_year, st.view_month) = shift_month(st.view_year, st.view_month, 1);
                }
                if ui.small_button("»").on_hover_text("Next year").clicked() {
                    (st.view_year, st.view_month) = shift_month(st.view_year, st.view_month, 12);
                }
            });
            egui::Grid::new((id, "expiry_cal"))
                .num_columns(7)
                .spacing([4.0, 4.0])
                .show(ui, |ui| {
                    for wd in ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"] {
                        ui.label(RichText::new(wd).weak());
                    }
                    ui.end_row();
                    let offset = NaiveDate::from_ymd_opt(st.view_year, st.view_month, 1)
                        .map(|d| d.weekday().num_days_from_monday())
                        .unwrap_or(0);
                    let mut col = 0;
                    for _ in 0..offset {
                        ui.label("");
                        col += 1;
                    }
                    for day in 1..=days_in_month(st.view_year, st.view_month) {
                        if let Some(d) = NaiveDate::from_ymd_opt(st.view_year, st.view_month, day) {
                            let btn = egui::Button::new(day.to_string())
                                .selected(d == cur)
                                .min_size(egui::vec2(28.0, 0.0));
                            if ui.add_enabled(d >= today, btn).clicked() {
                                picked = Some(d);
                            }
                        }
                        col += 1;
                        if col == 7 {
                            ui.end_row();
                            col = 0;
                        }
                    }
                });
        });
        if let Some(d) = picked {
            *date = d;
            st.text = time::fmt_naive_date(d);
            st.last = d;
            st.open = false;
        }
    }

    let dark = theme::is_dark(ui);
    if *choice == ExpiryChoice::Date && !text_valid {
        ui.colored_label(
            theme::bad(dark),
            "Enter a valid date as yyyy-MM-dd (for example 2030-01-31).",
        );
    } else {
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
                        format!("Expires at the end of {} (local time).", time::fmt_naive_date(d))
                    } else {
                        "Pick a date in the future.".to_string()
                    },
                );
            }
        }
    }

    ui.data_mut(|d| d.insert_temp(sid, st));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_navigation_wraps_and_clamps() {
        assert_eq!(shift_month(2026, 12, 1), (2027, 1));
        assert_eq!(shift_month(2026, 1, -1), (2025, 12));
        assert_eq!(shift_month(2026, 5, 12), (2027, 5));
        assert_eq!(shift_month(1970, 1, -1), (1970, 1));
        assert_eq!(shift_month(9999, 12, 1), (9999, 12));
    }

    #[test]
    fn month_lengths() {
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2028, 2), 29);
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(days_in_month(2026, 4), 30);
    }
}
