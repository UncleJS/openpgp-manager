// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Dark (default) and light themes plus semantic colours.

use eframe::egui::{self, Color32, RichText, Theme, Visuals};

pub fn apply(ctx: &egui::Context, dark: bool) {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    v.selection.bg_fill = accent(dark).gamma_multiply(if dark { 0.6 } else { 0.35 });
    v.hyperlink_color = link(dark);
    if dark {
        v.panel_fill = Color32::from_rgb(0x1b, 0x1d, 0x22);
        v.window_fill = Color32::from_rgb(0x22, 0x25, 0x2b);
        v.extreme_bg_color = Color32::from_rgb(0x12, 0x13, 0x16);
        v.faint_bg_color = Color32::from_rgb(0x24, 0x27, 0x2e);
    }
    ctx.set_theme(theme);
    ctx.set_visuals_of(theme, v);
}

pub fn is_dark(ui: &egui::Ui) -> bool {
    ui.visuals().dark_mode
}

pub fn accent(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0x2f, 0x7d, 0xd1)
    } else {
        Color32::from_rgb(0x1f, 0x5f, 0xb0)
    }
}

fn link(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0x7c, 0xb7, 0xff)
    } else {
        Color32::from_rgb(0x1a, 0x56, 0xa8)
    }
}

pub fn good(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0x5f, 0xd0, 0x7a)
    } else {
        Color32::from_rgb(0x1e, 0x7a, 0x34)
    }
}

pub fn bad(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0xff, 0x6b, 0x6b)
    } else {
        Color32::from_rgb(0xb3, 0x1d, 0x1d)
    }
}

pub fn warn(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0xf0, 0xb4, 0x3c)
    } else {
        Color32::from_rgb(0x9a, 0x5b, 0x00)
    }
}

pub fn muted(dark: bool) -> Color32 {
    if dark {
        Color32::from_gray(150)
    } else {
        Color32::from_gray(95)
    }
}

/// Filled primary button. The fill and text colour are fixed for every
/// state, so hover never makes the label unreadable.
pub fn primary_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    let dark = is_dark(ui);
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong())
        .fill(accent(dark))
        .min_size(egui::vec2(120.0, 28.0))
}

/// Filled red button for destructive actions.
pub fn danger_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    let dark = is_dark(ui);
    let fill = if dark {
        Color32::from_rgb(0xc0, 0x39, 0x2b)
    } else {
        Color32::from_rgb(0xb3, 0x1d, 0x1d)
    };
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong())
        .fill(fill)
        .min_size(egui::vec2(120.0, 28.0))
}
