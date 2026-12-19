// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Top-level application: tabs, theme toggle, notices, footer.

use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use serde::{Deserialize, Serialize};

use crate::changelog::{self, Line, VERSION};
use crate::gpg::{ops, Gpg, Key};
use crate::keyserver;
use crate::task::{take_result, Task};
use crate::theme;
use crate::time;
use crate::ui::crypto::{DecryptTab, EncryptTab, SignTab, VerifyTab};
use crate::ui::hash::ChecksumsTab;
use crate::ui::keys::KeysTab;
use crate::ui::keyserver::KeyserverTab;
use crate::ui::password::PasswordsTab;
use crate::ui::{Env, Event};

const INFO_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Tab {
    #[default]
    Keys,
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Checksums,
    Passwords,
    Keyserver,
}

impl Tab {
    const ALL: [Tab; 8] = [
        Tab::Keys,
        Tab::Keyserver,
        Tab::Encrypt,
        Tab::Decrypt,
        Tab::Sign,
        Tab::Verify,
        Tab::Checksums,
        Tab::Passwords,
    ];

    fn label(self) -> &'static str {
        match self {
            Tab::Keys => "🔑 Keys",
            Tab::Encrypt => "🔒 Encrypt",
            Tab::Decrypt => "🔓 Decrypt",
            Tab::Sign => "✍ Sign",
            Tab::Verify => "✅ Verify",
            Tab::Checksums => "#️ Checksums",
            Tab::Passwords => "🔐 Passwords",
            Tab::Keyserver => "🌐 Keyserver",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    dark: bool,
    tab: Tab,
    /// Keyserver URL; empty means GnuPG's own setting.
    keyserver: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark: true,
            tab: Tab::Keys,
            keyserver: keyserver::DEFAULT_SERVER.to_string(),
        }
    }
}

enum Notice {
    Info(String, Instant),
    Error(String),
}

pub struct App {
    settings: Settings,
    gpg: Gpg,
    gpg_version: Result<String, String>,
    keys: Vec<Key>,
    keys_task: Option<Task<Result<Vec<Key>, String>>>,
    /// A refresh was requested while a listing was running.
    refresh_pending: bool,
    notices: Vec<Notice>,
    /// The About / What's new window is open (not persisted).
    show_about: bool,

    keys_tab: KeysTab,
    encrypt: EncryptTab,
    decrypt: DecryptTab,
    sign: SignTab,
    verify: VerifyTab,
    checksums: ChecksumsTab,
    passwords: PasswordsTab,
    keyserver_tab: KeyserverTab,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let settings: Settings = cc
            .storage
            .and_then(|s| eframe::get_value(s, eframe::APP_KEY))
            .unwrap_or_default();
        theme::apply(&cc.egui_ctx, settings.dark);

        let keyserver_tab = KeyserverTab::with_server(settings.keyserver.clone());
        let gpg = Gpg::new();
        let gpg_version = gpg.version();
        let mut app = Self {
            settings,
            gpg,
            gpg_version,
            keys: Vec::new(),
            keys_task: None,
            refresh_pending: false,
            notices: Vec::new(),
            show_about: false,
            keys_tab: KeysTab::default(),
            encrypt: EncryptTab::default(),
            decrypt: DecryptTab::default(),
            sign: SignTab::default(),
            verify: VerifyTab::default(),
            checksums: ChecksumsTab::default(),
            passwords: PasswordsTab::default(),
            keyserver_tab,
        };
        if let Err(e) = &app.gpg_version {
            app.notices.push(Notice::Error(e.clone()));
        } else {
            app.refresh_keys(&cc.egui_ctx);
        }
        app
    }

    fn refresh_keys(&mut self, ctx: &egui::Context) {
        if self.keys_task.is_some() {
            // The running listing may predate the change; list again after it.
            self.refresh_pending = true;
            return;
        }
        let gpg = self.gpg.clone();
        self.keys_task = Some(Task::spawn(ctx, move || ops::list_keys(&gpg)));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let finished = match take_result(&mut self.keys_task) {
            Some(Ok(keys)) => {
                self.keys = keys;
                true
            }
            Some(Err(e)) => {
                self.notices.push(Notice::Error(e));
                true
            }
            None => false,
        };
        if finished && self.refresh_pending {
            self.refresh_pending = false;
            self.refresh_keys(ctx);
        }
        self.notices.retain(|n| match n {
            Notice::Info(_, t) => t.elapsed() < INFO_TIMEOUT,
            Notice::Error(_) => true,
        });
    }

    fn top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            // Title row: name and version left, Refresh and theme toggle right
            // (always visible); the tabs get their own wrapping row below so the
            // bar fits the minimum window width.
            ui.horizontal(|ui| {
                ui.label(RichText::new("OpenPGP Manager").strong().size(17.0));
                let version = egui::Button::new(
                    RichText::new(format!("v{VERSION}")).small().color(theme::muted(self.settings.dark)),
                )
                .frame(false);
                if ui.add(version).on_hover_text("About and what's new").clicked() {
                    self.show_about = !self.show_about;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (icon, tip) = if self.settings.dark {
                        ("☀ Light", "Switch to the light theme")
                    } else {
                        ("🌙 Dark", "Switch to the dark theme")
                    };
                    if ui.button(icon).on_hover_text(tip).clicked() {
                        self.settings.dark = !self.settings.dark;
                        theme::apply(ctx, self.settings.dark);
                    }
                    let loading = self.keys_task.is_some();
                    if ui
                        .add_enabled(!loading, egui::Button::new("⟳ Refresh"))
                        .on_hover_text("Reload the keyring")
                        .clicked()
                    {
                        self.refresh_keys(ctx);
                    }
                    if loading {
                        ui.spinner();
                    }
                });
            });
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for t in Tab::ALL {
                    ui.selectable_value(&mut self.settings.tab, t, RichText::new(t.label()).size(15.0));
                }
            });
            ui.add_space(4.0);
        });
    }

    fn footer(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("footer").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let dark = self.settings.dark;
                ui.colored_label(theme::muted(dark), format!("OpenPGP Manager v{VERSION} ·"));
                ui.colored_label(theme::muted(dark), "© 2026 UncleJS — Licensed under");
                ui.hyperlink_to("AGPL-3.0-or-later", "https://www.gnu.org/licenses/agpl-3.0.txt");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    const HOME_SEP: &str = " · home ";
                    let keys = self.keys.len();
                    let text = match &self.gpg_version {
                        // The version string may already name gpg's home; show it once.
                        Ok(v) => match self.gpg.homedir() {
                            Some(h) => {
                                let ver = v.split(HOME_SEP).next().unwrap_or(v.as_str());
                                format!("{ver}{HOME_SEP}{} · {keys} keys", h.display())
                            }
                            None if v.contains(HOME_SEP) => format!("{v} · {keys} keys"),
                            None => {
                                let home = std::env::var("GNUPGHOME")
                                    .ok()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| "~/.gnupg".into());
                                format!("{v}{HOME_SEP}{home} · {keys} keys")
                            }
                        },
                        Err(_) => "gpg not available".into(),
                    };
                    ui.colored_label(theme::muted(dark), text);
                });
            });
        });
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_about;
        let dark = self.settings.dark;
        egui::Window::new("About OpenPGP Manager")
            .open(&mut open)
            .collapsible(false)
            .default_size([560.0, 520.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.heading(format!("OpenPGP Manager {VERSION}"));
                    ui.label(
                        "Desktop app for your GnuPG keyring: keys, encrypt, decrypt, sign, verify, keyservers, checksums and passwords.",
                    );
                    if let Ok(v) = &self.gpg_version {
                        ui.colored_label(theme::muted(dark), format!("Using {v}"));
                    }
                    ui.horizontal(|ui| {
                        ui.colored_label(theme::muted(dark), "© 2026 UncleJS — Licensed under");
                        ui.hyperlink_to("AGPL-3.0-or-later", "https://www.gnu.org/licenses/agpl-3.0.txt");
                    });
                    ui.separator();
                    ui.label(RichText::new("What's new").strong().size(17.0));
                    for line in changelog::entries(changelog::RAW) {
                        match line {
                            Line::Version(v) => {
                                ui.add_space(8.0);
                                ui.label(RichText::new(v).strong().size(15.0).color(theme::accent(dark)));
                            }
                            Line::Section(s) => {
                                ui.add_space(2.0);
                                ui.label(RichText::new(s).strong());
                            }
                            Line::Bullet(b) => {
                                ui.add(egui::Label::new(format!("• {b}")).wrap());
                            }
                            Line::Text(t) => {
                                ui.add(egui::Label::new(t).wrap());
                            }
                        }
                    }
                });
            });
        self.show_about = open;
    }

    fn notices_ui(&mut self, ui: &mut egui::Ui) {
        if self.notices.is_empty() {
            return;
        }
        let dark = self.settings.dark;
        let mut remove = None;
        for (i, n) in self.notices.iter().enumerate() {
            let (color, text) = match n {
                Notice::Info(t, _) => (theme::good(dark), t.as_str()),
                Notice::Error(t) => (theme::bad(dark), t.as_str()),
            };
            egui::Frame::group(ui.style())
                .stroke(egui::Stroke::new(1.0_f32, color))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                            if ui.small_button("✖").on_hover_text("Dismiss").clicked() {
                                remove = Some(i);
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Min), |ui| {
                                ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
                            });
                        });
                    });
                });
        }
        if let Some(i) = remove {
            self.notices.remove(i);
        }
        ui.add_space(4.0);
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        self.passwords.poll();
        let tab_before = self.settings.tab;
        if self.notices.iter().any(|n| matches!(n, Notice::Info(..))) {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        self.top_bar(ctx);
        self.footer(ctx);
        if self.show_about {
            self.about_window(ctx);
        }

        let mut events = Vec::new();
        egui::CentralPanel::default().show(ctx, |ui| {
            self.notices_ui(ui);
            let mut env = Env {
                gpg: &self.gpg,
                keys: &self.keys,
                keys_loading: self.keys_task.is_some(),
                events: &mut events,
                ctx: ctx.clone(),
                now: time::now(),
            };
            // Keyserver and Keys jobs (imports, saves) finish on any tab.
            self.keyserver_tab.poll(&mut env);
            self.keys_tab.poll(&mut env);
            // A decrypt that finishes after its tab was left is discarded.
            self.decrypt.drop_stale_results();
            match self.settings.tab {
                // The Keys tab manages its own scroll areas (table + details).
                Tab::Keys => self.keys_tab.show(ui, &mut env),
                tab => {
                    egui::ScrollArea::vertical()
                        .id_salt("tab_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| match tab {
                            Tab::Encrypt => self.encrypt.show(ui, &mut env),
                            Tab::Decrypt => self.decrypt.show(ui, &mut env),
                            Tab::Sign => self.sign.show(ui, &mut env),
                            Tab::Verify => self.verify.show(ui, &mut env),
                            Tab::Checksums => self.checksums.show(ui, &mut env),
                            Tab::Passwords => self.passwords.show(ui, &mut env),
                            Tab::Keyserver => self.keyserver_tab.show(ui, &mut env),
                            Tab::Keys => {}
                        });
                }
            }
        });

        for e in events {
            match e {
                Event::RefreshKeys => self.refresh_keys(ctx),
                Event::Info(t) => self.notices.push(Notice::Info(t, Instant::now())),
                Event::Error(t) => self.notices.push(Notice::Error(t)),
                Event::OpenKeyserver(fpr) => {
                    self.settings.tab = Tab::Keyserver;
                    self.keyserver_tab.select_key(fpr);
                }
            }
        }
        // Keep the list short: drop the oldest info notices first, so unread
        // errors stay visible.
        while self.notices.len() > 5 {
            let i = self
                .notices
                .iter()
                .position(|n| matches!(n, Notice::Info(..)))
                .unwrap_or(0);
            self.notices.remove(i);
        }

        // Leaving a tab that shows secrets wipes them.
        if self.settings.tab != tab_before {
            match tab_before {
                Tab::Decrypt => self.decrypt.wipe_secrets(),
                Tab::Passwords => self.passwords.wipe_secrets(ctx),
                _ => {}
            }
        }
    }

    /// Kill gpg processes still running and remove temp/partial files:
    /// worker threads do not unwind when the process exits.
    /// (eframe 0.31 with its default `glow` feature has this signature.)
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        crate::gpg::shutdown_cleanup();
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        self.settings.keyserver = self.keyserver_tab.server.clone();
        eframe::set_value(storage, eframe::APP_KEY, &self.settings);
    }
}
