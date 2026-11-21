// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

use openpgp_manager::app::App;

fn main() -> eframe::Result<()> {
    if std::env::args().any(|a| a == "-h" || a == "--help") {
        println!(
            "openpgp-manager {}\n\n\
             Desktop app for your GnuPG keyring: keys, encrypt, decrypt, sign, verify, checksums.\n\n\
             Environment:\n  \
             GNUPGHOME             use this GnuPG home instead of ~/.gnupg\n  \
             OPENPGP_MANAGER_GPG   path of the gpg binary (default: gpg)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("OpenPGP Manager")
            .with_app_id("openpgp-manager")
            .with_inner_size([1150.0, 780.0])
            .with_min_inner_size([820.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "openpgp-manager",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
