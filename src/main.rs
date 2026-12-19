// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

use openpgp_manager::app::App;
use openpgp_manager::changelog::VERSION;

fn main() -> eframe::Result<()> {
    if std::env::args().any(|a| a == "-h" || a == "--help") {
        println!(
            "openpgp-manager {}\n\n\
             Desktop app for your GnuPG keyring: manage keys, encrypt, decrypt, sign and verify,\n\
             search, fetch, publish and refresh keys on keyservers (incl. keys.openpgp.org),\n\
             file checksums, and password hashing, verification and derivation.\n\n\
             Options:\n  \
             -h, --help            show this help and exit\n\n\
             Environment:\n  \
             GNUPGHOME             use this GnuPG home instead of ~/.gnupg\n  \
             OPENPGP_MANAGER_GPG   path of the gpg binary (default: gpg)",
            VERSION
        );
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(format!("OpenPGP Manager {VERSION}"))
            .with_app_id("openpgp-manager")
            .with_inner_size([1150.0, 780.0])
            .with_min_inner_size([820.0, 540.0]),
        ..Default::default()
    };
    let r = eframe::run_native(
        "openpgp-manager",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    );
    // Also done in `App::on_exit`; repeated here in case the event loop
    // ended without calling it. Safe to call twice.
    openpgp_manager::gpg::shutdown_cleanup();
    r
}
