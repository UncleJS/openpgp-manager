// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! End-to-end tests against the real `gpg` binary in throwaway homes.
//! Skipped (with a note) when gpg is not installed.

use std::path::Path;
use std::process::Command;

use openpgp_manager::gpg::colons::KeyState;
use openpgp_manager::gpg::ops::{self, EncryptOptions, KeyAlgo, SignMode, Sink, Source};
use openpgp_manager::gpg::{Gpg, SigStatus, SigVerdict};
use openpgp_manager::time::{self, Expiry};
use tempfile::TempDir;

/// A temp GnuPG home whose agent is killed on drop.
struct Home {
    dir: TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::Builder::new().prefix("opm-gpg").tempdir().unwrap();
        std::fs::write(dir.path().join("gpg-agent.conf"), "allow-loopback-pinentry\n").unwrap();
        Self { dir }
    }
    fn gpg(&self) -> Gpg {
        Gpg::new()
            .with_homedir(self.dir.path())
            .with_extra_args(["--pinentry-mode", "loopback", "--passphrase", ""])
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.dir.path())
            .args(["--kill", "all"])
            .status();
    }
}

fn have_gpg() -> bool {
    let ok = Gpg::new().version().is_ok();
    if !ok {
        eprintln!("gpg not found, skipping integration test");
    }
    ok
}

#[test]
fn full_workflow() {
    if !have_gpg() {
        return;
    }
    let alice = Home::new();
    let g = alice.gpg();
    let year = Expiry::Seconds(365 * 86400);

    // Generate
    let uid = ops::build_uid("Alice Test", "alice@example.org", "").unwrap();
    let fpr = ops::generate(&g, &uid, KeyAlgo::Ed25519, year).expect("generate");
    assert_eq!(fpr.len(), 40);

    // List
    let keys = ops::list_keys(&g).unwrap();
    assert_eq!(keys.len(), 1);
    let k = &keys[0];
    assert_eq!(k.fingerprint, fpr);
    assert!(k.has_secret);
    assert!(k.can_encrypt() && k.can_sign());
    assert_eq!(k.state(time::now()), KeyState::Valid);
    assert_eq!(k.primary_uid(), "Alice Test <alice@example.org>");
    assert_eq!(k.subkeys.len(), 1);
    assert!(k.expires.is_some());

    // Export + import into a second home
    let armored = ops::export_public(&g, &fpr).unwrap();
    assert!(armored.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    let bob = Home::new();
    let gb = bob.gpg();
    let s = ops::import(&gb, armored.as_bytes()).unwrap();
    assert_eq!(s.imported, 1, "{}", s.describe());
    let bkeys = ops::list_keys(&gb).unwrap();
    assert_eq!(bkeys.len(), 1);
    assert!(!bkeys[0].has_secret);

    // Encrypt in bob's home: untrusted key fails, trust_always works.
    let plain = b"hello, secret world\n".to_vec();
    let mut opts = EncryptOptions {
        recipients: vec![fpr.clone()],
        armor: true,
        trust_always: false,
        sign_with: None,
    };
    assert!(ops::encrypt(&gb, &Source::Text(plain.clone()), &Sink::Memory, &opts).is_err());
    opts.trust_always = true;
    let enc = ops::encrypt(&gb, &Source::Text(plain.clone()), &Sink::Memory, &opts).unwrap();
    let ct = enc.data.unwrap();
    assert!(String::from_utf8_lossy(&ct).contains("BEGIN PGP MESSAGE"));

    // Decrypt in alice's home
    let dec = ops::decrypt(&g, &Source::Text(ct), &Sink::Memory).unwrap();
    assert_eq!(dec.data.unwrap(), plain);

    // Encrypt to self + sign, decrypt shows a good signature
    let opts_self = EncryptOptions {
        recipients: vec![fpr.clone()],
        armor: true,
        trust_always: false,
        sign_with: Some(fpr.clone()),
    };
    let enc = ops::encrypt(&g, &Source::Text(plain.clone()), &Sink::Memory, &opts_self).unwrap();
    let dec = ops::decrypt(&g, &Source::Text(enc.data.unwrap()), &Sink::Memory).unwrap();
    assert_eq!(dec.data.unwrap(), plain);
    assert!(dec.signatures.iter().any(|s| s.status == SigStatus::Good));

    // Clearsign + verify (in bob's home: signer known)
    let cs = ops::sign(&g, &Source::Text(plain.clone()), &Sink::Memory, &fpr, SignMode::Clearsign, true)
        .unwrap()
        .data
        .unwrap();
    let cs_text = String::from_utf8(cs).unwrap();
    assert!(cs_text.contains("BEGIN PGP SIGNED MESSAGE"));
    let v = ops::verify(&gb, &Source::Text(cs_text.clone().into_bytes()), None).unwrap();
    assert_eq!(v.signed_data.as_deref(), Some(plain.as_slice()));
    let sigs = v.signatures;
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].status, SigStatus::Good);
    assert_eq!(sigs[0].fingerprint, fpr);
    // Bob imported Alice's key but never certified it: good, not verified.
    assert_eq!(sigs[0].verdict(), SigVerdict::Warning, "{:?}", sigs[0].trust);
    assert!(sigs[0].title().contains("not verified"), "{}", sigs[0].title());
    // In Alice's own home the key is ultimately trusted: plain good.
    let own = ops::verify(&g, &Source::Text(cs_text.clone().into_bytes()), None).unwrap();
    assert_eq!(own.signatures[0].verdict(), SigVerdict::Good);

    let tampered = cs_text.replace("hello", "jello");
    let sigs = ops::verify(&gb, &Source::Text(tampered.into_bytes()), None).unwrap().signatures;
    assert_eq!(sigs[0].status, SigStatus::Bad);

    // Text before the armor is not covered by the signature and must not be
    // reported as signed content.
    let mixed = format!("PAY BOB\n{cs_text}");
    let v = ops::verify(&gb, &Source::Text(mixed.into_bytes()), None).unwrap();
    assert_eq!(v.signatures[0].status, SigStatus::Good);
    assert_eq!(v.signed_data.as_deref(), Some(plain.as_slice()));

    // Missing key: verify in a fresh home
    let carol = Home::new();
    let sigs = ops::verify(&carol.gpg(), &Source::Text(cs_text.into_bytes()), None).unwrap().signatures;
    assert_eq!(sigs[0].status, SigStatus::MissingKey);

    // Detached file signature
    let data = alice.path().join("data.bin");
    std::fs::write(&data, b"file contents\x00\x01\x02").unwrap();
    let sig = alice.path().join("data.bin.sig");
    let r = ops::sign(
        &g,
        &Source::File(data.clone()),
        &Sink::File(sig.clone()),
        &fpr,
        SignMode::Detached,
        false,
    )
    .unwrap();
    assert_eq!(r.written.as_deref(), Some(sig.as_path()));
    let sigs = ops::verify(&g, &Source::File(sig.clone()), Some(&data)).unwrap().signatures;
    assert_eq!(sigs[0].status, SigStatus::Good);
    std::fs::write(&data, b"file contents changed").unwrap();
    let sigs = ops::verify(&g, &Source::File(sig.clone()), Some(&data)).unwrap().signatures;
    assert_eq!(sigs[0].status, SigStatus::Bad);
    // A detached signature without its data file is an error, not a guess.
    let err = ops::verify(&g, &Source::File(sig), None).unwrap_err();
    assert!(err.contains("detached"), "{err}");

    // File encrypt/decrypt round trip
    let src = alice.path().join("plain.txt");
    let enc_path = alice.path().join("plain.txt.gpg");
    let out_path = alice.path().join("plain.out");
    std::fs::write(&src, &plain).unwrap();
    let opts_file = EncryptOptions {
        recipients: vec![fpr.clone()],
        armor: false,
        trust_always: false,
        sign_with: None,
    };
    ops::encrypt(&g, &Source::File(src), &Sink::File(enc_path.clone()), &opts_file).unwrap();
    let r = ops::decrypt(&g, &Source::File(enc_path), &Sink::File(out_path.clone())).unwrap();
    assert!(r.was_encrypted);
    assert_eq!(std::fs::read(out_path).unwrap(), plain);
    assert_no_part_files(alice.path());

    // "Decrypting" a signed-only message works but is flagged.
    let inline = ops::sign(&g, &Source::Text(plain.clone()), &Sink::Memory, &fpr, SignMode::Inline, true)
        .unwrap()
        .data
        .unwrap();
    let r = ops::decrypt(&g, &Source::Text(inline), &Sink::Memory).unwrap();
    assert!(!r.was_encrypted);
    assert_eq!(r.data.unwrap(), plain);

    // Delete
    ops::delete(&gb, &fpr, false).unwrap();
    assert!(ops::list_keys(&gb).unwrap().is_empty());
    ops::delete(&g, &fpr, true).unwrap();
    assert!(ops::list_keys(&g).unwrap().is_empty());
}

/// No `.part` temp files may be left behind in `dir`.
fn assert_no_part_files(dir: &Path) {
    let parts: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".part"))
        .collect();
    assert!(parts.is_empty(), "left-over temp files: {parts:?}");
}

#[test]
fn tampered_message_is_refused() {
    if !have_gpg() {
        return;
    }
    let home = Home::new();
    let g = home.gpg();
    let uid = ops::build_uid("Tamper Test", "tamper@example.org", "").unwrap();
    let fpr = ops::generate(&g, &uid, KeyAlgo::Ed25519, Expiry::Seconds(86400)).unwrap();

    let plain = b"pay 10 EUR to alice\n".repeat(50);
    let opts = EncryptOptions {
        recipients: vec![fpr.clone()],
        armor: false,
        trust_always: false,
        sign_with: Some(fpr.clone()),
    };
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("plain.txt");
    let enc = work.path().join("msg.gpg");
    std::fs::write(&src, &plain).unwrap();
    ops::encrypt(&g, &Source::File(src), &Sink::File(enc.clone()), &opts).unwrap();

    // Untouched: decrypts, signature good.
    let ok = ops::decrypt(&g, &Source::File(enc.clone()), &Sink::Memory).unwrap();
    assert!(ok.was_encrypted);
    assert_eq!(ok.data.unwrap(), plain);

    // Flip one byte near the end (integrity tag / MDC area).
    let mut bytes = std::fs::read(&enc).unwrap();
    let i = bytes.len() - 5;
    bytes[i] ^= 0x01;
    let bad = work.path().join("bad.gpg");
    std::fs::write(&bad, &bytes).unwrap();

    // Into memory: error, no data.
    assert!(ops::decrypt(&g, &Source::File(bad.clone()), &Sink::Memory).is_err());

    // Into a new file: error, nothing written.
    let out = work.path().join("out.txt");
    assert!(ops::decrypt(&g, &Source::File(bad.clone()), &Sink::File(out.clone())).is_err());
    assert!(!out.exists(), "partial plaintext was written");
    assert_no_part_files(work.path());

    // Into an existing file: error, the original content survives.
    let existing = work.path().join("existing.txt");
    std::fs::write(&existing, b"ORIGINAL").unwrap();
    assert!(ops::decrypt(&g, &Source::File(bad), &Sink::File(existing.clone())).is_err());
    assert_eq!(std::fs::read(&existing).unwrap(), b"ORIGINAL");
    assert_no_part_files(work.path());
}

#[test]
fn offline_primary_key_with_secret_subkeys() {
    if !have_gpg() {
        return;
    }
    let master = Home::new();
    let g = master.gpg();
    let uid = ops::build_uid("Offline Test", "offline@example.org", "").unwrap();
    let fpr = ops::generate(&g, &uid, KeyAlgo::Ed25519, Expiry::Seconds(365 * 86400)).unwrap();
    // Add a signing subkey, then export only the secret subkeys.
    g.run(["--quick-add-key", fpr.as_str(), "ed25519", "sign", "1y"], None)
        .unwrap()
        .ok_or("add signing subkey")
        .unwrap();
    let export = g
        .run(["--armor", "--export-secret-subkeys", "--", fpr.as_str()], None)
        .unwrap()
        .ok_or("export secret subkeys")
        .unwrap();
    assert!(!export.stdout.is_empty());

    let laptop = Home::new();
    let gl = laptop.gpg();
    ops::import(&gl, &export.stdout).unwrap();
    let keys = ops::list_keys(&gl).unwrap();
    assert_eq!(keys.len(), 1);
    let k = &keys[0];
    assert_eq!(k.fingerprint, fpr);
    assert!(k.has_secret, "secret subkeys count as a secret key");
    assert!(!k.primary_has_secret, "primary is a stub (sec#)");
    assert!(k.subkeys.iter().any(|s| s.has_secret));
    assert!(k.can_sign(), "a secret signing subkey is present");

    // Signing really works with the subkey.
    let signed = ops::sign(
        &gl,
        &Source::Text(b"from the laptop\n".to_vec()),
        &Sink::Memory,
        &fpr,
        SignMode::Clearsign,
        true,
    )
    .unwrap();
    assert!(String::from_utf8_lossy(&signed.data.unwrap()).contains("BEGIN PGP SIGNATURE"));

    // Delete uses the secret mode, which removes the key completely.
    ops::delete(&gl, &fpr, k.has_secret).unwrap();
    assert!(ops::list_keys(&gl).unwrap().is_empty());
}

#[test]
fn extend_expired_key() {
    if !have_gpg() {
        return;
    }
    let home = Home::new();
    // Create the key "in 2020" with a one-day lifetime: it is expired now.
    let old = Gpg::new()
        .with_homedir(home.path())
        .with_extra_args([
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--faked-system-time",
            "20200101T000000!",
        ]);
    let uid = ops::build_uid("Old Key", "old@example.org", "").unwrap();
    let fpr = ops::generate(&old, &uid, KeyAlgo::Ed25519, Expiry::Seconds(86400)).unwrap();

    let g = home.gpg();
    let now = time::now();
    let k = ops::list_keys(&g).unwrap().remove(0);
    assert_eq!(k.state(now), KeyState::Expired);
    assert!(!k.is_usable(now));
    let subs = k.renewable_subkeys();
    assert_eq!(subs.len(), 1);
    assert_eq!(k.subkeys[0].state(now), KeyState::Expired);

    ops::set_expiry(&g, &fpr, &subs, Expiry::Seconds(2 * 365 * 86400)).unwrap();
    let k = ops::list_keys(&g).unwrap().remove(0);
    assert_eq!(k.state(now), KeyState::Valid, "primary should be valid again");
    assert_eq!(k.subkeys[0].state(now), KeyState::Valid, "subkey should be valid again");
    assert!(k.expires.unwrap() > now + 365 * 86400);

    // Set to never
    ops::set_expiry(&g, &fpr, &k.renewable_subkeys(), Expiry::Never).unwrap();
    let k = ops::list_keys(&g).unwrap().remove(0);
    assert_eq!(k.expires, None);
    assert_eq!(k.subkeys[0].expires, None);
}

#[test]
fn import_garbage_fails() {
    if !have_gpg() {
        return;
    }
    let home = Home::new();
    assert!(ops::import(&home.gpg(), b"not a key").is_err());
}
