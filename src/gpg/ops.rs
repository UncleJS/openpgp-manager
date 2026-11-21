// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! High-level keyring and crypto operations built on [`Gpg::run`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::colons::{self, Key};
use super::status::{self, ImportSummary, SigInfo};
use super::{Gpg, GpgOutput};
use crate::time::Expiry;

/// Where an operation reads its input from.
#[derive(Clone, Debug)]
pub enum Source {
    Text(Vec<u8>),
    File(PathBuf),
}

/// Where an operation writes its output to.
#[derive(Clone, Debug)]
pub enum Sink {
    Memory,
    File(PathBuf),
}

/// Result of encrypt/decrypt/sign.
#[derive(Clone, Debug, Default)]
pub struct OpResult {
    /// Output data when the sink was [`Sink::Memory`].
    pub data: Option<Vec<u8>>,
    /// Output file when the sink was [`Sink::File`].
    pub written: Option<PathBuf>,
    /// Signatures found while decrypting.
    pub signatures: Vec<SigInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KeyAlgo {
    Ed25519,
    Rsa3072,
    Rsa4096,
}

impl KeyAlgo {
    pub const ALL: [KeyAlgo; 3] = [KeyAlgo::Ed25519, KeyAlgo::Rsa3072, KeyAlgo::Rsa4096];

    pub fn label(self) -> &'static str {
        match self {
            KeyAlgo::Ed25519 => "Ed25519 + Cv25519 (recommended)",
            KeyAlgo::Rsa3072 => "RSA 3072",
            KeyAlgo::Rsa4096 => "RSA 4096",
        }
    }

    fn primary(self) -> &'static str {
        match self {
            KeyAlgo::Ed25519 => "ed25519",
            KeyAlgo::Rsa3072 => "rsa3072",
            KeyAlgo::Rsa4096 => "rsa4096",
        }
    }

    fn encryption_subkey(self) -> &'static str {
        match self {
            KeyAlgo::Ed25519 => "cv25519",
            KeyAlgo::Rsa3072 => "rsa3072",
            KeyAlgo::Rsa4096 => "rsa4096",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SignMode {
    /// Readable text with an ASCII signature block around it.
    Clearsign,
    /// Signature in a separate file.
    Detached,
    /// Signature and data packed together in one OpenPGP message.
    Inline,
}

impl SignMode {
    pub fn label(self) -> &'static str {
        match self {
            SignMode::Clearsign => "Clearsigned (readable text)",
            SignMode::Detached => "Detached signature file",
            SignMode::Inline => "Inline (signed OpenPGP message)",
        }
    }
}

/// Options for [`encrypt`].
#[derive(Clone, Debug, Default)]
pub struct EncryptOptions {
    pub recipients: Vec<String>,
    pub armor: bool,
    /// `--trust-model always`: accept recipients whose keys are not certified.
    pub trust_always: bool,
    /// Also sign with this key.
    pub sign_with: Option<String>,
}

fn os(s: impl Into<OsString>) -> OsString {
    s.into()
}

/// Run one gpg command with the given input and output.
fn run_io(
    gpg: &Gpg,
    mut opts: Vec<OsString>,
    commands: &[&str],
    mut positional: Vec<OsString>,
    source: &Source,
    sink: &Sink,
) -> Result<GpgOutput, String> {
    if let Sink::File(p) = sink {
        opts.push(os("--yes"));
        opts.push(os("--output"));
        opts.push(p.as_os_str().to_os_string());
    }
    let mut args = opts;
    args.extend(commands.iter().map(os));
    let stdin = match source {
        Source::Text(t) => Some(t.as_slice()),
        Source::File(p) => {
            positional.push(p.as_os_str().to_os_string());
            None
        }
    };
    if !positional.is_empty() {
        args.push(os("--"));
        args.extend(positional);
    }
    gpg.run(args, stdin)
}

fn finish(out: GpgOutput, sink: &Sink) -> OpResult {
    let signatures = status::signatures(&out.status);
    match sink {
        Sink::Memory => OpResult {
            data: Some(out.stdout),
            written: None,
            signatures,
        },
        Sink::File(p) => OpResult {
            data: None,
            written: Some(p.clone()),
            signatures,
        },
    }
}

/// List all public keys, marking those with a secret key.
pub fn list_keys(gpg: &Gpg) -> Result<Vec<Key>, String> {
    let base = ["--with-colons", "--fixed-list-mode", "--with-subkey-fingerprint"];
    let public = gpg
        .run(base.iter().chain(["--list-keys"].iter()), None)?
        .ok_or("Could not list public keys.")?;
    let secret = gpg
        .run(base.iter().chain(["--list-secret-keys"].iter()), None)?
        .ok_or("Could not list secret keys.")?;
    let public = colons::parse(&String::from_utf8_lossy(&public.stdout));
    let secret = colons::parse(&String::from_utf8_lossy(&secret.stdout));
    Ok(colons::merge_secret(public, &secret))
}

/// Build `Name (Comment) <email>`.
pub fn build_uid(name: &str, email: &str, comment: &str) -> Result<String, String> {
    let (name, email, comment) = (name.trim(), email.trim(), comment.trim());
    if name.is_empty() && email.is_empty() {
        return Err("Enter a name or an email address.".into());
    }
    if !email.is_empty() && (!email.contains('@') || email.contains(['<', '>', ' '])) {
        return Err(format!("'{email}' does not look like an email address."));
    }
    if name.starts_with('-') || (name.is_empty() && email.starts_with('-')) {
        return Err("The name must not start with '-'.".into());
    }
    if name.contains(['<', '>', '(', ')']) || comment.contains(['(', ')', '<', '>']) {
        return Err("Name and comment must not contain < > ( ).".into());
    }
    let mut uid = name.to_string();
    if !comment.is_empty() {
        if !uid.is_empty() {
            uid.push(' ');
        }
        uid.push_str(&format!("({comment})"));
    }
    if !email.is_empty() {
        if !uid.is_empty() {
            uid.push(' ');
        }
        uid.push_str(&format!("<{email}>"));
    }
    Ok(uid)
}

/// Generate a new key pair: a certify/sign primary key plus an encryption
/// subkey. gpg-agent asks for the new passphrase. Returns the fingerprint.
pub fn generate(gpg: &Gpg, uid: &str, algo: KeyAlgo, expiry: Expiry) -> Result<String, String> {
    let exp = expiry.to_gpg();
    let out = gpg
        .run(
            ["--quick-generate-key", "--", uid, algo.primary(), "cert,sign", &exp],
            None,
        )?
        .ok_or("Key generation failed.")?;
    let fpr = out
        .first_status("KEY_CREATED")
        .and_then(|s| s.arg(1))
        .map(str::to_string)
        .ok_or_else(|| out.error("gpg did not report the new key."))?;

    gpg.run(
        ["--quick-add-key", &fpr, algo.encryption_subkey(), "encr", &exp],
        None,
    )?
    .ok_or("The primary key was created, but adding the encryption subkey failed. Delete the incomplete key in the Keys tab before trying again.")?;
    Ok(fpr)
}

/// Import keys from armored or binary data.
pub fn import(gpg: &Gpg, data: &[u8]) -> Result<ImportSummary, String> {
    let out = gpg.run(["--import", "--import-options", "import-show"], Some(data))?;
    let summary = ImportSummary::from_status(&out.status);
    match summary {
        Some(s) if out.success || s.imported + s.unchanged + s.secret_imported > 0 => Ok(s),
        _ => Err(out.error("Import failed.")),
    }
}

/// ASCII-armored public key.
pub fn export_public(gpg: &Gpg, fingerprint: &str) -> Result<String, String> {
    let out = gpg
        .run(["--armor", "--export", "--", fingerprint], None)?
        .ok_or("Export failed.")?;
    if out.stdout.is_empty() {
        return Err(format!("No public key found for {fingerprint}."));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn keyserver_args(server: &str) -> Vec<String> {
    let s = server.trim();
    if s.is_empty() {
        Vec::new()
    } else {
        vec!["--keyserver".into(), s.into()]
    }
}

/// Search a keyserver. `server` empty means GnuPG's configured default.
/// No match is an empty list, not an error.
pub fn search_keys(
    gpg: &Gpg,
    server: &str,
    query: &str,
) -> Result<Vec<crate::keyserver::SearchHit>, String> {
    let q = crate::keyserver::normalize_query(query);
    if q.is_empty() {
        return Err("Enter a name, email address, fingerprint or key ID.".into());
    }
    let mut args = vec!["--with-colons".to_string()];
    args.extend(keyserver_args(server));
    args.extend(["--search-keys".into(), "--".into(), q]);
    let out = gpg.run(&args, None)?;
    let hits = crate::keyserver::parse_search(&String::from_utf8_lossy(&out.stdout));
    if out.success || !hits.is_empty() {
        return Ok(hits);
    }
    if search_found_nothing(&out) {
        return Ok(Vec::new());
    }
    Err(out.error("Keyserver search failed."))
}

/// gpg reports "no match" for a search as a failure. Recognise it by the
/// ERROR/FAILURE status code (GPG_ERR_NO_DATA = 58, GPG_ERR_NOT_FOUND = 27;
/// the low 16 bits are the code, the high bits the error source), or by
/// gpg's exact wording, so network errors are not shown as "no keys found".
fn search_found_nothing(out: &super::GpgOutput) -> bool {
    let by_status = out.status.iter().any(|l| {
        matches!(l.keyword.as_str(), "ERROR" | "FAILURE")
            && l.args.last().and_then(|c| c.parse::<u32>().ok()).is_some_and(|c| matches!(c & 0xFFFF, 27 | 58))
    });
    let m = out.messages.to_ascii_lowercase();
    by_status || m.contains("not found on keyserver") || m.contains("searching keyserver: no data")
}

/// Turn the result of a recv/refresh run into a summary, or an error that
/// still says what was imported when only some keys failed.
fn keyserver_import_result(out: &super::GpgOutput, what: &str) -> Result<ImportSummary, String> {
    match (ImportSummary::from_status(&out.status), out.success) {
        (Some(s), true) => Ok(s),
        (None, true) => Ok(ImportSummary::default()),
        (Some(s), false) if s.processed > 0 => Err(format!(
            "{} Partly done: {}.",
            out.error(what),
            s.describe()
        )),
        _ => Err(out.error(what)),
    }
}

/// Import keys by fingerprint or key ID from a keyserver.
pub fn recv_keys(gpg: &Gpg, server: &str, ids: &[String]) -> Result<ImportSummary, String> {
    if ids.is_empty() {
        return Err("No key selected.".into());
    }
    let mut args = keyserver_args(server);
    args.extend(["--recv-keys".into(), "--".into()]);
    args.extend(ids.iter().cloned());
    let out = gpg.run(&args, None)?;
    if out.success && ImportSummary::from_status(&out.status).is_none() {
        return Err(out.error("The keyserver returned no key."));
    }
    keyserver_import_result(&out, "Fetching keys from the keyserver failed.")
}

/// Update keys from a keyserver (new expiry, user IDs, revocations).
/// An empty `fingerprints` refreshes the whole keyring.
pub fn refresh_keys(
    gpg: &Gpg,
    server: &str,
    fingerprints: &[String],
) -> Result<ImportSummary, String> {
    let mut args = keyserver_args(server);
    args.extend(["--refresh-keys".into(), "--".into()]);
    args.extend(fingerprints.iter().cloned());
    let out = gpg.run(&args, None)?;
    keyserver_import_result(&out, "Refreshing keys from the keyserver failed.")
}

/// Upload a public key with `gpg --send-keys`.
pub fn send_key(gpg: &Gpg, server: &str, fingerprint: &str) -> Result<(), String> {
    let mut args = keyserver_args(server);
    args.extend(["--send-keys".into(), "--".into(), fingerprint.into()]);
    gpg.run(&args, None)?.ok_or("Sending the key to the keyserver failed.")?;
    Ok(())
}

/// Set the expiry of the primary key and, if `subkeys` is non-empty, of
/// those subkeys too (expired subkeys must be named explicitly; gpg's `*`
/// skips them).
pub fn set_expiry(
    gpg: &Gpg,
    fingerprint: &str,
    subkeys: &[String],
    expiry: Expiry,
) -> Result<(), String> {
    let exp = expiry.to_gpg();
    gpg.run(["--quick-set-expire", fingerprint, &exp], None)?
        .ok_or("Could not change the key's expiry date.")?;
    if !subkeys.is_empty() {
        let mut args = vec!["--quick-set-expire", fingerprint, &exp];
        args.extend(subkeys.iter().map(String::as_str));
        gpg.run(args, None)?
            .ok_or("The primary key was updated, but changing the subkeys' expiry failed.")?;
    }
    Ok(())
}

/// Delete a key. If it has a secret part, that is deleted as well.
pub fn delete(gpg: &Gpg, fingerprint: &str, has_secret: bool) -> Result<(), String> {
    let cmd = if has_secret {
        "--delete-secret-and-public-key"
    } else {
        "--delete-keys"
    };
    gpg.run(["--yes", cmd, "--", fingerprint], None)?
        .ok_or("Deleting the key failed.")?;
    Ok(())
}

pub fn encrypt(
    gpg: &Gpg,
    source: &Source,
    sink: &Sink,
    opts: &EncryptOptions,
) -> Result<OpResult, String> {
    if opts.recipients.is_empty() {
        return Err("Choose at least one recipient.".into());
    }
    let mut o = Vec::new();
    for r in &opts.recipients {
        o.push(os("--recipient"));
        o.push(os(r));
    }
    if opts.armor || matches!(sink, Sink::Memory) {
        o.push(os("--armor"));
    }
    if opts.trust_always {
        o.push(os("--trust-model"));
        o.push(os("always"));
    }
    let mut cmds = vec!["--encrypt"];
    if let Some(s) = &opts.sign_with {
        o.push(os("--local-user"));
        o.push(os(s));
        cmds.push("--sign");
    }
    let out = run_io(gpg, o, &cmds, vec![], source, sink)?.ok_or("Encryption failed.")?;
    Ok(finish(out, sink))
}

pub fn decrypt(gpg: &Gpg, source: &Source, sink: &Sink) -> Result<OpResult, String> {
    let out = run_io(gpg, vec![], &["--decrypt"], vec![], source, sink)?;
    // A bad signature on a decrypted message makes gpg exit non-zero but
    // still yields data; report it together with the signature result.
    if !out.success
        && !out.has_status("DECRYPTION_OKAY")
        && status::signatures(&out.status).is_empty()
    {
        return Err(out.error("Decryption failed."));
    }
    Ok(finish(out, sink))
}

pub fn sign(
    gpg: &Gpg,
    source: &Source,
    sink: &Sink,
    signer: &str,
    mode: SignMode,
    armor: bool,
) -> Result<OpResult, String> {
    let mut o = vec![os("--local-user"), os(signer)];
    let cmd = match mode {
        SignMode::Clearsign => "--clearsign",
        SignMode::Detached => "--detach-sign",
        SignMode::Inline => "--sign",
    };
    if mode != SignMode::Clearsign && (armor || matches!(sink, Sink::Memory)) {
        o.push(os("--armor"));
    }
    let out = run_io(gpg, o, &[cmd], vec![], source, sink)?.ok_or("Signing failed.")?;
    Ok(finish(out, sink))
}

/// Result of a verification.
#[derive(Debug)]
pub struct Verified {
    pub signatures: Vec<SigInfo>,
    /// For clearsigned/inline input: exactly the content the signature covers.
    pub signed_data: Option<Vec<u8>>,
}

/// Verify a clearsigned or inline-signed message (text or file), or a
/// detached signature when `data_file` is given.
pub fn verify(
    gpg: &Gpg,
    signature: &Source,
    data_file: Option<&Path>,
) -> Result<Verified, String> {
    let mut positional = Vec::new();
    let out = match (signature, data_file) {
        (Source::File(sig), Some(data)) => {
            positional.push(sig.as_os_str().to_os_string());
            positional.push(data.as_os_str().to_os_string());
            let mut args = vec![os("--verify"), os("--")];
            args.extend(positional);
            gpg.run(args, None)?
        }
        (Source::Text(sig), Some(data)) => {
            // Detached signature pasted as text: gpg reads it from stdin ("-").
            let args = vec![
                os("--verify"),
                os("--"),
                os("-"),
                data.as_os_str().to_os_string(),
            ];
            gpg.run(args, Some(sig))?
        }
        // `--output -` makes gpg print exactly the signed content, so the UI
        // can show what the signature covers (text outside the armor is not).
        (src, None) => run_io(
            gpg,
            vec![os("--output"), os("-")],
            &["--verify"],
            vec![],
            src,
            &Sink::Memory,
        )?,
    };
    let signatures = status::signatures(&out.status);
    if signatures.is_empty() {
        return Err(out.error("No signature could be verified."));
    }
    let signed_data = (data_file.is_none() && !out.stdout.is_empty()).then_some(out.stdout);
    Ok(Verified {
        signatures,
        signed_data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_option_like_uids() {
        assert!(build_uid("-o x", "a@b.c", "").is_err());
        assert!(build_uid("", "-x@b.c", "").is_err());
    }

    #[test]
    fn builds_uids() {
        assert_eq!(
            build_uid("Alice", "alice@example.org", "").unwrap(),
            "Alice <alice@example.org>"
        );
        assert_eq!(
            build_uid(" Alice ", "a@b.c", "work").unwrap(),
            "Alice (work) <a@b.c>"
        );
        assert_eq!(build_uid("", "a@b.c", "").unwrap(), "<a@b.c>");
        assert!(build_uid("", "", "").is_err());
        assert!(build_uid("A", "nope", "").is_err());
        assert!(build_uid("A <x>", "a@b.c", "").is_err());
    }
}
