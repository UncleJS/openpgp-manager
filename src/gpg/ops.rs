// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! High-level keyring and crypto operations built on [`Gpg::run`].

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::colons::{self, Key};
use super::status::{self, ImportSummary, SigInfo, SigStatus};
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
    /// For [`decrypt`]: the input really was encrypted (gpg reported
    /// `DECRYPTION_OKAY`). `false` means it was only signed or plain
    /// OpenPGP data, so no confidentiality was involved.
    pub was_encrypted: bool,
}

/// Timeout for keyserver operations (search, receive, send).
pub const NETWORK_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout for refreshing keys, which may cover the whole keyring.
pub const REFRESH_TIMEOUT: Duration = Duration::from_secs(600);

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

/// A temporary output file next to the final destination. gpg writes
/// here; [`PartFile::commit`] renames it onto the destination. If it is
/// dropped without a commit (any failure), the temp file is deleted, so a
/// failed run never leaves partial output or clobbers an existing file.
///
/// `private` output (decrypted plaintext) is created 0600. Other output is
/// created 0644 (masked by the umask); when it replaces an existing file,
/// that file's permission bits are kept.
#[derive(Debug)]
struct PartFile {
    tmp: PathBuf,
    dest: PathBuf,
    private: bool,
    committed: bool,
    /// Lets [`super::shutdown_cleanup`] remove the temp file at app exit.
    _reg: super::Registration,
}

/// Longest file name most file systems accept, in bytes.
const MAX_NAME: usize = 255;
/// Bytes the temp name adds around the destination name: `.` + `.` +
/// 12 hex digits + `.part`.
const PART_EXTRA: usize = 1 + 1 + 12 + 5;

/// `name` cut to at most `max` bytes, at a UTF-8 character boundary.
#[cfg(unix)]
fn truncate_name(name: &OsStr, max: usize) -> OsString {
    use std::os::unix::ffi::OsStrExt;
    let b = name.as_bytes();
    if b.len() <= max {
        return name.to_os_string();
    }
    let mut end = max;
    // Step back over UTF-8 continuation bytes (0b10xx_xxxx).
    while end > 0 && b[end] & 0xC0 == 0x80 {
        end -= 1;
    }
    OsStr::from_bytes(&b[..end]).to_os_string()
}

/// `name` cut to at most `max` bytes, at a UTF-8 character boundary.
#[cfg(not(unix))]
fn truncate_name(name: &OsStr, max: usize) -> OsString {
    let s = name.to_string_lossy();
    if s.len() <= max {
        return name.to_os_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    OsString::from(&s[..end])
}

impl PartFile {
    fn new(dest: &Path, private: bool) -> Result<Self, String> {
        let name = dest
            .file_name()
            .ok_or_else(|| format!("'{}' is not a file name.", dest.display()))?;
        let name = truncate_name(name, MAX_NAME - PART_EXTRA);
        let dir = dest
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if super::shutting_down() {
            return Err("The application is closing.".into());
        }
        for _ in 0..16 {
            let mut tmp_name = OsString::from(".");
            tmp_name.push(&name);
            tmp_name.push(format!(".{}.part", super::random_hex(6)?));
            let tmp = dir.join(tmp_name);
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // The umask still applies to the 0644.
                o.mode(if private { 0o600 } else { 0o644 });
            }
            match o.open(&tmp) {
                Ok(_) => {
                    let _reg = super::register_path(&tmp, false);
                    return Ok(Self {
                        tmp,
                        dest: dest.to_path_buf(),
                        private,
                        committed: false,
                        _reg,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "Cannot create a temporary file in {}: {e}",
                        dir.display()
                    ))
                }
            }
        }
        Err(format!("Cannot create a temporary file in {}.", dir.display()))
    }

    fn commit(mut self) -> Result<PathBuf, String> {
        // Replacing an existing file: keep its permission bits (not for
        // private output, which stays 0600).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let (false, Ok(meta)) = (self.private, std::fs::metadata(&self.dest)) {
                if meta.is_file() {
                    let mode = meta.permissions().mode() & 0o777;
                    let _ = std::fs::set_permissions(
                        &self.tmp,
                        std::fs::Permissions::from_mode(mode),
                    );
                }
            }
        }
        std::fs::rename(&self.tmp, &self.dest).map_err(|e| {
            format!("Could not write {}: {e}", self.dest.display())
        })?;
        self.committed = true;
        Ok(self.dest.clone())
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Run one gpg command with the given input and output. For a file sink
/// gpg writes to a [`PartFile`]; the caller commits it on success.
/// `private` output files (decrypted data) are created 0600.
fn run_io(
    gpg: &Gpg,
    mut opts: Vec<OsString>,
    commands: &[&str],
    mut positional: Vec<OsString>,
    source: &Source,
    sink: &Sink,
    private: bool,
) -> Result<(GpgOutput, Option<PartFile>), String> {
    let part = match sink {
        Sink::File(p) => {
            let part = PartFile::new(p, private)?;
            opts.push(os("--yes"));
            opts.push(os("--output"));
            opts.push(part.tmp.as_os_str().to_os_string());
            Some(part)
        }
        Sink::Memory => None,
    };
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
    let out = gpg.run(args, stdin)?;
    Ok((out, part))
}

/// Build the result of a successful run; moves file output into place.
fn finish(out: GpgOutput, part: Option<PartFile>) -> Result<OpResult, String> {
    let signatures = status::signatures(&out.status);
    let was_encrypted = out.has_status("DECRYPTION_OKAY");
    Ok(match part {
        None => OpResult {
            data: Some(out.stdout),
            written: None,
            signatures,
            was_encrypted,
        },
        Some(part) => OpResult {
            data: None,
            written: Some(part.commit()?),
            signatures,
            was_encrypted,
        },
    })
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
    let out = gpg.run_with(&args, None, Some(NETWORK_TIMEOUT))?;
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
    let out = gpg.run_with(&args, None, Some(NETWORK_TIMEOUT))?;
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
    let out = gpg.run_with(&args, None, Some(REFRESH_TIMEOUT))?;
    keyserver_import_result(&out, "Refreshing keys from the keyserver failed.")
}

/// Upload a public key with `gpg --send-keys`.
pub fn send_key(gpg: &Gpg, server: &str, fingerprint: &str) -> Result<(), String> {
    let mut args = keyserver_args(server);
    args.extend(["--send-keys".into(), "--".into(), fingerprint.into()]);
    gpg.run_with(&args, None, Some(NETWORK_TIMEOUT))?
        .ok_or("Sending the key to the keyserver failed.")?;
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

/// Delete a key. If it has a secret part, that is deleted as well. Pass
/// [`Key::has_secret`], which is also true for keys whose primary key is
/// offline (`sec#`) but which have secret subkeys.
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
    let (out, part) = run_io(gpg, o, &cmds, vec![], source, sink, false)?;
    finish(out.ok_or("Encryption failed.")?, part)
}

/// Decide whether a `--decrypt` run may hand out its plaintext.
///
/// - Integrity failures (`DECRYPTION_FAILED`, `BADMDC`) are always errors,
///   whatever signature status gpg also printed.
/// - A non-zero exit is refused when gpg reports a failure to write the
///   output (e.g. a full disk), since the output may be truncated.
/// - Otherwise a non-zero exit is accepted only when it is explained by a
///   signature that is not good, and:
///   - decryption itself succeeded (`DECRYPTION_OKAY`): any non-good
///     signature (bad, expired, revoked, missing key …) is shown with the
///     plaintext; or
///   - the input was not encrypted at all (no `BEGIN_DECRYPTION`, signed
///     only) and every non-good signature is only a warning (missing key,
///     expired signature or key). Bad signatures and revoked keys are refused.
/// - Exit 0 without `DECRYPTION_OKAY` is fine only if gpg never started
///   decrypting (input was signed/plain OpenPGP data, not encrypted).
fn check_decrypt(out: &GpgOutput) -> Result<(), String> {
    if out.has_status("DECRYPTION_FAILED") || out.has_status("BADMDC") {
        return Err(out.error("Decryption failed: the message is damaged or was modified."));
    }
    let okay = out.has_status("DECRYPTION_OKAY");
    if out.success {
        if !okay && out.has_status("BEGIN_DECRYPTION") {
            return Err(out.error("Decryption did not complete."));
        }
        return Ok(());
    }
    if output_write_failed(out) {
        return Err(out.error("Writing the decrypted output failed."));
    }
    let sigs = status::signatures(&out.status);
    let explained_by_sig = !sigs.is_empty() && sigs.iter().any(|s| !s.status.is_good());
    let signed_only = !okay
        && !out.has_status("BEGIN_DECRYPTION")
        && explained_by_sig
        && sigs.iter().all(|s| {
            matches!(
                s.status,
                SigStatus::Good
                    | SigStatus::MissingKey
                    | SigStatus::ExpiredSig
                    | SigStatus::ExpiredKey
            )
        });
    if (okay && explained_by_sig) || signed_only {
        Ok(())
    } else if okay {
        Err(out.error("Decryption failed."))
    } else if explained_by_sig {
        Err(out.error("The signature check failed."))
    } else {
        Err(out.error("Decryption failed."))
    }
}

/// gpg could not write the output (full disk, I/O error …). Only checked
/// on a non-zero exit. The status line is the one gpg writes when handling
/// the literal data fails; the stderr texts are matched in the C locale
/// (see [`Gpg`]'s environment). Signature failures do not produce either.
fn output_write_failed(out: &GpgOutput) -> bool {
    let status = out.status.iter().any(|s| {
        s.keyword == "ERROR" && s.arg(0).is_some_and(|a| a.starts_with("proc_pkt.plaintext"))
    });
    let m = out.messages.to_ascii_lowercase();
    status
        || [
            "error writing",
            "write error",
            "handle plaintext failed",
            "no space left",
        ]
        .iter()
        .any(|t| m.contains(t))
}

pub fn decrypt(gpg: &Gpg, source: &Source, sink: &Sink) -> Result<OpResult, String> {
    let (out, part) = run_io(gpg, vec![], &["--decrypt"], vec![], source, sink, true)?;
    // On error `part` is dropped here, which deletes the partial output.
    check_decrypt(&out)?;
    finish(out, part)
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
    let (out, part) = run_io(gpg, o, &[cmd], vec![], source, sink, false)?;
    finish(out.ok_or("Signing failed.")?, part)
}

/// Result of a verification.
#[derive(Debug)]
pub struct Verified {
    pub signatures: Vec<SigInfo>,
    /// For clearsigned/inline input: exactly the content the signature covers.
    pub signed_data: Option<Vec<u8>>,
}

/// Verify a clearsigned or inline-signed message (text or file), or a
/// detached signature when `data_file` is given. A detached signature
/// without `data_file` is an error: gpg would otherwise silently check it
/// against a neighbouring file with a similar name.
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
        (src, None) => {
            if sniff_detached(&source_head(src)) == Some(true) {
                return Err(DETACHED_NEEDS_DATA.into());
            }
            run_io(
                gpg,
                vec![os("--output"), os("-")],
                &["--verify"],
                vec![],
                src,
                &Sink::Memory,
                false,
            )?
            .0
        }
    };
    let signatures = status::signatures(&out.status);
    if data_file.is_none() && gpg_guessed_data_file(&out) {
        return Err(DETACHED_NEEDS_DATA.into());
    }
    if signatures.is_empty() {
        return Err(out.error("No signature could be verified."));
    }
    let signed_data = (data_file.is_none() && !out.stdout.is_empty()).then_some(out.stdout);
    Ok(Verified {
        signatures,
        signed_data,
    })
}

const DETACHED_NEEDS_DATA: &str = "This is a detached signature: choose the signed data file as \
     well, then verify again.";

/// The first 64 KiB of the input (empty if a file cannot be read; gpg
/// then reports the problem itself).
fn source_head(src: &Source) -> Vec<u8> {
    const N: usize = 64 * 1024;
    match src {
        Source::Text(t) => t[..t.len().min(N)].to_vec(),
        Source::File(p) => {
            use std::io::Read;
            let mut v = Vec::new();
            if let Ok(f) = std::fs::File::open(p) {
                let _ = f.take(N as u64).read_to_end(&mut v);
            }
            v
        }
    }
}

/// Is this OpenPGP data a detached signature? `None` = cannot tell.
/// Binary: the first packet is a signature (tag 2) rather than a one-pass
/// signature, compressed or literal packet. Armored: the first armor
/// header is `BEGIN PGP SIGNATURE` (clearsigned text starts with
/// `BEGIN PGP SIGNED MESSAGE`, inline messages with `BEGIN PGP MESSAGE`).
fn sniff_detached(head: &[u8]) -> Option<bool> {
    let tag = head.first().filter(|b| **b & 0x80 != 0).map(|&b| {
        if b & 0x40 != 0 {
            b & 0x3F
        } else {
            (b >> 2) & 0x0F
        }
    });
    if matches!(tag, Some(4 | 8 | 11)) {
        return Some(false);
    }
    for line in head.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end();
        if line.starts_with("-----BEGIN PGP ") {
            return Some(line == "-----BEGIN PGP SIGNATURE-----");
        }
    }
    match tag {
        Some(2) => Some(true),
        _ => None,
    }
}

/// gpg's own messages when it treats the input as a detached signature
/// and looks for (or fails to find) the data next to it.
fn gpg_guessed_data_file(out: &GpgOutput) -> bool {
    let m = out.messages.to_ascii_lowercase();
    m.contains("assuming signed data in") || m.contains("no signed data")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(success: bool, status: &str) -> GpgOutput {
        GpgOutput {
            success,
            code: Some(if success { 0 } else { 2 }),
            stdout: Vec::new(),
            messages: String::new(),
            status: status::parse_status(status),
        }
    }

    #[test]
    fn decrypt_integrity_failure_beats_signature() {
        // Tampered encrypted+signed message: a GOODSIG/BADSIG must not
        // make the plaintext acceptable.
        let o = out(
            false,
            "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] NEWSIG\n\
             [GNUPG:] GOODSIG 1122 Alice\n[GNUPG:] TRUST_ULTIMATE 0 pgp\n\
             [GNUPG:] DECRYPTION_FAILED\n[GNUPG:] END_DECRYPTION\n",
        );
        assert!(check_decrypt(&o).is_err());
        let o = out(
            false,
            "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1122 Alice\n[GNUPG:] BADMDC\n",
        );
        assert!(check_decrypt(&o).is_err());
        // Even exit 0 with BADMDC is refused.
        assert!(check_decrypt(&out(true, "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] BADMDC\n")).is_err());
    }

    #[test]
    fn decrypt_accepts_bad_signature_only_after_okay() {
        let ok_bad_sig = out(
            false,
            "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1122 Alice\n\
             [GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n[GNUPG:] END_DECRYPTION\n",
        );
        assert!(check_decrypt(&ok_bad_sig).is_ok());
        // Non-zero exit with only a good signature and no other reason: refuse.
        let unexplained = out(
            false,
            "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1122 Alice\n[GNUPG:] DECRYPTION_OKAY\n",
        );
        assert!(check_decrypt(&unexplained).is_err());
        // Failure without DECRYPTION_OKAY: refuse even with a signature.
        let no_okay = out(false, "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1122 Alice\n");
        assert!(check_decrypt(&no_okay).is_err());
        // Signed-only input, exit 0: fine, but not encrypted.
        let signed_only = out(true, "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1122 Alice\n");
        assert!(check_decrypt(&signed_only).is_ok());
        assert!(!finish(signed_only, None).unwrap().was_encrypted);
        // Started but never finished decrypting: refuse.
        assert!(check_decrypt(&out(true, "[GNUPG:] BEGIN_DECRYPTION\n")).is_err());
    }

    fn out_msg(status: &str, messages: &str) -> GpgOutput {
        GpgOutput {
            messages: messages.to_string(),
            ..out(false, status)
        }
    }

    const OKAY_BAD_SIG: &str = "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] NEWSIG\n\
         [GNUPG:] BADSIG 1122 Alice\n[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n\
         [GNUPG:] END_DECRYPTION\n";

    #[test]
    fn decrypt_refuses_write_errors() {
        // Sanity: without a write error this is accepted.
        assert!(check_decrypt(&out_msg(OKAY_BAD_SIG, "gpg: BAD signature from \"Alice\"\n")).is_ok());
        // ERROR status from handling the literal data.
        let status = format!("{OKAY_BAD_SIG}[GNUPG:] ERROR proc_pkt.plaintext 89 \n");
        assert!(check_decrypt(&out_msg(&status, "")).is_err());
        // stderr write errors (messages are in the C locale).
        for msg in [
            "gpg: error writing to '/x/.out.abc.part': No space left on device\n",
            "gpg: handle plaintext failed: No space left on device\n",
            "gpg: write error: Input/output error\n",
        ] {
            assert!(check_decrypt(&out_msg(OKAY_BAD_SIG, msg)).is_err(), "{msg}");
        }
        // FAILURE gpg-exit is on every non-zero exit and is not a write error.
        let status = format!("{OKAY_BAD_SIG}[GNUPG:] FAILURE gpg-exit 33554433\n");
        assert!(check_decrypt(&out_msg(&status, "")).is_ok());
    }

    #[test]
    fn decrypt_accepts_signed_only_with_warnings() {
        // Signed-only message from a key we don't have: gpg prints the
        // data and exits 2. Accepted (was_encrypted = false; the UI warns).
        let missing = out(
            false,
            "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 1122334455667788 22 8 00 1700000000 9 -\n\
             [GNUPG:] NO_PUBKEY 1122334455667788\n[GNUPG:] FAILURE gpg-exit 33554433\n",
        );
        assert!(check_decrypt(&missing).is_ok());
        assert!(!finish(missing, None).unwrap().was_encrypted);
        let expired_key = out(false, "[GNUPG:] NEWSIG\n[GNUPG:] EXPKEYSIG 1122 Alice\n");
        assert!(check_decrypt(&expired_key).is_ok());
        let expired_sig = out(false, "[GNUPG:] NEWSIG\n[GNUPG:] EXPSIG 1122 Alice\n");
        assert!(check_decrypt(&expired_sig).is_ok());
        // A good plus a missing-key signature: still fine.
        let mixed = out(
            false,
            "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1122 Alice\n\
             [GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 3344 22 8 00 1700000000 9 -\n",
        );
        assert!(check_decrypt(&mixed).is_ok());
        // Bad signature or revoked key: refused.
        assert!(check_decrypt(&out(false, "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1122 Alice\n")).is_err());
        assert!(check_decrypt(&out(false, "[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG 1122 Alice\n")).is_err());
        // Other ERRSIG reasons (e.g. unsupported algorithm): refused.
        let errsig = out(
            false,
            "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 1122 22 8 00 1700000000 4 -\n",
        );
        assert!(check_decrypt(&errsig).is_err());
        // A missing key does not excuse a failed decryption attempt.
        let started = out(
            false,
            "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] NEWSIG\n\
             [GNUPG:] ERRSIG 1122 22 8 00 1700000000 9 -\n",
        );
        assert!(check_decrypt(&started).is_err());
        // Missing key plus a write error: refused.
        let full = out_msg(
            "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 1122 22 8 00 1700000000 9 -\n",
            "gpg: error writing to 'out': No space left on device\n",
        );
        assert!(check_decrypt(&full).is_err());
    }

    #[test]
    fn part_file_name_fits() {
        let dir = tempfile::tempdir().unwrap();
        // 300 bytes, with a multi-byte character across the cut.
        let long = format!("{}é{}", "a".repeat(235), "b".repeat(63));
        assert_eq!(long.len(), 300);
        let dest = dir.path().join(&long);
        let part = PartFile::new(&dest, false).unwrap();
        let name = part.tmp.file_name().unwrap();
        assert!(name.len() <= MAX_NAME);
        let name = name.to_str().expect("cut at a char boundary");
        assert!(name.starts_with(&format!(".{}.", "a".repeat(235))));
        assert!(name.ends_with(".part"));
        assert_eq!(truncate_name(OsStr::new("short"), 10), OsString::from("short"));
    }

    #[cfg(unix)]
    #[test]
    fn part_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        // Private output is 0600, even when replacing a 0644 file.
        let dest = dir.path().join("plain.txt");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
        let part = PartFile::new(&dest, true).unwrap();
        assert_eq!(mode(&part.tmp), 0o600);
        part.commit().unwrap();
        assert_eq!(mode(&dest), 0o600);
        // Other output keeps the replaced file's mode.
        let dest = dir.path().join("msg.asc");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o640)).unwrap();
        PartFile::new(&dest, false).unwrap().commit().unwrap();
        assert_eq!(mode(&dest), 0o640);
        // New non-private output: 0644 minus the umask, so never more.
        let dest = dir.path().join("new.sig");
        PartFile::new(&dest, false).unwrap().commit().unwrap();
        assert_eq!(mode(&dest) & !0o644, 0);
        assert_ne!(mode(&dest) & 0o600, 0);
    }

    #[test]
    fn sniffs_detached_signatures() {
        assert_eq!(sniff_detached(b"-----BEGIN PGP SIGNATURE-----\n\niQ=="), Some(true));
        assert_eq!(
            sniff_detached(b"junk\r\n-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n"),
            Some(false)
        );
        assert_eq!(sniff_detached(b"-----BEGIN PGP MESSAGE-----\n"), Some(false));
        assert_eq!(sniff_detached(&[0x88, 0x75, 0x04]), Some(true)); // old format, tag 2
        assert_eq!(sniff_detached(&[0xC2, 0x75, 0x04]), Some(true)); // new format, tag 2
        assert_eq!(sniff_detached(&[0xA3, 0x01]), Some(false)); // compressed
        assert_eq!(sniff_detached(&[0x90, 0x0d]), Some(false)); // one-pass signature
        assert_eq!(sniff_detached(b"hello"), None);
    }

    #[test]
    fn part_file_is_removed_unless_committed() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.txt");
        std::fs::write(&dest, b"original").unwrap();
        let part = PartFile::new(&dest, true).unwrap();
        let tmp = part.tmp.clone();
        assert!(tmp.exists());
        assert!(tmp.file_name().unwrap().to_string_lossy().ends_with(".part"));
        drop(part);
        assert!(!tmp.exists());
        assert_eq!(std::fs::read(&dest).unwrap(), b"original");

        let part = PartFile::new(&dest, true).unwrap();
        std::fs::write(&part.tmp, b"new").unwrap();
        assert_eq!(part.commit().unwrap(), dest);
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        let leftovers = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 1);
    }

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
