// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Parser for gpg's machine-readable status output (`--status-file`).

/// One `[GNUPG:] KEYWORD arg arg...` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusLine {
    pub keyword: String,
    pub args: Vec<String>,
}

impl StatusLine {
    pub fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(String::as_str)
    }

    /// Arguments from `i` onward joined by spaces (user IDs contain spaces).
    pub fn rest(&self, i: usize) -> String {
        self.args.get(i..).map(|a| a.join(" ")).unwrap_or_default()
    }
}

const PREFIX: &str = "[GNUPG:] ";

/// Parse the content of a gpg status file (`--status-file`). Lines without
/// the `[GNUPG:] ` prefix are ignored.
pub fn parse_status(text: &str) -> Vec<StatusLine> {
    split_stderr(text).0
}

/// Split text into status lines and the remaining human text. Only use this
/// on a private status channel: on plain stderr, attacker-influenced text
/// (file names, notations) could look like status lines.
pub fn split_stderr(stderr: &str) -> (Vec<StatusLine>, String) {
    let mut status = Vec::new();
    let mut human = String::new();
    for line in stderr.lines() {
        if let Some(rest) = line.strip_prefix(PREFIX) {
            let mut it = rest.split(' ').filter(|s| !s.is_empty());
            if let Some(kw) = it.next() {
                status.push(StatusLine {
                    keyword: kw.to_string(),
                    args: it.map(str::to_string).collect(),
                });
            }
        } else {
            human.push_str(line);
            human.push('\n');
        }
    }
    (status, human)
}

/// Outcome of one signature check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigStatus {
    Good,
    Bad,
    /// Good signature, but the signature itself has expired.
    ExpiredSig,
    /// Good signature made by a key that has since expired.
    ExpiredKey,
    /// Good signature made by a revoked key.
    RevokedKey,
    /// The public key needed to check the signature is not in the keyring.
    MissingKey,
    /// The signature could not be checked for another reason.
    Error,
}

impl SigStatus {
    pub fn label(self) -> &'static str {
        match self {
            SigStatus::Good => "Good signature",
            SigStatus::Bad => "BAD signature",
            SigStatus::ExpiredSig => "Good signature, but the signature has expired",
            SigStatus::ExpiredKey => "Good signature from an expired key",
            SigStatus::RevokedKey => "Good signature from a REVOKED key",
            SigStatus::MissingKey => "Cannot check: signer's public key not in keyring",
            SigStatus::Error => "Signature could not be checked",
        }
    }

    /// The signature is cryptographically good. This says nothing about
    /// whether the signing key is trusted: use [`SigInfo::verdict`] for that.
    pub fn is_good(self) -> bool {
        matches!(self, SigStatus::Good)
    }

    /// Good cryptographically, but something about the key or signature is off.
    pub fn is_warning(self) -> bool {
        matches!(
            self,
            SigStatus::ExpiredSig | SigStatus::ExpiredKey | SigStatus::MissingKey
        )
    }
}

/// Everything gpg told us about one signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigInfo {
    pub status: SigStatus,
    pub keyid: String,
    pub uid: String,
    pub fingerprint: String,
    /// Signature creation time (Unix epoch seconds).
    pub created: Option<i64>,
    /// `TRUST_*` level, e.g. `ULTIMATE`, `FULLY`, `UNDEFINED`.
    pub trust: Option<String>,
}

/// Overall, trust-aware judgement of one signature, for colouring results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigVerdict {
    /// Good signature from a fully or ultimately trusted (verified) key.
    Good,
    /// Usable with care: e.g. good signature from an unverified key,
    /// expired signature or key, or the signer's key is missing.
    Warning,
    /// Bad, revoked, never-trusted or uncheckable.
    Bad,
}

impl SigVerdict {
    pub fn icon(self) -> &'static str {
        match self {
            SigVerdict::Good => "✔",
            SigVerdict::Warning => "⚠",
            SigVerdict::Bad => "✘",
        }
    }
}

impl SigInfo {
    /// Trust-aware verdict: a good signature is only `Good` when the key's
    /// validity is FULLY or ULTIMATE; `NEVER` makes it `Bad`; unknown,
    /// undefined or marginal validity makes it a `Warning`.
    pub fn verdict(&self) -> SigVerdict {
        match self.status {
            SigStatus::Good => match self.trust.as_deref() {
                Some("FULLY") | Some("ULTIMATE") => SigVerdict::Good,
                Some("NEVER") => SigVerdict::Bad,
                _ => SigVerdict::Warning,
            },
            st if st.is_warning() => SigVerdict::Warning,
            _ => SigVerdict::Bad,
        }
    }

    /// Headline for the result card, consistent with [`SigInfo::verdict`].
    pub fn title(&self) -> String {
        match self.status {
            SigStatus::Good => match self.trust.as_deref() {
                Some("FULLY") | Some("ULTIMATE") => "Good signature".to_string(),
                Some("NEVER") => {
                    "Good signature, but the key is marked as NEVER to be trusted".to_string()
                }
                t => format!(
                    "Good signature, but the key is not verified (trust: {})",
                    t.map(str::to_ascii_lowercase)
                        .unwrap_or_else(|| "unknown".to_string())
                ),
            },
            st => st.label().to_string(),
        }
    }

    fn new(status: SigStatus) -> Self {
        Self {
            status,
            keyid: String::new(),
            uid: String::new(),
            fingerprint: String::new(),
            created: None,
            trust: None,
        }
    }
}

fn parse_time(s: &str) -> Option<i64> {
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    // ISO form "20261121T140509"
    chrono::NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S")
        .ok()
        .map(|d| d.and_utc().timestamp())
}

/// Decode gpg's `%XX` escapes in status-line text (e.g. `%25`, `%0A`).
/// Control characters are shown as spaces so a uid cannot fake extra lines;
/// other control and bidi characters become U+FFFD.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && s.is_char_boundary(i + 3) {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(if v < 0x20 || v == 0x7f { b' ' } else { v });
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    super::colons::sanitize_display(&String::from_utf8_lossy(&out))
}

/// Collect all signatures reported in a verify/decrypt run.
pub fn signatures(status: &[StatusLine]) -> Vec<SigInfo> {
    let mut out: Vec<SigInfo> = Vec::new();
    let mut cur: Option<SigInfo> = None;
    // NEWSIG marks the start of a signature; the result keyword follows.
    let mut pending_new = false;

    for s in status {
        let result = match s.keyword.as_str() {
            "GOODSIG" => Some(SigStatus::Good),
            "BADSIG" => Some(SigStatus::Bad),
            "EXPSIG" => Some(SigStatus::ExpiredSig),
            "EXPKEYSIG" => Some(SigStatus::ExpiredKey),
            "REVKEYSIG" => Some(SigStatus::RevokedKey),
            "ERRSIG" => Some(if s.arg(5) == Some("9") {
                SigStatus::MissingKey
            } else {
                SigStatus::Error
            }),
            _ => None,
        };

        match s.keyword.as_str() {
            "NEWSIG" => {
                if let Some(c) = cur.take() {
                    out.push(c);
                }
                pending_new = true;
            }
            _ if result.is_some() => {
                let st = result.unwrap();
                if !pending_new {
                    if let Some(c) = cur.take() {
                        out.push(c);
                    }
                }
                pending_new = false;
                let mut sig = SigInfo::new(st);
                sig.keyid = s.arg(0).unwrap_or("").to_string();
                if s.keyword == "ERRSIG" {
                    sig.created = s.arg(4).and_then(parse_time);
                    if let Some(f) = s.arg(6).filter(|f| *f != "-") {
                        sig.fingerprint = f.to_string();
                    }
                } else {
                    sig.uid = percent_decode(&s.rest(1));
                }
                cur = Some(sig);
            }
            "VALIDSIG" => {
                if let Some(c) = cur.as_mut() {
                    // Prefer the primary-key fingerprint (arg 9) when present.
                    let fpr = s.arg(9).or(s.arg(0)).unwrap_or("");
                    c.fingerprint = fpr.to_string();
                    c.created = s.arg(2).and_then(parse_time);
                }
            }
            kw if kw.starts_with("TRUST_") => {
                if let Some(c) = cur.as_mut() {
                    c.trust = Some(kw.trim_start_matches("TRUST_").to_string());
                }
            }
            _ => {}
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
    out
}

/// Summary of an `--import` run (from `IMPORT_RES`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub processed: u32,
    pub imported: u32,
    pub unchanged: u32,
    pub new_uids: u32,
    pub new_subkeys: u32,
    pub new_sigs: u32,
    /// New revocation certificates (`n_revoc`).
    pub new_revocations: u32,
    pub secret_read: u32,
    pub secret_imported: u32,
    pub not_imported: u32,
}

impl ImportSummary {
    pub fn from_status(status: &[StatusLine]) -> Option<Self> {
        let s = status.iter().find(|s| s.keyword == "IMPORT_RES")?;
        let n = |i: usize| s.arg(i).and_then(|v| v.parse().ok()).unwrap_or(0);
        Some(Self {
            processed: n(0),
            imported: n(2),
            unchanged: n(4),
            new_uids: n(5),
            new_subkeys: n(6),
            new_sigs: n(7),
            new_revocations: n(8),
            secret_read: n(9),
            secret_imported: n(10),
            not_imported: n(13),
        })
    }

    pub fn describe(&self) -> String {
        let mut parts = vec![format!("{} key(s) processed", self.processed)];
        if self.imported > 0 {
            parts.push(format!("{} imported", self.imported));
        }
        if self.unchanged > 0 {
            parts.push(format!("{} unchanged", self.unchanged));
        }
        if self.new_uids + self.new_subkeys + self.new_sigs > 0 {
            parts.push(format!(
                "{} new user ID(s), {} new subkey(s), {} new signature(s)",
                self.new_uids, self.new_subkeys, self.new_sigs
            ));
        }
        if self.new_revocations > 0 {
            parts.push(format!("{} revocation(s)", self.new_revocations));
        }
        if self.secret_read > 0 {
            parts.push(format!(
                "{} secret key(s) read, {} imported",
                self.secret_read, self.secret_imported
            ));
        }
        if self.not_imported > 0 {
            parts.push(format!("{} not imported", self.not_imported));
        }
        parts.join(", ")
    }
}

/// Plain-language explanations for well-known failure status lines.
pub fn hints(status: &[StatusLine]) -> Vec<String> {
    let mut out = Vec::new();
    for s in status {
        let h = match s.keyword.as_str() {
            "INV_RECP" | "INV_SGNR" => {
                let who = s.rest(1);
                let reason = match s.arg(0) {
                    Some("1") => "not found in keyring",
                    Some("2") => "ambiguous key specification",
                    Some("3") => "key cannot be used for this purpose",
                    Some("4") => "key is revoked",
                    Some("5") => "key has expired",
                    Some("9") => "secret key not available",
                    Some("10") => {
                        "key is not trusted (not certified). Sign/trust the key, \
                         or tick \"Trust recipient keys without validation\""
                    }
                    Some("13") => "key is disabled",
                    _ => "key is not usable",
                };
                let kind = if s.keyword == "INV_RECP" {
                    "Recipient"
                } else {
                    "Signing key"
                };
                Some(format!("{kind} {who}: {reason}."))
            }
            "NO_PUBKEY" => Some(format!("Public key {} is not in the keyring.", s.rest(0))),
            "NO_SECKEY" => Some(format!(
                "No secret key for {} — this message was not encrypted to you.",
                s.rest(0)
            )),
            "DECRYPTION_FAILED" => Some("Decryption failed.".to_string()),
            "BADMDC" => Some(
                "The message was modified: its integrity check failed.".to_string(),
            ),
            "BADSIG" => Some(
                "BAD signature: the data was changed or the signature is not genuine."
                    .to_string(),
            ),
            "BAD_PASSPHRASE" => Some("Wrong passphrase.".to_string()),
            "NODATA" => Some("No OpenPGP data found in the input.".to_string()),
            "KEYEXPIRED" => None,
            "PINENTRY_LAUNCHED" => None,
            "ERROR" | "FAILURE" => {
                // `ERROR <location> <code>`; 83886179 = operation cancelled.
                let code: u64 = s.arg(1).and_then(|c| c.parse().ok()).unwrap_or(0);
                if code & 0xFFFF == 99 {
                    Some("Operation cancelled (passphrase dialog closed).".to_string())
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(h) = h {
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_status_and_human_text() {
        let stderr = "gpg: Signature made ...\n[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG ABCDEF0123456789 Alice <a@example.org>\ngpg: Good signature\n";
        let (st, human) = split_stderr(stderr);
        assert_eq!(st.len(), 2);
        assert_eq!(st[1].keyword, "GOODSIG");
        assert_eq!(percent_decode("A%25B%0AC"), "A%B C");
        assert_eq!(percent_decode("50%"), "50%");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(st[1].rest(1), "Alice <a@example.org>");
        assert!(human.contains("Good signature"));
        assert!(!human.contains("GNUPG"));
    }

    #[test]
    fn parses_good_signature() {
        let (st, _) = split_stderr(
            "[GNUPG:] NEWSIG\n\
             [GNUPG:] KEY_CONSIDERED AAAA 0\n\
             [GNUPG:] GOODSIG 1122334455667788 Alice <a@example.org>\n\
             [GNUPG:] VALIDSIG SUBFPR 2026-11-21 1795270000 0 4 0 22 10 01 PRIMARYFPR\n\
             [GNUPG:] TRUST_ULTIMATE 0 pgp\n",
        );
        let sigs = signatures(&st);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].status, SigStatus::Good);
        assert_eq!(sigs[0].uid, "Alice <a@example.org>");
        assert_eq!(sigs[0].fingerprint, "PRIMARYFPR");
        assert_eq!(sigs[0].created, Some(1_795_270_000));
        assert_eq!(sigs[0].trust.as_deref(), Some("ULTIMATE"));
    }

    #[test]
    fn parses_bad_and_missing_key() {
        let (st, _) = split_stderr(
            "[GNUPG:] NEWSIG\n\
             [GNUPG:] BADSIG 1122334455667788 Alice\n\
             [GNUPG:] NEWSIG\n\
             [GNUPG:] ERRSIG 99AABBCCDDEEFF00 22 10 01 1795270000 9 -\n\
             [GNUPG:] NO_PUBKEY 99AABBCCDDEEFF00\n",
        );
        let sigs = signatures(&st);
        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs[0].status, SigStatus::Bad);
        assert_eq!(sigs[1].status, SigStatus::MissingKey);
        assert_eq!(sigs[1].created, Some(1_795_270_000));
        assert!(hints(&st).iter().any(|h| h.contains("99AABBCCDDEEFF00")));
    }

    #[test]
    fn parses_import_result() {
        let (st, _) =
            split_stderr("[GNUPG:] IMPORT_RES 2 0 1 0 1 0 0 0 0 1 1 0 0 0 0\n");
        let s = ImportSummary::from_status(&st).unwrap();
        assert_eq!(s.processed, 2);
        assert_eq!(s.imported, 1);
        assert_eq!(s.unchanged, 1);
        assert_eq!(s.secret_imported, 1);
        assert!(s.describe().contains("1 imported"));
    }

    #[test]
    fn import_result_counts_revocations() {
        let st = parse_status("[GNUPG:] IMPORT_RES 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0\n");
        let s = ImportSummary::from_status(&st).unwrap();
        assert_eq!(s.new_revocations, 2);
        assert!(s.describe().contains("2 revocation(s)"), "{}", s.describe());
    }

    #[test]
    fn status_file_ignores_other_lines() {
        let st = parse_status("gpg: [GNUPG:] GOODSIG X\n[GNUPG:] NEWSIG\n");
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].keyword, "NEWSIG");
    }

    fn sig(status: SigStatus, trust: Option<&str>) -> SigInfo {
        SigInfo {
            trust: trust.map(str::to_string),
            ..SigInfo::new(status)
        }
    }

    #[test]
    fn verdict_is_trust_aware() {
        assert_eq!(sig(SigStatus::Good, Some("ULTIMATE")).verdict(), SigVerdict::Good);
        assert_eq!(sig(SigStatus::Good, Some("FULLY")).verdict(), SigVerdict::Good);
        for t in [None, Some("UNDEFINED"), Some("MARGINAL")] {
            let s = sig(SigStatus::Good, t);
            assert_eq!(s.verdict(), SigVerdict::Warning, "{t:?}");
            assert!(s.title().contains("not verified"), "{}", s.title());
        }
        assert_eq!(sig(SigStatus::Good, Some("NEVER")).verdict(), SigVerdict::Bad);
        assert_eq!(sig(SigStatus::Bad, Some("ULTIMATE")).verdict(), SigVerdict::Bad);
        assert_eq!(sig(SigStatus::RevokedKey, None).verdict(), SigVerdict::Bad);
        assert_eq!(sig(SigStatus::ExpiredKey, None).verdict(), SigVerdict::Warning);
        assert_eq!(sig(SigStatus::Good, Some("ULTIMATE")).title(), "Good signature");
    }

    #[test]
    fn percent_decode_strips_bidi() {
        assert_eq!(percent_decode("a%E2%80%AEb"), "a\u{FFFD}b");
        assert_eq!(percent_decode("a\u{2066}b"), "a\u{FFFD}b");
    }

    #[test]
    fn untrusted_recipient_hint() {
        let (st, _) = split_stderr("[GNUPG:] INV_RECP 10 ABCDEF\n");
        assert!(hints(&st)[0].contains("not trusted"));
    }
}
