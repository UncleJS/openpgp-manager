// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Keyserver helpers: parsing `gpg --search-keys --with-colons` output, and
//! the keys.openpgp.org VKS API (upload + email verification), which plain
//! `gpg --send-keys` cannot drive.

use std::time::Duration;

use serde::Deserialize;

pub const DEFAULT_SERVER: &str = "hkps://keys.openpgp.org";
const VKS_BASE: &str = "https://keys.openpgp.org";

/// One key found by a keyserver search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    /// Fingerprint or long key ID, as the server returned it (upper-case hex).
    pub id: String,
    pub algo: String,
    pub bits: Option<u32>,
    pub created: Option<i64>,
    pub expires: Option<i64>,
    pub revoked: bool,
    pub expired: bool,
    pub disabled: bool,
    pub uids: Vec<String>,
}

impl SearchHit {
    pub fn is_fingerprint(&self) -> bool {
        self.id.len() == 40 || self.id.len() == 64
    }
}

fn pk_algo_name(code: &str) -> String {
    match code {
        "1" | "2" | "3" => "RSA".into(),
        "16" | "20" => "ElGamal".into(),
        "17" => "DSA".into(),
        "18" => "ECDH".into(),
        "19" => "ECDSA".into(),
        "22" => "EdDSA".into(),
        "" => "?".into(),
        other => format!("algo {other}"),
    }
}

/// Decode `%XX` escapes used by keyserver (HKP machine-readable) listings.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_time(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok().filter(|&t| t > 0)
}

/// Parse `gpg --with-colons --search-keys` output:
/// `pub:<id>:<algo>:<bits>:<created>:<expires>:<flags>` followed by
/// `uid:<escaped uid>:<created>:<expires>:<flags>` lines.
pub fn parse_search(text: &str) -> Vec<SearchHit> {
    let mut hits: Vec<SearchHit> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.trim_end_matches('\r').split(':').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("");
        match get(0) {
            "pub" => {
                let id = get(1).trim().to_ascii_uppercase();
                if id.is_empty() || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
                    continue;
                }
                let flags = get(6);
                hits.push(SearchHit {
                    id,
                    algo: pk_algo_name(get(2)),
                    bits: get(3).parse().ok().filter(|&b| b > 0),
                    created: parse_time(get(4)),
                    expires: parse_time(get(5)),
                    revoked: flags.contains('r'),
                    expired: flags.contains('e'),
                    disabled: flags.contains('d'),
                    uids: Vec::new(),
                });
            }
            "uid" => {
                if let Some(h) = hits.last_mut() {
                    let uid = percent_decode(get(1));
                    if !uid.is_empty() {
                        h.uids.push(uid);
                    }
                }
            }
            _ => {}
        }
    }
    hits
}

/// What a search query looks like, to pick the right gpg argument form.
pub fn normalize_query(q: &str) -> String {
    let t = q.trim();
    let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    let hex = compact.strip_prefix("0x").or_else(|| compact.strip_prefix("0X")).unwrap_or(&compact);
    if matches!(hex.len(), 16 | 40 | 64) && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        hex.to_ascii_uppercase()
    } else {
        t.to_string()
    }
}

/// A fingerprint or long key ID typed by the user, cleaned up, or `None`.
pub fn parse_key_id(s: &str) -> Option<String> {
    let q = normalize_query(s);
    (matches!(q.len(), 16 | 40 | 64) && q.bytes().all(|c| c.is_ascii_hexdigit())).then_some(q)
}

/// Whether `server` is keys.openpgp.org (which needs the VKS upload flow to
/// publish user IDs).
pub fn is_keys_openpgp_org(server: &str) -> bool {
    let s = server.trim().to_ascii_lowercase();
    let host = s
        .split("://")
        .nth(1)
        .unwrap_or(&s)
        .split(['/', ':'])
        .next()
        .unwrap_or("");
    host == "keys.openpgp.org"
}

// ------------------------------------------------------------------ VKS --

/// Publication state of each email address on keys.openpgp.org.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct VksStatus {
    pub key_fpr: String,
    /// address -> "unpublished" | "pending" | "published" | "revoked"
    pub status: std::collections::BTreeMap<String, String>,
    pub token: String,
}

#[derive(Deserialize)]
struct VksError {
    error: String,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("openpgp-manager/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn vks_post(path: &str, body: serde_json::Value) -> Result<VksStatus, String> {
    match agent().post(&format!("{VKS_BASE}{path}")).send_json(body) {
        Ok(r) => r
            .into_json::<VksStatus>()
            .map_err(|e| format!("Unexpected reply from keys.openpgp.org: {e}")),
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            let msg = serde_json::from_str::<VksError>(&text)
                .map(|e| e.error)
                .unwrap_or(text);
            Err(format!("keys.openpgp.org refused the request (HTTP {code}): {}", msg.trim()))
        }
        Err(e) => Err(format!("Could not reach keys.openpgp.org: {e}")),
    }
}

/// Upload an armored public key. The key itself is published at once
/// (without user IDs); addresses become searchable only after verification.
pub fn vks_upload(armored: &str) -> Result<VksStatus, String> {
    vks_post("/vks/v1/upload", serde_json::json!({ "keytext": armored }))
}

/// Ask keys.openpgp.org to email a verification link to each address.
pub fn vks_request_verify(token: &str, addresses: &[String]) -> Result<VksStatus, String> {
    vks_post(
        "/vks/v1/request-verify",
        serde_json::json!({ "token": token, "addresses": addresses, "locale": ["en"] }),
    )
}

pub fn vks_status_label(s: &str) -> &'static str {
    match s {
        "published" => "published",
        "pending" => "verification email sent",
        "unpublished" => "not published (needs verification)",
        "revoked" => "revoked",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_search_output() {
        let out = "info:1:2\n\
pub:ABCDEF0123456789ABCDEF0123456789ABCDEF01:22:255:1700000000::\n\
uid:Alice %3Calice@example.org%3E:1700000000::\n\
uid:Alice (work) %3Calice@work.example%3E:::\n\
pub:1122334455667788:1:4096:1500000000:1600000000:re\n\
uid:Old Bob %3Cbob@example.org%3E:::\n";
        let h = parse_search(out);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].algo, "EdDSA");
        assert!(h[0].is_fingerprint());
        assert_eq!(h[0].uids, ["Alice <alice@example.org>", "Alice (work) <alice@work.example>"]);
        assert_eq!(h[0].created, Some(1_700_000_000));
        assert_eq!(h[0].expires, None);
        assert!(!h[0].revoked);
        assert_eq!(h[1].id, "1122334455667788");
        assert!(!h[1].is_fingerprint());
        assert_eq!(h[1].bits, Some(4096));
        assert!(h[1].revoked && h[1].expired);
        assert!(parse_search("").is_empty());
        assert!(parse_search("uid:orphan:::\n").is_empty());
    }

    #[test]
    fn decodes_percent() {
        assert_eq!(percent_decode("a%3Ab%25c"), "a:b%c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("J%C3%BCrgen"), "Jürgen");
    }

    #[test]
    fn normalizes_queries() {
        assert_eq!(normalize_query("  alice@example.org "), "alice@example.org");
        assert_eq!(normalize_query("0xabcdef0123456789"), "ABCDEF0123456789");
        assert_eq!(
            normalize_query("ABCD EF01 2345 6789 ABCD  EF01 2345 6789 ABCD EF01"),
            "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        );
        assert_eq!(parse_key_id("abcd"), None);
        assert_eq!(parse_key_id("alice"), None);
        assert!(parse_key_id("0x1122334455667788").is_some());
    }

    #[test]
    fn recognises_keys_openpgp_org() {
        assert!(is_keys_openpgp_org("hkps://keys.openpgp.org"));
        assert!(is_keys_openpgp_org("https://KEYS.openpgp.org/"));
        assert!(is_keys_openpgp_org("keys.openpgp.org"));
        assert!(!is_keys_openpgp_org("hkps://keyserver.ubuntu.com"));
        assert!(!is_keys_openpgp_org("hkps://keys.openpgp.org.evil.example"));
    }
}
