// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Parser for `gpg --with-colons --fixed-list-mode` key listings.

/// A user ID on a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uid {
    pub validity: char,
    pub text: String,
}

/// A subkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubKey {
    pub fingerprint: String,
    pub keyid: String,
    pub validity: char,
    pub algo: u32,
    pub bits: u32,
    pub curve: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub caps: String,
}

/// A primary key with its user IDs and subkeys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub fingerprint: String,
    pub keyid: String,
    pub validity: char,
    pub ownertrust: char,
    pub algo: u32,
    pub bits: u32,
    pub curve: String,
    pub created: i64,
    pub expires: Option<i64>,
    /// Upper-case letters are the usable capabilities of the whole key.
    pub caps: String,
    pub uids: Vec<Uid>,
    pub subkeys: Vec<SubKey>,
    pub has_secret: bool,
}

/// Overall state used for colouring and sorting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyState {
    Valid,
    ExpiresSoon,
    Expired,
    Revoked,
    Disabled,
    Invalid,
}

impl KeyState {
    pub fn label(self) -> &'static str {
        match self {
            KeyState::Valid => "Valid",
            KeyState::ExpiresSoon => "Expires soon",
            KeyState::Expired => "Expired",
            KeyState::Revoked => "Revoked",
            KeyState::Disabled => "Disabled",
            KeyState::Invalid => "Invalid",
        }
    }
}

/// Days before expiry at which a key counts as "expires soon".
pub const EXPIRES_SOON_DAYS: i64 = 30;

pub fn algo_name(algo: u32, bits: u32, curve: &str) -> String {
    if !curve.is_empty() {
        return curve.to_string();
    }
    let name = match algo {
        1..=3 => "RSA",
        16 | 20 => "ElGamal",
        17 => "DSA",
        18 => "ECDH",
        19 => "ECDSA",
        22 => "EdDSA",
        _ => "?",
    };
    if bits > 0 {
        format!("{name} {bits}")
    } else {
        name.to_string()
    }
}

fn state_of(validity: char, expires: Option<i64>, now: i64) -> KeyState {
    match validity {
        'r' => KeyState::Revoked,
        'd' => KeyState::Disabled,
        'i' => KeyState::Invalid,
        'e' => KeyState::Expired,
        _ => match expires {
            Some(e) if e <= now => KeyState::Expired,
            Some(e) if e - now <= EXPIRES_SOON_DAYS * 86_400 => KeyState::ExpiresSoon,
            _ => KeyState::Valid,
        },
    }
}

impl SubKey {
    pub fn algo_name(&self) -> String {
        algo_name(self.algo, self.bits, &self.curve)
    }
    pub fn state(&self, now: i64) -> KeyState {
        state_of(self.validity, self.expires, now)
    }
    pub fn usage(&self) -> String {
        usage_label(&self.caps)
    }
}

impl Key {
    pub fn algo_name(&self) -> String {
        algo_name(self.algo, self.bits, &self.curve)
    }

    pub fn state(&self, now: i64) -> KeyState {
        state_of(self.validity, self.expires, now)
    }

    /// The first non-revoked user ID, or the first one, or the key ID.
    pub fn primary_uid(&self) -> &str {
        self.uids
            .iter()
            .find(|u| u.validity != 'r')
            .or_else(|| self.uids.first())
            .map(|u| u.text.as_str())
            .unwrap_or(&self.keyid)
    }

    pub fn can_encrypt(&self) -> bool {
        self.caps.contains('E')
    }

    pub fn can_sign(&self) -> bool {
        self.caps.contains('S') && self.has_secret
    }

    pub fn is_usable(&self, now: i64) -> bool {
        matches!(self.state(now), KeyState::Valid | KeyState::ExpiresSoon)
    }

    /// Fingerprints of subkeys that are not revoked (expired ones included).
    pub fn renewable_subkeys(&self) -> Vec<String> {
        self.subkeys
            .iter()
            .filter(|s| s.validity != 'r' && !s.fingerprint.is_empty())
            .map(|s| s.fingerprint.clone())
            .collect()
    }

    /// The key ID formatted in groups of four for display.
    pub fn short_id(&self) -> String {
        group4(&self.keyid)
    }

    /// Lower-case search over user IDs, key ID and fingerprint.
    pub fn matches(&self, needle_lower: &str) -> bool {
        needle_lower.is_empty()
            || self.fingerprint.to_lowercase().contains(needle_lower)
            || self.keyid.to_lowercase().contains(needle_lower)
            || self
                .uids
                .iter()
                .any(|u| u.text.to_lowercase().contains(needle_lower))
    }
}

pub fn group4(s: &str) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn usage_label(caps: &str) -> String {
    let mut v = Vec::new();
    let lower = caps.to_lowercase();
    if lower.contains('c') {
        v.push("certify");
    }
    if lower.contains('s') {
        v.push("sign");
    }
    if lower.contains('e') {
        v.push("encrypt");
    }
    if lower.contains('a') {
        v.push("auth");
    }
    v.join(", ")
}

/// Decode gpg's `\xHH` escapes in colon fields.
fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Some(h) = s.get(i + 2..i + 4).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(h);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn field<'a>(f: &[&'a str], i: usize) -> &'a str {
    f.get(i).copied().unwrap_or("")
}

fn num<T: std::str::FromStr + Default>(s: &str) -> T {
    s.parse().unwrap_or_default()
}

fn epoch(s: &str) -> Option<i64> {
    s.parse::<i64>().ok().filter(|&v| v > 0)
}

fn validity(s: &str) -> char {
    s.chars().next().unwrap_or('-')
}

/// What the last `pub`/`sub` record was, so `fpr` lines attach correctly.
enum Last {
    None,
    Primary,
    Sub,
}

/// Parse a listing of public (`pub`/`sub`) or secret (`sec`/`ssb`) keys.
/// For secret listings `has_secret` is set unless the key is a stub (`#`).
pub fn parse(listing: &str) -> Vec<Key> {
    let mut keys: Vec<Key> = Vec::new();
    let mut last = Last::None;

    for line in listing.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match field(&f, 0) {
            t @ ("pub" | "sec") => {
                keys.push(Key {
                    fingerprint: String::new(),
                    keyid: field(&f, 4).to_string(),
                    validity: validity(field(&f, 1)),
                    ownertrust: validity(field(&f, 8)),
                    algo: num(field(&f, 3)),
                    bits: num(field(&f, 2)),
                    curve: field(&f, 16).to_string(),
                    created: epoch(field(&f, 5)).unwrap_or(0),
                    expires: epoch(field(&f, 6)),
                    caps: field(&f, 11).to_string(),
                    uids: Vec::new(),
                    subkeys: Vec::new(),
                    has_secret: t == "sec" && !field(&f, 14).starts_with('#'),
                });
                last = Last::Primary;
            }
            "sub" | "ssb" => {
                if let Some(k) = keys.last_mut() {
                    k.subkeys.push(SubKey {
                        fingerprint: String::new(),
                        keyid: field(&f, 4).to_string(),
                        validity: validity(field(&f, 1)),
                        algo: num(field(&f, 3)),
                        bits: num(field(&f, 2)),
                        curve: field(&f, 16).to_string(),
                        created: epoch(field(&f, 5)).unwrap_or(0),
                        expires: epoch(field(&f, 6)),
                        caps: field(&f, 11).to_string(),
                    });
                    last = Last::Sub;
                }
            }
            "fpr" => {
                let fpr = field(&f, 9).to_string();
                if let Some(k) = keys.last_mut() {
                    match last {
                        Last::Primary if k.fingerprint.is_empty() => k.fingerprint = fpr,
                        Last::Sub => {
                            if let Some(s) = k.subkeys.last_mut() {
                                if s.fingerprint.is_empty() {
                                    s.fingerprint = fpr;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                last = Last::None;
            }
            "uid" => {
                if let Some(k) = keys.last_mut() {
                    k.uids.push(Uid {
                        validity: validity(field(&f, 1)),
                        text: unescape(field(&f, 9)),
                    });
                }
                last = Last::None;
            }
            _ => {}
        }
    }
    keys
}

/// Merge a public listing with a secret listing (sets `has_secret`).
pub fn merge_secret(mut public: Vec<Key>, secret: &[Key]) -> Vec<Key> {
    for k in &mut public {
        k.has_secret = secret
            .iter()
            .any(|s| s.fingerprint == k.fingerprint && s.has_secret);
    }
    public
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "\
tru::1:1795270000:0:3:1:5
pub:u:255:22:1122334455667788:1795270000:1826806000::u:::scESC:::::ed25519:::0:
fpr:::::::::AAAABBBBCCCCDDDDEEEEFFFF1122334455667788:
grp:::::::::0000:
uid:u::::1795270000::HASH::Alice Example (work) <alice@example.org>::::::::::0:
uid:r::::1795270000::HASH2::Old \\x3a name <old@example.org>::::::::::0:
sub:e:255:18:99887766554433221:1700000000:1710000000:::::e:::::cv25519::
fpr:::::::::SUBFPR0000000000000000000099887766554433221:
pub:e:3072:1:0102030405060708:1600000000:1610000000::-:::sc:::::::23::0:
fpr:::::::::FFFF00000000000000000000000102030405060708:
uid:e::::1600000000::H3::Bob <bob@example.org>::::::::::0:
";

    #[test]
    fn parses_keys() {
        let keys = parse(LISTING);
        assert_eq!(keys.len(), 2);
        let a = &keys[0];
        assert_eq!(a.fingerprint, "AAAABBBBCCCCDDDDEEEEFFFF1122334455667788");
        assert_eq!(a.algo_name(), "ed25519");
        assert_eq!(a.expires, Some(1_826_806_000));
        assert_eq!(a.uids.len(), 2);
        assert_eq!(a.primary_uid(), "Alice Example (work) <alice@example.org>");
        assert_eq!(a.uids[1].text, "Old : name <old@example.org>");
        assert_eq!(a.subkeys.len(), 1);
        assert_eq!(a.subkeys[0].fingerprint, "SUBFPR0000000000000000000099887766554433221");
        assert_eq!(a.subkeys[0].usage(), "encrypt");
        assert!(a.can_encrypt());
        assert!(!a.has_secret);

        let b = &keys[1];
        assert_eq!(b.algo_name(), "RSA 3072");
        assert_eq!(b.state(1_795_270_000), KeyState::Expired);
        assert!(!b.can_encrypt());
    }

    #[test]
    fn key_states() {
        let now = 1_000_000_000;
        assert_eq!(state_of('u', None, now), KeyState::Valid);
        assert_eq!(state_of('u', Some(now + 86_400), now), KeyState::ExpiresSoon);
        assert_eq!(state_of('u', Some(now + 365 * 86_400), now), KeyState::Valid);
        assert_eq!(state_of('-', Some(now - 1), now), KeyState::Expired);
        assert_eq!(state_of('r', None, now), KeyState::Revoked);
    }

    #[test]
    fn merges_secret_flag() {
        let public = parse(LISTING);
        let secret = parse(
            "sec:u:255:22:1122334455667788:1795270000:1826806000::u:::scESC:::+::ed25519:::0:\n\
             fpr:::::::::AAAABBBBCCCCDDDDEEEEFFFF1122334455667788:\n",
        );
        let merged = merge_secret(public, &secret);
        assert!(merged[0].has_secret);
        assert!(!merged[1].has_secret);
    }

    #[test]
    fn stub_secret_is_not_secret() {
        let secret = parse(
            "sec:u:255:22:1122334455667788:1795270000:::u:::scESC:::#::ed25519:::0:\n\
             fpr:::::::::AAAA:\n",
        );
        assert!(!secret[0].has_secret);
    }

    #[test]
    fn renewable_subkeys_include_expired() {
        let keys = parse(LISTING);
        assert_eq!(keys[0].renewable_subkeys().len(), 1);
    }
}
