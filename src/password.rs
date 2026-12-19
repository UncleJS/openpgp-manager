// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Password hashing (Argon2id, bcrypt, SHA-512/256-crypt), verification of a
//! phrase against an existing hash, and deterministic password derivation.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PwScheme {
    Argon2id,
    Bcrypt,
    Sha512Crypt,
    Sha256Crypt,
}

impl PwScheme {
    pub const ALL: [PwScheme; 4] = [
        PwScheme::Argon2id,
        PwScheme::Bcrypt,
        PwScheme::Sha512Crypt,
        PwScheme::Sha256Crypt,
    ];

    pub fn name(self) -> &'static str {
        match self {
            PwScheme::Argon2id => "Argon2id",
            PwScheme::Bcrypt => "bcrypt",
            PwScheme::Sha512Crypt => "SHA-512-crypt",
            PwScheme::Sha256Crypt => "SHA-256-crypt",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            PwScheme::Argon2id => "Argon2id ($argon2id$)",
            PwScheme::Bcrypt => "bcrypt ($2b$)",
            PwScheme::Sha512Crypt => "SHA-512-crypt ($6$)",
            PwScheme::Sha256Crypt => "SHA-256-crypt ($5$)",
        }
    }

    pub fn use_hint(self) -> &'static str {
        match self {
            PwScheme::Argon2id => "Modern default for applications and password databases.",
            PwScheme::Bcrypt => "htpasswd (Apache/nginx) and many web apps. Phrases are limited to 72 bytes.",
            PwScheme::Sha512Crypt => "Linux /etc/shadow, mkpasswd, chpasswd -e, cloud-init.",
            PwScheme::Sha256Crypt => "Older /etc/shadow setups. Prefer SHA-512-crypt.",
        }
    }
}

/// Cost settings for [`hash_password`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PwParams {
    /// Argon2 memory in KiB.
    pub argon_m_kib: u32,
    /// Argon2 iterations.
    pub argon_t: u32,
    /// Argon2 parallelism.
    pub argon_p: u32,
    /// bcrypt cost (log2 rounds).
    pub bcrypt_cost: u32,
    /// SHA-crypt rounds.
    pub crypt_rounds: u32,
}

impl Default for PwParams {
    fn default() -> Self {
        // OWASP Argon2id baseline, bcrypt 12, glibc default SHA-crypt rounds.
        Self {
            argon_m_kib: 19_456,
            argon_t: 2,
            argon_p: 1,
            bcrypt_cost: 12,
            crypt_rounds: 5_000,
        }
    }
}

pub const ARGON_M_RANGE: std::ops::RangeInclusive<u32> = 8_192..=1_048_576;
pub const ARGON_T_RANGE: std::ops::RangeInclusive<u32> = 1..=10;
pub const ARGON_P_RANGE: std::ops::RangeInclusive<u32> = 1..=16;
pub const BCRYPT_COST_RANGE: std::ops::RangeInclusive<u32> = 4..=18;
pub const CRYPT_ROUNDS_RANGE: std::ops::RangeInclusive<u32> = 1_000..=10_000_000;

/// Refuse to verify a pasted hash whose cost is above our own maximums, so a
/// hostile or mistyped hash cannot hang the app or exhaust memory.
fn check_cost_cap(name: &str, v: u64, max: u32) -> Result<(), String> {
    if v > max as u64 {
        Err(format!("{name} {v} in this hash is above the supported maximum of {max}; refusing to check it."))
    } else {
        Ok(())
    }
}

impl PwParams {
    pub fn validate(&self, scheme: PwScheme) -> Result<(), String> {
        fn check(name: &str, v: u32, r: &std::ops::RangeInclusive<u32>) -> Result<(), String> {
            if r.contains(&v) {
                Ok(())
            } else {
                Err(format!("{name} must be between {} and {}.", r.start(), r.end()))
            }
        }
        match scheme {
            PwScheme::Argon2id => {
                check("Argon2 memory (KiB)", self.argon_m_kib, &ARGON_M_RANGE)?;
                check("Argon2 iterations", self.argon_t, &ARGON_T_RANGE)?;
                check("Argon2 parallelism", self.argon_p, &ARGON_P_RANGE)
            }
            PwScheme::Bcrypt => check("bcrypt cost", self.bcrypt_cost, &BCRYPT_COST_RANGE),
            PwScheme::Sha512Crypt | PwScheme::Sha256Crypt => {
                check("Rounds", self.crypt_rounds, &CRYPT_ROUNDS_RANGE)
            }
        }
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("No system randomness: {e}"))?;
    Ok(b)
}

/// Hash `phrase` with a fresh random salt. The result is a self-describing
/// string (`$argon2id$…`, `$2b$…`, `$6$…`, `$5$…`).
pub fn hash_password(scheme: PwScheme, params: &PwParams, phrase: &str) -> Result<String, String> {
    params.validate(scheme)?;
    if phrase.is_empty() {
        return Err("The phrase is empty.".into());
    }
    match scheme {
        PwScheme::Argon2id => {
            let p = Params::new(params.argon_m_kib, params.argon_t, params.argon_p, None)
                .map_err(|e| format!("Invalid Argon2 parameters: {e}"))?;
            let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
            let salt = SaltString::encode_b64(&random_bytes::<16>()?)
                .map_err(|e| format!("Salt error: {e}"))?;
            a.hash_password(phrase.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| format!("Argon2 failed: {e}"))
        }
        PwScheme::Bcrypt => {
            if phrase.len() > 72 {
                return Err("bcrypt only uses the first 72 bytes of a phrase. Use a shorter phrase or Argon2id.".into());
            }
            let salt = random_bytes::<16>()?;
            bcrypt::hash_with_salt(phrase, params.bcrypt_cost, salt)
                .map(|h| h.format_for_version(bcrypt::Version::TwoB))
                .map_err(|e| format!("bcrypt failed: {e}"))
        }
        PwScheme::Sha512Crypt => {
            let p = sha_crypt::Sha512Params::new(params.crypt_rounds as usize)
                .map_err(|e| format!("Invalid rounds: {e:?}"))?;
            sha_crypt::sha512_simple(phrase, &p).map_err(|e| format!("SHA-512-crypt failed: {e:?}"))
        }
        PwScheme::Sha256Crypt => {
            let p = sha_crypt::Sha256Params::new(params.crypt_rounds as usize)
                .map_err(|e| format!("Invalid rounds: {e:?}"))?;
            sha_crypt::sha256_simple(phrase, &p).map_err(|e| format!("SHA-256-crypt failed: {e:?}"))
        }
    }
}

/// Recognise the scheme of a hash string by its prefix.
pub fn detect_scheme(hash: &str) -> Option<PwScheme> {
    let h = hash.trim();
    if h.starts_with("$argon2id$") || h.starts_with("$argon2i$") || h.starts_with("$argon2d$") {
        Some(PwScheme::Argon2id)
    } else if ["$2a$", "$2b$", "$2y$", "$2x$"].iter().any(|p| h.starts_with(p)) {
        Some(PwScheme::Bcrypt)
    } else if h.starts_with("$6$") {
        Some(PwScheme::Sha512Crypt)
    } else if h.starts_with("$5$") {
        Some(PwScheme::Sha256Crypt)
    } else {
        None
    }
}

/// Check `phrase` against `hash`. `Ok(false)` means "no match"; `Err` means the
/// hash is not a supported or well-formed hash.
pub fn verify_password(phrase: &str, hash: &str) -> Result<bool, String> {
    let hash = hash.trim();
    let scheme = detect_scheme(hash).ok_or_else(|| {
        "Unknown hash format. Supported: $argon2id$/$argon2i$/$argon2d$, $2a$/$2b$/$2y$ (bcrypt), $6$ and $5$ (SHA-crypt).".to_string()
    })?;
    match scheme {
        PwScheme::Argon2id => {
            let parsed = PasswordHash::new(hash).map_err(|e| format!("Malformed Argon2 hash: {e}"))?;
            if parsed.salt.is_none() || parsed.hash.is_none() {
                return Err("Malformed Argon2 hash: salt or hash part missing.".into());
            }
            for (key, name, max) in [
                ("m", "Argon2 memory (KiB)", *ARGON_M_RANGE.end()),
                ("t", "Argon2 iterations", *ARGON_T_RANGE.end()),
                ("p", "Argon2 parallelism", *ARGON_P_RANGE.end()),
            ] {
                // argon2 reads these with the same decimal parser; a value
                // present but not parseable must not skip the cap.
                match (parsed.params.get_str(key), parsed.params.get_decimal(key)) {
                    (None, _) => {}
                    (Some(_), Some(v)) => check_cost_cap(name, v as u64, max)?,
                    (Some(raw), None) => {
                        return Err(format!("Malformed Argon2 hash: invalid {name} '{raw}'."))
                    }
                }
            }
            match Argon2::default().verify_password(phrase.as_bytes(), &parsed) {
                Ok(()) => Ok(true),
                Err(argon2::password_hash::Error::Password) => Ok(false),
                Err(e) => Err(format!("Could not check Argon2 hash: {e}")),
            }
        }
        PwScheme::Bcrypt => {
            if phrase.len() > 72 {
                return Err("bcrypt only uses the first 72 bytes of a phrase, so this phrase cannot be checked reliably.".into());
            }
            let cost = bcrypt_cost(hash)?;
            check_cost_cap("bcrypt cost", cost, *BCRYPT_COST_RANGE.end())?;
            bcrypt::verify(phrase, hash).map_err(|e| format!("Malformed bcrypt hash: {e}"))
        }
        PwScheme::Sha512Crypt | PwScheme::Sha256Crypt => {
            // Read the rounds field exactly as sha-crypt does: the third
            // '$'-separated field, if it starts with "rounds=".
            if let Some(r) = hash.split('$').nth(2).and_then(|f| f.strip_prefix("rounds=")) {
                if r.is_empty() || !r.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("Malformed SHA-crypt hash: invalid rounds '{r}'."));
                }
                // Too many digits to parse is certainly above the cap.
                let v = r.parse::<u64>().unwrap_or(u64::MAX);
                check_cost_cap("Rounds", v, *CRYPT_ROUNDS_RANGE.end())?;
            }
            if scheme == PwScheme::Sha512Crypt {
                crypt_result(sha_crypt::sha512_check(phrase, hash), "SHA-512-crypt")
            } else {
                crypt_result(sha_crypt::sha256_check(phrase, hash), "SHA-256-crypt")
            }
        }
    }
}

/// The cost of a bcrypt hash, read the way the bcrypt crate reads it
/// (split on '$', empty parts dropped, cost is the second part), but
/// stricter: the cost must be exactly two ASCII digits. Anything else is
/// an error, so the cost cap can never be skipped.
fn bcrypt_cost(hash: &str) -> Result<u64, String> {
    let parts: Vec<&str> = hash.split('$').filter(|s| !s.is_empty()).collect();
    let [_, cost, _] = parts.as_slice() else {
        return Err("Malformed bcrypt hash: expected $2b$<cost>$<salt and hash>.".into());
    };
    if cost.len() != 2 || !cost.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "Malformed bcrypt hash: the cost must be two digits, not '{cost}'."
        ));
    }
    cost.parse::<u64>()
        .map_err(|_| format!("Malformed bcrypt hash: invalid cost '{cost}'."))
}

/// sha-crypt does not export its `CheckError` type, so tell "wrong phrase"
/// apart from "bad hash" by the variant name.
fn crypt_result<E: std::fmt::Debug>(r: Result<(), E>, name: &str) -> Result<bool, String> {
    match r {
        Ok(()) => Ok(true),
        Err(e) => {
            let msg = format!("{e:?}");
            if msg == "HashMismatch" {
                Ok(false)
            } else {
                Err(format!("Malformed {name} hash: {msg}"))
            }
        }
    }
}

// ---------------------------------------------------------------- derive --

pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
pub const SYMBOLS: &str = "!#$%&*+-=?@^_~";
pub const DERIVE_LEN_RANGE: std::ops::RangeInclusive<usize> = 8..=64;

/// Inputs for [`derive_password`] besides the master phrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeriveInput {
    pub site: String,
    pub username: String,
    pub counter: u32,
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for DeriveInput {
    fn default() -> Self {
        Self {
            site: String::new(),
            username: String::new(),
            counter: 1,
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Byte stream: the Argon2id output, then SHA-512(output ‖ block BE) blocks.
struct Stream {
    seed: Vec<u8>,
    buf: Vec<u8>,
    pos: usize,
    block: u32,
}

impl Stream {
    fn next(&mut self) -> u8 {
        if self.pos == self.buf.len() {
            self.block += 1;
            let mut h = Sha512::new();
            h.update(&self.seed);
            h.update(self.block.to_be_bytes());
            self.buf.zeroize();
            self.buf = h.finalize().to_vec();
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    /// Uniform index in `0..n` (n <= 256) by rejection sampling.
    fn below(&mut self, n: usize) -> usize {
        debug_assert!((1..=256).contains(&n));
        let limit = 256 - (256 % n);
        loop {
            let b = self.next() as usize;
            if b < limit {
                return b % n;
            }
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.buf.zeroize();
    }
}

fn derive_salt(input: &DeriveInput) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"openpgp-manager/derive/v1\0");
    h.update(input.site.trim().to_lowercase().as_bytes());
    h.update(b"\0");
    h.update(input.username.trim().as_bytes());
    h.update(b"\0");
    h.update(input.counter.to_be_bytes());
    h.finalize().into()
}

/// Derive a password from `master` and `input` (spec v1, see README). The
/// same inputs always give the same password.
pub fn derive_password(master: &str, input: &DeriveInput) -> Result<String, String> {
    if master.is_empty() {
        return Err("The master phrase is empty.".into());
    }
    if input.site.trim().is_empty() {
        return Err("Enter a site or label.".into());
    }
    if !DERIVE_LEN_RANGE.contains(&input.length) {
        return Err(format!(
            "Length must be between {} and {}.",
            DERIVE_LEN_RANGE.start(),
            DERIVE_LEN_RANGE.end()
        ));
    }
    let classes: Vec<&[u8]> = [
        (input.lower, LOWER),
        (input.upper, UPPER),
        (input.digits, DIGITS),
        (input.symbols, SYMBOLS),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, s)| s.as_bytes())
    .collect();
    if classes.is_empty() {
        return Err("Pick at least one character class.".into());
    }
    let all: Vec<u8> = classes.concat();

    let params = Params::new(65_536, 3, 1, None).map_err(|e| e.to_string())?;
    let mut seed = vec![0u8; 256];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(master.as_bytes(), &derive_salt(input), &mut seed)
        .map_err(|e| format!("Argon2 failed: {e}"))?;
    let mut s = Stream {
        buf: seed.clone(),
        seed,
        pos: 0,
        block: 0,
    };

    let mut out: Vec<u8> = Vec::with_capacity(input.length);
    for class in &classes {
        out.push(class[s.below(class.len())]);
    }
    while out.len() < input.length {
        out.push(all[s.below(all.len())]);
    }
    for i in (1..out.len()).rev() {
        let j = s.below(i + 1);
        out.swap(i, j);
    }
    // All bytes are ASCII.
    Ok(String::from_utf8(out).expect("ASCII"))
}

/// Short code for the master phrase so typos are visible: 4 hex chars.
pub fn master_check(master: &str) -> Result<String, String> {
    if master.is_empty() {
        return Err("The master phrase is empty.".into());
    }
    let params = Params::new(19_456, 2, 1, None).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(master.as_bytes(), b"openpgp-manager/master-check/v1", &mut out)
        .map_err(|e| format!("Argon2 failed: {e}"))?;
    let code = crate::hash::to_hex(&out[..2]);
    out.zeroize();
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> PwParams {
        PwParams {
            argon_m_kib: 8_192,
            argon_t: 1,
            argon_p: 1,
            bcrypt_cost: 4,
            crypt_rounds: 1_000,
        }
    }

    #[test]
    fn roundtrip_every_scheme() {
        for s in PwScheme::ALL {
            let h = hash_password(s, &cheap(), "correct horse").unwrap();
            assert_eq!(detect_scheme(&h), Some(s), "{h}");
            assert!(verify_password("correct horse", &h).unwrap(), "{h}");
            assert!(!verify_password("correct horsf", &h).unwrap(), "{h}");
            // Fresh salt every time.
            assert_ne!(h, hash_password(s, &cheap(), "correct horse").unwrap());
        }
    }

    #[test]
    fn default_params_are_valid() {
        for s in PwScheme::ALL {
            PwParams::default().validate(s).unwrap();
        }
        let bad = PwParams { bcrypt_cost: 3, ..cheap() };
        assert!(hash_password(PwScheme::Bcrypt, &bad, "x").is_err());
        assert!(hash_password(PwScheme::Argon2id, &cheap(), "").is_err());
        assert!(hash_password(PwScheme::Bcrypt, &cheap(), &"a".repeat(73)).is_err());
    }

    #[test]
    fn known_vectors() {
        // SHA-crypt vectors, cross-checked against libxcrypt crypt(3).
        let h6 = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
        assert!(verify_password("Hello world!", h6).unwrap());
        assert!(!verify_password("Hello world", h6).unwrap());
        let h5 = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
        assert!(verify_password("Hello world!", h5).unwrap());
        // OpenBSD bcrypt test vector.
        let hb = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
        assert!(verify_password("U*U", hb).unwrap());
        assert!(!verify_password("U*V", hb).unwrap());
    }

    #[test]
    fn detects_and_rejects() {
        assert_eq!(detect_scheme("$2y$10$abc"), Some(PwScheme::Bcrypt));
        assert_eq!(detect_scheme(" $argon2i$v=19$x"), Some(PwScheme::Argon2id));
        assert_eq!(detect_scheme("$1$md5"), None);
        assert!(verify_password("x", "plain text").is_err());
        assert!(verify_password("x", "$argon2id$garbage").is_err());
        assert!(verify_password("x", "$2b$05$short").is_err());
    }

    #[test]
    fn derive_is_deterministic_and_follows_rules() {
        let inp = DeriveInput {
            site: "Example.com".into(),
            username: "alice".into(),
            ..Default::default()
        };
        let a = derive_password("master phrase", &inp).unwrap();
        assert_eq!(a.len(), 20);
        assert_eq!(a, derive_password("master phrase", &inp).unwrap());
        // Site is case- and whitespace-insensitive.
        let same = DeriveInput { site: "  example.COM ".into(), ..inp.clone() };
        assert_eq!(a, derive_password("master phrase", &same).unwrap());
        for set in [LOWER, UPPER, DIGITS, SYMBOLS] {
            assert!(a.chars().any(|c| set.contains(c)), "{a} lacks {set}");
        }
        let next = DeriveInput { counter: 2, ..inp.clone() };
        assert_ne!(a, derive_password("master phrase", &next).unwrap());
        assert_ne!(a, derive_password("master phrasf", &inp).unwrap());

        let digits = DeriveInput {
            length: 64,
            lower: false,
            upper: false,
            symbols: false,
            ..inp.clone()
        };
        let d = derive_password("master phrase", &digits).unwrap();
        assert_eq!(d.len(), 64);
        assert!(d.chars().all(|c| c.is_ascii_digit()));

        assert!(derive_password("", &inp).is_err());
        assert!(derive_password("m", &DeriveInput { length: 7, ..inp.clone() }).is_err());
        assert!(derive_password("m", &DeriveInput { site: " ".into(), ..inp.clone() }).is_err());
    }

    /// Pinned output of spec v1. If this fails, derived passwords changed for
    /// every user: fix the code, never this value.
    #[test]
    fn derive_golden_v1() {
        let inp = DeriveInput {
            site: "example.com".into(),
            username: "alice".into(),
            ..Default::default()
        };
        assert_eq!(derive_password("correct horse battery staple", &inp).unwrap(), "GIe2-AEd$R3yJw7%T1&K");
        assert_eq!(master_check("correct horse battery staple").unwrap(), "91f4");
    }

    #[test]
    fn verify_refuses_excessive_costs() {
        // These must fail fast with Err, never start the (huge) computation.
        assert!(verify_password("x", "$2b$31$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW").is_err());
        assert!(verify_password("x", "$6$rounds=999999999$saltstring$abc").is_err());
        assert!(verify_password("x", "$5$rounds=99999999999999999999999$s$abc").is_err());
        assert!(verify_password(
            "x",
            "$argon2id$v=19$m=4194304,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        )
        .is_err());
        // bcrypt silently truncates at 72 bytes: refuse instead of a false MATCH.
        let long = "a".repeat(73);
        assert!(verify_password(&long, "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW").is_err());
        // Forms the bcrypt crate parses as cost 31 must not bypass the cap.
        let tail = "CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
        for bad in [
            format!("$2b$031${tail}"),
            format!("$2b$+31${tail}"),
            format!("$2b$$31${tail}"),
            format!("$2b$31$${tail}"),
            format!("$2b$ 5${tail}"),
            format!("$2b${tail}"),
        ] {
            assert!(verify_password("x", &bad).is_err(), "{bad}");
        }
        assert!(verify_password("x", "$6$rounds=+99999999$saltstring$abc").is_err());
        assert!(verify_password("x", "$6$rounds=$saltstring$abc").is_err());
        assert!(verify_password(
            "x",
            "$argon2id$v=19$m=+4194304,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        )
        .is_err());
        // A normal cost-12 hash still verifies.
        let h12 = bcrypt::hash_with_salt("pw", 12, [7u8; 16])
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        assert!(h12.starts_with("$2b$12$"));
        assert_eq!(verify_password("pw", &h12), Ok(true));
        assert_eq!(verify_password("px", &h12), Ok(false));
        // Low legacy costs are still accepted.
        assert_eq!(
            verify_password("U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"),
            Ok(true)
        );
    }
}
