// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! File checksums (SHA-1/256/384/512) and `sha256sum`-style checksum files.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sha2::digest::DynDigest;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum HashAlgo {
    Sha256,
    Sha384,
    Sha512,
    Sha1,
}

impl HashAlgo {
    pub const ALL: [HashAlgo; 4] = [
        HashAlgo::Sha256,
        HashAlgo::Sha384,
        HashAlgo::Sha512,
        HashAlgo::Sha1,
    ];

    pub fn name(self) -> &'static str {
        match self {
            HashAlgo::Sha256 => "SHA-256",
            HashAlgo::Sha384 => "SHA-384",
            HashAlgo::Sha512 => "SHA-512",
            HashAlgo::Sha1 => "SHA-1",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            HashAlgo::Sha1 => "SHA-1 (legacy, not collision-safe)",
            other => other.name(),
        }
    }

    /// Extension for single-file checksum files, e.g. `sha256`.
    pub fn extension(self) -> &'static str {
        match self {
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Sha384 => "sha384",
            HashAlgo::Sha512 => "sha512",
            HashAlgo::Sha1 => "sha1",
        }
    }

    /// Conventional name for a multi-file checksum list, e.g. `SHA256SUMS`.
    pub fn sums_file_name(self) -> &'static str {
        match self {
            HashAlgo::Sha256 => "SHA256SUMS",
            HashAlgo::Sha384 => "SHA384SUMS",
            HashAlgo::Sha512 => "SHA512SUMS",
            HashAlgo::Sha1 => "SHA1SUMS",
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            HashAlgo::Sha1 => 40,
            HashAlgo::Sha256 => 64,
            HashAlgo::Sha384 => 96,
            HashAlgo::Sha512 => 128,
        }
    }

    pub fn from_hex_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.hex_len() == len)
    }

    fn hasher(self) -> Box<dyn DynDigest> {
        match self {
            HashAlgo::Sha1 => Box::new(sha1::Sha1::default()),
            HashAlgo::Sha256 => Box::new(sha2::Sha256::default()),
            HashAlgo::Sha384 => Box::new(sha2::Sha384::default()),
            HashAlgo::Sha512 => Box::new(sha2::Sha512::default()),
        }
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

pub fn hash_bytes(algo: HashAlgo, data: &[u8]) -> String {
    let mut h = algo.hasher();
    h.update(data);
    to_hex(&h.finalize())
}

const CHUNK: usize = 64 * 1024;

/// Hash a reader in chunks. `progress` receives the running byte count.
/// Returns `Ok(None)` if `cancel` was set.
pub fn hash_reader<R: Read>(
    algo: HashAlgo,
    mut r: R,
    progress: &AtomicU64,
    cancel: &AtomicBool,
) -> io::Result<Option<String>> {
    let mut h = algo.hasher();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
        total += n as u64;
        progress.store(total, Ordering::Relaxed);
    }
    Ok(Some(to_hex(&h.finalize())))
}

pub fn hash_file(
    algo: HashAlgo,
    path: &Path,
    progress: &AtomicU64,
    cancel: &AtomicBool,
) -> io::Result<Option<String>> {
    hash_reader(algo, File::open(path)?, progress, cancel)
}

/// Normalise a user-entered digest: drop whitespace, lower-case, and if the
/// text looks like a checksum-file line (`<hex>  <name>`) keep only the hex.
/// Returns `None` unless the result is hex of a known digest length.
pub fn normalize_digest(input: &str) -> Option<(String, HashAlgo)> {
    let mut lines = input.lines().map(str::trim).filter(|l| !l.is_empty());
    let first_line = lines.next().unwrap_or("");
    if lines.next().is_some() {
        // Several lines: ambiguous. Use "Load checksum file" instead.
        return None;
    }
    // BSD style: "SHA256 (file) = hex"
    let candidate = if let Some((head, hex)) = first_line.rsplit_once(" = ") {
        let tag = head.split(" (").next().unwrap_or("").trim();
        let hex = hex.trim().to_ascii_lowercase();
        let algo = HashAlgo::from_hex_len(hex.len())?;
        if !tag.is_empty() && !bsd_tag_matches(tag, algo) {
            return None;
        }
        hex
    } else if first_line.split_whitespace().count() > 1
        && first_line
            .split_whitespace()
            .next()
            .map(|t| HashAlgo::from_hex_len(t.len()).is_some() && is_hex(t))
            .unwrap_or(false)
    {
        first_line.split_whitespace().next().unwrap().to_string()
    } else {
        input.chars().filter(|c| !c.is_whitespace()).collect()
    };
    let hex = candidate.to_ascii_lowercase();
    if !is_hex(&hex) {
        return None;
    }
    HashAlgo::from_hex_len(hex.len()).map(|a| (hex, a))
}

/// Whether a BSD-style tag (`SHA256`, `SHA2-256`, `SHA1` …) names `algo`.
/// Other algorithms with the same length (SHA3, BLAKE2) do not match.
fn bsd_tag_matches(tag: &str, algo: HashAlgo) -> bool {
    let t = tag.to_ascii_uppercase().replace(['-', '_'], "");
    let want: &[&str] = match algo {
        HashAlgo::Sha1 => &["SHA1"],
        HashAlgo::Sha256 => &["SHA256", "SHA2256"],
        HashAlgo::Sha384 => &["SHA384", "SHA2384"],
        HashAlgo::Sha512 => &["SHA512", "SHA2512"],
    };
    want.contains(&t.as_str())
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Compare two digests without an early exit.
pub fn digests_equal(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| acc | (x.to_ascii_lowercase() ^ y.to_ascii_lowercase()))
        == 0
}

/// One line of a checksum file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SumEntry {
    pub digest: String,
    pub algo: HashAlgo,
    pub file_name: String,
}

/// Escape a file name the way GNU coreutils does: `\` → `\\`, newline →
/// `\n`, carriage return → `\r`. Returns `None` when nothing needed
/// escaping (the line then gets no leading backslash).
fn escape_name(name: &str) -> Option<String> {
    if !name.contains(['\\', '\n', '\r']) {
        return None;
    }
    let mut out = String::with_capacity(name.len() + 4);
    for c in name.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    Some(out)
}

/// Undo [`escape_name`]. `None` for an invalid escape sequence (coreutils
/// rejects such lines too).
fn unescape_name(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            _ => return None,
        }
    }
    Some(out)
}

/// One GNU coreutils line: `<hex>  <name>`, with a leading `\` when the
/// name is escaped. `None` if the name contains NUL, which no file system
/// path can (and which the format cannot represent).
fn format_line(digest: &str, name: &str) -> Option<String> {
    if name.contains('\0') {
        return None;
    }
    Some(match escape_name(name) {
        Some(esc) => format!("\\{digest}  {esc}\n"),
        None => format!("{digest}  {name}\n"),
    })
}

/// Write entries in GNU coreutils format (`<hex>  <name>\n`, escaped like
/// `sha256sum` for names with `\`, newline or carriage return). Entries
/// whose name contains NUL cannot be represented and are left out; use
/// [`try_format_sums`] to get an error instead.
pub fn format_sums(entries: &[(String, String)]) -> String {
    entries
        .iter()
        .filter_map(|(digest, name)| format_line(digest, name))
        .collect()
}

/// Like [`format_sums`], but fails if any name contains NUL.
pub fn try_format_sums(entries: &[(String, String)]) -> Result<String, String> {
    entries
        .iter()
        .map(|(digest, name)| {
            format_line(digest, name)
                .ok_or_else(|| format!("The file name {name:?} cannot be written to a checksum file."))
        })
        .collect()
}

/// Parse GNU (`<hex>  <name>` / `<hex> *<name>`) and BSD
/// (`SHA256 (<name>) = <hex>`) checksum lines, including coreutils'
/// escaped form (line starts with `\`). A leading byte-order mark and
/// CRLF line ends are accepted. File names are taken exactly as written
/// (leading and trailing spaces are part of the name). Comments, PGP
/// armor and other junk lines are skipped.
pub fn parse_sums(text: &str) -> Vec<SumEntry> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut out = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(e) = parse_line(line) {
            out.push(e);
        }
    }
    out
}

fn parse_line(line: &str) -> Option<SumEntry> {
    // coreutils skips leading blanks before the checksum (or BSD tag).
    let t = line.trim_start_matches([' ', '\t']);
    if t.is_empty() || t.starts_with('#') || t.starts_with("-----") {
        return None;
    }
    let (escaped, t) = match t.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let name_of = |raw: &str| -> Option<String> {
        let name = if escaped { unescape_name(raw)? } else { raw.to_string() };
        (!name.is_empty() && !name.contains('\0')).then_some(name)
    };

    // BSD style: TAG (name) = hex. The tag is a single word.
    if let (Some(open), Some(eq)) = (t.find(" ("), t.rfind(") = ")) {
        let tag = &t[..open];
        if open < eq && !tag.is_empty() && !tag.contains([' ', '\t']) && !is_hex(tag) {
            let hex = t[eq + 4..].trim_end_matches([' ', '\t']).to_ascii_lowercase();
            let algo = HashAlgo::from_hex_len(hex.len()).filter(|_| is_hex(&hex))?;
            if !bsd_tag_matches(tag, algo) {
                return None; // e.g. SHA3-256 or BLAKE2: not supported
            }
            return Some(SumEntry {
                digest: hex,
                algo,
                file_name: name_of(&t[open + 2..eq])?,
            });
        }
    }

    // GNU style: hex, one blank, then an optional single ' ' (text) or
    // '*' (binary) marker, then the name exactly as written.
    let sep = t.find([' ', '\t'])?;
    let hex = t[..sep].to_ascii_lowercase();
    if !is_hex(&hex) {
        return None;
    }
    let algo = HashAlgo::from_hex_len(hex.len())?;
    let rest = &t[sep + 1..];
    let raw = rest
        .strip_prefix(' ')
        .or_else(|| rest.strip_prefix('*'))
        .unwrap_or(rest);
    Some(SumEntry {
        digest: hex,
        algo,
        file_name: name_of(raw)?,
    })
}

/// Find the entry for `file` (by file name, then by path suffix). A file
/// with exactly one entry matches any file.
pub fn find_entry<'a>(entries: &'a [SumEntry], file: &Path) -> Option<&'a SumEntry> {
    let name = file.file_name()?.to_string_lossy();
    // Prefer entries whose relative path ("dir/x.iso") is a suffix of the
    // picked file's path, so same-named files in different dirs work.
    let by_suffix = entries.iter().find(|e| {
        let rel = Path::new(e.file_name.trim_start_matches("./"));
        rel.components().count() > 1 && file.ends_with(rel)
    });
    if by_suffix.is_some() {
        return by_suffix;
    }
    entries
        .iter()
        .find(|e| {
            Path::new(&e.file_name)
                .file_name()
                .map(|n| n.to_string_lossy() == name)
                .unwrap_or(false)
        })
        .or_else(|| (entries.len() == 1).then(|| &entries[0]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers_empty() {
        assert_eq!(
            hash_bytes(HashAlgo::Sha1, b""),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hash_bytes(HashAlgo::Sha256, b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash_bytes(HashAlgo::Sha384, b""),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            hash_bytes(HashAlgo::Sha512, b""),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn known_answers_abc() {
        assert_eq!(
            hash_bytes(HashAlgo::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash_bytes(HashAlgo::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_bytes(HashAlgo::Sha384, b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hash_bytes(HashAlgo::Sha512, b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let progress = AtomicU64::new(0);
        let cancel = AtomicBool::new(false);
        let streamed = hash_reader(HashAlgo::Sha256, &data[..], &progress, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(streamed, hash_bytes(HashAlgo::Sha256, &data));
        assert_eq!(progress.load(Ordering::Relaxed), data.len() as u64);
    }

    #[test]
    fn cancel_stops() {
        let progress = AtomicU64::new(0);
        let cancel = AtomicBool::new(true);
        assert_eq!(
            hash_reader(HashAlgo::Sha256, &b"abc"[..], &progress, &cancel).unwrap(),
            None
        );
    }

    #[test]
    fn normalizes_input() {
        let h = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let (hex, algo) = normalize_digest(&format!("  {h}\n")).unwrap();
        assert_eq!(algo, HashAlgo::Sha256);
        assert_eq!(hex, h.to_lowercase());
        let (hex2, _) = normalize_digest(&format!("{h}  file.iso")).unwrap();
        assert_eq!(hex2, hex);
        let (hex3, _) = normalize_digest(&format!("SHA256 (file.iso) = {h}")).unwrap();
        assert_eq!(hex3, hex);
        assert!(normalize_digest("xyz").is_none());
        assert!(normalize_digest("abcd").is_none());
        // Ambiguous multi-line paste and same-length foreign algorithms.
        assert!(normalize_digest(&format!("{h}  a\n{h}  b")).is_none());
        assert!(normalize_digest(&format!("SHA3-256 (f) = {h}")).is_none());
        assert!(normalize_digest(&format!("SHA2-256 (f) = {h}")).is_some());
    }

    #[test]
    fn skips_foreign_bsd_tags_and_matches_paths() {
        let d = hash_bytes(HashAlgo::Sha256, b"abc");
        let e = parse_sums(&format!("BLAKE2s (x) = {d}\nSHA256 (y) = {d}\n"));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].file_name, "y");
        let e = parse_sums(&format!("{d}  a/x.iso\n{}  b/x.iso\n", "0".repeat(64)));
        assert_eq!(find_entry(&e, Path::new("/m/b/x.iso")).unwrap().file_name, "b/x.iso");
        assert_eq!(find_entry(&e, Path::new("/m/a/x.iso")).unwrap().file_name, "a/x.iso");
    }

    #[test]
    fn sums_roundtrip() {
        let d = hash_bytes(HashAlgo::Sha256, b"abc");
        let text = format_sums(&[(d.clone(), "a.txt".into()), (d.clone(), "dir b.iso".into())]);
        assert_eq!(text, format!("{d}  a.txt\n{d}  dir b.iso\n"));
        let parsed = parse_sums(&text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].file_name, "dir b.iso");
        assert_eq!(parsed[0].algo, HashAlgo::Sha256);
    }

    #[test]
    fn parses_binary_marker_and_bsd() {
        let d = hash_bytes(HashAlgo::Sha1, b"abc");
        let parsed = parse_sums(&format!(
            "# comment\n{d} *bin.dat\nSHA1 (other.txt) = {d}\n"
        ));
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].file_name, "bin.dat");
        assert_eq!(parsed[1].file_name, "other.txt");
        assert_eq!(parsed[1].algo, HashAlgo::Sha1);
    }

    #[test]
    fn finds_entries() {
        let d = hash_bytes(HashAlgo::Sha256, b"abc");
        let entries = parse_sums(&format!("{d}  a.txt\n{d}  b.txt\n"));
        assert_eq!(
            find_entry(&entries, Path::new("/x/b.txt")).unwrap().file_name,
            "b.txt"
        );
        assert!(find_entry(&entries, Path::new("/x/c.txt")).is_none());
        let single = parse_sums(&format!("{d}  renamed.iso\n"));
        assert!(find_entry(&single, Path::new("/x/c.iso")).is_some());
    }

    #[test]
    fn escaped_names_roundtrip() {
        let d = hash_bytes(HashAlgo::Sha256, b"abc");
        let names = [
            "new\nline.txt",
            "cr\rname",
            "back\\slash",
            "*star.txt",
            "  two leading spaces",
            "trailing spaces  ",
            " *both",
            "plain.txt",
        ];
        let entries: Vec<(String, String)> =
            names.iter().map(|n| (d.clone(), n.to_string())).collect();
        let text = format_sums(&entries);
        assert_eq!(try_format_sums(&entries).unwrap(), text);
        assert!(text.contains(&format!("\\{d}  new\\nline.txt\n")));
        assert!(text.contains(&format!("\\{d}  back\\\\slash\n")));
        assert!(text.contains(&format!("{d}  plain.txt\n")));
        let parsed = parse_sums(&text);
        let got: Vec<&str> = parsed.iter().map(|e| e.file_name.as_str()).collect();
        assert_eq!(got, names);
        // CRLF line ends survive.
        let parsed = parse_sums(&text.replace('\n', "\r\n"));
        let got: Vec<&str> = parsed.iter().map(|e| e.file_name.as_str()).collect();
        assert_eq!(got, names);
    }

    #[test]
    fn rejects_nul_and_bad_escapes() {
        let d = hash_bytes(HashAlgo::Sha256, b"abc");
        let entries = vec![(d.clone(), "a\0b".to_string()), (d.clone(), "ok".to_string())];
        assert!(try_format_sums(&entries).is_err());
        assert_eq!(format_sums(&entries), format!("{d}  ok\n"));
        assert!(parse_sums(&format!("{d}  a\0b\n")).is_empty());
        assert!(parse_sums(&format!("\\{d}  bad\\xescape\n")).is_empty());
        assert!(parse_sums(&format!("\\{d}  trailing\\\n")).is_empty());
    }

    #[test]
    fn parses_coreutils_escaped_and_bom() {
        const BOM: char = '\u{FEFF}';
        let d = hash_bytes(HashAlgo::Sha256, b"abc");
        // As written by `sha256sum $'a\nb'` and `sha256sum --tag`.
        let parsed = parse_sums(&format!(
            "{BOM}\\{d}  a\\nb\n\\SHA256 (c\\\\d) = {d}\n{d} *bin\n"
        ));
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].file_name, "a\nb");
        assert_eq!(parsed[1].file_name, "c\\d");
        assert_eq!(parsed[2].file_name, "bin");
        // BOM before a plain line.
        let parsed = parse_sums(&format!("{BOM}{d}  x.iso\n"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].file_name, "x.iso");
        // Only one separator is removed; tab separator works too.
        let parsed = parse_sums(&format!("{d}   spaced\n{d}\t tabbed\n"));
        assert_eq!(parsed[0].file_name, " spaced");
        assert_eq!(parsed[1].file_name, "tabbed");
        // A GNU name that looks like BSD syntax stays a GNU name.
        let parsed = parse_sums(&format!("{d}  a (b) = {d}\n"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].file_name, format!("a (b) = {d}"));
    }

    #[test]
    fn compares_digests() {
        assert!(digests_equal("abcd", "ABCD"));
        assert!(!digests_equal("abcd", "abce"));
        assert!(!digests_equal("abcd", "abc"));
    }
}
