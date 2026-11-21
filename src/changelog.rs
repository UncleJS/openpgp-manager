// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! App version and the bundled CHANGELOG.md, parsed for the About window.

/// The crate version from Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// CHANGELOG.md, embedded at build time.
pub const RAW: &str = include_str!("../CHANGELOG.md");

/// One displayable line of the changelog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A release heading, e.g. "0.2.0 - 2026-11-21" or "Unreleased".
    Version(String),
    /// A change group, e.g. "Added".
    Section(String),
    /// A list item.
    Bullet(String),
    /// Any other paragraph text.
    Text(String),
}

/// Replace Markdown links `[text](url)` with `text`.
fn strip_links(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else { break };
        let tail = &after[close + 1..];
        if tail.starts_with('(') {
            if let Some(end) = tail.find(')') {
                out.push_str(&rest[..open]);
                out.push_str(&after[..close]);
                rest = &tail[end + 1..];
                continue;
            }
        }
        // Not a link: keep the '[' and move on.
        out.push_str(&rest[..open + 1]);
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Turn `[0.2.0] - 2026-11-21` into `0.2.0 - 2026-11-21`.
fn version_title(s: &str) -> String {
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('[') {
        if let Some(close) = inner.find(']') {
            return format!("{}{}", &inner[..close], &inner[close + 1..]).trim().to_string();
        }
    }
    strip_links(s)
}

/// Drop an Unreleased heading that collected no entries.
fn finish(out: &mut Vec<Line>, current: Option<(usize, bool)>) {
    if let Some((idx, has_entries)) = current {
        if !has_entries && out[idx] == Line::Version("Unreleased".into()) {
            out.truncate(idx);
        }
    }
}

/// Parse the release sections of a changelog: everything from the first
/// `## [` heading up to a line that is exactly `---` (the footer rule).
pub fn entries(raw: &str) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    // Index in `out` of the current version heading and whether it has entries.
    let mut current: Option<(usize, bool)> = None;
    let mut started = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if !started {
            if trimmed.starts_with("## [") {
                started = true;
            } else {
                continue;
            }
        }
        if trimmed == "---" {
            break;
        }
        if trimmed.is_empty() || trimmed == "[↑ Back to TOC](#table-of-contents)" {
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("## ") {
            finish(&mut out, current);
            current = Some((out.len(), false));
            out.push(Line::Version(version_title(h)));
            continue;
        }
        let item = if let Some(h) = trimmed.strip_prefix("### ") {
            Line::Section(strip_links(h.trim()))
        } else if let Some(b) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            Line::Bullet(strip_links(b.trim()))
        } else {
            Line::Text(strip_links(trimmed))
        };
        if let Some((_, has)) = current.as_mut() {
            *has = true;
        }
        out.push(item);
    }
    finish(&mut out, current);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# Changelog

[![License](https://img.shields.io/badge/x.svg)](LICENSE)

Intro with a [link](https://example.com).

## Table of Contents

- [Unreleased](#unreleased)

## [Unreleased]

[↑ Back to TOC](#table-of-contents)

## [1.1.0] - 2026-01-02

### Added

- New [thing](https://example.com) here.
- Second item.

Some note.

[↑ Back to TOC](#table-of-contents)

## [1.0.0] - 2026-01-01

### Fixed

- A bug.

---

© 2026 UncleJS — Licensed under [AGPL-3.0-or-later](https://www.gnu.org/licenses/agpl-3.0.txt)
";

    #[test]
    fn parses_sample() {
        assert_eq!(
            entries(SAMPLE),
            vec![
                Line::Version("1.1.0 - 2026-01-02".into()),
                Line::Section("Added".into()),
                Line::Bullet("New thing here.".into()),
                Line::Bullet("Second item.".into()),
                Line::Text("Some note.".into()),
                Line::Version("1.0.0 - 2026-01-01".into()),
                Line::Section("Fixed".into()),
                Line::Bullet("A bug.".into()),
            ]
        );
    }

    #[test]
    fn excludes_badges_toc_and_footer() {
        let all = format!("{:?}", entries(SAMPLE));
        assert!(!all.contains("shields.io"));
        assert!(!all.contains("Table of Contents"));
        assert!(!all.contains("Back to TOC"));
        assert!(!all.contains("UncleJS"));
        assert!(!all.contains("Intro"));
    }

    #[test]
    fn keeps_unreleased_with_entries() {
        let raw = "## [Unreleased]\n\n### Added\n\n- Soon.\n\n## [1.0.0] - 2026-01-01\n\n- Old.\n";
        let e = entries(raw);
        assert_eq!(e[0], Line::Version("Unreleased".into()));
        assert_eq!(e[2], Line::Bullet("Soon.".into()));
    }

    #[test]
    fn strips_links() {
        assert_eq!(strip_links("a [b](c) d [e] f"), "a b d [e] f");
    }

    #[test]
    fn changelog_has_current_version() {
        assert!(
            RAW.contains(&format!("## [{VERSION}]")),
            "CHANGELOG.md has no section for version {VERSION}"
        );
        assert!(entries(RAW)
            .iter()
            .any(|l| matches!(l, Line::Version(v) if v.starts_with(VERSION))));
    }
}
