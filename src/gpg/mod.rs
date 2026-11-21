// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Thin wrapper around the host `gpg` binary.
//!
//! Every call runs `gpg --batch --status-fd 2 ...`. Status lines
//! (`[GNUPG:] ...`) are split from the human-readable stderr text.
//! Passphrases are never handled here: gpg-agent asks via pinentry.

pub mod colons;
pub mod ops;
pub mod status;

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub use colons::{Key, SubKey, Uid};
pub use status::{SigInfo, SigStatus, StatusLine};

/// How to invoke gpg.
#[derive(Clone, Debug)]
pub struct Gpg {
    program: PathBuf,
    homedir: Option<PathBuf>,
    extra_args: Vec<OsString>,
}

impl Default for Gpg {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of one gpg process run.
#[derive(Debug)]
pub struct GpgOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    /// Human-readable stderr text (status lines removed).
    pub messages: String,
    pub status: Vec<StatusLine>,
}

impl Gpg {
    /// Uses `$OPENPGP_MANAGER_GPG` or `gpg` from `PATH`, and the default
    /// GnuPG home (`$GNUPGHOME` or `~/.gnupg`).
    pub fn new() -> Self {
        let program = std::env::var_os("OPENPGP_MANAGER_GPG")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("gpg"));
        Self {
            program,
            homedir: None,
            extra_args: Vec::new(),
        }
    }

    /// Use a specific GnuPG home directory.
    pub fn with_homedir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.homedir = Some(dir.into());
        self
    }

    /// Extra global options added to every call (used by tests, e.g.
    /// `--pinentry-mode loopback --passphrase ""`).
    pub fn with_extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.extra_args
            .extend(args.into_iter().map(|a| a.as_ref().to_os_string()));
        self
    }

    pub fn homedir(&self) -> Option<&PathBuf> {
        self.homedir.as_ref()
    }

    /// First line of `gpg --version`, e.g. `gpg (GnuPG) 2.4.9`.
    pub fn version(&self) -> Result<String, String> {
        let out = Command::new(&self.program)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Cannot run '{}': {e}", self.program.display()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        let first = lines.next().unwrap_or("").trim().to_string();
        let home = text
            .lines()
            .find_map(|l| l.strip_prefix("Home:"))
            .map(|h| h.trim().to_string());
        Ok(match home {
            Some(h) => format!("{first} · home {h}"),
            None => first,
        })
    }

    /// Run gpg with the global options plus `args`, piping `stdin` if given.
    pub fn run<I, S>(&self, args: I, stdin: Option<&[u8]>) -> Result<GpgOutput, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(&self.program);
        cmd.arg("--batch")
            .arg("--status-fd")
            .arg("2")
            .arg("--no-greeting")
            .args(&self.extra_args)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        if let Some(home) = &self.homedir {
            cmd.env("GNUPGHOME", home);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Cannot run '{}': {e}", self.program.display()))?;

        // Write stdin on a separate thread so a full stdout pipe can't deadlock us.
        let writer = match (stdin, child.stdin.take()) {
            (Some(data), Some(mut pipe)) => {
                let data = data.to_vec();
                Some(std::thread::spawn(move || {
                    // gpg may exit early (e.g. bad input); a broken pipe is not our error.
                    let _ = pipe.write_all(&data);
                }))
            }
            _ => None,
        };

        let out = child
            .wait_with_output()
            .map_err(|e| format!("gpg failed: {e}"))?;
        if let Some(w) = writer {
            let _ = w.join();
        }

        let stderr = String::from_utf8_lossy(&out.stderr);
        let (status, messages) = status::split_stderr(&stderr);
        Ok(GpgOutput {
            success: out.status.success(),
            code: out.status.code(),
            stdout: out.stdout,
            messages,
            status,
        })
    }
}

impl GpgOutput {
    pub fn has_status(&self, keyword: &str) -> bool {
        self.status.iter().any(|s| s.keyword == keyword)
    }

    pub fn first_status(&self, keyword: &str) -> Option<&StatusLine> {
        self.status.iter().find(|s| s.keyword == keyword)
    }

    /// Build a readable error message: `what` plus gpg's own explanation.
    pub fn error(&self, what: &str) -> String {
        let mut parts = vec![what.to_string()];
        parts.extend(status::hints(&self.status));
        let msg: Vec<&str> = self
            .messages
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if !msg.is_empty() {
            let tail = &msg[msg.len().saturating_sub(6)..];
            parts.push(tail.join("\n"));
        } else if let Some(c) = self.code {
            parts.push(format!("gpg exited with code {c}"));
        }
        parts.join("\n")
    }

    /// `Ok(self)` when gpg succeeded, otherwise an error message.
    pub fn ok_or(self, what: &str) -> Result<Self, String> {
        if self.success {
            Ok(self)
        } else {
            Err(self.error(what))
        }
    }
}
