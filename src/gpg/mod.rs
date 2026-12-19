// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Thin wrapper around the host `gpg` binary.
//!
//! Every call runs `gpg --batch --status-file <private file> ...`. Status
//! lines (`[GNUPG:] ...`) are read only from that file, which lives in a
//! fresh 0700 temp directory, so nothing gpg prints to stderr (file names,
//! notations, key server text) can be mistaken for a status line. stderr is
//! kept for human-readable error messages. Passphrases are never handled
//! here: gpg-agent asks via pinentry.
//!
//! A gpg call made from a [`crate::task::Task`] thread is killed when the
//! task is cancelled or dropped; [`Gpg::run_with`] can add a timeout.

pub mod colons;
pub mod ops;
pub mod status;

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub use colons::{sanitize_display, Key, SubKey, Uid};
pub use status::{SigInfo, SigStatus, SigVerdict, StatusLine};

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
    /// Human-readable stderr text.
    pub messages: String,
    /// Status lines, read from the private status file only.
    pub status: Vec<StatusLine>,
}

/// Random lower-case hex string of `n_bytes` random bytes.
pub(crate) fn random_hex(n_bytes: usize) -> Result<String, String> {
    let mut b = vec![0u8; n_bytes];
    getrandom::getrandom(&mut b).map_err(|e| format!("No system randomness: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

// ---------- live resources, cleaned up at application exit ----------
//
// Worker threads do not unwind when the window closes: the process just
// exits. So every gpg child, private temp directory and `.part` output file
// is registered here while it is alive, and [`shutdown_cleanup`] kills and
// removes whatever is still registered. Locks are never held while calling
// out to other code, and a poisoned lock is still used, so registering and
// unregistering (also from `Drop` during a panic) cannot deadlock or panic.

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static LIVE_CHILDREN: Mutex<Vec<(u64, Arc<Mutex<Child>>)>> = Mutex::new(Vec::new());
/// `(id, path, is_dir)`.
static LIVE_PATHS: Mutex<Vec<(u64, PathBuf, bool)>> = Mutex::new(Vec::new());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// True once [`shutdown_cleanup`] has started; no new gpg runs then.
pub(crate) fn shutting_down() -> bool {
    SHUTTING_DOWN.load(Ordering::SeqCst)
}

#[derive(Debug)]
enum RegKind {
    Child,
    Path,
}

/// A registry entry; removed from the registry when dropped.
#[derive(Debug)]
pub(crate) struct Registration {
    id: u64,
    kind: RegKind,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let id = self.id;
        match self.kind {
            RegKind::Child => lock(&LIVE_CHILDREN).retain(|e| e.0 != id),
            RegKind::Path => lock(&LIVE_PATHS).retain(|e| e.0 != id),
        }
    }
}

fn register_child(child: &Arc<Mutex<Child>>) -> Registration {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    lock(&LIVE_CHILDREN).push((id, Arc::clone(child)));
    Registration {
        id,
        kind: RegKind::Child,
    }
}

/// Register a temp file (`is_dir == false`) or directory to be removed by
/// [`shutdown_cleanup`] unless the returned registration is dropped first.
pub(crate) fn register_path(path: &Path, is_dir: bool) -> Registration {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    lock(&LIVE_PATHS).push((id, path.to_path_buf(), is_dir));
    Registration {
        id,
        kind: RegKind::Path,
    }
}

/// Call once when the application exits: kill and reap every gpg process
/// still running, then remove leftover `.part` files and private temp
/// directories. gpg runs started afterwards fail at once. Safe to call
/// more than once.
pub fn shutdown_cleanup() {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
    // Copy the entries out so no registry lock is held while killing.
    let children: Vec<Arc<Mutex<Child>>> =
        lock(&LIVE_CHILDREN).iter().map(|e| Arc::clone(&e.1)).collect();
    for c in children {
        kill(&mut lock(&c));
    }
    let paths: Vec<(PathBuf, bool)> = lock(&LIVE_PATHS)
        .iter()
        .map(|e| (e.1.clone(), e.2))
        .collect();
    for (p, is_dir) in paths {
        let _ = if is_dir {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
    }
}

/// A fresh, private (0700) temp directory, removed on drop.
struct PrivateDir {
    path: PathBuf,
    _reg: Registration,
}

impl PrivateDir {
    fn new() -> Result<Self, String> {
        let base = std::env::temp_dir();
        for _ in 0..16 {
            let path = base.join(format!("openpgp-manager-{}", random_hex(12)?));
            let mut b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            match b.create(&path) {
                Ok(()) => {
                    let _reg = register_path(&path, true);
                    let dir = Self { path, _reg };
                    if shutting_down() {
                        // Dropping `dir` removes it again.
                        return Err(CLOSING.into());
                    }
                    return Ok(dir);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "Cannot create a temporary directory in {}: {e}",
                        base.display()
                    ))
                }
            }
        }
        Err("Cannot create a unique temporary directory.".into())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const CLOSING: &str = "The application is closing.";

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    pipe.map(|mut p| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = p.read_to_end(&mut v);
            v
        })
    })
}

/// The first non-empty of the environment variables `vars`, unless it is
/// the plain `C`/`POSIX` locale (then gpg's own default is fine).
fn user_locale(vars: &[&str]) -> Option<OsString> {
    let v = vars
        .iter()
        .find_map(|k| std::env::var_os(k).filter(|v| !v.is_empty()))?;
    let plain = v
        .to_str()
        .is_some_and(|s| s == "C" || s == "POSIX" || s.starts_with("C.") || s.starts_with("POSIX."));
    (!plain).then_some(v)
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

    /// Use a specific gpg executable.
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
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

    /// A `Command` for the gpg program with the environment every call
    /// needs: English messages (so error text can be matched) and the
    /// configured GnuPG home. gpg forwards its own message locale to
    /// gpg-agent for pinentry, so the user's original locale is passed
    /// explicitly with `--lc-messages`/`--lc-ctype` to keep the passphrase
    /// dialog in the user's language.
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        // Read the user's locale before overriding it (POSIX precedence).
        let lc_messages = user_locale(&["LC_ALL", "LC_MESSAGES", "LANG"]);
        let lc_ctype = user_locale(&["LC_ALL", "LC_CTYPE", "LANG"]);
        // LC_ALL would override LC_MESSAGES; keep its charset in LC_CTYPE.
        if let Some(all) = std::env::var_os("LC_ALL").filter(|v| !v.is_empty()) {
            cmd.env_remove("LC_ALL");
            cmd.env("LC_CTYPE", all);
        }
        cmd.env("LC_MESSAGES", "C").env("LANGUAGE", "C");
        if let Some(v) = lc_ctype {
            cmd.arg("--lc-ctype").arg(v);
        }
        if let Some(v) = lc_messages {
            cmd.arg("--lc-messages").arg(v);
        }
        if let Some(home) = &self.homedir {
            cmd.env("GNUPGHOME", home);
        }
        cmd
    }

    /// First line of `gpg --version`, e.g. `gpg (GnuPG) 2.4.9`.
    pub fn version(&self) -> Result<String, String> {
        let out = self
            .command()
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
        self.run_with(args, stdin, None)
    }

    /// Like [`Gpg::run`], but kill gpg and fail after `timeout`. In every
    /// case gpg is killed when the calling task is cancelled.
    pub fn run_with<I, S>(
        &self,
        args: I,
        stdin: Option<&[u8]>,
        timeout: Option<Duration>,
    ) -> Result<GpgOutput, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let cancel = crate::task::current_cancel_token();
        if cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
            return Err("Cancelled.".into());
        }
        let private = PrivateDir::new()?;
        let status_path = private.path().join("status");

        let mut cmd = self.command();
        cmd.arg("--batch")
            .arg("--status-file")
            .arg(&status_path)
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

        if shutting_down() {
            return Err(CLOSING.into());
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Cannot run '{}': {e}", self.program.display()))?;

        // Write stdin and read stdout/stderr on their own threads so no full
        // pipe can deadlock us.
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
        let out_reader = drain(child.stdout.take());
        let err_reader = drain(child.stderr.take());

        // Register the child so it is killed at application exit. The lock
        // on it is only held for single `try_wait`/`kill` calls.
        let child = Arc::new(Mutex::new(child));
        let _reg = register_child(&child);
        if shutting_down() {
            kill(&mut lock(&child));
            return Err(CLOSING.into());
        }

        let start = Instant::now();
        let mut pause = Duration::from_millis(1);
        let exit = loop {
            let polled = lock(&child).try_wait();
            match polled {
                Ok(Some(s)) => break s,
                Ok(None) => {}
                Err(e) => {
                    kill(&mut lock(&child));
                    return Err(format!("gpg failed: {e}"));
                }
            }
            // On cancel/timeout the reader threads are left to finish on
            // their own (a helper process might still hold the pipes).
            if cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
                kill(&mut lock(&child));
                return Err("Cancelled.".into());
            }
            if let Some(t) = timeout {
                if start.elapsed() >= t {
                    kill(&mut lock(&child));
                    return Err(format!(
                        "gpg did not finish within {} seconds and was stopped.",
                        t.as_secs()
                    ));
                }
            }
            std::thread::sleep(pause);
            // Quick calls finish fast; long ones are polled every 20 ms.
            pause = (pause * 2).min(Duration::from_millis(20));
        };
        if shutting_down() {
            // Killed by shutdown_cleanup: whatever gpg left is incomplete.
            return Err(CLOSING.into());
        }

        let stdout = out_reader
            .map(|h| h.join().unwrap_or_default())
            .unwrap_or_default();
        let stderr = err_reader
            .map(|h| h.join().unwrap_or_default())
            .unwrap_or_default();
        if let Some(w) = writer {
            let _ = w.join();
        }

        let status_text = std::fs::read(&status_path).unwrap_or_default();
        let status = status::parse_status(&String::from_utf8_lossy(&status_text));
        drop(private);

        Ok(GpgOutput {
            success: exit.success(),
            code: exit.code(),
            stdout,
            messages: String::from_utf8_lossy(&stderr).into_owned(),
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
        let msg: Vec<String> = self
            .messages
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(sanitize_display)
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::task::{with_cancel_token, CancelToken};

    /// A fake "gpg" that just sleeps.
    fn sleeper(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("fake-gpg");
        std::fs::write(&p, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn timeout_kills_gpg() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gpg::new().with_program(sleeper(dir.path()));
        let start = Instant::now();
        let r = g.run_with(["--version"], None, Some(Duration::from_millis(300)));
        assert!(r.unwrap_err().contains("did not finish"));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn cancel_kills_gpg() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gpg::new().with_program(sleeper(dir.path()));
        let token = CancelToken::new();
        let t2 = token.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            t2.cancel();
        });
        let start = Instant::now();
        let r = with_cancel_token(&token, || g.run(["--version"], Some(b"input")));
        assert_eq!(r.unwrap_err(), "Cancelled.");
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn registrations_are_removed_on_drop() {
        let dir = PrivateDir::new().unwrap();
        let path = dir.path().to_path_buf();
        let registered = |p: &Path| lock(&LIVE_PATHS).iter().any(|e| e.1.as_path() == p);
        assert!(registered(&path));
        drop(dir);
        assert!(!registered(&path));
        assert!(!path.exists());
    }
}
