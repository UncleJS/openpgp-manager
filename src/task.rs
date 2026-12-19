// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Run blocking work (gpg calls, file dialogs, hashing) off the UI thread.
//!
//! Every [`Task`] carries a [`CancelToken`]. Dropping the task (or calling
//! [`Task::cancel`]) sets it; gpg calls made on the task's thread watch the
//! token and kill the gpg process, so a dropped job does not keep running.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;

/// Shared "please stop" flag.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

thread_local! {
    static CURRENT: RefCell<Option<CancelToken>> = const { RefCell::new(None) };
}

/// The cancel token of the job running on this thread, if any.
pub fn current_cancel_token() -> Option<CancelToken> {
    CURRENT.with(|c| c.borrow().clone())
}

/// Run `f` with `token` as this thread's cancel token (restored afterwards).
pub fn with_cancel_token<R>(token: &CancelToken, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<CancelToken>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0.take();
            CURRENT.with(|c| *c.borrow_mut() = prev);
        }
    }
    let prev = CURRENT.with(|c| c.borrow_mut().replace(token.clone()));
    let _restore = Restore(prev);
    f()
}

/// A background job whose result is collected by polling from the UI.
/// Dropping it cancels the job (running gpg processes are killed).
pub struct Task<T> {
    rx: Receiver<T>,
    cancel: CancelToken,
}

impl<T: Send + 'static> Task<T> {
    /// Start `f` on a new thread; the UI repaints when it finishes.
    pub fn spawn(ctx: &eframe::egui::Context, f: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let cancel = CancelToken::new();
        let token = cancel.clone();
        std::thread::spawn(move || {
            let r = with_cancel_token(&token, f);
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        Self { rx, cancel }
    }
}

impl<T> Task<T> {
    /// `Some(Ok(v))` when done, `Some(Err)` if the job panicked, `None` while running.
    pub fn poll(&self) -> Option<Result<T, String>> {
        match self.rx.try_recv() {
            Ok(v) => Some(Ok(v)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("The background job crashed.".into())),
        }
    }

    /// Ask the job to stop. gpg processes started by it are killed.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn cancel_token(&self) -> CancelToken {
        self.cancel.clone()
    }
}

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        // Harmless when the job already finished.
        self.cancel.cancel();
    }
}

/// Poll an optional task slot; clears it and returns the result when done.
pub fn take_done<T>(slot: &mut Option<Task<T>>) -> Option<Result<T, String>> {
    let r = slot.as_ref()?.poll()?;
    *slot = None;
    Some(r)
}

/// Like [`take_done`] for tasks returning `Result<T, String>`, flattening errors.
pub fn take_result<T>(slot: &mut Option<Task<Result<T, String>>>) -> Option<Result<T, String>> {
    take_done(slot).map(|r| r.and_then(|x| x))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn token_is_scoped_to_the_closure() {
        assert!(current_cancel_token().is_none());
        let t = CancelToken::new();
        with_cancel_token(&t, || {
            let c = current_cancel_token().expect("token set");
            assert!(!c.is_cancelled());
            t.cancel();
            assert!(c.is_cancelled());
        });
        assert!(current_cancel_token().is_none());
    }

    #[test]
    fn dropping_a_task_cancels_it() {
        let ctx = eframe::egui::Context::default();
        let (tx, rx) = mpsc::channel();
        let task = Task::spawn(&ctx, move || {
            let tok = current_cancel_token().expect("task token");
            let start = Instant::now();
            while !tok.is_cancelled() && start.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = tx.send(tok.is_cancelled());
        });
        drop(task);
        assert_eq!(rx.recv_timeout(Duration::from_secs(20)), Ok(true));
    }
}
