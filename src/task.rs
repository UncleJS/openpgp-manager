// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS

//! Run blocking work (gpg calls, file dialogs, hashing) off the UI thread.

use std::sync::mpsc::{self, Receiver, TryRecvError};

/// A background job whose result is collected by polling from the UI.
pub struct Task<T> {
    rx: Receiver<T>,
}

impl<T: Send + 'static> Task<T> {
    /// Start `f` on a new thread; the UI repaints when it finishes.
    pub fn spawn(ctx: &eframe::egui::Context, f: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = f();
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        Self { rx }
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
