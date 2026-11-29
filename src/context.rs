use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::error::{Error, ErrorKind, Result};

/// Cooperative cancellation and deadline token equivalent to Go's `context.Context`.
///
/// Supports hierarchical child contexts (`child()`), explicit cancellation (`cancel()`),
/// and deadlines (`with_timeout` / `with_deadline`). Listeners can register callbacks or
/// wait on condition variables so blocking operations wake up immediately on cancel or timeout.
#[derive(Clone)]
pub struct Context {
    inner: Arc<ContextInner>,
}

struct ContextInner {
    canceled: AtomicBool,
    deadline: Option<Instant>,
    state: Mutex<ContextState>,
    cvar: Condvar,
}

struct ContextState {
    callbacks: Vec<Box<dyn FnOnce() + Send + 'static>>,
}

#[derive(Clone)]
pub struct CancelHandle {
    ctx: Context,
}

impl CancelHandle {
    pub fn cancel(&self) {
        self.ctx.cancel();
    }
}

impl Context {
    pub fn background() -> Self {
        Self {
            inner: Arc::new(ContextInner {
                canceled: AtomicBool::new(false),
                deadline: None,
                state: Mutex::new(ContextState {
                    callbacks: Vec::new(),
                }),
                cvar: Condvar::new(),
            }),
        }
    }

    pub fn with_cancel(&self) -> (Self, CancelHandle) {
        let child = Self::new_derived(self, self.deadline());
        let handle = CancelHandle { ctx: child.clone() };
        (child, handle)
    }

    pub fn with_timeout(parent: &Context, timeout: Duration) -> (Self, CancelHandle) {
        let now_deadline = Instant::now() + timeout;
        let effective = match parent.deadline() {
            Some(pd) if pd < now_deadline => pd,
            _ => now_deadline,
        };
        let child = Self::new_derived(parent, Some(effective));
        let handle = CancelHandle { ctx: child.clone() };
        (child, handle)
    }

    pub fn with_deadline(parent: &Context, deadline: Instant) -> (Self, CancelHandle) {
        let effective = match parent.deadline() {
            Some(pd) if pd < deadline => pd,
            _ => deadline,
        };
        let child = Self::new_derived(parent, Some(effective));
        let handle = CancelHandle { ctx: child.clone() };
        (child, handle)
    }

    fn new_derived(parent: &Context, deadline: Option<Instant>) -> Self {
        let child = Self {
            inner: Arc::new(ContextInner {
                canceled: AtomicBool::new(false),
                deadline,
                state: Mutex::new(ContextState {
                    callbacks: Vec::new(),
                }),
                cvar: Condvar::new(),
            }),
        };
        let weak_child = Arc::downgrade(&child.inner);
        parent.on_cancel(move || {
            if let Some(strong) = weak_child.upgrade() {
                Context { inner: strong }.cancel();
            }
        });
        child
    }

    pub fn cancel(&self) {
        if self.inner.canceled.swap(true, Ordering::SeqCst) {
            return;
        }
        let callbacks = {
            let mut guard = self.inner.state.lock().unwrap();
            std::mem::take(&mut guard.callbacks)
        };
        self.inner.cvar.notify_all();
        for cb in callbacks {
            cb();
        }
    }

    pub fn on_cancel(&self, cb: impl FnOnce() + Send + 'static) {
        if self.inner.canceled.load(Ordering::SeqCst) {
            cb();
            return;
        }
        let mut guard = self.inner.state.lock().unwrap();
        if self.inner.canceled.load(Ordering::SeqCst) {
            drop(guard);
            cb();
        } else {
            guard.callbacks.push(Box::new(cb));
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.inner.deadline
    }

    pub fn is_done(&self) -> bool {
        if self.inner.canceled.load(Ordering::SeqCst) {
            return true;
        }
        if let Some(dl) = self.inner.deadline
            && Instant::now() >= dl
        {
            return true;
        }
        false
    }

    pub fn err(&self) -> Option<Error> {
        if self.inner.canceled.load(Ordering::SeqCst) {
            return Some(Error::sentinel(ErrorKind::Canceled));
        }
        if let Some(dl) = self.inner.deadline
            && Instant::now() >= dl
        {
            return Some(Error::sentinel(ErrorKind::DeadlineExceeded));
        }
        None
    }

    pub fn check(&self) -> Result<()> {
        match self.err() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn remaining(&self) -> Option<Duration> {
        self.inner
            .deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
    }

    /// Sleeps for `duration` unless `self` is canceled or expires first.
    /// Returns `Ok(())` if `duration` elapsed, or `Err(Canceled | DeadlineExceeded)` if interrupted.
    pub fn sleep(&self, duration: Duration) -> Result<()> {
        let target = Instant::now() + duration;
        let guard = self.inner.state.lock().unwrap();
        let mut guard = guard;
        loop {
            if let Some(err) = self.err() {
                return Err(err);
            }
            let now = Instant::now();
            if now >= target {
                return Ok(());
            }
            let mut wait_for = target - now;
            if let Some(dl) = self.inner.deadline {
                let until_dl = dl.saturating_duration_since(now);
                if until_dl < wait_for {
                    wait_for = until_dl;
                }
            }
            let (next_guard, _) = self.inner.cvar.wait_timeout(guard, wait_for).unwrap();
            guard = next_guard;
        }
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::background()
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("done", &self.is_done())
            .field("deadline", &self.deadline())
            .finish()
    }
}
