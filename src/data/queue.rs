use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::context::Context;
use crate::error::Error;
use crate::options::ContextLogger;

pub const DATA_PACKET_BATCH_SIZE: usize = 64;
pub const DATA_PACKET_QUEUE_CAPACITY: usize = 512;
const DROPPED_PACKET_LOG_INTERVAL: u64 = 256;

struct QueueInner<T> {
    items: VecDeque<T>,
    capacity: usize,
    closed: bool,
}

/// Thread-safe bounded ring buffer with blocking/deadline/context wait support (`data_queue.go`).
pub struct DataPacketQueue<T> {
    inner: Mutex<QueueInner<T>>,
    cvar: Condvar,
}

impl<T> DataPacketQueue<T> {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(QueueInner {
                items: VecDeque::with_capacity(capacity),
                capacity: capacity.max(1),
                closed: false,
            }),
            cvar: Condvar::new(),
        }
    }

    pub fn push_batch<F>(&self, items: Vec<T>, mut on_drop: F) -> u64
    where
        F: FnMut(T),
    {
        if items.is_empty() {
            return 0;
        }
        let mut inner = self.inner.lock().unwrap();
        let was_empty = inner.items.is_empty();
        let mut dropped = 0u64;
        for item in items {
            if inner.items.len() == inner.capacity
                && let Some(evicted) = inner.items.pop_front()
            {
                on_drop(evicted);
                dropped += 1;
            }
            inner.items.push_back(item);
        }
        drop(inner);
        if was_empty {
            self.cvar.notify_all();
        }
        dropped
    }

    pub fn push_batch_drop_new<F>(&self, items: Vec<T>, mut on_drop: F) -> u64
    where
        F: FnMut(T),
    {
        if items.is_empty() {
            return 0;
        }
        let mut inner = self.inner.lock().unwrap();
        let was_empty = inner.items.is_empty();
        let free = inner.capacity.saturating_sub(inner.items.len());
        let accepted = items.len().min(free);
        let mut iter = items.into_iter();
        for _ in 0..accepted {
            if let Some(item) = iter.next() {
                inner.items.push_back(item);
            }
        }
        drop(inner);
        let mut dropped = 0u64;
        for rem in iter {
            on_drop(rem);
            dropped += 1;
        }
        if was_empty && accepted > 0 {
            self.cvar.notify_all();
        }
        dropped
    }

    pub fn pop<F>(&self, max: usize, same_run: Option<F>) -> Vec<T>
    where
        F: Fn(&T, &T) -> bool,
    {
        let mut inner = self.inner.lock().unwrap();
        let mut count = inner.items.len();
        if max > 0 {
            count = count.min(max);
        }
        if count == 0 {
            return Vec::new();
        }
        if let Some(ref pred) = same_run
            && count > 1
        {
            let first = &inner.items[0];
            for i in 1..count {
                if !pred(first, &inner.items[i]) {
                    count = i;
                    break;
                }
            }
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(item) = inner.items.pop_front() {
                out.push(item);
            }
        }
        let has_more = !inner.items.is_empty();
        drop(inner);
        if has_more {
            self.cvar.notify_one();
        }
        out
    }

    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        drop(inner);
        self.cvar.notify_all();
    }

    pub fn notify_waiters(&self) {
        self.cvar.notify_all();
    }

    pub fn wait_until<P>(&self, deadline: Option<Instant>, mut stop_predicate: P) -> WaitOutcome
    where
        P: FnMut() -> bool,
    {
        let mut inner = self.inner.lock().unwrap();
        loop {
            if !inner.items.is_empty() {
                return WaitOutcome::Ready;
            }
            if inner.closed || stop_predicate() {
                return WaitOutcome::Stopped;
            }
            match deadline {
                None => {
                    inner = self
                        .cvar
                        .wait_timeout(inner, Duration::from_millis(50))
                        .unwrap()
                        .0;
                }
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return WaitOutcome::TimedOut;
                    }
                    let wait_dur = (dl - now).min(Duration::from_millis(50));
                    inner = self.cvar.wait_timeout(inner, wait_dur).unwrap().0;
                }
            }
        }
    }

    pub fn drain<F>(&self, mut on_drop: F)
    where
        F: FnMut(T),
    {
        for item in self.pop::<fn(&T, &T) -> bool>(0, None) {
            on_drop(item);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Ready,
    Stopped,
    TimedOut,
}

/// Rate-limited logger for dropped data packets (`droppedPacketLog` in `data_queue.go`).
pub struct DroppedPacketLog {
    logger: Option<Arc<dyn ContextLogger>>,
    ctx: Context,
    dropped: AtomicU64,
}

impl DroppedPacketLog {
    pub fn new(logger: Option<Arc<dyn ContextLogger>>, ctx: Context) -> Self {
        Self {
            logger,
            ctx,
            dropped: AtomicU64::new(0),
        }
    }

    pub fn log_error(&self, err: &Error) {
        self.log_message(&err.to_string());
    }

    pub fn log_message(&self, msg: &str) {
        let Some(ref logger) = self.logger else {
            return;
        };
        let count = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if count == 1 {
            logger.warn(&self.ctx, &format!("dropped invalid data packet: {}", msg));
        } else if count.is_multiple_of(DROPPED_PACKET_LOG_INTERVAL) {
            logger.debug(
                &self.ctx,
                &format!(
                    "dropped {} invalid data packets, most recent: {}",
                    count, msg
                ),
            );
        }
    }

    pub fn reset(&self) {
        self.dropped.store(0, Ordering::Relaxed);
    }
}
