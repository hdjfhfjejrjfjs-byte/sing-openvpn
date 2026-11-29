use std::sync::Mutex;
use std::time::{Duration, Instant};

// Upstream DEFAULT_SEQ_BACKTRACK / MAX_SEQ_BACKTRACK bound --replay-window.
pub const DEFAULT_REPLAY_WINDOW_SIZE: u32 = 64;
pub const MAX_REPLAY_WINDOW_SIZE: u32 = 65536;
pub const DEFAULT_REPLAY_WINDOW_TIME: Duration = Duration::from_secs(15);
pub const MAX_REPLAY_WINDOW_TIME: Duration = Duration::from_secs(600);

#[derive(Debug)]
struct ReplayWindowState {
    window_size: u32,
    initialized: bool,
    highest_id: u32,
    highest_timestamp: u32,
    bitmap: Vec<u64>,
    arrival_times: Vec<Option<Instant>>,
    minimum_id: u32,
    time_window: Duration,
}

/// Sliding bitmap anti-replay window with short-form and long-form (`timestamp + seq`) support
/// matching `replay_window.go` and OpenVPN `packet_id_test`.
#[derive(Debug)]
pub struct ReplayWindow {
    state: Mutex<ReplayWindowState>,
}

impl ReplayWindow {
    /// Upstream `--replay-window 0` accepts only strictly monotonic packet IDs.
    pub fn new(window_size: u32, time_window: Duration) -> Self {
        let word_count = u64::from(window_size).div_ceil(64) as usize;
        Self {
            state: Mutex::new(ReplayWindowState {
                window_size,
                initialized: false,
                highest_id: 0,
                highest_timestamp: 0,
                bitmap: vec![0u64; word_count],
                arrival_times: vec![None; window_size as usize],
                minimum_id: 0,
                time_window,
            }),
        }
    }

    pub fn accept(&self, packet_id: u32) -> bool {
        self.accept_at(packet_id, Instant::now())
    }

    pub fn accept_at(&self, packet_id: u32, now: Instant) -> bool {
        if packet_id == 0 {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        state.accept_locked(packet_id, now)
    }

    /// Upstream `packet_id_test` rejects long-form timestamp backtracking and
    /// resets the sequence window when the timestamp advances.
    pub fn accept_long_form(&self, packet_id: u32, timestamp: u32) -> bool {
        self.accept_long_form_at(packet_id, timestamp, Instant::now())
    }

    pub fn accept_long_form_at(&self, packet_id: u32, timestamp: u32, now: Instant) -> bool {
        if packet_id == 0 {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        if !state.initialized {
            if state.window_size == 0 && timestamp > 0 && packet_id != 1 {
                return false;
            }
            state.initialize_locked(packet_id, timestamp, now);
            return true;
        }
        if timestamp < state.highest_timestamp {
            return false;
        }
        if timestamp > state.highest_timestamp {
            if state.window_size == 0 && packet_id != 1 {
                return false;
            }
            state.initialize_locked(packet_id, timestamp, now);
            return true;
        }
        state.accept_locked(packet_id, now)
    }
}

impl ReplayWindowState {
    fn accept_locked(&mut self, packet_id: u32, now: Instant) -> bool {
        if !self.initialized {
            self.initialize_locked(packet_id, 0, now);
            return true;
        }
        if self.window_size == 0 {
            if self.highest_id.wrapping_add(1) != packet_id {
                return false;
            }
            self.highest_id = packet_id;
            return true;
        }
        self.reap_locked(now);
        if packet_id > self.highest_id {
            let shift = packet_id - self.highest_id;
            if shift >= self.window_size {
                self.bitmap.fill(0);
                self.arrival_times.fill(None);
            } else {
                shift_replay_bitmap(&mut self.bitmap, shift);
                shift_replay_times(&mut self.arrival_times, shift);
            }
            self.bitmap[0] |= 1;
            self.arrival_times[0] = Some(now);
            self.highest_id = packet_id;
            return true;
        }
        if packet_id < self.minimum_id {
            return false;
        }
        let offset = self.highest_id - packet_id;
        if offset >= self.window_size {
            return false;
        }
        let word_index = (offset / 64) as usize;
        let bit_index = offset % 64;
        let packet_mask = 1u64 << bit_index;
        if self.bitmap[word_index] & packet_mask != 0 {
            return false;
        }
        self.bitmap[word_index] |= packet_mask;
        self.arrival_times[offset as usize] = Some(now);
        true
    }

    fn initialize_locked(&mut self, packet_id: u32, timestamp: u32, now: Instant) {
        self.initialized = true;
        self.highest_timestamp = timestamp;
        self.highest_id = packet_id;
        self.minimum_id = 0;
        self.bitmap.fill(0);
        self.arrival_times.fill(None);
        if self.window_size > 0 {
            self.bitmap[0] = 1;
            self.arrival_times[0] = Some(now);
        }
    }

    fn reap_locked(&mut self, now: Instant) {
        if self.time_window.is_zero() {
            return;
        }
        for (offset, arrival_time) in self.arrival_times.iter().enumerate() {
            let Some(arrival) = *arrival_time else {
                continue;
            };
            if now.saturating_duration_since(arrival) <= self.time_window {
                continue;
            }
            let minimum_id = self.highest_id.wrapping_sub(offset as u32).wrapping_add(1);
            if minimum_id > self.minimum_id {
                self.minimum_id = minimum_id;
            }
            return;
        }
    }
}

fn shift_replay_bitmap(bitmap: &mut [u64], shift: u32) {
    let word_shift = (shift / 64) as usize;
    let bit_shift = shift % 64;
    let word_count = bitmap.len();
    for target_index in (0..word_count).rev() {
        let mut result = 0u64;
        if let Some(source_index) = target_index.checked_sub(word_shift) {
            result = bitmap[source_index] << bit_shift;
            if bit_shift > 0
                && let Some(prev_index) = source_index.checked_sub(1)
            {
                result |= bitmap[prev_index] >> (64 - bit_shift);
            }
        }
        bitmap[target_index] = result;
    }
}

fn shift_replay_times(arrival_times: &mut [Option<Instant>], shift: u32) {
    let shift = shift as usize;
    if shift == 0 || arrival_times.is_empty() {
        return;
    }
    let len = arrival_times.len();
    if shift >= len {
        arrival_times.fill(None);
        return;
    }
    arrival_times.copy_within(0..len - shift, shift);
    arrival_times[..shift].fill(None);
}
