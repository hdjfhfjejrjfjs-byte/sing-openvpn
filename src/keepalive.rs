use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::{Error, ErrorKind, Result};
use crate::options::{ClientTimingOptions, PRE_PULL_INITIAL_PING_RESTART, TunnelConfiguration};

/// 16-byte OpenVPN data-channel ping magic (`ping.c`).
pub const OPENVPN_PING_PACKET: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

/// 16-byte OpenVPN Option Consistency Check (OCC) magic (`occ.c`).
pub const OPENVPN_OCC_MAGIC: [u8; 16] = [
    0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c,
];

pub const OPENVPN_OCC_REQUEST: u8 = 0;
pub const OPENVPN_OCC_REPLY: u8 = 1;
pub const OPENVPN_OCC_EXIT: u8 = 6;

/// 17-byte OpenVPN data-channel explicit-exit-notify OCC payload (`occ_send_exit_msg`).
pub const EXPLICIT_EXIT_NOTIFY: [u8; 17] = [
    0x28,
    0x7f,
    0x34,
    0x6b,
    0xd4,
    0xef,
    0x7a,
    0x81,
    0x2d,
    0x56,
    0xb8,
    0xd3,
    0xaf,
    0xc5,
    0x45,
    0x9c,
    OPENVPN_OCC_EXIT,
];

/// Returns `true` if `payload` matches the 16-byte OpenVPN data-channel ping packet.
pub fn is_openvpn_ping_packet(payload: &[u8]) -> bool {
    payload == OPENVPN_PING_PACKET
}

/// Returns `true` if `payload` starts with the 16-byte OpenVPN OCC magic header.
///
/// Upstream `process_incoming_link_part2` (`forward.c`) intercepts every packet beginning
/// with `OPENVPN_OCC_MAGIC` in both TLS and `static_key` (`--secret`) modes so OCC frames
/// never leak into the TUN interface.
pub fn is_occ_packet(payload: &[u8]) -> bool {
    payload.starts_with(&OPENVPN_OCC_MAGIC)
}

/// Extracts the OCC opcode byte following `OPENVPN_OCC_MAGIC`, if present.
pub fn occ_opcode(payload: &[u8]) -> Option<u8> {
    if !is_occ_packet(payload) || payload.len() <= OPENVPN_OCC_MAGIC.len() {
        return None;
    }
    Some(payload[OPENVPN_OCC_MAGIC.len()])
}

/// Returns `true` if `payload` is an `OCC_EXIT` explicit-exit-notify message.
pub fn is_explicit_exit_notify(payload: &[u8]) -> bool {
    occ_opcode(payload) == Some(OPENVPN_OCC_EXIT)
}

/// Builds an `OCC_REQUEST` data-channel payload.
pub fn build_occ_request_payload() -> Vec<u8> {
    let mut payload = Vec::with_capacity(OPENVPN_OCC_MAGIC.len() + 1);
    payload.extend_from_slice(&OPENVPN_OCC_MAGIC);
    payload.push(OPENVPN_OCC_REQUEST);
    payload
}

/// Builds an `OCC_REPLY` data-channel payload with a trailing NUL byte (`occ.c`).
pub fn build_occ_reply_payload(options_string: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(OPENVPN_OCC_MAGIC.len() + 1 + options_string.len() + 1);
    payload.extend_from_slice(&OPENVPN_OCC_MAGIC);
    payload.push(OPENVPN_OCC_REPLY);
    payload.extend_from_slice(options_string.as_bytes());
    payload.push(0);
    payload
}

/// Filters incoming data-channel payloads for OpenVPN pings and OCC messages in both
/// TLS and `static_key` modes (`keepalive.go:receiveDataChannelMessage`).
///
/// Returns:
/// - `Ok((false, None))` when `payload` is normal tunnel IP traffic.
/// - `Ok((true, None))` when `payload` is a ping or non-replying OCC message and must be dropped.
/// - `Ok((true, Some(reply)))` when `payload` is an `OCC_REQUEST` and `local_options_string` is non-empty.
/// - `Err(ErrorKind::PeerExit)` when `payload` is an `OCC_EXIT` message.
pub fn receive_data_channel_message(
    payload: &[u8],
    local_options_string: &str,
) -> Result<(bool, Option<Vec<u8>>)> {
    if is_openvpn_ping_packet(payload) {
        return Ok((true, None));
    }
    if !is_occ_packet(payload) {
        return Ok((false, None));
    }
    match occ_opcode(payload) {
        Some(OPENVPN_OCC_REQUEST) => {
            if local_options_string.is_empty() {
                Ok((true, None))
            } else {
                Ok((true, Some(build_occ_reply_payload(local_options_string))))
            }
        }
        Some(OPENVPN_OCC_EXIT) => Err(Error::sentinel(ErrorKind::PeerExit)),
        _ => Ok((true, None)),
    }
}

/// Client action selected when the ping receive timeout expires (`client_timing.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ClientPingTimeoutAction {
    #[default]
    None,
    Restart,
    Exit,
}

/// Resolves the effective client ping receive timeout and action from `TunnelConfiguration`.
///
/// A configured/pushed `ping-exit` takes precedence over `ping-restart` in effective tunnel state.
pub fn effective_client_ping_timeout(
    configuration: &TunnelConfiguration,
) -> (Duration, ClientPingTimeoutAction) {
    if !configuration.ping_exit.is_zero() {
        return (configuration.ping_exit, ClientPingTimeoutAction::Exit);
    }
    if !configuration.ping_restart.is_zero() {
        return (configuration.ping_restart, ClientPingTimeoutAction::Restart);
    }
    (Duration::ZERO, ClientPingTimeoutAction::None)
}

/// Computes the pre-pull `ping-restart` timeout before `PUSH_REPLY` arrives (`client_timing.go`).
pub fn pre_pull_ping_restart(
    timing: &ClientTimingOptions,
    pull_enabled: bool,
    protocol: &str,
) -> Duration {
    if timing.ping_restart_disabled {
        return Duration::ZERO;
    }
    if !timing.ping_restart.is_zero() {
        return timing.ping_restart;
    }
    if pull_enabled && protocol.starts_with("udp") {
        return PRE_PULL_INITIAL_PING_RESTART;
    }
    Duration::ZERO
}

/// Upstream `check_ping_restart` / `check_ping_exit` (`forward.c`): triggers strictly after `threshold`.
pub fn should_exit_for_ping_timeout(
    last_inbound: Option<Instant>,
    now: Instant,
    threshold: Duration,
) -> bool {
    if threshold.is_zero() {
        return false;
    }
    let Some(last_inbound) = last_inbound else {
        return false;
    };
    now.saturating_duration_since(last_inbound) > threshold
}

/// Upstream `check_inactivity_timeout` (`forward.c`): triggers once elapsed `>= inactive_timeout`.
pub fn should_exit_for_inactivity_timeout(
    last_inactivity_reset: Option<Instant>,
    now: Instant,
    inactive_timeout: Duration,
) -> bool {
    if inactive_timeout.is_zero() {
        return false;
    }
    let Some(last_inactivity_reset) = last_inactivity_reset else {
        return false;
    };
    now.saturating_duration_since(last_inactivity_reset) >= inactive_timeout
}

/// Upstream `register_activity` (`forward.h`): zero byte threshold resets on any non-ping activity.
pub fn should_reset_inactivity_timer(
    accumulator: u64,
    byte_count: u64,
    threshold: u64,
) -> (u64, bool) {
    let new_accumulator = accumulator.saturating_add(byte_count);
    if new_accumulator >= threshold {
        (0, true)
    } else {
        (new_accumulator, false)
    }
}

#[derive(Debug, Default)]
struct ActivityState {
    last_inbound: Option<Instant>,
    last_outbound: Option<Instant>,
    inactivity_bytes_accumulator: u64,
    last_inactivity_reset: Option<Instant>,
    session_start: Option<Instant>,
    ping_interval: Duration,
    ping_restart: Duration,
}

/// Thread-safe inbound/outbound liveness, keepalive, session-timeout, and inactivity tracker
/// shared by client keepalive loops (`client_keepalive.go`) and server pingers (`server_ping.go`).
#[derive(Debug, Default)]
pub struct ActivityTracker {
    state: Mutex<ActivityState>,
}

impl ActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_initial_activity(now: Instant) -> Self {
        Self {
            state: Mutex::new(ActivityState {
                last_inbound: Some(now),
                last_outbound: Some(now),
                last_inactivity_reset: Some(now),
                session_start: Some(now),
                ..ActivityState::default()
            }),
        }
    }

    pub fn mark_activity(&self, inbound: bool, outbound: bool) {
        self.mark_activity_at(inbound, outbound, Instant::now());
    }

    pub fn mark_activity_at(&self, inbound: bool, outbound: bool, now: Instant) {
        let mut guard = self.state.lock().unwrap();
        if inbound {
            guard.last_inbound = Some(now);
        }
        if outbound {
            guard.last_outbound = Some(now);
        }
    }

    pub fn mark_inbound(&self) {
        self.mark_activity(true, false);
    }

    pub fn mark_outbound(&self) {
        self.mark_activity(false, true);
    }

    pub fn snapshot_activity(&self) -> (Option<Instant>, Option<Instant>) {
        let guard = self.state.lock().unwrap();
        (guard.last_inbound, guard.last_outbound)
    }

    pub fn reset_inactivity_timer(&self) {
        self.reset_inactivity_timer_at(Instant::now());
    }

    pub fn reset_inactivity_timer_at(&self, now: Instant) {
        let mut guard = self.state.lock().unwrap();
        guard.inactivity_bytes_accumulator = 0;
        guard.last_inactivity_reset = Some(now);
    }

    /// Accumulates non-ping tunnel payload bytes against `minimum_bytes_threshold` (`register_activity`).
    pub fn register_inactivity_bytes(&self, byte_count: usize, minimum_bytes_threshold: u64) {
        self.register_inactivity_bytes_at(byte_count, minimum_bytes_threshold, Instant::now());
    }

    pub fn register_inactivity_bytes_at(
        &self,
        byte_count: usize,
        minimum_bytes_threshold: u64,
        now: Instant,
    ) {
        if byte_count == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        let (new_acc, should_reset) = should_reset_inactivity_timer(
            guard.inactivity_bytes_accumulator,
            byte_count as u64,
            minimum_bytes_threshold,
        );
        guard.inactivity_bytes_accumulator = new_acc;
        if should_reset {
            guard.last_inactivity_reset = Some(now);
        }
    }

    pub fn snapshot_inactivity_reset(&self) -> Option<Instant> {
        self.state.lock().unwrap().last_inactivity_reset
    }

    pub fn note_session_start(&self) {
        self.note_session_start_at(Instant::now());
    }

    pub fn note_session_start_at(&self, now: Instant) {
        self.state.lock().unwrap().session_start = Some(now);
    }

    pub fn session_start(&self) -> Option<Instant> {
        self.state.lock().unwrap().session_start
    }

    pub fn set_durations(&self, ping_interval: Duration, ping_restart: Duration) {
        let mut guard = self.state.lock().unwrap();
        guard.ping_interval = ping_interval;
        guard.ping_restart = ping_restart;
    }

    pub fn current_durations(&self) -> (Duration, Duration) {
        let guard = self.state.lock().unwrap();
        (guard.ping_interval, guard.ping_restart)
    }

    pub fn should_send_ping(&self, now: Instant, ping_interval: Duration) -> bool {
        if ping_interval.is_zero() {
            return false;
        }
        let guard = self.state.lock().unwrap();
        match guard.last_outbound {
            None => true,
            Some(last_out) => now.saturating_duration_since(last_out) >= ping_interval,
        }
    }

    pub fn should_exit_for_session_timeout(&self, now: Instant, session_timeout: Duration) -> bool {
        if session_timeout.is_zero() {
            return false;
        }
        let guard = self.state.lock().unwrap();
        match guard.session_start {
            None => false,
            Some(start) => now.saturating_duration_since(start) >= session_timeout,
        }
    }
}

#[derive(Default)]
struct SenderSlot {
    closed: bool,
    ping_pending: bool,
    occ_message: Option<Vec<u8>>,
}

struct SenderShared {
    slot: Mutex<SenderSlot>,
    cvar: Condvar,
}

/// Non-blocking single-slot outgoing keepalive and OCC message dispatcher (`keepalive.go`).
///
/// Mirrors upstream `check_ping_send_dowork` / `occ_op`: timers and incoming OCC handlers
/// stamp a single outgoing slot without blocking on link writes, and newer OCC messages
/// replace any unsent OCC message still waiting.
pub struct DataChannelMessageSender {
    shared: Arc<SenderShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DataChannelMessageSender {
    pub fn start<F>(write_data_packet: F) -> Arc<Self>
    where
        F: Fn(&[u8]) -> Result<()> + Send + 'static,
    {
        let shared = Arc::new(SenderShared {
            slot: Mutex::new(SenderSlot::default()),
            cvar: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            loop {
                let message = {
                    let mut guard = worker_shared.slot.lock().unwrap();
                    while !guard.closed && !guard.ping_pending && guard.occ_message.is_none() {
                        guard = worker_shared.cvar.wait(guard).unwrap();
                    }
                    if guard.closed {
                        return;
                    }
                    if guard.ping_pending {
                        guard.ping_pending = false;
                        OPENVPN_PING_PACKET.to_vec()
                    } else if let Some(occ) = guard.occ_message.take() {
                        occ
                    } else {
                        continue;
                    }
                };
                let _ = write_data_packet(&message);
            }
        });
        Arc::new(Self {
            shared,
            worker: Mutex::new(Some(handle)),
        })
    }

    pub fn send_ping(&self) {
        let mut guard = self.shared.slot.lock().unwrap();
        if guard.closed {
            return;
        }
        guard.ping_pending = true;
        drop(guard);
        self.shared.cvar.notify_one();
    }

    pub fn send_occ_message(&self, payload: Vec<u8>) {
        if payload.is_empty() {
            return;
        }
        let mut guard = self.shared.slot.lock().unwrap();
        if guard.closed {
            return;
        }
        guard.occ_message = Some(payload);
        drop(guard);
        self.shared.cvar.notify_one();
    }

    pub fn shutdown(&self) {
        {
            let mut guard = self.shared.slot.lock().unwrap();
            if guard.closed {
                return;
            }
            guard.closed = true;
            guard.ping_pending = false;
            guard.occ_message = None;
        }
        self.shared.cvar.notify_all();
        if let Some(handle) = self.worker.lock().unwrap().take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for DataChannelMessageSender {
    fn drop(&mut self) {
        let mut guard = self.shared.slot.lock().unwrap();
        if !guard.closed {
            guard.closed = true;
            guard.ping_pending = false;
            guard.occ_message = None;
            drop(guard);
            self.shared.cvar.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_and_occ_filtering_covers_static_key_and_tls_modes() {
        assert!(is_openvpn_ping_packet(&OPENVPN_PING_PACKET));
        assert!(!is_occ_packet(&OPENVPN_PING_PACKET));
        assert_eq!(
            receive_data_channel_message(&OPENVPN_PING_PACKET, "").unwrap(),
            (true, None)
        );

        // Commit 494cce5: OCC_REQUEST in static_key mode (empty options string) must be consumed, never passed to tunnel
        let occ_req = build_occ_request_payload();
        assert!(is_occ_packet(&occ_req));
        assert_eq!(
            receive_data_channel_message(&occ_req, "").unwrap(),
            (true, None)
        );

        // In TLS mode with local options string, OCC_REQUEST produces NUL-terminated OCC_REPLY
        let (consumed, reply) = receive_data_channel_message(&occ_req, "V4,dev-type tun").unwrap();
        assert!(consumed);
        let reply = reply.unwrap();
        assert!(reply.starts_with(&OPENVPN_OCC_MAGIC));
        assert_eq!(reply[16], OPENVPN_OCC_REPLY);
        assert_eq!(&reply[17..], b"V4,dev-type tun\0");

        // Bare 16-byte OCC magic without opcode is still consumed as OCC
        assert!(is_occ_packet(&OPENVPN_OCC_MAGIC));
        assert_eq!(
            receive_data_channel_message(&OPENVPN_OCC_MAGIC, "V4").unwrap(),
            (true, None)
        );

        // OCC_EXIT returns PeerExit
        assert!(is_explicit_exit_notify(&EXPLICIT_EXIT_NOTIFY));
        let err = receive_data_channel_message(&EXPLICIT_EXIT_NOTIFY, "").unwrap_err();
        assert!(err.is(ErrorKind::PeerExit));

        // Normal IPv4 packet passes through untouched
        let ipv4_pkt = [
            0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 8, 0, 2, 10, 8, 0, 1,
        ];
        assert_eq!(
            receive_data_channel_message(&ipv4_pkt, "V4").unwrap(),
            (false, None)
        );
    }

    #[test]
    fn client_ping_and_inactivity_timeouts_match_upstream_boundaries() {
        let mut cfg = TunnelConfiguration::default();
        assert_eq!(
            effective_client_ping_timeout(&cfg),
            (Duration::ZERO, ClientPingTimeoutAction::None)
        );
        cfg.ping_restart = Duration::from_secs(30);
        assert_eq!(
            effective_client_ping_timeout(&cfg),
            (Duration::from_secs(30), ClientPingTimeoutAction::Restart)
        );
        cfg.ping_exit = Duration::from_secs(45);
        assert_eq!(
            effective_client_ping_timeout(&cfg),
            (Duration::from_secs(45), ClientPingTimeoutAction::Exit)
        );

        let t0 = Instant::now();
        // Ping timeout uses strict `>`
        assert!(!should_exit_for_ping_timeout(
            Some(t0),
            t0 + Duration::from_secs(10),
            Duration::from_secs(10)
        ));
        assert!(should_exit_for_ping_timeout(
            Some(t0),
            t0 + Duration::from_secs(10) + Duration::from_nanos(1),
            Duration::from_secs(10)
        ));

        // Inactivity timeout uses `>=`
        assert!(should_exit_for_inactivity_timeout(
            Some(t0),
            t0 + Duration::from_secs(10),
            Duration::from_secs(10)
        ));

        let tracker = ActivityTracker::with_initial_activity(t0);
        tracker.register_inactivity_bytes_at(50, 100, t0 + Duration::from_secs(3));
        assert_eq!(tracker.snapshot_inactivity_reset(), Some(t0));
        tracker.register_inactivity_bytes_at(50, 100, t0 + Duration::from_secs(6));
        assert_eq!(
            tracker.snapshot_inactivity_reset(),
            Some(t0 + Duration::from_secs(6))
        );
    }
}
