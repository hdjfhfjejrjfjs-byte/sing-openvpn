use std::io::{self, Read, Write};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore as _;

use crate::control::directives::tls_control_string_payload;
use crate::error::{Error, ErrorKind, Result};

pub const TLS_KEY_METHOD_2: u8 = 2;
pub const KEY_METHOD_2_HEADER_PREFIX: [u8; 5] = [0, 0, 0, 0, TLS_KEY_METHOD_2];
pub const MAX_CONTROL_RECORD_SIZE: usize = 65536;
pub const PRIMARY_CONTROL_STREAM_POLL_INTERVAL: Duration = Duration::from_secs(1);

const KM2_PRE_MASTER_LEN: usize = 48;
const KM2_RANDOM_LEN: usize = 32;
const KM2_CLIENT_KEY_SOURCE_LEN: usize = KM2_PRE_MASTER_LEN + KM2_RANDOM_LEN * 2;
const KM2_SERVER_KEY_SOURCE_LEN: usize = KM2_RANDOM_LEN * 2;

/// Key-Method 2 random material (`h_rust_support.go:tlsKeyMethodKeySource`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMethod2KeySource {
    /// 48-byte pre-master secret (present on client -> server Key-Method 2 messages; empty on server -> client).
    pub pre_master: Vec<u8>,
    pub random1: [u8; KM2_RANDOM_LEN],
    pub random2: [u8; KM2_RANDOM_LEN],
}

impl Default for KeyMethod2KeySource {
    fn default() -> Self {
        Self {
            pre_master: Vec::new(),
            random1: [0u8; KM2_RANDOM_LEN],
            random2: [0u8; KM2_RANDOM_LEN],
        }
    }
}

impl KeyMethod2KeySource {
    pub fn generate(is_client: bool) -> Result<Self> {
        let mut rng = rand::thread_rng();
        let mut random1 = [0u8; KM2_RANDOM_LEN];
        let mut random2 = [0u8; KM2_RANDOM_LEN];
        rng.fill_bytes(&mut random1);
        rng.fill_bytes(&mut random2);
        let pre_master = if is_client {
            let mut pm = vec![0u8; KM2_PRE_MASTER_LEN];
            rng.fill_bytes(&mut pm);
            pm
        } else {
            Vec::new()
        };
        Ok(Self {
            pre_master,
            random1,
            random2,
        })
    }

    pub fn is_complete_client(&self) -> bool {
        self.pre_master.len() == KM2_PRE_MASTER_LEN
    }
}

/// Parsed OpenVPN Key-Method 2 handshake payload (`h_rust_support.go:tlsKeyMethodMessage`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyMethod2Message {
    pub options_string: String,
    pub username: String,
    pub password: String,
    pub peer_info: String,
    pub key_source: KeyMethod2KeySource,
}

fn write_km2_nonempty_string(out: &mut Vec<u8>, value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::msg("key-method 2 string contains interior NUL byte"));
    }
    let wire_len = bytes
        .len()
        .checked_add(1)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| Error::msg("key-method 2 string exceeds uint16 length"))?;
    out.extend_from_slice(&wire_len.to_be_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(())
}

fn read_km2_string(payload: &[u8], cursor: &mut usize) -> Result<String> {
    if *cursor + 2 > payload.len() {
        return Err(Error::msg("truncated key-method 2 string length"));
    }
    let len = u16::from_be_bytes([payload[*cursor], payload[*cursor + 1]]) as usize;
    *cursor += 2;
    if len == 0 {
        return Ok(String::new());
    }
    if *cursor + len > payload.len() {
        return Err(Error::msg("truncated key-method 2 string body"));
    }
    let raw = &payload[*cursor..*cursor + len];
    *cursor += len;
    if raw.last() != Some(&0) {
        return Err(Error::msg("key-method 2 string missing trailing NUL"));
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(len - 1);
    Ok(String::from_utf8_lossy(&raw[..end]).into_owned())
}

/// Serializes an OpenVPN Key-Method 2 binary payload (`ssl.c:key_method_2_write`).
pub fn build_key_method_2_payload(is_server: bool, message: &KeyMethod2Message) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&KEY_METHOD_2_HEADER_PREFIX);
    if !is_server {
        if message.key_source.pre_master.len() != KM2_PRE_MASTER_LEN {
            return Err(Error::msg(
                "client key-method 2 requires 48-byte pre-master secret",
            ));
        }
        out.extend_from_slice(&message.key_source.pre_master);
    }
    out.extend_from_slice(&message.key_source.random1);
    out.extend_from_slice(&message.key_source.random2);

    write_km2_nonempty_string(&mut out, &message.options_string)?;
    write_km2_nonempty_string(&mut out, &message.username)?;
    write_km2_nonempty_string(&mut out, &message.password)?;
    write_km2_nonempty_string(&mut out, &message.peer_info)?;

    Ok(out)
}

/// Parses an OpenVPN Key-Method 2 binary payload (`ssl.c:key_method_2_read`).
///
/// `from_server` must be `true` when parsing a server -> client payload (no `pre_master`),
/// and `false` when parsing a client -> server payload.
pub fn parse_key_method_2_payload(payload: &[u8], from_server: bool) -> Result<KeyMethod2Message> {
    let min_header = 5 + if from_server {
        KM2_SERVER_KEY_SOURCE_LEN
    } else {
        KM2_CLIENT_KEY_SOURCE_LEN
    };
    if payload.len() < min_header {
        return Err(Error::msg("key-method 2 payload too short"));
    }
    if payload[..4] != [0, 0, 0, 0] || (payload[4] & 0x0F) != TLS_KEY_METHOD_2 {
        return Err(Error::msg("invalid key-method 2 header"));
    }

    let mut cursor = 5;
    let pre_master = if !from_server {
        let pm = payload[cursor..cursor + KM2_PRE_MASTER_LEN].to_vec();
        cursor += KM2_PRE_MASTER_LEN;
        pm
    } else {
        Vec::new()
    };
    let mut random1 = [0u8; KM2_RANDOM_LEN];
    random1.copy_from_slice(&payload[cursor..cursor + KM2_RANDOM_LEN]);
    cursor += KM2_RANDOM_LEN;
    let mut random2 = [0u8; KM2_RANDOM_LEN];
    random2.copy_from_slice(&payload[cursor..cursor + KM2_RANDOM_LEN]);
    cursor += KM2_RANDOM_LEN;

    let options_string = read_km2_string(payload, &mut cursor)?;
    let mut username = String::new();
    let mut password = String::new();
    let mut peer_info = String::new();
    if from_server {
        // Upstream OpenVPN servers emit `(options_string, peer_info)`, openvpn3 emits
        // `(options_string)`, and sing-openvpn emits `(options_string, "", "", peer_info)`.
        let mut extras = Vec::with_capacity(3);
        while cursor < payload.len() && extras.len() < 3 {
            extras.push(read_km2_string(payload, &mut cursor)?);
        }
        match extras.len() {
            1 => {
                peer_info = extras.pop().unwrap_or_default();
            }
            2 => {
                password = extras.pop().unwrap_or_default();
                username = extras.pop().unwrap_or_default();
            }
            3 => {
                peer_info = extras.pop().unwrap_or_default();
                password = extras.pop().unwrap_or_default();
                username = extras.pop().unwrap_or_default();
            }
            _ => {}
        }
    } else {
        for field in [&mut username, &mut password, &mut peer_info] {
            if cursor >= payload.len() {
                break;
            }
            *field = read_km2_string(payload, &mut cursor)?;
        }
    }

    Ok(KeyMethod2Message {
        options_string,
        username,
        password,
        peer_info,
        key_source: KeyMethod2KeySource {
            pre_master,
            random1,
            random2,
        },
    })
}

/// Hint for disambiguating binary Key-Method 2 payloads on [`ControlReadBuffer`] / [`ControlStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlPeerRole {
    /// Automatically detects server vs client Key-Method 2 layout from the `options_string` header.
    #[default]
    Auto,
    /// Local endpoint is a TLS client reading server -> client Key-Method 2 frames.
    ExpectServerKeyMethod,
    /// Local endpoint is a TLS server reading client -> server Key-Method 2 frames.
    ExpectClientKeyMethod,
}

/// Decoded frame from OpenVPN's hybrid TLS control stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlFrame {
    /// Binary Key-Method 2 frame (`[0, 0, 0, 0, 2, ...]`).
    KeyMethod2(Vec<u8>),
    /// NUL-terminated ASCII control directive (`PUSH_REQUEST\0`, `PUSH_REPLY,...\0`, `AUTH_FAILED...\0`, etc.).
    ControlString(Vec<u8>),
}

impl ControlFrame {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::KeyMethod2(b) | Self::ControlString(b) => b,
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::KeyMethod2(b) | Self::ControlString(b) => b,
        }
    }

    pub fn is_key_method_2(&self) -> bool {
        matches!(self, Self::KeyMethod2(_))
    }
}

/// Stateful incremental framer for OpenVPN's hybrid TLS control channel.
///
/// Supports arbitrary read chunk boundaries (1-byte splits as well as coalesced frames) across both
/// binary Key-Method 2 frames (`[0, 0, 0, 0, 2, ...]`) and NUL-terminated control strings.
#[derive(Debug, Clone, Default)]
pub struct ControlReadBuffer {
    buf: Vec<u8>,
    peer_role: ControlPeerRole,
}

impl ControlReadBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_peer_role(peer_role: ControlPeerRole) -> Self {
        Self {
            buf: Vec::new(),
            peer_role,
        }
    }

    pub fn peer_role(&self) -> ControlPeerRole {
        self.peer_role
    }

    pub fn set_peer_role(&mut self, peer_role: ControlPeerRole) {
        self.peer_role = peer_role;
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Attempts to extract the next complete [`ControlFrame`] from the buffer.
    ///
    /// Pass `at_eof = true` when the underlying reader returned `0` bytes.
    pub fn try_next_frame(&mut self, at_eof: bool) -> Result<Option<ControlFrame>> {
        self.try_next_frame_with_boundary(false, at_eof)
    }

    /// Attempts to extract the next complete [`ControlFrame`] from the buffer, optionally treating
    /// the current end of `self.buf` as a TLS record boundary (`at_record_boundary = true`).
    pub fn try_next_frame_with_boundary(
        &mut self,
        at_record_boundary: bool,
        at_eof: bool,
    ) -> Result<Option<ControlFrame>> {
        if self.buf.is_empty() {
            return Ok(None);
        }

        // Case 1: Non-NUL leading byte -> NUL-terminated control directive string.
        if self.buf[0] != 0 {
            if let Some(nul_pos) = self.buf.iter().position(|&b| b == 0) {
                let frame: Vec<u8> = self.buf.drain(..=nul_pos).collect();
                return Ok(Some(ControlFrame::ControlString(frame)));
            }
            if at_eof || at_record_boundary {
                let frame = std::mem::take(&mut self.buf);
                return Ok(Some(ControlFrame::ControlString(frame)));
            }
            if self.buf.len() > MAX_CONTROL_RECORD_SIZE {
                return Err(Error::new(
                    ErrorKind::PacketTooLarge,
                    "control string exceeds maximum record size",
                ));
            }
            return Ok(None);
        }

        // Case 2: Leading 0x00 byte -> either `[0, 0, 0, 0, 2, ...]` Key-Method 2 or standalone NUL.
        let zero_prefix_check = self.buf.len().min(4);
        if self.buf[1..zero_prefix_check].iter().any(|&b| b != 0) {
            let frame: Vec<u8> = self.buf.drain(..1).collect();
            return Ok(Some(ControlFrame::ControlString(frame)));
        }

        if self.buf.len() < 5 {
            if at_eof {
                if self.buf.len() == 1 {
                    let frame: Vec<u8> = self.buf.drain(..1).collect();
                    return Ok(Some(ControlFrame::ControlString(frame)));
                }
                return Err(Error::from(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated OpenVPN control header",
                )));
            }
            return Ok(None);
        }

        if (self.buf[4] & 0x0F) != TLS_KEY_METHOD_2 {
            return Err(Error::msg(format!(
                "unknown OpenVPN key_method/flags: 0x{:02x}",
                self.buf[4]
            )));
        }

        let from_server = match self.peer_role {
            ControlPeerRole::ExpectServerKeyMethod => true,
            ControlPeerRole::ExpectClientKeyMethod => false,
            ControlPeerRole::Auto => {
                const SRV_OPT_LEN_OFFSET: usize = 5 + KM2_SERVER_KEY_SOURCE_LEN;
                if self.buf.len() < SRV_OPT_LEN_OFFSET + 2 {
                    return Self::need_more(at_eof);
                }
                let candidate_opt_len = u16::from_be_bytes([
                    self.buf[SRV_OPT_LEN_OFFSET],
                    self.buf[SRV_OPT_LEN_OFFSET + 1],
                ]) as usize;
                if (4..=2048).contains(&candidate_opt_len) {
                    let opt_end = SRV_OPT_LEN_OFFSET + 2 + candidate_opt_len;
                    if self.buf.len() < opt_end {
                        return Self::need_more(at_eof);
                    }
                    let opt_slice = &self.buf[SRV_OPT_LEN_OFFSET + 2..opt_end];
                    opt_slice.last() == Some(&0)
                        && opt_slice.starts_with(b"V4,")
                        && opt_slice[..opt_slice.len() - 1]
                            .iter()
                            .all(|&b| (0x20..=0x7e).contains(&b))
                } else {
                    false
                }
            }
        };

        let mut pos = 5 + if from_server {
            KM2_SERVER_KEY_SOURCE_LEN
        } else {
            KM2_CLIENT_KEY_SOURCE_LEN
        };

        // Mandatory `options_string` length-prefixed field.
        if self.buf.len() < pos + 2 {
            return Self::need_more(at_eof);
        }
        let opt_len = u16::from_be_bytes([self.buf[pos], self.buf[pos + 1]]) as usize;
        pos += 2;
        if pos + opt_len > MAX_CONTROL_RECORD_SIZE {
            return Err(Error::new(
                ErrorKind::PacketTooLarge,
                "key-method 2 string exceeds maximum record size",
            ));
        }
        if self.buf.len() < pos + opt_len {
            return Self::need_more(at_eof);
        }
        pos += opt_len;

        // Up to 3 trailing length-prefixed strings (`username`, `password`, `peer_info`).
        // ASCII control directives (`AUTH_*`, `PUSH_*`, `INFO*`, `RESTART*`, `HALT*`, `EXIT*`, `CR_*`)
        // all start with `'A'..='Z'` (`>= 0x41`), whereas any valid string length (`< 16384`) has
        // high byte `< 0x40`.
        for _ in 0..3 {
            if self.buf.len() == pos {
                if at_eof || at_record_boundary {
                    break;
                }
                return Self::need_more(at_eof);
            }
            if self.buf[pos] >= 0x40 {
                break;
            }
            if self.buf.len() < pos + 2 {
                return Self::need_more(at_eof);
            }
            let extra_len = u16::from_be_bytes([self.buf[pos], self.buf[pos + 1]]) as usize;
            if pos + 2 + extra_len > MAX_CONTROL_RECORD_SIZE {
                return Err(Error::new(
                    ErrorKind::PacketTooLarge,
                    "key-method 2 string exceeds maximum record size",
                ));
            }
            if self.buf.len() < pos + 2 + extra_len {
                return Self::need_more(at_eof);
            }
            pos += 2 + extra_len;
        }

        let frame: Vec<u8> = self.buf.drain(..pos).collect();
        Ok(Some(ControlFrame::KeyMethod2(frame)))
    }

    fn need_more(at_eof: bool) -> Result<Option<ControlFrame>> {
        if at_eof {
            Err(Error::from(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated key-method 2 frame",
            )))
        } else {
            Ok(None)
        }
    }
}

/// Hybrid OpenVPN TLS control stream wrapper over any `S: Read + Write`.
///
/// Transparently frames both binary Key-Method 2 records (`[0, 0, 0, 0, 2, ...]`) and
/// NUL-terminated control directives (`PUSH_REQUEST\0`, `PUSH_REPLY,...\0`, `AUTH_FAILED...\0`,
/// `AUTH_PENDING...\0`, `INFO_PRE...\0`, `RESTART...\0`, `HALT...\0`, `EXIT\0`, `CR_RESPONSE,...\0`).
#[derive(Debug)]
pub struct ControlStream<S> {
    stream: S,
    read_buffer: ControlReadBuffer,
}

impl<S> ControlStream<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buffer: ControlReadBuffer::new(),
        }
    }

    pub fn new_client(stream: S) -> Self {
        Self {
            stream,
            read_buffer: ControlReadBuffer::with_peer_role(ControlPeerRole::ExpectServerKeyMethod),
        }
    }

    pub fn new_server(stream: S) -> Self {
        Self {
            stream,
            read_buffer: ControlReadBuffer::with_peer_role(ControlPeerRole::ExpectClientKeyMethod),
        }
    }

    pub fn with_parts(stream: S, read_buffer: ControlReadBuffer) -> Self {
        Self {
            stream,
            read_buffer,
        }
    }

    pub fn into_parts(self) -> (S, ControlReadBuffer) {
        (self.stream, self.read_buffer)
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn read_buffer(&self) -> &ControlReadBuffer {
        &self.read_buffer
    }

    pub fn read_buffer_mut(&mut self) -> &mut ControlReadBuffer {
        &mut self.read_buffer
    }
}

impl<S: Read + Write> ControlStream<S> {
    /// Reads the next complete [`ControlFrame`] from the stream, preserving partial bytes across timeouts.
    pub fn read_frame(&mut self) -> Result<ControlFrame> {
        let mut scratch = [0u8; 4096];
        loop {
            if let Some(frame) = self.read_buffer.try_next_frame(false)? {
                return Ok(frame);
            }
            match self.stream.read(&mut scratch) {
                Ok(0) => {
                    if let Some(frame) = self.read_buffer.try_next_frame(true)? {
                        return Ok(frame);
                    }
                    return Err(Error::from(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "control stream closed",
                    )));
                }
                Ok(n) => {
                    self.read_buffer.push_bytes(&scratch[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(Error::from(err)),
            }
        }
    }

    /// Reads the next raw control record (`KeyMethod2` or `ControlString` bytes).
    pub fn read_record(&mut self) -> Result<Vec<u8>> {
        self.read_frame().map(ControlFrame::into_bytes)
    }

    /// Reads and parses a Key-Method 2 handshake message.
    pub fn read_key_method_2(&mut self, from_server: bool) -> Result<KeyMethod2Message> {
        let prev_role = self.read_buffer.peer_role();
        self.read_buffer.set_peer_role(if from_server {
            ControlPeerRole::ExpectServerKeyMethod
        } else {
            ControlPeerRole::ExpectClientKeyMethod
        });
        let frame_res = self.read_frame();
        self.read_buffer.set_peer_role(prev_role);
        let frame = frame_res?;
        parse_key_method_2_payload(frame.as_bytes(), from_server)
    }

    /// Serializes and writes a Key-Method 2 handshake message.
    pub fn write_key_method_2(
        &mut self,
        is_server: bool,
        message: &KeyMethod2Message,
    ) -> Result<()> {
        let payload = build_key_method_2_payload(is_server, message)?;
        self.write_raw(&payload)
    }

    /// Writes a NUL-terminated control payload (`tlsControlStringPayload`).
    pub fn write_control_payload(&mut self, payload: &[u8]) -> Result<()> {
        let terminated = tls_control_string_payload(payload);
        self.write_raw(&terminated)
    }

    /// Writes a NUL-terminated control directive string (e.g. `"PUSH_REQUEST"` or `"EXIT"`).
    pub fn write_control_string(&mut self, directive: &str) -> Result<()> {
        self.write_control_payload(directive.as_bytes())
    }

    /// Writes raw bytes to the underlying stream and flushes.
    pub fn write_raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream.write_all(bytes)?;
        self.stream.flush()?;
        Ok(())
    }
}

/// Snapshot returned by [`PrimaryControlStream::snapshot`] (`control_stream.go`).
#[derive(Debug, Clone)]
pub struct PrimaryStreamSnapshot<C> {
    pub channel: Option<C>,
    pub sequence: u64,
    pub epoch: u64,
}

#[derive(Debug)]
struct PrimaryControlState<C> {
    channel: Option<C>,
    sequence: u64,
    handover: u64,
    installed: bool,
    epoch: u64,
    closed: bool,
}

/// Tracks `session->key[KS_PRIMARY]` across soft-reset renegotiations (`control_stream.go:tlsPrimaryControlStream`).
///
/// Parks control reads/writes while a soft-reset handover is in flight, discarding any retired
/// key state's buffered plaintext once a newer sequence is promoted.
#[derive(Debug)]
pub struct PrimaryControlStream<C> {
    state: Mutex<PrimaryControlState<C>>,
    cvar: Condvar,
}

impl<C> Default for PrimaryControlStream<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> PrimaryControlStream<C> {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PrimaryControlState {
                channel: None,
                sequence: 0,
                handover: 0,
                installed: false,
                epoch: 0,
                closed: false,
            }),
            cvar: Condvar::new(),
        }
    }

    pub fn install(&self, channel: C, sequence: u64)
    where
        C: Clone,
    {
        let mut guard = self.state.lock().unwrap();
        if guard.installed && sequence < guard.sequence {
            return;
        }
        guard.channel = Some(channel);
        guard.sequence = sequence;
        guard.installed = true;
        if guard.handover <= sequence {
            guard.handover = 0;
        }
        guard.epoch = guard.epoch.wrapping_add(1);
        drop(guard);
        self.cvar.notify_all();
    }

    pub fn begin_handover(&self, sequence: u64) {
        let mut guard = self.state.lock().unwrap();
        if sequence <= guard.sequence || sequence <= guard.handover {
            return;
        }
        guard.handover = sequence;
        guard.epoch = guard.epoch.wrapping_add(1);
        drop(guard);
        self.cvar.notify_all();
    }

    pub fn abort_handover(&self, sequence: u64) {
        let mut guard = self.state.lock().unwrap();
        if guard.handover != sequence {
            return;
        }
        guard.handover = 0;
        guard.epoch = guard.epoch.wrapping_add(1);
        drop(guard);
        self.cvar.notify_all();
    }

    pub fn snapshot(&self) -> PrimaryStreamSnapshot<C>
    where
        C: Clone,
    {
        let guard = self.state.lock().unwrap();
        if guard.handover != 0 || !guard.installed {
            return PrimaryStreamSnapshot {
                channel: None,
                sequence: 0,
                epoch: guard.epoch,
            };
        }
        PrimaryStreamSnapshot {
            channel: guard.channel.clone(),
            sequence: guard.sequence,
            epoch: guard.epoch,
        }
    }

    pub fn is_current(&self, sequence: u64) -> bool {
        let guard = self.state.lock().unwrap();
        guard.handover == 0 && guard.installed && guard.sequence == sequence
    }

    pub fn current_channel(&self) -> Option<C>
    where
        C: Clone,
    {
        self.state.lock().unwrap().channel.clone()
    }

    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.closed = true;
        guard.epoch = guard.epoch.wrapping_add(1);
        drop(guard);
        self.cvar.notify_all();
    }

    /// Waits until the primary stream state changes past `observed_epoch` or `deadline` expires.
    pub fn await_change(&self, observed_epoch: u64, deadline: Instant) -> Result<()> {
        let mut guard = self.state.lock().unwrap();
        while !guard.closed && guard.epoch == observed_epoch {
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
            }
            let (next_guard, _) = self.cvar.wait_timeout(guard, deadline - now).unwrap();
            guard = next_guard;
        }
        if guard.closed {
            return Err(Error::from(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "primary control stream closed",
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct OneByteChunkReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl Read for OneByteChunkReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    impl Write for OneByteChunkReader {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn hybrid_stream_frames_key_method_2_and_nul_control_strings_across_1_byte_reads() {
        let client_ks = KeyMethod2KeySource::generate(true).unwrap();
        let client_msg = KeyMethod2Message {
            options_string: "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth SHA256,keysize 256,key-method 2,tls-client".into(),
            username: "alice".into(),
            password: "secret".into(),
            peer_info: "IV_VER=2.6.14\nIV_CIPHERS=AES-256-GCM\n".into(),
            key_source: client_ks,
        };
        let server_ks = KeyMethod2KeySource::generate(false).unwrap();
        let server_msg = KeyMethod2Message {
            options_string: "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth SHA256,keysize 256,key-method 2,tls-server".into(),
            username: String::new(),
            password: String::new(),
            peer_info: "IV_PROTO=138\nIV_NCP=2\n".into(),
            key_source: server_ks,
        };

        // Coalesce client KM2 + PUSH_REQUEST\0 + CR_RESPONSE\0 + EXIT\0 and read 1 byte at a time in Auto mode
        let mut wire = build_key_method_2_payload(false, &client_msg).unwrap();
        wire.extend_from_slice(b"PUSH_REQUEST\0");
        wire.extend_from_slice(b"CR_RESPONSE,NDI0MjQy\0");
        wire.extend_from_slice(b"EXIT\0");

        let mut srv_stream = ControlStream::new(OneByteChunkReader { data: wire, pos: 0 });
        let f1 = srv_stream.read_frame().unwrap();
        assert!(f1.is_key_method_2());
        let parsed_client = parse_key_method_2_payload(f1.as_bytes(), false).unwrap();
        assert_eq!(parsed_client, client_msg);
        assert_eq!(srv_stream.read_record().unwrap(), b"PUSH_REQUEST\0");
        assert_eq!(srv_stream.read_record().unwrap(), b"CR_RESPONSE,NDI0MjQy\0");
        assert_eq!(srv_stream.read_record().unwrap(), b"EXIT\0");

        // Coalesce server KM2 + INFO_PRE + AUTH_PENDING + PUSH_REPLY and read in Auto mode
        let mut srv_wire = build_key_method_2_payload(true, &server_msg).unwrap();
        srv_wire.extend_from_slice(b"INFO_PRE,OPEN_URL:https://sso.example\0");
        srv_wire.extend_from_slice(b"AUTH_PENDING,timeout 30\0");
        srv_wire
            .extend_from_slice(b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,cipher AES-256-GCM\0");

        let mut cli_stream = ControlStream::new(Cursor::new(srv_wire));
        let parsed_srv = cli_stream.read_key_method_2(true).unwrap();
        assert_eq!(parsed_srv, server_msg);
        assert_eq!(
            cli_stream.read_record().unwrap(),
            b"INFO_PRE,OPEN_URL:https://sso.example\0"
        );
        assert_eq!(
            cli_stream.read_record().unwrap(),
            b"AUTH_PENDING,timeout 30\0"
        );
        assert_eq!(
            cli_stream.read_record().unwrap(),
            b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,cipher AES-256-GCM\0"
        );
    }

    #[test]
    fn primary_control_stream_handover_parks_and_promotes_cleanly() {
        let primary = PrimaryControlStream::<&'static str>::new();
        primary.install("ch0", 0);
        assert_eq!(primary.snapshot().channel, Some("ch0"));
        assert!(primary.is_current(0));

        primary.begin_handover(1);
        assert_eq!(primary.snapshot().channel, None);
        assert!(!primary.is_current(0));

        primary.abort_handover(1);
        assert_eq!(primary.snapshot().channel, Some("ch0"));
        assert!(primary.is_current(0));

        primary.begin_handover(2);
        primary.install("ch2", 2);
        assert_eq!(primary.snapshot().channel, Some("ch2"));
        assert!(primary.is_current(2));
        assert!(!primary.is_current(0));
    }
}
