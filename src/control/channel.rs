use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::crypto::{TlsControlProtection, append_tls_crypt_v2_wrapped_client_key};
use crate::error::{Error, Result};
use crate::ip_prefix::unmap_ip;
use crate::mss::{IPV4_HEADER_MIN_LENGTH, IPV6_HEADER_LENGTH, UDP_HEADER_LENGTH};
use crate::net_io::net_closed_error;
use crate::proto::{
    ACKNOWLEDGMENT_SET_CAPACITY, IncomingReliableState, MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, Opcode,
    OutgoingReliableState, PACKET_ID_LENGTH, Packet, PacketConnection, SESSION_ID_LENGTH,
    SessionManager,
};

pub const TLS_CONTROL_PAYLOAD_SIZE: usize = 1024;
pub const TLS_CONTROL_CHANNEL_MTU: usize = 1250;

pub fn is_control_or_acknowledgment_opcode(opcode: Opcode) -> bool {
    opcode.is_control() || opcode == Opcode::ACKNOWLEDGMENT_V1
}

pub fn is_tls_hard_reset_opcode(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::CONTROL_HARD_RESET_CLIENT_V1
            | Opcode::CONTROL_HARD_RESET_SERVER_V1
            | Opcode::CONTROL_HARD_RESET_CLIENT_V2
            | Opcode::CONTROL_HARD_RESET_SERVER_V2
            | Opcode::CONTROL_HARD_RESET_CLIENT_V3
    )
}

pub type OnDataPacketsFn = Arc<dyn Fn(Vec<Packet>) + Send + Sync>;
pub type OnSoftResetFn = Arc<dyn Fn(Packet) + Send + Sync>;
pub type ActivityFn = Arc<dyn Fn() + Send + Sync>;

struct ReadState {
    buf: VecDeque<u8>,
    closed: bool,
}

struct Deadlines {
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

struct ActivityObservers {
    read_activity: Option<ActivityFn>,
    write_activity: Option<ActivityFn>,
}

/// Reliable OpenVPN control channel multiplexing TLS records and data packets over a `PacketConnection`
/// (`tlsControlChannel` in `control_channel.go`).
pub struct TlsControlChannel {
    pub packet_connection: Arc<dyn PacketConnection>,
    pub session_manager: Arc<SessionManager>,
    pub protection: TlsControlProtection,
    pub outgoing: OutgoingReliableState,
    pub incoming: IncomingReliableState,
    on_data_packets: Option<OnDataPacketsFn>,
    on_soft_reset: Option<OnSoftResetFn>,
    wrapped_client_key: Vec<u8>,

    read_state: Mutex<ReadState>,
    read_cvar: Condvar,

    closed: AtomicBool,
    sender_wake: (Mutex<bool>, Condvar),
    worker_handles: Mutex<Vec<JoinHandle<()>>>,

    outgoing_pending: Mutex<VecDeque<u8>>,
    deadlines: Mutex<Deadlines>,
    activity: RwLock<ActivityObservers>,

    renegotiation_channels: Mutex<HashMap<u8, Arc<TlsControlChannel>>>,
}

impl TlsControlChannel {
    pub fn new(
        packet_connection: Arc<dyn PacketConnection>,
        session_manager: Arc<SessionManager>,
        protection: TlsControlProtection,
        on_data_packets: Option<OnDataPacketsFn>,
        on_soft_reset: Option<OnSoftResetFn>,
        wrapped_client_key: Vec<u8>,
    ) -> Arc<Self> {
        Arc::new(Self {
            packet_connection,
            session_manager,
            protection,
            outgoing: OutgoingReliableState::new(),
            incoming: IncomingReliableState::new(),
            on_data_packets,
            on_soft_reset,
            wrapped_client_key,
            read_state: Mutex::new(ReadState {
                buf: VecDeque::new(),
                closed: false,
            }),
            read_cvar: Condvar::new(),
            closed: AtomicBool::new(false),
            sender_wake: (Mutex::new(false), Condvar::new()),
            worker_handles: Mutex::new(Vec::new()),
            outgoing_pending: Mutex::new(VecDeque::new()),
            deadlines: Mutex::new(Deadlines {
                read_deadline: None,
                write_deadline: None,
            }),
            activity: RwLock::new(ActivityObservers {
                read_activity: None,
                write_activity: None,
            }),
            renegotiation_channels: Mutex::new(HashMap::new()),
        })
    }

    pub fn start_loops(self: &Arc<Self>, spawn_reader: bool) {
        let mut handles = self.worker_handles.lock().unwrap();
        if spawn_reader {
            let ch = Arc::clone(self);
            handles.push(thread::spawn(move || ch.run_reader()));
        }
        let ch = Arc::clone(self);
        handles.push(thread::spawn(move || ch.run_sender()));
    }

    pub fn register_renegotiation_channel(
        &self,
        key_id: u8,
        channel: Arc<TlsControlChannel>,
    ) -> Result<()> {
        let (read_act, write_act) = self.activity_observers();
        channel.set_activity_observers(read_act, write_act);
        let mut map = self.renegotiation_channels.lock().unwrap();
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::from(net_closed_error()));
        }
        map.insert(key_id, channel);
        Ok(())
    }

    pub fn unregister_renegotiation_channel(&self, key_id: u8, channel: &Arc<TlsControlChannel>) {
        let mut map = self.renegotiation_channels.lock().unwrap();
        if map
            .get(&key_id)
            .is_some_and(|existing| Arc::ptr_eq(existing, channel))
        {
            map.remove(&key_id);
        }
    }

    fn route_to_renegotiation_channel(&self, packet: &Packet) -> bool {
        if packet.key_id == 0 {
            return false;
        }
        let child = self
            .renegotiation_channels
            .lock()
            .unwrap()
            .get(&packet.key_id)
            .cloned();
        if let Some(ch) = child {
            ch.process_incoming_control_packet(packet.clone());
            true
        } else {
            false
        }
    }

    pub fn set_activity_observers(
        &self,
        read_activity: Option<ActivityFn>,
        write_activity: Option<ActivityFn>,
    ) {
        {
            let mut act = self.activity.write().unwrap();
            act.read_activity = read_activity.clone();
            act.write_activity = write_activity.clone();
        }
        let children: Vec<Arc<TlsControlChannel>> = self
            .renegotiation_channels
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for child in children {
            child.set_activity_observers(read_activity.clone(), write_activity.clone());
        }
    }

    pub fn activity_observers(&self) -> (Option<ActivityFn>, Option<ActivityFn>) {
        let act = self.activity.read().unwrap();
        (act.read_activity.clone(), act.write_activity.clone())
    }

    fn mark_read_activity(&self) {
        if let (Some(cb), _) = self.activity_observers() {
            cb();
        }
    }

    fn mark_write_activity(&self) {
        if let (_, Some(cb)) = self.activity_observers() {
            cb();
        }
    }

    pub fn seed_incoming_packet(&self, packet: &Packet) {
        if !self
            .session_manager
            .validate_incoming_remote_session_id(packet)
        {
            return;
        }
        self.outgoing.on_incoming_packet(packet);
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) {
        let mut dl = self.deadlines.lock().unwrap();
        dl.read_deadline = deadline;
        dl.write_deadline = deadline;
        drop(dl);
        self.read_cvar.notify_all();
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.deadlines.lock().unwrap().read_deadline = deadline;
        self.read_cvar.notify_all();
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        self.deadlines.lock().unwrap().write_deadline = deadline;
    }

    pub fn current_read_deadline(&self) -> Option<Instant> {
        self.deadlines.lock().unwrap().read_deadline
    }

    pub fn current_write_deadline(&self) -> Option<Instant> {
        self.deadlines.lock().unwrap().write_deadline
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Waits until incoming plaintext/ciphertext bytes are buffered, channel closes, or `deadline` expires.
    pub fn wait_for_incoming_bytes(&self, deadline: Option<Instant>) -> io::Result<()> {
        let mut state = self.read_state.lock().unwrap();
        loop {
            if !state.buf.is_empty() {
                return Ok(());
            }
            if state.closed || self.closed.load(Ordering::SeqCst) {
                return Err(net_closed_error());
            }
            match deadline {
                None => {
                    state = self.read_cvar.wait(state).unwrap();
                }
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                    }
                    let (next_state, _) = self.read_cvar.wait_timeout(state, dl - now).unwrap();
                    state = next_state;
                }
            }
        }
    }

    pub fn read_bytes(&self, buffer: &mut [u8], blocking: bool) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.read_state.lock().unwrap();
        loop {
            if !state.buf.is_empty() {
                let n = buffer.len().min(state.buf.len());
                for slot in &mut buffer[..n] {
                    *slot = state.buf.pop_front().unwrap();
                }
                return Ok(n);
            }
            if state.closed || self.closed.load(Ordering::SeqCst) {
                return Err(net_closed_error());
            }
            if !blocking {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "would block"));
            }
            let deadline = self.current_read_deadline();
            match deadline {
                None => {
                    state = self.read_cvar.wait(state).unwrap();
                }
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                    }
                    let (next_state, _) = self.read_cvar.wait_timeout(state, dl - now).unwrap();
                    state = next_state;
                }
            }
        }
    }

    pub fn write_bytes(&self, buffer: &[u8]) -> io::Result<usize> {
        if let Some(dl) = self.current_write_deadline()
            && Instant::now() >= dl
        {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(net_closed_error());
        }
        let (packets, res) = self.queue_outgoing(buffer);
        for pkt in packets {
            self.write_packet(&pkt);
        }
        match res {
            Ok(()) => Ok(buffer.len()),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }

    fn queue_outgoing(&self, buffer: &[u8]) -> (Vec<Packet>, Result<()>) {
        let mut pending = self.outgoing_pending.lock().unwrap();
        pending.extend(buffer);
        let mut packets = Vec::new();
        while !pending.is_empty() {
            let contiguous: Vec<u8> = pending.iter().copied().collect();
            match self.new_outgoing_control_packet_locked(&contiguous) {
                Ok(Some((pkt, chunk_size))) => {
                    for _ in 0..chunk_size {
                        pending.pop_front();
                    }
                    packets.push(pkt);
                }
                Ok(None) => return (packets, Ok(())),
                Err(err) => return (packets, Err(err)),
            }
        }
        (packets, Ok(()))
    }

    fn new_outgoing_control_packet_locked(&self, buffer: &[u8]) -> Result<Option<(Packet, usize)>> {
        let overhead =
            self.control_channel_frame_overhead(self.outgoing.pending_acknowledgment_count());
        let mut payload_size = TLS_CONTROL_PAYLOAD_SIZE
            .min(TLS_CONTROL_CHANNEL_MTU)
            .saturating_sub(overhead);
        if self.next_packet_carries_wrapped_client_key() {
            payload_size = payload_size.saturating_sub(self.wrapped_client_key.len());
        }
        let chunk_size = buffer.len().min(payload_size);
        let inserted = self.outgoing.insert_outgoing_packet(
            MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET,
            |ack_ids| {
                let mut ctrl_pkt = self
                    .session_manager
                    .new_control_packet(Opcode::CONTROL_V1, &buffer[..chunk_size])?;
                ctrl_pkt.acknowledgment_ids = ack_ids;
                Ok(ctrl_pkt)
            },
        )?;
        Ok(inserted.map(|pkt| (pkt, chunk_size)))
    }

    fn control_channel_frame_overhead(&self, acknowledgment_count: usize) -> usize {
        let mut overhead = 1 + SESSION_ID_LENGTH;
        overhead += acknowledgment_array_length(acknowledgment_count);
        overhead += PACKET_ID_LENGTH;
        overhead += self.protection.control_packet_overhead();
        overhead += control_channel_datagram_overhead(self.packet_connection.remote_addr());
        overhead
    }

    fn next_packet_carries_wrapped_client_key(&self) -> bool {
        !self.wrapped_client_key.is_empty()
            && self.session_manager.next_local_control_packet_id() == 1
    }

    pub fn wait_for_reliable_delivery(&self, timeout: Duration) -> bool {
        if timeout.is_zero() {
            return !self.has_undelivered_outgoing();
        }
        let deadline = Instant::now() + timeout;
        while self.has_undelivered_outgoing() {
            if self.closed.load(Ordering::SeqCst) || Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        true
    }

    pub fn has_undelivered_outgoing(&self) -> bool {
        let pending_non_empty = !self.outgoing_pending.lock().unwrap().is_empty();
        pending_non_empty || self.outgoing.has_in_flight_packets()
    }

    pub fn send_initial_soft_reset(&self) -> Result<()> {
        let packet = {
            let _guard = self.outgoing_pending.lock().unwrap();
            self.outgoing
                .insert_outgoing_packet(MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, |ack_ids| {
                    let mut soft_reset = self.session_manager.new_soft_reset_packet()?;
                    soft_reset.acknowledgment_ids = ack_ids;
                    Ok(soft_reset)
                })?
        };
        let Some(packet) = packet else {
            return Err(Error::from(net_closed_error()));
        };
        self.write_packet(&packet);
        Ok(())
    }

    pub fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let mut state = self.read_state.lock().unwrap();
            state.closed = true;
        }
        self.read_cvar.notify_all();
        self.wake_sender();

        let children: Vec<Arc<TlsControlChannel>> = self
            .renegotiation_channels
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for child in children {
            child.shutdown();
        }
    }

    pub fn close(&self) -> Result<()> {
        self.shutdown();
        let handles: Vec<JoinHandle<()>> =
            std::mem::take(&mut *self.worker_handles.lock().unwrap());
        let current_id = thread::current().id();
        for h in handles {
            if h.thread().id() != current_id {
                let _ = h.join();
            }
        }
        Ok(())
    }

    fn wake_sender(&self) {
        let (lock, cvar) = &self.sender_wake;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    fn set_next_packet_read_deadline(&self) -> Result<()> {
        let mut poll_deadline = Instant::now() + Duration::from_secs(1);
        if let Some(rd) = self.current_read_deadline()
            && rd > poll_deadline
        {
            poll_deadline = rd;
        }
        self.packet_connection
            .set_read_deadline(Some(poll_deadline))
    }

    fn run_reader(&self) {
        while !self.closed.load(Ordering::SeqCst) {
            if self.set_next_packet_read_deadline().is_err() {
                self.shutdown();
                return;
            }
            let read_res = self.packet_connection.read_packets();
            let (raw_packet_buffers, read_err) = match read_res {
                Ok(bufs) => (bufs, None),
                Err(e) => (Vec::new(), Some(e)),
            };

            let mut data_packets: Vec<Packet> = Vec::with_capacity(raw_packet_buffers.len());
            let flush_data = |batch: &mut Vec<Packet>| {
                if !batch.is_empty() {
                    let taken = std::mem::take(batch);
                    if let Some(ref cb) = self.on_data_packets {
                        cb(taken);
                    }
                }
            };

            for raw_buf in raw_packet_buffers {
                let raw_packet = raw_buf.bytes();
                if raw_packet.is_empty() || !Opcode(raw_packet[0] >> 3).is_data() {
                    flush_data(&mut data_packets);
                }
                let Ok(packet) = self.parse_incoming_packet(raw_packet) else {
                    flush_data(&mut data_packets);
                    continue;
                };
                if packet.opcode.is_data() {
                    data_packets.push(packet);
                    continue;
                }
                flush_data(&mut data_packets);
                if self.route_to_renegotiation_channel(&packet) {
                    continue;
                }
                if !self.process_incoming_control_packet(packet) {
                    flush_data(&mut data_packets);
                    return;
                }
            }
            flush_data(&mut data_packets);

            if let Some(err) = read_err {
                if err.is_timeout() {
                    continue;
                }
                self.shutdown();
                return;
            }
        }
    }

    pub fn process_incoming_control_packet(&self, packet: Packet) -> bool {
        if !self
            .session_manager
            .validate_incoming_remote_session_id(&packet)
        {
            return true;
        }
        if is_tls_hard_reset_opcode(packet.opcode) {
            if packet.key_id != 0 || self.session_manager.current_key_id() != 0 {
                return true;
            }
            if !self
                .session_manager
                .validate_incoming_local_session_id(&packet)
            {
                return true;
            }
            self.outgoing.on_incoming_packet(&packet);
            self.mark_read_activity();
            self.wake_sender();
            return true;
        }
        if packet.opcode == Opcode::CONTROL_SOFT_RESET_V1 {
            if !self
                .session_manager
                .validate_incoming_local_session_id(&packet)
            {
                return true;
            }
            if let Some(ref cb) = self.on_soft_reset {
                self.mark_read_activity();
                cb(packet);
            } else {
                self.outgoing.on_incoming_packet(&packet);
                self.mark_read_activity();
                self.wake_sender();
            }
            return true;
        }
        if !self
            .session_manager
            .validate_incoming_local_session_id(&packet)
        {
            return true;
        }
        if packet.key_id != self.session_manager.current_key_id() {
            return true;
        }
        self.outgoing.on_incoming_packet(&packet);
        self.mark_read_activity();
        self.wake_sender();

        if packet.opcode == Opcode::ACKNOWLEDGMENT_V1 {
            return true;
        }
        if !packet.opcode.is_control() {
            return true;
        }
        if !self.incoming.try_insert_incoming_packet(packet) {
            return true;
        }
        let ordered = self.incoming.next_ordered_sequence();
        if !ordered.is_empty() {
            let mut state = self.read_state.lock().unwrap();
            if state.closed || self.closed.load(Ordering::SeqCst) {
                return false;
            }
            let mut pushed = false;
            for pkt in ordered {
                if !pkt.payload.is_empty() {
                    state.buf.extend(&pkt.payload);
                    pushed = true;
                }
            }
            drop(state);
            if pushed {
                self.read_cvar.notify_all();
            }
        }
        true
    }

    fn run_sender(&self) {
        let (lock, cvar) = &self.sender_wake;
        while !self.closed.load(Ordering::SeqCst) {
            {
                let mut guard = lock.lock().unwrap();
                if !*guard && !self.closed.load(Ordering::SeqCst) {
                    let (next_guard, _) =
                        cvar.wait_timeout(guard, Duration::from_millis(25)).unwrap();
                    guard = next_guard;
                }
                *guard = false;
            }
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            let (queued, _) = self.queue_outgoing(&[]);
            for pkt in queued {
                self.write_packet(&pkt);
            }
            let now = Instant::now();
            for pkt in self.outgoing.packets_ready_to_send(now) {
                self.write_packet(&pkt);
            }
            if self.outgoing.pending_acknowledgment_count() == 0 {
                continue;
            }
            if let Ok(ack_pkt) = self.new_acknowledgment_packet() {
                self.write_packet(&ack_pkt);
            }
        }
    }

    fn new_acknowledgment_packet(&self) -> Result<Packet> {
        let _guard = self.outgoing_pending.lock().unwrap();
        if self.next_packet_carries_wrapped_client_key() {
            let pkt =
                self.outgoing
                    .insert_outgoing_packet(ACKNOWLEDGMENT_SET_CAPACITY, |ack_ids| {
                        let mut wkc_pkt = self
                            .session_manager
                            .new_control_packet(Opcode::CONTROL_WKC_V1, &[])?;
                        wkc_pkt.acknowledgment_ids = ack_ids;
                        Ok(wkc_pkt)
                    })?;
            return pkt.ok_or_else(|| Error::msg("reliable send buffer is full"));
        }
        let ack_ids = self
            .outgoing
            .take_acknowledgment_ids(ACKNOWLEDGMENT_SET_CAPACITY);
        if ack_ids.is_empty() {
            return Err(Error::msg("no pending acknowledgment"));
        }
        match self.session_manager.new_acknowledgment_packet(&ack_ids) {
            Ok(pkt) => Ok(pkt),
            Err(e) => {
                self.outgoing.return_acknowledgment_ids(&ack_ids);
                Err(e)
            }
        }
    }

    pub fn write_packet(&self, packet: &Packet) {
        let mut outgoing_packet = packet.clone();
        if self.should_send_wrapped_client_key(packet) && packet.opcode != Opcode::CONTROL_WKC_V1 {
            outgoing_packet.opcode = Opcode::CONTROL_WKC_V1;
        }
        let send_result = outgoing_packet.bytes().and_then(|mut raw_packet| {
            if is_control_or_acknowledgment_opcode(outgoing_packet.opcode) {
                raw_packet = self.protection.encode_outgoing_control_packet(&raw_packet);
            }
            if self.should_send_wrapped_client_key(&outgoing_packet) {
                raw_packet = append_tls_crypt_v2_wrapped_client_key(
                    &raw_packet,
                    &self.wrapped_client_key,
                    outgoing_packet.opcode,
                );
            }
            self.packet_connection.write_packet(&raw_packet)
        });

        if send_result.is_err() {
            if outgoing_packet.opcode == Opcode::ACKNOWLEDGMENT_V1 {
                self.outgoing
                    .return_acknowledgment_ids(&outgoing_packet.acknowledgment_ids);
            }
            return;
        }
        self.mark_write_activity();
    }

    fn should_send_wrapped_client_key(&self, packet: &Packet) -> bool {
        !self.wrapped_client_key.is_empty()
            && packet.id == 1
            && (packet.opcode == Opcode::CONTROL_V1 || packet.opcode == Opcode::CONTROL_WKC_V1)
    }

    pub fn parse_incoming_packet(&self, raw_packet: &[u8]) -> Result<Packet> {
        if raw_packet.is_empty() {
            return Err(Error::msg("empty packet"));
        }
        let opcode = Opcode(raw_packet[0] >> 3);
        let decoded_buf;
        let packet_bytes = if is_control_or_acknowledgment_opcode(opcode) {
            decoded_buf = self.protection.decode_incoming_control_packet(raw_packet)?;
            decoded_buf.as_slice()
        } else {
            raw_packet
        };
        if opcode.is_data() {
            Packet::parse_view(packet_bytes)
        } else {
            Packet::parse(packet_bytes)
        }
    }
}

fn acknowledgment_array_length(acknowledgment_count: usize) -> usize {
    let count = acknowledgment_count.min(MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET);
    if count == 0 {
        1
    } else {
        1 + PACKET_ID_LENGTH * count + SESSION_ID_LENGTH
    }
}

fn control_channel_datagram_overhead(remote_address: Option<SocketAddr>) -> usize {
    let ip_header_size = match remote_address {
        Some(addr) if unmap_ip(addr.ip()).is_ipv4() => IPV4_HEADER_MIN_LENGTH,
        _ => IPV6_HEADER_LENGTH,
    };
    ip_header_size + UDP_HEADER_LENGTH
}

/// `std::io::Read + std::io::Write` adapter over `Arc<TlsControlChannel>` for `openssl::ssl::SslStream`.
pub struct ControlChannelIo {
    pub channel: Arc<TlsControlChannel>,
    pub blocking_reads: bool,
}

impl ControlChannelIo {
    pub fn new(channel: Arc<TlsControlChannel>) -> Self {
        Self {
            channel,
            blocking_reads: true,
        }
    }

    pub fn set_blocking_reads(&mut self, blocking: bool) {
        self.blocking_reads = blocking;
    }
}

impl Read for ControlChannelIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.channel.read_bytes(buf, self.blocking_reads)
    }
}

impl Write for ControlChannelIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.channel.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
