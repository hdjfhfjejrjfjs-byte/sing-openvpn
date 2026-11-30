use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use rama_boring::ssl::SslStream;

use crate::buffer::PacketBuffer;
use crate::control::{
    ControlChannelIo, ControlPeerRole, ControlReadBuffer, PRIMARY_CONTROL_STREAM_POLL_INTERVAL,
    PrimaryControlStream, TlsControlChannel,
};
use crate::crypto::{DataCodec, TlsControlProtection, TlsKeyMethodKeySource};
use crate::error::{Error, ErrorKind, Result};
use crate::keepalive::{
    DataChannelMessageSender, is_openvpn_ping_packet, receive_data_channel_message,
};
use crate::net_io::net_closed_error;
use crate::options::TLS_DATA_AEAD_TAG_SIZE;
use crate::proto::{
    KEY_ID_MAX_VALUE, Opcode, Packet, PacketConnection, SessionManager, next_key_id,
};

pub const TLS_TRANSITION_WINDOW: Duration = Duration::from_secs(3600);
pub const TLS_KEY_SCAN_SIZE: usize = 3;

/// Non-starving thread-safe wrapper around `SslStream<ControlChannelIo>` + `ControlReadBuffer`.
///
/// Never holds the `SslStream` mutex while waiting for network packets, allowing concurrent
/// control writes (e.g. `CR_RESPONSE`, `EXIT`, `PUSH_REQUEST` resends) while a reader waits.
pub struct SharedTlsStream {
    pub channel: Arc<TlsControlChannel>,
    inner: Mutex<(SslStream<ControlChannelIo>, ControlReadBuffer)>,
}

impl SharedTlsStream {
    pub fn new(
        mut ssl_stream: SslStream<ControlChannelIo>,
        channel: Arc<TlsControlChannel>,
        peer_role: ControlPeerRole,
    ) -> Arc<Self> {
        ssl_stream.get_mut().set_blocking_reads(false);
        Arc::new(Self {
            channel,
            inner: Mutex::new((ssl_stream, ControlReadBuffer::with_peer_role(peer_role))),
        })
    }

    pub fn read_control_record(&self, deadline: Instant) -> Result<Vec<u8>> {
        let mut scratch = [0u8; 16384];
        loop {
            {
                let mut guard = self.inner.lock().unwrap();
                let (ssl, read_buf) = &mut *guard;
                if let Some(frame) = read_buf.try_next_frame_with_boundary(true, false)? {
                    return Ok(frame.into_bytes());
                }
                ssl.get_mut().set_blocking_reads(false);
                loop {
                    match ssl.read(&mut scratch) {
                        Ok(0) => {
                            if let Some(frame) =
                                read_buf.try_next_frame_with_boundary(true, true)?
                            {
                                return Ok(frame.into_bytes());
                            }
                            return Err(Error::from(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "tls control stream closed",
                            )));
                        }
                        Ok(n) => {
                            read_buf.push_bytes(&scratch[..n]);
                            if let Some(frame) =
                                read_buf.try_next_frame_with_boundary(true, false)?
                            {
                                return Ok(frame.into_bytes());
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(Error::from(e)),
                    }
                }
            }
            self.channel
                .wait_for_incoming_bytes(Some(deadline))
                .map_err(Error::from)?;
        }
    }

    pub fn write_raw(&self, payload: &[u8], deadline: Option<Instant>) -> Result<()> {
        self.channel.set_write_deadline(deadline);
        let res = {
            let mut guard = self.inner.lock().unwrap();
            let (ssl, _) = &mut *guard;
            ssl.write_all(payload).and_then(|_| ssl.flush())
        };
        self.channel.set_write_deadline(None);
        res.map_err(Error::from)
    }

    pub fn export_keying_material(&self, label: &str, length: usize) -> Result<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        let mut out = vec![0u8; length];
        guard
            .0
            .ssl()
            .export_keying_material(&mut out, label, None)
            .map_err(Error::from)?;
        Ok(out)
    }

    pub fn close(&self) -> Result<()> {
        self.channel.close()
    }
}

pub type DataWriteObserver = Arc<dyn Fn(u8, u32, usize, usize) + Send + Sync>;
pub type DataReadCounterObserver = Arc<dyn Fn(u8, usize) + Send + Sync>;
pub type DataReadUsageObserver = Arc<dyn Fn(u8, u32, usize) + Send + Sync>;
pub type AuthenticatedDataPacketObserver = Arc<dyn Fn() -> bool + Send + Sync>;
pub type AppendWrappedKeyFn =
    Arc<dyn Fn(&TlsPeerSession, Vec<u8>, Opcode) -> Vec<u8> + Send + Sync>;
pub type PeerTerminateFn = Arc<dyn Fn(&TlsPeerSession) + Send + Sync>;
pub type PeerRenegotiateFn = Arc<
    dyn Fn(&Arc<TlsPeerSession>, &Arc<TlsControlChannel>, Instant) -> Result<Arc<dyn DataCodec>>
        + Send
        + Sync,
>;
pub type PeerRenegotiatedFn = Arc<dyn Fn(&TlsPeerSession, u8) + Send + Sync>;
pub type PeerRenegotiationFailedFn = Arc<dyn Fn(&TlsPeerSession, Error) + Send + Sync>;
pub type OutgoingDataPayloadsFn =
    Arc<dyn Fn(&[&[u8]], &Arc<dyn DataCodec>, usize) -> Vec<Vec<Vec<u8>>> + Send + Sync>;
pub type OutgoingDataBuffersFn = Arc<
    dyn Fn(Vec<PacketBuffer>, &Arc<dyn DataCodec>, usize) -> Vec<Vec<PacketBuffer>> + Send + Sync,
>;
pub type DecodeIncomingFramingFn =
    Arc<dyn Fn(PacketBuffer) -> Result<Option<PacketBuffer>> + Send + Sync>;
pub type DeliverIncomingBuffersFn =
    Arc<dyn Fn(Vec<PacketBuffer>, &Arc<dyn DataCodec>, usize) + Send + Sync>;
pub type LogDroppedPacketFn = Arc<dyn Fn(&Error) + Send + Sync>;

#[derive(Clone, Default)]
pub struct TlsRoleCallbacks {
    pub append_wrapped_key: Option<AppendWrappedKeyFn>,
    pub on_terminate: Option<PeerTerminateFn>,
    pub renegotiate: Option<PeerRenegotiateFn>,
    pub on_renegotiated: Option<PeerRenegotiatedFn>,
    pub on_renegotiation_failed: Option<PeerRenegotiationFailedFn>,
}

#[derive(Clone)]
pub struct TlsPeerHooks {
    pub outgoing_data_payloads: OutgoingDataPayloadsFn,
    pub outgoing_data_buffers: OutgoingDataBuffersFn,
    pub decode_incoming_framing: Option<DecodeIncomingFramingFn>,
    pub deliver_incoming_buffers: DeliverIncomingBuffersFn,
    pub incoming_packet_headroom: Arc<dyn Fn() -> usize + Send + Sync>,
    pub session_terminated: Arc<dyn Fn(Error) + Send + Sync>,
    pub log_dropped_incoming_packet: Option<LogDroppedPacketFn>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsRenegotiationStatus {
    Negotiating,
    Active,
    LameDuck,
    Failed,
}

struct TlsRenegotiationState {
    key_id: u8,
    sequence: u64,
    must_negotiate: Instant,
    auth_deferred_expire: Instant,
    session_manager: Arc<SessionManager>,
    channel: Arc<TlsControlChannel>,
    tls_stream: Mutex<Option<Arc<SharedTlsStream>>>,
    done: (Mutex<(bool, Option<Error>)>, Condvar),
    status: Mutex<(TlsRenegotiationStatus, Option<Instant>)>, // (status, expires_at)
}

impl TlsRenegotiationState {
    fn finish_once(&self, status: TlsRenegotiationStatus, err: Option<Error>) -> bool {
        let (lock, cvar) = &self.done;
        let mut guard = lock.lock().unwrap();
        if guard.0 {
            return false;
        }
        guard.0 = true;
        guard.1 = err;
        self.status.lock().unwrap().0 = status;
        drop(guard);
        cvar.notify_all();
        true
    }

    fn wait_done(&self) -> Result<()> {
        let (lock, cvar) = &self.done;
        let mut guard = lock.lock().unwrap();
        while !guard.0 {
            guard = cvar.wait(guard).unwrap();
        }
        match guard.1.clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[derive(Clone)]
struct TlsReceiveCodec {
    key_id: u8,
    codec: Arc<dyn DataCodec>,
    expiry: Option<Instant>,
    sequence: u64,
}

#[derive(Clone, Default)]
struct TlsSendKey {
    codec: Option<Arc<dyn DataCodec>>,
    key_id: u8,
    session_manager: Option<Arc<SessionManager>>,
    auth_deferred_expire: Option<Instant>,
}

struct DataKeyStore {
    send_key: TlsSendKey,
    lame_duck_send_key: TlsSendKey,
    receive_codecs: Vec<TlsReceiveCodec>,
}

struct SoftResetStore {
    renegotiations: HashMap<u8, Arc<TlsRenegotiationState>>,
    closed: bool,
    renegotiation_sequence: u64,
    promoted_key_state_sequence: u64,
}

struct ObserversState {
    peer_id: Option<u32>,
    data_write_observer: Option<DataWriteObserver>,
    data_read_counter_observer: Option<DataReadCounterObserver>,
    data_read_usage_observer: Option<DataReadUsageObserver>,
    read_activity_observer: Option<Arc<dyn Fn() + Send + Sync>>,
    read_bytes_observer: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    write_activity_observer: Option<Arc<dyn Fn() + Send + Sync>>,
    write_bytes_observer: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    authenticated_data_packet_observer: Option<AuthenticatedDataPacketObserver>,
}

/// Shared TLS peer session engine used by both `Client` and `Server`
/// (`peer_session.go` + `peer_data.go` + `renegotiation.go` + `control_stream.go`).
pub struct TlsPeerSession {
    role_callbacks: RwLock<TlsRoleCallbacks>,
    hooks: RwLock<Option<TlsPeerHooks>>,

    packet_connection: RwLock<Option<Arc<dyn PacketConnection>>>,
    pub session_manager: Arc<SessionManager>,
    pub protection: RwLock<TlsControlProtection>,
    pub wrapped_client_key: Vec<u8>,
    pub data_transport_header_size: usize,
    pub auth_deferred_window: Duration,
    pub handshake_window: Duration,

    closed: AtomicBool,
    close_once: AtomicBool,
    close_err: Mutex<Option<Error>>,

    control_channel: Mutex<Option<Arc<TlsControlChannel>>>,
    tls_stream: Mutex<Option<Arc<SharedTlsStream>>>,
    primary_control_stream: PrimaryControlStream<Arc<SharedTlsStream>>,
    control_write_access: Mutex<()>,
    messages: Mutex<Option<Arc<DataChannelMessageSender>>>,

    data_keys: Mutex<DataKeyStore>,
    data_write_access: Mutex<()>,
    soft_reset: Mutex<SoftResetStore>,
    observers: Mutex<ObserversState>,

    pub client_key_source: Mutex<TlsKeyMethodKeySource>,
    pub server_key_source: Mutex<TlsKeyMethodKeySource>,
    pub peer_info: RwLock<String>,
    pub local_options_string: RwLock<String>,
}

impl TlsPeerSession {
    pub fn new(
        packet_connection: Option<Arc<dyn PacketConnection>>,
        session_manager: Arc<SessionManager>,
        protection: TlsControlProtection,
        wrapped_client_key: Vec<u8>,
        data_transport_header_size: usize,
        auth_deferred_window: Duration,
        handshake_window: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            role_callbacks: RwLock::new(TlsRoleCallbacks::default()),
            hooks: RwLock::new(None),
            packet_connection: RwLock::new(packet_connection),
            session_manager,
            protection: RwLock::new(protection),
            wrapped_client_key,
            data_transport_header_size,
            auth_deferred_window,
            handshake_window,
            closed: AtomicBool::new(false),
            close_once: AtomicBool::new(false),
            close_err: Mutex::new(None),
            control_channel: Mutex::new(None),
            tls_stream: Mutex::new(None),
            primary_control_stream: PrimaryControlStream::new(),
            control_write_access: Mutex::new(()),
            messages: Mutex::new(None),
            data_keys: Mutex::new(DataKeyStore {
                send_key: TlsSendKey::default(),
                lame_duck_send_key: TlsSendKey::default(),
                receive_codecs: Vec::new(),
            }),
            data_write_access: Mutex::new(()),
            soft_reset: Mutex::new(SoftResetStore {
                renegotiations: HashMap::new(),
                closed: false,
                renegotiation_sequence: 0,
                promoted_key_state_sequence: 0,
            }),
            observers: Mutex::new(ObserversState {
                peer_id: None,
                data_write_observer: None,
                data_read_counter_observer: None,
                data_read_usage_observer: None,
                read_activity_observer: None,
                read_bytes_observer: None,
                write_activity_observer: None,
                write_bytes_observer: None,
                authenticated_data_packet_observer: None,
            }),
            client_key_source: Mutex::new(TlsKeyMethodKeySource::default()),
            server_key_source: Mutex::new(TlsKeyMethodKeySource::default()),
            peer_info: RwLock::new(String::new()),
            local_options_string: RwLock::new(String::new()),
        })
    }

    pub fn set_role_callbacks(&self, callbacks: TlsRoleCallbacks) {
        *self.role_callbacks.write().unwrap() = callbacks;
    }

    pub fn set_hooks(&self, hooks: TlsPeerHooks) {
        *self.hooks.write().unwrap() = Some(hooks);
    }

    pub fn set_protection(&self, protection: TlsControlProtection) {
        *self.protection.write().unwrap() = protection;
    }

    pub fn protection(&self) -> TlsControlProtection {
        self.protection.read().unwrap().clone()
    }

    pub fn install_packet_connection(&self, conn: Arc<dyn PacketConnection>) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        *self.packet_connection.write().unwrap() = Some(conn);
        !self.closed.load(Ordering::SeqCst)
    }

    pub fn packet_connection(&self) -> Option<Arc<dyn PacketConnection>> {
        self.packet_connection.read().unwrap().clone()
    }

    pub fn control_channel(&self) -> Option<Arc<TlsControlChannel>> {
        self.control_channel.lock().unwrap().clone()
    }

    pub fn tls_stream(&self) -> Option<Arc<SharedTlsStream>> {
        self.tls_stream.lock().unwrap().clone()
    }

    pub fn primary_tls_stream(&self) -> Option<Arc<SharedTlsStream>> {
        self.primary_control_stream.current_channel()
    }

    pub fn install_initial_control_channel(&self, channel: Arc<TlsControlChannel>) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        *self.control_channel.lock().unwrap() = Some(Arc::clone(&channel));
        channel.start_loops(true);
        true
    }

    pub fn install_initial_tls_stream(&self, stream: Arc<SharedTlsStream>) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        *self.tls_stream.lock().unwrap() = Some(Arc::clone(&stream));
        self.primary_control_stream.install(stream, 0);
        true
    }

    pub fn register_renegotiated_tls_stream(&self, key_id: u8, stream: Arc<SharedTlsStream>) {
        let soft = self.soft_reset.lock().unwrap();
        if let Some(state) = soft.renegotiations.get(&key_id) {
            *state.tls_stream.lock().unwrap() = Some(stream);
        }
    }

    pub fn write_handshake_packet(&self, packet: &Packet) -> Result<()> {
        let mut raw_packet = packet.bytes()?;
        raw_packet = self
            .protection()
            .encode_outgoing_control_packet(&raw_packet);
        if let Some(ref append_cb) = self.role_callbacks.read().unwrap().append_wrapped_key {
            raw_packet = append_cb(self, raw_packet, packet.opcode);
        }
        let conn = self
            .packet_connection()
            .ok_or_else(|| Error::from(net_closed_error()))?;
        conn.write_packet(&raw_packet)
    }

    pub fn read_control_channel_record(&self, deadline: Instant) -> Result<Vec<u8>> {
        loop {
            let snap = self.primary_control_stream.snapshot();
            let Some(stream) = snap.channel else {
                self.primary_control_stream
                    .await_change(snap.epoch, deadline)?;
                continue;
            };
            let poll_dl = (Instant::now() + PRIMARY_CONTROL_STREAM_POLL_INTERVAL).min(deadline);
            match stream.read_control_record(poll_dl) {
                Ok(record) => {
                    if !self.primary_control_stream.is_current(snap.sequence) {
                        continue;
                    }
                    return Ok(record);
                }
                Err(err) => {
                    if !err.is_timeout() || Instant::now() >= deadline {
                        return Err(err);
                    }
                }
            }
        }
    }

    pub fn write_control_channel_payload(&self, payload: &[u8], deadline: Instant) -> Result<()> {
        let _guard = self.control_write_access.lock().unwrap();
        loop {
            let snap = self.primary_control_stream.snapshot();
            if let Some(stream) = snap.channel {
                return stream.write_raw(payload, Some(deadline));
            }
            self.primary_control_stream
                .await_change(snap.epoch, deadline)?;
        }
    }

    pub fn current_peer_id(&self) -> Option<u32> {
        self.observers.lock().unwrap().peer_id
    }

    pub fn set_peer_id(&self, peer_id: Option<u32>) {
        self.observers.lock().unwrap().peer_id = peer_id;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_data_observers(
        &self,
        write_observer: Option<DataWriteObserver>,
        read_counter_observer: Option<DataReadCounterObserver>,
        read_usage_observer: Option<DataReadUsageObserver>,
        read_activity_observer: Option<Arc<dyn Fn() + Send + Sync>>,
        read_bytes_observer: Option<Arc<dyn Fn(usize) + Send + Sync>>,
        write_activity_observer: Option<Arc<dyn Fn() + Send + Sync>>,
        write_bytes_observer: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    ) {
        let mut obs = self.observers.lock().unwrap();
        obs.data_write_observer = write_observer;
        obs.data_read_counter_observer = read_counter_observer;
        obs.data_read_usage_observer = read_usage_observer;
        obs.read_activity_observer = read_activity_observer;
        obs.read_bytes_observer = read_bytes_observer;
        obs.write_activity_observer = write_activity_observer;
        obs.write_bytes_observer = write_bytes_observer;
    }

    pub fn set_authenticated_data_packet_observer(
        &self,
        observer: Option<AuthenticatedDataPacketObserver>,
    ) {
        self.observers
            .lock()
            .unwrap()
            .authenticated_data_packet_observer = observer;
    }

    pub fn data_channel_messages(self: &Arc<Self>) -> Option<Arc<DataChannelMessageSender>> {
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        let mut guard = self.messages.lock().unwrap();
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        if let Some(ref sender) = *guard {
            return Some(Arc::clone(sender));
        }
        let weak_self = Arc::downgrade(self);
        let sender = DataChannelMessageSender::start(move |payload: &[u8]| {
            if let Some(strong) = weak_self.upgrade() {
                strong.write_data_packet(payload)
            } else {
                Err(Error::from(net_closed_error()))
            }
        });
        *guard = Some(Arc::clone(&sender));
        Some(sender)
    }

    pub fn mark_closing(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.soft_reset.lock().unwrap().closed = true;
        self.primary_control_stream.close();
    }

    pub fn close(&self) -> Result<()> {
        if !self.close_once.swap(true, Ordering::SeqCst) {
            self.mark_closing();
            let messages = self.messages.lock().unwrap().take();
            if let Some(m) = messages {
                m.shutdown();
            }
            if let Some(ref on_term) = self.role_callbacks.read().unwrap().on_terminate {
                on_term(self);
            }
            let conn_err = self.packet_connection().and_then(|c| c.close().err());
            self.fail_all_renegotiations(Error::from(net_closed_error()));
            let tls_err = self
                .tls_stream
                .lock()
                .unwrap()
                .take()
                .and_then(|s| s.close().err());
            let ch_err = self
                .control_channel
                .lock()
                .unwrap()
                .take()
                .and_then(|c| c.close().err());
            *self.close_err.lock().unwrap() = Error::combine([conn_err, tls_err, ch_err]);
        }
        match self.close_err.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn install_initial_data_codec(&self, codec: Arc<dyn DataCodec>, key_id: u8) {
        let mut store = self.data_keys.lock().unwrap();
        store.send_key = TlsSendKey {
            codec: Some(Arc::clone(&codec)),
            key_id,
            session_manager: Some(Arc::clone(&self.session_manager)),
            auth_deferred_expire: None,
        };
        store.receive_codecs = vec![TlsReceiveCodec {
            key_id,
            codec,
            expiry: None,
            sequence: 0,
        }];
    }

    pub fn current_primary_key(&self) -> (Option<Arc<dyn DataCodec>>, u8) {
        let store = self.data_keys.lock().unwrap();
        (store.send_key.codec.clone(), store.send_key.key_id)
    }

    fn current_send_key_state(&self) -> (Option<Arc<dyn DataCodec>>, u8, Arc<SessionManager>) {
        let mut store = self.data_keys.lock().unwrap();
        let mut send_key = store.send_key.clone();
        if store.lame_duck_send_key.codec.is_some() {
            let now = Instant::now();
            let primary_ready = send_key.auth_deferred_expire.is_none_or(|exp| now >= exp);
            let lame_duck_ready = store
                .lame_duck_send_key
                .auth_deferred_expire
                .is_none_or(|exp| now >= exp);
            if primary_ready {
                store.lame_duck_send_key = TlsSendKey::default();
            } else if lame_duck_ready {
                send_key = store.lame_duck_send_key.clone();
            }
        }
        let sm = send_key
            .session_manager
            .unwrap_or_else(|| Arc::clone(&self.session_manager));
        (send_key.codec, send_key.key_id, sm)
    }

    pub fn select_receive_codec(&self, key_id: u8) -> Option<Arc<dyn DataCodec>> {
        let mut store = self.data_keys.lock().unwrap();
        let now = Instant::now();
        let mut selected = None;
        store.receive_codecs.retain(|entry| {
            if let Some(exp) = entry.expiry
                && now >= exp
            {
                return false;
            }
            if entry.key_id == key_id {
                selected = Some(Arc::clone(&entry.codec));
            }
            true
        });
        selected
    }

    fn install_data_key_state(
        &self,
        state: &TlsRenegotiationState,
        codec: Arc<dyn DataCodec>,
        promote: bool,
    ) {
        let mut store = self.data_keys.lock().unwrap();
        let now = Instant::now();
        let expiry = now + TLS_TRANSITION_WINDOW;
        let current_send_key_id = store.send_key.key_id;
        let mut retained = Vec::with_capacity(store.receive_codecs.len() + 1);
        for mut entry in store.receive_codecs.drain(..) {
            if entry.key_id == state.key_id {
                continue;
            }
            if promote && entry.key_id == current_send_key_id {
                entry.expiry = Some(expiry);
            }
            if entry.expiry.is_some_and(|exp| now >= exp) {
                continue;
            }
            retained.push(entry);
        }
        retained.push(TlsReceiveCodec {
            key_id: state.key_id,
            codec: Arc::clone(&codec),
            expiry: (!promote).then_some(expiry),
            sequence: state.sequence,
        });
        retained.sort_by_key(|e| e.sequence);
        if retained.len() > TLS_KEY_SCAN_SIZE {
            let excess = retained.len() - TLS_KEY_SCAN_SIZE;
            retained.drain(0..excess);
        }
        store.receive_codecs = retained;
        if promote {
            store.lame_duck_send_key = store.send_key.clone();
            store.send_key = TlsSendKey {
                codec: Some(codec),
                key_id: state.key_id,
                session_manager: Some(Arc::clone(&state.session_manager)),
                auth_deferred_expire: Some(state.auth_deferred_expire),
            };
        }
    }

    pub fn stage_negotiated_receive_key(&self, key_id: u8, codec: Arc<dyn DataCodec>) -> bool {
        let soft = self.soft_reset.lock().unwrap();
        let Some(state) = soft.renegotiations.get(&key_id) else {
            return false;
        };
        if state.status.lock().unwrap().0 != TlsRenegotiationStatus::Negotiating {
            return false;
        }
        self.install_data_key_state(state, codec, false);
        true
    }

    fn discard_data_key_state(&self, key_id: u8, sequence: u64) {
        let mut store = self.data_keys.lock().unwrap();
        store
            .receive_codecs
            .retain(|e| !(e.key_id == key_id && e.sequence == sequence));
    }

    pub fn data_packet_header_size(&self, opcode: Opcode) -> usize {
        if opcode == Opcode::DATA_V2 {
            self.data_transport_header_size + 4
        } else {
            self.data_transport_header_size + 1
        }
    }

    pub fn handle_incoming_data_packets(self: &Arc<Self>, packets: Vec<Packet>) {
        let Some(hooks) = self.hooks.read().unwrap().clone() else {
            return;
        };
        let Some(packet_conn) = self.packet_connection() else {
            return;
        };

        let mut decoded_payloads: Vec<PacketBuffer> = Vec::with_capacity(packets.len());
        let mut batch_codec: Option<Arc<dyn DataCodec>> = None;
        let mut batch_header_size = 0usize;

        let flush = |payloads: &mut Vec<PacketBuffer>,
                     codec_opt: &Option<Arc<dyn DataCodec>>,
                     hdr_size: usize| {
            if !payloads.is_empty() {
                let taken = std::mem::take(payloads);
                if let Some(c) = codec_opt {
                    (hooks.deliver_incoming_buffers)(taken, c, hdr_size);
                }
            }
        };

        for packet in packets {
            let Some(receive_codec) = self.select_receive_codec(packet.key_id) else {
                continue;
            };
            let packet_header_size = self.data_packet_header_size(packet.opcode);
            if !decoded_payloads.is_empty()
                && (batch_codec
                    .as_ref()
                    .is_none_or(|bc| !Arc::ptr_eq(bc, &receive_codec))
                    || packet_header_size != batch_header_size)
            {
                flush(&mut decoded_payloads, &batch_codec, batch_header_size);
            }

            let aad_buf: [u8; 4];
            let aad_prefix: &[u8] = if packet.opcode == Opcode::DATA_V2 {
                let hdr = (packet.opcode.as_u8() << 3) | (packet.key_id & 0x07);
                aad_buf = [hdr, packet.peer_id[0], packet.peer_id[1], packet.peer_id[2]];
                &aad_buf
            } else {
                &[]
            };

            let (read_counter_obs, read_usage_obs, read_act_obs, read_bytes_obs, auth_pkt_obs) = {
                let obs = self.observers.lock().unwrap();
                (
                    obs.data_read_counter_observer.clone(),
                    obs.data_read_usage_observer.clone(),
                    obs.read_activity_observer.clone(),
                    obs.read_bytes_observer.clone(),
                    obs.authenticated_data_packet_observer.clone(),
                )
            };

            let accounted_bytes = packet.payload.len();
            if let Some(ref cb) = read_counter_obs {
                cb(packet.key_id, accounted_bytes);
            }

            let headroom = (hooks.incoming_packet_headroom)();
            let (packet_id, mut decoded_payload) =
                match receive_codec.decode_buffer(aad_prefix, &packet.payload, headroom) {
                    Ok(res) => res,
                    Err(err) => {
                        if let Some(ref log_cb) = hooks.log_dropped_incoming_packet {
                            log_cb(&err);
                        }
                        if packet_conn.connection_oriented() {
                            flush(&mut decoded_payloads, &batch_codec, batch_header_size);
                            let fatal = Error::extend(ErrorKind::FatalDecryption, err.to_string());
                            let term_cb = Arc::clone(&hooks.session_terminated);
                            thread::spawn(move || term_cb(fatal));
                            return;
                        }
                        continue;
                    }
                };

            if let Some(ref cb) = read_usage_obs {
                cb(packet.key_id, packet_id, decoded_payload.len());
            }
            if let Some(ref auth_cb) = auth_pkt_obs
                && !auth_cb()
            {
                continue;
            }
            if let Some(ref cb) = read_act_obs {
                cb();
            }

            if let Some(ref framing_cb) = hooks.decode_incoming_framing {
                match framing_cb(decoded_payload) {
                    Ok(Some(unframed)) => decoded_payload = unframed,
                    Ok(None) => continue,
                    Err(framing_err) => {
                        if let Some(ref log_cb) = hooks.log_dropped_incoming_packet {
                            log_cb(&framing_err);
                        }
                        continue;
                    }
                }
            }

            if decoded_payload.is_empty() {
                continue;
            }

            let local_opts = self.local_options_string.read().unwrap().clone();
            let (consumed, reply, message_err) =
                match receive_data_channel_message(decoded_payload.bytes(), &local_opts) {
                    Ok((consumed, reply)) => (consumed, reply, None),
                    Err(err) => (true, None, Some(err)),
                };
            if consumed {
                flush(&mut decoded_payloads, &batch_codec, batch_header_size);
                if let Some(reply_bytes) = reply
                    && let Some(sender) = self.data_channel_messages()
                {
                    sender.send_occ_message(reply_bytes);
                }
                if let Some(err) = message_err {
                    let term_cb = Arc::clone(&hooks.session_terminated);
                    thread::spawn(move || term_cb(err));
                }
                continue;
            }

            if let Some(ref cb) = read_bytes_obs {
                cb(decoded_payload.len());
            }
            if decoded_payloads.is_empty() {
                batch_codec = Some(Arc::clone(&receive_codec));
                batch_header_size = packet_header_size;
            }
            decoded_payloads.push(decoded_payload);
        }

        flush(&mut decoded_payloads, &batch_codec, batch_header_size);
    }

    pub fn write_data_packet(&self, payload: &[u8]) -> Result<()> {
        self.write_data_packets(&[payload])
    }

    pub fn write_data_packet_within_tick(self: &Arc<Self>, payload: Vec<u8>, tick: Duration) {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let sess = Arc::clone(self);
        thread::spawn(move || {
            let _ = sess.write_data_packet(&payload);
            let _ = done_tx.send(());
        });
        let _ = done_rx.recv_timeout(tick);
    }

    pub fn write_data_packets(&self, payloads: &[&[u8]]) -> Result<()> {
        if payloads.is_empty() {
            return Ok(());
        }
        let _guard = self.data_write_access.lock().unwrap();
        let filtered: Vec<&[u8]> = payloads.iter().copied().filter(|p| !p.is_empty()).collect();
        if filtered.is_empty() {
            return Ok(());
        }
        let (Some(send_codec), current_key_id, send_sm) = self.current_send_key_state() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };
        let Some(hooks) = self.hooks.read().unwrap().clone() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };
        let Some(packet_conn) = self.packet_connection() else {
            return Err(Error::from(net_closed_error()));
        };

        let peer_id = self.current_peer_id();
        let outgoing_opcode = if peer_id.is_some() {
            Opcode::DATA_V2
        } else {
            Opcode::DATA_V1
        };
        let packet_header_size = self.data_packet_header_size(outgoing_opcode);
        let aad_buf: [u8; 4];
        let aad_prefix: &[u8] = if let Some(pid) = peer_id {
            let hdr = (outgoing_opcode.as_u8() << 3) | (current_key_id & 0x07);
            let encoded_pid = pid & 0x00ff_ffff;
            aad_buf = [
                hdr,
                ((encoded_pid >> 16) & 0xff) as u8,
                ((encoded_pid >> 8) & 0xff) as u8,
                (encoded_pid & 0xff) as u8,
            ];
            &aad_buf
        } else {
            &[]
        };

        let prepared_payloads =
            (hooks.outgoing_data_payloads)(&filtered, &send_codec, packet_header_size);
        let prepared_packet_count: usize = prepared_payloads.iter().map(Vec::len).sum();
        if prepared_packet_count == 0 {
            return Ok(());
        }
        let data_packet_ids =
            send_sm.new_data_packet_ids(outgoing_opcode, prepared_packet_count)?;

        struct OutgoingEntry {
            raw: Vec<u8>,
            packet_id: u32,
            aead_block_bytes: usize,
            accounted_bytes: usize,
        }

        let mut encoded_packets: Vec<OutgoingEntry> = Vec::with_capacity(prepared_packet_count);
        let mut last_encoded_packet: Vec<isize> = vec![-1; filtered.len()];
        let mut completed_payloads = 0usize;
        let mut encode_err: Option<Error> = None;
        let mut pkt_idx = 0usize;

        for (i, group) in prepared_payloads.iter().enumerate() {
            for outgoing_payload in group {
                let packet_id = data_packet_ids[pkt_idx];
                pkt_idx += 1;
                let encoded_payload =
                    match send_codec.encode(packet_id, aad_prefix, outgoing_payload) {
                        Ok(b) => b,
                        Err(e) => {
                            encode_err = Some(e);
                            break;
                        }
                    };
                let mut data_pkt = Packet::new(outgoing_opcode, current_key_id, &encoded_payload);
                if let Some(pid) = peer_id {
                    let encoded_pid = pid & 0x00ff_ffff;
                    data_pkt.peer_id = [
                        ((encoded_pid >> 16) & 0xff) as u8,
                        ((encoded_pid >> 8) & 0xff) as u8,
                        (encoded_pid & 0xff) as u8,
                    ];
                }
                let raw_pkt = match data_pkt.bytes() {
                    Ok(b) => b,
                    Err(e) => {
                        encode_err = Some(e);
                        break;
                    }
                };
                let aead_block_bytes = encoded_payload.len() + aad_prefix.len();
                let accounted_bytes = raw_pkt.len();
                encoded_packets.push(OutgoingEntry {
                    raw: raw_pkt,
                    packet_id,
                    aead_block_bytes,
                    accounted_bytes,
                });
                last_encoded_packet[i] = (encoded_packets.len() - 1) as isize;
            }
            if encode_err.is_some() {
                break;
            }
            completed_payloads += 1;
        }

        let (write_obs, write_act_obs, write_bytes_obs) = {
            let obs = self.observers.lock().unwrap();
            (
                obs.data_write_observer.clone(),
                obs.write_activity_observer.clone(),
                obs.write_bytes_observer.clone(),
            )
        };
        if let Some(ref cb) = write_obs {
            for ep in &encoded_packets {
                cb(
                    current_key_id,
                    ep.packet_id,
                    ep.aead_block_bytes,
                    ep.accounted_bytes,
                );
            }
        }

        let raw_slices: Vec<&[u8]> = encoded_packets.iter().map(|ep| ep.raw.as_slice()).collect();
        let write_res = packet_conn.write_packets(&raw_slices);
        let (written_packets, write_err) = match write_res {
            Ok(n) => (n, None),
            Err(e) => (0, Some(e)),
        };

        for (i, payload) in filtered[..completed_payloads].iter().enumerate() {
            if last_encoded_packet[i] < 0 {
                continue;
            }
            if (last_encoded_packet[i] as usize) >= written_packets {
                break;
            }
            if let Some(ref cb) = write_act_obs {
                cb();
            }
            if let Some(ref cb) = write_bytes_obs
                && !is_openvpn_ping_packet(payload)
            {
                cb(payload.len());
            }
        }

        if let Some(err) = write_err {
            return Err(err);
        }
        if let Some(err) = encode_err {
            return Err(err);
        }
        Ok(())
    }

    pub fn write_data_packet_buffers(&self, payloads: Vec<PacketBuffer>) -> Result<()> {
        if payloads.is_empty() {
            return Ok(());
        }
        let _guard = self.data_write_access.lock().unwrap();
        let filtered: Vec<PacketBuffer> = payloads.into_iter().filter(|p| !p.is_empty()).collect();
        if filtered.is_empty() {
            return Ok(());
        }
        let payload_lengths: Vec<usize> = filtered.iter().map(PacketBuffer::len).collect();
        let payload_pings: Vec<bool> = filtered
            .iter()
            .map(|p| is_openvpn_ping_packet(p.bytes()))
            .collect();

        let (Some(send_codec), current_key_id, send_sm) = self.current_send_key_state() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };
        let Some(hooks) = self.hooks.read().unwrap().clone() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };
        let Some(packet_conn) = self.packet_connection() else {
            return Err(Error::from(net_closed_error()));
        };

        let peer_id = self.current_peer_id();
        let outgoing_opcode = if peer_id.is_some() {
            Opcode::DATA_V2
        } else {
            Opcode::DATA_V1
        };
        let packet_header_size = self.data_packet_header_size(outgoing_opcode);
        let aad_buf: [u8; 4];
        let aad_prefix: &[u8] = if let Some(pid) = peer_id {
            let hdr = (outgoing_opcode.as_u8() << 3) | (current_key_id & 0x07);
            let encoded_pid = pid & 0x00ff_ffff;
            aad_buf = [
                hdr,
                ((encoded_pid >> 16) & 0xff) as u8,
                ((encoded_pid >> 8) & 0xff) as u8,
                (encoded_pid & 0xff) as u8,
            ];
            &aad_buf
        } else {
            &[]
        };

        let prepared_payloads =
            (hooks.outgoing_data_buffers)(filtered, &send_codec, packet_header_size);
        let prepared_packet_count: usize = prepared_payloads.iter().map(Vec::len).sum();
        if prepared_packet_count == 0 {
            return Ok(());
        }
        let data_packet_ids =
            send_sm.new_data_packet_ids(outgoing_opcode, prepared_packet_count)?;

        struct OutgoingBufEntry {
            buffer: PacketBuffer,
            packet_id: u32,
            aead_block_bytes: usize,
            accounted_bytes: usize,
        }

        let mut encoded_packets: Vec<OutgoingBufEntry> = Vec::with_capacity(prepared_packet_count);
        let mut last_encoded_packet: Vec<isize> = vec![-1; payload_lengths.len()];
        let mut pkt_idx = 0usize;
        let required_headroom = packet_header_size + 4 + TLS_DATA_AEAD_TAG_SIZE;

        for (i, group) in prepared_payloads.into_iter().enumerate() {
            for mut outgoing_payload in group {
                let packet_id = data_packet_ids[pkt_idx];
                pkt_idx += 1;
                if outgoing_payload.start() < required_headroom
                    || outgoing_payload.free_len() < TLS_DATA_AEAD_TAG_SIZE
                {
                    outgoing_payload = PacketBuffer::with_front_and_rear(
                        required_headroom,
                        outgoing_payload.bytes(),
                        TLS_DATA_AEAD_TAG_SIZE,
                    );
                }
                let mut encoded_payload =
                    send_codec.encode_buffer(packet_id, aad_prefix, outgoing_payload)?;
                let aead_block_bytes = encoded_payload.len() + aad_prefix.len();
                if outgoing_opcode == Opcode::DATA_V2 {
                    encoded_payload
                        .extend_header(aad_prefix.len())
                        .copy_from_slice(aad_prefix);
                } else {
                    encoded_payload.extend_header(1)[0] =
                        (outgoing_opcode.as_u8() << 3) | (current_key_id & 0x07);
                }
                let accounted_bytes = encoded_payload.len();
                encoded_packets.push(OutgoingBufEntry {
                    buffer: encoded_payload,
                    packet_id,
                    aead_block_bytes,
                    accounted_bytes,
                });
                last_encoded_packet[i] = (encoded_packets.len() - 1) as isize;
            }
        }

        let (write_obs, write_act_obs, write_bytes_obs) = {
            let obs = self.observers.lock().unwrap();
            (
                obs.data_write_observer.clone(),
                obs.write_activity_observer.clone(),
                obs.write_bytes_observer.clone(),
            )
        };
        if let Some(ref cb) = write_obs {
            for ep in &encoded_packets {
                cb(
                    current_key_id,
                    ep.packet_id,
                    ep.aead_block_bytes,
                    ep.accounted_bytes,
                );
            }
        }

        let buffers_vec: Vec<PacketBuffer> =
            encoded_packets.into_iter().map(|ep| ep.buffer).collect();
        let write_res = packet_conn.write_packet_buffers(buffers_vec);
        let (written_packets, write_err) = match write_res {
            Ok(n) => (n, None),
            Err(e) => (0, Some(e)),
        };

        for i in 0..payload_lengths.len() {
            if last_encoded_packet[i] < 0 {
                continue;
            }
            if (last_encoded_packet[i] as usize) >= written_packets {
                break;
            }
            if let Some(ref cb) = write_act_obs {
                cb();
            }
            if let Some(ref cb) = write_bytes_obs
                && !payload_pings[i]
            {
                cb(payload_lengths[i]);
            }
        }

        match write_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    // =========================================================================
    // Soft-Reset Renegotiation State Machine (`renegotiation.go`)
    // =========================================================================

    pub fn trigger_soft_reset(self: &Arc<Self>) -> Result<()> {
        if self.role_callbacks.read().unwrap().renegotiate.is_none() {
            return Err(Error::msg("tls mode: renegotiation not supported for role"));
        }
        if self.current_primary_key().0.is_none() {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        }
        let (state, created) = self.begin_local_soft_reset()?;
        if created {
            self.run_soft_reset_state(&state);
        }
        state.wait_done()
    }

    pub fn handle_incoming_soft_reset(self: &Arc<Self>, packet: Packet) {
        if self.current_primary_key().0.is_none() {
            return;
        }
        let sess = Arc::clone(self);
        thread::spawn(move || {
            sess.handle_incoming_soft_reset_packet(packet);
        });
    }

    fn handle_incoming_soft_reset_packet(self: &Arc<Self>, packet: Packet) {
        let Ok((state, created)) = self.begin_soft_reset(packet.key_id) else {
            return;
        };
        state.channel.process_incoming_control_packet(packet);
        if created {
            self.run_soft_reset_state(&state);
        }
    }

    fn begin_local_soft_reset(self: &Arc<Self>) -> Result<(Arc<TlsRenegotiationState>, bool)> {
        {
            let soft = self.soft_reset.lock().unwrap();
            let newest = soft
                .renegotiations
                .values()
                .filter(|st| st.status.lock().unwrap().0 == TlsRenegotiationStatus::Negotiating)
                .max_by_key(|st| st.sequence)
                .cloned();
            if let Some(existing) = newest {
                return Ok((existing, false));
            }
        }
        let (_, primary_key_id) = self.current_primary_key();
        self.begin_soft_reset(next_key_id(primary_key_id))
    }

    fn begin_soft_reset(
        self: &Arc<Self>,
        key_id: u8,
    ) -> Result<(Arc<TlsRenegotiationState>, bool)> {
        if key_id == 0 || key_id > KEY_ID_MAX_VALUE {
            return Err(Error::msg(format!(
                "tls mode: invalid soft-reset key-id: {}",
                key_id
            )));
        }
        let (Some(root_channel), Some(packet_conn)) =
            (self.control_channel(), self.packet_connection())
        else {
            return Err(Error::from(net_closed_error()));
        };

        let (_, primary_key_id) = self.current_primary_key();
        let mut replaced_channel: Option<Arc<TlsControlChannel>> = None;

        let state = {
            let mut soft = self.soft_reset.lock().unwrap();
            if soft.closed {
                return Err(Error::from(net_closed_error()));
            }
            if let Some(existing) = soft.renegotiations.get(&key_id).cloned() {
                let st_status = existing.status.lock().unwrap().0;
                if st_status == TlsRenegotiationStatus::Negotiating || primary_key_id == key_id {
                    return Ok((existing, false));
                }
                soft.renegotiations.remove(&key_id);
                root_channel.unregister_renegotiation_channel(key_id, &existing.channel);
                self.discard_data_key_state(key_id, existing.sequence);
                replaced_channel = Some(Arc::clone(&existing.channel));
            }

            soft.renegotiation_sequence += 1;
            let seq = soft.renegotiation_sequence;
            let state_sm = Arc::new(
                self.session_manager
                    .new_renegotiation_session_manager(key_id),
            );
            let now = Instant::now();
            let child_channel = TlsControlChannel::new(
                packet_conn,
                Arc::clone(&state_sm),
                self.protection().new_session_protection(),
                None,
                None,
                Vec::new(),
            );
            let new_state = Arc::new(TlsRenegotiationState {
                key_id,
                sequence: seq,
                must_negotiate: now + self.handshake_window,
                auth_deferred_expire: now + self.auth_deferred_window,
                session_manager: state_sm,
                channel: Arc::clone(&child_channel),
                tls_stream: Mutex::new(None),
                done: (Mutex::new((false, None)), Condvar::new()),
                status: Mutex::new((TlsRenegotiationStatus::Negotiating, None)),
            });

            if let Err(err) =
                root_channel.register_renegotiation_channel(key_id, Arc::clone(&child_channel))
            {
                drop(soft);
                if let Some(old_ch) = replaced_channel {
                    let _ = old_ch.close();
                }
                return Err(err);
            }

            soft.renegotiations.insert(key_id, Arc::clone(&new_state));
            self.data_keys.lock().unwrap().lame_duck_send_key = TlsSendKey::default();
            self.primary_control_stream.begin_handover(seq);
            child_channel.start_loops(false);
            new_state
        };

        if let Some(old_ch) = replaced_channel {
            let _ = old_ch.close();
        }
        Ok((state, true))
    }

    fn run_soft_reset_state(self: &Arc<Self>, state: &Arc<TlsRenegotiationState>) {
        let mut new_codec: Option<Arc<dyn DataCodec>> = None;
        let mut err_opt: Option<Error> = state.channel.send_initial_soft_reset().err();
        if err_opt.is_none() {
            let reneg_cb = self.role_callbacks.read().unwrap().renegotiate.clone();
            if let Some(cb) = reneg_cb {
                match cb(self, &state.channel, state.must_negotiate) {
                    Ok(codec) => new_codec = Some(codec),
                    Err(e) => err_opt = Some(e),
                }
            } else {
                err_opt = Some(Error::msg("tls mode: renegotiation callback missing"));
            }
        }
        self.finish_soft_reset(state, new_codec, err_opt.clone());
        if let Some(err) = err_opt
            && let Some(fail_cb) = self
                .role_callbacks
                .read()
                .unwrap()
                .on_renegotiation_failed
                .clone()
        {
            let sess = Arc::clone(self);
            thread::spawn(move || fail_cb(&sess, err));
        }
    }

    fn finish_soft_reset(
        &self,
        state: &Arc<TlsRenegotiationState>,
        codec: Option<Arc<dyn DataCodec>>,
        mut err: Option<Error>,
    ) {
        if err.is_none() && codec.is_none() {
            err = Some(Error::msg(
                "tls mode: renegotiation completed without a data codec",
            ));
        }

        let mut channels_to_close: Vec<Arc<TlsControlChannel>> = Vec::new();
        let mut promoted = false;

        {
            let mut soft = self.soft_reset.lock().unwrap();
            let is_current = soft
                .renegotiations
                .get(&state.key_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, state));

            if err.is_some() || !is_current {
                let final_err = err.unwrap_or_else(|| Error::from(net_closed_error()));
                if !state.finish_once(TlsRenegotiationStatus::Failed, Some(final_err)) {
                    return;
                }
                self.discard_data_key_state(state.key_id, state.sequence);
                self.primary_control_stream.abort_handover(state.sequence);
                if is_current {
                    soft.renegotiations.remove(&state.key_id);
                    if let Some(root) = self.control_channel() {
                        root.unregister_renegotiation_channel(state.key_id, &state.channel);
                    }
                }
                channels_to_close.push(Arc::clone(&state.channel));
            } else {
                let codec = codec.unwrap();
                promoted = self.promote_key_state_locked(&mut soft, state, codec);
                let target_status = state.status.lock().unwrap().0;
                if !state.finish_once(target_status, None) {
                    return;
                }
                channels_to_close
                    .extend(self.prune_renegotiations_locked(&mut soft, Instant::now()));
            }
        }

        if promoted && let Some(ref cb) = self.role_callbacks.read().unwrap().on_renegotiated {
            cb(self, state.key_id);
        }
        for ch in channels_to_close {
            let _ = ch.close();
        }
    }

    fn promote_key_state_locked(
        &self,
        soft: &mut SoftResetStore,
        state: &Arc<TlsRenegotiationState>,
        codec: Arc<dyn DataCodec>,
    ) -> bool {
        let now = Instant::now();
        if state.sequence <= soft.promoted_key_state_sequence {
            *state.status.lock().unwrap() = (
                TlsRenegotiationStatus::LameDuck,
                Some(now + TLS_TRANSITION_WINDOW),
            );
            self.install_data_key_state(state, codec, false);
            self.primary_control_stream.abort_handover(state.sequence);
            return false;
        }
        for old_state in soft.renegotiations.values() {
            if Arc::ptr_eq(old_state, state) {
                continue;
            }
            let mut st_guard = old_state.status.lock().unwrap();
            if st_guard.0 == TlsRenegotiationStatus::Active {
                st_guard.0 = TlsRenegotiationStatus::LameDuck;
                st_guard.1 = Some(now + TLS_TRANSITION_WINDOW);
            }
        }
        soft.promoted_key_state_sequence = state.sequence;
        *state.status.lock().unwrap() = (TlsRenegotiationStatus::Active, None);
        self.install_data_key_state(state, codec, true);
        if let Some(reneg_tls) = state.tls_stream.lock().unwrap().clone() {
            self.primary_control_stream
                .install(reneg_tls, state.sequence);
        } else {
            self.primary_control_stream.abort_handover(state.sequence);
        }
        true
    }

    fn prune_renegotiations_locked(
        &self,
        soft: &mut SoftResetStore,
        now: Instant,
    ) -> Vec<Arc<TlsControlChannel>> {
        let mut to_remove: Vec<u8> = Vec::new();
        let mut completed: Vec<Arc<TlsRenegotiationState>> = Vec::new();
        for (&kid, st) in &soft.renegotiations {
            let (status, exp_opt) = *st.status.lock().unwrap();
            if status == TlsRenegotiationStatus::LameDuck && exp_opt.is_some_and(|exp| now >= exp) {
                to_remove.push(kid);
                continue;
            }
            if matches!(
                status,
                TlsRenegotiationStatus::Active | TlsRenegotiationStatus::LameDuck
            ) {
                completed.push(Arc::clone(st));
            }
        }
        completed.sort_by_key(|s| s.sequence);
        while completed.len() > TLS_KEY_SCAN_SIZE {
            let oldest = completed.remove(0);
            to_remove.push(oldest.key_id);
        }

        let mut channels_to_close = Vec::new();
        let root_opt = self.control_channel();
        for kid in to_remove {
            if let Some(removed) = soft.renegotiations.remove(&kid) {
                if let Some(ref root) = root_opt {
                    root.unregister_renegotiation_channel(kid, &removed.channel);
                }
                self.discard_data_key_state(kid, removed.sequence);
                channels_to_close.push(Arc::clone(&removed.channel));
            }
        }
        channels_to_close
    }

    pub fn fail_all_renegotiations(&self, err: Error) {
        let states: Vec<Arc<TlsRenegotiationState>> = {
            let mut soft = self.soft_reset.lock().unwrap();
            soft.closed = true;
            let root_opt = self.control_channel();
            let collected: Vec<Arc<TlsRenegotiationState>> =
                soft.renegotiations.drain().map(|(_, st)| st).collect();
            for st in &collected {
                if let Some(ref root) = root_opt {
                    root.unregister_renegotiation_channel(st.key_id, &st.channel);
                }
                self.discard_data_key_state(st.key_id, st.sequence);
                self.primary_control_stream.abort_handover(st.sequence);
            }
            collected
        };
        for st in states {
            let _ = st.finish_once(TlsRenegotiationStatus::Failed, Some(err.clone()));
            let _ = st.channel.close();
        }
    }
}
