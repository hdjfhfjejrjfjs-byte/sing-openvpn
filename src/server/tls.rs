use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::buffer::PacketBuffer;
use crate::context::{CancelHandle, Context};
use crate::control::channel::is_control_or_acknowledgment_opcode;
use crate::crypto::{
    SessionIdHmacSigner, TLS_CONTROL_HEADER_LENGTH, TlsControlProtection, new_tls_server_protection,
};
use crate::error::{Error, ErrorKind, Result};
use crate::net_io::{
    TcpTransportListener, TransportConn, TransportListener, TransportPacketConn,
    UdpTransportPacketConn,
};
use crate::options::OutboundQueue;
use crate::proto::{Opcode, Packet, SessionID, new_packet_connection};
use crate::server::predecrypt::{
    UdpPreDecryptVerdict, decode_udp_pre_decrypt_packet, is_possible_predecrypt,
    pre_decrypt_udp_packet, validate_initial_client_reset,
};
use crate::server::resource_policy::{ServerResourcePolicy, ServerResourceReservation};
use crate::server::session::{SERVER_SCHEDULED_EXIT_INTERVAL, TlsServerSession};
use crate::server::udp_conn::{UdpPacketWriter, UdpPeerPacket, UdpPeerPacketConnection};
use crate::server::{ServerInner, ServerLifecycleState};
use crate::tls_pki::{
    TlsServerConfig, build_tls_server_config, verify_locked_certificate_identity,
};
use crate::tunnel::PEER_ID_MAX_VALUE;

const LISTENER_ERROR_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(5);
const LISTENER_ERROR_RETRY_MAXIMUM_DELAY: Duration = Duration::from_secs(1);

struct ListenerErrorRetry {
    delay: Duration,
}

impl ListenerErrorRetry {
    fn new() -> Self {
        Self {
            delay: Duration::ZERO,
        }
    }

    fn reset(&mut self) {
        self.delay = Duration::ZERO;
    }

    fn wait(&mut self, ctx: &Context) -> bool {
        if self.delay.is_zero() {
            self.delay = LISTENER_ERROR_RETRY_INITIAL_DELAY;
        } else {
            self.delay = (self.delay * 2).min(LISTENER_ERROR_RETRY_MAXIMUM_DELAY);
        }
        ctx.sleep(self.delay).is_ok()
    }
}

struct SessionRegistry {
    session_by_peer: HashMap<String, Arc<TlsServerSession>>,
    session_by_identity: HashMap<String, Arc<TlsServerSession>>,
    session_by_peer_id: HashMap<u32, Arc<TlsServerSession>>,
    udp_session_by_address: HashMap<String, Arc<TlsServerSession>>,
    udp_initial_session_by_address: HashMap<String, Arc<TlsServerSession>>,
    session_counter: u64,
}

struct TlsServerLifecycle {
    state: ServerLifecycleState,
    listener_stopped: bool,
    loop_context: Option<Context>,
    cancel_loop: Option<CancelHandle>,
    stream_listener: Option<Arc<dyn TransportListener>>,
    packet_listener: Option<Arc<dyn TransportPacketConn>>,
    packet_writer: Option<Arc<UdpPacketWriter>>,
    active_workers: usize,
    close_err: Option<Error>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpPacketVerdict {
    Deliver,
    Unbound,
    InitialReset,
    Drop,
}

#[derive(Clone)]
struct UdpPacketRoute {
    verdict: UdpPacketVerdict,
    session: Option<Arc<TlsServerSession>>,
}

pub struct TlsServer {
    pub parent: Arc<ServerInner>,
    pub tls_configuration: TlsServerConfig,
    pub static_protection: TlsControlProtection,
    pub resource_policy: Arc<ServerResourcePolicy>,
    pub dropped_udp_packets: AtomicU64,
    session_id_hmac_signer: SessionIdHmacSigner,
    next_session_uid: AtomicU64,
    sessions: RwLock<SessionRegistry>,
    lifecycle: Mutex<TlsServerLifecycle>,
    workers_cvar: Condvar,
    close_cvar: Condvar,
}

impl TlsServer {
    pub fn new(parent: Arc<ServerInner>) -> Result<Arc<Self>> {
        let tls_configuration = build_tls_server_config(&parent.options)?;
        let static_protection = new_tls_server_protection(&parent.options)?;
        let session_id_hmac_signer = SessionIdHmacSigner::new()?;
        let resource_policy = ServerResourcePolicy::new(&parent.options);

        Ok(Arc::new(Self {
            parent,
            tls_configuration,
            static_protection,
            resource_policy,
            dropped_udp_packets: AtomicU64::new(0),
            session_id_hmac_signer,
            next_session_uid: AtomicU64::new(1),
            sessions: RwLock::new(SessionRegistry {
                session_by_peer: HashMap::new(),
                session_by_identity: HashMap::new(),
                session_by_peer_id: HashMap::new(),
                udp_session_by_address: HashMap::new(),
                udp_initial_session_by_address: HashMap::new(),
                session_counter: 0,
            }),
            lifecycle: Mutex::new(TlsServerLifecycle {
                state: ServerLifecycleState::Initial,
                listener_stopped: false,
                loop_context: None,
                cancel_loop: None,
                stream_listener: None,
                packet_listener: None,
                packet_writer: None,
                active_workers: 0,
                close_err: None,
            }),
            workers_cvar: Condvar::new(),
            close_cvar: Condvar::new(),
        }))
    }

    pub fn loop_context(&self) -> Result<Context> {
        let guard = self.lifecycle.lock().unwrap();
        match guard.state {
            ServerLifecycleState::Running if !guard.listener_stopped => guard
                .loop_context
                .clone()
                .ok_or_else(|| Error::sentinel(ErrorKind::ServerClosed)),
            ServerLifecycleState::Running
            | ServerLifecycleState::Closing
            | ServerLifecycleState::Closed => Err(Error::sentinel(ErrorKind::ServerClosed)),
            _ => Err(Error::sentinel(ErrorKind::DataChannelNotReady)),
        }
    }

    pub fn is_running(&self) -> bool {
        let guard = self.lifecycle.lock().unwrap();
        guard.state == ServerLifecycleState::Running && !guard.listener_stopped
    }

    fn reserve_loop_worker(&self) -> bool {
        let mut guard = self.lifecycle.lock().unwrap();
        if guard.state != ServerLifecycleState::Running {
            return false;
        }
        guard.active_workers += 1;
        true
    }

    fn finish_loop_worker(&self) {
        let mut guard = self.lifecycle.lock().unwrap();
        guard.active_workers = guard.active_workers.saturating_sub(1);
        if guard.active_workers == 0 {
            drop(guard);
            self.workers_cvar.notify_all();
        }
    }

    pub fn start(self: &Arc<Self>) -> Result<()> {
        let mut guard = self.lifecycle.lock().unwrap();
        match guard.state {
            ServerLifecycleState::Running | ServerLifecycleState::Starting => return Ok(()),
            ServerLifecycleState::Closing | ServerLifecycleState::Closed => {
                return Err(Error::sentinel(ErrorKind::ServerClosed));
            }
            ServerLifecycleState::Initial => {}
        }
        guard.state = ServerLifecycleState::Starting;
        let (loop_ctx, cancel_loop) = self.parent.base_context.with_cancel();
        if let Some(err) = loop_ctx.err() {
            cancel_loop.cancel();
            guard.state = ServerLifecycleState::Initial;
            return Err(err);
        }

        if self.parent.protocol.starts_with("tcp") {
            let stream_listener: Arc<dyn TransportListener> = if let Some(ref listener) =
                self.parent.options.transport.listener
            {
                Arc::clone(listener)
            } else {
                match TcpTransportListener::bind(&self.parent.options.transport.listen_address) {
                    Ok(l) => Arc::new(l),
                    Err(err) => {
                        cancel_loop.cancel();
                        guard.state = ServerLifecycleState::Initial;
                        return Err(Error::from(err));
                    }
                }
            };
            guard.loop_context = Some(loop_ctx.clone());
            guard.cancel_loop = Some(cancel_loop);
            guard.stream_listener = Some(Arc::clone(&stream_listener));
            guard.state = ServerLifecycleState::Running;
            guard.active_workers += 1;
            drop(guard);

            let srv = Arc::clone(self);
            thread::spawn(move || srv.run_stream_accept_loop(stream_listener, loop_ctx));
            return Ok(());
        }

        let packet_listener: Arc<dyn TransportPacketConn> =
            if let Some(ref conn) = self.parent.options.transport.packet_conn {
                Arc::clone(conn)
            } else {
                match UdpTransportPacketConn::bind(&self.parent.options.transport.listen_address) {
                    Ok(c) => Arc::new(c),
                    Err(err) => {
                        cancel_loop.cancel();
                        guard.state = ServerLifecycleState::Initial;
                        return Err(Error::from(err));
                    }
                }
            };
        let packet_writer = UdpPacketWriter::new(Arc::clone(&packet_listener));
        guard.loop_context = Some(loop_ctx.clone());
        guard.cancel_loop = Some(cancel_loop);
        guard.packet_listener = Some(Arc::clone(&packet_listener));
        guard.packet_writer = Some(Arc::clone(&packet_writer));
        guard.state = ServerLifecycleState::Running;
        guard.active_workers += 1;
        drop(guard);

        let srv = Arc::clone(self);
        thread::spawn(move || srv.run_packet_loop(packet_listener, packet_writer, loop_ctx));
        Ok(())
    }

    pub fn close(&self) -> Result<()> {
        let (cancel_loop, stream_listener, packet_listener) = {
            let mut guard = self.lifecycle.lock().unwrap();
            match guard.state {
                ServerLifecycleState::Closing => {
                    while guard.state != ServerLifecycleState::Closed {
                        guard = self.close_cvar.wait(guard).unwrap();
                    }
                    return match guard.close_err.clone() {
                        Some(err) => Err(err),
                        None => Ok(()),
                    };
                }
                ServerLifecycleState::Closed => {
                    return match guard.close_err.clone() {
                        Some(err) => Err(err),
                        None => Ok(()),
                    };
                }
                _ => {
                    guard.state = ServerLifecycleState::Closing;
                    (
                        guard.cancel_loop.take(),
                        guard.stream_listener.take(),
                        guard.packet_listener.take(),
                    )
                }
            }
        };

        if let Some(cancel) = cancel_loop {
            cancel.cancel();
        }
        let s_err = stream_listener.and_then(|l| l.close().map_err(Error::from).err());
        let p_err = packet_listener.and_then(|l| l.close().map_err(Error::from).err());

        let active_sessions: Vec<Arc<TlsServerSession>> = {
            let reg = self.sessions.read().unwrap();
            reg.session_by_peer.values().cloned().collect()
        };
        for sess in active_sessions {
            let _ = sess.close();
        }

        {
            let mut guard = self.lifecycle.lock().unwrap();
            while guard.active_workers > 0 {
                guard = self.workers_cvar.wait(guard).unwrap();
            }
            let close_err = Error::combine([s_err, p_err]);
            guard.close_err = close_err.clone();
            guard.state = ServerLifecycleState::Closed;
            drop(guard);
            self.close_cvar.notify_all();
            match close_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }

    pub fn peer_outbound_queue(&self, peer_address: &str) -> Result<Arc<dyn OutboundQueue>> {
        let reg = self.sessions.read().unwrap();
        let Some(session) = reg.session_by_peer.get(peer_address) else {
            return Err(Error::sentinel(ErrorKind::PeerNotFound));
        };
        session
            .outbound_queue()
            .ok_or_else(|| Error::sentinel(ErrorKind::DataChannelNotReady))
    }

    pub fn start_outbound_queue(&self, session: &Arc<TlsServerSession>) {
        let Some(ref factory) = self.parent.options.new_outbound_queue else {
            return;
        };
        let sess_for_write = Arc::clone(&session.peer);
        let queue = factory(Arc::new(move |buffers: Vec<PacketBuffer>| {
            let _ = sess_for_write.write_data_packet_buffers(buffers);
        }));
        let _reg_guard = self.sessions.write().unwrap();
        session.set_outbound_queue(Some(queue));
    }

    pub fn close_outbound_queue(&self, session: &TlsServerSession) {
        let queue = {
            let _reg_guard = self.sessions.write().unwrap();
            session.take_outbound_queue()
        };
        if let Some(q) = queue {
            let _ = q.close();
        }
    }

    fn listener_shutdown(&self, loop_ctx: &Context, err: &Error) -> bool {
        loop_ctx.is_done() || err.is_closed()
    }

    fn log_listener_error(&self, operation: &str, err: &Error) {
        if let Some(ref logger) = self.parent.options.logger {
            logger.warn(
                &self.parent.base_context,
                &format!("{}: {}", operation, err),
            );
        }
    }

    fn mark_listener_stopped(&self, loop_ctx: &Context, err: Option<&Error>) {
        self.lifecycle.lock().unwrap().listener_stopped = true;
        if loop_ctx.is_done() {
            return;
        }
        if let Some(err) = err {
            self.log_listener_error("stopped serving the OpenVPN listener", err);
        }
    }

    fn run_stream_accept_loop(
        self: Arc<Self>,
        listener: Arc<dyn TransportListener>,
        loop_ctx: Context,
    ) {
        struct WorkerGuard(Arc<TlsServer>);
        impl Drop for WorkerGuard {
            fn drop(&mut self) {
                self.0.finish_loop_worker();
            }
        }
        let _worker_guard = WorkerGuard(Arc::clone(&self));

        let srv_for_cancel = Arc::downgrade(&self);
        let listener_for_cancel = Arc::clone(&listener);
        loop_ctx.on_cancel(move || {
            let _ = listener_for_cancel.close();
            let _ = srv_for_cancel.upgrade();
        });

        let mut retry = ListenerErrorRetry::new();
        loop {
            match listener.accept() {
                Ok((stream_conn, peer_addr)) => {
                    retry.reset();
                    let Some(reservation) = self.resource_policy.reserve_instance() else {
                        let _ = stream_conn.close();
                        continue;
                    };
                    if !self.reserve_loop_worker() {
                        drop(reservation);
                        let _ = stream_conn.close();
                        self.mark_listener_stopped(&loop_ctx, None);
                        return;
                    }
                    let srv = Arc::clone(&self);
                    thread::spawn(move || {
                        srv.run_stream_session(stream_conn, peer_addr, reservation)
                    });
                }
                Err(io_err) => {
                    let err = Error::from(io_err);
                    if self.listener_shutdown(&loop_ctx, &err) {
                        self.mark_listener_stopped(&loop_ctx, Some(&err));
                        return;
                    }
                    if err.is_timeout() {
                        retry.reset();
                        continue;
                    }
                    self.log_listener_error("accept OpenVPN connection", &err);
                    if !retry.wait(&loop_ctx) {
                        self.mark_listener_stopped(&loop_ctx, None);
                        return;
                    }
                }
            }
        }
    }

    fn run_stream_session(
        self: Arc<Self>,
        stream_conn: Arc<dyn TransportConn>,
        peer_addr: SocketAddr,
        reservation: ServerResourceReservation,
    ) {
        struct WorkerGuard(Arc<TlsServer>);
        impl Drop for WorkerGuard {
            fn drop(&mut self) {
                self.0.finish_loop_worker();
            }
        }
        let _worker_guard = WorkerGuard(Arc::clone(&self));

        let packet_conn =
            match new_packet_connection(Arc::clone(&stream_conn), &self.parent.protocol) {
                Ok(pc) => pc,
                Err(_) => {
                    drop(reservation);
                    let _ = stream_conn.close();
                    return;
                }
            };
        let session_uid = self.next_session_uid.fetch_add(1, Ordering::Relaxed);
        let session = match TlsServerSession::new(session_uid, Arc::clone(&self), packet_conn, None)
        {
            Ok(s) => s,
            Err(_) => {
                drop(reservation);
                let _ = stream_conn.close();
                return;
            }
        };
        session.store_resource_reservation(Some(reservation));

        struct SessionLifeGuard {
            srv: Arc<TlsServer>,
            sess: Arc<TlsServerSession>,
            registered: bool,
        }
        impl Drop for SessionLifeGuard {
            fn drop(&mut self) {
                if self.registered {
                    self.srv.unregister_session(&self.sess);
                }
                self.sess.finish();
                self.sess.release_resource_reservation();
            }
        }
        let mut life_guard = SessionLifeGuard {
            srv: Arc::clone(&self),
            sess: Arc::clone(&session),
            registered: false,
        };

        if self
            .register_session(&peer_addr.to_string(), &session, None)
            .is_err()
        {
            return;
        }
        life_guard.registered = true;

        let (client_reset_packet, protection) = match session.read_client_reset(None) {
            Ok(pair) => pair,
            Err(_) => return,
        };
        let session_err = session
            .run_with_client_reset(client_reset_packet, protection)
            .err();
        session.log_termination(session_err.as_ref());
    }

    fn run_packet_loop(
        self: Arc<Self>,
        packet_listener: Arc<dyn TransportPacketConn>,
        packet_writer: Arc<UdpPacketWriter>,
        loop_ctx: Context,
    ) {
        struct WorkerGuard(Arc<TlsServer>);
        impl Drop for WorkerGuard {
            fn drop(&mut self) {
                self.0.finish_loop_worker();
            }
        }
        let _worker_guard = WorkerGuard(Arc::clone(&self));

        let mut read_buffer = vec![0u8; u16::MAX as usize];
        let mut retry = ListenerErrorRetry::new();

        loop {
            if loop_ctx.is_done() {
                self.mark_listener_stopped(&loop_ctx, None);
                return;
            }
            if let Err(io_err) =
                packet_listener.set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
            {
                let err = Error::from(io_err);
                if self.listener_shutdown(&loop_ctx, &err) {
                    self.mark_listener_stopped(&loop_ctx, Some(&err));
                    return;
                }
                self.log_listener_error("arm OpenVPN link read deadline", &err);
                if !retry.wait(&loop_ctx) {
                    self.mark_listener_stopped(&loop_ctx, None);
                    return;
                }
                continue;
            }

            match packet_listener.read_from(&mut read_buffer) {
                Ok((read_count, remote_addr)) => {
                    retry.reset();
                    if read_count > 0 {
                        self.dispatch_listener_packet(
                            &read_buffer[..read_count],
                            remote_addr,
                            &packet_writer,
                        );
                    }
                }
                Err(io_err) => {
                    let err = Error::from(io_err);
                    if err.is_timeout() {
                        retry.reset();
                        continue;
                    }
                    if self.listener_shutdown(&loop_ctx, &err) {
                        self.mark_listener_stopped(&loop_ctx, Some(&err));
                        return;
                    }
                    self.log_listener_error("read OpenVPN link", &err);
                    if !retry.wait(&loop_ctx) {
                        self.mark_listener_stopped(&loop_ctx, None);
                        return;
                    }
                }
            }
        }
    }

    fn dispatch_listener_packet(
        self: &Arc<Self>,
        raw_packet: &[u8],
        remote_address: SocketAddr,
        packet_writer: &Arc<UdpPacketWriter>,
    ) {
        let peer_address = remote_address.to_string();
        let route = self.find_udp_packet_route(raw_packet, &peer_address);
        match route.verdict {
            UdpPacketVerdict::Drop => {}
            UdpPacketVerdict::Unbound => {
                let _ = self.accept_unbound_udp_packet(
                    raw_packet,
                    remote_address,
                    &peer_address,
                    packet_writer,
                );
            }
            UdpPacketVerdict::InitialReset => {
                let _ = self.accept_initial_udp_reset(
                    raw_packet,
                    remote_address,
                    &peer_address,
                    packet_writer,
                );
            }
            UdpPacketVerdict::Deliver => {
                if let Some(session) = route.session
                    && let Some(ref udp_conn) = session.udp_conn
                {
                    let dropped = udp_conn.push_packets(vec![UdpPeerPacket {
                        buffer: PacketBuffer::from_slice(raw_packet),
                        remote_address,
                    }]);
                    if dropped > 0 {
                        self.dropped_udp_packets
                            .fetch_add(dropped, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    fn accept_unbound_udp_packet(
        self: &Arc<Self>,
        raw_packet: &[u8],
        remote_address: SocketAddr,
        peer_address: &str,
        packet_writer: &Arc<UdpPacketWriter>,
    ) -> bool {
        if !is_possible_predecrypt(raw_packet) {
            return false;
        }
        let now = Instant::now();
        let Ok(pre_decrypt) = pre_decrypt_udp_packet(
            &self.static_protection,
            &self.session_id_hmac_signer,
            &self.resource_policy,
            self.parent.options.tls.crypt_v2_force_cookie,
            raw_packet,
            remote_address,
            now,
        ) else {
            return false;
        };

        if pre_decrypt.verdict == UdpPreDecryptVerdict::Challenge {
            if packet_writer
                .write_packet_to(&pre_decrypt.challenge, remote_address)
                .is_err()
            {
                self.dropped_udp_packets.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
        if pre_decrypt.verdict != UdpPreDecryptVerdict::Accept {
            return false;
        }
        let Some(accepted_packet) = pre_decrypt.packet else {
            return false;
        };
        if !self.resource_policy.allow_new_connection(now) {
            return false;
        }
        self.resource_policy.refund_initial_packet();
        let Some(reservation) = self.resource_policy.reserve_instance() else {
            return false;
        };

        let Ok(session) = self.new_udp_session(
            remote_address,
            accepted_packet.local_session_id,
            packet_writer,
        ) else {
            drop(reservation);
            return false;
        };
        session.store_resource_reservation(Some(reservation));
        if self
            .register_session(peer_address, &session, Some(remote_address))
            .is_err()
        {
            session.release_resource_reservation();
            let _ = session.close();
            return false;
        }
        if !self.reserve_loop_worker() {
            self.unregister_session(&session);
            session.release_resource_reservation();
            session.finish();
            return false;
        }

        let srv = Arc::clone(self);
        let direct_reset = pre_decrypt.direct_reset;
        let protection = pre_decrypt.protection;
        let server_sid = pre_decrypt.server_session_id;
        thread::spawn(move || {
            struct Guard {
                srv: Arc<TlsServer>,
                sess: Arc<TlsServerSession>,
            }
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.srv.unregister_session(&self.sess);
                    self.sess.finish();
                    self.sess.release_resource_reservation();
                    self.srv.finish_loop_worker();
                }
            }
            let guard = Guard {
                srv: Arc::clone(&srv),
                sess: Arc::clone(&session),
            };
            let res = if direct_reset {
                guard
                    .sess
                    .run_with_client_reset(accepted_packet, protection)
            } else {
                guard
                    .sess
                    .run_with_cookie_response(accepted_packet, protection, server_sid)
            };
            guard.sess.log_termination(res.err().as_ref());
        });
        true
    }

    fn accept_initial_udp_reset(
        self: &Arc<Self>,
        raw_packet: &[u8],
        remote_address: SocketAddr,
        peer_address: &str,
        packet_writer: &Arc<UdpPacketWriter>,
    ) -> bool {
        let Ok((packet, protection, _)) =
            decode_udp_pre_decrypt_packet(&self.static_protection, raw_packet)
        else {
            return false;
        };
        if validate_initial_client_reset(&packet).is_err() {
            return false;
        }
        let Ok(session) =
            self.new_udp_session(remote_address, packet.local_session_id, packet_writer)
        else {
            return false;
        };
        let (displaced, reg_res) =
            self.register_initial_session(peer_address, &session, remote_address);
        if let Some(disp) = displaced {
            let _ = disp.close();
        }
        if reg_res.is_err() {
            let _ = session.close();
            return false;
        }
        if !self.reserve_loop_worker() {
            self.unregister_session(&session);
            session.finish();
            return false;
        }

        let srv = Arc::clone(self);
        thread::spawn(move || {
            struct Guard {
                srv: Arc<TlsServer>,
                sess: Arc<TlsServerSession>,
            }
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.srv.unregister_session(&self.sess);
                    self.sess.finish();
                    self.sess.release_resource_reservation();
                    self.srv.finish_loop_worker();
                }
            }
            let guard = Guard {
                srv: Arc::clone(&srv),
                sess: Arc::clone(&session),
            };
            let err = guard.sess.run_with_client_reset(packet, protection).err();
            guard.sess.log_termination(err.as_ref());
        });
        true
    }

    fn new_udp_session(
        self: &Arc<Self>,
        remote_address: SocketAddr,
        remote_session_id: SessionID,
        packet_writer: &Arc<UdpPacketWriter>,
    ) -> Result<Arc<TlsServerSession>> {
        let local_addr = packet_writer.listener.local_addr().ok();
        let udp_conn =
            UdpPeerPacketConnection::new(Arc::clone(packet_writer), local_addr, remote_address);
        let session_uid = self.next_session_uid.fetch_add(1, Ordering::Relaxed);
        let packet_conn: Arc<dyn crate::proto::PacketConnection> = Arc::clone(&udp_conn) as _;
        let session =
            TlsServerSession::new(session_uid, Arc::clone(self), packet_conn, Some(udp_conn))?;
        *session.remote_session_id.write().unwrap() = remote_session_id;
        Ok(session)
    }

    pub fn parse_initial_reset_packet(
        &self,
        raw_packet: &[u8],
    ) -> Result<(Packet, TlsControlProtection)> {
        if raw_packet.is_empty() {
            return Err(Error::msg("invalid empty tls control packet"));
        }
        let protection = self.static_protection.new_session_protection();
        let packet_bytes = protection.decode_incoming_control_packet(raw_packet)?;
        let packet = Packet::parse(&packet_bytes)?;
        validate_initial_client_reset(&packet)?;
        Ok((packet, protection))
    }

    pub fn register_session(
        &self,
        initial_peer_address: &str,
        session: &Arc<TlsServerSession>,
        udp_address: Option<SocketAddr>,
    ) -> Result<()> {
        if initial_peer_address.is_empty() {
            return Err(Error::sentinel(ErrorKind::PeerNotFound));
        }
        let lc_guard = self.lifecycle.lock().unwrap();
        if lc_guard.state != ServerLifecycleState::Running {
            return Err(Error::sentinel(ErrorKind::ServerClosed));
        }
        let mut reg = self.sessions.write().unwrap();
        if let Some(udp_addr) = udp_address {
            let key = udp_addr.to_string();
            if let Some(existing) = reg.udp_session_by_address.get(&key)
                && !Arc::ptr_eq(existing, session)
            {
                return Err(Error::sentinel(ErrorKind::ServerResourceLimit));
            }
            Self::bind_peer_address_locked(&mut reg, initial_peer_address, session);
            reg.udp_session_by_address.insert(key, Arc::clone(session));
        } else {
            Self::bind_peer_address_locked(&mut reg, initial_peer_address, session);
        }
        Ok(())
    }

    fn register_initial_session(
        &self,
        initial_peer_address: &str,
        session: &Arc<TlsServerSession>,
        udp_address: SocketAddr,
    ) -> (Option<Arc<TlsServerSession>>, Result<()>) {
        if initial_peer_address.is_empty() {
            return (None, Err(Error::sentinel(ErrorKind::PeerNotFound)));
        }
        let lc_guard = self.lifecycle.lock().unwrap();
        if lc_guard.state != ServerLifecycleState::Running {
            return (None, Err(Error::sentinel(ErrorKind::ServerClosed)));
        }
        let mut reg = self.sessions.write().unwrap();
        let addr_key = udp_address.to_string();
        let mut displaced = reg.udp_initial_session_by_address.get(&addr_key).cloned();
        if displaced.as_ref().is_some_and(|d| Arc::ptr_eq(d, session)) {
            displaced = None;
        }
        if let Some(ref disp) = displaced {
            Self::evict_session_locked(&mut reg, disp);
        }
        Self::bind_peer_address_locked(&mut reg, initial_peer_address, session);
        reg.udp_initial_session_by_address
            .insert(addr_key, Arc::clone(session));
        (displaced, Ok(()))
    }

    fn bind_peer_address_locked(
        reg: &mut SessionRegistry,
        initial_peer_address: &str,
        session: &Arc<TlsServerSession>,
    ) {
        let mut stable = initial_peer_address.to_string();
        if reg
            .session_by_peer
            .get(&stable)
            .is_some_and(|existing| !Arc::ptr_eq(existing, session))
        {
            loop {
                reg.session_counter += 1;
                stable = format!("{}#session={}", initial_peer_address, reg.session_counter);
                if !reg.session_by_peer.contains_key(&stable) {
                    break;
                }
            }
        }
        session.set_peer_address(stable.clone());
        reg.session_by_peer.insert(stable, Arc::clone(session));
    }

    pub fn promote_initial_session(&self, session: &Arc<TlsServerSession>) -> Result<()> {
        let Some(ref udp_conn) = session.udp_conn else {
            return Ok(());
        };
        let Some(remote_addr) = crate::proto::PacketConnection::remote_addr(udp_conn.as_ref())
        else {
            return Ok(());
        };
        let address = remote_addr.to_string();

        let displaced = {
            let mut reg = self.sessions.write().unwrap();
            let is_initial = reg
                .udp_initial_session_by_address
                .get(&address)
                .is_some_and(|cur| Arc::ptr_eq(cur, session));
            if !is_initial {
                return Ok(());
            }
            reg.udp_initial_session_by_address.remove(&address);
            let mut disp = reg.udp_session_by_address.get(&address).cloned();
            if disp.as_ref().is_some_and(|d| Arc::ptr_eq(d, session)) {
                disp = None;
            }
            if let Some(ref d) = disp {
                Self::evict_session_locked(&mut reg, d);
                session.store_resource_reservation(d.take_resource_reservation());
            }
            reg.udp_session_by_address
                .insert(address.clone(), Arc::clone(session));
            disp
        };

        if !session.has_resource_reservation() {
            let Some(reservation) = self.resource_policy.reserve_instance() else {
                return Err(Error::sentinel(ErrorKind::ServerResourceLimit));
            };
            session.store_resource_reservation(Some(reservation));
        }

        if let Some(disp) = displaced {
            let _ = disp.close();
            if !disp.wait_finished(SERVER_SCHEDULED_EXIT_INTERVAL, &session.session_context)? {
                return Err(Error::msg(format!(
                    "timed out replacing the OpenVPN session bound to {}",
                    address
                )));
            }
        }
        Ok(())
    }

    pub fn register_authenticated_identity(&self, session: &Arc<TlsServerSession>) -> Result<()> {
        let identity = session.authenticated_identity_key();
        {
            let _reg = self.sessions.write().unwrap();
            session.set_authenticated_identity(identity.clone());
        }
        if identity.is_empty() || self.parent.options.authentication.duplicate_cn {
            return Ok(());
        }

        let existing = {
            let lc_guard = self.lifecycle.lock().unwrap();
            if lc_guard.state != ServerLifecycleState::Running {
                return Err(Error::sentinel(ErrorKind::ServerClosed));
            }
            let mut reg = self.sessions.write().unwrap();
            let peer_addr = session.peer_address();
            if !reg
                .session_by_peer
                .get(&peer_addr)
                .is_some_and(|cur| Arc::ptr_eq(cur, session))
            {
                return Err(Error::sentinel(ErrorKind::PeerNotFound));
            }
            let prev = reg
                .session_by_identity
                .insert(identity.clone(), Arc::clone(session));
            drop(reg);
            drop(lc_guard);
            prev
        };

        if let Some(prev) = existing
            && !Arc::ptr_eq(&prev, session)
        {
            let _ = prev.close();
            if !prev.wait_finished(SERVER_SCHEDULED_EXIT_INTERVAL, &session.session_context)? {
                return Err(Error::msg(
                    "timed out replacing prior OpenVPN session for authenticated identity",
                ));
            }
        }

        let is_current = self
            .sessions
            .read()
            .unwrap()
            .session_by_identity
            .get(&identity)
            .is_some_and(|cur| Arc::ptr_eq(cur, session));
        if !is_current {
            return Err(Error::sentinel(ErrorKind::PeerRestart));
        }
        Ok(())
    }

    pub fn enable_peer_id(&self, session: &Arc<TlsServerSession>) -> Result<()> {
        let lc_guard = self.lifecycle.lock().unwrap();
        if lc_guard.state != ServerLifecycleState::Running {
            return Err(Error::sentinel(ErrorKind::ServerClosed));
        }
        let mut reg = self.sessions.write().unwrap();
        let peer_addr = session.peer_address();
        if !reg
            .session_by_peer
            .get(&peer_addr)
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            return Err(Error::sentinel(ErrorKind::PeerNotFound));
        }
        if session.peer_id_assignment().is_some() {
            return Ok(());
        }
        let max_clients = self.resource_policy.max_clients() as u32;
        let mut allocated_pid: Option<u32> = None;
        for candidate in 0..max_clients {
            if !reg.session_by_peer_id.contains_key(&candidate) {
                allocated_pid = Some(candidate);
                break;
            }
        }
        let Some(peer_id) = allocated_pid else {
            return Err(Error::sentinel(ErrorKind::ServerResourceLimit));
        };
        session.set_peer_id_assignment(peer_id);
        session.peer.set_peer_id(Some(peer_id));
        reg.session_by_peer_id.insert(peer_id, Arc::clone(session));
        Ok(())
    }

    pub fn unregister_session(&self, session: &Arc<TlsServerSession>) {
        let mut reg = self.sessions.write().unwrap();
        Self::evict_session_locked(&mut reg, session);
    }

    fn evict_session_locked(reg: &mut SessionRegistry, session: &Arc<TlsServerSession>) {
        let peer_addr = session.peer_address();
        if reg
            .session_by_peer
            .get(&peer_addr)
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            reg.session_by_peer.remove(&peer_addr);
        }
        if let Some(pid) = session.peer_id_assignment()
            && reg
                .session_by_peer_id
                .get(&pid)
                .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            reg.session_by_peer_id.remove(&pid);
        }
        let auth_id = session.authenticated_identity();
        if !auth_id.is_empty()
            && reg
                .session_by_identity
                .get(&auth_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            reg.session_by_identity.remove(&auth_id);
        }
        reg.udp_session_by_address
            .retain(|_, bound| !Arc::ptr_eq(bound, session));
        reg.udp_initial_session_by_address
            .retain(|_, bound| !Arc::ptr_eq(bound, session));
    }

    fn route_udp_packet_locked(
        reg: &SessionRegistry,
        raw_packet: &[u8],
        peer_address: &str,
    ) -> UdpPacketRoute {
        if raw_packet.is_empty() {
            return UdpPacketRoute {
                verdict: UdpPacketVerdict::Drop,
                session: None,
            };
        }
        if let Some(peer_id) = udp_data_v2_peer_id(raw_packet) {
            return match reg.session_by_peer_id.get(&peer_id) {
                Some(sess) => UdpPacketRoute {
                    verdict: UdpPacketVerdict::Deliver,
                    session: Some(Arc::clone(sess)),
                },
                None => UdpPacketRoute {
                    verdict: UdpPacketVerdict::Drop,
                    session: None,
                },
            };
        }

        let active_session = reg.udp_session_by_address.get(peer_address);
        let initial_session = reg.udp_initial_session_by_address.get(peer_address);
        let opcode = Opcode::from_u8(raw_packet[0] >> 3);
        if !is_control_or_acknowledgment_opcode(opcode) {
            return match active_session {
                Some(sess) => UdpPacketRoute {
                    verdict: UdpPacketVerdict::Deliver,
                    session: Some(Arc::clone(sess)),
                },
                None => UdpPacketRoute {
                    verdict: UdpPacketVerdict::Drop,
                    session: None,
                },
            };
        }

        if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH {
            return UdpPacketRoute {
                verdict: UdpPacketVerdict::Drop,
                session: None,
            };
        }
        let mut client_session_id = [0u8; 8];
        client_session_id.copy_from_slice(&raw_packet[1..TLS_CONTROL_HEADER_LENGTH]);

        if let Some(init_sess) = initial_session
            && *init_sess.remote_session_id.read().unwrap() == client_session_id
        {
            return UdpPacketRoute {
                verdict: UdpPacketVerdict::Deliver,
                session: Some(Arc::clone(init_sess)),
            };
        }
        if let Some(act_sess) = active_session
            && *act_sess.remote_session_id.read().unwrap() == client_session_id
        {
            return UdpPacketRoute {
                verdict: UdpPacketVerdict::Deliver,
                session: Some(Arc::clone(act_sess)),
            };
        }
        if active_session.is_none() && initial_session.is_none() {
            return UdpPacketRoute {
                verdict: UdpPacketVerdict::Unbound,
                session: None,
            };
        }
        if matches!(
            opcode,
            Opcode::CONTROL_HARD_RESET_CLIENT_V2 | Opcode::CONTROL_HARD_RESET_CLIENT_V3
        ) {
            return UdpPacketRoute {
                verdict: UdpPacketVerdict::InitialReset,
                session: None,
            };
        }
        UdpPacketRoute {
            verdict: UdpPacketVerdict::Drop,
            session: None,
        }
    }

    fn find_udp_packet_route(&self, raw_packet: &[u8], peer_address: &str) -> UdpPacketRoute {
        let reg = self.sessions.read().unwrap();
        Self::route_udp_packet_locked(&reg, raw_packet, peer_address)
    }

    pub fn float_authenticated_udp_peer(&self, session: &Arc<TlsServerSession>) -> bool {
        let Some(ref udp_conn) = session.udp_conn else {
            return true;
        };
        let Some(source_address) = udp_conn.float_candidate_address() else {
            return true;
        };
        let (displaced, floated) =
            self.float_udp_session_to_source(session, udp_conn, source_address);
        if let Some(disp) = displaced {
            let _ = disp.close();
        }
        floated
    }

    fn float_udp_session_to_source(
        &self,
        session: &Arc<TlsServerSession>,
        udp_conn: &Arc<UdpPeerPacketConnection>,
        source_address: SocketAddr,
    ) -> (Option<Arc<TlsServerSession>>, bool) {
        let new_address = source_address.to_string();
        let _write_guard = udp_conn.writer.write_access.lock().unwrap();
        let mut reg = self.sessions.write().unwrap();

        let peer_addr = session.peer_address();
        if !reg
            .session_by_peer
            .get(&peer_addr)
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            return (None, false);
        }
        if let Some(pid) = session.peer_id_assignment()
            && !reg
                .session_by_peer_id
                .get(&pid)
                .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            return (None, false);
        }

        let mut displaced: Option<Arc<TlsServerSession>> = None;
        if let Some(existing) = reg.udp_session_by_address.get(&new_address).cloned()
            && !Arc::ptr_eq(&existing, session)
        {
            let existing_cert = existing.locked_certificate_identity();
            let current_cert = session.locked_certificate_identity();
            if verify_locked_certificate_identity(existing_cert.as_ref(), current_cert.as_ref())
                .is_err()
            {
                return (None, false);
            }
            Self::evict_session_locked(&mut reg, &existing);
            displaced = Some(existing);
        }

        reg.udp_session_by_address
            .retain(|addr, bound| !(Arc::ptr_eq(bound, session) && addr != &new_address));
        reg.udp_session_by_address
            .insert(new_address, Arc::clone(session));
        udp_conn.set_remote_address(source_address);
        (displaced, true)
    }
}

fn udp_data_v2_peer_id(raw_packet: &[u8]) -> Option<u32> {
    if raw_packet.len() < 4 || Opcode::from_u8(raw_packet[0] >> 3) != Opcode::DATA_V2 {
        return None;
    }
    let peer_id = (u32::from(raw_packet[1]) << 16)
        | (u32::from(raw_packet[2]) << 8)
        | u32::from(raw_packet[3]);
    if peer_id == PEER_ID_MAX_VALUE {
        return None;
    }
    Some(peer_id)
}
