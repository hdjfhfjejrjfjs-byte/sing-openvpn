use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth::build_auth_failed_payload;
use crate::buffer::PacketBuffer;
use crate::cipher_negotiation::{tls_advertised_data_ciphers, tls_server_cipher};
use crate::context::Context;
use crate::control::channel::TlsControlChannel;
use crate::control::directives::{
    LEGACY_PULL_REQUEST_PAYLOAD, PUSH_REQUEST_PAYLOAD, TlsControlDirective,
    classify_tls_control_directive, normalize_tls_control_message, tls_control_string_payload,
};
use crate::control::renegotiation::{
    DataRenegotiationBudget, DataRenegotiationDirection, apply_server_renegotiation_jitter,
    auth_deferred_expire_window,
};
use crate::control::{ControlChannelIo, ControlPeerRole};
use crate::crypto::{
    DataCodec, TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_TLS_KEY_EXPORT, TLS_PRF_KEY_MATERIAL_LENGTH,
    TlsControlProtection, TlsKeyMethodMessage, build_tls_key_method_2_payload,
    build_tls_options_string_with_mtu, build_tls_server_peer_info, derive_tls_key_material_prf,
    generate_tls_key_method_key_source, new_tls_data_codec, parse_tls_key_method_2_payload,
    peer_supports_iv_proto_flag,
};
use crate::data::{SharedTlsStream, TlsPeerHooks, TlsPeerSession, TlsRoleCallbacks};
use crate::error::{Error, ErrorKind, Result};
use crate::framing::CompressionSettings;
use crate::ip_prefix::IpPrefix;
use crate::keepalive::should_exit_for_ping_timeout;
use crate::mss::{calculate_mss_clamp, openvpn_outer_transport_overhead};
use crate::net_io::net_closed_error;
use crate::options::{OutboundQueue, PeerIdentity, ServerDataBuffer, data_transport_header_size};
use crate::proto::{Packet, PacketConnection, SessionID, SessionManager};
use crate::server::ip_pool::{IPV4_TOPOLOGY_NET30, IPV4_TOPOLOGY_P2P, IPV4_TOPOLOGY_SUBNET};
use crate::server::resource_policy::ServerResourceReservation;
use crate::server::tls::TlsServer;
use crate::server::udp_conn::UdpPeerPacketConnection;
use crate::tls_pki::{
    LockedCertificateIdentity, OPENVPN_DATA_KEYS_EXPORTER_LABEL, accept_tls,
    verify_locked_certificate_identity,
};
use crate::tunnel::{PushedLocalAddress, ServerPushAssignment, build_server_push_reply_payloads};

pub const SERVER_SCHEDULED_EXIT_INTERVAL: Duration = Duration::from_secs(5);

struct ServerPingerState {
    last_inbound_time: Option<Instant>,
    last_outbound_time: Option<Instant>,
}

pub struct TlsServerPinger {
    ping_interval: Duration,
    ping_restart: Duration,
    state: Mutex<ServerPingerState>,
}

impl TlsServerPinger {
    fn new(ping_interval: Duration, ping_restart: Duration) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            ping_interval,
            ping_restart,
            state: Mutex::new(ServerPingerState {
                last_inbound_time: Some(now),
                last_outbound_time: Some(now),
            }),
        })
    }

    fn mark_activity(&self, inbound: bool, outbound: bool) {
        let mut guard = self.state.lock().unwrap();
        let now = Instant::now();
        if inbound {
            guard.last_inbound_time = Some(now);
        }
        if outbound {
            guard.last_outbound_time = Some(now);
        }
    }

    fn snapshot_activity(&self) -> (Option<Instant>, Option<Instant>) {
        let guard = self.state.lock().unwrap();
        (guard.last_inbound_time, guard.last_outbound_time)
    }

    fn run_loop(self: Arc<Self>, session: Arc<TlsServerSession>, ctx: Context) {
        loop {
            if ctx.sleep(Duration::from_secs(1)).is_err() {
                return;
            }
            let (last_in, last_out) = self.snapshot_activity();
            let now = Instant::now();
            if should_exit_for_ping_timeout(last_in, now, self.ping_restart) {
                let _ = session.close();
                return;
            }
            if !self.ping_interval.is_zero()
                && let Some(last_out) = last_out
                && now.saturating_duration_since(last_out) >= self.ping_interval
                && let Some(messages) = session.peer.data_channel_messages()
            {
                messages.send_ping();
            }
        }
    }
}

struct SessionRenegotiationState {
    budget: DataRenegotiationBudget,
    interval: Duration,
    deadline: Option<Instant>,
    in_progress: bool,
}

struct SessionMutableState {
    peer_address: String,
    outbound_queue: Option<Arc<dyn OutboundQueue>>,
    selected_cipher: String,
    selected_auth: String,
    auth_failed: bool,
    auth_failed_reason: String,
    ifconfig_inet4: Option<Ipv4Addr>,
    ifconfig_peer4: Option<Ipv4Addr>,
    ifconfig_inet6: Option<Ipv6Addr>,
    server_peer_id: u32,
    peer_id_assigned: bool,
    authenticated_username: String,
    authenticated_username_set: bool,
    locked_certificate_identity: Option<LockedCertificateIdentity>,
    client_certificate_identity_set: bool,
    authenticated_identity: String,
    connected: bool,
}

pub struct TlsServerSession {
    pub session_uid: u64,
    pub peer: Arc<TlsPeerSession>,
    pub server: Arc<TlsServer>,
    pub udp_conn: Option<Arc<UdpPeerPacketConnection>>,
    pub remote_session_id: RwLock<SessionID>,
    pub session_context: Context,
    pub handshake_deadline: Instant,
    resource_reservation: Mutex<Option<ServerResourceReservation>>,
    state: RwLock<SessionMutableState>,
    renegotiation: Mutex<SessionRenegotiationState>,
    close_request_once: AtomicBool,
    close_request_err: Mutex<Option<Error>>,
    finish_done: (Mutex<bool>, Condvar),
}

impl TlsServerSession {
    pub fn new(
        session_uid: u64,
        server: Arc<TlsServer>,
        packet_connection: Arc<dyn PacketConnection>,
        udp_conn: Option<Arc<UdpPeerPacketConnection>>,
    ) -> Result<Arc<Self>> {
        let (session_context, _) = server.loop_context()?.with_cancel();
        let handshake_window = server.parent.options.timing.hand_window;
        let session_manager = Arc::new(SessionManager::new()?);
        let peer = TlsPeerSession::new(
            Some(packet_connection),
            session_manager,
            TlsControlProtection::default(),
            Vec::new(),
            data_transport_header_size(&server.parent.protocol),
            auth_deferred_expire_window(
                handshake_window,
                server.parent.options.timing.renegotiation_interval,
            ),
            handshake_window,
        );

        let session = Arc::new(Self {
            session_uid,
            peer: Arc::clone(&peer),
            server: Arc::clone(&server),
            udp_conn,
            remote_session_id: RwLock::new([0u8; 8]),
            session_context,
            handshake_deadline: Instant::now() + handshake_window,
            resource_reservation: Mutex::new(None),
            state: RwLock::new(SessionMutableState {
                peer_address: String::new(),
                outbound_queue: None,
                selected_cipher: String::new(),
                selected_auth: String::new(),
                auth_failed: false,
                auth_failed_reason: String::new(),
                ifconfig_inet4: None,
                ifconfig_peer4: None,
                ifconfig_inet6: None,
                server_peer_id: 0,
                peer_id_assigned: false,
                authenticated_username: String::new(),
                authenticated_username_set: false,
                locked_certificate_identity: None,
                client_certificate_identity_set: false,
                authenticated_identity: String::new(),
                connected: false,
            }),
            renegotiation: Mutex::new(SessionRenegotiationState {
                budget: DataRenegotiationBudget::default(),
                interval: Duration::ZERO,
                deadline: None,
                in_progress: false,
            }),
            close_request_once: AtomicBool::new(false),
            close_request_err: Mutex::new(None),
            finish_done: (Mutex::new(false), Condvar::new()),
        });

        let weak_reneg = Arc::downgrade(&session);
        let weak_reneg_ok = Arc::downgrade(&session);
        let weak_reneg_fail = Arc::downgrade(&session);

        peer.set_role_callbacks(TlsRoleCallbacks {
            append_wrapped_key: None,
            on_terminate: None,
            renegotiate: Some(Arc::new(move |_, channel, must_negotiate| {
                let strong = weak_reneg
                    .upgrade()
                    .ok_or_else(|| Error::from(net_closed_error()))?;
                strong.run_renegotiation(channel, must_negotiate)
            })),
            on_renegotiated: Some(Arc::new(move |_, key_id| {
                if let Some(strong) = weak_reneg_ok.upgrade() {
                    strong.note_renegotiated(key_id);
                }
            })),
            on_renegotiation_failed: Some(Arc::new(move |_, err| {
                if err.is(ErrorKind::AuthenticationFailed)
                    && let Some(strong) = weak_reneg_fail.upgrade()
                {
                    let _ = strong.close();
                }
            })),
        });

        let weak_out_pay = Arc::downgrade(&session);
        let weak_out_buf = Arc::downgrade(&session);
        let weak_in_del = Arc::downgrade(&session);
        let weak_term = Arc::downgrade(&session);
        let server_for_headroom = Arc::clone(&server);
        let server_for_drop = Arc::clone(&server);

        peer.set_hooks(TlsPeerHooks {
            outgoing_data_payloads: Arc::new(move |payloads, codec, packet_header_size| {
                let Some(strong) = weak_out_pay.upgrade() else {
                    return Vec::new();
                };
                strong.outgoing_data_payloads(payloads, codec.as_ref(), packet_header_size)
            }),
            outgoing_data_buffers: Arc::new(move |payloads, codec, packet_header_size| {
                let Some(strong) = weak_out_buf.upgrade() else {
                    return Vec::new();
                };
                strong.outgoing_data_buffers(payloads, codec.as_ref(), packet_header_size)
            }),
            decode_incoming_framing: None,
            deliver_incoming_buffers: Arc::new(move |payloads, codec, packet_header_size| {
                if let Some(strong) = weak_in_del.upgrade() {
                    strong.deliver_incoming_buffers(payloads, codec.as_ref(), packet_header_size);
                }
            }),
            incoming_packet_headroom: Arc::new(move || {
                server_for_headroom.parent.incoming_packet_headroom()
            }),
            session_terminated: Arc::new(move |_| {
                if let Some(strong) = weak_term.upgrade() {
                    let _ = strong.close();
                }
            }),
            log_dropped_incoming_packet: Some(Arc::new(move |err| {
                server_for_drop.parent.log_incoming_packet_drop(err);
            })),
        });

        Ok(session)
    }

    pub fn peer_address(&self) -> String {
        self.state.read().unwrap().peer_address.clone()
    }

    pub fn set_peer_address(&self, peer_address: String) {
        self.state.write().unwrap().peer_address = peer_address;
    }

    pub fn outbound_queue(&self) -> Option<Arc<dyn OutboundQueue>> {
        self.state.read().unwrap().outbound_queue.clone()
    }

    pub fn set_outbound_queue(&self, queue: Option<Arc<dyn OutboundQueue>>) {
        self.state.write().unwrap().outbound_queue = queue;
    }

    pub fn take_outbound_queue(&self) -> Option<Arc<dyn OutboundQueue>> {
        self.state.write().unwrap().outbound_queue.take()
    }

    pub fn peer_id_assignment(&self) -> Option<u32> {
        let guard = self.state.read().unwrap();
        guard.peer_id_assigned.then_some(guard.server_peer_id)
    }

    pub fn set_peer_id_assignment(&self, peer_id: u32) {
        let mut guard = self.state.write().unwrap();
        guard.server_peer_id = peer_id;
        guard.peer_id_assigned = true;
    }

    pub fn authenticated_identity(&self) -> String {
        self.state.read().unwrap().authenticated_identity.clone()
    }

    pub fn set_authenticated_identity(&self, identity: String) {
        self.state.write().unwrap().authenticated_identity = identity;
    }

    pub fn locked_certificate_identity(&self) -> Option<LockedCertificateIdentity> {
        self.state
            .read()
            .unwrap()
            .locked_certificate_identity
            .clone()
    }

    pub fn store_resource_reservation(&self, reservation: Option<ServerResourceReservation>) {
        *self.resource_reservation.lock().unwrap() = reservation;
    }

    pub fn take_resource_reservation(&self) -> Option<ServerResourceReservation> {
        self.resource_reservation.lock().unwrap().take()
    }

    pub fn has_resource_reservation(&self) -> bool {
        self.resource_reservation.lock().unwrap().is_some()
    }

    pub fn release_resource_reservation(&self) {
        let _ = self.resource_reservation.lock().unwrap().take();
    }

    pub fn close(&self) -> Result<()> {
        if !self.close_request_once.swap(true, Ordering::SeqCst) {
            self.peer.mark_closing();
            self.session_context.cancel();
            if let Some(conn) = self.peer.packet_connection() {
                *self.close_request_err.lock().unwrap() = conn.close().err();
            }
        }
        match self.close_request_err.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn finish(&self) {
        let (lock, cvar) = &self.finish_done;
        let guard = lock.lock().unwrap();
        if !*guard {
            drop(guard);
            let _ = self.close();
            let _ = self.peer.close();
            let mut g2 = lock.lock().unwrap();
            *g2 = true;
            drop(g2);
            cvar.notify_all();
        }
    }

    pub fn wait_finished(&self, timeout: Duration, cancel_ctx: &Context) -> Result<bool> {
        let deadline = Instant::now() + timeout;
        let (lock, cvar) = &self.finish_done;
        let mut guard = lock.lock().unwrap();
        loop {
            if *guard {
                return Ok(true);
            }
            if let Some(err) = cancel_ctx.err() {
                return Err(err);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let wait_dur = (deadline - now).min(Duration::from_millis(50));
            let (next_g, _) = cvar.wait_timeout(guard, wait_dur).unwrap();
            guard = next_g;
        }
    }

    pub fn read_client_reset(
        &self,
        initial_packet: Option<&[u8]>,
    ) -> Result<(Packet, TlsControlProtection)> {
        let raw_packet = match initial_packet {
            Some(pkt) if !pkt.is_empty() => pkt.to_vec(),
            _ => {
                let conn = self
                    .peer
                    .packet_connection()
                    .ok_or_else(|| Error::from(net_closed_error()))?;
                conn.set_read_deadline(Some(self.handshake_deadline))?;
                conn.read_packet()?
            }
        };
        self.server.parse_initial_reset_packet(&raw_packet)
    }

    pub fn run_with_client_reset(
        self: &Arc<Self>,
        client_reset_packet: Packet,
        protection: TlsControlProtection,
    ) -> Result<()> {
        struct SessionCleanup(Arc<TlsServerSession>);
        impl Drop for SessionCleanup {
            fn drop(&mut self) {
                self.0.release_data_plane();
                let _ = self.0.close();
            }
        }
        let _cleanup = SessionCleanup(Arc::clone(self));

        self.peer.set_protection(protection);
        self.peer
            .session_manager
            .set_remote_session_id(client_reset_packet.local_session_id);
        if self.udp_conn.is_some() {
            let srv = Arc::clone(&self.server);
            let sess = Arc::clone(self);
            self.peer
                .set_authenticated_data_packet_observer(Some(Arc::new(move || {
                    srv.float_authenticated_udp_peer(&sess)
                })));
        }
        let server_reset_packet = self
            .peer
            .session_manager
            .new_hard_reset_server_v2_packet(&[client_reset_packet.id])?;
        self.peer.write_handshake_packet(&server_reset_packet)?;
        self.run_tls_handshake(None)
    }

    pub fn run_with_cookie_response(
        self: &Arc<Self>,
        cookie_response: Packet,
        protection: TlsControlProtection,
        server_session_id: SessionID,
    ) -> Result<()> {
        struct SessionCleanup(Arc<TlsServerSession>);
        impl Drop for SessionCleanup {
            fn drop(&mut self) {
                self.0.release_data_plane();
                let _ = self.0.close();
            }
        }
        let _cleanup = SessionCleanup(Arc::clone(self));

        self.peer.set_protection(protection);
        self.peer
            .session_manager
            .set_local_session_id(server_session_id);
        self.peer
            .session_manager
            .set_remote_session_id(cookie_response.local_session_id);
        let srv = Arc::clone(&self.server);
        let sess = Arc::clone(self);
        self.peer
            .set_authenticated_data_packet_observer(Some(Arc::new(move || {
                srv.float_authenticated_udp_peer(&sess)
            })));
        self.run_tls_handshake(Some(cookie_response))
    }

    fn run_tls_handshake(self: &Arc<Self>, initial_control_packet: Option<Packet>) -> Result<()> {
        let packet_conn = self
            .peer
            .packet_connection()
            .ok_or_else(|| Error::from(net_closed_error()))?;
        let peer_for_data = Arc::clone(&self.peer);
        let peer_for_soft = Arc::clone(&self.peer);
        let control_channel = TlsControlChannel::new(
            packet_conn,
            Arc::clone(&self.peer.session_manager),
            self.peer.protection(),
            Some(Arc::new(move |pkts| {
                peer_for_data.handle_incoming_data_packets(pkts);
            })),
            Some(Arc::new(move |pkt| {
                peer_for_soft.handle_incoming_soft_reset(pkt);
            })),
            Vec::new(),
        );

        if let Some(init_pkt) = initial_control_packet
            && !control_channel.process_incoming_control_packet(init_pkt)
        {
            return Err(Error::from(net_closed_error()));
        }
        if !self
            .peer
            .install_initial_control_channel(Arc::clone(&control_channel))
        {
            return Err(Error::from(net_closed_error()));
        }
        if Instant::now() >= self.handshake_deadline {
            return Err(Error::sentinel(ErrorKind::HandshakeTimeout));
        }

        control_channel.set_deadline(Some(self.handshake_deadline));
        let (ssl_stream, peer_cert_identity) = accept_tls(
            &self.server.tls_configuration.acceptor,
            ControlChannelIo::new(Arc::clone(&control_channel)),
        )?;
        control_channel.set_deadline(None);
        self.lock_initial_certificate_identity(peer_cert_identity);

        let shared_tls_stream = SharedTlsStream::new(
            ssl_stream,
            Arc::clone(&control_channel),
            ControlPeerRole::ExpectClientKeyMethod,
        );
        if !self
            .peer
            .install_initial_tls_stream(Arc::clone(&shared_tls_stream))
        {
            return Err(Error::from(net_closed_error()));
        }

        let client_key_method_record =
            match shared_tls_stream.read_control_record(self.handshake_deadline) {
                Ok(rec) => rec,
                Err(err) if err.is_timeout() => {
                    return Err(Error::sentinel(ErrorKind::HandshakeTimeout));
                }
                Err(err) => return Err(err),
            };
        let client_message = parse_tls_key_method_2_payload(&client_key_method_record, false)?;
        *self.peer.client_key_source.lock().unwrap() = client_message.key_source.clone();
        *self.peer.peer_info.write().unwrap() = client_message.peer_info.clone();

        if self
            .verify_user_pass(&self.session_context, &client_message)
            .is_err()
        {
            let mut st = self.state.write().unwrap();
            st.auth_failed = true;
            st.auth_failed_reason = "invalid credentials".to_string();
        }
        if !self.state.read().unwrap().auth_failed {
            self.server.promote_initial_session(self)?;
        }
        if peer_supports_iv_proto_flag(&client_message.peer_info, TLS_IV_PROTO_DATA_V2) {
            self.server.enable_peer_id(self)?;
        }

        let selected_cipher = match tls_server_cipher(
            &client_message.peer_info,
            &client_message.options_string,
            &self.server.parent.options,
        ) {
            Ok(cipher) => cipher,
            Err(_) => {
                {
                    let mut st = self.state.write().unwrap();
                    if !st.auth_failed {
                        st.auth_failed = true;
                        st.auth_failed_reason =
                            "Data channel cipher negotiation failed (no shared cipher)".to_string();
                    }
                }
                let server_ciphers =
                    tls_advertised_data_ciphers(&self.server.parent.options.data_channel.ciphers);
                server_ciphers
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "AES-256-GCM".to_string())
            }
        };
        let selected_auth = if self.server.parent.options.data_channel.auth.is_empty() {
            "SHA1".to_string()
        } else {
            self.server.parent.options.data_channel.auth.clone()
        };
        {
            let mut st = self.state.write().unwrap();
            st.selected_cipher = selected_cipher.clone();
            st.selected_auth = selected_auth.clone();
        }

        let server_key_source = generate_tls_key_method_key_source(false)?;
        *self.peer.server_key_source.lock().unwrap() = server_key_source.clone();
        let local_options_string = build_tls_options_string_with_mtu(
            &self.server.parent.options.transport.protocol,
            false,
            self.server.parent.options.tls.auth.is_set(),
            CompressionSettings::default(),
            &selected_cipher,
            &selected_auth,
            self.server.parent.options.data_channel.mtu,
        );
        *self.peer.local_options_string.write().unwrap() = local_options_string.clone();
        let server_key_method_payload = build_tls_key_method_2_payload(
            true,
            &TlsKeyMethodMessage {
                options_string: local_options_string,
                username: String::new(),
                password: String::new(),
                peer_info: build_tls_server_peer_info(&self.server.parent.options),
                key_source: server_key_source,
            },
        )?;
        shared_tls_stream.write_raw(&server_key_method_payload, Some(self.handshake_deadline))?;

        if self.state.read().unwrap().auth_failed {
            return self.run_control_loop();
        }

        let key_material = self.derive_initial_key_material(&shared_tls_stream)?;
        let initial_codec = new_tls_data_codec(
            &key_material,
            true,
            &selected_cipher,
            &selected_auth,
            self.server.parent.options.data_channel.replay_window,
            self.server.parent.options.data_channel.replay_window_time,
        )?;
        self.configure_renegotiation(self.peer.session_manager.current_key_id());
        self.peer
            .install_initial_data_codec(initial_codec, self.peer.session_manager.current_key_id());
        self.server.start_outbound_queue(self);
        self.server.register_authenticated_identity(self)?;

        let pinger = TlsServerPinger::new(
            self.server.parent.options.timing.ping_interval,
            self.server.parent.options.timing.ping_restart,
        );
        let ping_enabled = !pinger.ping_interval.is_zero() || !pinger.ping_restart.is_zero();
        let (read_act_obs, write_act_obs) = if ping_enabled {
            pinger.mark_activity(true, true);
            let p_r = Arc::clone(&pinger);
            let p_w = Arc::clone(&pinger);
            let r_cb: Arc<dyn Fn() + Send + Sync> =
                Arc::new(move || p_r.mark_activity(true, false));
            let w_cb: Arc<dyn Fn() + Send + Sync> =
                Arc::new(move || p_w.mark_activity(false, true));
            control_channel
                .set_activity_observers(Some(Arc::clone(&r_cb)), Some(Arc::clone(&w_cb)));
            (Some(r_cb), Some(w_cb))
        } else {
            (None, None)
        };

        let s_w = Arc::clone(self);
        let s_rc = Arc::clone(self);
        let s_ru = Arc::clone(self);
        self.peer.set_data_observers(
            Some(Arc::new(move |kid, pid, ab, acc| {
                s_w.consume_outbound_renegotiation_budget(kid, pid, ab, acc);
            })),
            Some(Arc::new(move |kid, acc| {
                s_rc.consume_inbound_renegotiation_counter(kid, acc);
            })),
            Some(Arc::new(move |kid, pid, ab| {
                s_ru.consume_inbound_renegotiation_usage(kid, pid, ab);
            })),
            read_act_obs,
            None,
            write_act_obs,
            None,
        );

        let (loop_ctx, cancel_loops) = self.session_context.with_cancel();
        let mut loop_handles = Vec::with_capacity(2);
        {
            let s_reneg = Arc::clone(self);
            let c_reneg = loop_ctx.clone();
            loop_handles.push(thread::spawn(move || {
                s_reneg.run_renegotiation_loop(c_reneg)
            }));
        }
        if ping_enabled {
            let s_ping = Arc::clone(self);
            let c_ping = loop_ctx;
            loop_handles.push(thread::spawn(move || pinger.run_loop(s_ping, c_ping)));
        }

        let control_err = self.run_control_loop();
        cancel_loops.cancel();
        for h in loop_handles {
            let _ = h.join();
        }
        control_err
    }

    fn derive_initial_key_material(&self, tls_stream: &SharedTlsStream) -> Result<Vec<u8>> {
        let peer_info = self.peer.peer_info.read().unwrap().clone();
        if peer_supports_iv_proto_flag(&peer_info, TLS_IV_PROTO_TLS_KEY_EXPORT) {
            return tls_stream.export_keying_material(
                OPENVPN_DATA_KEYS_EXPORTER_LABEL,
                TLS_PRF_KEY_MATERIAL_LENGTH,
            );
        }
        let cks = self.peer.client_key_source.lock().unwrap().clone();
        let sks = self.peer.server_key_source.lock().unwrap().clone();
        if cks.pre_master.len() != 48
            || cks.random1.len() != 32
            || cks.random2.len() != 32
            || sks.random1.len() != 32
            || sks.random2.len() != 32
        {
            return Err(Error::msg("incomplete TLS key source material"));
        }
        let remote_session_id = self
            .peer
            .session_manager
            .remote_session_id()
            .ok_or_else(|| Error::msg("missing remote session id for PRF derivation"))?;
        Ok(derive_tls_key_material_prf(
            &cks.pre_master,
            &cks.random1,
            &sks.random1,
            &cks.random2,
            &sks.random2,
            remote_session_id,
            self.peer.session_manager.local_session_id(),
        ))
    }

    fn run_control_loop(self: &Arc<Self>) -> Result<()> {
        loop {
            let control_record = match self
                .peer
                .read_control_channel_record(Instant::now() + Duration::from_secs(1))
            {
                Ok(rec) => rec,
                Err(err) => {
                    if err.is_timeout() {
                        if let Ok(loop_ctx) = self.server.loop_context() {
                            if loop_ctx.is_done() {
                                return Ok(());
                            }
                        } else {
                            return Ok(());
                        }
                        continue;
                    }
                    return Err(err);
                }
            };

            if classify_tls_control_directive(&control_record) == TlsControlDirective::Exit {
                return Err(Error::sentinel(ErrorKind::PeerExit));
            }
            let control_message = normalize_tls_control_message(&control_record);
            if control_message.eq_ignore_ascii_case(PUSH_REQUEST_PAYLOAD)
                || control_message.eq_ignore_ascii_case(LEGACY_PULL_REQUEST_PAYLOAD)
            {
                let (auth_failed, auth_failed_reason, selected_cipher) = {
                    let st = self.state.read().unwrap();
                    (
                        st.auth_failed,
                        st.auth_failed_reason.clone(),
                        st.selected_cipher.clone(),
                    )
                };
                if auth_failed {
                    self.peer.write_control_channel_payload(
                        &tls_control_string_payload(&build_auth_failed_payload(
                            &auth_failed_reason,
                        )),
                        Instant::now() + self.peer.handshake_window,
                    )?;
                    if let Some(stream) = self.peer.primary_tls_stream() {
                        stream
                            .channel
                            .wait_for_reliable_delivery(SERVER_SCHEDULED_EXIT_INTERVAL);
                    }
                    return Err(Error::sentinel(ErrorKind::AuthenticationFailed));
                }

                self.allocate_and_register_tunnel_address()?;
                let peer_info = self.peer.peer_info.read().unwrap().clone();
                let push_payloads = build_server_push_reply_payloads(
                    &self.server.parent.options,
                    &peer_info,
                    &selected_cipher,
                    &self.push_assignment(),
                )?;
                for payload in push_payloads {
                    self.peer.write_control_channel_payload(
                        &tls_control_string_payload(&payload),
                        Instant::now() + self.peer.handshake_window,
                    )?;
                }

                let mut st = self.state.write().unwrap();
                if !st.connected {
                    st.connected = true;
                    if let Some(ref logger) = self.server.parent.options.logger {
                        let mut log_msg = format!("peer connected: {}", st.peer_address);
                        if st.authenticated_username_set {
                            log_msg.push_str(&format!(", user {:?}", st.authenticated_username));
                        }
                        if let Some(v4) = st.ifconfig_inet4 {
                            log_msg.push_str(&format!(", IPv4 {}", v4));
                        }
                        if let Some(v6) = st.ifconfig_inet6 {
                            log_msg.push_str(&format!(", IPv6 {}", v6));
                        }
                        logger.info(&self.server.parent.base_context, &log_msg);
                    }
                }
            }
        }
    }

    pub fn log_termination(&self, err: Option<&Error>) {
        let Some(ref logger) = self.server.parent.options.logger else {
            return;
        };
        let log_ctx = &self.server.parent.base_context;
        let (connected, peer_addr) = {
            let st = self.state.read().unwrap();
            (st.connected, st.peer_address.clone())
        };
        if !connected {
            if err.is_some_and(|e| e.is(ErrorKind::AuthenticationFailed)) {
                logger.warn(
                    log_ctx,
                    &format!("authentication rejected for peer {}", peer_addr),
                );
            }
            return;
        }
        let normal_disconnect = match err {
            None => true,
            Some(e) => {
                e.is_closed()
                    || e.is_any(&[
                        ErrorKind::Canceled,
                        ErrorKind::PeerExit,
                        ErrorKind::PeerRestart,
                        ErrorKind::ServerClosed,
                    ])
            }
        };
        if normal_disconnect {
            logger.info(log_ctx, &format!("peer disconnected: {}", peer_addr));
        } else if let Some(e) = err {
            logger.warn(
                log_ctx,
                &format!("peer disconnected abnormally: {}: {}", peer_addr, e),
            );
        }
    }

    fn verify_user_pass(&self, ctx: &Context, message: &TlsKeyMethodMessage) -> Result<()> {
        let Some(ref authenticator) = self.server.parent.options.authentication.authenticator
        else {
            return Ok(());
        };
        authenticator(ctx, &message.username, &message.password)?;
        let mut st = self.state.write().unwrap();
        if st.authenticated_username_set {
            if message.username != st.authenticated_username {
                return Err(Error::sentinel(ErrorKind::AuthenticationFailed));
            }
            return Ok(());
        }
        st.authenticated_username = message.username.clone();
        st.authenticated_username_set = true;
        Ok(())
    }

    fn lock_initial_certificate_identity(&self, identity: Option<LockedCertificateIdentity>) {
        let mut st = self.state.write().unwrap();
        st.locked_certificate_identity = identity;
        st.client_certificate_identity_set = true;
    }

    fn verify_locked_certificate_identity(
        &self,
        current: Option<&LockedCertificateIdentity>,
    ) -> Result<()> {
        let st = self.state.read().unwrap();
        if !st.client_certificate_identity_set {
            return Err(Error::extend(
                ErrorKind::PeerCertificateVerification,
                "client certificate identity changed during renegotiation",
            ));
        }
        verify_locked_certificate_identity(st.locked_certificate_identity.as_ref(), current)
    }

    pub fn authenticated_identity_key(&self) -> String {
        let st = self.state.read().unwrap();
        if let Some(ref cert_id) = st.locked_certificate_identity {
            return cert_id.identity_key();
        }
        if st.authenticated_username_set {
            return format!("username:{}", st.authenticated_username);
        }
        String::new()
    }

    pub fn peer_identity(&self) -> PeerIdentity {
        let st = self.state.read().unwrap();
        PeerIdentity {
            username: if st.authenticated_username_set {
                st.authenticated_username.clone()
            } else {
                String::new()
            },
            common_name: st
                .locked_certificate_identity
                .as_ref()
                .map(|c| c.common_name.clone())
                .unwrap_or_default(),
            peer_address: st.peer_address.clone(),
        }
    }

    fn allocate_and_register_tunnel_address(&self) -> Result<()> {
        let parent = &self.server.parent;
        let Some(pool) = parent.ip_pool() else {
            return Ok(());
        };
        let sticky_identity = if !parent.options.authentication.duplicate_cn {
            self.authenticated_identity()
        } else {
            String::new()
        };
        let identity = self.peer_identity();
        let Some(queue) = self.outbound_queue() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };

        if pool.has_ipv4() && self.state.read().unwrap().ifconfig_inet4.is_none() {
            let lease = pool.allocate_ipv4_for_identity(&sticky_identity)?;
            {
                let mut st = self.state.write().unwrap();
                st.ifconfig_inet4 = Some(lease.client);
                st.ifconfig_peer4 = lease.peer;
            }
            parent.routes.register(
                IpAddr::V4(lease.client),
                Some(self.session_uid),
                Arc::clone(&queue),
                Some(identity.clone()),
            );
        }
        if pool.has_ipv6() && self.state.read().unwrap().ifconfig_inet6.is_none() {
            let addr = pool.allocate_ipv6_for_identity(&sticky_identity)?;
            self.state.write().unwrap().ifconfig_inet6 = Some(addr);
            parent.routes.register(
                IpAddr::V6(addr),
                Some(self.session_uid),
                queue,
                Some(identity),
            );
        }
        Ok(())
    }

    pub fn release_data_plane(&self) {
        let parent = &self.server.parent;
        let (v4, v6) = {
            let mut st = self.state.write().unwrap();
            let v4 = st.ifconfig_inet4.take();
            st.ifconfig_peer4 = None;
            let v6 = st.ifconfig_inet6.take();
            (v4, v6)
        };
        if let Some(v4) = v4 {
            parent.routes.unregister(IpAddr::V4(v4));
            if let Some(pool) = parent.ip_pool() {
                pool.release(IpAddr::V4(v4));
            }
        }
        if let Some(v6) = v6 {
            parent.routes.unregister(IpAddr::V6(v6));
            if let Some(pool) = parent.ip_pool() {
                pool.release(IpAddr::V6(v6));
            }
        }
        self.server.close_outbound_queue(self);
    }

    fn push_assignment(&self) -> ServerPushAssignment {
        let mut assignment = ServerPushAssignment {
            peer_id: self.peer.current_peer_id(),
            ..ServerPushAssignment::default()
        };
        let Some(pool) = self.server.parent.ip_pool() else {
            return assignment;
        };
        let st = self.state.read().unwrap();
        if pool.has_ipv4()
            && let (Some(inet4), Some(prefix)) = (st.ifconfig_inet4, pool.ipv4_prefix())
        {
            let topo = pool.ipv4_topology();
            assignment.ipv4_topology = topo.clone();
            assignment.server_ipv4 = pool.server_ipv4().map(IpAddr::V4);
            assignment.local_address_ipv4 =
                match topo.as_str() {
                    IPV4_TOPOLOGY_SUBNET => IpPrefix::new(IpAddr::V4(inet4), prefix.bits())
                        .ok()
                        .map(|p| PushedLocalAddress {
                            prefix: p,
                            peer: None,
                            raw: String::new(),
                        }),
                    IPV4_TOPOLOGY_P2P => {
                        IpPrefix::new(IpAddr::V4(inet4), 32)
                            .ok()
                            .map(|p| PushedLocalAddress {
                                prefix: p,
                                peer: st.ifconfig_peer4.map(IpAddr::V4),
                                raw: String::new(),
                            })
                    }
                    IPV4_TOPOLOGY_NET30 => {
                        IpPrefix::new(IpAddr::V4(inet4), 30)
                            .ok()
                            .map(|p| PushedLocalAddress {
                                prefix: p,
                                peer: st.ifconfig_peer4.map(IpAddr::V4),
                                raw: String::new(),
                            })
                    }
                    _ => None,
                };
        }
        if pool.has_ipv6()
            && let (Some(inet6), Some(prefix)) = (st.ifconfig_inet6, pool.ipv6_prefix())
        {
            assignment.local_address_ipv6 = IpPrefix::new(IpAddr::V6(inet6), prefix.bits())
                .ok()
                .map(|p| PushedLocalAddress {
                    prefix: p,
                    peer: pool.server_ipv6().map(IpAddr::V6),
                    raw: String::new(),
                });
        }
        assignment
    }

    fn configure_renegotiation(&self, active_key_id: u8) {
        let selected_cipher = self.state.read().unwrap().selected_cipher.clone();
        let mut guard = self.renegotiation.lock().unwrap();
        guard.budget = DataRenegotiationBudget::new(
            &selected_cipher,
            self.server.parent.options.timing.renegotiation_bytes,
            self.server.parent.options.timing.renegotiation_packets,
            active_key_id,
        );
        guard.interval = self.server.parent.options.timing.renegotiation_interval;
        let jittered = apply_server_renegotiation_jitter(guard.interval);
        if !jittered.is_zero() {
            guard.deadline = Some(Instant::now() + jittered);
        }
    }

    fn note_renegotiated(&self, active_key_id: u8) {
        let mut guard = self.renegotiation.lock().unwrap();
        guard.budget.reset(active_key_id);
        let jittered = apply_server_renegotiation_jitter(guard.interval);
        if !jittered.is_zero() {
            guard.deadline = Some(Instant::now() + jittered);
        }
    }

    fn consume_outbound_renegotiation_budget(
        self: &Arc<Self>,
        key_id: u8,
        packet_id: u32,
        aead_block_bytes: usize,
        accounted_bytes: usize,
    ) {
        let should_reset = {
            let mut guard = self.renegotiation.lock().unwrap();
            let t = guard.budget.consume_transfer(key_id, accounted_bytes);
            let u = guard.budget.consume_usage(
                key_id,
                DataRenegotiationDirection::Send,
                packet_id,
                aead_block_bytes,
            );
            t.is_err() || u.is_err()
        };
        if should_reset {
            self.request_soft_reset();
        }
    }

    fn consume_inbound_renegotiation_counter(self: &Arc<Self>, key_id: u8, accounted_bytes: usize) {
        let should_reset = {
            let mut guard = self.renegotiation.lock().unwrap();
            guard
                .budget
                .consume_transfer(key_id, accounted_bytes)
                .is_err()
        };
        if should_reset {
            self.request_soft_reset();
        }
    }

    fn consume_inbound_renegotiation_usage(
        self: &Arc<Self>,
        key_id: u8,
        packet_id: u32,
        aead_block_bytes: usize,
    ) {
        let should_reset = {
            let mut guard = self.renegotiation.lock().unwrap();
            guard
                .budget
                .consume_usage(
                    key_id,
                    DataRenegotiationDirection::Receive,
                    packet_id,
                    aead_block_bytes,
                )
                .is_err()
        };
        if should_reset {
            self.request_soft_reset();
        }
    }

    fn request_soft_reset(self: &Arc<Self>) {
        {
            let mut guard = self.renegotiation.lock().unwrap();
            if guard.in_progress {
                return;
            }
            guard.in_progress = true;
        }
        let sess = Arc::clone(self);
        thread::spawn(move || {
            let _ = sess.peer.trigger_soft_reset();
            sess.renegotiation.lock().unwrap().in_progress = false;
        });
    }

    fn run_renegotiation_loop(self: Arc<Self>, ctx: Context) {
        loop {
            if ctx.sleep(Duration::from_secs(1)).is_err() {
                return;
            }
            let deadline = self.renegotiation.lock().unwrap().deadline;
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                self.request_soft_reset();
            }
        }
    }

    fn run_renegotiation(
        &self,
        channel: &Arc<TlsControlChannel>,
        must_negotiate: Instant,
    ) -> Result<Arc<dyn DataCodec>> {
        channel.set_deadline(Some(must_negotiate));
        let (ssl_stream, current_cert_id) = accept_tls(
            &self.server.tls_configuration.acceptor,
            ControlChannelIo::new(Arc::clone(channel)),
        )?;
        channel.set_deadline(None);
        self.verify_locked_certificate_identity(current_cert_id.as_ref())?;

        let reneg_stream = SharedTlsStream::new(
            ssl_stream,
            Arc::clone(channel),
            ControlPeerRole::ExpectClientKeyMethod,
        );
        self.peer.register_renegotiated_tls_stream(
            channel.session_manager.current_key_id(),
            Arc::clone(&reneg_stream),
        );

        let client_key_method_record = match reneg_stream.read_control_record(must_negotiate) {
            Ok(rec) => rec,
            Err(err) if err.is_timeout() => {
                return Err(Error::sentinel(ErrorKind::HandshakeTimeout));
            }
            Err(err) => return Err(err),
        };
        let client_message = parse_tls_key_method_2_payload(&client_key_method_record, false)?;
        if let Err(verify_err) = self.verify_user_pass(&self.session_context, &client_message) {
            reneg_stream.write_raw(
                &tls_control_string_payload(&build_auth_failed_payload("invalid credentials")),
                Some(must_negotiate),
            )?;
            channel.wait_for_reliable_delivery(SERVER_SCHEDULED_EXIT_INTERVAL);
            return Err(verify_err);
        }

        let server_key_source = generate_tls_key_method_key_source(false)?;
        let local_opts = self.peer.local_options_string.read().unwrap().clone();
        let server_key_method_payload = build_tls_key_method_2_payload(
            true,
            &TlsKeyMethodMessage {
                options_string: local_opts,
                username: String::new(),
                password: String::new(),
                peer_info: build_tls_server_peer_info(&self.server.parent.options),
                key_source: server_key_source.clone(),
            },
        )?;
        let remote_session_id = self
            .peer
            .session_manager
            .remote_session_id()
            .ok_or_else(|| Error::msg("missing remote session id for renegotiation"))?;

        let key_material = if peer_supports_iv_proto_flag(
            &client_message.peer_info,
            TLS_IV_PROTO_TLS_KEY_EXPORT,
        ) {
            reneg_stream.export_keying_material(
                OPENVPN_DATA_KEYS_EXPORTER_LABEL,
                TLS_PRF_KEY_MATERIAL_LENGTH,
            )?
        } else {
            derive_tls_key_material_prf(
                &client_message.key_source.pre_master,
                &client_message.key_source.random1,
                &server_key_source.random1,
                &client_message.key_source.random2,
                &server_key_source.random2,
                remote_session_id,
                self.peer.session_manager.local_session_id(),
            )
        };

        let (selected_cipher, selected_auth) = {
            let st = self.state.read().unwrap();
            (st.selected_cipher.clone(), st.selected_auth.clone())
        };
        let new_codec = new_tls_data_codec(
            &key_material,
            true,
            &selected_cipher,
            &selected_auth,
            self.server.parent.options.data_channel.replay_window,
            self.server.parent.options.data_channel.replay_window_time,
        )?;
        self.peer.stage_negotiated_receive_key(
            channel.session_manager.current_key_id(),
            Arc::clone(&new_codec),
        );
        reneg_stream.write_raw(&server_key_method_payload, Some(must_negotiate))?;
        let remaining = must_negotiate.saturating_duration_since(Instant::now());
        if !channel.wait_for_reliable_delivery(remaining) {
            return Err(Error::sentinel(ErrorKind::HandshakeTimeout));
        }
        Ok(new_codec)
    }

    fn outgoing_data_payloads(
        &self,
        payloads: &[&[u8]],
        codec: &dyn DataCodec,
        packet_header_size: usize,
    ) -> Vec<Vec<Vec<u8>>> {
        let parent = &self.server.parent;
        let dc_opts = &parent.options.data_channel;
        let remote_addr = self.peer.packet_connection().and_then(|c| c.remote_addr());
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            None,
            codec,
            packet_header_size,
            openvpn_outer_transport_overhead(&parent.protocol, remote_addr),
        );
        payloads.iter().map(|p| vec![clamp.apply(p)]).collect()
    }

    fn outgoing_data_buffers(
        &self,
        payloads: Vec<PacketBuffer>,
        codec: &dyn DataCodec,
        packet_header_size: usize,
    ) -> Vec<Vec<PacketBuffer>> {
        let parent = &self.server.parent;
        let dc_opts = &parent.options.data_channel;
        let remote_addr = self.peer.packet_connection().and_then(|c| c.remote_addr());
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            None,
            codec,
            packet_header_size,
            openvpn_outer_transport_overhead(&parent.protocol, remote_addr),
        );
        payloads
            .into_iter()
            .map(|mut pb| {
                clamp.apply_in_place(pb.bytes_mut());
                vec![pb]
            })
            .collect()
    }

    fn accept_incoming_sources<B: AsRef<[u8]>>(&self, payloads: &[B]) -> Vec<bool> {
        let parent = &self.server.parent;
        if parent.ip_pool().is_none() {
            return vec![true; payloads.len()];
        }
        let ownerships = parent.routes.sources_owned_by(payloads, self.session_uid);
        let peer_addr = self.peer_address();
        ownerships
            .into_iter()
            .map(|ownership| {
                if ownership.owned {
                    true
                } else {
                    if let Some(src) = ownership.source_address {
                        parent.log_incoming_packet_drop_message(&format!(
                            "bad source address from client {} [{}]",
                            peer_addr, src
                        ));
                    } else {
                        parent.log_incoming_packet_drop_message(&format!(
                            "malformed IP packet from client {}",
                            peer_addr
                        ));
                    }
                    false
                }
            })
            .collect()
    }

    fn deliver_incoming_buffers(
        &self,
        payload_buffers: Vec<PacketBuffer>,
        codec: &dyn DataCodec,
        packet_header_size: usize,
    ) {
        if payload_buffers.is_empty() {
            return;
        }
        let parent = &self.server.parent;
        let dc_opts = &parent.options.data_channel;
        let remote_addr = self.peer.packet_connection().and_then(|c| c.remote_addr());
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            None,
            codec,
            packet_header_size,
            openvpn_outer_transport_overhead(&parent.protocol, remote_addr),
        );
        let slices: Vec<&[u8]> = payload_buffers.iter().map(PacketBuffer::bytes).collect();
        let accepted = self.accept_incoming_sources(&slices);
        let peer_address = self.peer_address();
        let mut server_buffers = Vec::with_capacity(payload_buffers.len());
        for (i, mut pb) in payload_buffers.into_iter().enumerate() {
            if !accepted[i] {
                continue;
            }
            clamp.apply_in_place(pb.bytes_mut());
            server_buffers.push(ServerDataBuffer {
                peer_address: peer_address.clone(),
                buffer: pb,
            });
        }
        parent.push_incoming_data_buffers(server_buffers);
    }
}
