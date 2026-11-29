use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth::{
    auth_pending_deadline, is_auth_failed_payload, new_auth_failed_error_from_payload,
    new_server_restart_error, parse_auth_failed_payload,
};
use crate::buffer::PacketBuffer;
use crate::challenge::{ChallengeOwnerId, PendingChallengeSpec, parse_server_pushed_challenge};
use crate::cipher_negotiation::{
    extract_remote_cipher_name, select_p2p_cipher, select_pulled_cipher, tls_preferred_cipher,
    validate_server_pushed_cipher,
};
use crate::client::ClientInner;
use crate::client::supervisor::{
    ClientSession, dial_client_remote, wrap_client_session_configuration_error,
};
use crate::context::Context;
use crate::control::channel::{TlsControlChannel, is_control_or_acknowledgment_opcode};
use crate::control::directives::{
    PUSH_REQUEST_PAYLOAD, TLS_CONTROL_CHANNEL_EXIT_PAYLOAD, TlsControlDirective,
    classify_tls_control_directive, format_cr_response_payload, normalize_control_payload,
    should_send_cc_exit_over_control_channel, tls_control_string_payload,
    tunnel_uses_key_material_export,
};
use crate::control::renegotiation::{
    DataRenegotiationBudget, DataRenegotiationDirection, auth_deferred_expire_window,
};
use crate::control::{ControlChannelIo, ControlPeerRole};
use crate::crypto::{
    DataCodec, TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_NCP_P2P, TLS_IV_PROTO_TLS_KEY_EXPORT,
    TLS_PRF_KEY_MATERIAL_LENGTH, TlsKeyMethodKeySource, TlsKeyMethodMessage,
    append_tls_crypt_v2_wrapped_client_key, build_tls_key_method_2_payload,
    build_tls_options_string_with_mtu, build_tls_peer_info, derive_tls_key_material_prf,
    generate_tls_key_method_key_source, new_tls_client_protection, new_tls_data_codec,
    parse_tls_key_method_2_payload, peer_supports_iv_proto_flag,
    tls_crypt_v2_server_requests_wrapped_client_key_resend,
};
use crate::data::{SharedTlsStream, TlsPeerHooks, TlsPeerSession, TlsRoleCallbacks};
use crate::error::{Error, ErrorKind, Result};
use crate::ip_prefix::unmap_ip;
use crate::keepalive::{
    ClientPingTimeoutAction, EXPLICIT_EXIT_NOTIFY, effective_client_ping_timeout,
    pre_pull_ping_restart, should_exit_for_inactivity_timeout, should_exit_for_ping_timeout,
    should_reset_inactivity_timer,
};
use crate::mss::openvpn_outer_transport_overhead;
use crate::net_io::net_closed_error;
use crate::options::validation::ResolvedClientRemote;
use crate::options::{
    ChallengeKind, TLS_HANDSHAKE_RETRY_MAXIMUM, TLS_PUSH_REQUEST_RESEND_INTERVAL,
    TunnelConfigurationEventReason, data_transport_header_size,
};
use crate::proto::{Opcode, Packet, SessionID, SessionManager, new_packet_connection};
use crate::tls_pki::{
    OPENVPN_DATA_KEYS_EXPORTER_LABEL, OPENVPN_P2P_PEER_ID_EXPORTER_LABEL, TlsClientConfig,
    build_tls_client_config, connect_tls,
};
use crate::tunnel::{
    PushedOptions, append_push_reply_payload_segment, decode_push_reply_option_lines,
    decode_push_reply_payload_with_filters,
};

struct KeepaliveInner {
    last_inbound_time: Option<Instant>,
    last_outbound_time: Option<Instant>,
    inactivity_bytes_accumulator: u64,
    last_inactivity_reset_time: Option<Instant>,
    ping_interval: Duration,
    ping_restart: Duration,
    session_start_time: Option<Instant>,
    renegotiation_budget: DataRenegotiationBudget,
    renegotiation_interval: Duration,
    renegotiation_deadline: Option<Instant>,
    renegotiation_in_progress: bool,
}

pub struct TlsClientKeepalive {
    parent: Arc<ClientInner>,
    inner: Mutex<KeepaliveInner>,
}

impl TlsClientKeepalive {
    fn new(parent: Arc<ClientInner>) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            parent,
            inner: Mutex::new(KeepaliveInner {
                last_inbound_time: Some(now),
                last_outbound_time: Some(now),
                inactivity_bytes_accumulator: 0,
                last_inactivity_reset_time: Some(now),
                ping_interval: Duration::ZERO,
                ping_restart: Duration::ZERO,
                session_start_time: None,
                renegotiation_budget: DataRenegotiationBudget::default(),
                renegotiation_interval: Duration::ZERO,
                renegotiation_deadline: None,
                renegotiation_in_progress: false,
            }),
        })
    }

    fn configure_renegotiation(&self, selected_cipher: &str, active_key_id: u8) {
        let mut guard = self.inner.lock().unwrap();
        guard.renegotiation_budget = DataRenegotiationBudget::new(
            selected_cipher,
            self.parent.options.timing.renegotiation_bytes,
            self.parent.options.timing.renegotiation_packets,
            active_key_id,
        );
        guard.renegotiation_interval = self.parent.options.timing.renegotiation_interval;
        if !guard.renegotiation_interval.is_zero() {
            guard.renegotiation_deadline = Some(Instant::now() + guard.renegotiation_interval);
        }
    }

    fn note_renegotiated(&self, active_key_id: u8) {
        let mut guard = self.inner.lock().unwrap();
        guard.renegotiation_budget.reset(active_key_id);
        if !guard.renegotiation_interval.is_zero() {
            guard.renegotiation_deadline = Some(Instant::now() + guard.renegotiation_interval);
        }
    }

    fn consume_outbound_renegotiation_budget(
        self: &Arc<Self>,
        session: &Arc<TlsClientSession>,
        key_id: u8,
        packet_id: u32,
        aead_block_bytes: usize,
        accounted_bytes: usize,
    ) {
        let should_reset = {
            let mut guard = self.inner.lock().unwrap();
            let t_err = guard
                .renegotiation_budget
                .consume_transfer(key_id, accounted_bytes);
            let u_err = guard.renegotiation_budget.consume_usage(
                key_id,
                DataRenegotiationDirection::Send,
                packet_id,
                aead_block_bytes,
            );
            t_err.is_err() || u_err.is_err()
        };
        if should_reset {
            self.request_soft_reset(session);
        }
    }

    fn consume_inbound_renegotiation_counter(
        self: &Arc<Self>,
        session: &Arc<TlsClientSession>,
        key_id: u8,
        accounted_bytes: usize,
    ) {
        let should_reset = {
            let mut guard = self.inner.lock().unwrap();
            guard
                .renegotiation_budget
                .consume_transfer(key_id, accounted_bytes)
                .is_err()
        };
        if should_reset {
            self.request_soft_reset(session);
        }
    }

    fn consume_inbound_renegotiation_usage(
        self: &Arc<Self>,
        session: &Arc<TlsClientSession>,
        key_id: u8,
        packet_id: u32,
        aead_block_bytes: usize,
    ) {
        let should_reset = {
            let mut guard = self.inner.lock().unwrap();
            guard
                .renegotiation_budget
                .consume_usage(
                    key_id,
                    DataRenegotiationDirection::Receive,
                    packet_id,
                    aead_block_bytes,
                )
                .is_err()
        };
        if should_reset {
            self.request_soft_reset(session);
        }
    }

    fn note_session_start(&self) {
        self.inner.lock().unwrap().session_start_time = Some(Instant::now());
    }

    fn mark_activity(&self, inbound: bool, outbound: bool) {
        let mut guard = self.inner.lock().unwrap();
        let now = Instant::now();
        if inbound {
            guard.last_inbound_time = Some(now);
        }
        if outbound {
            guard.last_outbound_time = Some(now);
        }
    }

    fn snapshot_activity(&self) -> (Option<Instant>, Option<Instant>) {
        let guard = self.inner.lock().unwrap();
        (guard.last_inbound_time, guard.last_outbound_time)
    }

    fn reset_inactivity_timer(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.inactivity_bytes_accumulator = 0;
        guard.last_inactivity_reset_time = Some(Instant::now());
    }

    fn register_inactivity_bytes(&self, byte_count: usize) {
        if byte_count == 0 {
            return;
        }
        let threshold = self
            .parent
            .tunnel
            .tunnel_configuration()
            .inactive_minimum_bytes;
        let mut guard = self.inner.lock().unwrap();
        let (next_acc, should_reset) = should_reset_inactivity_timer(
            guard.inactivity_bytes_accumulator,
            byte_count as u64,
            threshold,
        );
        guard.inactivity_bytes_accumulator = next_acc;
        if should_reset {
            guard.last_inactivity_reset_time = Some(Instant::now());
        }
    }

    fn refresh_from_tunnel_configuration(&self) {
        let cfg = self.parent.tunnel.tunnel_configuration();
        let mut guard = self.inner.lock().unwrap();
        guard.ping_interval = cfg.ping_interval;
        guard.ping_restart = cfg.ping_restart;
    }

    fn request_soft_reset(self: &Arc<Self>, session: &Arc<TlsClientSession>) {
        {
            let mut guard = self.inner.lock().unwrap();
            if guard.renegotiation_in_progress {
                return;
            }
            guard.renegotiation_in_progress = true;
        }
        let ka = Arc::clone(self);
        let sess = Arc::clone(session);
        thread::spawn(move || {
            let _ = sess.peer.trigger_soft_reset();
            ka.inner.lock().unwrap().renegotiation_in_progress = false;
        });
    }

    fn run_loop(self: Arc<Self>, session: Arc<TlsClientSession>, session_ctx: Context) {
        loop {
            if session_ctx.sleep(Duration::from_secs(1)).is_err() {
                return;
            }
            self.refresh_from_tunnel_configuration();
            let tunnel_cfg = self.parent.tunnel.tunnel_configuration();
            let session_timeout = tunnel_cfg.session_timeout;
            let inactive_timeout = tunnel_cfg.inactive_timeout;

            let (
                ping_interval,
                last_inbound,
                last_outbound,
                last_inactivity_reset,
                reneg_deadline,
                session_start,
            ) = {
                let guard = self.inner.lock().unwrap();
                (
                    guard.ping_interval,
                    guard.last_inbound_time,
                    guard.last_outbound_time,
                    guard.last_inactivity_reset_time,
                    guard.renegotiation_deadline,
                    guard.session_start_time,
                )
            };

            let now = Instant::now();
            if !session_timeout.is_zero()
                && let Some(start) = session_start
                && now.saturating_duration_since(start) >= session_timeout
            {
                session.finish(Some(Error::sentinel(ErrorKind::SessionTimeout)));
                return;
            }
            if let Some(dl) = reneg_deadline
                && now >= dl
            {
                self.request_soft_reset(&session);
            }
            if should_exit_for_inactivity_timeout(last_inactivity_reset, now, inactive_timeout) {
                session.finish(Some(Error::sentinel(ErrorKind::InactiveTimeout)));
                return;
            }
            let (ping_recv_timeout, ping_action) = effective_client_ping_timeout(&tunnel_cfg);
            if should_exit_for_ping_timeout(last_inbound, now, ping_recv_timeout) {
                let err = if ping_action == ClientPingTimeoutAction::Exit {
                    Error::sentinel(ErrorKind::PingExitTimeout)
                } else {
                    Error::sentinel(ErrorKind::PingRestartTimeout)
                };
                session.finish(Some(err));
                return;
            }
            if !ping_interval.is_zero()
                && last_outbound
                    .is_none_or(|last_out| now.saturating_duration_since(last_out) >= ping_interval)
                && let Some(messages) = session.peer.data_channel_messages()
            {
                messages.send_ping();
            }
        }
    }
}

struct TlsClientMutableState {
    session_context: Option<Context>,
    tls_config: Option<TlsClientConfig>,
    keepalive: Option<Arc<TlsClientKeepalive>>,
    remote_cipher_name: String,
    remote_selected_cipher: String,
    remote_selected_auth: String,
    resend_wrapped_client_key: bool,
    ready: bool,
    challenge_cancel_err: Option<Error>,
}

pub struct TlsClientSession {
    pub peer: Arc<TlsPeerSession>,
    parent: Arc<ClientInner>,
    remote: ResolvedClientRemote,
    use_active_auth_token: bool,
    challenge_owner: ChallengeOwnerId,
    state: Mutex<TlsClientMutableState>,
    push_access: Mutex<()>,
    done: (Mutex<(bool, Option<Error>)>, Condvar),
    exit_notify_sent: AtomicBool,
}

impl TlsClientSession {
    pub fn new(
        parent: Arc<ClientInner>,
        use_active_auth_token: bool,
        remote: ResolvedClientRemote,
    ) -> Result<Arc<Self>> {
        let session_manager = Arc::new(SessionManager::new()?);
        let (protection, wrapped_client_key) = new_tls_client_protection(&parent.options)
            .map_err(wrap_client_session_configuration_error)?;
        let peer = TlsPeerSession::new(
            None,
            session_manager,
            protection,
            wrapped_client_key,
            data_transport_header_size(&remote.remote.protocol),
            auth_deferred_expire_window(
                parent.options.timing.hand_window,
                parent.options.timing.renegotiation_interval,
            ),
            parent.options.timing.hand_window,
        );
        let challenge_owner = parent.authentication.next_owner_id();

        let session = Arc::new(Self {
            peer: Arc::clone(&peer),
            parent: Arc::clone(&parent),
            remote,
            use_active_auth_token,
            challenge_owner,
            state: Mutex::new(TlsClientMutableState {
                session_context: None,
                tls_config: None,
                keepalive: None,
                remote_cipher_name: String::new(),
                remote_selected_cipher: String::new(),
                remote_selected_auth: String::new(),
                resend_wrapped_client_key: false,
                ready: false,
                challenge_cancel_err: None,
            }),
            push_access: Mutex::new(()),
            done: (Mutex::new((false, None)), Condvar::new()),
            exit_notify_sent: AtomicBool::new(false),
        });

        let weak_for_term = Arc::downgrade(&session);
        let weak_for_reneg = Arc::downgrade(&session);
        let weak_for_reneg_ok = Arc::downgrade(&session);
        let weak_for_reneg_fail = Arc::downgrade(&session);

        peer.set_role_callbacks(TlsRoleCallbacks {
            append_wrapped_key: Some(Arc::new(|peer_sess, raw_packet, opcode| {
                append_tls_crypt_v2_wrapped_client_key(
                    &raw_packet,
                    &peer_sess.wrapped_client_key,
                    opcode,
                )
            })),
            on_terminate: Some(Arc::new(move |_| {
                if let Some(strong) = weak_for_term.upgrade() {
                    strong.send_explicit_exit_notify_if_requested();
                    strong.cancel_session_context();
                }
            })),
            renegotiate: Some(Arc::new(move |_peer_sess, channel, must_negotiate| {
                let strong = weak_for_reneg
                    .upgrade()
                    .ok_or_else(|| Error::from(net_closed_error()))?;
                strong.run_renegotiation(channel, must_negotiate)
            })),
            on_renegotiated: Some(Arc::new(move |_, key_id| {
                if let Some(strong) = weak_for_reneg_ok.upgrade() {
                    let ka_opt = strong.state.lock().unwrap().keepalive.clone();
                    if let Some(ka) = ka_opt {
                        ka.note_renegotiated(key_id);
                    }
                }
            })),
            on_renegotiation_failed: Some(Arc::new(move |_, err| {
                if let Some(strong) = weak_for_reneg_fail.upgrade() {
                    strong.finish(Some(Error::wrap(err.kind(), err)));
                }
            })),
        });

        let weak_out_pay = Arc::downgrade(&session);
        let weak_out_buf = Arc::downgrade(&session);
        let weak_in_frm = Arc::downgrade(&session);
        let weak_in_del = Arc::downgrade(&session);
        let weak_term = Arc::downgrade(&session);
        let parent_for_headroom = Arc::clone(&parent);
        let parent_for_drop = Arc::clone(&parent);

        peer.set_hooks(TlsPeerHooks {
            outgoing_data_payloads: Arc::new(move |payloads, codec, packet_header_size| {
                let Some(strong) = weak_out_pay.upgrade() else {
                    return Vec::new();
                };
                strong.parent.outgoing_data_payload_batches(
                    payloads,
                    codec.as_ref(),
                    packet_header_size,
                    strong.mss_fix_outer_transport_overhead(),
                )
            }),
            outgoing_data_buffers: Arc::new(move |payloads, codec, packet_header_size| {
                let Some(strong) = weak_out_buf.upgrade() else {
                    return Vec::new();
                };
                strong.parent.outgoing_data_buffer_batches(
                    payloads,
                    codec.as_ref(),
                    packet_header_size,
                    strong.mss_fix_outer_transport_overhead(),
                )
            }),
            decode_incoming_framing: Some(Arc::new(move |payload| {
                let Some(strong) = weak_in_frm.upgrade() else {
                    return Ok(None);
                };
                strong.parent.decode_incoming_data_framing_buffer(payload)
            })),
            deliver_incoming_buffers: Arc::new(move |payloads, codec, packet_header_size| {
                if let Some(strong) = weak_in_del.upgrade() {
                    strong.parent.handle_incoming_data_buffers(
                        payloads,
                        codec.as_ref(),
                        packet_header_size,
                        strong.mss_fix_outer_transport_overhead(),
                    );
                }
            }),
            incoming_packet_headroom: Arc::new(move || {
                parent_for_headroom.incoming_packet_headroom()
            }),
            session_terminated: Arc::new(move |err| {
                if let Some(strong) = weak_term.upgrade() {
                    strong.finish(Some(err));
                }
            }),
            log_dropped_incoming_packet: Some(Arc::new(move |err| {
                parent_for_drop.log_incoming_packet_drop(err);
            })),
        });

        Ok(session)
    }

    fn mss_fix_outer_transport_overhead(&self) -> usize {
        let remote_addr = self.peer.packet_connection().and_then(|c| c.remote_addr());
        openvpn_outer_transport_overhead(&self.remote.remote.protocol, remote_addr)
    }

    fn set_ready(&self, ready: bool) {
        self.state.lock().unwrap().ready = ready;
        self.parent.signal_state_changed();
    }

    fn cancel_session_context(&self) {
        let ctx_opt = self.state.lock().unwrap().session_context.clone();
        if let Some(ctx) = ctx_opt {
            ctx.cancel();
        }
    }

    fn finish(&self, err: Option<Error>) {
        self.set_ready(false);
        self.parent
            .authentication
            .clear_challenge_owned_by(self.challenge_owner);
        let (lock, cvar) = &self.done;
        let mut guard = lock.lock().unwrap();
        if !guard.0 {
            guard.0 = true;
            guard.1 = err;
            drop(guard);
            cvar.notify_all();
        }
        self.cancel_session_context();
    }

    fn canceled_challenge_error(&self) -> Option<Error> {
        self.state.lock().unwrap().challenge_cancel_err.clone()
    }

    fn parse_incoming_handshake_packet(&self, raw_packet: &[u8]) -> Result<Packet> {
        if raw_packet.is_empty() {
            return Err(Error::msg("invalid empty tls control packet"));
        }
        let opcode = Opcode::from_u8(raw_packet[0] >> 3);
        let decoded;
        let packet_bytes = if is_control_or_acknowledgment_opcode(opcode) {
            decoded = self
                .peer
                .protection()
                .decode_incoming_control_packet(raw_packet)?;
            decoded.as_slice()
        } else {
            raw_packet
        };
        Packet::parse(packet_bytes)
    }

    fn handshake_reset(&self, handshake_deadline: Instant) -> Result<Packet> {
        let reset_opcode = if !self.peer.wrapped_client_key.is_empty() {
            Opcode::CONTROL_HARD_RESET_CLIENT_V3
        } else {
            Opcode::CONTROL_HARD_RESET_CLIENT_V2
        };
        let mut reset_packet = Packet::new(
            reset_opcode,
            self.peer.session_manager.current_key_id(),
            &[],
        );
        reset_packet.local_session_id = self.peer.session_manager.local_session_id();
        self.peer.write_handshake_packet(&reset_packet)?;

        let conn = self
            .peer
            .packet_connection()
            .ok_or_else(|| Error::from(net_closed_error()))?;
        let mut current_retry_timeout = self.parent.options.timing.tls_timeout;
        let mut next_retry_time = Instant::now() + current_retry_timeout;

        while Instant::now() < handshake_deadline {
            let read_deadline = next_retry_time.min(handshake_deadline);
            let _ = conn.set_read_deadline(Some(read_deadline));
            match conn.read_packet() {
                Ok(raw_packet) => {
                    let Ok(packet) = self.parse_incoming_handshake_packet(&raw_packet) else {
                        continue;
                    };
                    if packet.opcode != Opcode::CONTROL_HARD_RESET_SERVER_V2
                        && packet.opcode != Opcode::CONTROL_HARD_RESET_SERVER_V1
                    {
                        continue;
                    }
                    if !self
                        .peer
                        .session_manager
                        .validate_incoming_remote_session_id(&packet)
                    {
                        continue;
                    }
                    self.peer
                        .session_manager
                        .set_remote_session_id(packet.local_session_id);
                    if !self.peer.wrapped_client_key.is_empty() && !packet.payload.is_empty() {
                        let resend = tls_crypt_v2_server_requests_wrapped_client_key_resend(
                            &packet.payload,
                        )?;
                        self.state.lock().unwrap().resend_wrapped_client_key = resend;
                    }
                    return Ok(packet);
                }
                Err(read_err) => {
                    if !read_err.is_timeout() {
                        return Err(read_err);
                    }
                    if Instant::now() >= handshake_deadline {
                        break;
                    }
                    self.peer.write_handshake_packet(&reset_packet)?;
                    current_retry_timeout =
                        (current_retry_timeout * 2).min(TLS_HANDSHAKE_RETRY_MAXIMUM);
                    next_retry_time = Instant::now() + current_retry_timeout;
                }
            }
        }
        Err(Error::extend(
            ErrorKind::HandshakeTimeout,
            "tls control handshake timeout",
        ))
    }

    fn auth_failed_error(&self, control_record: &[u8]) -> Error {
        let info = parse_auth_failed_payload(control_record);
        if !info.failed || !info.temporary {
            let staged_username = self
                .parent
                .authentication
                .load_staged_credentials()
                .username;
            if self
                .parent
                .tunnel
                .clear_auth_token(&self.parent.options, &staged_username)
            {
                return Error::auth_token_failed(info.reason);
            }
        }
        new_auth_failed_error_from_payload(
            control_record,
            &self.parent.options.authentication.auth_retry,
        )
    }

    fn exchange_key_method(
        &self,
        tls_stream: &SharedTlsStream,
        must_negotiate: Instant,
    ) -> Result<()> {
        let client_key_source = generate_tls_key_method_key_source(true)?;
        let tunnel_cfg = self.parent.tunnel.tunnel_configuration();
        let (username, password) = self.parent.authentication.session_credentials(
            &self.parent.options,
            Some(&tunnel_cfg),
            self.use_active_auth_token,
        );
        let selected_auth = if self.parent.options.data_channel.auth.is_empty() {
            "SHA1"
        } else {
            self.parent.options.data_channel.auth.as_str()
        };
        let local_options_string = build_tls_options_string_with_mtu(
            &self.remote.remote.protocol,
            true,
            self.parent.options.tls.auth.is_set(),
            self.parent.compression,
            &tls_preferred_cipher(&self.parent.options),
            selected_auth,
            self.parent.options.data_channel.mtu,
        );
        let key_method_payload = build_tls_key_method_2_payload(
            false,
            &TlsKeyMethodMessage {
                options_string: local_options_string.clone(),
                username,
                password,
                peer_info: build_tls_peer_info(
                    &self.parent.options,
                    self.parent.options.pull.enabled,
                ),
                key_source: client_key_source.clone(),
            },
        )?;
        *self.peer.client_key_source.lock().unwrap() = client_key_source;
        *self.peer.local_options_string.write().unwrap() = local_options_string;

        tls_stream.write_raw(&key_method_payload, Some(must_negotiate))?;
        let control_record = match tls_stream.read_control_record(must_negotiate) {
            Ok(rec) => rec,
            Err(err) if err.is_timeout() => {
                return Err(Error::extend(
                    ErrorKind::HandshakeTimeout,
                    "key method exchange",
                ));
            }
            Err(err) => return Err(err),
        };
        if is_auth_failed_payload(&control_record) {
            return Err(self.auth_failed_error(&control_record));
        }
        let server_message = parse_tls_key_method_2_payload(&control_record, true)?;
        let remote_cipher = extract_remote_cipher_name(&server_message.options_string);
        *self.peer.server_key_source.lock().unwrap() = server_message.key_source;
        *self.peer.peer_info.write().unwrap() = server_message.peer_info;
        self.state.lock().unwrap().remote_cipher_name = remote_cipher;
        Ok(())
    }

    fn p2p_uses_key_material_export(&self) -> bool {
        if self.parent.options.pull.enabled {
            return false;
        }
        let peer_info = self.peer.peer_info.read().unwrap();
        peer_supports_iv_proto_flag(&peer_info, TLS_IV_PROTO_NCP_P2P)
            && peer_supports_iv_proto_flag(&peer_info, TLS_IV_PROTO_TLS_KEY_EXPORT)
    }

    fn derive_initial_key_material(&self, tls_stream: &SharedTlsStream) -> Result<Vec<u8>> {
        if tunnel_uses_key_material_export(&self.parent.tunnel.tunnel_configuration())
            || self.p2p_uses_key_material_export()
        {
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
        let remote_session_id: SessionID = self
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
            self.peer.session_manager.local_session_id(),
            remote_session_id,
        ))
    }

    fn configure_p2p_data_channel(&self, tls_stream: &SharedTlsStream) -> Result<(String, String)> {
        let peer_info = self.peer.peer_info.read().unwrap().clone();
        let selected_cipher = select_p2p_cipher(&self.parent.options, &peer_info)?;
        let selected_auth = if self.parent.options.data_channel.auth.is_empty() {
            "SHA1".to_string()
        } else {
            self.parent.options.data_channel.auth.clone()
        };
        if !peer_supports_iv_proto_flag(&peer_info, TLS_IV_PROTO_NCP_P2P)
            || !peer_supports_iv_proto_flag(&peer_info, TLS_IV_PROTO_DATA_V2)
        {
            return Ok((selected_cipher, selected_auth));
        }
        let mut peer_id = 0x76_706eu32;
        if peer_supports_iv_proto_flag(&peer_info, TLS_IV_PROTO_TLS_KEY_EXPORT) {
            let exported =
                tls_stream.export_keying_material(OPENVPN_P2P_PEER_ID_EXPORTER_LABEL, 3)?;
            peer_id = (u32::from(exported[0]) << 16)
                | (u32::from(exported[1]) << 8)
                | u32::from(exported[2]);
        }
        self.peer.set_peer_id(Some(peer_id));
        Ok((selected_cipher, selected_auth))
    }

    fn remote_transport_address(&self) -> Option<IpAddr> {
        if let Some(conn) = self.peer.packet_connection()
            && let Some(sa) = conn.remote_addr()
        {
            return Some(unmap_ip(sa.ip()));
        }
        self.remote
            .address
            .parse::<SocketAddr>()
            .ok()
            .map(|sa| unmap_ip(sa.ip()))
    }

    fn apply_decoded_pushed_options(&self, options: &PushedOptions) -> Result<()> {
        let _guard = self.push_access.lock().unwrap();
        let apply_result = self.parent.apply_pushed_options(options);
        if !apply_result.pull_filter_rejection.is_empty() {
            return Err(Error::sentinel(ErrorKind::PullFilterRejected));
        }
        if !apply_result.compression_push_rejection.is_empty() {
            return Err(Error::sentinel(ErrorKind::CompressionPushRejected));
        }
        if let Some(peer_id) = options.peer_id {
            self.peer.set_peer_id(Some(peer_id));
        }
        Ok(())
    }

    fn handle_server_pushed_info(
        self: &Arc<Self>,
        control_record: &[u8],
        deadline: Option<Instant>,
    ) {
        let payload = normalize_control_payload(control_record);
        let Some((_, info_payload)) = payload.split_once(',') else {
            return;
        };
        let Some(mut challenge) = parse_server_pushed_challenge(info_payload) else {
            return;
        };
        challenge.username = self.parent.options.authentication.username.clone();
        challenge.deadline = deadline;

        let sess_for_cancel = Arc::clone(self);
        let cancel_fn = Box::new(move || {
            sess_for_cancel.state.lock().unwrap().challenge_cancel_err =
                Some(Error::sentinel(ErrorKind::ChallengeCanceled));
            sess_for_cancel.finish(Some(Error::sentinel(ErrorKind::ChallengeCanceled)));
            let _ = sess_for_cancel.close();
        });

        let complete_fn = if challenge.kind == ChallengeKind::Secret {
            let sess_for_complete = Arc::clone(self);
            Some(
                Box::new(move |response: crate::options::ChallengeResponse| {
                    sess_for_complete
                        .parent
                        .authentication
                        .note_challenge_response_submitted();
                    let response_payload = format_cr_response_payload(&response.secret);
                    sess_for_complete.peer.write_control_channel_payload(
                        &response_payload,
                        Instant::now() + sess_for_complete.peer.handshake_window,
                    )
                }) as crate::challenge::ChallengeCompleteFn,
            )
        } else {
            None
        };

        self.parent
            .authentication
            .publish_challenge(PendingChallengeSpec {
                challenge,
                owner: self.challenge_owner,
                complete: complete_fn,
                cancel: Some(cancel_fn),
            });
    }

    fn pull_configuration_and_cipher(
        self: &Arc<Self>,
        keepalive: &TlsClientKeepalive,
    ) -> Result<(String, String)> {
        let mut selected_cipher = String::new();
        let mut selected_auth = if self.parent.options.data_channel.auth.is_empty() {
            "SHA1".to_string()
        } else {
            self.parent.options.data_channel.auth.clone()
        };
        let mut accumulated_push_reply_lines: Vec<String> = Vec::new();
        let mut push_continuation_pending = false;
        let mut authentication_pending = false;

        let mut now = Instant::now();
        let mut deadline = now + self.parent.options.timing.hand_window;
        self.peer.write_control_channel_payload(
            &tls_control_string_payload(PUSH_REQUEST_PAYLOAD.as_bytes()),
            deadline,
        )?;
        let mut next_push_request = now + TLS_PUSH_REQUEST_RESEND_INTERVAL;
        let ping_restart = pre_pull_ping_restart(
            &self.parent.options.timing,
            self.parent.options.pull.enabled,
            &self.remote.remote.protocol,
        );

        while Instant::now() < deadline {
            let mut read_deadline = deadline.min(next_push_request);
            if !ping_restart.is_zero() {
                let (last_in, _) = keepalive.snapshot_activity();
                if let Some(last_in) = last_in {
                    read_deadline = read_deadline.min(last_in + ping_restart);
                }
            }
            let control_record = match self.peer.read_control_channel_record(read_deadline) {
                Ok(rec) => rec,
                Err(read_err) => {
                    if let Some(cancel_err) = self.canceled_challenge_error() {
                        return Err(cancel_err);
                    }
                    if !read_err.is_timeout() {
                        return Err(read_err);
                    }
                    now = Instant::now();
                    if !ping_restart.is_zero() {
                        let (last_in, _) = keepalive.snapshot_activity();
                        if should_exit_for_ping_timeout(last_in, now, ping_restart) {
                            return Err(Error::sentinel(ErrorKind::PingRestartTimeout));
                        }
                    }
                    if now >= next_push_request {
                        self.peer.write_control_channel_payload(
                            &tls_control_string_payload(PUSH_REQUEST_PAYLOAD.as_bytes()),
                            deadline,
                        )?;
                        next_push_request = now + TLS_PUSH_REQUEST_RESEND_INTERVAL;
                    }
                    continue;
                }
            };

            match classify_tls_control_directive(&control_record) {
                TlsControlDirective::AuthFailed => {
                    return Err(self.auth_failed_error(&control_record));
                }
                TlsControlDirective::AuthPending => {
                    deadline = auth_pending_deadline(&self.parent.options, &control_record);
                    authentication_pending = true;
                    self.parent
                        .authentication
                        .update_challenge_deadline(self.challenge_owner, Some(deadline));
                }
                TlsControlDirective::Restart => {
                    return Err(new_server_restart_error(&control_record));
                }
                TlsControlDirective::Halt => {
                    return Err(Error::sentinel(ErrorKind::ServerHalt));
                }
                TlsControlDirective::Exit => {
                    return Err(Error::sentinel(ErrorKind::ServerExit));
                }
                TlsControlDirective::InfoPre => {
                    self.handle_server_pushed_info(&control_record, Some(deadline));
                }
                TlsControlDirective::Info | TlsControlDirective::CrResponse => {}
                TlsControlDirective::PushReply => {
                    let remote_ip = self.remote_transport_address();
                    let (decoded_pushed_options, continuation, decoded) = if let Some(cont) =
                        append_push_reply_payload_segment(
                            &mut accumulated_push_reply_lines,
                            &control_record,
                        ) {
                        push_continuation_pending = cont == 2;
                        if push_continuation_pending {
                            continue;
                        }
                        let cmd = accumulated_push_reply_lines[0].clone();
                        let lines = accumulated_push_reply_lines[1..].to_vec();
                        accumulated_push_reply_lines.clear();
                        let (opts, parsed_cont) = decode_push_reply_option_lines(
                            &cmd,
                            &lines,
                            remote_ip,
                            &self.parent.options.pull.filters,
                        );
                        (opts, parsed_cont, true)
                    } else if let Some((opts, cont)) = decode_push_reply_payload_with_filters(
                        &control_record,
                        remote_ip,
                        &self.parent.options.pull.filters,
                    ) {
                        push_continuation_pending = cont == 2;
                        (opts, cont, true)
                    } else {
                        (PushedOptions::default(), 0, false)
                    };

                    if !decoded || push_continuation_pending {
                        continue;
                    }
                    self.apply_decoded_pushed_options(&decoded_pushed_options)?;
                    if !decoded_pushed_options.selected_cipher.is_empty() {
                        selected_cipher = decoded_pushed_options.selected_cipher.clone();
                    }
                    if !decoded_pushed_options.selected_auth.is_empty() {
                        selected_auth = decoded_pushed_options.selected_auth.clone();
                    }
                    if continuation != 2 {
                        if selected_cipher.is_empty() {
                            let remote_cipher_name =
                                self.state.lock().unwrap().remote_cipher_name.clone();
                            selected_cipher =
                                select_pulled_cipher(&self.parent.options, &remote_cipher_name)?;
                        }
                        return Ok((selected_cipher, selected_auth));
                    }
                }
                _ => {}
            }
        }

        if authentication_pending {
            return Err(Error::sentinel(ErrorKind::AuthPendingTimeout));
        }
        if push_continuation_pending {
            return Err(Error::extend(
                ErrorKind::NoPushReply,
                "incomplete push continuation",
            ));
        }
        Err(Error::sentinel(ErrorKind::NoPushReply))
    }

    fn dispatch_control_directive(self: &Arc<Self>, control_record: &[u8]) -> Result<()> {
        match classify_tls_control_directive(control_record) {
            TlsControlDirective::AuthFailed => Err(self.auth_failed_error(control_record)),
            TlsControlDirective::Restart => Err(new_server_restart_error(control_record)),
            TlsControlDirective::Halt => Err(Error::sentinel(ErrorKind::ServerHalt)),
            TlsControlDirective::Exit => Err(Error::sentinel(ErrorKind::ServerExit)),
            TlsControlDirective::InfoPre => {
                self.handle_server_pushed_info(control_record, None);
                Ok(())
            }
            TlsControlDirective::PushReply => {
                let Some((decoded_opts, _)) = decode_push_reply_payload_with_filters(
                    control_record,
                    self.remote_transport_address(),
                    &self.parent.options.pull.filters,
                ) else {
                    return Ok(());
                };
                self.apply_decoded_pushed_options(&decoded_opts)
            }
            _ => Ok(()),
        }
    }

    fn control_message_loop(self: Arc<Self>, session_ctx: Context) {
        loop {
            if session_ctx.is_done() {
                self.finish(None);
                return;
            }
            match self
                .peer
                .read_control_channel_record(Instant::now() + Duration::from_secs(1))
            {
                Ok(control_record) => {
                    if let Err(err) = self.dispatch_control_directive(&control_record) {
                        self.finish(Some(err));
                        return;
                    }
                }
                Err(err) => {
                    if err.is_timeout() {
                        continue;
                    }
                    self.finish(Some(err));
                    return;
                }
            }
        }
    }

    fn send_explicit_exit_notify_if_requested(&self) {
        if self.exit_notify_sent.swap(true, Ordering::SeqCst) {
            return;
        }
        if !self.remote.remote.protocol.starts_with("udp") {
            return;
        }
        let tunnel_cfg = self.parent.tunnel.tunnel_configuration();
        let notify_count = tunnel_cfg.explicit_exit_notify as usize;
        if notify_count == 0 {
            return;
        }
        if self.peer.control_channel().is_none() {
            return;
        }
        if should_send_cc_exit_over_control_channel(&tunnel_cfg) {
            if let Some(stream) = self.peer.primary_tls_stream() {
                let exit_dl = Instant::now() + Duration::from_secs(1);
                let _ = stream.write_raw(TLS_CONTROL_CHANNEL_EXIT_PAYLOAD, Some(exit_dl));
            }
            return;
        }
        if self.peer.current_primary_key().0.is_none() {
            return;
        }
        for retry in 0..notify_count {
            if retry > 0 {
                thread::sleep(Duration::from_secs(1));
            }
            self.peer.write_data_packet_within_tick(
                EXPLICIT_EXIT_NOTIFY.to_vec(),
                Duration::from_secs(1),
            );
        }
    }

    fn run_renegotiation(
        &self,
        channel: &Arc<TlsControlChannel>,
        must_negotiate: Instant,
    ) -> Result<Arc<dyn DataCodec>> {
        let tls_config = self
            .state
            .lock()
            .unwrap()
            .tls_config
            .clone()
            .ok_or_else(|| Error::from(net_closed_error()))?;
        channel.set_deadline(Some(must_negotiate));
        let (ssl_stream, _) = connect_tls(
            &tls_config.connector,
            ControlChannelIo::new(Arc::clone(channel)),
        )?;
        channel.set_deadline(None);

        let reneg_stream = SharedTlsStream::new(
            ssl_stream,
            Arc::clone(channel),
            ControlPeerRole::ExpectServerKeyMethod,
        );
        self.peer.register_renegotiated_tls_stream(
            channel.session_manager.current_key_id(),
            Arc::clone(&reneg_stream),
        );

        let client_key_source: TlsKeyMethodKeySource = generate_tls_key_method_key_source(true)?;
        let tunnel_cfg = self.parent.tunnel.tunnel_configuration();
        let (username, password) = self.parent.authentication.session_credentials(
            &self.parent.options,
            Some(&tunnel_cfg),
            true,
        );
        let local_opts = self.peer.local_options_string.read().unwrap().clone();
        let key_method_payload = build_tls_key_method_2_payload(
            false,
            &TlsKeyMethodMessage {
                options_string: local_opts,
                username,
                password,
                peer_info: build_tls_peer_info(
                    &self.parent.options,
                    self.parent.options.pull.enabled,
                ),
                key_source: client_key_source.clone(),
            },
        )?;
        reneg_stream.write_raw(&key_method_payload, Some(must_negotiate))?;
        let control_record = match reneg_stream.read_control_record(must_negotiate) {
            Ok(rec) => rec,
            Err(err) if err.is_timeout() => {
                return Err(Error::extend(
                    ErrorKind::HandshakeTimeout,
                    "renegotiated key method exchange",
                ));
            }
            Err(err) => return Err(err),
        };
        if is_auth_failed_payload(&control_record) {
            return Err(self.auth_failed_error(&control_record));
        }
        let server_message = parse_tls_key_method_2_payload(&control_record, true)?;
        let remote_session_id = self
            .peer
            .session_manager
            .remote_session_id()
            .ok_or_else(|| Error::msg("missing remote session id for renegotiation"))?;

        let use_ekm = tunnel_uses_key_material_export(&self.parent.tunnel.tunnel_configuration())
            || (!self.parent.options.pull.enabled
                && peer_supports_iv_proto_flag(&server_message.peer_info, TLS_IV_PROTO_NCP_P2P)
                && peer_supports_iv_proto_flag(
                    &server_message.peer_info,
                    TLS_IV_PROTO_TLS_KEY_EXPORT,
                ));
        let key_material = if use_ekm {
            reneg_stream.export_keying_material(
                OPENVPN_DATA_KEYS_EXPORTER_LABEL,
                TLS_PRF_KEY_MATERIAL_LENGTH,
            )?
        } else {
            derive_tls_key_material_prf(
                &client_key_source.pre_master,
                &client_key_source.random1,
                &server_message.key_source.random1,
                &client_key_source.random2,
                &server_message.key_source.random2,
                self.peer.session_manager.local_session_id(),
                remote_session_id,
            )
        };

        let (selected_cipher, selected_auth) = {
            let guard = self.state.lock().unwrap();
            (
                guard.remote_selected_cipher.clone(),
                guard.remote_selected_auth.clone(),
            )
        };
        new_tls_data_codec(
            &key_material,
            false,
            &selected_cipher,
            &selected_auth,
            self.parent.options.data_channel.replay_window,
            self.parent.options.data_channel.replay_window_time,
        )
    }
}

impl ClientSession for Arc<TlsClientSession> {
    fn initialize(&self, ctx: &Context) -> Result<()> {
        if self.peer.packet_connection().is_some() {
            return Ok(());
        }
        let (session_ctx, cancel_handle) = ctx.with_cancel();
        self.state.lock().unwrap().session_context = Some(session_ctx.clone());

        let tls_config = match build_tls_client_config(&self.parent.options) {
            Ok(cfg) => cfg,
            Err(err) => {
                cancel_handle.cancel();
                return Err(wrap_client_session_configuration_error(err));
            }
        };
        self.state.lock().unwrap().tls_config = Some(tls_config);

        let underlying_conn =
            match dial_client_remote(&self.parent.options, &session_ctx, &self.remote) {
                Ok(c) => c,
                Err(err) => {
                    cancel_handle.cancel();
                    return Err(err);
                }
            };
        let packet_conn =
            match new_packet_connection(underlying_conn.clone(), &self.remote.remote.protocol) {
                Ok(pc) => pc,
                Err(err) => {
                    let _ = underlying_conn.close();
                    cancel_handle.cancel();
                    return Err(err);
                }
            };
        if !self
            .peer
            .install_packet_connection(Arc::clone(&packet_conn))
        {
            let _ = packet_conn.close();
            cancel_handle.cancel();
            return Err(Error::from(net_closed_error()));
        }
        if let Some(ctx_err) = session_ctx.err() {
            let _ = packet_conn.close();
            cancel_handle.cancel();
            return Err(ctx_err);
        }
        Ok(())
    }

    fn start(&self) -> Result<()> {
        let (packet_conn, session_ctx, tls_config) = {
            let guard = self.state.lock().unwrap();
            match (
                self.peer.packet_connection(),
                guard.session_context.clone(),
                guard.tls_config.clone(),
            ) {
                (Some(pc), Some(ctx), Some(cfg)) => (pc, ctx, cfg),
                _ => return Err(Error::sentinel(ErrorKind::DataChannelNotReady)),
            }
        };

        let run_result: Result<()> = (|| {
            let handshake_deadline = Instant::now() + self.peer.handshake_window;
            let server_reset_packet = self.handshake_reset(handshake_deadline)?;

            let keepalive = TlsClientKeepalive::new(Arc::clone(&self.parent));
            keepalive.mark_activity(true, true);
            self.state.lock().unwrap().keepalive = Some(Arc::clone(&keepalive));

            let resend_wkc = self.state.lock().unwrap().resend_wrapped_client_key;
            let wkc_for_channel = if resend_wkc {
                self.peer.wrapped_client_key.clone()
            } else {
                Vec::new()
            };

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
                wkc_for_channel,
            );

            let ka_read = Arc::clone(&keepalive);
            let ka_write = Arc::clone(&keepalive);
            control_channel.set_activity_observers(
                Some(Arc::new(move || ka_read.mark_activity(true, false))),
                Some(Arc::new(move || ka_write.mark_activity(false, true))),
            );
            control_channel.seed_incoming_packet(&server_reset_packet);

            if !self
                .peer
                .install_initial_control_channel(Arc::clone(&control_channel))
            {
                return Err(Error::from(net_closed_error()));
            }
            if Instant::now() >= handshake_deadline {
                return Err(Error::extend(
                    ErrorKind::HandshakeTimeout,
                    "tls control handshake budget exhausted",
                ));
            }

            control_channel.set_deadline(Some(handshake_deadline));
            let (ssl_stream, _) = match connect_tls(
                &tls_config.connector,
                ControlChannelIo::new(Arc::clone(&control_channel)),
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    if err.is_timeout() {
                        return Err(Error::extend(ErrorKind::HandshakeTimeout, err.to_string()));
                    }
                    return Err(err);
                }
            };
            control_channel.set_deadline(None);

            let shared_tls_stream = SharedTlsStream::new(
                ssl_stream,
                Arc::clone(&control_channel),
                ControlPeerRole::ExpectServerKeyMethod,
            );
            if !self
                .peer
                .install_initial_tls_stream(Arc::clone(&shared_tls_stream))
            {
                return Err(Error::from(net_closed_error()));
            }

            self.exchange_key_method(&shared_tls_stream, handshake_deadline)?;

            let (raw_selected_cipher, selected_auth) = if self.parent.options.pull.enabled {
                self.parent.tunnel.set_initial_tunnel_event_deferred(true);
                let pull_res = self.pull_configuration_and_cipher(&keepalive);
                self.parent.tunnel.set_initial_tunnel_event_deferred(false);
                pull_res?
            } else {
                self.configure_p2p_data_channel(&shared_tls_stream)?
            };

            self.parent
                .authentication
                .clear_challenge_owned_by(self.challenge_owner);
            let selected_cipher =
                validate_server_pushed_cipher(&self.parent.options, &raw_selected_cipher)?;
            let key_material = self.derive_initial_key_material(&shared_tls_stream)?;
            let initial_codec = new_tls_data_codec(
                &key_material,
                false,
                &selected_cipher,
                &selected_auth,
                self.parent.options.data_channel.replay_window,
                self.parent.options.data_channel.replay_window_time,
            )?;

            {
                let mut guard = self.state.lock().unwrap();
                guard.remote_selected_cipher = selected_cipher.clone();
                guard.remote_selected_auth = selected_auth;
            }
            keepalive.configure_renegotiation(
                &selected_cipher,
                self.peer.session_manager.current_key_id(),
            );

            let ka_w = Arc::clone(&keepalive);
            let sess_w = Arc::clone(self);
            let ka_rc = Arc::clone(&keepalive);
            let sess_rc = Arc::clone(self);
            let ka_ru = Arc::clone(&keepalive);
            let sess_ru = Arc::clone(self);
            let ka_ra = Arc::clone(&keepalive);
            let ka_rb = Arc::clone(&keepalive);
            let ka_wa = Arc::clone(&keepalive);
            let ka_wb = Arc::clone(&keepalive);

            self.peer.set_data_observers(
                Some(Arc::new(move |kid, pid, ab, acc| {
                    ka_w.consume_outbound_renegotiation_budget(&sess_w, kid, pid, ab, acc);
                })),
                Some(Arc::new(move |kid, acc| {
                    ka_rc.consume_inbound_renegotiation_counter(&sess_rc, kid, acc);
                })),
                Some(Arc::new(move |kid, pid, ab| {
                    ka_ru.consume_inbound_renegotiation_usage(&sess_ru, kid, pid, ab);
                })),
                Some(Arc::new(move || ka_ra.mark_activity(true, false))),
                Some(Arc::new(move |b| ka_rb.register_inactivity_bytes(b))),
                Some(Arc::new(move || ka_wa.mark_activity(false, true))),
                Some(Arc::new(move |b| ka_wb.register_inactivity_bytes(b))),
            );

            keepalive.note_session_start();
            keepalive.mark_activity(true, true);
            keepalive.reset_inactivity_timer();
            keepalive.refresh_from_tunnel_configuration();
            self.peer.install_initial_data_codec(
                initial_codec,
                self.peer.session_manager.current_key_id(),
            );
            self.set_ready(true);
            self.parent
                .emit_tunnel_configuration_event(TunnelConfigurationEventReason::Initial);

            let ctrl_sess = Arc::clone(self);
            let ctrl_ctx = session_ctx.clone();
            thread::spawn(move || ctrl_sess.control_message_loop(ctrl_ctx));

            let ka_runner = Arc::clone(&keepalive);
            let ka_sess = Arc::clone(self);
            let ka_ctx = session_ctx;
            thread::spawn(move || ka_runner.run_loop(ka_sess, ka_ctx));
            Ok(())
        })();

        if let Err(err) = run_result {
            let _ = self.close();
            return Err(err);
        }
        Ok(())
    }

    fn wait_done(&self) -> Option<Error> {
        let (lock, cvar) = &self.done;
        let mut guard = lock.lock().unwrap();
        while !guard.0 {
            guard = cvar.wait(guard).unwrap();
        }
        guard.1.clone()
    }

    fn write_data_packets(&self, packets: &[&[u8]]) -> Result<()> {
        self.peer.write_data_packets(packets)
    }

    fn write_data_packet_buffers(&self, packet_buffers: Vec<PacketBuffer>) -> Result<()> {
        self.peer.write_data_packet_buffers(packet_buffers)
    }

    fn fail(&self, err: Error) {
        self.finish(Some(err));
        let _ = self.close();
    }

    fn close(&self) -> Result<()> {
        self.finish(None);
        self.peer.close()
    }

    fn ready(&self) -> bool {
        self.state.lock().unwrap().ready
    }
}
