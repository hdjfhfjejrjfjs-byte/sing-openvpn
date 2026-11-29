pub mod session_static;
pub mod session_tls;
pub mod supervisor;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::buffer::PacketBuffer;
use crate::challenge::{ChallengeSignal, ClientAuthenticationState};
use crate::client::session_static::StaticKeyClientSession;
use crate::client::session_tls::TlsClientSession;
use crate::client::supervisor::{
    CLIENT_RECONNECT_INITIAL_BACKOFF, CLIENT_RECONNECT_MAXIMUM_BACKOFF, ClientConnectionCursor,
    ClientSession, ClientSessionErrorClass, apply_client_session_error_backoff,
    classify_client_session_error, is_client_session_configuration_error, next_connection_cursor,
};
use crate::context::{CancelHandle, Context};
use crate::crypto::{DataCodec, load_static_key_material_from_source, new_tls_client_protection};
use crate::data::{DATA_PACKET_QUEUE_CAPACITY, DataPacketQueue, DroppedPacketLog, WaitOutcome};
use crate::error::{Error, ErrorKind, Result};
use crate::framing::{
    AllowCompressionPolicy, CompressionSettings, DataChannelFraming, resolve_compression_settings,
    resolve_effective_allow_compression_policy,
};
use crate::mss::{calculate_data_payload_budget, calculate_mss_clamp};
use crate::options::validation::{
    ResolvedClientRemote, resolve_client_remotes, validate_implemented_client_options,
    validate_mode,
};
use crate::options::{
    Challenge, ChallengeResponse, ClientOptions, DEFAULT_MSS_FIX, DEFAULT_RENEGOTIATION_INTERVAL,
    MODE_STATIC_KEY, MODE_TLS, MSS_FIX_MODE_FIXED, MSS_FIX_MODE_MTU, TLS_DATA_AEAD_TAG_SIZE,
    TLS_HANDSHAKE_RETRY_INITIAL, TLS_HANDSHAKE_TOTAL_DURATION, TunnelConfiguration,
    TunnelConfigurationEvent, TunnelConfigurationEventReason,
};
use crate::tls_pki::build_tls_client_config;
use crate::tunnel::{ClientTunnelState, PushedOptions, PushedOptionsApplyResult};

struct TunnelDispatcherState {
    events: VecDeque<TunnelConfigurationEvent>,
    started: bool,
    stopped: bool,
}

struct TunnelConfigurationDispatcher {
    state: Mutex<TunnelDispatcherState>,
    cvar: Condvar,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl TunnelConfigurationDispatcher {
    fn new() -> Self {
        Self {
            state: Mutex::new(TunnelDispatcherState {
                events: VecDeque::new(),
                started: false,
                stopped: false,
            }),
            cvar: Condvar::new(),
            worker: Mutex::new(None),
        }
    }

    fn enqueue(&self, event: TunnelConfigurationEvent) {
        let mut guard = self.state.lock().unwrap();
        if guard.stopped {
            return;
        }
        guard.events.push_back(event);
        drop(guard);
        self.cvar.notify_all();
    }

    fn stop(&self) {
        {
            let mut guard = self.state.lock().unwrap();
            guard.stopped = true;
            guard.events.clear();
        }
        self.cvar.notify_all();
        if let Some(handle) = self.worker.lock().unwrap().take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

struct LifecycleState {
    started: bool,
    closed: bool,
    state_epoch: u64,
    resume_epoch: u64,
    terminal_error: Option<Error>,
    supervisor_cancel: Option<CancelHandle>,
    supervisor_handle: Option<JoinHandle<()>>,
    current_session: Option<Arc<dyn ClientSession>>,
    data_read_stopped: bool,
}

pub struct ClientInner {
    pub options: ClientOptions,
    pub base_context: Context,
    pub mode: String,
    pub remotes: Vec<ResolvedClientRemote>,
    pub allow_compression_policy: AllowCompressionPolicy,
    pub compression: CompressionSettings,
    pub framing: RwLock<Option<Arc<DataChannelFraming>>>,
    pub incoming_packet_drop_log: DroppedPacketLog,
    pub outgoing_packet_drop_log: DroppedPacketLog,
    pub incoming_data_packets: DataPacketQueue<PacketBuffer>,
    pub dropped_incoming_data_packets: AtomicU64,
    pub authentication: ClientAuthenticationState,
    pub tunnel: ClientTunnelState,
    dispatcher: TunnelConfigurationDispatcher,
    lifecycle: Mutex<LifecycleState>,
    state_cvar: Condvar,
    resume_cvar: Condvar,
    suspended: AtomicBool,
    close_once: AtomicBool,
    close_err: Mutex<Option<Error>>,
}

impl ClientInner {
    pub fn incoming_packet_headroom(&self) -> usize {
        self.options
            .incoming_packet_headroom
            .as_ref()
            .map_or(0, |f| f())
    }

    pub fn log_incoming_packet_drop(&self, err: &Error) {
        self.incoming_packet_drop_log.log_error(err);
    }

    pub fn log_outgoing_packet_drop(&self, err: &Error) {
        self.outgoing_packet_drop_log.log_error(err);
    }

    pub fn signal_state_changed(&self) {
        let mut guard = self.lifecycle.lock().unwrap();
        guard.state_epoch = guard.state_epoch.wrapping_add(1);
        drop(guard);
        self.state_cvar.notify_all();
    }

    fn stop_data_reads_locked(&self, guard: &mut LifecycleState) {
        if guard.data_read_stopped {
            return;
        }
        guard.data_read_stopped = true;
        self.incoming_data_packets.notify_waiters();
    }

    pub fn emit_tunnel_configuration_event(&self, reason: TunnelConfigurationEventReason) {
        if self.options.on_tunnel_configuration.is_none() {
            return;
        }
        let snapshot = self.tunnel.tunnel_configuration();
        self.dispatcher.enqueue(TunnelConfigurationEvent {
            reason,
            configuration: snapshot,
        });
    }

    fn start_tunnel_configuration_dispatcher(self: &Arc<Self>) {
        if self.options.on_tunnel_configuration.is_none() {
            return;
        }
        {
            let mut guard = self.dispatcher.state.lock().unwrap();
            if guard.started || guard.stopped {
                return;
            }
            guard.started = true;
        }
        let inner = Arc::clone(self);
        let handle = thread::spawn(move || inner.run_tunnel_configuration_dispatcher());
        *self.dispatcher.worker.lock().unwrap() = Some(handle);
    }

    fn run_tunnel_configuration_dispatcher(&self) {
        let Some(ref callback) = self.options.on_tunnel_configuration else {
            return;
        };
        loop {
            let event = {
                let mut guard = self.dispatcher.state.lock().unwrap();
                loop {
                    if guard.stopped {
                        guard.events.clear();
                        return;
                    }
                    if let Some(ev) = guard.events.pop_front() {
                        break ev;
                    }
                    guard = self.dispatcher.cvar.wait(guard).unwrap();
                }
            };
            if let Err(err) = callback(event) {
                self.fail_session_for_tunnel_configuration(err);
            }
        }
    }

    fn fail_session_for_tunnel_configuration(&self, err: Error) {
        let failure = Error::new(err.kind(), format!("apply tunnel configuration: {}", err));
        if let Some(ref logger) = self.options.logger {
            logger.warn(&self.base_context, &failure.to_string());
        }
        let session = self.lifecycle.lock().unwrap().current_session.clone();
        if let Some(sess) = session {
            sess.fail(failure);
        }
    }

    pub fn apply_pushed_options(&self, options: &PushedOptions) -> PushedOptionsApplyResult {
        let result = self.tunnel.apply_pushed_options(
            &self.options,
            options,
            self.compression,
            self.allow_compression_policy,
        );
        if let Some(reconfigured_comp) = result.reconfigured_compression {
            *self.framing.write().unwrap() = DataChannelFraming::new(
                reconfigured_comp,
                self.options.data_channel.fragment,
                self.allow_compression_policy,
            )
            .map(Arc::new);
        }
        if !result.warning_messages.is_empty()
            && let Some(ref logger) = self.options.logger
        {
            logger.warn(
                &self.base_context,
                &format!(
                    "ignored pushed options: {}",
                    result.warning_messages.join("; ")
                ),
            );
        }
        if let Some(ref ev) = result.event
            && self.options.on_tunnel_configuration.is_some()
        {
            self.dispatcher.enqueue(ev.clone());
        }
        result
    }

    pub fn outgoing_data_payload_batches(
        &self,
        payloads: &[&[u8]],
        codec: &dyn DataCodec,
        packet_header_size: usize,
        outer_transport_overhead: usize,
    ) -> Vec<Vec<Vec<u8>>> {
        let data_framing = self.framing.read().unwrap().clone();
        let dc_opts = &self.options.data_channel;
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            data_framing.as_deref(),
            codec,
            packet_header_size,
            outer_transport_overhead,
        );
        let mut batches = vec![Vec::new(); payloads.len()];
        let Some(ref framing) = data_framing else {
            for (i, payload) in payloads.iter().enumerate() {
                batches[i] = vec![clamp.apply(payload)];
            }
            return batches;
        };
        let fragment_size = if dc_opts.fragment > 0 {
            calculate_data_payload_budget(dc_opts.fragment as usize, codec, packet_header_size, 4)
        } else {
            0
        };
        for (i, payload) in payloads.iter().enumerate() {
            let clamped = clamp.apply(payload);
            match framing.encode(&clamped, fragment_size) {
                Ok(outgoing) => batches[i] = outgoing,
                Err(encode_err) => {
                    self.log_outgoing_packet_drop(&encode_err);
                }
            }
        }
        batches
    }

    pub fn outgoing_data_buffer_batches(
        &self,
        payloads: Vec<PacketBuffer>,
        codec: &dyn DataCodec,
        packet_header_size: usize,
        outer_transport_overhead: usize,
    ) -> Vec<Vec<PacketBuffer>> {
        let data_framing = self.framing.read().unwrap().clone();
        let dc_opts = &self.options.data_channel;
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            data_framing.as_deref(),
            codec,
            packet_header_size,
            outer_transport_overhead,
        );
        let mut batches = vec![Vec::new(); payloads.len()];
        let Some(ref framing) = data_framing else {
            for (i, mut payload) in payloads.into_iter().enumerate() {
                clamp.apply_in_place(payload.bytes_mut());
                batches[i] = vec![payload];
            }
            return batches;
        };
        let fragment_size = if dc_opts.fragment > 0 {
            calculate_data_payload_budget(dc_opts.fragment as usize, codec, packet_header_size, 4)
        } else {
            0
        };
        for (i, payload) in payloads.into_iter().enumerate() {
            let headroom = payload.start();
            let clamped = clamp.apply(payload.bytes());
            match framing.encode(&clamped, fragment_size) {
                Ok(outgoing_payloads) => {
                    batches[i] = outgoing_payloads
                        .into_iter()
                        .map(|out| {
                            PacketBuffer::with_front_and_rear(
                                headroom,
                                &out,
                                TLS_DATA_AEAD_TAG_SIZE,
                            )
                        })
                        .collect();
                }
                Err(encode_err) => {
                    self.log_outgoing_packet_drop(&encode_err);
                }
            }
        }
        batches
    }

    pub fn decode_incoming_data_framing(&self, payload: &[u8]) -> Result<Option<Vec<u8>>> {
        let data_framing = self.framing.read().unwrap().clone();
        match data_framing {
            None => Ok(Some(payload.to_vec())),
            Some(framing) => framing.decode(payload),
        }
    }

    pub fn decode_incoming_data_framing_buffer(
        &self,
        payload: PacketBuffer,
    ) -> Result<Option<PacketBuffer>> {
        let data_framing = self.framing.read().unwrap().clone();
        let Some(framing) = data_framing else {
            return Ok(Some(payload));
        };
        match framing.decode(payload.bytes())? {
            Some(decoded_bytes) => Ok(Some(PacketBuffer::with_headroom(
                self.incoming_packet_headroom(),
                &decoded_bytes,
            ))),
            None => Ok(None),
        }
    }

    pub fn handle_incoming_data_payloads(
        &self,
        payloads: Vec<Vec<u8>>,
        codec: &dyn DataCodec,
        packet_header_size: usize,
        outer_transport_overhead: usize,
    ) {
        if payloads.is_empty() {
            return;
        }
        let data_framing = self.framing.read().unwrap().clone();
        let dc_opts = &self.options.data_channel;
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            data_framing.as_deref(),
            codec,
            packet_header_size,
            outer_transport_overhead,
        );
        let headroom = self.incoming_packet_headroom();
        let mut buffers = Vec::with_capacity(payloads.len());
        for mut payload in payloads {
            if payload.is_empty() {
                continue;
            }
            clamp.apply_in_place(&mut payload);
            buffers.push(PacketBuffer::with_headroom(headroom, &payload));
        }
        self.push_incoming_data_buffers(buffers);
    }

    pub fn handle_incoming_data_buffers(
        &self,
        mut payloads: Vec<PacketBuffer>,
        codec: &dyn DataCodec,
        packet_header_size: usize,
        outer_transport_overhead: usize,
    ) {
        if payloads.is_empty() {
            return;
        }
        let data_framing = self.framing.read().unwrap().clone();
        let dc_opts = &self.options.data_channel;
        let clamp = calculate_mss_clamp(
            dc_opts.mss_fix,
            &dc_opts.mss_fix_mode,
            data_framing.as_deref(),
            codec,
            packet_header_size,
            outer_transport_overhead,
        );
        for payload in &mut payloads {
            clamp.apply_in_place(payload.bytes_mut());
        }
        self.push_incoming_data_buffers(payloads);
    }

    pub fn push_incoming_data_buffers(&self, packet_buffers: Vec<PacketBuffer>) {
        if packet_buffers.is_empty() {
            return;
        }
        let dropped = self
            .incoming_data_packets
            .push_batch(packet_buffers, |_| {});
        if dropped > 0 {
            self.dropped_incoming_data_packets
                .fetch_add(dropped, Ordering::Relaxed);
        }
    }

    fn check_session_material(&self) -> Result<()> {
        if self.mode == MODE_STATIC_KEY {
            load_static_key_material_from_source(&self.options.static_key)?;
            return Ok(());
        }
        new_tls_client_protection(&self.options)?;
        build_tls_client_config(&self.options)?;
        Ok(())
    }

    fn reset_session_configuration(&self, remote: &ResolvedClientRemote) {
        self.tunnel
            .reset_session_configuration(&self.options, &remote.remote.protocol);
        *self.framing.write().unwrap() = DataChannelFraming::new(
            self.compression,
            self.options.data_channel.fragment,
            self.allow_compression_policy,
        )
        .map(Arc::new);
        self.incoming_packet_drop_log.reset();
        self.outgoing_packet_drop_log.reset();
    }

    fn new_client_session(
        self: &Arc<Self>,
        use_active_auth_token: bool,
        remote: ResolvedClientRemote,
    ) -> Result<Arc<dyn ClientSession>> {
        self.reset_session_configuration(&remote);
        if self.mode == MODE_STATIC_KEY {
            let sess = StaticKeyClientSession::new(Arc::clone(self), remote)?;
            return Ok(Arc::new(sess));
        }
        if self.mode == MODE_TLS {
            let sess = TlsClientSession::new(Arc::clone(self), use_active_auth_token, remote)?;
            return Ok(Arc::new(sess));
        }
        Err(Error::sentinel(ErrorKind::UnsupportedMode))
    }

    fn is_closed(&self) -> bool {
        self.lifecycle.lock().unwrap().closed
    }

    fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::SeqCst)
    }

    fn wait_resumed(self: &Arc<Self>, ctx: &Context) -> bool {
        if !self.suspended.load(Ordering::SeqCst) {
            return true;
        }
        let weak_self = Arc::downgrade(self);
        ctx.on_cancel(move || {
            if let Some(strong) = weak_self.upgrade() {
                let _g = strong.lifecycle.lock().unwrap();
                strong.resume_cvar.notify_all();
            }
        });
        let mut guard = self.lifecycle.lock().unwrap();
        while self.suspended.load(Ordering::SeqCst) {
            if ctx.is_done() || guard.closed {
                return false;
            }
            if let Some(dl) = ctx.deadline() {
                let now = Instant::now();
                if now >= dl {
                    return false;
                }
                let (next_g, _) = self.resume_cvar.wait_timeout(guard, dl - now).unwrap();
                guard = next_g;
            } else {
                guard = self.resume_cvar.wait(guard).unwrap();
            }
        }
        true
    }

    fn set_current_session(&self, ctx: &Context, session: Arc<dyn ClientSession>) -> bool {
        let mut guard = self.lifecycle.lock().unwrap();
        if guard.closed || ctx.is_done() {
            return false;
        }
        guard.current_session = Some(session);
        guard.state_epoch = guard.state_epoch.wrapping_add(1);
        drop(guard);
        self.state_cvar.notify_all();
        true
    }

    fn clear_current_session(&self, session: &Arc<dyn ClientSession>) {
        let mut guard = self.lifecycle.lock().unwrap();
        if guard
            .current_session
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            guard.current_session = None;
        }
        guard.state_epoch = guard.state_epoch.wrapping_add(1);
        drop(guard);
        self.state_cvar.notify_all();
    }

    fn set_terminal_error(&self, err: Error) {
        let mut guard = self.lifecycle.lock().unwrap();
        guard.terminal_error = Some(err);
        self.stop_data_reads_locked(&mut guard);
        guard.state_epoch = guard.state_epoch.wrapping_add(1);
        drop(guard);
        self.state_cvar.notify_all();
    }

    fn close_supervisor_readable_state(&self) {
        let mut guard = self.lifecycle.lock().unwrap();
        if !guard.closed && guard.terminal_error.is_none() {
            guard.closed = true;
            guard.current_session = None;
            self.stop_data_reads_locked(&mut guard);
        }
        guard.state_epoch = guard.state_epoch.wrapping_add(1);
        drop(guard);
        self.state_cvar.notify_all();
    }

    fn ready_session(&self) -> Option<Arc<dyn ClientSession>> {
        let guard = self.lifecycle.lock().unwrap();
        if guard.closed || guard.terminal_error.is_some() {
            return None;
        }
        let sess = guard.current_session.as_ref()?;
        if !sess.ready() {
            return None;
        }
        Some(Arc::clone(sess))
    }

    fn current_data_read_error(&self) -> Option<Error> {
        let guard = self.lifecycle.lock().unwrap();
        if let Some(ref term) = guard.terminal_error {
            return Some(term.clone());
        }
        if guard.closed {
            return Some(Error::sentinel(ErrorKind::ClientClosed));
        }
        None
    }

    fn run_supervisor(self: Arc<Self>, ctx: Context) {
        struct ReadableGuard(Arc<ClientInner>);
        impl Drop for ReadableGuard {
            fn drop(&mut self) {
                self.0.close_supervisor_readable_state();
            }
        }
        let _guard = ReadableGuard(Arc::clone(&self));

        let mut backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
        let mut first_session = true;
        let mut cursor = ClientConnectionCursor::default();

        loop {
            if ctx.is_done() || self.is_closed() {
                return;
            }
            if !self.wait_resumed(&ctx) {
                return;
            }
            let tunnel_cfg = self.tunnel.tunnel_configuration();
            if let Err(err) = self.authentication.acquire_session_credentials(
                &ctx,
                &self.options,
                Some(&tunnel_cfg),
                !first_session,
            ) {
                if ctx.is_done() || self.is_closed() {
                    return;
                }
                self.set_terminal_error(err);
                return;
            }

            let mut remote = self.remotes[cursor.remote_index].clone();
            remote.address_index = cursor.address_index;

            let session_res = self.new_client_session(!first_session, remote.clone());
            let mut session_opt: Option<Arc<dyn ClientSession>> = None;
            let mut err_opt: Option<Error> = match session_res {
                Ok(s) => {
                    session_opt = Some(s);
                    None
                }
                Err(e) => Some(e),
            };

            if err_opt.is_none()
                && let Some(ref s) = session_opt
                && let Err(init_err) = s.initialize(&ctx)
            {
                err_opt = Some(init_err);
            }

            let cancel_session_flag = Arc::new(AtomicBool::new(false));
            if err_opt.is_none() {
                let s = session_opt.as_ref().unwrap();
                let s_for_cancel = Arc::clone(s);
                let flag_for_cancel = Arc::clone(&cancel_session_flag);
                ctx.on_cancel(move || {
                    if !flag_for_cancel.load(Ordering::SeqCst) {
                        let _ = s_for_cancel.close();
                    }
                });
                if !self.set_current_session(&ctx, Arc::clone(s)) {
                    cancel_session_flag.store(true, Ordering::SeqCst);
                    let _ = s.close();
                    return;
                }
                if let Err(start_err) = s.start() {
                    err_opt = Some(start_err);
                }
            }

            if let Some(mut err) = err_opt {
                cancel_session_flag.store(true, Ordering::SeqCst);
                if let Some(ref s) = session_opt {
                    let _ = s.close();
                    self.clear_current_session(s);
                }
                if ctx.is_done() || self.is_closed() {
                    return;
                }
                if err.is(ErrorKind::ClientSuspended) || self.is_suspended() {
                    backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
                    continue;
                }
                match self.authentication.intercept_auth_challenge(&ctx, &err) {
                    Ok(true) => {
                        backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
                        continue;
                    }
                    Ok(false) => {}
                    Err(rep) => {
                        err = rep;
                    }
                }
                if classify_client_session_error(&err) == ClientSessionErrorClass::Terminal {
                    self.set_terminal_error(err);
                    return;
                }
                cursor =
                    next_connection_cursor(&self.options, self.remotes.len(), cursor, &err, false);
                backoff = apply_client_session_error_backoff(&err, backoff);
                if let Some(ref logger) = self.options.logger {
                    let msg = format!(
                        "session with {} over {} failed; retrying in {:?}: {}",
                        remote.address, remote.remote.protocol, backoff, err
                    );
                    if is_client_session_configuration_error(&err) {
                        logger.error(&ctx, &msg);
                    } else {
                        logger.debug(&ctx, &msg);
                    }
                }
                if ctx.sleep(backoff).is_err() {
                    return;
                }
                backoff = (backoff * 2).min(CLIENT_RECONNECT_MAXIMUM_BACKOFF);
                continue;
            }

            if let Some(ref logger) = self.options.logger {
                if first_session {
                    logger.info(
                        &ctx,
                        &format!(
                            "tunnel established to {} over {}",
                            remote.address, remote.remote.protocol
                        ),
                    );
                } else {
                    logger.info(
                        &ctx,
                        &format!(
                            "tunnel re-established to {} over {}",
                            remote.address, remote.remote.protocol
                        ),
                    );
                }
            }
            first_session = false;
            backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
            self.authentication.clear_previous_auth_failure();

            let session = session_opt.unwrap();
            if self.is_suspended() {
                session.fail(Error::sentinel(ErrorKind::ClientSuspended));
            }
            let session_err_opt = session.wait_done();
            cancel_session_flag.store(true, Ordering::SeqCst);
            let _ = session.close();
            self.clear_current_session(&session);

            if ctx.is_done() || self.is_closed() {
                return;
            }
            let Some(mut session_err) = session_err_opt else {
                if self.is_suspended() {
                    backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
                    continue;
                }
                return;
            };
            if session_err.is(ErrorKind::ClientSuspended) || self.is_suspended() {
                backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
                continue;
            }
            match self
                .authentication
                .intercept_auth_challenge(&ctx, &session_err)
            {
                Ok(true) => {
                    backoff = CLIENT_RECONNECT_INITIAL_BACKOFF;
                    continue;
                }
                Ok(false) => {}
                Err(rep) => {
                    session_err = rep;
                }
            }
            if classify_client_session_error(&session_err) == ClientSessionErrorClass::Terminal {
                self.set_terminal_error(session_err);
                return;
            }
            cursor = next_connection_cursor(
                &self.options,
                self.remotes.len(),
                cursor,
                &session_err,
                true,
            );
            backoff = apply_client_session_error_backoff(&session_err, backoff);
            if let Some(ref logger) = self.options.logger {
                let msg = format!(
                    "session with {} over {} ended; retrying in {:?}: {}",
                    remote.address, remote.remote.protocol, backoff, session_err
                );
                if is_client_session_configuration_error(&session_err) {
                    logger.error(&ctx, &msg);
                } else {
                    logger.debug(&ctx, &msg);
                }
            }
            if ctx.sleep(backoff).is_err() {
                return;
            }
            backoff = (backoff * 2).min(CLIENT_RECONNECT_MAXIMUM_BACKOFF);
        }
    }
}

/// OpenVPN client (`Client` in `client.go`).
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    pub fn new(mut options: ClientOptions) -> Result<Self> {
        let base_context = options.context.clone().unwrap_or_default();
        options.context = Some(base_context.clone());
        if options.incoming_packet_headroom.is_none() {
            options.incoming_packet_headroom = Some(Arc::new(|| 0));
        }
        let remotes = resolve_client_remotes(&options)?;
        if options.data_channel.fragment > 0 {
            for remote in &remotes {
                if remote.remote.protocol.starts_with("tcp") {
                    return Err(Error::extend(
                        ErrorKind::OptionNotSupported,
                        "fragment with tcp remote",
                    ));
                }
            }
        }
        let mode = validate_mode(&options.mode)?;
        if options.pull.route_no_pull && !options.pull.enabled {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "route_nopull without pull",
            ));
        }
        if mode == MODE_STATIC_KEY {
            if !options.static_key.is_set() {
                return Err(Error::sentinel(ErrorKind::MissingStaticKey));
            }
            if !options.timing.renegotiation_interval.is_zero() {
                return Err(Error::extend(
                    ErrorKind::OptionNotSupported,
                    "reneg_sec in static mode",
                ));
            }
            if options.pull.enabled {
                return Err(Error::extend(
                    ErrorKind::OptionNotSupported,
                    "pull in static mode",
                ));
            }
            if options.pull.route_no_pull {
                return Err(Error::extend(
                    ErrorKind::OptionNotSupported,
                    "route_nopull in static mode",
                ));
            }
            if !options.authentication.username.is_empty()
                || !options.authentication.password.is_empty()
                || !options.authentication.static_challenge.is_empty()
            {
                return Err(Error::extend(
                    ErrorKind::OptionNotSupported,
                    "username/password in static mode",
                ));
            }
        }

        let compression_settings = resolve_compression_settings(
            &options.data_channel.compression,
            &options.data_channel.compression_lzo,
        )?;
        let allow_compression_policy = resolve_effective_allow_compression_policy(
            &options.data_channel.allow_compression,
            compression_settings,
        )?;
        validate_implemented_client_options(&options)?;

        if options.data_channel.mss_fix == 0 && !options.data_channel.mss_fix_disabled {
            if options.data_channel.fragment > 0 {
                options.data_channel.mss_fix = options.data_channel.fragment;
                options.data_channel.mss_fix_mode = MSS_FIX_MODE_MTU.to_string();
            } else if options.data_channel.mtu == 0 || options.data_channel.mtu == 1500 {
                options.data_channel.mss_fix = DEFAULT_MSS_FIX;
                options.data_channel.mss_fix_mode = MSS_FIX_MODE_MTU.to_string();
            } else {
                options.data_channel.mss_fix = options.data_channel.mtu;
                options.data_channel.mss_fix_mode = MSS_FIX_MODE_FIXED.to_string();
            }
        }
        if mode == MODE_TLS {
            if options.timing.tls_timeout.is_zero() {
                options.timing.tls_timeout = TLS_HANDSHAKE_RETRY_INITIAL;
            }
            if options.timing.hand_window.is_zero() {
                options.timing.hand_window = TLS_HANDSHAKE_TOTAL_DURATION;
            }
            if options.timing.renegotiation_interval.is_zero()
                && !options.timing.renegotiation_disabled
            {
                options.timing.renegotiation_interval = DEFAULT_RENEGOTIATION_INTERVAL;
            }
        }

        let initial_framing = DataChannelFraming::new(
            compression_settings,
            options.data_channel.fragment,
            allow_compression_policy,
        )
        .map(Arc::new);
        let logger = options.logger.clone();
        let tunnel = ClientTunnelState::new(&options);

        let inner = Arc::new(ClientInner {
            options,
            base_context: base_context.clone(),
            mode,
            remotes,
            allow_compression_policy,
            compression: compression_settings,
            framing: RwLock::new(initial_framing),
            incoming_packet_drop_log: DroppedPacketLog::new(logger.clone(), base_context.clone()),
            outgoing_packet_drop_log: DroppedPacketLog::new(logger, base_context),
            incoming_data_packets: DataPacketQueue::with_capacity(DATA_PACKET_QUEUE_CAPACITY),
            dropped_incoming_data_packets: AtomicU64::new(0),
            authentication: ClientAuthenticationState::new(),
            tunnel,
            dispatcher: TunnelConfigurationDispatcher::new(),
            lifecycle: Mutex::new(LifecycleState {
                started: false,
                closed: false,
                state_epoch: 0,
                resume_epoch: 0,
                terminal_error: None,
                supervisor_cancel: None,
                supervisor_handle: None,
                current_session: None,
                data_read_stopped: false,
            }),
            state_cvar: Condvar::new(),
            resume_cvar: Condvar::new(),
            suspended: AtomicBool::new(false),
            close_once: AtomicBool::new(false),
            close_err: Mutex::new(None),
        });

        Ok(Self { inner })
    }

    pub fn start(&self) -> Result<()> {
        {
            let mut guard = self.inner.lifecycle.lock().unwrap();
            if guard.started {
                return Ok(());
            }
            if guard.closed {
                return Err(Error::sentinel(ErrorKind::ClientClosed));
            }
            self.inner.check_session_material()?;
            let (supervisor_ctx, cancel_supervisor) = self.inner.base_context.with_cancel();
            guard.supervisor_cancel = Some(cancel_supervisor);
            guard.started = true;
            drop(guard);

            self.inner.start_tunnel_configuration_dispatcher();
            let runner = Arc::clone(&self.inner);
            let handle = thread::spawn(move || runner.run_supervisor(supervisor_ctx));
            self.inner.lifecycle.lock().unwrap().supervisor_handle = Some(handle);
        }
        Ok(())
    }

    pub fn ready(&self) -> bool {
        self.inner.ready_session().is_some()
    }

    pub fn wait_ready(&self, ctx: &Context) -> Result<()> {
        let weak_inner = Arc::downgrade(&self.inner);
        ctx.on_cancel(move || {
            if let Some(strong) = weak_inner.upgrade() {
                let _g = strong.lifecycle.lock().unwrap();
                strong.state_cvar.notify_all();
            }
        });

        let mut guard = self.inner.lifecycle.lock().unwrap();
        loop {
            if let Some(ref term) = guard.terminal_error {
                return Err(term.clone());
            }
            if guard.closed {
                return Err(Error::sentinel(ErrorKind::ClientClosed));
            }
            if guard.current_session.as_ref().is_some_and(|s| s.ready()) {
                return Ok(());
            }
            if let Some(err) = ctx.err() {
                return Err(err);
            }
            if let Some(dl) = ctx.deadline() {
                let now = Instant::now();
                if now >= dl {
                    return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
                }
                let (next_g, _) = self.inner.state_cvar.wait_timeout(guard, dl - now).unwrap();
                guard = next_g;
            } else {
                guard = self.inner.state_cvar.wait(guard).unwrap();
            }
        }
    }

    pub fn suspend(&self) {
        let session = {
            let guard = self.inner.lifecycle.lock().unwrap();
            if self.inner.suspended.load(Ordering::SeqCst) || guard.closed {
                return;
            }
            self.inner.suspended.store(true, Ordering::SeqCst);
            guard.current_session.clone()
        };
        if let Some(sess) = session {
            sess.fail(Error::sentinel(ErrorKind::ClientSuspended));
        }
    }

    pub fn resume(&self) {
        if !self.inner.suspended.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self.inner.lifecycle.lock().unwrap();
        if !self.inner.suspended.swap(false, Ordering::SeqCst) {
            return;
        }
        guard.resume_epoch = guard.resume_epoch.wrapping_add(1);
        drop(guard);
        self.inner.resume_cvar.notify_all();
    }

    pub fn restart_session(&self) {
        let session = self.inner.lifecycle.lock().unwrap().current_session.clone();
        if let Some(sess) = session {
            sess.fail(Error::msg("session restart requested"));
        }
    }

    pub fn close(&self) -> Result<()> {
        if !self.inner.close_once.swap(true, Ordering::SeqCst) {
            let (supervisor_cancel, supervisor_handle, current_session) = {
                let mut guard = self.inner.lifecycle.lock().unwrap();
                guard.closed = true;
                self.inner.stop_data_reads_locked(&mut guard);
                guard.state_epoch = guard.state_epoch.wrapping_add(1);
                (
                    guard.supervisor_cancel.take(),
                    guard.supervisor_handle.take(),
                    guard.current_session.take(),
                )
            };
            self.inner.state_cvar.notify_all();
            self.inner.resume_cvar.notify_all();
            if let Some(cancel) = supervisor_cancel {
                cancel.cancel();
            }
            self.inner.authentication.close();
            self.inner.dispatcher.stop();
            if let Some(sess) = current_session {
                *self.inner.close_err.lock().unwrap() = sess.close().err();
            }
            if let Some(handle) = supervisor_handle
                && handle.thread().id() != thread::current().id()
            {
                let _ = handle.join();
            }
            self.inner.incoming_data_packets.close();
            self.inner.incoming_data_packets.drain(|_| {});
        }
        match self.inner.close_err.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn read_data_packet(&self, ctx: &Context) -> Result<Vec<u8>> {
        let buf = self.read_data_packet_buffer(ctx)?;
        Ok(buf.into_vec())
    }

    pub fn read_data_packets(&self, ctx: &Context) -> Result<Vec<PacketBuffer>> {
        self.read_data_packets_internal(ctx, 0)
    }

    pub fn read_data_packet_buffer(&self, ctx: &Context) -> Result<PacketBuffer> {
        let mut buffers = self.read_data_packets_internal(ctx, 1)?;
        Ok(buffers.remove(0))
    }

    fn read_data_packets_internal(
        &self,
        ctx: &Context,
        max_packets: usize,
    ) -> Result<Vec<PacketBuffer>> {
        if let Some(err) = self.inner.current_data_read_error() {
            return Err(err);
        }
        let weak_inner = Arc::downgrade(&self.inner);
        ctx.on_cancel(move || {
            if let Some(strong) = weak_inner.upgrade() {
                strong.incoming_data_packets.notify_waiters();
            }
        });

        loop {
            if let Some(err) = self.inner.current_data_read_error() {
                return Err(err);
            }
            let popped = self.inner.incoming_data_packets.pop(
                max_packets,
                None::<fn(&PacketBuffer, &PacketBuffer) -> bool>,
            );
            if !popped.is_empty() {
                return Ok(popped);
            }
            if let Some(err) = ctx.err() {
                return Err(err);
            }
            match self
                .inner
                .incoming_data_packets
                .wait_until(ctx.deadline(), || {
                    ctx.is_done() || self.inner.lifecycle.lock().unwrap().data_read_stopped
                }) {
                WaitOutcome::Ready => continue,
                WaitOutcome::Stopped => {
                    if let Some(err) = self.inner.current_data_read_error() {
                        return Err(err);
                    }
                    if let Some(err) = ctx.err() {
                        return Err(err);
                    }
                    return Err(Error::sentinel(ErrorKind::ClientClosed));
                }
                WaitOutcome::TimedOut => {
                    return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
                }
            }
        }
    }

    pub fn write_data_packet(&self, packet: &[u8]) -> Result<()> {
        self.write_data_packets(&[packet])
    }

    pub fn write_data_packets(&self, packets: &[&[u8]]) -> Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        let Some(session) = self.inner.ready_session() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };
        session.write_data_packets(packets)
    }

    pub fn write_data_packet_buffers(&self, packet_buffers: Vec<PacketBuffer>) -> Result<()> {
        if packet_buffers.is_empty() {
            return Ok(());
        }
        let Some(session) = self.inner.ready_session() else {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        };
        session.write_data_packet_buffers(packet_buffers)
    }

    pub fn dropped_incoming_data_packets(&self) -> u64 {
        self.inner
            .dropped_incoming_data_packets
            .load(Ordering::Relaxed)
    }

    pub fn tunnel_configuration(&self) -> TunnelConfiguration {
        self.inner.tunnel.tunnel_configuration()
    }

    pub fn pull_filter_rejection(&self) -> String {
        self.inner.tunnel.pull_filter_rejection()
    }

    pub fn compression_push_rejection(&self) -> String {
        self.inner.tunnel.compression_push_rejection()
    }

    pub fn pending_challenge(&self) -> Option<Challenge> {
        self.inner.authentication.pending_challenge()
    }

    pub fn challenge_updated(&self) -> ChallengeSignal {
        self.inner.authentication.challenge_updated()
    }

    pub fn complete_challenge(
        &self,
        challenge_id: &str,
        response: ChallengeResponse,
    ) -> Result<()> {
        self.inner
            .authentication
            .complete_challenge(challenge_id, response)
    }

    pub fn cancel_challenge(&self, challenge_id: &str) -> Result<()> {
        self.inner.authentication.cancel_challenge(challenge_id)
    }
}

pub fn new_client(options: ClientOptions) -> Result<Client> {
    Client::new(options)
}
