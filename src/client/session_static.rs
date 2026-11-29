use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::buffer::PacketBuffer;
use crate::client::ClientInner;
use crate::client::supervisor::{
    ClientSession, dial_client_remote, wrap_client_session_configuration_error,
};
use crate::context::Context;
use crate::crypto::{DataCodec, data_replay_window_parameters, new_static_key_data_codec};
use crate::error::{Error, ErrorKind, Result};
use crate::keepalive::{DataChannelMessageSender, receive_data_channel_message};
use crate::mss::openvpn_outer_transport_overhead;
use crate::net_io::net_closed_error;
use crate::options::validation::ResolvedClientRemote;
use crate::options::{TunnelConfigurationEventReason, data_transport_header_size};
use crate::proto::{
    NegotiationState, Opcode, PacketConnection, SessionManager, new_packet_connection,
};

struct StaticSessionState {
    session_context: Option<Context>,
    packet_connection: Option<Arc<dyn PacketConnection>>,
    ready: bool,
    closed: bool,
    messages: Option<Arc<DataChannelMessageSender>>,
    last_inbound_time: Option<Instant>,
    last_outbound_time: Option<Instant>,
}

pub struct StaticKeyClientSession {
    parent: Arc<ClientInner>,
    remote: ResolvedClientRemote,
    session_manager: Arc<SessionManager>,
    data_codec: Arc<dyn DataCodec>,
    state: Mutex<StaticSessionState>,
    write_access: Mutex<()>,
    done: (Mutex<(bool, Option<Error>)>, Condvar),
    close_once: AtomicBool,
    close_err: Mutex<Option<Error>>,
}

impl StaticKeyClientSession {
    pub fn new(parent: Arc<ClientInner>, remote: ResolvedClientRemote) -> Result<Arc<Self>> {
        let session_manager = Arc::new(SessionManager::new()?);
        let (replay_window_size, replay_window_time) = data_replay_window_parameters(
            parent.options.data_channel.replay_window,
            parent.options.data_channel.replay_window_time,
        );
        let codec = new_static_key_data_codec(
            &parent.options.static_key,
            parent.options.key_direction,
            &parent.options.data_channel.cipher,
            &parent.options.data_channel.auth,
            replay_window_size,
            replay_window_time,
        )
        .map_err(wrap_client_session_configuration_error)?;

        Ok(Arc::new(Self {
            parent,
            remote,
            session_manager,
            data_codec: codec,
            state: Mutex::new(StaticSessionState {
                session_context: None,
                packet_connection: None,
                ready: false,
                closed: false,
                messages: None,
                last_inbound_time: None,
                last_outbound_time: None,
            }),
            write_access: Mutex::new(()),
            done: (Mutex::new((false, None)), Condvar::new()),
            close_once: AtomicBool::new(false),
            close_err: Mutex::new(None),
        }))
    }

    fn set_ready(&self, ready: bool) {
        self.state.lock().unwrap().ready = ready;
        self.parent.signal_state_changed();
    }

    fn finish(&self, err: Option<Error>) {
        self.set_ready(false);
        let (lock, cvar) = &self.done;
        let mut guard = lock.lock().unwrap();
        if !guard.0 {
            guard.0 = true;
            guard.1 = err;
            drop(guard);
            cvar.notify_all();
        }
    }

    fn data_channel_messages(self: &Arc<Self>) -> Option<Arc<DataChannelMessageSender>> {
        let mut guard = self.state.lock().unwrap();
        if guard.closed {
            return None;
        }
        if let Some(ref sender) = guard.messages {
            return Some(Arc::clone(sender));
        }
        let weak_self = Arc::downgrade(self);
        let sender = DataChannelMessageSender::start(move |payload: &[u8]| {
            if let Some(strong) = weak_self.upgrade() {
                strong.write_data_packets(&[payload])
            } else {
                Err(Error::from(net_closed_error()))
            }
        });
        guard.messages = Some(Arc::clone(&sender));
        Some(sender)
    }

    fn check_keepalive(self: &Arc<Self>, now: Instant) -> Result<()> {
        let (last_in, last_out) = {
            let guard = self.state.lock().unwrap();
            (guard.last_inbound_time, guard.last_outbound_time)
        };
        let ping_restart = self.parent.options.timing.ping_restart;
        if !ping_restart.is_zero()
            && let Some(last_in) = last_in
            && now >= last_in + ping_restart
        {
            return Err(Error::sentinel(ErrorKind::PingRestartTimeout));
        }
        let ping_interval = self.parent.options.timing.ping_interval;
        if !ping_interval.is_zero()
            && let Some(last_out) = last_out
            && now >= last_out + ping_interval
            && let Some(messages) = self.data_channel_messages()
        {
            messages.send_ping();
        }
        Ok(())
    }

    fn read_loop(self: Arc<Self>) {
        let (session_ctx, packet_conn) = {
            let guard = self.state.lock().unwrap();
            match (
                guard.session_context.clone(),
                guard.packet_connection.clone(),
            ) {
                (Some(c), Some(p)) => (c, p),
                _ => {
                    self.finish(None);
                    return;
                }
            }
        };
        let transport_header_size = data_transport_header_size(&self.remote.remote.protocol);

        loop {
            if session_ctx.is_done() {
                self.finish(None);
                return;
            }
            if let Err(err) =
                packet_conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
            {
                self.finish(Some(err));
                return;
            }
            let read_res = packet_conn.read_packets();
            let (raw_packet_buffers, read_err) = match read_res {
                Ok(pkts) => (pkts, None),
                Err(e) => (Vec::new(), Some(e)),
            };

            let mut decoded_payloads: Vec<Vec<u8>> = Vec::with_capacity(raw_packet_buffers.len());
            let mut authenticated_packet_received = false;
            let mut session_err: Option<Error> = None;

            for raw_buf in raw_packet_buffers {
                match self.data_codec.decode(&[], raw_buf.bytes()) {
                    Ok((_, decoded_payload)) => {
                        authenticated_packet_received = true;
                        match self.parent.decode_incoming_data_framing(&decoded_payload) {
                            Ok(Some(framed_payload)) => {
                                if framed_payload.is_empty() {
                                    continue;
                                }
                                match receive_data_channel_message(&framed_payload, "") {
                                    Ok((consumed, _)) => {
                                        if consumed {
                                            continue;
                                        }
                                        decoded_payloads.push(framed_payload);
                                    }
                                    Err(msg_err) => {
                                        session_err = Some(msg_err);
                                        break;
                                    }
                                }
                            }
                            Ok(None) => continue,
                            Err(framing_err) => {
                                self.parent.log_incoming_packet_drop(&framing_err);
                                continue;
                            }
                        }
                    }
                    Err(decode_err) => {
                        self.parent.log_incoming_packet_drop(&decode_err);
                        if packet_conn.connection_oriented() {
                            session_err = Some(Error::extend(
                                ErrorKind::FatalDecryption,
                                decode_err.to_string(),
                            ));
                            break;
                        }
                    }
                }
            }

            if authenticated_packet_received {
                self.state.lock().unwrap().last_inbound_time = Some(Instant::now());
            }
            let outer_overhead = openvpn_outer_transport_overhead(
                &self.remote.remote.protocol,
                packet_conn.remote_addr(),
            );
            self.parent.handle_incoming_data_payloads(
                decoded_payloads,
                self.data_codec.as_ref(),
                transport_header_size,
                outer_overhead,
            );

            if let Some(err) = session_err {
                self.finish(Some(err));
                return;
            }
            if let Err(keepalive_err) = self.check_keepalive(Instant::now()) {
                self.finish(Some(keepalive_err));
                return;
            }
            if let Some(err) = read_err {
                if err.is_timeout() {
                    continue;
                }
                if err.is_closed() {
                    self.finish(None);
                    return;
                }
                self.finish(Some(err));
                return;
            }
        }
    }
}

impl ClientSession for Arc<StaticKeyClientSession> {
    fn initialize(&self, ctx: &Context) -> Result<()> {
        let (session_ctx, cancel_handle) = ctx.with_cancel();
        {
            let mut guard = self.state.lock().unwrap();
            if guard.closed {
                cancel_handle.cancel();
                return Err(Error::from(net_closed_error()));
            }
            guard.session_context = Some(session_ctx.clone());
        }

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

        {
            let mut guard = self.state.lock().unwrap();
            if guard.closed {
                drop(guard);
                let _ = packet_conn.close();
                cancel_handle.cancel();
                return Err(Error::from(net_closed_error()));
            }
            guard.packet_connection = Some(Arc::clone(&packet_conn));
        }

        if let Some(ctx_err) = session_ctx.err() {
            let _ = packet_conn.close();
            cancel_handle.cancel();
            return Err(ctx_err);
        }
        Ok(())
    }

    fn start(&self) -> Result<()> {
        let mut guard = self.state.lock().unwrap();
        if guard.packet_connection.is_none() || guard.session_context.is_none() {
            return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
        }
        if guard.closed {
            return Err(Error::from(net_closed_error()));
        }
        if let Some(err) = guard.session_context.as_ref().and_then(Context::err) {
            return Err(err);
        }
        self.session_manager
            .set_negotiation_state(NegotiationState::PreStart);
        self.session_manager
            .set_negotiation_state(NegotiationState::ControlReady);
        let now = Instant::now();
        guard.last_inbound_time = Some(now);
        guard.last_outbound_time = Some(now);
        guard.ready = true;
        drop(guard);

        let runner = Arc::clone(self);
        thread::spawn(move || runner.read_loop());
        self.parent
            .emit_tunnel_configuration_event(TunnelConfigurationEventReason::Initial);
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
        if packets.is_empty() {
            return Ok(());
        }
        let packet_conn = {
            let guard = self.state.lock().unwrap();
            if !guard.ready {
                return Err(Error::sentinel(ErrorKind::DataChannelNotReady));
            }
            guard
                .packet_connection
                .clone()
                .ok_or_else(|| Error::sentinel(ErrorKind::DataChannelNotReady))?
        };
        let filtered: Vec<&[u8]> = packets.iter().copied().filter(|p| !p.is_empty()).collect();
        if filtered.is_empty() {
            return Ok(());
        }

        let _write_guard = self.write_access.lock().unwrap();
        let transport_header_size = data_transport_header_size(&self.remote.remote.protocol);
        let outer_overhead = openvpn_outer_transport_overhead(
            &self.remote.remote.protocol,
            packet_conn.remote_addr(),
        );
        let prepared_payloads = self.parent.outgoing_data_payload_batches(
            &filtered,
            self.data_codec.as_ref(),
            transport_header_size,
            outer_overhead,
        );
        let prepared_count: usize = prepared_payloads.iter().map(Vec::len).sum();
        if prepared_count == 0 {
            return Ok(());
        }
        let packet_ids = self
            .session_manager
            .new_data_packet_ids(Opcode::DATA_V1, prepared_count)?;
        let mut raw_packets: Vec<Vec<u8>> = Vec::with_capacity(prepared_count);
        let mut pkt_idx = 0usize;
        let mut encode_err: Option<Error> = None;

        for group in &prepared_payloads {
            for outgoing_payload in group {
                let pid = packet_ids[pkt_idx];
                pkt_idx += 1;
                match self.data_codec.encode(pid, &[], outgoing_payload) {
                    Ok(encoded) => raw_packets.push(encoded),
                    Err(e) => {
                        encode_err = Some(e);
                        break;
                    }
                }
            }
            if encode_err.is_some() {
                break;
            }
        }

        let slices: Vec<&[u8]> = raw_packets.iter().map(Vec::as_slice).collect();
        let written = packet_conn.write_packets(&slices)?;
        if written > 0 {
            self.state.lock().unwrap().last_outbound_time = Some(Instant::now());
        }
        if let Some(err) = encode_err {
            return Err(err);
        }
        Ok(())
    }

    fn write_data_packet_buffers(&self, packet_buffers: Vec<PacketBuffer>) -> Result<()> {
        let slices: Vec<&[u8]> = packet_buffers.iter().map(PacketBuffer::bytes).collect();
        self.write_data_packets(&slices)
    }

    fn fail(&self, err: Error) {
        self.finish(Some(err));
        let _ = self.close();
    }

    fn close(&self) -> Result<()> {
        if !self.close_once.swap(true, Ordering::SeqCst) {
            let (session_ctx, packet_conn, messages) = {
                let mut guard = self.state.lock().unwrap();
                guard.closed = true;
                guard.ready = false;
                (
                    guard.session_context.clone(),
                    guard.packet_connection.clone(),
                    guard.messages.take(),
                )
            };
            if let Some(m) = messages {
                m.shutdown();
            }
            if let Some(ctx) = session_ctx {
                ctx.cancel();
            }
            if let Some(conn) = packet_conn {
                *self.close_err.lock().unwrap() = conn.close().err();
            }
        }
        match self.close_err.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn ready(&self) -> bool {
        self.state.lock().unwrap().ready
    }
}
