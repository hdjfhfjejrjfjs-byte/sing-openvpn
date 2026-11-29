pub mod ip_pool;
pub mod predecrypt;
pub mod resource_policy;
pub mod route_registry;
pub mod session;
pub mod static_mode;
pub mod tls;
pub mod udp_conn;

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use crate::buffer::PacketBuffer;
use crate::context::Context;
use crate::data::{DATA_PACKET_QUEUE_CAPACITY, DataPacketQueue, DroppedPacketLog, WaitOutcome};
use crate::error::{Error, ErrorKind, Result, RouteMissError};
use crate::ip_prefix::{IpPrefix, unmap_ip};
use crate::options::validation::{
    resolve_transport_protocol, validate_implemented_server_options, validate_mode,
};
use crate::options::{
    DEFAULT_MSS_FIX, DEFAULT_RENEGOTIATION_INTERVAL, MODE_TLS, MSS_FIX_MODE_FIXED,
    MSS_FIX_MODE_MTU, OutboundQueue, PeerIdentity, ServerDataBuffer, ServerDataPacket,
    ServerOptions, TLS_HANDSHAKE_TOTAL_DURATION,
};
use crate::server::ip_pool::IpPool;
use crate::server::route_registry::{PeerRouteRegistry, destination_from_ip_packet};
use crate::server::static_mode::StaticKeyServer;
use crate::server::tls::TlsServer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLifecycleState {
    Initial,
    Starting,
    Running,
    Closing,
    Closed,
}

struct ServerLifecycle {
    state: ServerLifecycleState,
    close_err: Option<Error>,
}

enum ServerBackend {
    Tls(Arc<TlsServer>),
    Static(Arc<StaticKeyServer>),
}

pub struct ServerInner {
    pub options: ServerOptions,
    pub base_context: Context,
    pub protocol: String,
    pub listen_network: String,
    pub routes: PeerRouteRegistry,
    ip_pool: RwLock<Option<Arc<IpPool>>>,
    incoming_packet_drop_log: DroppedPacketLog,
    incoming_data_packets: DataPacketQueue<ServerDataBuffer>,
    dropped_incoming_data_packets: AtomicU64,
    lifecycle: Mutex<ServerLifecycle>,
    close_cvar: Condvar,
    backend: RwLock<Option<ServerBackend>>,
}

impl ServerInner {
    pub fn incoming_packet_headroom(&self) -> usize {
        self.options
            .incoming_packet_headroom
            .as_ref()
            .map_or(0, |f| f())
    }

    pub fn ip_pool(&self) -> Option<Arc<IpPool>> {
        self.ip_pool.read().unwrap().clone()
    }

    pub fn log_incoming_packet_drop(&self, err: &Error) {
        self.incoming_packet_drop_log.log_error(err);
    }

    pub fn log_incoming_packet_drop_message(&self, msg: &str) {
        self.incoming_packet_drop_log.log_message(msg);
    }

    pub fn push_incoming_data_buffers(&self, packet_buffers: Vec<ServerDataBuffer>) {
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

    pub fn push_incoming_data_packets(&self, packets: Vec<ServerDataPacket>) {
        if packets.is_empty() {
            return;
        }
        let headroom = self.incoming_packet_headroom();
        let buffers: Vec<ServerDataBuffer> = packets
            .into_iter()
            .filter(|p| !p.peer_address.is_empty() && !p.payload.is_empty())
            .map(|p| ServerDataBuffer {
                peer_address: p.peer_address,
                buffer: PacketBuffer::with_headroom(headroom, &p.payload),
            })
            .collect();
        self.push_incoming_data_buffers(buffers);
    }

    fn prepare_server_data_plane(&self) -> Result<()> {
        if matches!(
            self.backend.read().unwrap().as_ref(),
            Some(ServerBackend::Static(_))
        ) {
            return Ok(());
        }
        let pool = IpPool::new(
            &self.options.tunnel.address_pools,
            &self.options.tunnel.topology,
        )?;
        if !pool.has_ipv4() && !pool.has_ipv6() {
            return Ok(());
        }
        if pool.has_ipv4()
            && let Some(prefix) = first_prefix_by_family(&self.options.tunnel.local_address, true)
            && let IpAddr::V4(v4) = prefix.addr()
        {
            pool.set_server_ipv4(v4)?;
        }
        if pool.has_ipv6()
            && let Some(prefix) = first_prefix_by_family(&self.options.tunnel.local_address, false)
            && let IpAddr::V6(v6) = prefix.addr()
        {
            pool.set_server_ipv6(v6)?;
        }
        *self.ip_pool.write().unwrap() = Some(Arc::new(pool));
        Ok(())
    }

    fn active_loop_context(&self) -> Result<Context> {
        let lc_state = self.lifecycle.lock().unwrap().state;
        match lc_state {
            ServerLifecycleState::Running => match self.backend.read().unwrap().as_ref() {
                Some(ServerBackend::Static(static_srv)) => static_srv.loop_context(),
                Some(ServerBackend::Tls(tls_srv)) => tls_srv.loop_context(),
                None => Err(Error::sentinel(ErrorKind::ServerClosed)),
            },
            ServerLifecycleState::Closing | ServerLifecycleState::Closed => {
                Err(Error::sentinel(ErrorKind::ServerClosed))
            }
            _ => Err(Error::sentinel(ErrorKind::DataChannelNotReady)),
        }
    }

    fn require_running(&self) -> Result<()> {
        let lc_state = self.lifecycle.lock().unwrap().state;
        match lc_state {
            ServerLifecycleState::Running => {
                if let Some(ServerBackend::Tls(ref tls_srv)) = *self.backend.read().unwrap()
                    && !tls_srv.is_running()
                {
                    return Err(Error::sentinel(ErrorKind::ServerClosed));
                }
                Ok(())
            }
            ServerLifecycleState::Closing | ServerLifecycleState::Closed => {
                Err(Error::sentinel(ErrorKind::ServerClosed))
            }
            _ => Err(Error::sentinel(ErrorKind::DataChannelNotReady)),
        }
    }

    fn new_outgoing_data_buffers(&self, packets: &[&[u8]]) -> Vec<PacketBuffer> {
        let (front_headroom, rear_headroom) = self.options.data_packet_headroom();
        packets
            .iter()
            .map(|pkt| PacketBuffer::with_front_and_rear(front_headroom, pkt, rear_headroom))
            .collect()
    }
}

fn first_prefix_by_family(prefixes: &[IpPrefix], ipv4: bool) -> Option<IpPrefix> {
    prefixes.iter().copied().find(|p| p.is_ipv4() == ipv4)
}

/// OpenVPN server (`Server` in `server.go`).
#[derive(Clone)]
pub struct Server {
    inner: Arc<ServerInner>,
}

impl Server {
    pub fn new(mut options: ServerOptions) -> Result<Self> {
        let base_context = options.context.clone().unwrap_or_default();
        options.context = Some(base_context.clone());
        if options.incoming_packet_headroom.is_none() {
            options.incoming_packet_headroom = Some(Arc::new(|| 0));
        }
        let (protocol, listen_network) = resolve_transport_protocol(&options.transport.protocol)?;
        if options.transport.listen_address.is_empty()
            && options.transport.listener.is_none()
            && options.transport.packet_conn.is_none()
        {
            return Err(Error::sentinel(ErrorKind::MissingListenAddress));
        }
        if options.new_outbound_queue.is_none() {
            return Err(Error::sentinel(ErrorKind::MissingOutboundQueue));
        }
        if options.transport.listen_address.is_empty() {
            if let Some(ref listener) = options.transport.listener {
                options.transport.listen_address =
                    listener.local_addr().map_err(Error::from)?.to_string();
            } else if let Some(ref packet_conn) = options.transport.packet_conn {
                options.transport.listen_address =
                    packet_conn.local_addr().map_err(Error::from)?.to_string();
            }
        }
        let mode = validate_mode(&options.mode)?;
        validate_implemented_server_options(&options)?;

        if options.data_channel.mss_fix == 0 && !options.data_channel.mss_fix_disabled {
            if options.data_channel.mtu == 0 || options.data_channel.mtu == 1500 {
                options.data_channel.mss_fix = DEFAULT_MSS_FIX;
                options.data_channel.mss_fix_mode = MSS_FIX_MODE_MTU.to_string();
            } else {
                options.data_channel.mss_fix = options.data_channel.mtu;
                options.data_channel.mss_fix_mode = MSS_FIX_MODE_FIXED.to_string();
            }
        }
        if mode == MODE_TLS {
            if options.timing.renegotiation_interval.is_zero()
                && !options.timing.renegotiation_disabled
            {
                options.timing.renegotiation_interval = DEFAULT_RENEGOTIATION_INTERVAL;
            }
            if options.timing.hand_window.is_zero() {
                options.timing.hand_window = TLS_HANDSHAKE_TOTAL_DURATION;
            }
        }

        let logger = options.logger.clone();
        let inner = Arc::new(ServerInner {
            options,
            base_context: base_context.clone(),
            protocol,
            listen_network,
            routes: PeerRouteRegistry::new(),
            ip_pool: RwLock::new(None),
            incoming_packet_drop_log: DroppedPacketLog::new(logger, base_context),
            incoming_data_packets: DataPacketQueue::with_capacity(DATA_PACKET_QUEUE_CAPACITY),
            dropped_incoming_data_packets: AtomicU64::new(0),
            lifecycle: Mutex::new(ServerLifecycle {
                state: ServerLifecycleState::Initial,
                close_err: None,
            }),
            close_cvar: Condvar::new(),
            backend: RwLock::new(None),
        });

        let backend = if mode == MODE_TLS {
            ServerBackend::Tls(TlsServer::new(Arc::clone(&inner))?)
        } else {
            ServerBackend::Static(StaticKeyServer::new(Arc::clone(&inner)))
        };
        *inner.backend.write().unwrap() = Some(backend);

        Ok(Self { inner })
    }

    pub fn start(&self) -> Result<()> {
        let mut guard = self.inner.lifecycle.lock().unwrap();
        match guard.state {
            ServerLifecycleState::Running | ServerLifecycleState::Starting => return Ok(()),
            ServerLifecycleState::Closing | ServerLifecycleState::Closed => {
                return Err(Error::sentinel(ErrorKind::ServerClosed));
            }
            ServerLifecycleState::Initial => {}
        }
        guard.state = ServerLifecycleState::Starting;
        if let Err(err) = self.inner.prepare_server_data_plane() {
            guard.state = ServerLifecycleState::Initial;
            return Err(err);
        }

        let start_res = match self.inner.backend.read().unwrap().as_ref() {
            Some(ServerBackend::Static(static_srv)) => static_srv.start(),
            Some(ServerBackend::Tls(tls_srv)) => tls_srv.start(),
            None => Err(Error::sentinel(ErrorKind::ServerClosed)),
        };
        if let Err(err) = start_res {
            guard.state = ServerLifecycleState::Initial;
            return Err(err);
        }
        guard.state = ServerLifecycleState::Running;
        Ok(())
    }

    pub fn close(&self) -> Result<()> {
        {
            let mut guard = self.inner.lifecycle.lock().unwrap();
            match guard.state {
                ServerLifecycleState::Closing => {
                    while guard.state != ServerLifecycleState::Closed {
                        guard = self.inner.close_cvar.wait(guard).unwrap();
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
                }
            }
        }

        let close_res = match self.inner.backend.read().unwrap().as_ref() {
            Some(ServerBackend::Static(static_srv)) => static_srv.close(),
            Some(ServerBackend::Tls(tls_srv)) => tls_srv.close(),
            None => Ok(()),
        };
        self.inner.incoming_data_packets.close();
        self.inner.incoming_data_packets.drain(|_| {});

        let mut guard = self.inner.lifecycle.lock().unwrap();
        guard.close_err = close_res.as_ref().err().cloned();
        guard.state = ServerLifecycleState::Closed;
        drop(guard);
        self.inner.close_cvar.notify_all();
        close_res
    }

    pub fn dropped_incoming_data_packets(&self) -> u64 {
        self.inner
            .dropped_incoming_data_packets
            .load(Ordering::Relaxed)
    }

    pub fn lookup_peer(&self, address: IpAddr) -> Option<PeerIdentity> {
        let route = self.inner.routes.lookup(unmap_ip(address))?;
        route.session_id?;
        route.identity
    }

    pub fn route_outbound(&self, packet: &[u8]) -> Option<Arc<dyn OutboundQueue>> {
        let destination = destination_from_ip_packet(packet)?;
        self.inner.routes.lookup(destination).map(|r| r.queue)
    }

    pub fn read_data_packet(&self, ctx: &Context) -> Result<ServerDataPacket> {
        let buf = self.read_data_packet_buffer(ctx)?;
        Ok(ServerDataPacket {
            peer_address: buf.peer_address,
            payload: buf.buffer.into_vec(),
        })
    }

    pub fn read_data_packets(&self, ctx: &Context) -> Result<Vec<ServerDataBuffer>> {
        self.read_data_packets_internal(ctx, 0)
    }

    pub fn read_data_packet_buffer(&self, ctx: &Context) -> Result<ServerDataBuffer> {
        let mut buffers = self.read_data_packets_internal(ctx, 1)?;
        Ok(buffers.remove(0))
    }

    fn read_data_packets_internal(
        &self,
        ctx: &Context,
        max_packets: usize,
    ) -> Result<Vec<ServerDataBuffer>> {
        let loop_ctx = self.inner.active_loop_context()?;
        let weak_for_ctx = Arc::downgrade(&self.inner);
        ctx.on_cancel(move || {
            if let Some(strong) = weak_for_ctx.upgrade() {
                strong.incoming_data_packets.notify_waiters();
            }
        });
        let weak_for_loop = Arc::downgrade(&self.inner);
        loop_ctx.on_cancel(move || {
            if let Some(strong) = weak_for_loop.upgrade() {
                strong.incoming_data_packets.notify_waiters();
            }
        });

        loop {
            if loop_ctx.is_done() {
                return Err(Error::sentinel(ErrorKind::ServerClosed));
            }
            let popped = self.inner.incoming_data_packets.pop(
                max_packets,
                None::<fn(&ServerDataBuffer, &ServerDataBuffer) -> bool>,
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
                .wait_until(ctx.deadline(), || ctx.is_done() || loop_ctx.is_done())
            {
                WaitOutcome::Ready => continue,
                WaitOutcome::Stopped => {
                    if loop_ctx.is_done() {
                        return Err(Error::sentinel(ErrorKind::ServerClosed));
                    }
                    if let Some(err) = ctx.err() {
                        return Err(err);
                    }
                    return Err(Error::sentinel(ErrorKind::ServerClosed));
                }
                WaitOutcome::TimedOut => {
                    return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
                }
            }
        }
    }

    pub fn write_data_packet(&self, peer_address: &str, packet: &[u8]) -> Result<()> {
        self.write_data_packets(peer_address, &[packet])
    }

    pub fn write_data_packets(&self, peer_address: &str, packets: &[&[u8]]) -> Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        self.inner.require_running()?;
        let queue = match self.inner.backend.read().unwrap().as_ref() {
            Some(ServerBackend::Static(static_srv)) => {
                static_srv.peer_outbound_queue(peer_address)?
            }
            Some(ServerBackend::Tls(tls_srv)) => tls_srv.peer_outbound_queue(peer_address)?,
            None => return Err(Error::sentinel(ErrorKind::ServerClosed)),
        };
        queue.write_buffers(self.inner.new_outgoing_data_buffers(packets));
        Ok(())
    }

    pub fn write_data_packet_by_destination(&self, packet: &[u8]) -> Result<()> {
        let mut route_misses = self.write_data_packets_by_destination(&[packet])?;
        if let Some(miss) = route_misses.drain(..).next() {
            return Err(Error::route_miss(miss.destination, miss.packet));
        }
        Ok(())
    }

    pub fn write_data_packets_by_destination(
        &self,
        packets: &[&[u8]],
    ) -> Result<Vec<RouteMissError>> {
        self.write_data_packet_buffers_by_destination(self.inner.new_outgoing_data_buffers(packets))
    }

    pub fn write_data_packet_buffers_by_destination(
        &self,
        packet_buffers: Vec<PacketBuffer>,
    ) -> Result<Vec<RouteMissError>> {
        if packet_buffers.is_empty() {
            return Ok(Vec::new());
        }
        self.inner.require_running()?;
        let slices: Vec<&[u8]> = packet_buffers.iter().map(PacketBuffer::bytes).collect();
        let lookups = self.inner.routes.lookup_packets(&slices);

        let mut route_misses: Vec<RouteMissError> = Vec::new();
        let mut invalid_err: Option<Error> = None;
        let mut current_queue: Option<Arc<dyn OutboundQueue>> = None;
        let mut current_batch: Vec<PacketBuffer> = Vec::with_capacity(packet_buffers.len());

        for (i, packet_buffer) in packet_buffers.into_iter().enumerate() {
            let lookup = &lookups[i];
            let Some(ref route) = lookup.route else {
                if let Some(dest) = lookup.destination {
                    route_misses.push(RouteMissError {
                        destination: dest,
                        packet: packet_buffer.bytes().to_vec(),
                    });
                } else {
                    invalid_err = Some(Error::sentinel(ErrorKind::InvalidIPPacket));
                }
                continue;
            };
            if let Some(ref cur_q) = current_queue
                && !Arc::ptr_eq(cur_q, &route.queue)
                && !current_batch.is_empty()
            {
                cur_q.write_buffers(std::mem::take(&mut current_batch));
            }
            current_queue = Some(Arc::clone(&route.queue));
            current_batch.push(packet_buffer);
        }

        if !current_batch.is_empty()
            && let Some(cur_q) = current_queue
        {
            cur_q.write_buffers(current_batch);
        }
        if let Some(err) = invalid_err {
            return Err(err);
        }
        Ok(route_misses)
    }
}

pub fn new_server(options: ServerOptions) -> Result<Server> {
    Server::new(options)
}
