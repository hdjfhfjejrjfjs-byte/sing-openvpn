use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::buffer::PacketBuffer;
use crate::client::Client;
use crate::context::{CancelHandle, Context};
use crate::error::{Error, ErrorKind, Result};
use crate::net_io::{
    TcpTransportListener, TransportConn, TransportListener, TransportPacketConn,
    UdpTransportPacketConn, net_closed_error,
};
use crate::options::{
    ClientDataChannelOptions, ClientOptions, ClientTimingOptions, ClientTransportOptions,
    ClientTunnelOptions, MODE_STATIC_KEY, OutboundQueue, Remote, ServerDataBuffer,
};
use crate::server::ServerInner;
use crate::server::route_registry::source_from_ip_packet;

struct StaticServerMutable {
    loop_context: Option<Context>,
    cancel_loop: Option<CancelHandle>,
    stream_listener: Option<Arc<dyn TransportListener>>,
    packet_link: Option<Arc<StaticServerPacketLink>>,
    client: Option<Client>,
    peer_address: String,
    outbound_queue: Option<Arc<dyn OutboundQueue>>,
    read_loop_handle: Option<JoinHandle<()>>,
}

pub struct StaticKeyServer {
    pub parent: Arc<ServerInner>,
    state: RwLock<StaticServerMutable>,
}

impl StaticKeyServer {
    pub fn new(parent: Arc<ServerInner>) -> Arc<Self> {
        Arc::new(Self {
            parent,
            state: RwLock::new(StaticServerMutable {
                loop_context: None,
                cancel_loop: None,
                stream_listener: None,
                packet_link: None,
                client: None,
                peer_address: String::new(),
                outbound_queue: None,
                read_loop_handle: None,
            }),
        })
    }

    pub fn loop_context(&self) -> Result<Context> {
        self.state
            .read()
            .unwrap()
            .loop_context
            .clone()
            .ok_or_else(|| Error::sentinel(ErrorKind::ServerClosed))
    }

    pub fn start(self: &Arc<Self>) -> Result<()> {
        let (loop_ctx, cancel_loop) = self.parent.base_context.with_cancel();
        let queue_factory = self
            .parent
            .options
            .new_outbound_queue
            .as_ref()
            .ok_or_else(|| Error::sentinel(ErrorKind::MissingOutboundQueue))?;
        let srv_for_write = Arc::clone(self);
        let outbound_queue = queue_factory(Arc::new(move |buffers: Vec<PacketBuffer>| {
            srv_for_write.write_queued_packets(buffers);
        }));

        {
            let mut st = self.state.write().unwrap();
            st.loop_context = Some(loop_ctx.clone());
            st.cancel_loop = Some(cancel_loop.clone());
            st.outbound_queue = Some(Arc::clone(&outbound_queue));
        }

        let remote = match self.prepare_transport() {
            Ok(r) => r,
            Err(err) => {
                cancel_loop.cancel();
                let _ = outbound_queue.close();
                return Err(err);
            }
        };

        let srv_for_dial = Arc::clone(self);
        let client_opts = ClientOptions {
            context: Some(loop_ctx.clone()),
            mode: MODE_STATIC_KEY.to_string(),
            transport: ClientTransportOptions {
                remotes: vec![remote],
                protocol: self.parent.protocol.clone(),
                dial_context: Some(Arc::new(move |ctx, net, addr| {
                    srv_for_dial.dial_context(ctx, net, addr)
                })),
                ..ClientTransportOptions::default()
            },
            data_channel: ClientDataChannelOptions {
                mtu: self.parent.options.data_channel.mtu,
                mss_fix: self.parent.options.data_channel.mss_fix,
                mss_fix_disabled: self.parent.options.data_channel.mss_fix_disabled,
                mss_fix_mode: self.parent.options.data_channel.mss_fix_mode.clone(),
                cipher: self.parent.options.data_channel.cipher.clone(),
                auth: self.parent.options.data_channel.auth.clone(),
                replay_window: self.parent.options.data_channel.replay_window,
                replay_window_time: self.parent.options.data_channel.replay_window_time,
                ..ClientDataChannelOptions::default()
            },
            tunnel: ClientTunnelOptions {
                dev_type: "tun".to_string(),
                topology: self.parent.options.tunnel.topology.clone(),
                local_address: self.parent.options.tunnel.local_address.clone(),
                vpn_gateway: self.parent.options.tunnel.vpn_gateway,
                vpn_gateway_ipv6: self.parent.options.tunnel.vpn_gateway_ipv6,
                ..ClientTunnelOptions::default()
            },
            timing: ClientTimingOptions {
                ping_interval: self.parent.options.timing.ping_interval,
                ping_restart: self.parent.options.timing.ping_restart,
                ..ClientTimingOptions::default()
            },
            static_key: self.parent.options.static_key.clone(),
            key_direction: self.parent.options.key_direction,
            incoming_packet_headroom: self.parent.options.incoming_packet_headroom.clone(),
            logger: self.parent.options.logger.clone(),
            ..ClientOptions::default()
        };

        let client = match Client::new(client_opts) {
            Ok(c) => c,
            Err(err) => {
                let _ = self.close_transport();
                cancel_loop.cancel();
                let _ = outbound_queue.close();
                return Err(err);
            }
        };

        self.state.write().unwrap().client = Some(client.clone());
        if let Err(err) = client.start() {
            let _ = self.close_transport();
            cancel_loop.cancel();
            let _ = client.close();
            let _ = outbound_queue.close();
            return Err(err);
        }

        let srv_reader = Arc::clone(self);
        let handle = thread::spawn(move || srv_reader.read_loop(client, loop_ctx));
        self.state.write().unwrap().read_loop_handle = Some(handle);
        Ok(())
    }

    fn prepare_transport(&self) -> Result<Remote> {
        if self.parent.protocol.starts_with("tcp") {
            let listener: Arc<dyn TransportListener> =
                if let Some(ref l) = self.parent.options.transport.listener {
                    Arc::clone(l)
                } else {
                    Arc::new(
                        TcpTransportListener::bind(&self.parent.options.transport.listen_address)
                            .map_err(Error::from)?,
                    )
                };
            let local_addr = listener.local_addr().map_err(Error::from)?;
            self.state.write().unwrap().stream_listener = Some(listener);
            let (host, port) = split_static_server_socket_addr(local_addr)?;
            return Ok(Remote {
                host,
                port,
                protocol: self.parent.protocol.clone(),
            });
        }

        if self.parent.options.transport.remote_address.is_empty() {
            return Err(Error::msg(
                "static_key UDP server requires Transport.RemoteAddress",
            ));
        }
        let remote_addr = resolve_udp_socket_addr(
            &self.parent.listen_network,
            &self.parent.options.transport.remote_address,
        )?;
        let packet_listener: Arc<dyn TransportPacketConn> =
            if let Some(ref pc) = self.parent.options.transport.packet_conn {
                Arc::clone(pc)
            } else {
                Arc::new(
                    UdpTransportPacketConn::bind(&self.parent.options.transport.listen_address)
                        .map_err(Error::from)?,
                )
            };
        let packet_link = StaticServerPacketLink::new(packet_listener, remote_addr);
        self.state.write().unwrap().packet_link = Some(packet_link);
        self.set_peer_address(remote_addr.to_string());
        let (host, port) = split_static_server_socket_addr(remote_addr)?;
        Ok(Remote {
            host,
            port,
            protocol: self.parent.protocol.clone(),
        })
    }

    fn dial_context(
        &self,
        ctx: &Context,
        _network: &str,
        _address: &str,
    ) -> Result<Arc<dyn TransportConn>> {
        let (stream_listener, packet_link) = {
            let st = self.state.read().unwrap();
            (st.stream_listener.clone(), st.packet_link.clone())
        };
        if self.parent.protocol.starts_with("tcp") {
            let Some(listener) = stream_listener else {
                return Err(Error::from(net_closed_error()));
            };
            ctx.check()?;
            let (conn, peer_addr) = listener.accept().map_err(Error::from)?;
            self.set_peer_address(peer_addr.to_string());
            return Ok(conn);
        }
        let Some(link) = packet_link else {
            return Err(Error::from(net_closed_error()));
        };
        Ok(link.new_session())
    }

    fn write_queued_packets(&self, buffers: Vec<PacketBuffer>) {
        let client_opt = self.state.read().unwrap().client.clone();
        if let Some(client) = client_opt {
            let _ = client.write_data_packet_buffers(buffers);
        }
    }

    fn set_peer_address(&self, peer_address: String) {
        let queue_opt = {
            let mut st = self.state.write().unwrap();
            st.peer_address = peer_address;
            st.outbound_queue.clone()
        };
        if let Some(queue) = queue_opt {
            if let Some(gw4) = self.parent.options.tunnel.vpn_gateway {
                self.parent
                    .routes
                    .register(gw4, None, Arc::clone(&queue), None);
            }
            if let Some(gw6) = self.parent.options.tunnel.vpn_gateway_ipv6 {
                self.parent.routes.register(gw6, None, queue, None);
            }
        }
    }

    fn current_peer_address(&self) -> String {
        self.state.read().unwrap().peer_address.clone()
    }

    fn valid_source(&self, packet: &[u8]) -> bool {
        let Some(source) = source_from_ip_packet(packet) else {
            return false;
        };
        match source {
            IpAddr::V4(_) => self.parent.options.tunnel.vpn_gateway == Some(source),
            IpAddr::V6(_) => self.parent.options.tunnel.vpn_gateway_ipv6 == Some(source),
        }
    }

    fn read_loop(&self, client: Client, loop_ctx: Context) {
        while let Ok(packet_buf) = client.read_data_packet_buffer(&loop_ctx) {
            let peer_address = self.current_peer_address();
            if peer_address.is_empty() || !self.valid_source(packet_buf.bytes()) {
                continue;
            }
            self.parent
                .push_incoming_data_buffers(vec![ServerDataBuffer {
                    peer_address,
                    buffer: packet_buf,
                }]);
        }
    }

    pub fn peer_outbound_queue(&self, peer_address: &str) -> Result<Arc<dyn OutboundQueue>> {
        if peer_address.is_empty() || peer_address != self.current_peer_address() {
            return Err(Error::sentinel(ErrorKind::PeerNotFound));
        }
        self.state
            .read()
            .unwrap()
            .outbound_queue
            .clone()
            .ok_or_else(|| Error::sentinel(ErrorKind::DataChannelNotReady))
    }

    fn close_transport(&self) -> Option<Error> {
        let (stream_listener, packet_link) = {
            let mut st = self.state.write().unwrap();
            (st.stream_listener.take(), st.packet_link.take())
        };
        let s_err = stream_listener.and_then(|l| l.close().map_err(Error::from).err());
        let p_err = packet_link.and_then(|l| l.close().err());
        Error::combine([s_err, p_err])
    }

    pub fn close(&self) -> Result<()> {
        let (cancel_loop, client_opt, queue_opt, read_handle) = {
            let mut st = self.state.write().unwrap();
            (
                st.cancel_loop.take(),
                st.client.take(),
                st.outbound_queue.take(),
                st.read_loop_handle.take(),
            )
        };
        if let Some(cancel) = cancel_loop {
            cancel.cancel();
        }
        let t_err = self.close_transport();
        let c_err = client_opt.and_then(|c| c.close().err());
        let q_err = queue_opt.and_then(|q| q.close().err());
        if let Some(handle) = read_handle
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
        match Error::combine([t_err, c_err, q_err]) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn split_static_server_socket_addr(addr: SocketAddr) -> Result<(String, u16)> {
    let port = addr.port();
    if port == 0 {
        return Err(Error::msg("invalid static_key peer port"));
    }
    let ip = addr.ip();
    let host = if ip.is_unspecified() {
        if ip.is_ipv4() {
            "127.0.0.1".to_string()
        } else {
            "::1".to_string()
        }
    } else {
        ip.to_string()
    };
    Ok((host, port))
}

fn resolve_udp_socket_addr(network: &str, address: &str) -> Result<SocketAddr> {
    let want_v4 = network.ends_with('4');
    let want_v6 = network.ends_with('6');
    let mut resolved = address
        .to_socket_addrs()
        .map_err(Error::from)?
        .filter(|sa| {
            if want_v4 {
                sa.is_ipv4()
            } else if want_v6 {
                sa.is_ipv6()
            } else {
                true
            }
        });
    resolved.next().ok_or_else(|| {
        Error::from(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("unable to resolve static_key remote address: {}", address),
        ))
    })
}

struct StaticServerPacketLink {
    listener: Arc<dyn TransportPacketConn>,
    remote_address: SocketAddr,
    read_access: Mutex<()>,
    write_access: Mutex<()>,
    active_reader: Mutex<Option<usize>>,
    close_once: AtomicBool,
    close_err: Mutex<Option<Error>>,
}

impl StaticServerPacketLink {
    fn new(listener: Arc<dyn TransportPacketConn>, remote_address: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            listener,
            remote_address,
            read_access: Mutex::new(()),
            write_access: Mutex::new(()),
            active_reader: Mutex::new(None),
            close_once: AtomicBool::new(false),
            close_err: Mutex::new(None),
        })
    }

    fn new_session(self: &Arc<Self>) -> Arc<StaticServerPacketConnection> {
        Arc::new(StaticServerPacketConnection {
            link: Arc::clone(self),
            read_deadline: Mutex::new(None),
            closed: AtomicBool::new(false),
        })
    }

    fn close(&self) -> Result<()> {
        if !self.close_once.swap(true, Ordering::SeqCst) {
            *self.close_err.lock().unwrap() = self.listener.close().map_err(Error::from).err();
        }
        match self.close_err.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn read_from(
        &self,
        session: &StaticServerPacketConnection,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        let _read_guard = self.read_access.lock().unwrap();
        if session.closed.load(Ordering::SeqCst) {
            return Err(net_closed_error());
        }
        let session_id = session as *const StaticServerPacketConnection as usize;
        let deadline_res = {
            let mut active = self.active_reader.lock().unwrap();
            *active = Some(session_id);
            let dl = *session.read_deadline.lock().unwrap();
            self.listener.set_read_deadline(dl)
        };
        if let Err(err) = deadline_res {
            self.finish_read(session_id);
            return Err(err);
        }
        let res = self.listener.read_from(buf);
        self.finish_read(session_id);
        res
    }

    fn finish_read(&self, session_id: usize) {
        let mut active = self.active_reader.lock().unwrap();
        if *active == Some(session_id) {
            *active = None;
        }
    }

    fn set_read_deadline(
        &self,
        session: &StaticServerPacketConnection,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let active = self.active_reader.lock().unwrap();
        *session.read_deadline.lock().unwrap() = deadline;
        let session_id = session as *const StaticServerPacketConnection as usize;
        if *active == Some(session_id) {
            self.listener.set_read_deadline(deadline)?;
        }
        Ok(())
    }

    fn interrupt_read(&self, session: &StaticServerPacketConnection) {
        let active = self.active_reader.lock().unwrap();
        let session_id = session as *const StaticServerPacketConnection as usize;
        if *active == Some(session_id) {
            let _ = self.listener.set_read_deadline(Some(Instant::now()));
        }
    }

    fn write_to(&self, buf: &[u8]) -> io::Result<usize> {
        let _write_guard = self.write_access.lock().unwrap();
        self.listener.write_to(buf, self.remote_address)
    }
}

struct StaticServerPacketConnection {
    link: Arc<StaticServerPacketLink>,
    read_deadline: Mutex<Option<Instant>>,
    closed: AtomicBool,
}

impl TransportConn for StaticServerPacketConnection {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(net_closed_error());
            }
            if let Some(dl) = *self.read_deadline.lock().unwrap()
                && Instant::now() >= dl
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
            }
            match self.link.read_from(self, buf) {
                Ok((n, source)) => {
                    if source != self.link.remote_address {
                        continue;
                    }
                    return Ok(n);
                }
                Err(err) => {
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(net_closed_error());
        }
        self.link.write_to(buf)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.link.set_read_deadline(self, deadline)
    }

    fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.link.interrupt_read(self);
        }
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.link.listener.local_addr().ok()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.link.remote_address)
    }
}
