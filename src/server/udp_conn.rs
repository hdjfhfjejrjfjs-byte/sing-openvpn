use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use crate::buffer::PacketBuffer;
use crate::data::queue::{DATA_PACKET_BATCH_SIZE, DataPacketQueue, WaitOutcome};
use crate::error::{Error, Result};
use crate::net_io::{TransportPacketConn, net_closed_error};
use crate::proto::PacketConnection;

/// Serialized writer over the shared server `TransportPacketConn` (`udpPacketWriter` in `udp_peer_conn.go`).
pub struct UdpPacketWriter {
    pub listener: Arc<dyn TransportPacketConn>,
    pub write_access: Mutex<()>,
}

impl UdpPacketWriter {
    pub fn new(listener: Arc<dyn TransportPacketConn>) -> Arc<Self> {
        Arc::new(Self {
            listener,
            write_access: Mutex::new(()),
        })
    }

    pub fn write_packets(
        &self,
        peer: &UdpPeerPacketConnection,
        packets: &[&[u8]],
    ) -> Result<usize> {
        let _guard = self.write_access.lock().unwrap();
        let Some(remote_addr) = peer.remote_addr() else {
            return Err(Error::from(net_closed_error()));
        };
        for (i, pkt) in packets.iter().enumerate() {
            if let Err(e) = self.listener.write_to(pkt, remote_addr) {
                if i == 0 {
                    return Err(Error::from(e));
                }
                return Err(Error::from(e));
            }
        }
        Ok(packets.len())
    }

    pub fn write_packet_buffers(
        &self,
        peer: &UdpPeerPacketConnection,
        packet_buffers: Vec<PacketBuffer>,
    ) -> Result<usize> {
        let _guard = self.write_access.lock().unwrap();
        let Some(remote_addr) = peer.remote_addr() else {
            return Err(Error::from(net_closed_error()));
        };
        let count = packet_buffers.len();
        for pb in packet_buffers {
            self.listener.write_to(pb.bytes(), remote_addr)?;
        }
        Ok(count)
    }

    pub fn write_packet_to(&self, packet: &[u8], remote_address: SocketAddr) -> Result<()> {
        let _guard = self.write_access.lock().unwrap();
        self.listener.write_to(packet, remote_address)?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct UdpPeerPacket {
    pub buffer: PacketBuffer,
    pub remote_address: SocketAddr,
}

struct RemoteAddrState {
    remote_address: Option<SocketAddr>,
    read_address: Option<SocketAddr>,
}

/// Virtual per-peer `PacketConnection` multiplexed over a shared UDP server socket (`udp_peer_conn.go`).
pub struct UdpPeerPacketConnection {
    pub writer: Arc<UdpPacketWriter>,
    local_address: Option<SocketAddr>,
    remote_state: RwLock<RemoteAddrState>,
    read_access: Mutex<()>,
    incoming_access: Mutex<()>,
    incoming_packets: DataPacketQueue<UdpPeerPacket>,
    closed: AtomicBool,
    read_deadline: Mutex<Option<Instant>>,
}

impl UdpPeerPacketConnection {
    pub fn new(
        writer: Arc<UdpPacketWriter>,
        local_address: Option<SocketAddr>,
        remote_address: SocketAddr,
    ) -> Arc<Self> {
        Arc::new(Self {
            writer,
            local_address,
            remote_state: RwLock::new(RemoteAddrState {
                remote_address: Some(remote_address),
                read_address: None,
            }),
            read_access: Mutex::new(()),
            incoming_access: Mutex::new(()),
            incoming_packets: DataPacketQueue::with_capacity(256),
            closed: AtomicBool::new(false),
            read_deadline: Mutex::new(None),
        })
    }

    pub fn push_packets(&self, packets: Vec<UdpPeerPacket>) -> u64 {
        if packets.is_empty() {
            return 0;
        }
        let _guard = self.incoming_access.lock().unwrap();
        if self.closed.load(Ordering::SeqCst) {
            return packets.len() as u64;
        }
        self.incoming_packets.push_batch_drop_new(packets, |_| {})
    }

    pub fn float_candidate_address(&self) -> Option<SocketAddr> {
        let state = self.remote_state.read().unwrap();
        let read_addr = state.read_address?;
        if Some(read_addr) == state.remote_address {
            None
        } else {
            Some(read_addr)
        }
    }

    pub fn set_remote_address(&self, remote_address: SocketAddr) {
        self.remote_state.write().unwrap().remote_address = Some(remote_address);
    }

    fn set_read_address(&self, remote_address: SocketAddr) {
        self.remote_state.write().unwrap().read_address = Some(remote_address);
    }

    fn wait_incoming_packets(&self, max_packets: usize) -> Result<Vec<UdpPeerPacket>> {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(Error::from(net_closed_error()));
            }
            let deadline = *self.read_deadline.lock().unwrap();
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Err(Error::from(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "i/o timeout",
                )));
            }
            let popped = self.incoming_packets.pop(
                max_packets,
                Some(|first: &UdpPeerPacket, candidate: &UdpPeerPacket| {
                    first.remote_address == candidate.remote_address
                }),
            );
            if !popped.is_empty() {
                return Ok(popped);
            }
            match self
                .incoming_packets
                .wait_until(deadline, || self.closed.load(Ordering::SeqCst))
            {
                WaitOutcome::Ready => continue,
                WaitOutcome::Stopped => return Err(Error::from(net_closed_error())),
                WaitOutcome::TimedOut => {
                    return Err(Error::from(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "i/o timeout",
                    )));
                }
            }
        }
    }
}

impl PacketConnection for UdpPeerPacketConnection {
    fn read_packet(&self) -> Result<Vec<u8>> {
        let _guard = self.read_access.lock().unwrap();
        let mut packets = self.wait_incoming_packets(1)?;
        let pkt = packets.remove(0);
        self.set_read_address(pkt.remote_address);
        Ok(pkt.buffer.into_vec())
    }

    fn read_packets(&self) -> Result<Vec<PacketBuffer>> {
        let _guard = self.read_access.lock().unwrap();
        let packets = self.wait_incoming_packets(DATA_PACKET_BATCH_SIZE)?;
        self.set_read_address(packets[0].remote_address);
        Ok(packets.into_iter().map(|p| p.buffer).collect())
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.writer.write_packets(self, &[packet]).map(|_| ())
    }

    fn write_packets(&self, packets: &[&[u8]]) -> Result<usize> {
        self.writer.write_packets(self, packets)
    }

    fn write_packet_buffers(&self, packet_buffers: Vec<PacketBuffer>) -> Result<usize> {
        self.writer.write_packet_buffers(self, packet_buffers)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
        *self.read_deadline.lock().unwrap() = deadline;
        self.incoming_packets.notify_waiters();
        Ok(())
    }

    fn connection_oriented(&self) -> bool {
        false
    }

    fn close(&self) -> Result<()> {
        let _guard = self.incoming_access.lock().unwrap();
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.incoming_packets.close();
            self.incoming_packets.drain(|_| {});
        }
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_address
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_state.read().unwrap().remote_address
    }
}
