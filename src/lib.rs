pub mod auth;
pub mod buffer;
pub mod challenge;
pub mod cipher_negotiation;
pub mod client;
pub mod context;
pub mod control;
pub mod crypto;
pub mod data;
pub mod error;
pub mod framing;
pub mod ip_prefix;
pub mod keepalive;
pub mod mss;
pub mod net_io;
pub mod options;
pub mod proto;
pub mod server;
pub mod sing_compat;
pub mod tls_pki;
pub mod tunnel;

pub use buffer::PacketBuffer;
pub use challenge::ChallengeSignal;
pub use client::{Client, new_client};
pub use context::{CancelHandle, Context};
pub use error::{
    AuthChallengeError, AuthFailedAdvance, AuthFailedTemporaryError, AuthFailedTerminalError,
    AuthTokenAuthenticationFailedError, Crv1Challenge, Error, ErrorDetail, ErrorKind, Result,
    RouteMissError, ServerRestartError,
};
pub use ip_prefix::{IpPrefix, unmap_ip};
pub use net_io::{
    ConnectedUdpTransportConn, TcpTransportConn, TcpTransportListener, TransportConn,
    TransportListener, TransportPacketConn, UdpTransportPacketConn,
};
pub use options::*;
pub use server::{Server, new_server};

#[cfg(test)]
mod proto_unit_tests {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use crate::buffer::PacketBuffer;
    use crate::error::ErrorKind;
    use crate::net_io::TransportConn;
    use crate::proto::{
        FAST_RETRANSMISSION_ACK_THRESHOLD, INITIAL_RETRANSMISSION_TIMEOUT, IncomingReliableState,
        NegotiationState, Opcode, OutgoingReliableState, Packet, PacketConnection,
        RELIABLE_SEND_BUFFER_SIZE, SessionManager, StreamPacketConnection, next_key_id,
    };

    #[test]
    fn packet_roundtrip_control_ack_and_data_v2() {
        let mut ctrl = Packet::new(Opcode::CONTROL_V1, 3, b"hello-tls");
        ctrl.local_session_id = [1, 2, 3, 4, 5, 6, 7, 8];
        ctrl.remote_session_id = [8, 7, 6, 5, 4, 3, 2, 1];
        ctrl.acknowledgment_ids = vec![10, 11];
        ctrl.id = 42;
        let raw = ctrl.bytes().unwrap();
        let parsed = Packet::parse(&raw).unwrap();
        assert_eq!(parsed, ctrl);

        let mut data_v2 = Packet::new(Opcode::DATA_V2, 2, b"ciphertext");
        data_v2.peer_id = [0x01, 0x02, 0x03];
        let raw_d2 = data_v2.bytes().unwrap();
        let parsed_d2 = Packet::parse_view(&raw_d2).unwrap();
        assert_eq!(parsed_d2, data_v2);
    }

    #[test]
    fn reliable_window_rto_and_fast_retransmit() {
        let out = OutgoingReliableState::new();
        let sm = SessionManager::with_local_id([1; 8]);
        sm.set_remote_session_id([2; 8]);

        for _ in 0..RELIABLE_SEND_BUFFER_SIZE {
            let inserted = out
                .insert_outgoing_packet(4, |acks| {
                    let mut pkt = sm.new_control_packet(Opcode::CONTROL_V1, b"x")?;
                    pkt.acknowledgment_ids = acks;
                    Ok(pkt)
                })
                .unwrap();
            assert!(inserted.is_some());
        }
        // Full window returns None without spending PacketID
        let next_id_before = sm.next_local_control_packet_id();
        let overflow = out
            .insert_outgoing_packet(4, |_| sm.new_control_packet(Opcode::CONTROL_V1, b"y"))
            .unwrap();
        assert!(overflow.is_none());
        assert_eq!(sm.next_local_control_packet_id(), next_id_before);

        let t0 = Instant::now();
        let ready0 = out.packets_ready_to_send(t0);
        assert_eq!(ready0.len(), 6);
        assert!(
            out.packets_ready_to_send(t0 + Duration::from_secs(1))
                .is_empty()
        );

        // Fast retransmit packet 1 after 3 higher ACKs (2, 3, 4)
        let mut ack_pkt = Packet::new(Opcode::ACKNOWLEDGMENT_V1, 0, &[]);
        ack_pkt.acknowledgment_ids = vec![2, 3, 4];
        assert_eq!(FAST_RETRANSMISSION_ACK_THRESHOLD, 3);
        out.on_incoming_packet(&ack_pkt);

        let fast_ready = out.packets_ready_to_send(t0 + Duration::from_secs(1));
        assert_eq!(fast_ready.len(), 1);
        assert_eq!(fast_ready[0].id, 1);

        // RTO fires after 2s for remaining unacked packets (5, 6), while packet 1 remains fast-retransmit eligible
        let rto_ready = out.packets_ready_to_send(t0 + INITIAL_RETRANSMISSION_TIMEOUT);
        assert_eq!(
            rto_ready.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![1, 5, 6]
        );

        // Incoming reorder
        let inc = IncomingReliableState::new();
        let mut p2 = Packet::new(Opcode::CONTROL_V1, 0, b"b");
        p2.id = 2;
        let mut p1 = Packet::new(Opcode::CONTROL_V1, 0, b"a");
        p1.id = 1;
        assert!(inc.try_insert_incoming_packet(p2));
        assert!(inc.next_ordered_sequence().is_empty());
        assert!(inc.try_insert_incoming_packet(p1));
        let seq = inc.next_ordered_sequence();
        assert_eq!(seq.len(), 2);
        assert_eq!(seq[0].id, 1);
        assert_eq!(seq[1].id, 2);

        assert_eq!(next_key_id(0), 1);
        assert_eq!(next_key_id(7), 1);
        assert_eq!(sm.negotiation_state(), NegotiationState::Initial);
    }

    struct SplitAndTruncateMockConn {
        rx_chunks: Mutex<Vec<io::Result<Vec<u8>>>>,
        closed: AtomicBool,
        truncate_at: AtomicUsize,
    }

    impl TransportConn for SplitAndTruncateMockConn {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut chunks = self.rx_chunks.lock().unwrap();
            if chunks.is_empty() {
                return Ok(0);
            }
            match chunks.remove(0) {
                Ok(data) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    if n < data.len() {
                        chunks.insert(0, Ok(data[n..].to_vec()));
                    }
                    Ok(n)
                }
                Err(e) => Err(e),
            }
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            let trunc = self.truncate_at.load(Ordering::SeqCst);
            if trunc > 0 && buf.len() > trunc {
                return Ok(trunc);
            }
            Ok(buf.len())
        }

        fn set_read_deadline(&self, _deadline: Option<Instant>) -> io::Result<()> {
            Ok(())
        }

        fn close(&self) -> io::Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }

        fn remote_addr(&self) -> Option<SocketAddr> {
            None
        }
    }

    #[test]
    fn stream_split_read_and_truncated_write_closes_conn() {
        let mock = Arc::new(SplitAndTruncateMockConn {
            rx_chunks: Mutex::new(vec![
                Ok(vec![0x00]),
                Err(io::Error::new(io::ErrorKind::TimedOut, "split timeout")),
                Ok(vec![0x05, b'h', b'e']),
                Ok(vec![b'l', b'l', b'o']),
            ]),
            closed: AtomicBool::new(false),
            truncate_at: AtomicUsize::new(3),
        });
        let conn = StreamPacketConnection::new(mock.clone());
        let first_err = conn.read_packet().unwrap_err();
        assert!(first_err.is(ErrorKind::DeadlineExceeded));
        let recovered = conn.read_packet().unwrap();
        assert_eq!(recovered, b"hello");

        // Truncating mid-frame (wrote 3 bytes of a 7-byte frame) must close underlying connection!
        let pb = PacketBuffer::with_headroom(4, b"world");
        let err = conn.write_packet_buffers(vec![pb]).unwrap_err();
        assert!(err.is(ErrorKind::Io));
        assert!(mock.closed.load(Ordering::SeqCst));
    }
}
