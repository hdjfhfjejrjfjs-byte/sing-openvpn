use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::buffer::PacketBuffer;
use crate::error::{Error, ErrorKind, Result};
use crate::net_io::TransportConn;

const PACKET_CONNECTION_BATCH_SIZE: usize = 64;
const STREAM_PACKET_LENGTH_SIZE: usize = 2;
const STREAM_PACKET_READ_BUFFER_SIZE: usize = PacketBuffer::UDP_BUFFER_SIZE;
const STREAM_PACKET_MAX_EMPTY_READS: usize = 100;

/// Link packet framing abstraction over TCP streams (2-byte BE length prefix) or UDP datagrams (`proto/connection.go`).
pub trait PacketConnection: Send + Sync {
    fn read_packet(&self) -> Result<Vec<u8>>;
    fn read_packets(&self) -> Result<Vec<PacketBuffer>>;
    fn write_packet(&self, packet: &[u8]) -> Result<()>;
    fn write_packets(&self, packets: &[&[u8]]) -> Result<usize>;
    fn write_packet_buffers(&self, packet_buffers: Vec<PacketBuffer>) -> Result<usize>;
    fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()>;
    fn connection_oriented(&self) -> bool;
    fn close(&self) -> Result<()>;
    fn local_addr(&self) -> Option<SocketAddr>;
    fn remote_addr(&self) -> Option<SocketAddr>;
}

pub fn new_packet_connection(
    connection: Arc<dyn TransportConn>,
    protocol: &str,
) -> Result<Arc<dyn PacketConnection>> {
    if protocol.starts_with("tcp") {
        Ok(Arc::new(StreamPacketConnection::new(connection)))
    } else if protocol.starts_with("udp") {
        Ok(Arc::new(DatagramPacketConnection::new(connection)))
    } else {
        Err(Error::msg("unsupported protocol"))
    }
}

struct StreamReadState {
    read_buffer: Vec<u8>,
    read_start: usize,
    read_end: usize,
    read_err: Option<Error>,
}

/// TCP 2-byte big-endian length-framed `PacketConnection` (`streamPacketConnection` in `proto/connection.go`).
pub struct StreamPacketConnection {
    connection: Arc<dyn TransportConn>,
    vectorised_writes: bool,
    read_state: Mutex<StreamReadState>,
    write_access: Mutex<()>,
}

impl StreamPacketConnection {
    pub fn new(connection: Arc<dyn TransportConn>) -> Self {
        let vectorised_writes = connection.supports_vectored_writes();
        Self {
            connection,
            vectorised_writes,
            read_state: Mutex::new(StreamReadState {
                read_buffer: Vec::new(),
                read_start: 0,
                read_end: 0,
                read_err: None,
            }),
            write_access: Mutex::new(()),
        }
    }

    fn buffered_packet_locked(state: &mut StreamReadState) -> Result<Option<Vec<u8>>> {
        if state.read_end - state.read_start < STREAM_PACKET_LENGTH_SIZE {
            return Ok(None);
        }
        let len_bytes: [u8; 2] = state.read_buffer
            [state.read_start..state.read_start + STREAM_PACKET_LENGTH_SIZE]
            .try_into()
            .unwrap();
        let packet_length = u16::from_be_bytes(len_bytes) as usize;
        if packet_length == 0 {
            return Err(Error::sentinel(ErrorKind::BadEncapsulatedPacketLength));
        }
        let packet_end = state.read_start + STREAM_PACKET_LENGTH_SIZE + packet_length;
        if state.read_end < packet_end {
            return Ok(None);
        }
        let out =
            state.read_buffer[state.read_start + STREAM_PACKET_LENGTH_SIZE..packet_end].to_vec();
        state.read_start = packet_end;
        if state.read_start == state.read_end {
            state.read_start = 0;
            state.read_end = 0;
        }
        Ok(Some(out))
    }

    fn fill_locked(&self, state: &mut StreamReadState) -> usize {
        let pending_length = state.read_end - state.read_start;
        let mut required_capacity = STREAM_PACKET_READ_BUFFER_SIZE;
        if pending_length >= STREAM_PACKET_LENGTH_SIZE {
            let len_bytes: [u8; 2] = state.read_buffer
                [state.read_start..state.read_start + STREAM_PACKET_LENGTH_SIZE]
                .try_into()
                .unwrap();
            let needed = STREAM_PACKET_LENGTH_SIZE + (u16::from_be_bytes(len_bytes) as usize);
            if needed > required_capacity {
                required_capacity = needed;
            }
        }
        if state.read_buffer.len() < required_capacity {
            let mut grown = vec![0u8; required_capacity];
            if pending_length > 0 {
                grown[..pending_length]
                    .copy_from_slice(&state.read_buffer[state.read_start..state.read_end]);
            }
            state.read_buffer = grown;
            state.read_start = 0;
            state.read_end = pending_length;
        } else if state.read_start > 0 {
            state
                .read_buffer
                .copy_within(state.read_start..state.read_end, 0);
            state.read_start = 0;
            state.read_end = pending_length;
        }

        match self
            .connection
            .read(&mut state.read_buffer[state.read_end..])
        {
            Ok(0) => {
                state.read_err = Some(Error::from(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF",
                )));
                0
            }
            Ok(n) => {
                state.read_end += n;
                n
            }
            Err(e) => {
                state.read_err = Some(Error::from(e));
                0
            }
        }
    }

    fn read_packet_locked(&self, state: &mut StreamReadState) -> Result<Vec<u8>> {
        let mut empty_reads = 0usize;
        loop {
            if let Some(pkt) = Self::buffered_packet_locked(state)? {
                return Ok(pkt);
            }
            if let Some(err) = state.read_err.take() {
                return Err(err);
            }
            let read_bytes = self.fill_locked(state);
            if read_bytes > 0 || state.read_err.is_some() {
                empty_reads = 0;
                continue;
            }
            empty_reads += 1;
            if empty_reads >= STREAM_PACKET_MAX_EMPTY_READS {
                return Err(Error::from(io::Error::other(
                    "multiple Read calls return no data or error",
                )));
            }
        }
    }

    fn write_frames_locked(
        &self,
        frames: &[&[u8]],
        frame_lengths: &[usize],
        frame_packet_indexes: &[usize],
        packet_count: usize,
    ) -> (usize, Option<Error>) {
        let total_length: usize = frame_lengths.iter().sum();
        let write_result: io::Result<usize> = if !self.vectorised_writes && frames.len() > 1 {
            let mut batch = Vec::with_capacity(total_length);
            for frame in frames {
                batch.extend_from_slice(frame);
            }
            self.connection.write(&batch)
        } else if frames.len() == 1 {
            self.connection.write(frames[0])
        } else {
            let slices: Vec<IoSlice<'_>> = frames.iter().map(|f| IoSlice::new(f)).collect();
            self.connection.write_vectored(&slices)
        };

        let (written_bytes, mut write_err) = match write_result {
            Ok(n) if n < total_length => (
                n,
                Some(Error::from(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write",
                ))),
            ),
            Ok(n) => (n, None),
            Err(e) => (0, Some(Error::from(e))),
        };

        if write_err.is_none() {
            return (packet_count, None);
        }

        // Note: A custom TransportConn may report partial bytes written before failing if it returns Err,
        // or return Ok(partial) (< total_length) on a truncated write!
        let mut written_frames = 0usize;
        let mut framed_bytes = 0usize;
        for &frame_len in frame_lengths {
            if framed_bytes + frame_len > written_bytes {
                break;
            }
            framed_bytes += frame_len;
            written_frames += 1;
        }
        // If `write` returned an Err directly after writing partial bytes inside a custom TransportConn,
        // or returned short write inside a frame (`framed_bytes < written_bytes`), close immediately!
        if framed_bytes < written_bytes {
            let close_err = self.connection.close().err().map(Error::from);
            write_err = Error::combine([write_err, close_err]);
        }
        if written_frames == frame_lengths.len() {
            (packet_count, write_err)
        } else {
            (frame_packet_indexes[written_frames], write_err)
        }
    }
}

impl PacketConnection for StreamPacketConnection {
    fn read_packet(&self) -> Result<Vec<u8>> {
        let mut state = self.read_state.lock().unwrap();
        self.read_packet_locked(&mut state)
    }

    fn read_packets(&self) -> Result<Vec<PacketBuffer>> {
        let mut state = self.read_state.lock().unwrap();
        let first = self.read_packet_locked(&mut state)?;
        let mut out = Vec::with_capacity(PACKET_CONNECTION_BATCH_SIZE);
        out.push(PacketBuffer::from_vec(first));
        while out.len() < PACKET_CONNECTION_BATCH_SIZE {
            match Self::buffered_packet_locked(&mut state) {
                Ok(Some(pkt)) => out.push(PacketBuffer::from_vec(pkt)),
                Ok(None) => break,
                Err(err) => {
                    state.read_err = Some(err);
                    break;
                }
            }
        }
        Ok(out)
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.write_packets(&[packet]).map(|_| ())
    }

    fn write_packets(&self, packets: &[&[u8]]) -> Result<usize> {
        let _guard = self.write_access.lock().unwrap();
        let mut packet_count = packets.len();
        let mut validation_err: Option<Error> = None;
        for (i, pkt) in packets.iter().enumerate() {
            if pkt.len() > u16::MAX as usize {
                packet_count = i;
                validation_err = Some(Error::sentinel(ErrorKind::PacketTooLarge));
                break;
            }
        }
        if packet_count == 0 {
            return match validation_err {
                Some(err) => Err(err),
                None => Ok(0),
            };
        }
        let mut total_length = 0usize;
        let mut frame_count = 0usize;
        for pkt in &packets[..packet_count] {
            if pkt.is_empty() {
                continue;
            }
            total_length += STREAM_PACKET_LENGTH_SIZE + pkt.len();
            frame_count += 1;
        }
        if frame_count == 0 {
            return match validation_err {
                Some(err) => Err(err),
                None => Ok(packet_count),
            };
        }
        let mut batch = vec![0u8; total_length];
        let mut frame_lengths = Vec::with_capacity(frame_count);
        let mut frame_packet_indexes = Vec::with_capacity(frame_count);
        let mut offset = 0usize;
        for (i, pkt) in packets[..packet_count].iter().enumerate() {
            if pkt.is_empty() {
                continue;
            }
            batch[offset..offset + 2].copy_from_slice(&(pkt.len() as u16).to_be_bytes());
            offset += 2;
            batch[offset..offset + pkt.len()].copy_from_slice(pkt);
            offset += pkt.len();
            frame_lengths.push(STREAM_PACKET_LENGTH_SIZE + pkt.len());
            frame_packet_indexes.push(i);
        }
        let (written, write_err) = self.write_frames_locked(
            &[&batch],
            &frame_lengths,
            &frame_packet_indexes,
            packet_count,
        );
        if let Some(err) = write_err {
            return Err(err);
        }
        if let Some(err) = validation_err {
            return Err(err);
        }
        Ok(written)
    }

    fn write_packet_buffers(&self, mut packet_buffers: Vec<PacketBuffer>) -> Result<usize> {
        let _guard = self.write_access.lock().unwrap();
        let mut packet_count = packet_buffers.len();
        let mut validation_err: Option<Error> = None;
        for (i, pb) in packet_buffers.iter().enumerate() {
            if pb.len() > u16::MAX as usize {
                packet_count = i;
                validation_err = Some(Error::sentinel(ErrorKind::PacketTooLarge));
                break;
            }
        }
        if packet_count == 0 {
            return match validation_err {
                Some(err) => Err(err),
                None => Ok(0),
            };
        }
        packet_buffers.truncate(packet_count);
        let mut write_buffers = Vec::with_capacity(packet_count);
        let mut frame_lengths = Vec::with_capacity(packet_count);
        let mut frame_packet_indexes = Vec::with_capacity(packet_count);
        for (i, mut pb) in packet_buffers.into_iter().enumerate() {
            if pb.is_empty() {
                continue;
            }
            let pkt_len = pb.len();
            if pb.start() < STREAM_PACKET_LENGTH_SIZE {
                let mut grown = PacketBuffer::new_size(STREAM_PACKET_LENGTH_SIZE + pkt_len);
                grown.resize(STREAM_PACKET_LENGTH_SIZE, 0);
                grown.write_slice(pb.bytes());
                pb = grown;
            }
            pb.extend_header(STREAM_PACKET_LENGTH_SIZE)
                .copy_from_slice(&(pkt_len as u16).to_be_bytes());
            frame_lengths.push(STREAM_PACKET_LENGTH_SIZE + pkt_len);
            frame_packet_indexes.push(i);
            write_buffers.push(pb);
        }
        if write_buffers.is_empty() {
            return match validation_err {
                Some(err) => Err(err),
                None => Ok(packet_count),
            };
        }
        let frame_refs: Vec<&[u8]> = write_buffers.iter().map(PacketBuffer::bytes).collect();
        let (written, write_err) = self.write_frames_locked(
            &frame_refs,
            &frame_lengths,
            &frame_packet_indexes,
            packet_count,
        );
        if let Some(err) = write_err {
            return Err(err);
        }
        if let Some(err) = validation_err {
            return Err(err);
        }
        Ok(written)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
        self.connection.set_read_deadline(deadline)?;
        Ok(())
    }

    fn connection_oriented(&self) -> bool {
        true
    }

    fn close(&self) -> Result<()> {
        self.connection.close()?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.connection.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.connection.remote_addr()
    }
}

/// UDP datagram `PacketConnection` (`datagramPacketConnection` in `proto/connection.go`).
pub struct DatagramPacketConnection {
    connection: Arc<dyn TransportConn>,
    read_access: Mutex<()>,
}

impl DatagramPacketConnection {
    pub fn new(connection: Arc<dyn TransportConn>) -> Self {
        Self {
            connection,
            read_access: Mutex::new(()),
        }
    }
}

impl PacketConnection for DatagramPacketConnection {
    fn read_packet(&self) -> Result<Vec<u8>> {
        let _guard = self.read_access.lock().unwrap();
        let mut buf = vec![0u8; u16::MAX as usize];
        let n = self.connection.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_packets(&self) -> Result<Vec<PacketBuffer>> {
        let pkt = self.read_packet()?;
        Ok(vec![PacketBuffer::from_vec(pkt)])
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.write_packets(&[packet]).map(|_| ())
    }

    fn write_packets(&self, packets: &[&[u8]]) -> Result<usize> {
        let mut packet_count = packets.len();
        let mut validation_err: Option<Error> = None;
        for (i, pkt) in packets.iter().enumerate() {
            if pkt.len() > u16::MAX as usize {
                packet_count = i;
                validation_err = Some(Error::sentinel(ErrorKind::PacketTooLarge));
                break;
            }
        }
        if packet_count == 0 {
            return match validation_err {
                Some(err) => Err(err),
                None => Ok(0),
            };
        }
        for pkt in &packets[..packet_count] {
            self.connection.write(pkt)?;
        }
        if let Some(err) = validation_err {
            return Err(err);
        }
        Ok(packet_count)
    }

    fn write_packet_buffers(&self, mut packet_buffers: Vec<PacketBuffer>) -> Result<usize> {
        let mut packet_count = packet_buffers.len();
        let mut validation_err: Option<Error> = None;
        for (i, pb) in packet_buffers.iter().enumerate() {
            if pb.len() > u16::MAX as usize {
                packet_count = i;
                validation_err = Some(Error::sentinel(ErrorKind::PacketTooLarge));
                break;
            }
        }
        if packet_count == 0 {
            return match validation_err {
                Some(err) => Err(err),
                None => Ok(0),
            };
        }
        packet_buffers.truncate(packet_count);
        for pb in packet_buffers {
            self.connection.write(pb.bytes())?;
        }
        if let Some(err) = validation_err {
            return Err(err);
        }
        Ok(packet_count)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
        self.connection.set_read_deadline(deadline)?;
        Ok(())
    }

    fn connection_oriented(&self) -> bool {
        false
    }

    fn close(&self) -> Result<()> {
        self.connection.close()?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.connection.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.connection.remote_addr()
    }
}
