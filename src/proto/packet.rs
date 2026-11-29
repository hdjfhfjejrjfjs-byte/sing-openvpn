use std::fmt;

use crate::error::{Error, ErrorKind, Result};

pub const SESSION_ID_LENGTH: usize = 8;
pub const PACKET_ID_LENGTH: usize = 4;

pub type SessionID = [u8; SESSION_ID_LENGTH];
pub type PacketID = u32;
pub type PeerID = [u8; 3];

/// OpenVPN wire packet opcode (`proto/packet.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Opcode(pub u8);

impl Opcode {
    pub const CONTROL_HARD_RESET_CLIENT_V1: Opcode = Opcode(1);
    pub const CONTROL_HARD_RESET_SERVER_V1: Opcode = Opcode(2);
    pub const CONTROL_SOFT_RESET_V1: Opcode = Opcode(3);
    pub const CONTROL_V1: Opcode = Opcode(4);
    pub const ACKNOWLEDGMENT_V1: Opcode = Opcode(5);
    pub const DATA_V1: Opcode = Opcode(6);
    pub const CONTROL_HARD_RESET_CLIENT_V2: Opcode = Opcode(7);
    pub const CONTROL_HARD_RESET_SERVER_V2: Opcode = Opcode(8);
    pub const DATA_V2: Opcode = Opcode(9);
    pub const CONTROL_HARD_RESET_CLIENT_V3: Opcode = Opcode(10);
    pub const CONTROL_WKC_V1: Opcode = Opcode(11);

    pub const fn from_u8(val: u8) -> Self {
        Self(val)
    }

    pub const fn as_u8(self) -> u8 {
        self.0
    }

    pub const fn is_control(self) -> bool {
        matches!(
            self,
            Self::CONTROL_HARD_RESET_CLIENT_V1
                | Self::CONTROL_HARD_RESET_SERVER_V1
                | Self::CONTROL_SOFT_RESET_V1
                | Self::CONTROL_V1
                | Self::CONTROL_HARD_RESET_CLIENT_V2
                | Self::CONTROL_HARD_RESET_SERVER_V2
                | Self::CONTROL_HARD_RESET_CLIENT_V3
                | Self::CONTROL_WKC_V1
        )
    }

    pub const fn is_data(self) -> bool {
        matches!(self, Self::DATA_V1 | Self::DATA_V2)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CONTROL_HARD_RESET_CLIENT_V1 => "P_CONTROL_HARD_RESET_CLIENT_V1",
            Self::CONTROL_HARD_RESET_SERVER_V1 => "P_CONTROL_HARD_RESET_SERVER_V1",
            Self::CONTROL_SOFT_RESET_V1 => "P_CONTROL_SOFT_RESET_V1",
            Self::CONTROL_V1 => "P_CONTROL_V1",
            Self::ACKNOWLEDGMENT_V1 => "P_ACK_V1",
            Self::DATA_V1 => "P_DATA_V1",
            Self::CONTROL_HARD_RESET_CLIENT_V2 => "P_CONTROL_HARD_RESET_CLIENT_V2",
            Self::CONTROL_HARD_RESET_SERVER_V2 => "P_CONTROL_HARD_RESET_SERVER_V2",
            Self::DATA_V2 => "P_DATA_V2",
            Self::CONTROL_HARD_RESET_CLIENT_V3 => "P_CONTROL_HARD_RESET_CLIENT_V3",
            Self::CONTROL_WKC_V1 => "P_CONTROL_WKC_V1",
            _ => "P_UNKNOWN",
        }
    }
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decoded OpenVPN wire packet (`proto/packet.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub opcode: Opcode,
    pub key_id: u8,
    pub peer_id: PeerID,
    pub local_session_id: SessionID,
    pub acknowledgment_ids: Vec<PacketID>,
    pub remote_session_id: SessionID,
    pub id: PacketID,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(opcode: Opcode, key_id: u8, payload: &[u8]) -> Self {
        Self {
            opcode,
            key_id,
            peer_id: [0u8; 3],
            local_session_id: [0u8; SESSION_ID_LENGTH],
            acknowledgment_ids: Vec::new(),
            remote_session_id: [0u8; SESSION_ID_LENGTH],
            id: 0,
            payload: payload.to_vec(),
        }
    }

    pub fn parse(raw_packet: &[u8]) -> Result<Self> {
        parse_packet(raw_packet)
    }

    pub fn parse_view(raw_packet: &[u8]) -> Result<Self> {
        parse_packet_view(raw_packet)
    }

    pub fn bytes(&self) -> Result<Vec<u8>> {
        let header_byte = (self.opcode.0 << 3) | (self.key_id & 0x07);
        if self.opcode == Opcode::DATA_V2 {
            let mut out = Vec::with_capacity(4 + self.payload.len());
            out.push(header_byte);
            out.extend_from_slice(&self.peer_id);
            out.extend_from_slice(&self.payload);
            return Ok(out);
        }

        if self.opcode.is_control() || self.opcode == Opcode::ACKNOWLEDGMENT_V1 {
            if self.acknowledgment_ids.len() > u8::MAX as usize {
                return Err(Error::extend(
                    ErrorKind::PacketSerialize,
                    "too many acknowledgments",
                ));
            }
            let ack_count = self.acknowledgment_ids.len();
            let mut cap = 1 + SESSION_ID_LENGTH + 1 + ack_count * 4 + self.payload.len();
            if ack_count > 0 {
                cap += SESSION_ID_LENGTH;
            }
            if self.opcode != Opcode::ACKNOWLEDGMENT_V1 {
                cap += 4;
            }
            let mut out = Vec::with_capacity(cap);
            out.push(header_byte);
            out.extend_from_slice(&self.local_session_id);
            out.push(ack_count as u8);
            for &ack_id in &self.acknowledgment_ids {
                out.extend_from_slice(&ack_id.to_be_bytes());
            }
            if ack_count > 0 {
                out.extend_from_slice(&self.remote_session_id);
            }
            if self.opcode != Opcode::ACKNOWLEDGMENT_V1 {
                out.extend_from_slice(&self.id.to_be_bytes());
            }
            out.extend_from_slice(&self.payload);
            return Ok(out);
        }

        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(header_byte);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

pub fn parse_packet(raw_packet: &[u8]) -> Result<Packet> {
    if raw_packet.is_empty() {
        return Err(Error::sentinel(ErrorKind::PacketTooShort));
    }
    let opcode = Opcode(raw_packet[0] >> 3);
    let key_id = raw_packet[0] & 0x07;
    let mut packet = Packet {
        opcode,
        key_id,
        peer_id: [0u8; 3],
        local_session_id: [0u8; SESSION_ID_LENGTH],
        acknowledgment_ids: Vec::new(),
        remote_session_id: [0u8; SESSION_ID_LENGTH],
        id: 0,
        payload: Vec::new(),
    };

    let mut body = &raw_packet[1..];
    if opcode == Opcode::DATA_V2 {
        if body.len() < 3 {
            return Err(Error::sentinel(ErrorKind::PacketTooShort));
        }
        packet.peer_id.copy_from_slice(&body[..3]);
        body = &body[3..];
    }

    if opcode.is_control() || opcode == Opcode::ACKNOWLEDGMENT_V1 {
        return parse_control_or_acknowledgment_packet(packet, body);
    }

    packet.payload.extend_from_slice(body);
    Ok(packet)
}

pub fn parse_packet_view(raw_packet: &[u8]) -> Result<Packet> {
    parse_packet(raw_packet)
}

fn parse_control_or_acknowledgment_packet(mut packet: Packet, body: &[u8]) -> Result<Packet> {
    if body.len() < SESSION_ID_LENGTH + 1 {
        return Err(Error::sentinel(ErrorKind::PacketTooShort));
    }
    packet
        .local_session_id
        .copy_from_slice(&body[..SESSION_ID_LENGTH]);
    let ack_count = body[SESSION_ID_LENGTH] as usize;
    let mut offset = SESSION_ID_LENGTH + 1;

    let ack_bytes = ack_count
        .checked_mul(4)
        .ok_or_else(|| Error::extend(ErrorKind::PacketParse, "acknowledgment count overflow"))?;
    if body.len() < offset + ack_bytes {
        return Err(Error::extend(
            ErrorKind::PacketParse,
            "read acknowledgment id: unexpected EOF",
        ));
    }
    packet.acknowledgment_ids.reserve(ack_count);
    for i in 0..ack_count {
        let pos = offset + i * 4;
        let id = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        packet.acknowledgment_ids.push(id);
    }
    offset += ack_bytes;

    if ack_count > 0 {
        if body.len() < offset + SESSION_ID_LENGTH {
            return Err(Error::extend(
                ErrorKind::PacketParse,
                "read remote session id: unexpected EOF",
            ));
        }
        packet
            .remote_session_id
            .copy_from_slice(&body[offset..offset + SESSION_ID_LENGTH]);
        offset += SESSION_ID_LENGTH;
    }

    if packet.opcode != Opcode::ACKNOWLEDGMENT_V1 {
        if body.len() < offset + 4 {
            return Err(Error::extend(
                ErrorKind::PacketParse,
                "read packet id: unexpected EOF",
            ));
        }
        packet.id = u32::from_be_bytes(body[offset..offset + 4].try_into().unwrap());
        offset += 4;
    }

    if offset < body.len() {
        packet.payload.extend_from_slice(&body[offset..]);
    }
    Ok(packet)
}
