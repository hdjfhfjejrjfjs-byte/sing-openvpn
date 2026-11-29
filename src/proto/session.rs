use std::sync::Mutex;

use rand::RngCore;

use crate::error::{Error, ErrorKind, Result};
use crate::proto::packet::{Opcode, Packet, PacketID, SESSION_ID_LENGTH, SessionID};

pub const KEY_ID_MAX_VALUE: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i32)]
pub enum NegotiationState {
    Initial = 1,
    PreStart = 2,
    Start = 3,
    ControlReady = 6,
}

pub fn next_key_id(mut key_id: u8) -> u8 {
    if key_id >= KEY_ID_MAX_VALUE {
        return 1;
    }
    key_id += 1;
    if key_id == 0 {
        return 1;
    }
    key_id
}

struct SessionInner {
    key_id: u8,
    local_session_id: SessionID,
    remote_session_id: SessionID,
    has_remote_session_id: bool,
    local_control_packet_id: PacketID,
    local_data_packet_id: PacketID,
    negotiation_state: NegotiationState,
}

/// Per-key-state session and packet ID manager (`proto/session.go`).
pub struct SessionManager {
    inner: Mutex<SessionInner>,
}

impl SessionManager {
    pub fn new() -> Result<Self> {
        let mut local_session_id = [0u8; SESSION_ID_LENGTH];
        rand::thread_rng().fill_bytes(&mut local_session_id);
        Ok(Self::with_local_id(local_session_id))
    }

    pub fn with_local_id(local_session_id: SessionID) -> Self {
        Self {
            inner: Mutex::new(SessionInner {
                key_id: 0,
                local_session_id,
                remote_session_id: [0u8; SESSION_ID_LENGTH],
                has_remote_session_id: false,
                local_control_packet_id: 1,
                local_data_packet_id: 1,
                negotiation_state: NegotiationState::Initial,
            }),
        }
    }

    pub fn local_session_id(&self) -> SessionID {
        self.inner.lock().unwrap().local_session_id
    }

    pub fn set_local_session_id(&self, local_session_id: SessionID) {
        self.inner.lock().unwrap().local_session_id = local_session_id;
    }

    pub fn remote_session_id(&self) -> Option<SessionID> {
        let inner = self.inner.lock().unwrap();
        if inner.has_remote_session_id {
            Some(inner.remote_session_id)
        } else {
            None
        }
    }

    pub fn validate_incoming_remote_session_id(&self, packet: &Packet) -> bool {
        if packet.acknowledgment_ids.is_empty() {
            return true;
        }
        if packet.remote_session_id == [0u8; SESSION_ID_LENGTH] {
            return false;
        }
        let inner = self.inner.lock().unwrap();
        packet.remote_session_id == inner.local_session_id
    }

    pub fn validate_incoming_local_session_id(&self, packet: &Packet) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.has_remote_session_id && packet.local_session_id == inner.remote_session_id
    }

    pub fn set_remote_session_id(&self, remote_session_id: SessionID) {
        let mut inner = self.inner.lock().unwrap();
        inner.remote_session_id = remote_session_id;
        inner.has_remote_session_id = true;
    }

    pub fn current_key_id(&self) -> u8 {
        self.inner.lock().unwrap().key_id
    }

    pub fn new_renegotiation_session_manager(&self, key_id: u8) -> Self {
        let inner = self.inner.lock().unwrap();
        Self {
            inner: Mutex::new(SessionInner {
                key_id,
                local_session_id: inner.local_session_id,
                remote_session_id: inner.remote_session_id,
                has_remote_session_id: inner.has_remote_session_id,
                local_control_packet_id: 1,
                local_data_packet_id: 1,
                negotiation_state: NegotiationState::Start,
            }),
        }
    }

    pub fn new_soft_reset_packet(&self) -> Result<Packet> {
        let inner = self.inner.lock().unwrap();
        if !inner.has_remote_session_id {
            return Err(Error::sentinel(ErrorKind::MissingRemoteSessionID));
        }
        Ok(Packet {
            opcode: Opcode::CONTROL_SOFT_RESET_V1,
            key_id: inner.key_id,
            peer_id: [0u8; 3],
            local_session_id: inner.local_session_id,
            acknowledgment_ids: Vec::new(),
            remote_session_id: inner.remote_session_id,
            id: 0,
            payload: Vec::new(),
        })
    }

    pub fn negotiation_state(&self) -> NegotiationState {
        self.inner.lock().unwrap().negotiation_state
    }

    pub fn set_negotiation_state(&self, state: NegotiationState) {
        self.inner.lock().unwrap().negotiation_state = state;
    }

    pub fn new_hard_reset_server_v2_packet(
        &self,
        acknowledgment_ids: &[PacketID],
    ) -> Result<Packet> {
        let inner = self.inner.lock().unwrap();
        let mut packet = Packet {
            opcode: Opcode::CONTROL_HARD_RESET_SERVER_V2,
            key_id: inner.key_id,
            peer_id: [0u8; 3],
            local_session_id: inner.local_session_id,
            acknowledgment_ids: acknowledgment_ids.to_vec(),
            remote_session_id: [0u8; SESSION_ID_LENGTH],
            id: 0,
            payload: Vec::new(),
        };
        if !packet.acknowledgment_ids.is_empty() {
            if !inner.has_remote_session_id {
                return Err(Error::sentinel(ErrorKind::MissingRemoteSessionID));
            }
            packet.remote_session_id = inner.remote_session_id;
        }
        Ok(packet)
    }

    pub fn new_acknowledgment_packet(&self, acknowledgment_ids: &[PacketID]) -> Result<Packet> {
        let inner = self.inner.lock().unwrap();
        if !inner.has_remote_session_id {
            return Err(Error::sentinel(ErrorKind::MissingRemoteSessionID));
        }
        Ok(Packet {
            opcode: Opcode::ACKNOWLEDGMENT_V1,
            key_id: inner.key_id,
            peer_id: [0u8; 3],
            local_session_id: inner.local_session_id,
            acknowledgment_ids: acknowledgment_ids.to_vec(),
            remote_session_id: inner.remote_session_id,
            id: 0,
            payload: Vec::new(),
        })
    }

    pub fn next_local_control_packet_id(&self) -> PacketID {
        self.inner.lock().unwrap().local_control_packet_id
    }

    pub fn new_control_packet(&self, opcode: Opcode, payload: &[u8]) -> Result<Packet> {
        if !opcode.is_control() {
            return Err(Error::sentinel(ErrorKind::InvalidOpcode));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.local_control_packet_id == u32::MAX {
            return Err(Error::sentinel(ErrorKind::PacketIDExpired));
        }
        let packet_id = inner.local_control_packet_id;
        inner.local_control_packet_id += 1;
        let mut packet = Packet::new(opcode, inner.key_id, payload);
        packet.local_session_id = inner.local_session_id;
        packet.id = packet_id;
        if inner.has_remote_session_id {
            packet.remote_session_id = inner.remote_session_id;
        }
        Ok(packet)
    }

    pub fn new_data_packet_ids(&self, opcode: Opcode, count: usize) -> Result<Vec<PacketID>> {
        if !opcode.is_data() {
            return Err(Error::sentinel(ErrorKind::InvalidOpcode));
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let first_packet_id = {
            let mut inner = self.inner.lock().unwrap();
            let available = (u32::MAX as u64) - (inner.local_data_packet_id as u64);
            if (count as u64) > available {
                return Err(Error::sentinel(ErrorKind::PacketIDExpired));
            }
            let first = inner.local_data_packet_id;
            inner.local_data_packet_id += count as PacketID;
            first
        };
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            ids.push(first_packet_id + (i as PacketID));
        }
        Ok(ids)
    }
}
