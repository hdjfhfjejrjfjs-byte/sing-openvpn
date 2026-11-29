use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::Result;
use crate::proto::packet::{Opcode, Packet, PacketID};

pub const RELIABLE_SEND_BUFFER_SIZE: usize = 6;
pub const RELIABLE_RECEIVE_BUFFER_SIZE: usize = 12;
pub const MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET: usize = 4;
pub const ACKNOWLEDGMENT_SET_CAPACITY: usize = 8;
pub const INITIAL_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAXIMUM_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(60);
pub const RECOMMENDED_SENDER_WAKEUP_PERIOD: Duration = Duration::from_secs(60);
pub const FAST_RETRANSMISSION_ACK_THRESHOLD: usize = 3;

#[derive(Debug, Clone)]
struct InFlightPacket {
    packet: Packet,
    retransmission_deadline: Option<Instant>,
    higher_packet_acknowledges: usize,
    retransmission_count: u32,
}

impl InFlightPacket {
    fn schedule_for_retransmission(&mut self, now: Instant) {
        self.retransmission_count = self.retransmission_count.saturating_add(1);
        let shift = self.retransmission_count.saturating_sub(1).min(16);
        let interval = INITIAL_RETRANSMISSION_TIMEOUT
            .saturating_mul(1u32 << shift)
            .min(MAXIMUM_RETRANSMISSION_TIMEOUT);
        self.retransmission_deadline = Some(now + interval);
    }
}

struct OutgoingInner {
    in_flight_packets: Vec<InFlightPacket>,
    pending_acknowledgment_ids: BTreeSet<PacketID>,
}

/// Outgoing reliable control-channel state machine (`proto/reliable.go`).
pub struct OutgoingReliableState {
    inner: Mutex<OutgoingInner>,
}

impl OutgoingReliableState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(OutgoingInner {
                in_flight_packets: Vec::with_capacity(RELIABLE_SEND_BUFFER_SIZE),
                pending_acknowledgment_ids: BTreeSet::new(),
            }),
        }
    }

    pub fn insert_outgoing_packet<F>(
        &self,
        maximum_acknowledgments: usize,
        new_packet: F,
    ) -> Result<Option<Packet>>
    where
        F: FnOnce(Vec<PacketID>) -> Result<Packet>,
    {
        let mut inner = self.inner.lock().unwrap();
        if inner.in_flight_packets.len() >= RELIABLE_SEND_BUFFER_SIZE {
            return Ok(None);
        }
        let ack_ids = Self::take_acknowledgment_ids_locked(&mut inner, maximum_acknowledgments);
        match new_packet(ack_ids.clone()) {
            Ok(packet) => {
                inner.in_flight_packets.push(InFlightPacket {
                    packet: packet.clone(),
                    retransmission_deadline: None,
                    higher_packet_acknowledges: 0,
                    retransmission_count: 0,
                });
                inner.in_flight_packets.sort_by_key(|entry| entry.packet.id);
                Ok(Some(packet))
            }
            Err(err) => {
                Self::return_acknowledgment_ids_locked(&mut inner, &ack_ids);
                Err(err)
            }
        }
    }

    pub fn on_incoming_packet(&self, packet: &Packet) {
        let mut inner = self.inner.lock().unwrap();
        if packet.opcode != Opcode::ACKNOWLEDGMENT_V1
            && inner.pending_acknowledgment_ids.len() < ACKNOWLEDGMENT_SET_CAPACITY
        {
            inner.pending_acknowledgment_ids.insert(packet.id);
        }
        for &acknowledged_id in &packet.acknowledgment_ids {
            let mut idx = 0;
            while idx < inner.in_flight_packets.len() {
                if acknowledged_id == inner.in_flight_packets[idx].packet.id {
                    inner.in_flight_packets.swap_remove(idx);
                    continue;
                }
                if acknowledged_id > inner.in_flight_packets[idx].packet.id {
                    inner.in_flight_packets[idx].higher_packet_acknowledges += 1;
                }
                idx += 1;
            }
        }
        inner.in_flight_packets.sort_by_key(|entry| entry.packet.id);
    }

    pub fn pending_acknowledgment_count(&self) -> usize {
        self.inner.lock().unwrap().pending_acknowledgment_ids.len()
    }

    pub fn take_acknowledgment_ids(&self, maximum_count: usize) -> Vec<PacketID> {
        let mut inner = self.inner.lock().unwrap();
        Self::take_acknowledgment_ids_locked(&mut inner, maximum_count)
    }

    pub fn return_acknowledgment_ids(&self, acknowledgment_ids: &[PacketID]) {
        let mut inner = self.inner.lock().unwrap();
        Self::return_acknowledgment_ids_locked(&mut inner, acknowledgment_ids);
    }

    fn take_acknowledgment_ids_locked(
        inner: &mut OutgoingInner,
        maximum_count: usize,
    ) -> Vec<PacketID> {
        if maximum_count == 0 || inner.pending_acknowledgment_ids.is_empty() {
            return Vec::new();
        }
        let taken: Vec<PacketID> = inner
            .pending_acknowledgment_ids
            .iter()
            .copied()
            .take(maximum_count)
            .collect();
        for id in &taken {
            inner.pending_acknowledgment_ids.remove(id);
        }
        taken
    }

    fn return_acknowledgment_ids_locked(
        inner: &mut OutgoingInner,
        acknowledgment_ids: &[PacketID],
    ) {
        for &ack_id in acknowledgment_ids {
            if !inner.pending_acknowledgment_ids.contains(&ack_id)
                && inner.pending_acknowledgment_ids.len() >= ACKNOWLEDGMENT_SET_CAPACITY
            {
                return;
            }
            inner.pending_acknowledgment_ids.insert(ack_id);
        }
    }

    pub fn has_in_flight_packets(&self) -> bool {
        !self.inner.lock().unwrap().in_flight_packets.is_empty()
    }

    pub fn packets_ready_to_send(&self, now: Instant) -> Vec<Packet> {
        let mut inner = self.inner.lock().unwrap();
        let mut ready = Vec::new();
        for entry in &mut inner.in_flight_packets {
            let expired = match entry.retransmission_deadline {
                None => true,
                Some(dl) => dl <= now,
            };
            if expired || entry.higher_packet_acknowledges >= FAST_RETRANSMISSION_ACK_THRESHOLD {
                entry.schedule_for_retransmission(now);
                ready.push(entry.packet.clone());
            }
        }
        ready
    }

    pub fn next_retransmission_deadline(&self) -> Option<Instant> {
        let inner = self.inner.lock().unwrap();
        inner
            .in_flight_packets
            .iter()
            .filter_map(|p| p.retransmission_deadline)
            .min()
    }
}

impl Default for OutgoingReliableState {
    fn default() -> Self {
        Self::new()
    }
}

struct IncomingInner {
    pending_packets: Vec<Packet>,
    buffered_ids: BTreeSet<PacketID>,
    last_consumed_id: PacketID,
}

/// Incoming reliable control-channel reorder buffer (`proto/reliable.go`).
pub struct IncomingReliableState {
    inner: Mutex<IncomingInner>,
}

impl IncomingReliableState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(IncomingInner {
                pending_packets: Vec::with_capacity(RELIABLE_RECEIVE_BUFFER_SIZE),
                buffered_ids: BTreeSet::new(),
                last_consumed_id: 0,
            }),
        }
    }

    pub fn try_insert_incoming_packet(&self, packet: Packet) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if packet.id <= inner.last_consumed_id {
            return false;
        }
        if inner.buffered_ids.contains(&packet.id) {
            return false;
        }
        let Some(next_expected_id) = inner.last_consumed_id.checked_add(1) else {
            return false;
        };
        if (packet.id - next_expected_id) as usize >= RELIABLE_RECEIVE_BUFFER_SIZE {
            return false;
        }
        if inner.pending_packets.len() >= RELIABLE_RECEIVE_BUFFER_SIZE {
            return false;
        }
        inner.buffered_ids.insert(packet.id);
        inner.pending_packets.push(packet);
        true
    }

    pub fn next_ordered_sequence(&self) -> Vec<Packet> {
        let mut inner = self.inner.lock().unwrap();
        inner.pending_packets.sort_by_key(|p| p.id);

        let mut ready = Vec::new();
        let mut retained = Vec::new();
        let mut last_consumed = inner.last_consumed_id;

        let pending = std::mem::take(&mut inner.pending_packets);
        for pkt in pending {
            if let Some(expected) = last_consumed.checked_add(1) {
                if pkt.id == expected {
                    inner.buffered_ids.remove(&pkt.id);
                    last_consumed = pkt.id;
                    ready.push(pkt);
                    continue;
                }
                if pkt.id > expected {
                    retained.push(pkt);
                }
            }
        }

        inner.pending_packets = retained;
        inner.last_consumed_id = last_consumed;
        ready
    }
}

impl Default for IncomingReliableState {
    fn default() -> Self {
        Self::new()
    }
}
