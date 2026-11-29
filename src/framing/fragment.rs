use std::collections::HashMap;
use std::time::{Duration, Instant};

use rand::RngCore;

use crate::error::{Error, Result};

pub const OPENVPN_FRAGMENT_TYPE_WHOLE: u32 = 0;
pub const OPENVPN_FRAGMENT_TYPE_PARTIAL: u32 = 1;
pub const OPENVPN_FRAGMENT_TYPE_LAST: u32 = 2;

pub const OPENVPN_FRAGMENT_TYPE_MASK: u32 = 0x0000_0003;
pub const OPENVPN_FRAGMENT_TYPE_SHIFT: u32 = 0;
pub const OPENVPN_FRAGMENT_SEQUENCE_MASK: u32 = 0x0000_00ff;
pub const OPENVPN_FRAGMENT_SEQUENCE_SHIFT: u32 = 2;
pub const OPENVPN_FRAGMENT_ID_MASK: u32 = 0x0000_001f;
pub const OPENVPN_FRAGMENT_ID_SHIFT: u32 = 10;
pub const OPENVPN_FRAGMENT_SIZE_MASK: u32 = 0x0000_3fff;
pub const OPENVPN_FRAGMENT_SIZE_SHIFT: u32 = 15;
pub const OPENVPN_FRAGMENT_SIZE_ROUND_SHIFT: usize = 2;
pub const OPENVPN_FRAGMENT_MAX_PARTS: usize = 32;
pub const OPENVPN_FRAGMENT_RECEIVE_WINDOW: i32 = 25;

pub const OPENVPN_FRAGMENT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);
pub const OPENVPN_FRAGMENT_REASSEMBLY_MAX_BYTES: usize = 4 << 20;
pub const OPENVPN_FRAGMENT_REASSEMBLY_MAX_PACKET_BYTES: usize = (1 << 16) - 1;

#[derive(Debug)]
struct IncomingFragmentBuffer {
    max_size: usize,
    last_id: Option<usize>,
    parts: HashMap<usize, Vec<u8>>,
    bytes: usize,
    updated: Instant,
}

#[derive(Debug)]
pub(crate) struct FragmentationState {
    pub outgoing_sequence: u32,
    incoming_by_sequence: HashMap<u32, IncomingFragmentBuffer>,
    incoming_bytes: usize,
    incoming_sequence: u32,
    incoming_sequence_set: bool,
    pub reassembly_timeout: Duration,
    pub reassembly_max_bytes: usize,
    pub reassembly_max_packet_bytes: usize,
}

impl FragmentationState {
    pub fn new() -> Self {
        let initial_seq = rand::rngs::OsRng.next_u32() & OPENVPN_FRAGMENT_SEQUENCE_MASK;
        Self {
            outgoing_sequence: initial_seq,
            incoming_by_sequence: HashMap::new(),
            incoming_bytes: 0,
            incoming_sequence: 0,
            incoming_sequence_set: false,
            reassembly_timeout: OPENVPN_FRAGMENT_REASSEMBLY_TIMEOUT,
            reassembly_max_bytes: OPENVPN_FRAGMENT_REASSEMBLY_MAX_BYTES,
            reassembly_max_packet_bytes: OPENVPN_FRAGMENT_REASSEMBLY_MAX_PACKET_BYTES,
        }
    }

    pub fn next_outgoing_sequence(&mut self) -> u32 {
        let seq = self.outgoing_sequence;
        self.outgoing_sequence = (self.outgoing_sequence + 1) & OPENVPN_FRAGMENT_SEQUENCE_MASK;
        seq
    }

    pub fn store_incoming_fragment(
        &mut self,
        sequence_id: u32,
        fragment_id: usize,
        max_fragment_size: usize,
        last: bool,
        payload: &[u8],
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        self.expire_incoming_fragments(now);
        let max_packet_bytes = if self.reassembly_max_packet_bytes == 0 {
            OPENVPN_FRAGMENT_REASSEMBLY_MAX_PACKET_BYTES
        } else {
            self.reassembly_max_packet_bytes
        };
        let max_reassembly_bytes = if self.reassembly_max_bytes == 0 {
            OPENVPN_FRAGMENT_REASSEMBLY_MAX_BYTES
        } else {
            self.reassembly_max_bytes
        };
        if payload.len() > max_packet_bytes {
            return Err(Error::msg(
                "fragment exceeds maximum reassembled packet size",
            ));
        }

        self.advance_incoming_fragment_window(sequence_id);

        let fragment_size = if max_fragment_size > 0 {
            max_fragment_size
        } else {
            payload.len()
        };
        if let Some(existing) = self.incoming_by_sequence.get(&sequence_id)
            && existing.max_size != fragment_size
        {
            self.delete_incoming_fragment_buffer(sequence_id);
        }

        let prev_len = self
            .incoming_by_sequence
            .get(&sequence_id)
            .and_then(|b| b.parts.get(&fragment_id))
            .map_or(0, Vec::len);
        let cur_buf_bytes = self
            .incoming_by_sequence
            .get(&sequence_id)
            .map_or(0, |b| b.bytes);

        let new_buf_bytes = cur_buf_bytes + payload.len() - prev_len;
        if new_buf_bytes > max_packet_bytes {
            self.delete_incoming_fragment_buffer(sequence_id);
            return Err(Error::msg(
                "fragmented packet exceeds maximum IP packet size",
            ));
        }

        while self.incoming_bytes + payload.len() > max_reassembly_bytes + prev_len {
            let Some(oldest_seq) = self.oldest_incoming_fragment_sequence(sequence_id) else {
                self.delete_incoming_fragment_buffer(sequence_id);
                return Err(Error::msg("fragment reassembly memory limit exceeded"));
            };
            self.delete_incoming_fragment_buffer(oldest_seq);
        }

        let buf = self
            .incoming_by_sequence
            .entry(sequence_id)
            .or_insert_with(|| IncomingFragmentBuffer {
                max_size: fragment_size,
                last_id: None,
                parts: HashMap::new(),
                bytes: 0,
                updated: now,
            });
        if max_fragment_size > 0 {
            buf.max_size = max_fragment_size;
        } else if buf.max_size == 0 {
            buf.max_size = payload.len();
        }
        buf.parts.insert(fragment_id, payload.to_vec());
        buf.bytes = new_buf_bytes;
        buf.updated = now;
        self.incoming_bytes = self.incoming_bytes + payload.len() - prev_len;

        if last {
            buf.last_id = Some(fragment_id);
        }
        let Some(last_id) = buf.last_id else {
            return Ok(None);
        };

        let mut total_len = 0usize;
        for id in 0..=last_id {
            let Some(part) = buf.parts.get(&id) else {
                return Ok(None);
            };
            total_len += part.len();
        }

        let mut reassembled = Vec::with_capacity(total_len);
        for id in 0..=last_id {
            reassembled.extend_from_slice(&buf.parts[&id]);
        }
        self.delete_incoming_fragment_buffer(sequence_id);
        Ok(Some(reassembled))
    }

    fn advance_incoming_fragment_window(&mut self, sequence_id: u32) {
        if !self.incoming_sequence_set {
            self.incoming_sequence = sequence_id;
            self.incoming_sequence_set = true;
            return;
        }
        let diff = fragment_sequence_difference(sequence_id as i32, self.incoming_sequence as i32);
        if diff >= OPENVPN_FRAGMENT_RECEIVE_WINDOW || diff <= -OPENVPN_FRAGMENT_RECEIVE_WINDOW {
            self.clear_incoming_fragments();
            self.incoming_sequence = sequence_id;
            return;
        }
        if diff <= 0 {
            return;
        }
        self.incoming_sequence = sequence_id;
        let to_remove: Vec<u32> = self
            .incoming_by_sequence
            .keys()
            .copied()
            .filter(|&seq| {
                let d = fragment_sequence_difference(seq as i32, self.incoming_sequence as i32);
                d <= -OPENVPN_FRAGMENT_RECEIVE_WINDOW || d > 0
            })
            .collect();
        for seq in to_remove {
            self.delete_incoming_fragment_buffer(seq);
        }
    }

    fn clear_incoming_fragments(&mut self) {
        self.incoming_by_sequence.clear();
        self.incoming_bytes = 0;
    }

    fn expire_incoming_fragments(&mut self, now: Instant) {
        let timeout = if self.reassembly_timeout.is_zero() {
            OPENVPN_FRAGMENT_REASSEMBLY_TIMEOUT
        } else {
            self.reassembly_timeout
        };
        let expired: Vec<u32> = self
            .incoming_by_sequence
            .iter()
            .filter(|(_, buf)| now.saturating_duration_since(buf.updated) >= timeout)
            .map(|(&seq, _)| seq)
            .collect();
        for seq in expired {
            self.delete_incoming_fragment_buffer(seq);
        }
    }

    fn oldest_incoming_fragment_sequence(&self, exclude_sequence: u32) -> Option<u32> {
        self.incoming_by_sequence
            .iter()
            .filter(|&(&seq, _)| seq != exclude_sequence)
            .min_by_key(|(_, buf)| buf.updated)
            .map(|(&seq, _)| seq)
    }

    fn delete_incoming_fragment_buffer(&mut self, sequence_id: u32) {
        if let Some(removed) = self.incoming_by_sequence.remove(&sequence_id) {
            self.incoming_bytes = self.incoming_bytes.saturating_sub(removed.bytes);
        }
    }
}

pub fn prepend_fragment_header(
    payload: &[u8],
    fragment_type: u32,
    sequence_id: u32,
    fragment_id: u32,
    max_fragment_size: u32,
) -> Vec<u8> {
    let mut flags = (fragment_type & OPENVPN_FRAGMENT_TYPE_MASK) << OPENVPN_FRAGMENT_TYPE_SHIFT;
    flags |= (sequence_id & OPENVPN_FRAGMENT_SEQUENCE_MASK) << OPENVPN_FRAGMENT_SEQUENCE_SHIFT;
    flags |= (fragment_id & OPENVPN_FRAGMENT_ID_MASK) << OPENVPN_FRAGMENT_ID_SHIFT;
    if fragment_type == OPENVPN_FRAGMENT_TYPE_LAST {
        flags |= (max_fragment_size & OPENVPN_FRAGMENT_SIZE_MASK) << OPENVPN_FRAGMENT_SIZE_SHIFT;
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&flags.to_be_bytes());
    framed.extend_from_slice(payload);
    framed
}

pub fn fragment_sequence_difference(sequence_id: i32, reference_sequence: i32) -> i32 {
    let direct_difference = sequence_id - reference_sequence;
    if direct_difference == 0 {
        return 0;
    }
    let modulus = (OPENVPN_FRAGMENT_SEQUENCE_MASK as i32) + 1;
    let wrapped_difference = if sequence_id > reference_sequence {
        direct_difference - modulus
    } else {
        direct_difference + modulus
    };
    if direct_difference < 0 {
        if -direct_difference <= wrapped_difference {
            direct_difference
        } else {
            wrapped_difference
        }
    } else if direct_difference <= -wrapped_difference {
        direct_difference
    } else {
        wrapped_difference
    }
}

pub(crate) fn encode_fragments_with_seq(
    payload: &[u8],
    fragment_size: isize,
    next_seq_fn: impl FnOnce() -> u32,
) -> Result<Vec<Vec<u8>>> {
    let mask = !((1isize << OPENVPN_FRAGMENT_SIZE_ROUND_SHIFT) - 1);
    let aligned_size = fragment_size & mask;
    if aligned_size <= 0 {
        return Err(Error::msg(
            "fragment packet size is too small for data channel overhead",
        ));
    }
    let frag_size = aligned_size as usize;
    if payload.len() <= frag_size {
        return Ok(vec![prepend_fragment_header(
            payload,
            OPENVPN_FRAGMENT_TYPE_WHOLE,
            0,
            0,
            0,
        )]);
    }

    let sequence_id = next_seq_fn();
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    let mut fragment_id = 0usize;
    while offset < payload.len() {
        if fragment_id >= OPENVPN_FRAGMENT_MAX_PARTS {
            return Err(Error::msg("too many fragments"));
        }
        let chunk_size = frag_size.min(payload.len() - offset);
        let is_last = offset + chunk_size >= payload.len();
        let (fragment_type, max_fragment_size) = if is_last {
            (
                OPENVPN_FRAGMENT_TYPE_LAST,
                (frag_size >> OPENVPN_FRAGMENT_SIZE_ROUND_SHIFT) as u32,
            )
        } else {
            (OPENVPN_FRAGMENT_TYPE_PARTIAL, 0)
        };
        fragments.push(prepend_fragment_header(
            &payload[offset..offset + chunk_size],
            fragment_type,
            sequence_id,
            fragment_id as u32,
            max_fragment_size,
        ));
        offset += chunk_size;
        fragment_id += 1;
    }
    Ok(fragments)
}

pub(crate) fn decode_fragment_with_state(
    payload: &[u8],
    state: &mut FragmentationState,
    now: Instant,
) -> Result<Option<Vec<u8>>> {
    if payload.len() < 4 {
        return Err(Error::msg("fragment header not found"));
    }
    let flags = u32::from_be_bytes(payload[0..4].try_into().unwrap());
    let fragment_type = (flags >> OPENVPN_FRAGMENT_TYPE_SHIFT) & OPENVPN_FRAGMENT_TYPE_MASK;
    let fragment_payload = &payload[4..];

    match fragment_type {
        OPENVPN_FRAGMENT_TYPE_WHOLE => {
            if ((flags >> OPENVPN_FRAGMENT_SEQUENCE_SHIFT) & OPENVPN_FRAGMENT_SEQUENCE_MASK) != 0
                || ((flags >> OPENVPN_FRAGMENT_ID_SHIFT) & OPENVPN_FRAGMENT_ID_MASK) != 0
            {
                return Err(Error::msg("spurious fragment header flags"));
            }
            Ok(Some(fragment_payload.to_vec()))
        }
        OPENVPN_FRAGMENT_TYPE_PARTIAL | OPENVPN_FRAGMENT_TYPE_LAST => {
            let seq = (flags >> OPENVPN_FRAGMENT_SEQUENCE_SHIFT) & OPENVPN_FRAGMENT_SEQUENCE_MASK;
            let frag_id =
                ((flags >> OPENVPN_FRAGMENT_ID_SHIFT) & OPENVPN_FRAGMENT_ID_MASK) as usize;
            let max_frag_size = (((flags >> OPENVPN_FRAGMENT_SIZE_SHIFT)
                & OPENVPN_FRAGMENT_SIZE_MASK) as usize)
                << OPENVPN_FRAGMENT_SIZE_ROUND_SHIFT;
            state.store_incoming_fragment(
                seq,
                frag_id,
                max_frag_size,
                fragment_type == OPENVPN_FRAGMENT_TYPE_LAST,
                fragment_payload,
                now,
            )
        }
        _ => Err(Error::msg("unknown fragment type")),
    }
}
