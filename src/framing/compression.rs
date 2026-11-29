use std::time::{Duration, Instant};

use crate::error::{Error, Result};

use super::lzo::{compress_lzo_block, decompress_lzo_block};
use super::policy::CompressionAlgorithm;

pub const OPENVPN_LZO_COMPRESS_BYTE: u8 = 0x66;
pub const OPENVPN_LZ4_COMPRESS_BYTE: u8 = 0x69;
pub const OPENVPN_NO_COMPRESS_BYTE: u8 = 0xfa;
pub const OPENVPN_NO_COMPRESS_BYTE_SWAP: u8 = 0xfb;

pub const OPENVPN_COMPRESS_V2_INDICATOR_BYTE: u8 = 0x50;
pub const OPENVPN_COMPRESS_V2_SUBTYPE_NONE: u8 = 0x00;
pub const OPENVPN_COMPRESS_V2_SUBTYPE_LZ4: u8 = 0x01;

pub const OPENVPN_LZO_MAX_DECOMPRESSED_SIZE: usize = 1 << 16;
pub const OPENVPN_LZ4_MAX_DECOMPRESSED_SIZE: usize = 1 << 16;
pub const OPENVPN_COMPRESSION_THRESHOLD: usize = 100;

pub const OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION: Duration = Duration::from_secs(2);
pub const OPENVPN_LZO_ADAPTIVE_OFF_DURATION: Duration = Duration::from_secs(60);
pub const OPENVPN_LZO_ADAPTIVE_MINIMUM_BYTES: usize = 1000;
pub const OPENVPN_LZO_ADAPTIVE_SAVE_PERCENT: usize = 5;

#[derive(Debug, Default)]
pub(crate) struct LzoAdaptiveState {
    pub disabled: bool,
    pub next_transition: Option<Instant>,
    pub total_bytes: usize,
    pub compressed_bytes: usize,
}

impl LzoAdaptiveState {
    pub fn compression_enabled(&mut self, now: Instant) -> bool {
        if self.next_transition.is_none_or(|next| now >= next) {
            if self.disabled {
                self.disabled = false;
                self.next_transition = Some(now + OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION);
            } else if self.total_bytes > OPENVPN_LZO_ADAPTIVE_MINIMUM_BYTES
                && self.total_bytes.saturating_sub(self.compressed_bytes)
                    < self.total_bytes / (100 / OPENVPN_LZO_ADAPTIVE_SAVE_PERCENT)
            {
                self.disabled = true;
                self.next_transition = Some(now + OPENVPN_LZO_ADAPTIVE_OFF_DURATION);
            } else {
                self.next_transition = Some(now + OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION);
            }
            self.total_bytes = 0;
            self.compressed_bytes = 0;
        }
        !self.disabled
    }

    pub fn record(&mut self, total_bytes: usize, compressed_bytes: usize) {
        self.total_bytes = self.total_bytes.saturating_add(total_bytes);
        self.compressed_bytes = self.compressed_bytes.saturating_add(compressed_bytes);
    }
}

pub(crate) fn encode_lzo_frame_with_state(
    payload: &[u8],
    compress_outbound: bool,
    adaptive: bool,
    adaptive_state: &mut LzoAdaptiveState,
    now: Instant,
) -> Vec<u8> {
    let enabled = if adaptive {
        adaptive_state.compression_enabled(now)
    } else {
        true
    };
    if !compress_outbound || payload.len() < OPENVPN_COMPRESSION_THRESHOLD || !enabled {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(OPENVPN_NO_COMPRESS_BYTE);
        out.extend_from_slice(payload);
        return out;
    }
    let compressed = compress_lzo_block(payload);
    if adaptive {
        adaptive_state.record(payload.len(), compressed.len());
    }
    if compressed.len() >= payload.len() {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(OPENVPN_NO_COMPRESS_BYTE);
        out.extend_from_slice(payload);
        return out;
    }
    let mut out = Vec::with_capacity(1 + compressed.len());
    out.push(OPENVPN_LZO_COMPRESS_BYTE);
    out.extend_from_slice(&compressed);
    out
}

/// Upstream `lzo_decompress` (`lzo.c`) accepts only `0xfa` (no-compress) and `0x66` (LZO).
pub fn decode_lzo_frame(framed_payload: &[u8]) -> Result<Vec<u8>> {
    if framed_payload.is_empty() {
        return Err(Error::msg("missing compression marker"));
    }
    match framed_payload[0] {
        OPENVPN_NO_COMPRESS_BYTE => Ok(framed_payload[1..].to_vec()),
        OPENVPN_LZO_COMPRESS_BYTE => {
            let block = &framed_payload[1..];
            if block.is_empty() {
                return Err(Error::msg("empty lzo block"));
            }
            let decompressed = decompress_lzo_block(block, OPENVPN_LZO_MAX_DECOMPRESSED_SIZE)?;
            if decompressed.is_empty() {
                return Err(Error::msg("lzo block decompression produced empty output"));
            }
            Ok(decompressed)
        }
        _ => Err(Error::msg("invalid lzo compression marker")),
    }
}

/// Upstream `lz4_decompress` (`lz4.c`) accepts `0xfb` (swapped no-compress) and `0x69` (LZ4 v1).
pub fn decode_lz4_v1_frame(framed_payload: &[u8]) -> Result<Vec<u8>> {
    if framed_payload.is_empty() {
        return Err(Error::msg("missing compression marker"));
    }
    match framed_payload[0] {
        OPENVPN_NO_COMPRESS_BYTE_SWAP => Ok(unswap_v1_frame_head(framed_payload)),
        OPENVPN_LZ4_COMPRESS_BYTE => decompress_lz4_v1_frame(framed_payload),
        _ => Err(Error::msg("invalid lz4 compression marker")),
    }
}

/// Upstream `compv2_escape_data_ifneeded` escapes a leading `0x50` indicator.
pub fn escape_v2_stub_compression(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() || payload[0] != OPENVPN_COMPRESS_V2_INDICATOR_BYTE {
        return payload.to_vec();
    }
    let mut escaped = Vec::with_capacity(2 + payload.len());
    escaped.push(OPENVPN_COMPRESS_V2_INDICATOR_BYTE);
    escaped.push(OPENVPN_COMPRESS_V2_SUBTYPE_NONE);
    escaped.extend_from_slice(payload);
    escaped
}

pub fn unwrap_v2_compression(payload: &[u8], algorithm: CompressionAlgorithm) -> Result<Vec<u8>> {
    if payload.is_empty() || payload[0] != OPENVPN_COMPRESS_V2_INDICATOR_BYTE {
        return Ok(payload.to_vec());
    }
    if payload.len() < 2 {
        return Err(Error::msg("truncated v2 compression header"));
    }
    match payload[1] {
        OPENVPN_COMPRESS_V2_SUBTYPE_NONE => Ok(payload[2..].to_vec()),
        OPENVPN_COMPRESS_V2_SUBTYPE_LZ4 => {
            if algorithm != CompressionAlgorithm::Lz4V2 {
                return Err(Error::msg("compressed lz4 v2 payload is not supported"));
            }
            decompress_lz4_block(&payload[2..])
        }
        _ => Err(Error::msg("invalid v2 compression sub-type")),
    }
}

pub fn apply_stub_compression_frame(payload: &[u8], swap: bool) -> Vec<u8> {
    if !swap {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(OPENVPN_NO_COMPRESS_BYTE);
        out.extend_from_slice(payload);
        return out;
    }
    if payload.is_empty() {
        return vec![OPENVPN_NO_COMPRESS_BYTE_SWAP];
    }
    let mut framed = Vec::with_capacity(payload.len() + 1);
    framed.push(OPENVPN_NO_COMPRESS_BYTE_SWAP);
    framed.extend_from_slice(&payload[1..]);
    framed.push(payload[0]);
    framed
}

pub fn unframe_stub_compression(framed_payload: &[u8], swap: bool) -> Result<Vec<u8>> {
    if framed_payload.is_empty() {
        return Err(Error::msg("missing compression marker"));
    }
    if !swap {
        if framed_payload[0] != OPENVPN_NO_COMPRESS_BYTE {
            return Err(Error::msg("invalid compression stub marker"));
        }
        return Ok(framed_payload[1..].to_vec());
    }
    if framed_payload[0] != OPENVPN_NO_COMPRESS_BYTE_SWAP {
        return Err(Error::msg("invalid compression stub marker"));
    }
    Ok(unswap_v1_frame_head(framed_payload))
}

pub fn unswap_v1_frame_head(framed_payload: &[u8]) -> Vec<u8> {
    if framed_payload.len() <= 1 {
        return Vec::new();
    }
    let payload_len = framed_payload.len() - 1;
    let mut unswapped = Vec::with_capacity(payload_len);
    unswapped.push(framed_payload[payload_len]);
    unswapped.extend_from_slice(&framed_payload[1..payload_len]);
    unswapped
}

pub fn decompress_lz4_v1_frame(framed_payload: &[u8]) -> Result<Vec<u8>> {
    if framed_payload.len() < 2 {
        return Err(Error::msg("truncated lz4 v1 payload"));
    }
    let compressed_block = unswap_v1_frame_head(framed_payload);
    decompress_lz4_block(&compressed_block)
}

pub fn decompress_lz4_block(compressed_block: &[u8]) -> Result<Vec<u8>> {
    if compressed_block.is_empty() {
        return Err(Error::msg("empty lz4 block"));
    }
    let mut scratch = vec![0u8; OPENVPN_LZ4_MAX_DECOMPRESSED_SIZE];
    let decompressed_len = lz4_flex::block::decompress_into(compressed_block, &mut scratch)
        .map_err(|_| Error::msg("lz4 block decompression failed"))?;
    if decompressed_len == 0 {
        return Err(Error::msg("lz4 block decompression produced empty output"));
    }
    Ok(scratch[..decompressed_len].to_vec())
}
