pub mod compression;
pub mod fragment;
pub mod lzo;
pub mod policy;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::Result;

pub use compression::{
    OPENVPN_COMPRESS_V2_INDICATOR_BYTE, OPENVPN_COMPRESS_V2_SUBTYPE_LZ4,
    OPENVPN_COMPRESS_V2_SUBTYPE_NONE, OPENVPN_COMPRESSION_THRESHOLD, OPENVPN_LZ4_COMPRESS_BYTE,
    OPENVPN_LZ4_MAX_DECOMPRESSED_SIZE, OPENVPN_LZO_ADAPTIVE_MINIMUM_BYTES,
    OPENVPN_LZO_ADAPTIVE_OFF_DURATION, OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION,
    OPENVPN_LZO_ADAPTIVE_SAVE_PERCENT, OPENVPN_LZO_COMPRESS_BYTE,
    OPENVPN_LZO_MAX_DECOMPRESSED_SIZE, OPENVPN_NO_COMPRESS_BYTE, OPENVPN_NO_COMPRESS_BYTE_SWAP,
    apply_stub_compression_frame, decode_lz4_v1_frame, decode_lzo_frame, decompress_lz4_block,
    decompress_lz4_v1_frame, escape_v2_stub_compression, unframe_stub_compression,
    unswap_v1_frame_head, unwrap_v2_compression,
};
pub use fragment::{
    OPENVPN_FRAGMENT_ID_MASK, OPENVPN_FRAGMENT_ID_SHIFT, OPENVPN_FRAGMENT_MAX_PARTS,
    OPENVPN_FRAGMENT_REASSEMBLY_MAX_BYTES, OPENVPN_FRAGMENT_REASSEMBLY_MAX_PACKET_BYTES,
    OPENVPN_FRAGMENT_REASSEMBLY_TIMEOUT, OPENVPN_FRAGMENT_RECEIVE_WINDOW,
    OPENVPN_FRAGMENT_SEQUENCE_MASK, OPENVPN_FRAGMENT_SEQUENCE_SHIFT, OPENVPN_FRAGMENT_SIZE_MASK,
    OPENVPN_FRAGMENT_SIZE_ROUND_SHIFT, OPENVPN_FRAGMENT_SIZE_SHIFT, OPENVPN_FRAGMENT_TYPE_LAST,
    OPENVPN_FRAGMENT_TYPE_MASK, OPENVPN_FRAGMENT_TYPE_PARTIAL, OPENVPN_FRAGMENT_TYPE_SHIFT,
    OPENVPN_FRAGMENT_TYPE_WHOLE, fragment_sequence_difference, prepend_fragment_header,
};
pub use lzo::{compress_lzo_block, decompress_lzo_block};
pub use policy::{
    AllowCompressionPolicy, COMPRESSION_DIRECTIVE_COMPRESS, COMPRESSION_DIRECTIVE_LZO,
    CompressionAlgorithm, CompressionDirective, CompressionSettings,
    parse_allow_compression_policy, resolve_compression_settings,
    resolve_effective_allow_compression_policy,
};

use compression::{LzoAdaptiveState, encode_lzo_frame_with_state};
use fragment::{FragmentationState, decode_fragment_with_state, encode_fragments_with_seq};

#[derive(Debug)]
struct DataChannelFramingInner {
    lzo_adaptive: LzoAdaptiveState,
    fragmentation: FragmentationState,
}

/// Combined OpenVPN data-channel compression + `--fragment` layer (`dataChannelFraming`).
#[derive(Debug)]
pub struct DataChannelFraming {
    compression: CompressionSettings,
    compress_outbound: bool,
    fragment_size: usize,
    inner: Mutex<DataChannelFramingInner>,
}

impl DataChannelFraming {
    /// Returns `None` when neither compression framing nor fragmentation is active
    /// (matching `newDataChannelFraming` returning `nil` in Go).
    pub fn new(
        compression: CompressionSettings,
        fragment: u32,
        allow_compression: AllowCompressionPolicy,
    ) -> Option<Self> {
        let fragment_size = fragment as usize;
        if !compression.framing_enabled() && fragment_size == 0 {
            return None;
        }
        Some(Self {
            compression,
            compress_outbound: compression.compresses_outbound(allow_compression),
            fragment_size,
            inner: Mutex::new(DataChannelFramingInner {
                lzo_adaptive: LzoAdaptiveState::default(),
                fragmentation: FragmentationState::new(),
            }),
        })
    }

    pub const fn compression(&self) -> CompressionSettings {
        self.compression
    }

    pub const fn compress_outbound(&self) -> bool {
        self.compress_outbound
    }

    pub const fn fragment_size(&self) -> usize {
        self.fragment_size
    }

    pub const fn payload_overhead(&self) -> usize {
        let mut overhead = self.compression.framing_overhead();
        if self.fragment_size > 0 {
            overhead += 4;
        }
        overhead
    }

    pub fn set_outgoing_sequence(&self, sequence: u8) {
        self.inner.lock().unwrap().fragmentation.outgoing_sequence =
            u32::from(sequence) & OPENVPN_FRAGMENT_SEQUENCE_MASK;
    }

    pub fn set_reassembly_limits(
        &self,
        timeout: Duration,
        max_bytes: usize,
        max_packet_bytes: usize,
    ) {
        let mut guard = self.inner.lock().unwrap();
        guard.fragmentation.reassembly_timeout = timeout;
        guard.fragmentation.reassembly_max_bytes = max_bytes;
        guard.fragmentation.reassembly_max_packet_bytes = max_packet_bytes;
    }

    pub fn encode(&self, payload: &[u8], fragment_size: isize) -> Result<Vec<Vec<u8>>> {
        self.encode_at(payload, fragment_size, Instant::now())
    }

    pub fn encode_at(
        &self,
        payload: &[u8],
        fragment_size: isize,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>> {
        let framed = match self.compression.algorithm {
            CompressionAlgorithm::None => payload.to_vec(),
            CompressionAlgorithm::Stub => {
                apply_stub_compression_frame(payload, self.compression.swap)
            }
            CompressionAlgorithm::Lz4 => {
                // Upstream lz4_compress emits the swapped no-compress stub when not compressing.
                apply_stub_compression_frame(payload, true)
            }
            CompressionAlgorithm::Lzo => {
                let mut guard = self.inner.lock().unwrap();
                encode_lzo_frame_with_state(
                    payload,
                    self.compress_outbound,
                    self.compression.adaptive,
                    &mut guard.lzo_adaptive,
                    now,
                )
            }
            CompressionAlgorithm::StubV2 | CompressionAlgorithm::Lz4V2 => {
                escape_v2_stub_compression(payload)
            }
        };

        if self.fragment_size == 0 {
            return Ok(vec![framed]);
        }
        encode_fragments_with_seq(&framed, fragment_size, || {
            self.inner
                .lock()
                .unwrap()
                .fragmentation
                .next_outgoing_sequence()
        })
    }

    /// Reassembles (if `--fragment` is enabled) and decompresses `payload`.
    /// Returns `Ok(None)` when an incoming fragment was buffered and awaits more parts.
    pub fn decode(&self, payload: &[u8]) -> Result<Option<Vec<u8>>> {
        self.decode_at(payload, Instant::now())
    }

    pub fn decode_at(&self, payload: &[u8], now: Instant) -> Result<Option<Vec<u8>>> {
        let reassembled = if self.fragment_size > 0 {
            let mut guard = self.inner.lock().unwrap();
            match decode_fragment_with_state(payload, &mut guard.fragmentation, now)? {
                Some(complete) => complete,
                None => return Ok(None),
            }
        } else {
            payload.to_vec()
        };

        let unframed = match self.compression.algorithm {
            CompressionAlgorithm::None => reassembled,
            CompressionAlgorithm::Stub => {
                unframe_stub_compression(&reassembled, self.compression.swap)?
            }
            CompressionAlgorithm::Lzo => decode_lzo_frame(&reassembled)?,
            CompressionAlgorithm::Lz4 => decode_lz4_v1_frame(&reassembled)?,
            CompressionAlgorithm::StubV2 | CompressionAlgorithm::Lz4V2 => {
                unwrap_v2_compression(&reassembled, self.compression.algorithm)?
            }
        };

        Ok(Some(unframed))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use crate::error::ErrorKind;

    use super::*;

    #[test]
    fn allow_compression_and_directive_resolution() {
        let settings = resolve_compression_settings("", "").unwrap();
        assert!(!settings.framing_enabled());
        assert_eq!(
            resolve_effective_allow_compression_policy("", settings).unwrap(),
            AllowCompressionPolicy::StubOnly
        );

        let lzo_settings = resolve_compression_settings("", "yes").unwrap();
        assert_eq!(lzo_settings.algorithm, CompressionAlgorithm::Lzo);
        assert!(!lzo_settings.swap);
        assert!(lzo_settings.non_stub_enabled());
        assert_eq!(
            resolve_effective_allow_compression_policy("", lzo_settings).unwrap(),
            AllowCompressionPolicy::Asymmetric
        );
        let conflict = resolve_effective_allow_compression_policy("no", lzo_settings).unwrap_err();
        assert!(conflict.is(ErrorKind::AllowCompressionConflict));

        let bad = parse_allow_compression_policy("invalid").unwrap_err();
        assert!(bad.is(ErrorKind::InvalidAllowCompression));
    }

    #[test]
    fn lzo1x_roundtrip_short_compressible_incompressible_rle_and_large() {
        // 1. Short inputs (0..=20 bytes)
        for len in [0usize, 1, 2, 3, 4, 5, 13, 14, 17, 18, 19] {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let comp = compress_lzo_block(&data);
            let decomp = decompress_lzo_block(&comp, OPENVPN_LZO_MAX_DECOMPRESSED_SIZE).unwrap();
            assert_eq!(decomp, data);
        }

        // 2. Repeating RLE run (overlapping lookbehind dist=1)
        let rle = vec![0xAAu8; 4096];
        let comp_rle = compress_lzo_block(&rle);
        assert!(comp_rle.len() < 100);
        let decomp_rle =
            decompress_lzo_block(&comp_rle, OPENVPN_LZO_MAX_DECOMPRESSED_SIZE).unwrap();
        assert_eq!(decomp_rle, rle);

        // 3. Pseudo-random incompressible (> 238 initial literal run)
        let mut rng_state = 0x1234_5678u32;
        let mut incompressible = vec![0u8; 1500];
        for b in &mut incompressible {
            rng_state = rng_state.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (rng_state >> 24) as u8;
        }
        let comp_inc = compress_lzo_block(&incompressible);
        let decomp_inc =
            decompress_lzo_block(&comp_inc, OPENVPN_LZO_MAX_DECOMPRESSED_SIZE).unwrap();
        assert_eq!(decomp_inc, incompressible);

        // 4. >4KB and >16KB inputs exercising M2, M3, and M4 (>16384 offset) matches!
        let mut large = Vec::with_capacity(24_000);
        let pattern = b"OpenVPN-LZO1X-long-distance-match-anchor-0123456789ABCDEF";
        large.extend_from_slice(pattern);
        for i in 0..20_000usize {
            rng_state = rng_state.wrapping_mul(1664525).wrapping_add(1013904223);
            large.push(((rng_state >> 16) as u8) ^ (i as u8));
        }
        // Repeat pattern > 16384 bytes later to trigger M4 match
        large.extend_from_slice(pattern);
        large.extend_from_slice(b"trailing-tail");

        let comp_large = compress_lzo_block(&large);
        let decomp_large =
            decompress_lzo_block(&comp_large, OPENVPN_LZO_MAX_DECOMPRESSED_SIZE).unwrap();
        assert_eq!(decomp_large, large);

        // Bounds check: max_out smaller than output must error safely
        assert!(decompress_lzo_block(&comp_large, large.len() - 1).is_err());
    }

    #[test]
    fn framing_lzo_lz4_stub_swap_and_v2_escape() {
        // Outbound LZO enabled (allow-compression yes)
        let lzo_settings = resolve_compression_settings("lzo", "").unwrap();
        let framing =
            DataChannelFraming::new(lzo_settings, 0, AllowCompressionPolicy::Yes).unwrap();
        let compressible = b"ABCD".repeat(80);
        let encoded = framing.encode(&compressible, 0).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(encoded[0][0], OPENVPN_LZO_COMPRESS_BYTE);
        assert_eq!(framing.decode(&encoded[0]).unwrap().unwrap(), compressible);

        // Stub + swap (compress stub)
        let stub_swap = resolve_compression_settings("stub", "").unwrap();
        let f_swap =
            DataChannelFraming::new(stub_swap, 0, AllowCompressionPolicy::StubOnly).unwrap();
        let pkt = b"\x45\x00\x00\x14hello";
        let enc_swap = f_swap.encode(pkt, 0).unwrap();
        assert_eq!(enc_swap[0][0], OPENVPN_NO_COMPRESS_BYTE_SWAP);
        assert_eq!(*enc_swap[0].last().unwrap(), 0x45);
        assert_eq!(f_swap.decode(&enc_swap[0]).unwrap().unwrap(), pkt);

        // LZ4 v1 incoming compressed block + LZ4 v2 incoming compressed block + 0x50 escape
        let raw_lz4_input = b"LZ4-compressible-payload-".repeat(12);
        let lz4_block = lz4_flex::block::compress(&raw_lz4_input);
        let mut lz4_v1_wire = Vec::with_capacity(1 + lz4_block.len());
        lz4_v1_wire.push(OPENVPN_LZ4_COMPRESS_BYTE);
        lz4_v1_wire.extend_from_slice(&lz4_block[1..]);
        lz4_v1_wire.push(lz4_block[0]);

        let lz4_v1_settings = resolve_compression_settings("lz4", "").unwrap();
        let f_lz4_v1 =
            DataChannelFraming::new(lz4_v1_settings, 0, AllowCompressionPolicy::Asymmetric)
                .unwrap();
        assert_eq!(
            f_lz4_v1.decode(&lz4_v1_wire).unwrap().unwrap(),
            raw_lz4_input
        );

        let lz4_v2_settings = resolve_compression_settings("lz4-v2", "").unwrap();
        let f_lz4_v2 =
            DataChannelFraming::new(lz4_v2_settings, 0, AllowCompressionPolicy::Asymmetric)
                .unwrap();
        let mut lz4_v2_wire = vec![
            OPENVPN_COMPRESS_V2_INDICATOR_BYTE,
            OPENVPN_COMPRESS_V2_SUBTYPE_LZ4,
        ];
        lz4_v2_wire.extend_from_slice(&lz4_block);
        assert_eq!(
            f_lz4_v2.decode(&lz4_v2_wire).unwrap().unwrap(),
            raw_lz4_input
        );

        // V2 leading 0x50 escape round-trip
        let starts_with_50 = b"\x50\x01\x02\x03uncompressed";
        let escaped = f_lz4_v2.encode(starts_with_50, 0).unwrap();
        assert_eq!(
            &escaped[0][..2],
            &[
                OPENVPN_COMPRESS_V2_INDICATOR_BYTE,
                OPENVPN_COMPRESS_V2_SUBTYPE_NONE
            ]
        );
        assert_eq!(
            f_lz4_v2.decode(&escaped[0]).unwrap().unwrap(),
            starts_with_50
        );
    }

    #[test]
    fn fragmentation_out_of_order_and_sequence_wrap_around() {
        let sender = DataChannelFraming::new(
            CompressionSettings::default(),
            500,
            AllowCompressionPolicy::StubOnly,
        )
        .unwrap();
        let receiver = DataChannelFraming::new(
            CompressionSettings::default(),
            500,
            AllowCompressionPolicy::StubOnly,
        )
        .unwrap();

        // Start outgoing sequence at 254 to exercise 254 -> 255 -> 0 -> 1 wrap-around!
        sender.set_outgoing_sequence(254);
        assert_eq!(fragment_sequence_difference(0, 255), 1);
        assert_eq!(fragment_sequence_difference(255, 0), -1);

        let t0 = Instant::now();
        for seq_iter in 0..4u8 {
            let payload: Vec<u8> = (0..1100)
                .map(|i| (i as u8).wrapping_add(seq_iter))
                .collect();
            let mut frags = sender.encode_at(&payload, 400, t0).unwrap();
            assert_eq!(frags.len(), 3);
            // Deliver out of order: last, first, middle
            frags.swap(0, 2);
            assert!(receiver.decode_at(&frags[0], t0).unwrap().is_none());
            assert!(receiver.decode_at(&frags[1], t0).unwrap().is_none());
            let reassembled = receiver.decode_at(&frags[2], t0).unwrap().unwrap();
            assert_eq!(reassembled, payload);
        }

        // Verify expiry cleans up stale partial buffers
        receiver.set_reassembly_limits(Duration::from_secs(5), 4 << 20, 65535);
        let partial_frags = sender.encode_at(&vec![0x77; 900], 400, t0).unwrap();
        assert!(receiver.decode_at(&partial_frags[0], t0).unwrap().is_none());
        let later = t0 + Duration::from_secs(6);
        assert!(
            receiver
                .decode_at(&partial_frags[1], later)
                .unwrap()
                .is_none()
        );
        // Because frag[0] expired before frag[1] + frag[2], completing only 1+2 should remain incomplete
        assert!(
            receiver
                .decode_at(&partial_frags[2], later)
                .unwrap()
                .is_none()
        );
    }
}
