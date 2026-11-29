use std::net::{IpAddr, SocketAddr};

use crate::crypto::DataCodec;
use crate::framing::DataChannelFraming;
use crate::ip_prefix::unmap_ip;
use crate::options::{MSS_FIX_MODE_FIXED, MSS_FIX_MODE_MTU};

pub const IP_HEADER_VERSION_IPV4: u8 = 4;
pub const IP_HEADER_VERSION_IPV6: u8 = 6;
pub const IPV4_HEADER_MIN_LENGTH: usize = 20;
pub const IPV6_HEADER_LENGTH: usize = 40;
pub const IP_PROTOCOL_TCP: u8 = 6;

pub const UDP_HEADER_LENGTH: usize = 8;

pub const TCP_HEADER_MIN_LENGTH: usize = 20;
pub const TCP_CHECKSUM_OFFSET: usize = 16;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_OPTION_KIND_END: u8 = 0;
pub const TCP_OPTION_KIND_NOP: u8 = 1;
pub const TCP_OPTION_KIND_MSS: u8 = 2;
pub const TCP_MSS_OPTION_LENGTH: usize = 4;

/// TCP SYN Maximum Segment Size clamper (`mssClamp` in `mss_clamp.go`).
///
/// Upstream gates `mss_fixup` on `--mssfix` rather than the computed signed budget and casts
/// that signed budget to `uint16_t` in `mss_fixup_ipv4` (and `maxmss - 20` in `mss_fixup_ipv6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MssClamp {
    pub enabled: bool,
    pub maximum_segment_size: u16,
}

impl MssClamp {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            maximum_segment_size: 0,
        }
    }

    pub const fn new(maximum_segment_size: u16) -> Self {
        Self {
            enabled: true,
            maximum_segment_size,
        }
    }

    pub fn apply(&self, packet: &[u8]) -> Vec<u8> {
        if !self.enabled {
            return packet.to_vec();
        }
        let mut cloned = packet.to_vec();
        if !self.apply_in_place(&mut cloned) {
            return packet.to_vec();
        }
        cloned
    }

    pub fn apply_in_place(&self, packet: &mut [u8]) -> bool {
        if !self.enabled {
            return false;
        }
        let mut effective_max_segment_size = self.maximum_segment_size;
        if packet
            .first()
            .is_some_and(|b| (b >> 4) == IP_HEADER_VERSION_IPV6)
        {
            effective_max_segment_size = effective_max_segment_size
                .wrapping_sub((IPV6_HEADER_LENGTH - IPV4_HEADER_MIN_LENGTH) as u16);
        }
        let Some(tcp_segment) = locate_tcp_syn_segment_mut(packet) else {
            return false;
        };
        clamp_tcp_syn_segment_mss(tcp_segment, effective_max_segment_size)
    }
}

pub fn calculate_mss_clamp(
    mss_fix: u32,
    mss_fix_mode: &str,
    data_framing: Option<&DataChannelFraming>,
    codec: &dyn DataCodec,
    mut packet_header_size: usize,
    outer_transport_overhead: usize,
) -> MssClamp {
    if mss_fix == 0 {
        return MssClamp::default();
    }
    if mss_fix_mode == MSS_FIX_MODE_FIXED {
        let max_mss =
            mss_fix.wrapping_sub((IPV4_HEADER_MIN_LENGTH + TCP_HEADER_MIN_LENGTH) as u32) as u16;
        return MssClamp {
            enabled: true,
            maximum_segment_size: max_mss,
        };
    }
    if mss_fix_mode == MSS_FIX_MODE_MTU {
        packet_header_size += outer_transport_overhead;
    }
    let framing_overhead = data_framing.map_or(0, DataChannelFraming::payload_overhead);
    let payload_budget = calculate_data_payload_budget(
        mss_fix as usize,
        codec,
        packet_header_size,
        IPV4_HEADER_MIN_LENGTH + TCP_HEADER_MIN_LENGTH + framing_overhead,
    );
    MssClamp {
        enabled: true,
        maximum_segment_size: payload_budget as u16,
    }
}

pub fn calculate_data_payload_budget(
    packet_size: usize,
    codec: &dyn DataCodec,
    packet_header_size: usize,
    fixed_payload_size: usize,
) -> isize {
    let minimum_packet_length = packet_header_size + codec.encoded_length(fixed_payload_size);
    if minimum_packet_length >= packet_size {
        return (packet_size as isize) - (minimum_packet_length as isize);
    }
    let mut minimum_payload_size = 1usize;
    let mut maximum_payload_size = packet_size;
    while minimum_payload_size < maximum_payload_size {
        let candidate_payload_size =
            minimum_payload_size + (maximum_payload_size - minimum_payload_size).div_ceil(2);
        let encoded_packet_length =
            packet_header_size + codec.encoded_length(fixed_payload_size + candidate_payload_size);
        if encoded_packet_length <= packet_size {
            minimum_payload_size = candidate_payload_size;
        } else {
            maximum_payload_size = candidate_payload_size - 1;
        }
    }
    minimum_payload_size as isize
}

pub fn openvpn_outer_transport_overhead(
    protocol: &str,
    remote_address: Option<SocketAddr>,
) -> usize {
    let is_ipv6 = match remote_address.map(|sa| unmap_ip(sa.ip())) {
        Some(IpAddr::V6(_)) => true,
        Some(IpAddr::V4(_)) => false,
        None => protocol.ends_with('6'),
    };
    let ip_header_size = if is_ipv6 {
        IPV6_HEADER_LENGTH
    } else {
        IPV4_HEADER_MIN_LENGTH
    };
    if protocol.starts_with("tcp") {
        ip_header_size + TCP_HEADER_MIN_LENGTH
    } else {
        ip_header_size + UDP_HEADER_LENGTH
    }
}

fn locate_tcp_syn_segment_mut(packet: &mut [u8]) -> Option<&mut [u8]> {
    if packet.is_empty() {
        return None;
    }
    let ip_header_length = match packet[0] >> 4 {
        IP_HEADER_VERSION_IPV4 => {
            if packet.len() < IPV4_HEADER_MIN_LENGTH {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
            if total_len != packet.len() || (frag_field & 0x3fff) != 0 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < IPV4_HEADER_MIN_LENGTH || ihl > packet.len() {
                return None;
            }
            if packet[9] != IP_PROTOCOL_TCP {
                return None;
            }
            ihl
        }
        IP_HEADER_VERSION_IPV6 => {
            if packet.len() < IPV6_HEADER_LENGTH {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if payload_len + IPV6_HEADER_LENGTH != packet.len() {
                return None;
            }
            if packet[6] != IP_PROTOCOL_TCP {
                return None;
            }
            IPV6_HEADER_LENGTH
        }
        _ => return None,
    };

    let tcp_segment = &mut packet[ip_header_length..];
    if tcp_segment.len() < TCP_HEADER_MIN_LENGTH {
        return None;
    }
    if (tcp_segment[13] & TCP_FLAG_SYN) == 0 {
        return None;
    }
    Some(tcp_segment)
}

fn clamp_tcp_syn_segment_mss(tcp_segment: &mut [u8], max_segment_size: u16) -> bool {
    let data_offset = ((tcp_segment[12] >> 4) as usize) * 4;
    if data_offset < TCP_HEADER_MIN_LENGTH || data_offset > tcp_segment.len() {
        return false;
    }
    let mut clamped = false;
    let mut option_offset = TCP_HEADER_MIN_LENGTH;
    while option_offset < data_offset {
        let kind = tcp_segment[option_offset];
        if kind == TCP_OPTION_KIND_END {
            break;
        }
        if kind == TCP_OPTION_KIND_NOP {
            option_offset += 1;
            continue;
        }
        if option_offset + 1 >= data_offset {
            break;
        }
        let option_length = tcp_segment[option_offset + 1] as usize;
        if option_length < 2 || option_offset + option_length > data_offset {
            break;
        }
        if kind != TCP_OPTION_KIND_MSS || option_length != TCP_MSS_OPTION_LENGTH {
            option_offset += option_length;
            continue;
        }
        let value_offset = option_offset + 2;
        let advertised_mss =
            u16::from_be_bytes([tcp_segment[value_offset], tcp_segment[value_offset + 1]]);
        if advertised_mss > max_segment_size {
            let new_bytes = max_segment_size.to_be_bytes();
            tcp_segment[value_offset] = new_bytes[0];
            tcp_segment[value_offset + 1] = new_bytes[1];
            update_tcp_checksum_for_field_rewrite(
                tcp_segment,
                value_offset,
                advertised_mss,
                max_segment_size,
            );
            clamped = true;
        }
        option_offset += option_length;
    }
    clamped
}

fn update_tcp_checksum_for_field_rewrite(
    tcp_segment: &mut [u8],
    field_offset: usize,
    mut previous_value: u16,
    mut updated_value: u16,
) {
    if !field_offset.is_multiple_of(2) {
        previous_value = previous_value.swap_bytes();
        updated_value = updated_value.swap_bytes();
    }
    let current_checksum = u16::from_be_bytes([
        tcp_segment[TCP_CHECKSUM_OFFSET],
        tcp_segment[TCP_CHECKSUM_OFFSET + 1],
    ]);
    let updated_checksum =
        incrementally_update_checksum16(current_checksum, previous_value, updated_value);
    let bytes = updated_checksum.to_be_bytes();
    tcp_segment[TCP_CHECKSUM_OFFSET] = bytes[0];
    tcp_segment[TCP_CHECKSUM_OFFSET + 1] = bytes[1];
}

pub fn incrementally_update_checksum16(current_checksum: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = u32::from(!current_checksum) + u32::from(!old_word) + u32::from(new_word);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::crypto::new_tls_data_codec;
    use crate::framing::{
        AllowCompressionPolicy, DataChannelFraming, resolve_compression_settings,
    };

    use super::*;

    fn ones_complement_checksum(pseudo_and_tcp: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = pseudo_and_tcp.chunks_exact(2);
        for c in &mut chunks {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let &[rem] = chunks.remainder() {
            sum += u32::from(u16::from_be_bytes([rem, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_ipv4_tcp_syn(mss: u16, odd_nop_align: bool, flags: u8) -> Vec<u8> {
        let options: Vec<u8> = if odd_nop_align {
            // NOP (1B) + MSS (4B: kind=2, len=4, mss) + NOP + NOP + END (padded to 8 bytes)
            vec![
                TCP_OPTION_KIND_NOP,
                TCP_OPTION_KIND_MSS,
                4,
                (mss >> 8) as u8,
                mss as u8,
                TCP_OPTION_KIND_NOP,
                TCP_OPTION_KIND_NOP,
                TCP_OPTION_KIND_END,
            ]
        } else {
            vec![TCP_OPTION_KIND_MSS, 4, (mss >> 8) as u8, mss as u8]
        };
        let tcp_len = 20 + options.len();
        let total_len = 20 + tcp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF set, offset 0
        pkt[8] = 64;
        pkt[9] = IP_PROTOCOL_TCP;
        pkt[12..16].copy_from_slice(&[10, 8, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 8, 0, 1]);

        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = (((tcp_len / 4) as u8) << 4) & 0xf0;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(&options);

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, IP_PROTOCOL_TCP]);
        pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let csum = ones_complement_checksum(&pseudo);
        pkt[20 + TCP_CHECKSUM_OFFSET..20 + TCP_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn verify_ipv4_tcp_checksum(pkt: &[u8]) -> bool {
        let tcp_len = pkt.len() - 20;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, IP_PROTOCOL_TCP]);
        pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        ones_complement_checksum(&pseudo) == 0
    }

    fn build_ipv6_tcp_syn(mss: u16) -> Vec<u8> {
        let options = [TCP_OPTION_KIND_MSS, 4, (mss >> 8) as u8, mss as u8];
        let tcp_len = 20 + options.len();
        let mut pkt = vec![0u8; 40 + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = IP_PROTOCOL_TCP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        let tcp = &mut pkt[40..];
        tcp[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&8443u16.to_be_bytes());
        tcp[12] = (((tcp_len / 4) as u8) << 4) & 0xf0;
        tcp[13] = TCP_FLAG_SYN;
        tcp[20..].copy_from_slice(&options);

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[8..40]);
        pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, IP_PROTOCOL_TCP]);
        pseudo.extend_from_slice(&pkt[40..]);
        let csum = ones_complement_checksum(&pseudo);
        pkt[40 + TCP_CHECKSUM_OFFSET..40 + TCP_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn verify_ipv6_tcp_checksum(pkt: &[u8]) -> bool {
        let tcp_len = pkt.len() - 40;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[8..40]);
        pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, IP_PROTOCOL_TCP]);
        pseudo.extend_from_slice(&pkt[40..]);
        ones_complement_checksum(&pseudo) == 0
    }

    #[test]
    fn ipv4_and_ipv6_mss_clamp_and_checksums() {
        let clamp = MssClamp::new(1360);

        // Even-aligned IPv4 SYN
        let syn4 = build_ipv4_tcp_syn(1460, false, TCP_FLAG_SYN);
        assert!(verify_ipv4_tcp_checksum(&syn4));
        let clamped4 = clamp.apply(&syn4);
        assert_eq!(u16::from_be_bytes([clamped4[42], clamped4[43]]), 1360);
        assert!(verify_ipv4_tcp_checksum(&clamped4));

        // Odd-offset NOP-aligned IPv4 SYN+ACK
        let syn4_odd = build_ipv4_tcp_syn(1460, true, TCP_FLAG_SYN | 0x10);
        assert!(verify_ipv4_tcp_checksum(&syn4_odd));
        let clamped4_odd = clamp.apply(&syn4_odd);
        assert_eq!(
            u16::from_be_bytes([clamped4_odd[43], clamped4_odd[44]]),
            1360
        );
        assert!(verify_ipv4_tcp_checksum(&clamped4_odd));

        // Non-SYN ACK must be untouched
        let ack_only = build_ipv4_tcp_syn(1460, false, 0x10);
        assert_eq!(clamp.apply(&ack_only), ack_only);

        // IPv6 SYN subtracts 20 extra bytes (1360 - 20 = 1340)
        let syn6 = build_ipv6_tcp_syn(1440);
        assert!(verify_ipv6_tcp_checksum(&syn6));
        let clamped6 = clamp.apply(&syn6);
        assert_eq!(u16::from_be_bytes([clamped6[62], clamped6[63]]), 1340);
        assert!(verify_ipv6_tcp_checksum(&clamped6));
    }

    #[test]
    fn mss_payload_budget_cbc_aead_and_underflow() {
        let km = [0x11u8; 256];
        let gcm =
            new_tls_data_codec(&km, false, "AES-256-GCM", "", 64, Duration::from_secs(15)).unwrap();
        let cbc = new_tls_data_codec(
            &km,
            false,
            "AES-256-CBC",
            "SHA256",
            64,
            Duration::from_secs(15),
        )
        .unwrap();

        // AEAD DATA_V2 header=4 + AEAD(4+16)=20 + IPv4/TCP(40) = 64 overhead -> 1400 - 64 = 1336
        let clamp_gcm = calculate_mss_clamp(1400, "", None, gcm.as_ref(), 4, 28);
        assert!(clamp_gcm.enabled);
        assert_eq!(clamp_gcm.maximum_segment_size, 1336);

        // MTU mode subtracts outer UDPv4 overhead (28) as well -> 1308
        let clamp_mtu = calculate_mss_clamp(1400, MSS_FIX_MODE_MTU, None, gcm.as_ref(), 4, 28);
        assert_eq!(clamp_mtu.maximum_segment_size, 1308);

        // Fixed mode ignores cipher overhead -> 1400 - 40 = 1360
        let clamp_fixed = calculate_mss_clamp(1400, MSS_FIX_MODE_FIXED, None, cbc.as_ref(), 4, 28);
        assert_eq!(clamp_fixed.maximum_segment_size, 1360);

        // CBC step-function budget check with LZO framing + fragmentation
        let lzo = resolve_compression_settings("lzo", "").unwrap();
        let framing = DataChannelFraming::new(lzo, 1300, AllowCompressionPolicy::StubOnly).unwrap();
        let clamp_cbc = calculate_mss_clamp(1400, "", Some(&framing), cbc.as_ref(), 4, 28);
        assert!(clamp_cbc.enabled);
        let max_plain = 40 + framing.payload_overhead() + (clamp_cbc.maximum_segment_size as usize);
        assert!(4 + cbc.encoded_length(max_plain) <= 1400);
        assert!(4 + cbc.encoded_length(max_plain + 1) > 1400);

        // Underflow budget: tiny mss_fix smaller than minimum packet overhead must not panic
        // and must wrap signed budget to u16 identically to Go/upstream OpenVPN!
        let underflow_budget = calculate_data_payload_budget(30, gcm.as_ref(), 4, 40);
        assert_eq!(underflow_budget, 30 - 64); // -34
        let clamp_underflow = calculate_mss_clamp(30, "", None, gcm.as_ref(), 4, 28);
        assert!(clamp_underflow.enabled);
        assert_eq!(clamp_underflow.maximum_segment_size, (-34isize) as u16);

        // IPv6 wrapping subtraction when maximum_segment_size < 20 must also not panic
        let tiny_fixed = calculate_mss_clamp(45, MSS_FIX_MODE_FIXED, None, gcm.as_ref(), 4, 28);
        assert_eq!(tiny_fixed.maximum_segment_size, 5);
        let mut syn6 = build_ipv6_tcp_syn(1440);
        assert!(!tiny_fixed.apply_in_place(&mut syn6)); // 5u16.wrapping_sub(20) = 65521 >= 1440

        // Outer transport overhead IPv4 / IPv6 / IPv4-mapped IPv6
        assert_eq!(
            openvpn_outer_transport_overhead("udp", Some("198.51.100.1:1194".parse().unwrap())),
            28
        );
        assert_eq!(
            openvpn_outer_transport_overhead(
                "udp",
                Some("[::ffff:198.51.100.1]:1194".parse().unwrap())
            ),
            28
        );
        assert_eq!(
            openvpn_outer_transport_overhead("tcp", Some("[2001:db8::1]:443".parse().unwrap())),
            60
        );
        assert_eq!(openvpn_outer_transport_overhead("udp6", None), 48);
    }
}
