use std::net::SocketAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::crypto::{
    SessionIdHmacSigner, TLS_CRYPT_V2_EARLY_NEGOTIATION_FLAG_RESEND_WKC,
    TLS_CRYPT_V2_TLV_TYPE_EARLY_NEGOTIATION_FLAGS, TlsControlProtection,
    is_possible_udp_pre_decrypt_packet, seed_udp_protection_after_challenge,
    tls_crypt_v2_reset_announces_early_negotiation,
};
use crate::error::{Error, Result};
use crate::proto::{Opcode, Packet, SessionID};
use crate::server::resource_policy::ServerResourcePolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpPreDecryptVerdict {
    Drop,
    Challenge,
    Accept,
}

pub struct UdpPreDecryptResult {
    pub verdict: UdpPreDecryptVerdict,
    pub packet: Option<Packet>,
    pub protection: TlsControlProtection,
    pub challenge: Vec<u8>,
    pub server_session_id: SessionID,
    pub client_session_id: SessionID,
    pub direct_reset: bool,
}

impl UdpPreDecryptResult {
    pub fn drop_verdict() -> Self {
        Self {
            verdict: UdpPreDecryptVerdict::Drop,
            packet: None,
            protection: TlsControlProtection::default(),
            challenge: Vec::new(),
            server_session_id: [0u8; 8],
            client_session_id: [0u8; 8],
            direct_reset: false,
        }
    }
}

pub fn validate_initial_client_reset(packet: &Packet) -> Result<()> {
    if packet.key_id != 0 {
        return Err(Error::msg("invalid initial OpenVPN client reset key-id"));
    }
    if packet.opcode != Opcode::CONTROL_HARD_RESET_CLIENT_V2
        && packet.opcode != Opcode::CONTROL_HARD_RESET_CLIENT_V3
    {
        return Err(Error::msg("invalid initial OpenVPN client reset opcode"));
    }
    if packet.id != 0 || !packet.acknowledgment_ids.is_empty() || !packet.payload.is_empty() {
        return Err(Error::msg("invalid initial OpenVPN client reset state"));
    }
    Ok(())
}

pub fn decode_udp_pre_decrypt_packet(
    static_protection: &TlsControlProtection,
    raw_packet: &[u8],
) -> Result<(Packet, TlsControlProtection, bool)> {
    if raw_packet.is_empty() {
        return Err(Error::msg("invalid empty tls control packet"));
    }
    let opcode = Opcode::from_u8(raw_packet[0] >> 3);
    let protection = static_protection.new_session_protection();
    let packet_bytes = protection.decode_incoming_control_packet(raw_packet)?;
    let packet = Packet::parse(&packet_bytes)?;
    if packet.opcode != opcode {
        return Err(Error::msg("UDP pre-decrypt opcode mismatch"));
    }
    let early_negotiation = opcode == Opcode::CONTROL_HARD_RESET_CLIENT_V3
        && tls_crypt_v2_reset_announces_early_negotiation(raw_packet);
    Ok((packet, protection, early_negotiation))
}

pub fn encode_udp_pre_decrypt_packet(
    packet: &Packet,
    protection: &TlsControlProtection,
) -> Result<Vec<u8>> {
    let raw_packet = packet.bytes()?;
    Ok(protection.encode_outgoing_control_packet(&raw_packet))
}

pub fn is_possible_predecrypt(raw_packet: &[u8]) -> bool {
    is_possible_udp_pre_decrypt_packet(raw_packet)
}

pub fn pre_decrypt_udp_packet(
    static_protection: &TlsControlProtection,
    signer: &SessionIdHmacSigner,
    resource_policy: &ServerResourcePolicy,
    crypt_v2_force_cookie: bool,
    raw_packet: &[u8],
    peer_address: SocketAddr,
    now: Instant,
) -> Result<UdpPreDecryptResult> {
    let (packet, protection, early_negotiation) =
        decode_udp_pre_decrypt_packet(static_protection, raw_packet)?;
    if packet.key_id != 0 || packet.local_session_id == [0u8; 8] {
        return Err(Error::msg("invalid UDP pre-decrypt identity"));
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    match packet.opcode {
        Opcode::CONTROL_HARD_RESET_CLIENT_V2 | Opcode::CONTROL_HARD_RESET_CLIENT_V3 => {
            validate_initial_client_reset(&packet)?;
            if !resource_policy.allow_initial_packet(now) {
                return Err(Error::msg("initial packet rate limit exceeded"));
            }
            if packet.opcode == Opcode::CONTROL_HARD_RESET_CLIENT_V3 && !early_negotiation {
                if crypt_v2_force_cookie {
                    return Err(Error::msg(
                        "tls-crypt-v2 client does not support stateless cookie negotiation",
                    ));
                }
                return Ok(UdpPreDecryptResult {
                    verdict: UdpPreDecryptVerdict::Accept,
                    packet: Some(packet),
                    protection,
                    challenge: Vec::new(),
                    server_session_id: [0u8; 8],
                    client_session_id: [0u8; 8],
                    direct_reset: true,
                });
            }

            let server_session_id = signer.derive_session_id_at(
                packet.local_session_id,
                Some(peer_address),
                now_unix,
                0,
            );
            let mut challenge_packet = Packet::new(Opcode::CONTROL_HARD_RESET_SERVER_V2, 0, &[]);
            challenge_packet.local_session_id = server_session_id;
            challenge_packet.acknowledgment_ids = vec![packet.id];
            challenge_packet.remote_session_id = packet.local_session_id;
            challenge_packet.id = 0;
            if packet.opcode == Opcode::CONTROL_HARD_RESET_CLIENT_V3 {
                challenge_packet.payload = vec![
                    0x00,
                    TLS_CRYPT_V2_TLV_TYPE_EARLY_NEGOTIATION_FLAGS as u8,
                    0x00,
                    0x02,
                    0x00,
                    TLS_CRYPT_V2_EARLY_NEGOTIATION_FLAG_RESEND_WKC as u8,
                ];
            }
            let challenge = encode_udp_pre_decrypt_packet(&challenge_packet, &protection)?;
            Ok(UdpPreDecryptResult {
                verdict: UdpPreDecryptVerdict::Challenge,
                packet: None,
                protection: TlsControlProtection::default(),
                challenge,
                server_session_id,
                client_session_id: packet.local_session_id,
                direct_reset: false,
            })
        }
        Opcode::CONTROL_V1 | Opcode::ACKNOWLEDGMENT_V1 | Opcode::CONTROL_WKC_V1 => {
            if packet.acknowledgment_ids.is_empty() || packet.remote_session_id == [0u8; 8] {
                return Err(Error::msg("missing UDP session-id cookie"));
            }
            if !signer.validate_at(
                packet.local_session_id,
                Some(peer_address),
                packet.remote_session_id,
                now_unix,
            ) {
                return Err(Error::msg("invalid UDP session-id cookie"));
            }
            seed_udp_protection_after_challenge(&protection);
            let server_session_id = packet.remote_session_id;
            let client_session_id = packet.local_session_id;
            Ok(UdpPreDecryptResult {
                verdict: UdpPreDecryptVerdict::Accept,
                packet: Some(packet),
                protection,
                challenge: Vec::new(),
                server_session_id,
                client_session_id,
                direct_reset: false,
            })
        }
        _ => Err(Error::msg("invalid UDP pre-decrypt opcode")),
    }
}
