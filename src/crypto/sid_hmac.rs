use std::net::{IpAddr, SocketAddr};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::Result;
use crate::ip_prefix::unmap_ip;
use crate::proto::{SESSION_ID_LENGTH, SessionID};

pub const DEFAULT_HANDSHAKE_WINDOW_SECONDS: i64 = 60;
pub const SESSION_ID_HMAC_PAST_BUCKETS: i64 = 2;
pub const SESSION_ID_HMAC_FUTURE_BUCKETS: i64 = 1;

type HmacSha256 = Hmac<Sha256>;

/// Stateless UDP cookie signer/validator matching `session_id_hmac.go`.
#[derive(Debug, Clone)]
pub struct SessionIdHmacSigner {
    hmac_key: [u8; 32],
    handwindow: i64,
}

pub type SessionIDHMACSigner = SessionIdHmacSigner;

impl SessionIdHmacSigner {
    pub fn new() -> Result<Self> {
        Self::with_handwindow(DEFAULT_HANDSHAKE_WINDOW_SECONDS)
    }

    pub fn with_handwindow(handwindow: i64) -> Result<Self> {
        let mut hmac_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut hmac_key);
        Ok(Self::from_key(hmac_key, handwindow))
    }

    pub fn from_key(hmac_key: [u8; 32], handwindow: i64) -> Self {
        let effective_window = if handwindow > 0 {
            handwindow
        } else {
            DEFAULT_HANDSHAKE_WINDOW_SECONDS
        };
        Self {
            hmac_key,
            handwindow: effective_window,
        }
    }

    pub fn derive_session_id_at(
        &self,
        client_session_id: SessionID,
        peer_address: Option<SocketAddr>,
        current_time: i64,
        offset: i64,
    ) -> SessionID {
        let addr_bytes = match peer_address {
            Some(addr) => session_id_hmac_udp_address(addr),
            None => Vec::new(),
        };
        self.derive_session_id_with_address_bytes(
            client_session_id,
            &addr_bytes,
            current_time,
            offset,
        )
    }

    pub fn derive_session_id_with_address_bytes(
        &self,
        client_session_id: SessionID,
        encoded_address: &[u8],
        current_time: i64,
        offset: i64,
    ) -> SessionID {
        let divisor = ((self.handwindow + 1) / 2).max(1);
        let bucket = (current_time / divisor) as u32;
        let bucket = bucket.wrapping_add(offset as u32);

        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC-SHA256 accepts 32-byte key");
        mac.update(&bucket.to_be_bytes());
        mac.update(encoded_address);
        mac.update(&client_session_id);
        let digest = mac.finalize().into_bytes();

        let mut derived = [0u8; SESSION_ID_LENGTH];
        derived.copy_from_slice(&digest[..SESSION_ID_LENGTH]);
        derived
    }

    pub fn validate_at(
        &self,
        expected_client_session_id: SessionID,
        peer_address: Option<SocketAddr>,
        server_session_id: SessionID,
        current_time: i64,
    ) -> bool {
        let addr_bytes = match peer_address {
            Some(addr) => session_id_hmac_udp_address(addr),
            None => Vec::new(),
        };
        self.validate_with_address_bytes(
            expected_client_session_id,
            &addr_bytes,
            server_session_id,
            current_time,
        )
    }

    pub fn validate_with_address_bytes(
        &self,
        expected_client_session_id: SessionID,
        encoded_address: &[u8],
        server_session_id: SessionID,
        current_time: i64,
    ) -> bool {
        for offset in -SESSION_ID_HMAC_PAST_BUCKETS..=SESSION_ID_HMAC_FUTURE_BUCKETS {
            let expected = self.derive_session_id_with_address_bytes(
                expected_client_session_id,
                encoded_address,
                current_time,
                offset,
            );
            if bool::from(expected.ct_eq(&server_session_id)) {
                return true;
            }
        }
        false
    }
}

/// Encodes a UDP `SocketAddr` identically to `sessionIDHMACAddress(*net.UDPAddr)` in Go.
pub fn session_id_hmac_udp_address(peer_address: SocketAddr) -> Vec<u8> {
    let zone = match peer_address {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id().to_string(),
        _ => String::new(),
    };
    session_id_hmac_udp_address_with_zone(peer_address, &zone)
}

pub fn session_id_hmac_udp_address_with_zone(peer_address: SocketAddr, zone: &str) -> Vec<u8> {
    let zone_bytes = zone.as_bytes();
    match unmap_ip(peer_address.ip()) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let mut encoded = Vec::with_capacity(1 + 4 + 2 + 2 + zone_bytes.len());
            encoded.push(4u8);
            encoded.extend_from_slice(&octets);
            encoded.extend_from_slice(&peer_address.port().to_be_bytes());
            encoded.extend_from_slice(&(zone_bytes.len() as u16).to_be_bytes());
            encoded.extend_from_slice(zone_bytes);
            encoded
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut encoded = Vec::with_capacity(1 + 16 + 2 + 2 + zone_bytes.len());
            encoded.push(6u8);
            encoded.extend_from_slice(&octets);
            encoded.extend_from_slice(&peer_address.port().to_be_bytes());
            encoded.extend_from_slice(&(zone_bytes.len() as u16).to_be_bytes());
            encoded.extend_from_slice(zone_bytes);
            encoded
        }
    }
}

/// Encodes a non-UDP `(network, address)` pair identically to `sessionIDHMACAddress` fallback in Go.
pub fn session_id_hmac_custom_address(network: &str, address: &str) -> Vec<u8> {
    let net_bytes = network.as_bytes();
    let addr_bytes = address.as_bytes();
    let mut encoded = Vec::with_capacity(4 + net_bytes.len() + addr_bytes.len());
    encoded.extend_from_slice(&(net_bytes.len() as u16).to_be_bytes());
    encoded.extend_from_slice(net_bytes);
    encoded.extend_from_slice(&(addr_bytes.len() as u16).to_be_bytes());
    encoded.extend_from_slice(addr_bytes);
    encoded
}
