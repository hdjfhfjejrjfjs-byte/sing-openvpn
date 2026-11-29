use std::time::Duration;

use rand::RngCore;

use crate::error::{Error, ErrorKind, Result};

pub const PACKET_ID_WRAP_TRIGGER: u32 = 0xFF00_0000;
pub const SWEET32_CIPHER_RENEGOTIATION_BYTES_CLAMP: u64 = 64 * 1024 * 1024;
pub const AES_GCM_USAGE_LIMIT: u64 = (((1u64 << 36) - 1) / 8) * 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataRenegotiationDirection {
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DataRenegotiationDirectionUsage {
    pub highest_packet_id: u32,
    pub plaintext_blocks: u64,
}

/// Per-key-state byte, packet, packet-ID wrap, and AEAD block limit tracker (`renegotiation.go`).
#[derive(Debug, Clone, Default)]
pub struct DataRenegotiationBudget {
    pub bytes_limit: u64,
    pub packets_limit: u64,
    pub aead_usage_limit: u64,
    pub active_key_id: u8,
    pub bytes_transferred: u64,
    pub packets_transferred: u64,
    pub send_usage: DataRenegotiationDirectionUsage,
    pub receive_usage: DataRenegotiationDirectionUsage,
}

impl DataRenegotiationBudget {
    pub fn new(
        cipher_name: &str,
        configured_bytes: u64,
        configured_packets: u64,
        active_key_id: u8,
    ) -> Self {
        let normalized = cipher_name.trim().to_ascii_uppercase();
        let mut bytes_limit = configured_bytes;
        if bytes_limit == 0 && is_sweet32_vulnerable_cipher(&normalized) {
            bytes_limit = SWEET32_CIPHER_RENEGOTIATION_BYTES_CLAMP;
        }
        let aead_usage_limit = match normalized.as_str() {
            "AES-128-GCM" | "AES-192-GCM" | "AES-256-GCM" => AES_GCM_USAGE_LIMIT,
            _ => 0,
        };
        Self {
            bytes_limit,
            packets_limit: configured_packets,
            aead_usage_limit,
            active_key_id,
            bytes_transferred: 0,
            packets_transferred: 0,
            send_usage: DataRenegotiationDirectionUsage::default(),
            receive_usage: DataRenegotiationDirectionUsage::default(),
        }
    }

    pub fn consume_transfer(&mut self, key_id: u8, accounted_bytes: usize) -> Result<()> {
        if key_id != self.active_key_id {
            return Ok(());
        }
        self.bytes_transferred = self
            .bytes_transferred
            .saturating_add(accounted_bytes as u64);
        self.packets_transferred = self.packets_transferred.saturating_add(1);
        if self.bytes_limit > 0 && self.bytes_transferred >= self.bytes_limit {
            return Err(Error::sentinel(ErrorKind::RenegotiationRequired));
        }
        if self.packets_limit > 0 && self.packets_transferred >= self.packets_limit {
            return Err(Error::sentinel(ErrorKind::RenegotiationRequired));
        }
        Ok(())
    }

    pub fn consume_usage(
        &mut self,
        key_id: u8,
        direction: DataRenegotiationDirection,
        packet_id: u32,
        aead_block_bytes: usize,
    ) -> Result<()> {
        if key_id != self.active_key_id {
            return Ok(());
        }
        let usage = match direction {
            DataRenegotiationDirection::Send => &mut self.send_usage,
            DataRenegotiationDirection::Receive => &mut self.receive_usage,
        };
        if packet_id > usage.highest_packet_id {
            usage.highest_packet_id = packet_id;
        }
        if aead_block_bytes > 0 {
            usage.plaintext_blocks = usage
                .plaintext_blocks
                .saturating_add((aead_block_bytes as u64).div_ceil(16));
        }
        if direction == DataRenegotiationDirection::Send && packet_id >= PACKET_ID_WRAP_TRIGGER {
            return Err(Error::sentinel(ErrorKind::RenegotiationRequired));
        }
        if self.aead_usage_limit > 0
            && usage.plaintext_blocks + (usage.highest_packet_id as u64) > self.aead_usage_limit
        {
            return Err(Error::sentinel(ErrorKind::RenegotiationRequired));
        }
        Ok(())
    }

    pub fn reset(&mut self, active_key_id: u8) {
        self.active_key_id = active_key_id;
        self.bytes_transferred = 0;
        self.packets_transferred = 0;
        self.send_usage = DataRenegotiationDirectionUsage::default();
        self.receive_usage = DataRenegotiationDirectionUsage::default();
    }
}

pub fn is_sweet32_vulnerable_cipher(normalized_cipher: &str) -> bool {
    matches!(
        normalized_cipher,
        "BF-CBC"
            | "BF-CFB"
            | "BF-OFB"
            | "CAST5-CBC"
            | "CAST5-CFB"
            | "CAST5-OFB"
            | "DES-CBC"
            | "DES-CFB"
            | "DES-OFB"
            | "DES-EDE-CBC"
            | "DES-EDE-CFB"
            | "DES-EDE-OFB"
            | "DES-EDE3-CBC"
            | "DES-EDE3-CFB"
            | "DES-EDE3-OFB"
            | "RC2-CBC"
            | "RC2-40-CBC"
            | "RC2-64-CBC"
    )
}

pub fn auth_deferred_expire_window(
    handshake_window: Duration,
    renegotiation_interval: Duration,
) -> Duration {
    if !renegotiation_interval.is_zero() {
        handshake_window.min(renegotiation_interval / 2)
    } else {
        handshake_window
    }
}

pub fn apply_server_renegotiation_jitter(renegotiation_duration: Duration) -> Duration {
    if renegotiation_duration.is_zero() {
        return Duration::ZERO;
    }
    let jitter_range = renegotiation_duration / 10;
    if jitter_range < Duration::from_secs(1) {
        return renegotiation_duration;
    }
    let range_secs = jitter_range.as_secs() as u32;
    if range_secs == 0 {
        return renegotiation_duration;
    }
    let mut rnd = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rnd);
    let jitter_secs = (u32::from_be_bytes(rnd) % range_secs) as u64;
    renegotiation_duration.saturating_sub(Duration::from_secs(jitter_secs))
}
