use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes192;
use aes_gcm::aead::{AeadInPlace, generic_array::GenericArray};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;

use crate::buffer::PacketBuffer;
use crate::error::{Error, Result};
use crate::options::{Material, TLS_DATA_AEAD_TAG_SIZE};

use super::block_hmac::{
    HmacAlgorithm, RawBlockCipher, StreamCipherMode, cbc_decrypt, cbc_encrypt, cfb_decrypt,
    cfb_encrypt, load_static_key_material_from_source, new_static_cipher_block, ofb_xor_key_stream,
    pkcs7_pad, pkcs7_unpad, resolve_static_key_direction, split_static_key_material,
    static_cipher_key_size, static_hmac_factory, tls_data_key_slots, tls_stream_cipher_spec,
};
use super::replay::{DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME, ReplayWindow};

type Aes192Gcm = AesGcm<Aes192, aes::cipher::consts::U12>;

const AEAD_NONCE_SIZE: usize = 12;

fn current_unix_seconds() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

/// Data-channel packet encryption/authentication codec matching Go's `dataCodec` plus
/// non-mutating `peek_authenticate` and `aead_cipher_block_size`.
pub trait DataCodec: Send + Sync {
    fn encode(&self, packet_id: u32, aad_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>>;
    fn encode_buffer(
        &self,
        packet_id: u32,
        aad_prefix: &[u8],
        payload: PacketBuffer,
    ) -> Result<PacketBuffer>;
    fn decode(&self, aad_prefix: &[u8], payload: &[u8]) -> Result<(u32, Vec<u8>)>;
    fn decode_buffer(
        &self,
        aad_prefix: &[u8],
        payload: &[u8],
        headroom: usize,
    ) -> Result<(u32, PacketBuffer)>;
    fn peek_authenticate(&self, aad_prefix: &[u8], payload: &[u8]) -> bool;
    fn encoded_length(&self, payload_length: usize) -> usize;
    fn aead_cipher_block_size(&self) -> Option<usize>;
}

pub fn data_replay_window_parameters(
    replay_window_size: u32,
    replay_window_time: Duration,
) -> (u32, Duration) {
    let size = if replay_window_size == 0 {
        DEFAULT_REPLAY_WINDOW_SIZE
    } else {
        replay_window_size
    };
    let time = if replay_window_time.is_zero() {
        DEFAULT_REPLAY_WINDOW_TIME
    } else {
        replay_window_time
    };
    (size, time)
}

pub fn new_tls_data_codec(
    key_material: &[u8],
    server: bool,
    cipher_name: &str,
    auth_name: &str,
    replay_window_size: u32,
    replay_window_time: Duration,
) -> Result<Arc<dyn DataCodec>> {
    let (window_size, window_time) =
        data_replay_window_parameters(replay_window_size, replay_window_time);
    match cipher_name {
        "AES-128-GCM" | "AES-192-GCM" | "AES-256-GCM" => Ok(Arc::new(TlsAeadDataCodec::new_gcm(
            key_material,
            server,
            cipher_name,
            window_size,
            window_time,
        )?)),
        "CHACHA20-POLY1305" => Ok(Arc::new(TlsAeadDataCodec::new_chacha20_poly1305(
            key_material,
            server,
            window_size,
            window_time,
        )?)),
        _ => {
            if tls_stream_cipher_spec(cipher_name).is_ok() {
                return Ok(Arc::new(TlsStreamDataCodec::new(
                    key_material,
                    server,
                    cipher_name,
                    auth_name,
                    window_size,
                    window_time,
                )?));
            }
            Ok(Arc::new(TlsCbcDataCodec::new(
                key_material,
                server,
                cipher_name,
                auth_name,
                window_size,
                window_time,
            )?))
        }
    }
}

pub fn new_static_key_data_codec(
    static_key: &Material,
    key_direction: i32,
    cipher_name: &str,
    auth_name: &str,
    replay_window_size: u32,
    replay_window_time: Duration,
) -> Result<Arc<dyn DataCodec>> {
    Ok(Arc::new(StaticKeyDataCodec::new(
        static_key,
        key_direction,
        cipher_name,
        auth_name,
        replay_window_size,
        replay_window_time,
    )?))
}

enum AeadEngine {
    Aes128Gcm(Aes128Gcm),
    Aes192Gcm(Aes192Gcm),
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl AeadEngine {
    fn aead_block_size(&self) -> Option<usize> {
        match self {
            Self::Aes128Gcm(_) | Self::Aes192Gcm(_) | Self::Aes256Gcm(_) => Some(16),
            Self::ChaCha20Poly1305(_) => None,
        }
    }

    fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TLS_DATA_AEAD_TAG_SIZE]> {
        let nonce_ga = GenericArray::from_slice(nonce);
        let tag = match self {
            Self::Aes128Gcm(c) => c
                .encrypt_in_place_detached(nonce_ga, aad, buffer)
                .map_err(|_| Error::msg("aead encrypt failed"))?,
            Self::Aes192Gcm(c) => c
                .encrypt_in_place_detached(nonce_ga, aad, buffer)
                .map_err(|_| Error::msg("aead encrypt failed"))?,
            Self::Aes256Gcm(c) => c
                .encrypt_in_place_detached(nonce_ga, aad, buffer)
                .map_err(|_| Error::msg("aead encrypt failed"))?,
            Self::ChaCha20Poly1305(c) => c
                .encrypt_in_place_detached(nonce_ga, aad, buffer)
                .map_err(|_| Error::msg("aead encrypt failed"))?,
        };
        let mut out_tag = [0u8; TLS_DATA_AEAD_TAG_SIZE];
        out_tag.copy_from_slice(&tag);
        Ok(out_tag)
    }

    fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        if tag.len() != TLS_DATA_AEAD_TAG_SIZE {
            return Err(Error::msg("invalid aead tag size"));
        }
        let nonce_ga = GenericArray::from_slice(nonce);
        let tag_ga = GenericArray::from_slice(tag);
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt_in_place_detached(nonce_ga, aad, buffer, tag_ga)
                .map_err(|_| Error::msg("aead authentication failed")),
            Self::Aes192Gcm(c) => c
                .decrypt_in_place_detached(nonce_ga, aad, buffer, tag_ga)
                .map_err(|_| Error::msg("aead authentication failed")),
            Self::Aes256Gcm(c) => c
                .decrypt_in_place_detached(nonce_ga, aad, buffer, tag_ga)
                .map_err(|_| Error::msg("aead authentication failed")),
            Self::ChaCha20Poly1305(c) => c
                .decrypt_in_place_detached(nonce_ga, aad, buffer, tag_ga)
                .map_err(|_| Error::msg("aead authentication failed")),
        }
    }
}

/// TLS AEAD data-channel codec (`AES-128/192/256-GCM` and `CHACHA20-POLY1305`).
pub struct TlsAeadDataCodec {
    send_aead: AeadEngine,
    send_iv_suffix: [u8; 8],
    receive_aead: AeadEngine,
    receive_iv_suffix: [u8; 8],
    replay_window: ReplayWindow,
}

impl TlsAeadDataCodec {
    pub fn new_gcm(
        key_material: &[u8],
        server: bool,
        cipher_name: &str,
        replay_window_size: u32,
        replay_window_time: Duration,
    ) -> Result<Self> {
        let key_slots = split_static_key_material(key_material)
            .map_err(|_| Error::msg("invalid tls key material"))?;
        let (send_slot, receive_slot) = tls_data_key_slots(&key_slots, server);

        let (send_aead, receive_aead) = match cipher_name {
            "AES-128-GCM" => (
                AeadEngine::Aes128Gcm(
                    Aes128Gcm::new_from_slice(&send_slot.cipher_key[..16]).unwrap(),
                ),
                AeadEngine::Aes128Gcm(
                    Aes128Gcm::new_from_slice(&receive_slot.cipher_key[..16]).unwrap(),
                ),
            ),
            "AES-192-GCM" => (
                AeadEngine::Aes192Gcm(
                    Aes192Gcm::new_from_slice(&send_slot.cipher_key[..24]).unwrap(),
                ),
                AeadEngine::Aes192Gcm(
                    Aes192Gcm::new_from_slice(&receive_slot.cipher_key[..24]).unwrap(),
                ),
            ),
            "AES-256-GCM" => (
                AeadEngine::Aes256Gcm(
                    Aes256Gcm::new_from_slice(&send_slot.cipher_key[..32]).unwrap(),
                ),
                AeadEngine::Aes256Gcm(
                    Aes256Gcm::new_from_slice(&receive_slot.cipher_key[..32]).unwrap(),
                ),
            ),
            _ => return Err(Error::msg("unsupported gcm cipher")),
        };

        let mut send_iv_suffix = [0u8; 8];
        let mut receive_iv_suffix = [0u8; 8];
        send_iv_suffix.copy_from_slice(&send_slot.hmac_key[..8]);
        receive_iv_suffix.copy_from_slice(&receive_slot.hmac_key[..8]);

        Ok(Self {
            send_aead,
            send_iv_suffix,
            receive_aead,
            receive_iv_suffix,
            replay_window: ReplayWindow::new(replay_window_size, replay_window_time),
        })
    }

    pub fn new_chacha20_poly1305(
        key_material: &[u8],
        server: bool,
        replay_window_size: u32,
        replay_window_time: Duration,
    ) -> Result<Self> {
        let key_slots = split_static_key_material(key_material)
            .map_err(|_| Error::msg("invalid tls key material"))?;
        let (send_slot, receive_slot) = tls_data_key_slots(&key_slots, server);

        let send_aead = AeadEngine::ChaCha20Poly1305(
            ChaCha20Poly1305::new_from_slice(&send_slot.cipher_key[..32]).unwrap(),
        );
        let receive_aead = AeadEngine::ChaCha20Poly1305(
            ChaCha20Poly1305::new_from_slice(&receive_slot.cipher_key[..32]).unwrap(),
        );

        let mut send_iv_suffix = [0u8; 8];
        let mut receive_iv_suffix = [0u8; 8];
        send_iv_suffix.copy_from_slice(&send_slot.hmac_key[..8]);
        receive_iv_suffix.copy_from_slice(&receive_slot.hmac_key[..8]);

        Ok(Self {
            send_aead,
            send_iv_suffix,
            receive_aead,
            receive_iv_suffix,
            replay_window: ReplayWindow::new(replay_window_size, replay_window_time),
        })
    }

    #[inline]
    fn make_nonce(packet_id: u32, iv_suffix: &[u8; 8]) -> [u8; AEAD_NONCE_SIZE] {
        let mut nonce = [0u8; AEAD_NONCE_SIZE];
        nonce[0..4].copy_from_slice(&packet_id.to_be_bytes());
        nonce[4..12].copy_from_slice(iv_suffix);
        nonce
    }

    #[inline]
    fn with_aad<R>(aad_prefix: &[u8], packet_id: u32, f: impl FnOnce(&[u8]) -> R) -> R {
        if aad_prefix.len() <= 12 {
            let mut stack_aad = [0u8; 16];
            let p_len = aad_prefix.len();
            stack_aad[..p_len].copy_from_slice(aad_prefix);
            stack_aad[p_len..p_len + 4].copy_from_slice(&packet_id.to_be_bytes());
            f(&stack_aad[..p_len + 4])
        } else {
            let mut heap_aad = Vec::with_capacity(aad_prefix.len() + 4);
            heap_aad.extend_from_slice(aad_prefix);
            heap_aad.extend_from_slice(&packet_id.to_be_bytes());
            f(&heap_aad)
        }
    }
}

impl DataCodec for TlsAeadDataCodec {
    fn encoded_length(&self, payload_length: usize) -> usize {
        4 + TLS_DATA_AEAD_TAG_SIZE + payload_length
    }

    fn aead_cipher_block_size(&self) -> Option<usize> {
        self.send_aead.aead_block_size()
    }

    fn encode(&self, packet_id: u32, aad_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        if packet_id == 0 {
            return Err(Error::msg("invalid data packet id"));
        }
        let nonce = Self::make_nonce(packet_id, &self.send_iv_suffix);
        let mut out = Vec::with_capacity(4 + TLS_DATA_AEAD_TAG_SIZE + payload.len());
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.extend_from_slice(&[0u8; TLS_DATA_AEAD_TAG_SIZE]);
        out.extend_from_slice(payload);

        let tag = Self::with_aad(aad_prefix, packet_id, |aad| {
            self.send_aead.encrypt_in_place_detached(
                &nonce,
                aad,
                &mut out[4 + TLS_DATA_AEAD_TAG_SIZE..],
            )
        })?;
        out[4..4 + TLS_DATA_AEAD_TAG_SIZE].copy_from_slice(&tag);
        Ok(out)
    }

    fn encode_buffer(
        &self,
        packet_id: u32,
        aad_prefix: &[u8],
        mut payload: PacketBuffer,
    ) -> Result<PacketBuffer> {
        if packet_id == 0 {
            payload.release();
            return Err(Error::msg("invalid data packet id"));
        }
        const ENCODED_HEADER_SIZE: usize = 4 + TLS_DATA_AEAD_TAG_SIZE;
        if payload.start() < ENCODED_HEADER_SIZE {
            let headroom = payload.start().max(ENCODED_HEADER_SIZE);
            let new_payload = PacketBuffer::with_front_and_rear(
                headroom,
                payload.bytes(),
                TLS_DATA_AEAD_TAG_SIZE,
            );
            payload.release();
            payload = new_payload;
        }
        let nonce = Self::make_nonce(packet_id, &self.send_iv_suffix);
        let tag = match Self::with_aad(aad_prefix, packet_id, |aad| {
            self.send_aead
                .encrypt_in_place_detached(&nonce, aad, payload.bytes_mut())
        }) {
            Ok(tag) => tag,
            Err(err) => {
                payload.release();
                return Err(err);
            }
        };
        let header = payload.extend_header(ENCODED_HEADER_SIZE);
        header[0..4].copy_from_slice(&packet_id.to_be_bytes());
        header[4..ENCODED_HEADER_SIZE].copy_from_slice(&tag);
        Ok(payload)
    }

    fn decode(&self, aad_prefix: &[u8], payload: &[u8]) -> Result<(u32, Vec<u8>)> {
        if payload.len() < 4 + TLS_DATA_AEAD_TAG_SIZE {
            return Err(Error::msg("invalid gcm payload"));
        }
        let packet_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
        let tag = &payload[4..4 + TLS_DATA_AEAD_TAG_SIZE];
        let ciphertext = &payload[4 + TLS_DATA_AEAD_TAG_SIZE..];

        let nonce = Self::make_nonce(packet_id, &self.receive_iv_suffix);
        let mut decoded = ciphertext.to_vec();
        Self::with_aad(aad_prefix, packet_id, |aad| {
            self.receive_aead
                .decrypt_in_place_detached(&nonce, aad, &mut decoded, tag)
        })?;
        if !self.replay_window.accept(packet_id) {
            return Err(Error::msg("replayed gcm packet"));
        }
        Ok((packet_id, decoded))
    }

    fn decode_buffer(
        &self,
        aad_prefix: &[u8],
        payload: &[u8],
        headroom: usize,
    ) -> Result<(u32, PacketBuffer)> {
        if payload.len() < 4 + TLS_DATA_AEAD_TAG_SIZE {
            return Err(Error::msg("invalid gcm payload"));
        }
        let packet_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
        let tag = &payload[4..4 + TLS_DATA_AEAD_TAG_SIZE];
        let ciphertext = &payload[4 + TLS_DATA_AEAD_TAG_SIZE..];

        let nonce = Self::make_nonce(packet_id, &self.receive_iv_suffix);
        let mut decoded_buf = PacketBuffer::with_headroom(headroom, ciphertext);
        if let Err(err) = Self::with_aad(aad_prefix, packet_id, |aad| {
            self.receive_aead
                .decrypt_in_place_detached(&nonce, aad, decoded_buf.bytes_mut(), tag)
        }) {
            decoded_buf.release();
            return Err(err);
        }
        if !self.replay_window.accept(packet_id) {
            decoded_buf.release();
            return Err(Error::msg("replayed gcm packet"));
        }
        Ok((packet_id, decoded_buf))
    }

    fn peek_authenticate(&self, aad_prefix: &[u8], payload: &[u8]) -> bool {
        if payload.len() < 4 + TLS_DATA_AEAD_TAG_SIZE {
            return false;
        }
        let packet_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
        if packet_id == 0 {
            return false;
        }
        let tag = &payload[4..4 + TLS_DATA_AEAD_TAG_SIZE];
        let ciphertext = &payload[4 + TLS_DATA_AEAD_TAG_SIZE..];
        let nonce = Self::make_nonce(packet_id, &self.receive_iv_suffix);
        let mut scratch = ciphertext.to_vec();
        Self::with_aad(aad_prefix, packet_id, |aad| {
            self.receive_aead
                .decrypt_in_place_detached(&nonce, aad, &mut scratch, tag)
        })
        .is_ok()
    }
}

/// TLS CBC + HMAC data-channel codec (`tlsCBCDataCodec`).
pub struct TlsCbcDataCodec {
    send_cipher: Option<Arc<dyn RawBlockCipher>>,
    send_hmac_key: Vec<u8>,
    receive_cipher: Option<Arc<dyn RawBlockCipher>>,
    receive_hmac_key: Vec<u8>,
    hmac_alg: Option<HmacAlgorithm>,
    hmac_size: usize,
    replay_window: ReplayWindow,
}

impl TlsCbcDataCodec {
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher_name: &str,
        auth_name: &str,
        replay_window_size: u32,
        replay_window_time: Duration,
    ) -> Result<Self> {
        let key_slots = split_static_key_material(key_material)
            .map_err(|_| Error::msg("invalid tls key material"))?;
        let (send_slot, receive_slot) = tls_data_key_slots(&key_slots, server);
        let cipher_key_size = static_cipher_key_size(cipher_name)?;
        let (hmac_alg, hmac_size) = static_hmac_factory(auth_name)?;
        let send_cipher =
            new_static_cipher_block(cipher_name, &send_slot.cipher_key, cipher_key_size)?;
        let receive_cipher =
            new_static_cipher_block(cipher_name, &receive_slot.cipher_key, cipher_key_size)?;

        let (send_hmac_key, receive_hmac_key) = if hmac_size > 0 {
            (
                send_slot.hmac_key[..hmac_size].to_vec(),
                receive_slot.hmac_key[..hmac_size].to_vec(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        Ok(Self {
            send_cipher,
            send_hmac_key,
            receive_cipher,
            receive_hmac_key,
            hmac_alg,
            hmac_size,
            replay_window: ReplayWindow::new(replay_window_size, replay_window_time),
        })
    }

    fn decrypt_and_authenticate(&self, payload: &[u8]) -> Result<(u32, Vec<u8>)> {
        let mut protected = payload;
        if let Some(hmac_alg) = self.hmac_alg {
            if protected.len() < self.hmac_size {
                return Err(Error::msg("invalid tls data packet"));
            }
            let received_mac = &protected[..self.hmac_size];
            protected = &protected[self.hmac_size..];
            if !hmac_alg.verify(&self.receive_hmac_key, &[protected], received_mac) {
                return Err(Error::msg("invalid tls data packet hmac"));
            }
        }
        let plain = if let Some(ref cipher) = self.receive_cipher {
            let bs = cipher.block_size();
            if protected.len() < bs * 2 || !protected.len().is_multiple_of(bs) {
                return Err(Error::msg("invalid tls data packet"));
            }
            let iv = &protected[..bs];
            let mut decoded = protected[bs..].to_vec();
            cbc_decrypt(cipher.as_ref(), iv, &mut decoded);
            pkcs7_unpad(&decoded, bs)?
        } else {
            protected.to_vec()
        };

        if plain.len() < 4 {
            return Err(Error::msg("invalid tls data packet"));
        }
        let packet_id = u32::from_be_bytes(plain[0..4].try_into().unwrap());
        if packet_id == 0 {
            return Err(Error::msg("invalid tls data packet"));
        }
        Ok((packet_id, plain[4..].to_vec()))
    }
}

impl DataCodec for TlsCbcDataCodec {
    fn encoded_length(&self, payload_length: usize) -> usize {
        let plain_length = 4 + payload_length;
        let protected_length = match &self.send_cipher {
            Some(cipher) => {
                let bs = cipher.block_size();
                bs + ((plain_length / bs) + 1) * bs
            }
            None => plain_length,
        };
        self.hmac_size + protected_length
    }

    fn aead_cipher_block_size(&self) -> Option<usize> {
        None
    }

    fn encode(&self, packet_id: u32, _aad_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        if packet_id == 0 {
            return Err(Error::msg("invalid data packet id"));
        }
        let mut plain = Vec::with_capacity(4 + payload.len());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.extend_from_slice(payload);

        let protected = if let Some(ref cipher) = self.send_cipher {
            let bs = cipher.block_size();
            let mut padded = pkcs7_pad(&plain, bs)?;
            let mut iv = vec![0u8; bs];
            rand::rngs::OsRng.fill_bytes(&mut iv);
            cbc_encrypt(cipher.as_ref(), &iv, &mut padded);
            let mut combined = Vec::with_capacity(bs + padded.len());
            combined.extend_from_slice(&iv);
            combined.extend_from_slice(&padded);
            combined
        } else {
            plain
        };

        if let Some(hmac_alg) = self.hmac_alg {
            let mac = hmac_alg.compute(&self.send_hmac_key, &[&protected]);
            let mut out = Vec::with_capacity(mac.len() + protected.len());
            out.extend_from_slice(&mac);
            out.extend_from_slice(&protected);
            return Ok(out);
        }
        Ok(protected)
    }

    fn encode_buffer(
        &self,
        packet_id: u32,
        aad_prefix: &[u8],
        mut payload: PacketBuffer,
    ) -> Result<PacketBuffer> {
        let start = payload.start();
        let encoded = match self.encode(packet_id, aad_prefix, payload.bytes()) {
            Ok(v) => v,
            Err(err) => {
                payload.release();
                return Err(err);
            }
        };
        payload.release();
        Ok(PacketBuffer::with_headroom(start, &encoded))
    }

    fn decode(&self, _aad_prefix: &[u8], payload: &[u8]) -> Result<(u32, Vec<u8>)> {
        let (packet_id, decoded) = self.decrypt_and_authenticate(payload)?;
        if !self.replay_window.accept(packet_id) {
            return Err(Error::msg("replayed tls data packet"));
        }
        Ok((packet_id, decoded))
    }

    fn decode_buffer(
        &self,
        aad_prefix: &[u8],
        payload: &[u8],
        headroom: usize,
    ) -> Result<(u32, PacketBuffer)> {
        let (packet_id, decoded) = self.decode(aad_prefix, payload)?;
        Ok((packet_id, PacketBuffer::with_headroom(headroom, &decoded)))
    }

    fn peek_authenticate(&self, _aad_prefix: &[u8], payload: &[u8]) -> bool {
        self.decrypt_and_authenticate(payload).is_ok()
    }
}

/// TLS stream-mode (CFB / OFB) + HMAC data-channel codec (`tlsStreamDataCodec`).
pub struct TlsStreamDataCodec {
    send_cipher: Arc<dyn RawBlockCipher>,
    send_hmac_key: Vec<u8>,
    receive_cipher: Arc<dyn RawBlockCipher>,
    receive_hmac_key: Vec<u8>,
    hmac_alg: Option<HmacAlgorithm>,
    hmac_size: usize,
    mode: StreamCipherMode,
    send_timestamp: u32,
    replay_window: ReplayWindow,
}

impl TlsStreamDataCodec {
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher_name: &str,
        auth_name: &str,
        replay_window_size: u32,
        replay_window_time: Duration,
    ) -> Result<Self> {
        let key_slots = split_static_key_material(key_material)
            .map_err(|_| Error::msg("invalid tls key material"))?;
        let (mode, cbc_cipher_name, cipher_key_size) = tls_stream_cipher_spec(cipher_name)?;
        let (send_slot, receive_slot) = tls_data_key_slots(&key_slots, server);
        let (hmac_alg, hmac_size) = static_hmac_factory(auth_name)?;

        let send_cipher =
            new_static_cipher_block(&cbc_cipher_name, &send_slot.cipher_key, cipher_key_size)?
                .ok_or_else(|| Error::msg("unsupported tls stream cipher"))?;
        let receive_cipher =
            new_static_cipher_block(&cbc_cipher_name, &receive_slot.cipher_key, cipher_key_size)?
                .ok_or_else(|| Error::msg("unsupported tls stream cipher"))?;

        let (send_hmac_key, receive_hmac_key) = if hmac_size > 0 {
            (
                send_slot.hmac_key[..hmac_size].to_vec(),
                receive_slot.hmac_key[..hmac_size].to_vec(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        Ok(Self {
            send_cipher,
            send_hmac_key,
            receive_cipher,
            receive_hmac_key,
            hmac_alg,
            hmac_size,
            mode,
            send_timestamp: current_unix_seconds(),
            replay_window: ReplayWindow::new(replay_window_size, replay_window_time),
        })
    }

    fn apply_stream(&self, cipher: &dyn RawBlockCipher, iv: &[u8], data: &mut [u8], encrypt: bool) {
        match self.mode {
            StreamCipherMode::Ofb => ofb_xor_key_stream(cipher, iv, data),
            StreamCipherMode::Cfb => {
                if encrypt {
                    cfb_encrypt(cipher, iv, data);
                } else {
                    cfb_decrypt(cipher, iv, data);
                }
            }
        }
    }

    fn decrypt_and_authenticate(&self, payload: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
        let mut protected = payload;
        if let Some(hmac_alg) = self.hmac_alg {
            if protected.len() < self.hmac_size {
                return Err(Error::msg("invalid tls stream data packet"));
            }
            let received_mac = &protected[..self.hmac_size];
            protected = &protected[self.hmac_size..];
            if !hmac_alg.verify(&self.receive_hmac_key, &[protected], received_mac) {
                return Err(Error::msg("invalid tls stream data packet hmac"));
            }
        }
        let bs = self.receive_cipher.block_size();
        if protected.len() <= bs {
            return Err(Error::msg("invalid tls stream data packet"));
        }
        let iv = &protected[..bs];
        let packet_id = u32::from_be_bytes(iv[0..4].try_into().unwrap());
        if packet_id == 0 {
            return Err(Error::msg("invalid tls stream data packet"));
        }
        let packet_timestamp = u32::from_be_bytes(iv[4..8].try_into().unwrap());
        let mut decoded = protected[bs..].to_vec();
        self.apply_stream(self.receive_cipher.as_ref(), iv, &mut decoded, false);
        Ok((packet_id, packet_timestamp, decoded))
    }
}

impl DataCodec for TlsStreamDataCodec {
    fn encoded_length(&self, payload_length: usize) -> usize {
        self.hmac_size + self.send_cipher.block_size() + payload_length
    }

    fn aead_cipher_block_size(&self) -> Option<usize> {
        None
    }

    fn encode(&self, packet_id: u32, _aad_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        if packet_id == 0 {
            return Err(Error::msg("invalid data packet id"));
        }
        let bs = self.send_cipher.block_size();
        let mut iv = vec![0u8; bs];
        iv[0..4].copy_from_slice(&packet_id.to_be_bytes());
        iv[4..8].copy_from_slice(&self.send_timestamp.to_be_bytes());

        let mut cipher_payload = payload.to_vec();
        self.apply_stream(self.send_cipher.as_ref(), &iv, &mut cipher_payload, true);

        let mut protected = Vec::with_capacity(bs + cipher_payload.len());
        protected.extend_from_slice(&iv);
        protected.extend_from_slice(&cipher_payload);

        if let Some(hmac_alg) = self.hmac_alg {
            let mac = hmac_alg.compute(&self.send_hmac_key, &[&protected]);
            let mut out = Vec::with_capacity(mac.len() + protected.len());
            out.extend_from_slice(&mac);
            out.extend_from_slice(&protected);
            return Ok(out);
        }
        Ok(protected)
    }

    fn encode_buffer(
        &self,
        packet_id: u32,
        aad_prefix: &[u8],
        mut payload: PacketBuffer,
    ) -> Result<PacketBuffer> {
        let start = payload.start();
        let encoded = match self.encode(packet_id, aad_prefix, payload.bytes()) {
            Ok(v) => v,
            Err(err) => {
                payload.release();
                return Err(err);
            }
        };
        payload.release();
        Ok(PacketBuffer::with_headroom(start, &encoded))
    }

    fn decode(&self, _aad_prefix: &[u8], payload: &[u8]) -> Result<(u32, Vec<u8>)> {
        let (packet_id, packet_timestamp, decoded) = self.decrypt_and_authenticate(payload)?;
        if !self
            .replay_window
            .accept_long_form(packet_id, packet_timestamp)
        {
            return Err(Error::msg("replayed tls stream data packet"));
        }
        Ok((packet_id, decoded))
    }

    fn decode_buffer(
        &self,
        aad_prefix: &[u8],
        payload: &[u8],
        headroom: usize,
    ) -> Result<(u32, PacketBuffer)> {
        let (packet_id, decoded) = self.decode(aad_prefix, payload)?;
        Ok((packet_id, PacketBuffer::with_headroom(headroom, &decoded)))
    }

    fn peek_authenticate(&self, _aad_prefix: &[u8], payload: &[u8]) -> bool {
        self.decrypt_and_authenticate(payload).is_ok()
    }
}

struct StaticKeyDecodeCandidate {
    cipher_block: Option<Arc<dyn RawBlockCipher>>,
    hmac_key: Vec<u8>,
}

/// Static-key CBC + HMAC data-channel codec (`staticKeyDataCodec`).
pub struct StaticKeyDataCodec {
    send_cipher: Option<Arc<dyn RawBlockCipher>>,
    send_hmac_key: Vec<u8>,
    receive_candidates: Vec<StaticKeyDecodeCandidate>,
    hmac_alg: Option<HmacAlgorithm>,
    hmac_size: usize,
    send_timestamp: u32,
    replay_window: ReplayWindow,
}

impl StaticKeyDataCodec {
    pub fn new(
        static_key: &Material,
        key_direction: i32,
        cipher_name: &str,
        auth_name: &str,
        replay_window_size: u32,
        replay_window_time: Duration,
    ) -> Result<Self> {
        let material = load_static_key_material_from_source(static_key)?;
        Self::new_from_material(
            &material,
            key_direction,
            cipher_name,
            auth_name,
            replay_window_size,
            replay_window_time,
        )
    }

    pub fn new_from_material(
        static_key_material: &[u8],
        key_direction: i32,
        cipher_name: &str,
        auth_name: &str,
        replay_window_size: u32,
        replay_window_time: Duration,
    ) -> Result<Self> {
        let cipher_key_size = static_cipher_key_size(cipher_name)?;
        let (hmac_alg, hmac_size) = static_hmac_factory(auth_name)?;
        let key_slots = split_static_key_material(static_key_material)?;
        let (send_idx, recv_idx, recv_fallback_idx) = resolve_static_key_direction(key_direction);

        let send_slot = &key_slots[send_idx];
        let recv_slot = &key_slots[recv_idx];

        let send_cipher =
            new_static_cipher_block(cipher_name, &send_slot.cipher_key, cipher_key_size)?;
        let recv_cipher =
            new_static_cipher_block(cipher_name, &recv_slot.cipher_key, cipher_key_size)?;

        let send_hmac_key = if hmac_size > 0 {
            send_slot.hmac_key[..hmac_size].to_vec()
        } else {
            Vec::new()
        };
        let recv_hmac_key = if hmac_size > 0 {
            recv_slot.hmac_key[..hmac_size].to_vec()
        } else {
            Vec::new()
        };

        let mut receive_candidates = vec![StaticKeyDecodeCandidate {
            cipher_block: recv_cipher,
            hmac_key: recv_hmac_key,
        }];
        if let Some(fb_idx) = recv_fallback_idx
            && fb_idx != recv_idx
        {
            let fb_slot = &key_slots[fb_idx];
            let fb_cipher =
                new_static_cipher_block(cipher_name, &fb_slot.cipher_key, cipher_key_size)?;
            let fb_hmac_key = if hmac_size > 0 {
                fb_slot.hmac_key[..hmac_size].to_vec()
            } else {
                Vec::new()
            };
            receive_candidates.push(StaticKeyDecodeCandidate {
                cipher_block: fb_cipher,
                hmac_key: fb_hmac_key,
            });
        }

        Ok(Self {
            send_cipher,
            send_hmac_key,
            receive_candidates,
            hmac_alg,
            hmac_size,
            send_timestamp: current_unix_seconds(),
            replay_window: ReplayWindow::new(replay_window_size, replay_window_time),
        })
    }

    fn decode_with_candidate(
        &self,
        payload: &[u8],
        candidate: &StaticKeyDecodeCandidate,
    ) -> Result<(u32, u32, Vec<u8>)> {
        let mut protected = payload;
        if let Some(hmac_alg) = self.hmac_alg {
            if protected.len() < self.hmac_size {
                return Err(Error::msg("invalid static key payload"));
            }
            let received_mac = &protected[..self.hmac_size];
            protected = &protected[self.hmac_size..];
            if !hmac_alg.verify(&candidate.hmac_key, &[protected], received_mac) {
                return Err(Error::msg("invalid static key payload hmac"));
            }
        }

        let plain = if let Some(ref cipher) = candidate.cipher_block {
            let bs = cipher.block_size();
            if protected.len() < bs * 2 || !protected.len().is_multiple_of(bs) {
                return Err(Error::msg("invalid static key payload"));
            }
            let iv = &protected[..bs];
            let mut decoded = protected[bs..].to_vec();
            cbc_decrypt(cipher.as_ref(), iv, &mut decoded);
            pkcs7_unpad(&decoded, bs)?
        } else {
            protected.to_vec()
        };

        if plain.len() < 8 {
            return Err(Error::msg("invalid static key payload"));
        }
        let packet_id = u32::from_be_bytes(plain[0..4].try_into().unwrap());
        if packet_id == 0 {
            return Err(Error::msg("invalid static key packet id"));
        }
        let packet_timestamp = u32::from_be_bytes(plain[4..8].try_into().unwrap());
        Ok((packet_id, packet_timestamp, plain[8..].to_vec()))
    }
}

impl DataCodec for StaticKeyDataCodec {
    fn encoded_length(&self, payload_length: usize) -> usize {
        let plain_length = 8 + payload_length;
        let protected_length = match &self.send_cipher {
            Some(cipher) => {
                let bs = cipher.block_size();
                bs + ((plain_length / bs) + 1) * bs
            }
            None => plain_length,
        };
        self.hmac_size + protected_length
    }

    fn aead_cipher_block_size(&self) -> Option<usize> {
        None
    }

    fn encode(&self, packet_id: u32, _aad_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        if packet_id == 0 {
            return Err(Error::msg("invalid static key packet id"));
        }
        let mut plain = Vec::with_capacity(8 + payload.len());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.extend_from_slice(&self.send_timestamp.to_be_bytes());
        plain.extend_from_slice(payload);

        let protected = if let Some(ref cipher) = self.send_cipher {
            let bs = cipher.block_size();
            let mut padded = pkcs7_pad(&plain, bs)?;
            let mut iv = vec![0u8; bs];
            rand::rngs::OsRng.fill_bytes(&mut iv);
            cbc_encrypt(cipher.as_ref(), &iv, &mut padded);
            let mut combined = Vec::with_capacity(bs + padded.len());
            combined.extend_from_slice(&iv);
            combined.extend_from_slice(&padded);
            combined
        } else {
            plain
        };

        if let Some(hmac_alg) = self.hmac_alg {
            let mac = hmac_alg.compute(&self.send_hmac_key, &[&protected]);
            let mut out = Vec::with_capacity(mac.len() + protected.len());
            out.extend_from_slice(&mac);
            out.extend_from_slice(&protected);
            return Ok(out);
        }
        Ok(protected)
    }

    fn encode_buffer(
        &self,
        packet_id: u32,
        aad_prefix: &[u8],
        mut payload: PacketBuffer,
    ) -> Result<PacketBuffer> {
        let start = payload.start();
        let encoded = match self.encode(packet_id, aad_prefix, payload.bytes()) {
            Ok(v) => v,
            Err(err) => {
                payload.release();
                return Err(err);
            }
        };
        payload.release();
        Ok(PacketBuffer::with_headroom(start, &encoded))
    }

    fn decode(&self, _aad_prefix: &[u8], payload: &[u8]) -> Result<(u32, Vec<u8>)> {
        let mut last_err = None;
        for candidate in &self.receive_candidates {
            match self.decode_with_candidate(payload, candidate) {
                Ok((packet_id, packet_timestamp, decoded)) => {
                    if !self
                        .replay_window
                        .accept_long_form(packet_id, packet_timestamp)
                    {
                        return Err(Error::msg("replayed static key data packet"));
                    }
                    return Ok((packet_id, decoded));
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::msg("invalid static key payload")))
    }

    fn decode_buffer(
        &self,
        aad_prefix: &[u8],
        payload: &[u8],
        headroom: usize,
    ) -> Result<(u32, PacketBuffer)> {
        let (packet_id, decoded) = self.decode(aad_prefix, payload)?;
        Ok((packet_id, PacketBuffer::with_headroom(headroom, &decoded)))
    }

    fn peek_authenticate(&self, _aad_prefix: &[u8], payload: &[u8]) -> bool {
        self.receive_candidates
            .iter()
            .any(|candidate| self.decode_with_candidate(payload, candidate).is_ok())
    }
}
