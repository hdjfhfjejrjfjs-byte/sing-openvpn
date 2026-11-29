use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::error::{Error, ErrorKind, Result};
use crate::options::{ClientOptions, Material, ServerOptions};
use crate::proto::{Opcode, SESSION_ID_LENGTH};

use super::block_hmac::{
    HmacAlgorithm, RawBlockCipher, StaticKeySlot, aes_ctr_xor_key_stream,
    load_static_key_material_from_source, new_aes256_block, resolve_static_key_direction,
    split_static_key_material, static_hmac_factory,
};
use super::replay::{DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME, ReplayWindow};

pub const TLS_CONTROL_HEADER_LENGTH: usize = 1 + SESSION_ID_LENGTH;
pub const TLS_CONTROL_PACKET_ID_LENGTH: usize = 8;
pub const TLS_CRYPT_TAG_LENGTH: usize = 32;
pub const TLS_CRYPT_BLOCK_LENGTH: usize = 16;
pub const TLS_CRYPT_V2_CLIENT_PEM_TYPE: &str = "OpenVPN tls-crypt-v2 client key";
pub const TLS_CRYPT_V2_SERVER_PEM_TYPE: &str = "OpenVPN tls-crypt-v2 server key";
pub const TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH: usize = 256;
pub const TLS_CRYPT_V2_SERVER_KEY_LENGTH: usize = 128;
pub const TLS_CRYPT_KEY_DIRECTION_NORMAL: i32 = 0;
pub const TLS_CRYPT_KEY_DIRECTION_INVERSE: i32 = 1;

pub const TLS_CRYPT_V2_EARLY_NEGOTIATION_START: u32 = 0x0f00_0000;
pub const TLS_CRYPT_V2_TLV_TYPE_EARLY_NEGOTIATION_FLAGS: u16 = 0x0001;
pub const TLS_CRYPT_V2_EARLY_NEGOTIATION_FLAG_RESEND_WKC: u16 = 0x0001;

fn current_unix_seconds() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

#[derive(Debug, Default)]
pub struct TlsPacketIdState {
    inner: Mutex<(u32, u32)>, // (next_id, timestamp)
}

impl TlsPacketIdState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_next_id(&self, next_id: u32) {
        let mut guard = self.inner.lock().unwrap();
        guard.0 = next_id;
        if guard.1 == 0 {
            guard.1 = current_unix_seconds();
        }
    }

    /// Upstream `packet_id_send_update` holds the long-form timestamp stable
    /// until the sequence counter wraps.
    pub fn next(&self) -> [u8; TLS_CONTROL_PACKET_ID_LENGTH] {
        let mut guard = self.inner.lock().unwrap();
        if guard.1 == 0 {
            guard.1 = current_unix_seconds();
        }
        if guard.0 == 0xFFFF_FFFF {
            let now = current_unix_seconds();
            if now > guard.1 {
                guard.1 = now;
            }
            guard.0 = 0;
        }
        guard.0 = guard.0.wrapping_add(1);

        let mut packet_id = [0u8; TLS_CONTROL_PACKET_ID_LENGTH];
        packet_id[0..4].copy_from_slice(&guard.0.to_be_bytes());
        packet_id[4..8].copy_from_slice(&guard.1.to_be_bytes());
        packet_id
    }
}

/// `tls-auth` control-channel HMAC authenticator (`controlAuthCodec`).
pub struct ControlAuthCodec {
    send_key: Vec<u8>,
    receive_keys: Vec<Vec<u8>>,
    send_state: TlsPacketIdState,
    receive_state: ReplayWindow,
    hmac_alg: HmacAlgorithm,
    digest_size: usize,
}

impl ControlAuthCodec {
    pub fn new_with_auth(
        static_key: &Material,
        key_direction: i32,
        auth_name: &str,
    ) -> Result<Self> {
        let material = load_static_key_material_from_source(static_key)?;
        Self::new_from_material(&material, key_direction, auth_name)
    }

    pub fn new_from_material(
        static_key_material: &[u8],
        key_direction: i32,
        auth_name: &str,
    ) -> Result<Self> {
        let (Some(hmac_alg), digest_size) = static_hmac_factory(auth_name)? else {
            return Err(Error::msg("tls-auth requires a non-NONE auth algorithm"));
        };
        let key_slots = split_static_key_material(static_key_material)?;
        let (send_idx, recv_idx, recv_fallback_idx) = resolve_static_key_direction(key_direction);
        let send_key = key_slots[send_idx].hmac_key[..digest_size].to_vec();
        let mut receive_keys = vec![key_slots[recv_idx].hmac_key[..digest_size].to_vec()];
        if let Some(fb_idx) = recv_fallback_idx
            && fb_idx != recv_idx
        {
            receive_keys.push(key_slots[fb_idx].hmac_key[..digest_size].to_vec());
        }
        Ok(Self {
            send_key,
            receive_keys,
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(
                DEFAULT_REPLAY_WINDOW_SIZE,
                DEFAULT_REPLAY_WINDOW_TIME,
            ),
            hmac_alg,
            digest_size,
        })
    }

    pub fn new_session_codec(&self) -> Self {
        Self {
            send_key: self.send_key.clone(),
            receive_keys: self.receive_keys.clone(),
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(
                DEFAULT_REPLAY_WINDOW_SIZE,
                DEFAULT_REPLAY_WINDOW_TIME,
            ),
            hmac_alg: self.hmac_alg,
            digest_size: self.digest_size,
        }
    }

    pub fn digest_size(&self) -> usize {
        self.digest_size
    }

    pub fn seed_next_id(&self, next_id: u32) {
        self.send_state.seed_next_id(next_id);
    }

    pub fn encode_control_packet(&self, raw_packet: &[u8]) -> Vec<u8> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH {
            return raw_packet.to_vec();
        }
        let packet_id = self.send_state.next();
        let digest = self
            .hmac_alg
            .compute(&self.send_key, &[&packet_id, raw_packet]);

        let mut encoded =
            Vec::with_capacity(raw_packet.len() + digest.len() + TLS_CONTROL_PACKET_ID_LENGTH);
        encoded.extend_from_slice(&raw_packet[..TLS_CONTROL_HEADER_LENGTH]);
        encoded.extend_from_slice(&digest);
        encoded.extend_from_slice(&packet_id);
        encoded.extend_from_slice(&raw_packet[TLS_CONTROL_HEADER_LENGTH..]);
        encoded
    }

    pub fn decode_control_packet(&self, raw_packet: &[u8]) -> Option<Vec<u8>> {
        let min_len = TLS_CONTROL_HEADER_LENGTH + self.digest_size + TLS_CONTROL_PACKET_ID_LENGTH;
        if raw_packet.len() < min_len {
            return None;
        }
        let header = &raw_packet[..TLS_CONTROL_HEADER_LENGTH];
        let received_digest =
            &raw_packet[TLS_CONTROL_HEADER_LENGTH..TLS_CONTROL_HEADER_LENGTH + self.digest_size];
        let packet_id_bytes = &raw_packet[TLS_CONTROL_HEADER_LENGTH + self.digest_size..min_len];
        let body = &raw_packet[min_len..];

        for receive_key in &self.receive_keys {
            if !self.hmac_alg.verify(
                receive_key,
                &[packet_id_bytes, header, body],
                received_digest,
            ) {
                continue;
            }
            let packet_id = u32::from_be_bytes(packet_id_bytes[0..4].try_into().unwrap());
            let packet_timestamp = u32::from_be_bytes(packet_id_bytes[4..8].try_into().unwrap());
            if !self
                .receive_state
                .accept_long_form(packet_id, packet_timestamp)
            {
                return None;
            }
            let mut decoded = Vec::with_capacity(header.len() + body.len());
            decoded.extend_from_slice(header);
            decoded.extend_from_slice(body);
            return Some(decoded);
        }
        None
    }
}

#[derive(Clone)]
struct ControlCryptCandidate {
    encrypt_block: Arc<dyn RawBlockCipher>,
    auth_key: Vec<u8>,
}

fn new_control_crypt_keys(slot: &StaticKeySlot) -> Result<(Arc<dyn RawBlockCipher>, Vec<u8>)> {
    let encrypt_block = new_aes256_block(&slot.cipher_key[..32])?;
    let auth_key = slot.hmac_key[..32].to_vec();
    Ok((encrypt_block, auth_key))
}

/// `tls-crypt` / `tls-crypt-v2` control-channel SIV-like HMAC-SHA256 + AES-256-CTR codec.
pub struct ControlCryptCodec {
    send_encrypt_block: Arc<dyn RawBlockCipher>,
    send_auth_key: Vec<u8>,
    receive_candidates: Vec<ControlCryptCandidate>,
    send_state: TlsPacketIdState,
    receive_state: ReplayWindow,
}

impl ControlCryptCodec {
    pub fn new(static_key: &Material, key_direction: i32) -> Result<Self> {
        let material = load_static_key_material_from_source(static_key)?;
        Self::new_from_material(&material, key_direction)
    }

    pub fn new_from_material(static_key_material: &[u8], key_direction: i32) -> Result<Self> {
        let key_slots = split_static_key_material(static_key_material)?;
        let (send_idx, recv_idx, recv_fallback_idx) = resolve_static_key_direction(key_direction);
        let (send_encrypt_block, send_auth_key) = new_control_crypt_keys(&key_slots[send_idx])?;
        let (recv_encrypt_block, recv_auth_key) = new_control_crypt_keys(&key_slots[recv_idx])?;
        let mut receive_candidates = vec![ControlCryptCandidate {
            encrypt_block: recv_encrypt_block,
            auth_key: recv_auth_key,
        }];
        if let Some(fb_idx) = recv_fallback_idx
            && fb_idx != recv_idx
        {
            let (fb_block, fb_auth) = new_control_crypt_keys(&key_slots[fb_idx])?;
            receive_candidates.push(ControlCryptCandidate {
                encrypt_block: fb_block,
                auth_key: fb_auth,
            });
        }
        Ok(Self {
            send_encrypt_block,
            send_auth_key,
            receive_candidates,
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(
                DEFAULT_REPLAY_WINDOW_SIZE,
                DEFAULT_REPLAY_WINDOW_TIME,
            ),
        })
    }

    pub fn new_session_codec(&self) -> Self {
        Self {
            send_encrypt_block: Arc::clone(&self.send_encrypt_block),
            send_auth_key: self.send_auth_key.clone(),
            receive_candidates: self.receive_candidates.clone(),
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(
                DEFAULT_REPLAY_WINDOW_SIZE,
                DEFAULT_REPLAY_WINDOW_TIME,
            ),
        }
    }

    pub fn seed_next_id(&self, next_id: u32) {
        self.send_state.seed_next_id(next_id);
    }

    pub fn encode_control_packet(&self, raw_packet: &[u8]) -> Vec<u8> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH {
            return raw_packet.to_vec();
        }
        let header = &raw_packet[..TLS_CONTROL_HEADER_LENGTH];
        let body = &raw_packet[TLS_CONTROL_HEADER_LENGTH..];
        let packet_id = self.send_state.next();

        let tag = HmacAlgorithm::Sha256.compute(&self.send_auth_key, &[header, &packet_id, body]);
        let mut ciphertext = body.to_vec();
        aes_ctr_xor_key_stream(
            self.send_encrypt_block.as_ref(),
            &tag[..TLS_CRYPT_BLOCK_LENGTH],
            &mut ciphertext,
        );

        let mut encoded = Vec::with_capacity(
            header.len() + TLS_CONTROL_PACKET_ID_LENGTH + TLS_CRYPT_TAG_LENGTH + ciphertext.len(),
        );
        encoded.extend_from_slice(header);
        encoded.extend_from_slice(&packet_id);
        encoded.extend_from_slice(&tag);
        encoded.extend_from_slice(&ciphertext);
        encoded
    }

    pub fn decode_control_packet(&self, raw_packet: &[u8]) -> Option<Vec<u8>> {
        let min_len =
            TLS_CONTROL_HEADER_LENGTH + TLS_CONTROL_PACKET_ID_LENGTH + TLS_CRYPT_TAG_LENGTH;
        if raw_packet.len() < min_len {
            return None;
        }
        let header = &raw_packet[..TLS_CONTROL_HEADER_LENGTH];
        let packet_id_bytes = &raw_packet
            [TLS_CONTROL_HEADER_LENGTH..TLS_CONTROL_HEADER_LENGTH + TLS_CONTROL_PACKET_ID_LENGTH];
        let received_tag =
            &raw_packet[TLS_CONTROL_HEADER_LENGTH + TLS_CONTROL_PACKET_ID_LENGTH..min_len];
        let ciphertext = &raw_packet[min_len..];

        for candidate in &self.receive_candidates {
            let mut plaintext = ciphertext.to_vec();
            aes_ctr_xor_key_stream(
                candidate.encrypt_block.as_ref(),
                &received_tag[..TLS_CRYPT_BLOCK_LENGTH],
                &mut plaintext,
            );
            if !HmacAlgorithm::Sha256.verify(
                &candidate.auth_key,
                &[header, packet_id_bytes, &plaintext],
                received_tag,
            ) {
                continue;
            }
            let packet_id = u32::from_be_bytes(packet_id_bytes[0..4].try_into().unwrap());
            let packet_timestamp = u32::from_be_bytes(packet_id_bytes[4..8].try_into().unwrap());
            if !self
                .receive_state
                .accept_long_form(packet_id, packet_timestamp)
            {
                return None;
            }
            let mut decoded = Vec::with_capacity(header.len() + plaintext.len());
            decoded.extend_from_slice(header);
            decoded.extend_from_slice(&plaintext);
            return Some(decoded);
        }
        None
    }
}

struct TlsControlProtectionInner {
    auth: Option<Arc<ControlAuthCodec>>,
    crypt: Mutex<Option<Arc<ControlCryptCodec>>>,
    crypt_v2_server_key: Vec<u8>,
}

/// Control-channel protection wrapper (`tls-auth`, `tls-crypt`, `tls-crypt-v2`, or plain)
/// matching `tlsControlProtection` in `control_wrap.go`.
#[derive(Clone)]
pub struct TlsControlProtection {
    inner: Arc<TlsControlProtectionInner>,
}

impl Default for TlsControlProtection {
    fn default() -> Self {
        Self::none()
    }
}

impl TlsControlProtection {
    pub fn none() -> Self {
        Self {
            inner: Arc::new(TlsControlProtectionInner {
                auth: None,
                crypt: Mutex::new(None),
                crypt_v2_server_key: Vec::new(),
            }),
        }
    }

    pub fn from_auth(auth: ControlAuthCodec) -> Self {
        Self {
            inner: Arc::new(TlsControlProtectionInner {
                auth: Some(Arc::new(auth)),
                crypt: Mutex::new(None),
                crypt_v2_server_key: Vec::new(),
            }),
        }
    }

    pub fn from_crypt(crypt: ControlCryptCodec) -> Self {
        Self {
            inner: Arc::new(TlsControlProtectionInner {
                auth: None,
                crypt: Mutex::new(Some(Arc::new(crypt))),
                crypt_v2_server_key: Vec::new(),
            }),
        }
    }

    pub fn from_crypt_v2_server_key(server_key: Vec<u8>) -> Self {
        Self {
            inner: Arc::new(TlsControlProtectionInner {
                auth: None,
                crypt: Mutex::new(None),
                crypt_v2_server_key: server_key,
            }),
        }
    }

    /// Creates a new per-session protection instance with independent PacketID and replay state.
    pub fn new_session_protection(&self) -> Self {
        let auth = self
            .inner
            .auth
            .as_ref()
            .map(|c| Arc::new(c.new_session_codec()));
        let crypt = self
            .inner
            .crypt
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| Arc::new(c.new_session_codec()));
        Self {
            inner: Arc::new(TlsControlProtectionInner {
                auth,
                crypt: Mutex::new(crypt),
                crypt_v2_server_key: self.inner.crypt_v2_server_key.clone(),
            }),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.auth.is_some()
            || !self.inner.crypt_v2_server_key.is_empty()
            || self.inner.crypt.lock().unwrap().is_some()
    }

    pub fn has_auth(&self) -> bool {
        self.inner.auth.is_some()
    }

    pub fn has_crypt(&self) -> bool {
        self.inner.crypt.lock().unwrap().is_some()
    }

    pub fn has_crypt_v2_server_key(&self) -> bool {
        !self.inner.crypt_v2_server_key.is_empty()
    }

    pub fn control_packet_overhead(&self) -> usize {
        if !self.inner.crypt_v2_server_key.is_empty() || self.inner.crypt.lock().unwrap().is_some()
        {
            return TLS_CONTROL_PACKET_ID_LENGTH + TLS_CRYPT_TAG_LENGTH + TLS_CRYPT_BLOCK_LENGTH;
        }
        if let Some(ref auth) = self.inner.auth {
            return auth.digest_size() + TLS_CONTROL_PACKET_ID_LENGTH;
        }
        0
    }

    pub fn seed_next_id(&self, next_id: u32) {
        if let Some(ref auth) = self.inner.auth {
            auth.seed_next_id(next_id);
        }
        if let Some(ref crypt) = *self.inner.crypt.lock().unwrap() {
            crypt.seed_next_id(next_id);
        }
    }

    pub fn seed_after_udp_challenge(&self) {
        self.seed_next_id(1);
    }

    pub fn encode_outgoing_control_packet(&self, raw_packet: &[u8]) -> Vec<u8> {
        let crypt_opt = self.inner.crypt.lock().unwrap().clone();
        if let Some(crypt) = crypt_opt {
            return crypt.encode_control_packet(raw_packet);
        }
        if let Some(ref auth) = self.inner.auth {
            return auth.encode_control_packet(raw_packet);
        }
        raw_packet.to_vec()
    }

    pub fn decode_incoming_control_packet(&self, raw_packet: &[u8]) -> Result<Vec<u8>> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH {
            return Err(Error::msg("invalid tls control packet"));
        }
        let opcode = Opcode(raw_packet[0] >> 3);
        let packet_bytes =
            if opcode == Opcode::CONTROL_HARD_RESET_CLIENT_V3 || opcode == Opcode::CONTROL_WKC_V1 {
                self.extract_tls_crypt_v2_client_key(raw_packet)?
            } else {
                raw_packet
            };

        let crypt_opt = self.inner.crypt.lock().unwrap().clone();
        if let Some(crypt) = crypt_opt {
            return crypt
                .decode_control_packet(packet_bytes)
                .ok_or_else(|| Error::msg("invalid tls-crypt packet"));
        }
        if let Some(ref auth) = self.inner.auth {
            return auth
                .decode_control_packet(packet_bytes)
                .ok_or_else(|| Error::msg("invalid tls-auth packet"));
        }
        if !self.inner.crypt_v2_server_key.is_empty() {
            return Err(Error::msg("missing tls-crypt-v2 wrapped client key"));
        }
        Ok(packet_bytes.to_vec())
    }

    fn extract_tls_crypt_v2_client_key<'a>(&self, raw_packet: &'a [u8]) -> Result<&'a [u8]> {
        if self.inner.crypt_v2_server_key.is_empty() {
            return Err(Error::msg(
                "peer wants tls-crypt-v2 but no server key is present",
            ));
        }
        if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH + 2 {
            return Err(Error::msg("invalid tls-crypt-v2 packet"));
        }
        let len = raw_packet.len();
        let wrapped_key_length =
            u16::from_be_bytes([raw_packet[len - 2], raw_packet[len - 1]]) as usize;
        if wrapped_key_length < TLS_CRYPT_TAG_LENGTH + 2
            || wrapped_key_length > len - TLS_CONTROL_HEADER_LENGTH
        {
            return Err(Error::msg("invalid tls-crypt-v2 wrapped key"));
        }
        let stripped = &raw_packet[..len - wrapped_key_length];
        let mut crypt_guard = self.inner.crypt.lock().unwrap();
        if crypt_guard.is_some() {
            return Ok(stripped);
        }
        let client_key_material = unwrap_tls_crypt_v2_client_key(
            &raw_packet[len - wrapped_key_length..],
            &self.inner.crypt_v2_server_key,
        )?;
        let crypt_codec = ControlCryptCodec::new_from_material(
            &client_key_material,
            TLS_CRYPT_KEY_DIRECTION_NORMAL,
        )?;
        *crypt_guard = Some(Arc::new(crypt_codec));
        Ok(stripped)
    }
}

pub fn new_tls_client_protection(
    options: &ClientOptions,
) -> Result<(TlsControlProtection, Vec<u8>)> {
    if options.tls.crypt_v2.is_set() {
        let (key_material, wrapped_client_key) =
            load_tls_crypt_v2_client_key(&options.tls.crypt_v2)?;
        let crypt_codec =
            ControlCryptCodec::new_from_material(&key_material, TLS_CRYPT_KEY_DIRECTION_INVERSE)?;
        crypt_codec.seed_next_id(TLS_CRYPT_V2_EARLY_NEGOTIATION_START);
        return Ok((
            TlsControlProtection::from_crypt(crypt_codec),
            wrapped_client_key,
        ));
    }
    if options.tls.crypt.is_set() {
        let crypt_codec =
            ControlCryptCodec::new(&options.tls.crypt, TLS_CRYPT_KEY_DIRECTION_INVERSE)?;
        return Ok((TlsControlProtection::from_crypt(crypt_codec), Vec::new()));
    }
    if options.tls.auth.is_set() {
        let auth_name =
            if options.data_channel.auth.is_empty() || options.data_channel.auth == "NONE" {
                "SHA1"
            } else {
                &options.data_channel.auth
            };
        let auth_codec =
            ControlAuthCodec::new_with_auth(&options.tls.auth, options.key_direction, auth_name)?;
        return Ok((TlsControlProtection::from_auth(auth_codec), Vec::new()));
    }
    Ok((TlsControlProtection::none(), Vec::new()))
}

pub fn new_tls_server_protection(options: &ServerOptions) -> Result<TlsControlProtection> {
    if options.tls.crypt_v2.is_set() {
        let server_key = load_tls_crypt_v2_server_key(&options.tls.crypt_v2)?;
        return Ok(TlsControlProtection::from_crypt_v2_server_key(server_key));
    }
    if options.tls.crypt.is_set() {
        let crypt_codec =
            ControlCryptCodec::new(&options.tls.crypt, TLS_CRYPT_KEY_DIRECTION_NORMAL)?;
        return Ok(TlsControlProtection::from_crypt(crypt_codec));
    }
    if options.tls.auth.is_set() {
        let auth_name =
            if options.data_channel.auth.is_empty() || options.data_channel.auth == "NONE" {
                "SHA1"
            } else {
                &options.data_channel.auth
            };
        let auth_codec =
            ControlAuthCodec::new_with_auth(&options.tls.auth, options.key_direction, auth_name)?;
        return Ok(TlsControlProtection::from_auth(auth_codec));
    }
    Ok(TlsControlProtection::none())
}

pub fn seed_udp_protection_after_challenge(protection: &TlsControlProtection) {
    protection.seed_after_udp_challenge();
}

pub fn is_possible_udp_pre_decrypt_packet(raw_packet: &[u8]) -> bool {
    if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH || (raw_packet[0] & 0x07) != 0 {
        return false;
    }
    if raw_packet[1..TLS_CONTROL_HEADER_LENGTH] == [0u8; SESSION_ID_LENGTH] {
        return false;
    }
    matches!(
        Opcode(raw_packet[0] >> 3),
        Opcode::CONTROL_HARD_RESET_CLIENT_V2
            | Opcode::CONTROL_HARD_RESET_CLIENT_V3
            | Opcode::CONTROL_V1
            | Opcode::ACKNOWLEDGMENT_V1
            | Opcode::CONTROL_WKC_V1
    )
}

pub fn tls_crypt_v2_reset_announces_early_negotiation(raw_packet: &[u8]) -> bool {
    if raw_packet.len() < TLS_CONTROL_HEADER_LENGTH + 4 {
        return false;
    }
    let packet_id = u32::from_be_bytes(
        raw_packet[TLS_CONTROL_HEADER_LENGTH..TLS_CONTROL_HEADER_LENGTH + 4]
            .try_into()
            .unwrap(),
    );
    (packet_id & TLS_CRYPT_V2_EARLY_NEGOTIATION_START) == TLS_CRYPT_V2_EARLY_NEGOTIATION_START
}

pub fn tls_crypt_v2_server_requests_wrapped_client_key_resend(payload: &[u8]) -> Result<bool> {
    let flags = parse_tls_crypt_v2_early_negotiation_flags(payload)?;
    Ok((flags & TLS_CRYPT_V2_EARLY_NEGOTIATION_FLAG_RESEND_WKC) != 0)
}

pub fn parse_tls_crypt_v2_early_negotiation_flags(payload: &[u8]) -> Result<u16> {
    let mut remaining = payload;
    let mut flags = 0u16;
    while !remaining.is_empty() {
        if remaining.len() < 4 {
            return Err(Error::msg("malformed tls-crypt-v2 early negotiation"));
        }
        let tlv_type = u16::from_be_bytes([remaining[0], remaining[1]]);
        let tlv_length = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
        remaining = &remaining[4..];
        if remaining.len() < tlv_length {
            return Err(Error::msg("malformed tls-crypt-v2 early negotiation"));
        }
        let tlv_value = &remaining[..tlv_length];
        remaining = &remaining[tlv_length..];
        if tlv_type != TLS_CRYPT_V2_TLV_TYPE_EARLY_NEGOTIATION_FLAGS {
            continue;
        }
        if tlv_length != 2 {
            return Err(Error::msg("malformed tls-crypt-v2 early negotiation"));
        }
        flags |= u16::from_be_bytes([tlv_value[0], tlv_value[1]]);
    }
    Ok(flags)
}

pub fn append_tls_crypt_v2_wrapped_client_key(
    raw_packet: &[u8],
    wrapped_client_key: &[u8],
    opcode: Opcode,
) -> Vec<u8> {
    if !wrapped_client_key.is_empty()
        && (opcode == Opcode::CONTROL_HARD_RESET_CLIENT_V3 || opcode == Opcode::CONTROL_WKC_V1)
    {
        let mut out = Vec::with_capacity(raw_packet.len() + wrapped_client_key.len());
        out.extend_from_slice(raw_packet);
        out.extend_from_slice(wrapped_client_key);
        return out;
    }
    raw_packet.to_vec()
}

pub fn load_tls_crypt_v2_client_key(static_key: &Material) -> Result<(Vec<u8>, Vec<u8>)> {
    let key_bytes = load_named_pem_bytes(static_key, TLS_CRYPT_V2_CLIENT_PEM_TYPE)?;
    if key_bytes.len() < TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH {
        return Err(Error::msg("invalid tls-crypt-v2 client key"));
    }
    let key_material = key_bytes[..TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH].to_vec();
    let wrapped_client_key = key_bytes[TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH..].to_vec();
    if wrapped_client_key.is_empty() {
        return Err(Error::msg("missing wrapped tls-crypt-v2 client key"));
    }
    Ok((key_material, wrapped_client_key))
}

pub fn load_tls_crypt_v2_server_key(static_key: &Material) -> Result<Vec<u8>> {
    let key_bytes = load_named_pem_bytes(static_key, TLS_CRYPT_V2_SERVER_PEM_TYPE)?;
    if key_bytes.len() < TLS_CRYPT_V2_SERVER_KEY_LENGTH {
        return Err(Error::msg("invalid tls-crypt-v2 server key"));
    }
    Ok(key_bytes[..TLS_CRYPT_V2_SERVER_KEY_LENGTH].to_vec())
}

pub fn unwrap_tls_crypt_v2_client_key(
    wrapped_client_key: &[u8],
    server_key: &[u8],
) -> Result<Vec<u8>> {
    if server_key.len() < TLS_CRYPT_V2_SERVER_KEY_LENGTH {
        return Err(Error::msg("invalid tls-crypt-v2 server key"));
    }
    if wrapped_client_key.len() < TLS_CRYPT_TAG_LENGTH + 2 {
        return Err(Error::msg("invalid tls-crypt-v2 wrapped key"));
    }
    let len = wrapped_client_key.len();
    let net_length =
        u16::from_be_bytes([wrapped_client_key[len - 2], wrapped_client_key[len - 1]]) as usize;
    if net_length != len {
        return Err(Error::msg("invalid tls-crypt-v2 wrapped key length"));
    }

    let encrypt_block = new_aes256_block(&server_key[..32])?;
    let auth_key = &server_key[64..96];
    let tag = &wrapped_client_key[..TLS_CRYPT_TAG_LENGTH];
    let ciphertext = &wrapped_client_key[TLS_CRYPT_TAG_LENGTH..len - 2];

    let mut plaintext = ciphertext.to_vec();
    aes_ctr_xor_key_stream(
        encrypt_block.as_ref(),
        &tag[..TLS_CRYPT_BLOCK_LENGTH],
        &mut plaintext,
    );

    if !HmacAlgorithm::Sha256.verify(auth_key, &[&wrapped_client_key[len - 2..], &plaintext], tag) {
        return Err(Error::msg("tls-crypt-v2 client key authentication failed"));
    }
    if plaintext.len() < TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH {
        return Err(Error::msg("tls-crypt-v2 plaintext too short"));
    }
    plaintext.truncate(TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH);
    Ok(plaintext)
}

/// Wraps a 256-byte client key + optional metadata using a 128-byte `tls-crypt-v2` server key.
pub fn wrap_tls_crypt_v2_client_key(
    client_key_material: &[u8],
    metadata: &[u8],
    server_key: &[u8],
) -> Result<Vec<u8>> {
    if client_key_material.len() != TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH {
        return Err(Error::msg(
            "invalid tls-crypt-v2 client key material length",
        ));
    }
    if server_key.len() < TLS_CRYPT_V2_SERVER_KEY_LENGTH {
        return Err(Error::msg("invalid tls-crypt-v2 server key"));
    }
    let total_len = TLS_CRYPT_TAG_LENGTH
        .checked_add(client_key_material.len())
        .and_then(|n| n.checked_add(metadata.len()))
        .and_then(|n| n.checked_add(2))
        .ok_or_else(|| Error::msg("tls-crypt-v2 wrapped key overflow"))?;
    if total_len > u16::MAX as usize {
        return Err(Error::msg("tls-crypt-v2 wrapped key too large"));
    }
    let net_length = (total_len as u16).to_be_bytes();
    let mut plaintext = Vec::with_capacity(client_key_material.len() + metadata.len());
    plaintext.extend_from_slice(client_key_material);
    plaintext.extend_from_slice(metadata);

    let auth_key = &server_key[64..96];
    let tag = HmacAlgorithm::Sha256.compute(auth_key, &[&net_length, &plaintext]);

    let encrypt_block = new_aes256_block(&server_key[..32])?;
    let mut ciphertext = plaintext;
    aes_ctr_xor_key_stream(
        encrypt_block.as_ref(),
        &tag[..TLS_CRYPT_BLOCK_LENGTH],
        &mut ciphertext,
    );

    let mut wrapped = Vec::with_capacity(total_len);
    wrapped.extend_from_slice(&tag);
    wrapped.extend_from_slice(&ciphertext);
    wrapped.extend_from_slice(&net_length);
    Ok(wrapped)
}

pub fn load_named_pem_bytes(input: &Material, expected_type: &str) -> Result<Vec<u8>> {
    if !input.is_set() {
        return Err(Error::sentinel(ErrorKind::MissingStaticKey));
    }
    let Some(pem_bytes) = input.load()? else {
        return Err(Error::sentinel(ErrorKind::MissingStaticKey));
    };
    let text = std::str::from_utf8(&pem_bytes).map_err(|_| Error::msg("invalid pem content"))?;
    let (block_type, decoded) =
        decode_first_pem_block(text).ok_or_else(|| Error::msg("invalid pem content"))?;
    if block_type != expected_type {
        return Err(Error::msg("invalid pem content"));
    }
    Ok(decoded)
}

pub fn encode_named_pem_bytes(pem_type: &str, data: &[u8]) -> Vec<u8> {
    let b64 = BASE64_STANDARD.encode(data);
    let mut out = String::new();
    out.push_str("-----BEGIN ");
    out.push_str(pem_type);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(pem_type);
    out.push_str("-----\n");
    out.into_bytes()
}

fn decode_first_pem_block(text: &str) -> Option<(&str, Vec<u8>)> {
    let mut lines = text.lines();
    let mut block_type = None;
    for line in lines.by_ref() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(ty) = rest.strip_suffix("-----")
        {
            block_type = Some(ty);
            break;
        }
    }
    let ty = block_type?;
    let expected_end = format!("-----END {}-----", ty);

    let mut body_lines: Vec<&str> = Vec::new();
    let mut found_end = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed == expected_end {
            found_end = true;
            break;
        }
        body_lines.push(trimmed);
    }
    if !found_end {
        return None;
    }

    // Skip optional RFC 1421 PEM header section (lines with ':' followed by a blank line).
    let mut start_idx = 0usize;
    if body_lines.first().is_some_and(|first| first.contains(':')) {
        while start_idx < body_lines.len() {
            let line = body_lines[start_idx];
            start_idx += 1;
            if line.is_empty() {
                break;
            }
        }
    }

    let mut b64_clean = String::new();
    for line in &body_lines[start_idx..] {
        for ch in line.chars() {
            if !ch.is_ascii_whitespace() {
                b64_clean.push(ch);
            }
        }
    }
    let bytes = BASE64_STANDARD.decode(b64_clean.as_bytes()).ok()?;
    Some((ty, bytes))
}
