use std::sync::Arc;

use aes::{Aes128, Aes192, Aes256};
use aria::{Aria128, Aria192, Aria256};
use blowfish::Blowfish;
use camellia::{Camellia128, Camellia192, Camellia256};
use cast5::Cast5;
use cipher::{BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use des::{Des, TdesEde3};
use hmac::{Hmac, Mac};
use md5::Md5;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use sm4::Sm4;
use subtle::ConstantTimeEq;

use crate::error::{Error, ErrorKind, Result};
use crate::options::Material;

use super::seed_cipher::Seed128;

/// Uniform block-cipher abstraction matching Go's `cipher.Block`.
pub trait RawBlockCipher: Send + Sync {
    fn block_size(&self) -> usize;
    fn encrypt_block(&self, block: &mut [u8]);
    fn decrypt_block(&self, block: &mut [u8]);
}

struct RustCryptoBlock<C>(C);

impl<C> RawBlockCipher for RustCryptoBlock<C>
where
    C: BlockSizeUser + BlockEncrypt + BlockDecrypt + Send + Sync,
{
    fn block_size(&self) -> usize {
        C::block_size()
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        self.0
            .encrypt_block(cipher::generic_array::GenericArray::from_mut_slice(block));
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        self.0
            .decrypt_block(cipher::generic_array::GenericArray::from_mut_slice(block));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCipherMode {
    Cfb,
    Ofb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacAlgorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Ripemd160,
    Md5,
}

impl HmacAlgorithm {
    pub const fn digest_size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 | Self::Ripemd160 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub fn compute_into(self, key: &[u8], parts: &[&[u8]], out: &mut [u8; 64]) -> usize {
        macro_rules! run_hmac {
            ($hash:ty) => {{
                let mut mac = <Hmac<$hash> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts arbitrary key length");
                for part in parts {
                    mac.update(part);
                }
                let bytes = mac.finalize().into_bytes();
                let len = bytes.len();
                out[..len].copy_from_slice(&bytes);
                len
            }};
        }
        match self {
            Self::Sha1 => run_hmac!(Sha1),
            Self::Sha224 => run_hmac!(Sha224),
            Self::Sha256 => run_hmac!(Sha256),
            Self::Sha384 => run_hmac!(Sha384),
            Self::Sha512 => run_hmac!(Sha512),
            Self::Ripemd160 => run_hmac!(Ripemd160),
            Self::Md5 => run_hmac!(Md5),
        }
    }

    pub fn compute(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut buf = [0u8; 64];
        let len = self.compute_into(key, parts, &mut buf);
        buf[..len].to_vec()
    }

    pub fn verify(self, key: &[u8], parts: &[&[u8]], expected_tag: &[u8]) -> bool {
        let mut buf = [0u8; 64];
        let len = self.compute_into(key, parts, &mut buf);
        if expected_tag.len() != len {
            return false;
        }
        bool::from(buf[..len].ct_eq(expected_tag))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticKeySlot {
    pub cipher_key: [u8; 64],
    pub hmac_key: [u8; 64],
}

pub fn split_static_key_material(static_key_material: &[u8]) -> Result<[StaticKeySlot; 2]> {
    if static_key_material.len() < 256 {
        return Err(Error::msg("static key material must be at least 256 bytes"));
    }
    let mut slot0 = StaticKeySlot {
        cipher_key: [0u8; 64],
        hmac_key: [0u8; 64],
    };
    let mut slot1 = StaticKeySlot {
        cipher_key: [0u8; 64],
        hmac_key: [0u8; 64],
    };
    slot0
        .cipher_key
        .copy_from_slice(&static_key_material[0..64]);
    slot0
        .hmac_key
        .copy_from_slice(&static_key_material[64..128]);
    slot1
        .cipher_key
        .copy_from_slice(&static_key_material[128..192]);
    slot1
        .hmac_key
        .copy_from_slice(&static_key_material[192..256]);
    Ok([slot0, slot1])
}

/// Returns `(send_slot_index, receive_slot_index, receive_fallback_index)` matching `resolveStaticKeyDirection`.
pub fn resolve_static_key_direction(key_direction: i32) -> (usize, usize, Option<usize>) {
    if key_direction == 1 || key_direction == 2 {
        return (1, 0, Some(1));
    }
    if key_direction < 0 {
        return (0, 0, Some(1));
    }
    (0, 1, Some(0))
}

pub fn tls_data_key_slots(
    key_slots: &[StaticKeySlot; 2],
    server: bool,
) -> (StaticKeySlot, StaticKeySlot) {
    if server {
        (key_slots[1], key_slots[0])
    } else {
        (key_slots[0], key_slots[1])
    }
}

pub fn load_static_key_material_from_source(static_key: &Material) -> Result<Vec<u8>> {
    let Some(static_key_content) = static_key.load()? else {
        return Err(Error::sentinel(ErrorKind::MissingStaticKey));
    };
    if static_key_content.is_empty() {
        return Err(Error::sentinel(ErrorKind::MissingStaticKey));
    }
    if static_key_content.len() == 256 {
        return Ok(static_key_content);
    }

    let full_text = String::from_utf8_lossy(&static_key_content);
    const BEGIN_MARKER: &str = "-----BEGIN OpenVPN Static key V1-----";
    const END_MARKER: &str = "-----END OpenVPN Static key V1-----";

    let body_slice = if let Some(begin_index) = full_text.find(BEGIN_MARKER) {
        let after_begin = &full_text[begin_index + BEGIN_MARKER.len()..];
        let Some(end_index) = after_begin.find(END_MARKER) else {
            return Err(Error::msg("invalid static key end marker"));
        };
        &after_begin[..end_index]
    } else {
        full_text.as_ref()
    };

    let mut hex_content = String::with_capacity(512);
    for line in body_slice.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        for field in trimmed.split_whitespace() {
            hex_content.push_str(field);
        }
    }
    if hex_content.len() != 512 {
        return Err(Error::msg("static key must contain exactly 256 bytes"));
    }
    hex::decode(&hex_content).map_err(|e| Error::msg(format!("invalid static key hex: {}", e)))
}

pub fn static_cipher_key_size(cipher_name: &str) -> Result<usize> {
    match cipher_name {
        "BF-CBC" => Ok(16),
        "DES-CBC" => Ok(8),
        "DES-EDE-CBC" => Ok(16),
        "DES-EDE3-CBC" => Ok(24),
        "CAST5-CBC" => Ok(16),
        "AES-128-CBC" => Ok(16),
        "AES-192-CBC" => Ok(24),
        "AES-256-CBC" => Ok(32),
        "ARIA-128-CBC" | "CAMELLIA-128-CBC" | "SEED-CBC" | "SM4-CBC" => Ok(16),
        "ARIA-192-CBC" | "CAMELLIA-192-CBC" => Ok(24),
        "ARIA-256-CBC" | "CAMELLIA-256-CBC" => Ok(32),
        "NONE" => Ok(0),
        _ => Err(Error::msg("unsupported static key cipher")),
    }
}

pub fn tls_stream_cipher_spec(cipher_name: &str) -> Result<(StreamCipherMode, String, usize)> {
    let (mode, cbc_cipher_name) = if let Some(prefix) = cipher_name.strip_suffix("-CFB") {
        (StreamCipherMode::Cfb, format!("{}-CBC", prefix))
    } else if let Some(prefix) = cipher_name.strip_suffix("-OFB") {
        (StreamCipherMode::Ofb, format!("{}-CBC", prefix))
    } else {
        return Err(Error::msg("unsupported tls stream cipher"));
    };
    let key_size = static_cipher_key_size(&cbc_cipher_name)
        .map_err(|_| Error::msg("unsupported tls stream cipher"))?;
    if key_size == 0 {
        return Err(Error::msg("unsupported tls stream cipher"));
    }
    Ok((mode, cbc_cipher_name, key_size))
}

pub fn new_static_cipher_block(
    cipher_name: &str,
    key_material: &[u8],
    key_size: usize,
) -> Result<Option<Arc<dyn RawBlockCipher>>> {
    if cipher_name == "NONE" {
        return Ok(None);
    }
    if key_size == 0 || key_size > key_material.len() {
        return Err(Error::msg("invalid static key cipher key size"));
    }
    let key = &key_material[..key_size];
    let invalid_key = |_| Error::msg("invalid cipher key length");

    let cipher: Arc<dyn RawBlockCipher> = match cipher_name {
        "BF-CBC" => Arc::new(RustCryptoBlock(
            <Blowfish as KeyInit>::new_from_slice(key).map_err(invalid_key)?,
        )),
        "DES-CBC" => Arc::new(RustCryptoBlock(
            Des::new_from_slice(key).map_err(invalid_key)?,
        )),
        "DES-EDE-CBC" => {
            if key.len() != 16 {
                return Err(Error::msg("invalid DES-EDE key size"));
            }
            let mut expanded = [0u8; 24];
            expanded[0..16].copy_from_slice(key);
            expanded[16..24].copy_from_slice(&key[0..8]);
            Arc::new(RustCryptoBlock(
                TdesEde3::new_from_slice(&expanded).map_err(invalid_key)?,
            ))
        }
        "DES-EDE3-CBC" => Arc::new(RustCryptoBlock(
            TdesEde3::new_from_slice(key).map_err(invalid_key)?,
        )),
        "CAST5-CBC" => Arc::new(RustCryptoBlock(
            Cast5::new_from_slice(key).map_err(invalid_key)?,
        )),
        "AES-128-CBC" => Arc::new(RustCryptoBlock(
            Aes128::new_from_slice(key).map_err(invalid_key)?,
        )),
        "AES-192-CBC" => Arc::new(RustCryptoBlock(
            Aes192::new_from_slice(key).map_err(invalid_key)?,
        )),
        "AES-256-CBC" => Arc::new(RustCryptoBlock(
            Aes256::new_from_slice(key).map_err(invalid_key)?,
        )),
        "ARIA-128-CBC" => Arc::new(RustCryptoBlock(
            Aria128::new_from_slice(key).map_err(invalid_key)?,
        )),
        "ARIA-192-CBC" => Arc::new(RustCryptoBlock(
            Aria192::new_from_slice(key).map_err(invalid_key)?,
        )),
        "ARIA-256-CBC" => Arc::new(RustCryptoBlock(
            Aria256::new_from_slice(key).map_err(invalid_key)?,
        )),
        "CAMELLIA-128-CBC" => Arc::new(RustCryptoBlock(
            Camellia128::new_from_slice(key).map_err(invalid_key)?,
        )),
        "CAMELLIA-192-CBC" => Arc::new(RustCryptoBlock(
            Camellia192::new_from_slice(key).map_err(invalid_key)?,
        )),
        "CAMELLIA-256-CBC" => Arc::new(RustCryptoBlock(
            Camellia256::new_from_slice(key).map_err(invalid_key)?,
        )),
        "SEED-CBC" => Arc::new(Seed128::new_from_slice(key)?),
        "SM4-CBC" => Arc::new(RustCryptoBlock(
            Sm4::new_from_slice(key).map_err(invalid_key)?,
        )),
        _ => return Err(Error::msg("unsupported static key cipher")),
    };

    Ok(Some(cipher))
}

pub fn new_aes256_block(key: &[u8]) -> Result<Arc<dyn RawBlockCipher>> {
    let aes = Aes256::new_from_slice(key).map_err(|_| Error::msg("invalid AES-256 key length"))?;
    Ok(Arc::new(RustCryptoBlock(aes)))
}

pub fn static_hmac_factory(auth_name: &str) -> Result<(Option<HmacAlgorithm>, usize)> {
    match auth_name {
        "" | "SHA1" => Ok((Some(HmacAlgorithm::Sha1), 20)),
        "SHA224" => Ok((Some(HmacAlgorithm::Sha224), 28)),
        "SHA256" => Ok((Some(HmacAlgorithm::Sha256), 32)),
        "SHA384" => Ok((Some(HmacAlgorithm::Sha384), 48)),
        "SHA512" => Ok((Some(HmacAlgorithm::Sha512), 64)),
        "RIPEMD160" => Ok((Some(HmacAlgorithm::Ripemd160), 20)),
        "MD5" => Ok((Some(HmacAlgorithm::Md5), 16)),
        "NONE" => Ok((None, 0)),
        _ => Err(Error::msg("unsupported static key auth")),
    }
}

pub fn pkcs7_pad(payload: &[u8], block_size: usize) -> Result<Vec<u8>> {
    if block_size == 0 || block_size > 255 {
        return Err(Error::msg("invalid block size"));
    }
    let mut padding_size = block_size - (payload.len() % block_size);
    if padding_size == 0 {
        padding_size = block_size;
    }
    let mut padded = Vec::with_capacity(payload.len() + padding_size);
    padded.extend_from_slice(payload);
    padded.resize(payload.len() + padding_size, padding_size as u8);
    Ok(padded)
}

pub fn pkcs7_unpad(payload: &[u8], block_size: usize) -> Result<Vec<u8>> {
    if block_size == 0 || payload.is_empty() || !payload.len().is_multiple_of(block_size) {
        return Err(Error::msg("invalid static key payload padding"));
    }
    let padding_size = *payload.last().unwrap() as usize;
    if padding_size == 0 || padding_size > block_size || padding_size > payload.len() {
        return Err(Error::msg("invalid static key payload padding"));
    }
    let padding_start = payload.len() - padding_size;
    let mut ok = 1u8;
    for &b in &payload[padding_start..] {
        ok &= bool::from(b.ct_eq(&(padding_size as u8))) as u8;
    }
    if ok == 0 {
        return Err(Error::msg("invalid static key payload padding"));
    }
    Ok(payload[..padding_start].to_vec())
}

pub fn cbc_encrypt(cipher: &dyn RawBlockCipher, iv: &[u8], data: &mut [u8]) {
    let bs = cipher.block_size();
    assert!(bs <= 16 && iv.len() >= bs && data.len().is_multiple_of(bs));
    let mut prev = [0u8; 16];
    prev[..bs].copy_from_slice(&iv[..bs]);
    for chunk in data.chunks_mut(bs) {
        for i in 0..bs {
            chunk[i] ^= prev[i];
        }
        cipher.encrypt_block(chunk);
        prev[..bs].copy_from_slice(chunk);
    }
}

pub fn cbc_decrypt(cipher: &dyn RawBlockCipher, iv: &[u8], data: &mut [u8]) {
    let bs = cipher.block_size();
    assert!(bs <= 16 && iv.len() >= bs && data.len().is_multiple_of(bs));
    let mut prev = [0u8; 16];
    let mut ct_block = [0u8; 16];
    prev[..bs].copy_from_slice(&iv[..bs]);
    for chunk in data.chunks_mut(bs) {
        ct_block[..bs].copy_from_slice(chunk);
        cipher.decrypt_block(chunk);
        for i in 0..bs {
            chunk[i] ^= prev[i];
        }
        prev[..bs].copy_from_slice(&ct_block[..bs]);
    }
}

/// Full-block CFB encryption matching Go's `cipher.NewCFBEncrypter`.
pub fn cfb_encrypt(cipher: &dyn RawBlockCipher, iv: &[u8], data: &mut [u8]) {
    let bs = cipher.block_size();
    assert!(bs <= 16 && iv.len() >= bs);
    let mut state = [0u8; 16];
    let mut ks = [0u8; 16];
    state[..bs].copy_from_slice(&iv[..bs]);
    for chunk in data.chunks_mut(bs) {
        ks[..bs].copy_from_slice(&state[..bs]);
        cipher.encrypt_block(&mut ks[..bs]);
        for i in 0..chunk.len() {
            let ct = chunk[i] ^ ks[i];
            chunk[i] = ct;
            state[i] = ct;
        }
    }
}

/// Full-block CFB decryption matching Go's `cipher.NewCFBDecrypter`.
pub fn cfb_decrypt(cipher: &dyn RawBlockCipher, iv: &[u8], data: &mut [u8]) {
    let bs = cipher.block_size();
    assert!(bs <= 16 && iv.len() >= bs);
    let mut state = [0u8; 16];
    let mut ks = [0u8; 16];
    state[..bs].copy_from_slice(&iv[..bs]);
    for chunk in data.chunks_mut(bs) {
        ks[..bs].copy_from_slice(&state[..bs]);
        cipher.encrypt_block(&mut ks[..bs]);
        for i in 0..chunk.len() {
            let ct = chunk[i];
            chunk[i] = ct ^ ks[i];
            state[i] = ct;
        }
    }
}

/// Full-block OFB keystream XOR matching Go's `cipher.NewOFB`.
pub fn ofb_xor_key_stream(cipher: &dyn RawBlockCipher, iv: &[u8], data: &mut [u8]) {
    let bs = cipher.block_size();
    assert!(bs <= 16 && iv.len() >= bs);
    let mut state = [0u8; 16];
    state[..bs].copy_from_slice(&iv[..bs]);
    for chunk in data.chunks_mut(bs) {
        cipher.encrypt_block(&mut state[..bs]);
        for i in 0..chunk.len() {
            chunk[i] ^= state[i];
        }
    }
}

/// 128-bit big-endian counter mode XOR matching Go's `cipher.NewCTR(aesBlock, iv[:16])`.
pub fn aes_ctr_xor_key_stream(cipher: &dyn RawBlockCipher, iv_16: &[u8], data: &mut [u8]) {
    assert!(cipher.block_size() == 16 && iv_16.len() >= 16);
    let mut counter = u128::from_be_bytes(iv_16[..16].try_into().unwrap());
    for chunk in data.chunks_mut(16) {
        let mut ks = counter.to_be_bytes();
        cipher.encrypt_block(&mut ks);
        counter = counter.wrapping_add(1);
        for i in 0..chunk.len() {
            chunk[i] ^= ks[i];
        }
    }
}
