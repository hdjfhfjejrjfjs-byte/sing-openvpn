use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;

use crate::error::{Error, Result};
use crate::proto::SessionID;

use super::key_method::TlsKeyMethodKeySource;

pub const TLS_PRF_MASTER_SECRET_LABEL: &str = "OpenVPN master secret";
pub const TLS_PRF_KEY_EXPANSION_LABEL: &str = "OpenVPN key expansion";
pub const TLS_PRF_MASTER_SECRET_LENGTH: usize = 48;
pub const TLS_PRF_KEY_MATERIAL_LENGTH: usize = 256;
pub const TLS_EKM_LABEL: &str = "EXPORTER-OpenVPN-datakeys";

fn tls1_p_hash_md5(secret: &[u8], seed: &[u8], output_length: usize) -> Vec<u8> {
    if output_length == 0 {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(output_length + 16);
    let mut mac_seed = Hmac::<Md5>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac_seed.update(seed);
    let mut iteration_seed = mac_seed.finalize().into_bytes();

    while output.len() < output_length {
        let mut out_mac = Hmac::<Md5>::new_from_slice(secret).expect("HMAC accepts any key length");
        out_mac.update(&iteration_seed);
        out_mac.update(seed);
        output.extend_from_slice(&out_mac.finalize().into_bytes());
        if output.len() >= output_length {
            break;
        }
        let mut next_mac =
            Hmac::<Md5>::new_from_slice(secret).expect("HMAC accepts any key length");
        next_mac.update(&iteration_seed);
        iteration_seed = next_mac.finalize().into_bytes();
    }
    output.truncate(output_length);
    output
}

fn tls1_p_hash_sha1(secret: &[u8], seed: &[u8], output_length: usize) -> Vec<u8> {
    if output_length == 0 {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(output_length + 20);
    let mut mac_seed = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac_seed.update(seed);
    let mut iteration_seed = mac_seed.finalize().into_bytes();

    while output.len() < output_length {
        let mut out_mac =
            Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
        out_mac.update(&iteration_seed);
        out_mac.update(seed);
        output.extend_from_slice(&out_mac.finalize().into_bytes());
        if output.len() >= output_length {
            break;
        }
        let mut next_mac =
            Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
        next_mac.update(&iteration_seed);
        iteration_seed = next_mac.finalize().into_bytes();
    }
    output.truncate(output_length);
    output
}

/// OpenVPN TLS 1.0 PRF (`P_MD5(S1, seed) XOR P_SHA1(S2, seed)`).
pub fn openvpn_tls1_prf(secret: &[u8], seed: &[u8], output_length: usize) -> Vec<u8> {
    if output_length == 0 {
        return Vec::new();
    }
    let half_length = secret.len() / 2;
    let split_length = half_length + (secret.len() & 1);
    let first_secret_half = &secret[..split_length];
    let second_secret_half = &secret[half_length..half_length + split_length];

    let mut md5_output = tls1_p_hash_md5(first_secret_half, seed, output_length);
    let sha1_output = tls1_p_hash_sha1(second_secret_half, seed, output_length);
    for (m, s) in md5_output.iter_mut().zip(sha1_output.iter()) {
        *m ^= *s;
    }
    md5_output
}

pub fn openvpn_prf(
    secret: &[u8],
    label: &str,
    client_seed: &[u8],
    server_seed: &[u8],
    client_session_id: &[u8],
    server_session_id: &[u8],
    output_length: usize,
) -> Vec<u8> {
    let seed_size = label.len()
        + client_seed.len()
        + server_seed.len()
        + client_session_id.len()
        + server_session_id.len();
    let mut combined_seed = Vec::with_capacity(seed_size);
    combined_seed.extend_from_slice(label.as_bytes());
    combined_seed.extend_from_slice(client_seed);
    combined_seed.extend_from_slice(server_seed);
    combined_seed.extend_from_slice(client_session_id);
    combined_seed.extend_from_slice(server_session_id);
    openvpn_tls1_prf(secret, &combined_seed, output_length)
}

pub fn derive_tls_key_material_prf(
    client_pre_master: &[u8],
    client_random1: &[u8],
    server_random1: &[u8],
    client_random2: &[u8],
    server_random2: &[u8],
    client_session_id: SessionID,
    server_session_id: SessionID,
) -> Vec<u8> {
    let mut master = openvpn_prf(
        client_pre_master,
        TLS_PRF_MASTER_SECRET_LABEL,
        client_random1,
        server_random1,
        &[],
        &[],
        TLS_PRF_MASTER_SECRET_LENGTH,
    );
    let key_material = openvpn_prf(
        &master,
        TLS_PRF_KEY_EXPANSION_LABEL,
        client_random2,
        server_random2,
        &client_session_id,
        &server_session_id,
        TLS_PRF_KEY_MATERIAL_LENGTH,
    );
    master.fill(0);
    key_material
}

pub fn derive_tls_key_material_from_sources(
    client_key_source: &TlsKeyMethodKeySource,
    server_key_source: &TlsKeyMethodKeySource,
    local_session_id: SessionID,
    remote_session_id: SessionID,
    server: bool,
) -> Result<Vec<u8>> {
    if client_key_source.pre_master.len() != 48
        || client_key_source.random1.len() != 32
        || client_key_source.random2.len() != 32
        || server_key_source.random1.len() != 32
        || server_key_source.random2.len() != 32
    {
        return Err(Error::msg("tls mode: incomplete key source material"));
    }
    let (client_sid, server_sid) = if server {
        (remote_session_id, local_session_id)
    } else {
        (local_session_id, remote_session_id)
    };
    Ok(derive_tls_key_material_prf(
        &client_key_source.pre_master,
        &client_key_source.random1,
        &server_key_source.random1,
        &client_key_source.random2,
        &server_key_source.random2,
        client_sid,
        server_sid,
    ))
}
