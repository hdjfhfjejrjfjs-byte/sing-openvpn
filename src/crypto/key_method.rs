use rand::RngCore;

use crate::error::{Error, ErrorKind, Result};
use crate::framing::{
    AllowCompressionPolicy, CompressionSettings, resolve_compression_settings,
    resolve_effective_allow_compression_policy,
};
use crate::options::{ClientOptions, ServerOptions};

pub const TLS_KEY_METHOD_2: u8 = 2;

pub const TLS_IV_PROTO_DATA_V2: u32 = 1 << 1;
pub const TLS_IV_PROTO_REQUEST_PUSH: u32 = 1 << 2;
pub const TLS_IV_PROTO_TLS_KEY_EXPORT: u32 = 1 << 3;
pub const TLS_IV_PROTO_AUTH_PENDING_KW: u32 = 1 << 4;
pub const TLS_IV_PROTO_NCP_P2P: u32 = 1 << 5;
pub const TLS_IV_PROTO_DNS_OPTION_V2: u32 = 1 << 6;
pub const TLS_IV_PROTO_CC_EXIT_NOTIFY: u32 = 1 << 7;
pub const TLS_IV_PROTO_AUTH_FAIL_TEMP: u32 = 1 << 8;

/// Upstream `key_method_2_write` sends `IV_VER` in peer-info.
pub const TLS_ADVERTISED_VERSION: &str = "2.6.14";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsKeyMethodKeySource {
    pub pre_master: Vec<u8>,
    pub random1: Vec<u8>,
    pub random2: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsKeyMethodMessage {
    pub options_string: String,
    pub username: String,
    pub password: String,
    pub peer_info: String,
    pub key_source: TlsKeyMethodKeySource,
}

pub fn generate_tls_key_method_key_source(is_client: bool) -> Result<TlsKeyMethodKeySource> {
    let mut rng = rand::rngs::OsRng;
    let mut random1 = vec![0u8; 32];
    rng.fill_bytes(&mut random1);
    let mut random2 = vec![0u8; 32];
    rng.fill_bytes(&mut random2);
    let pre_master = if is_client {
        let mut pm = vec![0u8; 48];
        rng.fill_bytes(&mut pm);
        pm
    } else {
        Vec::new()
    };
    Ok(TlsKeyMethodKeySource {
        pre_master,
        random1,
        random2,
    })
}

pub fn build_tls_options_string_with_mtu(
    protocol: &str,
    is_client: bool,
    tls_auth_enabled: bool,
    compression: CompressionSettings,
    cipher_name: &str,
    auth_name: &str,
    mut tun_mtu: u32,
) -> String {
    if tun_mtu == 0 {
        tun_mtu = 1500;
    }
    let link_mtu = tun_mtu + 50;
    let mut out = String::with_capacity(128);
    out.push_str("V4,dev-type tun,link-mtu ");
    out.push_str(&link_mtu.to_string());
    out.push_str(",tun-mtu ");
    out.push_str(&tun_mtu.to_string());
    out.push_str(",proto ");
    out.push_str(tls_proto_name(protocol, is_client));

    // Upstream options_string (options.c) writes comp-lzo for every active
    // compression context, not only for the LZO algorithm.
    if compression.framing_enabled() {
        out.push_str(",comp-lzo");
    }

    let resolved_cipher = if cipher_name.is_empty() {
        "AES-256-GCM"
    } else {
        cipher_name
    };
    out.push_str(",cipher ");
    out.push_str(resolved_cipher);

    let resolved_auth = if auth_name.is_empty() {
        "SHA1"
    } else {
        auth_name
    };
    out.push_str(",auth ");
    out.push_str(resolved_auth);

    if let Ok(key_size) = tls_cipher_key_bits(resolved_cipher) {
        out.push_str(",keysize ");
        out.push_str(key_size);
    }

    if tls_auth_enabled {
        out.push_str(",tls-auth");
    }
    out.push_str(",key-method 2,");
    if is_client {
        out.push_str("tls-client");
    } else {
        out.push_str("tls-server");
    }
    out
}

pub fn build_tls_peer_info(options: &ClientOptions, request_push: bool) -> String {
    let data_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    let mut iv_proto =
        TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT | TLS_IV_PROTO_CC_EXIT_NOTIFY;
    if request_push {
        iv_proto |= TLS_IV_PROTO_REQUEST_PUSH;
        iv_proto |= TLS_IV_PROTO_AUTH_PENDING_KW;
        iv_proto |= TLS_IV_PROTO_AUTH_FAIL_TEMP;
    } else {
        iv_proto |= TLS_IV_PROTO_NCP_P2P;
    }

    let mut out = String::with_capacity(256);
    out.push_str("IV_VER=");
    out.push_str(TLS_ADVERTISED_VERSION);
    out.push('\n');
    out.push_str("IV_PLAT=");
    out.push_str(tls_advertised_platform(std::env::consts::OS));
    out.push('\n');
    if tls_supports_ncp_v2(&data_ciphers) {
        out.push_str("IV_NCP=2\n");
    }
    out.push_str("IV_CIPHERS=");
    out.push_str(&data_ciphers.join(":"));
    out.push('\n');
    out.push_str("IV_PROTO=");
    out.push_str(&iv_proto.to_string());
    out.push('\n');
    if request_push {
        out.push_str("IV_SSO=webauth,openurl,crtext\n");
        let tun_mtu = if options.data_channel.mtu == 0 {
            1500
        } else {
            options.data_channel.mtu
        };
        out.push_str("IV_MTU=");
        out.push_str(&tun_mtu.to_string());
        out.push('\n');
    }
    out.push_str("IV_LZ4=1\n");
    out.push_str("IV_LZ4v2=1\n");
    let compression = resolve_compression_settings(
        &options.data_channel.compression,
        &options.data_channel.compression_lzo,
    )
    .unwrap_or_default();
    let allow_compression = resolve_effective_allow_compression_policy(
        &options.data_channel.allow_compression,
        compression,
    )
    .unwrap_or(AllowCompressionPolicy::StubOnly);
    if allow_compression != AllowCompressionPolicy::StubOnly {
        out.push_str("IV_LZO=1\n");
    } else {
        out.push_str("IV_LZO_STUB=1\n");
    }
    out.push_str("IV_COMP_STUB=1\n");
    out.push_str("IV_COMP_STUBv2=1\n");
    out.push_str("IV_TCPNL=1\n");
    out
}

pub fn tls_advertised_platform(operating_system: &str) -> &'static str {
    match operating_system.trim().to_ascii_lowercase().as_str() {
        "linux" => "linux",
        "darwin" | "macos" | "ios" => "mac",
        "windows" => "win",
        "freebsd" => "freebsd",
        "netbsd" => "netbsd",
        "openbsd" => "openbsd",
        "solaris" => "solaris",
        "android" => "android",
        _ => "linux",
    }
}

pub fn build_tls_server_peer_info(options: &ServerOptions) -> String {
    let iv_proto = TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT | TLS_IV_PROTO_CC_EXIT_NOTIFY;
    let mut out = String::with_capacity(128);
    out.push_str("IV_PROTO=");
    out.push_str(&iv_proto.to_string());
    out.push('\n');
    let server_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    if tls_supports_ncp_v2(&server_ciphers) {
        out.push_str("IV_NCP=2\n");
    }
    if !server_ciphers.is_empty() {
        out.push_str("IV_CIPHERS=");
        out.push_str(&server_ciphers.join(":"));
        out.push('\n');
    }
    out
}

pub fn build_tls_key_method_2_payload(
    server: bool,
    message: &TlsKeyMethodMessage,
) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.push(TLS_KEY_METHOD_2);
    if !server {
        if message.key_source.pre_master.len() != 48 {
            return Err(Error::msg("client key source pre-master must be 48 bytes"));
        }
        payload.extend_from_slice(&message.key_source.pre_master);
    }
    if message.key_source.random1.len() != 32 {
        return Err(Error::msg("key source random1 must be 32 bytes"));
    }
    payload.extend_from_slice(&message.key_source.random1);
    if message.key_source.random2.len() != 32 {
        return Err(Error::msg("key source random2 must be 32 bytes"));
    }
    payload.extend_from_slice(&message.key_source.random2);
    write_length_prefixed_string(&mut payload, &message.options_string)?;
    write_length_prefixed_string(&mut payload, &message.username)?;
    write_length_prefixed_string(&mut payload, &message.password)?;
    write_length_prefixed_string(&mut payload, &message.peer_info)?;
    Ok(payload)
}

pub fn parse_tls_key_method_2_payload(payload: &[u8], server: bool) -> Result<TlsKeyMethodMessage> {
    if payload.len() < 5 {
        return Err(Error::msg("truncated key-method-2 header"));
    }
    let _reserved = u32::from_be_bytes(payload[0..4].try_into().unwrap());
    let key_method = payload[4];
    if key_method & 0x0f != TLS_KEY_METHOD_2 {
        return Err(Error::msg("unsupported key-method"));
    }
    let mut offset = 5usize;
    let mut message = TlsKeyMethodMessage::default();
    if !server {
        if payload.len() < offset + 48 {
            return Err(Error::msg("truncated client pre-master"));
        }
        message.key_source.pre_master = payload[offset..offset + 48].to_vec();
        offset += 48;
    }
    if payload.len() < offset + 64 {
        return Err(Error::msg("truncated key source randoms"));
    }
    message.key_source.random1 = payload[offset..offset + 32].to_vec();
    offset += 32;
    message.key_source.random2 = payload[offset..offset + 32].to_vec();
    offset += 32;

    message.options_string = read_length_prefixed_string(payload, &mut offset)?;
    for field in [
        &mut message.username,
        &mut message.password,
        &mut message.peer_info,
    ] {
        if offset == payload.len() {
            break;
        }
        *field = read_length_prefixed_string(payload, &mut offset)?;
    }
    Ok(message)
}

fn write_length_prefixed_string(buf: &mut Vec<u8>, value: &str) -> Result<()> {
    let byte_len = value
        .len()
        .checked_add(1)
        .ok_or_else(|| Error::msg("length-prefixed string too long"))?;
    if byte_len > 0xffff {
        return Err(Error::msg("length-prefixed string too long"));
    }
    buf.extend_from_slice(&(byte_len as u16).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
    buf.push(0u8);
    Ok(())
}

fn read_length_prefixed_string(payload: &[u8], offset: &mut usize) -> Result<String> {
    if payload.len() < *offset + 2 {
        return Err(Error::msg("unexpected EOF reading string length"));
    }
    let length = u16::from_be_bytes(payload[*offset..*offset + 2].try_into().unwrap()) as usize;
    *offset += 2;
    if length == 0 {
        return Ok(String::new());
    }
    if payload.len() < *offset + length {
        return Err(Error::msg("unexpected EOF reading string body"));
    }
    let mut raw = &payload[*offset..*offset + length];
    *offset += length;
    if raw.last() == Some(&0) {
        raw = &raw[..raw.len() - 1];
    }
    Ok(String::from_utf8_lossy(raw).into_owned())
}

pub fn peer_info_iv_proto(peer_info: &str) -> Option<u32> {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_PROTO=") {
            return rest.parse::<u32>().ok();
        }
    }
    None
}

pub fn peer_supports_iv_proto_flag(peer_info: &str, flag: u32) -> bool {
    peer_info_iv_proto(peer_info).is_some_and(|iv_proto| (iv_proto & flag) != 0)
}

pub fn peer_info_mtu(peer_info: &str) -> Option<u32> {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_MTU=") {
            if let Ok(v) = rest.parse::<u32>()
                && v > 0
            {
                return Some(v);
            }
            return None;
        }
    }
    None
}

pub fn peer_info_ncp_version(peer_info: &str) -> i32 {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_NCP=") {
            return rest.parse::<i32>().unwrap_or(0);
        }
    }
    0
}

pub fn peer_info_iv_cipher_list(peer_info: &str) -> Option<Vec<String>> {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_CIPHERS=") {
            let list = rest
                .split(':')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            return Some(list);
        }
    }
    None
}

pub fn parse_peer_info_cipher_list(peer_info: &str) -> Option<Vec<String>> {
    if let Some(ciphers) = peer_info_iv_cipher_list(peer_info) {
        return Some(ciphers);
    }
    if peer_info_ncp_version(peer_info) >= 2 {
        return Some(vec!["AES-256-GCM".to_string(), "AES-128-GCM".to_string()]);
    }
    None
}

pub fn normalize_tls_control_message(payload: &[u8]) -> String {
    let slice = match payload.iter().position(|&b| b == 0) {
        Some(idx) => &payload[..idx],
        None => payload,
    };
    String::from_utf8_lossy(slice).trim().to_string()
}

pub fn tls_advertised_data_ciphers(data_ciphers: &[String]) -> Vec<String> {
    if data_ciphers.is_empty() {
        return vec![
            "AES-256-GCM".to_string(),
            "AES-128-GCM".to_string(),
            "CHACHA20-POLY1305".to_string(),
        ];
    }
    data_ciphers.to_vec()
}

/// Upstream `check_session_cipher` rejects pushed ciphers outside `data-ciphers`.
pub fn tls_validate_server_pushed_cipher(
    options: &ClientOptions,
    pushed_cipher: &str,
) -> Result<String> {
    let trimmed = pushed_cipher.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if !options.data_channel.fallback_cipher.is_empty()
        && options
            .data_channel
            .fallback_cipher
            .eq_ignore_ascii_case(trimmed)
    {
        return Ok(options.data_channel.fallback_cipher.clone());
    }
    let advertised = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    for candidate in &advertised {
        if candidate.eq_ignore_ascii_case(trimmed) {
            return Ok(candidate.clone());
        }
    }
    Err(Error::msg(format!(
        "negotiated cipher not allowed - {} not in {}",
        trimmed,
        advertised.join(":")
    )))
}

pub fn extract_remote_cipher_name(options_string: &str) -> String {
    for raw_token in options_string.split(',') {
        let trimmed = raw_token.trim();
        if let Some(rest) = trimmed.strip_prefix("cipher ") {
            let value = rest.trim();
            if value == "[null-cipher]" {
                return "none".to_string();
            }
            return value.to_string();
        }
    }
    String::new()
}

pub fn select_pulled_cipher(options: &ClientOptions, remote_cipher_name: &str) -> Result<String> {
    let advertised = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    let trimmed_remote = remote_cipher_name.trim();
    if !trimmed_remote.is_empty() {
        for candidate in &advertised {
            if candidate.eq_ignore_ascii_case(trimmed_remote) {
                return Ok(candidate.clone());
            }
        }
        return Err(Error::extend(
            ErrorKind::CipherNegotiationFailed,
            format!(
                "peer cipher {} not in data-ciphers {}; add it to --data-ciphers or reconfigure the server",
                trimmed_remote,
                advertised.join(":")
            ),
        ));
    }
    if !options.data_channel.fallback_cipher.is_empty() {
        return Ok(options.data_channel.fallback_cipher.clone());
    }
    Err(Error::extend(
        ErrorKind::CipherNegotiationFailed,
        "server pushed no cipher and announced none in its options string; set data-ciphers-fallback to connect to this server",
    ))
}

pub fn select_p2p_cipher(options: &ClientOptions, peer_info: &str) -> Result<String> {
    let local_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    if let Some(peer_ciphers) = peer_info_iv_cipher_list(peer_info) {
        for peer_cipher in &peer_ciphers {
            for local_cipher in &local_ciphers {
                if peer_cipher.eq_ignore_ascii_case(local_cipher) {
                    return Ok(local_cipher.clone());
                }
            }
        }
    }
    if !options.data_channel.fallback_cipher.is_empty() {
        return Ok(options.data_channel.fallback_cipher.clone());
    }
    Err(Error::extend(
        ErrorKind::CipherNegotiationFailed,
        format!(
            "peer announced no data cipher shared with data-ciphers {}; set data-ciphers-fallback to connect to this peer",
            local_ciphers.join(":")
        ),
    ))
}

pub fn tls_server_cipher(
    peer_info: &str,
    options_string: &str,
    options: &ServerOptions,
) -> Result<String> {
    let server_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    let client_ciphers = parse_peer_info_cipher_list(peer_info);
    let client_list_known = client_ciphers.is_some();
    let remote_cipher = if client_list_known {
        String::new()
    } else {
        extract_remote_cipher_name(options_string)
            .trim()
            .to_string()
    };
    let client_slice = client_ciphers.as_deref().unwrap_or(&[]);
    for server_cipher in &server_ciphers {
        for client_cipher in client_slice {
            if server_cipher.eq_ignore_ascii_case(client_cipher) {
                return Ok(server_cipher.clone());
            }
        }
        if !remote_cipher.is_empty() && server_cipher.eq_ignore_ascii_case(&remote_cipher) {
            return Ok(server_cipher.clone());
        }
    }
    if client_list_known || !remote_cipher.is_empty() {
        return Err(Error::extend(
            ErrorKind::CipherNegotiationFailed,
            "no shared cipher",
        ));
    }
    if !options.data_channel.fallback_cipher.is_empty() {
        return Ok(options.data_channel.fallback_cipher.clone());
    }
    Err(Error::extend(
        ErrorKind::CipherNegotiationFailed,
        "no shared cipher",
    ))
}

pub fn tls_supports_ncp_v2(data_ciphers: &[String]) -> bool {
    let mut has_aes_128_gcm = false;
    let mut has_aes_256_gcm = false;
    for cipher in data_ciphers {
        match cipher.as_str() {
            "AES-128-GCM" => has_aes_128_gcm = true,
            "AES-256-GCM" => has_aes_256_gcm = true,
            _ => {}
        }
    }
    has_aes_128_gcm && has_aes_256_gcm
}

pub fn tls_cipher_key_bits(cipher_name: &str) -> Result<&'static str> {
    match cipher_name {
        "AES-128-GCM" | "AES-128-CBC" | "AES-128-CFB" | "AES-128-OFB" | "ARIA-128-CBC"
        | "ARIA-128-CFB" | "ARIA-128-OFB" | "CAMELLIA-128-CBC" | "CAMELLIA-128-CFB"
        | "CAMELLIA-128-OFB" | "SEED-CBC" | "SEED-CFB" | "SEED-OFB" | "SM4-CBC" | "SM4-CFB"
        | "SM4-OFB" => Ok("128"),
        "AES-192-GCM" | "AES-192-CBC" | "AES-192-CFB" | "AES-192-OFB" | "ARIA-192-CBC"
        | "ARIA-192-CFB" | "ARIA-192-OFB" | "CAMELLIA-192-CBC" | "CAMELLIA-192-CFB"
        | "CAMELLIA-192-OFB" => Ok("192"),
        "AES-256-GCM" | "AES-256-CBC" | "AES-256-CFB" | "AES-256-OFB" | "ARIA-256-CBC"
        | "ARIA-256-CFB" | "ARIA-256-OFB" | "CAMELLIA-256-CBC" | "CAMELLIA-256-CFB"
        | "CAMELLIA-256-OFB" => Ok("256"),
        "CHACHA20-POLY1305" => Ok("256"),
        "BF-CBC" | "BF-CFB" | "BF-OFB" | "CAST5-CBC" | "CAST5-CFB" | "CAST5-OFB" => Ok("128"),
        "DES-CBC" | "DES-CFB" | "DES-OFB" => Ok("64"),
        "DES-EDE-CBC" | "DES-EDE-CFB" | "DES-EDE-OFB" => Ok("128"),
        "DES-EDE3-CBC" | "DES-EDE3-CFB" | "DES-EDE3-OFB" => Ok("192"),
        "NONE" => Ok("0"),
        _ => Err(Error::msg("unsupported cipher")),
    }
}

pub fn tls_proto_name(protocol: &str, is_client: bool) -> &'static str {
    match protocol {
        "udp" | "udp4" => "UDPv4",
        "udp6" => "UDPv6",
        "tcp" | "tcp4" => {
            if is_client {
                "TCPv4_CLIENT"
            } else {
                "TCPv4_SERVER"
            }
        }
        "tcp6" => {
            if is_client {
                "TCPv6_CLIENT"
            } else {
                "TCPv6_SERVER"
            }
        }
        _ => "UDPv4",
    }
}
