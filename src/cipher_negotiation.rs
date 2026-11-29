use crate::error::{Error, ErrorKind, Result};
use crate::options::{ClientOptions, ServerOptions};
use crate::tunnel::options::{
    AllowCompressionPolicy, COMPRESSION_DIRECTIVE_COMPRESS, COMPRESSION_DIRECTIVE_LZO,
    CompressionDirective, CompressionSettings, resolve_compression_settings,
    resolve_effective_allow_compression_policy,
};

pub const DEFAULT_DATA_CIPHERS: &[&str] = &["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];

pub const TLS_ADVERTISED_VERSION: &str = "2.6.14";

pub const TLS_IV_PROTO_DATA_V2: u32 = 1 << 1;
pub const TLS_IV_PROTO_REQUEST_PUSH: u32 = 1 << 2;
pub const TLS_IV_PROTO_TLS_KEY_EXPORT: u32 = 1 << 3;
pub const TLS_IV_PROTO_AUTH_PENDING_KW: u32 = 1 << 4;
pub const TLS_IV_PROTO_NCP_P2P: u32 = 1 << 5;
pub const TLS_IV_PROTO_DNS_OPTION_V2: u32 = 1 << 6;
pub const TLS_IV_PROTO_CC_EXIT_NOTIFY: u32 = 1 << 7;
pub const TLS_IV_PROTO_AUTH_FAIL_TEMP: u32 = 1 << 8;

/// Returns configured `data-ciphers`, defaulting to `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`.
pub fn tls_advertised_data_ciphers(data_ciphers: &[String]) -> Vec<String> {
    if data_ciphers.is_empty() {
        DEFAULT_DATA_CIPHERS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        data_ciphers.to_vec()
    }
}

/// Preferred cipher advertised in a client's Key-Method 2 `options_string` (`client_control.go`).
pub fn tls_preferred_cipher(options: &ClientOptions) -> String {
    for cipher in tls_advertised_data_ciphers(&options.data_channel.ciphers) {
        if !cipher.is_empty() {
            return cipher;
        }
    }
    "AES-256-GCM".to_string()
}

/// Returns `true` when `data_ciphers` includes both `AES-128-GCM` and `AES-256-GCM` (`IV_NCP=2`).
pub fn tls_supports_ncp_v2(data_ciphers: &[String]) -> bool {
    let mut has_aes128_gcm = false;
    let mut has_aes256_gcm = false;
    for cipher in data_ciphers {
        if cipher == "AES-128-GCM" {
            has_aes128_gcm = true;
        } else if cipher == "AES-256-GCM" {
            has_aes256_gcm = true;
        }
    }
    has_aes128_gcm && has_aes256_gcm
}

/// Extracts the `cipher <name>` entry from a peer's OCC/Key-Method `options_string`.
///
/// Upstream `options_string_extract_option` (`ssl.c`) translates the legacy
/// `"[null-cipher]"` sentinel to `"none"`. Returns `""` if no `cipher ` token is present.
pub fn extract_remote_cipher_name(options_string: &str) -> String {
    const PREFIX: &str = "cipher ";
    for raw_token in options_string.split(',') {
        let trimmed = raw_token.trim();
        if let Some(rest) = trimmed.strip_prefix(PREFIX) {
            let cipher_value = rest.trim();
            if cipher_value == "[null-cipher]" {
                return "none".to_string();
            }
            return cipher_value.to_string();
        }
    }
    String::new()
}

/// Client pull-mode NCP fallback (`check_pull_client_ncp` in `ssl_ncp.c` / `cipher_negotiation.go`).
///
/// Invoked when the server pushed no `cipher` directive:
/// - Adopts the peer's `options_string` cipher only if `data-ciphers` lists it.
/// - Applies `data-ciphers-fallback` only when the peer announced no cipher at all.
/// - Aborts with `ErrorKind::CipherNegotiationFailed` otherwise.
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

/// Validates a server-pushed `cipher` against client `data-ciphers` and `data-ciphers-fallback`.
pub fn validate_server_pushed_cipher(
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
    Err(Error::extend(
        ErrorKind::CipherNegotiationFailed,
        format!(
            "negotiated cipher not allowed - {} not in {}",
            trimmed,
            advertised.join(":")
        ),
    ))
}

/// Client P2P (non-pull) NCP selection (`get_p2p_ncp_cipher` / `do_deferred_p2p_ncp` in `ssl_ncp.c`).
///
/// Negotiates from `IV_CIPHERS` alone in the peer's order without consulting `options_string`,
/// falling back to `data-ciphers-fallback` only when configured.
pub fn select_p2p_cipher(options: &ClientOptions, peer_info: &str) -> Result<String> {
    let local_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    let peer_ciphers = peer_info_iv_cipher_list(peer_info).unwrap_or_default();
    for peer_cipher in &peer_ciphers {
        for local_cipher in &local_ciphers {
            if peer_cipher.eq_ignore_ascii_case(local_cipher) {
                return Ok(local_cipher.clone());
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

/// Server data-channel cipher negotiation (`tlsServerCipher` in `server_negotiation.go`).
pub fn negotiate_server_data_cipher(
    peer_info: &str,
    options_string: &str,
    options: &ServerOptions,
) -> Result<String> {
    let server_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    let (client_ciphers, client_cipher_list_known) = match parse_peer_info_cipher_list(peer_info) {
        Some(list) => (list, true),
        None => (Vec::new(), false),
    };
    let remote_cipher = if client_cipher_list_known {
        String::new()
    } else {
        extract_remote_cipher_name(options_string)
    };

    for server_cipher in &server_ciphers {
        for client_cipher in &client_ciphers {
            if server_cipher.eq_ignore_ascii_case(client_cipher) {
                return Ok(server_cipher.clone());
            }
        }
        if !remote_cipher.is_empty() && server_cipher.eq_ignore_ascii_case(&remote_cipher) {
            return Ok(server_cipher.clone());
        }
    }

    if client_cipher_list_known || !remote_cipher.is_empty() {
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

/// Alias for [`negotiate_server_data_cipher`] matching Go's `tlsServerCipher`.
pub fn tls_server_cipher(
    peer_info: &str,
    options_string: &str,
    options: &ServerOptions,
) -> Result<String> {
    negotiate_server_data_cipher(peer_info, options_string, options)
}

/// Upstream `tls_peer_ncp_list` (`ssl_ncp.c`): returns `IV_CIPHERS` when announced,
/// or `["AES-256-GCM", "AES-128-GCM"]` when `IV_NCP >= 2`.
pub fn parse_peer_info_cipher_list(peer_info: &str) -> Option<Vec<String>> {
    if let Some(ciphers) = peer_info_iv_cipher_list(peer_info) {
        return Some(ciphers);
    }
    if peer_info_ncp_version(peer_info) >= 2 {
        return Some(vec!["AES-256-GCM".to_string(), "AES-128-GCM".to_string()]);
    }
    None
}

/// Extracts `IV_CIPHERS=<colon-list>` from `peer_info`, returning `None` if no `IV_CIPHERS=` line exists.
pub fn peer_info_iv_cipher_list(peer_info: &str) -> Option<Vec<String>> {
    for line in peer_info.split('\n') {
        let trimmed_line = line.trim_end_matches('\r');
        if let Some(rest) = trimmed_line.strip_prefix("IV_CIPHERS=") {
            return Some(split_peer_info_cipher_list(rest));
        }
    }
    None
}

pub fn split_peer_info_cipher_list(value: &str) -> Vec<String> {
    value
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Parses `IV_NCP=<int>` from `peer_info`, returning `0` when absent or invalid.
pub fn peer_info_ncp_version(peer_info: &str) -> i32 {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_NCP=") {
            return rest.parse::<i32>().unwrap_or(0);
        }
    }
    0
}

/// Parses `IV_PROTO=<u32>` bitmask from `peer_info`.
pub fn peer_info_iv_proto(peer_info: &str) -> Option<u32> {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_PROTO=") {
            return rest.parse::<u32>().ok();
        }
    }
    None
}

/// Checks whether `peer_info` advertises `flag` in `IV_PROTO`.
pub fn peer_supports_iv_proto_flag(peer_info: &str, flag: u32) -> bool {
    peer_info_iv_proto(peer_info).is_some_and(|proto| (proto & flag) != 0)
}

/// Parses `IV_MTU=<u32>` (`> 0`) from `peer_info`.
pub fn peer_info_mtu(peer_info: &str) -> Option<u32> {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("IV_MTU=") {
            if let Ok(mtu) = rest.parse::<u32>()
                && mtu > 0
            {
                return Some(mtu);
            }
            return None;
        }
    }
    None
}

/// Returns `true` if `peer_info` contains `<key>=1`.
pub fn peer_info_flag_enabled(peer_info: &str, key: &str) -> bool {
    for line in peer_info.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once('=')
            && k == key
        {
            return v.trim() == "1";
        }
    }
    false
}

/// Returns `true` if `peer_info` announces any compression stub capability
/// (`IV_COMP_STUB=1`, `IV_COMP_STUBv2=1`, or `IV_LZO_STUB=1`).
pub fn peer_info_supports_compression_stub(peer_info: &str) -> bool {
    peer_info_flag_enabled(peer_info, "IV_COMP_STUB")
        || peer_info_flag_enabled(peer_info, "IV_COMP_STUBv2")
        || peer_info_flag_enabled(peer_info, "IV_LZO_STUB")
}

/// Returns `true` if `peer_info` announces `IV_COMP_STUBv2=1`.
pub fn peer_info_supports_compression_stub_v2(peer_info: &str) -> bool {
    peer_info_flag_enabled(peer_info, "IV_COMP_STUBv2")
}

/// Returns `true` if `peer_info` announces `IV_LZO_STUB=1` or `IV_LZO=1`.
pub fn peer_info_supports_lzo_stub(peer_info: &str) -> bool {
    peer_info_flag_enabled(peer_info, "IV_LZO_STUB") || peer_info_flag_enabled(peer_info, "IV_LZO")
}

/// Selects the compression stub directive to push to a peer when stub-only / migrate framing is negotiated.
pub fn negotiate_compression_stub_directive(peer_info: &str) -> Option<CompressionDirective> {
    if peer_info_supports_compression_stub_v2(peer_info) {
        Some(CompressionDirective {
            name: COMPRESSION_DIRECTIVE_COMPRESS.to_string(),
            value: "stub-v2".to_string(),
        })
    } else if peer_info_flag_enabled(peer_info, "IV_COMP_STUB") {
        Some(CompressionDirective {
            name: COMPRESSION_DIRECTIVE_COMPRESS.to_string(),
            value: "stub".to_string(),
        })
    } else if peer_info_supports_lzo_stub(peer_info) {
        Some(CompressionDirective {
            name: COMPRESSION_DIRECTIVE_LZO.to_string(),
            value: "no".to_string(),
        })
    } else {
        None
    }
}

/// Builds the local OCC / Key-Method 2 `options_string` (`h_rust_support.go:buildTLSOptionsStringWithMTU`).
pub fn build_tls_options_string_with_mtu(
    protocol: &str,
    is_client: bool,
    tls_auth_enabled: bool,
    compression: CompressionSettings,
    cipher_name: &str,
    auth_name: &str,
    tun_mtu: u32,
) -> String {
    let tun_mtu = if tun_mtu == 0 { 1500 } else { tun_mtu };
    let link_mtu = tun_mtu + 50;
    let resolved_cipher = if cipher_name.is_empty() {
        "AES-256-GCM"
    } else {
        cipher_name
    };
    let resolved_auth = if auth_name.is_empty() {
        "SHA1"
    } else {
        auth_name
    };

    let mut out = format!(
        "V4,dev-type tun,link-mtu {},tun-mtu {},proto {}",
        link_mtu,
        tun_mtu,
        tls_proto_name(protocol, is_client)
    );
    if compression.framing_enabled() {
        out.push_str(",comp-lzo");
    }
    out.push_str(",cipher ");
    out.push_str(resolved_cipher);
    out.push_str(",auth ");
    out.push_str(resolved_auth);
    if let Some(bits) = tls_cipher_key_bits(resolved_cipher) {
        out.push_str(",keysize ");
        out.push_str(bits);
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

/// Builds the client `IV_*` peer-info string sent in Key-Method 2 (`h_rust_support.go:buildTLSPeerInfo`).
pub fn build_tls_peer_info(options: &ClientOptions, request_push: bool) -> String {
    let data_ciphers = tls_advertised_data_ciphers(&options.data_channel.ciphers);
    let mut iv_proto =
        TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT | TLS_IV_PROTO_CC_EXIT_NOTIFY;
    if request_push {
        iv_proto |=
            TLS_IV_PROTO_REQUEST_PUSH | TLS_IV_PROTO_AUTH_PENDING_KW | TLS_IV_PROTO_AUTH_FAIL_TEMP;
    } else {
        iv_proto |= TLS_IV_PROTO_NCP_P2P;
    }

    let mut out = String::with_capacity(256);
    out.push_str("IV_VER=");
    out.push_str(TLS_ADVERTISED_VERSION);
    out.push_str("\nIV_PLAT=");
    out.push_str(tls_advertised_platform(std::env::consts::OS));
    out.push('\n');
    if tls_supports_ncp_v2(&data_ciphers) {
        out.push_str("IV_NCP=2\n");
    }
    out.push_str("IV_CIPHERS=");
    out.push_str(&data_ciphers.join(":"));
    out.push_str("\nIV_PROTO=");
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
    out.push_str("IV_LZ4=1\nIV_LZ4v2=1\n");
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
    out.push_str("IV_COMP_STUB=1\nIV_COMP_STUBv2=1\nIV_TCPNL=1\n");
    out
}

/// Builds the server `IV_*` peer-info string sent in Key-Method 2 (`h_rust_support.go:buildTLSServerPeerInfo`).
pub fn build_tls_server_peer_info(options: &ServerOptions) -> String {
    let iv_proto = TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT | TLS_IV_PROTO_CC_EXIT_NOTIFY;
    let mut out = format!("IV_PROTO={}\n", iv_proto);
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

pub fn tls_advertised_platform(operating_system: &str) -> &'static str {
    match operating_system.trim().to_ascii_lowercase().as_str() {
        "linux" => "linux",
        "macos" | "darwin" | "ios" => "mac",
        "windows" => "win",
        "freebsd" => "freebsd",
        "netbsd" => "netbsd",
        "openbsd" => "openbsd",
        "solaris" => "solaris",
        "android" => "android",
        _ => "linux",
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

pub fn tls_cipher_key_bits(cipher_name: &str) -> Option<&'static str> {
    match cipher_name {
        "AES-128-GCM" | "AES-128-CBC" | "AES-128-CFB" | "AES-128-OFB" | "ARIA-128-CBC"
        | "ARIA-128-CFB" | "ARIA-128-OFB" | "CAMELLIA-128-CBC" | "CAMELLIA-128-CFB"
        | "CAMELLIA-128-OFB" | "SEED-CBC" | "SEED-CFB" | "SEED-OFB" | "SM4-CBC" | "SM4-CFB"
        | "SM4-OFB" => Some("128"),
        "AES-192-GCM" | "AES-192-CBC" | "AES-192-CFB" | "AES-192-OFB" | "ARIA-192-CBC"
        | "ARIA-192-CFB" | "ARIA-192-OFB" | "CAMELLIA-192-CBC" | "CAMELLIA-192-CFB"
        | "CAMELLIA-192-OFB" => Some("192"),
        "AES-256-GCM" | "AES-256-CBC" | "AES-256-CFB" | "AES-256-OFB" | "ARIA-256-CBC"
        | "ARIA-256-CFB" | "ARIA-256-OFB" | "CAMELLIA-256-CBC" | "CAMELLIA-256-CFB"
        | "CAMELLIA-256-OFB" | "CHACHA20-POLY1305" => Some("256"),
        "BF-CBC" | "BF-CFB" | "BF-OFB" | "CAST5-CBC" | "CAST5-CFB" | "CAST5-OFB"
        | "DES-EDE-CBC" | "DES-EDE-CFB" | "DES-EDE-OFB" => Some("128"),
        "DES-CBC" | "DES-CFB" | "DES-OFB" => Some("64"),
        "DES-EDE3-CBC" | "DES-EDE3-CFB" | "DES-EDE3-OFB" => Some("192"),
        "NONE" => Some("0"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_pull_and_p2p_ncp_negotiation() {
        assert_eq!(
            extract_remote_cipher_name("V4,dev-type tun,cipher [null-cipher],auth SHA1"),
            "none"
        );
        assert_eq!(
            extract_remote_cipher_name("V4,dev-type tun,cipher AES-128-GCM,auth SHA256"),
            "AES-128-GCM"
        );
        assert_eq!(extract_remote_cipher_name("V4,dev-type tun"), "");

        let mut opts = ClientOptions::default();
        opts.data_channel.ciphers = vec!["CHACHA20-POLY1305".into(), "AES-256-GCM".into()];

        // Unannounced remote cipher with no fallback must fail
        let err = select_pulled_cipher(&opts, "").unwrap_err();
        assert!(err.is(ErrorKind::CipherNegotiationFailed));

        // Remote cipher not in data-ciphers must fail even when fallback is set
        opts.data_channel.fallback_cipher = "AES-128-CBC".into();
        let err2 = select_pulled_cipher(&opts, "BF-CBC").unwrap_err();
        assert!(err2.is(ErrorKind::CipherNegotiationFailed));

        // Fallback applies when remote announced no cipher at all
        assert_eq!(select_pulled_cipher(&opts, "").unwrap(), "AES-128-CBC");

        // P2P respects peer's IV_CIPHERS preference order
        let peer_info = "IV_VER=2.6.14\nIV_CIPHERS=AES-256-GCM:CHACHA20-POLY1305\n";
        assert_eq!(select_p2p_cipher(&opts, peer_info).unwrap(), "AES-256-GCM");
    }

    #[test]
    fn server_ncp_and_compression_stub_detection() {
        let mut srv = ServerOptions::default();
        srv.data_channel.ciphers = vec!["CHACHA20-POLY1305".into(), "AES-256-GCM".into()];

        // IV_NCP=2 without IV_CIPHERS implies AES-256-GCM:AES-128-GCM
        let selected =
            negotiate_server_data_cipher("IV_NCP=2\r\nIV_COMP_STUBv2=1\r\n", "", &srv).unwrap();
        assert_eq!(selected, "AES-256-GCM");

        assert!(peer_info_supports_compression_stub("IV_COMP_STUBv2=1\n"));
        assert_eq!(
            negotiate_compression_stub_directive("IV_COMP_STUBv2=1\nIV_COMP_STUB=1\n"),
            Some(CompressionDirective {
                name: "compress".into(),
                value: "stub-v2".into()
            })
        );
    }
}
