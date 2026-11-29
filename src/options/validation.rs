use std::collections::HashSet;
use std::time::Duration;

use rand::seq::SliceRandom;

use crate::error::{Error, ErrorKind, Result};
use crate::options::{
    ClientOptions, MAX_TUNNEL_DNS_SERVER_ADDRESSES, MODE_STATIC_KEY, MODE_TLS, MSS_FIX_MODE_FIXED,
    MSS_FIX_MODE_MTU, Material, Remote, ServerOptions,
};

pub const MAX_REPLAY_WINDOW_SIZE: u32 = 65536;
pub const MAX_REPLAY_WINDOW_TIME: Duration = Duration::from_secs(600);
pub const PEER_ID_MAX_VALUE: usize = (1 << 24) - 1;

/// Resolved client remote entry (`client_supervisor.go:clientRemote`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedClientRemote {
    pub remote: Remote,
    pub address: String,
    pub transport_network: String,
    pub address_index: usize,
}

pub fn validate_mode(mode: &str) -> Result<String> {
    match mode {
        MODE_TLS | MODE_STATIC_KEY => Ok(mode.to_string()),
        _ => Err(Error::sentinel(ErrorKind::UnsupportedMode)),
    }
}

pub fn resolve_transport_protocol(protocol: &str) -> Result<(String, String)> {
    match protocol {
        "udp" | "udp4" | "udp6" | "tcp" | "tcp4" | "tcp6" => {
            Ok((protocol.to_string(), protocol.to_string()))
        }
        _ => Err(Error::sentinel(ErrorKind::UnsupportedProtocol)),
    }
}

pub fn resolve_client_remotes(options: &ClientOptions) -> Result<Vec<ResolvedClientRemote>> {
    if options.transport.remotes.is_empty() {
        return Err(Error::sentinel(ErrorKind::MissingServer));
    }
    let (global_protocol, _) = resolve_transport_protocol(&options.transport.protocol)?;
    let mut remotes = Vec::with_capacity(options.transport.remotes.len());
    for (remote_index, remote) in options.transport.remotes.iter().enumerate() {
        if remote.host.is_empty()
            || remote
                .host
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
            || remote.host.starts_with('[')
            || remote.host.ends_with(']')
        {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                format!("invalid remote host at index {remote_index}"),
            ));
        }
        if remote.port == 0 {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                format!("empty remote port at index {remote_index}"),
            ));
        }
        let protocol = if remote.protocol.is_empty() {
            global_protocol.as_str()
        } else {
            remote.protocol.as_str()
        };
        let (remote_protocol, transport_network) = resolve_transport_protocol(protocol)?;
        let address = if remote.host.contains(':') {
            format!("[{}]:{}", remote.host, remote.port)
        } else {
            format!("{}:{}", remote.host, remote.port)
        };
        remotes.push(ResolvedClientRemote {
            remote: Remote {
                host: remote.host.clone(),
                port: remote.port,
                protocol: remote_protocol,
            },
            address,
            transport_network,
            address_index: 0,
        });
    }
    if options.transport.remote_random {
        remotes.shuffle(&mut rand::rngs::OsRng);
    }
    Ok(remotes)
}

pub fn validate_implemented_client_options(options: &ClientOptions) -> Result<()> {
    let data_channel_options = &options.data_channel;
    let tls_options = &options.tls;
    let timing_options = &options.timing;

    if options.key_direction < -1 || options.key_direction > 1 {
        return Err(Error::msg("ClientOptions.KeyDirection must be -1, 0, or 1"));
    }
    validate_client_material_sources(options)?;
    validate_client_duration_options(options)?;
    validate_data_channel_names(
        "ClientOptions.DataChannel",
        &data_channel_options.cipher,
        &data_channel_options.ciphers,
        &data_channel_options.fallback_cipher,
        &data_channel_options.auth,
    )?;
    validate_data_channel_policy(
        "ClientOptions.DataChannel",
        data_channel_options.mss_fix,
        data_channel_options.mss_fix_disabled,
        &data_channel_options.mss_fix_mode,
        data_channel_options.replay_window,
        data_channel_options.replay_window_time,
    )?;

    if options.mode == MODE_STATIC_KEY {
        if data_channel_options.cipher.is_empty() {
            return Err(Error::msg(
                "ClientOptions.DataChannel.Cipher is required in static_key mode",
            ));
        }
        if static_cipher_key_size(&data_channel_options.cipher).is_err() {
            return Err(Error::msg(format!(
                "ClientOptions.DataChannel.Cipher is not supported in static_key mode: {}",
                data_channel_options.cipher
            )));
        }
        if !data_channel_options.ciphers.is_empty()
            || !data_channel_options.fallback_cipher.is_empty()
        {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "data_ciphers in static_key mode; use Cipher",
            ));
        }
    }

    validate_tls_option_names(
        "ClientOptions.TLS",
        &tls_options.verify_x509_type,
        &tls_options.peer_fingerprint,
        &tls_options.remote_certificate_ku,
        &tls_options.remote_certificate_eku,
        &tls_options.remote_certificate_tls,
        &tls_options.ns_certificate_type,
        &tls_options.version_min,
        &tls_options.version_max,
        &tls_options.certificate_profile,
        &tls_options.cipher,
        &tls_options.groups,
    )?;
    validate_tls_credential_set(
        &options.mode,
        &tls_options.certificate_authority,
        &tls_options.certificate,
        &tls_options.key,
        &tls_options.peer_fingerprint,
        false,
    )?;
    validate_client_policy_options(options)?;

    if options.mode == MODE_TLS && options.static_key.is_set() {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "static_key in tls mode",
        ));
    }
    if options.mode == MODE_STATIC_KEY
        && has_tls_credential_material(&[
            &tls_options.certificate_authority,
            &tls_options.certificate,
            &tls_options.key,
            &tls_options.auth,
            &tls_options.crypt,
            &tls_options.crypt_v2,
        ])
    {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "TLS material in static_key mode",
        ));
    }
    if options.mode == MODE_STATIC_KEY
        && (!tls_options.verify_x509_name.is_empty()
            || !tls_options.verify_x509_type.is_empty()
            || !tls_options.peer_fingerprint.is_empty()
            || !tls_options.crl_verify.is_empty()
            || !tls_options.remote_certificate_ku.is_empty()
            || !tls_options.remote_certificate_eku.is_empty()
            || !tls_options.remote_certificate_tls.is_empty()
            || !tls_options.ns_certificate_type.is_empty()
            || !tls_options.version_min.is_empty()
            || !tls_options.version_max.is_empty()
            || !tls_options.certificate_profile.is_empty()
            || !tls_options.cipher.is_empty()
            || !tls_options.groups.is_empty()
            || !timing_options.tls_timeout.is_zero()
            || !timing_options.hand_window.is_zero()
            || timing_options.renegotiation_bytes != 0
            || timing_options.renegotiation_packets != 0)
    {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "TLS options in static_key mode",
        ));
    }

    let tls_auth_set = tls_options.auth.is_set();
    let tls_crypt_set = tls_options.crypt.is_set();
    let tls_crypt_v2_set = tls_options.crypt_v2.is_set();
    if tls_auth_set && tls_crypt_set {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "tls_auth+tls_crypt",
        ));
    }
    if tls_auth_set && tls_crypt_v2_set {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "tls_auth+tls_crypt_v2",
        ));
    }
    if tls_crypt_set && tls_crypt_v2_set {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "tls_crypt+tls_crypt_v2",
        ));
    }
    Ok(())
}

pub fn validate_client_policy_options(options: &ClientOptions) -> Result<()> {
    if !options.tunnel.dev_type.is_empty() && options.tunnel.dev_type != "tun" {
        return Err(Error::msg("ClientOptions.Tunnel.DevType must be tun"));
    }
    match options.tunnel.topology.as_str() {
        "" | "net30" | "p2p" | "subnet" => {}
        _ => {
            return Err(Error::msg(
                "ClientOptions.Tunnel.Topology must be net30, p2p, or subnet",
            ));
        }
    }
    match options.authentication.auth_retry.as_str() {
        "" | "none" | "nointeract" | "interact" => {}
        _ => {
            return Err(Error::msg(
                "ClientOptions.Authentication.AuthRetry must be none, nointeract, or interact",
            ));
        }
    }
    for (filter_index, filter) in options.pull.filters.iter().enumerate() {
        match filter.action.as_str() {
            "accept" | "ignore" | "reject" => {}
            _ => {
                return Err(Error::msg(format!(
                    "ClientOptions.Pull.Filters[{filter_index}].Action must be accept, ignore, or reject"
                )));
            }
        }
        if filter.text.is_empty() {
            return Err(Error::msg(format!(
                "ClientOptions.Pull.Filters[{filter_index}].Text must not be empty"
            )));
        }
    }
    if options.data_channel.fragment > 0 && options.data_channel.fragment < 68 {
        return Err(Error::msg(
            "ClientOptions.DataChannel.Fragment must be zero or at least 68",
        ));
    }
    Ok(())
}

pub fn validate_data_channel_names(
    options_name: &str,
    cipher_name: &str,
    data_ciphers: &[String],
    fallback_cipher: &str,
    auth_name: &str,
) -> Result<()> {
    validate_data_cipher_name(&format!("{options_name}.Cipher"), cipher_name)?;
    for (cipher_index, data_cipher) in data_ciphers.iter().enumerate() {
        if data_cipher.is_empty() {
            return Err(Error::msg(format!(
                "{options_name}.Ciphers[{cipher_index}] must not be empty"
            )));
        }
        validate_data_cipher_name(
            &format!("{options_name}.Ciphers[{cipher_index}]"),
            data_cipher,
        )?;
    }
    validate_data_cipher_name(&format!("{options_name}.FallbackCipher"), fallback_cipher)?;
    match auth_name {
        "" | "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512" | "RIPEMD160" | "MD5" | "NONE" => {
            Ok(())
        }
        _ => Err(Error::msg(format!(
            "{options_name}.Auth must use a canonical OpenVPN digest name"
        ))),
    }
}

pub fn validate_data_cipher_name(name: &str, cipher_name: &str) -> Result<()> {
    match cipher_name {
        "" | "BF-CBC" | "DES-CBC" | "DES-EDE-CBC" | "DES-EDE3-CBC" | "CAST5-CBC"
        | "AES-128-CBC" | "AES-192-CBC" | "AES-256-CBC" | "ARIA-128-CBC" | "ARIA-192-CBC"
        | "ARIA-256-CBC" | "CAMELLIA-128-CBC" | "CAMELLIA-192-CBC" | "CAMELLIA-256-CBC"
        | "SEED-CBC" | "SM4-CBC" | "AES-128-GCM" | "AES-192-GCM" | "AES-256-GCM"
        | "CHACHA20-POLY1305" | "NONE" => Ok(()),
        _ => {
            if is_supported_tls_stream_cipher(cipher_name) {
                return Ok(());
            }
            Err(Error::msg(format!(
                "{name} must use a canonical OpenVPN cipher name"
            )))
        }
    }
}

pub fn static_cipher_key_size(cipher_name: &str) -> Result<usize> {
    match cipher_name {
        "BF-CBC" | "DES-EDE-CBC" | "CAST5-CBC" | "AES-128-CBC" | "ARIA-128-CBC"
        | "CAMELLIA-128-CBC" | "SEED-CBC" | "SM4-CBC" => Ok(16),
        "DES-CBC" => Ok(8),
        "DES-EDE3-CBC" | "AES-192-CBC" | "ARIA-192-CBC" | "CAMELLIA-192-CBC" => Ok(24),
        "AES-256-CBC" | "ARIA-256-CBC" | "CAMELLIA-256-CBC" => Ok(32),
        "NONE" => Ok(0),
        _ => Err(Error::msg("unsupported static key cipher")),
    }
}

fn is_supported_tls_stream_cipher(cipher_name: &str) -> bool {
    let base = if let Some(prefix) = cipher_name.strip_suffix("-CFB") {
        prefix
    } else if let Some(prefix) = cipher_name.strip_suffix("-OFB") {
        prefix
    } else {
        return false;
    };
    let cbc_name = format!("{base}-CBC");
    static_cipher_key_size(&cbc_name).is_ok()
}

#[allow(clippy::too_many_arguments)]
pub fn validate_tls_option_names(
    options_name: &str,
    verify_x509_type: &str,
    peer_fingerprints: &[String],
    remote_cert_ku: &[String],
    remote_cert_eku: &str,
    remote_cert_tls: &str,
    ns_cert_type: &str,
    version_min: &str,
    version_max: &str,
    cert_profile: &str,
    tls_cipher: &str,
    tls_groups: &str,
) -> Result<()> {
    match verify_x509_type {
        "" | "subject" | "name" | "name-prefix" => {}
        _ => {
            return Err(Error::msg(format!(
                "{options_name}.VerifyX509Type must be subject, name, or name-prefix"
            )));
        }
    }
    for (fingerprint_index, fingerprint) in peer_fingerprints.iter().enumerate() {
        if fingerprint.len() != 64 || !is_lower_hex(fingerprint) {
            return Err(Error::msg(format!(
                "{options_name}.PeerFingerprint[{fingerprint_index}] must be canonical lowercase hex"
            )));
        }
    }
    validate_remote_cert_key_usages(remote_cert_ku)?;
    validate_remote_cert_ext_key_usage(remote_cert_eku)?;
    validate_remote_cert_tls(remote_cert_tls)?;
    match ns_cert_type {
        "" | "server" | "client" => {}
        _ => {
            return Err(Error::msg(format!(
                "{options_name}.NSCertificateType must be server or client"
            )));
        }
    }
    validate_tls_version_bounds(version_min, version_max)?;
    validate_tls_cert_profile(cert_profile)?;
    validate_tls_cipher_suites(tls_cipher)?;
    validate_tls_groups(tls_groups)
}

pub fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn has_tls_credential_material(values: &[&Material]) -> bool {
    values.iter().any(|v| v.is_set())
}

pub fn validate_tls_credential_set(
    mode: &str,
    certificate_authority: &Material,
    certificate: &Material,
    key: &Material,
    peer_fingerprints: &[String],
    require_cert_and_key: bool,
) -> Result<()> {
    let ca_set = certificate_authority.is_set();
    let cert_set = certificate.is_set();
    let key_set = key.is_set();
    let fingerprint_set = !peer_fingerprints.is_empty();

    if !ca_set && !cert_set && !key_set && !fingerprint_set {
        if mode == MODE_TLS {
            if require_cert_and_key {
                return Err(Error::msg("tls server requires certificate and key"));
            }
            return Err(Error::sentinel(ErrorKind::MissingCAOrPeerFingerprint));
        }
        return Ok(());
    }
    if mode != MODE_TLS {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "certificate material outside tls mode",
        ));
    }
    if cert_set != key_set {
        return Err(Error::msg(
            "certificate and key must both be set or both omitted",
        ));
    }
    if require_cert_and_key && !cert_set {
        return Err(Error::msg("tls server requires certificate and key"));
    }
    Ok(())
}

pub fn validate_implemented_server_options(options: &ServerOptions) -> Result<()> {
    let data_channel_options = &options.data_channel;
    let tls_options = &options.tls;

    if options.key_direction < -1 || options.key_direction > 1 {
        return Err(Error::msg("ServerOptions.KeyDirection must be -1, 0, or 1"));
    }
    validate_server_material_sources(options)?;
    validate_server_duration_options(options)?;
    validate_data_channel_names(
        "ServerOptions.DataChannel",
        &data_channel_options.cipher,
        &data_channel_options.ciphers,
        &data_channel_options.fallback_cipher,
        &data_channel_options.auth,
    )?;
    validate_data_channel_policy(
        "ServerOptions.DataChannel",
        data_channel_options.mss_fix,
        data_channel_options.mss_fix_disabled,
        &data_channel_options.mss_fix_mode,
        data_channel_options.replay_window,
        data_channel_options.replay_window_time,
    )?;
    validate_tls_option_names(
        "ServerOptions.TLS",
        &tls_options.verify_x509_type,
        &tls_options.peer_fingerprint,
        &tls_options.remote_certificate_ku,
        &tls_options.remote_certificate_eku,
        &tls_options.remote_certificate_tls,
        &tls_options.ns_certificate_type,
        &tls_options.version_min,
        &tls_options.version_max,
        &tls_options.certificate_profile,
        &tls_options.cipher,
        &tls_options.groups,
    )?;
    validate_tls_credential_set(
        &options.mode,
        &tls_options.certificate_authority,
        &tls_options.certificate,
        &tls_options.key,
        &tls_options.peer_fingerprint,
        true,
    )?;
    validate_server_transport_options(options)?;
    validate_server_resource_options(options)?;
    validate_server_tunnel_options(options)?;

    if options.mode == MODE_TLS && options.static_key.is_set() {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "static_key in tls server mode",
        ));
    }
    if options.mode == MODE_TLS && !options.data_channel.cipher.is_empty() {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "DataChannel.Cipher in tls server mode; use Ciphers or FallbackCipher",
        ));
    }
    if options.mode == MODE_STATIC_KEY {
        if !options.static_key.is_set() {
            return Err(Error::sentinel(ErrorKind::MissingStaticKey));
        }
        if data_channel_options.cipher.is_empty() {
            return Err(Error::msg(
                "ServerOptions.DataChannel.Cipher is required in static_key mode",
            ));
        }
        if static_cipher_key_size(&data_channel_options.cipher).is_err() {
            return Err(Error::msg(format!(
                "ServerOptions.DataChannel.Cipher is not supported in static_key mode: {}",
                data_channel_options.cipher
            )));
        }
        if has_tls_credential_material(&[
            &tls_options.certificate_authority,
            &tls_options.certificate,
            &tls_options.key,
            &tls_options.auth,
            &tls_options.crypt,
            &tls_options.crypt_v2,
        ]) {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "TLS material in static_key server mode",
            ));
        }
        if !tls_options.verify_x509_name.is_empty()
            || !tls_options.verify_x509_type.is_empty()
            || !tls_options.peer_fingerprint.is_empty()
            || !tls_options.crl_verify.is_empty()
            || !tls_options.remote_certificate_ku.is_empty()
            || !tls_options.remote_certificate_eku.is_empty()
            || !tls_options.remote_certificate_tls.is_empty()
            || !tls_options.ns_certificate_type.is_empty()
            || !tls_options.version_min.is_empty()
            || !tls_options.version_max.is_empty()
            || !tls_options.certificate_profile.is_empty()
            || !tls_options.cipher.is_empty()
            || !tls_options.groups.is_empty()
        {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "TLS options in static_key server mode",
            ));
        }
        if options.authentication.authenticator.is_some() || options.authentication.duplicate_cn {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "authentication in static_key server mode",
            ));
        }
        if !options.timing.renegotiation_interval.is_zero()
            || options.timing.renegotiation_disabled
            || options.timing.renegotiation_bytes != 0
            || options.timing.renegotiation_packets != 0
            || !options.timing.hand_window.is_zero()
        {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "TLS timing in static_key server mode",
            ));
        }
        if !options.push.routes.is_empty()
            || !options.push.dns.is_empty()
            || !options.push.dns_servers.is_empty()
            || !options.push.search_domains.is_empty()
            || !options.push.dhcp_options.is_empty()
            || options.push.block_outside_dns
            || options.push.ping_interval_enabled
            || !options.push.ping_interval.is_zero()
            || options.push.ping_restart_enabled
            || !options.push.ping_restart.is_zero()
            || options.push.redirect_gateway
            || !options.push.redirect_gateway_flags.is_empty()
        {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "push options in static_key server mode",
            ));
        }
        if !options.data_channel.ciphers.is_empty()
            || !options.data_channel.fallback_cipher.is_empty()
        {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "data_ciphers in static_key server mode; use Cipher",
            ));
        }
    }

    let tls_auth_set = tls_options.auth.is_set();
    let tls_crypt_set = tls_options.crypt.is_set();
    let tls_crypt_v2_set = tls_options.crypt_v2.is_set();
    if tls_options.crypt_v2_force_cookie && !tls_crypt_v2_set {
        return Err(Error::msg(
            "ServerOptions.TLS.CryptV2ForceCookie requires tls-crypt-v2",
        ));
    }
    if tls_auth_set && tls_crypt_set {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "tls_auth+tls_crypt",
        ));
    }
    if tls_auth_set && tls_crypt_v2_set {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "tls_auth+tls_crypt_v2",
        ));
    }
    if tls_crypt_set && tls_crypt_v2_set {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "tls_crypt+tls_crypt_v2",
        ));
    }
    Ok(())
}

pub fn validate_data_channel_policy(
    options_name: &str,
    mss_fix: u32,
    mss_fix_disabled: bool,
    mss_fix_mode: &str,
    replay_window: u32,
    replay_window_time: Duration,
) -> Result<()> {
    if mss_fix > 0 && mss_fix_disabled {
        return Err(Error::msg(format!(
            "{options_name}.MSSFix conflicts with MSSFixDisabled"
        )));
    }
    if mss_fix_disabled && !mss_fix_mode.is_empty() {
        return Err(Error::msg(format!(
            "{options_name}.MSSFixMode conflicts with MSSFixDisabled"
        )));
    }
    if mss_fix == 0 && !mss_fix_mode.is_empty() {
        return Err(Error::msg(format!(
            "{options_name}.MSSFixMode requires MSSFix"
        )));
    }
    match mss_fix_mode {
        "" | MSS_FIX_MODE_MTU | MSS_FIX_MODE_FIXED => {}
        _ => {
            return Err(Error::msg(format!(
                "{options_name}.MSSFixMode must be mtu or fixed"
            )));
        }
    }
    if replay_window > MAX_REPLAY_WINDOW_SIZE {
        return Err(Error::msg(format!(
            "{options_name}.ReplayWindow must not exceed {MAX_REPLAY_WINDOW_SIZE}"
        )));
    }
    if replay_window_time > MAX_REPLAY_WINDOW_TIME {
        return Err(Error::msg(format!(
            "{options_name}.ReplayWindowTime must be between 0s and 10m0s"
        )));
    }
    if replay_window_time.subsec_nanos() != 0 {
        return Err(Error::msg(format!(
            "{options_name}.ReplayWindowTime must use whole seconds"
        )));
    }
    Ok(())
}

pub fn validate_server_resource_options(options: &ServerOptions) -> Result<()> {
    let resource_options = &options.resources;
    if resource_options.max_clients >= PEER_ID_MAX_VALUE {
        return Err(Error::msg(format!(
            "ServerOptions.Resources.MaxClients must be less than {PEER_ID_MAX_VALUE}"
        )));
    }
    if options.mode == MODE_STATIC_KEY && resource_options.max_clients > 1 {
        return Err(Error::msg(
            "ServerOptions.Resources.MaxClients must not exceed 1 in static_key mode",
        ));
    }
    if resource_options.connect_frequency > 0 && resource_options.connect_frequency_period.is_zero()
    {
        return Err(Error::msg(
            "ServerOptions.Resources.ConnectFrequency requires ConnectFrequencyPeriod",
        ));
    }
    if !resource_options.connect_frequency_period.is_zero()
        && !options.transport.protocol.starts_with("udp")
    {
        return Err(Error::msg(
            "ServerOptions.Resources.ConnectFrequency is only supported by UDP servers",
        ));
    }
    if resource_options.initial_connect_frequency > 0
        && resource_options.initial_connect_frequency_period.is_zero()
    {
        return Err(Error::msg(
            "ServerOptions.Resources.InitialConnectFrequency requires InitialConnectFrequencyPeriod",
        ));
    }
    Ok(())
}

pub fn validate_client_duration_options(options: &ClientOptions) -> Result<()> {
    let timing_options = &options.timing;
    if timing_options.renegotiation_disabled && !timing_options.renegotiation_interval.is_zero() {
        return Err(Error::msg(
            "ClientOptions.Timing.RenegotiationInterval conflicts with RenegotiationDisabled",
        ));
    }
    validate_duration_option(
        "ClientOptions.Timing.RenegotiationInterval",
        timing_options.renegotiation_interval,
    )?;
    validate_ping_duration_option(
        "ClientOptions.Timing.PingInterval",
        timing_options.ping_interval,
    )?;
    validate_ping_duration_option(
        "ClientOptions.Timing.PingRestart",
        timing_options.ping_restart,
    )?;
    if timing_options.ping_restart_disabled && !timing_options.ping_restart.is_zero() {
        return Err(Error::msg(
            "ClientOptions.Timing.PingRestart conflicts with PingRestartDisabled",
        ));
    }
    validate_duration_option(
        "ClientOptions.Timing.TLSTimeout",
        timing_options.tls_timeout,
    )?;
    validate_duration_option(
        "ClientOptions.Timing.HandWindow",
        timing_options.hand_window,
    )
}

pub fn validate_server_duration_options(options: &ServerOptions) -> Result<()> {
    let timing_options = &options.timing;
    if timing_options.renegotiation_disabled && !timing_options.renegotiation_interval.is_zero() {
        return Err(Error::msg(
            "ServerOptions.Timing.RenegotiationInterval conflicts with RenegotiationDisabled",
        ));
    }
    validate_duration_option(
        "ServerOptions.Timing.RenegotiationInterval",
        timing_options.renegotiation_interval,
    )?;
    validate_duration_option(
        "ServerOptions.Timing.HandWindow",
        timing_options.hand_window,
    )?;
    validate_ping_duration_option(
        "ServerOptions.Timing.PingInterval",
        timing_options.ping_interval,
    )?;
    validate_ping_duration_option(
        "ServerOptions.Timing.PingRestart",
        timing_options.ping_restart,
    )?;
    validate_ping_duration_option(
        "ServerOptions.Push.PingInterval",
        options.push.ping_interval,
    )?;
    validate_ping_duration_option("ServerOptions.Push.PingRestart", options.push.ping_restart)
}

pub fn validate_ping_duration_option(name: &str, value: Duration) -> Result<()> {
    validate_duration_option(name, value)?;
    if value.subsec_nanos() != 0 {
        return Err(Error::msg(format!("{name} must use whole seconds")));
    }
    Ok(())
}

pub fn validate_duration_option(name: &str, value: Duration) -> Result<()> {
    if !value.is_zero() && value < Duration::from_secs(1) {
        return Err(Error::msg(format!("{name} must be zero or at least 1s")));
    }
    Ok(())
}

pub fn validate_server_tunnel_options(options: &ServerOptions) -> Result<()> {
    match options.tunnel.topology.as_str() {
        "" | "net30" | "p2p" | "subnet" => {}
        _ => {
            return Err(Error::msg(
                "ServerOptions.Tunnel.Topology must be net30, p2p, or subnet",
            ));
        }
    }
    if let Some(vpn_gateway) = options.tunnel.vpn_gateway
        && !vpn_gateway.is_ipv4()
    {
        return Err(Error::msg("ServerOptions.Tunnel.VPNGateway must be IPv4"));
    }
    if let Some(vpn_gateway_ipv6) = options.tunnel.vpn_gateway_ipv6
        && !vpn_gateway_ipv6.is_ipv6()
    {
        return Err(Error::msg(
            "ServerOptions.Tunnel.VPNGatewayIPv6 must be IPv6",
        ));
    }
    if options.mode == MODE_STATIC_KEY {
        if options.tunnel.local_address.is_empty() {
            return Err(Error::msg(
                "ServerOptions.Tunnel.LocalAddress is required in static_key mode",
            ));
        }
        let mut has_ipv4 = false;
        let mut has_ipv6 = false;
        for address in &options.tunnel.local_address {
            has_ipv4 |= address.is_ipv4();
            has_ipv6 |= address.is_ipv6();
        }
        if has_ipv4 && options.tunnel.vpn_gateway.is_none() {
            return Err(Error::msg(
                "ServerOptions.Tunnel.VPNGateway is required for IPv4 static_key mode",
            ));
        }
        if has_ipv6 && options.tunnel.vpn_gateway_ipv6.is_none() {
            return Err(Error::msg(
                "ServerOptions.Tunnel.VPNGatewayIPv6 is required for IPv6 static_key mode",
            ));
        }
        if options.tunnel.vpn_gateway.is_some() && !has_ipv4 {
            return Err(Error::msg(
                "ServerOptions.Tunnel.VPNGateway requires an IPv4 LocalAddress in static_key mode",
            ));
        }
        if options.tunnel.vpn_gateway_ipv6.is_some() && !has_ipv6 {
            return Err(Error::msg(
                "ServerOptions.Tunnel.VPNGatewayIPv6 requires an IPv6 LocalAddress in static_key mode",
            ));
        }
    }

    let mut seen_dns_priorities = HashSet::with_capacity(options.push.dns_servers.len());
    for (search_domain_index, search_domain) in options.push.search_domains.iter().enumerate() {
        if !validate_tunnel_dns_domain(search_domain) {
            return Err(Error::msg(format!(
                "ServerOptions.Push.SearchDomains[{search_domain_index}] contains invalid characters"
            )));
        }
    }
    for (server_index, server) in options.push.dns_servers.iter().enumerate() {
        if server.priority < 0 || server.priority > 127 {
            return Err(Error::msg(format!(
                "ServerOptions.Push.DNSServers[{server_index}].Priority must be between 0 and 127"
            )));
        }
        if !seen_dns_priorities.insert(server.priority) {
            return Err(Error::msg(format!(
                "ServerOptions.Push.DNSServers contains duplicate priority {}",
                server.priority
            )));
        }
        if server.addresses.is_empty() {
            return Err(Error::msg(format!(
                "ServerOptions.Push.DNSServers[{server_index}] must contain at least one address"
            )));
        }
        if server.addresses.len() > MAX_TUNNEL_DNS_SERVER_ADDRESSES {
            return Err(Error::msg(format!(
                "ServerOptions.Push.DNSServers[{server_index}] must not contain more than {MAX_TUNNEL_DNS_SERVER_ADDRESSES} addresses"
            )));
        }
        for (domain_index, domain) in server.resolve_domains.iter().enumerate() {
            if !validate_tunnel_dns_domain(domain) {
                return Err(Error::msg(format!(
                    "ServerOptions.Push.DNSServers[{server_index}].ResolveDomains[{domain_index}] contains invalid characters"
                )));
            }
        }
        if !server.sni.is_empty() && !validate_tunnel_dns_domain(&server.sni) {
            return Err(Error::msg(format!(
                "ServerOptions.Push.DNSServers[{server_index}].SNI contains invalid characters"
            )));
        }
        match server.dnssec.as_str() {
            "" | "yes" | "optional" | "no" => {}
            _ => {
                return Err(Error::msg(format!(
                    "ServerOptions.Push.DNSServers[{server_index}].DNSSEC must be yes, optional, or no"
                )));
            }
        }
        match server.transport.as_str() {
            "" | "plain" | "dot" | "doh" => {}
            _ => {
                return Err(Error::msg(format!(
                    "ServerOptions.Push.DNSServers[{server_index}].Transport must be plain, dot, or doh"
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_tunnel_dns_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    domain.bytes().all(|character| {
        character.is_ascii_alphanumeric()
            || character == b'.'
            || character == b'-'
            || character == b'_'
            || character >= 0x80
    })
}

pub fn validate_client_material_sources(options: &ClientOptions) -> Result<()> {
    for (name, material) in [
        ("certificate-authority", &options.tls.certificate_authority),
        ("certificate", &options.tls.certificate),
        ("key", &options.tls.key),
        ("tls-auth", &options.tls.auth),
        ("tls-crypt", &options.tls.crypt),
        ("tls-crypt-v2", &options.tls.crypt_v2),
        ("static-key", &options.static_key),
    ] {
        material.validate(name)?;
    }
    Ok(())
}

pub fn validate_server_material_sources(options: &ServerOptions) -> Result<()> {
    for (name, material) in [
        ("certificate-authority", &options.tls.certificate_authority),
        ("certificate", &options.tls.certificate),
        ("key", &options.tls.key),
        ("tls-auth", &options.tls.auth),
        ("tls-crypt", &options.tls.crypt),
        ("tls-crypt-v2", &options.tls.crypt_v2),
        ("static-key", &options.static_key),
    ] {
        material.validate(name)?;
    }
    Ok(())
}

pub fn validate_server_transport_options(options: &ServerOptions) -> Result<()> {
    if options
        .transport
        .listen_address
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
    {
        return Err(Error::msg(
            "ServerOptions.Transport.ListenAddress must not contain whitespace",
        ));
    }
    let mut injected_count = 0usize;
    if options.transport.listener.is_some() {
        injected_count += 1;
    }
    if options.transport.packet_conn.is_some() {
        injected_count += 1;
    }
    if injected_count > 1 {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "multiple server transports",
        ));
    }
    if options.mode == MODE_TLS && !options.transport.remote_address.is_empty() {
        return Err(Error::msg(
            "ServerOptions.Transport.RemoteAddress is only used by UDP static_key mode",
        ));
    }
    if options.transport.protocol.starts_with("tcp") {
        if options.transport.packet_conn.is_some() {
            return Err(Error::extend(
                ErrorKind::OptionNotSupported,
                "packet transport in tcp mode",
            ));
        }
        if options.mode == MODE_STATIC_KEY && !options.transport.remote_address.is_empty() {
            return Err(Error::msg(
                "ServerOptions.Transport.RemoteAddress is only used by UDP static_key mode",
            ));
        }
        return Ok(());
    }
    if options.transport.listener.is_some() {
        return Err(Error::extend(
            ErrorKind::OptionNotSupported,
            "stream transport in udp mode",
        ));
    }
    if options.mode == MODE_STATIC_KEY && options.transport.remote_address.is_empty() {
        return Err(Error::msg(
            "ServerOptions.Transport.RemoteAddress is required by UDP static_key mode",
        ));
    }
    Ok(())
}

// --- Self-contained TLS option syntax validators matching `tls_config.go` & `peer_certificate_verifier.go` ---

fn validate_remote_cert_key_usages(values: &[String]) -> Result<()> {
    for value in values {
        if value.is_empty() {
            return Err(Error::msg("empty key usage hex"));
        }
        usize::from_str_radix(value, 16)
            .map_err(|err| Error::msg(format!("invalid key usage hex {value:?}: {err}")))?;
    }
    Ok(())
}

fn validate_remote_cert_ext_key_usage(value: &str) -> Result<()> {
    if value.is_empty() {
        return Ok(());
    }
    if matches!(
        value,
        "server"
            | "client"
            | "TLS Web Server Authentication"
            | "TLS Web Client Authentication"
            | "Code Signing"
            | "E-mail Protection"
            | "IPSec End System"
            | "IPSec Tunnel"
            | "IPSec User"
            | "Time Stamping"
            | "OCSP Signing"
            | "Any Extended Key Usage"
            | "Microsoft Server Gated Crypto"
            | "Netscape Server Gated Crypto"
            | "Microsoft Commercial Code Signing"
            | "Microsoft Individual Code Signing"
    ) {
        return Ok(());
    }
    validate_object_identifier(value)
        .map_err(|_| Error::msg(format!("unsupported remote-cert-eku value: {value}")))
}

fn validate_object_identifier(value: &str) -> Result<()> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() < 2 {
        return Err(Error::msg("invalid object identifier"));
    }
    let mut components = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() {
            return Err(Error::msg("invalid object identifier"));
        }
        let component: i32 = part
            .parse()
            .map_err(|_| Error::msg("invalid object identifier"))?;
        if component < 0 {
            return Err(Error::msg("invalid object identifier"));
        }
        components.push(component);
    }
    if components[0] > 2 || (components[0] < 2 && components[1] > 39) {
        return Err(Error::msg("invalid object identifier"));
    }
    Ok(())
}

fn validate_remote_cert_tls(mode: &str) -> Result<()> {
    match mode {
        "" | "server" | "client" => Ok(()),
        _ => Err(Error::msg(format!(
            "remote-cert-tls must be 'client' or 'server', got: {mode}"
        ))),
    }
}

fn parse_tls_version_rank(token: &str) -> Result<u16> {
    match token {
        "" => Ok(0),
        "1.0" => Ok(0x0301),
        "1.1" => Ok(0x0302),
        "1.2" => Ok(0x0303),
        "1.3" => Ok(0x0304),
        _ => Err(Error::msg(format!(
            "unknown tls-version parameter: {token}"
        ))),
    }
}

fn validate_tls_version_bounds(version_min: &str, version_max: &str) -> Result<()> {
    let mut min_rank = parse_tls_version_rank(version_min)?;
    let max_rank = parse_tls_version_rank(version_max)?;
    if min_rank == 0 {
        min_rank = 0x0303;
    }
    if max_rank != 0 && max_rank < min_rank {
        return Err(Error::msg("tls-version-min bigger than tls-version-max"));
    }
    Ok(())
}

fn validate_tls_cert_profile(profile: &str) -> Result<()> {
    match profile {
        "" | "legacy" | "preferred" | "insecure" | "suiteb" => Ok(()),
        _ => Err(Error::msg(format!(
            "unknown tls-cert-profile value: {profile}"
        ))),
    }
}

const VALIDATION_TLS_CIPHER_PAIRS: &[(&str, &str)] = &[
    ("RC4-SHA", "TLS_RSA_WITH_RC4_128_SHA"),
    ("DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    ("AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"),
    ("AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA"),
    ("AES128-SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    ("AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    ("AES256-GCM-SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (
        "ECDHE-ECDSA-AES128-SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    ),
    (
        "ECDHE-ECDSA-AES256-SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    ),
    ("ECDHE-ECDSA-RC4-SHA", "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    ("ECDHE-RSA-RC4-SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (
        "ECDHE-RSA-DES-CBC3-SHA",
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    ),
    ("ECDHE-RSA-AES128-SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    ("ECDHE-RSA-AES256-SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (
        "ECDHE-ECDSA-AES128-SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    ),
    (
        "ECDHE-RSA-AES128-SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    ),
    (
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    ),
    (
        "ECDHE-RSA-AES128-GCM-SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    ),
    (
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    ),
    (
        "ECDHE-RSA-AES256-GCM-SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    ),
    (
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    ),
    (
        "ECDHE-RSA-CHACHA20-POLY1305",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    ),
];

fn validate_tls_cipher_suites(input: &str) -> Result<()> {
    if input.is_empty() {
        return Ok(());
    }
    for token in input.split(':') {
        if token.is_empty() {
            return Err(Error::msg("tls-cipher contains an empty cipher suite"));
        }
        let iana_name = token.replace('-', "_");
        let matched = VALIDATION_TLS_CIPHER_PAIRS
            .iter()
            .any(|(openssl_name, iana)| *openssl_name == token || *iana == iana_name);
        if !matched {
            return Err(Error::msg(format!("unsupported tls-cipher name: {token}")));
        }
    }
    Ok(())
}

fn validate_tls_groups(input: &str) -> Result<()> {
    if input.is_empty() {
        return Ok(());
    }
    for token in input.split(':') {
        if token.is_empty() {
            return Err(Error::msg("tls-groups contains an empty group name"));
        }
        let upper = token.to_ascii_uppercase();
        if !matches!(
            upper.as_str(),
            "X25519"
                | "CURVE25519"
                | "X25519MLKEM768"
                | "SECP256R1"
                | "PRIME256V1"
                | "P-256"
                | "NISTP256"
                | "SECP384R1"
                | "P-384"
                | "NISTP384"
                | "SECP521R1"
                | "P-521"
                | "NISTP521"
        ) {
            return Err(Error::msg(format!("unsupported tls-groups name: {token}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;
    use crate::ip_prefix::IpPrefix;
    use crate::options::{PullFilter, TunnelDNSServer};

    fn minimal_tls_client_options() -> ClientOptions {
        let mut opts = ClientOptions {
            mode: MODE_TLS.to_string(),
            ..Default::default()
        };
        opts.transport.protocol = "udp".to_string();
        opts.transport.remotes.push(Remote {
            host: "vpn.example.com".to_string(),
            port: 1194,
            protocol: String::new(),
        });
        opts.tls.certificate_authority = Material::from_content(b"dummy-ca".to_vec());
        opts
    }

    fn minimal_tls_server_options() -> ServerOptions {
        let mut opts = ServerOptions {
            mode: MODE_TLS.to_string(),
            ..Default::default()
        };
        opts.transport.protocol = "udp".to_string();
        opts.transport.listen_address = "127.0.0.1:1194".to_string();
        opts.tls.certificate_authority = Material::from_content(b"dummy-ca".to_vec());
        opts.tls.certificate = Material::from_content(b"dummy-cert".to_vec());
        opts.tls.key = Material::from_content(b"dummy-key".to_vec());
        opts
    }

    #[test]
    fn mode_and_protocol_validation() {
        assert_eq!(validate_mode("tls").unwrap(), "tls");
        assert_eq!(validate_mode("static_key").unwrap(), "static_key");
        assert!(
            validate_mode("bogus")
                .unwrap_err()
                .is(ErrorKind::UnsupportedMode)
        );

        for proto in ["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"] {
            let (p, n) = resolve_transport_protocol(proto).unwrap();
            assert_eq!(p, proto);
            assert_eq!(n, proto);
        }
        assert!(
            resolve_transport_protocol("quic")
                .unwrap_err()
                .is(ErrorKind::UnsupportedProtocol)
        );
    }

    #[test]
    fn client_remotes_resolution_and_errors() {
        let mut opts = minimal_tls_client_options();
        opts.transport.remotes.push(Remote {
            host: "2001:db8::1".to_string(),
            port: 443,
            protocol: "tcp6".to_string(),
        });
        let resolved = resolve_client_remotes(&opts).unwrap();
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].address, "vpn.example.com:1194");
        assert_eq!(resolved[0].remote.protocol, "udp");
        assert_eq!(resolved[1].address, "[2001:db8::1]:443");
        assert_eq!(resolved[1].remote.protocol, "tcp6");

        let mut empty = minimal_tls_client_options();
        empty.transport.remotes.clear();
        assert!(
            resolve_client_remotes(&empty)
                .unwrap_err()
                .is(ErrorKind::MissingServer)
        );

        let mut bracketed = minimal_tls_client_options();
        bracketed.transport.remotes[0].host = "[::1]".to_string();
        assert!(
            resolve_client_remotes(&bracketed)
                .unwrap_err()
                .is(ErrorKind::OptionNotSupported)
        );
    }

    #[test]
    fn client_validation_errors_match_go() {
        let base = minimal_tls_client_options();
        validate_implemented_client_options(&base).unwrap();

        let mut missing_ca = base.clone();
        missing_ca.tls.certificate_authority = Material::default();
        assert!(
            validate_implemented_client_options(&missing_ca)
                .unwrap_err()
                .is(ErrorKind::MissingCAOrPeerFingerprint)
        );

        let mut fp_only = missing_ca.clone();
        fp_only.tls.peer_fingerprint = vec!["a".repeat(64)];
        validate_implemented_client_options(&fp_only).unwrap();

        let mut bad_fp = missing_ca;
        bad_fp.tls.peer_fingerprint = vec!["A".repeat(64)];
        assert!(
            validate_implemented_client_options(&bad_fp)
                .unwrap_err()
                .message()
                .contains("must be canonical lowercase hex")
        );

        let mut conflict = base.clone();
        conflict.tls.certificate = Material {
            path: "a.crt".to_string(),
            content: b"pem".to_vec(),
        };
        let err = validate_implemented_client_options(&conflict).unwrap_err();
        assert!(err.is(ErrorKind::MaterialSourceConflict));
        assert!(err.message().contains("certificate"));

        let mut wrap_conflict = base.clone();
        wrap_conflict.tls.auth = Material::from_content(b"a".to_vec());
        wrap_conflict.tls.crypt = Material::from_content(b"b".to_vec());
        let err = validate_implemented_client_options(&wrap_conflict).unwrap_err();
        assert!(err.is(ErrorKind::OptionNotSupported));
        assert!(err.message().contains("tls_auth+tls_crypt"));

        let mut bad_filter = base.clone();
        bad_filter.pull.filters.push(PullFilter {
            action: "drop".to_string(),
            text: "route".to_string(),
        });
        assert!(
            validate_implemented_client_options(&bad_filter)
                .unwrap_err()
                .message()
                .contains("Action must be accept, ignore, or reject")
        );

        // Stream ciphers (-CFB / -OFB) are valid in TLS data channel cipher names
        let mut stream_cipher = base;
        stream_cipher.data_channel.ciphers = vec!["AES-256-CFB".to_string(), "BF-OFB".to_string()];
        validate_implemented_client_options(&stream_cipher).unwrap();
    }

    #[test]
    fn server_validation_tls_and_static_key() {
        let base = minimal_tls_server_options();
        validate_implemented_server_options(&base).unwrap();

        let mut cipher_in_tls = base.clone();
        cipher_in_tls.data_channel.cipher = "AES-256-GCM".to_string();
        assert!(
            validate_implemented_server_options(&cipher_in_tls)
                .unwrap_err()
                .is(ErrorKind::OptionNotSupported)
        );

        let mut dup_dns = base;
        dup_dns.push.dns_servers = vec![
            TunnelDNSServer {
                priority: 1,
                addresses: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)],
                ..Default::default()
            },
            TunnelDNSServer {
                priority: 1,
                addresses: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)],
                ..Default::default()
            },
        ];
        assert!(
            validate_implemented_server_options(&dup_dns)
                .unwrap_err()
                .message()
                .contains("duplicate priority 1")
        );

        let mut static_srv = ServerOptions {
            mode: MODE_STATIC_KEY.to_string(),
            static_key: Material::from_content(vec![0u8; 256]),
            ..Default::default()
        };
        static_srv.transport.protocol = "udp".to_string();
        static_srv.transport.listen_address = "127.0.0.1:1194".to_string();
        static_srv.transport.remote_address = "127.0.0.1:1195".to_string();
        static_srv.data_channel.cipher = "AES-256-CBC".to_string();
        static_srv.tunnel.local_address = vec![IpPrefix::must_parse("10.8.0.1/24")];
        static_srv.tunnel.vpn_gateway = Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)));
        validate_implemented_server_options(&static_srv).unwrap();

        static_srv.tunnel.vpn_gateway = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(
            validate_implemented_server_options(&static_srv)
                .unwrap_err()
                .message()
                .contains("VPNGateway must be IPv4")
        );
    }
}
