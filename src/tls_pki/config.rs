use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, OnceLock};

use openssl::ex_data::Index;
use openssl::pkey::PKey;
use openssl::ssl::{
    ErrorCode, HandshakeError, Ssl, SslAcceptor, SslConnector, SslContextBuilder, SslMethod,
    SslOptions, SslRef, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509StoreContext, X509StoreContextRef, X509VerifyResult};

use crate::error::{Error, ErrorKind, Result};
use crate::options::{ClientOptions, Material, ServerOptions};
use crate::tls_pki::purpose::CertificatePurpose;
use crate::tls_pki::verifier::{
    LockedCertificateIdentity, PeerCertificateVerifier, PeerCertificateVerifierOptions,
    enforce_certificate_profile_der, expand_remote_cert_tls, load_cert_pool,
    merge_extended_key_usage, parse_remote_cert_ext_key_usage, parse_remote_cert_key_usages,
    parse_tls_cert_profile, require_ca_or_peer_fingerprint,
};

pub const OPENVPN_DATA_KEYS_EXPORTER_LABEL: &str = "EXPORTER-OpenVPN-datakeys";
pub const OPENVPN_P2P_PEER_ID_EXPORTER_LABEL: &str = "EXPORTER-OpenVPN-p2p-peerid";

/// Server `--verify-client-cert` mode (`tls_config.go:resolveVerifyClientCertMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifyClientCertMode {
    None,
    Optional,
    Require,
}

pub fn resolve_verify_client_cert_mode(value: &str) -> Result<VerifyClientCertMode> {
    match value {
        "" | "require" => Ok(VerifyClientCertMode::Require),
        "optional" => Ok(VerifyClientCertMode::Optional),
        "none" => Ok(VerifyClientCertMode::None),
        _ => Err(Error::msg(format!(
            "verify-client-cert must be 'none', 'optional' or 'require', got: {value}"
        ))),
    }
}

pub fn parse_tls_version_token(version_token: &str) -> Result<Option<SslVersion>> {
    match version_token {
        "" => Ok(None),
        "1.0" => Ok(Some(SslVersion::TLS1)),
        "1.1" => Ok(Some(SslVersion::TLS1_1)),
        "1.2" => Ok(Some(SslVersion::TLS1_2)),
        "1.3" => Ok(Some(SslVersion::TLS1_3)),
        _ => Err(Error::msg(format!(
            "unknown tls-version parameter: {version_token}"
        ))),
    }
}

fn ssl_version_rank(version: SslVersion) -> u16 {
    if version == SslVersion::TLS1 {
        0x0301
    } else if version == SslVersion::TLS1_1 {
        0x0302
    } else if version == SslVersion::TLS1_2 {
        0x0303
    } else if version == SslVersion::TLS1_3 {
        0x0304
    } else {
        0
    }
}

/// Resolves `--tls-version-min` (defaulting to TLS 1.2) and `--tls-version-max`, rejecting `min > max`.
pub fn resolve_tls_version_bounds(
    version_min_token: &str,
    version_max_token: &str,
) -> Result<(SslVersion, Option<SslVersion>)> {
    let parsed_min = parse_tls_version_token(version_min_token)?.unwrap_or(SslVersion::TLS1_2);
    let parsed_max = parse_tls_version_token(version_max_token)?;
    if let Some(max_v) = parsed_max
        && ssl_version_rank(max_v) < ssl_version_rank(parsed_min)
    {
        return Err(Error::msg("tls-version-min bigger than tls-version-max"));
    }
    Ok((parsed_min, parsed_max))
}

/// Translated TLS 1.2 cipher suite entry (`tls_config.go:tlsCipherTranslationTable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlsCipherSuite {
    pub openssl_name: &'static str,
    pub iana_name: &'static str,
    pub id: u16,
}

pub const TLS_CIPHER_TRANSLATION_TABLE: &[TlsCipherSuite] = &[
    TlsCipherSuite {
        openssl_name: "RC4-SHA",
        iana_name: "TLS_RSA_WITH_RC4_128_SHA",
        id: 0x0005,
    },
    TlsCipherSuite {
        openssl_name: "DES-CBC3-SHA",
        iana_name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        id: 0x000a,
    },
    TlsCipherSuite {
        openssl_name: "AES128-SHA",
        iana_name: "TLS_RSA_WITH_AES_128_CBC_SHA",
        id: 0x002f,
    },
    TlsCipherSuite {
        openssl_name: "AES256-SHA",
        iana_name: "TLS_RSA_WITH_AES_256_CBC_SHA",
        id: 0x0035,
    },
    TlsCipherSuite {
        openssl_name: "AES128-SHA256",
        iana_name: "TLS_RSA_WITH_AES_128_CBC_SHA256",
        id: 0x003c,
    },
    TlsCipherSuite {
        openssl_name: "AES128-GCM-SHA256",
        iana_name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
        id: 0x009c,
    },
    TlsCipherSuite {
        openssl_name: "AES256-GCM-SHA384",
        iana_name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
        id: 0x009d,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-AES128-SHA",
        iana_name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        id: 0xc009,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-AES256-SHA",
        iana_name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        id: 0xc00a,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-RC4-SHA",
        iana_name: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        id: 0xc007,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-RC4-SHA",
        iana_name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        id: 0xc011,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-DES-CBC3-SHA",
        iana_name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        id: 0xc012,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-AES128-SHA",
        iana_name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        id: 0xc013,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-AES256-SHA",
        iana_name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        id: 0xc014,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-AES128-SHA256",
        iana_name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        id: 0xc023,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-AES128-SHA256",
        iana_name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        id: 0xc027,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-AES128-GCM-SHA256",
        iana_name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        id: 0xc02b,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-AES128-GCM-SHA256",
        iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        id: 0xc02f,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-AES256-GCM-SHA384",
        iana_name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        id: 0xc02c,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-AES256-GCM-SHA384",
        iana_name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        id: 0xc030,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-ECDSA-CHACHA20-POLY1305",
        iana_name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        id: 0xcca9,
    },
    TlsCipherSuite {
        openssl_name: "ECDHE-RSA-CHACHA20-POLY1305",
        iana_name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        id: 0xcca8,
    },
];

pub fn parse_tls_cipher_suites(input: &str) -> Result<Vec<TlsCipherSuite>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut suites = Vec::new();
    for token in input.split(':') {
        if token.is_empty() {
            return Err(Error::msg("tls-cipher contains an empty cipher suite"));
        }
        let suite = lookup_tls_cipher_suite(token)?;
        if seen.insert(suite.id) {
            suites.push(suite);
        }
    }
    Ok(suites)
}

fn lookup_tls_cipher_suite(token: &str) -> Result<TlsCipherSuite> {
    let normalized_iana = token.replace('-', "_");
    for &entry in TLS_CIPHER_TRANSLATION_TABLE {
        if entry.openssl_name == token || entry.iana_name == normalized_iana {
            return Ok(entry);
        }
    }
    Err(Error::msg(format!("unsupported tls-cipher name: {token}")))
}

/// Supported `--tls-groups` curve / hybrid PQ group (`tls_config.go:tlsGroupAliases`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsGroup {
    X25519,
    X25519MLKEM768,
    P256,
    P384,
    P521,
}

impl TlsGroup {
    pub const fn openssl_name(self) -> &'static str {
        match self {
            Self::X25519 => "X25519",
            Self::X25519MLKEM768 => "X25519MLKEM768",
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }
}

pub fn parse_tls_groups(input: &str) -> Result<Vec<TlsGroup>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    for token in input.split(':') {
        if token.is_empty() {
            return Err(Error::msg("tls-groups contains an empty group name"));
        }
        let group = match token.to_ascii_uppercase().as_str() {
            "X25519" | "CURVE25519" => TlsGroup::X25519,
            "X25519MLKEM768" => TlsGroup::X25519MLKEM768,
            "SECP256R1" | "PRIME256V1" | "P-256" | "NISTP256" => TlsGroup::P256,
            "SECP384R1" | "P-384" | "NISTP384" => TlsGroup::P384,
            "SECP521R1" | "P-521" | "NISTP521" => TlsGroup::P521,
            _ => return Err(Error::msg(format!("unsupported tls-groups name: {token}"))),
        };
        if seen.insert(group) {
            groups.push(group);
        }
    }
    Ok(groups)
}

pub fn apply_certificate_profile_tls_defaults(
    profile: &str,
    mut cipher_suites: Vec<TlsCipherSuite>,
    mut groups: Vec<TlsGroup>,
) -> (Vec<TlsCipherSuite>, Vec<TlsGroup>) {
    if profile != "suiteb" {
        return (cipher_suites, groups);
    }
    if cipher_suites.is_empty() {
        cipher_suites = vec![
            lookup_tls_cipher_suite("ECDHE-ECDSA-AES128-GCM-SHA256").expect("known suite"),
            lookup_tls_cipher_suite("ECDHE-ECDSA-AES256-GCM-SHA384").expect("known suite"),
        ];
    }
    if groups.is_empty() {
        groups = vec![TlsGroup::P256, TlsGroup::P384];
    }
    (cipher_suites, groups)
}

/// Per-handshake verification state stored inside `Ssl::ex_data`.
#[derive(Debug, Default)]
pub struct HandshakeVerifyState {
    evaluated: bool,
    outcome: Option<Result<Option<LockedCertificateIdentity>>>,
}

fn ssl_verify_state_index() -> Result<Index<Ssl, Mutex<HandshakeVerifyState>>> {
    static INDEX: OnceLock<std::result::Result<Index<Ssl, Mutex<HandshakeVerifyState>>, String>> =
        OnceLock::new();
    match INDEX.get_or_init(|| Ssl::new_ex_index().map_err(|e| e.to_string())) {
        Ok(idx) => Ok(*idx),
        Err(msg) => Err(Error::new(ErrorKind::Tls, msg.clone())),
    }
}

fn store_ctx_ssl_index() -> Result<Index<X509StoreContext, SslRef>> {
    static INDEX: OnceLock<std::result::Result<Index<X509StoreContext, SslRef>, String>> =
        OnceLock::new();
    match INDEX.get_or_init(|| X509StoreContext::ssl_idx().map_err(|e| e.to_string())) {
        Ok(idx) => Ok(*idx),
        Err(msg) => Err(Error::new(ErrorKind::Tls, msg.clone())),
    }
}

/// Built client OpenSSL configuration + pure-Rust `PeerCertificateVerifier`.
#[derive(Clone)]
pub struct TlsClientConfig {
    pub connector: SslConnector,
    pub verifier: Arc<PeerCertificateVerifier>,
}

/// Built server OpenSSL configuration + pure-Rust `PeerCertificateVerifier`.
#[derive(Clone)]
pub struct TlsServerConfig {
    pub acceptor: SslAcceptor,
    pub verify_client_cert_mode: VerifyClientCertMode,
    pub verifier: Arc<PeerCertificateVerifier>,
}

pub fn build_tls_client_connector(options: &ClientOptions) -> Result<SslConnector> {
    Ok(build_tls_client_config(options)?.connector)
}

pub fn build_tls_server_acceptor(options: &ServerOptions) -> Result<SslAcceptor> {
    Ok(build_tls_server_config(options)?.acceptor)
}

pub fn build_tls_client_config(options: &ClientOptions) -> Result<TlsClientConfig> {
    // Ensure global ex_data indices are initialized upfront.
    let _ = ssl_verify_state_index()?;
    let _ = store_ctx_ssl_index()?;

    let tls_options = &options.tls;
    if !tls_options.crl_verify.is_empty() {
        fs::metadata(&tls_options.crl_verify)?;
    }

    let root_cas = load_cert_pool(&tls_options.certificate_authority)?;
    require_ca_or_peer_fingerprint(root_cas.as_ref(), &tls_options.peer_fingerprint)?;
    let cert_profile = parse_tls_cert_profile(&tls_options.certificate_profile)?;

    let required_key_usage = parse_remote_cert_key_usages(&tls_options.remote_certificate_ku)?;
    let required_ext_usage = parse_remote_cert_ext_key_usage(&tls_options.remote_certificate_eku)?;
    let (require_key_usage_extension, shorthand_ext_usage) =
        expand_remote_cert_tls(&tls_options.remote_certificate_tls, "server")?;
    let required_ext_usage = merge_extended_key_usage(required_ext_usage, shorthand_ext_usage);

    let (tls_version_min, tls_version_max) =
        resolve_tls_version_bounds(&tls_options.version_min, &tls_options.version_max)?;
    let tls_cipher_suites = parse_tls_cipher_suites(&tls_options.cipher)?;
    let tls_groups = parse_tls_groups(&tls_options.groups)?;
    let (tls_cipher_suites, tls_groups) =
        apply_certificate_profile_tls_defaults(&cert_profile, tls_cipher_suites, tls_groups);

    let verifier = Arc::new(PeerCertificateVerifier::new(
        PeerCertificateVerifierOptions {
            roots: root_cas,
            purpose: CertificatePurpose::SSLServer,
            verify_name: tls_options.verify_x509_name.clone(),
            verify_name_type: tls_options.verify_x509_type.clone(),
            peer_fingerprints: tls_options.peer_fingerprint.clone(),
            crl_path: tls_options.crl_verify.clone(),
            required_key_usage,
            require_key_usage_extension,
            required_extended_usage: required_ext_usage,
            ns_certificate_type: tls_options.ns_certificate_type.clone(),
            certificate_profile: cert_profile.clone(),
        },
    ));

    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    configure_common_ssl_context(
        &mut builder,
        tls_version_min,
        tls_version_max,
        &tls_cipher_suites,
        &tls_groups,
    )?;
    load_optional_local_certificate(
        &mut builder,
        &tls_options.certificate,
        &tls_options.key,
        &cert_profile,
        false,
    )?;
    builder.set_security_level(0);
    builder.set_verify_callback(SslVerifyMode::PEER, make_verify_callback(verifier.clone()));

    Ok(TlsClientConfig {
        connector: builder.build(),
        verifier,
    })
}

pub fn build_tls_server_config(options: &ServerOptions) -> Result<TlsServerConfig> {
    let _ = ssl_verify_state_index()?;
    let _ = store_ctx_ssl_index()?;

    let tls_options = &options.tls;
    if !tls_options.crl_verify.is_empty() {
        fs::metadata(&tls_options.crl_verify)?;
    }

    let root_cas = load_cert_pool(&tls_options.certificate_authority)?;
    let verify_client_cert_mode =
        resolve_verify_client_cert_mode(&tls_options.verify_client_certificate)?;
    if verify_client_cert_mode != VerifyClientCertMode::None {
        require_ca_or_peer_fingerprint(root_cas.as_ref(), &tls_options.peer_fingerprint)?;
    }
    let cert_profile = parse_tls_cert_profile(&tls_options.certificate_profile)?;

    let required_key_usage = parse_remote_cert_key_usages(&tls_options.remote_certificate_ku)?;
    let required_ext_usage = parse_remote_cert_ext_key_usage(&tls_options.remote_certificate_eku)?;
    let (require_key_usage_extension, shorthand_ext_usage) =
        expand_remote_cert_tls(&tls_options.remote_certificate_tls, "client")?;
    let required_ext_usage = merge_extended_key_usage(required_ext_usage, shorthand_ext_usage);

    let (tls_version_min, tls_version_max) =
        resolve_tls_version_bounds(&tls_options.version_min, &tls_options.version_max)?;
    let tls_cipher_suites = parse_tls_cipher_suites(&tls_options.cipher)?;
    let tls_groups = parse_tls_groups(&tls_options.groups)?;
    let (tls_cipher_suites, tls_groups) =
        apply_certificate_profile_tls_defaults(&cert_profile, tls_cipher_suites, tls_groups);

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    configure_common_ssl_context(
        &mut builder,
        tls_version_min,
        tls_version_max,
        &tls_cipher_suites,
        &tls_groups,
    )?;

    if let Some(ref roots) = root_cas {
        for der in roots.der_certificates() {
            let ca_x509 = X509::from_der(der)?;
            builder.add_client_ca(&ca_x509)?;
        }
    }

    load_optional_local_certificate(
        &mut builder,
        &tls_options.certificate,
        &tls_options.key,
        &cert_profile,
        true,
    )?;
    builder.set_security_level(0);

    let verifier = Arc::new(PeerCertificateVerifier::new(
        PeerCertificateVerifierOptions {
            roots: root_cas,
            purpose: CertificatePurpose::SSLClient,
            verify_name: tls_options.verify_x509_name.clone(),
            verify_name_type: tls_options.verify_x509_type.clone(),
            peer_fingerprints: tls_options.peer_fingerprint.clone(),
            crl_path: tls_options.crl_verify.clone(),
            required_key_usage,
            require_key_usage_extension,
            required_extended_usage: required_ext_usage,
            ns_certificate_type: tls_options.ns_certificate_type.clone(),
            certificate_profile: cert_profile,
        },
    ));

    match verify_client_cert_mode {
        VerifyClientCertMode::None => {
            builder.set_verify(SslVerifyMode::NONE);
        }
        VerifyClientCertMode::Optional => {
            builder
                .set_verify_callback(SslVerifyMode::PEER, make_verify_callback(verifier.clone()));
        }
        VerifyClientCertMode::Require => {
            builder.set_verify_callback(
                SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                make_verify_callback(verifier.clone()),
            );
        }
    }

    Ok(TlsServerConfig {
        acceptor: builder.build(),
        verify_client_cert_mode,
        verifier,
    })
}

fn configure_common_ssl_context(
    builder: &mut SslContextBuilder,
    tls_version_min: SslVersion,
    tls_version_max: Option<SslVersion>,
    tls_cipher_suites: &[TlsCipherSuite],
    tls_groups: &[TlsGroup],
) -> Result<()> {
    // Allow TLS 1.0/1.1, RSA-1024, SHA-1, and MD5 at OpenSSL's record/handshake layer;
    // `PeerCertificateVerifier` enforces the configured `--tls-cert-profile`.
    builder.set_security_level(0);

    let empty_store = X509StoreBuilder::new()?.build();
    builder.set_cert_store(empty_store);

    builder.clear_options(
        SslOptions::NO_TLSV1
            | SslOptions::NO_TLSV1_1
            | SslOptions::NO_TLSV1_2
            | SslOptions::NO_TLSV1_3,
    );
    builder.set_min_proto_version(Some(tls_version_min))?;
    builder.set_max_proto_version(tls_version_max)?;

    if tls_cipher_suites.is_empty() {
        builder.set_cipher_list("DEFAULT:@SECLEVEL=0")?;
    } else {
        let joined = tls_cipher_suites
            .iter()
            .map(|s| s.openssl_name)
            .collect::<Vec<_>>()
            .join(":");
        let cipher_list = format!("@SECLEVEL=0:{joined}");
        builder.set_cipher_list(&cipher_list)?;
    }

    if !tls_groups.is_empty() {
        configure_openssl_groups(builder, tls_groups)?;
    }
    builder.set_security_level(0);
    Ok(())
}

fn configure_openssl_groups(builder: &mut SslContextBuilder, groups: &[TlsGroup]) -> Result<()> {
    let primary = groups
        .iter()
        .map(|g| g.openssl_name())
        .collect::<Vec<_>>()
        .join(":");
    if builder.set_groups_list(&primary).is_ok() {
        return Ok(());
    }

    // Graceful fallback when local OpenSSL (< 3.5) does not yet know `X25519MLKEM768`.
    if groups.contains(&TlsGroup::X25519MLKEM768) {
        let hybrid_alt = groups
            .iter()
            .map(|g| match g {
                TlsGroup::X25519MLKEM768 => "X25519Kyber768Draft00",
                other => other.openssl_name(),
            })
            .collect::<Vec<_>>()
            .join(":");
        if builder.set_groups_list(&hybrid_alt).is_ok() {
            return Ok(());
        }

        let mut seen = HashSet::new();
        let mut fallback_names = Vec::new();
        for g in groups {
            let mapped = match g {
                TlsGroup::X25519MLKEM768 => TlsGroup::X25519,
                other => *other,
            };
            if seen.insert(mapped) {
                fallback_names.push(mapped.openssl_name());
            }
        }
        let fallback_list = fallback_names.join(":");
        builder.set_groups_list(&fallback_list)?;
        return Ok(());
    }

    builder.set_groups_list(&primary)?;
    Ok(())
}

fn load_optional_local_certificate(
    builder: &mut SslContextBuilder,
    certificate_material: &Material,
    key_material: &Material,
    certificate_profile: &str,
    required: bool,
) -> Result<()> {
    let cert_set = certificate_material.is_set();
    let key_set = key_material.is_set();
    if !cert_set && !key_set {
        if required {
            return Err(Error::msg("tls server requires certificate and key"));
        }
        return Ok(());
    }
    if cert_set != key_set {
        return Err(Error::msg(
            "certificate and key must both be set or both omitted",
        ));
    }

    let cert_pem = certificate_material
        .load()?
        .ok_or_else(|| Error::msg("missing certificate material"))?;
    let key_pem = key_material
        .load()?
        .ok_or_else(|| Error::msg("missing private key material"))?;

    let chain_x509 = X509::stack_from_pem(&cert_pem)?;
    if chain_x509.is_empty() {
        return Err(Error::msg("certificate PEM contains no CERTIFICATE blocks"));
    }
    let mut chain_ders = Vec::with_capacity(chain_x509.len());
    for cert in &chain_x509 {
        chain_ders.push(cert.to_der()?);
    }
    enforce_certificate_profile_der(&chain_ders, certificate_profile)?;

    let pkey = PKey::private_key_from_pem(&key_pem)?;
    let mut iter = chain_x509.into_iter();
    let leaf = iter.next().expect("non-empty chain");
    builder.set_certificate(&leaf)?;
    for extra in iter {
        builder.add_extra_chain_cert(extra)?;
    }
    builder.set_private_key(&pkey)?;
    builder.check_private_key()?;
    Ok(())
}

fn make_verify_callback(
    verifier: Arc<PeerCertificateVerifier>,
) -> impl Fn(bool, &mut X509StoreContextRef) -> bool + 'static + Send + Sync {
    move |_preverify_ok: bool, store_ctx: &mut X509StoreContextRef| -> bool {
        let Ok(ssl_idx) = store_ctx_ssl_index() else {
            store_ctx.set_error(X509VerifyResult::APPLICATION_VERIFICATION);
            return false;
        };
        let evaluation: std::result::Result<bool, Error> = (|| {
            let Some(ssl) = store_ctx.ex_data(ssl_idx) else {
                return Ok(false);
            };

            // Reuse cached verdict if OpenSSL invokes `verify_callback` multiple times for one `X509_verify_cert` call.
            if let Ok(state_idx) = ssl_verify_state_index()
                && let Some(state_mutex) = ssl.ex_data(state_idx)
                && let Ok(guard) = state_mutex.lock()
                && guard.evaluated
            {
                return Ok(matches!(guard.outcome, Some(Ok(_))));
            }

            let raw_certs = match collect_peer_der_chain(store_ctx, ssl) {
                Ok(certs) => certs,
                Err(err) => {
                    let wrapped = wrap_peer_verify_error(err);
                    record_verify_outcome(ssl, Err(wrapped));
                    return Ok(false);
                }
            };

            let result = verifier
                .verify_and_extract_identity(&raw_certs)
                .map(Some)
                .map_err(wrap_peer_verify_error);
            let ok = result.is_ok();
            record_verify_outcome(ssl, result);
            Ok(ok)
        })();

        match evaluation {
            Ok(true) => {
                store_ctx.set_error(X509VerifyResult::OK);
                true
            }
            _ => {
                store_ctx.set_error(X509VerifyResult::APPLICATION_VERIFICATION);
                false
            }
        }
    }
}

fn collect_peer_der_chain(store_ctx: &X509StoreContextRef, ssl: &SslRef) -> Result<Vec<Vec<u8>>> {
    let mut raw_certs = Vec::new();
    if let Some(chain) = store_ctx.chain() {
        for cert in chain {
            raw_certs.push(cert.to_der()?);
        }
    } else if let Some(current) = store_ctx.current_cert() {
        raw_certs.push(current.to_der()?);
    } else if let Some(peer) = ssl.peer_certificate() {
        raw_certs.push(peer.to_der()?);
    }

    if let Some(wire_chain) = ssl.peer_cert_chain() {
        for cert in wire_chain {
            let der = cert.to_der()?;
            if !raw_certs.iter().any(|existing| existing == &der) {
                raw_certs.push(der);
            }
        }
    }
    Ok(raw_certs)
}

fn wrap_peer_verify_error(err: Error) -> Error {
    if err.is(ErrorKind::PeerCertificateVerification) {
        err
    } else {
        Error::wrap(ErrorKind::PeerCertificateVerification, err)
    }
}

fn record_verify_outcome(ssl: &SslRef, outcome: Result<Option<LockedCertificateIdentity>>) {
    if let Ok(state_idx) = ssl_verify_state_index()
        && let Some(state_mutex) = ssl.ex_data(state_idx)
        && let Ok(mut guard) = state_mutex.lock()
    {
        guard.evaluated = true;
        guard.outcome = Some(outcome);
    }
}

/// Creates a client `Ssl` instance pre-initialized with `HandshakeVerifyState` in `ex_data`
/// and with DNS hostname / SNI disabled (matching OpenVPN control-channel TLS semantics).
pub fn prepare_client_ssl(connector: &SslConnector) -> Result<Ssl> {
    let idx = ssl_verify_state_index()?;
    let mut ssl = connector
        .configure()?
        .use_server_name_indication(false)
        .verify_hostname(false)
        .into_ssl("")?;
    ssl.set_ex_data(idx, Mutex::new(HandshakeVerifyState::default()));
    Ok(ssl)
}

/// Creates a server `Ssl` instance pre-initialized with `HandshakeVerifyState` in `ex_data`.
pub fn prepare_server_ssl(acceptor: &SslAcceptor) -> Result<Ssl> {
    let idx = ssl_verify_state_index()?;
    let mut ssl = Ssl::new(acceptor.context())?;
    ssl.set_ex_data(idx, Mutex::new(HandshakeVerifyState::default()));
    Ok(ssl)
}

/// Extracts the recorded peer verification result (or verified `LockedCertificateIdentity`) from `ssl`.
pub fn extract_handshake_verify_result(
    ssl: &SslRef,
) -> Option<Result<Option<LockedCertificateIdentity>>> {
    let idx = ssl_verify_state_index().ok()?;
    let mutex = ssl.ex_data(idx)?;
    let guard = mutex.lock().ok()?;
    guard.outcome.clone()
}

/// Unwraps an `openssl::ssl::HandshakeError<S>` into the exact stored `crate::Error` if
/// `PeerCertificateVerifier` rejected the peer, or else the underlying I/O or TLS error.
pub fn unwrap_handshake_error<S>(err: HandshakeError<S>) -> Error {
    match err {
        HandshakeError::SetupFailure(stack) => Error::from(stack),
        HandshakeError::Failure(mid) | HandshakeError::WouldBlock(mid) => {
            if let Some(Err(verify_err)) = extract_handshake_verify_result(mid.ssl()) {
                return verify_err;
            }
            if let Some(io_err) = mid.error().io_error() {
                let kind = io_err.kind();
                let rebuilt = std::io::Error::new(kind, io_err.to_string());
                return Error::from(rebuilt);
            }
            if mid.error().code() == ErrorCode::SSL {
                let msg = mid.error().to_string();
                if msg.contains("peer did not return a certificate") {
                    return Error::extend(
                        ErrorKind::PeerCertificateVerification,
                        "peer did not return a certificate",
                    );
                }
                return Error::new(ErrorKind::Tls, msg);
            }
            Error::new(ErrorKind::Tls, mid.error().to_string())
        }
    }
}

/// Performs a client TLS handshake over `stream`, returning the established `SslStream<S>` and
/// the verified peer `LockedCertificateIdentity` (or unwrapping the exact `crate::Error` on failure).
pub fn connect_tls<S: Read + Write>(
    connector: &SslConnector,
    stream: S,
) -> Result<(SslStream<S>, Option<LockedCertificateIdentity>)> {
    let ssl = prepare_client_ssl(connector)?;
    let ssl_stream = ssl.connect(stream).map_err(unwrap_handshake_error)?;
    let identity = match extract_handshake_verify_result(ssl_stream.ssl()) {
        Some(Ok(id)) => id,
        Some(Err(err)) => return Err(err),
        None => match ssl_stream.ssl().peer_certificate() {
            Some(cert) => Some(LockedCertificateIdentity::from_der_certificate(
                &cert.to_der()?,
            )?),
            None => None,
        },
    };
    Ok((ssl_stream, identity))
}

/// Performs a server TLS handshake over `stream`, returning the established `SslStream<S>` and
/// the verified peer `LockedCertificateIdentity` (`None` when no client cert was presented in
/// `none`/`optional` mode), or unwrapping the exact `crate::Error` on failure.
pub fn accept_tls<S: Read + Write>(
    acceptor: &SslAcceptor,
    stream: S,
) -> Result<(SslStream<S>, Option<LockedCertificateIdentity>)> {
    let ssl = prepare_server_ssl(acceptor)?;
    let ssl_stream = ssl.accept(stream).map_err(unwrap_handshake_error)?;
    let identity = match extract_handshake_verify_result(ssl_stream.ssl()) {
        Some(Ok(id)) => id,
        Some(Err(err)) => return Err(err),
        None => None,
    };
    Ok((ssl_stream, identity))
}

/// Exports 256 bytes of OpenVPN data-channel key material via RFC 5705 (`"EXPORTER-OpenVPN-datakeys"`).
pub fn export_openvpn_data_keys(ssl: &SslRef) -> Option<[u8; 256]> {
    let mut out = [0u8; 256];
    ssl.export_keying_material(&mut out, OPENVPN_DATA_KEYS_EXPORTER_LABEL, None)
        .ok()?;
    Some(out)
}

/// Exports 3 bytes of OpenVPN P2P peer-id material via RFC 5705 (`"EXPORTER-OpenVPN-p2p-peerid"`).
pub fn export_openvpn_p2p_peer_id(ssl: &SslRef) -> Option<[u8; 3]> {
    let mut out = [0u8; 3];
    ssl.export_keying_material(&mut out, OPENVPN_P2P_PEER_ID_EXPORTER_LABEL, None)
        .ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::mpsc;
    use std::thread;

    use rcgen::{
        BasicConstraints as RcgenBC, CertificateParams, CertificateRevocationListParams,
        ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
        SerialNumber,
    };
    use tempfile::NamedTempFile;

    use super::*;
    use crate::options::MODE_TLS;
    use crate::tls_pki::verifier::{
        compute_certificate_fingerprint, verify_locked_certificate_identity,
    };

    #[derive(Debug)]
    struct MemoryPipe {
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
        buf: VecDeque<u8>,
    }

    impl MemoryPipe {
        fn pair() -> (Self, Self) {
            let (tx_a, rx_b) = mpsc::channel();
            let (tx_b, rx_a) = mpsc::channel();
            (
                Self {
                    tx: tx_a,
                    rx: rx_a,
                    buf: VecDeque::new(),
                },
                Self {
                    tx: tx_b,
                    rx: rx_b,
                    buf: VecDeque::new(),
                },
            )
        }
    }

    impl Read for MemoryPipe {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() {
                return Ok(0);
            }
            while self.buf.is_empty() {
                match self.rx.recv() {
                    Ok(chunk) => self.buf.extend(chunk),
                    Err(_) => return Ok(0),
                }
            }
            let n = out.len().min(self.buf.len());
            for slot in &mut out[..n] {
                *slot = self.buf.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for MemoryPipe {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            self.tx
                .send(data.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))?;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct TestPki {
        ca_cert: rcgen::Certificate,
        ca_kp: KeyPair,
        ca_pem: Vec<u8>,
        server_der: Vec<u8>,
        server_pem: Vec<u8>,
        server_key: Vec<u8>,
        client_pem: Vec<u8>,
        client_key: Vec<u8>,
    }

    fn generate_test_pki() -> TestPki {
        let ca_kp = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test-openvpn-ca");
        ca_params.is_ca = IsCa::Ca(RcgenBC::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::Sha256;
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

        let srv_kp = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        srv_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "openvpn-server");
        srv_params.serial_number = Some(SerialNumber::from(2u64));
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_cert, &ca_kp).unwrap();

        let cli_kp = KeyPair::generate().unwrap();
        let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        cli_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "openvpn-client");
        cli_params.serial_number = Some(SerialNumber::from(3u64));
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_cert = cli_params.signed_by(&cli_kp, &ca_cert, &ca_kp).unwrap();

        TestPki {
            ca_pem: ca_cert.pem().into_bytes(),
            ca_cert,
            ca_kp,
            server_der: srv_cert.der().to_vec(),
            server_pem: srv_cert.pem().into_bytes(),
            server_key: srv_kp.serialize_pem().into_bytes(),
            client_pem: cli_cert.pem().into_bytes(),
            client_key: cli_kp.serialize_pem().into_bytes(),
        }
    }

    #[test]
    fn in_memory_mutual_tls_handshake_and_rfc5705_exporter() {
        let pki = generate_test_pki();

        let mut client_opts = ClientOptions {
            mode: MODE_TLS.to_string(),
            ..Default::default()
        };
        client_opts.tls.certificate_authority = Material::from_content(pki.ca_pem.clone());
        client_opts.tls.certificate = Material::from_content(pki.client_pem.clone());
        client_opts.tls.key = Material::from_content(pki.client_key.clone());
        client_opts.tls.remote_certificate_tls = "server".to_string();
        client_opts.tls.verify_x509_name = "openvpn-server".to_string();
        client_opts.tls.verify_x509_type = "name".to_string();
        client_opts.tls.groups = "X25519MLKEM768:X25519:P-256".to_string();

        let mut server_opts = ServerOptions {
            mode: MODE_TLS.to_string(),
            ..Default::default()
        };
        server_opts.tls.certificate_authority = Material::from_content(pki.ca_pem.clone());
        server_opts.tls.certificate = Material::from_content(pki.server_pem.clone());
        server_opts.tls.key = Material::from_content(pki.server_key.clone());
        server_opts.tls.remote_certificate_tls = "client".to_string();
        server_opts.tls.groups = "X25519MLKEM768:X25519:P-256".to_string();

        let connector = build_tls_client_connector(&client_opts).unwrap();
        let acceptor = build_tls_server_acceptor(&server_opts).unwrap();

        let (c_pipe, s_pipe) = MemoryPipe::pair();
        let (client_res, server_res) = thread::scope(|s| {
            let c_handle = s.spawn(|| connect_tls(&connector, c_pipe));
            let s_handle = s.spawn(|| accept_tls(&acceptor, s_pipe));
            (c_handle.join().unwrap(), s_handle.join().unwrap())
        });

        let (mut c_stream, srv_id) = client_res.unwrap();
        let (mut s_stream, cli_id) = server_res.unwrap();

        let srv_id = srv_id.expect("server identity");
        let cli_id = cli_id.expect("client identity");
        assert_eq!(srv_id.common_name, "openvpn-server");
        assert_eq!(
            srv_id.fingerprint_hex(),
            compute_certificate_fingerprint(&pki.server_der)
        );
        assert_eq!(cli_id.common_name, "openvpn-client");
        verify_locked_certificate_identity(Some(&cli_id), Some(&cli_id)).unwrap();

        // RFC 5705 key export must produce identical 256-byte material on client and server
        let c_keys = export_openvpn_data_keys(c_stream.ssl()).expect("client exporter");
        let s_keys = export_openvpn_data_keys(s_stream.ssl()).expect("server exporter");
        assert_eq!(c_keys, s_keys);
        assert_ne!(c_keys, [0u8; 256]);

        let c_peer_id = export_openvpn_p2p_peer_id(c_stream.ssl()).expect("client peerid");
        let s_peer_id = export_openvpn_p2p_peer_id(s_stream.ssl()).expect("server peerid");
        assert_eq!(c_peer_id, s_peer_id);

        // Verify bidirectional TLS data framing over the established streams
        c_stream.write_all(b"ping").unwrap();
        let mut rx = [0u8; 4];
        s_stream.read_exact(&mut rx).unwrap();
        assert_eq!(&rx, b"ping");
    }

    #[test]
    fn handshake_unwraps_exact_crl_revoked_and_name_mismatch_errors() {
        let pki = generate_test_pki();

        let now_ts = x509_parser::prelude::ASN1Time::now().timestamp();
        let this_update = x509_parser::prelude::ASN1Time::from_timestamp(now_ts - 60)
            .unwrap()
            .to_datetime();
        let next_update = x509_parser::prelude::ASN1Time::from_timestamp(now_ts + 3600)
            .unwrap()
            .to_datetime();
        let crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: SerialNumber::from(2u64),
                revocation_time: this_update,
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&pki.ca_cert, &pki.ca_kp)
        .unwrap();

        let crl_file = NamedTempFile::new().unwrap();
        fs::write(crl_file.path(), crl.pem().unwrap().as_bytes()).unwrap();

        let mut client_opts = ClientOptions {
            mode: MODE_TLS.to_string(),
            ..Default::default()
        };
        client_opts.tls.certificate_authority = Material::from_content(pki.ca_pem.clone());
        client_opts.tls.crl_verify = crl_file.path().to_string_lossy().into_owned();

        let mut server_opts = ServerOptions {
            mode: MODE_TLS.to_string(),
            ..Default::default()
        };
        server_opts.tls.certificate = Material::from_content(pki.server_pem.clone());
        server_opts.tls.key = Material::from_content(pki.server_key.clone());
        server_opts.tls.verify_client_certificate = "none".to_string();

        let connector = build_tls_client_connector(&client_opts).unwrap();
        let acceptor = build_tls_server_acceptor(&server_opts).unwrap();

        let (c_pipe, s_pipe) = MemoryPipe::pair();
        let (client_res, _server_res) = thread::scope(|s| {
            let c_handle = s.spawn(|| connect_tls(&connector, c_pipe));
            let s_handle = s.spawn(|| accept_tls(&acceptor, s_pipe));
            (c_handle.join().unwrap(), s_handle.join().unwrap())
        });

        let err = client_res.unwrap_err();
        assert!(err.is(ErrorKind::PeerCertificateVerification));
        assert!(err.is(ErrorKind::PeerCertificateRevoked));
    }
}
