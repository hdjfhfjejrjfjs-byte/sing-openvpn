use std::fs;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use digest::Digest;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::signature::Verifier as _;
use rsa::traits::{PublicKeyParts as _, SignatureScheme as _};
use rsa::{BigUint, Pkcs1v15Sign, Pss, RsaPublicKey};
use subtle::ConstantTimeEq;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{ASN1Time, FromDer};
use x509_parser::public_key::PublicKey;
use x509_parser::revocation_list::CertificateRevocationList;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

use crate::error::{Error, ErrorKind, Result};
use crate::options::Material;
use crate::tls_pki::purpose::{
    CLIENT_AUTH_OID, CertificatePurpose, EXTENDED_KEY_USAGE_EXTENSION_OID, KEY_USAGE_EXTENSION_OID,
    NETSCAPE_CERT_TYPE_EXTENSION_OID, OPENSSL_KEY_USAGE_CRL_SIGN, OPENSSL_KEY_USAGE_KEY_CERT_SIGN,
    SERVER_AUTH_OID, check_certificate_purpose, decode_der_oid_string,
    filter_chains_by_certificate_purpose, parse_der_oid_sequence,
    read_certificate_usage_extensions, read_der_tlv, read_openssl_bit_string,
};
use crate::tls_pki::subject::{extract_common_name_optional, verify_x509_name};

const BASIC_CONSTRAINTS_OID: &str = "2.5.29.19";
const SUBJECT_KEY_IDENTIFIER_OID: &str = "2.5.29.14";
const SUBJECT_ALT_NAME_OID: &str = "2.5.29.17";
const CERTIFICATE_POLICIES_OID: &str = "2.5.29.32";
const AUTHORITY_KEY_IDENTIFIER_OID: &str = "2.5.29.35";

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_MD2_WITH_RSA: &str = "1.2.840.113549.1.1.2";
const OID_MD5_WITH_RSA: &str = "1.2.840.113549.1.1.4";
const OID_SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
const OID_SHA1_WITH_RSA_OIW: &str = "1.3.14.3.2.29";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_SHA224_WITH_RSA: &str = "1.2.840.113549.1.1.14";

const OID_DSA_WITH_SHA1: &str = "1.2.840.10040.4.3";

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
const OID_CURVE_P384: &str = "1.3.132.0.34";
const OID_CURVE_P521: &str = "1.3.132.0.35";

const OID_ECDSA_WITH_SHA1: &str = "1.2.840.10045.4.1";
const OID_ECDSA_WITH_SHA224: &str = "1.2.840.10045.4.3.1";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";

const OID_ED25519: &str = "1.3.101.112";

const OID_HASH_SHA1: &str = "1.3.14.3.2.26";
const OID_HASH_SHA224: &str = "2.16.840.1.101.3.4.2.4";
const OID_HASH_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_HASH_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_HASH_SHA512: &str = "2.16.840.1.101.3.4.2.3";

const DER_OID_MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
const DER_OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const DER_OID_SHA224: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04];
const DER_OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const DER_OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const DER_OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

const MAX_CHAIN_DEPTH: usize = 16;

/// Trusted root CA certificate pool (`tls_config.go:certificatePool`).
#[derive(Debug, Clone, Default)]
pub struct CertificatePool {
    der_certificates: Vec<Vec<u8>>,
}

impl CertificatePool {
    /// Parses one or more `CERTIFICATE` PEM blocks into a trusted CA pool.
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self> {
        let mut der_certificates = Vec::new();
        for (label, block_bytes) in decode_pem_blocks(pem_bytes) {
            if label != "CERTIFICATE" {
                continue;
            }
            let mut rem = block_bytes.as_slice();
            if rem.is_empty() {
                return Err(Error::msg("invalid certificate authority bundle"));
            }
            while !rem.is_empty() {
                let (next_rem, _cert) = X509Certificate::from_der(rem)
                    .map_err(|err| Error::msg(format!("invalid CA certificate DER: {err}")))?;
                let consumed = rem.len() - next_rem.len();
                der_certificates.push(rem[..consumed].to_vec());
                rem = next_rem;
            }
        }
        if der_certificates.is_empty() {
            return Err(Error::msg("invalid certificate authority bundle"));
        }
        Ok(Self { der_certificates })
    }

    pub fn from_der_certificates(der_certificates: Vec<Vec<u8>>) -> Result<Self> {
        if der_certificates.is_empty() {
            return Err(Error::msg("invalid certificate authority bundle"));
        }
        for der in &der_certificates {
            parse_single_x509_der(der)?;
        }
        Ok(Self { der_certificates })
    }

    pub fn der_certificates(&self) -> &[Vec<u8>] {
        &self.der_certificates
    }

    pub fn is_empty(&self) -> bool {
        self.der_certificates.is_empty()
    }
}

pub fn load_cert_pool(certificate_authority: &Material) -> Result<Option<CertificatePool>> {
    let Some(bytes) = certificate_authority.load()? else {
        return Ok(None);
    };
    CertificatePool::from_pem(&bytes).map(Some)
}

pub fn require_ca_or_peer_fingerprint(
    roots: Option<&CertificatePool>,
    peer_fingerprints: &[String],
) -> Result<()> {
    if roots.is_some() || !peer_fingerprints.is_empty() {
        return Ok(());
    }
    Err(Error::sentinel(ErrorKind::MissingCAOrPeerFingerprint))
}

/// Canonical `--tls-cert-profile` parser (`tls_config.go:parseTLSCertProfile`).
pub fn parse_tls_cert_profile(profile: &str) -> Result<String> {
    match profile {
        "" => Ok("legacy".to_string()),
        "legacy" | "preferred" | "insecure" | "suiteb" => Ok(profile.to_string()),
        _ => Err(Error::msg(format!(
            "unknown tls-cert-profile value: {profile}"
        ))),
    }
}

/// Verified peer certificate identity locked across TLS renegotiations (`server_identity.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedCertificateIdentity {
    pub common_name: String,
    pub fingerprint_sha256: [u8; 32],
    pub chain_hashes: Vec<[u8; 32]>,
    pub raw_subject: Vec<u8>,
}

impl LockedCertificateIdentity {
    pub fn from_der_certificate(leaf_der: &[u8]) -> Result<Self> {
        let cert = parse_single_x509_der(leaf_der)?;
        let raw_subject = cert.subject().as_raw().to_vec();
        let common_name = extract_common_name_optional(&raw_subject)?.unwrap_or_default();
        let fingerprint_sha256: [u8; 32] = sha2::Sha256::digest(leaf_der).into();
        Ok(Self {
            common_name,
            fingerprint_sha256,
            chain_hashes: vec![fingerprint_sha256],
            raw_subject,
        })
    }

    pub fn from_der_chain<B: AsRef<[u8]>>(raw_certificates: &[B]) -> Result<Option<Self>> {
        let Some(first) = raw_certificates.first() else {
            return Ok(None);
        };
        let mut identity = Self::from_der_certificate(first.as_ref())?;
        identity.chain_hashes = raw_certificates
            .iter()
            .map(|der| sha2::Sha256::digest(der.as_ref()).into())
            .collect();
        Ok(Some(identity))
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint_sha256)
    }

    pub fn identity_key(&self) -> String {
        if !self.common_name.is_empty() {
            format!("x509-cn:{}", self.common_name)
        } else {
            format!("x509-sha256:{}", self.fingerprint_hex())
        }
    }
}

/// Enforces OpenVPN renegotiation certificate lock (`server_identity.go:verifyLockedCertificateIdentity`).
pub fn verify_locked_certificate_identity(
    locked: Option<&LockedCertificateIdentity>,
    current: Option<&LockedCertificateIdentity>,
) -> Result<()> {
    let equal = match (locked, current) {
        (None, None) => true,
        (Some(l), Some(c)) => {
            l.common_name == c.common_name
                && bool::from(l.fingerprint_sha256.ct_eq(&c.fingerprint_sha256))
                && l.chain_hashes.len() == c.chain_hashes.len()
                && l.chain_hashes
                    .iter()
                    .zip(&c.chain_hashes)
                    .all(|(lh, ch)| bool::from(lh.ct_eq(ch)))
                && l.raw_subject == c.raw_subject
        }
        _ => false,
    };
    if !equal {
        return Err(Error::extend(
            ErrorKind::PeerCertificateVerification,
            "client certificate identity changed during renegotiation",
        ));
    }
    Ok(())
}

/// Configuration for `PeerCertificateVerifier` (`peer_certificate_verifier.go`).
#[derive(Debug, Clone)]
pub struct PeerCertificateVerifierOptions {
    pub roots: Option<CertificatePool>,
    pub purpose: CertificatePurpose,
    pub verify_name: String,
    pub verify_name_type: String,
    pub peer_fingerprints: Vec<String>,
    pub crl_path: String,
    pub required_key_usage: Vec<u32>,
    pub require_key_usage_extension: bool,
    pub required_extended_usage: Vec<String>,
    pub ns_certificate_type: String,
    pub certificate_profile: String,
}

impl Default for PeerCertificateVerifierOptions {
    fn default() -> Self {
        Self {
            roots: None,
            purpose: CertificatePurpose::SSLServer,
            verify_name: String::new(),
            verify_name_type: String::new(),
            peer_fingerprints: Vec::new(),
            crl_path: String::new(),
            required_key_usage: Vec::new(),
            require_key_usage_extension: false,
            required_extended_usage: Vec::new(),
            ns_certificate_type: String::new(),
            certificate_profile: "legacy".to_string(),
        }
    }
}

/// Pure-Rust X.509 / CRL / fingerprint peer certificate verifier (`peer_certificate_verifier.go`).
#[derive(Debug, Clone)]
pub struct PeerCertificateVerifier {
    options: PeerCertificateVerifierOptions,
}

impl PeerCertificateVerifier {
    pub fn new(options: PeerCertificateVerifierOptions) -> Self {
        Self { options }
    }

    pub fn options(&self) -> &PeerCertificateVerifierOptions {
        &self.options
    }

    pub fn verify<B: AsRef<[u8]>>(&self, raw_certificates: &[B]) -> Result<()> {
        self.verify_at(raw_certificates, ASN1Time::now())
    }

    pub fn verify_and_extract_identity<B: AsRef<[u8]>>(
        &self,
        raw_certificates: &[B],
    ) -> Result<LockedCertificateIdentity> {
        self.verify(raw_certificates)?;
        LockedCertificateIdentity::from_der_certificate(raw_certificates[0].as_ref())
    }

    pub fn verify_at<B: AsRef<[u8]>>(&self, raw_certificates: &[B], now: ASN1Time) -> Result<()> {
        if raw_certificates.is_empty() {
            return Err(Error::msg("missing peer certificate"));
        }
        let mut peer_certificates = Vec::with_capacity(raw_certificates.len());
        for raw_cert in raw_certificates {
            peer_certificates.push(parse_single_x509_der(raw_cert.as_ref())?);
        }
        let leaf_der = raw_certificates[0].as_ref();

        // Upstream loads no trust store when `--peer-fingerprint` replaces `--ca`, and
        // `verify_callback` then answers every `X509_verify_cert` error with success,
        // leaving only what `verify_cert` reads off the peer certificate itself.
        if self.options.roots.is_none() && !self.options.peer_fingerprints.is_empty() {
            return self.verify_peer_certificate(&peer_certificates[0], leaf_der);
        }

        let roots = self
            .options
            .roots
            .as_ref()
            .ok_or_else(|| Error::sentinel(ErrorKind::MissingCAOrPeerFingerprint))?;

        let verified_chain_ders = self.verify_certificate_chain(raw_certificates, roots, now)?;
        let mut verified_chain = Vec::with_capacity(verified_chain_ders.len());
        for der in &verified_chain_ders {
            verified_chain.push(parse_single_x509_der(der)?);
        }

        enforce_certificate_profile(&verified_chain, &self.options.certificate_profile)?;
        self.verify_peer_certificate(&peer_certificates[0], leaf_der)?;
        verify_against_crl_at(&verified_chain, &self.options.crl_path, now)
    }

    fn verify_certificate_chain<'a, B: AsRef<[u8]>>(
        &self,
        raw_certificates: &'a [B],
        roots: &'a CertificatePool,
        now: ASN1Time,
    ) -> Result<Vec<&'a [u8]>> {
        let candidate_chains = build_verified_chains(raw_certificates, roots, now)?;
        let purpose_filtered =
            filter_chains_by_certificate_purpose(candidate_chains, self.options.purpose, |der| {
                parse_single_x509_der(der)
            })?;
        Ok(purpose_filtered.into_iter().next().expect("non-empty"))
    }

    fn verify_peer_certificate(
        &self,
        peer_certificate: &X509Certificate<'_>,
        leaf_der: &[u8],
    ) -> Result<()> {
        verify_x509_name(
            peer_certificate.subject().as_raw(),
            &self.options.verify_name,
            &self.options.verify_name_type,
        )?;
        verify_peer_fingerprint(leaf_der, &self.options.peer_fingerprints)?;
        verify_required_key_usage(peer_certificate, &self.options.required_key_usage)?;
        if self.options.require_key_usage_extension {
            verify_key_usage_extension_present(peer_certificate)?;
        }
        verify_required_extended_key_usage(
            peer_certificate,
            &self.options.required_extended_usage,
        )?;
        verify_ns_cert_type(peer_certificate, &self.options.ns_certificate_type)
    }
}

// --- Chain Building & Signature Verification ---

fn build_verified_chains<'a, B: AsRef<[u8]>>(
    raw_certificates: &'a [B],
    roots: &'a CertificatePool,
    now: ASN1Time,
) -> Result<Vec<Vec<&'a [u8]>>> {
    let leaf_der = raw_certificates[0].as_ref();
    let leaf = parse_single_x509_der(leaf_der)?;
    check_certificate_structure_and_validity(&leaf, now)?;

    let mut intermediates: Vec<(&'a [u8], X509Certificate<'a>)> =
        Vec::with_capacity(raw_certificates.len().saturating_sub(1));
    for raw in &raw_certificates[1..] {
        let der = raw.as_ref();
        let parsed = parse_single_x509_der(der)?;
        intermediates.push((der, parsed));
    }

    let mut root_entries: Vec<(&'a [u8], X509Certificate<'a>)> =
        Vec::with_capacity(roots.der_certificates.len());
    for root_vec in &roots.der_certificates {
        let der = root_vec.as_slice();
        let parsed = parse_single_x509_der(der)?;
        root_entries.push((der, parsed));
    }

    let mut verified_chains: Vec<Vec<&'a [u8]>> = Vec::new();
    let mut last_error: Option<Error> = None;

    // Direct trust-anchor match when the leaf itself is explicitly in `roots`.
    if root_entries.iter().any(|(r_der, _)| *r_der == leaf_der) {
        verified_chains.push(vec![leaf_der]);
    }

    let mut current_chain: Vec<(&'a [u8], X509Certificate<'a>)> = vec![(leaf_der, leaf)];
    dfs_build_chains(
        &mut current_chain,
        &intermediates,
        &root_entries,
        now,
        &mut verified_chains,
        &mut last_error,
    );

    if verified_chains.is_empty() {
        return Err(
            last_error.unwrap_or_else(|| Error::msg("certificate signed by unknown authority"))
        );
    }
    Ok(verified_chains)
}

fn dfs_build_chains<'a>(
    chain: &mut Vec<(&'a [u8], X509Certificate<'a>)>,
    intermediates: &[(&'a [u8], X509Certificate<'a>)],
    roots: &[(&'a [u8], X509Certificate<'a>)],
    now: ASN1Time,
    verified_chains: &mut Vec<Vec<&'a [u8]>>,
    last_error: &mut Option<Error>,
) {
    if chain.len() > MAX_CHAIN_DEPTH {
        return;
    }
    let (child_der, child_cert) = chain[chain.len() - 1].clone();
    let child_issuer = child_cert.issuer().as_raw();

    // 1. Try completing chain against trusted roots.
    for (root_der, root_cert) in roots {
        if *root_der == child_der {
            continue;
        }
        if root_cert.subject().as_raw() != child_issuer {
            continue;
        }
        if !aki_matches_ski(&child_cert, root_cert) {
            continue;
        }
        if let Err(err) = validate_issuer_and_signature(chain, root_cert, true, now) {
            *last_error = Some(err);
            continue;
        }
        let mut completed: Vec<&'a [u8]> = chain.iter().map(|(d, _)| *d).collect();
        completed.push(*root_der);
        verified_chains.push(completed);
    }

    // 2. Try extending chain via untrusted intermediates.
    for (inter_der, inter_cert) in intermediates {
        if chain.iter().any(|(d, _)| *d == *inter_der) {
            continue;
        }
        if roots.iter().any(|(r_der, _)| *r_der == *inter_der) {
            continue;
        }
        if inter_cert.subject().as_raw() != child_issuer {
            continue;
        }
        if !aki_matches_ski(&child_cert, inter_cert) {
            continue;
        }
        if let Err(err) = validate_issuer_and_signature(chain, inter_cert, false, now) {
            *last_error = Some(err);
            continue;
        }
        chain.push((*inter_der, inter_cert.clone()));
        dfs_build_chains(
            chain,
            intermediates,
            roots,
            now,
            verified_chains,
            last_error,
        );
        chain.pop();
    }
}

fn validate_issuer_and_signature(
    chain_so_far: &[(&[u8], X509Certificate<'_>)],
    issuer_cert: &X509Certificate<'_>,
    is_root_anchor: bool,
    now: ASN1Time,
) -> Result<()> {
    check_certificate_structure_and_validity(issuer_cert, now)?;

    // BasicConstraints check on issuer:
    // Intermediates MUST carry BasicConstraints CA:TRUE.
    // Root trust anchors may omit BasicConstraints (X.509 v1/v3 roots without BC),
    // but if BasicConstraints is present on a root, CA MUST be TRUE.
    let bc = issuer_cert
        .basic_constraints()
        .map_err(|_| Error::msg("invalid basicConstraints extension on issuer"))?;
    match bc {
        Some(ext) => {
            if !ext.value.ca {
                return Err(Error::msg("issuer certificate is not a CA"));
            }
            if let Some(max_path_len) = ext.value.path_len_constraint {
                let non_self_issued_intermediates = chain_so_far
                    .iter()
                    .skip(1)
                    .filter(|(_, cert)| cert.subject().as_raw() != cert.issuer().as_raw())
                    .count();
                if non_self_issued_intermediates > max_path_len as usize {
                    return Err(Error::msg("CA path length constraint exceeded"));
                }
            }
        }
        None => {
            if !is_root_anchor {
                return Err(Error::msg(
                    "intermediate certificate missing basicConstraints CA:TRUE",
                ));
            }
        }
    }

    // KeyUsage check on issuer: if keyUsage is present, keyCertSign MUST be set.
    let usage = read_certificate_usage_extensions(issuer_cert)?;
    if usage.key_usage_present && (usage.key_usage & OPENSSL_KEY_USAGE_KEY_CERT_SIGN) == 0 {
        return Err(Error::msg(
            "issuer certificate keyUsage does not permit certificate signing",
        ));
    }

    let (_, child_cert) = &chain_so_far[chain_so_far.len() - 1];
    verify_x509_certificate_signature(child_cert, issuer_cert)
}

fn check_certificate_structure_and_validity(
    cert: &X509Certificate<'_>,
    now: ASN1Time,
) -> Result<()> {
    if cert.tbs_certificate.signature != cert.signature_algorithm {
        return Err(Error::msg(
            "certificate inner and outer signature algorithms do not match",
        ));
    }
    if now < cert.validity().not_before {
        return Err(Error::msg("certificate is not yet valid"));
    }
    if now > cert.validity().not_after {
        return Err(Error::msg("certificate has expired"));
    }
    for ext in cert.extensions() {
        if !ext.critical {
            continue;
        }
        let oid = ext.oid.to_id_string();
        let handled = matches!(
            oid.as_str(),
            KEY_USAGE_EXTENSION_OID
                | BASIC_CONSTRAINTS_OID
                | EXTENDED_KEY_USAGE_EXTENSION_OID
                | SUBJECT_ALT_NAME_OID
                | SUBJECT_KEY_IDENTIFIER_OID
                | AUTHORITY_KEY_IDENTIFIER_OID
                | NETSCAPE_CERT_TYPE_EXTENSION_OID
                | CERTIFICATE_POLICIES_OID
        );
        if !handled {
            return Err(Error::msg(format!(
                "unhandled critical certificate extension: {oid}"
            )));
        }
    }
    Ok(())
}

fn aki_matches_ski(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    let mut child_aki_id: Option<&[u8]> = None;
    for ext in child.extensions() {
        if let ParsedExtension::AuthorityKeyIdentifier(aki) = ext.parsed_extension()
            && let Some(ref key_id) = aki.key_identifier
        {
            child_aki_id = Some(key_id.0);
            break;
        }
    }
    let Some(aki_bytes) = child_aki_id else {
        return true;
    };
    for ext in issuer.extensions() {
        if let ParsedExtension::SubjectKeyIdentifier(ski) = ext.parsed_extension() {
            return ski.0 == aki_bytes;
        }
    }
    true
}

/// Verifies `child` certificate's cryptographic signature using `issuer`'s SubjectPublicKeyInfo.
pub fn verify_x509_certificate_signature(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    if child.signature_value.unused_bits != 0 {
        return Err(Error::msg(
            "certificate signature BIT STRING has nonzero unused bits",
        ));
    }
    verify_signature_bytes(
        issuer.public_key(),
        &child.signature_algorithm,
        &child.signature_value.data,
        child.tbs_certificate.as_ref(),
    )
}

/// Verifies `crl`'s cryptographic signature using `issuer`'s SubjectPublicKeyInfo.
pub fn verify_x509_crl_signature(
    crl: &CertificateRevocationList<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    if crl.tbs_cert_list.signature != crl.signature_algorithm {
        return Err(Error::msg(
            "CRL inner and outer signature algorithms do not match",
        ));
    }
    if crl.signature_value.unused_bits != 0 {
        return Err(Error::msg(
            "CRL signature BIT STRING has nonzero unused bits",
        ));
    }
    verify_signature_bytes(
        issuer.public_key(),
        &crl.signature_algorithm,
        &crl.signature_value.data,
        crl.tbs_cert_list.as_ref(),
    )
}

fn verify_signature_bytes(
    spki: &SubjectPublicKeyInfo<'_>,
    sig_alg: &AlgorithmIdentifier<'_>,
    signature: &[u8],
    tbs_bytes: &[u8],
) -> Result<()> {
    let alg_oid = sig_alg.algorithm.to_id_string();
    match alg_oid.as_str() {
        OID_MD5_WITH_RSA => {
            let digest = md5::Md5::digest(tbs_bytes);
            verify_rsa_pkcs1v15(spki, DER_OID_MD5, &digest, signature)
        }
        OID_SHA1_WITH_RSA | OID_SHA1_WITH_RSA_OIW => {
            let digest = sha1::Sha1::digest(tbs_bytes);
            verify_rsa_pkcs1v15(spki, DER_OID_SHA1, &digest, signature)
        }
        OID_SHA224_WITH_RSA => {
            let digest = sha2::Sha224::digest(tbs_bytes);
            verify_rsa_pkcs1v15(spki, DER_OID_SHA224, &digest, signature)
        }
        OID_SHA256_WITH_RSA => {
            let digest = sha2::Sha256::digest(tbs_bytes);
            verify_rsa_pkcs1v15(spki, DER_OID_SHA256, &digest, signature)
        }
        OID_SHA384_WITH_RSA => {
            let digest = sha2::Sha384::digest(tbs_bytes);
            verify_rsa_pkcs1v15(spki, DER_OID_SHA384, &digest, signature)
        }
        OID_SHA512_WITH_RSA => {
            let digest = sha2::Sha512::digest(tbs_bytes);
            verify_rsa_pkcs1v15(spki, DER_OID_SHA512, &digest, signature)
        }
        OID_RSASSA_PSS => verify_rsa_pss(spki, sig_alg, tbs_bytes, signature),
        OID_ECDSA_WITH_SHA1 => {
            let digest = sha1::Sha1::digest(tbs_bytes);
            verify_ecdsa_prehash(spki, &digest, signature)
        }
        OID_ECDSA_WITH_SHA224 => {
            let digest = sha2::Sha224::digest(tbs_bytes);
            verify_ecdsa_prehash(spki, &digest, signature)
        }
        OID_ECDSA_WITH_SHA256 => {
            let digest = sha2::Sha256::digest(tbs_bytes);
            verify_ecdsa_prehash(spki, &digest, signature)
        }
        OID_ECDSA_WITH_SHA384 => {
            let digest = sha2::Sha384::digest(tbs_bytes);
            verify_ecdsa_prehash(spki, &digest, signature)
        }
        OID_ECDSA_WITH_SHA512 => {
            let digest = sha2::Sha512::digest(tbs_bytes);
            verify_ecdsa_prehash(spki, &digest, signature)
        }
        OID_ED25519 => verify_ed25519(spki, sig_alg, tbs_bytes, signature),
        _ => Err(Error::msg(format!(
            "unsupported X.509 signature algorithm OID: {alg_oid}"
        ))),
    }
}

fn parse_rsa_public_key_unchecked(spki: &SubjectPublicKeyInfo<'_>) -> Result<RsaPublicKey> {
    let spki_oid = spki.algorithm.algorithm.to_id_string();
    if spki_oid != OID_RSA_ENCRYPTION && spki_oid != OID_RSASSA_PSS {
        return Err(Error::msg("issuer public key is not RSA"));
    }
    if spki.subject_public_key.unused_bits != 0 {
        return Err(Error::msg(
            "RSA SubjectPublicKeyInfo BIT STRING has nonzero unused bits",
        ));
    }
    let pk = spki
        .parsed()
        .map_err(|_| Error::msg("invalid RSA SubjectPublicKeyInfo"))?;
    let PublicKey::RSA(rsa_pk) = pk else {
        return Err(Error::msg("issuer public key is not RSA"));
    };
    let n = BigUint::from_bytes_be(rsa_pk.modulus);
    let e = BigUint::from_bytes_be(rsa_pk.exponent);
    if n.bits() < 512
        || e < BigUint::from(3u32)
        || e >= n
        || e.bits() > 64
        || (n.to_bytes_le().first().copied().unwrap_or(0) & 1) == 0
        || (e.to_bytes_le().first().copied().unwrap_or(0) & 1) == 0
    {
        return Err(Error::msg("invalid RSA public key parameters"));
    }
    Ok(RsaPublicKey::new_unchecked(n, e))
}

fn build_pkcs1v15_digest_info_prefix(
    oid_bytes: &[u8],
    digest_len: usize,
    with_null: bool,
) -> Box<[u8]> {
    let oid_len = oid_bytes.len() as u8;
    let d_len = digest_len as u8;
    let mut prefix = Vec::with_capacity(oid_bytes.len() + 10);
    if with_null {
        prefix.extend_from_slice(&[0x30, oid_len + 8 + d_len, 0x30, oid_len + 4, 0x06, oid_len]);
        prefix.extend_from_slice(oid_bytes);
        prefix.extend_from_slice(&[0x05, 0x00, 0x04, d_len]);
    } else {
        prefix.extend_from_slice(&[0x30, oid_len + 6 + d_len, 0x30, oid_len + 2, 0x06, oid_len]);
        prefix.extend_from_slice(oid_bytes);
        prefix.extend_from_slice(&[0x04, d_len]);
    }
    prefix.into_boxed_slice()
}

fn verify_rsa_pkcs1v15(
    spki: &SubjectPublicKeyInfo<'_>,
    oid_bytes: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Result<()> {
    let rsa_pub = parse_rsa_public_key_unchecked(spki)?;
    let scheme_with_null = Pkcs1v15Sign {
        hash_len: Some(digest.len()),
        prefix: build_pkcs1v15_digest_info_prefix(oid_bytes, digest.len(), true),
    };
    if scheme_with_null.verify(&rsa_pub, digest, signature).is_ok() {
        return Ok(());
    }
    let scheme_without_null = Pkcs1v15Sign {
        hash_len: Some(digest.len()),
        prefix: build_pkcs1v15_digest_info_prefix(oid_bytes, digest.len(), false),
    };
    scheme_without_null
        .verify(&rsa_pub, digest, signature)
        .map_err(|_| Error::msg("RSA PKCS#1 v1.5 signature verification failed"))
}

struct RsaPssParamsParsed {
    hash_oid: String,
    salt_len: usize,
}

fn parse_rsa_pss_params(sig_alg: &AlgorithmIdentifier<'_>) -> Result<RsaPssParamsParsed> {
    let mut hash_oid = OID_HASH_SHA1.to_string();
    let mut mgf1_hash_oid = OID_HASH_SHA1.to_string();
    let mut salt_len: usize = 20;
    let mut trailer_field: u32 = 1;

    if let Some(params_any) = sig_alg.parameters() {
        if params_any.tag().0 != 16 {
            return Err(Error::msg("invalid RSASSA-PSS parameters ASN.1 tag"));
        }
        let mut rem = params_any.data;
        while !rem.is_empty() {
            let (tag, content, next_rem) = read_der_tlv(rem)
                .ok_or_else(|| Error::msg("malformed RSASSA-PSS parameter field"))?;
            rem = next_rem;
            match tag {
                // [0] EXPLICIT HashAlgorithm
                0xa0 => {
                    hash_oid = parse_algorithm_oid_from_der(content)?;
                }
                // [1] EXPLICIT MaskGenAlgorithm
                0xa1 => {
                    let (mgf_seq_tag, mgf_seq_body, mgf_trailing) = read_der_tlv(content)
                        .ok_or_else(|| Error::msg("malformed RSASSA-PSS maskGenAlgorithm"))?;
                    if mgf_seq_tag != 0x30 || !mgf_trailing.is_empty() {
                        return Err(Error::msg("malformed RSASSA-PSS maskGenAlgorithm"));
                    }
                    let (mgf_oid_tag, mgf_oid_bytes, mgf_params) = read_der_tlv(mgf_seq_body)
                        .ok_or_else(|| Error::msg("malformed RSASSA-PSS MGF OID"))?;
                    if mgf_oid_tag != 0x06 {
                        return Err(Error::msg("malformed RSASSA-PSS MGF OID tag"));
                    }
                    let mgf_oid = decode_der_oid_string(mgf_oid_bytes)
                        .ok_or_else(|| Error::msg("invalid RSASSA-PSS MGF OID"))?;
                    if mgf_oid != OID_MGF1 {
                        return Err(Error::msg("unsupported RSASSA-PSS MGF algorithm"));
                    }
                    mgf1_hash_oid = parse_algorithm_oid_from_der(mgf_params)?;
                }
                // [2] EXPLICIT INTEGER saltLength
                0xa2 => {
                    salt_len = parse_non_negative_der_usize(content)?;
                }
                // [3] EXPLICIT INTEGER trailerField
                0xa3 => {
                    trailer_field = parse_non_negative_der_usize(content)? as u32;
                }
                _ => return Err(Error::msg("unexpected tag in RSASSA-PSS parameters")),
            }
        }
    }

    if hash_oid != mgf1_hash_oid {
        return Err(Error::msg(
            "RSASSA-PSS hashAlgorithm and MGF1 hashAlgorithm mismatch",
        ));
    }
    if trailer_field != 1 {
        return Err(Error::msg("unsupported RSASSA-PSS trailerField"));
    }
    Ok(RsaPssParamsParsed { hash_oid, salt_len })
}

fn parse_algorithm_oid_from_der(der: &[u8]) -> Result<String> {
    let (seq_tag, seq_body, trailing) =
        read_der_tlv(der).ok_or_else(|| Error::msg("malformed AlgorithmIdentifier"))?;
    if seq_tag != 0x30 || !trailing.is_empty() {
        return Err(Error::msg("malformed AlgorithmIdentifier SEQUENCE"));
    }
    let (oid_tag, oid_bytes, _params) =
        read_der_tlv(seq_body).ok_or_else(|| Error::msg("malformed AlgorithmIdentifier OID"))?;
    if oid_tag != 0x06 {
        return Err(Error::msg("malformed AlgorithmIdentifier OID tag"));
    }
    decode_der_oid_string(oid_bytes).ok_or_else(|| Error::msg("invalid AlgorithmIdentifier OID"))
}

fn parse_non_negative_der_usize(der: &[u8]) -> Result<usize> {
    let (int_tag, int_bytes, trailing) =
        read_der_tlv(der).ok_or_else(|| Error::msg("malformed ASN.1 INTEGER"))?;
    if int_tag != 0x02 || !trailing.is_empty() || int_bytes.is_empty() || (int_bytes[0] & 0x80) != 0
    {
        return Err(Error::msg("invalid non-negative ASN.1 INTEGER"));
    }
    if int_bytes.len() > 1 && int_bytes[0] == 0 && (int_bytes[1] & 0x80) == 0 {
        return Err(Error::msg("non-minimal ASN.1 INTEGER"));
    }
    let mut val = 0usize;
    for &b in int_bytes {
        val = val
            .checked_shl(8)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or_else(|| Error::msg("ASN.1 INTEGER overflow"))?;
    }
    Ok(val)
}

fn verify_rsa_pss(
    spki: &SubjectPublicKeyInfo<'_>,
    sig_alg: &AlgorithmIdentifier<'_>,
    tbs_bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    let rsa_pub = parse_rsa_public_key_unchecked(spki)?;
    let params = parse_rsa_pss_params(sig_alg)?;
    let verify_res = match params.hash_oid.as_str() {
        OID_HASH_SHA1 => {
            let digest = sha1::Sha1::digest(tbs_bytes);
            Pss::new_with_salt::<sha1::Sha1>(params.salt_len).verify(&rsa_pub, &digest, signature)
        }
        OID_HASH_SHA224 => {
            let digest = sha2::Sha224::digest(tbs_bytes);
            Pss::new_with_salt::<sha2::Sha224>(params.salt_len).verify(&rsa_pub, &digest, signature)
        }
        OID_HASH_SHA256 => {
            let digest = sha2::Sha256::digest(tbs_bytes);
            Pss::new_with_salt::<sha2::Sha256>(params.salt_len).verify(&rsa_pub, &digest, signature)
        }
        OID_HASH_SHA384 => {
            let digest = sha2::Sha384::digest(tbs_bytes);
            Pss::new_with_salt::<sha2::Sha384>(params.salt_len).verify(&rsa_pub, &digest, signature)
        }
        OID_HASH_SHA512 => {
            let digest = sha2::Sha512::digest(tbs_bytes);
            Pss::new_with_salt::<sha2::Sha512>(params.salt_len).verify(&rsa_pub, &digest, signature)
        }
        other => {
            return Err(Error::msg(format!(
                "unsupported RSASSA-PSS digest OID: {other}"
            )));
        }
    };
    verify_res.map_err(|_| Error::msg("RSASSA-PSS signature verification failed"))
}

fn extract_ec_curve_oid(spki: &SubjectPublicKeyInfo<'_>) -> Result<String> {
    if spki.algorithm.algorithm.to_id_string() != OID_EC_PUBLIC_KEY {
        return Err(Error::msg("public key is not EC"));
    }
    let params = spki
        .algorithm
        .parameters()
        .ok_or_else(|| Error::msg("missing EC curve parameters"))?;
    if params.tag().0 != 6 {
        return Err(Error::msg("EC parameters must be a namedCurve OID"));
    }
    decode_der_oid_string(params.data).ok_or_else(|| Error::msg("invalid EC namedCurve OID"))
}

/// Normalizes an arbitrary hash digest slice to the curve scalar field size per FIPS 186-4 `bits2int`:
/// left-pads shorter digests (e.g. SHA-1 on P-384, SHA-256 on P-521) with zero bytes, and truncates
/// longer digests to leftmost `field_bits` bits (for P-256 = 32B, P-384 = 48B; P-521 = 66B exceeds SHA-512).
fn normalize_ecdsa_prehash(digest: &[u8], field_len: usize) -> Vec<u8> {
    if digest.len() == field_len {
        return digest.to_vec();
    }
    if digest.len() > field_len {
        return digest[..field_len].to_vec();
    }
    let mut padded = vec![0u8; field_len];
    padded[field_len - digest.len()..].copy_from_slice(digest);
    padded
}

fn verify_ecdsa_prehash(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: &[u8],
    signature_der: &[u8],
) -> Result<()> {
    if spki.subject_public_key.unused_bits != 0 {
        return Err(Error::msg(
            "EC SubjectPublicKeyInfo BIT STRING has nonzero unused bits",
        ));
    }
    let curve_oid = extract_ec_curve_oid(spki)?;
    let sec1_bytes = spki.subject_public_key.data.as_ref();
    match curve_oid.as_str() {
        OID_CURVE_P256 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1_bytes)
                .map_err(|_| Error::msg("invalid P-256 public key"))?;
            let sig = p256::ecdsa::Signature::from_der(signature_der)
                .map_err(|_| Error::msg("invalid P-256 ECDSA DER signature"))?;
            let prehash = normalize_ecdsa_prehash(digest, 32);
            vk.verify_prehash(&prehash, &sig)
                .map_err(|_| Error::msg("P-256 ECDSA signature verification failed"))
        }
        OID_CURVE_P384 => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1_bytes)
                .map_err(|_| Error::msg("invalid P-384 public key"))?;
            let sig = p384::ecdsa::Signature::from_der(signature_der)
                .map_err(|_| Error::msg("invalid P-384 ECDSA DER signature"))?;
            let prehash = normalize_ecdsa_prehash(digest, 48);
            vk.verify_prehash(&prehash, &sig)
                .map_err(|_| Error::msg("P-384 ECDSA signature verification failed"))
        }
        OID_CURVE_P521 => {
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(sec1_bytes)
                .map_err(|_| Error::msg("invalid P-521 public key"))?;
            let sig = p521::ecdsa::Signature::from_der(signature_der)
                .map_err(|_| Error::msg("invalid P-521 ECDSA DER signature"))?;
            let prehash = normalize_ecdsa_prehash(digest, 66);
            vk.verify_prehash(&prehash, &sig)
                .map_err(|_| Error::msg("P-521 ECDSA signature verification failed"))
        }
        other => Err(Error::msg(format!("unsupported EC curve OID: {other}"))),
    }
}

fn verify_ed25519(
    spki: &SubjectPublicKeyInfo<'_>,
    sig_alg: &AlgorithmIdentifier<'_>,
    tbs_bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519
        || spki.algorithm.parameters.is_some()
        || sig_alg.parameters.is_some()
        || spki.subject_public_key.unused_bits != 0
    {
        return Err(Error::msg("invalid Ed25519 SubjectPublicKeyInfo"));
    }
    let pk_bytes: &[u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| Error::msg("invalid Ed25519 public key length"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pk_bytes)
        .map_err(|_| Error::msg("invalid Ed25519 public key"))?;
    let sig = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| Error::msg("invalid Ed25519 signature length"))?;
    vk.verify(tbs_bytes, &sig)
        .map_err(|_| Error::msg("Ed25519 signature verification failed"))
}

// --- Certificate Profile Enforcement (`enforceCertificateProfile`) ---

pub fn enforce_certificate_profile(
    verified_chain: &[X509Certificate<'_>],
    profile: &str,
) -> Result<()> {
    let effective_profile = if profile.is_empty() {
        "legacy"
    } else {
        profile
    };
    for cert in verified_chain {
        enforce_certificate_profile_public_key(cert, effective_profile)?;
        enforce_certificate_profile_signature_algorithm(cert, effective_profile)?;
    }
    Ok(())
}

pub fn enforce_certificate_profile_der<B: AsRef<[u8]>>(
    raw_certificates: &[B],
    profile: &str,
) -> Result<()> {
    let mut parsed = Vec::with_capacity(raw_certificates.len());
    for raw in raw_certificates {
        parsed.push(parse_single_x509_der(raw.as_ref())?);
    }
    enforce_certificate_profile(&parsed, profile)
}

pub fn enforce_certificate_profile_pem(cert_pem: &[u8], profile: &str) -> Result<()> {
    let mut ders = Vec::new();
    for (label, bytes) in decode_pem_blocks(cert_pem) {
        if label == "CERTIFICATE" {
            ders.push(bytes);
        }
    }
    if ders.is_empty() {
        return Err(Error::msg("no CERTIFICATE block found in PEM"));
    }
    enforce_certificate_profile_der(&ders, profile)
}

fn enforce_certificate_profile_public_key(
    certificate: &X509Certificate<'_>,
    profile: &str,
) -> Result<()> {
    if profile == "insecure" {
        return Ok(());
    }
    let spki = certificate.public_key();
    if profile == "suiteb" {
        let curve_oid = extract_ec_curve_oid(spki)
            .map_err(|_| Error::msg("tls-cert-profile suiteb requires ECDSA certificates"))?;
        if curve_oid != OID_CURVE_P256 && curve_oid != OID_CURVE_P384 {
            return Err(Error::msg(
                "tls-cert-profile suiteb requires ECDSA P-256 or P-384",
            ));
        }
        return Ok(());
    }

    let spki_oid = spki.algorithm.algorithm.to_id_string();
    if spki_oid == OID_RSA_ENCRYPTION || spki_oid == OID_RSASSA_PSS {
        let rsa_pub = parse_rsa_public_key_unchecked(spki)?;
        let minimum_bits = if profile == "preferred" { 2048 } else { 1024 };
        if rsa_pub.n().bits() < minimum_bits {
            return Err(Error::msg(format!(
                "tls-cert-profile {profile} rejects RSA key smaller than {minimum_bits} bits"
            )));
        }
    }
    Ok(())
}

fn enforce_certificate_profile_signature_algorithm(
    certificate: &X509Certificate<'_>,
    profile: &str,
) -> Result<()> {
    if profile == "insecure" {
        return Ok(());
    }
    let sig_oid = certificate.signature_algorithm.algorithm.to_id_string();
    if profile == "suiteb" {
        if sig_oid != OID_ECDSA_WITH_SHA256 && sig_oid != OID_ECDSA_WITH_SHA384 {
            return Err(Error::msg(
                "tls-cert-profile suiteb requires ECDSA with SHA-256 or SHA-384",
            ));
        }
        return Ok(());
    }
    match sig_oid.as_str() {
        OID_MD2_WITH_RSA | OID_MD5_WITH_RSA => {
            return Err(Error::msg(format!(
                "tls-cert-profile {profile} rejects insecure signature algorithm"
            )));
        }
        OID_SHA1_WITH_RSA | OID_SHA1_WITH_RSA_OIW | OID_DSA_WITH_SHA1 | OID_ECDSA_WITH_SHA1 => {
            if profile == "preferred" {
                return Err(Error::msg(
                    "tls-cert-profile preferred rejects SHA-1 signature algorithm",
                ));
            }
        }
        OID_RSASSA_PSS if profile == "preferred" => {
            let pss = parse_rsa_pss_params(&certificate.signature_algorithm)?;
            if pss.hash_oid == OID_HASH_SHA1 {
                return Err(Error::msg(
                    "tls-cert-profile preferred rejects SHA-1 signature algorithm",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

// --- Leaf Key Usage / EKU / Netscape Cert Type / Fingerprint Checks ---

pub fn verify_required_key_usage(
    peer_certificate: &X509Certificate<'_>,
    required_key_usage: &[u32],
) -> Result<()> {
    if required_key_usage.is_empty() || required_key_usage[0] == 0 {
        return Ok(());
    }
    let Some(openssl_key_usage) = reconstruct_openssl_key_usage(peer_certificate)? else {
        return Err(Error::sentinel(ErrorKind::PeerCertificateKeyUsage));
    };
    for &candidate in required_key_usage {
        if candidate != 0 && (openssl_key_usage & candidate) == candidate {
            return Ok(());
        }
    }
    Err(Error::sentinel(ErrorKind::PeerCertificateKeyUsage))
}

pub fn reconstruct_openssl_key_usage(
    peer_certificate: &X509Certificate<'_>,
) -> Result<Option<u32>> {
    for ext in peer_certificate.extensions() {
        let oid = ext.oid.to_id_string();
        if oid != KEY_USAGE_EXTENSION_OID {
            continue;
        }
        let bits = read_openssl_bit_string(&oid, ext.value)?;
        let mut openssl_key_usage = 0u32;
        if let Some(&b0) = bits.first() {
            openssl_key_usage = u32::from(b0);
        }
        if let Some(&b1) = bits.get(1) {
            openssl_key_usage |= u32::from(b1) << 8;
        }
        if (openssl_key_usage & 0xff) == 0 {
            openssl_key_usage >>= 8;
        }
        return Ok(Some(openssl_key_usage));
    }
    Ok(None)
}

pub fn verify_key_usage_extension_present(peer_certificate: &X509Certificate<'_>) -> Result<()> {
    if !certificate_has_key_usage_extension(peer_certificate) {
        return Err(Error::sentinel(ErrorKind::PeerCertificateKeyUsage));
    }
    Ok(())
}

pub fn certificate_has_key_usage_extension(certificate: &X509Certificate<'_>) -> bool {
    certificate
        .extensions()
        .iter()
        .any(|ext| ext.oid.to_id_string() == KEY_USAGE_EXTENSION_OID)
}

pub fn verify_ns_cert_type(
    peer_certificate: &X509Certificate<'_>,
    requirement: &str,
) -> Result<()> {
    let purpose = match requirement {
        "" => return Ok(()),
        "server" => CertificatePurpose::SSLServer,
        "client" => CertificatePurpose::SSLClient,
        _ => {
            return Err(Error::msg(format!(
                "ns-cert-type must be 'server' or 'client', got: {requirement}"
            )));
        }
    };
    if !check_certificate_purpose(peer_certificate, purpose, false)? {
        return Err(Error::sentinel(ErrorKind::PeerCertificateNSCertType));
    }
    Ok(())
}

pub fn verify_required_extended_key_usage(
    peer_certificate: &X509Certificate<'_>,
    required_extended_usage: &[String],
) -> Result<()> {
    if required_extended_usage.is_empty() {
        return Ok(());
    }
    let cert_ekus = read_certificate_extended_key_usage(peer_certificate)?;
    for expected in required_extended_usage {
        if !cert_ekus.iter().any(|actual| actual == expected) {
            return Err(Error::sentinel(ErrorKind::PeerCertificateExtUsage));
        }
    }
    Ok(())
}

pub fn read_certificate_extended_key_usage(
    peer_certificate: &X509Certificate<'_>,
) -> Result<Vec<String>> {
    for ext in peer_certificate.extensions() {
        if ext.oid.to_id_string() == EXTENDED_KEY_USAGE_EXTENSION_OID {
            return parse_der_oid_sequence(ext.value);
        }
    }
    Ok(Vec::new())
}

pub fn verify_peer_fingerprint(
    raw_leaf_certificate: &[u8],
    expected_fingerprints: &[String],
) -> Result<()> {
    if expected_fingerprints.is_empty() {
        return Ok(());
    }
    let actual = compute_certificate_fingerprint(raw_leaf_certificate);
    if expected_fingerprints.iter().any(|exp| exp == &actual) {
        return Ok(());
    }
    Err(Error::msg("peer fingerprint mismatch"))
}

pub fn compute_certificate_fingerprint(raw_certificate: &[u8]) -> String {
    let digest = sha2::Sha256::digest(raw_certificate);
    hex::encode(digest)
}

// --- CRL Bundle Verification (`verifyAgainstCRL`) ---

pub fn verify_against_crl(chain: &[X509Certificate<'_>], crl_path: &str) -> Result<()> {
    verify_against_crl_at(chain, crl_path, ASN1Time::now())
}

pub fn verify_against_crl_at(
    chain: &[X509Certificate<'_>],
    crl_path: &str,
    now: ASN1Time,
) -> Result<()> {
    if crl_path.is_empty() {
        return Ok(());
    }
    let crl_ders = load_revocation_list_ders(crl_path)
        .map_err(|err| Error::msg(format!("load CRL: {err}")))?;
    if chain.is_empty() {
        return Err(Error::sentinel(ErrorKind::CRLUnavailable));
    }
    let mut revocation_lists = Vec::with_capacity(crl_ders.len());
    for der in &crl_ders {
        let (_, crl) = CertificateRevocationList::from_der(der)
            .map_err(|err| Error::msg(format!("load CRL: {err}")))?;
        revocation_lists.push(crl);
    }
    for depth in 0..chain.len() {
        check_chain_depth_against_crl(chain, depth, &revocation_lists, now)?;
    }
    Ok(())
}

fn check_chain_depth_against_crl(
    chain: &[X509Certificate<'_>],
    depth: usize,
    revocation_lists: &[CertificateRevocationList<'_>],
    now: ASN1Time,
) -> Result<()> {
    let certificate = &chain[depth];
    let issuer_depth = if depth < chain.len() - 1 {
        depth + 1
    } else {
        depth
    };

    let mut selected_list: Option<&CertificateRevocationList<'_>> = None;
    let mut selected_signer: Option<&X509Certificate<'_>> = None;
    let mut selected_within_validity = false;

    for crl in revocation_lists {
        if crl.issuer().as_raw() != certificate.issuer().as_raw() {
            continue;
        }
        let Some(signer) = find_crl_signer_in_chain(&chain[issuer_depth..], crl.issuer().as_raw())
        else {
            continue;
        };
        let within_validity = revocation_list_validity_error(crl, now).is_ok();
        let outscores_selected =
            selected_list.is_none() || (within_validity && !selected_within_validity);
        if !outscores_selected {
            continue;
        }
        selected_list = Some(crl);
        selected_signer = Some(signer);
        selected_within_validity = within_validity;
    }

    let (Some(crl), Some(signer)) = (selected_list, selected_signer) else {
        return Err(Error::sentinel(ErrorKind::CRLUnavailable));
    };

    let signer_usage = read_certificate_usage_extensions(signer)?;
    if signer_usage.key_usage_present && (signer_usage.key_usage & OPENSSL_KEY_USAGE_CRL_SIGN) == 0
    {
        return Err(Error::sentinel(ErrorKind::CRLIssuerKeyUsage));
    }

    revocation_list_validity_error(crl, now)?;

    verify_x509_crl_signature(crl, signer)
        .map_err(|_| Error::sentinel(ErrorKind::CRLSignatureInvalid))?;

    for revoked_entry in crl.iter_revoked_certificates() {
        if revoked_entry.user_certificate == certificate.tbs_certificate.serial {
            return Err(Error::sentinel(ErrorKind::PeerCertificateRevoked));
        }
    }
    Ok(())
}

fn revocation_list_validity_error(
    crl: &CertificateRevocationList<'_>,
    now: ASN1Time,
) -> Result<()> {
    if now < crl.last_update() {
        return Err(Error::sentinel(ErrorKind::CRLExpired));
    }
    if let Some(next_update) = crl.next_update()
        && now > next_update
    {
        return Err(Error::sentinel(ErrorKind::CRLExpired));
    }
    Ok(())
}

fn find_crl_signer_in_chain<'a, 'b>(
    chain_tail: &'a [X509Certificate<'b>],
    raw_issuer: &[u8],
) -> Option<&'a X509Certificate<'b>> {
    chain_tail
        .iter()
        .find(|candidate| candidate.subject().as_raw() == raw_issuer)
}

pub fn load_revocation_list_ders(crl_path: &str) -> Result<Vec<Vec<u8>>> {
    let crl_bytes = fs::read(crl_path)?;
    let mut ders = Vec::new();
    for (label, block_bytes) in decode_pem_blocks(&crl_bytes) {
        if label != "X509 CRL" && label != "CRL" {
            continue;
        }
        let (rem, _) = CertificateRevocationList::from_der(&block_bytes)
            .map_err(|err| Error::msg(format!("invalid CRL PEM block: {err}")))?;
        if !rem.is_empty() {
            return Err(Error::msg("trailing bytes in CRL PEM block"));
        }
        ders.push(block_bytes);
    }
    if ders.is_empty() {
        let (rem, _) = CertificateRevocationList::from_der(&crl_bytes)
            .map_err(|err| Error::msg(format!("invalid DER CRL: {err}")))?;
        if !rem.is_empty() {
            return Err(Error::msg("trailing bytes in DER CRL"));
        }
        ders.push(crl_bytes);
    }
    Ok(ders)
}

// --- Option Parsers Shared with `config.rs` ---

pub fn parse_remote_cert_key_usages(values: &[String]) -> Result<Vec<u32>> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed = Vec::with_capacity(values.len());
    for value in values {
        parsed.push(parse_hex_key_usage(value)?);
    }
    Ok(parsed)
}

pub fn parse_hex_key_usage(value: &str) -> Result<u32> {
    if value.is_empty() {
        return Err(Error::msg("empty key usage hex"));
    }
    let v = usize::from_str_radix(value, 16)
        .map_err(|err| Error::msg(format!("invalid key usage hex {value:?}: {err}")))?;
    Ok(v as u32)
}

pub fn parse_remote_cert_ext_key_usage(value: &str) -> Result<Vec<String>> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(known_oid) = lookup_openssl_key_purpose_oid(value) {
        return Ok(vec![known_oid.to_string()]);
    }
    let oid = parse_object_identifier(value)
        .map_err(|_| Error::msg(format!("unsupported remote-cert-eku value: {value}")))?;
    Ok(vec![oid])
}

pub fn expand_remote_cert_tls(mode: &str, _peer_role: &str) -> Result<(bool, Vec<String>)> {
    match mode {
        "" => Ok((false, Vec::new())),
        "server" => Ok((true, vec![SERVER_AUTH_OID.to_string()])),
        "client" => Ok((true, vec![CLIENT_AUTH_OID.to_string()])),
        _ => Err(Error::msg(format!(
            "remote-cert-tls must be 'client' or 'server', got: {mode}"
        ))),
    }
}

pub fn merge_extended_key_usage(existing: Vec<String>, additional: Vec<String>) -> Vec<String> {
    if additional.is_empty() {
        return existing;
    }
    if existing.is_empty() {
        return additional;
    }
    let mut merged = existing;
    for add in additional {
        if !merged.contains(&add) {
            merged.push(add);
        }
    }
    merged
}

pub fn parse_object_identifier(value: &str) -> Result<String> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() < 2 {
        return Err(Error::msg("invalid object identifier"));
    }
    let mut arcs: Vec<u128> = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() {
            return Err(Error::msg("invalid object identifier"));
        }
        let component: u128 = part
            .parse()
            .map_err(|_| Error::msg("invalid object identifier"))?;
        arcs.push(component);
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
        return Err(Error::msg("invalid object identifier"));
    }
    Ok(arcs
        .iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

fn lookup_openssl_key_purpose_oid(name: &str) -> Option<&'static str> {
    match name {
        "server" | "TLS Web Server Authentication" => Some(SERVER_AUTH_OID),
        "client" | "TLS Web Client Authentication" => Some(CLIENT_AUTH_OID),
        "Code Signing" => Some("1.3.6.1.5.5.7.3.3"),
        "E-mail Protection" => Some("1.3.6.1.5.5.7.3.4"),
        "IPSec End System" => Some("1.3.6.1.5.5.7.3.5"),
        "IPSec Tunnel" => Some("1.3.6.1.5.5.7.3.6"),
        "IPSec User" => Some("1.3.6.1.5.5.7.3.7"),
        "Time Stamping" => Some("1.3.6.1.5.5.7.3.8"),
        "OCSP Signing" => Some("1.3.6.1.5.5.7.3.9"),
        "Any Extended Key Usage" => Some("2.5.29.37.0"),
        "Microsoft Server Gated Crypto" => Some("1.3.6.1.4.1.311.10.3.3"),
        "Netscape Server Gated Crypto" => Some("2.16.840.1.113730.4.1"),
        "Microsoft Commercial Code Signing" => Some("1.3.6.1.4.1.311.2.1.22"),
        "Microsoft Individual Code Signing" => Some("1.3.6.1.4.1.311.2.1.21"),
        _ => None,
    }
}

pub(crate) fn parse_single_x509_der(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rem, cert) = X509Certificate::from_der(der)
        .map_err(|err| Error::msg(format!("invalid X.509 certificate: {err}")))?;
    if !rem.is_empty() {
        return Err(Error::msg("trailing data after X.509 certificate"));
    }
    Ok(cert)
}

/// Pure byte-slice PEM decoder matching Go's `encoding/pem.Decode` (safe on arbitrary binary inputs).
pub(crate) fn decode_pem_blocks(mut input: &[u8]) -> Vec<(String, Vec<u8>)> {
    const BEGIN_MARKER: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";

    let mut blocks = Vec::new();
    while !input.is_empty() {
        let Some(begin_pos) = find_pem_begin_marker(input, BEGIN_MARKER) else {
            break;
        };
        let after_begin = &input[begin_pos + BEGIN_MARKER.len()..];
        let Some(label_end) = find_subslice(after_begin, DASHES) else {
            break;
        };
        let Ok(label_str) = std::str::from_utf8(&after_begin[..label_end]) else {
            break;
        };
        let label = label_str.to_string();
        let after_begin_line = skip_to_next_line(&after_begin[label_end + DASHES.len()..]);

        let end_marker = format!("-----END {label}-----");
        let Some(end_pos) = find_pem_begin_marker(after_begin_line, end_marker.as_bytes()) else {
            break;
        };
        let mut body_bytes = &after_begin_line[..end_pos];

        // Skip optional RFC 1421 `Header: value` lines followed by a blank line.
        if body_bytes.contains(&b':') {
            body_bytes = strip_optional_pem_headers(body_bytes);
        }

        let compact: Vec<u8> = body_bytes
            .iter()
            .copied()
            .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .collect();
        let Ok(decoded) = BASE64_STANDARD.decode(&compact) else {
            break;
        };
        blocks.push((label, decoded));
        input = skip_to_next_line(&after_begin_line[end_pos + end_marker.len()..]);
    }
    blocks
}

fn find_pem_begin_marker(haystack: &[u8], marker: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while offset + marker.len() <= haystack.len() {
        let pos = find_subslice(&haystack[offset..], marker)? + offset;
        if pos == 0 || haystack[pos - 1] == b'\n' || haystack[pos - 1] == b'\r' {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn skip_to_next_line(bytes: &[u8]) -> &[u8] {
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            return &bytes[i + 1..];
        }
    }
    &[]
}

fn strip_optional_pem_headers(mut body: &[u8]) -> &[u8] {
    loop {
        let line_end = body.iter().position(|&b| b == b'\n').unwrap_or(body.len());
        let mut line = &body[..line_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            return if line_end < body.len() {
                &body[line_end + 1..]
            } else {
                &[]
            };
        }
        if !line.contains(&b':') {
            return body;
        }
        if line_end >= body.len() {
            return &[];
        }
        body = &body[line_end + 1..];
    }
}

#[cfg(test)]
mod tests {
    use rama_boring::asn1::{Asn1Integer, Asn1Time};
    use rama_boring::bn::BigNum;
    use rama_boring::hash::MessageDigest;
    use rama_boring::pkey::PKey;
    use rama_boring::rsa::Rsa;
    use rama_boring::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
    use rama_boring::x509::{X509Builder, X509NameBuilder};
    use rcgen::{
        BasicConstraints as RcgenBC, CertificateParams, CertificateRevocationListParams,
        ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
        SerialNumber,
    };
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey as _;
    use tempfile::NamedTempFile;

    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TestRsaSigAlg {
        Sha256,
        Sha1,
        Md5,
    }

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn resign_cert_der_pkcs1v15(
        cert_der: &[u8],
        signer_pkey: &PKey<rama_boring::pkey::Private>,
        alg: TestRsaSigAlg,
    ) -> Vec<u8> {
        if alg == TestRsaSigAlg::Sha256 {
            return cert_der.to_vec();
        }
        // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters NULL }
        let (alg_id_der, hash_oid_der, is_md5): (&[u8], &[u8], bool) = match alg {
            TestRsaSigAlg::Md5 => (
                // 1.2.840.113549.1.1.4 + NULL
                &[
                    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04,
                    0x05, 0x00,
                ],
                DER_OID_MD5,
                true,
            ),
            TestRsaSigAlg::Sha1 => (
                // 1.2.840.113549.1.1.5 + NULL
                &[
                    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05,
                    0x05, 0x00,
                ],
                DER_OID_SHA1,
                false,
            ),
            TestRsaSigAlg::Sha256 => unreachable!(),
        };

        let (_, cert_body, _) = read_der_tlv(cert_der).unwrap();
        let (_, tbs_body, _) = read_der_tlv(cert_body).unwrap();
        // Walk TBSCertificate: [0] version, serialNumber, signatureAlgorithm, rest...
        let (t0, c0, rem0) = read_der_tlv(tbs_body).unwrap();
        assert_eq!(t0, 0xa0);
        let v_tlv = &tbs_body[..tbs_body.len() - rem0.len()];
        let (_, _, rem1) = read_der_tlv(rem0).unwrap();
        let serial_tlv = &rem0[..rem0.len() - rem1.len()];
        let (_, _, rem_after_sig_alg) = read_der_tlv(rem1).unwrap();
        let _ = c0;

        let mut new_tbs_inner = Vec::new();
        new_tbs_inner.extend_from_slice(v_tlv);
        new_tbs_inner.extend_from_slice(serial_tlv);
        new_tbs_inner.extend_from_slice(alg_id_der);
        new_tbs_inner.extend_from_slice(rem_after_sig_alg);
        let new_tbs_der = der_wrap(0x30, &new_tbs_inner);

        let pkcs8 = signer_pkey.private_key_to_der_pkcs8().unwrap();
        let rsa_priv = RsaPrivateKey::from_pkcs8_der(&pkcs8).unwrap();
        let digest_bytes: Vec<u8> = if is_md5 {
            md5::Md5::digest(&new_tbs_der).to_vec()
        } else {
            sha1::Sha1::digest(&new_tbs_der).to_vec()
        };
        let scheme = Pkcs1v15Sign {
            hash_len: Some(digest_bytes.len()),
            prefix: build_pkcs1v15_digest_info_prefix(hash_oid_der, digest_bytes.len(), true),
        };
        let sig = scheme
            .sign(None::<&mut rand::rngs::OsRng>, &rsa_priv, &digest_bytes)
            .unwrap();

        let mut bit_string_body = Vec::with_capacity(1 + sig.len());
        bit_string_body.push(0x00);
        bit_string_body.extend_from_slice(&sig);
        let sig_bit_string = der_wrap(0x03, &bit_string_body);

        let mut outer_inner = Vec::new();
        outer_inner.extend_from_slice(&new_tbs_der);
        outer_inner.extend_from_slice(alg_id_der);
        outer_inner.extend_from_slice(&sig_bit_string);
        der_wrap(0x30, &outer_inner)
    }

    fn make_rcgen_ca(common_name: &str, crl_sign: bool) -> (rcgen::Certificate, KeyPair) {
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(RcgenBC::Unconstrained);
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.key_usages = if crl_sign {
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]
        } else {
            vec![KeyUsagePurpose::KeyCertSign]
        };
        let cert = params.self_signed(&kp).unwrap();
        (cert, kp)
    }

    fn make_rcgen_leaf(
        cn: &str,
        ca_cert: &rcgen::Certificate,
        ca_key: &KeyPair,
        is_server: bool,
        serial: u64,
    ) -> (rcgen::Certificate, KeyPair) {
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.serial_number = Some(SerialNumber::from(serial));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = if is_server {
            vec![ExtendedKeyUsagePurpose::ServerAuth]
        } else {
            vec![ExtendedKeyUsagePurpose::ClientAuth]
        };
        let cert = params.signed_by(&kp, ca_cert, ca_key).unwrap();
        (cert, kp)
    }

    fn build_openssl_rsa_cert(
        cn: &str,
        bits: u32,
        issuer_name_cert: Option<(&rama_boring::x509::X509, &PKey<rama_boring::pkey::Private>)>,
        sig_alg: TestRsaSigAlg,
        is_ca: bool,
    ) -> (Vec<u8>, rama_boring::x509::X509, PKey<rama_boring::pkey::Private>) {
        let rsa = Rsa::generate(bits).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name_builder = X509NameBuilder::new().unwrap();
        name_builder.append_entry_by_text("CN", cn).unwrap();
        let name = name_builder.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let bn = BigNum::from_u32(if is_ca { 1 } else { 2 }).unwrap();
        let serial = Asn1Integer::from_bn(&bn).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        if let Some((issuer_cert, _)) = issuer_name_cert {
            builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
        } else {
            builder.set_issuer_name(&name).unwrap();
        }
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();
        builder.set_pubkey(&pkey).unwrap();

        if is_ca {
            let bc = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(&bc).unwrap();
            let ku = KeyUsage::new().key_cert_sign().crl_sign().build().unwrap();
            builder.append_extension(&ku).unwrap();
        } else {
            let ku = KeyUsage::new().digital_signature().build().unwrap();
            builder.append_extension(&ku).unwrap();
            let eku = ExtendedKeyUsage::new().server_auth().build().unwrap();
            builder.append_extension(&eku).unwrap();
        }

        let sign_key = issuer_name_cert.map(|(_, k)| k).unwrap_or(&pkey);
        builder.sign(sign_key, MessageDigest::sha256()).unwrap();
        let built = builder.build();
        let final_der = resign_cert_der_pkcs1v15(&built.to_der().unwrap(), sign_key, sig_alg);
        let final_x509 = rama_boring::x509::X509::from_der(&final_der).unwrap();
        (final_der, final_x509, pkey)
    }

    #[test]
    fn verifies_profiles_rsa1024_sha1_md5_and_suiteb() {
        let (_, ca_x509, ca_key) =
            build_openssl_rsa_cert("rsa-root", 2048, None, TestRsaSigAlg::Sha256, true);
        let roots = CertificatePool::from_pem(&ca_x509.to_pem().unwrap()).unwrap();

        // 1. MD5WithRSA leaf: accepted by `insecure`, rejected by `legacy`
        let (md5_der, _, _) = build_openssl_rsa_cert(
            "md5-server",
            2048,
            Some((&ca_x509, &ca_key)),
            TestRsaSigAlg::Md5,
            false,
        );

        let insecure_v = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(roots.clone()),
            certificate_profile: "insecure".to_string(),
            ..Default::default()
        });
        insecure_v.verify(&[md5_der.as_slice()]).unwrap();

        let legacy_v = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(roots.clone()),
            certificate_profile: "legacy".to_string(),
            ..Default::default()
        });
        assert!(
            legacy_v
                .verify(&[md5_der.as_slice()])
                .unwrap_err()
                .message()
                .contains("rejects insecure signature algorithm")
        );

        // 2. RSA-1024 + SHA-1 leaf: accepted by `legacy`, rejected by `preferred`
        let (rsa1024_der, _, _) = build_openssl_rsa_cert(
            "legacy-server",
            1024,
            Some((&ca_x509, &ca_key)),
            TestRsaSigAlg::Sha1,
            false,
        );
        legacy_v.verify(&[rsa1024_der.as_slice()]).unwrap();

        let preferred_v = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(roots.clone()),
            certificate_profile: "preferred".to_string(),
            ..Default::default()
        });
        assert!(preferred_v.verify(&[rsa1024_der.as_slice()]).is_err());

        // 3. Suite B accepts ECDSA P-256 chain and rejects RSA chain
        let (ec_ca, ec_ca_kp) = make_rcgen_ca("ec-root", true);
        let (ec_leaf, _) = make_rcgen_leaf("ec-server", &ec_ca, &ec_ca_kp, true, 10);
        let ec_roots = CertificatePool::from_pem(ec_ca.pem().as_bytes()).unwrap();
        let suiteb_v = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(ec_roots),
            certificate_profile: "suiteb".to_string(),
            ..Default::default()
        });
        suiteb_v.verify(&[ec_leaf.der().as_ref()]).unwrap();

        let suiteb_rsa_v = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(roots),
            certificate_profile: "suiteb".to_string(),
            ..Default::default()
        });
        assert!(
            suiteb_rsa_v
                .verify(&[md5_der.as_slice()])
                .unwrap_err()
                .message()
                .contains("suiteb requires ECDSA")
        );
    }

    #[test]
    fn crl_bundle_revocation_expiry_signature_and_issuer_ku() {
        let (ca1, ca1_kp) = make_rcgen_ca("ca-1", true);
        let (ca2, ca2_kp) = make_rcgen_ca("ca-2", true);
        let (server_ok, _) = make_rcgen_leaf("srv-ok", &ca2, &ca2_kp, true, 100);
        let (server_revoked, _) = make_rcgen_leaf("srv-revoked", &ca2, &ca2_kp, true, 101);

        let bundle_pem = format!("{}{}", ca1.pem(), ca2.pem());
        let roots = CertificatePool::from_pem(bundle_pem.as_bytes()).unwrap();

        let now = ASN1Time::now();
        let this_update = ASN1Time::from_timestamp(now.timestamp() - 60)
            .unwrap()
            .to_datetime();
        let next_update = ASN1Time::from_timestamp(now.timestamp() + 3600)
            .unwrap()
            .to_datetime();

        let crl1 = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&ca1, &ca1_kp)
        .unwrap();

        let crl2 = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: SerialNumber::from(101u64),
                revocation_time: this_update,
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&ca2, &ca2_kp)
        .unwrap();

        let crl_file = NamedTempFile::new().unwrap();
        let crl_bundle = format!("{}{}", crl1.pem().unwrap(), crl2.pem().unwrap());
        fs::write(crl_file.path(), crl_bundle.as_bytes()).unwrap();

        let verifier = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(roots.clone()),
            crl_path: crl_file.path().to_string_lossy().into_owned(),
            ..Default::default()
        });

        verifier.verify(&[server_ok.der().as_ref()]).unwrap();
        assert!(
            verifier
                .verify(&[server_revoked.der().as_ref()])
                .unwrap_err()
                .is(ErrorKind::PeerCertificateRevoked)
        );

        // Missing covering CRL -> CRLUnavailable
        fs::write(crl_file.path(), crl1.pem().unwrap().as_bytes()).unwrap();
        assert!(
            verifier
                .verify(&[server_ok.der().as_ref()])
                .unwrap_err()
                .is(ErrorKind::CRLUnavailable)
        );

        // Expired CRL -> CRLExpired
        let expired_crl = CertificateRevocationListParams {
            this_update: ASN1Time::from_timestamp(now.timestamp() - 7200)
                .unwrap()
                .to_datetime(),
            next_update: ASN1Time::from_timestamp(now.timestamp() - 3600)
                .unwrap()
                .to_datetime(),
            crl_number: SerialNumber::from(2u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&ca2, &ca2_kp)
        .unwrap();
        fs::write(crl_file.path(), expired_crl.pem().unwrap().as_bytes()).unwrap();
        assert!(
            verifier
                .verify(&[server_ok.der().as_ref()])
                .unwrap_err()
                .is(ErrorKind::CRLExpired)
        );

        // Forged CRL signature (ca2 issuer DN signed by ca1's key!) -> CRLSignatureInvalid
        let forged_crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(3u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&ca2, &ca1_kp)
        .unwrap();
        fs::write(crl_file.path(), forged_crl.pem().unwrap().as_bytes()).unwrap();
        assert!(
            verifier
                .verify(&[server_ok.der().as_ref()])
                .unwrap_err()
                .is(ErrorKind::CRLSignatureInvalid)
        );

        // CA without CRLSign KeyUsage -> CRLIssuerKeyUsage
        let (no_crlsign_ca, no_crlsign_kp) = make_rcgen_ca("ca-no-crlsign", false);
        let (leaf3, _) = make_rcgen_leaf("srv-3", &no_crlsign_ca, &no_crlsign_kp, true, 200);
        // `rcgen` refuses to sign a CRL when `issuer.key_usages` omits `CrlSign`, so build a
        // helper issuer cert with the identical DN + keypair and empty `key_usages` to emit the CRL.
        let mut helper_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        helper_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ca-no-crlsign");
        helper_params.is_ca = IsCa::Ca(RcgenBC::Unconstrained);
        helper_params.key_identifier_method = KeyIdMethod::Sha256;
        let helper_issuer = helper_params.self_signed(&no_crlsign_kp).unwrap();
        let crl3 = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&helper_issuer, &no_crlsign_kp)
        .unwrap();
        fs::write(crl_file.path(), crl3.pem().unwrap().as_bytes()).unwrap();
        let no_crlsign_roots = CertificatePool::from_pem(no_crlsign_ca.pem().as_bytes()).unwrap();
        let no_crlsign_verifier = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(no_crlsign_roots),
            crl_path: crl_file.path().to_string_lossy().into_owned(),
            ..Default::default()
        });
        assert!(
            no_crlsign_verifier
                .verify(&[leaf3.der().as_ref()])
                .unwrap_err()
                .is(ErrorKind::CRLIssuerKeyUsage)
        );
    }

    #[test]
    fn peer_fingerprint_with_and_without_ca_and_locked_identity() {
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "expired-pinned-peer");
        let now_ts = ASN1Time::now().timestamp();
        params.not_before = ASN1Time::from_timestamp(now_ts - 7200)
            .unwrap()
            .to_datetime();
        params.not_after = ASN1Time::from_timestamp(now_ts - 3600)
            .unwrap()
            .to_datetime();
        params.is_ca = IsCa::Ca(RcgenBC::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let expired_cert = params.self_signed(&kp).unwrap();
        let fp = compute_certificate_fingerprint(expired_cert.der());

        // Without `--ca`, `--peer-fingerprint` accepts expired cert when fingerprint matches
        let fp_only = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: None,
            peer_fingerprints: vec![fp.clone()],
            ..Default::default()
        });
        let id1 = fp_only
            .verify_and_extract_identity(&[expired_cert.der().as_ref()])
            .unwrap();
        assert_eq!(id1.common_name, "expired-pinned-peer");
        verify_locked_certificate_identity(Some(&id1), Some(&id1)).unwrap();
        assert!(
            verify_locked_certificate_identity(Some(&id1), None)
                .unwrap_err()
                .is(ErrorKind::PeerCertificateVerification)
        );

        // With `--ca` set alongside `--peer-fingerprint`, expired cert MUST be rejected!
        let roots = CertificatePool::from_pem(expired_cert.pem().as_bytes()).unwrap();
        let fp_with_ca = PeerCertificateVerifier::new(PeerCertificateVerifierOptions {
            roots: Some(roots),
            peer_fingerprints: vec![fp],
            ..Default::default()
        });
        assert!(fp_with_ca.verify(&[expired_cert.der().as_ref()]).is_err());
    }
}
