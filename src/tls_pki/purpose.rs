use x509_parser::certificate::X509Certificate;

use crate::error::{Error, ErrorKind, Result};

pub const KEY_USAGE_EXTENSION_OID: &str = "2.5.29.15";
pub const EXTENDED_KEY_USAGE_EXTENSION_OID: &str = "2.5.29.37";
pub const NETSCAPE_CERT_TYPE_EXTENSION_OID: &str = "2.16.840.1.113730.1.1";

pub const SERVER_AUTH_OID: &str = "1.3.6.1.5.5.7.3.1";
pub const CLIENT_AUTH_OID: &str = "1.3.6.1.5.5.7.3.2";
pub const MS_SERVER_GATED_CRYPTO_OID: &str = "1.3.6.1.4.1.311.10.3.3";
pub const NS_SERVER_GATED_CRYPTO_OID: &str = "2.16.840.1.113730.4.1";

/// OpenSSL `KU_*` bit layout of the cached `id-ce-keyUsage` extension.
pub const OPENSSL_KEY_USAGE_DIGITAL_SIGNATURE: u32 = 0x0080;
pub const OPENSSL_KEY_USAGE_KEY_ENCIPHERMENT: u32 = 0x0020;
pub const OPENSSL_KEY_USAGE_KEY_AGREEMENT: u32 = 0x0008;
pub const OPENSSL_KEY_USAGE_KEY_CERT_SIGN: u32 = 0x0004;
pub const OPENSSL_KEY_USAGE_CRL_SIGN: u32 = 0x0002;

/// OpenSSL `XKU_*` bits used by `SSLClient` and `SSLServer` purposes.
pub const OPENSSL_EXTENDED_KEY_USAGE_SSL_SERVER: u32 = 0x01;
pub const OPENSSL_EXTENDED_KEY_USAGE_SSL_CLIENT: u32 = 0x02;
pub const OPENSSL_EXTENDED_KEY_USAGE_SERVER_GATED_CRYPTO: u32 = 0x10;

/// OpenSSL `NS_SSL_CLIENT` / `NS_SSL_SERVER`, read MSB-first.
pub const NETSCAPE_CERT_TYPE_SSL_CLIENT: u8 = 0x80;
pub const NETSCAPE_CERT_TYPE_SSL_SERVER: u8 = 0x40;

/// OpenSSL `X509_PURPOSE_SSL_CLIENT` / `X509_PURPOSE_SSL_SERVER` (`certificate_purpose.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificatePurpose {
    SSLClient = 1,
    SSLServer = 2,
}

/// Cached extension summary mirroring OpenSSL `x509v3_cache_extensions`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CertificateUsageExtensions {
    pub key_usage_present: bool,
    pub key_usage: u32,
    pub extended_key_usage_present: bool,
    pub extended_key_usage: u32,
    pub netscape_cert_type_present: bool,
    pub netscape_cert_type: u8,
}

impl CertificateUsageExtensions {
    pub fn rejects_key_usage(self, accepted: u32) -> bool {
        self.key_usage_present && (self.key_usage & accepted) == 0
    }

    pub fn rejects_extended_key_usage(self, accepted: u32) -> bool {
        self.extended_key_usage_present && (self.extended_key_usage & accepted) == 0
    }

    pub fn rejects_netscape_cert_type(self, accepted: u8) -> bool {
        self.netscape_cert_type_present && (self.netscape_cert_type & accepted) == 0
    }
}

/// OpenSSL `check_purpose_ssl_client` / `check_purpose_ssl_server`, with
/// `require_certificate_authority` selecting `check_ssl_ca` for every certificate above the leaf.
pub fn check_certificate_purpose(
    certificate: &X509Certificate<'_>,
    purpose: CertificatePurpose,
    require_certificate_authority: bool,
) -> Result<bool> {
    let usage = read_certificate_usage_extensions(certificate)?;
    match purpose {
        CertificatePurpose::SSLClient => {
            if usage.rejects_extended_key_usage(OPENSSL_EXTENDED_KEY_USAGE_SSL_CLIENT) {
                return Ok(false);
            }
            if require_certificate_authority {
                return Ok(true);
            }
            if usage.rejects_key_usage(
                OPENSSL_KEY_USAGE_DIGITAL_SIGNATURE | OPENSSL_KEY_USAGE_KEY_AGREEMENT,
            ) {
                return Ok(false);
            }
            Ok(!usage.rejects_netscape_cert_type(NETSCAPE_CERT_TYPE_SSL_CLIENT))
        }
        CertificatePurpose::SSLServer => {
            if usage.rejects_extended_key_usage(
                OPENSSL_EXTENDED_KEY_USAGE_SSL_SERVER
                    | OPENSSL_EXTENDED_KEY_USAGE_SERVER_GATED_CRYPTO,
            ) {
                return Ok(false);
            }
            if require_certificate_authority {
                return Ok(true);
            }
            if usage.rejects_netscape_cert_type(NETSCAPE_CERT_TYPE_SSL_SERVER) {
                return Ok(false);
            }
            Ok(!usage.rejects_key_usage(
                OPENSSL_KEY_USAGE_DIGITAL_SIGNATURE
                    | OPENSSL_KEY_USAGE_KEY_ENCIPHERMENT
                    | OPENSSL_KEY_USAGE_KEY_AGREEMENT,
            ))
        }
    }
}

/// OpenSSL `check_chain` applies the store purpose to every chain member, with
/// the trust anchor and intermediates reduced to `check_ssl_ca`.
pub fn filter_chains_by_certificate_purpose<T>(
    verified_chains: Vec<Vec<T>>,
    purpose: CertificatePurpose,
    mut as_cert: impl FnMut(&T) -> Result<X509Certificate<'_>>,
) -> Result<Vec<Vec<T>>> {
    let mut matched_chains = Vec::with_capacity(verified_chains.len());
    for chain in verified_chains {
        let mut chain_matched = true;
        for (certificate_index, chain_item) in chain.iter().enumerate() {
            let cert = as_cert(chain_item)?;
            let matched = check_certificate_purpose(&cert, purpose, certificate_index > 0)?;
            if !matched {
                chain_matched = false;
                break;
            }
        }
        if chain_matched {
            matched_chains.push(chain);
        }
    }
    if matched_chains.is_empty() {
        return Err(Error::sentinel(ErrorKind::PeerCertificatePurpose));
    }
    Ok(matched_chains)
}

pub fn read_certificate_usage_extensions(
    certificate: &X509Certificate<'_>,
) -> Result<CertificateUsageExtensions> {
    let mut usage = CertificateUsageExtensions::default();
    for extension in certificate.extensions() {
        let oid = extension.oid.to_id_string();
        match oid.as_str() {
            KEY_USAGE_EXTENSION_OID => {
                let bits = read_openssl_bit_string(&oid, extension.value)?;
                usage.key_usage_present = true;
                if let Some(&b0) = bits.first() {
                    usage.key_usage = u32::from(b0);
                }
                if let Some(&b1) = bits.get(1) {
                    usage.key_usage |= u32::from(b1) << 8;
                }
            }
            EXTENDED_KEY_USAGE_EXTENSION_OID => {
                let key_purposes = parse_der_oid_sequence(extension.value)?;
                usage.extended_key_usage_present = true;
                for key_purpose in key_purposes {
                    match key_purpose.as_str() {
                        SERVER_AUTH_OID => {
                            usage.extended_key_usage |= OPENSSL_EXTENDED_KEY_USAGE_SSL_SERVER;
                        }
                        CLIENT_AUTH_OID => {
                            usage.extended_key_usage |= OPENSSL_EXTENDED_KEY_USAGE_SSL_CLIENT;
                        }
                        MS_SERVER_GATED_CRYPTO_OID | NS_SERVER_GATED_CRYPTO_OID => {
                            usage.extended_key_usage |=
                                OPENSSL_EXTENDED_KEY_USAGE_SERVER_GATED_CRYPTO;
                        }
                        _ => {}
                    }
                }
            }
            NETSCAPE_CERT_TYPE_EXTENSION_OID => {
                let bits = read_openssl_bit_string(&oid, extension.value)?;
                usage.netscape_cert_type_present = true;
                if let Some(&b0) = bits.first() {
                    usage.netscape_cert_type = b0;
                }
            }
            _ => {}
        }
    }
    Ok(usage)
}

/// OpenSSL `X509V3_EXT_d2i` ignores data after the ASN.1 BIT STRING value, and
/// `c2i_ASN1_BIT_STRING` clears the unused bits instead of rejecting nonzero unused bits.
pub fn read_openssl_bit_string(extension_oid: &str, extension_value: &[u8]) -> Result<Vec<u8>> {
    let invalid = || {
        Error::msg(format!(
            "invalid BIT STRING in certificate extension {extension_oid}"
        ))
    };
    let (tag, content, _trailing) = read_der_tlv(extension_value).ok_or_else(invalid)?;
    if tag != 0x03 || content.is_empty() || content[0] > 7 {
        return Err(invalid());
    }
    let unused_bits = content[0];
    let mut cleared = content[1..].to_vec();
    if let Some(last) = cleared.last_mut() {
        *last &= 0xffu8 << unused_bits;
    }
    Ok(cleared)
}

/// Parses a DER `SEQUENCE OF OBJECT IDENTIFIER` (used for `ExtKeyUsageSyntax`),
/// ignoring trailing bytes after the outer `SEQUENCE` just like Go's `asn1.Unmarshal`.
pub(crate) fn parse_der_oid_sequence(data: &[u8]) -> Result<Vec<String>> {
    let (tag, mut seq_bytes, _trailing) =
        read_der_tlv(data).ok_or_else(|| Error::msg("invalid ASN.1 SEQUENCE in EKU extension"))?;
    if tag != 0x30 {
        return Err(Error::msg("invalid ASN.1 SEQUENCE tag in EKU extension"));
    }
    let mut oids = Vec::new();
    while !seq_bytes.is_empty() {
        let (elem_tag, oid_content, rest) = read_der_tlv(seq_bytes)
            .ok_or_else(|| Error::msg("invalid OBJECT IDENTIFIER in EKU extension"))?;
        if elem_tag != 0x06 {
            return Err(Error::msg("unexpected ASN.1 tag in EKU extension"));
        }
        let oid = decode_der_oid_string(oid_content)
            .ok_or_else(|| Error::msg("malformed OBJECT IDENTIFIER in EKU extension"))?;
        oids.push(oid);
        seq_bytes = rest;
    }
    Ok(oids)
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    // Reject high-tag-number form here (only simple 1-byte tags 0x03, 0x06, 0x30, etc. are used).
    if (tag & 0x1f) == 0x1f {
        return None;
    }
    let &len_byte = input.get(1)?;
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > std::mem::size_of::<usize>() {
            return None;
        }
        let octets = input.get(2..2 + num_octets)?;
        if octets[0] == 0 {
            // Non-minimal DER length encoding.
            return None;
        }
        let mut length = 0usize;
        for &b in octets {
            length = length.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        if length < 0x80 {
            // Must use short form for lengths < 128 in DER.
            return None;
        }
        (length, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    let content = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, content, rest))
}

pub(crate) fn decode_der_oid_string(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut arcs: Vec<u128> = Vec::new();
    let mut idx = 0usize;
    let mut first = true;
    while idx < bytes.len() {
        if bytes[idx] == 0x80 {
            // Leading 0x80 is non-minimal base-128 encoding.
            return None;
        }
        let mut value: u128 = 0;
        loop {
            let &b = bytes.get(idx)?;
            idx += 1;
            value = value.checked_shl(7)? | u128::from(b & 0x7f);
            if (b & 0x80) == 0 {
                break;
            }
        }
        if first {
            first = false;
            if value < 40 {
                arcs.push(0);
                arcs.push(value);
            } else if value < 80 {
                arcs.push(1);
                arcs.push(value - 40);
            } else {
                arcs.push(2);
                arcs.push(value - 80);
            }
        } else {
            arcs.push(value);
        }
    }
    let joined = arcs
        .iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(".");
    Some(joined)
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, CustomExtension, KeyPair};
    use x509_parser::prelude::FromDer;

    use super::*;

    #[test]
    fn bit_string_clears_nonzero_unused_bits_and_ignores_trailing_bytes() {
        // BIT STRING: unused_bits = 6, raw byte = 0x80 | 0x3f (nonzero unused bits!), plus trailing 0x00
        let raw = [0x03, 0x02, 0x06, 0xbf, 0x00];
        let cleared = read_openssl_bit_string(NETSCAPE_CERT_TYPE_EXTENSION_OID, &raw).unwrap();
        assert_eq!(cleared, vec![0x80]);

        // Invalid unused_bits = 8 rejected
        let bad = [0x03, 0x02, 0x08, 0x80];
        assert!(read_openssl_bit_string(NETSCAPE_CERT_TYPE_EXTENSION_OID, &bad).is_err());
    }

    #[test]
    fn cert_without_usage_extensions_satisfies_both_purposes() {
        let kp = KeyPair::generate().unwrap();
        let params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let (_, parsed) = X509Certificate::from_der(cert.der()).unwrap();

        assert!(check_certificate_purpose(&parsed, CertificatePurpose::SSLClient, false).unwrap());
        assert!(check_certificate_purpose(&parsed, CertificatePurpose::SSLServer, false).unwrap());
        assert!(check_certificate_purpose(&parsed, CertificatePurpose::SSLClient, true).unwrap());
        assert!(check_certificate_purpose(&parsed, CertificatePurpose::SSLServer, true).unwrap());
    }

    #[test]
    fn netscape_cert_type_with_dirty_unused_bits_enforced_like_openssl() {
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        // Netscape Cert Type OID 2.16.840.1.113730.1.1 with SSLServer (0x40) + dirty unused low bits (0x07), unused_bits = 5
        let ns_oid = [2u64, 16, 840, 1, 113730, 1, 1];
        let ns_der = vec![0x03, 0x02, 0x05, 0x47];
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&ns_oid, ns_der));
        let cert = params.self_signed(&kp).unwrap();
        let (_, parsed) = X509Certificate::from_der(cert.der()).unwrap();

        assert!(check_certificate_purpose(&parsed, CertificatePurpose::SSLServer, false).unwrap());
        assert!(!check_certificate_purpose(&parsed, CertificatePurpose::SSLClient, false).unwrap());
        // As CA above leaf, Netscape Cert Type does not reject
        assert!(check_certificate_purpose(&parsed, CertificatePurpose::SSLClient, true).unwrap());
    }
}
