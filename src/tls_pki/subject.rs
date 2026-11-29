use crate::error::{Error, ErrorKind, Result};
use crate::tls_pki::purpose::decode_der_oid_string;

/// Upstream `TLS_USERNAME_LEN` (`ssl_verify.c`).
pub const CERTIFICATE_USERNAME_LENGTH: usize = 64;

/// X.509 Common Name (`CN`) attribute OID (`2.5.4.3`).
pub const COMMON_NAME_ATTRIBUTE_OID: &str = "2.5.4.3";

const ASN1_CLASS_UNIVERSAL: u8 = 0;

const ASN1_TAG_UTF8_STRING: u32 = 12;
const ASN1_TAG_SEQUENCE: u32 = 16;
const ASN1_TAG_SET: u32 = 17;
const ASN1_TAG_NUMERIC_STRING: u32 = 18;
const ASN1_TAG_PRINTABLE_STRING: u32 = 19;
const ASN1_TAG_T61_STRING: u32 = 20;
const ASN1_TAG_IA5_STRING: u32 = 22;
const ASN1_TAG_UTC_TIME: u32 = 23;
const ASN1_TAG_GENERALIZED_TIME: u32 = 24;
const ASN1_TAG_VISIBLE_STRING: u32 = 26;
const ASN1_TAG_UNIVERSAL_STRING: u32 = 28;
const ASN1_TAG_BMP_STRING: u32 = 30;

const OPENSSL_HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// Raw ASN.1 TLV value inside a Distinguished Name `AttributeTypeAndValue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asn1RawValue {
    pub class: u8,
    pub tag: u32,
    pub is_compound: bool,
    pub bytes: Vec<u8>,
}

/// Single `AttributeTypeAndValue` parsed in exact wire order from a Distinguished Name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinguishedNameAttribute {
    pub oid: String,
    pub value: Asn1RawValue,
}

/// Parses a DER-encoded X.509 `Name` (`RDNSequence`) preserving every RDN and multi-valued
/// `AttributeTypeAndValue` in exact wire order (`certificate_subject.go:parseDistinguishedName`).
pub fn parse_distinguished_name(raw_name: &[u8]) -> Result<Vec<Vec<DistinguishedNameAttribute>>> {
    let (name_sequence, trailing) =
        read_asn1_raw_value(raw_name).ok_or_else(|| Error::msg("malformed certificate name"))?;
    if !trailing.is_empty()
        || name_sequence.class != ASN1_CLASS_UNIVERSAL
        || name_sequence.tag != ASN1_TAG_SEQUENCE
        || !name_sequence.is_compound
    {
        return Err(Error::msg("malformed certificate name"));
    }

    let mut relative_names = Vec::new();
    let mut remaining = name_sequence.bytes.as_slice();
    while !remaining.is_empty() {
        let (relative_name, next_remaining) = read_asn1_raw_value(remaining)
            .ok_or_else(|| Error::msg("malformed certificate relative name"))?;
        if relative_name.class != ASN1_CLASS_UNIVERSAL
            || relative_name.tag != ASN1_TAG_SET
            || !relative_name.is_compound
        {
            return Err(Error::msg("malformed certificate relative name"));
        }
        remaining = next_remaining;

        let mut attributes = Vec::new();
        let mut attribute_bytes = relative_name.bytes.as_slice();
        while !attribute_bytes.is_empty() {
            let (attr_seq, next_attr_bytes) = read_asn1_raw_value(attribute_bytes)
                .ok_or_else(|| Error::msg("malformed certificate name attribute"))?;
            if attr_seq.class != ASN1_CLASS_UNIVERSAL
                || attr_seq.tag != ASN1_TAG_SEQUENCE
                || !attr_seq.is_compound
            {
                return Err(Error::msg("malformed certificate name attribute"));
            }
            attribute_bytes = next_attr_bytes;

            let (oid_raw, after_oid) = read_asn1_raw_value(&attr_seq.bytes)
                .ok_or_else(|| Error::msg("malformed certificate attribute type"))?;
            if oid_raw.class != ASN1_CLASS_UNIVERSAL || oid_raw.tag != 6 || oid_raw.is_compound {
                return Err(Error::msg("malformed certificate attribute type"));
            }
            let oid = decode_der_oid_string(&oid_raw.bytes)
                .ok_or_else(|| Error::msg("malformed certificate attribute OID"))?;
            let (value_raw, attr_trailing) = read_asn1_raw_value(after_oid)
                .ok_or_else(|| Error::msg("malformed certificate attribute value"))?;
            if !attr_trailing.is_empty() {
                return Err(Error::msg("trailing bytes in certificate attribute"));
            }
            attributes.push(DistinguishedNameAttribute {
                oid,
                value: value_raw,
            });
        }
        relative_names.push(attributes);
    }
    Ok(relative_names)
}

/// Renders a DER-encoded X.509 subject identically to OpenVPN's `x509_get_subject`
/// (`X509_NAME_print_ex` with `XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN | ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL`).
pub fn format_certificate_subject(raw_subject: &[u8]) -> Result<String> {
    let relative_names = parse_distinguished_name(raw_subject)?;
    let mut output = String::new();
    let mut rendered_count = 0usize;
    for attributes in &relative_names {
        for (attribute_index, attribute) in attributes.iter().enumerate() {
            if rendered_count > 0 {
                if attribute_index > 0 {
                    output.push_str(" + ");
                } else {
                    output.push_str(", ");
                }
            }
            rendered_count += 1;
            output.push_str(&openssl_attribute_type_name(&attribute.oid));
            output.push('=');
            let value = print_attribute_value(&attribute.value)?;
            output.push_str(&value);
        }
    }
    if rendered_count == 0 {
        return Err(Error::msg("empty certificate subject"));
    }
    Ok(output)
}

/// Extracts an X.509 username field identically to OpenVPN's `extract_x509_field_ssl` +
/// `string_mod_remap_name`: takes the last matching attribute, widens to UTF-8, truncates at NUL
/// and `CERTIFICATE_USERNAME_LENGTH` (64 bytes), and remaps control characters to `'_'`.
pub fn certificate_username(raw_subject: &[u8], attribute_oid: &str) -> Result<String> {
    match extract_certificate_username_optional(raw_subject, attribute_oid)? {
        Some(username) => Ok(username),
        None => Err(Error::msg(format!(
            "certificate subject carries no {} attribute",
            openssl_attribute_type_name(attribute_oid)
        ))),
    }
}

/// Extracts the Common Name (`CN`, OID `2.5.4.3`), returning an error if no `CN` attribute exists.
pub fn extract_common_name(raw_subject: &[u8]) -> Result<String> {
    certificate_username(raw_subject, COMMON_NAME_ATTRIBUTE_OID)
}

/// Extracts the Common Name (`CN`, OID `2.5.4.3`) if present, or `Ok(None)` if the subject omits `CN`.
pub fn extract_common_name_optional(raw_subject: &[u8]) -> Result<Option<String>> {
    extract_certificate_username_optional(raw_subject, COMMON_NAME_ATTRIBUTE_OID)
}

fn extract_certificate_username_optional(
    raw_subject: &[u8],
    attribute_oid: &str,
) -> Result<Option<String>> {
    let relative_names = parse_distinguished_name(raw_subject)?;
    let mut selected_value: Option<&Asn1RawValue> = None;
    for attributes in &relative_names {
        for attribute in attributes {
            if attribute.oid == attribute_oid {
                selected_value = Some(&attribute.value);
            }
        }
    }
    let Some(selected) = selected_value else {
        return Ok(None);
    };
    let character_width = openssl_character_width(selected);
    if character_width < 0 {
        return Err(Error::msg("certificate subject attribute is not a string"));
    }
    let mut username = if character_width > 0 {
        convert_openssl_wide_string(&selected.bytes, character_width as usize)?
    } else {
        selected.bytes.clone()
    };
    if let Some(terminator) = username.iter().position(|&b| b == 0) {
        username.truncate(terminator);
    }
    if username.len() > CERTIFICATE_USERNAME_LENGTH {
        username.truncate(CERTIFICATE_USERNAME_LENGTH);
    }
    Ok(Some(remap_non_printable_characters(&username)))
}

/// Verifies `--verify-x509-name` (`""`/`"subject"`, `"name"`, `"name-prefix"`) against `raw_subject`,
/// returning `ErrorKind::PeerCertificateName` on mismatch.
pub fn verify_x509_name(raw_subject: &[u8], expected_name: &str, verify_type: &str) -> Result<()> {
    if expected_name.is_empty() {
        return Ok(());
    }
    match verify_type {
        "" | "subject" => {
            let subject = format_certificate_subject(raw_subject)?;
            if subject != expected_name {
                return Err(Error::sentinel(ErrorKind::PeerCertificateName));
            }
        }
        "name" => {
            let username = extract_common_name(raw_subject)?;
            if username != expected_name {
                return Err(Error::sentinel(ErrorKind::PeerCertificateName));
            }
        }
        "name-prefix" => {
            let username = extract_common_name(raw_subject)?;
            if !username.starts_with(expected_name) {
                return Err(Error::sentinel(ErrorKind::PeerCertificateName));
            }
        }
        _ => {
            return Err(Error::msg(format!(
                "unknown X.509 name type: {verify_type}"
            )));
        }
    }
    Ok(())
}

/// Maps an attribute OID to its OpenSSL short name (`OBJ_nid2sn`), falling back to the dotted
/// numeric OID truncated to 79 characters (`OBJ_obj2txt` 80-byte buffer).
pub fn openssl_attribute_type_name(attribute_oid: &str) -> String {
    if let Some(short_name) = lookup_openssl_short_name(attribute_oid) {
        return short_name.to_string();
    }
    if attribute_oid.len() > 79 {
        attribute_oid[..79].to_string()
    } else {
        attribute_oid.to_string()
    }
}

fn openssl_character_width(value: &Asn1RawValue) -> i32 {
    if value.class != ASN1_CLASS_UNIVERSAL {
        return -1;
    }
    match value.tag {
        ASN1_TAG_UTF8_STRING => 0,
        ASN1_TAG_NUMERIC_STRING
        | ASN1_TAG_PRINTABLE_STRING
        | ASN1_TAG_T61_STRING
        | ASN1_TAG_IA5_STRING
        | ASN1_TAG_UTC_TIME
        | ASN1_TAG_GENERALIZED_TIME
        | ASN1_TAG_VISIBLE_STRING => 1,
        ASN1_TAG_BMP_STRING => 2,
        ASN1_TAG_UNIVERSAL_STRING => 4,
        _ => -1,
    }
}

fn print_attribute_value(value: &Asn1RawValue) -> Result<String> {
    let mut character_width = openssl_character_width(value);
    if character_width == 0 {
        return Ok(escape_openssl_control_characters(&value.bytes));
    }
    if character_width < 0 {
        character_width = 1;
    }
    let converted = convert_openssl_wide_string(&value.bytes, character_width as usize)?;
    Ok(escape_openssl_control_characters(&converted))
}

fn convert_openssl_wide_string(content: &[u8], character_width: usize) -> Result<Vec<u8>> {
    if character_width == 0 || !content.len().is_multiple_of(character_width) {
        return Err(Error::msg("malformed certificate name attribute value"));
    }
    let mut converted = Vec::with_capacity(content.len());
    for chunk in content.chunks_exact(character_width) {
        let mut character: u32 = 0;
        for &unit in chunk {
            character = (character << 8) | u32::from(unit);
        }
        append_openssl_utf8(&mut converted, character);
    }
    Ok(converted)
}

fn append_openssl_utf8(destination: &mut Vec<u8>, character: u32) {
    if character < 0x80 {
        destination.push(character as u8);
    } else if character < 0x800 {
        destination.push((((character >> 6) as u8) & 0x1f) | 0xc0);
        destination.push(((character as u8) & 0x3f) | 0x80);
    } else if character < 0x10000 {
        destination.push((((character >> 12) as u8) & 0x0f) | 0xe0);
        destination.push((((character >> 6) as u8) & 0x3f) | 0x80);
        destination.push(((character as u8) & 0x3f) | 0x80);
    } else if character < 0x200000 {
        destination.push((((character >> 18) as u8) & 0x07) | 0xf0);
        destination.push((((character >> 12) as u8) & 0x3f) | 0x80);
        destination.push((((character >> 6) as u8) & 0x3f) | 0x80);
        destination.push(((character as u8) & 0x3f) | 0x80);
    } else if character < 0x4000000 {
        destination.push((((character >> 24) as u8) & 0x03) | 0xf8);
        destination.push((((character >> 18) as u8) & 0x3f) | 0x80);
        destination.push((((character >> 12) as u8) & 0x3f) | 0x80);
        destination.push((((character >> 6) as u8) & 0x3f) | 0x80);
        destination.push(((character as u8) & 0x3f) | 0x80);
    } else {
        destination.push((((character >> 30) as u8) & 0x01) | 0xfc);
        destination.push((((character >> 24) as u8) & 0x3f) | 0x80);
        destination.push((((character >> 18) as u8) & 0x3f) | 0x80);
        destination.push((((character >> 12) as u8) & 0x3f) | 0x80);
        destination.push((((character >> 6) as u8) & 0x3f) | 0x80);
        destination.push(((character as u8) & 0x3f) | 0x80);
    }
}

fn escape_openssl_control_characters(value: &[u8]) -> String {
    let mut out = Vec::with_capacity(value.len());
    for &character in value {
        if character < 0x20 || character == 0x7f {
            out.push(b'\\');
            out.push(OPENSSL_HEX_DIGITS[usize::from(character >> 4)]);
            out.push(OPENSSL_HEX_DIGITS[usize::from(character & 0x0f)]);
        } else if character == b'\\' {
            out.extend_from_slice(b"\\\\");
        } else {
            out.push(character);
        }
    }
    match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

fn remap_non_printable_characters(value: &[u8]) -> String {
    let mut remapped = Vec::with_capacity(value.len());
    for &character in value {
        if character < 0x20 || character == 0x7f {
            remapped.push(b'_');
        } else {
            remapped.push(character);
        }
    }
    match String::from_utf8(remapped) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

fn read_asn1_raw_value(input: &[u8]) -> Option<(Asn1RawValue, &[u8])> {
    let &first = input.first()?;
    let class = (first >> 6) & 0x03;
    let is_compound = (first & 0x20) != 0;
    let mut pos = 1usize;
    let low_tag = first & 0x1f;
    let tag: u32 = if low_tag < 0x1f {
        u32::from(low_tag)
    } else {
        if *input.get(pos)? == 0x80 {
            return None;
        }
        let mut t: u32 = 0;
        loop {
            let &b = input.get(pos)?;
            pos += 1;
            t = t.checked_shl(7)? | u32::from(b & 0x7f);
            if (b & 0x80) == 0 {
                break;
            }
        }
        if t < 0x1f {
            return None;
        }
        t
    };

    let &len_byte = input.get(pos)?;
    pos += 1;
    let len = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > std::mem::size_of::<usize>() {
            return None;
        }
        let octets = input.get(pos..pos + num_octets)?;
        if octets[0] == 0 {
            return None;
        }
        pos += num_octets;
        let mut length = 0usize;
        for &b in octets {
            length = length.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        if length < 0x80 {
            return None;
        }
        length
    };

    let end = pos.checked_add(len)?;
    let bytes = input.get(pos..end)?.to_vec();
    let rest = input.get(end..)?;
    Some((
        Asn1RawValue {
            class,
            tag,
            is_compound,
            bytes,
        },
        rest,
    ))
}

fn lookup_openssl_short_name(oid: &str) -> Option<&'static str> {
    match oid {
        "0.9.2342.19200300.100.1.1" => Some("UID"),
        "0.9.2342.19200300.100.1.2" => Some("textEncodedORAddress"),
        "0.9.2342.19200300.100.1.3" => Some("mail"),
        "0.9.2342.19200300.100.1.4" => Some("info"),
        "0.9.2342.19200300.100.1.5" => Some("favouriteDrink"),
        "0.9.2342.19200300.100.1.6" => Some("roomNumber"),
        "0.9.2342.19200300.100.1.7" => Some("photo"),
        "0.9.2342.19200300.100.1.8" => Some("userClass"),
        "0.9.2342.19200300.100.1.9" => Some("host"),
        "0.9.2342.19200300.100.1.10" => Some("manager"),
        "0.9.2342.19200300.100.1.11" => Some("documentIdentifier"),
        "0.9.2342.19200300.100.1.12" => Some("documentTitle"),
        "0.9.2342.19200300.100.1.13" => Some("documentVersion"),
        "0.9.2342.19200300.100.1.14" => Some("documentAuthor"),
        "0.9.2342.19200300.100.1.15" => Some("documentLocation"),
        "0.9.2342.19200300.100.1.20" => Some("homeTelephoneNumber"),
        "0.9.2342.19200300.100.1.21" => Some("secretary"),
        "0.9.2342.19200300.100.1.22" => Some("otherMailbox"),
        "0.9.2342.19200300.100.1.23" => Some("lastModifiedTime"),
        "0.9.2342.19200300.100.1.24" => Some("lastModifiedBy"),
        "0.9.2342.19200300.100.1.25" => Some("DC"),
        "0.9.2342.19200300.100.1.26" => Some("aRecord"),
        "0.9.2342.19200300.100.1.27" => Some("pilotAttributeType27"),
        "0.9.2342.19200300.100.1.28" => Some("mXRecord"),
        "0.9.2342.19200300.100.1.29" => Some("nSRecord"),
        "0.9.2342.19200300.100.1.30" => Some("sOARecord"),
        "0.9.2342.19200300.100.1.31" => Some("cNAMERecord"),
        "0.9.2342.19200300.100.1.37" => Some("associatedDomain"),
        "0.9.2342.19200300.100.1.38" => Some("associatedName"),
        "0.9.2342.19200300.100.1.39" => Some("homePostalAddress"),
        "0.9.2342.19200300.100.1.40" => Some("personalTitle"),
        "0.9.2342.19200300.100.1.41" => Some("mobileTelephoneNumber"),
        "0.9.2342.19200300.100.1.42" => Some("pagerTelephoneNumber"),
        "0.9.2342.19200300.100.1.43" => Some("friendlyCountryName"),
        "0.9.2342.19200300.100.1.44" => Some("uid"),
        "0.9.2342.19200300.100.1.45" => Some("organizationalStatus"),
        "0.9.2342.19200300.100.1.46" => Some("janetMailbox"),
        "0.9.2342.19200300.100.1.47" => Some("mailPreferenceOption"),
        "0.9.2342.19200300.100.1.48" => Some("buildingName"),
        "0.9.2342.19200300.100.1.49" => Some("dSAQuality"),
        "0.9.2342.19200300.100.1.50" => Some("singleLevelQuality"),
        "0.9.2342.19200300.100.1.51" => Some("subtreeMinimumQuality"),
        "0.9.2342.19200300.100.1.52" => Some("subtreeMaximumQuality"),
        "0.9.2342.19200300.100.1.53" => Some("personalSignature"),
        "0.9.2342.19200300.100.1.54" => Some("dITRedirect"),
        "0.9.2342.19200300.100.1.55" => Some("audio"),
        "0.9.2342.19200300.100.1.56" => Some("documentPublisher"),
        "1.2.840.113549.1.9.1" => Some("emailAddress"),
        "1.2.840.113549.1.9.2" => Some("unstructuredName"),
        "1.2.840.113549.1.9.8" => Some("unstructuredAddress"),
        "1.3.6.1.4.1.311.60.2.1.1" => Some("jurisdictionL"),
        "1.3.6.1.4.1.311.60.2.1.2" => Some("jurisdictionST"),
        "1.3.6.1.4.1.311.60.2.1.3" => Some("jurisdictionC"),
        "2.5.4.3" => Some("CN"),
        "2.5.4.4" => Some("SN"),
        "2.5.4.5" => Some("serialNumber"),
        "2.5.4.6" => Some("C"),
        "2.5.4.7" => Some("L"),
        "2.5.4.8" => Some("ST"),
        "2.5.4.9" => Some("street"),
        "2.5.4.10" => Some("O"),
        "2.5.4.11" => Some("OU"),
        "2.5.4.12" => Some("title"),
        "2.5.4.13" => Some("description"),
        "2.5.4.14" => Some("searchGuide"),
        "2.5.4.15" => Some("businessCategory"),
        "2.5.4.16" => Some("postalAddress"),
        "2.5.4.17" => Some("postalCode"),
        "2.5.4.18" => Some("postOfficeBox"),
        "2.5.4.19" => Some("physicalDeliveryOfficeName"),
        "2.5.4.20" => Some("telephoneNumber"),
        "2.5.4.21" => Some("telexNumber"),
        "2.5.4.22" => Some("teletexTerminalIdentifier"),
        "2.5.4.23" => Some("facsimileTelephoneNumber"),
        "2.5.4.24" => Some("x121Address"),
        "2.5.4.25" => Some("internationaliSDNNumber"),
        "2.5.4.26" => Some("registeredAddress"),
        "2.5.4.27" => Some("destinationIndicator"),
        "2.5.4.28" => Some("preferredDeliveryMethod"),
        "2.5.4.29" => Some("presentationAddress"),
        "2.5.4.30" => Some("supportedApplicationContext"),
        "2.5.4.31" => Some("member"),
        "2.5.4.32" => Some("owner"),
        "2.5.4.33" => Some("roleOccupant"),
        "2.5.4.34" => Some("seeAlso"),
        "2.5.4.35" => Some("userPassword"),
        "2.5.4.36" => Some("userCertificate"),
        "2.5.4.37" => Some("cACertificate"),
        "2.5.4.38" => Some("authorityRevocationList"),
        "2.5.4.39" => Some("certificateRevocationList"),
        "2.5.4.40" => Some("crossCertificatePair"),
        "2.5.4.41" => Some("name"),
        "2.5.4.42" => Some("GN"),
        "2.5.4.43" => Some("initials"),
        "2.5.4.44" => Some("generationQualifier"),
        "2.5.4.45" => Some("x500UniqueIdentifier"),
        "2.5.4.46" => Some("dnQualifier"),
        "2.5.4.47" => Some("enhancedSearchGuide"),
        "2.5.4.48" => Some("protocolInformation"),
        "2.5.4.49" => Some("distinguishedName"),
        "2.5.4.50" => Some("uniqueMember"),
        "2.5.4.51" => Some("houseIdentifier"),
        "2.5.4.52" => Some("supportedAlgorithms"),
        "2.5.4.53" => Some("deltaRevocationList"),
        "2.5.4.54" => Some("dmdName"),
        "2.5.4.65" => Some("pseudonym"),
        "2.5.4.72" => Some("role"),
        "2.5.4.97" => Some("organizationIdentifier"),
        "2.5.4.98" => Some("c3"),
        "2.5.4.99" => Some("n3"),
        "2.5.4.100" => Some("dnsName"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = payload.len();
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
        out.extend_from_slice(payload);
        out
    }

    fn encode_oid(arcs: &[u64]) -> Vec<u8> {
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            if arc == 0 {
                body.push(0);
                continue;
            }
            let mut bytes = Vec::new();
            let mut v = arc;
            while v > 0 {
                bytes.push((v & 0x7f) as u8);
                v >>= 7;
            }
            bytes.reverse();
            let last = bytes.len() - 1;
            for (i, b) in bytes.iter_mut().enumerate() {
                if i < last {
                    *b |= 0x80;
                }
            }
            body.extend_from_slice(&bytes);
        }
        encode_tlv(0x06, &body)
    }

    fn encode_atv(oid: &[u64], str_tag: u8, value: &[u8]) -> Vec<u8> {
        let mut inner = encode_oid(oid);
        inner.extend_from_slice(&encode_tlv(str_tag, value));
        encode_tlv(0x30, &inner)
    }

    fn encode_rdn(atvs: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for atv in atvs {
            inner.extend_from_slice(atv);
        }
        encode_tlv(0x31, &inner)
    }

    #[test]
    fn formats_multi_valued_rdn_and_verifies_x509_name_modes() {
        // Exact structure from `verify_x509_name_subject_interop_test.go`
        let raw_subject = encode_tlv(
            0x30,
            &[
                encode_rdn(&[encode_atv(&[2, 5, 4, 6], 0x13, b"US")]),
                encode_rdn(&[
                    encode_atv(&[2, 5, 4, 10], 0x0c, b"Interop-Org"),
                    encode_atv(&[2, 5, 4, 11], 0x0c, b"Interop-Uni"),
                ]),
                encode_rdn(&[encode_atv(&[2, 5, 4, 5], 0x13, b"4711")]),
                encode_rdn(&[encode_atv(
                    &[2, 5, 4, 3],
                    0x0c,
                    b"openvpn-verify-x509-name-server",
                )]),
                encode_rdn(&[encode_atv(&[2, 5, 4, 41], 0x0c, b"x509-name-subject")]),
                encode_rdn(&[encode_atv(
                    &[1, 2, 840, 113549, 1, 9, 1],
                    0x16,
                    b"server@example.invalid",
                )]),
            ]
            .concat(),
        );

        let expected = "C=US, O=Interop-Org + OU=Interop-Uni, serialNumber=4711, CN=openvpn-verify-x509-name-server, name=x509-name-subject, emailAddress=server@example.invalid";
        assert_eq!(format_certificate_subject(&raw_subject).unwrap(), expected);

        verify_x509_name(&raw_subject, expected, "").unwrap();
        verify_x509_name(&raw_subject, expected, "subject").unwrap();
        verify_x509_name(&raw_subject, "openvpn-verify-x509-name-server", "name").unwrap();
        verify_x509_name(&raw_subject, "openvpn-verify-", "name-prefix").unwrap();

        assert!(
            verify_x509_name(&raw_subject, "wrong", "name")
                .unwrap_err()
                .is(ErrorKind::PeerCertificateName)
        );
        assert!(
            verify_x509_name(&raw_subject, "wrong-", "name-prefix")
                .unwrap_err()
                .is(ErrorKind::PeerCertificateName)
        );
    }

    #[test]
    fn control_character_escaping_and_username_truncation_remapping() {
        let cn_bytes = [
            b'a', b'\\', b'b', 0x01, 0x7f, b'c', 0x00, b'i', b'g', b'n', b'o', b'r', b'e', b'd',
        ];
        let raw_subject = encode_tlv(
            0x30,
            &encode_rdn(&[encode_atv(&[2, 5, 4, 3], 0x0c, &cn_bytes)]),
        );
        assert_eq!(
            format_certificate_subject(&raw_subject).unwrap(),
            r"CN=a\\b\01\7Fc\00ignored"
        );
        // `certificate_username` truncates at NUL and remaps control bytes to '_'
        assert_eq!(extract_common_name(&raw_subject).unwrap(), r"a\b__c");

        // Last CN wins and truncates at 64 bytes
        let long_cn = "x".repeat(80);
        let two_cn_subject = encode_tlv(
            0x30,
            &[
                encode_rdn(&[encode_atv(&[2, 5, 4, 3], 0x0c, b"first-cn")]),
                encode_rdn(&[encode_atv(&[2, 5, 4, 3], 0x0c, long_cn.as_bytes())]),
            ]
            .concat(),
        );
        assert_eq!(
            extract_common_name(&two_cn_subject).unwrap(),
            "x".repeat(64)
        );

        // BMPString widening (0x1e) for "AB"
        let bmp_subject = encode_tlv(
            0x30,
            &encode_rdn(&[encode_atv(&[2, 5, 4, 3], 0x1e, &[0x00, b'A', 0x00, b'B'])]),
        );
        assert_eq!(extract_common_name(&bmp_subject).unwrap(), "AB");
    }
}
