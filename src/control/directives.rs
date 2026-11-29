use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::options::TunnelConfiguration;

pub const PUSH_REQUEST_PAYLOAD: &str = "PUSH_REQUEST";
pub const LEGACY_PULL_REQUEST_PAYLOAD: &str = "PULL_REQUEST";
pub const PUSH_REPLY_PAYLOAD_PREFIX: &str = "PUSH_REPLY";
pub const PUSH_UPDATE_PAYLOAD_PREFIX: &str = "PUSH_UPDATE";

/// Upstream `send_control_channel_string` (`sig.c`) NUL-terminated `"EXIT"` payload.
pub const TLS_CONTROL_CHANNEL_EXIT_PAYLOAD: &[u8] = b"EXIT\0";

/// Upstream `send_push_reply` (`push.c`) `protocol-flags` token for control-channel exit notify.
pub const TLS_PROTOCOL_FLAG_CC_EXIT: &str = "cc-exit";

/// Upstream `options.c` `key-derivation` / `protocol-flags` token for RFC 5705 TLS key material export.
pub const TLS_PROTOCOL_FLAG_TLS_KEY_MATERIAL_EXPORT: &str = "tls-ekm";

/// `MAX_PARMS` (`options.h`); `apply_push_options` calls `parse_line` with `SIZE(p) - 1` parameter slots.
pub const PUSHED_OPTION_LINE_MAX_PARAMETERS: usize = 16;

/// Classified TLS control-channel command (`control_directives.go:tlsControlDirective`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TlsControlDirective {
    #[default]
    Unknown,
    AuthFailed,
    AuthPending,
    PushRequest,
    PushReply,
    Restart,
    Halt,
    Exit,
    InfoPre,
    Info,
    CrResponse,
}

/// Normalizes a control-channel byte record by stripping NUL terminators and surrounding whitespace
/// (`pull_options.go:normalizeControlPayload`).
pub fn normalize_control_payload(payload: &[u8]) -> String {
    let start = payload
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(payload.len());
    let without_leading_nul = &payload[start..];
    let end = without_leading_nul
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(without_leading_nul.len());
    String::from_utf8_lossy(&without_leading_nul[..end])
        .trim()
        .to_string()
}

/// Truncates `payload` at the first NUL byte and trims whitespace (`h_rust_support.go:normalizeTLSControlMessage`).
pub fn normalize_tls_control_message(payload: &[u8]) -> String {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    String::from_utf8_lossy(&payload[..end]).trim().to_string()
}

/// Ensures `payload` ends with a trailing NUL (`0x00`) byte for sending over the TLS control stream
/// (`server_session.go:tlsControlStringPayload`).
pub fn tls_control_string_payload(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return vec![0];
    }
    if payload.last() == Some(&0) {
        return payload.to_vec();
    }
    let mut terminated = Vec::with_capacity(payload.len() + 1);
    terminated.extend_from_slice(payload);
    terminated.push(0);
    terminated
}

/// Formats a client `CR_RESPONSE,<base64>` NUL-terminated control payload (`manage.c:man_send_cc_message`).
pub fn format_cr_response_payload(secret: &str) -> Vec<u8> {
    let mut message = String::from("CR_RESPONSE,");
    message.push_str(&BASE64_STANDARD.encode(secret.as_bytes()));
    tls_control_string_payload(message.as_bytes())
}

/// Parses and base64-decodes a `CR_RESPONSE,<base64>` control payload.
pub fn parse_cr_response_payload(payload: &[u8]) -> Option<String> {
    let normalized = normalize_control_payload(payload);
    let (prefix, encoded) = normalized.split_once(',')?;
    if !prefix.trim().eq_ignore_ascii_case("CR_RESPONSE") {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(encoded.trim()).ok()?;
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

/// Classifies an incoming TLS control-channel message (`control_directives.go:classifyTLSControlDirective`).
///
/// Checks `INFO_PRE` before `INFO` to match upstream `parse_incoming_control_channel_command`.
pub fn classify_tls_control_directive(payload: &[u8]) -> TlsControlDirective {
    let normalized = normalize_control_payload(payload);
    if normalized.is_empty() {
        return TlsControlDirective::Unknown;
    }
    let upper = normalized.to_ascii_uppercase();
    if upper == "AUTH_FAILED" || upper.starts_with("AUTH_FAILED,") {
        TlsControlDirective::AuthFailed
    } else if upper == "AUTH_PENDING" || upper.starts_with("AUTH_PENDING,") {
        TlsControlDirective::AuthPending
    } else if upper == PUSH_REQUEST_PAYLOAD || upper == LEGACY_PULL_REQUEST_PAYLOAD {
        TlsControlDirective::PushRequest
    } else if upper.starts_with("PUSH_") {
        TlsControlDirective::PushReply
    } else if upper == "RESTART" || upper.starts_with("RESTART,") {
        TlsControlDirective::Restart
    } else if upper == "HALT" || upper.starts_with("HALT,") {
        TlsControlDirective::Halt
    } else if upper == "INFO_PRE" || upper.starts_with("INFO_PRE,") {
        TlsControlDirective::InfoPre
    } else if upper == "INFO" || upper.starts_with("INFO,") {
        TlsControlDirective::Info
    } else if upper == "CR_RESPONSE" || upper.starts_with("CR_RESPONSE,") {
        TlsControlDirective::CrResponse
    } else if upper == "EXIT" || upper.starts_with("EXIT,") {
        TlsControlDirective::Exit
    } else {
        TlsControlDirective::Unknown
    }
}

/// Upstream `space()` (`options.c`): counts terminating NUL and C whitespace as parameter separators.
pub const fn is_pushed_option_line_space(character: u8) -> bool {
    matches!(character, 0 | b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionLineParseState {
    Initial,
    Quoted,
    Unquoted,
    Done,
    SingleQuoted,
}

/// Splits a `PUSH_REPLY` / `PUSH_UPDATE` payload into `(command_name, option_lines)` using a raw `,`
/// separator with NO comma-level escaping (`apply_push_options` / `buf_parse(buf, ',')` in `options.c`).
pub fn split_push_reply_payload_lines(payload: &[u8]) -> Option<(String, Vec<String>)> {
    let payload_value = normalize_control_payload(payload);
    if payload_value.is_empty() {
        return None;
    }
    let mut iter = payload_value.split(',');
    let command_name = iter.next()?.trim();
    if !command_name.eq_ignore_ascii_case(PUSH_REPLY_PAYLOAD_PREFIX)
        && !command_name.eq_ignore_ascii_case(PUSH_UPDATE_PAYLOAD_PREFIX)
    {
        return None;
    }
    let lines = iter.map(ToOwned::to_owned).collect();
    Some((command_name.to_string(), lines))
}

/// Exact port of upstream `parse_line` (`options.c` / `pull_options.go:parsePushedOptionLine`):
/// - Backslash (`\`) quotes the next character outside single quotes, ONLY when followed by
///   `\`, `"`, or whitespace/NUL — any other character rejects the entire line (`None`).
/// - Trailing backslash or unbalanced quotes (`"` or `'`) reject the entire line (`None`).
/// - Single quotes (`'...'`) suppress backslash processing completely.
/// - `;` or `#` at the start of a parameter comments out the remainder of the line.
/// - Caps parsed parameters at `PUSHED_OPTION_LINE_MAX_PARAMETERS` (`16`).
pub fn parse_pushed_option_line(line: &str) -> Option<Vec<String>> {
    let bytes = line.as_bytes();
    let mut parameters: Vec<String> = Vec::with_capacity(4);
    let mut parameter: Vec<u8> = Vec::new();
    let mut state = OptionLineParseState::Initial;
    let mut backslash = false;

    for index in 0..=bytes.len() {
        let character = if index < bytes.len() { bytes[index] } else { 0 };

        if !backslash && character == b'\\' && state != OptionLineParseState::SingleQuoted {
            backslash = true;
            continue;
        }
        if backslash
            && character != b'\\'
            && character != b'"'
            && !is_pushed_option_line_space(character)
        {
            return None;
        }

        let mut stored: u8 = 0;
        match state {
            OptionLineParseState::Initial => {
                if !is_pushed_option_line_space(character) {
                    if character == b';' || character == b'#' {
                        break;
                    }
                    if !backslash && character == b'"' {
                        state = OptionLineParseState::Quoted;
                    } else if !backslash && character == b'\'' {
                        state = OptionLineParseState::SingleQuoted;
                    } else {
                        stored = character;
                        state = OptionLineParseState::Unquoted;
                    }
                }
            }
            OptionLineParseState::Unquoted => {
                if !backslash && is_pushed_option_line_space(character) {
                    state = OptionLineParseState::Done;
                } else {
                    stored = character;
                }
            }
            OptionLineParseState::Quoted => {
                if !backslash && character == b'"' {
                    state = OptionLineParseState::Done;
                } else {
                    stored = character;
                }
            }
            OptionLineParseState::SingleQuoted => {
                if character == b'\'' {
                    state = OptionLineParseState::Done;
                } else {
                    stored = character;
                }
            }
            OptionLineParseState::Done => {}
        }

        if state == OptionLineParseState::Done {
            let text = String::from_utf8(std::mem::take(&mut parameter)).ok()?;
            parameters.push(text);
            state = OptionLineParseState::Initial;
            if parameters.len() >= PUSHED_OPTION_LINE_MAX_PARAMETERS {
                break;
            }
        }
        backslash = false;
        if stored != 0 {
            parameter.push(stored);
        }
    }

    if state != OptionLineParseState::Initial || parameters.is_empty() {
        return None;
    }
    Some(parameters)
}

/// Returns `true` when `cc-exit` was negotiated in pushed `protocol-flags` (`control_directives.go`).
pub fn should_send_cc_exit_over_control_channel(
    tunnel_configuration: &TunnelConfiguration,
) -> bool {
    tunnel_configuration
        .protocol_flags
        .iter()
        .any(|flag| flag.trim().eq_ignore_ascii_case(TLS_PROTOCOL_FLAG_CC_EXIT))
}

/// Returns `true` when RFC 5705 `tls-ekm` key derivation is active (`control_directives.go`).
pub fn tunnel_uses_key_material_export(tunnel_configuration: &TunnelConfiguration) -> bool {
    if tunnel_configuration
        .key_derivation
        .trim()
        .eq_ignore_ascii_case(TLS_PROTOCOL_FLAG_TLS_KEY_MATERIAL_EXPORT)
    {
        return true;
    }
    tunnel_configuration.protocol_flags.iter().any(|flag| {
        flag.trim()
            .eq_ignore_ascii_case(TLS_PROTOCOL_FLAG_TLS_KEY_MATERIAL_EXPORT)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directive_escaping_matches_openvpn_parse_line_interop() {
        // Exact case from push_reply_option_escaping_interop_test.go:
        // On wire: `dhcp-option DOMAIN pushed\\backslash.example` -> parsed as `DOMAIN pushed\backslash.example`
        let parsed =
            parse_pushed_option_line(r#"dhcp-option DOMAIN pushed\\backslash.example"#).unwrap();
        assert_eq!(
            parsed,
            vec!["dhcp-option", "DOMAIN", r"pushed\backslash.example"]
        );

        // Escaped quotes and escaped spaces inside and outside double quotes
        let quoted =
            parse_pushed_option_line(r#"dhcp-option "DOMAIN my\"corp\\net" foo\ bar"#).unwrap();
        assert_eq!(
            quoted,
            vec!["dhcp-option", r#"DOMAIN my"corp\net"#, "foo bar"]
        );

        // Single quotes preserve backslashes literally
        let single = parse_pushed_option_line(r"route '10.0.0.0\24'").unwrap();
        assert_eq!(single, vec!["route", r"10.0.0.0\24"]);

        // Invalid backslash sequence (e.g. \n or \x) drops the entire option line
        assert!(parse_pushed_option_line(r"dhcp-option DOMAIN bad\escape.example").is_none());

        // Residual parse state: trailing backslash or unclosed quote drops the entire line
        assert!(parse_pushed_option_line(r#"dhcp-option "unclosed"#).is_none());
        assert!(parse_pushed_option_line(r"dhcp-option trailing\").is_none());

        // Comments at start of parameter stop parsing further parameters
        let commented = parse_pushed_option_line("ping 10 # trailing comment").unwrap();
        assert_eq!(commented, vec!["ping", "10"]);
    }

    #[test]
    fn directive_classification_orders_info_pre_before_info() {
        assert_eq!(
            classify_tls_control_directive(b"INFO_PRE,OPEN_URL:https://example.com\0"),
            TlsControlDirective::InfoPre
        );
        assert_eq!(
            classify_tls_control_directive(b"INFO,some notice\0"),
            TlsControlDirective::Info
        );
        assert_eq!(
            classify_tls_control_directive(b"PUSH_REQUEST\0"),
            TlsControlDirective::PushRequest
        );
        assert_eq!(
            classify_tls_control_directive(b"PUSH_REPLY,ping 10\0"),
            TlsControlDirective::PushReply
        );
        assert_eq!(
            classify_tls_control_directive(b"PUSH_UPDATE,route 10.9.0.0 255.255.255.0\0"),
            TlsControlDirective::PushReply
        );
        let cr = format_cr_response_payload("424242");
        assert_eq!(
            classify_tls_control_directive(&cr),
            TlsControlDirective::CrResponse
        );
        assert_eq!(parse_cr_response_payload(&cr), Some("424242".into()));
    }
}
