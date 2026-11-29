use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::control::directives::normalize_control_payload;
use crate::error::{AuthFailedAdvance, Crv1Challenge, Error, ErrorKind};
use crate::options::{ClientOptions, TunnelConfiguration};

pub const AUTH_FAILED_PAYLOAD: &str = "AUTH_FAILED";
pub const AUTH_PENDING_PAYLOAD: &str = "AUTH_PENDING";

/// Client `--auth-retry` policy (`auth.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AuthRetryMode {
    #[default]
    None,
    NoInteract,
    Interact,
}

impl AuthRetryMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NoInteract => "nointeract",
            Self::Interact => "interact",
        }
    }
}

impl std::fmt::Display for AuthRetryMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Upstream `auth_retry_get`: defaults unknown or empty `--auth-retry` values to `none`.
pub fn resolve_auth_retry_mode(value: &str) -> AuthRetryMode {
    match value {
        "nointeract" => AuthRetryMode::NoInteract,
        "interact" => AuthRetryMode::Interact,
        _ => AuthRetryMode::None,
    }
}

/// Computes the deadline for a pending authentication session upon receiving `AUTH_PENDING`
/// (`receive_auth_pending` in `push.c` / `auth.go:authPendingDeadline`).
pub fn auth_pending_deadline(options: &ClientOptions, control_record: &[u8]) -> Instant {
    auth_pending_deadline_at(options, control_record, Instant::now())
}

pub fn auth_pending_deadline_at(
    options: &ClientOptions,
    control_record: &[u8],
    now: Instant,
) -> Instant {
    let hand_window = options.timing.hand_window;
    let renegotiation_interval = options.timing.renegotiation_interval;
    let maximum_extension = hand_window.max(renegotiation_interval / 2);
    let mut extension = hand_window;
    if let Some(parsed_timeout) = parse_auth_pending_timeout(control_record) {
        extension = Duration::from_secs(u64::from(parsed_timeout));
    }
    extension = extension.min(maximum_extension);
    now + extension
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        input.get(prefix.len()..)
    } else {
        None
    }
}

/// Returns `true` if `payload` is an `AUTH_PENDING` or `AUTH_PENDING,...` control message.
pub fn is_auth_pending_payload(payload: &[u8]) -> bool {
    let normalized = normalize_control_payload(payload);
    match strip_ascii_prefix_ignore_case(&normalized, AUTH_PENDING_PAYLOAD) {
        Some("") => true,
        Some(rest) => rest.starts_with(','),
        None => false,
    }
}

/// Parses `timeout <seconds>` (or `timeout=<seconds>`) from an `AUTH_PENDING,...` payload.
pub fn parse_auth_pending_timeout(payload: &[u8]) -> Option<u32> {
    let normalized = normalize_control_payload(payload);
    let suffix = strip_ascii_prefix_ignore_case(&normalized, AUTH_PENDING_PAYLOAD)?;
    let suffix = suffix.strip_prefix(',')?;
    for field_entry in suffix.split(',') {
        let trimmed = field_entry.trim();
        let Some(after_timeout) = strip_ascii_prefix_ignore_case(trimmed, "timeout") else {
            continue;
        };
        let mut value_text = after_timeout.trim();
        if let Some(stripped) = value_text.strip_prefix('=') {
            value_text = stripped.trim();
        }
        if let Ok(parsed) = value_text.parse::<u32>() {
            return Some(parsed);
        }
    }
    None
}

/// Decodes a base64-encoded `auth-token-user` payload, truncating at any embedded NUL byte (`auth.go`).
pub fn decode_auth_token_username(encoded_username: &str) -> Option<String> {
    let decoded = BASE64_STANDARD.decode(encoded_username).ok()?;
    if decoded.is_empty() {
        return None;
    }
    let slice = match decoded.iter().position(|&b| b == 0) {
        Some(nul_idx) => &decoded[..nul_idx],
        None => &decoded[..],
    };
    Some(String::from_utf8_lossy(slice).into_owned())
}

/// Resolves `(username, auth_token)` when an `auth-token` has been pushed (`auth.go`).
pub fn resolve_auth_token_credentials(
    options: &ClientOptions,
    configuration: &TunnelConfiguration,
    staged_username: &str,
) -> Option<(String, String)> {
    if configuration.auth_token.is_empty() {
        return None;
    }
    if !configuration.auth_token_user.is_empty() {
        let username = decode_auth_token_username(&configuration.auth_token_user)?;
        return Some((username, configuration.auth_token.clone()));
    }
    let username = if !options.authentication.username.is_empty() {
        options.authentication.username.as_str()
    } else {
        staged_username
    };
    if username.is_empty() {
        return None;
    }
    Some((username.to_string(), configuration.auth_token.clone()))
}

/// Returns `true` if `payload` is an `AUTH_FAILED` or `AUTH_FAILED,...` control message.
pub fn is_auth_failed_payload(payload: &[u8]) -> bool {
    let normalized = normalize_control_payload(payload);
    match strip_ascii_prefix_ignore_case(&normalized, AUTH_FAILED_PAYLOAD) {
        Some("") => true,
        Some(rest) => rest.starts_with(','),
        None => false,
    }
}

/// Builds a server `AUTH_FAILED` or `AUTH_FAILED,<reason>` payload (without trailing NUL).
pub fn build_auth_failed_payload(reason: &str) -> Vec<u8> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        AUTH_FAILED_PAYLOAD.as_bytes().to_vec()
    } else {
        let mut out = String::with_capacity(AUTH_FAILED_PAYLOAD.len() + 1 + trimmed.len());
        out.push_str(AUTH_FAILED_PAYLOAD);
        out.push(',');
        out.push_str(trimmed);
        out.into_bytes()
    }
}

/// Parsed `AUTH_FAILED` / `AUTH_FAILED,TEMP[...]:reason` details (`auth.go:authFailedInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailedInfo {
    pub failed: bool,
    pub temporary: bool,
    pub reason: String,
    pub backoff_seconds: u32,
    pub advance: AuthFailedAdvance,
}

impl Default for AuthFailedInfo {
    fn default() -> Self {
        Self {
            failed: false,
            temporary: false,
            reason: String::new(),
            backoff_seconds: 0,
            advance: AuthFailedAdvance::NextAddress,
        }
    }
}

/// Parses `AUTH_FAILED`, `AUTH_FAILED,<reason>`, and `AUTH_FAILED,TEMP[<flags>]:<reason>`
/// with `backoff <N>` and `advance no|remote|addr` flags (`parse_auth_failed_temp`).
pub fn parse_auth_failed_payload(payload: &[u8]) -> AuthFailedInfo {
    let normalized = normalize_control_payload(payload);
    let Some(suffix) = strip_ascii_prefix_ignore_case(&normalized, AUTH_FAILED_PAYLOAD) else {
        return AuthFailedInfo::default();
    };
    if suffix.is_empty() {
        return AuthFailedInfo {
            failed: true,
            ..AuthFailedInfo::default()
        };
    }
    let Some(mut suffix) = suffix.strip_prefix(',') else {
        return AuthFailedInfo::default();
    };
    let mut info = AuthFailedInfo {
        failed: true,
        ..AuthFailedInfo::default()
    };
    let Some(after_temp) = strip_ascii_prefix_ignore_case(suffix, "TEMP") else {
        info.reason = suffix.trim().to_string();
        return info;
    };
    info.temporary = true;
    suffix = after_temp;
    if suffix.starts_with('[')
        && let Some(closing_idx) = suffix.find(']')
    {
        let bracket_content = &suffix[1..closing_idx];
        apply_auth_failed_temporary_flags(&mut info, bracket_content);
        suffix = &suffix[closing_idx + 1..];
    }
    if let Some(stripped) = suffix.strip_prefix(':') {
        suffix = stripped;
    }
    info.reason = suffix.trim().to_string();
    info
}

fn apply_auth_failed_temporary_flags(info: &mut AuthFailedInfo, bracket_content: &str) {
    for flag_entry in bracket_content.split(',') {
        let trimmed_flag = flag_entry.trim();
        if trimmed_flag.is_empty() {
            continue;
        }
        let Some((keyword, value)) = trimmed_flag.split_once(' ') else {
            continue;
        };
        let trimmed_value = value.trim();
        if keyword.eq_ignore_ascii_case("backoff") {
            if let Ok(parsed) = trimmed_value.parse::<u32>() {
                info.backoff_seconds = parsed;
            }
        } else if keyword.eq_ignore_ascii_case("advance") {
            if trimmed_value.eq_ignore_ascii_case("no") {
                info.advance = AuthFailedAdvance::Stay;
            } else if trimmed_value.eq_ignore_ascii_case("remote") {
                info.advance = AuthFailedAdvance::NextRemote;
            } else if trimmed_value.eq_ignore_ascii_case("addr") {
                info.advance = AuthFailedAdvance::NextAddress;
            }
        }
    }
}

/// Converts a raw `AUTH_FAILED` payload into the corresponding structured [`Error`]
/// (`AuthChallenge`, `AuthFailedTemporary`, `AuthFailedTerminal`, or retryable `AuthenticationFailed`).
pub fn new_auth_failed_error_from_payload(payload: &[u8], auth_retry: &str) -> Error {
    if let Some(challenge) = extract_crv1_from_auth_failed(payload) {
        return Error::auth_challenge(challenge);
    }
    let info = parse_auth_failed_payload(payload);
    if !info.failed {
        if resolve_auth_retry_mode(auth_retry) == AuthRetryMode::None {
            return Error::auth_failed_terminal(String::new());
        }
        return Error::sentinel(ErrorKind::AuthenticationFailed);
    }
    if info.temporary {
        return Error::auth_failed_temporary(info.backoff_seconds, info.advance, info.reason);
    }
    if resolve_auth_retry_mode(auth_retry) == AuthRetryMode::None {
        return Error::auth_failed_terminal(info.reason);
    }
    if info.reason.is_empty() {
        Error::sentinel(ErrorKind::AuthenticationFailed)
    } else {
        Error::new(ErrorKind::AuthenticationFailed, info.reason)
    }
}

/// Upstream `get_auth_challenge` (`misc.c`): parses `CRV1:<flags>:<state_id>:<base64_user>:<prompt>`.
///
/// Requires at least 4 colon-separated fields starting with `"CRV1"`; when exactly 4 fields
/// are present, `fields[3]` (`base64_user`) must be non-empty. Invalid base64 in `fields[3]`
/// leaves `username` empty without rejecting the challenge.
pub fn parse_crv1_challenge(challenge: &str) -> Option<Crv1Challenge> {
    let fields: Vec<&str> = challenge.splitn(5, ':').collect();
    if fields.len() < 4 || fields[0] != "CRV1" {
        return None;
    }
    if fields.len() == 4 && fields[3].is_empty() {
        return None;
    }
    let prompt = if fields.len() == 5 {
        fields[4].to_string()
    } else {
        String::new()
    };
    let username = BASE64_STANDARD
        .decode(fields[3])
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let flags = fields[1].to_string();
    Some(Crv1Challenge {
        echo: flags.contains('E'),
        response_required: flags.contains('R'),
        flags,
        state_id: fields[2].to_string(),
        username,
        prompt,
    })
}

/// Extracts a `CRV1` dynamic challenge when `payload` starts with `AUTH_FAILED,CRV1:`.
pub fn extract_crv1_from_auth_failed(payload: &[u8]) -> Option<Crv1Challenge> {
    let normalized = normalize_control_payload(payload);
    let rest = strip_ascii_prefix_ignore_case(&normalized, AUTH_FAILED_PAYLOAD)?;
    let challenge = rest.strip_prefix(',')?;
    parse_crv1_challenge(challenge)
}

/// Upstream `get_user_pass_cr` (`misc.c`): packs static challenge credentials as
/// `SCRV1:<base64(password)>:<base64(response)>`.
pub fn pack_scrv1_password(password: &str, response_secret: &str) -> String {
    let encoded_password = BASE64_STANDARD.encode(password.as_bytes());
    let encoded_response = BASE64_STANDARD.encode(response_secret.as_bytes());
    format!("SCRV1:{}:{}", encoded_password, encoded_response)
}

/// Unpacks an `SCRV1:<base64(password)>:<base64(response)>` password string into `(password, response)`.
pub fn parse_scrv1_password(packed: &str) -> Option<(String, String)> {
    let rest = packed.strip_prefix("SCRV1:")?;
    let (enc_pass, enc_resp) = rest.split_once(':')?;
    let pass_bytes = BASE64_STANDARD.decode(enc_pass).ok()?;
    let resp_bytes = BASE64_STANDARD.decode(enc_resp).ok()?;
    Some((
        String::from_utf8_lossy(&pass_bytes).into_owned(),
        String::from_utf8_lossy(&resp_bytes).into_owned(),
    ))
}

/// Upstream `get_user_pass_cr` (`misc.c`): packs dynamic challenge response as
/// `CRV1::<state_id>::<response>`.
pub fn pack_crv1_password(state_id: &str, response_secret: &str) -> String {
    format!("CRV1::{}::{}", state_id, response_secret)
}

/// Unpacks a `CRV1::<state_id>::<response>` password string into `(state_id, response)`.
pub fn parse_crv1_password(packed: &str) -> Option<(String, String)> {
    let rest = packed.strip_prefix("CRV1::")?;
    let (state_id, response) = rest.split_once("::")?;
    Some((state_id.to_string(), response.to_string()))
}

/// Remote cursor advance behavior after a session ends (`client_restart.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ClientRemoteAdvance {
    #[default]
    Stay,
    NextAddress,
    NextRemote,
}

/// Parsed server `RESTART` control directive (`client_restart.go` & upstream `push.c`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedServerRestart {
    pub preserve_session: bool,
    pub advance: ClientRemoteAdvance,
    pub reason: String,
}

/// Parses `RESTART`, `RESTART,[P],reason`, `RESTART,[N],reason`, `RESTART,[NP]:reason`, or `RESTART,reason`.
pub fn parse_server_restart(payload: &[u8]) -> ParsedServerRestart {
    let normalized = normalize_control_payload(payload);
    let mut parsed = ParsedServerRestart {
        preserve_session: false,
        advance: ClientRemoteAdvance::Stay,
        reason: String::new(),
    };
    let Some((_, tail)) = normalized.split_once(',') else {
        return parsed;
    };
    let tail = tail.trim();
    if let Some(after_open) = tail.strip_prefix('[')
        && let Some(close_idx) = after_open.find(']')
    {
        let flags = &after_open[..close_idx];
        if flags.chars().any(|c| c.eq_ignore_ascii_case(&'P')) {
            parsed.preserve_session = true;
        }
        if flags.chars().any(|c| c.eq_ignore_ascii_case(&'N')) {
            parsed.advance = ClientRemoteAdvance::NextAddress;
        }
        let rest = after_open[close_idx + 1..]
            .trim_start_matches([',', ':'])
            .trim();
        parsed.reason = rest.to_string();
        return parsed;
    }
    parsed.reason = tail.to_string();
    parsed
}

/// Builds a structured `ErrorKind::ServerRestart` error from a `RESTART` control payload.
pub fn new_server_restart_error(payload: &[u8]) -> Error {
    let parsed = parse_server_restart(payload);
    let advance = match parsed.advance {
        ClientRemoteAdvance::Stay => AuthFailedAdvance::Stay,
        ClientRemoteAdvance::NextAddress => AuthFailedAdvance::NextAddress,
        ClientRemoteAdvance::NextRemote => AuthFailedAdvance::NextRemote,
    };
    Error::server_restart_with_advance(parsed.preserve_session, advance, parsed.reason)
}

/// Parses a server `HALT` or `HALT,<reason>` control payload, returning `Some(reason)`.
pub fn parse_server_halt(payload: &[u8]) -> Option<String> {
    let normalized = normalize_control_payload(payload);
    let rest = strip_ascii_prefix_ignore_case(&normalized, "HALT")?;
    if rest.is_empty() {
        return Some(String::new());
    }
    let reason = rest.strip_prefix(',')?;
    if reason.is_empty() {
        return None;
    }
    Some(reason.trim().to_string())
}

/// Builds an `ErrorKind::ServerHalt` error from a `HALT` control payload.
pub fn new_server_halt_error(payload: &[u8]) -> Error {
    let reason = parse_server_halt(payload).unwrap_or_default();
    Error::new(ErrorKind::ServerHalt, reason)
}

/// Returns `true` if `payload` is an `EXIT` or `EXIT,<reason>` control directive.
pub fn is_exit_payload(payload: &[u8]) -> bool {
    let normalized = normalize_control_payload(payload);
    match strip_ascii_prefix_ignore_case(&normalized, "EXIT") {
        Some("") => true,
        Some(rest) => rest.len() > 1 && rest.starts_with(','),
        None => false,
    }
}

/// Builds an `ErrorKind::ServerExit` error from a server `EXIT` control payload.
pub fn new_server_exit_error(_payload: &[u8]) -> Error {
    Error::sentinel(ErrorKind::ServerExit)
}

/// Cursor tracking the active remote entry and resolved DNS address index (`client_restart.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientConnectionCursor {
    pub remote_index: usize,
    pub address_index: usize,
}

/// Advances the client connection cursor after a failed or terminated session (`client_restart.go`).
pub fn next_connection_cursor(
    mut current: ClientConnectionCursor,
    remote_count: usize,
    has_address_index_dialer: bool,
    session_err: Option<&Error>,
    is_configuration_error: bool,
    restart_advance: Option<ClientRemoteAdvance>,
    initialized: bool,
) -> ClientConnectionCursor {
    if remote_count == 0 {
        return current;
    }
    let mut advance = if initialized || is_configuration_error {
        ClientRemoteAdvance::Stay
    } else {
        ClientRemoteAdvance::NextAddress
    };
    if let Some(err) = session_err {
        if err.is(ErrorKind::RemoteAddressExhausted) {
            advance = ClientRemoteAdvance::NextRemote;
        }
        if let Some(restart_adv) = restart_advance {
            advance = restart_adv;
        }
        if let Some(temp_auth) = err.as_auth_failed_temporary() {
            advance = match temp_auth.advance {
                AuthFailedAdvance::Stay => ClientRemoteAdvance::Stay,
                AuthFailedAdvance::NextAddress => ClientRemoteAdvance::NextAddress,
                AuthFailedAdvance::NextRemote => ClientRemoteAdvance::NextRemote,
            };
        }
    }
    if advance == ClientRemoteAdvance::NextAddress && !has_address_index_dialer {
        advance = ClientRemoteAdvance::NextRemote;
    }
    match advance {
        ClientRemoteAdvance::Stay => {}
        ClientRemoteAdvance::NextAddress => {
            current.address_index += 1;
        }
        ClientRemoteAdvance::NextRemote => {
            current.remote_index = (current.remote_index + 1) % remote_count;
            current.address_index = 0;
        }
    }
    current
}

/// Applies `AUTH_FAILED,TEMP[backoff N]` minimum reconnect backoff (`client_supervisor.go`).
pub fn apply_client_session_error_backoff(err: &Error, backoff: Duration) -> Duration {
    let Some(temp) = err.as_auth_failed_temporary() else {
        return backoff;
    };
    if temp.backoff_seconds == 0 {
        return backoff;
    }
    backoff.max(Duration::from_secs(u64::from(temp.backoff_seconds)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_auth_failed_temp_flags_and_reasons() {
        let info = parse_auth_failed_payload(
            b"AUTH_FAILED,TEMP[backoff 12,advance remote]:backend overloaded\0",
        );
        assert!(info.failed);
        assert!(info.temporary);
        assert_eq!(info.backoff_seconds, 12);
        assert_eq!(info.advance, AuthFailedAdvance::NextRemote);
        assert_eq!(info.reason, "backend overloaded");

        let info_no = parse_auth_failed_payload(b"AUTH_FAILED,TEMP[advance no]:hold");
        assert_eq!(info_no.advance, AuthFailedAdvance::Stay);

        // Default TEMP advance when unspecified is NextAddress
        let info_def = parse_auth_failed_payload(b"AUTH_FAILED,TEMP:retry");
        assert!(info_def.temporary);
        assert_eq!(info_def.advance, AuthFailedAdvance::NextAddress);
        assert_eq!(info_def.reason, "retry");

        let err = new_auth_failed_error_from_payload(
            b"AUTH_FAILED,TEMP[backoff 7,advance no]:try later",
            "none",
        );
        assert!(err.is(ErrorKind::AuthenticationFailed));
        assert!(!err.is_terminal());
        let detail = err.as_auth_failed_temporary().unwrap();
        assert_eq!(detail.backoff_seconds, 7);
        assert_eq!(detail.advance, AuthFailedAdvance::Stay);
        assert_eq!(detail.reason, "try later");

        let term_err = new_auth_failed_error_from_payload(b"AUTH_FAILED,bad password", "none");
        assert!(term_err.is(ErrorKind::AuthenticationFailed));
        assert!(term_err.is_terminal());
        assert_eq!(
            term_err.as_auth_failed_terminal().unwrap().reason,
            "bad password"
        );
    }

    #[test]
    fn parses_crv1_and_scrv1_and_auth_token_user() {
        // Standard CRV1 with R,E flags
        let raw = b"AUTH_FAILED,CRV1:R,E:state-42:dGVzdC11c2Vy:Enter PIN\0";
        let crv1 = extract_crv1_from_auth_failed(raw).unwrap();
        assert_eq!(crv1.flags, "R,E");
        assert!(crv1.echo);
        assert!(crv1.response_required);
        assert_eq!(crv1.state_id, "state-42");
        assert_eq!(crv1.username, "test-user");
        assert_eq!(crv1.prompt, "Enter PIN");

        // CRV1 without R flag and empty flag bag (tested by interactive_auth_interop_test.go)
        let bare = parse_crv1_challenge("CRV1::bare-state:dGVzdC11c2Vy:Next code").unwrap();
        assert!(!bare.echo);
        assert!(!bare.response_required);
        assert_eq!(bare.state_id, "bare-state");
        assert_eq!(bare.username, "test-user");
        assert_eq!(bare.prompt, "Next code");

        // Rejects truncated CRV1 that ends before user field content
        assert!(parse_crv1_challenge("CRV1:R:state:").is_none());

        // SCRV1 and CRV1 packing roundtrip
        let scrv1 = pack_scrv1_password("s3cr3t", "31337");
        assert_eq!(scrv1, "SCRV1:czNjcjN0:MzEzMzc=");
        assert_eq!(
            parse_scrv1_password(&scrv1),
            Some(("s3cr3t".into(), "31337".into()))
        );
        let crv1_pw = pack_crv1_password("state-42", "8675309");
        assert_eq!(crv1_pw, "CRV1::state-42::8675309");
        assert_eq!(
            parse_crv1_password(&crv1_pw),
            Some(("state-42".into(), "8675309".into()))
        );

        // Base64 auth-token-user with embedded NUL
        let encoded = BASE64_STANDARD.encode(b"alice\0ignored");
        assert_eq!(decode_auth_token_username(&encoded), Some("alice".into()));
    }

    #[test]
    fn parses_auth_pending_and_server_restart_flags() {
        assert_eq!(
            parse_auth_pending_timeout(b"AUTH_PENDING,timeout 45\0"),
            Some(45)
        );
        assert_eq!(
            parse_auth_pending_timeout(b"AUTH_PENDING,timeout=30"),
            Some(30)
        );

        let restart = parse_server_restart(b"RESTART,[NP],reconfigure\0");
        assert!(restart.preserve_session);
        assert_eq!(restart.advance, ClientRemoteAdvance::NextAddress);
        assert_eq!(restart.reason, "reconfigure");

        let err = new_server_restart_error(b"RESTART,[P],soft reload");
        assert!(err.is(ErrorKind::ServerRestart));
        let detail = err.as_server_restart().unwrap();
        assert!(detail.preserve_session);
        assert_eq!(detail.reason, "soft reload");

        assert_eq!(
            parse_server_halt(b"HALT,maintenance\0"),
            Some("maintenance".into())
        );
        assert!(is_exit_payload(b"EXIT\0"));
    }
}
