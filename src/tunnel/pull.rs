use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::control::directives::{
    PUSH_UPDATE_PAYLOAD_PREFIX, parse_pushed_option_line, split_push_reply_payload_lines,
};
use crate::error::{Error, Result};
use crate::ip_prefix::unmap_ip;
use crate::options::{MAX_TUNNEL_DNS_SERVER_ADDRESSES, PullFilter, TunnelDNSServer, TunnelRoute};
use crate::tunnel::options::{
    COMPRESSION_DIRECTIVE_COMPRESS, COMPRESSION_DIRECTIVE_LZO, CompressionDirective,
    PEER_ID_MAX_VALUE, PushOptionsKind, PushedAddress, PushedLocalAddress, PushedOptions,
    PushedPingTimeoutAction, PushedRoute, append_unique_string_values,
    filter_openvpn_non_dns_dhcp_options, validate_tunnel_dns_domain,
};
use crate::tunnel::routes::{
    parse_ifconfig_ipv6, parse_ifconfig_prefix, parse_ifconfig_vpn_gateway, parse_pushed_route,
    parse_pushed_route_ipv6,
};

#[derive(Debug, Clone, Default)]
pub struct WirePushedOptions {
    pub topology: String,
    pub tun_mtu: u32,
    pub ifconfig: String,
    pub ifconfig_ipv6: String,
    pub route_gateway: String,
    pub route: Vec<String>,
    pub route_ipv6: Vec<String>,
    pub dns: Vec<String>,
    pub dhcp_options: Vec<String>,
    pub block_ipv6: bool,
    pub block_outside_dns: bool,
    pub redirect_gateway: bool,
    pub redirect_gateway_flags: Vec<String>,
    pub redirect_private: bool,
    pub route_metric: i32,
    pub route_metric_set: bool,
    pub ping_interval: Duration,
    pub ping_interval_enabled: bool,
    pub ping_restart: Duration,
    pub ping_restart_enabled: bool,
    pub auth_token: String,
    pub auth_token_user: String,
    pub peer_id: Option<u32>,
    pub selected_cipher: String,
    pub selected_auth: String,
    pub protocol_flags: Vec<String>,
    pub key_derivation: String,
    pub explicit_exit_notify: u32,
    pub explicit_exit_notify_set: bool,
    pub compression_directives: Vec<CompressionDirective>,
    pub inactive_timeout: Duration,
    pub inactive_minimum_bytes: u64,
    pub inactive_timeout_set: bool,
    pub session_timeout: Duration,
    pub session_timeout_set: bool,
    pub ping_exit: Duration,
    pub ping_exit_set: bool,
    pub ping_timeout_action: PushedPingTimeoutAction,
    pub ping_timer_remote: bool,
}

/// Appends a single `PUSH_REPLY` / `PUSH_UPDATE` segment's raw option lines to `accumulated_lines`
/// without unescaping them prematurely (`pull_options.go:appendPushReplyPayloadSegment`).
///
/// Returns `Some(continuation)` (`0`, `1`, or `2`) when `payload` is a valid `PUSH_REPLY` / `PUSH_UPDATE`.
pub fn append_push_reply_payload_segment(
    accumulated_lines: &mut Vec<String>,
    payload: &[u8],
) -> Option<i32> {
    let (command_name, payload_lines) = split_push_reply_payload_lines(payload)?;
    if accumulated_lines.is_empty() {
        accumulated_lines.push(command_name);
    }
    let mut continuation = 0;
    for option_line in payload_lines {
        if let Some(parameters) = parse_pushed_option_line(&option_line)
            && parameters.len() >= 2
            && parameters[0].eq_ignore_ascii_case("push-continuation")
            && let Ok(val) = parameters[1].parse::<i32>()
            && (0..=2).contains(&val)
        {
            continuation = val;
        }
        accumulated_lines.push(option_line);
    }
    Some(continuation)
}

/// Outcome of feeding a single `PUSH_REPLY` / `PUSH_UPDATE` control message to [`PushReplyAccumulator`].
#[derive(Debug, Clone)]
pub enum PushReplySegmentOutcome {
    /// Payload was not a `PUSH_REPLY` or `PUSH_UPDATE` record.
    Ignored,
    /// Segment carried `push-continuation 2`; waiting for remaining segments.
    ContinuationPending,
    /// Complete single-part or multi-part push bundle ready to apply.
    Complete {
        options: Box<PushedOptions>,
        continuation: i32,
    },
}

/// Stateful accumulator for multi-part `PUSH_REPLY` (`push-continuation 2` -> `push-continuation 1`).
#[derive(Debug, Clone, Default)]
pub struct PushReplyAccumulator {
    accumulated_lines: Vec<String>,
    continuation_pending: bool,
}

impl PushReplyAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_continuation_pending(&self) -> bool {
        self.continuation_pending
    }

    pub fn reset(&mut self) {
        self.accumulated_lines.clear();
        self.continuation_pending = false;
    }

    pub fn push_segment(
        &mut self,
        payload: &[u8],
        remote_host: Option<IpAddr>,
        filters: &[PullFilter],
    ) -> PushReplySegmentOutcome {
        let Some(continuation) =
            append_push_reply_payload_segment(&mut self.accumulated_lines, payload)
        else {
            return PushReplySegmentOutcome::Ignored;
        };
        if continuation == 2 {
            self.continuation_pending = true;
            return PushReplySegmentOutcome::ContinuationPending;
        }
        self.continuation_pending = false;
        let lines = std::mem::take(&mut self.accumulated_lines);
        let (options, final_continuation) =
            decode_push_reply_option_lines(&lines[0], &lines[1..], remote_host, filters);
        PushReplySegmentOutcome::Complete {
            options: Box::new(options),
            continuation: final_continuation,
        }
    }
}

/// Decodes a complete single-frame `PUSH_REPLY` / `PUSH_UPDATE` payload with `--pull-filter` rules
/// (`pull_options.go:decodePushReplyPayloadWithFilters`).
pub fn decode_push_reply_payload_with_filters(
    payload: &[u8],
    remote_host: Option<IpAddr>,
    filters: &[PullFilter],
) -> Option<(PushedOptions, i32)> {
    let (command_name, payload_lines) = split_push_reply_payload_lines(payload)?;
    Some(decode_push_reply_option_lines(
        &command_name,
        &payload_lines,
        remote_host,
        filters,
    ))
}

/// Decodes pre-split `PUSH_REPLY` / `PUSH_UPDATE` option lines (`pull_options.go:decodePushReplyOptionLines`).
pub fn decode_push_reply_option_lines(
    command_name: &str,
    option_lines: &[String],
    remote_host: Option<IpAddr>,
    filters: &[PullFilter],
) -> (PushedOptions, i32) {
    let kind = if command_name.eq_ignore_ascii_case(PUSH_UPDATE_PAYLOAD_PREFIX) {
        PushOptionsKind::Update
    } else {
        PushOptionsKind::Reply
    };
    let mut wire_options = WirePushedOptions::default();
    let mut continuation: i32 = 0;
    let mut pull_filter_rejection = String::new();

    for payload_line in option_lines {
        let option_line = payload_line.trim_start_matches([' ', '\t', '\r', '\n', '\x0b', '\x0c']);
        let (allowed, rejected) = apply_pull_filters(filters, option_line);
        if rejected {
            pull_filter_rejection = option_line.to_string();
            break;
        }
        if !allowed {
            continue;
        }
        let Some(parameters) = parse_pushed_option_line(payload_line) else {
            continue;
        };
        let option_name = &parameters[0];
        let option_value = parameters[1..].join(" ");

        match option_name.to_ascii_lowercase().as_str() {
            "topology" => {
                if !option_value.is_empty() {
                    wire_options.topology = option_value;
                }
            }
            "tun-mtu" => {
                let tun_mtu_val = parse_pushed_positive_integer(&option_value);
                if tun_mtu_val > 0 {
                    wire_options.tun_mtu = tun_mtu_val as u32;
                }
            }
            "ifconfig" => {
                if !option_value.is_empty() {
                    wire_options.ifconfig = option_value;
                }
            }
            "ifconfig-ipv6" => {
                if !option_value.is_empty() {
                    wire_options.ifconfig_ipv6 = option_value;
                }
            }
            "route" => {
                if !option_value.is_empty() {
                    wire_options.route.push(option_value);
                }
            }
            "route-gateway" => {
                if !option_value.is_empty() {
                    wire_options.route_gateway = option_value;
                }
            }
            "route-ipv6" => {
                if !option_value.is_empty() {
                    wire_options.route_ipv6.push(option_value);
                }
            }
            "dns" => {
                if !option_value.is_empty() {
                    wire_options.dns.push(option_value);
                }
            }
            "dhcp-option" => {
                if !option_value.is_empty() {
                    wire_options.dhcp_options.push(option_value);
                }
            }
            "block-ipv6" => {
                wire_options.block_ipv6 = true;
            }
            "block-outside-dns" => {
                wire_options.block_outside_dns = true;
            }
            "redirect-gateway" => {
                wire_options.redirect_gateway = true;
                if !option_value.is_empty() {
                    wire_options.redirect_gateway_flags = option_value
                        .split_whitespace()
                        .map(ToOwned::to_owned)
                        .collect();
                }
            }
            "redirect-private" => {
                wire_options.redirect_private = true;
                if !option_value.is_empty() {
                    wire_options.redirect_gateway_flags = option_value
                        .split_whitespace()
                        .map(ToOwned::to_owned)
                        .collect();
                }
            }
            "route-metric" => {
                if !option_value.is_empty() {
                    wire_options.route_metric = parse_pushed_positive_integer(&option_value);
                    wire_options.route_metric_set = true;
                }
            }
            "ping" => {
                if !option_value.is_empty() {
                    wire_options.ping_interval = parse_pushed_second_count(&option_value);
                    wire_options.ping_interval_enabled = true;
                }
            }
            "ping-restart" => {
                if !option_value.is_empty() {
                    wire_options.ping_restart = parse_pushed_second_count(&option_value);
                    wire_options.ping_restart_enabled = true;
                    wire_options.ping_timeout_action = PushedPingTimeoutAction::Restart;
                }
            }
            "auth-token" => {
                wire_options.auth_token = option_value;
            }
            "auth-token-user" => {
                wire_options.auth_token_user = option_value;
            }
            "peer-id" => {
                if let Ok(peer_id_val) = option_value.trim().parse::<u32>()
                    && peer_id_val <= PEER_ID_MAX_VALUE
                {
                    wire_options.peer_id = Some(peer_id_val);
                }
            }
            "cipher" => {
                if !option_value.is_empty() {
                    wire_options.selected_cipher = option_value;
                }
            }
            "auth" => {
                if !option_value.is_empty() {
                    wire_options.selected_auth = option_value;
                }
            }
            "protocol-flags" => {
                if !option_value.is_empty() {
                    wire_options.protocol_flags = option_value
                        .split_whitespace()
                        .map(ToOwned::to_owned)
                        .collect();
                }
            }
            "key-derivation" => {
                if !option_value.is_empty() {
                    wire_options.key_derivation = option_value.trim().to_ascii_lowercase();
                }
            }
            "explicit-exit-notify" => {
                wire_options.explicit_exit_notify = if option_value.is_empty() {
                    1
                } else {
                    parse_pushed_positive_integer(&option_value) as u32
                };
                wire_options.explicit_exit_notify_set = true;
            }
            COMPRESSION_DIRECTIVE_COMPRESS | COMPRESSION_DIRECTIVE_LZO => {
                wire_options
                    .compression_directives
                    .push(CompressionDirective {
                        name: option_name.to_ascii_lowercase(),
                        value: option_value.trim().to_string(),
                    });
            }
            "inactive" => {
                let inactive_fields: Vec<&str> = option_value.split_whitespace().collect();
                if let Some(&first) = inactive_fields.first() {
                    wire_options.inactive_timeout = parse_pushed_second_count(first);
                    wire_options.inactive_timeout_set = true;
                    if let Some(&second) = inactive_fields.get(1)
                        && let Ok(min_bytes) = second.parse::<i64>()
                        && min_bytes > 0
                    {
                        wire_options.inactive_minimum_bytes = min_bytes as u64;
                    }
                }
            }
            "session-timeout" => {
                if !option_value.is_empty() {
                    wire_options.session_timeout = parse_pushed_second_count(&option_value);
                    wire_options.session_timeout_set = true;
                }
            }
            "ping-exit" => {
                if !option_value.is_empty() {
                    wire_options.ping_exit = parse_pushed_second_count(&option_value);
                    wire_options.ping_exit_set = true;
                    wire_options.ping_timeout_action = PushedPingTimeoutAction::Exit;
                }
            }
            "ping-timer-rem" => {
                wire_options.ping_timer_remote = true;
            }
            "push-continuation" => {
                if let Ok(val) = option_value.parse::<i32>()
                    && (0..=2).contains(&val)
                {
                    continuation = val;
                }
            }
            _ => {}
        }
    }

    let mut options = pushed_options_from_wire(wire_options, remote_host);
    options.kind = kind;
    options.pull_filter_rejection = pull_filter_rejection;
    (options, continuation)
}

/// Exact port of upstream `positive_atoi` (`options.c` / `pull_options.go:parsePushedPositiveInteger`):
/// - Skips leading C whitespace (`' '`, `'\t'`, `'\n'`, `'\v'`, `'\f'`, `'\r'`).
/// - Parses optional `+`/`-` and contiguous ASCII digits (`0..=9`), stopping at the first non-digit
///   (such as `.` in floats `"10.9"` or unit suffixes).
/// - Saturates at `i64::MIN` / `i64::MAX`, truncates to the low 32 bits (`as i32`), and clamps `< 0` to `0`.
pub fn parse_pushed_positive_integer(value: &str) -> i32 {
    let text = value.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let bytes = text.as_bytes();
    let mut number_end = 0;
    if number_end < bytes.len() && (bytes[number_end] == b'+' || bytes[number_end] == b'-') {
        number_end += 1;
    }
    let digit_start = number_end;
    while number_end < bytes.len() && bytes[number_end].is_ascii_digit() {
        number_end += 1;
    }
    if number_end == digit_start {
        return 0;
    }
    let parsed = match text[..number_end].parse::<i64>() {
        Ok(v) => v,
        Err(_) => {
            if bytes[0] == b'-' {
                i64::MIN
            } else {
                i64::MAX
            }
        }
    };
    let truncated = parsed as i32;
    if truncated < 0 { 0 } else { truncated }
}

pub fn parse_pushed_second_count(value: &str) -> Duration {
    Duration::from_secs(parse_pushed_positive_integer(value) as u64)
}

/// Evaluates client `--pull-filter` rules (`accept`, `ignore`, `reject`) in order by prefix match.
///
/// Returns `(allowed, rejected)`.
pub fn apply_pull_filters(filters: &[PullFilter], option_line: &str) -> (bool, bool) {
    for filter in filters {
        if !option_line.starts_with(&filter.text) {
            continue;
        }
        match filter.action.as_str() {
            "accept" => return (true, false),
            "ignore" => return (false, false),
            "reject" => return (false, true),
            _ => {}
        }
    }
    (true, false)
}

/// Converts [`WirePushedOptions`] into validated [`PushedOptions`] (`pull_options.go:pushedOptionsFromWire`).
pub fn pushed_options_from_wire(
    wire: WirePushedOptions,
    remote_host: Option<IpAddr>,
) -> PushedOptions {
    let mut options = PushedOptions {
        topology: wire.topology.clone(),
        tun_mtu: wire.tun_mtu,
        dhcp_options: wire.dhcp_options.clone(),
        block_ipv6: wire.block_ipv6,
        block_outside_dns: wire.block_outside_dns,
        redirect_gateway: wire.redirect_gateway,
        redirect_gateway_flags: wire.redirect_gateway_flags,
        redirect_private: wire.redirect_private,
        route_metric: wire.route_metric,
        route_metric_set: wire.route_metric_set,
        ping_interval: wire.ping_interval,
        ping_interval_enabled: wire.ping_interval_enabled,
        ping_restart: wire.ping_restart,
        ping_restart_enabled: wire.ping_restart_enabled,
        auth_token: wire.auth_token,
        auth_token_user: wire.auth_token_user,
        peer_id: wire.peer_id,
        selected_cipher: wire.selected_cipher,
        selected_auth: wire.selected_auth,
        protocol_flags: wire.protocol_flags,
        key_derivation: wire.key_derivation,
        explicit_exit_notify: wire.explicit_exit_notify,
        explicit_exit_notify_set: wire.explicit_exit_notify_set,
        compression_directives: wire.compression_directives,
        inactive_timeout: wire.inactive_timeout,
        inactive_minimum_bytes: wire.inactive_minimum_bytes,
        inactive_timeout_set: wire.inactive_timeout_set,
        session_timeout: wire.session_timeout,
        session_timeout_set: wire.session_timeout_set,
        ping_exit: wire.ping_exit,
        ping_exit_set: wire.ping_exit_set,
        ping_timer_remote: wire.ping_timer_remote,
        ..PushedOptions::default()
    };

    match wire.ping_timeout_action {
        PushedPingTimeoutAction::Restart => {
            options.ping_exit = Duration::ZERO;
            options.ping_exit_set = false;
        }
        PushedPingTimeoutAction::Exit => {
            options.ping_restart = Duration::ZERO;
            options.ping_restart_enabled = false;
        }
        PushedPingTimeoutAction::None => {}
    }

    if !wire.ifconfig.is_empty() {
        add_wire_ifconfig(&mut options, &wire.ifconfig, &wire.topology);
    }
    if !wire.ifconfig_ipv6.is_empty() {
        add_wire_ifconfig_ipv6(&mut options, &wire.ifconfig_ipv6);
    }
    set_wire_route_gateway(&mut options, &wire.route_gateway);
    for value in &wire.route {
        add_wire_route(&mut options, value, remote_host);
    }
    for value in &wire.route_ipv6 {
        add_wire_route_ipv6(&mut options, value, remote_host);
    }
    for value in &wire.dns {
        add_wire_dns_option_v2(&mut options, value);
    }

    let mut empty_priorities = Vec::new();
    options.dns_servers.retain(|server| {
        if !server.addresses.is_empty() {
            true
        } else {
            empty_priorities.push(server.priority);
            false
        }
    });
    for priority in empty_priorities {
        options.add_parse_error(
            "dns",
            &format!("server {}", priority),
            Error::msg("dns server has no address assigned"),
        );
    }

    options.modern_dns = !options.dns_servers.is_empty();
    if !options.modern_dns {
        for value in &wire.dhcp_options {
            options.add_wire_dhcp_option_dns(value);
        }
    } else {
        options.dhcp_options = filter_openvpn_non_dns_dhcp_options(&options.dhcp_options);
    }

    options
}

fn add_wire_ifconfig(options: &mut PushedOptions, value: &str, topology: &str) {
    let raw = value.trim();
    if raw.is_empty() {
        return;
    }
    match parse_ifconfig_prefix(raw, topology) {
        Ok(prefix) => {
            let peer = parse_ifconfig_vpn_gateway(&[raw.to_string()], topology);
            options.local_address.push(PushedLocalAddress {
                prefix,
                peer,
                raw: raw.to_string(),
            });
        }
        Err(err) => {
            options.add_parse_error("ifconfig", raw, err);
        }
    }
}

fn add_wire_ifconfig_ipv6(options: &mut PushedOptions, value: &str) {
    let raw = value.trim();
    if raw.is_empty() {
        return;
    }
    match parse_ifconfig_ipv6(raw) {
        Ok((prefix, peer)) => {
            options.local_address.push(PushedLocalAddress {
                prefix,
                peer: Some(peer),
                raw: raw.to_string(),
            });
        }
        Err(err) => {
            options.add_parse_error("ifconfig-ipv6", raw, err);
        }
    }
}

fn set_wire_route_gateway(options: &mut PushedOptions, value: &str) {
    let raw = value.trim();
    if raw.is_empty() {
        return;
    }
    options.route_gateway_raw = raw.to_string();
    let Some(first) = raw.split_whitespace().next() else {
        return;
    };
    if first.eq_ignore_ascii_case("vpn_gateway") {
        options.route_gateway_vpn = true;
        return;
    }
    match first.parse::<IpAddr>() {
        Ok(addr) if !first.contains('%') => {
            options.route_gateway = Some(unmap_ip(addr));
        }
        _ => {
            options.add_parse_error(
                "route-gateway",
                raw,
                Error::msg("invalid pushed route-gateway"),
            );
        }
    }
}

fn add_wire_route(options: &mut PushedOptions, value: &str, remote_host: Option<IpAddr>) {
    let raw = value.trim();
    if raw.is_empty() {
        return;
    }
    match parse_pushed_route(raw, remote_host) {
        Ok((prefix, gateway, metric, excluded)) => {
            if excluded {
                options.add_excluded_route(
                    "route",
                    raw,
                    TunnelRoute {
                        prefix,
                        gateway: None,
                        metric,
                    },
                );
            } else {
                options.routes.push(PushedRoute {
                    route: TunnelRoute {
                        prefix,
                        gateway,
                        metric,
                    },
                    raw: raw.to_string(),
                });
            }
        }
        Err(err) => {
            options.add_parse_error("route", raw, err);
        }
    }
}

fn add_wire_route_ipv6(options: &mut PushedOptions, value: &str, remote_host: Option<IpAddr>) {
    let raw = value.trim();
    if raw.is_empty() {
        return;
    }
    match parse_pushed_route_ipv6(raw, remote_host) {
        Ok((prefix, gateway, metric, excluded)) => {
            if excluded {
                options.add_excluded_route(
                    "route-ipv6",
                    raw,
                    TunnelRoute {
                        prefix,
                        gateway: None,
                        metric,
                    },
                );
            } else {
                options.routes.push(PushedRoute {
                    route: TunnelRoute {
                        prefix,
                        gateway,
                        metric,
                    },
                    raw: raw.to_string(),
                });
            }
        }
        Err(err) => {
            options.add_parse_error("route-ipv6", raw, err);
        }
    }
}

/// Parses OpenVPN 2.6+ `dns search-domains ...` and `dns server <priority> ...` directives
/// (`pull_options.go:addWireDNSOptionV2`).
pub fn add_wire_dns_option_v2(options: &mut PushedOptions, value: &str) {
    let raw = value.trim();
    if raw.is_empty() {
        return;
    }
    let fields: Vec<&str> = raw.split_whitespace().collect();
    if fields.is_empty() {
        return;
    }
    if fields[0].eq_ignore_ascii_case("search-domains") {
        if fields.len() < 2 {
            options.add_parse_error(
                "dns",
                raw,
                Error::msg("dns search-domains requires domain value"),
            );
            return;
        }
        for domain in &fields[1..] {
            if !validate_tunnel_dns_domain(domain) {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg(format!(
                        "dns search domain contains invalid characters: {}",
                        domain
                    )),
                );
                continue;
            }
            let single = [(*domain).to_string()];
            options.search_domains = append_unique_string_values(&options.search_domains, &single);
            options.modern_search_domains =
                append_unique_string_values(&options.modern_search_domains, &single);
        }
        return;
    }
    if !fields[0].eq_ignore_ascii_case("server") {
        return;
    }
    if fields.len() < 3 {
        options.add_parse_error(
            "dns",
            raw,
            Error::msg(format!("invalid dns server option: {}", raw)),
        );
        return;
    }
    let priority = match fields[1].parse::<i32>() {
        Ok(p) => p,
        Err(e) => {
            options.add_parse_error(
                "dns",
                raw,
                Error::msg(format!("parse dns server priority: {}: {}", fields[1], e)),
            );
            return;
        }
    };
    if !(0..=127).contains(&priority) {
        options.add_parse_error(
            "dns",
            raw,
            Error::msg("pushed dns server priority must be between 0 and 127"),
        );
        return;
    }

    let server_idx = ensure_tunnel_dns_server(options, priority);
    match fields[2].to_ascii_lowercase().as_str() {
        "address" => {
            if fields.len() < 4 {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg("dns server address requires address value"),
                );
                return;
            }
            for address_value in &fields[3..] {
                if options.dns_servers[server_idx].addresses.len()
                    >= MAX_TUNNEL_DNS_SERVER_ADDRESSES
                {
                    options.add_parse_error(
                        "dns",
                        raw,
                        Error::msg(format!(
                            "dns server address maximum exceeded: {}",
                            address_value
                        )),
                    );
                    return;
                }
                match parse_tunnel_dns_address(address_value) {
                    Ok(addr) => {
                        options.dns_servers[server_idx].addresses.push(addr);
                        let modern_addr = PushedAddress {
                            address: addr.ip(),
                            raw: raw.to_string(),
                            option_name: "dns".to_string(),
                        };
                        options.dns.push(modern_addr.clone());
                        options.modern_dns_addresses.push(modern_addr);
                    }
                    Err(err) => {
                        options.add_parse_error(
                            "dns",
                            raw,
                            Error::msg(format!(
                                "parse dns server address: {}: {}",
                                address_value, err
                            )),
                        );
                    }
                }
            }
        }
        "resolve-domains" => {
            if fields.len() < 4 {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg("dns server resolve-domains requires domain value"),
                );
                return;
            }
            for domain in &fields[3..] {
                if !validate_tunnel_dns_domain(domain) {
                    options.add_parse_error(
                        "dns",
                        raw,
                        Error::msg(format!(
                            "dns resolve domain contains invalid characters: {}",
                            domain
                        )),
                    );
                    continue;
                }
                let updated = append_unique_string_values(
                    &options.dns_servers[server_idx].resolve_domains,
                    &[(*domain).to_string()],
                );
                options.dns_servers[server_idx].resolve_domains = updated;
            }
        }
        "dnssec" => {
            if fields.len() != 4 {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg("dns server dnssec requires one value"),
                );
                return;
            }
            let dnssec = fields[3].to_ascii_lowercase();
            match dnssec.as_str() {
                "yes" | "optional" | "no" => {
                    options.dns_servers[server_idx].dnssec = dnssec;
                }
                _ => {
                    options.add_parse_error(
                        "dns",
                        raw,
                        Error::msg(format!("invalid dnssec mode: {}", fields[3])),
                    );
                }
            }
        }
        "transport" => {
            if fields.len() != 4 {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg("dns server transport requires one value"),
                );
                return;
            }
            let mapped = match fields[3] {
                "plain" => Some("plain"),
                "DoT" => Some("dot"),
                "DoH" => Some("doh"),
                _ => None,
            };
            match mapped {
                Some(t) => options.dns_servers[server_idx].transport = t.to_string(),
                None => options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg(format!("invalid dns transport: {}", fields[3])),
                ),
            }
        }
        "sni" => {
            if fields.len() != 4 {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg("dns server sni requires one value"),
                );
                return;
            }
            if !validate_tunnel_dns_domain(fields[3]) {
                options.add_parse_error(
                    "dns",
                    raw,
                    Error::msg(format!(
                        "dns server sni contains invalid characters: {}",
                        fields[3]
                    )),
                );
                return;
            }
            options.dns_servers[server_idx].sni = fields[3].to_string();
        }
        _ => {
            options.add_parse_error(
                "dns",
                raw,
                Error::msg(format!("unsupported dns server option: {}", fields[2])),
            );
        }
    }
}

fn ensure_tunnel_dns_server(options: &mut PushedOptions, priority: i32) -> usize {
    if let Some(idx) = options
        .dns_servers
        .iter()
        .position(|s| s.priority == priority)
    {
        return idx;
    }
    options.dns_servers.push(TunnelDNSServer {
        priority,
        ..TunnelDNSServer::default()
    });
    options.dns_servers.len() - 1
}

/// Parses a `dns server <priority> address` entry as bare IP (port `0`) or `ip:port` / `[ipv6]:port`
/// with non-zero port (`pull_options.go:parseTunnelDNSAddress`).
pub fn parse_tunnel_dns_address(value: &str) -> Result<SocketAddr> {
    if !value.contains('%')
        && let Ok(ip) = value.parse::<IpAddr>()
    {
        return Ok(SocketAddr::new(unmap_ip(ip), 0));
    }
    let addr_port: SocketAddr = value
        .parse()
        .map_err(|e| Error::msg(format!("invalid dns server address {:?}: {}", value, e)))?;
    if let SocketAddr::V6(v6) = addr_port
        && v6.scope_id() != 0
    {
        return Err(Error::msg("dns server ipv6 address must not include zone"));
    }
    if addr_port.port() == 0 {
        return Err(Error::msg("dns server port must not be zero"));
    }
    Ok(SocketAddr::new(unmap_ip(addr_port.ip()), addr_port.port()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::ClientOptions;
    use crate::tunnel::options::{AllowCompressionPolicy, ClientTunnelState, CompressionSettings};

    #[test]
    fn pushed_timer_truncation_and_float_parsing_match_positive_atoi() {
        // Exact case from pushed_timer_truncation_interop_test.go:
        // "18446744074" -> low 32 bits = 1266874890s
        assert_eq!(
            parse_pushed_second_count("18446744074"),
            Duration::from_secs(1_266_874_890)
        );
        // Float / unit suffixes stop at first non-digit
        assert_eq!(parse_pushed_second_count("15.9"), Duration::from_secs(15));
        // Negative clamps to 0
        assert_eq!(parse_pushed_second_count("-30"), Duration::ZERO);

        let (opts, _) = decode_push_reply_payload_with_filters(
            b"PUSH_REPLY,ping 10.7,ping-restart 18446744074,inactive 18446744074 -50,session-timeout 18446744074\0",
            None,
            &[],
        )
        .unwrap();
        assert_eq!(opts.ping_interval, Duration::from_secs(10));
        assert_eq!(opts.ping_restart, Duration::from_secs(1_266_874_890));
        assert_eq!(opts.inactive_timeout, Duration::from_secs(1_266_874_890));
        assert_eq!(opts.inactive_minimum_bytes, 0);
        assert_eq!(opts.session_timeout, Duration::from_secs(1_266_874_890));
    }

    #[test]
    fn multipart_push_continuation_preserves_single_pass_escaping() {
        let mut acc = PushReplyAccumulator::new();
        let seg1 = br#"PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DOMAIN pushed\\backslash.example,push-continuation 2"#;
        let seg2 = b"PUSH_REPLY,route 10.20.0.0 255.255.255.0,cipher AES-256-GCM,peer-id 7,push-continuation 1\0";

        assert!(matches!(
            acc.push_segment(seg1, None, &[]),
            PushReplySegmentOutcome::ContinuationPending
        ));
        assert!(acc.is_continuation_pending());

        let PushReplySegmentOutcome::Complete {
            options,
            continuation,
        } = acc.push_segment(seg2, None, &[])
        else {
            panic!("expected completed multi-part PUSH_REPLY");
        };
        assert_eq!(continuation, 1);
        assert_eq!(options.topology, "subnet");
        assert_eq!(options.selected_cipher, "AES-256-GCM");
        assert_eq!(options.peer_id, Some(7));
        assert_eq!(
            options.dhcp_options,
            vec![r"DOMAIN pushed\backslash.example"]
        );
        assert_eq!(options.routes.len(), 1);
    }

    #[test]
    fn pull_filter_accept_ignore_and_reject() {
        let filters = vec![
            PullFilter {
                action: "accept".into(),
                text: "route 10.1.".into(),
            },
            PullFilter {
                action: "ignore".into(),
                text: "route ".into(),
            },
            PullFilter {
                action: "reject".into(),
                text: "redirect-gateway".into(),
            },
        ];
        let (opts_ok, _) = decode_push_reply_payload_with_filters(
            b"PUSH_REPLY,route 10.1.0.0 255.255.0.0,route 10.2.0.0 255.255.0.0\0",
            None,
            &filters,
        )
        .unwrap();
        assert!(opts_ok.pull_filter_rejection.is_empty());
        assert_eq!(opts_ok.routes.len(), 1);
        assert_eq!(
            opts_ok.routes[0].route.prefix,
            "10.1.0.0/16".parse().unwrap()
        );

        let (opts_rej, _) = decode_push_reply_payload_with_filters(
            b"PUSH_REPLY,route 10.1.0.0 255.255.0.0,redirect-gateway def1\0",
            None,
            &filters,
        )
        .unwrap();
        assert_eq!(opts_rej.pull_filter_rejection, "redirect-gateway def1");
    }

    #[test]
    fn modern_dns_overrides_legacy_dhcp_dns_and_merges_by_priority() {
        let mut client_opts = ClientOptions::default();
        client_opts.tunnel.dhcp_options = vec!["DNS 9.9.9.9".into(), "NTP 10.8.0.1".into()];
        let state = ClientTunnelState::new(&client_opts);
        assert_eq!(
            state.tunnel_configuration().dns,
            vec!["9.9.9.9".parse::<IpAddr>().unwrap()]
        );

        let payload = concat!(
            "PUSH_REPLY,",
            "ifconfig 10.8.0.2 10.8.0.1,",
            "dhcp-option DNS 8.8.8.8,",
            "dhcp-option DOMAIN legacy.example,",
            "dhcp-option WINS 10.8.0.5,",
            "dns search-domains corp.example,",
            "dns server 10 address 1.1.1.1:853 [2606:4700:4700::1111]:853,",
            "dns server 10 transport DoT,",
            "dns server 10 dnssec yes,",
            "dns server 10 sni cloudflare-dns.com,",
            "dns server 5 address 10.8.0.53"
        );
        let (pushed, _) =
            decode_push_reply_payload_with_filters(payload.as_bytes(), None, &[]).unwrap();
        assert!(pushed.modern_dns);

        let res = state.apply_pushed_options(
            &client_opts,
            &pushed,
            CompressionSettings::default(),
            AllowCompressionPolicy::StubOnly,
        );
        assert!(res.pull_filter_rejection.is_empty());
        let cfg = state.tunnel_configuration();
        // Sorted by priority: 5 then 10
        assert_eq!(cfg.dns_servers.len(), 2);
        assert_eq!(cfg.dns_servers[0].priority, 5);
        assert_eq!(cfg.dns_servers[1].priority, 10);
        assert_eq!(cfg.dns_servers[1].transport, "dot");
        assert_eq!(cfg.dns_servers[1].dnssec, "yes");
        assert_eq!(cfg.dns_servers[1].sni, "cloudflare-dns.com");
        // Legacy dhcp-option DNS/DOMAIN stripped, non-DNS NTP/WINS preserved
        assert_eq!(cfg.search_domains, vec!["corp.example"]);
        assert_eq!(cfg.dhcp_options, vec!["NTP 10.8.0.1", "WINS 10.8.0.5"]);
        assert_eq!(
            cfg.dns,
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
                "10.8.0.53".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
