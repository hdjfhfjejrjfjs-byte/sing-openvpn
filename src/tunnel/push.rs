use std::net::{IpAddr, Ipv4Addr};

use crate::cipher_negotiation::{
    TLS_IV_PROTO_CC_EXIT_NOTIFY, TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_TLS_KEY_EXPORT,
    parse_peer_info_cipher_list, peer_info_mtu, peer_info_ncp_version, peer_supports_iv_proto_flag,
};
use crate::control::directives::PUSH_REPLY_PAYLOAD_PREFIX;
use crate::error::{Error, Result};
use crate::ip_prefix::{IpPrefix, unmap_ip};
use crate::options::{ServerOptions, TunnelRoute};
use crate::tunnel::options::{PushedAddress, PushedLocalAddress, PushedOptions, PushedRoute};
use crate::tunnel::routes::{IPV4_TOPOLOGY_NET30, IPV4_TOPOLOGY_P2P, IPV4_TOPOLOGY_SUBNET};

pub const SERVER_PUSH_BUNDLE_SIZE: usize = 1024;
pub const SERVER_PUSH_BUNDLE_OVERHEAD: usize = 84;
pub const SERVER_PUSH_SAFE_CAPACITY: usize = SERVER_PUSH_BUNDLE_SIZE - SERVER_PUSH_BUNDLE_OVERHEAD;

/// Per-peer IP pool and peer-id assignment injected into a server's `PUSH_REPLY`
/// (`server_tunnel.go:serverPushAssignment`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerPushAssignment {
    pub ipv4_topology: String,
    pub server_ipv4: Option<IpAddr>,
    pub local_address_ipv4: Option<PushedLocalAddress>,
    pub local_address_ipv6: Option<PushedLocalAddress>,
    pub peer_id: Option<u32>,
}

/// Builds base [`PushedOptions`] from [`ServerOptions`] (`push_options.go:buildPushedOptions`).
pub fn build_pushed_options(options: &ServerOptions) -> PushedOptions {
    let mut local_address = Vec::new();
    if !has_pushed_local_address_family(&local_address, true)
        && let Some(prefix) = first_prefix_by_family(&options.tunnel.address_pools, true)
    {
        local_address.push(PushedLocalAddress {
            prefix,
            peer: None,
            raw: String::new(),
        });
    }
    if !has_pushed_local_address_family(&local_address, false)
        && let Some(prefix) = first_prefix_by_family(&options.tunnel.address_pools, false)
    {
        local_address.push(PushedLocalAddress {
            prefix,
            peer: None,
            raw: String::new(),
        });
    }
    if let Some(prefix) = first_prefix_by_family(&options.tunnel.local_address, false) {
        apply_pushed_ipv6_local_address_peer(&mut local_address, prefix.addr());
    }

    PushedOptions {
        tun_mtu: options.data_channel.mtu,
        local_address,
        routes: pushed_routes_from_prefixes(&options.push.routes),
        dns: pushed_addresses_from_addresses(&options.push.dns),
        dns_servers: options.push.dns_servers.clone(),
        dhcp_options: options.push.dhcp_options.clone(),
        search_domains: options.push.search_domains.clone(),
        modern_dns: !options.push.dns_servers.is_empty(),
        block_outside_dns: options.push.block_outside_dns,
        redirect_gateway: options.push.redirect_gateway,
        redirect_gateway_flags: options.push.redirect_gateway_flags.clone(),
        ping_interval: options.push.ping_interval,
        ping_interval_enabled: options.push.ping_interval_enabled
            || !options.push.ping_interval.is_zero(),
        ping_restart: options.push.ping_restart,
        ping_restart_enabled: options.push.ping_restart_enabled
            || !options.push.ping_restart.is_zero(),
        ..PushedOptions::default()
    }
}

/// Formats [`PushedOptions`] into ordered `PUSH_REPLY` option fields without inventing extra
/// backslash escaping (`push_options.go:buildPushReplyOptionFields`).
pub fn build_push_reply_option_fields(options: &PushedOptions) -> Vec<String> {
    let mut fields = vec![PUSH_REPLY_PAYLOAD_PREFIX.to_string()];

    let topology = options.topology.trim();
    if !topology.is_empty() {
        fields.push(format!("topology {}", topology));
    }
    if options.tun_mtu > 0 {
        fields.push(format!("tun-mtu {}", options.tun_mtu));
    }
    for local_addr in &options.local_address {
        if local_addr.prefix.is_ipv4() {
            let formatted = format_pushed_ifconfig(local_addr, &options.topology);
            let trimmed = formatted.trim();
            if !trimmed.is_empty() {
                fields.push(format!("ifconfig {}", trimmed));
            }
        } else {
            let formatted = format_pushed_ifconfig_ipv6(local_addr);
            let trimmed = formatted.trim();
            if !trimmed.is_empty() {
                fields.push(format!("ifconfig-ipv6 {}", trimmed));
            }
        }
    }
    let route_gw = format_pushed_route_gateway(options);
    if !route_gw.is_empty() {
        fields.push(format!("route-gateway {}", route_gw));
    }
    for route in &options.routes {
        let formatted = format_pushed_route(route);
        let trimmed = formatted.trim();
        if trimmed.is_empty() {
            continue;
        }
        if route.route.prefix.is_ipv4() {
            fields.push(format!("route {}", trimmed));
        } else {
            fields.push(format!("route-ipv6 {}", trimmed));
        }
    }
    for dns_val in &options.dns {
        if dns_val.address.is_ipv4() {
            fields.push(format!("dhcp-option DNS {}", dns_val.address));
        } else {
            fields.push(format!("dhcp-option DNS6 {}", dns_val.address));
        }
    }
    if !options.search_domains.is_empty() {
        fields.push(format!(
            "dns search-domains {}",
            options.search_domains.join(" ")
        ));
    }

    let mut servers = options.dns_servers.clone();
    servers.sort_by_key(|s| s.priority);
    for server in &servers {
        let priority = server.priority;
        if !server.addresses.is_empty() {
            let formatted_addrs: Vec<String> = server
                .addresses
                .iter()
                .map(|addr| {
                    if addr.port() == 0 {
                        addr.ip().to_string()
                    } else {
                        addr.to_string()
                    }
                })
                .collect();
            fields.push(format!(
                "dns server {} address {}",
                priority,
                formatted_addrs.join(" ")
            ));
        }
        if !server.resolve_domains.is_empty() {
            fields.push(format!(
                "dns server {} resolve-domains {}",
                priority,
                server.resolve_domains.join(" ")
            ));
        }
        if !server.dnssec.is_empty() {
            fields.push(format!("dns server {} dnssec {}", priority, server.dnssec));
        }
        if !server.transport.is_empty() {
            let transport = match server.transport.as_str() {
                "doh" => "DoH",
                "dot" => "DoT",
                other => other,
            };
            fields.push(format!("dns server {} transport {}", priority, transport));
        }
        if !server.sni.is_empty() {
            fields.push(format!("dns server {} sni {}", priority, server.sni));
        }
    }

    for dhcp_option in &options.dhcp_options {
        let trimmed = dhcp_option.trim();
        if !trimmed.is_empty() {
            fields.push(format!("dhcp-option {}", trimmed));
        }
    }
    if options.block_ipv6 {
        fields.push("block-ipv6".to_string());
    }
    if options.block_outside_dns {
        fields.push("block-outside-dns".to_string());
    }
    if options.redirect_gateway {
        let flags_text = options.redirect_gateway_flags.join(" ");
        let trimmed = flags_text.trim();
        if trimmed.is_empty() {
            fields.push("redirect-gateway".to_string());
        } else {
            fields.push(format!("redirect-gateway {}", trimmed));
        }
    }
    if options.redirect_private {
        fields.push("redirect-private".to_string());
    }
    if options.route_metric != 0 {
        fields.push(format!("route-metric {}", options.route_metric));
    }
    if options.ping_interval_enabled {
        fields.push(format!("ping {}", options.ping_interval.as_secs()));
    }
    if options.ping_restart_enabled {
        fields.push(format!("ping-restart {}", options.ping_restart.as_secs()));
    }
    let auth_token = options.auth_token.trim();
    if !auth_token.is_empty() {
        fields.push(format!("auth-token {}", auth_token));
    }
    let auth_token_user = options.auth_token_user.trim();
    if !auth_token_user.is_empty() {
        fields.push(format!("auth-token-user {}", auth_token_user));
    }
    if let Some(peer_id) = options.peer_id {
        fields.push(format!("peer-id {}", peer_id));
    }
    let selected_cipher = options.selected_cipher.trim();
    if !selected_cipher.is_empty() {
        fields.push(format!("cipher {}", selected_cipher));
    }
    let selected_auth = options.selected_auth.trim();
    if !selected_auth.is_empty() {
        fields.push(format!("auth {}", selected_auth));
    }
    if !options.protocol_flags.is_empty() {
        fields.push(format!(
            "protocol-flags {}",
            options.protocol_flags.join(" ")
        ));
    }
    let key_derivation = options.key_derivation.trim();
    if !key_derivation.is_empty() {
        fields.push(format!("key-derivation {}", key_derivation));
    }
    if options.explicit_exit_notify > 0 {
        fields.push(format!(
            "explicit-exit-notify {}",
            options.explicit_exit_notify
        ));
    }
    for directive in &options.compression_directives {
        let val = directive.value.trim();
        if val.is_empty() {
            fields.push(directive.name.clone());
        } else {
            fields.push(format!("{} {}", directive.name, val));
        }
    }
    if !options.inactive_timeout.is_zero() {
        let mut inactive = format!("inactive {}", options.inactive_timeout.as_secs());
        if options.inactive_minimum_bytes > 0 {
            inactive.push(' ');
            inactive.push_str(&options.inactive_minimum_bytes.to_string());
        }
        fields.push(inactive);
    }
    if !options.session_timeout.is_zero() {
        fields.push(format!(
            "session-timeout {}",
            options.session_timeout.as_secs()
        ));
    }
    if !options.ping_exit.is_zero() {
        fields.push(format!("ping-exit {}", options.ping_exit.as_secs()));
    }
    if options.ping_timer_remote {
        fields.push("ping-timer-rem".to_string());
    }

    fields
}

/// Builds complete chunked server `PUSH_REPLY` payloads for a connected peer
/// (`server_negotiation.go:buildServerPushReplyPayloads`).
pub fn build_server_push_reply_payloads(
    options: &ServerOptions,
    peer_info: &str,
    selected_cipher: &str,
    assignment: &ServerPushAssignment,
) -> Result<Vec<Vec<u8>>> {
    let mut server_push = build_pushed_options(options);
    if peer_info_mtu(peer_info).is_none() {
        server_push.tun_mtu = 0;
    }
    if let Some(ipv4_local) = &assignment.local_address_ipv4 {
        server_push.local_address =
            replace_pushed_local_address_by_family(&server_push.local_address, ipv4_local.clone());
    }
    if let Some(ipv6_local) = &assignment.local_address_ipv6 {
        server_push.local_address =
            replace_pushed_local_address_by_family(&server_push.local_address, ipv6_local.clone());
    }
    if !assignment.ipv4_topology.is_empty() {
        server_push.topology = assignment.ipv4_topology.clone();
        match assignment.ipv4_topology.as_str() {
            IPV4_TOPOLOGY_SUBNET => {
                if server_push.route_gateway.is_none()
                    && !server_push.route_gateway_vpn
                    && server_push.route_gateway_raw.is_empty()
                {
                    server_push.route_gateway = assignment.server_ipv4;
                }
            }
            IPV4_TOPOLOGY_NET30 => {
                if let Some(srv_ip) = assignment.server_ipv4.map(unmap_ip)
                    && srv_ip.is_ipv4()
                {
                    let server_route = TunnelRoute {
                        prefix: IpPrefix::new(srv_ip, 32)?,
                        gateway: None,
                        metric: 0,
                    };
                    server_push.routes =
                        append_unique_pushed_routes(&server_push.routes, server_route);
                }
            }
            _ => {}
        }
    }

    let mut fields = build_push_reply_option_fields(&server_push);
    let has_cipher_list = parse_peer_info_cipher_list(peer_info).is_some();
    if !selected_cipher.is_empty() && (has_cipher_list || peer_info_ncp_version(peer_info) >= 2) {
        fields.push(format!("cipher {}", selected_cipher));
    }
    if let Some(peer_id) = assignment.peer_id
        && peer_supports_iv_proto_flag(peer_info, TLS_IV_PROTO_DATA_V2)
    {
        fields.push(format!("peer-id {}", peer_id));
    }
    let supports_cc_exit = peer_supports_iv_proto_flag(peer_info, TLS_IV_PROTO_CC_EXIT_NOTIFY);
    let supports_tls_ekm = peer_supports_iv_proto_flag(peer_info, TLS_IV_PROTO_TLS_KEY_EXPORT);
    if supports_cc_exit {
        let mut protocol_flags = vec!["cc-exit"];
        if supports_tls_ekm {
            protocol_flags.push("tls-ekm");
        }
        fields.push(format!("protocol-flags {}", protocol_flags.join(" ")));
    } else if supports_tls_ekm {
        fields.push("key-derivation tls-ekm".to_string());
    }

    split_server_push_reply_fields(&fields)
}

/// Splits `PUSH_REPLY` option fields into `SERVER_PUSH_SAFE_CAPACITY`-bounded chunks with
/// `push-continuation 2` / `push-continuation 1` markers (`server_negotiation.go:splitServerPushReplyFields`).
pub fn split_server_push_reply_fields(fields: &[String]) -> Result<Vec<Vec<u8>>> {
    if fields.is_empty() || fields[0] != PUSH_REPLY_PAYLOAD_PREFIX {
        return Err(Error::msg("invalid OpenVPN push reply fields"));
    }
    let mut current = PUSH_REPLY_PAYLOAD_PREFIX.to_string();
    let mut multi_push = false;
    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(1);

    for field in &fields[1..] {
        let addition_len = 1 + field.len();
        if current.len() + addition_len >= SERVER_PUSH_SAFE_CAPACITY {
            if current == PUSH_REPLY_PAYLOAD_PREFIX {
                return Err(Error::msg(format!("push option is too long: {}", field)));
            }
            let mut completed = current;
            completed.push_str(",push-continuation 2");
            payloads.push(completed.into_bytes());
            current = PUSH_REPLY_PAYLOAD_PREFIX.to_string();
            multi_push = true;
        }
        if current.len() + addition_len >= SERVER_PUSH_SAFE_CAPACITY {
            return Err(Error::msg(format!("push option is too long: {}", field)));
        }
        current.push(',');
        current.push_str(field);
    }

    if multi_push {
        current.push_str(",push-continuation 1");
    }
    payloads.push(current.into_bytes());
    Ok(payloads)
}

pub fn append_unique_pushed_routes(routes: &[PushedRoute], route: TunnelRoute) -> Vec<PushedRoute> {
    let mut out = routes.to_vec();
    if !out.iter().any(|existing| existing.route == route) {
        out.push(PushedRoute {
            route,
            raw: String::new(),
        });
    }
    out
}

pub fn replace_pushed_local_address_by_family(
    values: &[PushedLocalAddress],
    replacement: PushedLocalAddress,
) -> Vec<PushedLocalAddress> {
    let ipv4 = replacement.prefix.is_ipv4();
    let mut replaced: Vec<PushedLocalAddress> = values
        .iter()
        .filter(|v| v.prefix.is_ipv4() != ipv4)
        .cloned()
        .collect();
    replaced.push(replacement);
    replaced
}

fn first_prefix_by_family(prefixes: &[IpPrefix], ipv4: bool) -> Option<IpPrefix> {
    prefixes.iter().copied().find(|p| p.is_ipv4() == ipv4)
}

fn has_pushed_local_address_family(values: &[PushedLocalAddress], ipv4: bool) -> bool {
    values.iter().any(|v| v.prefix.is_ipv4() == ipv4)
}

fn apply_pushed_ipv6_local_address_peer(values: &mut [PushedLocalAddress], peer: IpAddr) {
    let peer = unmap_ip(peer);
    if !peer.is_ipv6() {
        return;
    }
    for val in values {
        if val.prefix.is_ipv6() && !val.peer.is_some_and(|p| p.is_ipv6()) {
            val.peer = Some(peer);
        }
    }
}

fn pushed_routes_from_prefixes(prefixes: &[IpPrefix]) -> Vec<PushedRoute> {
    prefixes
        .iter()
        .map(|p| PushedRoute {
            route: TunnelRoute {
                prefix: p.masked(),
                gateway: None,
                metric: 0,
            },
            raw: String::new(),
        })
        .collect()
}

fn pushed_addresses_from_addresses(addresses: &[IpAddr]) -> Vec<PushedAddress> {
    addresses
        .iter()
        .map(|&addr| PushedAddress {
            address: unmap_ip(addr),
            raw: String::new(),
            option_name: String::new(),
        })
        .collect()
}

pub fn format_pushed_ifconfig(value: &PushedLocalAddress, topology: &str) -> String {
    if !value.prefix.is_ipv4() {
        return String::new();
    }
    let normalized_topology = topology.trim().to_ascii_lowercase();
    if let Some(peer) = value.peer.map(unmap_ip).filter(IpAddr::is_ipv4)
        && normalized_topology != IPV4_TOPOLOGY_SUBNET
    {
        return format!("{} {}", value.prefix.addr(), peer);
    }
    if normalized_topology == IPV4_TOPOLOGY_P2P || normalized_topology == IPV4_TOPOLOGY_NET30 {
        return String::new();
    }
    format_ifconfig_prefix(value.prefix)
}

pub fn format_pushed_ifconfig_ipv6(value: &PushedLocalAddress) -> String {
    if !value.prefix.is_ipv6() {
        return String::new();
    }
    if let Some(peer) = value.peer.map(unmap_ip).filter(IpAddr::is_ipv6) {
        return format!("{} {}", value.prefix, peer);
    }
    String::new()
}

pub fn format_pushed_route_gateway(options: &PushedOptions) -> String {
    if !options.route_gateway_raw.is_empty() {
        return options.route_gateway_raw.clone();
    }
    if options.route_gateway_vpn {
        return "vpn_gateway".to_string();
    }
    if let Some(gw) = options.route_gateway {
        return gw.to_string();
    }
    String::new()
}

pub fn format_pushed_route(route: &PushedRoute) -> String {
    if !route.raw.is_empty() {
        return route.raw.clone();
    }
    let tunnel_route = &route.route;
    let masked = tunnel_route.prefix.masked();
    let mut route_value = if masked.is_ipv4() {
        format_ipv4_route_prefix(masked)
    } else {
        masked.to_string()
    };
    if let Some(gw) = tunnel_route.gateway {
        route_value.push(' ');
        route_value.push_str(&gw.to_string());
        if tunnel_route.metric != 0 {
            route_value.push(' ');
            route_value.push_str(&tunnel_route.metric.to_string());
        }
    }
    route_value
}

pub fn format_ifconfig_prefix(prefix: IpPrefix) -> String {
    let Some(mask): Option<Ipv4Addr> = prefix.ipv4_netmask() else {
        return String::new();
    };
    format!("{} {}", prefix.addr(), mask)
}

pub fn format_ipv4_route_prefix(prefix: IpPrefix) -> String {
    let masked = prefix.masked();
    let Some(mask) = masked.ipv4_netmask() else {
        return String::new();
    };
    format!("{} {}", masked.addr(), mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::pull::{PushReplyAccumulator, PushReplySegmentOutcome};

    #[test]
    fn server_push_reply_splits_large_bundles_and_roundtrips_with_client_accumulator() {
        let mut srv_opts = ServerOptions::default();
        srv_opts.data_channel.mtu = 1420;
        srv_opts
            .push
            .dhcp_options
            .push(r"DOMAIN pushed\\backslash.example".into());
        for idx in 1..=45 {
            srv_opts
                .push
                .routes
                .push(format!("10.{}.0.0/24", idx).parse().unwrap());
        }

        let assignment = ServerPushAssignment {
            ipv4_topology: "subnet".into(),
            server_ipv4: Some("10.8.0.1".parse().unwrap()),
            local_address_ipv4: Some(PushedLocalAddress {
                prefix: "10.8.0.2/24".parse().unwrap(),
                peer: None,
                raw: String::new(),
            }),
            local_address_ipv6: None,
            peer_id: Some(3),
        };
        let peer_info = "IV_NCP=2\nIV_CIPHERS=AES-256-GCM\nIV_PROTO=138\nIV_MTU=1500\n";
        let chunks =
            build_server_push_reply_payloads(&srv_opts, peer_info, "AES-256-GCM", &assignment)
                .unwrap();
        assert!(chunks.len() >= 2);
        for (i, chunk) in chunks.iter().enumerate() {
            let s = std::str::from_utf8(chunk).unwrap();
            if i + 1 < chunks.len() {
                assert!(s.ends_with(",push-continuation 2"));
                // Safe capacity excludes the continuation trailer itself, just like server_negotiation.go
                assert!(chunk.len() < SERVER_PUSH_BUNDLE_SIZE);
            } else {
                assert!(s.ends_with(",push-continuation 1"));
            }
        }

        // Feed every server chunk into the client PushReplyAccumulator and verify 1:1 roundtrip!
        let mut acc = PushReplyAccumulator::new();
        let mut final_options = None;
        for (i, chunk) in chunks.iter().enumerate() {
            match acc.push_segment(chunk, None, &[]) {
                PushReplySegmentOutcome::ContinuationPending => {
                    assert!(i + 1 < chunks.len());
                }
                PushReplySegmentOutcome::Complete { options, .. } => {
                    assert_eq!(i + 1, chunks.len());
                    final_options = Some(options);
                }
                PushReplySegmentOutcome::Ignored => panic!("unexpected Ignored chunk"),
            }
        }
        let decoded = final_options.unwrap();
        assert_eq!(decoded.tun_mtu, 1420);
        assert_eq!(decoded.topology, "subnet");
        assert_eq!(decoded.selected_cipher, "AES-256-GCM");
        assert_eq!(decoded.peer_id, Some(3));
        assert_eq!(decoded.protocol_flags, vec!["cc-exit", "tls-ekm"]);
        assert_eq!(decoded.routes.len(), 45);
        assert_eq!(
            decoded.dhcp_options,
            vec![r"DOMAIN pushed\backslash.example"]
        );
    }
}
