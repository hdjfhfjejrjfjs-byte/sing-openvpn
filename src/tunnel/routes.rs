use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{Error, Result};
use crate::ip_prefix::{IpPrefix, unmap_ip};

pub const IPV4_TOPOLOGY_SUBNET: &str = "subnet";
pub const IPV4_TOPOLOGY_P2P: &str = "p2p";
pub const IPV4_TOPOLOGY_NET30: &str = "net30";

/// Extracts the IPv4 peer gateway from `ifconfig <local> <peer_or_mask>` directives when
/// topology is not `subnet` (`route_options.go:parseIfconfigVPNGateway`).
pub fn parse_ifconfig_vpn_gateway(ifconfig_values: &[String], topology: &str) -> Option<IpAddr> {
    if topology.trim().eq_ignore_ascii_case(IPV4_TOPOLOGY_SUBNET) {
        return None;
    }
    for ifconfig_value in ifconfig_values {
        let mut fields = ifconfig_value.split_whitespace();
        let Some(_local) = fields.next() else {
            continue;
        };
        let Some(second) = fields.next() else {
            continue;
        };
        let Ok(addr) = second.parse::<IpAddr>() else {
            continue;
        };
        let addr = unmap_ip(addr);
        if !addr.is_ipv4() || is_ipv4_mask_gateway(addr) {
            continue;
        }
        return Some(addr);
    }
    None
}

/// Returns `true` if `address` is a contiguous IPv4 subnet mask with prefix length `< 32`
/// (`route_options.go:isIPv4MaskGateway`).
pub fn is_ipv4_mask_gateway(address: IpAddr) -> bool {
    let IpAddr::V4(v4) = unmap_ip(address) else {
        return false;
    };
    let raw = u32::from(v4);
    let ones = raw.leading_ones();
    let expected = if ones == 0 { 0 } else { !0u32 << (32 - ones) };
    raw == expected && ones < 32
}

/// Parses a contiguous dotted-quad IPv4 netmask into its prefix length (`0..=32`), or `None`
/// if `token` is not a valid contiguous IPv4 mask (`route_options.go:parseDottedIPv4Mask`).
pub fn parse_dotted_ipv4_mask(token: &str) -> Option<u8> {
    let v4: Ipv4Addr = token.parse().ok()?;
    let raw = u32::from(v4);
    let ones = raw.leading_ones();
    let expected = if ones == 0 { 0 } else { !0u32 << (32 - ones) };
    if raw == expected {
        Some(ones as u8)
    } else {
        None
    }
}

/// Returns `true` if `route_gateway` is `"net_gateway"` or `"dhcp"` (`route_options.go:isNetGatewayToken`).
pub fn is_net_gateway_token(route_gateway: &str) -> bool {
    let normalized = route_gateway.trim();
    normalized.eq_ignore_ascii_case("net_gateway") || normalized.eq_ignore_ascii_case("dhcp")
}

/// Parses an OpenVPN `ifconfig` directive into an [`IpPrefix`] preserving host bits on the local IP
/// (`route_options.go:parseIfconfigPrefix`).
pub fn parse_ifconfig_prefix(ifconfig: &str, topology: &str) -> Result<IpPrefix> {
    let trimmed = ifconfig.trim();
    if trimmed.is_empty() {
        return Err(Error::msg("empty ifconfig"));
    }
    if trimmed.contains('/') {
        return trimmed
            .parse::<IpPrefix>()
            .map_err(|e| Error::msg(format!("parse ifconfig cidr: {}: {}", trimmed, e)));
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() != 2 {
        return Err(Error::msg(format!("invalid ifconfig: {}", trimmed)));
    }
    let local_ip = tokens[0]
        .parse::<IpAddr>()
        .map(unmap_ip)
        .map_err(|e| Error::msg(format!("parse ifconfig local: {}: {}", tokens[0], e)))?;
    let IpAddr::V4(local_v4) = local_ip else {
        return Err(Error::msg(format!(
            "ipv4 ifconfig expected, got: {}",
            tokens[0]
        )));
    };
    let parsed_mask = parse_dotted_ipv4_mask(tokens[1]);
    let mut normalized_topology = topology.trim().to_ascii_lowercase();
    if normalized_topology.is_empty() {
        normalized_topology = if parsed_mask.is_some() {
            IPV4_TOPOLOGY_SUBNET.to_string()
        } else {
            IPV4_TOPOLOGY_NET30.to_string()
        };
    }
    match normalized_topology.as_str() {
        IPV4_TOPOLOGY_SUBNET => {
            let Some(bits) = parsed_mask else {
                return Err(Error::msg(format!(
                    "ifconfig subnet topology requires dotted-quad netmask: {}",
                    trimmed
                )));
            };
            IpPrefix::new(IpAddr::V4(local_v4), bits)
        }
        IPV4_TOPOLOGY_P2P | IPV4_TOPOLOGY_NET30 => {
            let peer_ip = tokens[1]
                .parse::<IpAddr>()
                .map(unmap_ip)
                .map_err(|e| Error::msg(format!("parse ifconfig peer: {}: {}", tokens[1], e)))?;
            if !peer_ip.is_ipv4() {
                return Err(Error::msg(format!(
                    "ipv4 ifconfig peer expected, got: {}",
                    tokens[1]
                )));
            }
            let bits = if normalized_topology == IPV4_TOPOLOGY_P2P {
                32
            } else {
                30
            };
            IpPrefix::new(IpAddr::V4(local_v4), bits)
        }
        _ => Err(Error::msg(format!("unsupported topology: {}", topology))),
    }
}

/// Upstream `get_ipv6_addr` / `ipv6_addr_safe` (`options.c`): parses a pure IPv6 address
/// without scope zone or IPv4-mapped fallback (`route_options.go:parseIPv6Address`).
pub fn parse_ipv6_address(token: &str) -> Result<Ipv6Addr> {
    if token.contains('%') {
        return Err(Error::msg(format!("ipv6 address expected, got: {}", token)));
    }
    let v6 = token
        .parse::<Ipv6Addr>()
        .map_err(|e| Error::msg(format!("parse ipv6 address: {}: {}", token, e)))?;
    if v6.to_ipv4_mapped().is_some() {
        return Err(Error::msg(format!("ipv6 address expected, got: {}", token)));
    }
    Ok(v6)
}

/// Upstream `get_ipv6_addr` (`options.c` / `route_options.go:parseIPv6AddressPrefix`):
/// - Defaults to `/64` when no `'/'` is present.
/// - Treats trailing `'/'` with empty count as `/0`.
/// - Rejects non-integer, negative, or `> 128` netbits.
pub fn parse_ipv6_address_prefix(token: &str) -> Result<IpPrefix> {
    let (address_token, netbits) = match token.split_once('/') {
        None => (token, 64u8),
        Some((addr_part, "")) => (addr_part, 0u8),
        Some((addr_part, bits_part)) => {
            let parsed = bits_part.parse::<i32>().map_err(|_| {
                Error::msg(format!(
                    "ipv6 prefix '{}': invalid '/bits' spec ({})",
                    token, bits_part
                ))
            })?;
            if !(0..=128).contains(&parsed) {
                return Err(Error::msg(format!(
                    "ipv6 prefix '{}': invalid '/bits' spec ({})",
                    token, bits_part
                )));
            }
            (addr_part, parsed as u8)
        }
    };
    let v6 = parse_ipv6_address(address_token)
        .map_err(|e| Error::msg(format!("ipv6 prefix '{}': {}", token, e)))?;
    IpPrefix::new(IpAddr::V6(v6), netbits)
}

/// Upstream `add_option` (`options.c` / `route_options.go:parseIfconfigIPv6`):
/// requires `<local_ipv6[/bits]> <remote_ipv6>` with `netbits` in `64..=124`.
pub fn parse_ifconfig_ipv6(row: &str) -> Result<(IpPrefix, IpAddr)> {
    let tokens: Vec<&str> = row.split_whitespace().collect();
    if tokens.len() != 2 {
        return Err(Error::msg(format!(
            "ifconfig-ipv6 expects a local and a remote endpoint, got: {}",
            row
        )));
    }
    let local_prefix = parse_ipv6_address_prefix(tokens[0])?;
    let remote_v6 = parse_ipv6_address(tokens[1])?;
    if local_prefix.bits() < 64 || local_prefix.bits() > 124 {
        return Err(Error::msg(format!(
            "ifconfig-ipv6 netbits must be between 64 and 124, not '/{}'",
            local_prefix.bits()
        )));
    }
    Ok((local_prefix, IpAddr::V6(remote_v6)))
}

/// Parses a pushed IPv4 `route` directive into `(prefix, gateway, metric, excluded)`
/// (`route_options.go:parsePushedRoute`).
pub fn parse_pushed_route(
    row: &str,
    remote_host: Option<IpAddr>,
) -> Result<(IpPrefix, Option<IpAddr>, i32, bool)> {
    let tokens: Vec<&str> = row.split_whitespace().collect();
    if tokens.is_empty() {
        return Err(Error::msg("empty route"));
    }
    let destination_addr: IpAddr;
    let mut bits: u8 = 32;
    let mut next_index: usize = 1;

    if tokens[0].contains('/') {
        let dest_prefix = tokens[0]
            .parse::<IpPrefix>()
            .map_err(|e| Error::msg(format!("parse route destination: {}: {}", tokens[0], e)))?;
        if !dest_prefix.is_ipv4() {
            return Err(Error::msg(format!(
                "ipv4 route expected, got: {}",
                tokens[0]
            )));
        }
        destination_addr = dest_prefix.addr();
        bits = dest_prefix.bits();
    } else {
        let addr = tokens[0]
            .parse::<IpAddr>()
            .map(unmap_ip)
            .map_err(|e| Error::msg(format!("parse route destination: {}: {}", tokens[0], e)))?;
        if !addr.is_ipv4() {
            return Err(Error::msg(format!(
                "ipv4 route expected, got: {}",
                tokens[0]
            )));
        }
        destination_addr = addr;
        if tokens.len() >= 2
            && let Some(mask_bits) = parse_dotted_ipv4_mask(tokens[1])
        {
            bits = mask_bits;
            next_index = 2;
        }
    }

    let mut gateway: Option<IpAddr> = None;
    let mut metric: i32 = 0;
    let mut excluded = false;

    if tokens.len() > next_index {
        if let Ok(parsed_metric) = tokens[next_index].parse::<i32>() {
            metric = parsed_metric;
            next_index += 1;
        } else {
            let (gw_addr, gw_excluded) =
                parse_pushed_route_gateway(tokens[next_index], remote_host, true).map_err(|e| {
                    Error::msg(format!(
                        "parse route gateway: {}: {}",
                        tokens[next_index], e
                    ))
                })?;
            if gw_excluded {
                excluded = true;
            }
            gateway = gw_addr;
            next_index += 1;
        }
    }
    if tokens.len() > next_index {
        metric = tokens[next_index].parse::<i32>().map_err(|e| {
            Error::msg(format!("parse route metric: {}: {}", tokens[next_index], e))
        })?;
    }

    let prefix = IpPrefix::new(destination_addr, bits)?;
    Ok((prefix, gateway, metric, excluded))
}

/// Parses a pushed `route-ipv6` directive into `(masked_prefix, gateway, metric, excluded)`
/// (`route_options.go:parsePushedRouteIPv6`).
pub fn parse_pushed_route_ipv6(
    row: &str,
    remote_host: Option<IpAddr>,
) -> Result<(IpPrefix, Option<IpAddr>, i32, bool)> {
    let tokens: Vec<&str> = row.split_whitespace().collect();
    if tokens.is_empty() {
        return Err(Error::msg("empty route-ipv6"));
    }
    let prefix = parse_ipv6_address_prefix(tokens[0])
        .map_err(|e| Error::msg(format!("parse route-ipv6 destination: {}", e)))?;

    let mut gateway: Option<IpAddr> = None;
    let mut metric: i32 = 0;
    let mut excluded = false;
    let mut next_index: usize = 1;

    if tokens.len() > next_index {
        if let Ok(parsed_metric) = tokens[next_index].parse::<i32>() {
            metric = parsed_metric;
            next_index += 1;
        } else {
            let (gw_addr, gw_excluded) =
                parse_pushed_route_gateway(tokens[next_index], remote_host, false).map_err(
                    |e| {
                        Error::msg(format!(
                            "parse route-ipv6 gateway: {}: {}",
                            tokens[next_index], e
                        ))
                    },
                )?;
            if gw_excluded {
                excluded = true;
            }
            gateway = gw_addr;
            next_index += 1;
        }
    }
    if tokens.len() > next_index {
        metric = tokens[next_index].parse::<i32>().map_err(|e| {
            Error::msg(format!(
                "parse route-ipv6 metric: {}: {}",
                tokens[next_index], e
            ))
        })?;
    }

    Ok((prefix.masked(), gateway, metric, excluded))
}

/// Parses a route gateway token (`vpn_gateway`, `remote_host`, `net_gateway`, `dhcp`, or IP literal).
pub fn parse_pushed_route_gateway(
    token: &str,
    remote_host: Option<IpAddr>,
    ipv4: bool,
) -> Result<(Option<IpAddr>, bool)> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("vpn_gateway") {
        return Ok((None, false));
    }
    if trimmed.eq_ignore_ascii_case("remote_host") {
        if let Some(remote) = remote_host.map(unmap_ip)
            && remote.is_ipv4() == ipv4
        {
            return Ok((Some(remote), false));
        }
        return Ok((None, false));
    }
    if is_net_gateway_token(trimmed) {
        return Ok((None, true));
    }
    let gateway = trimmed
        .parse::<IpAddr>()
        .map(unmap_ip)
        .map_err(|e| Error::msg(format!("invalid route gateway {}: {}", trimmed, e)))?;
    if gateway.is_ipv4() != ipv4 {
        if ipv4 {
            return Err(Error::msg(format!(
                "ipv4 route gateway expected, got: {}",
                trimmed
            )));
        }
        return Err(Error::msg(format!(
            "ipv6 route gateway expected, got: {}",
            trimmed
        )));
    }
    Ok((Some(gateway), false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_netbits_defaults_and_range_checks_match_openvpn_2_6() {
        // Without /netbits defaults to /64 (pushed_ipv6_prefix_netbits_interop_test.go)
        let (local, peer) = parse_ifconfig_ipv6("fd00::2 fd00::1").unwrap();
        assert_eq!(local, "fd00::2/64".parse().unwrap());
        assert_eq!(peer, "fd00::1".parse::<IpAddr>().unwrap());

        let (route_pfx, gw, metric, excluded) = parse_pushed_route_ipv6("fd10::", None).unwrap();
        assert_eq!(route_pfx, "fd10::/64".parse().unwrap());
        assert_eq!(gw, None);
        assert_eq!(metric, 0);
        assert!(!excluded);

        // /128 or /63 is refused for ifconfig-ipv6 (must be 64..=124)
        let err128 = parse_ifconfig_ipv6("fd00::2/128 fd00::1").unwrap_err();
        assert!(err128.message().contains("between 64 and 124"));
        assert!(parse_ifconfig_ipv6("fd00::2/63 fd00::1").is_err());
        assert!(parse_ifconfig_ipv6("fd00::2/124 fd00::1").is_ok());

        // Trailing bare '/' on route-ipv6 is /0
        let (default_v6, _, _, _) = parse_pushed_route_ipv6("::/", None).unwrap();
        assert_eq!(default_v6, "::/0".parse().unwrap());
    }
}
