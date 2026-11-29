use std::net::IpAddr;
use std::sync::RwLock;
use std::time::Duration;

use crate::auth::resolve_auth_token_credentials;
use crate::error::Error;
use crate::ip_prefix::{IpPrefix, unmap_ip};
use crate::options::{
    ClientOptions, PRE_PULL_INITIAL_PING_RESTART, TunnelConfiguration, TunnelConfigurationEvent,
    TunnelConfigurationEventReason, TunnelDNSServer, TunnelRoute,
};
use crate::tunnel::routes::IPV4_TOPOLOGY_SUBNET;

pub const PEER_ID_MAX_VALUE: u32 = (1 << 24) - 1;

pub use crate::framing::policy::{
    AllowCompressionPolicy, COMPRESSION_DIRECTIVE_COMPRESS, COMPRESSION_DIRECTIVE_LZO,
    CompressionAlgorithm, CompressionDirective, CompressionSettings,
    parse_allow_compression_policy, resolve_compression_settings,
    resolve_effective_allow_compression_policy,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PushOptionsKind {
    #[default]
    Reply,
    Update,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PushedPingTimeoutAction {
    #[default]
    None,
    Restart,
    Exit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedLocalAddress {
    pub prefix: IpPrefix,
    pub peer: Option<IpAddr>,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedRoute {
    pub route: TunnelRoute,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedAddress {
    pub address: IpAddr,
    pub raw: String,
    pub option_name: String,
}

#[derive(Debug, Clone)]
pub struct PushedOptionParseError {
    pub name: String,
    pub value: String,
    pub err: Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedExcludedRoute {
    pub name: String,
    pub value: String,
    pub route: TunnelRoute,
}

/// Decoded server-pushed or server-authored tunnel options (`tunnel_options.go:pushedOptions`).
#[derive(Debug, Clone, Default)]
pub struct PushedOptions {
    pub kind: PushOptionsKind,
    pub modern_dns: bool,
    pub modern_dns_addresses: Vec<PushedAddress>,
    pub modern_search_domains: Vec<String>,
    pub pull_filter_rejection: String,
    pub topology: String,
    pub tun_mtu: u32,
    pub local_address: Vec<PushedLocalAddress>,
    pub route_gateway: Option<IpAddr>,
    pub route_gateway_vpn: bool,
    pub route_gateway_raw: String,
    pub routes: Vec<PushedRoute>,
    pub dns: Vec<PushedAddress>,
    pub dns_servers: Vec<TunnelDNSServer>,
    pub dhcp_options: Vec<String>,
    pub search_domains: Vec<String>,
    pub dns_routes: Vec<String>,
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
    pub ping_timer_remote: bool,
    pub parse_errors: Vec<PushedOptionParseError>,
    pub excluded_routes: Vec<PushedExcludedRoute>,
}

impl PushedOptions {
    pub fn local_address_by_family(&self, ipv4: bool) -> Vec<PushedLocalAddress> {
        self.local_address
            .iter()
            .filter(|v| v.prefix.is_ipv4() == ipv4)
            .cloned()
            .collect()
    }

    pub fn routes_by_family(&self, ipv4: bool) -> Vec<PushedRoute> {
        self.routes
            .iter()
            .filter(|v| v.route.prefix.is_ipv4() == ipv4)
            .cloned()
            .collect()
    }

    pub fn route_gateway_filter_value(&self) -> String {
        if !self.route_gateway_raw.is_empty() {
            return self.route_gateway_raw.clone();
        }
        if self.route_gateway_vpn {
            return "vpn_gateway".to_string();
        }
        if let Some(gw) = self.route_gateway {
            return gw.to_string();
        }
        String::new()
    }

    pub fn effective_route_gateway(
        &self,
        vpn_gateway: Option<IpAddr>,
        topology: &str,
    ) -> Option<IpAddr> {
        if let Some(gw) = self.route_gateway {
            return Some(gw);
        }
        if self.route_gateway_vpn && !topology.trim().eq_ignore_ascii_case(IPV4_TOPOLOGY_SUBNET) {
            return vpn_gateway;
        }
        None
    }

    pub fn add_parse_error(&mut self, name: &str, value: &str, err: Error) {
        self.parse_errors.push(PushedOptionParseError {
            name: name.to_string(),
            value: value.to_string(),
            err,
        });
    }

    pub fn add_excluded_route(&mut self, name: &str, value: &str, route: TunnelRoute) {
        self.excluded_routes.push(PushedExcludedRoute {
            name: name.to_string(),
            value: value.to_string(),
            route,
        });
    }

    /// Promotes `dhcp-option DNS/DNS6/DOMAIN/ADAPTER_DOMAIN_SUFFIX/DOMAIN-SEARCH/DOMAIN-ROUTE`
    /// (`pull_options.go:addWireDHCPOptionDNS`).
    pub fn add_wire_dhcp_option_dns(&mut self, value: &str) {
        let raw = value.trim();
        if raw.is_empty() {
            return;
        }
        let fields: Vec<&str> = raw.split_whitespace().collect();
        if fields.is_empty() {
            return;
        }
        let option_name = fields[0].to_ascii_uppercase();
        if option_name == "DOMAIN"
            || option_name == "ADAPTER_DOMAIN_SUFFIX"
            || option_name == "DOMAIN-SEARCH"
        {
            if fields.len() < 2 {
                self.add_parse_error(
                    "dhcp-option",
                    raw,
                    Error::msg(format!("dhcp-option {} requires domain value", option_name)),
                );
                return;
            }
            for domain in &fields[1..] {
                if !validate_tunnel_dns_domain(domain) {
                    self.add_parse_error(
                        "dhcp-option",
                        raw,
                        Error::msg(format!(
                            "dhcp-option {} contains invalid domain: {}",
                            option_name, domain
                        )),
                    );
                    continue;
                }
                self.search_domains =
                    append_unique_string_values(&self.search_domains, &[(*domain).to_string()]);
            }
            return;
        }
        if option_name == "DOMAIN-ROUTE" {
            if fields.len() < 2 {
                self.add_parse_error(
                    "dhcp-option",
                    raw,
                    Error::msg("dhcp-option DOMAIN-ROUTE requires domain value"),
                );
                return;
            }
            for domain in &fields[1..] {
                if !validate_tunnel_dns_domain(domain) {
                    self.add_parse_error(
                        "dhcp-option",
                        raw,
                        Error::msg(format!(
                            "dhcp-option DOMAIN-ROUTE contains invalid domain: {}",
                            domain
                        )),
                    );
                    continue;
                }
                self.dns_routes =
                    append_unique_string_values(&self.dns_routes, &[(*domain).to_string()]);
            }
            return;
        }
        if option_name != "DNS" && option_name != "DNS6" {
            return;
        }
        if fields.len() < 2 {
            self.add_parse_error(
                "dhcp-option",
                raw,
                Error::msg(format!(
                    "dhcp-option {} requires address value",
                    option_name
                )),
            );
            return;
        }
        for address_value in &fields[1..] {
            let parsed_addr = match address_value.parse::<IpAddr>() {
                Ok(addr) if !address_value.contains('%') => unmap_ip(addr),
                Err(e) => {
                    self.add_parse_error(
                        "dhcp-option",
                        raw,
                        Error::msg(format!(
                            "parse dhcp-option {} address: {}: {}",
                            option_name, address_value, e
                        )),
                    );
                    continue;
                }
                _ => {
                    self.add_parse_error(
                        "dhcp-option",
                        raw,
                        Error::msg(format!(
                            "parse dhcp-option {} address: {}",
                            option_name, address_value
                        )),
                    );
                    continue;
                }
            };
            if option_name == "DNS" && !parsed_addr.is_ipv4() {
                self.add_parse_error(
                    "dhcp-option",
                    raw,
                    Error::msg(format!(
                        "dhcp-option DNS expected IPv4 address: {}",
                        address_value
                    )),
                );
                continue;
            }
            if option_name == "DNS6" && !parsed_addr.is_ipv6() {
                self.add_parse_error(
                    "dhcp-option",
                    raw,
                    Error::msg(format!(
                        "dhcp-option DNS6 expected IPv6 address: {}",
                        address_value
                    )),
                );
                continue;
            }
            self.dns.push(PushedAddress {
                address: parsed_addr,
                raw: raw.to_string(),
                option_name: "dhcp-option".to_string(),
            });
        }
    }
}

/// Validates a tunnel DNS domain name (`options_validation.go:validateTunnelDNSDomain`).
pub fn validate_tunnel_dns_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' || b >= 0x80)
}

/// Strips DNS-related `dhcp-option` entries once modern `dns server ...` options are active
/// (`pull_options.go:filterOpenVPNNonDNSDHCPOptions`).
pub fn filter_openvpn_non_dns_dhcp_options(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|value| {
            let Some(first) = value.split_whitespace().next() else {
                return true;
            };
            !matches!(
                first.to_ascii_uppercase().as_str(),
                "DNS"
                    | "DNS6"
                    | "DOMAIN"
                    | "ADAPTER_DOMAIN_SUFFIX"
                    | "DOMAIN-SEARCH"
                    | "DOMAIN-ROUTE"
            )
        })
        .cloned()
        .collect()
}

/// Builds the initial [`TunnelConfiguration`] from static [`ClientOptions`] (`tunnel_options.go:buildInitialTunnelConfiguration`).
pub fn build_initial_tunnel_configuration(options: &ClientOptions) -> TunnelConfiguration {
    let (local_ipv4, local_ipv6) = split_local_address_prefixes(&options.tunnel.local_address);
    let (ipv4_routes, ipv6_routes) = split_tunnel_routes(
        &options.tunnel.routes,
        options.tunnel.route_gateway,
        options.tunnel.vpn_gateway,
        options.tunnel.vpn_gateway_ipv6,
        options.tunnel.route_metric,
    );
    let mut parsed_dhcp = PushedOptions::default();
    for dhcp_option in &options.tunnel.dhcp_options {
        parsed_dhcp.add_wire_dhcp_option_dns(dhcp_option);
    }
    TunnelConfiguration {
        dev_type: options.tunnel.dev_type.clone(),
        topology: options.tunnel.topology.clone(),
        tun_mtu: options.data_channel.mtu,
        local_ipv4,
        local_ipv6,
        vpn_gateway: options.tunnel.vpn_gateway,
        vpn_gateway_ipv6: options.tunnel.vpn_gateway_ipv6,
        ipv4_routes,
        ipv6_routes,
        excluded_ipv4_routes: Vec::new(),
        excluded_ipv6_routes: Vec::new(),
        dns: pushed_addresses(&parsed_dhcp.dns),
        dns_servers: Vec::new(),
        dhcp_options: options.tunnel.dhcp_options.clone(),
        search_domains: parsed_dhcp.search_domains,
        dns_routes: parsed_dhcp.dns_routes,
        block_ipv6: options.tunnel.block_ipv6,
        block_outside_dns: options.tunnel.block_outside_dns,
        redirect_gateway: options.tunnel.redirect_gateway,
        redirect_gateway_flags: options.tunnel.redirect_gateway_flags.clone(),
        redirect_private: options.tunnel.redirect_private,
        route_metric: options.tunnel.route_metric,
        route_gateway: options.tunnel.route_gateway,
        ping_interval: options.timing.ping_interval,
        ping_restart: options.timing.ping_restart,
        auth_token: String::new(),
        auth_token_user: String::new(),
        explicit_exit_notify: 0,
        peer_id: None,
        selected_cipher: String::new(),
        selected_auth: String::new(),
        protocol_flags: Vec::new(),
        key_derivation: String::new(),
        inactive_timeout: Duration::ZERO,
        inactive_minimum_bytes: 0,
        session_timeout: Duration::ZERO,
        ping_exit: Duration::ZERO,
        ping_timer_remote: false,
    }
}

pub fn clone_tunnel_configuration(configuration: &TunnelConfiguration) -> TunnelConfiguration {
    configuration.clone()
}

pub fn pushed_local_address_prefixes(
    values: &[PushedLocalAddress],
) -> (Vec<IpPrefix>, Option<IpAddr>) {
    let mut prefixes = Vec::with_capacity(values.len());
    let mut vpn_gateway = None;
    for value in values {
        if vpn_gateway.is_none() && value.peer.is_some() {
            vpn_gateway = value.peer;
        }
        if !prefixes.contains(&value.prefix) {
            prefixes.push(value.prefix);
        }
    }
    (prefixes, vpn_gateway)
}

pub fn pushed_addresses(values: &[PushedAddress]) -> Vec<IpAddr> {
    values.iter().map(|v| v.address).collect()
}

pub fn pushed_tunnel_routes(values: &[PushedRoute], route_metric: i32) -> Vec<TunnelRoute> {
    values
        .iter()
        .map(|value| {
            let mut route = value.route.clone();
            route.prefix = route.prefix.masked();
            if route.metric == 0 {
                route.metric = route_metric;
            }
            route
        })
        .collect()
}

pub fn split_local_address_prefixes(values: &[IpPrefix]) -> (Vec<IpPrefix>, Vec<IpPrefix>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for &value in values {
        if value.is_ipv4() {
            ipv4.push(value);
        } else {
            ipv6.push(value);
        }
    }
    (ipv4, ipv6)
}

pub fn split_tunnel_routes(
    values: &[TunnelRoute],
    route_gateway: Option<IpAddr>,
    vpn_gateway: Option<IpAddr>,
    vpn_gateway_ipv6: Option<IpAddr>,
    route_metric: i32,
) -> (Vec<TunnelRoute>, Vec<TunnelRoute>) {
    let mut ipv4_routes = Vec::new();
    let mut ipv6_routes = Vec::new();
    let rg_v4 = route_gateway.map(unmap_ip).filter(IpAddr::is_ipv4);
    let vg_v4 = vpn_gateway.map(unmap_ip).filter(IpAddr::is_ipv4);
    let vg_v6 = vpn_gateway_ipv6.map(unmap_ip).filter(IpAddr::is_ipv6);

    for raw_route in values {
        let mut route = raw_route.clone();
        route.prefix = route.prefix.masked();
        if route.metric == 0 {
            route.metric = route_metric;
        }
        if route.prefix.is_ipv4() {
            if route.gateway.is_none() {
                route.gateway = rg_v4.or(vg_v4);
            }
            ipv4_routes.push(route);
        } else {
            if route.gateway.is_none() {
                route.gateway = vg_v6;
            }
            ipv6_routes.push(route);
        }
    }
    (ipv4_routes, ipv6_routes)
}

pub fn fill_tunnel_route_gateways(routes: &mut [TunnelRoute], gateway: Option<IpAddr>) {
    let Some(gateway) = gateway.map(unmap_ip) else {
        return;
    };
    for route in routes {
        if route.gateway.is_none() && route.prefix.is_ipv4() == gateway.is_ipv4() {
            route.gateway = Some(gateway);
        }
    }
}

pub fn append_unique_addresses(destination: &[IpAddr], values: &[IpAddr]) -> Vec<IpAddr> {
    let mut merged = destination.to_vec();
    for &value in values {
        let value = unmap_ip(value);
        if !merged.contains(&value) {
            merged.push(value);
        }
    }
    merged
}

pub fn append_unique_tunnel_routes(
    destination: &[TunnelRoute],
    values: &[TunnelRoute],
) -> Vec<TunnelRoute> {
    let mut merged = destination.to_vec();
    for raw in values {
        let mut route = raw.clone();
        route.prefix = route.prefix.masked();
        if !merged.contains(&route) {
            merged.push(route);
        }
    }
    merged
}

pub fn append_unique_string_values(destination: &[String], values: &[String]) -> Vec<String> {
    if values.is_empty() {
        return destination.to_vec();
    }
    let mut merged = destination.to_vec();
    for value in values {
        if !merged.contains(value) {
            merged.push(value.clone());
        }
    }
    merged
}

/// Merges pushed `dns server <priority>` entries by priority and sorts ascending (`client_tunnel.go:mergeTunnelDNSServers`).
pub fn merge_tunnel_dns_servers(
    destination: &[TunnelDNSServer],
    servers: &[TunnelDNSServer],
) -> Vec<TunnelDNSServer> {
    let mut merged = destination.to_vec();
    for server in servers {
        if let Some(existing) = merged.iter_mut().find(|s| s.priority == server.priority) {
            *existing = server.clone();
        } else {
            merged.push(server.clone());
        }
    }
    merged.sort_by_key(|s| s.priority);
    merged
}

pub fn route_no_pull_blocks_option(option_name: &str) -> bool {
    matches!(
        option_name,
        "route"
            | "route-ipv6"
            | "route-metric"
            | "redirect-gateway"
            | "redirect-private"
            | "dns"
            | "dhcp-option"
            | "block-ipv6"
            | "block-outside-dns"
    )
}

/// Result of applying a decoded `PUSH_REPLY` / `PUSH_UPDATE` to [`ClientTunnelState`].
#[derive(Debug, Clone)]
pub struct PushedOptionsApplyResult {
    pub pull_filter_rejection: String,
    pub compression_push_rejection: String,
    pub reconfigured_compression: Option<CompressionSettings>,
    pub event: Option<TunnelConfigurationEvent>,
    pub warning_messages: Vec<String>,
}

struct ClientTunnelInner {
    configuration: TunnelConfiguration,
    auth_token: String,
    auth_token_user: String,
    pulled_options_received: bool,
    modern_dns_configured: bool,
    modern_search_domains: Vec<String>,
    defer_initial_event: bool,
    pull_filter_rejection: String,
    compression_push_rejection: String,
}

/// Thread-safe client tunnel configuration state & pull-merge engine (`client_tunnel.go`).
pub struct ClientTunnelState {
    inner: RwLock<ClientTunnelInner>,
}

impl std::fmt::Debug for ClientTunnelState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.read().unwrap();
        f.debug_struct("ClientTunnelState")
            .field("configuration", &guard.configuration)
            .field("pulled_options_received", &guard.pulled_options_received)
            .field("modern_dns_configured", &guard.modern_dns_configured)
            .finish()
    }
}

impl ClientTunnelState {
    pub fn new(options: &ClientOptions) -> Self {
        Self {
            inner: RwLock::new(ClientTunnelInner {
                configuration: build_initial_tunnel_configuration(options),
                auth_token: String::new(),
                auth_token_user: String::new(),
                pulled_options_received: false,
                modern_dns_configured: false,
                modern_search_domains: Vec::new(),
                defer_initial_event: false,
                pull_filter_rejection: String::new(),
                compression_push_rejection: String::new(),
            }),
        }
    }

    pub fn tunnel_configuration(&self) -> TunnelConfiguration {
        self.inner.read().unwrap().configuration.clone()
    }

    pub fn set_initial_tunnel_event_deferred(&self, deferred: bool) {
        self.inner.write().unwrap().defer_initial_event = deferred;
    }

    pub fn pull_filter_rejection(&self) -> String {
        self.inner.read().unwrap().pull_filter_rejection.clone()
    }

    pub fn compression_push_rejection(&self) -> String {
        self.inner
            .read()
            .unwrap()
            .compression_push_rejection
            .clone()
    }

    /// Resets per-session tunnel state while preserving pushed `auth-token` / `auth-token-user`
    /// (`client_supervisor.go:resetSessionConfiguration`).
    pub fn reset_session_configuration(&self, options: &ClientOptions, remote_protocol: &str) {
        let mut guard = self.inner.write().unwrap();
        let mut cfg = build_initial_tunnel_configuration(options);
        cfg.explicit_exit_notify = options.transport.explicit_exit_notify;
        if options.pull.enabled
            && remote_protocol.starts_with("udp")
            && options.timing.ping_restart.is_zero()
            && !options.timing.ping_restart_disabled
        {
            cfg.ping_restart = PRE_PULL_INITIAL_PING_RESTART;
        }
        cfg.auth_token = guard.auth_token.clone();
        cfg.auth_token_user = guard.auth_token_user.clone();
        guard.configuration = cfg;
        guard.pulled_options_received = false;
        guard.modern_dns_configured = false;
        guard.modern_search_domains.clear();
        guard.defer_initial_event = false;
        guard.pull_filter_rejection.clear();
        guard.compression_push_rejection.clear();
    }

    /// Clears stored `auth-token` / `auth-token-user`, returning `true` if a usable token was active
    /// (`client_tunnel.go:clearAuthToken`).
    pub fn clear_auth_token(&self, options: &ClientOptions, staged_username: &str) -> bool {
        let mut guard = self.inner.write().unwrap();
        let token_cfg = TunnelConfiguration {
            auth_token: guard.auth_token.clone(),
            auth_token_user: guard.auth_token_user.clone(),
            ..TunnelConfiguration::default()
        };
        let token_defined =
            resolve_auth_token_credentials(options, &token_cfg, staged_username).is_some();
        guard.auth_token.clear();
        guard.auth_token_user.clear();
        guard.configuration.auth_token.clear();
        guard.configuration.auth_token_user.clear();
        token_defined
    }

    /// Applies decoded `PUSH_REPLY` / `PUSH_UPDATE` options onto the tunnel configuration
    /// (`client_tunnel.go:applyPushedOptions`).
    pub fn apply_pushed_options(
        &self,
        client_options: &ClientOptions,
        options: &PushedOptions,
        base_compression: CompressionSettings,
        allow_compression_policy: AllowCompressionPolicy,
    ) -> PushedOptionsApplyResult {
        let mut guard = self.inner.write().unwrap();
        guard.pull_filter_rejection = options.pull_filter_rejection.clone();
        guard.compression_push_rejection.clear();

        let is_initial_pulled_options = !guard.pulled_options_received;
        let defer_initial_event = is_initial_pulled_options && guard.defer_initial_event;
        let event_reason = if options.kind == PushOptionsKind::Update {
            TunnelConfigurationEventReason::PushUpdate
        } else if is_initial_pulled_options {
            TunnelConfigurationEventReason::Initial
        } else {
            TunnelConfigurationEventReason::Renegotiation
        };

        guard.pulled_options_received = true;
        let mut updated = guard.configuration.clone();
        guard.modern_search_domains = append_unique_string_values(
            &guard.modern_search_domains,
            &options.modern_search_domains,
        );

        if options.ping_restart_enabled != options.ping_exit_set {
            if options.ping_restart_enabled {
                updated.ping_exit = Duration::ZERO;
            } else {
                updated.ping_restart = Duration::ZERO;
            }
        }
        if !options.topology.is_empty() {
            updated.topology = options.topology.clone();
        }

        let mut parse_errors = options.parse_errors.clone();

        let pushed_local_ipv4 = options.local_address_by_family(true);
        if !pushed_local_ipv4.is_empty() {
            let (local_ipv4, vpn_gateway) = pushed_local_address_prefixes(&pushed_local_ipv4);
            updated.local_ipv4 = local_ipv4;
            updated.vpn_gateway = vpn_gateway;
        }
        let pushed_local_ipv6 = options.local_address_by_family(false);
        if !pushed_local_ipv6.is_empty() {
            let (local_ipv6, vpn_gateway_ipv6) = pushed_local_address_prefixes(&pushed_local_ipv6);
            updated.local_ipv6 = local_ipv6;
            updated.vpn_gateway_ipv6 = vpn_gateway_ipv6;
        }

        if options.tun_mtu > 0 {
            let minimum_tun_mtu = if !updated.local_ipv6.is_empty() {
                1280
            } else {
                576
            };
            if options.tun_mtu < minimum_tun_mtu {
                parse_errors.push(PushedOptionParseError {
                    name: "tun-mtu".to_string(),
                    value: options.tun_mtu.to_string(),
                    err: Error::msg(format!("tun-mtu must be at least {}", minimum_tun_mtu)),
                });
            } else {
                updated.tun_mtu = options.tun_mtu;
            }
        }

        if !client_options.pull.route_no_pull {
            if options.modern_dns && !guard.modern_dns_configured {
                updated.dns.clear();
                updated.search_domains = guard.modern_search_domains.clone();
                updated.dns_routes.clear();
                updated.dhcp_options = filter_openvpn_non_dns_dhcp_options(&updated.dhcp_options);
                guard.modern_dns_configured = true;
            }
            if guard.modern_dns_configured {
                updated.dns = append_unique_addresses(
                    &updated.dns,
                    &pushed_addresses(&options.modern_dns_addresses),
                );
                updated.dns_servers =
                    merge_tunnel_dns_servers(&updated.dns_servers, &options.dns_servers);
                updated.search_domains = append_unique_string_values(
                    &updated.search_domains,
                    &options.modern_search_domains,
                );
                updated.dhcp_options = append_unique_string_values(
                    &updated.dhcp_options,
                    &filter_openvpn_non_dns_dhcp_options(&options.dhcp_options),
                );
            } else {
                updated.dns =
                    append_unique_addresses(&updated.dns, &pushed_addresses(&options.dns));
                updated.dhcp_options =
                    append_unique_string_values(&updated.dhcp_options, &options.dhcp_options);
                updated.search_domains =
                    append_unique_string_values(&updated.search_domains, &options.search_domains);
                updated.dns_routes =
                    append_unique_string_values(&updated.dns_routes, &options.dns_routes);
            }
            if options.block_ipv6 {
                updated.block_ipv6 = true;
            }
            if options.block_outside_dns {
                updated.block_outside_dns = true;
            }
            if options.route_metric_set {
                updated.route_metric = options.route_metric;
            }
        }

        if options.ping_interval_enabled {
            updated.ping_interval = options.ping_interval;
        }
        if options.ping_restart_enabled {
            updated.ping_restart = options.ping_restart;
        }
        if !options.auth_token.is_empty() {
            updated.auth_token = options.auth_token.clone();
            guard.auth_token = options.auth_token.clone();
        }
        if !options.auth_token_user.is_empty() {
            updated.auth_token_user = options.auth_token_user.clone();
            guard.auth_token_user = options.auth_token_user.clone();
        }
        if options.explicit_exit_notify_set {
            updated.explicit_exit_notify = options.explicit_exit_notify;
        }
        if let Some(peer_id) = options.peer_id {
            updated.peer_id = Some(peer_id);
        }
        if !options.selected_cipher.is_empty() {
            updated.selected_cipher = options.selected_cipher.clone();
        }
        if !options.selected_auth.is_empty() {
            updated.selected_auth = options.selected_auth.clone();
        }
        if !options.protocol_flags.is_empty() {
            updated.protocol_flags = options.protocol_flags.clone();
        }
        if !options.key_derivation.is_empty() {
            updated.key_derivation = options.key_derivation.clone();
        }
        if options.inactive_timeout_set {
            updated.inactive_timeout = options.inactive_timeout;
            updated.inactive_minimum_bytes = options.inactive_minimum_bytes;
        }
        if options.session_timeout_set {
            updated.session_timeout = options.session_timeout;
        }
        if options.ping_exit_set {
            updated.ping_exit = options.ping_exit;
        }
        if options.ping_timer_remote {
            updated.ping_timer_remote = true;
        }

        if options.route_gateway.is_some() || options.route_gateway_vpn {
            if let Some(effective_gw) =
                options.effective_route_gateway(updated.vpn_gateway, &updated.topology)
            {
                updated.route_gateway = Some(effective_gw);
            } else {
                parse_errors.push(PushedOptionParseError {
                    name: "route-gateway".to_string(),
                    value: options.route_gateway_filter_value(),
                    err: Error::msg("invalid pushed route-gateway"),
                });
            }
        }

        if !client_options.pull.route_no_pull {
            updated.ipv4_routes = append_unique_tunnel_routes(
                &updated.ipv4_routes,
                &pushed_tunnel_routes(&options.routes_by_family(true), updated.route_metric),
            );
            updated.ipv6_routes = append_unique_tunnel_routes(
                &updated.ipv6_routes,
                &pushed_tunnel_routes(&options.routes_by_family(false), updated.route_metric),
            );
            for excluded in &options.excluded_routes {
                if excluded.route.prefix.is_ipv4() {
                    updated.excluded_ipv4_routes = append_unique_tunnel_routes(
                        &updated.excluded_ipv4_routes,
                        std::slice::from_ref(&excluded.route),
                    );
                } else {
                    updated.excluded_ipv6_routes = append_unique_tunnel_routes(
                        &updated.excluded_ipv6_routes,
                        std::slice::from_ref(&excluded.route),
                    );
                }
            }
            if options.redirect_gateway {
                updated.redirect_gateway = true;
                updated.redirect_gateway_flags = options.redirect_gateway_flags.clone();
            }
            if options.redirect_private {
                updated.redirect_private = true;
            }
        }

        let ipv4_route_gateway = updated
            .route_gateway
            .map(unmap_ip)
            .filter(IpAddr::is_ipv4)
            .or(updated.vpn_gateway);
        fill_tunnel_route_gateways(&mut updated.ipv4_routes, ipv4_route_gateway);
        fill_tunnel_route_gateways(&mut updated.ipv6_routes, updated.vpn_gateway_ipv6);

        guard.configuration = updated;

        let mut reconfigured_compression = None;
        if is_initial_pulled_options && !options.compression_directives.is_empty() {
            let mut pushed_comp = base_compression;
            let mut rejection_parts = Vec::with_capacity(options.compression_directives.len());
            let mut failed = false;
            for directive in &options.compression_directives {
                let part = if directive.value.is_empty() {
                    directive.name.clone()
                } else {
                    format!("{} {}", directive.name, directive.value)
                };
                rejection_parts.push(part);
                if pushed_comp.apply(directive).is_err() {
                    guard.compression_push_rejection = rejection_parts.join("; ");
                    failed = true;
                    break;
                }
            }
            if !failed {
                if allow_compression_policy == AllowCompressionPolicy::StubOnly
                    && pushed_comp.non_stub_enabled()
                {
                    guard.compression_push_rejection = rejection_parts.join("; ");
                } else if pushed_comp != base_compression {
                    reconfigured_compression = Some(pushed_comp);
                }
            }
        }

        let mut warning_messages = Vec::new();
        for pe in &parse_errors {
            if client_options.pull.route_no_pull && route_no_pull_blocks_option(&pe.name) {
                continue;
            }
            warning_messages.push(format!("{} {:?}: {}", pe.name, pe.value, pe.err));
        }

        let event = if defer_initial_event {
            None
        } else {
            Some(TunnelConfigurationEvent {
                reason: event_reason,
                configuration: guard.configuration.clone(),
            })
        };

        PushedOptionsApplyResult {
            pull_filter_rejection: guard.pull_filter_rejection.clone(),
            compression_push_rejection: guard.compression_push_rejection.clone(),
            reconfigured_compression,
            event,
            warning_messages,
        }
    }
}
