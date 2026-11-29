pub mod validation;

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::buffer::PacketBuffer;
use crate::context::Context;
use crate::error::{Error, ErrorKind, Result};
use crate::ip_prefix::IpPrefix;
use crate::net_io::{TransportConn, TransportListener, TransportPacketConn};

pub const MODE_TLS: &str = "tls";
pub const MODE_STATIC_KEY: &str = "static_key";

pub const MSS_FIX_MODE_MTU: &str = "mtu";
pub const MSS_FIX_MODE_FIXED: &str = "fixed";

pub const MAX_TUNNEL_DNS_SERVER_ADDRESSES: usize = 8;
pub const TLS_DATA_AEAD_TAG_SIZE: usize = 16;

pub const DEFAULT_MSS_FIX: u32 = 1492;
pub const DEFAULT_RENEGOTIATION_INTERVAL: Duration = Duration::from_secs(3600);
pub const TLS_HANDSHAKE_RETRY_INITIAL: Duration = Duration::from_secs(2);
pub const TLS_HANDSHAKE_RETRY_MAXIMUM: Duration = Duration::from_secs(60);
pub const TLS_HANDSHAKE_TOTAL_DURATION: Duration = Duration::from_secs(60);
pub const PRE_PULL_INITIAL_PING_RESTART: Duration = Duration::from_secs(120);
pub const TLS_PUSH_REQUEST_RESEND_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullFilter {
    pub action: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRoute {
    pub prefix: IpPrefix,
    pub gateway: Option<IpAddr>,
    pub metric: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelDNSServer {
    pub priority: i32,
    pub addresses: Vec<SocketAddr>,
    pub resolve_domains: Vec<String>,
    pub dnssec: String,
    pub transport: String,
    pub sni: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TunnelConfigurationEventReason {
    Initial,
    PushUpdate,
    Renegotiation,
}

impl TunnelConfigurationEventReason {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::PushUpdate => "push_update",
            Self::Renegotiation => "renegotiation",
        }
    }
}

impl std::fmt::Display for TunnelConfigurationEventReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfigurationEvent {
    pub reason: TunnelConfigurationEventReason,
    pub configuration: TunnelConfiguration,
}

/// Interactive challenge kind (`challenge.go`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ChallengeKind {
    Credentials,
    Secret,
    Message,
    OpenUrl,
}

impl ChallengeKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Credentials => "credentials",
            Self::Secret => "secret",
            Self::Message => "message",
            Self::OpenUrl => "open-url",
        }
    }
}

impl std::fmt::Display for ChallengeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub id: String,
    pub kind: ChallengeKind,
    pub username: String,
    pub message: String,
    pub url: String,
    pub secret_message: String,
    pub echo: bool,
    pub previous_error: String,
    pub deadline: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChallengeResponse {
    pub username: String,
    pub password: String,
    pub secret: String,
}

/// Authenticated TLS peer identity (`h_peer_identity.go`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerIdentity {
    pub username: String,
    pub common_name: String,
    pub peer_address: String,
}

impl PeerIdentity {
    pub fn name(&self) -> &str {
        if !self.username.is_empty() {
            &self.username
        } else {
            &self.common_name
        }
    }
}

/// Outbound per-session packet queue (`server_outbound.go`).
pub trait OutboundQueue: Send + Sync {
    fn write_buffers(&self, buffers: Vec<PacketBuffer>);
    fn close(&self) -> Result<()>;
}

pub type OutboundQueueWriteFn = Arc<dyn Fn(Vec<PacketBuffer>) + Send + Sync>;
pub type NewOutboundQueueFn =
    Arc<dyn Fn(OutboundQueueWriteFn) -> Arc<dyn OutboundQueue> + Send + Sync>;

pub type UserPassAuthenticator = Arc<dyn Fn(&Context, &str, &str) -> Result<()> + Send + Sync>;

pub type DialContextFn =
    Arc<dyn Fn(&Context, &str, &str) -> Result<Arc<dyn TransportConn>> + Send + Sync>;

pub type DialContextWithAddressIndexFn =
    Arc<dyn Fn(&Context, &str, &str, usize) -> Result<Arc<dyn TransportConn>> + Send + Sync>;

pub type OnTunnelConfigurationFn =
    Arc<dyn Fn(TunnelConfigurationEvent) -> Result<()> + Send + Sync>;

pub type IncomingPacketHeadroomFn = Arc<dyn Fn() -> usize + Send + Sync>;

/// Pluggable logger equivalent to `sing/common/logger.ContextLogger`.
pub trait ContextLogger: Send + Sync {
    fn trace(&self, _ctx: &Context, _message: &str) {}
    fn debug(&self, _ctx: &Context, _message: &str) {}
    fn info(&self, _ctx: &Context, _message: &str) {}
    fn warn(&self, _ctx: &Context, _message: &str) {}
    fn error(&self, _ctx: &Context, _message: &str) {}
}

/// Server incoming data packet (`server_data.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerDataPacket {
    pub peer_address: String,
    pub payload: Vec<u8>,
}

/// Server incoming headroom-preserving packet buffer (`server_data.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerDataBuffer {
    pub peer_address: String,
    pub buffer: PacketBuffer,
}

/// Cryptographic material specified either by file path or inline bytes (`options.go`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Material {
    pub path: String,
    pub content: Vec<u8>,
}

impl Material {
    pub fn from_content(content: impl Into<Vec<u8>>) -> Self {
        Self {
            path: String::new(),
            content: content.into(),
        }
    }

    pub fn from_path(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            content: Vec::new(),
        }
    }

    pub fn validate(&self, name: &str) -> Result<()> {
        if !self.path.is_empty() && !self.content.is_empty() {
            return Err(Error::extend(ErrorKind::MaterialSourceConflict, name));
        }
        Ok(())
    }

    pub fn is_set(&self) -> bool {
        !self.path.is_empty() || !self.content.is_empty()
    }

    pub fn load(&self) -> Result<Option<Vec<u8>>> {
        self.validate("material")?;
        if !self.content.is_empty() {
            return Ok(Some(self.content.clone()));
        }
        if self.path.is_empty() {
            return Ok(None);
        }
        let bytes = fs::read(&self.path)?;
        Ok(Some(bytes))
    }
}

#[derive(Clone, Default)]
pub struct ClientTransportOptions {
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    pub dial_context: Option<DialContextFn>,
    pub dial_context_with_address_index: Option<DialContextWithAddressIndexFn>,
    pub protocol: String,
    pub explicit_exit_notify: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ClientDataChannelOptions {
    pub mtu: u32,
    pub mss_fix: u32,
    pub mss_fix_disabled: bool,
    pub mss_fix_mode: String,
    pub fragment: u32,
    pub cipher: String,
    pub ciphers: Vec<String>,
    pub fallback_cipher: String,
    pub auth: String,
    pub compression: String,
    pub compression_lzo: String,
    pub allow_compression: String,
    pub replay_window: u32,
    pub replay_window_time: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct ClientTLSOptions {
    pub certificate_authority: Material,
    pub certificate: Material,
    pub key: Material,
    pub auth: Material,
    pub crypt: Material,
    pub crypt_v2: Material,
    pub verify_x509_name: String,
    pub verify_x509_type: String,
    pub peer_fingerprint: Vec<String>,
    pub crl_verify: String,
    pub remote_certificate_ku: Vec<String>,
    pub remote_certificate_eku: String,
    pub remote_certificate_tls: String,
    pub ns_certificate_type: String,
    pub version_min: String,
    pub version_max: String,
    pub certificate_profile: String,
    pub cipher: String,
    pub groups: String,
}

#[derive(Debug, Clone, Default)]
pub struct ClientAuthenticationOptions {
    pub username: String,
    pub password: String,
    pub auth_retry: String,
    pub static_challenge: String,
    pub static_challenge_echo: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ClientPullOptions {
    pub enabled: bool,
    pub filters: Vec<PullFilter>,
    pub route_no_pull: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ClientTunnelOptions {
    pub dev_type: String,
    pub topology: String,
    pub redirect_gateway: bool,
    pub redirect_gateway_flags: Vec<String>,
    pub redirect_private: bool,
    pub route_metric: i32,
    pub block_ipv6: bool,
    pub block_outside_dns: bool,
    pub route_gateway: Option<IpAddr>,
    pub routes: Vec<TunnelRoute>,
    pub dhcp_options: Vec<String>,
    pub local_address: Vec<IpPrefix>,
    pub vpn_gateway: Option<IpAddr>,
    pub vpn_gateway_ipv6: Option<IpAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct ClientTimingOptions {
    pub renegotiation_interval: Duration,
    pub renegotiation_disabled: bool,
    pub renegotiation_bytes: u64,
    pub renegotiation_packets: u64,
    pub ping_interval: Duration,
    pub ping_restart: Duration,
    pub ping_restart_disabled: bool,
    pub tls_timeout: Duration,
    pub hand_window: Duration,
}

#[derive(Clone, Default)]
pub struct ClientOptions {
    pub context: Option<Context>,
    pub mode: String,
    pub transport: ClientTransportOptions,
    pub data_channel: ClientDataChannelOptions,
    pub tls: ClientTLSOptions,
    pub authentication: ClientAuthenticationOptions,
    pub pull: ClientPullOptions,
    pub tunnel: ClientTunnelOptions,
    pub timing: ClientTimingOptions,
    pub static_key: Material,
    pub key_direction: i32,
    pub on_tunnel_configuration: Option<OnTunnelConfigurationFn>,
    pub incoming_packet_headroom: Option<IncomingPacketHeadroomFn>,
    pub logger: Option<Arc<dyn ContextLogger>>,
}

impl ClientOptions {
    pub fn data_packet_headroom(&self) -> (usize, usize) {
        if self.mode == MODE_STATIC_KEY {
            return (0, 0);
        }
        let mut protocol = self.transport.protocol.as_str();
        for remote in &self.transport.remotes {
            if remote.protocol.starts_with("tcp") {
                protocol = remote.protocol.as_str();
            }
        }
        tls_data_packet_headroom(protocol)
    }
}

#[derive(Clone, Default)]
pub struct ServerTransportOptions {
    pub listen_address: String,
    pub remote_address: String,
    pub listener: Option<Arc<dyn TransportListener>>,
    pub packet_conn: Option<Arc<dyn TransportPacketConn>>,
    pub protocol: String,
}

#[derive(Debug, Clone, Default)]
pub struct ServerResourceOptions {
    pub max_clients: usize,
    pub connect_frequency: usize,
    pub connect_frequency_period: Duration,
    pub initial_connect_frequency: usize,
    pub initial_connect_frequency_period: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct ServerDataChannelOptions {
    pub mtu: u32,
    pub mss_fix: u32,
    pub mss_fix_disabled: bool,
    pub mss_fix_mode: String,
    pub cipher: String,
    pub ciphers: Vec<String>,
    pub fallback_cipher: String,
    pub auth: String,
    pub replay_window: u32,
    pub replay_window_time: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct ServerTLSOptions {
    pub certificate_authority: Material,
    pub certificate: Material,
    pub key: Material,
    pub auth: Material,
    pub crypt: Material,
    pub crypt_v2: Material,
    pub crypt_v2_force_cookie: bool,
    pub verify_client_certificate: String,
    pub verify_x509_name: String,
    pub verify_x509_type: String,
    pub peer_fingerprint: Vec<String>,
    pub crl_verify: String,
    pub remote_certificate_ku: Vec<String>,
    pub remote_certificate_eku: String,
    pub remote_certificate_tls: String,
    pub ns_certificate_type: String,
    pub version_min: String,
    pub version_max: String,
    pub certificate_profile: String,
    pub cipher: String,
    pub groups: String,
}

#[derive(Clone, Default)]
pub struct ServerAuthenticationOptions {
    pub authenticator: Option<UserPassAuthenticator>,
    pub duplicate_cn: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ServerTimingOptions {
    pub renegotiation_interval: Duration,
    pub renegotiation_disabled: bool,
    pub renegotiation_bytes: u64,
    pub renegotiation_packets: u64,
    pub hand_window: Duration,
    pub ping_interval: Duration,
    pub ping_restart: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct ServerTunnelOptions {
    pub address_pools: Vec<IpPrefix>,
    pub topology: String,
    pub local_address: Vec<IpPrefix>,
    pub vpn_gateway: Option<IpAddr>,
    pub vpn_gateway_ipv6: Option<IpAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct ServerPushOptions {
    pub routes: Vec<IpPrefix>,
    pub dns: Vec<IpAddr>,
    pub dns_servers: Vec<TunnelDNSServer>,
    pub search_domains: Vec<String>,
    pub dhcp_options: Vec<String>,
    pub block_outside_dns: bool,
    pub ping_interval: Duration,
    pub ping_interval_enabled: bool,
    pub ping_restart: Duration,
    pub ping_restart_enabled: bool,
    pub redirect_gateway: bool,
    pub redirect_gateway_flags: Vec<String>,
}

#[derive(Clone, Default)]
pub struct ServerOptions {
    pub context: Option<Context>,
    pub mode: String,
    pub transport: ServerTransportOptions,
    pub resources: ServerResourceOptions,
    pub data_channel: ServerDataChannelOptions,
    pub tls: ServerTLSOptions,
    pub authentication: ServerAuthenticationOptions,
    pub timing: ServerTimingOptions,
    pub tunnel: ServerTunnelOptions,
    pub push: ServerPushOptions,
    pub static_key: Material,
    pub key_direction: i32,
    pub logger: Option<Arc<dyn ContextLogger>>,
    pub new_outbound_queue: Option<NewOutboundQueueFn>,
    pub incoming_packet_headroom: Option<IncomingPacketHeadroomFn>,
}

impl ServerOptions {
    pub fn data_packet_headroom(&self) -> (usize, usize) {
        if self.mode == MODE_STATIC_KEY {
            return (0, 0);
        }
        tls_data_packet_headroom(&self.transport.protocol)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelConfiguration {
    pub dev_type: String,
    pub topology: String,
    pub tun_mtu: u32,
    pub local_ipv4: Vec<IpPrefix>,
    pub local_ipv6: Vec<IpPrefix>,
    pub vpn_gateway: Option<IpAddr>,
    pub vpn_gateway_ipv6: Option<IpAddr>,
    pub ipv4_routes: Vec<TunnelRoute>,
    pub ipv6_routes: Vec<TunnelRoute>,
    pub excluded_ipv4_routes: Vec<TunnelRoute>,
    pub excluded_ipv6_routes: Vec<TunnelRoute>,
    pub dns: Vec<IpAddr>,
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
    pub route_gateway: Option<IpAddr>,
    pub ping_interval: Duration,
    pub ping_restart: Duration,
    pub auth_token: String,
    pub auth_token_user: String,
    pub explicit_exit_notify: u32,
    pub peer_id: Option<u32>,
    pub selected_cipher: String,
    pub selected_auth: String,
    pub protocol_flags: Vec<String>,
    pub key_derivation: String,
    pub inactive_timeout: Duration,
    pub inactive_minimum_bytes: u64,
    pub session_timeout: Duration,
    pub ping_exit: Duration,
    pub ping_timer_remote: bool,
}

pub fn data_transport_header_size(protocol: &str) -> usize {
    if protocol.starts_with("tcp") { 2 } else { 0 }
}

pub fn tls_data_packet_headroom(protocol: &str) -> (usize, usize) {
    (
        data_transport_header_size(protocol) + 4 + 4 + TLS_DATA_AEAD_TAG_SIZE,
        TLS_DATA_AEAD_TAG_SIZE,
    )
}
