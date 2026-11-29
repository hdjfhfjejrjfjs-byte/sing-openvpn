use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use crate::buffer::PacketBuffer;
use crate::context::Context;
use crate::error::{AuthFailedAdvance, Error, ErrorKind, Result};
use crate::net_io::{ConnectedUdpTransportConn, TcpTransportConn, TransportConn};
use crate::options::ClientOptions;
use crate::options::validation::ResolvedClientRemote;

pub const CLIENT_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
pub const CLIENT_RECONNECT_MAXIMUM_BACKOFF: Duration = Duration::from_secs(60);

pub fn wrap_client_session_configuration_error(err: Error) -> Error {
    Error::client_session_configuration(err)
}

pub fn is_client_session_configuration_error(err: &Error) -> bool {
    err.is_client_session_configuration()
}

pub trait ClientSession: Send + Sync {
    fn initialize(&self, ctx: &Context) -> Result<()>;
    fn start(&self) -> Result<()>;
    fn wait_done(&self) -> Option<Error>;
    fn write_data_packets(&self, packets: &[&[u8]]) -> Result<()>;
    fn write_data_packet_buffers(&self, packet_buffers: Vec<PacketBuffer>) -> Result<()>;
    fn fail(&self, err: Error);
    fn close(&self) -> Result<()>;
    fn ready(&self) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientSessionErrorClass {
    Retryable,
    Terminal,
}

pub fn classify_client_session_error(err: &Error) -> ClientSessionErrorClass {
    if is_client_session_configuration_error(err) {
        return ClientSessionErrorClass::Retryable;
    }
    if err.as_auth_failed_temporary().is_some() {
        return ClientSessionErrorClass::Retryable;
    }
    if err.as_auth_token_failed().is_some() {
        return ClientSessionErrorClass::Retryable;
    }
    if err.is_terminal() {
        return ClientSessionErrorClass::Terminal;
    }
    if err.is_any(&[
        ErrorKind::ServerHalt,
        ErrorKind::PeerCertificateVerification,
        ErrorKind::PeerCertificateRevoked,
        ErrorKind::PeerCertificateExtUsage,
        ErrorKind::PeerCertificateKeyUsage,
        ErrorKind::PeerCertificateNSCertType,
        ErrorKind::CRLSignatureInvalid,
        ErrorKind::CRLExpired,
        ErrorKind::CRLUnavailable,
        ErrorKind::CRLIssuerKeyUsage,
        ErrorKind::MissingServer,
        ErrorKind::UnsupportedProtocol,
        ErrorKind::UnsupportedMode,
        ErrorKind::MissingStaticKey,
        ErrorKind::CompressionNotSupported,
        ErrorKind::OptionNotSupported,
        ErrorKind::MissingCAOrPeerFingerprint,
        ErrorKind::InvalidAllowCompression,
        ErrorKind::AllowCompressionConflict,
        ErrorKind::PullFilterRejected,
        ErrorKind::CompressionPushRejected,
        ErrorKind::CipherNegotiationFailed,
        ErrorKind::ChallengeCanceled,
        ErrorKind::PingExitTimeout,
        ErrorKind::InactiveTimeout,
        ErrorKind::SessionTimeout,
    ]) {
        return ClientSessionErrorClass::Terminal;
    }
    ClientSessionErrorClass::Retryable
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientConnectionCursor {
    pub remote_index: usize,
    pub address_index: usize,
}

pub fn next_connection_cursor(
    options: &ClientOptions,
    remotes_len: usize,
    mut current: ClientConnectionCursor,
    session_err: &Error,
    initialized: bool,
) -> ClientConnectionCursor {
    if remotes_len == 0 {
        return current;
    }
    let mut advance = if initialized || is_client_session_configuration_error(session_err) {
        AuthFailedAdvance::Stay
    } else {
        AuthFailedAdvance::NextAddress
    };

    if session_err.is(ErrorKind::RemoteAddressExhausted) {
        advance = AuthFailedAdvance::NextRemote;
    }
    if let Some(restart_err) = session_err.as_server_restart() {
        advance = restart_err.advance;
    }
    if let Some(temp_auth) = session_err.as_auth_failed_temporary() {
        advance = temp_auth.advance;
    }

    if advance == AuthFailedAdvance::NextAddress
        && options.transport.dial_context_with_address_index.is_none()
    {
        advance = AuthFailedAdvance::NextRemote;
    }

    match advance {
        AuthFailedAdvance::Stay => {}
        AuthFailedAdvance::NextAddress => {
            current.address_index += 1;
        }
        AuthFailedAdvance::NextRemote => {
            current.remote_index = (current.remote_index + 1) % remotes_len;
            current.address_index = 0;
        }
    }
    current
}

pub fn apply_client_session_error_backoff(err: &Error, backoff: Duration) -> Duration {
    let Some(temp_err) = err.as_auth_failed_temporary() else {
        return backoff;
    };
    if temp_err.backoff_seconds == 0 {
        return backoff;
    }
    let server_backoff = Duration::from_secs(u64::from(temp_err.backoff_seconds));
    backoff.max(server_backoff)
}

pub fn dial_client_remote(
    options: &ClientOptions,
    ctx: &Context,
    remote: &ResolvedClientRemote,
) -> Result<Arc<dyn TransportConn>> {
    if let Some(ref dial_with_idx) = options.transport.dial_context_with_address_index {
        return dial_with_idx(
            ctx,
            &remote.transport_network,
            &remote.address,
            remote.address_index,
        );
    }
    if let Some(ref dial_fn) = options.transport.dial_context {
        return dial_fn(ctx, &remote.transport_network, &remote.address);
    }
    default_dial_transport_conn(ctx, &remote.transport_network, &remote.address)
}

fn default_dial_transport_conn(
    ctx: &Context,
    network: &str,
    address: &str,
) -> Result<Arc<dyn TransportConn>> {
    ctx.check()?;
    let want_v4 = network.ends_with('4');
    let want_v6 = network.ends_with('6');
    let addrs: Vec<SocketAddr> = address
        .to_socket_addrs()
        .map_err(Error::from)?
        .filter(|sa| {
            if want_v4 {
                sa.is_ipv4()
            } else if want_v6 {
                sa.is_ipv6()
            } else {
                true
            }
        })
        .collect();
    if addrs.is_empty() {
        return Err(Error::from(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no resolved socket addresses for {} ({})", address, network),
        )));
    }
    let timeout = match ctx.deadline() {
        Some(dl) => {
            let now = std::time::Instant::now();
            if now >= dl {
                return Err(Error::sentinel(ErrorKind::DeadlineExceeded));
            }
            (dl - now).min(Duration::from_secs(30))
        }
        None => Duration::from_secs(30),
    };

    if network.starts_with("tcp") {
        let mut last_err = None;
        for addr in addrs {
            ctx.check()?;
            match TcpTransportConn::connect_timeout(addr, timeout) {
                Ok(conn) => return Ok(Arc::new(conn)),
                Err(err) => last_err = Some(err),
            }
        }
        Err(Error::from(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionRefused, "tcp connect failed")
        })))
    } else {
        let conn = ConnectedUdpTransportConn::connect(addrs[0]).map_err(Error::from)?;
        Ok(Arc::new(conn))
    }
}
