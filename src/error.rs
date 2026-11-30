use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

/// Enumeration of all canonical sentinel errors matching `sing-openvpn` (`errors.go`, `options.go`,
/// `allow_compression.go`, `tls_config.go`, and `proto/*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    // Root sentinel errors (`errors.go`)
    MissingServer,
    MissingListenAddress,
    MissingOutboundQueue,
    UnsupportedProtocol,
    UnsupportedMode,
    HandshakeTimeout,
    NoPushReply,
    DataChannelNotReady,
    ClientClosed,
    ClientSuspended,
    ServerClosed,
    PeerNotFound,
    MissingStaticKey,
    CompressionNotSupported,
    OptionNotSupported,
    AuthenticationFailed,
    ServerRestart,
    ServerHalt,
    ServerExit,
    PeerExit,
    PeerRestart,
    PeerCertificateVerification,
    PeerCertificateRevoked,
    PeerCertificateExtUsage,
    PeerCertificateKeyUsage,
    PeerCertificateNSCertType,
    PeerCertificateName,
    PeerCertificatePurpose,
    CRLSignatureInvalid,
    CRLExpired,
    CRLUnavailable,
    CRLIssuerKeyUsage,
    PullFilterRejected,
    CompressionPushRejected,
    CipherNegotiationFailed,
    RenegotiationRequired,
    IPPoolExhausted,
    RouteNotFound,
    InvalidIPPacket,
    PingRestartTimeout,
    PingExitTimeout,
    NoPendingChallenge,
    ChallengeNotAnswerable,
    ChallengeCanceled,
    AuthPendingTimeout,
    InactiveTimeout,
    SessionTimeout,
    RemoteAddressExhausted,
    ServerResourceLimit,
    FatalDecryption,

    // Additional module-level sentinels
    MaterialSourceConflict,
    MissingCAOrPeerFingerprint,
    InvalidAllowCompression,
    AllowCompressionConflict,

    // Proto-level sentinels (`proto/*`)
    PacketTooShort,
    PacketParse,
    PacketSerialize,
    MissingRemoteSessionID,
    PacketIDExpired,
    InvalidOpcode,
    PacketTooLarge,
    BadEncapsulatedPacketLength,

    // Context / IO / Generic
    Canceled,
    DeadlineExceeded,
    Io,
    Tls,
    Other,
}

impl ErrorKind {
    pub fn default_message(self) -> &'static str {
        match self {
            Self::MissingServer => "missing openvpn server",
            Self::MissingListenAddress => "missing openvpn listen address",
            Self::MissingOutboundQueue => "missing openvpn outbound queue",
            Self::UnsupportedProtocol => "unsupported openvpn protocol",
            Self::UnsupportedMode => "unsupported openvpn mode",
            Self::HandshakeTimeout => "control handshake timeout",
            Self::NoPushReply => "server did not reply to push requests",
            Self::DataChannelNotReady => "data channel is not ready",
            Self::ClientClosed => "client is closed",
            Self::ClientSuspended => "client is suspended",
            Self::ServerClosed => "server is closed",
            Self::PeerNotFound => "peer not found",
            Self::MissingStaticKey => "missing openvpn static key",
            Self::CompressionNotSupported => "unsupported compression option",
            Self::OptionNotSupported => "option is not supported yet",
            Self::AuthenticationFailed => "authentication failed",
            Self::ServerRestart => "server requested restart",
            Self::ServerHalt => "server halted session",
            Self::ServerExit => "server exited",
            Self::PeerExit => "peer exited",
            Self::PeerRestart => "peer started a new hard-reset session",
            Self::PeerCertificateVerification => "peer certificate verification failed",
            Self::PeerCertificateRevoked => "peer certificate is revoked",
            Self::PeerCertificateExtUsage => {
                "peer certificate is missing required extended key usage"
            }
            Self::PeerCertificateKeyUsage => "peer certificate is missing required key usage",
            Self::PeerCertificateNSCertType => "peer certificate fails ns-cert-type check",
            Self::PeerCertificateName => "peer certificate fails verify-x509-name check",
            Self::PeerCertificatePurpose => "unsuitable certificate purpose",
            Self::CRLSignatureInvalid => "CRL signature not issued by a trusted CA",
            Self::CRLExpired => "CRL is outside its validity window",
            Self::CRLUnavailable => {
                "no CRL in the --crl-verify file covers a certificate in the chain"
            }
            Self::CRLIssuerKeyUsage => "CRL issuer certificate is not allowed to sign CRLs",
            Self::PullFilterRejected => "pushed option rejected by pull-filter",
            Self::CompressionPushRejected => "pushed compression rejected",
            Self::CipherNegotiationFailed => "cipher negotiation failed with peer",
            Self::RenegotiationRequired => "data channel reached renegotiation threshold",
            Self::IPPoolExhausted => "server ifconfig pool is exhausted",
            Self::RouteNotFound => "route not found",
            Self::InvalidIPPacket => "invalid ip packet",
            Self::PingRestartTimeout => "ping-restart timeout",
            Self::PingExitTimeout => "ping-exit timeout",
            Self::NoPendingChallenge => "no pending openvpn challenge",
            Self::ChallengeNotAnswerable => "challenge does not accept a response",
            Self::ChallengeCanceled => "authentication challenge canceled",
            Self::AuthPendingTimeout => "pending authentication timed out",
            Self::InactiveTimeout => "inactive timeout",
            Self::SessionTimeout => "session timeout",
            Self::RemoteAddressExhausted => "remote address list exhausted",
            Self::ServerResourceLimit => "server resource limit reached",
            Self::FatalDecryption => "fatal decryption error",
            Self::MaterialSourceConflict => "material path and content are both set",
            Self::MissingCAOrPeerFingerprint => {
                "tls mode: either certificate-authority or peer-fingerprint must be configured"
            }
            Self::InvalidAllowCompression => "invalid allow-compression value",
            Self::AllowCompressionConflict => {
                "allow-compression no conflicts with statically enabled compression"
            }
            Self::PacketTooShort => "packet too short",
            Self::PacketParse => "packet parse error",
            Self::PacketSerialize => "packet serialize error",
            Self::MissingRemoteSessionID => "missing remote session id",
            Self::PacketIDExpired => "packet id expired",
            Self::InvalidOpcode => "invalid opcode for packet creation",
            Self::PacketTooLarge => "packet too large",
            Self::BadEncapsulatedPacketLength => "bad encapsulated packet length from peer",
            Self::Canceled => "context canceled",
            Self::DeadlineExceeded => "context deadline exceeded",
            Self::Io => "i/o error",
            Self::Tls => "tls error",
            Self::Other => "openvpn error",
        }
    }
}

/// How client remote selection advances after `AUTH_FAILED,TEMP` (`auth.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailedAdvance {
    NextAddress = 0,
    NextRemote = 1,
    Stay = 2,
}

/// Structured payload for `RouteMissError` (`server_data.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMissError {
    pub destination: IpAddr,
    pub packet: Vec<u8>,
}

impl fmt::Display for RouteMissError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            ErrorKind::RouteNotFound.default_message(),
            self.destination
        )
    }
}

/// Structured payload for `AuthFailedTemporaryError` (`auth.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailedTemporaryError {
    pub backoff_seconds: u32,
    pub advance: AuthFailedAdvance,
    pub reason: String,
}

/// Structured payload for `AuthTokenAuthenticationFailedError` (`auth.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTokenAuthenticationFailedError {
    pub reason: String,
}

/// Structured payload for `AuthFailedTerminalError` (`auth.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailedTerminalError {
    pub reason: String,
}

/// Parsed dynamic challenge `CRV1` (`auth.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crv1Challenge {
    pub flags: String,
    pub echo: bool,
    pub response_required: bool,
    pub state_id: String,
    pub username: String,
    pub prompt: String,
}

/// Structured payload for `AuthChallengeError` (`auth.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallengeError {
    pub challenge: Crv1Challenge,
}

/// Structured payload for server `RESTART` directive (`client_restart.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRestartError {
    pub preserve_session: bool,
    pub advance: AuthFailedAdvance,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub enum ErrorDetail {
    None,
    RouteMiss(RouteMissError),
    AuthFailedTemporary(AuthFailedTemporaryError),
    AuthTokenFailed(AuthTokenAuthenticationFailedError),
    AuthFailedTerminal(AuthFailedTerminalError),
    AuthChallenge(AuthChallengeError),
    ServerRestart(ServerRestartError),
    ClientSessionConfiguration,
    Io(Arc<io::Error>),
}

#[derive(Debug, Clone)]
struct ErrorInner {
    kinds: Vec<ErrorKind>,
    message: String,
    detail: ErrorDetail,
    causes: Vec<Error>,
}

/// Unified `sing-openvpn` error supporting multi-kind wrapping (`E.Errors` / `E.Extend` / `errors.Is` / `errors.As`).
#[derive(Debug, Clone)]
pub struct Error(Box<ErrorInner>);

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    fn from_inner(inner: ErrorInner) -> Self {
        Self(Box::new(inner))
    }

    pub fn sentinel(kind: ErrorKind) -> Self {
        Self::from_inner(ErrorInner {
            kinds: vec![kind],
            message: kind.default_message().to_string(),
            detail: ErrorDetail::None,
            causes: Vec::new(),
        })
    }

    pub fn new(kind: ErrorKind, detail_msg: impl Into<String>) -> Self {
        let detail_msg = detail_msg.into();
        let message = if detail_msg.is_empty() {
            kind.default_message().to_string()
        } else if kind == ErrorKind::Other {
            detail_msg
        } else {
            format!("{}: {}", kind.default_message(), detail_msg)
        };
        Self::from_inner(ErrorInner {
            kinds: vec![kind],
            message,
            detail: ErrorDetail::None,
            causes: Vec::new(),
        })
    }

    pub fn msg(message: impl Into<String>) -> Self {
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::Other],
            message: message.into(),
            detail: ErrorDetail::None,
            causes: Vec::new(),
        })
    }

    pub fn extend(base: ErrorKind, context: impl Into<String>) -> Self {
        Self::new(base, context)
    }

    pub fn wrap(kind: ErrorKind, cause: Error) -> Self {
        let message = format!("{}: {}", kind.default_message(), cause.0.message);
        Self::from_inner(ErrorInner {
            kinds: vec![kind],
            message,
            detail: ErrorDetail::None,
            causes: vec![cause],
        })
    }

    pub fn combine(errors: impl IntoIterator<Item = Option<Error>>) -> Option<Self> {
        let collected: Vec<Error> = errors.into_iter().flatten().collect();
        match collected.len() {
            0 => None,
            1 => collected.into_iter().next(),
            _ => {
                let msg = collected
                    .iter()
                    .map(|e| e.0.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                Some(Self::from_inner(ErrorInner {
                    kinds: Vec::new(),
                    message: msg,
                    detail: ErrorDetail::None,
                    causes: collected,
                }))
            }
        }
    }

    pub fn route_miss(destination: IpAddr, packet: Vec<u8>) -> Self {
        let miss = RouteMissError {
            destination,
            packet,
        };
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::RouteNotFound],
            message: miss.to_string(),
            detail: ErrorDetail::RouteMiss(miss),
            causes: Vec::new(),
        })
    }

    pub fn auth_failed_temporary(
        backoff_seconds: u32,
        advance: AuthFailedAdvance,
        reason: String,
    ) -> Self {
        let message = if reason.is_empty() {
            ErrorKind::AuthenticationFailed
                .default_message()
                .to_string()
        } else {
            format!(
                "{}: {}",
                ErrorKind::AuthenticationFailed.default_message(),
                reason
            )
        };
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::AuthenticationFailed],
            message,
            detail: ErrorDetail::AuthFailedTemporary(AuthFailedTemporaryError {
                backoff_seconds,
                advance,
                reason,
            }),
            causes: Vec::new(),
        })
    }

    pub fn auth_token_failed(reason: String) -> Self {
        let message = if reason.is_empty() {
            ErrorKind::AuthenticationFailed
                .default_message()
                .to_string()
        } else {
            format!(
                "{}: {}",
                ErrorKind::AuthenticationFailed.default_message(),
                reason
            )
        };
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::AuthenticationFailed],
            message,
            detail: ErrorDetail::AuthTokenFailed(AuthTokenAuthenticationFailedError { reason }),
            causes: Vec::new(),
        })
    }

    pub fn auth_failed_terminal(reason: String) -> Self {
        let message = if reason.is_empty() {
            ErrorKind::AuthenticationFailed
                .default_message()
                .to_string()
        } else {
            format!(
                "{}: {}",
                ErrorKind::AuthenticationFailed.default_message(),
                reason
            )
        };
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::AuthenticationFailed],
            message,
            detail: ErrorDetail::AuthFailedTerminal(AuthFailedTerminalError { reason }),
            causes: Vec::new(),
        })
    }

    pub fn auth_challenge(challenge: Crv1Challenge) -> Self {
        let message = format!(
            "{}: {}",
            ErrorKind::AuthenticationFailed.default_message(),
            challenge.prompt
        );
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::AuthenticationFailed],
            message,
            detail: ErrorDetail::AuthChallenge(AuthChallengeError { challenge }),
            causes: Vec::new(),
        })
    }

    pub fn server_restart(preserve_session: bool, reason: String) -> Self {
        Self::server_restart_with_advance(preserve_session, AuthFailedAdvance::Stay, reason)
    }

    pub fn server_restart_with_advance(
        preserve_session: bool,
        advance: AuthFailedAdvance,
        reason: String,
    ) -> Self {
        let message = if reason.is_empty() {
            ErrorKind::ServerRestart.default_message().to_string()
        } else {
            format!("{}: {}", ErrorKind::ServerRestart.default_message(), reason)
        };
        Self::from_inner(ErrorInner {
            kinds: vec![ErrorKind::ServerRestart],
            message,
            detail: ErrorDetail::ServerRestart(ServerRestartError {
                preserve_session,
                advance,
                reason,
            }),
            causes: Vec::new(),
        })
    }

    pub fn client_session_configuration(cause: Error) -> Self {
        if cause.is_client_session_configuration() {
            return cause;
        }
        let message = format!("client session configuration error: {}", cause.0.message);
        let kinds = cause.0.kinds.clone();
        Self::from_inner(ErrorInner {
            kinds,
            message,
            detail: ErrorDetail::ClientSessionConfiguration,
            causes: vec![cause],
        })
    }

    pub fn is_client_session_configuration(&self) -> bool {
        if matches!(self.0.detail, ErrorDetail::ClientSessionConfiguration) {
            return true;
        }
        self.0
            .causes
            .iter()
            .any(Self::is_client_session_configuration)
    }

    pub fn is_any(&self, targets: &[ErrorKind]) -> bool {
        targets.iter().any(|&t| self.is(t))
    }

    pub fn is_closed(&self) -> bool {
        if self.is_any(&[ErrorKind::ClientClosed, ErrorKind::ServerClosed]) {
            return true;
        }
        if let Some(io_err) = self.as_io_error() {
            return matches!(
                io_err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::NotConnected
            ) || io_err.to_string().contains("closed network connection");
        }
        self.0.causes.iter().any(Self::is_closed)
    }

    pub fn kind(&self) -> ErrorKind {
        self.0
            .kinds
            .first()
            .copied()
            .or_else(|| self.0.causes.first().map(Self::kind))
            .unwrap_or(ErrorKind::Other)
    }

    /// Equivalent to Go's `errors.Is(err, target)` across wrapped/multi errors.
    pub fn is(&self, target: ErrorKind) -> bool {
        if self.0.kinds.contains(&target) {
            return true;
        }
        self.0.causes.iter().any(|c| c.is(target))
    }

    pub fn message(&self) -> &str {
        &self.0.message
    }

    pub fn is_terminal(&self) -> bool {
        if matches!(self.0.detail, ErrorDetail::AuthFailedTerminal(_)) {
            return true;
        }
        self.0.causes.iter().any(Self::is_terminal)
    }

    pub fn as_route_miss(&self) -> Option<&RouteMissError> {
        if let ErrorDetail::RouteMiss(ref e) = self.0.detail {
            return Some(e);
        }
        self.0.causes.iter().find_map(Self::as_route_miss)
    }

    pub fn into_route_miss(self) -> std::result::Result<RouteMissError, Self> {
        if let ErrorDetail::RouteMiss(ref e) = self.0.detail {
            return Ok(e.clone());
        }
        for c in &self.0.causes {
            if let Some(e) = c.as_route_miss() {
                return Ok(e.clone());
            }
        }
        Err(self)
    }

    pub fn as_auth_failed_temporary(&self) -> Option<&AuthFailedTemporaryError> {
        if let ErrorDetail::AuthFailedTemporary(ref e) = self.0.detail {
            return Some(e);
        }
        self.0
            .causes
            .iter()
            .find_map(Self::as_auth_failed_temporary)
    }

    pub fn as_auth_token_failed(&self) -> Option<&AuthTokenAuthenticationFailedError> {
        if let ErrorDetail::AuthTokenFailed(ref e) = self.0.detail {
            return Some(e);
        }
        self.0.causes.iter().find_map(Self::as_auth_token_failed)
    }

    pub fn as_auth_failed_terminal(&self) -> Option<&AuthFailedTerminalError> {
        if let ErrorDetail::AuthFailedTerminal(ref e) = self.0.detail {
            return Some(e);
        }
        self.0.causes.iter().find_map(Self::as_auth_failed_terminal)
    }

    pub fn as_auth_challenge(&self) -> Option<&AuthChallengeError> {
        if let ErrorDetail::AuthChallenge(ref e) = self.0.detail {
            return Some(e);
        }
        self.0.causes.iter().find_map(Self::as_auth_challenge)
    }

    pub fn as_server_restart(&self) -> Option<&ServerRestartError> {
        if let ErrorDetail::ServerRestart(ref e) = self.0.detail {
            return Some(e);
        }
        self.0.causes.iter().find_map(Self::as_server_restart)
    }

    pub fn as_io_error(&self) -> Option<&io::Error> {
        if let ErrorDetail::Io(ref e) = self.0.detail {
            return Some(e);
        }
        self.0.causes.iter().find_map(Self::as_io_error)
    }

    pub fn is_timeout(&self) -> bool {
        if self.is(ErrorKind::DeadlineExceeded) || self.is(ErrorKind::HandshakeTimeout) {
            return true;
        }
        if let Some(io_err) = self.as_io_error() {
            return matches!(
                io_err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            );
        }
        false
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.0
            .causes
            .first()
            .map(|e| e as &(dyn StdError + 'static))
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        let kind = match err.kind() {
            io::ErrorKind::TimedOut => ErrorKind::DeadlineExceeded,
            _ => ErrorKind::Io,
        };
        let msg = err.to_string();
        Self::from_inner(ErrorInner {
            kinds: vec![kind],
            message: msg,
            detail: ErrorDetail::Io(Arc::new(err)),
            causes: Vec::new(),
        })
    }
}

impl From<rama_boring::error::ErrorStack> for Error {
    fn from(err: rama_boring::error::ErrorStack) -> Self {
        Self::new(ErrorKind::Tls, err.to_string())
    }
}
