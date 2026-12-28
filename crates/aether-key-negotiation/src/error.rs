use std::net::SocketAddr;

/// Deliberately coarse error sent to an unauthenticated network boundary.
///
/// # Why there are only three
///
/// v4 exposed seven. Three of them — `identity_mismatch`, `downgrade`,
/// `busy` — answered questions an attacker had no right to ask: they let
/// anyone enumerate admitted peers and read their security floor from a
/// public port, by sending requests and reading which refusal came back.
///
/// v5 keeps the causes and stops publishing them. Every pre-installation
/// refusal is [`Self::Rejected`], whatever produced it: unknown peer, wrong
/// TLS fingerprint, invalid or unadmitted PQ certificate, bad signature,
/// missing or spent challenge, clock outside the window, mode below the
/// floor, concurrent transaction, wrong gateway. The real reason is named in
/// the gateway's protected journal, where an operator reads it and an
/// attacker does not.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, thiserror::Error)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum PublicError {
    /// Malformed frame, encoding or version — before authentication only.
    ///
    /// A handler may return it for its own checks; the QUIC server answers
    /// [`Self::Rejected`] instead, since it only ever speaks after mTLS.
    #[error("protocol message is invalid")]
    Protocol,
    /// Any refusal **before** the slot is installed.
    #[error("request was rejected")]
    Rejected,
    /// Failure at or after slot installation.
    ///
    /// Only ever observable by a peer that is already authenticated and
    /// admitted, so it tells an outsider nothing.
    #[error("the gateway could not complete an authenticated request")]
    Internal,
}
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("invalid certificate")]
    InvalidCertificate,
    #[error("invalid PKCS#8 private key")]
    InvalidPrivateKey,
    #[error("peer did not present a certificate")]
    MissingPeerCertificate,
    #[error("TLS configuration failed: {0}")]
    Tls(String),
    #[error("I/O error: {0}")]
    Io(std::io::Error),
    #[error("QUIC connect configuration failed: {0}")]
    Connect(quinn::ConnectError),
    #[error("QUIC connection failed: {0}")]
    Connection(quinn::ConnectionError),
    #[error("QUIC stream is already closed: {0}")]
    ClosedStream(quinn::ClosedStream),
    #[error("QUIC write failed: {0}")]
    Write(quinn::WriteError),
    #[error("QUIC read failed: {0}")]
    Read(quinn::ReadExactError),
    #[error(
        "no answer from the key-negotiation service at {0} after {1} s — check that its UDP port \
         is reachable (it is a port of its own, distinct from WireGuard's)"
    )]
    ConnectTimeout(SocketAddr, u64),
    #[error(
        "the gateway accepted the connection but did not answer the negotiation request within \
         {0} s"
    )]
    ResponseTimeout(u64),
    #[error("timed out while waiting for the key-negotiation commit acknowledgment")]
    CommitTimeout,
    #[error("timed out while delivering the key-negotiation commit acknowledgment")]
    CommitDeliveryTimeout,
    #[error("peer stopped the commit acknowledgment stream: {0}")]
    Stopped(quinn::StoppedError),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("protocol message exceeds its bound")]
    MessageTooLarge,
    #[error("server rejected negotiation: {0}")]
    Rejected(PublicError),
}

impl TransportError {
    /// The same error without the text the peer closed the connection with.
    ///
    /// That text is whatever the peer chose, newlines included, and QUIC
    /// carries it before the peer has proved who it is: both ends keep the
    /// close code only, in their journal and in what the client returns.
    pub(crate) fn without_peer_text(self) -> Self {
        match self {
            Self::Connection(error) => Self::Connection(without_close_reason(error)),
            Self::Write(quinn::WriteError::ConnectionLost(error)) => Self::Write(
                quinn::WriteError::ConnectionLost(without_close_reason(error)),
            ),
            Self::Read(quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(
                error,
            ))) => Self::Read(quinn::ReadExactError::ReadError(
                quinn::ReadError::ConnectionLost(without_close_reason(error)),
            )),
            Self::Stopped(quinn::StoppedError::ConnectionLost(error)) => Self::Stopped(
                quinn::StoppedError::ConnectionLost(without_close_reason(error)),
            ),
            other => other,
        }
    }
}

fn without_close_reason(mut error: quinn::ConnectionError) -> quinn::ConnectionError {
    match &mut error {
        quinn::ConnectionError::ConnectionClosed(close) => close.reason.clear(),
        quinn::ConnectionError::ApplicationClosed(close) => close.reason.clear(),
        _ => {}
    }
    error
}
