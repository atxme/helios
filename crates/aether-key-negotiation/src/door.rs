//! Transport of the enrolment door (ADR-010): one request, one response.
//!
//! **Nothing here authenticates anybody.** A device that is being admitted has
//! no client certificate and no anchor for the gateway's TLS one. The two
//! objects that matter are signed end to end instead: the admission by
//! `CA-PQ`, the answer by the gateway's negotiation key
//! ([`aether::key_negotiation::EnrolmentAnswer`]). A caller of
//! [`door_request`] must verify what it receives before reading it.
//!
//! The port is separate from negotiation and speaks another ALPN, so that
//! neither can be reached with the other's configuration.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use aether::key_negotiation::{
    decode_door_request, decode_door_response, CodeRequest, CodeResponse, DoorIdentity,
    DoorRequest, DoorResponse, EnrolmentAnswer, SignedAdmission, ENROLMENT_DOOR_ALPN,
    MAX_ENROLMENT_DOOR_MESSAGE_BYTES,
};
use async_trait::async_trait;
use quinn::Endpoint;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};

use crate::{
    endpoint::{dual_stack_socket, pinned_transport, ListenFamilies},
    error::TransportError,
    identity::TlsIdentity,
    rate_limit::{RateLimiter, SourceSlots},
    server::source_bucket,
};

/// Connections the door serves at once, all sources together.
pub const MAX_ACTIVE_DOOR_CONNECTIONS: usize = 16;
/// Connections one source may hold at once.
pub const MAX_ACTIVE_DOOR_CONNECTIONS_PER_SOURCE: usize = 4;
/// Connections one source may open per rate window.
pub const MAX_DOOR_CONNECTIONS_PER_SOURCE: u32 = 30;
/// Connections the door accepts per rate window, all sources together: each
/// admission offered costs an ML-DSA-87 verification.
pub const MAX_DOOR_CONNECTIONS: u32 = 120;
/// Longest a connection may live, the admission included.
pub const DOOR_CONNECTION_LIFETIME: Duration = Duration::from_secs(30);

/// What the gateway answers at its door. `None` is a refusal; why is the
/// gateway's to log and is never sent.
#[async_trait]
pub trait DoorHandler: Send + Sync {
    async fn identity(&self) -> Option<DoorIdentity>;
    async fn admit(&self, admission: SignedAdmission) -> Option<EnrolmentAnswer>;
    /// Enrolment through a device code. A door that does not serve it refuses.
    async fn code(&self, _request: CodeRequest) -> Option<CodeResponse> {
        None
    }
}

/// The door's QUIC server: a certificate is presented, none is asked for.
pub fn door_server_config(identity: &TlsIdentity) -> Result<quinn::ServerConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| TransportError::Tls(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(identity.certificates(), identity.private_key()?)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    tls.alpn_protocols = vec![ENROLMENT_DOOR_ALPN.to_vec()];
    tls.send_tls13_tickets = 0;
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = pinned_transport();
    transport.max_concurrent_bidi_streams(1u32.into());
    config.transport = Arc::new(transport);
    Ok(config)
}

/// The door's socket, dual-stack like negotiation's, or IPv4 alone where the
/// host has no IPv6. Bound before the firewall opens the port, so that a port
/// another program holds is never opened on its behalf.
pub fn bind_door_socket(port: u16) -> Result<std::net::UdpSocket, TransportError> {
    match dual_stack_socket(port) {
        Ok(socket) => Ok(socket),
        Err(error) => {
            ListenFamilies::after_dual_stack_error(error).map_err(TransportError::Io)?;
            std::net::UdpSocket::bind(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)))
                .map_err(TransportError::Io)
        }
    }
}

/// The door's listener on a socket already bound.
pub fn door_endpoint(
    socket: std::net::UdpSocket,
    identity: &TlsIdentity,
) -> Result<Endpoint, TransportError> {
    Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(door_server_config(identity)?),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(TransportError::Io)
}

/// Serves the door until its endpoint is closed.
pub async fn serve_door(endpoint: Endpoint, handler: Arc<dyn DoorHandler>) {
    let capacity = Arc::new(tokio::sync::Semaphore::new(MAX_ACTIVE_DOOR_CONNECTIONS));
    let source_slots = SourceSlots::new(MAX_ACTIVE_DOOR_CONNECTIONS_PER_SOURCE);
    let per_source = Mutex::new(RateLimiter::new(MAX_DOOR_CONNECTIONS_PER_SOURCE));
    let overall = Mutex::new(RateLimiter::new(MAX_DOOR_CONNECTIONS));

    while let Some(incoming) = endpoint.accept().await {
        // Nothing is charged to an address that has not proved it is real.
        if !incoming.remote_address_validated() {
            if incoming.retry().is_err() {
                tracing::debug!("enrolment door: retry refused");
            }
            continue;
        }
        let bucket = source_bucket(incoming.remote_address());
        let now = Instant::now();
        // The source budget first: a source over its own must not spend the
        // shared one. A poisoned lock refuses.
        let admitted = per_source
            .lock()
            .is_ok_and(|mut limiter| limiter.admit(bucket, now))
            && overall
                .lock()
                .is_ok_and(|mut limiter| limiter.admit((), now));
        let slots = admitted
            .then(|| source_slots.try_acquire(bucket))
            .flatten()
            .zip(Arc::clone(&capacity).try_acquire_owned().ok());
        let Some(slots) = slots else {
            tracing::warn!("enrolment door: connection refused, budget reached");
            incoming.refuse();
            continue;
        };
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let _slots = slots;
            let served = tokio::time::timeout(
                DOOR_CONNECTION_LIFETIME,
                serve_connection(incoming, handler),
            )
            .await;
            match served {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::debug!(error = %error.without_peer_text(), "enrolment door: dropped");
                }
                Err(_) => tracing::debug!("enrolment door: connection outlived its bound"),
            }
        });
    }
}

async fn serve_connection(
    incoming: quinn::Incoming,
    handler: Arc<dyn DoorHandler>,
) -> Result<(), TransportError> {
    let connection = incoming.await.map_err(TransportError::Connection)?;
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(TransportError::Connection)?;
    let request = recv
        .read_to_end(MAX_ENROLMENT_DOOR_MESSAGE_BYTES)
        .await
        .map_err(|_| TransportError::Protocol("unreadable door request".into()))?;
    let response = answer(&request, handler.as_ref()).await;
    let bytes = serde_json::to_vec(&response)
        .map_err(|error| TransportError::Protocol(error.to_string()))?;
    send.write_all(&bytes)
        .await
        .map_err(|error| TransportError::Write(error).without_peer_text())?;
    send.finish()
        .map_err(|_| TransportError::Protocol("door response already closed".into()))?;
    // The client closes once it has read; closing first could discard the
    // response. The lifetime bound covers one that never does.
    connection.closed().await;
    Ok(())
}

pub(crate) async fn answer(request: &[u8], handler: &dyn DoorHandler) -> DoorResponse {
    let response = match decode_door_request(request) {
        Ok(DoorRequest::Identity {}) => handler.identity().await.map(DoorResponse::Identity),
        Ok(DoorRequest::Admit(admission)) => handler
            .admit(*admission)
            .await
            .map(|answer| DoorResponse::Admitted(Box::new(answer))),
        Ok(DoorRequest::Code(request)) => handler
            .code(*request)
            .await
            .map(|answer| DoorResponse::Code(Box::new(answer))),
        Err(_) => None,
    };
    response.unwrap_or(DoorResponse::Refused {})
}

/// Asks the door one thing.
///
/// The response comes from whoever answered at `server`: **verify it before
/// reading it**.
pub async fn door_request(
    server: SocketAddr,
    server_name: &str,
    request: &DoorRequest,
) -> Result<DoorResponse, TransportError> {
    let bind: SocketAddr = if server.is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = Endpoint::client(bind).map_err(TransportError::Io)?;
    endpoint.set_default_client_config(door_client_config()?);
    tokio::time::timeout(
        DOOR_CONNECTION_LIFETIME,
        exchange(&endpoint, server, server_name, request),
    )
    .await
    .map_err(|_| TransportError::Protocol("the enrolment door did not answer in time".into()))?
}

async fn exchange(
    endpoint: &Endpoint,
    server: SocketAddr,
    server_name: &str,
    request: &DoorRequest,
) -> Result<DoorResponse, TransportError> {
    let bytes =
        serde_json::to_vec(request).map_err(|error| TransportError::Protocol(error.to_string()))?;
    if bytes.len() > MAX_ENROLMENT_DOOR_MESSAGE_BYTES {
        return Err(TransportError::MessageTooLarge);
    }
    let connection = endpoint
        .connect(server, server_name)
        .map_err(|error| TransportError::Protocol(error.to_string()))?
        .await
        .map_err(TransportError::Connection)?;
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(TransportError::Connection)?;
    send.write_all(&bytes)
        .await
        .map_err(|error| TransportError::Write(error).without_peer_text())?;
    send.finish()
        .map_err(|_| TransportError::Protocol("door request already closed".into()))?;
    let response = recv
        .read_to_end(MAX_ENROLMENT_DOOR_MESSAGE_BYTES)
        .await
        .map_err(|_| TransportError::Protocol("unreadable door response".into()))?;
    connection.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    decode_door_response(&response)
        .map_err(|_| TransportError::Protocol("unreadable door response".into()))
}

fn door_client_config() -> Result<quinn::ClientConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| TransportError::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(UnauthenticatedDoor(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ENROLMENT_DOOR_ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = pinned_transport();
    transport.max_concurrent_bidi_streams(0u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Accepts any certificate, deliberately (ADR-010 §3): the client holds no TLS
/// anchor for a gateway it is not yet enrolled with. Used by the door's client
/// alone, and never exported. The handshake signature is still checked, so the
/// channel is at least held by whoever holds the certificate's key.
#[derive(Debug)]
struct UnauthenticatedDoor(Arc<CryptoProvider>);

impl ServerCertVerifier for UnauthenticatedDoor {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
