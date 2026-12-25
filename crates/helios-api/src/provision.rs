//! Provisioning endpoint: `POST /api/provision`.
//!
//! # Why here, and why without TLS
//!
//! ADR-001 planned a dedicated TLS 1.3 channel, TPM-anchored. At
//! implementation time, this channel turns out to be **redundant**: it would
//! live inside the WireGuard tunnel anyway, which already provides
//!
//! * **confidentiality** (ChaCha20-Poly1305), and
//! * **mutual authentication** — each end knows the other's static public key
//!   (`peer_public_key` on the Orion side, the peer table on the gateway
//!   side). A third party cannot impersonate the gateway without its
//!   Curve25519 private key.
//!
//! TLS would therefore add no property the tunnel doesn't already give.
//! Provisioning is grafted onto the existing HTTP server, which also lives
//! behind the tunnel.
//!
//! And the PSK's **post-quantum** confidentiality does not depend on the
//! channel: an adversary who later breaks the classical tunnel would only see
//! the ML-KEM public key and the ciphertext — exactly what a passive observer
//! of a plaintext ML-KEM exchange sees, which ML-KEM resists by construction.
//!
//! # What the TPM should protect
//!
//! The intent to "anchor the gateway's identity in the TPM" remains valid,
//! but it targets the wrong secret: it isn't a redundant TLS key that needs
//! sealing, it's **`wg_private_key`** — the gateway's real cryptographic
//! identity, today stored in clear in `network.toml`. Open work item.

use crate::body::SafeJson;
use std::time::Duration;

use aether::enroll::{EnrollError, ProvisionRequest, ProvisionResponse};
use aether::{InstallPskRequest, SecretString};
use axum::{extract::State, http::StatusCode, Extension, Json};
use helios_provisioning::{
    handle_request, session::fresh_nonce, GatewayIdentity, Provisioned, DEFAULT_PSK_LIFETIME_SECS,
};
use tokio::sync::oneshot;

use crate::AppState;

/// Handles a provisioning request coming from a client, **inside the tunnel**.
pub async fn provision(
    State(s): State<AppState>,
    caller: Option<Extension<crate::auth::Caller>>,
    SafeJson(request): SafeJson<ProvisionRequest>,
) -> Result<Json<ProvisionResponse>, (StatusCode, String)> {
    match caller {
        Some(Extension(caller)) if caller.dev_loopback => {}
        Some(Extension(caller))
            if caller.public_key.as_deref() == Some(request.client_wg_public_key.as_str()) => {}
        Some(_) => {
            return Err((
                StatusCode::FORBIDDEN,
                "the requested key does not belong to the calling WireGuard peer".into(),
            ));
        }
        None if s.dry_run => {}
        None => {
            return Err((
                StatusCode::UNAUTHORIZED,
                "missing WireGuard identity".into(),
            ));
        }
    }
    let network = s.network.read().await;

    // A peer with a v5 negotiation identity owns its PSK slot through the
    // key-negotiation state machine (generations, ownership, rollback).
    // Writing its PSK from here bypassed all of it: the data plane changed
    // while the slot record still described the negotiated PSK (AUD-08
    // D-48, D-54). This legacy path stays for peers without that identity
    // only, which no admission produces any more.
    if network
        .peers
        .iter()
        .find(|peer| peer.public_key == request.client_wg_public_key)
        .is_some_and(negotiates_v5)
    {
        tracing::warn!(
            peer = %request.client_wg_public_key,
            "provisioning refused: this peer negotiates its PSK with protocol v5"
        );
        return Err((
            StatusCode::CONFLICT,
            "this peer negotiates its PSK with protocol v5; in-tunnel provisioning is refused"
                .into(),
        ));
    }

    // Without a private key, the gateway has no identity to announce: refuse
    // explicitly rather than deriving a PSK against an empty identity.
    if !network.wireguard_ready() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway not configured: `wg_private_key` missing".to_string(),
        ));
    }

    let gateway_public_key = match gateway_public_key(network.wg_private_key.expose()) {
        Ok(k) => k,
        Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
    };

    let identity = GatewayIdentity {
        wg_public_key: &gateway_public_key,
        psk_lifetime_secs: DEFAULT_PSK_LIFETIME_SECS,
    };

    // Admission stays **out of band**: the admitted peers, and the VIPs they
    // were admitted with, are the ones `network.toml` declares. Provisioning
    // neither extends that list nor consults the IPAM.
    let provisioned =
        handle_request(&request, &identity, &*network, fresh_nonce()).map_err(to_http)?;

    // Read while the admission just checked is still the published one.
    let admission_epoch = s.admission_epochs.current(&request.client_wg_public_key);

    // The config is no longer needed, and the orchestrator will want to
    // write it: release the read lock before handing over control.
    drop(network);

    // The PSK is installed on the data plane BEFORE being announced to the
    // client. WireGuard has only one PSK slot per peer: a PSK installed on
    // just one side makes every subsequent handshake fail — and the control
    // channel that would allow recovery lives precisely in this tunnel.
    install_psk(
        &s,
        &request.client_wg_public_key,
        admission_epoch,
        &provisioned,
    )
    .await?;

    tracing::info!(
        peer = %request.client_wg_public_key,
        vip = %provisioned.vips.v4,
        "provisioning completed — post-quantum PSK derived and installed"
    );

    Ok(Json(provisioned.response))
}

/// Whether the peer carries a v5 key-negotiation identity or floor.
fn negotiates_v5(peer: &aether::WgPeer) -> bool {
    peer.key_negotiation_certificate_sha256.is_some()
        || peer.key_negotiation_pq_certificate_sha256.is_some()
        || peer.minimum_key_negotiation_mode.is_some()
}

/// Wait time for the orchestrator's acknowledgement.
///
/// Generous relative to a local `sync_peers`, but bounded: a client blocked
/// indefinitely wouldn't know whether it should install the PSK or not.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Asks the orchestrator to install the PSK, and waits for its confirmation.
///
/// Any failure — saturated channel, orchestrator stopped, data plane error,
/// timeout — results in a failed request. This is deliberately fail-closed:
/// better a refused provisioning, which leaves the classical tunnel intact,
/// than an orphaned PSK that kills the tunnel.
async fn install_psk(
    s: &AppState,
    client_public_key: &str,
    admission_epoch: u64,
    provisioned: &Provisioned,
) -> Result<(), (StatusCode, String)> {
    let (reply_tx, reply_rx) = oneshot::channel();

    let request = InstallPskRequest {
        public_key: client_public_key.to_string(),
        admission_epoch,
        address: provisioned.vips.address(),
        psk: Some(SecretString::new(aether::enroll::psk_to_base64(
            &provisioned.psk,
        ))),
        restoration: false,
        reply: reply_tx,
    };

    s.psk_tx.send(request).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "orchestrator unavailable: PSK not installed".to_string(),
        )
    })?;

    match tokio::time::timeout(INSTALL_TIMEOUT, reply_rx).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(e))) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("PSK installation refused: {e}"),
        )),
        Ok(Err(_)) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "orchestrator stopped before acknowledging the PSK".to_string(),
        )),
        Err(_) => Err((
            StatusCode::GATEWAY_TIMEOUT,
            "timed out installing the PSK".to_string(),
        )),
    }
}

/// Translates a protocol error into an HTTP response.
///
/// An unadmitted peer gets `403`, not `404`: the fact "this key isn't
/// admitted" isn't a secret anyway — the caller is already inside the
/// tunnel, so already authenticated by WireGuard.
fn to_http(e: EnrollError) -> (StatusCode, String) {
    let code = match e {
        EnrollError::UnknownPeer => StatusCode::FORBIDDEN,
        EnrollError::VersionMismatch { .. } => StatusCode::CONFLICT,
        // The peer is admitted but its declaration is unreadable: the
        // gateway's configuration is at fault, not the request.
        EnrollError::Kdf | EnrollError::UndeclaredAddress => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    // A refused provisioning shows up in the log: it's the only place where
    // an enrollment attempt leaves a trace, since WireGuard's refusal of an
    // unknown peer stays invisible from user space.
    tracing::warn!(status = %code, "provisioning refused: {e}");
    (code, e.to_string())
}

/// Derives the gateway's WireGuard public key from its private key.
fn gateway_public_key(private_key_b64: &str) -> Result<String, String> {
    aether::wg::public_from_private(private_key_b64)
        .map_err(|e| format!("unreadable gateway private key: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::enroll::{derive_psk, ProvisionRequest, NONCE_LEN, PROTOCOL_VERSION};
    use aether::pq::{Kem, MlKem1024Kem};
    use aether::{NetworkConfig, TunnelState};
    use std::sync::Arc;
    use tokio::sync::{broadcast, mpsc, RwLock};

    use helios_provisioning::derive_cgnat_ip;
    use helios_wireguard::PeerStatus;

    fn live_peer(pubkey: &[u8], vip: &str) -> PeerStatus {
        PeerStatus {
            public_key: pubkey.to_vec(),
            allowed_ips: vec![vip.to_string()],
            last_handshake: None,
            endpoint: None,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    const PRIV: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const CLIENT_PRIV: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    /// The client's public key, as the gateway knows it through admission.
    fn client_public_key() -> String {
        use base64::Engine as _;
        let raw: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(CLIENT_PRIV)
            .unwrap()
            .try_into()
            .unwrap();
        let secret = x25519_dalek::StaticSecret::from(raw);
        base64::engine::general_purpose::STANDARD
            .encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
    }

    /// `AppState` rigged for provisioning, with the PSK channel handed back
    /// to the test: it decides whether to acknowledge, so it plays the
    /// orchestrator.
    fn provisionable_state() -> (AppState, mpsc::Receiver<InstallPskRequest>) {
        let network = NetworkConfig {
            wg_private_key: PRIV.into(),
            wg_address: "100.64.0.1/10".into(),
            peers: vec![aether::WgPeer {
                name: "workstation".into(),
                public_key: client_public_key(),
                address: "100.64.1.2/32".into(),
                address_v6: None,
                admin: false,
                preshared_key: None,
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            }],
            ..NetworkConfig::default()
        };
        let policy = network.firewall_policy();
        let (event_tx, _) = broadcast::channel(8);
        let (cmd_tx, _cmd_rx) = mpsc::channel(8);
        let (psk_tx, psk_rx) = mpsc::channel(8);
        let state = AppState::new(
            Arc::new(RwLock::new(network)),
            true,
            Arc::new(RwLock::new(TunnelState::Connecting)),
            event_tx,
            cmd_tx,
            psk_tx,
            Arc::new(RwLock::new(policy)),
        );
        (state, psk_rx)
    }

    /// Builds a real provisioning request, as Orion would.
    fn client_request() -> (
        <MlKem1024Kem as Kem>::SecretKey,
        [u8; NONCE_LEN],
        ProvisionRequest,
    ) {
        let (dk, ek) = MlKem1024Kem::generate().unwrap();
        let nonce = [42u8; NONCE_LEN];
        (
            dk,
            nonce,
            ProvisionRequest {
                protocol_version: PROTOCOL_VERSION,
                client_wg_public_key: client_public_key(),
                kem_public_key: ek,
                client_nonce: nonce,
            },
        )
    }

    /// The full round trip: the PSK announced to the client is exactly the
    /// one the gateway asked to install, and installation precedes the response.
    #[tokio::test]
    async fn the_psk_is_installed_before_being_announced_and_both_ends_agree() {
        let (state, mut psk_rx) = provisionable_state();
        let (dk, client_nonce, request) = client_request();

        // Simulated orchestrator: it acknowledges and keeps what was asked of it.
        let orchestrator = tokio::spawn(async move {
            let demand = psk_rx.recv().await.expect("a request must arrive");
            let psk = demand
                .psk
                .expect("provisioning always installs a PSK")
                .expose()
                .to_string();
            let address = demand.address.clone();
            demand.reply.send(Ok(())).unwrap();
            (psk, address)
        });

        let response = provision(State(state), None, SafeJson(request))
            .await
            .expect("provisioning must succeed")
            .0;

        let (installed_psk, address) = orchestrator.await.unwrap();
        // The transmitted VIP is the one admission persisted, and it is
        // indeed the one announced to the client: the two must agree.
        assert_eq!(
            address, response.assigned_address,
            "the installed VIP must be the one announced to the client"
        );

        // Client side: independent decapsulation and derivation.
        let kem_secret = MlKem1024Kem::decapsulate(&dk, &response.kem_ciphertext).unwrap();
        let client_psk = derive_psk(
            &kem_secret,
            &client_nonce,
            &response.gateway_nonce,
            &client_public_key(),
            &response.gateway_wg_public_key,
        )
        .unwrap();

        assert_eq!(
            aether::enroll::psk_to_base64(&client_psk),
            installed_psk,
            "the PSK installed on the gateway must be the one the client derives, \
             otherwise every subsequent handshake would fail"
        );
    }

    /// A v5 peer's PSK belongs to the negotiation state machine: the legacy
    /// path must neither derive nor install anything for it.
    #[tokio::test]
    async fn a_peer_negotiating_with_v5_is_refused_and_nothing_is_installed() {
        let (state, mut psk_rx) = provisionable_state();
        {
            let mut network = state.network.write().await;
            let peer = &mut network.peers[0];
            peer.key_negotiation_certificate_sha256 = Some("a".repeat(64));
            peer.key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
            peer.minimum_key_negotiation_mode =
                Some(aether::key_negotiation::ProtectionMode::MlKem);
        }
        let (_dk, _nonce, request) = client_request();

        let refusal = provision(State(state), None, SafeJson(request)).await;

        assert!(matches!(refusal, Err((StatusCode::CONFLICT, _))));
        assert!(
            psk_rx.try_recv().is_err(),
            "no PSK may reach the data plane for a v5 peer"
        );
    }

    /// Provisioning used to re-derive the VIP against the live table, and a
    /// live peer on the client's natural VIP moved the answer to the next
    /// candidate — away from the address the gateway routes. It now returns
    /// the declaration, whatever the live table holds (§3 bis.2, rule 4).
    #[tokio::test]
    async fn provisioning_returns_the_declared_vip_whatever_the_live_table_holds() {
        let (state, mut psk_rx) = provisionable_state();
        let (_, _, request) = client_request();
        use base64::Engine as _;
        let client_raw = base64::engine::general_purpose::STANDARD
            .decode(&request.client_wg_public_key)
            .unwrap();
        let natural = derive_cgnat_ip(&client_raw, 0);
        assert_ne!(format!("{natural}/32"), "100.64.1.2/32");
        state
            .peer_runtime
            .write()
            .await
            .push(live_peer(&[9u8; 32], &format!("{natural}/32")));

        let orchestrator = tokio::spawn(async move {
            let demand = psk_rx.recv().await.expect("a request must arrive");
            let address = demand.address.clone();
            demand.reply.send(Ok(())).unwrap();
            address
        });

        let response = provision(State(state), None, SafeJson(request))
            .await
            .expect("provisioning must succeed")
            .0;
        let installed = orchestrator.await.unwrap();

        assert_eq!(response.assigned_address, "100.64.1.2/32");
        assert_eq!(installed, "100.64.1.2/32");
        assert_eq!(response.assigned_address_v6, None);
    }

    /// Fail-closed: if the gateway cannot install the PSK, it does not
    /// announce it. The client stays on the classical tunnel rather than an
    /// orphaned PSK being installed, which would kill the tunnel — and with
    /// it the recovery channel.
    #[tokio::test]
    async fn an_uninstalled_psk_is_never_announced_to_the_client() {
        let (state, mut psk_rx) = provisionable_state();
        let (_dk, _nonce, request) = client_request();

        // The orchestrator refuses the installation.
        tokio::spawn(async move {
            let demand = psk_rx.recv().await.unwrap();
            demand
                .reply
                .send(Err("data plane unavailable".into()))
                .unwrap();
        });

        let error = provision(State(state), None, SafeJson(request))
            .await
            .expect_err("an uninstalled PSK must fail the request");

        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn the_requested_key_must_belong_to_the_calling_peer() {
        let (state, _psk_rx) = provisionable_state();
        let (_dk, _nonce, request) = client_request();
        let caller = crate::auth::Caller {
            source: "100.64.1.3".parse().unwrap(),
            name: "other-peer".into(),
            public_key: Some("another-peers-key".into()),
            admin: false,
            dev_loopback: false,
            local: false,
        };
        let error = provision(State(state), Some(Extension(caller)), SafeJson(request))
            .await
            .unwrap_err();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
    }

    /// Orchestrator stopped: same requirement, via a different path.
    #[tokio::test]
    async fn missing_orchestrator_fails_provisioning() {
        let (state, psk_rx) = provisionable_state();
        drop(psk_rx);
        let (_dk, _nonce, request) = client_request();

        let error = provision(State(state), None, SafeJson(request))
            .await
            .expect_err("without an orchestrator, no PSK must be announced");

        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn the_gateways_public_key_derives_from_its_private_key() {
        let pk = gateway_public_key(PRIV).unwrap();
        assert_eq!(pk.len(), 44);
        assert_eq!(pk, gateway_public_key(PRIV).unwrap(), "stable derivation");
    }

    #[test]
    fn invalid_private_key_is_reported() {
        assert!(gateway_public_key("not-base64").is_err());
        assert!(gateway_public_key("AAAA").is_err(), "invalid length");
    }

    #[test]
    fn protocol_errors_have_the_right_http_code() {
        assert_eq!(to_http(EnrollError::UnknownPeer).0, StatusCode::FORBIDDEN);
        assert_eq!(
            to_http(EnrollError::VersionMismatch {
                client: 2,
                gateway: 1
            })
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            to_http(EnrollError::BadKemPublicKey(3)).0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            to_http(EnrollError::UndeclaredAddress).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
