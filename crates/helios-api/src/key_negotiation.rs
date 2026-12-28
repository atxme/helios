//! In-tunnel PSK release: `POST /api/key-negotiation/release`.
//!
//! # Why this is not on the public negotiation port
//!
//! Negotiating a key has to happen **before** WireGuard exists, which is what
//! the public QUIC port is for. An explicit disconnection is the opposite
//! situation: it happens after a successful handshake, when an encrypted and
//! mutually authenticated channel to the gateway is already up. Reopening the
//! public port to announce a teardown re-authenticated by mTLS, a challenge
//! and an ML-DSA signature a machine that had nothing left to prove — and it
//! kept a second listener's worth of attack surface alive for a courtesy
//! message (spec §7.5, ADR-005 amendment of 2026-08-08).
//!
//! # Authentication order
//!
//! [`crate::auth::require_peer`] runs first and resolves the socket's **real**
//! source address to the single `/32` VIP of an admitted peer — no proxy
//! header is ever consulted. That resolution yields the caller's WireGuard
//! key, and the handler compares the body's `client_wg_public_key` against it.
//! The body's key is therefore never a lookup key: a stolen negotiation
//! identity cannot aim a release at another peer. The PQ certificate,
//! its admitted fingerprint and the ML-DSA-87 signature are checked after
//! that, so a release engages the client's WireGuard key **and** its ML-DSA
//! key.
//!
//! # Why the statuses are so coarse
//!
//! The answer never describes the slot. Cleared, already empty, owned by
//! another transaction and holding a configured static PSK are one and the
//! same `204`: telling them apart would be an oracle on a peer's state, and
//! Orion bases no decision on the answer anyway — changing the PSK can make
//! the response untransportable on the very WireGuard session that carried
//! the request.

use aether::key_negotiation::{
    AuthenticatedPskRelease, KEY_NEGOTIATION_VERSION, NEGOTIATED_PSK_BYTE_LIMIT,
    NEGOTIATED_PSK_LIFETIME_SECS,
};
use async_trait::async_trait;
use axum::{body::Bytes, extract::State, http::StatusCode, Extension};
use helios_wireguard::PeerStatus;
use serde::Serialize;

use crate::AppState;

/// Largest release body read before deserialization.
///
/// A release carries an ML-DSA-87 certificate and signature, so it is a few
/// tens of kilobytes at worst. The bound exists so that an admitted peer
/// cannot make the gateway buffer arbitrary JSON on the control plane.
pub const MAX_RELEASE_BODY_BYTES: usize = 32 * 1024;

/// Why a release was refused, in the only three shapes the API may report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PskReleaseRefusal {
    /// Unusable message: wrong protocol version, malformed structure.
    Protocol,
    /// Authenticated transport, refused identity: the body names another
    /// peer or gateway, or the certificate or signature does not verify.
    Rejected,
    /// A failure that does not depend on the slot, such as an unreadable
    /// clock. A failure to clear the slot is answered as a no-op instead,
    /// since only its owner can reach it (§7.5, D-202).
    Internal,
}

/// The gateway side of a release, implemented by the key-negotiation service.
///
/// A trait rather than a direct call because the API process must never hold
/// a WireGuard backend: it hands the authenticated command to the state
/// machine that owns the per-peer serializer, and learns nothing else.
#[async_trait]
pub trait PskReleaseHandler: Send + Sync {
    /// `caller_wg_public_key` is the key `require_peer` resolved from the
    /// source address — the trusted one. The release's own copy of it is only
    /// ever compared against this.
    async fn release(
        &self,
        caller_wg_public_key: &str,
        release: AuthenticatedPskRelease,
    ) -> Result<(), PskReleaseRefusal>;
}

/// What state a peer's PSK slot is in, as the console shows it.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PskSlotKind {
    /// No PSK for this peer.
    Empty,
    /// A PSK configured by hand. It never expires, so it has no lifetime to
    /// show and no renewal to count down to.
    Static,
    /// The negotiated PSK in force. The only state with a lifetime and a
    /// byte budget.
    Committed,
    /// A negotiated PSK being installed, not yet in force.
    Preparing,
}

/// One peer's PSK slot, as the implementation reports it.
///
/// Carries no key material: the PSK itself never leaves the service that
/// holds it. `age_seconds` and `bytes_baseline` are `None` when the
/// implementation does not know them, never zero.
#[derive(Clone, Debug)]
pub struct PskSlotView {
    /// Base64 WireGuard public key, the same text `network.toml` holds. The
    /// API matches it to a peer by this, never by name.
    pub public_key: String,
    pub slot: PskSlotKind,
    /// Increases each time the peer's PSK is renewed.
    pub generation: u64,
    /// Seconds since this generation took effect.
    pub age_seconds: Option<u64>,
    /// Data-plane byte count (rx + tx) when this generation took effect. The
    /// bytes carried are measured from here.
    pub bytes_baseline: Option<u64>,
}

/// How PSK rotations went over the window the aggregate is taken from.
///
/// `window_seconds` is the real window, shorter than 24 h while the daemon
/// has been up for less time.
#[derive(Serialize, Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct RotationSummary {
    pub window_seconds: u64,
    pub committed: u32,
    pub rolled_back: u32,
    pub expired: u32,
}

/// The PSK state of one peer, as its row in `/api/status` shows it.
#[derive(Serialize, Clone, Debug)]
pub struct PeerPskView {
    pub slot: PskSlotKind,
    pub generation: u64,
    pub age_seconds: Option<u64>,
    /// `Some` only for a committed PSK: a static one has no lifetime.
    pub lifetime_seconds: Option<u64>,
    /// Bytes carried since the PSK took effect. `None` when it cannot be
    /// read with confidence: no runtime, no baseline, or a data-plane counter
    /// that fell back below the baseline (the peer's counters were reset).
    /// Never wrapped round, never negative.
    pub bytes_carried: Option<u64>,
    /// `Some` only for a committed PSK: the volume at which it is renewed.
    pub byte_limit: Option<u64>,
}

impl PeerPskView {
    /// Projects a slot onto its peer. `runtime` is the peer's data-plane
    /// observation, matched by the same public key.
    pub fn from_slot(slot: &PskSlotView, runtime: Option<&PeerStatus>) -> Self {
        let committed = slot.slot == PskSlotKind::Committed;
        let bytes_carried = match (committed, runtime, slot.bytes_baseline) {
            // A reset counter falls below the baseline and reads as unknown.
            // Wrapping it would show the peer as having carried most of the
            // u64 range.
            (true, Some(status), Some(baseline)) => status
                .rx_bytes
                .checked_add(status.tx_bytes)
                .and_then(|total| total.checked_sub(baseline)),
            _ => None,
        };
        Self {
            slot: slot.slot,
            generation: slot.generation,
            age_seconds: slot.age_seconds,
            lifetime_seconds: committed.then_some(u64::from(NEGOTIATED_PSK_LIFETIME_SECS)),
            bytes_carried,
            byte_limit: committed.then_some(NEGOTIATED_PSK_BYTE_LIMIT),
        }
    }
}

/// The gateway side of PSK telemetry, implemented by the key-negotiation
/// service.
///
/// Like [`PskReleaseHandler`], a trait so the API never holds the state
/// machine: it reads snapshots and never changes a slot.
#[async_trait]
pub trait PskTelemetry: Send + Sync {
    /// Every peer's slot as of this call. The API reads it once per request.
    async fn slots(&self) -> Vec<PskSlotView>;
    /// The rotation tally over the window the implementation keeps.
    async fn rotations(&self) -> RotationSummary;
}

/// Handles a signed release arriving **inside the tunnel**.
pub async fn release(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    body: Bytes,
) -> StatusCode {
    // `require_peer` also admits the `--dev` loopback identity, which has no
    // WireGuard key at all. A release names a peer's slot; without a key
    // there is no peer to name.
    let Some(caller_key) = caller.public_key.as_deref() else {
        tracing::warn!(
            source = %caller.source,
            "release refused: the caller is not tied to a WireGuard peer"
        );
        return StatusCode::UNAUTHORIZED;
    };
    if body.len() > MAX_RELEASE_BODY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    let authenticated: AuthenticatedPskRelease = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => {
            let error = crate::body::unreadable(&error);
            tracing::warn!(peer = %caller_key, %error, "release refused: unreadable body");
            return StatusCode::BAD_REQUEST;
        }
    };
    if authenticated.release.protocol_version != KEY_NEGOTIATION_VERSION {
        tracing::warn!(
            peer = %caller_key,
            received = authenticated.release.protocol_version,
            "release refused: unsupported protocol version"
        );
        return StatusCode::BAD_REQUEST;
    }
    let Some(handler) = s.psk_release.as_ref() else {
        // No `key_negotiation_port`, so no negotiated slot can exist and
        // there is nothing to withdraw. Idempotent like every other no-op —
        // but worth a line, because a client sending one here is configured
        // against a service this gateway does not run.
        tracing::warn!(
            peer = %caller_key,
            "release ignored: this gateway runs no key-negotiation service"
        );
        return StatusCode::NO_CONTENT;
    };
    match handler.release(caller_key, authenticated).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(PskReleaseRefusal::Protocol) => StatusCode::BAD_REQUEST,
        Err(PskReleaseRefusal::Rejected) => StatusCode::FORBIDDEN,
        Err(PskReleaseRefusal::Internal) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether::key_negotiation::{PqCertificate, PqCertificateRole, PskRelease};
    use aether::{NetworkConfig, TunnelState};
    use std::sync::{Arc, Mutex};
    use tokio::sync::{broadcast, mpsc, RwLock};

    const CLIENT_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const GATEWAY_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    /// Records what the API forwarded, and answers what the test asks for.
    struct SpyHandler {
        answer: Result<(), PskReleaseRefusal>,
        seen: Mutex<Option<(String, PskRelease)>>,
    }

    #[async_trait]
    impl PskReleaseHandler for SpyHandler {
        async fn release(
            &self,
            caller_wg_public_key: &str,
            release: AuthenticatedPskRelease,
        ) -> Result<(), PskReleaseRefusal> {
            *self.seen.lock().unwrap() = Some((caller_wg_public_key.to_string(), release.release));
            self.answer
        }
    }

    fn state_with(handler: Option<Arc<SpyHandler>>) -> AppState {
        let network = NetworkConfig::default();
        let policy = network.firewall_policy();
        let (event_tx, _) = broadcast::channel(8);
        let (cmd_tx, _cmd_rx) = mpsc::channel(8);
        let (psk_tx, _psk_rx) = mpsc::channel(8);
        let state = AppState::new(
            Arc::new(RwLock::new(network)),
            true,
            Arc::new(RwLock::new(TunnelState::Up)),
            event_tx,
            cmd_tx,
            psk_tx,
            Arc::new(RwLock::new(policy)),
        );
        match handler {
            Some(handler) => state.with_psk_release(handler),
            None => state,
        }
    }

    fn caller(public_key: Option<&str>) -> crate::auth::Caller {
        crate::auth::Caller {
            source: "100.64.1.2".parse().unwrap(),
            name: "workstation".into(),
            public_key: public_key.map(str::to_string),
            admin: false,
            dev_loopback: false,
            local: false,
        }
    }

    /// A syntactically complete release. Its signature is never reached in
    /// these tests: the API only parses and forwards, and every refusal it
    /// can produce on its own happens before any verification.
    fn body(version: u16) -> Bytes {
        let release = AuthenticatedPskRelease {
            release: PskRelease {
                protocol_version: version,
                installed_transaction_id: [9; 16],
                client_wg_public_key: CLIENT_KEY.into(),
                gateway_wg_public_key: GATEWAY_KEY.into(),
            },
            certificate: PqCertificate {
                version: aether::key_negotiation::PQ_CERTIFICATE_VERSION,
                serial: [3; 16],
                subject: "orion".into(),
                issuer: "operator".into(),
                role: PqCertificateRole::Client,
                wireguard_public_key: CLIENT_KEY.into(),
                ml_dsa_87_public_key: String::new(),
                not_before_unix: 0,
                not_after_unix: u64::MAX,
                ml_dsa_87_signature: String::new(),
            },
            ml_dsa_87_signature: String::new(),
        };
        Bytes::from(serde_json::to_vec(&release).unwrap())
    }

    fn spy(answer: Result<(), PskReleaseRefusal>) -> Arc<SpyHandler> {
        Arc::new(SpyHandler {
            answer,
            seen: Mutex::new(None),
        })
    }

    /// The key the handler receives is the one the transport proved, not the
    /// one the body claims — and the body's copy travels alongside for the
    /// state machine to compare.
    #[tokio::test]
    async fn an_accepted_release_forwards_the_source_resolved_key() {
        let handler = spy(Ok(()));
        let status = release(
            State(state_with(Some(Arc::clone(&handler)))),
            Extension(caller(Some(CLIENT_KEY))),
            body(aether::key_negotiation::KEY_NEGOTIATION_VERSION),
        )
        .await;

        assert_eq!(status, StatusCode::NO_CONTENT);
        let seen = handler.seen.lock().unwrap().clone();
        let (key, release) = seen.expect("the release must reach the state machine");
        assert_eq!(key, CLIENT_KEY);
        assert_eq!(release.installed_transaction_id, [9; 16]);
    }

    /// Every field of every event emitted on this thread, as one text.
    #[derive(Clone, Default)]
    struct Journal(Arc<Mutex<String>>);

    impl tracing::Subscriber for Journal {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Text<'a>(&'a mut String);
            impl tracing::field::Visit for Text<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write as _;
                    let _ = write!(self.0, "{}={value:?} ", field.name());
                }
            }
            event.record(&mut Text(&mut self.0.lock().unwrap()));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// D-118: the parser's message quotes values of a refused body, here a
    /// signature written where an object is expected. The journal keeps its
    /// kind and position only.
    #[tokio::test]
    async fn a_refused_release_body_is_journalled_without_its_values() {
        const WITNESS: &str = "D118+Witness/SecretMaterialDoNotPrint0123456=";
        let journal = Journal::default();
        // While a single subscriber is registered, `tracing` asks the thread that
        // reaches an event first whether anyone wants it: another test, with none,
        // would switch the event off for this one too. A second one lifts that.
        let _second = tracing::Dispatch::new(journal.clone());
        let _capture = tracing::subscriber::set_default(journal.clone());

        let status = release(
            State(state_with(None)),
            Extension(caller(Some(CLIENT_KEY))),
            Bytes::from(format!("\"{WITNESS}\"")),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let journal = journal.0.lock().unwrap().clone();
        assert!(journal.contains("release refused"), "{journal}");
        assert!(!journal.contains("SecretMaterial"), "{journal}");
        assert!(journal.contains("line 1"), "{journal}");
    }

    /// `--dev` admits a loopback identity with no WireGuard key at all. A
    /// release names a peer's slot; without a key there is no peer to name.
    #[tokio::test]
    async fn a_caller_without_a_wireguard_key_is_refused() {
        let handler = spy(Ok(()));
        let status = release(
            State(state_with(Some(Arc::clone(&handler)))),
            Extension(caller(None)),
            body(aether::key_negotiation::KEY_NEGOTIATION_VERSION),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            handler.seen.lock().unwrap().is_none(),
            "nothing must reach the state machine without a resolved peer"
        );
    }

    /// The three refusal classes are the only thing a peer learns, and none of
    /// them describes the slot.
    #[tokio::test]
    async fn every_refusal_class_maps_to_one_bounded_status() {
        for (refusal, expected) in [
            (PskReleaseRefusal::Protocol, StatusCode::BAD_REQUEST),
            (PskReleaseRefusal::Rejected, StatusCode::FORBIDDEN),
            (
                PskReleaseRefusal::Internal,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let status = release(
                State(state_with(Some(spy(Err(refusal))))),
                Extension(caller(Some(CLIENT_KEY))),
                body(aether::key_negotiation::KEY_NEGOTIATION_VERSION),
            )
            .await;
            assert_eq!(status, expected, "{refusal:?}");
        }
    }

    /// Unreadable body, wrong version and oversized body are all refused
    /// before the state machine is reached.
    #[tokio::test]
    async fn a_body_the_api_cannot_use_never_reaches_the_state_machine() {
        let handler = spy(Ok(()));
        let state = state_with(Some(Arc::clone(&handler)));

        assert_eq!(
            release(
                State(state.clone()),
                Extension(caller(Some(CLIENT_KEY))),
                Bytes::from_static(b"{"),
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            release(
                State(state.clone()),
                Extension(caller(Some(CLIENT_KEY))),
                body(4),
            )
            .await,
            StatusCode::BAD_REQUEST,
            "a v4 release must not be honoured by a v5 gateway"
        );
        assert_eq!(
            release(
                State(state),
                Extension(caller(Some(CLIENT_KEY))),
                Bytes::from(vec![b'x'; MAX_RELEASE_BODY_BYTES + 1]),
            )
            .await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert!(handler.seen.lock().unwrap().is_none());
    }

    /// A gateway with no `key_negotiation_port` holds no negotiated slot, so
    /// there is nothing to withdraw — and the answer stays the idempotent
    /// no-op every other unmatched release gets.
    #[tokio::test]
    async fn a_gateway_without_the_service_answers_the_same_no_op() {
        let status = release(
            State(state_with(None)),
            Extension(caller(Some(CLIENT_KEY))),
            body(aether::key_negotiation::KEY_NEGOTIATION_VERSION),
        )
        .await;

        assert_eq!(status, StatusCode::NO_CONTENT);
    }
}
