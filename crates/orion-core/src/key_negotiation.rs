//! Orion client for authenticated pre-WireGuard key negotiation.
//!
//! The certificate and CA are public profile material. The PKCS#8 private key
//! is supplied at connection time by the shell's protected identity store and
//! is never serialized by this module.

use std::{sync::Arc, time::Duration};

use aether::{
    key_negotiation::{
        authenticate_confirmation, authenticate_request, derive_negotiated_psk,
        static_psk_commitment, AuthenticatedKeyNegotiationRequest,
        AuthenticatedKeyNegotiationResponse, KeyNegotiationRequest, PqCertificate, ProtectionMode,
        TargetedGatewayPair, KEY_NEGOTIATION_NONCE_LEN, KEY_NEGOTIATION_VERSION,
        SERVER_CHALLENGE_LEN,
    },
    pq::{Kem, MlKem1024Kem},
    SecretString,
};
use aether_key_negotiation::{
    client_endpoint_on_socket, negotiate, request_challenge, ClientSession, Endpoint,
    PendingChallenge, PublicError, TlsIdentity, TransportError,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::ClientProfile;

/// Certificate chain and PKCS#8 key returned by a protected OS identity store.
pub struct ClientIdentity {
    pub certificate_chain: Vec<Vec<u8>>,
    pub private_key: Vec<u8>,
    /// JSON application certificate signed with ML-DSA-87.
    pub pq_certificate: Vec<u8>,
    /// Raw ML-DSA-87 key loaded from the protected store.
    pub pq_private_key: Vec<u8>,
}

/// Boundary implemented by the Orion shell for Windows Credential Manager,
/// DPAPI or an equivalent protected platform store.
#[async_trait]
pub trait IdentityProvider: Send + Sync {
    /// Applies any due local service selection before the identity is read.
    ///
    /// Test and external providers need no lifecycle store and keep the
    /// no-op default. The protected Orion store overrides it so an expired
    /// recovery can cross its activation boundary before a tunnel exists.
    async fn prepare_for_profile(&self, _profile: &ClientProfile) -> Result<()> {
        Ok(())
    }

    async fn load(&self, identity: &str) -> Result<ClientIdentity>;

    /// The gateway identity this client trusts at `now_unix`, when the
    /// provider keeps a trust state for the profile.
    ///
    /// **Only `Ok(None)` allows the pins of the enrolment settings**
    /// (`gateway_ca_der`, `gateway_pq_certificate`). `Some` is the whole truth:
    /// its TLS leaves are the only QUIC roots, and a state with no usable pair
    /// (revoked) or an `Err` refuses the connection. Neither is ever unioned
    /// with, or replaced by, the settings: they are never rewritten after
    /// enrolment, so they would bring a retired or revoked leaf back.
    ///
    /// Called by the connection path only, once `prepare_for_profile` has
    /// promoted what is due. The release is bounded to two seconds (§12.2)
    /// and never calls it.
    async fn gateway_trust(
        &self,
        _profile: &ClientProfile,
        _now_unix: u64,
    ) -> Result<Option<GatewayTrust>> {
        Ok(None)
    }

    /// Fingerprint of the client PQ leaf this provider would present in a
    /// negotiation started at `now_unix`, without moving anything.
    ///
    /// It applies the promotion rule of [`Self::prepare_for_profile`] on
    /// paper: a **committed** next identity whose `activation_at` has been
    /// reached is the one presented, a request still pending never is. Nothing
    /// is promoted and nothing is written, so the answer may be read while a
    /// tunnel is up. `Ok(None)` means the provider cannot tell, which turns the
    /// renewal on identity activation off for it.
    ///
    /// Called by the renewal poll only, through a cache refreshed at most once a
    /// minute. The release never calls it.
    async fn presented_client_pq_fingerprint(
        &self,
        _profile: &ClientProfile,
        _now_unix: u64,
    ) -> Result<Option<String>> {
        Ok(None)
    }
}

/// Longest clock drift between Orion and the operator workstation that
/// restarts the gateway on a new identity: the maximum of §4.5.
pub const GATEWAY_CLOCK_DRIFT_SECS: u64 = 30;

/// One gateway identity as a pair: the TLS leaf and the PQ leaf that are
/// served together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayPair {
    /// DER of the self-signed gateway TLS leaf.
    pub tls_der: Vec<u8>,
    pub pq_certificate: PqCertificate,
}

/// What a client may trust of the gateway at one instant, read from the
/// trust state after the due promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayTrust {
    /// The active pair first, then the next pair only once its transition is
    /// committed and `activation_at` has been reached. Empty when the state
    /// is revoked: nothing is trusted.
    ///
    /// A transition may replace the TLS leaf, the PQ leaf or both; the half
    /// it leaves alone is the active one, as the gateway serves it.
    pub pairs: Vec<GatewayPair>,
    /// Raw ML-DSA-87 `CA-PQ` keys a gateway PQ leaf may chain under at the
    /// instant of the reading: the one in force and, from its
    /// `ca_activation_at`, the next one.
    pub ca_pq_anchors: Vec<Vec<u8>>,
    /// `activation_at` of a committed transition, whether or not it has been
    /// reached. Bounds the clock tolerance of [`Self::clock_window_open`].
    pub transition_activation_at: Option<u64>,
}

impl GatewayTrust {
    /// Reads the trust of an already refreshed state.
    ///
    /// `state` must have gone through the promotion due at `now_unix`: this
    /// refuses a state that still holds an active identity whose retirement
    /// instant has passed, rather than trust a leaf the overlap has ended.
    pub fn from_state(
        state: &aether::certificates::state::GatewayCertificateState,
        now_unix: u64,
    ) -> Result<Self> {
        let ca_pq_anchors = state
            .acceptable_anchors(now_unix)
            .into_iter()
            .map(|anchor| anchor.as_bytes().to_vec())
            .collect();
        if state.revoked {
            return Ok(Self {
                pairs: Vec::new(),
                ca_pq_anchors,
                transition_activation_at: None,
            });
        }
        if state
            .retire_active_at
            .is_some_and(|retire_at| now_unix >= retire_at)
        {
            anyhow::bail!(
                "the gateway trust state was read before the promotion due at its retirement \
                 instant"
            );
        }
        let active = GatewayPair {
            tls_der: state.active_gateway_tls_certificate.as_bytes().to_vec(),
            pq_certificate: state.active_gateway_certificate.clone(),
        };
        let mut pairs = vec![active.clone()];
        if state.next_is_acceptable(now_unix) {
            let next = GatewayPair {
                tls_der: state
                    .next_gateway_tls_certificate
                    .as_ref()
                    .map_or_else(|| active.tls_der.clone(), |tls| tls.as_bytes().to_vec()),
                pq_certificate: state
                    .next_gateway_certificate
                    .clone()
                    .unwrap_or_else(|| active.pq_certificate.clone()),
            };
            if next != active {
                pairs.push(next);
            }
        }
        Ok(Self {
            pairs,
            ca_pq_anchors,
            transition_activation_at: state.next_gateway_identity_epoch.and(state.activation_at),
        })
    }

    /// The TLS leaves of every pair, each once: the QUIC roots.
    pub fn tls_roots(&self) -> Vec<Vec<u8>> {
        let mut roots: Vec<Vec<u8>> = Vec::with_capacity(self.pairs.len());
        for pair in &self.pairs {
            if !roots.contains(&pair.tls_der) {
                roots.push(pair.tls_der.clone());
            }
        }
        roots
    }

    /// Whether a refused TLS handshake may still be a clock skew rather than
    /// an unknown certificate: a transition is committed and `now_unix` is
    /// before `activation_at` plus the drift of §4.5.
    pub fn clock_window_open(&self, now_unix: u64) -> bool {
        self.transition_activation_at.is_some_and(|activation_at| {
            now_unix < activation_at.saturating_add(GATEWAY_CLOCK_DRIFT_SECS)
        })
    }
}

/// The trust state names no usable gateway identity: it is revoked. The
/// connection is refused and no retry can change that.
#[derive(Debug, thiserror::Error)]
#[error("the gateway identity is revoked: no gateway certificate is trusted")]
pub struct GatewayTrustRevoked;

/// Marker added to a failed attempt made while the gateway may have just
/// switched to its next identity and Orion's clock may still be behind.
///
/// A TLS refusal carrying it is retried instead of being terminal; see
/// `is_terminal_negotiation_error`.
#[derive(Debug, thiserror::Error)]
#[error(
    "gateway rotation due at {activation_at}: the certificate may be the next one, ahead of this \
     clock"
)]
pub struct GatewayRotationWindow {
    pub activation_at: u64,
}

/// What a request may target.
#[derive(Debug, Clone)]
enum Candidates {
    /// A trust state names the pairs: the TLS leaf of the connection says
    /// which of them is served.
    Pairs(Vec<GatewayPair>),
    /// The enrolment pin is the only candidate. Its TLS root is the pin
    /// itself, so the leaf the connection was authenticated with is the
    /// pair's by construction.
    EnrolmentPin(PqCertificate),
}

/// The gateway pair a request targets, with the TLS leaf it was observed on.
#[derive(Debug, Clone)]
struct Target {
    tls_leaf: Vec<u8>,
    pq_certificate: PqCertificate,
}

impl Target {
    fn fingerprint(&self) -> Result<String> {
        self.pq_certificate
            .fingerprint()
            .context("computing the targeted gateway certificate fingerprint")
    }
}

/// The gateway identities a negotiation may target, and the anchors their PQ
/// chains may end in.
///
/// Which pair a request names is decided once the connection that will carry
/// it is open, from the TLS leaf that connection was authenticated with
/// ([`Self::targets_for`]); the response is then judged against that pair and
/// no other.
#[derive(Debug, Clone)]
pub struct GatewayTargets {
    candidates: Candidates,
    ca_pq_anchors: Vec<Vec<u8>>,
    /// Fingerprint of the PQ leaf this profile last had committed, tried first
    /// when two pairs share the TLS leaf.
    preferred_pq_fingerprint: Option<String>,
    /// Key under which a verified commit is remembered. `None`: nothing is.
    memo_key: Option<String>,
}

impl GatewayTargets {
    /// The pairs of a trust state, `memo_key` naming the profile.
    ///
    /// An empty state (revoked) has nothing to target.
    pub fn from_trust(trust: &GatewayTrust, memo_key: &str) -> Result<Self> {
        if trust.pairs.is_empty() {
            return Err(GatewayTrustRevoked.into());
        }
        Ok(Self {
            candidates: Candidates::Pairs(trust.pairs.clone()),
            ca_pq_anchors: trust.ca_pq_anchors.clone(),
            preferred_pq_fingerprint: remembered_pq_fingerprint(memo_key),
            memo_key: Some(memo_key.to_owned()),
        })
    }

    /// The single pinned PQ leaf of an enrolment, with its `CA-PQ` anchor when
    /// the gateway carries a trust domain: one candidate, nothing remembered.
    pub fn enrolment_pin(pq_certificate: PqCertificate, ca_pq_public_key: Option<Vec<u8>>) -> Self {
        Self {
            candidates: Candidates::EnrolmentPin(pq_certificate),
            ca_pq_anchors: ca_pq_public_key.into_iter().collect(),
            preferred_pq_fingerprint: None,
            memo_key: None,
        }
    }

    /// The pairs a connection authenticated with `observed_tls_leaf` may
    /// target, in the order they are tried.
    ///
    /// One pair has that TLS leaf: it is the target. Two share it (a
    /// rotation of the PQ leaf alone): the one this profile last had
    /// committed comes first, else the next one. A leaf that no pair holds
    /// names nothing to target, and the attempt is refused.
    fn targets_for(&self, observed_tls_leaf: &[u8]) -> Result<Vec<Target>> {
        let pairs = match &self.candidates {
            Candidates::EnrolmentPin(pq_certificate) => {
                return Ok(vec![Target {
                    tls_leaf: observed_tls_leaf.to_vec(),
                    pq_certificate: pq_certificate.clone(),
                }])
            }
            Candidates::Pairs(pairs) => pairs,
        };
        let mut targets: Vec<Target> = pairs
            .iter()
            .filter(|pair| pair.tls_der == observed_tls_leaf)
            .map(|pair| Target {
                tls_leaf: pair.tls_der.clone(),
                pq_certificate: pair.pq_certificate.clone(),
            })
            .collect();
        anyhow::ensure!(
            !targets.is_empty(),
            "the gateway presented a TLS leaf that no authorised gateway pair holds"
        );
        if targets.len() > 1 {
            let mut remembered = None;
            if let Some(preferred) = self.preferred_pq_fingerprint.as_deref() {
                for (position, target) in targets.iter().enumerate() {
                    if target.fingerprint()? == preferred {
                        remembered = Some(position);
                        break;
                    }
                }
            }
            match remembered {
                Some(position) => {
                    let preferred = targets.remove(position);
                    targets.insert(0, preferred);
                }
                None => targets.reverse(),
            }
        }
        Ok(targets)
    }
}

/// The PQ leaf each profile last had committed, by profile. In the memory of
/// the process only: it orders two candidates and never widens what is
/// accepted, so losing it costs at most one refused request.
static ACCEPTED_PQ_BY_PROFILE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, String>>,
> = std::sync::LazyLock::new(Default::default);

fn remembered_pq_fingerprint(profile: &str) -> Option<String> {
    ACCEPTED_PQ_BY_PROFILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(profile)
        .cloned()
}

fn remember_pq_fingerprint(profile: &str, fingerprint: &str) {
    ACCEPTED_PQ_BY_PROFILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(profile.to_owned(), fingerprint.to_owned());
}

/// What the attempt pins of the gateway, resolved once.
pub(crate) struct GatewayPins {
    pub tls_roots: Vec<Vec<u8>>,
    pub targets: GatewayTargets,
    pub rotation_window: Option<GatewayRotationWindow>,
}

/// Chooses the pins: the trust state when the provider has one, the
/// enrolment settings only when it has none. `profile` names the profile for
/// the memory of the last committed PQ leaf.
pub(crate) fn resolve_gateway_pins(
    settings: &crate::KeyNegotiationSettings,
    trust: Option<GatewayTrust>,
    now_unix: u64,
    profile: &str,
) -> Result<GatewayPins> {
    if let Some(trust) = trust {
        return Ok(GatewayPins {
            tls_roots: trust.tls_roots(),
            targets: GatewayTargets::from_trust(&trust, profile)?,
            rotation_window: trust
                .transition_activation_at
                .filter(|_| trust.clock_window_open(now_unix))
                .map(|activation_at| GatewayRotationWindow { activation_at }),
        });
    }
    let gateway_ca = base64::engine::general_purpose::STANDARD
        .decode(settings.gateway_ca_der.trim())
        .context("decoding the gateway CA certificate")?;
    let pq_certificate: PqCertificate = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(settings.gateway_pq_certificate.trim())
            .context("decoding the gateway PQ certificate")?,
    )
    .context("parsing the gateway PQ certificate")?;
    // Absent for a gateway with no trust domain, and that is the whole of the
    // distinction: the pinned leaf is then self-signed, and there is no anchor
    // above it to hold.
    let ca_pq_public_key = match settings.trust.as_ref() {
        Some(trust) => Some(
            trust
                .ca_pq()
                .context("reading the CA-PQ anchor of the profile trust block")?
                .as_bytes()
                .to_vec(),
        ),
        None => None,
    };
    Ok(GatewayPins {
        tls_roots: vec![gateway_ca],
        targets: GatewayTargets::enrolment_pin(pq_certificate, ca_pq_public_key),
        rotation_window: None,
    })
}

/// Reads the identity from the machine's protected store.
///
/// The decoding lives here rather than in the store because it is the
/// protocol side that knows what shape each half must take: the store only
/// guarantees the bytes came back exactly as they were sealed.
#[async_trait]
impl IdentityProvider for crate::identity_store::ProtectedIdentityStore {
    async fn prepare_for_profile(&self, profile: &ClientProfile) -> Result<()> {
        let Some(settings) = profile.key_negotiation.as_ref() else {
            return Ok(());
        };
        crate::certificate_renewal::prepare_identity_for_connection(
            settings,
            self,
            unix_time_now()?,
        )
        .context("promoting a due key-negotiation identity before connecting")?;
        Ok(())
    }

    async fn gateway_trust(
        &self,
        profile: &ClientProfile,
        now_unix: u64,
    ) -> Result<Option<GatewayTrust>> {
        let Some(settings) = profile.key_negotiation.as_ref() else {
            return Ok(None);
        };
        crate::certificate_renewal::read_gateway_trust(settings, self, now_unix)
            .context("reading the gateway trust state")
    }

    async fn presented_client_pq_fingerprint(
        &self,
        profile: &ClientProfile,
        now_unix: u64,
    ) -> Result<Option<String>> {
        let Some(settings) = profile.key_negotiation.clone() else {
            return Ok(None);
        };
        // Synchronous store I/O, off the async runtime like `load`.
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            crate::certificate_renewal::presented_client_pq_fingerprint(&settings, &store, now_unix)
        })
        .await
        .context("reading the protected identity off the async thread")?
        .map(Some)
        .context("reading the client identity that would be presented")
    }

    async fn load(&self, identity: &str) -> Result<ClientIdentity> {
        // The store read is synchronous. Run it on the blocking pool: the release
        // attempt is bounded to two seconds (§12.2), and a synchronous read inside
        // this async fn could not be interrupted by that bound.
        let store = self.clone();
        let owned_identity = identity.to_owned();
        let bundle = tokio::task::spawn_blocking(move || store.load(&owned_identity))
            .await
            .context("reading the protected identity off the async thread")??;
        let decoder = base64::engine::general_purpose::STANDARD;
        Ok(ClientIdentity {
            certificate_chain: bundle
                .certificate_chain
                .iter()
                .map(|certificate| {
                    decoder
                        .decode(certificate.trim())
                        .context("decoding a client certificate of the protected identity")
                })
                .collect::<Result<Vec<_>>>()?,
            private_key: decoder
                .decode(bundle.private_key.expose().trim())
                .context("decoding the client private key of the protected identity")?,
            pq_certificate: decoder
                .decode(bundle.pq_certificate.trim())
                .context("decoding the client PQ certificate of the protected identity")?,
            pq_private_key: decoder
                .decode(bundle.pq_private_key.expose().trim())
                .context("decoding the client PQ private key of the protected identity")?,
        })
    }
}

/// Which way the negotiation socket goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiationRoute {
    /// First negotiation: before the tunnel, pinned off it (`net_pin`).
    OffTunnel,
    /// Renewal: through the tunnel already up, from the client VIP.
    InTunnel { local_vip: std::net::IpAddr },
}

/// Public connection settings and protected client identity material.
pub struct KeyNegotiationClient {
    /// Public UDP endpoint of the gateway key-negotiation service.
    pub remote: String,
    /// DNS identity authenticated by the gateway certificate.
    pub server_name: String,
    /// Client leaf certificate followed by any intermediate certificates.
    pub client_certificate_chain: Vec<Vec<u8>>,
    /// Client PKCS#8 key loaded from an OS-protected store.
    pub client_private_key: Vec<u8>,
    /// JSON ML-DSA-87 client certificate.
    pub client_pq_certificate: Vec<u8>,
    /// Raw ML-DSA-87 client private key.
    pub client_pq_private_key: Vec<u8>,
    /// DER of every gateway TLS leaf this attempt trusts: the QUIC roots.
    ///
    /// An empty list builds no endpoint.
    pub gateway_tls_roots: Vec<Vec<u8>>,
    /// The gateway PQ identities a request may target and the `CA-PQ` anchors
    /// they chain under. See [`GatewayTargets`].
    pub gateway_targets: GatewayTargets,
    /// Orion refuses any locally selected mode below this floor.
    pub minimum_mode: ProtectionMode,
    /// Which path the negotiation socket takes.
    pub route: NegotiationRoute,
}

impl std::fmt::Debug for KeyNegotiationClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyNegotiationClient")
            .field("remote", &self.remote)
            .field("server_name", &self.server_name)
            .field(
                "client_certificate_chain",
                &self.client_certificate_chain.len(),
            )
            .field("client_private_key", &"***")
            .field("client_pq_certificate", &self.client_pq_certificate.len())
            .field("client_pq_private_key", &"***")
            .field("gateway_tls_roots", &self.gateway_tls_roots.len())
            .field("gateway_targets", &self.gateway_targets)
            .field("minimum_mode", &self.minimum_mode)
            .field("route", &self.route)
            .finish()
    }
}

/// Prepared WireGuard slot and an uncommitted server transaction.
///
/// Dropping this value without calling [`Self::confirm`] closes the QUIC
/// stream. Helios then restores the peer's previous PSK slot.
pub struct NegotiatedKey {
    pub mode: ProtectionMode,
    pub psk: Option<SecretString>,
    pub confirmation_timeout: Duration,
    session: ClientSession,
    transaction_id: [u8; KEY_NEGOTIATION_NONCE_LEN],
    server_challenge: [u8; SERVER_CHALLENGE_LEN],
    client_pq_private_key: Zeroizing<Vec<u8>>,
    gateway_pq_public_key: String,
    /// Fingerprint of the PQ leaf this negotiation targeted and verified.
    accepted_pq_fingerprint: String,
    /// Fingerprint of the client PQ leaf this negotiation presented.
    presented_client_pq_fingerprint: String,
    /// Profile under which a verified commit is remembered, if any.
    memo_key: Option<String>,
    /// The candidate address this negotiation was carried by.
    selection: crate::endpoint_resolution::Selection,
}

impl NegotiatedKey {
    /// The gateway address this negotiation reached — a literal, chosen by
    /// the RFC 8305 race over a single resolution.
    ///
    /// When the WireGuard endpoint names the same host, this is the address
    /// the tunnel must use too: a second resolution could pick the other
    /// family, and the one that just answered is the one known to work.
    pub fn remote(&self) -> std::net::SocketAddr {
        self.selection.address
    }

    /// Which candidate won, and which ones were passed over and why.
    pub fn selection(&self) -> &crate::endpoint_resolution::Selection {
        &self.selection
    }

    /// Identifier the gateway records as this slot's owner.
    ///
    /// Needed later to release it: the gateway only accepts a release naming
    /// the transaction that currently owns the slot, so a delayed one cannot
    /// dismantle a tunnel a newer negotiation just built.
    pub fn transaction_id(&self) -> [u8; KEY_NEGOTIATION_NONCE_LEN] {
        self.transaction_id
    }

    /// Fingerprint of the client PQ leaf this negotiation presented, which the
    /// receipt of the PSK it installs records (D-37).
    pub fn presented_client_pq_fingerprint(&self) -> &str {
        &self.presented_client_pq_fingerprint
    }

    /// Commits only after the caller has seen a WireGuard handshake succeed
    /// with the PSK this negotiation just installed.
    ///
    /// The connection is closed on the way out. v4 handed back a liveness
    /// link whose closure released the PSK; that tied a tunnel's life to a
    /// control connection on a WAN path, so any blip over 35 seconds killed a
    /// healthy tunnel. Liveness is now read from the data plane, and the PSK
    /// is removed only by an explicit release, a replacement, a revocation or
    /// a deadline.
    pub async fn confirm(self) -> Result<()> {
        let transaction = hex_prefix(&self.transaction_id);
        let confirmation = authenticate_confirmation(
            self.server_challenge,
            self.transaction_id,
            self.client_pq_private_key.as_slice(),
        )
        .context("signing the key-negotiation confirmation with ML-DSA-87")?;
        tracing::info!(
            %transaction,
            "key negotiation: sending the confirmation over the QUIC session"
        );
        let started = std::time::Instant::now();
        // The session verifies the commit's signature before it hangs up.
        self.session
            .confirm(confirmation, &self.gateway_pq_public_key)
            .await
            .with_context(|| {
                // This is where a session that was fine at negotiation time dies:
                // the WireGuard interface has come up in between, and the route to
                // the gateway is no longer the one this connection was opened on.
                // Saying how long we waited separates a refusal from a silence.
                format!(
                    "confirming the key-negotiation transaction {transaction} \
                 (no answer after {} ms — the QUIC session opened before the \
                 tunnel came up may no longer be routable)",
                    started.elapsed().as_millis()
                )
            })?;
        // Only a commit that verified gets here: the leaf it was signed with
        // is then the one this profile tries first next time.
        if let Some(memo_key) = self.memo_key.as_deref() {
            remember_pq_fingerprint(memo_key, &self.accepted_pq_fingerprint);
        }
        tracing::info!(
            %transaction,
            elapsed_ms = started.elapsed().as_millis(),
            "key negotiation: gateway committed the slot"
        );
        Ok(())
    }
}

/// Negotiates exactly the mode selected by Orion.
///
/// The response is bound to the transaction, both nonces and both WireGuard
/// identities. A server response selecting a different mode is rejected.
pub async fn prepare(
    client: KeyNegotiationClient,
    mode: ProtectionMode,
    client_wg_public_key: &str,
    expected_gateway_wg_public_key: &str,
    static_psk: Option<&str>,
) -> Result<NegotiatedKey> {
    if !mode.satisfies(client.minimum_mode) {
        anyhow::bail!("selected mode is below the profile security floor");
    }
    // One resolution for this attempt, into the RFC 8305 order. A literal
    // endpoint is its own single candidate and asks no resolver.
    let candidates = crate::endpoint_resolution::resolve_candidates(&client.remote)
        .await
        .with_context(|| format!("resolving key-negotiation endpoint {}", client.remote))?;
    prepare_at(
        client,
        &candidates,
        mode,
        client_wg_public_key,
        expected_gateway_wg_public_key,
        static_psk,
    )
    .await
}

/// [`prepare`], towards addresses its caller has resolved.
async fn prepare_at(
    client: KeyNegotiationClient,
    candidates: &[std::net::SocketAddr],
    mode: ProtectionMode,
    client_wg_public_key: &str,
    expected_gateway_wg_public_key: &str,
    static_psk: Option<&str>,
) -> Result<NegotiatedKey> {
    if !mode.satisfies(client.minimum_mode) {
        anyhow::bail!("selected mode is below the profile security floor");
    }
    let mut client = client;
    // Moved out, not cloned: the private key then lives in `identity` alone.
    let identity = TlsIdentity {
        certificate_chain: std::mem::take(&mut client.client_certificate_chain),
        private_key: std::mem::take(&mut client.client_private_key),
    };
    aether::wg::validate_key(client_wg_public_key)
        .context("invalid client WireGuard public key")?;
    aether::wg::validate_key(expected_gateway_wg_public_key)
        .context("invalid gateway WireGuard public key")?;

    // Each connection is opened, and its challenge taken, by `open_challenge`
    // (see there for why the candidates race no further). One request per
    // connection: a gateway answers `rejected` and closes after every refusal,
    // so a second target needs a second connection, and a second challenge.
    //
    // Budget: a pair is asked at most once per attempt, so an attempt costs at
    // most 2 requests and a sequence of 3 attempts (separated by the retry
    // delay) at most 6. That is a count per sequence, not a rate: race losers
    // may open further connections, and a new sequence may follow within the
    // minute. Refusals are deliberately not carried across attempts:
    // the gateway may restart on another slot between two of them, and the
    // pair it refused would then be the one to ask. The rate is the gateway's
    // to enforce (spec §4.5), per identity and per source address; race losers
    // that complete mTLS are charged to both budgets.
    let mut refused: Vec<String> = Vec::new();
    let exchange = loop {
        let won = open_challenge(
            candidates,
            &identity,
            &client,
            expected_gateway_wg_public_key,
        )
        .await?;
        let selection = crate::endpoint_resolution::Selection::new(&client.remote, &won);
        let remote = won.address;
        let (endpoint, pending) = won.value;
        // Read on the connection that will carry the request, never on
        // another candidate of the race: it is what says which pair the
        // gateway serves.
        let observed_tls_leaf = pending
            .gateway_tls_leaf()
            .context("reading the TLS leaf the gateway presented")?;
        let mut untried = Vec::new();
        for target in client.gateway_targets.targets_for(&observed_tls_leaf)? {
            if !refused.contains(&target.fingerprint()?) {
                untried.push(target);
            }
        }
        anyhow::ensure!(
            !untried.is_empty(),
            "the gateway refused every pair its TLS leaf can be paired with"
        );
        let target = untried.remove(0);
        let target_fingerprint = target.fingerprint()?;
        tracing::info!(
            target_pq_fingerprint = %target_fingerprint,
            alternatives = untried.len(),
            "key negotiation: targeting the gateway pair of the TLS leaf served"
        );
        match send_request(
            &client,
            mode,
            client_wg_public_key,
            expected_gateway_wg_public_key,
            static_psk,
            endpoint,
            pending,
            remote,
            &target,
        )
        .await
        {
            Ok(sent) => {
                break Exchange {
                    sent,
                    selection,
                    target,
                    observed_tls_leaf,
                }
            }
            // Only the gateway's uniform refusal moves the target, and at once:
            // a request naming a leaf the gateway does not serve installs
            // nothing, so there is no rest to wait out. A timeout or a
            // transport error says nothing about which leaf is served, and
            // takes the retry path of the caller instead.
            Err(error) if !untried.is_empty() && is_gateway_refusal(&error) => {
                tracing::warn!(
                    target_pq_fingerprint = %target_fingerprint,
                    "key negotiation: the gateway refused this pair, targeting the other one \
                     that shares the TLS leaf"
                );
                refused.push(target_fingerprint);
            }
            Err(error) => return Err(error),
        }
    };
    let Exchange {
        sent:
            Sent {
                request,
                response: authenticated_response,
                session,
                kem_secret,
                transaction_id,
            },
        selection,
        target,
        observed_tls_leaf,
    } = exchange;
    let server_challenge = request.server_challenge;
    let anchors: Vec<&[u8]> = client
        .gateway_targets
        .ca_pq_anchors
        .iter()
        .map(Vec::as_slice)
        .collect();
    authenticated_response
        .verify(
            &request,
            &TargetedGatewayPair {
                tls_leaf_der: &target.tls_leaf,
                pq_certificate: &target.pq_certificate,
                ca_pq_anchors: &anchors,
            },
            &observed_tls_leaf,
            &client.server_name,
            expected_gateway_wg_public_key,
            unix_time_now()?,
        )
        .context("rejecting an invalid PQ-authenticated key-negotiation response")?;
    let response = authenticated_response.response;

    let psk = match mode {
        ProtectionMode::StaticPsk => Some(SecretString::new(
            static_psk
                .context("static PSK disappeared during negotiation")?
                .to_string(),
        )),
        ProtectionMode::MlKem => {
            let secret_key = kem_secret.context("ML-KEM secret key is unavailable")?;
            let ciphertext = response
                .kem_ciphertext
                .as_deref()
                .context("ML-KEM response has no ciphertext")?;
            let shared_secret = MlKem1024Kem::decapsulate(&secret_key, ciphertext)
                .context("decapsulating the ML-KEM-1024 ciphertext")?;
            // §9.2: the private key is erased right after decapsulation,
            // before the PSK is derived. Held to the end of this arm, it
            // outlived the derivation (AUD-08 D-50). Dropping it frees the
            // aws-lc key, which cleanses its memory.
            drop(secret_key);
            let derived = derive_negotiated_psk(&shared_secret, &request, &response)
                .context("deriving the WireGuard PSK")?;
            Some(SecretString::new(
                base64::engine::general_purpose::STANDARD.encode(derived.as_slice()),
            ))
        }
    };

    Ok(NegotiatedKey {
        server_challenge,
        mode,
        psk,
        confirmation_timeout: Duration::from_secs(response.confirmation_timeout_secs.into()),
        session,
        transaction_id,
        client_pq_private_key: Zeroizing::new(client.client_pq_private_key),
        gateway_pq_public_key: target.pq_certificate.ml_dsa_87_public_key.clone(),
        accepted_pq_fingerprint: target.fingerprint()?,
        presented_client_pq_fingerprint: pq_leaf_fingerprint(&client.client_pq_certificate)?,
        memo_key: client.gateway_targets.memo_key.clone(),
        selection,
    })
}

/// Fingerprint of a client PQ leaf given as the JSON the protected store keeps.
pub(crate) fn pq_leaf_fingerprint(raw: &[u8]) -> Result<String> {
    let leaf: PqCertificate =
        serde_json::from_slice(raw).context("decoding the client PQ certificate")?;
    leaf.fingerprint()
        .context("fingerprinting the client PQ certificate")
}

/// A gateway that answered a request, and what it was answered with.
struct Exchange {
    sent: Sent,
    selection: crate::endpoint_resolution::Selection,
    target: Target,
    observed_tls_leaf: Vec<u8>,
}

/// The answer to one request, not yet verified.
struct Sent {
    request: KeyNegotiationRequest,
    response: AuthenticatedKeyNegotiationResponse,
    session: ClientSession,
    kem_secret: Option<<MlKem1024Kem as Kem>::SecretKey>,
    transaction_id: [u8; KEY_NEGOTIATION_NONCE_LEN],
}

/// Whether the gateway refused the request with its uniform `rejected`.
///
/// Read off the typed transport error, never off its text. A `protocol` or
/// `internal` public error, a timeout and a closed connection are not it.
fn is_gateway_refusal(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<TransportError>(),
            Some(TransportError::Rejected(PublicError::Rejected))
        )
    })
}

/// Opens a connection to the first candidate address that answers, and takes
/// its challenge.
///
/// The candidates race up to the challenge, and no further.
///
/// That boundary is the cancellation guarantee. Up to the challenge, the
/// gateway holds nothing for this client but the connection itself — the
/// challenge lives in that connection's task and dies with it — so a
/// losing attempt dropped mid-flight leaves no transaction behind: quinn
/// closes a connection whose last handle is dropped (`CONNECTION_CLOSE`,
/// code 0), and the socket goes with its endpoint. The signed request,
/// which is what reserves a slot on the gateway, is only ever sent on the
/// winning connection, after the race is over.
async fn open_challenge(
    candidates: &[std::net::SocketAddr],
    identity: &TlsIdentity,
    client: &KeyNegotiationClient,
    expected_gateway_wg_public_key: &str,
) -> Result<crate::endpoint_resolution::Won<(Endpoint, PendingChallenge)>> {
    let route = client.route;
    let gateway_tls_roots = &client.gateway_tls_roots;
    let server_name = client.server_name.as_str();
    crate::endpoint_resolution::race(
        candidates,
        crate::endpoint_resolution::CONNECTION_ATTEMPT_DELAY,
        move |remote| async move {
            // Pinned off the tunnel before anything is sent. This session
            // opens before the WireGuard interface exists and has to outlive
            // it coming up; a socket left on the wildcard address changes
            // egress interface at that moment, and the gateway sees a QUIC
            // migration mid-transaction. One socket per candidate, of the
            // candidate's family. See `crate::net_pin`.
            let socket = match route {
                NegotiationRoute::OffTunnel => {
                    crate::net_pin::negotiation_socket(remote, crate::net_pin::TUNNEL_IFNAME)
                }
                // A renewal rides the tunnel it renews: bound to the VIP, not
                // pinned off the interface.
                NegotiationRoute::InTunnel { local_vip } => {
                    crate::net_pin::tunnel_socket(local_vip)
                }
            }
            .context("opening the key-negotiation socket")?;
            let endpoint = client_endpoint_on_socket(socket, identity, gateway_tls_roots.clone())
                .context("building the authenticated key-negotiation client")?;
            // The challenge comes first, and the request cannot exist without
            // it: it is signed into the transcript and mixed into the HKDF
            // salt. Asking for it also checks, for free and before any
            // ML-DSA-87 work, that the gateway answering is the one this
            // profile pins.
            let pending = request_challenge(
                &endpoint,
                remote,
                server_name,
                expected_gateway_wg_public_key,
            )
            .await
            .with_context(|| {
                format!(
                    "obtaining a key-negotiation challenge from {remote} \
                     (server name {server_name})"
                )
            })?;
            Ok((endpoint, pending))
        },
    )
    .await
    .map_err(|failed| failed.into_error(&client.remote))
}

/// Signs a request naming `target` and sends it on the connection that issued
/// `pending`.
#[expect(
    clippy::too_many_arguments,
    reason = "one request is built from the client, the mode, both WireGuard keys, the PSK, \
              the connection and the target; bundling them would only rename the list"
)]
async fn send_request(
    client: &KeyNegotiationClient,
    mode: ProtectionMode,
    client_wg_public_key: &str,
    expected_gateway_wg_public_key: &str,
    static_psk: Option<&str>,
    endpoint: Endpoint,
    pending: PendingChallenge,
    remote: std::net::SocketAddr,
    target: &Target,
) -> Result<Sent> {
    let server_challenge = pending.server_challenge();
    let transaction_id = random_identifier()?;
    let client_nonce = random_identifier()?;
    let mut kem_secret = None;
    let (kem_public_key, commitment) = match mode {
        ProtectionMode::StaticPsk => {
            let psk = static_psk.context("static mode requires a profile PSK")?;
            // Bound to this transaction, so two sessions with the same PSK
            // present two different values and an observer of the public port
            // has nothing to correlate.
            (
                None,
                Some(static_psk_commitment(
                    psk,
                    &transaction_id,
                    &client_nonce,
                    &server_challenge,
                    client_wg_public_key,
                    expected_gateway_wg_public_key,
                )?),
            )
        }
        ProtectionMode::MlKem => {
            let (secret, public) =
                MlKem1024Kem::generate().context("generating an ML-KEM-1024 keypair")?;
            kem_secret = Some(secret);
            (Some(public), None)
        }
    };
    let request = KeyNegotiationRequest {
        protocol_version: KEY_NEGOTIATION_VERSION,
        server_challenge,
        transaction_id,
        mode,
        client_wg_public_key: client_wg_public_key.to_string(),
        // Names the gateway this request is for. Signed, and checked there
        // before any slot moves: without it an authentic request could be
        // replayed against another gateway sharing the operator CA.
        gateway_wg_public_key: expected_gateway_wg_public_key.to_string(),
        server_name: client.server_name.clone(),
        // The PQ leaf of the pair whose TLS leaf this connection presented.
        gateway_certificate_fingerprint: target.fingerprint()?,
        client_nonce,
        // A secondary control since v5: it discards a delayed request before
        // any cryptography and names a drifting clock. The challenge above is
        // what makes replay impossible.
        timestamp_unix: unix_time_now()?,
        kem_public_key,
        static_psk_commitment: commitment,
    };
    let client_pq_certificate: PqCertificate =
        serde_json::from_slice(&client.client_pq_certificate)
            .context("decoding the client PQ certificate")?;
    let authenticated_request: AuthenticatedKeyNegotiationRequest = authenticate_request(
        request,
        client_pq_certificate,
        &client.client_pq_private_key,
    )
    .context("signing the key-negotiation request with ML-DSA-87")?;
    // Everything needed to tell a routing problem from a refusal: where we
    // dial, under which name the certificate is checked, and what the request
    // weighs — the PQ material is what makes these datagrams large.
    tracing::info!(
        endpoint = %client.remote,
        resolved = %remote,
        server_name = %client.server_name,
        ?mode,
        floor = ?client.minimum_mode,
        transaction = %hex_prefix(&transaction_id),
        request_bytes = serde_json::to_vec(&authenticated_request)
            .map(|raw| raw.len())
            .unwrap_or_default(),
        "key negotiation: dialing the gateway"
    );
    let started = std::time::Instant::now();
    let (response, session) = negotiate(&endpoint, pending, &authenticated_request)
        .await
        .with_context(|| {
            format!(
                "performing key negotiation with {remote} (server name {}, after {} ms)",
                client.server_name,
                started.elapsed().as_millis()
            )
        })?;
    tracing::info!(
        elapsed_ms = started.elapsed().as_millis(),
        selected_mode = ?response.response.selected_mode,
        confirmation_timeout_s = response.response.confirmation_timeout_secs,
        "key negotiation: gateway answered"
    );
    Ok(Sent {
        request: authenticated_request.request,
        response,
        session,
        kem_secret,
        transaction_id,
    })
}

/// Loads the protected identity and prepares the profile's selected mode.
pub async fn prepare_for_profile(
    profile: &ClientProfile,
    identities: &dyn IdentityProvider,
) -> Result<NegotiatedKey> {
    let settings = profile
        .key_negotiation
        .as_ref()
        .context("profile has no key-negotiation settings")?;
    prepare_for_profile_via(
        profile,
        identities,
        settings.endpoint.clone(),
        NegotiationRoute::OffTunnel,
        None,
    )
    .await
}

/// [`prepare_for_profile`], towards addresses already resolved.
///
/// A connection resolves its gateway before it holds the profile's traffic:
/// in a full tunnel, no name resolves any more once it does.
pub(crate) async fn prepare_for_profile_at(
    profile: &ClientProfile,
    identities: &dyn IdentityProvider,
    candidates: &[std::net::SocketAddr],
) -> Result<NegotiatedKey> {
    let settings = profile
        .key_negotiation
        .as_ref()
        .context("profile has no key-negotiation settings")?;
    prepare_for_profile_via(
        profile,
        identities,
        settings.endpoint.clone(),
        NegotiationRoute::OffTunnel,
        Some(candidates),
    )
    .await
}

/// Prepares an in-tunnel renewal of the PSK in place (design 2026-10-09).
///
/// Same transaction, same pins, same `server_name`; only the path changes.
/// Never falls back to the public endpoint.
pub async fn prepare_renewal_for_profile(
    profile: &ClientProfile,
    identities: &dyn IdentityProvider,
) -> Result<NegotiatedKey> {
    let route = renewal_route(profile)?;
    prepare_for_profile_via(
        profile,
        identities,
        route.remote.to_string(),
        NegotiationRoute::InTunnel {
            local_vip: route.local_vip,
        },
        None,
    )
    .await
}

pub(crate) struct RenewalRoute {
    pub remote: std::net::SocketAddr,
    pub local_vip: std::net::IpAddr,
}

/// The gateway address inside the tunnel, on the negotiation port, and the
/// VIP of the same family to send from.
pub(crate) fn renewal_route(profile: &ClientProfile) -> Result<RenewalRoute> {
    let url = profile.heliosd_url.as_deref().context(
        "no internal Helios URL in the profile: an in-tunnel renewal has no gateway address",
    )?;
    let gateway = tunnel_routed_address(url, &profile.allowed_ips)?;
    let address: std::net::IpAddr = match gateway.host() {
        Some(url::Host::Ipv4(address)) => address.into(),
        Some(url::Host::Ipv6(address)) => address.into(),
        _ => anyhow::bail!("the renewal is only sent to a literal gateway address"),
    };
    let settings = profile
        .key_negotiation
        .as_ref()
        .context("profile has no key-negotiation settings")?;
    let port = crate::endpoint_resolution::port_of(&settings.endpoint)
        .context("the key-negotiation endpoint names no port")?;
    let declared = match address {
        std::net::IpAddr::V4(_) => profile.address.as_deref(),
        std::net::IpAddr::V6(_) => profile.address_v6.as_deref(),
    };
    let local_vip = declared
        .and_then(|vip| {
            vip.trim()
                .split('/')
                .next()?
                .parse::<std::net::IpAddr>()
                .ok()
        })
        .filter(|vip| vip.is_ipv4() == address.is_ipv4())
        .context("the profile declares no VIP of the gateway address family")?;
    Ok(RenewalRoute {
        remote: std::net::SocketAddr::new(address, port),
        local_vip,
    })
}

async fn prepare_for_profile_via(
    profile: &ClientProfile,
    identities: &dyn IdentityProvider,
    remote: String,
    route: NegotiationRoute,
    candidates: Option<&[std::net::SocketAddr]>,
) -> Result<NegotiatedKey> {
    let settings = profile
        .key_negotiation
        .as_ref()
        .context("profile has no key-negotiation settings")?;
    let client_wg_public_key = profile
        .public_key()
        .context("deriving the client WireGuard public key")?;
    tracing::info!(
        identity = %settings.identity,
        endpoint = %settings.endpoint,
        mode = ?settings.mode,
        floor = ?settings.minimum_mode,
        "key negotiation: loading the protected identity"
    );
    identities.prepare_for_profile(profile).await?;
    // Read after the promotion above and at one instant: the roots, the pinned
    // PQ leaf and the retry window all come from the same reading, and an
    // error here refuses the attempt instead of reaching for the settings.
    let now_unix = unix_time_now()?;
    let trust = identities
        .gateway_trust(profile, now_unix)
        .await
        .context("reading the gateway trust state")?;
    let pins = resolve_gateway_pins(settings, trust, now_unix, &profile.name)?;
    let identity = identities.load(&settings.identity).await.with_context(|| {
        format!(
            "loading key-negotiation identity {} from the machine's protected store",
            settings.identity
        )
    })?;
    let rotation_window = pins.rotation_window;
    let client = KeyNegotiationClient {
        remote,
        server_name: settings.server_name.clone(),
        client_certificate_chain: identity.certificate_chain,
        client_private_key: identity.private_key,
        client_pq_certificate: identity.pq_certificate,
        client_pq_private_key: identity.pq_private_key,
        gateway_tls_roots: pins.tls_roots,
        gateway_targets: pins.targets,
        minimum_mode: settings.minimum_mode,
        route,
    };
    let static_psk = profile
        .preshared_key
        .as_ref()
        .map(aether::SecretString::expose);
    let gateway_wg = &profile.peer_public_key;
    let prepared = match candidates {
        Some(candidates) => {
            prepare_at(
                client,
                candidates,
                settings.mode,
                &client_wg_public_key,
                gateway_wg,
                static_psk,
            )
            .await
        }
        None => {
            prepare(
                client,
                settings.mode,
                &client_wg_public_key,
                gateway_wg,
                static_psk,
            )
            .await
        }
    };
    // A refusal inside the clock window is flagged so the retry loop does not
    // treat an unknown certificate as final while the gateway may have
    // switched ahead of this clock.
    prepared.map_err(|error| match rotation_window {
        Some(window) => error.context(window),
        None => error,
    })
}

/// First bytes of an identifier, for correlating with the gateway's logs.
///
/// A prefix rather than the whole value: it is long enough to pair two lines
/// in the same session, and short enough to be read out loud.
fn hex_prefix(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unix_time_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock predates the Unix epoch")?
        .as_secs())
}

fn random_identifier() -> Result<[u8; KEY_NEGOTIATION_NONCE_LEN]> {
    let mut value = [0u8; KEY_NEGOTIATION_NONCE_LEN];
    aether::random::fill_public(&mut value)
        .map_err(|error| anyhow::anyhow!("the approved DRBG refused: {error}"))?;
    // A shape check, not a generator check: the DRBG above is what makes the
    // value unpredictable, and an all-zero identifier is refused on receipt.
    if value.iter().all(|byte| *byte == 0) {
        return Err(anyhow::anyhow!("the DRBG returned an invalid identifier"));
    }
    Ok(value)
}

/// Longest Orion spends on a release attempt, from the identity load to the
/// answer of the gateway.
///
/// The bound holds even against a step that never yields: the preparation runs
/// in its own blocking task, which the caller stops waiting for. The
/// disconnection continues regardless. The release is
/// a courtesy: it lets the gateway zeroise the secret now instead of at the
/// 300-second reclamation, and refusing to disconnect because a courtesy did
/// not land would be worse than the courtesy. It also cannot be waited on
/// honestly — clearing the PSK can make the response untransportable on the
/// very WireGuard session that carried the request.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Tells the gateway to drop the PSK a committed negotiation installed.
///
/// Sent **inside the tunnel**, on the internal API, before the adapter comes
/// down. The public negotiation port exists because a key has to be agreed
/// before WireGuard is up; a disconnection is the opposite case, and reopening
/// that port to announce one re-authenticated by mTLS, challenge and ML-DSA a
/// machine already holding an encrypted, mutually authenticated channel to the
/// gateway (spec §7.5).
///
/// The attempt as a whole is bounded by [`RELEASE_TIMEOUT`]: the two seconds
/// cover the identity load, the signature and the request together. Expiry
/// is an error like any other, so the caller disconnects on time.
///
/// Only the caller's own future posts, so nothing is sent once this function
/// has returned or has been cancelled: an abandoned preparation can still run
/// to its end, but holds no way to send what it signed.
///
/// There is no fallback: if `heliosd_url` is absent, does not name an address
/// the tunnel routes, or the attempt fails, Orion unmounts and lets the
/// gateway's data-plane reclamation do the rest. Falling back to the public
/// port would reintroduce exactly the second listener this removed.
pub async fn release_for_profile(
    profile: &ClientProfile,
    identities: Arc<dyn IdentityProvider>,
    installed_transaction_id: [u8; KEY_NEGOTIATION_NONCE_LEN],
) -> Result<()> {
    tokio::time::timeout(
        RELEASE_TIMEOUT,
        attempt_release(profile, identities, installed_transaction_id),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!("the PSK release attempt exceeded its two-second bound and was abandoned")
    })?
}

/// One release attempt, without its time bound: [`release_for_profile`] wraps it.
async fn attempt_release(
    profile: &ClientProfile,
    identities: Arc<dyn IdentityProvider>,
    installed_transaction_id: [u8; KEY_NEGOTIATION_NONCE_LEN],
) -> Result<()> {
    let profile = profile.duplicate();
    let runtime = tokio::runtime::Handle::current();
    // Dropped with this future: the preparation then stops at its next await.
    let (_waiting, abandoned) = tokio::sync::oneshot::channel::<()>();
    // The blocking pool, not a plain task: a step that never yields on a worker
    // thread could hold up the very timer that bounds it.
    let prepared = tokio::task::spawn_blocking(move || {
        runtime.block_on(async {
            tokio::select! {
                // Abandonment first: a preparation that starts after its caller
                // gave up must not read the identity.
                biased;
                _ = abandoned => Err(anyhow::anyhow!("the PSK release attempt was abandoned")),
                prepared = prepare_release(&profile, identities.as_ref(), installed_transaction_id) => prepared,
            }
        })
    })
    .await
    .context("preparing the PSK release")??;

    post_release(&prepared.http, prepared.target, &prepared.release).await?;
    tracing::info!(
        transaction = %hex_prefix(&installed_transaction_id),
        "key negotiation: the gateway acknowledged the release request"
    );
    Ok(())
}

/// A signed release and what is needed to post it.
struct PreparedRelease {
    http: reqwest::Client,
    target: reqwest::Url,
    release: aether::key_negotiation::AuthenticatedPskRelease,
}

/// Everything a release needs short of sending it.
async fn prepare_release(
    profile: &ClientProfile,
    identities: &dyn IdentityProvider,
    installed_transaction_id: [u8; KEY_NEGOTIATION_NONCE_LEN],
) -> Result<PreparedRelease> {
    let settings = profile
        .key_negotiation
        .as_ref()
        .context("profile has no key-negotiation settings")?;
    let url = profile
        .heliosd_url
        .as_deref()
        .context("profile carries no internal Helios URL to send the release to")?;
    // Resolved before anything is signed: the address must be a literal the
    // tunnel routes. A hostname would mean a DNS lookup, and Orion's DNS is
    // not tunnelled — the query would leave in clear, and the answer could
    // point the release anywhere.
    let target = tunnel_routed_address(url, &profile.allowed_ips)?;
    let client_wg_public_key = profile
        .public_key()
        .context("deriving the client WireGuard public key")?;
    let identity = identities.load(&settings.identity).await.with_context(|| {
        format!(
            "loading key-negotiation identity {} to release the PSK",
            settings.identity
        )
    })?;
    let client_pq_certificate: PqCertificate = serde_json::from_slice(&identity.pq_certificate)
        .context("decoding the client PQ certificate")?;

    let release = aether::key_negotiation::authenticate_release(
        aether::key_negotiation::PskRelease {
            protocol_version: KEY_NEGOTIATION_VERSION,
            installed_transaction_id,
            client_wg_public_key,
            gateway_wg_public_key: profile.peer_public_key.clone(),
        },
        client_pq_certificate,
        &identity.pq_private_key,
    )
    .context("signing the PSK release")?;

    Ok(PreparedRelease {
        http: release_client()?,
        target,
        release,
    })
}

/// The HTTP client a release is posted with.
fn release_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(RELEASE_TIMEOUT)
        // Two defaults that would undo the address check that just ran. An
        // environment proxy sends the request to a host the profile never
        // named, in clear on the physical interface; a redirect lets whoever
        // answered choose the next hop, which turns a validated destination
        // into a suggestion. Neither has any use here — the target is one
        // fixed address inside the tunnel.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building the release HTTP client")
}

/// Posts the signed release to an address [`tunnel_routed_address`] approved.
///
/// Separate from the signing above so the transport can be exercised on its
/// own: what the client and this function refuse is not visible in the URL, and
/// each refusal answers a way the request could still leave the tunnel or come
/// back wrong.
async fn post_release(
    http: &reqwest::Client,
    target: reqwest::Url,
    release: &aether::key_negotiation::AuthenticatedPskRelease,
) -> Result<()> {
    let response = http
        .post(target)
        .json(release)
        .send()
        .await
        .context("sending the signed PSK release inside the tunnel")?;
    // Exactly `204`, not any 2xx. The endpoint has one success shape, and the
    // gateway also serves an embedded single-page app from the same origin: a
    // request that missed the handler falls through to that static handler,
    // which answers `200` with HTML. Treating it as success would report a
    // release the state machine never saw — and a redirect refused above
    // surfaces here as its own `3xx` rather than as a followed hop.
    if response.status() != reqwest::StatusCode::NO_CONTENT {
        anyhow::bail!(
            "the gateway did not accept the PSK release (HTTP {})",
            response.status().as_u16()
        );
    }
    Ok(())
}

/// Builds the release URL, refusing anything the tunnel would not carry.
///
/// Parsed by the **same** URL implementation the HTTP client uses, and that is
/// the point. Hand-splitting the string validated a destination the client
/// never contacted: `http://100.64.0.1:8080@evil.example` reads as an address
/// followed by a port to a naive parser, while every RFC 3986 parser reads
/// `100.64.0.1:8080` as userinfo and `evil.example` as the host. Any check
/// that does not run on the parse the request is built from is decoration.
///
/// Four conditions, all before a signature is produced:
///
/// - no userinfo, no path, no query, no fragment — a release goes to one fixed
///   endpoint, so every one of these is either an attempt to move the target
///   or a profile that is not describing this API;
/// - the host is an **IP literal**, never a name: Orion's DNS is not
///   tunnelled, so resolving one would leak the query in clear and let the
///   answer point the release anywhere;
/// - that address falls inside the profile's `AllowedIPs`, which is
///   WireGuard's cryptographic routing table. Outside it, the request leaves
///   through the physical interface, in clear, to whoever holds the address;
/// - `http` or `https`, nothing else.
fn tunnel_routed_address(heliosd_url: &str, allowed_ips: &str) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(heliosd_url).context("internal Helios URL is unreadable")?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!("internal Helios URL must use http:// or https://");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!(
            "internal Helios URL must not carry userinfo — the host it names is not \
             the host that would be contacted"
        );
    }
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("internal Helios URL must be a bare origin: no path, query or fragment");
    }
    let address = match url.host() {
        Some(url::Host::Ipv4(address)) => std::net::IpAddr::V4(address),
        Some(url::Host::Ipv6(address)) => std::net::IpAddr::V6(address),
        _ => {
            anyhow::bail!("the release is only sent to a literal gateway address, never to a name")
        }
    };
    if !allowed_ips
        .split(',')
        .filter_map(|entry| parse_prefix(entry.trim()))
        .any(|(network, prefix)| prefix_contains(network, prefix, address))
    {
        anyhow::bail!(
            "the internal Helios address {address} is outside the tunnel's AllowedIPs — \
             the release would leave in clear"
        );
    }
    url.set_path("/api/key-negotiation/release");
    Ok(url)
}

fn parse_prefix(entry: &str) -> Option<(std::net::IpAddr, u32)> {
    let (address, prefix) = entry.split_once('/')?;
    let address: std::net::IpAddr = address.trim().parse().ok()?;
    let prefix: u32 = prefix.trim().parse().ok()?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    (prefix <= width).then_some((address, prefix))
}

fn prefix_contains(network: std::net::IpAddr, prefix: u32, address: std::net::IpAddr) -> bool {
    match (network, address) {
        (std::net::IpAddr::V4(network), std::net::IpAddr::V4(address)) => {
            let Some(mask) = shift_mask::<u32>(prefix) else {
                return false;
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (std::net::IpAddr::V6(network), std::net::IpAddr::V6(address)) => {
            let Some(mask) = shift_mask::<u128>(prefix) else {
                return false;
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// `!0 << (width - prefix)`, with `/0` handled rather than shifted.
///
/// Shifting an integer by its own width is undefined in C and a panic in
/// debug Rust; `0.0.0.0/0` is a perfectly ordinary `AllowedIPs` entry.
///
/// `None` when the prefix is wider than the address: `parse_prefix` refuses
/// such an entry, so no mask exists for it.
fn shift_mask<T: PrimitiveMask>(prefix: u32) -> Option<T> {
    if prefix == 0 {
        return Some(T::ZERO);
    }
    let shift = T::WIDTH.checked_sub(prefix)?;
    // `prefix` is in 1..=WIDTH here, so `shift` is in 0..WIDTH: the shift is in range.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "shift is WIDTH - prefix with 1 <= prefix <= WIDTH, hence below WIDTH"
    )]
    let mask = T::MAX << shift;
    Some(mask)
}

trait PrimitiveMask: Copy + std::ops::Shl<u32, Output = Self> {
    const ZERO: Self;
    const MAX: Self;
    const WIDTH: u32;
}

impl PrimitiveMask for u32 {
    const ZERO: Self = 0;
    const MAX: Self = u32::MAX;
    const WIDTH: u32 = 32;
}

impl PrimitiveMask for u128 {
    const ZERO: Self = 0;
    const MAX: Self = u128::MAX;
    const WIDTH: u32 = 128;
}

#[cfg(test)]
mod tests;
