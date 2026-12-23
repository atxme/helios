//! Which gateway PQ leaf a request targets, and what a response must prove
//! against it (formal record D-42).
//!
//! Every case runs a real QUIC exchange against a loopback gateway that serves
//! one TLS leaf and one PQ leaf, as the real one does: the leaf it serves is
//! decided before the client connects, and it answers a request that names any
//! other leaf with the uniform `rejected`.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use aether::key_negotiation::{
    authenticate_commit, authenticate_response, generate_ml_dsa_87_keypair, issue_pq_certificate,
    AuthenticatedKeyNegotiationCommit, AuthenticatedKeyNegotiationConfirmation,
    AuthenticatedKeyNegotiationRequest, KeyNegotiationResponse, PqCertificate, PqCertificateRole,
    ProtectionMode, KEY_NEGOTIATION_VERSION, NEGOTIATED_PSK_LIFETIME_SECS, PQ_CERTIFICATE_VERSION,
};
use aether::pq::{Kem, MlKem1024Kem};
use aether_key_negotiation::{
    serve, server_endpoint, GatewayIdentity, NegotiationHandler, PreparedNegotiation, PublicError,
    TlsIdentity, TransportError,
};
use async_trait::async_trait;
use base64::Engine as _;

use super::gateway_trust::{client_identity, gateway_leaf, settings, GatewayLeaf, SERVER_NAME};
use crate::config::ProfileKind;
use crate::key_negotiation::{
    prepare_for_profile, ClientIdentity, GatewayPair, GatewayTargets, GatewayTrust,
    IdentityProvider, NegotiatedKey,
};
use crate::ClientProfile;

/// A gateway PQ leaf with the key that signs for it.
#[derive(Clone)]
struct PqLeaf {
    certificate: PqCertificate,
    private: Vec<u8>,
}

impl PqLeaf {
    fn fingerprint(&self) -> String {
        self.certificate.fingerprint().unwrap()
    }
}

/// The longest life a PQ leaf may be issued with (spec §3.4).
const PQ_LEAF_LIFETIME_SECS: u64 = 825 * 86_400;

/// A start just in the past, for leaves verified against the real clock.
fn pq_leaf_start() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 60
}

/// A gateway PQ leaf naming `wireguard_key`: self-signed, or issued by
/// `issuer` (its name and ML-DSA-87 private key).
fn pq_leaf(wireguard_key: &str, issuer: Option<(&str, &[u8])>) -> PqLeaf {
    let (private, public) = generate_ml_dsa_87_keypair().unwrap();
    let certificate = issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [3; 16],
            subject: SERVER_NAME.into(),
            issuer: issuer.map_or(SERVER_NAME, |(name, _)| name).into(),
            role: PqCertificateRole::Gateway,
            wireguard_public_key: wireguard_key.into(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD.encode(public),
            not_before_unix: pq_leaf_start(),
            not_after_unix: pq_leaf_start() + PQ_LEAF_LIFETIME_SECS,
            ml_dsa_87_signature: String::new(),
        },
        issuer.map_or(private.as_slice(), |(_, key)| key),
    )
    .unwrap();
    PqLeaf {
        certificate,
        private: private.to_vec(),
    }
}

/// How the loopback gateway answers a request.
#[derive(Clone, Copy)]
enum Behaviour {
    /// Like the real one: a request naming the leaf it serves is answered,
    /// any other is `rejected`.
    Honest,
    /// Answers every request with the leaf it serves, whatever the request
    /// named: what a gateway that does not check, or a forger, would do.
    AnswersAnything,
    /// Fails after the request with a public error that is not `rejected`.
    Fails(PublicErrorKind),
}

#[derive(Clone, Copy)]
enum PublicErrorKind {
    Internal,
    Protocol,
}

struct FakeGateway {
    gateway_wg_key: String,
    client_wg_key: String,
    served: PqLeaf,
    behaviour: Behaviour,
    /// The PQ fingerprint each request named, in arrival order.
    requested: Mutex<Vec<String>>,
}

impl FakeGateway {
    fn requested(&self) -> Vec<String> {
        self.requested.lock().unwrap().clone()
    }
}

#[async_trait]
impl NegotiationHandler for FakeGateway {
    fn announced_identity(&self) -> GatewayIdentity {
        GatewayIdentity {
            wg_public_key: self.gateway_wg_key.clone(),
            server_name: SERVER_NAME.into(),
        }
    }

    async fn resolve_admitted_peer(
        &self,
        _certificate_sha256: &str,
        _source: std::net::IpAddr,
    ) -> Option<String> {
        Some(self.client_wg_key.clone())
    }

    async fn prepare(
        &self,
        _certificate_sha256: String,
        _source: std::net::IpAddr,
        request: AuthenticatedKeyNegotiationRequest,
    ) -> Result<PreparedNegotiation, PublicError> {
        let named = request.request.gateway_certificate_fingerprint.clone();
        self.requested.lock().unwrap().push(named.clone());
        match self.behaviour {
            Behaviour::Honest if named != self.served.fingerprint() => {
                return Err(PublicError::Rejected)
            }
            Behaviour::Fails(PublicErrorKind::Internal) => return Err(PublicError::Internal),
            Behaviour::Fails(PublicErrorKind::Protocol) => return Err(PublicError::Protocol),
            Behaviour::Honest | Behaviour::AnswersAnything => {}
        }
        let kem_ciphertext = match request.request.mode {
            ProtectionMode::MlKem => {
                let public = request.request.kem_public_key.as_deref().unwrap();
                Some(MlKem1024Kem::encapsulate(public).unwrap().0)
            }
            ProtectionMode::StaticPsk => None,
        };
        let response = authenticate_response(
            KeyNegotiationResponse {
                protocol_version: KEY_NEGOTIATION_VERSION,
                transaction_id: request.request.transaction_id,
                server_challenge: request.request.server_challenge,
                selected_mode: request.request.mode,
                gateway_wg_public_key: self.gateway_wg_key.clone(),
                client_wg_public_key: request.request.client_wg_public_key.clone(),
                gateway_nonce: [3; 16],
                kem_ciphertext,
                confirmation_timeout_secs: 45,
                psk_lifetime_secs: NEGOTIATED_PSK_LIFETIME_SECS,
            },
            self.served.certificate.clone(),
            &self.served.private,
        )
        .map_err(|_| PublicError::Protocol)?;
        Ok(PreparedNegotiation {
            response,
            confirmation_timeout: std::time::Duration::from_secs(45),
            reserved_generation: 1,
        })
    }

    async fn confirm(
        &self,
        confirmation: AuthenticatedKeyNegotiationConfirmation,
    ) -> Result<AuthenticatedKeyNegotiationCommit, PublicError> {
        authenticate_commit(
            confirmation.confirmation.server_challenge,
            confirmation.confirmation.transaction_id,
            &self.served.private,
        )
        .map_err(|_| PublicError::Internal)
    }

    async fn rollback(&self, _: [u8; 16], _: [u8; 32], _: Option<u64>, _: &str) {}
}

/// What the fake provider answers to `gateway_trust`.
enum Answer {
    NoState,
    State(GatewayTrust),
}

struct Provider {
    answer: Answer,
    client: ClientIdentity,
}

#[async_trait]
impl IdentityProvider for Provider {
    async fn load(&self, _identity: &str) -> anyhow::Result<ClientIdentity> {
        Ok(ClientIdentity {
            certificate_chain: self.client.certificate_chain.clone(),
            private_key: self.client.private_key.clone(),
            pq_certificate: self.client.pq_certificate.clone(),
            pq_private_key: self.client.pq_private_key.clone(),
        })
    }

    async fn gateway_trust(
        &self,
        _profile: &ClientProfile,
        _now_unix: u64,
    ) -> anyhow::Result<Option<GatewayTrust>> {
        match &self.answer {
            Answer::NoState => Ok(None),
            Answer::State(trust) => Ok(Some(trust.clone())),
        }
    }
}

/// The two WireGuard identities and the client credentials of a scenario.
///
/// Gateway PQ leaves name the gateway WireGuard key, so they are made from a
/// world and serve in it. The profile is named uniquely: the memory of the last
/// committed leaf is by profile name and shared by every test of the process.
struct World {
    name: String,
    gateway_keys: aether::wg::Keypair,
    client_keys: aether::wg::Keypair,
    client_ca: Vec<u8>,
    client: ClientIdentity,
}

fn world() -> World {
    let gateway_keys = aether::wg::generate_keypair().unwrap();
    let client_keys = aether::wg::generate_keypair().unwrap();
    let (client_ca, mut client) = client_identity();
    let (private, public) = generate_ml_dsa_87_keypair().unwrap();
    let client_pq = issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [4; 16],
            subject: "orion".into(),
            issuer: "orion".into(),
            role: PqCertificateRole::Client,
            wireguard_public_key: client_keys.public_key.clone(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD.encode(public),
            not_before_unix: pq_leaf_start(),
            not_after_unix: pq_leaf_start() + PQ_LEAF_LIFETIME_SECS,
            ml_dsa_87_signature: String::new(),
        },
        private.as_slice(),
    )
    .unwrap();
    client.pq_certificate = serde_json::to_vec(&client_pq).unwrap();
    client.pq_private_key = private.to_vec();
    World {
        name: format!("poste-{}", gateway_keys.public_key),
        gateway_keys,
        client_keys,
        client_ca,
        client,
    }
}

/// A loopback gateway of a world, and the profile that dials it.
struct Scenario {
    gateway: Arc<FakeGateway>,
    profile: ClientProfile,
}

impl World {
    /// A self-signed PQ leaf of this world's gateway.
    fn pq(&self) -> PqLeaf {
        pq_leaf(&self.gateway_keys.public_key, None)
    }

    /// A PQ leaf of this world's gateway issued by the CA `ca_private`.
    fn pq_issued_by(&self, ca_private: &[u8]) -> PqLeaf {
        pq_leaf(&self.gateway_keys.public_key, Some(("test-ca", ca_private)))
    }

    /// Starts a gateway serving (`tls`, `served`), and the profile dialling it.
    fn serve(&self, tls: &GatewayLeaf, served: &PqLeaf, behaviour: Behaviour) -> Scenario {
        let gateway = Arc::new(FakeGateway {
            gateway_wg_key: self.gateway_keys.public_key.clone(),
            client_wg_key: self.client_keys.public_key.clone(),
            served: served.clone(),
            behaviour,
            requested: Mutex::new(Vec::new()),
        });
        let endpoint = server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            &TlsIdentity {
                certificate_chain: vec![tls.der.clone()],
                private_key: tls.key_der.clone(),
            },
            std::slice::from_ref(&self.client_ca),
        )
        .unwrap();
        let remote = endpoint.local_addr().unwrap();
        tokio::spawn(serve(
            endpoint,
            Arc::clone(&gateway) as Arc<dyn NegotiationHandler>,
        ));
        let profile = ClientProfile {
            name: self.name.clone(),
            endpoint: remote.to_string(),
            private_key: self.client_keys.private_key.duplicate(),
            peer_public_key: self.gateway_keys.public_key.clone(),
            profile_type: Some(ProfileKind::HeliosKeyNegotiation),
            key_negotiation: Some(crate::KeyNegotiationSettings {
                endpoint: remote.to_string(),
                ..settings(&tls.der)
            }),
            ..ClientProfile::default()
        };
        Scenario { gateway, profile }
    }

    fn provider(&self, answer: Answer) -> Provider {
        Provider {
            answer,
            client: ClientIdentity {
                certificate_chain: self.client.certificate_chain.clone(),
                private_key: self.client.private_key.clone(),
                pq_certificate: self.client.pq_certificate.clone(),
                pq_private_key: self.client.pq_private_key.clone(),
            },
        }
    }

    /// One negotiation of the profile, as one attempt of the connect loop.
    async fn negotiate(
        &self,
        scenario: &Scenario,
        answer: Answer,
    ) -> anyhow::Result<NegotiatedKey> {
        prepare_for_profile(&scenario.profile, &self.provider(answer)).await
    }
}

fn pair(tls: &GatewayLeaf, pq: &PqLeaf) -> GatewayPair {
    GatewayPair {
        tls_der: tls.der.clone(),
        pq_certificate: pq.certificate.clone(),
    }
}

fn state(pairs: Vec<GatewayPair>, anchors: Vec<Vec<u8>>) -> Answer {
    Answer::State(GatewayTrust {
        pairs,
        ca_pq_anchors: anchors,
        transition_activation_at: None,
    })
}

fn is_rejection(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<TransportError>(),
            Some(TransportError::Rejected(PublicError::Rejected))
        )
    })
}

/// A rotation of the TLS leaf alone: the next pair holds the next TLS leaf and
/// the active PQ leaf. Whichever TLS leaf the gateway serves, the request names
/// the PQ leaf paired with it, and here that is the same one.
#[tokio::test]
async fn a_tls_only_rotation_targets_the_active_pq_leaf_behind_either_tls_leaf() {
    let (active_tls, next_tls) = (gateway_leaf(), gateway_leaf());
    for served_tls in [&active_tls, &next_tls] {
        let world = world();
        let pq = world.pq();
        let scenario = world.serve(served_tls, &pq, Behaviour::Honest);
        let negotiated = world
            .negotiate(
                &scenario,
                state(
                    vec![pair(&active_tls, &pq), pair(&next_tls, &pq)],
                    Vec::new(),
                ),
            )
            .await
            .expect("the PQ leaf is served behind either TLS leaf");
        assert_eq!(scenario.gateway.requested(), vec![pq.fingerprint()]);
        negotiated.confirm().await.unwrap();
    }
}

/// Both halves rotate: the TLS leaf of the connection says which pair is
/// served, and only that pair's PQ leaf is named, with no second request.
#[tokio::test]
async fn when_both_leaves_rotate_the_request_names_the_pair_of_the_served_tls_leaf() {
    let (active_tls, next_tls) = (gateway_leaf(), gateway_leaf());
    let world = world();
    let (active_pq, next_pq) = (world.pq(), world.pq());
    let pairs = || vec![pair(&active_tls, &active_pq), pair(&next_tls, &next_pq)];
    for (served_tls, served_pq) in [(&active_tls, &active_pq), (&next_tls, &next_pq)] {
        let scenario = world.serve(served_tls, served_pq, Behaviour::Honest);
        world
            .negotiate(&scenario, state(pairs(), Vec::new()))
            .await
            .expect("the served pair is authorised");
        assert_eq!(scenario.gateway.requested(), vec![served_pq.fingerprint()]);
    }
}

/// A rotation of the PQ leaf alone shares the TLS leaf between both pairs. The
/// gateway has not been restarted yet and still serves the active PQ leaf: the
/// next one is named first, `rejected` moves to the active one at once, and the
/// negotiation that succeeds is judged against the pair it finally targeted.
#[tokio::test]
async fn a_pq_only_rotation_names_the_next_leaf_first_and_switches_at_once_on_rejected() {
    let tls = gateway_leaf();
    let world = world();
    let (active_pq, next_pq) = (world.pq(), world.pq());
    let scenario = world.serve(&tls, &active_pq, Behaviour::Honest);

    let started = Instant::now();
    let negotiated = world
        .negotiate(
            &scenario,
            state(
                vec![pair(&tls, &active_pq), pair(&tls, &next_pq)],
                Vec::new(),
            ),
        )
        .await
        .expect("the active leaf is the second pair tried");
    // The 11 s of `KEY_NEGOTIATION_RETRY_DELAY` belong to the retry loop of the
    // caller: this switch happens inside one attempt and waits for nothing.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the switch must not wait out the retry delay"
    );
    assert_eq!(
        scenario.gateway.requested(),
        vec![next_pq.fingerprint(), active_pq.fingerprint()]
    );
    // The commit is verified with the key of the pair that finally carried the
    // request, not the one that was refused.
    negotiated
        .confirm()
        .await
        .expect("the commit verifies under the active leaf");
}

/// The gateway has been restarted onto the next PQ leaf: one request.
#[tokio::test]
async fn a_pq_only_rotation_served_on_the_next_leaf_needs_a_single_request() {
    let tls = gateway_leaf();
    let world = world();
    let (active_pq, next_pq) = (world.pq(), world.pq());
    let scenario = world.serve(&tls, &next_pq, Behaviour::Honest);
    world
        .negotiate(
            &scenario,
            state(
                vec![pair(&tls, &active_pq), pair(&tls, &next_pq)],
                Vec::new(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(scenario.gateway.requested(), vec![next_pq.fingerprint()]);
}

/// The leaf last committed is named first next time, and only a commit that
/// verified remembers it.
#[tokio::test]
async fn the_last_committed_leaf_is_named_first_and_only_a_verified_commit_remembers_it() {
    let tls = gateway_leaf();
    let world = world();
    let (active_pq, next_pq) = (world.pq(), world.pq());
    let scenario = world.serve(&tls, &active_pq, Behaviour::Honest);
    let pairs = || {
        state(
            vec![pair(&tls, &active_pq), pair(&tls, &next_pq)],
            Vec::new(),
        )
    };
    let (next, active) = (next_pq.fingerprint(), active_pq.fingerprint());

    // Prepared and dropped without a commit: nothing is remembered.
    drop(world.negotiate(&scenario, pairs()).await.unwrap());
    drop(world.negotiate(&scenario, pairs()).await.unwrap());
    assert_eq!(
        scenario.gateway.requested(),
        vec![next.clone(), active.clone(), next.clone(), active.clone()],
        "an unconfirmed negotiation leaves the order unchanged"
    );

    // Confirmed, the commit verifies and the active leaf becomes the first.
    world
        .negotiate(&scenario, pairs())
        .await
        .unwrap()
        .confirm()
        .await
        .unwrap();
    world.negotiate(&scenario, pairs()).await.unwrap();
    assert_eq!(
        scenario.gateway.requested()[4..],
        [next, active.clone(), active],
        "after a verified commit the active leaf is named first"
    );
}

/// A gateway that serves neither leaf is asked once per pair and no more.
#[tokio::test]
async fn a_pair_is_tried_at_most_once_in_a_sequence() {
    let tls = gateway_leaf();
    let world = world();
    let (active_pq, next_pq, served) = (world.pq(), world.pq(), world.pq());
    let scenario = world.serve(&tls, &served, Behaviour::Honest);
    let error = world
        .negotiate(
            &scenario,
            state(
                vec![pair(&tls, &active_pq), pair(&tls, &next_pq)],
                Vec::new(),
            ),
        )
        .await
        .err()
        .expect("no authorised pair is served");
    assert!(is_rejection(&error), "{error:#}");
    assert_eq!(
        scenario.gateway.requested(),
        vec![next_pq.fingerprint(), active_pq.fingerprint()],
        "one request per pair, in the order of preference"
    );
}

/// Only the uniform `rejected` moves the target: any other failure after the
/// request names nothing about which leaf is served.
#[tokio::test]
async fn only_a_rejected_switches_the_target() {
    let tls = gateway_leaf();
    for kind in [PublicErrorKind::Internal, PublicErrorKind::Protocol] {
        let world = world();
        let (active_pq, next_pq) = (world.pq(), world.pq());
        let scenario = world.serve(&tls, &active_pq, Behaviour::Fails(kind));
        let error = world
            .negotiate(
                &scenario,
                state(
                    vec![pair(&tls, &active_pq), pair(&tls, &next_pq)],
                    Vec::new(),
                ),
            )
            .await
            .err()
            .expect("the gateway fails the request");
        assert!(!is_rejection(&error), "{error:#}");
        assert_eq!(
            scenario.gateway.requested(),
            vec![next_pq.fingerprint()],
            "the target does not move"
        );
    }
}

/// A gateway that answers whatever the request named still has to answer with
/// the leaf that was targeted: the response is judged against the pair, and a
/// leaf of another pair is refused even though it chains, signs and is
/// authorised somewhere in the state. No switch follows (the answer was not a
/// `rejected`) and nothing is remembered.
#[tokio::test]
async fn a_response_with_another_leaf_than_the_targeted_one_is_refused() {
    let (active_tls, next_tls) = (gateway_leaf(), gateway_leaf());
    let world = world();
    let (active_pq, next_pq) = (world.pq(), world.pq());
    // The gateway presents the next TLS leaf, so the next pair is targeted,
    // and answers with the active pair's PQ leaf.
    let scenario = world.serve(&next_tls, &active_pq, Behaviour::AnswersAnything);
    let pairs = || {
        state(
            vec![pair(&active_tls, &active_pq), pair(&next_tls, &next_pq)],
            Vec::new(),
        )
    };
    let error = world
        .negotiate(&scenario, pairs())
        .await
        .err()
        .expect("a mixed generation is refused");
    assert!(
        format!("{error:#}").contains("does not match the admitted identity"),
        "{error:#}"
    );
    assert_eq!(scenario.gateway.requested(), vec![next_pq.fingerprint()]);
}

/// During a CA-PQ overlap, a gateway leaf issued by the next authority is
/// accepted once the state lists that anchor, and refused while it does not.
#[tokio::test]
async fn a_leaf_issued_by_the_next_ca_is_accepted_only_with_that_anchor() {
    let tls = gateway_leaf();
    let world = world();
    let (_, current_public) = generate_ml_dsa_87_keypair().unwrap();
    let (next_private, next_public) = generate_ml_dsa_87_keypair().unwrap();
    let issued = world.pq_issued_by(next_private.as_slice());
    let scenario = world.serve(&tls, &issued, Behaviour::Honest);
    let pairs = || vec![pair(&tls, &issued)];

    let error = world
        .negotiate(&scenario, state(pairs(), vec![current_public.clone()]))
        .await
        .err()
        .expect("the next anchor is not in force yet");
    assert!(
        format!("{error:#}").contains("issuer signature is invalid"),
        "{error:#}"
    );

    world
        .negotiate(&scenario, state(pairs(), vec![current_public, next_public]))
        .await
        .expect("the next anchor is in force");
}

/// Without a trust state the enrolment pin is the one candidate, as before: the
/// request names it, and a gateway that serves another leaf is not retried
/// against anything else.
#[tokio::test]
async fn without_a_state_the_enrolment_pin_is_the_only_candidate() {
    let tls = gateway_leaf();
    let world = world();
    let pinned = world.pq();
    let scenario = world.serve(&tls, &pinned, Behaviour::Honest);
    let mut profile = scenario.profile;
    profile
        .key_negotiation
        .as_mut()
        .expect("settings")
        .gateway_pq_certificate = base64::engine::general_purpose::STANDARD
        .encode(serde_json::to_vec(&pinned.certificate).unwrap());
    prepare_for_profile(&profile, &world.provider(Answer::NoState))
        .await
        .expect("the pinned leaf is served");
    assert_eq!(scenario.gateway.requested(), vec![pinned.fingerprint()]);

    // The gateway moved to another leaf: one refused request, nothing else.
    let other = world.pq();
    let moved = world.serve(&tls, &other, Behaviour::Honest);
    let mut profile = moved.profile;
    profile
        .key_negotiation
        .as_mut()
        .expect("settings")
        .gateway_pq_certificate = base64::engine::general_purpose::STANDARD
        .encode(serde_json::to_vec(&pinned.certificate).unwrap());
    let error = prepare_for_profile(&profile, &world.provider(Answer::NoState))
        .await
        .err()
        .expect("the pinned leaf is no longer served");
    assert!(is_rejection(&error), "{error:#}");
    assert_eq!(moved.gateway.requested(), vec![pinned.fingerprint()]);
}

fn targets(pairs: Vec<GatewayPair>) -> GatewayTargets {
    GatewayTargets::from_trust(
        &GatewayTrust {
            pairs,
            ca_pq_anchors: Vec::new(),
            transition_activation_at: None,
        },
        "an unremembered profile",
    )
    .unwrap()
}

/// The order of the candidates sharing a TLS leaf, and the refusal of a leaf
/// that no pair holds, without any network.
#[test]
fn the_pairs_of_the_observed_tls_leaf_are_ordered_next_first_and_a_foreign_leaf_has_none() {
    let world = world();
    let (tls, other_tls) = (gateway_leaf(), gateway_leaf());
    let (active_pq, next_pq, third_pq) = (world.pq(), world.pq(), world.pq());
    let shared = targets(vec![pair(&tls, &active_pq), pair(&tls, &next_pq)]);
    let order = |targets: &GatewayTargets, leaf: &[u8]| -> Vec<String> {
        targets
            .targets_for(leaf)
            .unwrap()
            .iter()
            .map(|target| target.fingerprint().unwrap())
            .collect()
    };
    assert_eq!(
        order(&shared, &tls.der),
        vec![next_pq.fingerprint(), active_pq.fingerprint()]
    );

    // A pair of another TLS leaf is never a candidate of this connection.
    let distinct = targets(vec![pair(&tls, &active_pq), pair(&other_tls, &third_pq)]);
    assert_eq!(order(&distinct, &tls.der), vec![active_pq.fingerprint()]);
    assert_eq!(
        order(&distinct, &other_tls.der),
        vec![third_pq.fingerprint()]
    );

    // A leaf outside the state names nothing to target.
    assert!(distinct.targets_for(b"not a leaf of the state").is_err());
}
