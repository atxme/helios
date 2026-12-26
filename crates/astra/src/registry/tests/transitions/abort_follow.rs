//! An aborted gateway transition, then the next rotation, followed by the real
//! Orion client over a loopback relay standing in for the gateway (spec §6.3).

use std::sync::{Arc, RwLock};

use aether::certificates::client::ClientCertificateGeneration;
use aether::certificates::encoding::{generate_ml_dsa_87_keypair, DerCertificate};
use aether::certificates::state::{
    AstraProfile, ClientCertificateState, ClientTlsCaState, GatewayCertificateState, TrustLedger,
};
use aether::certificates::transport::{AuthenticatedTrustUpdateRequest, TrustUpdateObject};
use astra_channel::{PeerCertificateStateView, RelayedTrustUpdatePreparation};
use orion_core::certificates::{TrustState, TrustStore};
use orion_core::trust_update::{TrustUpdateError, TrustUpdateOutcome, TrustUpdateSession};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::gateway::{gateway_abort, gateway_campaign, gateway_transition};
use super::*;
use crate::registry::{AstraRegistry, RegistryError};
use crate::service::AstraService;

mod emergency;

/// The fixture transitions activate at 3 000 and retire at 5 000.
const NOW: u64 = 2_500;

struct Client {
    leaf: PqCertificate,
    private: Zeroizing<Vec<u8>>,
    store: TrustStore,
    _directory: tempfile::TempDir,
}

fn leaf(
    ca_private: &[u8],
    role: PqCertificateRole,
    key: [u8; 32],
) -> (PqCertificate, Zeroizing<Vec<u8>>) {
    use base64::Engine as _;

    let (private, public) = generate_ml_dsa_87_keypair().expect("keygen");
    let leaf = aether::key_negotiation::issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [key[0]; 16],
            subject: "gateway.example".into(),
            issuer: "helios-ca-pq".into(),
            role,
            wireguard_public_key: WireGuardKey::from_bytes(key).to_base64(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD
                .encode(public.as_bytes()),
            not_before_unix: 0,
            not_after_unix: 100_000,
            ml_dsa_87_signature: String::new(),
        },
        ca_private,
    )
    .expect("issue");
    (leaf, private)
}

struct World {
    service: Arc<AstraService>,
    /// Signs what the operator signs; the service holds its own registry.
    anchored: Anchored,
    service_public: MlDsa87PublicKey,
    gateway_leaf: PqCertificate,
    gateway_tls: DerCertificate,
    relay: String,
    _directory: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let anchored = anchored();
        let (service_private, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
        let mut state = anchored.registry.state().clone();
        state.astra_service_public_key = service_public.clone();
        let (gateway_leaf, _) = leaf(&anchored.ca_private, PqCertificateRole::Gateway, [1; 32]);
        let trust_domain_id = state.trust_domain_id;
        let gateway_wg_public_key = state.gateway_wg_public_key;
        let directory = tempfile::tempdir().expect("service directory");
        let service = Arc::new(AstraService {
            state_dir: directory.path().to_path_buf(),
            registry: Mutex::new(AstraRegistry::new(
                directory.path().join("astra.json"),
                state,
            )),
            issuer: RwLock::new(None),
            issuer_seal: crate::issuer::seal::IssuerSeal::for_tests(directory.path()),
            challenges: Mutex::new(crate::registry::ChallengeStore::with_capacity(4)),
            budgets: Mutex::new(Default::default()),
            service_private_key: service_private,
            service_public_key: service_public.clone(),
            operations: Mutex::new(crate::operations::OperationStore::new()),
            capabilities: Mutex::new(
                aether::certificates::capability::CapabilityTokens::new().expect("capability key"),
            ),
            approval_credentials: RwLock::new(Arc::new(
                crate::service::ApprovalCredentials::from_document(Box::new(
                    aether::certificates::approval::CredentialRegistry {
                        trust_domain_id,
                        gateway_wg_public_key,
                        ca_epoch: 1,
                        credential_registry_epoch: 1,
                        bindings: Vec::new(),
                    },
                )),
            )),
            signing: Mutex::new(crate::signing::SigningOperationStore::new()),
            recoveries: Mutex::new(crate::recovery::RecoveryStore::new()),
            reconciliation: Mutex::new(()),
            turns_alone: Default::default(),
            encrypted_vault: RwLock::new(None),
            gateway: None,
            volume_writes: crate::door::VolumeWrites::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback relay");
        let relay = format!("http://{}", listener.local_addr().expect("address"));
        tokio::spawn(relay_loop(listener, Arc::clone(&service)));
        Self {
            service,
            anchored,
            service_public,
            gateway_leaf,
            gateway_tls: DerCertificate::new(vec![1; 64]).expect("der"),
            relay,
            _directory: directory,
        }
    }

    fn pq(&self) -> Fingerprint {
        aether::certificates::gateway::pq_certificate_fingerprint(&self.gateway_leaf)
            .expect("fingerprint")
    }

    /// A client that knows the gateway as it serves today, at decision 4.
    async fn client(&self, key: u8) -> Client {
        self.client_at(key, 4).await
    }

    /// Holds a gateway revocation, of a leaf that is no longer served.
    async fn revoke_a_retired_leaf(&self) {
        use aether::certificates::revocation::{
            EmergencyCertificateRevocation, RevocationReason, RevocationScope,
        };

        let mut registry = self.service.registry.lock().await;
        let revocation = EmergencyCertificateRevocation {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: registry.state().trust_domain_id,
            ca_epoch: 1,
            scope: RevocationScope::Gateway,
            identity_key: registry.state().gateway_wg_public_key,
            server_name: Some("gateway.example".into()),
            revocation_epoch: 1,
            revoked_tls_fingerprint: Some(Fingerprint::of(b"retired tls")),
            revoked_tls_not_after: Some(50_000),
            revoked_pq_fingerprint: Some(Fingerprint::of(b"retired pq")),
            revoked_pq_not_after: Some(60_000),
            effective_at: 2_000,
            reason: RevocationReason::KeyCompromise,
            replacement_transition_fingerprint: None,
            ca_signature: aether::certificates::encoding::MlDsa87Signature::placeholder(),
        }
        .sign(&self.anchored.ca_private)
        .expect("revocation");
        registry
            .state
            .transitions
            .push(crate::registry::StoredTransition {
                campaign_id: aether::certificates::encoding::Id16::new([8; 16]).expect("id"),
                accepted_at: 2_000,
                object: TrustUpdateObject::CertificateRevocation(Box::new(revocation)),
                published: true,
                credential_registry: None,
            });
    }

    /// A client standing at the gateway decision `decision`.
    async fn client_at(&self, key: u8, decision: u64) -> Client {
        let (leaf, private) = leaf(
            &self.anchored.ca_private,
            PqCertificateRole::Client,
            [key; 32],
        );
        let generation = ClientCertificateGeneration {
            generation: 1,
            ca_tls_epoch: 1,
            tls_ca_certificate_fingerprint: Fingerprint::of(b"client tls ca"),
            tls_certificate_fingerprint: Fingerprint::of(&[key]),
            pq_certificate_fingerprint: aether::certificates::gateway::pq_certificate_fingerprint(
                &leaf,
            )
            .expect("fingerprint"),
            not_before: 0,
            not_after: 100_000,
        };
        let (trust_domain_id, gateway_wg_public_key) = {
            let registry = self.service.registry.lock().await;
            let state = registry.state();
            (state.trust_domain_id, state.gateway_wg_public_key)
        };
        let directory = tempfile::tempdir().expect("client directory");
        let store = TrustStore::new(
            directory.path().join("trust.json"),
            TrustState {
                credential_registry: None,
                trust_domain_id,
                client_wg_public_key: WireGuardKey::from_bytes([key; 32]),
                gateway: GatewayCertificateState {
                    trust_domain_id,
                    gateway_wg_public_key,
                    server_name: "gateway.example".into(),
                    ca_epoch: 1,
                    current_ca_public_key: self.anchored.ca_public.clone(),
                    next_ca_public_key: None,
                    next_ca_transition_fingerprint: None,
                    ca_activation_at: None,
                    ca_retire_active_at: None,
                    active_gateway_identity_epoch: 4,
                    gateway_decision_epoch: decision,
                    next_gateway_identity_epoch: None,
                    next_transition_fingerprint: None,
                    last_aborted_transition: None,
                    active_gateway_tls_certificate: self.gateway_tls.clone(),
                    next_gateway_tls_certificate: None,
                    active_gateway_certificate: self.gateway_leaf.clone(),
                    next_gateway_certificate: None,
                    activation_at: None,
                    retire_active_at: None,
                    published: false,
                    revoked: false,
                    revocation_epoch: 0,
                    service_rollback: None,
                    awaited_replacement: None,
                },
                client_tls_ca: ClientTlsCaState {
                    ca_tls_epoch: 1,
                    active_client_tls_ca_certificate: DerCertificate::new(vec![2; 64])
                        .expect("der"),
                    next_client_tls_ca_certificate: None,
                    next_transition_fingerprint: None,
                    activation_at: None,
                    retire_active_at: None,
                },
                astra: AstraProfile {
                    authority_url: "https://astra.example".into(),
                    webauthn_rp_id: "astra.example".into(),
                    astra_policy_fingerprint: AstraPolicyPin::new(Fingerprint::of(b"policy"))
                        .expect("pin"),
                    credential_registry_epoch: 1,
                    credential_bindings: Default::default(),
                    active_astra_service_public_key: self.service_public.clone(),
                    next_astra_service_public_key: None,
                    next_service_key_transition_fingerprint: None,
                    astra_service_key_epoch: 1,
                    service_key_activation_at: None,
                    service_key_retire_active_at: None,
                    service_key_revocation_epoch: 0,
                    last_emergency_replacement_fingerprint: None,
                },
                issuer_epoch: 0,
                issuer: None,
                certificates: ClientCertificateState::new(generation),
                staged_gateway_transition: None,
                ledger: TrustLedger::default(),
            },
        );
        store.save().expect("enrolled");
        Client {
            leaf,
            private,
            store,
            _directory: directory,
        }
    }

    fn campaign(&self, epoch: u64) -> aether::certificates::status::AstraRotationCampaign {
        gateway_campaign(epoch, self.gateway_tls.fingerprint(), self.pq())
    }

    /// Deposits a new transition for the decision `epoch`.
    async fn stage(&self, epoch: u64) -> Result<TrustUpdateObject, RegistryError> {
        let transition = gateway_transition(
            &self.anchored,
            epoch,
            self.gateway_tls.fingerprint(),
            self.pq(),
        );
        self.service.registry.lock().await.accept_transitions(
            &self.campaign(epoch - 1),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )?;
        Ok(transition)
    }

    async fn abort(&self, transition: &TrustUpdateObject) {
        let TrustUpdateObject::GatewayIdentityTransition(cancelled) = transition else {
            panic!("not a gateway transition");
        };
        let epoch = cancelled.gateway_identity_epoch;
        let abort = gateway_abort(&self.anchored, transition, 2_100);
        self.service
            .registry
            .lock()
            .await
            .accept_transitions(&self.campaign(epoch), &[abort], None, 2_200)
            .expect("cancelled");
    }

    async fn publish(&self, epoch: u64, transition: &TrustUpdateObject) {
        let fingerprint = transition.fingerprint().expect("fingerprint");
        self.service
            .registry
            .lock()
            .await
            .publish_gateway_transition(epoch, &fingerprint, NOW)
            .expect("published");
    }

    /// One trust update of the real client, over the relay.
    async fn update(&self, client: &mut Client) -> Result<TrustUpdateOutcome, TrustUpdateError> {
        let session = TrustUpdateSession::prepare(
            &client.store,
            &self.relay,
            client.leaf.clone(),
            &client.private,
        )?;
        session.run(&mut client.store, NOW).await
    }
}

/// What the gateway does with a trust update: ask the authority once per
/// request, then hand out one fragment per poll.
async fn relay_loop(listener: tokio::net::TcpListener, service: Arc<AstraService>) {
    let mut queued = std::collections::HashMap::new();
    loop {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut bytes = Vec::new();
        let body = loop {
            let mut chunk = [0; 4096];
            let read = stream.read(&mut chunk).await.expect("request");
            assert_ne!(read, 0, "complete request");
            bytes.extend_from_slice(&chunk[..read]);
            let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
                continue;
            };
            let length = String::from_utf8_lossy(&bytes[..end])
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .expect("content length");
            if bytes.len() >= end + 4 + length {
                break bytes.split_off(end + 4);
            }
        };
        let request: AuthenticatedTrustUpdateRequest =
            serde_json::from_slice(&body).expect("trust update request");
        let id = request.request.request_id.to_hex();
        if !queued.contains_key(&id) {
            let caller = request.request.client_wg_public_key;
            let leaf = request.certificate.clone();
            let relayed = RelayedTrustUpdatePreparation {
                caller_wg_public_key: caller,
                peer: Box::new(PeerCertificateStateView {
                    name: "workstation".into(),
                    state: ClientCertificateState::new(ClientCertificateGeneration {
                        generation: request.request.client_identity_generation,
                        ca_tls_epoch: 1,
                        tls_ca_certificate_fingerprint: Fingerprint::of(b"client tls ca"),
                        tls_certificate_fingerprint: request
                            .request
                            .active_client_tls_certificate_fingerprint,
                        pq_certificate_fingerprint: request
                            .request
                            .active_client_pq_certificate_fingerprint,
                        not_before: 0,
                        not_after: 100_000,
                    }),
                    active_pq_certificate: leaf,
                    admission_pq_ca: None,
                }),
                request: Box::new(request),
            };
            let prepared = crate::distribution::prepare(&service, &relayed, NOW)
                .await
                .expect("preparation");
            queued.insert(id.clone(), (prepared, 0usize));
        }
        let (prepared, next) = queued.get_mut(&id).expect("queued");
        let answer = match prepared {
            Some((manifest, chunks)) => {
                let chunk = &chunks[*next];
                *next += 1;
                serde_json::json!({ "manifest": manifest, "chunk": chunk })
            }
            None => serde_json::json!({}),
        };
        let answer = serde_json::to_vec(&answer).expect("answer");
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            answer.len()
        );
        stream.write_all(head.as_bytes()).await.expect("head");
        stream.write_all(&answer).await.expect("body");
    }
}

/// The client is at decision 5, and takes the rotation that follows.
async fn follows_the_next_rotation(world: &World, client: &mut Client) {
    assert_eq!(client.store.state().gateway.gateway_decision_epoch, 5);
    assert_eq!(
        client.store.state().gateway.next_gateway_identity_epoch,
        None
    );
    let next = world.stage(6).await.expect("next rotation");
    world.publish(6, &next).await;

    let outcome = world.update(client).await;

    assert!(
        matches!(outcome, Ok(TrustUpdateOutcome::Applied { objects: 1 })),
        "{outcome:?}"
    );
    assert_eq!(
        client.store.state().gateway.next_gateway_identity_epoch,
        Some(6)
    );
}

#[tokio::test]
async fn a_client_that_never_held_the_aborted_transition_follows_the_next_rotation() {
    let world = World::new().await;
    let cancelled = world.stage(5).await.expect("staged");
    world.abort(&cancelled).await;
    let mut client = world.client(2).await;

    let outcome = world.update(&mut client).await;

    assert!(
        matches!(outcome, Ok(TrustUpdateOutcome::Applied { objects: 1 })),
        "{outcome:?}"
    );
    follows_the_next_rotation(&world, &mut client).await;
}

#[tokio::test]
async fn a_client_holding_the_aborted_transition_follows_the_next_rotation() {
    let world = World::new().await;
    let cancelled = world.stage(5).await.expect("staged");
    let mut client = world.client(3).await;
    client
        .store
        .apply(std::slice::from_ref(&cancelled), 2_000)
        .expect("held");
    world.abort(&cancelled).await;

    let outcome = world.update(&mut client).await;

    assert!(
        matches!(outcome, Ok(TrustUpdateOutcome::Applied { objects: 1 })),
        "{outcome:?}"
    );
    follows_the_next_rotation(&world, &mut client).await;
}

/// The epoch an abort consumed takes no other transition.
#[tokio::test]
async fn a_replacement_at_the_aborted_epoch_is_refused() {
    let world = World::new().await;
    let cancelled = world.stage(5).await.expect("staged");
    world.abort(&cancelled).await;

    let replacement = world.stage(5).await;

    assert!(
        matches!(replacement, Err(RegistryError::Transition(_))),
        "{replacement:?}"
    );
}

/// Owed both, a client gets the revocation first and the abort on the next
/// request.
#[tokio::test]
async fn a_fresh_revocation_goes_before_a_pending_abort() {
    let world = World::new().await;
    let cancelled = world.stage(5).await.expect("staged");
    world.abort(&cancelled).await;
    world.revoke_a_retired_leaf().await;
    let mut client = world.client(4).await;

    world.update(&mut client).await.expect("first request");
    assert_eq!(client.store.state().gateway.revocation_epoch, 1);
    assert_eq!(client.store.state().gateway.gateway_decision_epoch, 4);

    world.update(&mut client).await.expect("second request");
    assert_eq!(client.store.state().gateway.gateway_decision_epoch, 5);
    follows_after(&world, &mut client).await;
}

/// Enrolled after the abort, a client holds no record of it and takes
/// everything, the revocation included.
#[tokio::test]
async fn a_client_enrolled_after_the_abort_takes_everything() {
    let world = World::new().await;
    let cancelled = world.stage(5).await.expect("staged");
    world.abort(&cancelled).await;
    world.revoke_a_retired_leaf().await;
    let mut client = world.client_at(5, 5).await;

    for request in 0..3 {
        let outcome = world.update(&mut client).await;
        assert!(outcome.is_ok(), "{request}: {outcome:?}");
    }
    assert_eq!(client.store.state().gateway.revocation_epoch, 1);
}

/// The next rotation reaches a client that is also owed a revocation.
async fn follows_after(world: &World, client: &mut Client) {
    let next = world.stage(6).await.expect("next rotation");
    world.publish(6, &next).await;
    world.update(client).await.expect("third request");
    assert_eq!(
        client.store.state().gateway.next_gateway_identity_epoch,
        Some(6)
    );
}

/// Two rotations cancelled before the first would have activated: the client
/// is owed both tombstones, one at a time.
#[tokio::test]
async fn a_client_is_served_both_aborts_before_the_first_activates() {
    let world = World::new().await;
    let first = world.stage(5).await.expect("staged");
    world.abort(&first).await;
    let second = world.stage(6).await.expect("staged");
    world.abort(&second).await;
    let mut client = world.client(4).await;

    for decision in [5, 6] {
        let outcome = world.update(&mut client).await;
        assert!(
            matches!(outcome, Ok(TrustUpdateOutcome::Applied { objects: 1 })),
            "{outcome:?}"
        );
        assert_eq!(
            client.store.state().gateway.gateway_decision_epoch,
            decision
        );
    }
}

/// The first tombstone lost on the way and the second applied: a client still
/// holding the first transition must get its abort, or it would promote it.
#[tokio::test]
async fn a_client_still_holding_the_first_aborted_transition_is_served_its_abort() {
    let world = World::new().await;
    let first = world.stage(5).await.expect("staged");
    let mut client = world.client(5).await;
    client
        .store
        .apply(std::slice::from_ref(&first), 2_000)
        .expect("held");
    world.abort(&first).await;
    let second = world.stage(6).await.expect("staged");
    world.abort(&second).await;
    let later = gateway_abort(&world.anchored, &second, 2_100);
    client
        .store
        .apply(std::slice::from_ref(&later), 2_200)
        .expect("the second tombstone");
    assert_eq!(
        client.store.state().gateway.next_gateway_identity_epoch,
        Some(5)
    );

    for _ in 0..2 {
        world.update(&mut client).await.expect("update");
    }

    assert_eq!(
        client.store.state().gateway.next_gateway_identity_epoch,
        None
    );
}

/// Turns start at the lowest epoch: a holder of the first cancelled transition
/// drops it at its first request.
#[tokio::test]
async fn the_first_abort_served_is_that_of_the_lowest_epoch() {
    let world = World::new().await;
    let first = world.stage(5).await.expect("staged");
    let mut client = world.client(5).await;
    client
        .store
        .apply(std::slice::from_ref(&first), 2_000)
        .expect("held");
    world.abort(&first).await;
    let second = world.stage(6).await.expect("staged");
    world.abort(&second).await;

    world.update(&mut client).await.expect("update");

    let gateway = &client.store.state().gateway;
    assert_eq!(gateway.next_gateway_identity_epoch, None);
    assert_eq!(gateway.gateway_decision_epoch, 5);
}

/// A batch served ahead of the abort takes no turn: the abort that was due is
/// still the next one.
#[tokio::test]
async fn a_new_revocation_does_not_skip_the_abort_that_was_due() {
    let world = World::new().await;
    let first = world.stage(5).await.expect("staged");
    world.abort(&first).await;
    let second = world.stage(6).await.expect("staged");
    world.abort(&second).await;
    let mut client = world.client(4).await;
    world.update(&mut client).await.expect("the first abort");
    world.revoke_a_retired_leaf().await;
    world.update(&mut client).await.expect("the revocation");
    assert_eq!(client.store.state().gateway.gateway_decision_epoch, 5);

    world.update(&mut client).await.expect("the second abort");

    assert_eq!(client.store.state().gateway.gateway_decision_epoch, 6);
}
