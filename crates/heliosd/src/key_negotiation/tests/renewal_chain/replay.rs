//! The commit of a renewal whose answer is lost (spec §7.3): the real Orion
//! session against the real gateway registry, over a link that drops it.

use super::*;

use helios_provisioning::certificates::RegistryError;
use orion_core::certificate_renewal::{candidate_identity_of, RenewalError};

const OPENED: u64 = ACTIVATION - 86_400;
/// Within the 900-second staging lease, then past it.
const WITHIN_LEASE: u64 = OPENED + 10;
const AFTER_LEASE: u64 = OPENED + 1_000;

/// What the link does with the next commit.
#[derive(Clone, Copy)]
enum Link {
    /// The gateway takes it and its answer is lost.
    AnswerLost,
    /// It never reaches the gateway.
    CommitLost,
    /// It is answered.
    Up,
}

/// One client machine and one gateway, across several renewals.
struct World {
    domain: Domain,
    registry: CertificateRegistry,
    handler: GatewayHandler,
    store: TrustStore,
    identities: ProtectedIdentityStore,
    directory: tempfile::TempDir,
    _plane: TestDataPlane,
}

/// An opened renewal and what the gateway answers about its operation.
struct Opened {
    session: RenewalSession,
    listener: tokio::net::TcpListener,
    authorization: ClientCertificateStageAuthorization,
    granted: ClientRenewalOperationView,
}

fn active(domain: &Domain) -> ActiveIdentity {
    ActiveIdentity::from_bundle(&ClientIdentityBundle {
        identity: SUBJECT.into(),
        certificate_chain: vec![STANDARD.encode(domain.client_tls.as_bytes())],
        private_key: STANDARD.encode([7; 64]).into(),
        pq_certificate: STANDARD.encode(serde_json::to_vec(&domain.client_leaf).unwrap()),
        pq_private_key: STANDARD.encode(domain.client.private.as_slice()).into(),
    })
    .unwrap()
}

impl World {
    fn new() -> Self {
        let domain = Domain::new();
        let directory = tempfile::tempdir().unwrap();
        let mut registry = CertificateRegistry::bootstrap(
            directory.path().join("certificates.json"),
            RegistryState {
                trust_domain_id: trust_domain(),
                gateway: domain.gateway_state(),
                client_tls_ca: domain.client_tls_ca(),
                astra: domain.astra_profile(),
                issuer: None,
                peers: Default::default(),
                ledger: TrustLedger::default(),
            },
        )
        .unwrap();
        registry
            .admit(
                SUBJECT,
                &client_wg(),
                domain.client_generation(),
                domain.client_leaf.clone(),
            )
            .unwrap();
        let (mut handler, plane) =
            gateway_with(&pq_fixture(), "previous-psk", ProtectionMode::MlKem);
        handler.gateway_pq_certificate = domain.outgoing_leaf.clone();
        handler.gateway_pq_private_key = domain.outgoing.private.clone();
        let store = TrustStore::new(
            directory.path().join("trust.json"),
            TrustState {
                credential_registry: None,
                trust_domain_id: trust_domain(),
                client_wg_public_key: client_wg(),
                gateway: domain.gateway_state(),
                client_tls_ca: domain.client_tls_ca(),
                astra: domain.astra_profile(),
                issuer_epoch: 1,
                issuer: None,
                certificates: ClientCertificateState::new(domain.client_generation()),
                staged_gateway_transition: None,
                ledger: TrustLedger::default(),
            },
        );
        store.save().unwrap();
        orion_core::identity_store::install_test_sealing(Zeroizing::new([7; 32])).ok();
        let identities = ProtectedIdentityStore::at(directory.path().join("identities"));
        Self {
            domain,
            registry,
            handler,
            store,
            identities,
            directory,
            _plane: plane,
        }
    }

    /// Reads the client state again from its file, as a restarted Orion does.
    fn restart_client(&mut self) {
        self.store = TrustStore::load(&self.directory.path().join("trust.json"))
            .unwrap()
            .unwrap();
    }

    /// Opens a renewal and stages it on the gateway as `stage`.
    async fn open(&mut self, now: u64, stage: u8) -> Result<Opened, RegistryError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut session = RenewalSession::prepare(&self.store, SUBJECT, &base, now).unwrap();
        session.sign(&active(&self.domain)).unwrap();
        let mut authorization = self.domain.authorization(session.request(), now);
        authorization.stage_id = Id16::new([stage; 16]).unwrap();
        let authorization = authorization.sign(&self.domain.ca.private).unwrap();
        let receipt = self.registry.stage(&client_wg(), &authorization, now)?;
        let receipt = self.handler.sign_stage_receipt(receipt).unwrap();
        let operation = ClientRenewalOperationView {
            operation_id: Id16::new([stage; 16]).unwrap(),
            state: ClientRenewalOperationState::PendingGrant,
            client_wg_public_key: client_wg(),
            request_fingerprint: session.request_fingerprint(),
            operation_manifest_fingerprint: Fingerprint::of(b"manifest"),
            created_at: now,
            expires_at: now + 300,
            signer_request_token: None,
            signer_result_token: None,
            grant: None,
        };
        let granted = ClientRenewalOperationView {
            state: ClientRenewalOperationState::PendingCommit,
            grant: Some(Box::new(self.domain.grant(&authorization, receipt))),
            ..operation.clone()
        };
        let response = json_response(&operation);
        let (opened, _) = tokio::join!(session.open(), serve_one(&listener, response));
        opened.unwrap();
        Ok(Opened {
            session,
            listener,
            authorization,
            granted,
        })
    }

    /// One step of the client at `now`, the gateway reading the same clock.
    /// `operation_gone` answers any read of the operation with a 404.
    async fn advance(
        &mut self,
        opened: &mut Opened,
        now: u64,
        link: Link,
        operation_gone: bool,
    ) -> Result<RenewalStep, RenewalError> {
        let registry = &mut self.registry;
        let gateway = async {
            loop {
                let (mut stream, _) = opened.listener.accept().await.unwrap();
                let (head, body) = read_request(&mut stream).await;
                if head.starts_with("GET ") {
                    let response = if operation_gone {
                        status("404 Not Found")
                    } else {
                        json_response(&opened.granted)
                    };
                    stream.write_all(&response).await.unwrap();
                    continue;
                }
                let response = match link {
                    Link::CommitLost => continue,
                    Link::AnswerLost | Link::Up => {
                        let sent: StageCommitRequest = serde_json::from_slice(&body).unwrap();
                        let taken = registry.commit(&client_wg(), &sent.commit, &sent.grant, now);
                        if matches!(link, Link::AnswerLost) {
                            assert!(taken.is_ok(), "{taken:?}");
                            continue;
                        }
                        status(if taken.is_ok() {
                            "204 No Content"
                        } else {
                            "403 Forbidden"
                        })
                    }
                };
                stream.write_all(&response).await.unwrap();
            }
        };
        let active = active(&self.domain);
        tokio::select! {
            step = opened.session.advance(
                &mut self.store,
                &self.identities,
                SUBJECT,
                &active,
                now,
            ) => step,
            () = gateway => unreachable!("the gateway serves until the client is done"),
        }
    }

    fn client_next(&self) -> Option<u64> {
        self.store
            .state()
            .certificates
            .next
            .as_ref()
            .map(|next| next.generation)
    }
}

fn status(line: &str) -> Vec<u8> {
    format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

/// The answer is lost after the gateway committed, then the client retries.
async fn replay_after_a_lost_answer(retried_at: u64, operation_gone: bool) {
    let mut world = World::new();
    let mut opened = world.open(OPENED, 5).await.unwrap();
    let lost = world
        .advance(&mut opened, OPENED, Link::AnswerLost, false)
        .await;
    assert!(matches!(lost, Err(RenewalError::Transport(_))), "{lost:?}");
    assert_eq!(world.client_next(), None);
    assert!(!opened.session.is_over(None, retried_at + 86_400));

    let replayed = world
        .advance(&mut opened, retried_at, Link::Up, operation_gone)
        .await;

    assert!(
        matches!(replayed, Ok(RenewalStep::Committed { generation: 5 })),
        "{replayed:?}"
    );
    assert_eq!(world.client_next(), Some(5));
}

#[tokio::test]
async fn a_lost_answer_is_recovered_within_the_lease() {
    replay_after_a_lost_answer(WITHIN_LEASE, false).await;
}

#[tokio::test]
async fn a_lost_answer_is_recovered_after_the_lease() {
    replay_after_a_lost_answer(AFTER_LEASE, false).await;
}

#[tokio::test]
async fn a_lost_answer_is_recovered_once_the_operation_is_gone() {
    replay_after_a_lost_answer(WITHIN_LEASE, true).await;
}

/// A commit the gateway never received is refused once the lease is over:
/// nothing is promoted and the session is finished.
#[tokio::test]
async fn a_commit_that_never_arrived_is_refused_after_the_lease() {
    let mut world = World::new();
    let mut opened = world.open(OPENED, 5).await.unwrap();
    let lost = world
        .advance(&mut opened, OPENED, Link::CommitLost, false)
        .await;
    assert!(matches!(lost, Err(RenewalError::Transport(_))), "{lost:?}");

    let refused = world
        .advance(&mut opened, AFTER_LEASE, Link::Up, false)
        .await
        .unwrap_err();

    assert!(
        matches!(refused, RenewalError::Refused { status: 403 }),
        "{refused:?}"
    );
    assert!(opened.session.is_over(Some(&refused), AFTER_LEASE));
    assert_eq!(world.client_next(), None);
}

impl World {
    /// The leaf sealed for the candidate, and the stage the client holds.
    fn held(&self) -> (String, Option<Id16>) {
        let sealed = self
            .identities
            .load(&candidate_identity_of(SUBJECT))
            .expect("candidate keys");
        let pending = self.store.state().certificates.pending.as_ref();
        (sealed.pq_certificate, pending.map(|stage| stage.stage_id))
    }
}

/// A commit is lost and Orion restarts: the next grant, which the gateway only
/// issues once it holds nothing, takes the place of the expired candidate.
#[tokio::test]
async fn the_next_grant_replaces_the_candidate_of_a_lost_commit() {
    let mut world = World::new();
    let mut first = world.open(OPENED, 5).await.unwrap();
    let lost = world
        .advance(&mut first, OPENED, Link::CommitLost, false)
        .await;
    assert!(matches!(lost, Err(RenewalError::Transport(_))), "{lost:?}");
    let left = world.held();
    world.restart_client();
    // The clock alone purges nothing.
    assert_eq!(world.held(), left);

    world.registry.purge_expired(AFTER_LEASE).unwrap();
    let mut second = world.open(AFTER_LEASE, 6).await.unwrap();
    let step = world
        .advance(&mut second, AFTER_LEASE, Link::Up, false)
        .await;

    assert!(
        matches!(step, Ok(RenewalStep::Committed { generation: 5 })),
        "{step:?}"
    );
    assert_eq!(world.client_next(), Some(5));
    assert_ne!(world.held().0, left.0);
}

/// A grant the client's store refuses must not overwrite the keys of the
/// candidate it keeps. Here the client's clock is behind the gateway's, so the
/// lease it holds is not over yet.
#[tokio::test]
async fn a_refused_grant_leaves_the_pending_keys_intact() {
    let mut world = World::new();
    let mut first = world.open(OPENED, 5).await.unwrap();
    let lost = world
        .advance(&mut first, OPENED, Link::CommitLost, false)
        .await;
    assert!(matches!(lost, Err(RenewalError::Transport(_))), "{lost:?}");
    let left = world.held();
    world.restart_client();

    world.registry.purge_expired(AFTER_LEASE).unwrap();
    let mut second = world.open(AFTER_LEASE, 6).await.unwrap();
    let refused = world
        .advance(&mut second, WITHIN_LEASE, Link::Up, false)
        .await;

    assert!(
        matches!(refused, Err(RenewalError::Trust(_))),
        "{refused:?}"
    );
    assert_eq!(world.held(), left);
}

/// The gateway took the commit: it issues no further grant, so the candidate
/// and its keys stay.
#[tokio::test]
async fn a_gateway_that_committed_issues_no_replacement() {
    let mut world = World::new();
    let mut first = world.open(OPENED, 5).await.unwrap();
    let lost = world
        .advance(&mut first, OPENED, Link::AnswerLost, false)
        .await;
    assert!(matches!(lost, Err(RenewalError::Transport(_))), "{lost:?}");
    let left = world.held();
    world.restart_client();

    world.registry.purge_expired(AFTER_LEASE).unwrap();
    assert!(world.open(AFTER_LEASE, 6).await.is_err());
    assert_eq!(world.held(), left);
}
