//! Admission pins must never restore a generation the registry has refused.
use super::super::*;
use super::fixtures::*;
use super::generation_limits::NetworkConfigEnvironment;
use crate::certificates::tests::{peer, state};
use aether::certificates::encoding::{Fingerprint, WireGuardKey};
use helios_provisioning::certificates::{CertificateRegistry, PeerCertificates};

pub(super) const NEXT_TLS: &str =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) fn record(fixture: &PqFixture, tls: &str) -> PeerCertificates {
    let mut entry = peer();
    entry.name = "orion".into();
    let active = &mut entry.state.active;
    active.tls_certificate_fingerprint = Fingerprint::parse_hex(tls).unwrap();
    active.pq_certificate_fingerprint =
        Fingerprint::parse_hex(&fixture.client_certificate.fingerprint().unwrap()).unwrap();
    active.not_after = test_now() + 100_000;
    entry.active_pq_certificate = fixture.client_certificate.clone();
    entry
}

fn gateway(
    fixture: &PqFixture,
    entry: Option<PeerCertificates>,
) -> (GatewayHandler, TestDataPlane, tempfile::TempDir) {
    let psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (mut handler, plane) = gateway_with(fixture, &psk, ProtectionMode::MlKem);
    let mut state = state();
    if let Some(entry) = entry {
        state.peers.insert(CLIENT_KEY.into(), entry);
    }
    let directory = tempfile::tempdir().unwrap();
    let registry =
        CertificateRegistry::bootstrap(directory.path().join("certificates.json"), state).unwrap();
    handler.registry = Some(Arc::new(Mutex::new(registry)));
    (handler, plane, directory)
}

async fn revoke(handler: &GatewayHandler) {
    let key = WireGuardKey::parse(CLIENT_KEY).unwrap();
    handler
        .registry
        .as_ref()
        .unwrap()
        .lock()
        .await
        .revoke(&key, 1, test_now())
        .unwrap();
}

async fn assert_refused(handler: &GatewayHandler, fixture: &PqFixture, tls: &str) {
    let resolved = handler.resolve_admitted_peer(tls, PUBLIC_SOURCE).await;
    let prepared = handler
        .prepare(tls.into(), PUBLIC_SOURCE, request([42; 16], fixture))
        .await;
    assert!(
        matches!(prepared, Err(PublicError::Rejected)),
        "prepare must reject the certificate"
    );
    assert_eq!(resolved, None);
}

#[tokio::test]
async fn revoked_first_generation_cannot_use_admission_pins() {
    let fixture = pq_fixture();
    let (handler, _plane, _dir) =
        gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
    revoke(&handler).await;
    assert_refused(&handler, &fixture, CERTIFICATE_FINGERPRINT).await;
}

#[tokio::test]
async fn retired_generation_cannot_use_admission_pins() {
    let fixture = pq_fixture();
    let mut replacement = record(&pq_fixture(), NEXT_TLS);
    replacement.state.active.generation += 1;
    let (handler, _plane, _dir) = gateway(&fixture, Some(replacement));
    assert_refused(&handler, &fixture, CERTIFICATE_FINGERPRINT).await;
}

#[tokio::test]
async fn revoked_peer_cannot_release_a_committed_slot() {
    let fixture = pq_fixture();
    let (handler, plane, _dir) = gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
    commit(&handler, &plane, &fixture, [40; 16], PUBLIC_SOURCE).await;
    revoke(&handler).await;
    assert!(matches!(
        release_in_tunnel(&handler, &fixture, [40; 16]).await,
        Err(PskReleaseRefusal::Rejected)
    ));
}

/// Prepares under a favourable registry, withdraws the trust, then confirms.
async fn assert_commit_follows_the_registry(fixture: &PqFixture, revoked: bool) {
    let (handler, plane, _dir) = gateway(fixture, Some(record(fixture, CERTIFICATE_FINGERPRINT)));
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([44; 16], fixture),
        )
        .await
        .expect("prepare");
    plane.handshake_happens().await;
    if revoked {
        revoke(&handler).await;
    }
    let confirmed = handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [44; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await;
    if revoked {
        assert!(matches!(confirmed, Err(PublicError::Rejected)));
    } else {
        assert!(confirmed.is_ok());
    }
}

#[tokio::test]
async fn revocation_during_the_proof_wait_stops_the_commit_despite_admission_pins() {
    let fixture = pq_fixture();
    assert_commit_follows_the_registry(&fixture, false).await;
    assert_commit_follows_the_registry(&fixture, true).await;
}

#[tokio::test]
async fn expired_generation_cannot_use_admission_pins() {
    let fixture = pq_fixture();
    let mut entry = record(&fixture, CERTIFICATE_FINGERPRINT);
    entry.state.active.not_after = test_now() - 1;
    let (handler, _plane, _dir) = gateway(&fixture, Some(entry));
    assert_refused(&handler, &fixture, CERTIFICATE_FINGERPRINT).await;
}

async fn assert_accepted(handler: &GatewayHandler, fixture: &PqFixture, tls: &str) {
    assert_eq!(
        handler
            .resolve_admitted_peer(tls, PUBLIC_SOURCE)
            .await
            .as_deref(),
        Some(CLIENT_KEY)
    );
    handler
        .prepare(tls.into(), PUBLIC_SOURCE, request([43; 16], fixture))
        .await
        .expect("prepare");
    handler
        .rollback([43; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
}

#[tokio::test]
async fn activated_next_generation_is_accepted_despite_old_pins() {
    let fixture = pq_fixture();
    let mut entry = record(&pq_fixture(), CERTIFICATE_FINGERPRINT);
    let mut next = record(&fixture, NEXT_TLS).state.active;
    next.generation += 1;
    entry.state.next = Some(next);
    entry.state.activation_at = Some(test_now() - 1);
    entry.state.retire_active_at = Some(test_now() + 1000);
    entry.staged_pq_certificate = Some(fixture.client_certificate.clone());
    let old_pq = entry.state.active.pq_certificate_fingerprint.to_hex();
    let (handler, _plane, _dir) = gateway(&fixture, Some(entry));
    handler.network.write().await.peers[0].key_negotiation_pq_certificate_sha256 = Some(old_pq);
    assert_accepted(&handler, &fixture, NEXT_TLS).await;
    release_in_tunnel(&handler, &fixture, [43; 16])
        .await
        .unwrap();
}

#[tokio::test]
async fn admission_pins_work_without_a_registry_or_without_a_record() {
    let fixture = pq_fixture();
    for no_registry in [true, false] {
        let (mut handler, plane, _dir) = gateway(&fixture, None);
        if no_registry {
            handler.registry = None;
        }
        assert_eq!(
            handler
                .resolve_admitted_peer(CERTIFICATE_FINGERPRINT, PUBLIC_SOURCE)
                .await
                .as_deref(),
            Some(CLIENT_KEY)
        );
        commit(&handler, &plane, &fixture, [41; 16], PUBLIC_SOURCE).await;
        release_in_tunnel(&handler, &fixture, [41; 16])
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn readmission_requires_replacing_the_revoked_record() {
    let fixture = pq_fixture();
    let old = record(&pq_fixture(), CERTIFICATE_FINGERPRINT);
    let old_pq = old.state.active.pq_certificate_fingerprint.to_hex();
    let (handler, _plane, _dir) = gateway(&fixture, Some(old));
    let mut replacement = network(
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        &fixture.client_certificate.fingerprint().unwrap(),
    )
    .peers
    .remove(0);
    handler.network.write().await.peers[0].key_negotiation_pq_certificate_sha256 = Some(old_pq);
    revoke(&handler).await;
    handler.network.write().await.peers.clear();
    replacement.key_negotiation_certificate_sha256 = Some(NEXT_TLS.into());
    handler.network.write().await.peers.push(replacement);
    // The network reload can precede processing the console admission inbox.
    assert_refused(&handler, &fixture, NEXT_TLS).await;
    let mut generation = record(&fixture, NEXT_TLS).state.active;
    generation.generation = 1;
    handler
        .registry
        .as_ref()
        .unwrap()
        .lock()
        .await
        .admit(
            "orion",
            &WireGuardKey::parse(CLIENT_KEY).unwrap(),
            generation,
            fixture.client_certificate.clone(),
        )
        .unwrap();
    assert_accepted(&handler, &fixture, NEXT_TLS).await;
}

/// Prepares and proves an `ml_kem` candidate for a peer at the `static_psk`
/// floor: the commit left to send raises the floor in `network.toml`.
async fn a_commit_raising_the_floor(
    handler: &GatewayHandler,
    plane: &TestDataPlane,
    fixture: &PqFixture,
) -> aether::key_negotiation::AuthenticatedKeyNegotiationConfirmation {
    handler.network.write().await.peers[0].minimum_key_negotiation_mode =
        Some(ProtectionMode::StaticPsk);
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([45; 16], fixture),
        )
        .await
        .expect("prepare");
    plane.handshake_happens().await;
    authenticate_confirmation(TEST_CHALLENGE, [45; 16], &fixture.client_private_key).unwrap()
}

/// Writes the running configuration to the file, with other pins.
async fn file_with_pins(handler: &GatewayHandler, tls: &str, pq: &str) {
    let mut published = handler.network.read().await.duplicate();
    published.peers[0].key_negotiation_certificate_sha256 = Some(tls.into());
    published.peers[0].key_negotiation_pq_certificate_sha256 = Some(pq.into());
    published.save_for_development().expect("seed the file");
}

/// D-78: the running pins stay in force when the registry contradicts those of
/// the file. Such a file does not refuse the commits of the peer.
#[tokio::test]
async fn pins_the_registry_contradicts_in_the_file_do_not_block_the_commit() {
    let fixture = pq_fixture();
    let (handler, plane, directory) =
        gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let confirmation = a_commit_raising_the_floor(&handler, &plane, &fixture).await;
    file_with_pins(&handler, NEXT_TLS, &"d".repeat(64)).await;

    handler.confirm(confirmation).await.expect("commit");

    let written = std::fs::read_to_string(&path).expect("file");
    assert!(
        written.contains("minimum_key_negotiation_mode = \"ml_kem\""),
        "{written}"
    );
}

/// An admission queued by the console replaces the record: its pins are a new
/// identity, not ones the registry contradicts.
#[tokio::test]
async fn pins_of_a_queued_admission_in_the_file_refuse_the_commit() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let fixture = pq_fixture();
    let (handler, plane, directory) =
        gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let confirmation = a_commit_raising_the_floor(&handler, &plane, &fixture).await;
    let next = pq_fixture();
    let tls = aether::certificates::test_x509::client_material("orion");
    crate::certificates::queue_admission(
        &directory.path().join("certificates.json"),
        &crate::certificates::QueuedAdmission {
            name: "orion".into(),
            client_wg_public_key: CLIENT_KEY.into(),
            tls_certificate: STANDARD.encode(tls.leaf.as_bytes()),
            pq_certificate: STANDARD.encode(serde_json::to_vec(&next.client_certificate).unwrap()),
        },
    )
    .expect("queued");
    file_with_pins(
        &handler,
        &tls.leaf.fingerprint().to_hex(),
        &next.client_certificate.fingerprint().unwrap(),
    )
    .await;
    let written = std::fs::read_to_string(&path).expect("file");

    let refusal = handler.confirm(confirmation).await;

    assert!(matches!(refusal, Err(PublicError::Rejected)), "{refusal:?}");
    assert_eq!(std::fs::read_to_string(&path).expect("file"), written);
}

/// A publication applied between the trust re-read and the floor write does not
/// move the reference: the pins compared are those the re-read saw.
#[tokio::test]
async fn pins_published_after_the_trust_re_read_refuse_the_commit() {
    let fixture = pq_fixture();
    assert_a_late_publication_refuses_the_commit(&fixture, None).await;
}

/// The D-78 exception holds only while the running configuration still carries
/// the pins of the re-read, whatever the registry says of those of the file.
#[tokio::test]
async fn pins_published_after_the_trust_re_read_refuse_the_commit_despite_a_record() {
    let fixture = pq_fixture();
    let entry = record(&fixture, CERTIFICATE_FINGERPRINT);
    assert_a_late_publication_refuses_the_commit(&fixture, Some(entry)).await;
}

async fn assert_a_late_publication_refuses_the_commit(
    fixture: &PqFixture,
    entry: Option<PeerCertificates>,
) {
    let (handler, plane, directory) = gateway(fixture, entry);
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let confirmation = a_commit_raising_the_floor(&handler, &plane, fixture).await;
    file_with_pins(&handler, NEXT_TLS, &"d".repeat(64)).await;
    let written = std::fs::read_to_string(&path).expect("file");
    let handler = Arc::new(handler);

    // The trust re-read holds the running configuration while it waits for the
    // registry; a publication queued then is applied right after it.
    let registry = Arc::clone(handler.registry.as_ref().unwrap());
    let held = registry.lock().await;
    let commit = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { handler.confirm(confirmation).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while handler.network.try_write().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the commit reaches its trust re-read");
    let publication = tokio::spawn({
        let network = Arc::clone(&handler.network);
        async move {
            let mut network = network.write().await;
            network.peers[0].key_negotiation_certificate_sha256 = Some(NEXT_TLS.into());
            network.peers[0].key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
        }
    });
    tokio::task::yield_now().await;
    drop(held);

    publication.await.expect("publication");
    let refusal = commit.await.expect("commit task");

    assert!(matches!(refusal, Err(PublicError::Rejected)), "{refusal:?}");
    assert_eq!(std::fs::read_to_string(&path).expect("file"), written);
}

/// The connection lifetime may destroy a commit at any suspension point. The
/// floor in memory never runs ahead of the one in `network.toml`: the next
/// commit would take it for persisted.
#[tokio::test]
async fn a_cancelled_commit_keeps_the_floor_in_memory_and_in_the_file_in_step() {
    let fixture = pq_fixture();
    let (handler, plane, directory) = gateway(&fixture, None);
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let confirmation = a_commit_raising_the_floor(&handler, &plane, &fixture).await;
    handler
        .network
        .read()
        .await
        .duplicate()
        .save_for_development()
        .expect("seed the file");
    let handler = Arc::new(handler);
    let registry = Arc::clone(handler.registry.as_ref().unwrap());
    let mut held = registry.lock().await;
    let commit = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { handler.confirm(confirmation).await }
    });
    // Hands the registry over one acquisition at a time, until the commit
    // waits for it while holding the configuration for writing.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            for _ in 0..2000 {
                tokio::task::yield_now().await;
                if handler.network.try_read().is_err() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_micros(50)).await;
            }
            drop(held);
            held = registry.lock().await;
        }
    })
    .await
    .expect("the commit reaches the floor write");

    commit.abort();
    assert!(commit.await.unwrap_err().is_cancelled());

    let memory = handler.network.read().await.peers[0].minimum_key_negotiation_mode;
    assert_eq!(memory, Some(ProtectionMode::StaticPsk));
    let written = std::fs::read_to_string(&path).expect("file");
    assert!(
        written.contains("minimum_key_negotiation_mode = \"static_psk\""),
        "{written}"
    );
}

/// The D-78 exception covers pins the registry contradicts, not a pin missing
/// from the file, which a floor would be written into while it stays invalid.
#[tokio::test]
async fn a_file_without_the_tls_pin_refuses_the_commit_despite_a_record() {
    let fixture = pq_fixture();
    let (handler, plane, directory) =
        gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let confirmation = a_commit_raising_the_floor(&handler, &plane, &fixture).await;
    handler
        .network
        .read()
        .await
        .duplicate()
        .save_for_development()
        .expect("seed the file");
    let written: String = std::fs::read_to_string(&path)
        .expect("file")
        .lines()
        .filter(|line| !line.starts_with("key_negotiation_certificate_sha256"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&path, &written).expect("hand edit");

    let refusal = handler.confirm(confirmation).await;

    assert!(matches!(refusal, Err(PublicError::Rejected)), "{refusal:?}");
    assert_eq!(std::fs::read_to_string(&path).expect("file"), written);
}
