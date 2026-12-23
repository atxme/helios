//! Admission pins must never restore a generation the registry has refused.
use super::super::*;
use super::fixtures::*;
use crate::certificates::tests::{peer, state};
use aether::certificates::encoding::{Fingerprint, WireGuardKey};
use helios_provisioning::certificates::{CertificateRegistry, PeerCertificates};

const NEXT_TLS: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn record(fixture: &PqFixture, tls: &str) -> PeerCertificates {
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
    handler.registry = RegistryAccess::Readable(Arc::new(Mutex::new(registry)));
    (handler, plane, directory)
}

async fn revoke(handler: &GatewayHandler) {
    let key = WireGuardKey::parse(CLIENT_KEY).unwrap();
    handler
        .registry
        .readable()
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
            handler.registry = RegistryAccess::Absent;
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
        .readable()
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

/// Replaces the handler's registry with what the daemon would open after the
/// file behind it was damaged.
fn corrupt_and_reopen(handler: &mut GatewayHandler, directory: &tempfile::TempDir) {
    let path = directory.path().join("certificates.json");
    std::fs::write(&path, b"\0not a registry").unwrap();
    handler.registry = crate::certificates::open_registry(&path);
}

#[tokio::test]
async fn unreadable_registry_never_restores_admission_pins() {
    let fixture = pq_fixture();
    for revoked in [true, false] {
        let (mut handler, plane, directory) =
            gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
        if revoked {
            revoke(&handler).await;
        }
        corrupt_and_reopen(&mut handler, &directory);
        assert_refused(&handler, &fixture, CERTIFICATE_FINGERPRINT).await;
        assert!(plane.writes().await.is_empty(), "no PSK may be posed");
    }
}

#[tokio::test]
async fn unreadable_registry_refuses_the_release_of_a_committed_slot() {
    let fixture = pq_fixture();
    let (mut handler, plane, directory) =
        gateway(&fixture, Some(record(&fixture, CERTIFICATE_FINGERPRINT)));
    commit(&handler, &plane, &fixture, [45; 16], PUBLIC_SOURCE).await;
    let committed = plane.writes().await;
    corrupt_and_reopen(&mut handler, &directory);
    assert!(matches!(
        release_in_tunnel(&handler, &fixture, [45; 16]).await,
        Err(PskReleaseRefusal::Rejected)
    ));
    assert_eq!(plane.writes().await, committed, "the slot is untouched");
}

#[test]
fn only_a_missing_registry_file_is_absent() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("certificates.json");
    assert!(matches!(
        crate::certificates::open_registry(&path),
        RegistryAccess::Absent
    ));

    CertificateRegistry::bootstrap(path.clone(), state()).unwrap();
    assert!(matches!(
        crate::certificates::open_registry(&path),
        RegistryAccess::Readable(_)
    ));

    // Present but not readable as a file, whatever the user running the test.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let RegistryAccess::Unreadable(cause) = crate::certificates::open_registry(&path) else {
        panic!("a registry that cannot be read is not absent");
    };
    assert!(cause.contains(&path.display().to_string()), "{cause}");
}

#[cfg(unix)]
#[test]
fn a_dangling_registry_link_is_not_absent() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("certificates.json");
    std::os::unix::fs::symlink(directory.path().join("missing.json"), &path).unwrap();

    let RegistryAccess::Unreadable(cause) = crate::certificates::open_registry(&path) else {
        panic!("a dangling link must not reopen the admission pins");
    };
    assert!(cause.contains(&path.display().to_string()), "{cause}");
}
