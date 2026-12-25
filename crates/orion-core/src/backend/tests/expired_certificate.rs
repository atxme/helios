//! A withdrawal negotiates nothing: it does not depend on the pinned gateway
//! certificate still being valid (§12.2). Connecting and renewing do.

use super::*;
use aether::key_negotiation::{generate_ml_dsa_87_keypair, issue_pq_certificate, PqCertificate};
use base64::Engine as _;

/// A negotiated data-plane profile whose pinned certificate is properly signed
/// and ends `validity_left` seconds from now.
fn pinned_for(validity_left: i64) -> ClientProfile {
    let mut profile = test_gateway::serve_a_gateway().0;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let settings = profile.key_negotiation.as_mut().unwrap();
    let mut certificate: PqCertificate = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&settings.gateway_pq_certificate)
            .unwrap(),
    )
    .unwrap();
    let (key, public) = generate_ml_dsa_87_keypair().unwrap();
    certificate.ml_dsa_87_public_key = base64::engine::general_purpose::STANDARD.encode(public);
    certificate.not_before_unix = now - 7_200;
    certificate.not_after_unix = now.checked_add_signed(validity_left).unwrap();
    certificate.ml_dsa_87_signature = String::new();
    settings.gateway_pq_certificate = base64::engine::general_purpose::STANDARD
        .encode(serde_json::to_vec(&issue_pq_certificate(certificate, &key).unwrap()).unwrap());
    ClientProfile {
        endpoint: "127.0.0.1:51820".into(),
        preshared_key: secret(NEW_PSK),
        preshared_key_is_negotiated: true,
        ..profile
    }
}

fn expired() -> ClientProfile {
    pinned_for(-3_600)
}

/// The peer was re-registered once, under a key of its own, as it was.
fn assert_withdrawn_from(dry: &DryRunBackend, data_plane: &ClientProfile) {
    let rekeyed = dry.rekeyed_psks();
    assert_eq!(rekeyed.len(), 1, "one re-registration");
    assert!(rekeyed[0].is_some(), "never without a PSK");
    assert!(rekeyed[0] != data_plane.preshared_key);
    let posed = dry.last_rekeyed().expect("the re-registered profile");
    assert_eq!(posed.endpoint, data_plane.endpoint);
    assert_eq!(posed.allowed_ips, data_plane.allowed_ips);
    assert_eq!(posed.address, data_plane.address);
    assert_eq!(posed.peer_public_key, data_plane.peer_public_key);
    assert!(dry.adapter_is_up());
}

fn a_lifetime_ago() -> Pose {
    let mut pose = Pose::now();
    pose.wall -= Duration::from_secs(aether::key_negotiation::NEGOTIATED_PSK_LIFETIME_SECS.into());
    pose
}

#[tokio::test]
async fn an_expired_receipt_is_withdrawn_past_its_certificate() {
    let (dry, _backend, _receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    let data_plane = expired();
    *ctrl.installed.lock().await = Some(InstalledNegotiation::posed(
        [7; 16],
        data_plane.duplicate(),
        data_plane.duplicate(),
        None,
        a_lifetime_ago(),
        None,
    ));

    ctrl.poll_renewal(sink()).await;

    assert_withdrawn_from(&dry, &data_plane);
}

#[tokio::test]
async fn an_aged_candidate_is_withdrawn_past_its_certificate() {
    let (dry, _backend, _receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    let data_plane = expired();
    let mut orphan = OrphanedPsk::candidate(data_plane.duplicate());
    orphan.ageing = Some(renewal::RenewalClock::start(a_lifetime_ago(), None));
    *ctrl.orphaned.lock().await = Some(orphan);

    ctrl.poll_renewal(sink()).await;

    assert_withdrawn_from(&dry, &data_plane);
    assert!(ctrl.orphaned.lock().await.is_none());
}

/// Nothing else is relaxed: the same profile neither mounts, renews its peer,
/// nor connects.
#[tokio::test(start_paused = true)]
async fn an_expired_certificate_still_refuses_every_pose() {
    let (dry, _backend, _receipt) = mounted().await;
    pinned_for(3_600)
        .validate_for_data_plane()
        .expect("only the validity period is at stake");
    let data_plane = expired();
    for refusal in [
        dry.up(&data_plane, &sink()).await,
        dry.rekey_peer(&data_plane, &sink()).await,
    ] {
        let refusal = format!("{:#}", refusal.expect_err("refused"));
        assert!(refusal.contains("validity period"), "{refusal}");
    }

    let ctrl = VpnController::new(dry.clone())
        .with_key_negotiation_identities(test_gateway::serve_a_gateway().1);
    let stored = ClientProfile {
        preshared_key: None,
        preshared_key_is_negotiated: false,
        ..data_plane
    };
    ctrl.connect(stored, sink()).await;
    await_connection(&ctrl).await;

    assert_eq!(ctrl.state(), TunnelState::Failed);
    assert!(dry.rekeyed_psks().is_empty());
    assert!(ctrl.installed.lock().await.is_none());
}

/// A negotiation hands `up` its profile whole, so that the pinned certificate
/// is judged at the pose: only a withdrawal strips the block.
#[tokio::test(start_paused = true)]
async fn a_negotiated_pose_keeps_the_negotiation_block() {
    let (dry, backend, _receipt) = mounted().await;
    let pose = |data_plane: ClientProfile| {
        let backend = Arc::clone(&backend);
        async move {
            pose_and_await_proof(
                &backend,
                &data_plane,
                &sink(),
                &NegotiationProgress::default(),
                Duration::from_millis(10),
            )
            .await
        }
    };

    pose(pinned_for(3_600)).await.expect("the pose is proven");
    let posed = dry.last_upped().expect("the posed profile");
    assert!(posed.key_negotiation.is_some());
    assert!(posed.negotiates());

    let refusal = pose(expired()).await.expect_err("refused");
    assert!(
        format!("{refusal:#}").contains("validity period"),
        "{refusal:#}"
    );
}

/// A narrow-link candidate whose restore is refused stays only until the
/// previous PSK expires.
#[tokio::test(start_paused = true)]
async fn a_refused_restore_leaves_the_candidate_to_the_previous_deadline() {
    let (dry, backend, _receipt) = mounted().await;
    let ctrl = VpnController::new(dry.clone());
    let previous = pinned_for(3_600);
    let receipt = InstalledNegotiation::posed(
        [7; 16],
        previous.duplicate(),
        previous.duplicate(),
        None,
        Pose::now(),
        None,
    );
    let progress = Arc::new(NegotiationProgress::renewal());
    progress.replaces_the_psk_of(Some(&receipt));
    *ctrl.installed.lock().await = Some(receipt);
    dry.hold_handshakes();
    dry.fail_rekeys(true);
    let candidate = previous.duplicate();

    restoring_on_failure(
        &backend,
        previous,
        &sink(),
        owner(),
        Arc::clone(&progress),
        async {
            pose_and_await_proof(
                &backend,
                &candidate,
                &sink(),
                &progress,
                Duration::from_millis(10),
            )
            .await
            .map(|_| ())
        },
    )
    .await
    .expect_err("no handshake proves the candidate");
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(dry.rekeyed_psks().is_empty(), "the restore was refused");

    dry.fail_rekeys(false);
    ctrl.installed.lock().await.as_mut().unwrap().clock =
        renewal::RenewalClock::start(a_lifetime_ago(), None);
    ctrl.poll_renewal(sink()).await;

    assert_withdrawn_from(&dry, &candidate);
}
