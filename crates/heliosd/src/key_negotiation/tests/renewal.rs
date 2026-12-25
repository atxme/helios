//! In-tunnel PSK renewal: the tunnel path only ever renews.

use super::super::*;
use super::fixtures::*;

fn psk() -> String {
    base64::engine::general_purpose::STANDARD.encode([7u8; 32])
}

#[tokio::test]
async fn an_in_tunnel_negotiation_renews_a_committed_slot() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [30; 16], PUBLIC_SOURCE).await;
    commit(&handler, &plane, &fixture, [31; 16], TUNNEL_SOURCE).await;

    assert_eq!(
        plane.writes().await.len(),
        2,
        "one PSK per committed negotiation"
    );
    let mut state = handler.transactions.lock().await;
    let SlotState::Committed(installed) = &state.slot(CLIENT_KEY).state else {
        panic!("the renewal must leave an owned slot");
    };
    assert_eq!(
        installed.transaction_id, [31; 16],
        "the renewal owns the slot now"
    );
}

#[tokio::test]
async fn an_in_tunnel_negotiation_cannot_post_a_first_psk() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    let refused = handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            TUNNEL_SOURCE,
            request([32; 16], &fixture),
        )
        .await;
    assert!(matches!(refused, Err(PublicError::Rejected)));
    assert!(
        plane.writes().await.is_empty(),
        "nothing may reach the data plane"
    );
    assert!(
        handler.transactions.lock().await.peers.is_empty(),
        "a refused renewal must not keep the peer reserved"
    );
}

#[tokio::test]
async fn a_vip_belonging_to_another_peer_is_not_admitted() {
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    let other = aether::WgPeer {
        name: "other".into(),
        public_key: base64::engine::general_purpose::STANDARD.encode([9u8; 32]),
        address: "100.64.1.3/32".into(),
        address_v6: None,
        admin: false,
        preshared_key: None,
        key_negotiation_certificate_sha256: Some("ff".repeat(32)),
        key_negotiation_pq_certificate_sha256: None,
        minimum_key_negotiation_mode: None,
        admission_id: None,
        persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
    };
    handler.network.write().await.peers.push(other);

    assert_eq!(
        handler
            .resolve_admitted_peer(CERTIFICATE_FINGERPRINT, TUNNEL_SOURCE)
            .await
            .as_deref(),
        Some(CLIENT_KEY)
    );
    assert_eq!(
        handler
            .resolve_admitted_peer(CERTIFICATE_FINGERPRINT, PUBLIC_SOURCE)
            .await
            .as_deref(),
        Some(CLIENT_KEY)
    );
    assert_eq!(
        handler
            .resolve_admitted_peer(CERTIFICATE_FINGERPRINT, "100.64.1.3".parse().unwrap())
            .await,
        None,
        "a certificate cannot negotiate from another peer's VIP"
    );
}

fn installed() -> InstalledPsk {
    InstalledPsk {
        transaction_id: [1; 16],
        public_key: CLIENT_KEY.into(),
        address: "100.64.1.2/32".into(),
        installed_at: std::time::Instant::now(),
        installed_boot: Clocks::read().boot,
        installed_wall: std::time::SystemTime::now(),
        bytes_baseline: None,
        ceiling: Default::default(),
        handshake_seen: HandshakeSighting {
            value: None,
            at: std::time::Instant::now(),
        },
    }
}

const GIB: u64 = 1024 * 1024 * 1024;

#[test]
fn the_first_observation_only_sets_the_baseline() {
    let mut psk = installed();
    assert_eq!(psk.charge_transfer(500 * GIB), None);
    assert_eq!(psk.bytes_baseline, Some(500 * GIB));
    assert_eq!(psk.charge_transfer(599 * GIB), None, "99 GiB carried");
    assert!(psk.charge_transfer(600 * GIB).is_some(), "100 GiB carried");
}

#[test]
fn a_counter_that_went_backwards_rebases_instead_of_reclaiming() {
    let mut psk = installed();
    psk.charge_transfer(90 * GIB);
    assert_eq!(
        psk.charge_transfer(GIB),
        None,
        "peer re-created: counting restarts"
    );
    assert_eq!(psk.bytes_baseline, Some(GIB));
}

fn status(total: u64) -> helios_wireguard::PeerStatus {
    helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .unwrap(),
        allowed_ips: Vec::new(),
        last_handshake: Some(std::time::SystemTime::now()),
        endpoint: None,
        rx_bytes: total / 2,
        tx_bytes: total - total / 2,
    }
}

#[tokio::test]
async fn a_committed_psk_is_reclaimed_at_its_byte_ceiling() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [40; 16], PUBLIC_SOURCE).await;

    assert!(
        handler.reclaimable(&[status(10 * GIB)]).await.is_empty(),
        "baseline"
    );
    assert!(
        handler.reclaimable(&[status(109 * GIB)]).await.is_empty(),
        "99 GiB"
    );
    let reclaimed = handler.reclaimable(&[status(110 * GIB)]).await;
    assert_eq!(reclaimed.len(), 1);
    assert!(
        matches!(reclaimed[0].2, ReclaimReason::Bytes { .. }),
        "the journal names the cause: {reclaimed:?}"
    );
}

/// The journal line is the operator's only account of why a PSK was taken
/// back; pinning the text keeps the cause readable after a refactor.
#[test]
fn the_journal_line_names_the_byte_ceiling_and_the_silence() {
    assert_eq!(
        ReclaimReason::Bytes { carried_gib: 110 }.to_string(),
        "PSK carried 110 GiB, its 100 GiB ceiling, without a renewal"
    );
    assert_eq!(
        ReclaimReason::Stale {
            silent_seconds: 900
        }
        .to_string(),
        format!(
            "no WireGuard handshake for 900 s, past the {} s reclamation threshold",
            helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS
        )
    );
}

/// `/api/status` must not wait on a negotiation holding the slot table: the
/// read answers from the last projection it took, and only an empty cache
/// (before any read succeeded) answers with nothing.
#[tokio::test]
async fn slots_answer_from_the_last_projection_while_the_table_is_busy() {
    use helios_api::key_negotiation::PskTelemetry as _;

    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [50; 16], PUBLIC_SOURCE).await;

    let fresh = handler.slots().await;
    assert_eq!(fresh.len(), 1, "the committed slot is projected");

    let busy = handler.transactions.lock().await;
    let cached = handler.slots().await;
    drop(busy);
    assert_eq!(
        format!("{cached:?}"),
        format!("{fresh:?}"),
        "the busy table is answered from the cache"
    );
}

/// AUD-08 D-15: §12.3 records `rx + tx` at the commit. The baseline used to
/// be the reclaimer's first snapshot, up to ten seconds later, so the
/// traffic of those seconds was never counted against the ceiling.
#[tokio::test]
async fn the_byte_baseline_is_read_at_the_commit() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    plane.report_transfer(40 * GIB).await;
    commit(&handler, &plane, &fixture, [43; 16], PUBLIC_SOURCE).await;

    assert!(
        handler.reclaimable(&[status(139 * GIB)]).await.is_empty(),
        "99 GiB since the commit"
    );
    let reclaimed = handler.reclaimable(&[status(140 * GIB)]).await;
    assert_eq!(reclaimed.len(), 1, "100 GiB since the commit");
}

/// AUD-08 D-14: the lifetime counts from the pose, and on both clocks.
/// `Instant` stops while Linux is suspended; a deadline read on it alone
/// let a suspended gateway keep a PSK past 24 hours.
#[tokio::test]
async fn the_lifetime_counts_from_the_pose_and_through_a_suspension() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &psk(), ProtectionMode::MlKem);
    let transaction_id = [44; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .expect("prepare");
    let posed_by = std::time::Instant::now();
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await
        .expect("commit");

    {
        let mut state = handler.transactions.lock().await;
        let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
            panic!("committed slot");
        };
        assert!(
            installed.installed_at <= posed_by,
            "the clock starts at the pose, not at the commit"
        );
        // What a day of suspension looks like from inside: the wall clock
        // moved on, the monotonic one did not.
        installed.installed_wall -= std::time::Duration::from_secs(24 * 3600);
    }
    let reclaimed = handler.reclaimable(&[status(0)]).await;
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].2, ReclaimReason::Lifetime, "{reclaimed:?}");
}
