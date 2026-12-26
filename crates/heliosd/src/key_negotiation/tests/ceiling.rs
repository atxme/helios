//! The strict ceiling over the PSK withdrawal (§12.3).

use super::super::*;
use super::fixtures::*;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

const GIB: u64 = 1024 * 1024 * 1024;
const HOUR: u64 = 3600;

fn status(total_bytes: u64) -> helios_wireguard::PeerStatus {
    helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .expect("fixture WireGuard key"),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(SystemTime::now()),
        endpoint: None,
        rx_bytes: total_bytes,
        tx_bytes: 0,
    }
}

async fn committed(id: u8) -> (GatewayHandler, TestDataPlane, PqFixture) {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [id; 16], PUBLIC_SOURCE).await;
    plane.report_transfer(10 * GIB).await;
    assert!(handler.reclaimable(&[status(10 * GIB)]).await.is_empty());
    (handler, plane, fixture)
}

/// Ages the judged PSK on the wall clock, the only one a test can move.
async fn posed_ago(handler: &GatewayHandler, age: Duration) {
    let mut transactions = handler.transactions.lock().await;
    let installed = match &mut transactions.slot(CLIENT_KEY).state {
        SlotState::Committed(installed) => installed,
        SlotState::Preparing {
            previous,
            candidate,
            ..
        } => match &mut **previous {
            SlotState::Committed(installed) => installed,
            _ => candidate.as_deref_mut().expect("a dated candidate"),
        },
        _ => panic!("nothing committed"),
    };
    installed.installed_wall = SystemTime::now() - age;
}

/// One pass of what the reclaimer does with `observed`.
async fn pass(handler: &GatewayHandler, total: u64) -> Vec<String> {
    let observed = [status(total)];
    handler.resume_refused_restores().await;
    for (public_key, generation, reason) in handler.reclaimable(&observed).await {
        handler.reclaim(&public_key, generation, reason).await;
    }
    handler.past_ceiling(&observed).await.into_iter().collect()
}

fn blocked() -> Vec<String> {
    vec![CLIENT_KEY.to_string()]
}

#[tokio::test]
async fn the_age_ceiling_blocks_only_once_every_withdrawal_was_refused_past_it() {
    let (handler, plane, _) = committed(70).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(24 * HOUR + 1800)).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "below 25 h");
    posed_ago(&handler, Duration::from_secs(25 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
}

#[tokio::test]
async fn the_byte_ceiling_blocks_a_peer_whose_withdrawal_is_refused() {
    let (handler, plane, _) = committed(71).await;
    plane.start_failing().await;
    plane.report_transfer(129 * GIB).await;
    assert!(pass(&handler, 129 * GIB).await.is_empty(), "below 120 GiB");
    plane.report_transfer(130 * GIB).await;
    assert_eq!(pass(&handler, 130 * GIB).await, blocked());
}

#[tokio::test]
async fn neither_a_clock_stepped_back_nor_a_reset_counter_lifts_the_block() {
    let (handler, plane, _) = committed(72).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    posed_ago(&handler, Duration::ZERO).await;
    assert_eq!(pass(&handler, 0).await, blocked());
}

#[tokio::test]
async fn an_accepted_withdrawal_lifts_the_block() {
    let (handler, plane, _) = committed(73).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    posed_ago(&handler, Duration::ZERO).await;
    plane.stop_failing().await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        transactions.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
}

#[tokio::test]
async fn an_accepted_withdrawal_at_the_ceiling_blocks_nobody() {
    let (handler, _, _) = committed(74).await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
}

#[tokio::test]
async fn a_refused_due_withdrawal_blocks_after_two_unreadable_counters() {
    let (handler, plane, _) = committed(75).await;
    plane.fail_observations().await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "nothing is due");
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "nothing is due");
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(24 * HOUR)).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "one failed read");
    plane.restore_observations().await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "read again");
    plane.fail_observations().await;
    assert!(
        pass(&handler, 10 * GIB).await.is_empty(),
        "the count of failed reads started over"
    );
    assert_eq!(pass(&handler, 10 * GIB).await, blocked(), "two in a row");
}

/// One pass where the peer's last handshake is `at`.
async fn pass_seen(handler: &GatewayHandler, at: SystemTime) -> Vec<String> {
    let mut seen = status(10 * GIB);
    seen.last_handshake = Some(at);
    let observed = [seen];
    for (public_key, generation, reason) in handler.reclaimable(&observed).await {
        handler.reclaim(&public_key, generation, reason).await;
    }
    handler.past_ceiling(&observed).await.into_iter().collect()
}

#[tokio::test]
async fn a_refused_silence_withdrawal_never_cuts_a_peer_that_came_back() {
    let (handler, plane, _) = committed(82).await;
    let silence = Duration::from_secs(400);
    let gone = SystemTime::now() - silence;
    {
        let mut transactions = handler.transactions.lock().await;
        let SlotState::Committed(installed) = &mut transactions.slot(CLIENT_KEY).state else {
            panic!("committed");
        };
        installed.handshake_seen = HandshakeSighting {
            value: Some(gone),
            at: std::time::Instant::now()
                .checked_sub(silence)
                .expect("the clock is older than the silence"),
        };
    }
    plane.start_failing().await;
    let writes = plane.writes().await.len();
    assert!(pass_seen(&handler, gone).await.is_empty());
    assert_eq!(plane.writes().await.len(), writes + 1, "silence: refused");

    plane.fail_observations().await;
    for _ in 0..3 {
        assert!(pass_seen(&handler, SystemTime::now()).await.is_empty());
    }
}

#[tokio::test]
async fn a_refused_volume_withdrawal_is_asked_again_after_a_counter_reset() {
    let (handler, plane, _) = committed(83).await;
    plane.start_failing().await;
    plane.report_transfer(115 * GIB).await;
    assert!(pass(&handler, 115 * GIB).await.is_empty());
    assert_eq!(handler.reclaimable(&[status(0)]).await.len(), 1);
    plane.stop_failing().await;
    plane.report_transfer(0).await;
    assert!(pass(&handler, 0).await.is_empty());
    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        transactions.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
}

#[tokio::test]
async fn a_new_commit_starts_without_the_memory_of_a_refusal() {
    let (handler, plane, fixture) = committed(84).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(24 * HOUR)).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
    plane.stop_failing().await;
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([85; 16], &fixture),
        )
        .await
        .expect("renewal prepared");
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [85; 16], &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await
        .expect("renewal committed");
    assert!(handler.reclaimable(&[status(10 * GIB)]).await.is_empty());
    plane.fail_observations().await;
    for _ in 0..3 {
        assert!(handler.past_ceiling(&[status(10 * GIB)]).await.is_empty());
    }
}

/// The withdrawal a restore owes at once is refused: nothing but that refusal
/// marks the PSK, which is 24 hours old and below the ceiling.
#[tokio::test]
async fn a_withdrawal_refused_right_after_a_restore_counts_as_refused() {
    let (handler, plane, fixture) = committed(86).await;
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([87; 16], &fixture),
        )
        .await
        .expect("renewal prepared");
    posed_ago(&handler, Duration::from_secs(24 * HOUR)).await;
    // Commit, candidate, then the restore: refuse everything after it.
    let withdrawal = plane.pause_before_write(4).await;
    let handler = Arc::new(handler);
    let rollback = {
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            handler
                .rollback([87; 16], TEST_CHALLENGE, None, CLIENT_KEY)
                .await;
        })
    };
    withdrawal.wait_until_entered().await;
    plane.start_failing().await;
    withdrawal.open();
    rollback.await.expect("rollback");
    assert_eq!(plane.writes().await.len(), 4, "the withdrawal was asked");

    plane.fail_observations().await;
    assert!(handler.past_ceiling(&[status(10 * GIB)]).await.is_empty());
    assert_eq!(handler.past_ceiling(&[status(10 * GIB)]).await.len(), 1);
}

#[test]
fn the_reclaimer_writes_to_the_feed_the_orchestrator_reads() {
    let feeds = helios_api::ConsoleFeeds::default();
    let CeilingFeed(sink) = CeilingFeed::of(&feeds);
    sink.want([CLIENT_KEY.to_string()].into());
    assert!(feeds.ceiling.wanted().contains(CLIENT_KEY));
}

#[tokio::test]
async fn a_renewal_keeps_the_block_until_its_commit() {
    let (handler, plane, fixture) = committed(76).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    plane.stop_failing().await;
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([77; 16], &fixture),
        )
        .await
        .expect("renewal prepared");
    assert_eq!(
        handler.past_ceiling(&[status(10 * GIB)]).await.len(),
        1,
        "a candidate not committed lifts nothing"
    );
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [77; 16], &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await
        .expect("renewal committed");
    assert!(handler.past_ceiling(&[status(10 * GIB)]).await.is_empty());
}

#[tokio::test]
async fn a_refused_restore_is_blocked_at_the_ceiling_and_then_withdrawn() {
    let (handler, plane, fixture) = committed(78).await;
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([79; 16], &fixture),
        )
        .await
        .expect("renewal prepared");
    plane.start_failing().await;
    handler
        .rollback([79; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    plane.stop_failing().await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        transactions.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
}

#[tokio::test]
async fn a_removed_peer_is_no_longer_blocked() {
    let (handler, plane, _) = committed(80).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    handler
        .network
        .write()
        .await
        .peers
        .retain(|peer| peer.public_key != CLIENT_KEY);
    handler.revoke_unadmitted().await;
    assert!(handler.past_ceiling(&[status(10 * GIB)]).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_reclaimer_names_the_blocked_peers_and_withdraws_the_name() {
    let (handler, plane, _) = committed(81).await;
    plane.start_failing().await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    let ceiling = handler.ceiling.clone();
    let handler = Arc::new(handler);
    let task = server::spawn_psk_reclaimer(
        Arc::clone(&handler),
        Arc::new(RwLock::new(vec![status(10 * GIB)])),
    );
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(ceiling.wanted().contains(CLIENT_KEY));
    plane.stop_failing().await;
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(ceiling.wanted().is_empty());
    task.abort();
    assert!(task.await.is_err());
}

/// An interface re-created between two polls: the snapshot still carries the
/// counters from before the reset.
#[tokio::test]
async fn a_stale_snapshot_and_one_failed_read_cut_nobody() {
    let (handler, plane, _) = committed(88).await;
    plane.start_failing().await;
    plane.report_transfer(115 * GIB).await;
    assert!(pass(&handler, 115 * GIB).await.is_empty());
    plane.report_transfer(0).await;
    assert!(pass(&handler, 0).await.is_empty());
    plane.fail_observations().await;
    assert!(handler.past_ceiling(&[status(125 * GIB)]).await.is_empty());
}

/// A first negotiation whose candidate was posed and whose restore the data
/// plane refused: nothing is in service but that candidate.
async fn refused_first_negotiation(id: u8) -> (GatewayHandler, TestDataPlane, PqFixture) {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([id; 16], &fixture),
        )
        .await
        .expect("candidate posed");
    plane.start_failing().await;
    handler
        .rollback([id; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
    plane.report_transfer(10 * GIB).await;
    (handler, plane, fixture)
}

#[tokio::test]
async fn the_byte_ceiling_blocks_a_first_candidate_whose_restore_is_refused() {
    let (handler, plane, _) = refused_first_negotiation(90).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "first reading");
    plane.report_transfer(129 * GIB).await;
    assert!(pass(&handler, 129 * GIB).await.is_empty(), "below 120 GiB");
    plane.report_transfer(130 * GIB).await;
    assert_eq!(pass(&handler, 130 * GIB).await, blocked());
}

#[tokio::test]
async fn the_age_ceiling_blocks_a_first_candidate_whose_restore_is_refused() {
    let (handler, _plane, _) = refused_first_negotiation(91).await;
    posed_ago(&handler, Duration::from_secs(25 * HOUR - 60)).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "below 25 h");
    posed_ago(&handler, Duration::from_secs(25 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
}

#[tokio::test]
async fn an_accepted_restore_lifts_the_block_of_a_first_candidate() {
    let (handler, plane, _) = refused_first_negotiation(92).await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    plane.stop_failing().await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
}

#[tokio::test]
async fn removing_the_peer_lifts_the_block_of_a_first_candidate() {
    let (handler, _plane, _) = refused_first_negotiation(93).await;
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert_eq!(pass(&handler, 10 * GIB).await, blocked());
    handler
        .network
        .write()
        .await
        .peers
        .retain(|peer| peer.public_key != CLIENT_KEY);
    handler.revoke_unadmitted().await;
    assert!(handler.past_ceiling(&[status(10 * GIB)]).await.is_empty());
}

/// The commit is of the very PSK that was cut: its volume is still counted
/// from before, and only its withdrawal lifts the block.
#[tokio::test]
async fn committing_a_blocked_first_candidate_does_not_lift_the_block() {
    let (handler, plane, fixture) = refused_first_negotiation(94).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "first reading");
    plane.report_transfer(130 * GIB).await;
    assert_eq!(pass(&handler, 130 * GIB).await, blocked());
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [94; 16], &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await
        .expect("candidate committed by its owner");
    assert_eq!(
        handler
            .past_ceiling(&[status(130 * GIB)])
            .await
            .into_iter()
            .collect::<Vec<_>>(),
        blocked()
    );
    plane.stop_failing().await;
    assert!(pass(&handler, 130 * GIB).await.is_empty());
}

#[tokio::test]
async fn a_first_candidate_due_for_volume_is_blocked_on_unreadable_counters() {
    let (handler, plane, _) = refused_first_negotiation(95).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty(), "first reading");
    plane.report_transfer(110 * GIB).await;
    assert!(
        pass(&handler, 110 * GIB).await.is_empty(),
        "due, below 120 GiB"
    );
    plane.fail_observations().await;
    assert!(
        pass(&handler, 110 * GIB).await.is_empty(),
        "one failed read"
    );
    assert_eq!(pass(&handler, 110 * GIB).await, blocked());
}

#[tokio::test]
async fn a_static_candidate_is_never_cut() {
    let fixture = pq_fixture();
    let previous = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous, ProtectionMode::StaticPsk);
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request_in_mode(
                [97; 16],
                &fixture,
                ProtectionMode::StaticPsk,
                Some(&previous),
            ),
        )
        .await
        .expect("candidate posed");
    plane.start_failing().await;
    handler
        .rollback([97; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
    plane.report_transfer(10 * GIB).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
    plane.report_transfer(200 * GIB).await;
    assert!(pass(&handler, 200 * GIB).await.is_empty());
    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        &transactions.slot(CLIENT_KEY).state,
        SlotState::Preparing {
            candidate: None,
            install_attempted: true,
            ..
        }
    ));
}

/// A preparation still awaiting its confirmation owes no restore.
#[tokio::test]
async fn an_unfinished_preparation_is_not_judged() {
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([98; 16], &fixture),
        )
        .await
        .expect("candidate posed");
    posed_ago(&handler, Duration::from_secs(26 * HOUR)).await;
    assert!(pass(&handler, 10 * GIB).await.is_empty());
}

#[tokio::test]
async fn a_renewal_not_restored_and_due_for_volume_is_blocked_on_unreadable_counters() {
    let (handler, plane, fixture) = committed(99).await;
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([100; 16], &fixture),
        )
        .await
        .expect("renewal prepared");
    plane.start_failing().await;
    handler
        .rollback([100; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
    plane.report_transfer(115 * GIB).await;
    assert!(pass(&handler, 115 * GIB).await.is_empty(), "below 120 GiB");
    plane.fail_observations().await;
    assert!(
        pass(&handler, 115 * GIB).await.is_empty(),
        "one failed read"
    );
    assert_eq!(pass(&handler, 115 * GIB).await, blocked());
}
