//! Integration tests of the periodic PSK reclaimer over the mock data plane.

use super::super::*;
use super::fixtures::*;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

const GIB: u64 = 1024 * 1024 * 1024;

fn status(total_bytes: u64) -> helios_wireguard::PeerStatus {
    helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .expect("fixture WireGuard key"),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(SystemTime::now()),
        endpoint: None,
        rx_bytes: total_bytes / 2,
        tx_bytes: total_bytes - total_bytes / 2,
    }
}

async fn wait_for_write_count(plane: &TestDataPlane, expected: usize) {
    for _ in 0..1_000 {
        if plane.writes().await.len() >= expected {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the reclaimer should attempt the expected data-plane write");
}

async fn wait_for_empty_slot(handler: &GatewayHandler, generation: u64) {
    for _ in 0..1_000 {
        let mut transactions = handler.transactions.lock().await;
        let slot = transactions.slot(CLIENT_KEY);
        if matches!(slot.state, SlotState::Empty) && slot.generation == generation {
            return;
        }
        drop(transactions);
        tokio::task::yield_now().await;
    }
    panic!("the reclaimer should finish the expected slot transition");
}

#[tokio::test(start_paused = true)]
async fn periodic_reclaimer_clears_a_committed_psk_at_the_volume_ceiling() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [60; 16], PUBLIC_SOURCE).await;

    // The first observation establishes the per-slot byte baseline. The next
    // snapshot is exactly 100 GiB above it, the wire policy's hard ceiling.
    assert!(handler.reclaimable(&[status(10 * GIB)]).await.is_empty());
    let peer_runtime = Arc::new(RwLock::new(vec![status(110 * GIB)]));
    let handler = Arc::new(handler);
    let task = server::spawn_psk_reclaimer(Arc::clone(&handler), peer_runtime);

    wait_for_write_count(&plane, 2).await;
    wait_for_empty_slot(&handler, 3).await;
    task.abort();
    assert!(
        task.await.is_err(),
        "the test stops its background reclaimer"
    );

    let writes = plane.writes().await;
    assert_eq!(writes.len(), 2);
    assert!(writes[0].is_some(), "commit installed a candidate PSK");
    assert_eq!(writes[1], None, "reclamation clears the negotiated PSK");
    let mut transactions = handler.transactions.lock().await;
    let slot = transactions.slot(CLIENT_KEY);
    assert!(matches!(slot.state, SlotState::Empty));
    assert_eq!(slot.generation, 3);
}

#[tokio::test(start_paused = true)]
async fn periodic_reclaimer_revokes_a_peer_removed_from_admission() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [61; 16], PUBLIC_SOURCE).await;
    handler
        .network
        .write()
        .await
        .peers
        .retain(|peer| peer.public_key != CLIENT_KEY);

    let handler = Arc::new(handler);
    let task = server::spawn_psk_reclaimer(Arc::clone(&handler), Arc::new(RwLock::new(Vec::new())));
    for _ in 0..1_000 {
        if matches!(
            handler.transactions.lock().await.slot(CLIENT_KEY).state,
            SlotState::Revoked
        ) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        matches!(
            handler.transactions.lock().await.slot(CLIENT_KEY).state,
            SlotState::Revoked
        ),
        "the sweep should revoke an unadmitted slot"
    );
    task.abort();
    assert!(
        task.await.is_err(),
        "the test stops its background reclaimer"
    );

    assert!(
        !handler.static_psks.read().await.contains_key(CLIENT_KEY),
        "revocation discards the cached static baseline"
    );
    assert_eq!(
        plane.writes().await.len(),
        1,
        "the orchestrator already removed the peer"
    );
}

/// AUD-08 D-27: an interrupted clear used to leave the PSK removed from the
/// data plane and still `committed` in the table. The clear now finishes
/// recording what the backend did, whatever happens to the reclaimer.
#[tokio::test(start_paused = true)]
async fn cancellation_after_backend_clear_still_records_the_empty_slot() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [63; 16], PUBLIC_SOURCE).await;
    assert!(handler.reclaimable(&[status(10 * GIB)]).await.is_empty());
    let gate = plane.pause_after_write(2).await;
    let peer_runtime = Arc::new(RwLock::new(vec![status(110 * GIB)]));
    let handler = Arc::new(handler);

    let interrupted = server::spawn_psk_reclaimer(Arc::clone(&handler), Arc::clone(&peer_runtime));
    gate.wait_until_entered().await;
    assert_eq!(
        plane.writes().await.len(),
        2,
        "backend has applied the clear"
    );
    interrupted.abort();
    assert!(interrupted.await.is_err());
    gate.open();

    wait_for_empty_slot(&handler, 3).await;
    let retry = server::spawn_psk_reclaimer(Arc::clone(&handler), peer_runtime);
    tokio::time::sleep(std::time::Duration::from_secs(25)).await;
    retry.abort();
    assert!(retry.await.is_err());
    assert_eq!(
        plane.writes().await.len(),
        2,
        "nothing is left for a later pass to clear"
    );
}

#[tokio::test]
async fn a_reclaimer_decision_cannot_clear_a_newer_committed_generation() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [64; 16], PUBLIC_SOURCE).await;
    assert!(handler.reclaimable(&[status(10 * GIB)]).await.is_empty());
    let stale_decision = handler.reclaimable(&[status(110 * GIB)]).await;
    assert_eq!(stale_decision.len(), 1);

    commit(&handler, &plane, &fixture, [65; 16], TUNNEL_SOURCE).await;
    handler
        .clear_slot(CLIENT_KEY, stale_decision[0].1)
        .await
        .expect("a stale reclamation generation is a no-op");

    assert_eq!(
        plane.writes().await.len(),
        2,
        "the newer PSK remains installed"
    );
    let mut transactions = handler.transactions.lock().await;
    let SlotState::Committed(installed) = &transactions.slot(CLIENT_KEY).state else {
        panic!("the newer transaction must still own the slot");
    };
    assert_eq!(installed.transaction_id, [65; 16]);
}

#[tokio::test(start_paused = true)]
async fn failed_reclamation_write_keeps_the_slot_and_retries_on_the_next_poll() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [62; 16], PUBLIC_SOURCE).await;
    assert!(handler.reclaimable(&[status(10 * GIB)]).await.is_empty());
    plane.start_failing().await;

    let peer_runtime = Arc::new(RwLock::new(vec![status(110 * GIB)]));
    let handler = Arc::new(handler);
    let task = server::spawn_psk_reclaimer(Arc::clone(&handler), peer_runtime);
    wait_for_write_count(&plane, 2).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    {
        let mut transactions = handler.transactions.lock().await;
        assert!(matches!(
            transactions.slot(CLIENT_KEY).state,
            SlotState::Committed(_)
        ));
    }

    plane.stop_failing().await;
    tokio::time::advance(Duration::from_secs(10)).await;
    wait_for_write_count(&plane, 3).await;
    wait_for_empty_slot(&handler, 3).await;
    task.abort();
    assert!(
        task.await.is_err(),
        "the test stops its background reclaimer"
    );

    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        transactions.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
    assert_eq!(transactions.slot(CLIENT_KEY).generation, 3);
    assert_eq!(plane.writes().await.last(), Some(&None));
}

/// AUD-08 D-16: a rollback that restores a `committed` PSK already past its
/// lifetime clears it at once, not at the reclaimer's next poll. The poll is
/// never started here: only the rollback can act.
#[tokio::test]
async fn a_rollback_restoring_an_expired_psk_clears_it_at_once() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [70; 16], PUBLIC_SOURCE).await;

    // A preparation displaces the committed PSK; the restored state is then
    // a day past its lifetime, as after a long suspension.
    let transaction_id = [71; 16];
    let generation = {
        let mut state = handler.transactions.lock().await;
        state.peers.insert(CLIENT_KEY.into());
        let slot = state.slot(CLIENT_KEY);
        let SlotState::Committed(mut installed) =
            std::mem::replace(&mut slot.state, SlotState::Empty)
        else {
            panic!("the commit left a committed slot");
        };
        installed.installed_wall -= Duration::from_secs(24 * 3600);
        slot.generation += 1;
        slot.state = SlotState::Preparing {
            transaction_id,
            server_challenge: TEST_CHALLENGE,
            previous: Box::new(SlotState::Committed(installed)),
            address: "100.64.1.2/32".into(),
            previous_psk: Some(SecretString::new(&previous_psk)),
            install_attempted: false,
            candidate: None,
        };
        slot.generation
    };
    let writes_before = plane.writes().await.len();

    handler
        .abandon(transaction_id, TEST_CHALLENGE, Some(generation), CLIENT_KEY)
        .await;

    let writes = plane.writes().await;
    assert_eq!(
        writes.len(),
        writes_before + 2,
        "the rollback restores the displaced PSK, then clears it as expired: {writes:?}"
    );
    assert_eq!(writes.last(), Some(&None), "the expired PSK is cleared");
    let mut state = handler.transactions.lock().await;
    assert!(
        matches!(state.slot(CLIENT_KEY).state, SlotState::Empty),
        "the rollback applies the expiry it found due, without waiting for a poll"
    );
}

/// Turns the committed slot into a `preparing` one whose displaced state is
/// that PSK, a day past its lifetime. Returns the reserved generation.
async fn prepare_over_an_expired_psk(
    handler: &GatewayHandler,
    previous_psk: &str,
    transaction_id: [u8; 16],
) -> u64 {
    let mut state = handler.transactions.lock().await;
    state.peers.insert(CLIENT_KEY.into());
    let slot = state.slot(CLIENT_KEY);
    let SlotState::Committed(mut installed) = std::mem::replace(&mut slot.state, SlotState::Empty)
    else {
        panic!("the commit left a committed slot");
    };
    installed.installed_wall -= Duration::from_secs(24 * 3600);
    slot.generation += 1;
    slot.state = SlotState::Preparing {
        transaction_id,
        server_challenge: TEST_CHALLENGE,
        previous: Box::new(SlotState::Committed(installed)),
        address: "100.64.1.2/32".into(),
        previous_psk: Some(SecretString::new(previous_psk)),
        install_attempted: false,
        candidate: None,
    };
    slot.generation
}

/// Rolls back a preparation over an expired PSK in a task that is destroyed
/// once the restore has reached the data plane, before its acknowledgement.
/// Returns the generation the preparation reserved.
async fn cancel_a_rollback_of_an_expired_psk(
    handler: &Arc<GatewayHandler>,
    plane: &TestDataPlane,
    previous_psk: &str,
    transaction_id: [u8; 16],
) -> u64 {
    let generation = prepare_over_an_expired_psk(handler, previous_psk, transaction_id).await;

    let gate = plane
        .pause_after_write(plane.writes().await.len() + 1)
        .await;
    let caller = Arc::clone(handler);
    let rollback = tokio::spawn(async move {
        caller
            .abandon(transaction_id, TEST_CHALLENGE, Some(generation), CLIENT_KEY)
            .await;
    });
    tokio::time::timeout(Duration::from_secs(10), gate.wait_until_entered())
        .await
        .expect("the restore reached the data plane");
    rollback.abort();
    assert!(rollback
        .await
        .expect_err("the rollback's caller was cancelled")
        .is_cancelled());
    gate.open();
    generation
}

/// D-72: the expiry check belongs to the task that writes the restore, so a
/// caller destroyed right after the restore cannot leave it to the next poll.
/// The poll is never started here.
#[tokio::test]
async fn a_cancelled_rollback_still_clears_an_expired_restored_psk() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = Arc::new(handler);
    commit(&handler, &plane, &fixture, [80; 16], PUBLIC_SOURCE).await;

    let generation =
        cancel_a_rollback_of_an_expired_psk(&handler, &plane, &previous_psk, [81; 16]).await;

    tokio::time::timeout(
        Duration::from_secs(10),
        wait_for_empty_slot(&handler, generation + 2),
    )
    .await
    .expect("the expired PSK is cleared without a poll");
    assert_eq!(plane.writes().await.last(), Some(&None));
}

/// D-72: with the data plane unreadable at that instant, the lifetime still
/// applies at once.
#[tokio::test]
async fn a_cancelled_rollback_applies_the_lifetime_without_a_reading() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = Arc::new(handler);
    commit(&handler, &plane, &fixture, [82; 16], PUBLIC_SOURCE).await;
    plane.fail_observations().await;

    let generation =
        cancel_a_rollback_of_an_expired_psk(&handler, &plane, &previous_psk, [83; 16]).await;

    tokio::time::timeout(
        Duration::from_secs(10),
        wait_for_empty_slot(&handler, generation + 2),
    )
    .await
    .expect("the expired PSK is cleared without a reading");
    assert_eq!(plane.writes().await.last(), Some(&None));
}

/// D-72: a clear the data plane refuses leaves the restored slot `committed`,
/// so the periodic reclaimer still owns it, and counts no expiry.
#[tokio::test]
async fn a_refused_clear_after_a_restore_keeps_the_slot_committed() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = Arc::new(handler);
    commit(&handler, &plane, &fixture, [84; 16], PUBLIC_SOURCE).await;
    // Write 2 is the restore, write 3 the clear.
    let clear = plane.pause_before_write(3).await;

    let generation =
        cancel_a_rollback_of_an_expired_psk(&handler, &plane, &previous_psk, [85; 16]).await;

    tokio::time::timeout(Duration::from_secs(10), clear.wait_until_entered())
        .await
        .expect("the clear reached the data plane");
    assert!(
        handler.transactions.try_lock().is_err(),
        "the slot stays owned between the decision and the acknowledgement"
    );
    plane.start_failing().await;
    clear.open();

    let mut state = tokio::time::timeout(Duration::from_secs(10), handler.transactions.lock())
        .await
        .expect("the refused clear releases the slot table");
    let slot = state.slot(CLIENT_KEY);
    assert!(matches!(slot.state, SlotState::Committed(_)));
    assert_eq!(slot.generation, generation + 1);
    drop(state);
    let expired = handler
        .rotations
        .summary(std::time::Instant::now(), handler.started)
        .expired;
    assert_eq!(expired, 0, "a PSK that was not cleared did not expire");
}

/// What a publication does between a restore and its expiry check.
enum Publication {
    Removes,
    RemovesThenReadmits,
}

/// The PSK a readmitted peer carries here, which no write of the retired
/// admission may replace.
const READMITTED_PSK: &str = "cmVhZG1pdHRlZC1wZWVyLXBzay0wMTIzNDU2Nzg5MDE=";

/// Restores an expired PSK, applies `publication` before the expiry check can
/// take the slot table, and checks that the data plane refuses the clear.
/// Returns the handler and the generation the preparation reserved.
async fn retire_between_the_restore_and_its_check(
    publication: Publication,
    transaction_ids: [[u8; 16]; 2],
) -> (Arc<GatewayHandler>, TestDataPlane, u64) {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = Arc::new(handler);
    commit(
        &handler,
        &plane,
        &fixture,
        transaction_ids[0],
        PUBLIC_SOURCE,
    )
    .await;
    let transaction_id = transaction_ids[1];
    let generation = prepare_over_an_expired_psk(&handler, &previous_psk, transaction_id).await;

    let gate = plane.pause_after_write(2).await;
    let caller = Arc::clone(&handler);
    let rollback = tokio::spawn(async move {
        caller
            .abandon(transaction_id, TEST_CHALLENGE, Some(generation), CLIENT_KEY)
            .await;
    });
    tokio::time::timeout(Duration::from_secs(10), gate.wait_until_entered())
        .await
        .expect("the restore reached the data plane");
    // The lock is fair: polled once while the restore holds it, this request
    // is served before the expiry check asks for the table.
    let mut queued = Box::pin(Arc::clone(&handler.transactions).lock_owned());
    tokio::select! {
        biased;
        _ = &mut queued => panic!("the restore still owns the slot table"),
        () = std::future::ready(()) => {}
    }
    gate.open();
    let state = tokio::time::timeout(Duration::from_secs(10), queued)
        .await
        .expect("the recorded restore releases the slot table");

    handler.admission_epochs.advance(&[CLIENT_KEY.to_string()]);
    handler.retire_removed([CLIENT_KEY.to_string()]);
    {
        let mut network = handler.network.write().await;
        let mut peer = network.peers.remove(0);
        if matches!(publication, Publication::RemovesThenReadmits) {
            peer.preshared_key = Some(READMITTED_PSK.into());
            network.peers.push(peer);
        }
    }
    drop(state);
    tokio::time::timeout(Duration::from_secs(10), rollback)
        .await
        .expect("the rollback ends")
        .expect("the rollback does not panic");

    assert_eq!(
        plane.writes().await.last(),
        Some(&None),
        "the expiry check attempted its clear"
    );
    assert_eq!(plane.writes().await.len(), 3);
    assert_eq!(
        plane.retired_refusals().await,
        1,
        "the clear named the retired admission and was refused"
    );
    {
        let mut state = handler.transactions.lock().await;
        let slot = state.slot(CLIENT_KEY);
        assert!(matches!(slot.state, SlotState::Committed(_)));
        assert_eq!(slot.generation, generation + 1);
    }
    (handler, plane, generation)
}

/// D-72: a peer removed between the restore and its expiry check keeps its
/// slot for the revocation sweep.
#[tokio::test]
async fn a_peer_removed_before_the_restored_check_is_left_to_the_sweep() {
    let (handler, plane, generation) =
        retire_between_the_restore_and_its_check(Publication::Removes, [[86; 16], [87; 16]]).await;

    handler.revoke_unadmitted().await;

    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    assert!(matches!(slot.state, SlotState::Revoked));
    assert_eq!(slot.generation, generation + 2);
    drop(state);
    assert!(!handler.static_psks.read().await.contains_key(CLIENT_KEY));
    assert_eq!(plane.writes().await.len(), 3, "the sweep writes nothing");
}

/// D-72: a peer removed then readmitted between the restore and its expiry
/// check does not have its new admission's PSK cleared by the old one.
#[tokio::test]
async fn a_peer_readmitted_before_the_restored_check_keeps_its_new_psk() {
    let (handler, plane, generation) = retire_between_the_restore_and_its_check(
        Publication::RemovesThenReadmits,
        [[88; 16], [89; 16]],
    )
    .await;
    assert_eq!(
        handler.network.read().await.peers[0]
            .preshared_key
            .as_ref()
            .map(SecretString::expose),
        Some(READMITTED_PSK)
    );

    handler.revoke_unadmitted().await;

    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    assert!(matches!(slot.state, SlotState::Empty));
    // One step for the revocation, one for the readmission.
    assert_eq!(slot.generation, generation + 3);
    drop(state);
    assert!(!handler.static_psks.read().await.contains_key(CLIENT_KEY));
    assert_eq!(plane.writes().await.len(), 3, "the sweep writes nothing");
}

/// The same rollback with a restored PSK still inside its lifetime keeps it:
/// the immediate check applies only what is due.
#[tokio::test]
async fn a_rollback_restoring_a_fresh_psk_keeps_it() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [72; 16], PUBLIC_SOURCE).await;

    let transaction_id = [73; 16];
    let generation = {
        let mut state = handler.transactions.lock().await;
        state.peers.insert(CLIENT_KEY.into());
        let slot = state.slot(CLIENT_KEY);
        let previous = std::mem::replace(&mut slot.state, SlotState::Empty);
        slot.generation += 1;
        slot.state = SlotState::Preparing {
            transaction_id,
            server_challenge: TEST_CHALLENGE,
            previous: Box::new(previous),
            address: "100.64.1.2/32".into(),
            previous_psk: Some(SecretString::new(&previous_psk)),
            install_attempted: false,
            candidate: None,
        };
        slot.generation
    };

    handler
        .abandon(transaction_id, TEST_CHALLENGE, Some(generation), CLIENT_KEY)
        .await;

    let mut state = handler.transactions.lock().await;
    assert!(
        matches!(state.slot(CLIENT_KEY).state, SlotState::Committed(_)),
        "a restored PSK inside its lifetime stays committed"
    );
}

/// AUD-08 D-16 (review I1): a rollback's reclamation check applies only to the
/// state the rollback restored. If the slot has moved on since, the reading
/// belongs to a state that no longer exists, and nothing may change: neither
/// the newer PSK nor its byte baseline.
#[tokio::test]
async fn a_reclamation_check_for_a_superseded_restore_changes_nothing() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    plane.report_transfer(40 * GIB).await;
    commit(&handler, &plane, &fixture, [74; 16], PUBLIC_SOURCE).await;

    // The reading is lower than the baseline of the newer PSK: a counter that
    // "went backwards" as far as a stale check can tell. Applied to the newer
    // PSK it would move the baseline back.
    let superseded = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation
        - 1;
    plane.report_transfer(0).await;
    let writes_before = plane.writes().await.len();

    handler.reclaim_restored(CLIENT_KEY, superseded).await;

    assert_eq!(
        plane.writes().await.len(),
        writes_before,
        "nothing is written"
    );
    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    let SlotState::Committed(installed) = &slot.state else {
        panic!("the newer committed PSK must survive a superseded check");
    };
    assert_eq!(
        installed.bytes_baseline,
        Some(40 * GIB),
        "the baseline of the newer PSK must not move back"
    );
}

/// AUD-08 D-16 (review M3): a restored PSK whose peer has been silent for
/// longer than the reclamation threshold is reclaimed at once, by the
/// rollback, as the reclaimer would do at its next poll.
#[tokio::test]
async fn a_rollback_restoring_a_silent_peers_psk_reclaims_it_at_once() {
    let fixture = pq_fixture();
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [75; 16], PUBLIC_SOURCE).await;

    // The peer last handshook ten minutes ago, and the committed PSK is
    // older than that: silence, not expiry, is what is due.
    let silent_for = Duration::from_secs(600);
    plane
        .report_last_handshake(SystemTime::now() - silent_for)
        .await;

    let transaction_id = [76; 16];
    let generation = {
        let mut state = handler.transactions.lock().await;
        state.peers.insert(CLIENT_KEY.into());
        let slot = state.slot(CLIENT_KEY);
        let SlotState::Committed(mut installed) =
            std::mem::replace(&mut slot.state, SlotState::Empty)
        else {
            panic!("the commit left a committed slot");
        };
        installed.installed_at -= silent_for;
        installed.installed_wall -= silent_for;
        // The data plane has reported that same handshake all along.
        installed.handshake_seen = HandshakeSighting {
            value: *plane.handshake.lock().await,
            at: installed.installed_at,
        };
        slot.generation += 1;
        slot.state = SlotState::Preparing {
            transaction_id,
            server_challenge: TEST_CHALLENGE,
            previous: Box::new(SlotState::Committed(installed)),
            address: "100.64.1.2/32".into(),
            previous_psk: Some(SecretString::new(&previous_psk)),
            install_attempted: false,
            candidate: None,
        };
        slot.generation
    };

    handler
        .abandon(transaction_id, TEST_CHALLENGE, Some(generation), CLIENT_KEY)
        .await;

    let writes = plane.writes().await;
    assert_eq!(
        writes.last(),
        Some(&None),
        "the silent peer's PSK is cleared"
    );
    let mut state = handler.transactions.lock().await;
    assert!(
        matches!(state.slot(CLIENT_KEY).state, SlotState::Empty),
        "silence is reclaimed by the rollback, without waiting for a poll"
    );
}

/// Runs the reclamation rule on the committed slot with both clocks chosen by
/// the test, which is how a wall clock jump is injected.
async fn due_at(
    handler: &GatewayHandler,
    last_handshake: SystemTime,
    now: std::time::Instant,
    wall: SystemTime,
) -> Option<ReclaimReason> {
    let mut state = handler.transactions.lock().await;
    let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
        panic!("a committed slot is expected");
    };
    // No suspend in these cases: the suspend-inclusive clock ran as far as
    // the monotonic one since the pose.
    let boot = installed
        .installed_boot
        .map(|posed| posed + now.saturating_duration_since(installed.installed_at));
    installed.due_reclamation(
        Some(PeerReading {
            last_handshake: Some(last_handshake),
            transfer_bytes: None,
        }),
        Clocks {
            monotonic: now,
            boot,
            wall,
        },
    )
}

/// A committed `ml_kem` slot, with the handshake its commit observed and the
/// two clocks read right after it.
async fn committed_peer(
    transaction_id: [u8; 16],
) -> (GatewayHandler, SystemTime, std::time::Instant, SystemTime) {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, transaction_id, PUBLIC_SOURCE).await;
    let handshake = plane
        .handshake
        .lock()
        .await
        .expect("the commit observed a handshake");
    (
        handler,
        handshake,
        std::time::Instant::now(),
        SystemTime::now(),
    )
}

const TICK: Duration = Duration::from_secs(10);
const JUMP: Duration = Duration::from_secs(3600);
const STALE: Duration = Duration::from_secs(helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS);

/// D-58: a wall clock stepped forward is not silence of the peer (§12.4).
#[tokio::test]
async fn a_forward_wall_clock_jump_does_not_reclaim_a_peer_that_still_speaks() {
    let (handler, handshake, now, wall) = committed_peer([80; 16]).await;
    assert_eq!(due_at(&handler, handshake, now, wall).await, None);

    let after_jump = wall + TICK + JUMP;
    assert_eq!(
        due_at(&handler, handshake, now + TICK, after_jump).await,
        None,
        "ten seconds of real time cannot make a five-minute silence"
    );
    // The peer handshakes again, stamped by the jumped clock.
    assert_eq!(
        due_at(&handler, after_jump, now + 2 * TICK, after_jump + TICK).await,
        None
    );
}

/// D-58: after a forward jump, a peer that is really gone is still reclaimed,
/// once the threshold has elapsed in real time.
#[tokio::test]
async fn a_peer_gone_across_a_forward_wall_clock_jump_is_reclaimed_after_the_threshold() {
    let (handler, handshake, now, wall) = committed_peer([81; 16]).await;
    assert_eq!(due_at(&handler, handshake, now, wall).await, None);
    assert!(matches!(
        due_at(&handler, handshake, now + STALE + TICK, wall + STALE + TICK + JUMP).await,
        Some(ReclaimReason::Stale { silent_seconds }) if silent_seconds >= STALE.as_secs()
    ));
}

/// D-58: a wall clock stepped back fabricates no silence either.
#[tokio::test]
async fn a_backward_wall_clock_jump_does_not_reclaim() {
    let (handler, handshake, now, wall) = committed_peer([82; 16]).await;
    assert_eq!(due_at(&handler, handshake, now, wall).await, None);
    assert_eq!(
        due_at(&handler, handshake, now + STALE + TICK, wall - JUMP).await,
        None
    );
}

/// D-58: with clocks in step, real silence is reclaimed at the threshold.
#[tokio::test]
async fn real_silence_is_reclaimed_at_the_threshold() {
    let (handler, handshake, now, wall) = committed_peer([83; 16]).await;
    assert_eq!(due_at(&handler, handshake, now, wall).await, None);
    let early = STALE - TICK;
    assert_eq!(
        due_at(&handler, handshake, now + early, wall + early).await,
        None
    );
    let late = STALE + TICK;
    assert!(matches!(
        due_at(&handler, handshake, now + late, wall + late).await,
        Some(ReclaimReason::Stale { .. })
    ));
}

/// D-58: the handshake read at the commit is the first sighting, so silence
/// runs from it even if no earlier reclamation check saw the peer.
#[tokio::test]
async fn silence_is_counted_from_the_handshake_read_at_the_commit() {
    let (handler, handshake, now, wall) = committed_peer([90; 16]).await;
    let late = STALE + TICK;
    assert!(matches!(
        due_at(&handler, handshake, now + late, wall + late).await,
        Some(ReclaimReason::Stale { .. })
    ));
}

fn expired_tally(handler: &GatewayHandler) -> usize {
    handler
        .rotations
        .summary(std::time::Instant::now(), handler.started)
        .expired
        .try_into()
        .expect("the tally fits a usize")
}

/// D-87: a decision the clear does not act on is not an expiry. Only the one
/// that emptied the slot is counted.
#[tokio::test]
async fn a_superseded_reclamation_counts_no_expiry() {
    let (handler, _, _, _) = committed_peer([91; 16]).await;
    let generation = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;

    handler
        .reclaim(CLIENT_KEY, generation - 1, ReclaimReason::Lifetime)
        .await;
    assert_eq!(expired_tally(&handler), 0, "nothing was cleared");

    handler
        .reclaim(CLIENT_KEY, generation, ReclaimReason::Lifetime)
        .await;
    assert_eq!(expired_tally(&handler), 1, "the slot was cleared");

    handler
        .reclaim(CLIENT_KEY, generation + 1, ReclaimReason::Lifetime)
        .await;
    assert_eq!(expired_tally(&handler), 1, "an empty slot cannot expire");
}

/// D-87: a peer that left admission has no PSK left to expire.
#[tokio::test]
async fn reclaiming_a_revoked_peer_counts_no_expiry() {
    let (handler, _, _, _) = committed_peer([92; 16]).await;
    let generation = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;
    handler
        .network
        .write()
        .await
        .peers
        .retain(|peer| peer.public_key != CLIENT_KEY);

    handler
        .reclaim(CLIENT_KEY, generation, ReclaimReason::Lifetime)
        .await;

    assert_eq!(expired_tally(&handler), 0, "the revocation took the slot");
}

const LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// Runs the rule on the committed slot after `asleep` of suspend: only the
/// suspend-inclusive clock has run, and the wall clock reads `wall`.
async fn due_after_suspend(
    handler: &GatewayHandler,
    asleep: Duration,
    wall: SystemTime,
) -> Option<ReclaimReason> {
    let mut state = handler.transactions.lock().await;
    let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
        panic!("a committed slot is expected");
    };
    let boot = installed
        .installed_boot
        .expect("the pose read the suspend-inclusive clock");
    let clocks = Clocks {
        monotonic: installed.installed_at,
        boot: Some(boot + asleep),
        wall,
    };
    installed.due_reclamation(None, clocks)
}

/// D-84: the lifetime runs through a suspend even if the wall clock was
/// stepped back meanwhile (§12.3).
#[tokio::test]
async fn a_suspend_counts_toward_the_lifetime_without_the_wall_clock() {
    let (handler, _, _, wall) = committed_peer([93; 16]).await;
    assert_eq!(
        due_after_suspend(&handler, LIFETIME - JUMP, wall - JUMP).await,
        None
    );
    assert_eq!(
        due_after_suspend(&handler, LIFETIME, wall - JUMP).await,
        Some(ReclaimReason::Lifetime)
    );
}

/// D-84: the wall clock still bounds the lifetime on its own, for a pause no
/// monotonic clock counted. A forward step retires even a present peer.
#[tokio::test]
async fn the_wall_clock_alone_still_ends_the_lifetime() {
    let (handler, _, _, wall) = committed_peer([94; 16]).await;
    assert_eq!(
        due_after_suspend(&handler, TICK, wall + LIFETIME).await,
        Some(ReclaimReason::Lifetime)
    );
}

/// D-84: a clock that cannot be read fails closed, at the pose or afterwards.
#[tokio::test]
async fn an_unreadable_boot_clock_makes_the_psk_due() {
    let (handler, _, now, wall) = committed_peer([95; 16]).await;
    let mut state = handler.transactions.lock().await;
    let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
        panic!("a committed slot is expected");
    };
    let unread = Clocks {
        monotonic: now,
        boot: None,
        wall,
    };
    assert_eq!(
        installed.due_reclamation(None, unread),
        Some(ReclaimReason::Lifetime)
    );
    installed.installed_boot = None;
    assert_eq!(
        installed.due_reclamation(None, Clocks::read()),
        Some(ReclaimReason::Lifetime)
    );
}

/// A restore the data plane refused used to stay owed for ever: the slot kept
/// `preparing`, which no withdrawal looks at, and every later negotiation of
/// the peer was refused until the daemon restarted.
#[tokio::test(start_paused = true)]
async fn a_refused_restore_is_resumed_once_the_data_plane_accepts_writes() {
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(
        &fixture,
        &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        ProtectionMode::MlKem,
    );
    commit(&handler, &plane, &fixture, [66; 16], PUBLIC_SOURCE).await;
    let committed_psk = plane.writes().await[0].clone();
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([67; 16], &fixture),
        )
        .await
        .expect("renewal prepared");
    plane.start_failing().await;
    handler
        .rollback([67; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
    plane.stop_failing().await;

    let handler = Arc::new(handler);
    let task = server::spawn_psk_reclaimer(Arc::clone(&handler), Arc::new(RwLock::new(Vec::new())));
    tokio::time::sleep(Duration::from_secs(25)).await;
    task.abort();
    assert!(task.await.is_err());

    assert_eq!(
        plane.writes().await.last(),
        Some(&committed_psk),
        "the displaced PSK is posed again"
    );
    let mut transactions = handler.transactions.lock().await;
    assert!(matches!(
        transactions.slot(CLIENT_KEY).state,
        SlotState::Committed(_)
    ));
    assert!(!transactions.peers.contains(CLIENT_KEY));
}
