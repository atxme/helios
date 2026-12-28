//! PSK transactions: ownership, rollback, commit, release and reclamation.

use super::super::*;
use super::fixtures::*;
use super::generation_limits::NetworkConfigEnvironment;

#[tokio::test]
async fn unconfirmed_transaction_restores_the_previous_slot() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([1; 16], &fixture),
        )
        .await
        .unwrap();
    handler
        .rollback([1; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;

    let writes = plane.writes().await;
    assert_eq!(writes.len(), 2, "one candidate posed, one restore");
    assert!(
        writes[0].as_deref().is_some_and(|psk| psk != previous_psk),
        "preparation posts the freshly derived candidate"
    );
    assert_eq!(
        writes[1],
        Some(previous_psk),
        "rollback must put the peer's previous PSK back"
    );
}

#[tokio::test]
async fn a_rollback_after_the_commit_leaves_the_slot_alone() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([2; 16], &fixture),
        )
        .await
        .unwrap();
    // The client handshakes with the candidate PSK before confirming; the
    // gateway will refuse to sign without seeing it.
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [2; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .unwrap();
    // A rollback attempted after the commit must find nothing. This test
    // asserted the exact opposite in v4, where a commit that failed to
    // reach the client restored the previous slot — leaving that client
    // holding a valid, verifiable commit against a gateway that had undone
    // everything. Choosing one semantics is the whole point of v5's point
    // of no return.
    handler
        .rollback([2; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;

    assert_eq!(
        plane.writes().await.len(),
        1,
        "nothing may touch the slot after the commit is signed"
    );
    let mut state = handler.transactions.lock().await;
    assert!(state.active.is_empty());
    let slot = state.slot(CLIENT_KEY);
    assert_eq!(
        slot.generation, 2,
        "two transitions are recorded: reserving the slot for the candidate, then committing \
             it. The reservation counts — it is what makes every actor holding the previous \
             generation a no-op from the moment the candidate is posed."
    );
    let SlotState::Committed(installed) = &slot.state else {
        panic!("a committed ml_kem negotiation must leave an owned slot");
    };
    assert_eq!(
        installed.transaction_id, [2; 16],
        "the receipt names the transaction a release will have to quote"
    );
}

/// A peer left fail-closed by a rollback whose restore failed is still
/// committed by its owner's confirm, once the handshake proves the candidate
/// the data plane holds. The failed restore never ran the record closure, so
/// the reservation and the `active` record survive; nothing else can pose.
#[tokio::test]
async fn a_fail_closed_peer_is_committed_by_its_owners_proven_confirm() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([30; 16], &fixture),
        )
        .await
        .unwrap();
    let candidate = plane.writes().await[0].clone();
    assert!(
        candidate.as_deref().is_some_and(|psk| psk != previous_psk),
        "preparation posed the candidate"
    );

    // The restore is refused by the data plane: the rollback cannot finish.
    plane.start_failing().await;
    handler
        .rollback([30; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;

    {
        let writes = plane.writes().await;
        assert_eq!(writes.len(), 2, "one candidate posed, one refused restore");
        assert_eq!(
            writes[1],
            Some(previous_psk.clone()),
            "the refused restore is still logged as an attempt"
        );
        let mut state = handler.transactions.lock().await;
        let slot = state.slot(CLIENT_KEY);
        assert!(
            matches!(
                &slot.state,
                SlotState::Preparing { transaction_id, .. } if *transaction_id == [30; 16]
            ),
            "a failed restore leaves the slot preparing under the same transaction"
        );
    }
    assert!(
        handler
            .prepare(
                CERTIFICATE_FINGERPRINT.into(),
                PUBLIC_SOURCE,
                request([31; 16], &fixture),
            )
            .await
            .is_err(),
        "a fail-closed peer refuses another preparation while its reservation stands"
    );
    assert_eq!(
        plane.writes().await.len(),
        2,
        "the refused preparation posed nothing"
    );

    let in_memory = || async {
        handler.network.read().await.peers[0]
            .preshared_key
            .as_ref()
            .map(|psk| psk.expose().to_string())
    };
    assert_eq!(
        in_memory().await,
        Some(previous_psk.clone()),
        "a refused restore leaves the previous PSK in memory"
    );

    // The data plane takes writes again and the client handshakes with the
    // candidate it still holds. Its owner's confirm proves that and commits.
    plane.stop_failing().await;
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [30; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .expect("the owner's proven confirm commits the fail-closed peer");

    assert_eq!(
        in_memory().await,
        Some(previous_psk.clone()),
        "a confirm writes nothing, memory included"
    );
    // Only the candidate was acknowledged: the restore above was refused.
    let writes = plane.writes().await;
    assert_eq!(writes.len(), 2, "a confirm poses nothing");
    assert_eq!(
        writes[0], candidate,
        "the last acknowledged write is the candidate"
    );
    let mut state = handler.transactions.lock().await;
    assert!(state.active.is_empty(), "no record survives the commit");
    let slot = state.slot(CLIENT_KEY);
    let SlotState::Committed(installed) = &slot.state else {
        panic!("the confirm must leave the slot committed on the candidate");
    };
    assert_eq!(installed.transaction_id, [30; 16]);
    drop(state);

    assert!(
        handler
            .prepare(
                CERTIFICATE_FINGERPRINT.into(),
                PUBLIC_SOURCE,
                request([32; 16], &fixture),
            )
            .await
            .is_ok(),
        "a committed peer is no longer reserved as in progress"
    );
}

#[tokio::test]
async fn certificate_mismatch_never_reaches_the_data_plane() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    assert!(matches!(
        handler
            .prepare("b".repeat(64), PUBLIC_SOURCE, request([3; 16], &fixture))
            .await,
        // Coarse on purpose: an unknown peer and a mismatched certificate
        // must be indistinguishable from the public boundary.
        Err(PublicError::Rejected)
    ));
    assert!(plane.writes().await.is_empty());
}

#[tokio::test]
async fn a_mode_below_the_peer_floor_is_refused() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    // `static_psk` under an `ml_kem` floor. This test used to present a
    // `classic` request; that mode is now refused at the decoder, one
    // layer earlier, which would have made the floor itself untested.
    assert!(matches!(
        handler
            .prepare(
                CERTIFICATE_FINGERPRINT.into(),
                PUBLIC_SOURCE,
                request_in_mode(
                    [4; 16],
                    &fixture,
                    ProtectionMode::StaticPsk,
                    Some(&previous_psk),
                ),
            )
            .await,
        // v4 answered `downgrade` here, which let anyone read a peer's
        // security floor off the public port.
        Err(PublicError::Rejected)
    ));
    assert!(plane.writes().await.is_empty());
}

#[test]
fn committed_modes_only_raise_the_persistent_floor() {
    let mut configured = network("static", &"a".repeat(64));
    assert_eq!(
        elevate_security_floor(&mut configured, CLIENT_KEY, ProtectionMode::MlKem).unwrap(),
        Some(ProtectionMode::StaticPsk)
    );
    assert_eq!(
        configured.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
    assert_eq!(
        elevate_security_floor(&mut configured, CLIENT_KEY, ProtectionMode::StaticPsk).unwrap(),
        None
    );
    assert_eq!(
        configured.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
}

#[test]
fn a_peer_without_a_floor_is_not_given_one_by_a_negotiation() {
    let mut configured = network("static", &"a".repeat(64));
    configured.peers[0].minimum_key_negotiation_mode = None;
    assert!(matches!(
        elevate_security_floor(&mut configured, CLIENT_KEY, ProtectionMode::MlKem),
        Err(PublicError::Rejected)
    ));
    assert_eq!(configured.peers[0].minimum_key_negotiation_mode, None);
}

#[tokio::test(start_paused = true)]
async fn a_confirmation_without_a_fresh_handshake_is_refused() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([9; 16], &fixture),
        )
        .await
        .unwrap();
    // Everything a stolen TLS + ML-DSA identity can produce, and nothing
    // more: the confirmation verifies, but the peer's WireGuard key was
    // never used, so the data plane reports no handshake.
    let refusal = handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [9; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await;

    assert!(
        matches!(refusal, Err(PublicError::Rejected)),
        "a confirmation the data plane cannot corroborate must not be signed"
    );
}

/// Reproduces ETAT-03 (formal campaign, AUD-08 D-01/D-03): the contract
/// (§11.2) takes the reference observation "immediately before the pose"
/// and holds that a handshake after the pose "has necessarily used the
/// candidate". The gateway reads the reference before deriving, signing and
/// awaiting the data plane, so a handshake the genuine client completes with
/// the *previous* PSK in that window is taken for proof of the candidate.
#[tokio::test(start_paused = true)]
async fn a_handshake_with_the_previous_psk_before_the_pose_is_not_proof() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = std::sync::Arc::new(handler);
    let transaction_id = [41; 16];
    let gate = plane.pause_before_write(1).await;

    let confirmation =
        authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
            .unwrap();

    let prepare_handler = std::sync::Arc::clone(&handler);
    let prepare = tokio::spawn(async move {
        prepare_handler
            .prepare(
                CERTIFICATE_FINGERPRINT.into(),
                PUBLIC_SOURCE,
                request(transaction_id, &fixture),
            )
            .await
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        gate.wait_until_entered(),
    )
    .await
    .expect("the reference was read and the candidate write is pending");
    assert!(
        plane.writes().await.is_empty(),
        "the data plane still holds the previous PSK"
    );
    // The genuine client's routine handshake, made with the previous PSK.
    plane.handshake_happens().await;
    gate.open();
    prepare
        .await
        .expect("prepare task")
        .expect("prepare succeeds");
    assert!(plane
        .writes()
        .await
        .first()
        .and_then(Option::as_deref)
        .is_some_and(|candidate| candidate != previous_psk));

    // No handshake with the candidate ever happens: only a party holding the
    // stolen TLS + ML-DSA identity confirms.
    let refusal = handler.confirm(confirmation).await;

    assert!(
        matches!(refusal, Err(PublicError::Rejected)),
        "a handshake made with the previous PSK before the pose must not prove the candidate, \
         got {:?}",
        refusal.as_ref().map(|_| "a signed commit")
    );
}

/// The reference handshake is read once the candidate is posed. A backend
/// that cannot be read then leaves nothing to prove a commit against, so the
/// pose is undone before the client is ever answered.
#[tokio::test]
async fn an_unreadable_data_plane_after_the_pose_rolls_the_candidate_back() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    plane.fail_observations().await;

    let refusal = handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([42; 16], &fixture),
        )
        .await;

    assert!(matches!(refusal, Err(PublicError::Internal)));
    let writes = plane.writes().await;
    assert_eq!(writes.len(), 2, "candidate posed, then restored");
    assert!(writes[0]
        .as_deref()
        .is_some_and(|candidate| candidate != previous_psk));
    assert_eq!(writes[1], Some(previous_psk));
    let mut state = handler.transactions.lock().await;
    assert!(state.active.is_empty());
    assert!(matches!(&state.slot(CLIENT_KEY).state, SlotState::Empty));
}

#[tokio::test]
async fn a_committed_static_psk_is_configuration_not_an_owned_slot() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    // Floor already at `static_psk`, so the commit raises nothing: this
    // test is about what the slot holds, not about persisting a floor.
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::StaticPsk);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request_in_mode(
                [10; 16],
                &fixture,
                ProtectionMode::StaticPsk,
                Some(&previous_psk),
            ),
        )
        .await
        .unwrap();
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [10; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .unwrap();

    {
        let mut state = handler.transactions.lock().await;
        assert!(
            matches!(state.slot(CLIENT_KEY).state, SlotState::ConfiguredStatic),
            "a static PSK belongs to the configuration, not to the transaction"
        );
    }

    // A peer that has been silent for far longer than the reclamation
    // threshold. An ml_kem slot would be cleared; this one must not be,
    // because nothing would ever put the operator's value back.
    let ancient = helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .unwrap(),
        allowed_ips: vec!["100.64.1.2/32".into()],
        last_handshake: Some(
            std::time::SystemTime::now()
                - std::time::Duration::from_secs(
                    helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS * 10,
                ),
        ),
        endpoint: None,
        rx_bytes: 0,
        tx_bytes: 0,
    };
    assert!(
        handler.reclaimable(&[ancient]).await.is_empty(),
        "reclamation must never destroy a configured static PSK"
    );
}

#[tokio::test]
async fn a_stale_actor_cannot_clear_a_slot_that_moved_on() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([11; 16], &fixture),
        )
        .await
        .unwrap();
    let stale = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [11; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .unwrap();

    let before = plane.writes().await.len();
    // A release or a reclamation decided from the pre-commit view. It must
    // not reach the data plane: the slot it saw no longer exists.
    handler.clear_slot(CLIENT_KEY, stale).await.unwrap();

    assert_eq!(
        plane.writes().await.len(),
        before,
        "an actor holding an old generation must not touch the data plane"
    );
    let mut state = handler.transactions.lock().await;
    assert!(matches!(
        state.slot(CLIENT_KEY).state,
        SlotState::Committed(_)
    ));
}

#[tokio::test]
async fn a_failed_clear_leaves_the_slot_owned_rather_than_orphaned() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request_in_mode([12; 16], &fixture, ProtectionMode::MlKem, None),
        )
        .await
        .unwrap();
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [12; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .unwrap();

    let generation = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;
    plane.start_failing().await;
    assert!(
        handler.clear_slot(CLIENT_KEY, generation).await.is_err(),
        "a data plane that refuses the write must be reported, not ignored"
    );

    // The record survives the failure. Dropping it first — the earlier
    // order — left the PSK posed with nothing pointing at it: a retried
    // release answered "released" without clearing anything, and
    // reclamation no longer knew the slot existed.
    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    assert_eq!(
        slot.generation, generation,
        "a failed write is not a transition"
    );
    assert!(
        matches!(slot.state, SlotState::Committed(_)),
        "the slot must stay owned so the next attempt can still clear it"
    );
}

/// The interleaving the generation was introduced for, but which reading
/// it without taking it never stopped.
///
/// A peer whose handshake has aged past the reclamation threshold
/// renegotiates. The reclaimer's ten-second snapshot still shows the old,
/// stale handshake, and the slot record still described the *displaced*
/// PSK — so the reclamation matched the current generation, cleared the
/// data plane, and wiped a candidate that was about to commit. Naming the
/// slot `preparing` from the moment it is reserved is what removes the
/// match.
#[tokio::test]
async fn a_candidate_being_prepared_is_not_reclaimable() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([20; 16], &fixture),
        )
        .await
        .unwrap();

    let ancient = helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .unwrap(),
        endpoint: None,
        last_handshake: Some(
            std::time::SystemTime::now()
                - std::time::Duration::from_secs(
                    helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS * 10,
                ),
        ),
        allowed_ips: Vec::new(),
        rx_bytes: 0,
        tx_bytes: 0,
    };
    assert!(
        handler.reclaimable(&[ancient]).await.is_empty(),
        "a slot a transaction is preparing has an owner and a deadline of its own; the \
             reclaimer must leave it to them"
    );

    // And the candidate is still the only thing the data plane was told.
    assert_eq!(plane.writes().await.len(), 1);
}

fn handshake_aged(secs: u64) -> helios_wireguard::PeerStatus {
    helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .unwrap(),
        endpoint: None,
        last_handshake: Some(std::time::SystemTime::now() - std::time::Duration::from_secs(secs)),
        allowed_ips: Vec::new(),
        rx_bytes: 0,
        tx_bytes: 0,
    }
}

/// Records the snapshot's handshake as the one the data plane has reported
/// since the slot's `installed_at`, for a test that backdates it.
async fn unchanged_since_install(
    handler: &GatewayHandler,
    snapshot: &helios_wireguard::PeerStatus,
) {
    let mut state = handler.transactions.lock().await;
    let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
        panic!("a committed slot is expected");
    };
    installed.handshake_seen = HandshakeSighting {
        value: snapshot.last_handshake,
        at: installed.installed_at,
    };
}

/// The field incident: Orion reconnects after an hour away and renews
/// twice within seconds.
///
/// The reclaimer's snapshot predates both commits and still carries the
/// handshake of the previous session. The generation it reads is the
/// current one, so nothing downstream stops it: the slot was cleared three
/// seconds after a commit that had just proved a fresh handshake, the
/// tunnel fell, and the next renewal was refused for want of a committed
/// slot. A handshake older than the slot says nothing about the slot.
#[tokio::test]
async fn a_handshake_older_than_the_slot_does_not_reclaim_it() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [21; 16], PUBLIC_SOURCE).await;
    commit(&handler, &plane, &fixture, [22; 16], TUNNEL_SOURCE).await;

    let previous_session = handshake_aged(helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS * 16);
    assert!(
        handler.reclaimable(&[previous_session]).await.is_empty(),
        "a slot committed seconds ago cannot have gone without a handshake for longer"
    );
}

#[tokio::test]
async fn a_slot_without_a_handshake_since_its_commit_is_reclaimed() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [23; 16], PUBLIC_SOURCE).await;
    let threshold = std::time::Duration::from_secs(helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS);
    {
        let mut state = handler.transactions.lock().await;
        let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
            panic!("the commit must leave an owned slot");
        };
        installed.installed_at -= threshold;
    }
    let snapshot = handshake_aged(threshold.as_secs() * 16);
    unchanged_since_install(&handler, &snapshot).await;

    let reclaimed = handler.reclaimable(&[snapshot]).await;
    assert_eq!(
        reclaimed.len(),
        1,
        "silent since its commit: the peer is gone"
    );
    assert!(
        matches!(reclaimed[0].2, ReclaimReason::Stale { .. }),
        "the journal names the cause: {reclaimed:?}"
    );
}

/// The other stale actor: a `release` naming the PSK the candidate
/// displaced.
///
/// It authenticates, it names a transaction the gateway really did commit,
/// and it arrives while the next negotiation is in flight. Honouring it
/// clears the data plane under a candidate whose handshake proof may
/// already be in — leaving the gateway free to sign a commit for a PSK it
/// no longer holds.
#[tokio::test]
async fn a_release_naming_the_displaced_psk_cannot_wipe_the_candidate() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    // First negotiation, committed: it owns the slot.
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([21; 16], &fixture),
        )
        .await
        .unwrap();
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [21; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .unwrap();

    // Second negotiation, in flight: its candidate is on the data plane.
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([22; 16], &fixture),
        )
        .await
        .unwrap();
    let candidate = plane.writes().await.last().cloned().flatten();
    let generation = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;

    // The delayed release for the first transaction lands now.
    handler.clear_slot(CLIENT_KEY, generation).await.unwrap();

    assert_eq!(
        plane.writes().await.last().cloned().flatten(),
        candidate,
        "the candidate must still be the last thing the data plane was told"
    );
    let mut state = handler.transactions.lock().await;
    assert!(
        matches!(
            state.slot(CLIENT_KEY).state,
            SlotState::Preparing { transaction_id, .. } if transaction_id == [22; 16]
        ),
        "the slot belongs to the transaction preparing it, not to the one it displaced"
    );
}

/// A `prepare` destroyed after it posed its candidate and before it
/// recorded anything.
///
/// This is what the absolute connection deadline used to do — it dropped
/// the future, and dropping a future runs nothing. The undo therefore
/// cannot depend on the transaction record: it is driven off the slot,
/// which names its own owner.
#[tokio::test]
async fn a_transaction_that_was_never_recorded_is_still_undone() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([23; 16], &fixture),
        )
        .await
        .unwrap();
    // Exactly what a cancellation between `install` and the insert leaves
    // behind: a posed candidate and no record of it.
    handler.transactions.lock().await.active.remove(&[23; 16]);

    handler
        .rollback([23; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;

    assert_eq!(
        plane.writes().await.last().cloned().flatten(),
        Some(previous_psk),
        "the displaced PSK must come back even with no transaction to read it from"
    );
    let mut state = handler.transactions.lock().await;
    assert!(
        !state.peers.contains(CLIENT_KEY),
        "the reservation must go too, or that peer never negotiates again"
    );
    let slot = state.slot(CLIENT_KEY);
    assert!(matches!(
        slot.state,
        SlotState::ConfiguredStatic | SlotState::Empty
    ));
    // The rest period is owed by the *slot*, not by the transaction
    // record. A destroyed preparation may not have inserted that record
    // yet, so the slot is the only reliable witness that a backend write
    // was attempted and that §11.3 therefore requires a rest.
    assert!(
        slot.resting_until.is_some(),
        "a candidate that reached the data plane rests the peer, whatever is left of its \
             transaction record"
    );
}

/// §11.1, priority 2: a `release` arriving during `preparing` is a no-op.
///
/// Only a `committed` state whose owner the release names exactly is
/// withdrawn. A candidate belongs to the connection preparing it, and that
/// connection already has an exit path for every way it can end — its
/// rollback guard, which survives even the destruction of its task.
/// Letting a second message cancel a candidate gave one slot two writers
/// with no ordering between them; the client sends no release before its
/// own commit, so the only callers left would be stale or forged.
#[tokio::test]
async fn a_release_arriving_during_preparation_touches_nothing() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([26; 16], &fixture),
        )
        .await
        .unwrap();
    let candidate = plane.writes().await.last().cloned().flatten();

    release_in_tunnel(&handler, &fixture, [26; 16])
        .await
        .unwrap();

    assert_eq!(
        plane.writes().await.last().cloned().flatten(),
        candidate,
        "the candidate must still be the last thing the data plane was told"
    );

    // And the connection that posed it can still confirm: nothing took
    // its slot away.
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [26; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .expect("a no-op release must not cost the transaction its commit");
}

/// A connection may be cancelled while `prepare` is still deriving
/// material, before the candidate reaches the backend.
///
/// Cancelling the slot is not enough by itself: the suspended preparation
/// must re-check ownership immediately before its write, otherwise it
/// resumes after rollback and installs a candidate for a transaction that
/// no longer exists.
#[tokio::test]
async fn a_rolled_back_preparation_cannot_install_its_candidate_late() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let candidate = base64::engine::general_purpose::STANDARD.encode([8u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [27; 16];
    let generation = {
        let mut state = handler.transactions.lock().await;
        state.peers.insert(CLIENT_KEY.into());
        let slot = state.slot(CLIENT_KEY);
        slot.generation += 1;
        slot.state = SlotState::Preparing {
            transaction_id,
            server_challenge: TEST_CHALLENGE,
            previous: Box::new(SlotState::Empty),
            address: "100.64.1.2/32".into(),
            previous_psk: Some(SecretString::new(&previous_psk)),
            install_attempted: false,
            candidate: None,
        };
        slot.generation
    };

    // The rollback wins while the original preparation is suspended.
    handler
        .abandon(transaction_id, TEST_CHALLENGE, None, CLIENT_KEY)
        .await;
    let writes_after_rollback = plane.writes().await.len();

    let result = handler
        .install_candidate(
            transaction_id,
            CLIENT_KEY,
            "100.64.1.2/32",
            generation,
            ProtectionMode::MlKem,
            Some(SecretString::new(candidate)),
            None,
            |handshake_at_pose| Transaction {
                public_key: CLIENT_KEY.into(),
                address: "100.64.1.2/32".into(),
                client_pq_public_key: fixture.client_certificate.ml_dsa_87_public_key.clone(),
                mode: ProtectionMode::MlKem,
                server_challenge: TEST_CHALLENGE,
                generation,
                handshake_at_pose,
                posed_at: std::time::Instant::now(),
                posed_boot: Clocks::read().boot,
                posed_wall: std::time::SystemTime::now(),
                client_certificate: fixture.client_certificate.clone(),
                certificate_sha256: CERTIFICATE_FINGERPRINT.into(),
            },
        )
        .await;

    assert!(matches!(result, Err(PublicError::Rejected)));
    assert_eq!(
        plane.writes().await.len(),
        writes_after_rollback,
        "a preparation that lost its slot must never reach the backend"
    );
    assert!(
        !handler
            .transactions
            .lock()
            .await
            .active
            .contains_key(&transaction_id),
        "a cancelled preparation must not recreate its transaction record"
    );
}

/// If confirmation wins before the release is serialized, the release
/// must act on the now-committed owner rather than on an obsolete snapshot
/// that still called it a candidate.
#[tokio::test]
async fn a_release_after_commit_clears_the_same_transaction() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [28; 16];

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .unwrap();
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .unwrap();

    release_in_tunnel(&handler, &fixture, transaction_id)
        .await
        .unwrap();

    assert_eq!(
        plane.writes().await.last().cloned().flatten(),
        None,
        "a release serialized after commit must clear that committed PSK"
    );
    let mut state = handler.transactions.lock().await;
    assert!(matches!(state.slot(CLIENT_KEY).state, SlotState::Empty));
}

/// §7.5 (D-202): the answer to a signed release never tells its caller what
/// the slot held. One that names the committed owner and fails to clear it
/// answers as every no-op does, keeps the slot's record, and a later release
/// clears it.
#[tokio::test]
async fn a_release_that_fails_to_clear_answers_as_a_no_op() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [29; 16];
    commit(&handler, &plane, &fixture, transaction_id, PUBLIC_SOURCE).await;
    let writes_before = plane.writes().await.len();

    plane.start_failing().await;
    assert_eq!(
        release_in_tunnel(&handler, &fixture, transaction_id).await,
        Ok(()),
        "a failed clear must answer as a release that names no owner"
    );
    assert_eq!(
        release_in_tunnel(&handler, &fixture, [30; 16]).await,
        Ok(())
    );
    // One clearing write tried, and refused; none for the stale release.
    let writes = plane.writes().await;
    assert_eq!(writes.len(), writes_before + 1);
    assert_eq!(writes.last().cloned().flatten(), None);
    assert!(matches!(
        &handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Committed(installed) if installed.transaction_id == transaction_id
    ));

    plane.stop_failing().await;
    release_in_tunnel(&handler, &fixture, transaction_id)
        .await
        .unwrap();
    assert_eq!(plane.writes().await.last().cloned().flatten(), None);
    assert!(matches!(
        handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
}

/// §4.5 and §11.3 (D-204): once its connection is closed, a peer no longer
/// holds a place while the gateway waits for its handshake.
#[tokio::test]
async fn a_confirmation_whose_peer_left_is_refused_without_waiting_for_the_proof() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [31; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .unwrap();

    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        handler.confirm_unless_departed(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .unwrap(),
            Box::pin(std::future::ready(())),
        ),
    )
    .await
    .expect("refused long before the 45 s of the proof");
    assert!(matches!(refused, Err(PublicError::Rejected)));
    // Left to the caller's rollback, like every refusal.
    assert!(matches!(
        handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Preparing { .. }
    ));
}

/// §11.5: a handshake already proven commits, whether or not the peer is still
/// there to receive the commit.
#[tokio::test]
async fn a_proven_confirmation_commits_although_its_peer_left() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [32; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .unwrap();
    plane.handshake_happens().await;

    handler
        .confirm_unless_departed(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .unwrap(),
            Box::pin(std::future::ready(())),
        )
        .await
        .expect("a proven candidate is committed");
    assert!(matches!(
        &handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Committed(installed) if installed.transaction_id == transaction_id
    ));
}

/// §11.5: the same when the proof and the departure come between the same two
/// reads of the data plane.
#[tokio::test]
async fn a_proof_that_comes_as_the_peer_leaves_is_still_committed() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [33; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .unwrap();

    // Looked at only once a first read has found no handshake.
    let departed = Box::pin(async { plane.handshake_happens().await });
    handler
        .confirm_unless_departed(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .unwrap(),
            departed,
        )
        .await
        .expect("a proven candidate is committed");
}

/// §4.5: a rollback that had already posed a candidate rests the peer.
///
/// A stolen negotiation identity without the peer's WireGuard key can
/// never commit, but nothing stopped it posing and rolling back a
/// candidate as fast as the round-trip allowed — which keeps a working
/// slot in permanent oscillation.
#[tokio::test]
async fn a_rolled_back_candidate_rests_the_peer() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, _plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([24; 16], &fixture),
        )
        .await
        .unwrap();
    handler
        .rollback([24; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;

    let refusal = handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([25; 16], &fixture),
        )
        .await;
    assert!(
        matches!(refusal, Err(PublicError::Rejected)),
        "the next attempt waits out the rest period"
    );
    assert!(
        !handler.transactions.lock().await.peers.contains(CLIENT_KEY),
        "a refusal during the rest period must not leave the peer reserved"
    );
}

/// Removes the test peer from admission, as a reload of `network.toml` does.
async fn remove_from_admission(handler: &GatewayHandler) {
    handler
        .network
        .write()
        .await
        .peers
        .retain(|peer| peer.public_key != CLIENT_KEY);
}

/// §11.1 priority 1: no rollback decided before the removal recreates the
/// peer's previous PSK.
///
/// The candidate is posed, then the operator removes the peer. Its
/// connection's rollback guard fires afterwards, as it does on any timeout:
/// without the revocation it would put the displaced PSK back on the data
/// plane for a peer nobody admits any more.
#[tokio::test]
async fn a_rollback_after_removal_restores_nothing() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([40; 16], &fixture),
        )
        .await
        .unwrap();
    let reserved = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;
    remove_from_admission(&handler).await;
    handler
        .rollback([40; 16], TEST_CHALLENGE, None, CLIENT_KEY)
        .await;

    assert_eq!(
        plane.writes().await.len(),
        1,
        "only the candidate reached the data plane; the rollback must not restore anything"
    );
    let mut state = handler.transactions.lock().await;
    assert!(state.active.is_empty() && !state.peers.contains(CLIENT_KEY));
    let slot = state.slot(CLIENT_KEY);
    assert!(matches!(slot.state, SlotState::Revoked));
    assert!(slot.generation > reserved);
}

/// A removal between the handshake proof and the signature ends without a
/// commit: the gateway must not sign for a peer it no longer admits.
#[tokio::test]
async fn a_removed_peer_is_not_committed() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([41; 16], &fixture),
        )
        .await
        .unwrap();
    plane.handshake_happens().await;
    remove_from_admission(&handler).await;

    assert!(handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [41; 16], &fixture.client_private_key)
                .unwrap(),
        )
        .await
        .is_err());
    let mut state = handler.transactions.lock().await;
    assert!(matches!(state.slot(CLIENT_KEY).state, SlotState::Revoked));
}

/// The sweep revokes a slot no actor touches, and drops the static PSK
/// baseline with it; a `release` naming the old transaction is then a no-op.
#[tokio::test]
async fn the_sweep_revokes_a_committed_slot_and_its_static_baseline() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [42; 16], PUBLIC_SOURCE).await;
    remove_from_admission(&handler).await;

    handler.revoke_unadmitted().await;

    assert!(matches!(
        handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Revoked
    ));
    assert!(
        !handler.static_psks.read().await.contains_key(CLIENT_KEY),
        "a removed peer's static PSK must not slide back onto its key at re-admission"
    );
    let writes = plane.writes().await.len();
    let _ = release_in_tunnel(&handler, &fixture, [42; 16]).await;
    assert_eq!(plane.writes().await.len(), writes);
}

/// Revocation is terminal until the key is admitted again, and a new
/// admission starts from an empty slot rather than from what the removed
/// peer held.
#[tokio::test]
async fn a_readmitted_peer_negotiates_from_an_empty_slot() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [43; 16], PUBLIC_SOURCE).await;
    let readmitted = handler.network.read().await.duplicate();
    remove_from_admission(&handler).await;
    handler.revoke_unadmitted().await;
    let revoked = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;

    *handler.network.write().await = readmitted;
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([44; 16], &fixture),
        )
        .await
        .expect("a re-admitted peer negotiates again");

    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    assert!(slot.generation > revoked);
    assert!(matches!(
        &slot.state,
        SlotState::Preparing { previous, .. } if matches!(**previous, SlotState::Empty)
    ));
}

#[tokio::test]
async fn reclaim_reasons_are_typed() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [24; 16], PUBLIC_SOURCE).await;
    {
        let mut state = handler.transactions.lock().await;
        let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
            panic!("the commit must leave an owned slot");
        };
        installed.installed_at -= std::time::Duration::from_secs(24 * 3600);
    }

    let reclaimed = handler.reclaimable(&[]).await;
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].2, ReclaimReason::Lifetime);
    assert_eq!(
        reclaimed[0].2.to_string(),
        "PSK reached its 24 h lifetime without a renewal",
        "the journal line is unchanged"
    );

    let threshold = std::time::Duration::from_secs(helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS);
    let (stale_handler, stale_plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(
        &stale_handler,
        &stale_plane,
        &fixture,
        [25; 16],
        PUBLIC_SOURCE,
    )
    .await;
    {
        let mut state = stale_handler.transactions.lock().await;
        let SlotState::Committed(installed) = &mut state.slot(CLIENT_KEY).state else {
            panic!("the commit must leave an owned slot");
        };
        installed.installed_at -= threshold;
    }
    let snapshot = handshake_aged(threshold.as_secs() * 16);
    unchanged_since_install(&stale_handler, &snapshot).await;
    let reclaimed = stale_handler.reclaimable(&[snapshot]).await;
    assert_eq!(reclaimed.len(), 1);
    assert!(
        matches!(reclaimed[0].2, ReclaimReason::Stale { .. }),
        "a silent peer is not a rotation that failed: {reclaimed:?}"
    );
}

/// AUD-08 D-09: the QUIC layer arms its rollback guard before `prepare`,
/// keyed on the client-chosen transaction identifier. A second connection of
/// the same peer replaying an identifier still in flight was refused, then
/// its guard undid the first connection's candidate. The slot now names the
/// connection that reserved it.
#[tokio::test]
async fn a_refused_replay_cannot_roll_back_the_reservation_it_replayed() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [41; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .expect("the first connection reserves the slot");
    let replay_challenge = [6; SERVER_CHALLENGE_LEN];
    assert!(handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request_on_connection(
                transaction_id,
                &fixture,
                ProtectionMode::MlKem,
                None,
                replay_challenge,
            ),
        )
        .await
        .is_err());

    // What the refused connection's guard does next.
    handler
        .rollback(transaction_id, replay_challenge, None, CLIENT_KEY)
        .await;

    assert_eq!(plane.writes().await.len(), 1, "the candidate stays posed");
    {
        let mut state = handler.transactions.lock().await;
        assert!(state.active.contains_key(&transaction_id));
        assert!(matches!(
            &state.slot(CLIENT_KEY).state,
            SlotState::Preparing { transaction_id: owner, .. } if *owner == transaction_id
        ));
    }
    plane.handshake_happens().await;
    handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await
        .expect("the reserving connection still commits");
}

/// AUD-08 D-04: §11.2 puts the generation check first. The gateway used to
/// read the data plane before noticing that the slot had moved on; the
/// refusal must now come before any handshake read.
#[tokio::test]
async fn a_confirmation_for_a_moved_slot_is_refused_before_reading_the_data_plane() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [42; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .expect("prepare");
    handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation += 1;
    plane.handshake_happens().await;
    // A read would now fail with `Internal`; only the early check answers
    // `Rejected`.
    plane.fail_observations().await;

    let refused = handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await;
    assert!(matches!(refused, Err(PublicError::Rejected)), "{refused:?}");
}

/// The race of AUD-08 D-21 is lost by one path round trip, not by seconds: a
/// handshake recorded 30 ms after the confirmation is proven within tens of
/// milliseconds, where a fixed 200 ms tick added up to 200 ms to the
/// connection.
#[tokio::test(start_paused = true)]
async fn a_handshake_recorded_one_round_trip_late_is_proven_without_a_full_tick() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = std::sync::Arc::new(handler);
    let transaction_id = [46; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .expect("prepare");
    let confirmation =
        authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
            .expect("confirmation");
    let confirming = std::sync::Arc::clone(&handler);
    let confirm = tokio::spawn(async move { confirming.confirm(confirmation).await });

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    plane.handshake_happens().await;
    let recorded = tokio::time::Instant::now();
    confirm
        .await
        .expect("confirm task")
        .expect("the late record proves the handshake");
    let waited = recorded.elapsed();
    assert!(
        waited < std::time::Duration::from_millis(60),
        "proved {waited:?} after the record"
    );
}

/// AUD-08 D-21: the gateway read the data plane once. As WireGuard
/// responder it may record the handshake a moment after the client, which
/// confirms as soon as it sees it; that race rolled back a valid candidate.
/// The read is now repeated within the confirmation delay.
#[tokio::test(start_paused = true)]
async fn a_handshake_the_gateway_records_after_the_confirmation_still_proves() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let handler = std::sync::Arc::new(handler);
    let transaction_id = [45; 16];
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .expect("prepare");
    let confirmation =
        authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
            .expect("confirmation");
    let confirming = std::sync::Arc::clone(&handler);
    let confirm = tokio::spawn(async move { confirming.confirm(confirmation).await });

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(!confirm.is_finished(), "the gateway is still waiting");
    plane.handshake_happens().await;

    confirm
        .await
        .expect("confirm task")
        .expect("the late record still proves the handshake");
}

/// A rollback undoes the reservation it names by transaction, challenge and
/// generation (contract §11.1: only while the slot is still `preparing` with
/// the same generation and the same transaction). A slot that is `preparing`
/// for the same transaction at another generation is not that reservation,
/// so the rollback must change nothing.
#[tokio::test]
async fn a_rollback_naming_another_generation_is_a_no_op() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let transaction_id = [28; 16];
    let reserved = {
        let mut state = handler.transactions.lock().await;
        state.peers.insert(CLIENT_KEY.into());
        let slot = state.slot(CLIENT_KEY);
        slot.generation += 1;
        slot.state = SlotState::Preparing {
            transaction_id,
            server_challenge: TEST_CHALLENGE,
            previous: Box::new(SlotState::Empty),
            address: "100.64.1.2/32".into(),
            previous_psk: Some(SecretString::new(&previous_psk)),
            install_attempted: false,
            candidate: None,
        };
        slot.generation
    };
    let writes_before = plane.writes().await.len();

    // The generation the rollback names is not the one the slot holds.
    handler
        .abandon(
            transaction_id,
            TEST_CHALLENGE,
            Some(reserved + 1),
            CLIENT_KEY,
        )
        .await;

    let mut state = handler.transactions.lock().await;
    assert!(
        matches!(
            &state.slot(CLIENT_KEY).state,
            SlotState::Preparing { transaction_id: owner, .. } if *owner == transaction_id
        ),
        "a rollback at another generation must leave the reservation in place"
    );
    assert_eq!(state.slot(CLIENT_KEY).generation, reserved);
    assert!(state.peers.contains(CLIENT_KEY));
    drop(state);
    assert_eq!(
        plane.writes().await.len(),
        writes_before,
        "a rollback at another generation must not touch the data plane"
    );
}

/// The generation `prepare` returns is the one its reservation holds, so a
/// rollback given that generation restores the slot. Given another one it
/// writes nothing. This is the value the connection guard receives.
#[tokio::test]
async fn a_rollback_given_the_generation_prepare_returned_restores_the_slot() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let prepared = handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([29; 16], &fixture),
        )
        .await
        .unwrap();
    let reserved = prepared.reserved_generation;

    handler
        .rollback([29; 16], TEST_CHALLENGE, Some(reserved + 1), CLIENT_KEY)
        .await;
    assert_eq!(
        plane.writes().await.len(),
        1,
        "a rollback at another generation writes nothing: only the candidate was posed"
    );

    handler
        .rollback([29; 16], TEST_CHALLENGE, Some(reserved), CLIENT_KEY)
        .await;
    let writes = plane.writes().await;
    assert_eq!(writes.len(), 2, "one candidate posed, one restore");
    assert_eq!(
        writes[1],
        Some(previous_psk),
        "the rollback for the reserved generation must put the previous PSK back"
    );
}

/// Takes the test peer out of admission, as a published configuration does,
/// and gives it back for the readmission that follows.
async fn drop_and_keep_peer(handler: &GatewayHandler) -> aether::WgPeer {
    let mut network = handler.network.write().await;
    let index = network
        .peers
        .iter()
        .position(|peer| peer.public_key == CLIENT_KEY)
        .expect("the test peer is admitted");
    network.peers.remove(index)
}

/// §11.1 priority 1 (D-17): a peer removed by a published configuration and
/// readmitted before any section or revocation sweep runs must not reuse the
/// baseline of its previous admission.
#[tokio::test]
async fn a_readmission_after_a_published_removal_reuses_no_baseline() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [42; 16], PUBLIC_SOURCE).await;
    let committed = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;

    // One published configuration drops the peer; the next one readmits it.
    // Nothing runs in between: no section, no sweep.
    let mut peer = drop_and_keep_peer(&handler).await;
    // What the orchestrator does at the publication that drops the peer.
    handler.retire_removed([CLIENT_KEY.to_string()]);
    // The readmitting configuration carries no runtime secret.
    peer.preshared_key = None;
    handler.network.write().await.peers.push(peer);

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([43; 16], &fixture),
        )
        .await
        .expect("the readmitted peer reserves a slot");

    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    assert!(
        slot.generation > committed,
        "the readmission must start a new generation"
    );
    match &slot.state {
        SlotState::Preparing {
            previous,
            previous_psk,
            ..
        } => {
            assert!(
                matches!(previous.as_ref(), SlotState::Empty),
                "the readmitted slot must not keep the old committed admission"
            );
            assert!(
                previous_psk.is_none(),
                "a rollback of the readmitted peer must not restore a PSK of the old admission"
            );
        }
        _ => panic!("expected a reservation"),
    }
    drop(state);
    assert!(
        !handler.static_psks.read().await.contains_key(CLIENT_KEY),
        "the static PSK cache must not keep the old baseline across a removal"
    );
}

/// D-17: a revocation cancelled while it waits for the static PSK cache must
/// leave its retirement in place. The next settlement, here the sweep, then
/// revokes the slot and clears the cache: the old admission must not survive
/// the cancellation.
#[tokio::test]
async fn a_cancelled_revocation_keeps_its_retirement() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [44; 16], PUBLIC_SOURCE).await;
    let committed = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;

    let peer = drop_and_keep_peer(&handler).await;
    handler.retire_removed([CLIENT_KEY.to_string()]);
    handler.network.write().await.peers.push(peer);

    {
        // Holding the cache lock makes the revocation wait; the request is
        // cancelled while it waits.
        let _cache = handler.static_psks.write().await;
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            handler.prepare(
                CERTIFICATE_FINGERPRINT.into(),
                PUBLIC_SOURCE,
                request([45; 16], &fixture),
            ),
        )
        .await;
        assert!(cancelled.is_err(), "the revocation must still be waiting");
    }
    // The next settlement of the peer revokes the old admission.
    handler.revoke_unadmitted().await;

    {
        let mut state = handler.transactions.lock().await;
        let slot = state.slot(CLIENT_KEY);
        assert!(
            slot.generation > committed,
            "the revocation after a cancellation must advance the generation"
        );
        assert!(
            !matches!(slot.state, SlotState::Committed(_)),
            "the old committed admission must not survive a cancelled revocation"
        );
    }
    assert!(
        !handler.static_psks.read().await.contains_key(CLIENT_KEY),
        "the cached PSK baseline must be cleared by the revocation"
    );

    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([46; 16], &fixture),
        )
        .await
        .expect("the readmitted peer reserves a slot after the cancellation");
}

/// D-17: the sweep settles the retirement of a peer readmitted since, so no
/// mark outlives a sweep period.
#[tokio::test]
async fn the_sweep_settles_the_retirement_of_a_readmitted_peer() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    commit(&handler, &plane, &fixture, [47; 16], PUBLIC_SOURCE).await;
    let committed = handler
        .transactions
        .lock()
        .await
        .slot(CLIENT_KEY)
        .generation;

    let peer = drop_and_keep_peer(&handler).await;
    handler.retire_removed([CLIENT_KEY.to_string()]);
    handler.network.write().await.peers.push(peer);

    handler.revoke_unadmitted().await;

    assert!(
        handler.retired.lock().unwrap().is_empty(),
        "the sweep must consume the retirement of a readmitted peer"
    );
    let mut state = handler.transactions.lock().await;
    let slot = state.slot(CLIENT_KEY);
    assert!(slot.generation > committed);
    assert!(matches!(slot.state, SlotState::Empty));
    drop(state);
    assert!(!handler.static_psks.read().await.contains_key(CLIENT_KEY));
}

/// D-12: the client's certificate expires while its transaction is preparing.
/// The commit re-reads the client's trust at the instant it is made, refuses
/// it, and the slot comes back to the previous PSK.
#[tokio::test]
async fn a_client_certificate_that_expires_while_preparing_does_not_commit() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture_expiring_after(test_now() + 2);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::StaticPsk);

    let prepared = handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([40; 16], &fixture),
        )
        .await
        .expect("the certificate is valid when the request is made");
    plane.handshake_happens().await;
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;

    let refusal = handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [40; 16], &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await;

    assert!(
        matches!(refusal, Err(PublicError::Rejected)),
        "an expired client certificate must not commit"
    );
    assert!(
        matches!(
            handler.transactions.lock().await.slot(CLIENT_KEY).state,
            SlotState::Preparing { .. }
        ),
        "a refused commit leaves the candidate for its caller to roll back"
    );
    // The connection guard rolls back on a refused confirmation, with the
    // generation prepare reserved.
    handler
        .rollback(
            [40; 16],
            TEST_CHALLENGE,
            Some(prepared.reserved_generation),
            CLIENT_KEY,
        )
        .await;
    assert_eq!(
        plane.writes().await.last(),
        Some(&Some(previous_psk)),
        "the rollback restores the previous PSK"
    );
    assert!(matches!(
        handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
    assert_eq!(
        handler.network.read().await.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::StaticPsk),
        "a refused commit must not raise the security floor"
    );
}

/// D-12, the pinned identity: the client's PQ pin is replaced while its
/// transaction is preparing, and the peer stays admitted. The commit reads
/// the pin again, refuses it, and the slot comes back to the previous PSK.
#[tokio::test]
async fn a_client_whose_pinned_identity_changes_while_preparing_does_not_commit() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    let prepared = handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([42; 16], &fixture),
        )
        .await
        .expect("the pin matches when the request is made");
    plane.handshake_happens().await;
    handler
        .network
        .write()
        .await
        .peers
        .iter_mut()
        .find(|peer| peer.public_key == CLIENT_KEY)
        .expect("the peer stays admitted")
        .key_negotiation_pq_certificate_sha256 = Some("00".repeat(32));

    let refusal = handler
        .confirm(
            authenticate_confirmation(TEST_CHALLENGE, [42; 16], &fixture.client_private_key)
                .expect("confirmation"),
        )
        .await;

    assert!(
        matches!(refusal, Err(PublicError::Rejected)),
        "a client whose pinned identity changed must not commit"
    );
    handler
        .rollback(
            [42; 16],
            TEST_CHALLENGE,
            Some(prepared.reserved_generation),
            CLIENT_KEY,
        )
        .await;
    assert_eq!(
        plane.writes().await.last(),
        Some(&Some(previous_psk)),
        "the rollback restores the previous PSK"
    );
    assert!(matches!(
        handler.transactions.lock().await.slot(CLIENT_KEY).state,
        SlotState::Empty
    ));
}

/// D-12, the other side: a client whose certificate is still valid at the
/// commit commits as before.
#[tokio::test]
async fn a_client_still_valid_at_the_commit_commits() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture_expiring_after(test_now() + 3600);
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);

    commit(&handler, &plane, &fixture, [41; 16], PUBLIC_SOURCE).await;

    let mut state = handler.transactions.lock().await;
    assert!(matches!(
        state.slot(CLIENT_KEY).state,
        SlotState::Committed(_)
    ));
}

/// A candidate carries the epoch of its reservation, not the one current when
/// it is sent. Holding the static PSK cache stops the reservation under the
/// transaction lock; the next holder of that lock, queued meanwhile, moves the
/// epoch before the candidate is emitted.
#[tokio::test]
async fn a_candidate_carries_the_epoch_of_its_reservation() {
    async fn within<T>(step: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(10), step)
            .await
            .expect("the expected step must complete")
    }

    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (mut handler, _plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    let (psk_tx, mut installs) = mpsc::channel(8);
    handler.psk_tx = psk_tx;
    let handler = Arc::new(handler);

    let cache = handler.static_psks.write().await;
    let preparation = tokio::spawn({
        let handler = Arc::clone(&handler);
        let request = request([50; 16], &fixture);
        async move {
            handler
                .prepare(CERTIFICATE_FINGERPRINT.into(), PUBLIC_SOURCE, request)
                .await
                .is_ok()
        }
    });
    within(async {
        while handler.transactions.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let advance = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move {
            let _state = handler.transactions.lock().await;
            handler.admission_epochs.advance(&[CLIENT_KEY.to_string()]);
        }
    });
    // Lets the task take its place in the lock's queue.
    tokio::task::yield_now().await;
    drop(cache);

    let candidate = within(installs.recv()).await.expect("candidate request");
    within(advance).await.expect("epoch task");
    assert_eq!(handler.admission_epochs.current(CLIENT_KEY), 1);
    assert_eq!(candidate.admission_epoch, 0);

    candidate.reply.send(Ok(())).expect("handler awaits");
    assert!(within(preparation).await.expect("preparation task"));
}

/// The candidate is on the data plane by then: a gateway failure from there on
/// is `internal` (spec §5.3), not a refusal of the client.
#[tokio::test]
async fn an_unreadable_clock_at_the_commit_is_an_internal_failure() {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::MlKem);
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request([43; 16], &fixture),
        )
        .await
        .expect("prepare");
    plane.handshake_happens().await;
    let confirmation = aether::key_negotiation::authenticate_confirmation(
        TEST_CHALLENGE,
        [43; 16],
        &fixture.client_private_key,
    )
    .expect("confirmation");

    UNREADABLE_CLOCK.with(|clock| clock.set(true));
    let refusal = handler.confirm(confirmation).await;
    UNREADABLE_CLOCK.with(|clock| clock.set(false));

    assert!(matches!(refusal, Err(PublicError::Internal)), "{refusal:?}");
}

/// Peer A at the `static_psk` floor, its `ml_kem` candidate posed and proven:
/// the confirmation left to send is the commit that raises the floor.
pub(super) async fn a_commit_that_raises_the_floor(
    transaction_id: [u8; 16],
) -> (
    GatewayHandler,
    aether::key_negotiation::AuthenticatedKeyNegotiationConfirmation,
) {
    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &previous_psk, ProtectionMode::StaticPsk);
    handler
        .prepare(
            CERTIFICATE_FINGERPRINT.into(),
            PUBLIC_SOURCE,
            request(transaction_id, &fixture),
        )
        .await
        .expect("prepare");
    plane.handshake_happens().await;
    let confirmation =
        authenticate_confirmation(TEST_CHALLENGE, transaction_id, &fixture.client_private_key)
            .expect("confirmation");
    (handler, confirmation)
}

async fn floor_of_a(handler: &GatewayHandler) -> Option<ProtectionMode> {
    handler.network.read().await.peers[0].minimum_key_negotiation_mode
}

/// Seeds the file with the running configuration plus a second peer carrying
/// a PSK the daemon has not read.
async fn file_with_a_second_peer(path: &std::path::Path, handler: &GatewayHandler) {
    let mut published = handler.network.read().await.duplicate();
    let mut second = published.peers[0].duplicate();
    second.name = "second".into();
    second.public_key = GATEWAY_KEY.into();
    second.address = "100.64.1.3/32".into();
    second.key_negotiation_certificate_sha256 = None;
    second.key_negotiation_pq_certificate_sha256 = None;
    second.minimum_key_negotiation_mode = None;
    published.peers.push(second);
    published.save_for_development().expect("seed the file");
    let text = std::fs::read_to_string(path).expect("seeded file").replace(
        "name = \"second\"",
        "name = \"second\"\npreshared_key = \"KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk=\"",
    );
    std::fs::write(path, text).expect("seed the PSK");
}

#[tokio::test]
async fn a_raised_floor_edits_only_that_peer_in_the_file() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let (handler, confirmation) = a_commit_that_raises_the_floor([70; 16]).await;
    file_with_a_second_peer(&path, &handler).await;

    handler.confirm(confirmation).await.expect("commit");

    let after = aether::NetworkConfig::load().expect("the file loads");
    assert_eq!(
        after.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
    assert_eq!(after.peers[1].minimum_key_negotiation_mode, None);
    assert_eq!(
        after.peers[1]
            .preshared_key
            .as_ref()
            .map(SecretString::expose),
        Some("KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk="),
        "a PSK the daemon has not read stays in the file"
    );
    assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::MlKem));
}

/// A peer the file no longer holds has been removed: §11.1, it does not
/// commit, and the file is left as it was.
#[tokio::test]
async fn a_peer_absent_from_the_file_does_not_commit() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    for file in [Some("wg_address = \"100.64.0.1/10\"\n"), None] {
        let (handler, confirmation) = a_commit_that_raises_the_floor([71; 16]).await;
        match file {
            Some(text) => std::fs::write(&path, text).expect("seed"),
            None => std::fs::remove_file(&path).expect("remove"),
        }

        let refusal = handler.confirm(confirmation).await;

        assert!(matches!(refusal, Err(PublicError::Rejected)), "{file:?}");
        assert_eq!(std::fs::read_to_string(&path).ok().as_deref(), file);
        assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::StaticPsk));
    }
}

/// An entry without a PQ identity is not the peer that negotiated: a floor
/// written there would make the whole file invalid.
#[tokio::test]
async fn a_peer_the_file_holds_without_an_identity_does_not_commit() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let (handler, confirmation) = a_commit_that_raises_the_floor([72; 16]).await;
    let text = format!(
        "[[peers]]\nname = \"orion\"\npublic_key = \"{CLIENT_KEY}\"\n\
         address = \"100.64.1.2/32\"\npersistent_keepalive_secs = 25\n"
    );
    std::fs::write(&path, &text).expect("seed");

    let refusal = handler.confirm(confirmation).await;

    assert!(matches!(refusal, Err(PublicError::Rejected)));
    assert_eq!(std::fs::read_to_string(&path).expect("file"), text);
    assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::StaticPsk));
}

/// §11.2: the file holds other pins than those the commit's trust re-read saw.
/// The floor proven under the former identity is not written on the new one.
#[tokio::test]
async fn a_peer_whose_pins_changed_in_the_file_does_not_commit() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    for (tls, pq) in [(false, true), (true, false), (true, true)] {
        let (handler, confirmation) = a_commit_that_raises_the_floor([74; 16]).await;
        let mut published = handler.network.read().await.duplicate();
        if tls {
            published.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
        }
        if pq {
            published.peers[0].key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
        }
        published.save_for_development().expect("seed the file");
        let written = std::fs::read_to_string(&path).expect("file");

        let refusal = handler.confirm(confirmation).await;

        assert!(
            matches!(refusal, Err(PublicError::Rejected)),
            "tls: {tls}, pq: {pq}"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("file"), written);
        assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::StaticPsk));
        assert!(matches!(
            handler.transactions.lock().await.slot(CLIENT_KEY).state,
            SlotState::Preparing { .. }
        ));
    }
}

/// The same pins commit, whatever else changed in the file.
#[tokio::test]
async fn an_unrelated_change_in_the_file_does_not_block_the_commit() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let (handler, confirmation) = a_commit_that_raises_the_floor([75; 16]).await;
    let mut published = handler.network.read().await.duplicate();
    published.peers[0].name = "renamed".into();
    published.save_for_development().expect("seed the file");

    handler.confirm(confirmation).await.expect("commit");

    let written = std::fs::read_to_string(&path).expect("file");
    assert!(written.contains("renamed"), "{written}");
    assert!(
        written.contains("minimum_key_negotiation_mode = \"ml_kem\""),
        "{written}"
    );
    assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::MlKem));
}

/// A file that lost the TLS pin no longer holds the pins of the negotiation.
#[tokio::test]
async fn a_peer_whose_tls_pin_left_the_file_does_not_commit() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    let (handler, confirmation) = a_commit_that_raises_the_floor([76; 16]).await;
    let published = handler.network.read().await.duplicate();
    published.save_for_development().expect("seed the file");
    let written: String = std::fs::read_to_string(&path)
        .expect("file")
        .lines()
        .filter(|line| !line.starts_with("key_negotiation_certificate_sha256"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&path, &written).expect("hand edit");

    let refusal = handler.confirm(confirmation).await;

    assert!(matches!(refusal, Err(PublicError::Rejected)));
    assert_eq!(std::fs::read_to_string(&path).expect("file"), written);
    assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::StaticPsk));
}

/// An unreadable file or a refused write refuses the commit and restores the
/// floor in memory.
#[cfg(unix)]
#[tokio::test]
async fn a_floor_that_cannot_be_persisted_refuses_the_commit() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("network.toml");
    let target = directory.path().join("target.toml");
    let _environment = NetworkConfigEnvironment::set(&path);
    for unreadable in [true, false] {
        let _ = std::fs::remove_file(&path);
        let (handler, confirmation) = a_commit_that_raises_the_floor([73; 16]).await;
        let text = if unreadable {
            std::fs::write(&path, "peers = [").expect("seed");
            "peers = [".to_string()
        } else {
            // The write is refused on a symbolic link; the read follows it.
            let published = handler.network.read().await.duplicate();
            published.save_for_development().expect("seed");
            std::fs::rename(&path, &target).expect("move");
            std::os::unix::fs::symlink(&target, &path).expect("link");
            std::fs::read_to_string(&path).expect("file")
        };

        let refusal = handler.confirm(confirmation).await;

        assert!(
            matches!(refusal, Err(PublicError::Internal)),
            "unreadable: {unreadable}"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("file"), text);
        assert_eq!(floor_of_a(&handler).await, Some(ProtectionMode::StaticPsk));
    }
}
