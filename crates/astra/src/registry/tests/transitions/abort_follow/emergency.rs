//! The urgent way out of spec §10, followed by the real Orion client: the
//! revocation of the served gateway identity, then the replacement it names.

use aether::certificates::authority::RotationReason;
use aether::certificates::revocation::{EmergencyCertificateRevocation, RevocationReason};
use aether::certificates::window::TransitionWindow;

use super::super::gateway::{gateway_revocation, gateway_revocation_campaign};
use super::*;

/// Publishes what the operator signs on an urgent revocation: the replacement
/// for the decision `epoch`, then the revocation naming it. Returns the leaf
/// the replacement installs.
async fn publish_emergency(world: &World, epoch: u64, activation_at: u64) -> Fingerprint {
    let TrustUpdateObject::GatewayIdentityTransition(mut transition) = gateway_transition(
        &world.anchored,
        epoch,
        world.gateway_tls.fingerprint(),
        world.pq(),
    ) else {
        panic!("not a gateway transition");
    };
    transition.reason = RotationReason::EmergencyReplacement;
    transition.window = TransitionWindow::new(1_000, activation_at, 5_000).expect("window");
    let transition = transition
        .sign(&world.anchored.ca_private)
        .expect("signing");
    let installed = aether::certificates::gateway::pq_certificate_fingerprint(
        transition
            .next_gateway_certificate
            .as_ref()
            .expect("a successor leaf"),
    )
    .expect("fingerprint");
    let named = transition.fingerprint().expect("fingerprint");
    let replacement = TrustUpdateObject::GatewayIdentityTransition(Box::new(transition));
    world
        .service
        .registry
        .lock()
        .await
        .accept_transitions(
            &world.campaign(epoch - 1),
            std::slice::from_ref(&replacement),
            None,
            2_000,
        )
        .expect("the replacement is stored");

    let TrustUpdateObject::CertificateRevocation(revocation) = gateway_revocation(
        &world.anchored,
        1,
        world.gateway_tls.fingerprint(),
        world.pq(),
        2_000,
    ) else {
        panic!("not a revocation");
    };
    let revocation = EmergencyCertificateRevocation {
        // What the client holds of the served leaf.
        revoked_pq_not_after: Some(world.gateway_leaf.not_after_unix),
        replacement_transition_fingerprint: Some(named),
        ..*revocation
    }
    .sign(&world.anchored.ca_private)
    .expect("signing");
    world
        .service
        .registry
        .lock()
        .await
        .accept_transitions(
            // The first revocation of this gateway: its counter is at 0.
            &gateway_revocation_campaign(0, world.gateway_tls.fingerprint(), world.pq()),
            &[TrustUpdateObject::CertificateRevocation(Box::new(
                revocation,
            ))],
            None,
            2_000,
        )
        .expect("the revocation is stored");
    world.publish(epoch, &replacement).await;
    installed
}

/// How many objects one trust update applied; an empty batch counts as none.
async fn applied(world: &World, client: &mut Client) -> usize {
    match world.update(client).await.expect("update") {
        TrustUpdateOutcome::Applied { objects } => objects,
        TrustUpdateOutcome::UpToDate => 0,
    }
}

fn served_leaf(client: &Client) -> Fingerprint {
    client
        .store
        .state()
        .gateway
        .active_pq_fingerprint()
        .expect("fingerprint")
}

fn revoked(client: &Client) -> bool {
    client.store.state().gateway.revoked
}

#[tokio::test]
async fn a_client_takes_the_revocation_then_the_replacement() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    let mut client = world.client(2).await;

    // Orion asks again at once while a batch carried something (spec §8.1.1):
    // these counts take it to the replacement, then stop it.
    assert_eq!(applied(&world, &mut client).await, 1, "the revocation");
    assert!(revoked(&client));
    assert_eq!(served_leaf(&client), world.pq());

    assert_eq!(applied(&world, &mut client).await, 1, "the replacement");
    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);

    assert_eq!(applied(&world, &mut client).await, 0, "nothing new");
    assert_eq!(served_leaf(&client), installed);
}

/// A first answer lost on the way leaves the client's base state where it was:
/// the revocation is served again before the replacement.
#[tokio::test]
async fn a_lost_revocation_is_served_again() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    let mut client = world.client(2).await;
    let before = client.store.state().clone();
    world
        .update(&mut client)
        .await
        .expect("an answer then lost");
    client.store = TrustStore::new(client._directory.path().join("trust.json"), before);
    client.store.save().expect("the state before the answer");

    world
        .update(&mut client)
        .await
        .expect("the revocation again");
    assert!(revoked(&client));

    world.update(&mut client).await.expect("the replacement");
    assert_eq!(served_leaf(&client), installed);
}

/// A client that held the revocation before the replacement was published
/// does not move its base state by taking it again: it waits one request
/// more, and no longer.
#[tokio::test]
async fn a_client_already_revoked_gets_the_replacement_on_the_third_request() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    let mut client = world.client(2).await;
    let revocation: Vec<_> = world
        .service
        .registry
        .lock()
        .await
        .state()
        .transitions
        .iter()
        .map(|stored| stored.object.clone())
        .filter(|object| matches!(object, TrustUpdateObject::CertificateRevocation(_)))
        .collect();
    client.store.apply(&revocation, NOW).expect("held");

    // Nothing new in these two: Orion leaves a period after each.
    for _ in 0..2 {
        assert_eq!(applied(&world, &mut client).await, 0, "the revocation");
        assert!(revoked(&client));
    }
    assert_eq!(applied(&world, &mut client).await, 1, "the replacement");

    assert_eq!(served_leaf(&client), installed);
}

/// A published ordinary transition is no longer offered from its activation,
/// and does not take the rest of the batch with it.
#[tokio::test]
async fn an_expired_transition_does_not_hold_a_revocation_back() {
    let world = World::new().await;
    let TrustUpdateObject::GatewayIdentityTransition(mut transition) = gateway_transition(
        &world.anchored,
        5,
        world.gateway_tls.fingerprint(),
        world.pq(),
    ) else {
        panic!("not a gateway transition");
    };
    transition.window = TransitionWindow::new(1_000, NOW, 5_000).expect("window");
    let transition = TrustUpdateObject::GatewayIdentityTransition(Box::new(
        transition
            .sign(&world.anchored.ca_private)
            .expect("signing"),
    ));
    world
        .service
        .registry
        .lock()
        .await
        .accept_transitions(
            &world.campaign(4),
            std::slice::from_ref(&transition),
            None,
            2_000,
        )
        .expect("stored");
    world.publish(5, &transition).await;
    world.revoke_a_retired_leaf().await;
    let mut client = world.client(2).await;

    let outcome = world.update(&mut client).await;

    assert!(
        matches!(outcome, Ok(TrustUpdateOutcome::Applied { objects: 1 })),
        "{outcome:?}"
    );
    assert_eq!(client.store.state().gateway.revocation_epoch, 1);
}

/// Past its activation the replacement can no longer be delivered; the
/// revocation still is.
#[tokio::test]
async fn an_expired_replacement_does_not_hold_the_revocation_back() {
    let world = World::new().await;
    publish_emergency(&world, 5, NOW - 100).await;
    let mut client = world.client(2).await;

    for _ in 0..2 {
        world.update(&mut client).await.expect("update");
        assert!(revoked(&client));
        assert_eq!(served_leaf(&client), world.pq());
    }
}

/// Owed an abort as well (spec §6.3), the client gets the revocation first,
/// and the replacement once the abort has moved it to the preceding decision.
#[tokio::test]
async fn an_abort_and_a_replacement_take_turns_behind_the_revocation() {
    let world = World::new().await;
    let cancelled = world.stage(5).await.expect("staged");
    world.abort(&cancelled).await;
    let installed = publish_emergency(&world, 6, 3_000).await;
    let mut client = world.client(4).await;

    world.update(&mut client).await.expect("the revocation");
    assert!(revoked(&client));
    world.update(&mut client).await.expect("the abort");
    assert_eq!(client.store.state().gateway.gateway_decision_epoch, 5);
    // The revocation replayed leaves the base state alone, so it is served
    // once more before the replacement.
    for _ in 0..2 {
        world
            .update(&mut client)
            .await
            .expect("the revocation again");
        assert!(revoked(&client));
    }
    world.update(&mut client).await.expect("the replacement");

    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);
}

/// The operator's second round, past the first campaign: a revocation of the
/// same gateway at the same counter, signed anew. `change` is what differs from
/// the one already stored. Astra refuses it (spec §10.2); it is then written as
/// a registry older than that rule may hold it.
async fn revoke_again(world: &World, change: impl FnOnce(&mut EmergencyCertificateRevocation)) {
    let mut again = world
        .service
        .registry
        .lock()
        .await
        .state()
        .transitions
        .iter()
        .find_map(|stored| match &stored.object {
            TrustUpdateObject::CertificateRevocation(revocation) => Some((**revocation).clone()),
            _ => None,
        })
        .expect("a first revocation");
    again.effective_at = 2_100;
    change(&mut again);
    let again = again.sign(&world.anchored.ca_private).expect("signing");
    let again = TrustUpdateObject::CertificateRevocation(Box::new(again));
    let mut registry = world.service.registry.lock().await;
    let refused = registry.accept_transitions(
        &gateway_revocation_campaign(0, world.gateway_tls.fingerprint(), world.pq()),
        std::slice::from_ref(&again),
        None,
        2_200,
    );
    assert!(
        matches!(
            refused,
            Err(RegistryError::GatewayRevocationHeld {
                held: 1,
                offered: 1
            })
        ),
        "{refused:?}"
    );
    registry.state.transitions.push(StoredTransition {
        campaign_id: Id16::new([9; 16]).expect("campaign"),
        accepted_at: 2_200,
        published: true,
        object: again,
        credential_registry: None,
    });
}

/// Two revocations of the same effect, as a registry may already hold them:
/// one is served, and a new client gets to the replacement (spec §10).
#[tokio::test]
async fn a_new_client_follows_a_revocation_signed_twice() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    revoke_again(&world, |_| {}).await;
    let mut client = world.client(2).await;

    assert_eq!(applied(&world, &mut client).await, 1, "the revocation");
    assert!(revoked(&client));
    assert_eq!(applied(&world, &mut client).await, 1, "the replacement");
    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);
    assert_eq!(applied(&world, &mut client).await, 0, "nothing new");
}

/// A client that applied the first before the second was deposited is offered
/// nothing that contradicts it.
#[tokio::test]
async fn a_client_holding_the_first_revocation_is_not_offered_the_second() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    let mut client = world.client(2).await;
    assert_eq!(applied(&world, &mut client).await, 1, "the revocation");
    revoke_again(&world, |_| {}).await;

    assert_eq!(applied(&world, &mut client).await, 1, "the replacement");

    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);
}

/// Without a replacement the revocation reaches every client all the same, the
/// reason given the second time making no difference to what it withdraws.
#[tokio::test]
async fn a_revocation_without_replacement_signed_twice_is_applied() {
    let world = World::new().await;
    let TrustUpdateObject::CertificateRevocation(first) = gateway_revocation(
        &world.anchored,
        1,
        world.gateway_tls.fingerprint(),
        world.pq(),
        2_000,
    ) else {
        panic!("not a revocation");
    };
    let first = EmergencyCertificateRevocation {
        revoked_pq_not_after: Some(world.gateway_leaf.not_after_unix),
        ..*first
    }
    .sign(&world.anchored.ca_private)
    .expect("signing");
    world
        .service
        .registry
        .lock()
        .await
        .accept_transitions(
            &gateway_revocation_campaign(0, world.gateway_tls.fingerprint(), world.pq()),
            &[TrustUpdateObject::CertificateRevocation(Box::new(first))],
            None,
            2_000,
        )
        .expect("stored");
    revoke_again(&world, |again| again.reason = RevocationReason::Superseded).await;
    let mut client = world.client(2).await;

    assert_eq!(applied(&world, &mut client).await, 1, "the revocation");

    assert!(revoked(&client));
}

/// Spec §10.2: at one counter only the first recorded revocation is served, also
/// when the second names another replacement or none. The two together would be
/// refused, and with them the revocation itself.
#[tokio::test]
async fn a_new_client_is_served_the_first_of_two_revocations_of_different_effects() {
    for other in [None, Some(Fingerprint::of(b"another replacement"))] {
        let world = World::new().await;
        let installed = publish_emergency(&world, 5, 3_000).await;
        revoke_again(&world, |again| {
            again.replacement_transition_fingerprint = other
        })
        .await;
        let mut client = world.client(2).await;

        assert_eq!(applied(&world, &mut client).await, 1, "the revocation");
        assert!(revoked(&client));
        assert_eq!(client.store.state().ledger.gateway_revocation_epoch, 1);
        assert_eq!(applied(&world, &mut client).await, 1, "the replacement");
        assert!(!revoked(&client));
        assert_eq!(served_leaf(&client), installed);
    }
}

/// The same, for a client that already held the first: the second is not
/// offered, and it goes on to its replacement.
#[tokio::test]
async fn a_client_holding_the_first_is_not_offered_one_of_another_effect() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    let mut client = world.client(2).await;
    assert_eq!(applied(&world, &mut client).await, 1, "the revocation");
    revoke_again(&world, |again| {
        again.replacement_transition_fingerprint = None
    })
    .await;

    assert_eq!(applied(&world, &mut client).await, 1, "the replacement");

    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);
}
