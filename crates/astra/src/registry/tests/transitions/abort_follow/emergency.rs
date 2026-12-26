//! The urgent way out of spec §10, followed by the real Orion client: the
//! revocation of the served gateway identity, then the replacement it names.

use aether::certificates::authority::RotationReason;
use aether::certificates::revocation::EmergencyCertificateRevocation;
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

    world.update(&mut client).await.expect("the revocation");
    assert!(revoked(&client));
    assert_eq!(served_leaf(&client), world.pq());

    world.update(&mut client).await.expect("the replacement");
    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);

    world.update(&mut client).await.expect("nothing more");
    assert_eq!(served_leaf(&client), installed);
}

/// A first answer lost on the way: the replacement served next is refused by a
/// client that is not revoked, and the revocation comes back right after.
#[tokio::test]
async fn a_lost_revocation_is_served_again() {
    let world = World::new().await;
    let installed = publish_emergency(&world, 5, 3_000).await;
    let mut lost = world.client(2).await;
    world.update(&mut lost).await.expect("an answer then lost");
    let mut client = world.client(2).await;

    let refused = world.update(&mut client).await;
    assert!(refused.is_err(), "{refused:?}");
    assert!(!revoked(&client));

    world.update(&mut client).await.expect("the revocation");
    assert!(revoked(&client));
    world.update(&mut client).await.expect("the replacement");
    assert_eq!(served_leaf(&client), installed);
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
    world
        .update(&mut client)
        .await
        .expect("the revocation again");
    assert!(revoked(&client));
    world.update(&mut client).await.expect("the replacement");

    assert!(!revoked(&client));
    assert_eq!(served_leaf(&client), installed);
}
