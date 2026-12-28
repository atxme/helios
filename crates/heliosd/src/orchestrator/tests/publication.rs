//! What a publication does to the secrets and the admission of the peers it
//! carries (V5 spec §11.1).

use super::*;
use aether::key_negotiation::ProtectionMode;
use aether::PublicationBasis;

/// What a case changes in the published peer.
type Change = fn(&mut aether::WgPeer);

/// A publication: the configuration and what its sender saw.
type Publication = (NetworkConfig, PublicationBasis);

/// A peer with both admission pins and a negotiated PSK.
fn pinned_network() -> NetworkConfig {
    let mut network = configured_network();
    let peer = &mut network.peers[0];
    peer.key_negotiation_certificate_sha256 = Some("a".repeat(64));
    peer.key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
    peer.minimum_key_negotiation_mode = Some(ProtectionMode::StaticPsk);
    network
}

/// A publication built now from the running configuration.
async fn built_from(
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
) -> Publication {
    let running = shared_network.read().await;
    (
        running.duplicate(),
        admission_epochs.publication_basis(&running, None),
    )
}

/// A data plane that is up and carries the running peers.
async fn brought_up(shared_network: &Arc<RwLock<NetworkConfig>>) -> RecordingWireguard {
    let wireguard = RecordingWireguard::default();
    // The interface of a complete configuration, the peers under test: the
    // negotiation fixtures declare no interface of their own.
    let (iface, _) =
        wg_config(&configured_network(), &Ipv6TunnelStatus::NotConfigured).expect("projection");
    let (_, peers) = wg_config(
        &*shared_network.read().await,
        &Ipv6TunnelStatus::NotConfigured,
    )
    .expect("projection");
    wireguard
        .up(&iface, &peers)
        .await
        .expect("dry-run bring-up");
    wireguard
}

async fn apply(
    wireguard: &RecordingWireguard,
    publication: Publication,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    negotiation: Option<&crate::key_negotiation::GatewayHandler>,
) {
    within(publish_over(
        wireguard,
        &Arc::new(RwLock::new(TunnelState::Connecting)),
        publication,
        shared_network,
        admission_epochs,
        negotiation,
    ))
    .await
    .expect("publication");
}

fn synced(wireguard: &RecordingWireguard) -> Vec<SyncedPeers> {
    wireguard.synced.lock().expect("recorded syncs").clone()
}

fn carried(psk: Option<&str>) -> SyncedPeers {
    vec![(PEER_KEY.to_string(), psk.map(str::to_string))]
}

async fn running_psk(shared_network: &Arc<RwLock<NetworkConfig>>) -> Option<String> {
    shared_network.read().await.peers[0]
        .preshared_key
        .as_ref()
        .map(|psk| psk.expose().to_string())
}

/// The data plane carries the running PSK or, for a peer whose floor is
/// `ml_kem` and that holds none, a key nobody holds (ECA-53).
async fn assert_posed(
    posed: &(String, Option<String>),
    shared_network: &Arc<RwLock<NetworkConfig>>,
    case: &str,
) {
    let network = shared_network.read().await;
    let peer = &network.peers[0];
    assert_eq!(posed.0, peer.public_key, "{case}");
    let running = peer.preshared_key.as_ref().map(|psk| psk.expose());
    if running.is_none() && peer.minimum_key_negotiation_mode == Some(ProtectionMode::MlKem) {
        keyless::assert_withheld(posed.1.as_deref(), case);
    } else {
        assert_eq!(posed.1.as_deref(), running, "{case}");
    }
}

/// A removal and a readmission still queued behind it: the readmission was
/// built from a configuration that held the old PSK, either copied whole (the
/// peer routes) or adopted over the file's view (the route and the watcher).
#[tokio::test]
async fn a_stale_publication_does_not_restore_a_retired_psk() {
    for adopted in [false, true] {
        let shared = Arc::new(RwLock::new(configured_network()));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        let (mut removal, seen) = built_from(&shared, &epochs).await;
        removal.peers.clear();
        let (mut readmission, _) = built_from(&shared, &epochs).await;
        if adopted {
            readmission.peers[0].preshared_key = None;
            readmission.adopt_runtime_secrets_from(&*shared.read().await);
        }
        assert!(readmission.peers[0].preshared_key.is_some());

        apply(&wireguard, (removal, seen.clone()), &shared, &epochs, None).await;
        apply(&wireguard, (readmission, seen), &shared, &epochs, None).await;

        assert_eq!(running_psk(&shared).await, None, "adopted: {adopted}");
        assert_eq!(synced(&wireguard).last(), Some(&carried(None)));
    }
}

/// A stale publication does not displace the PSK of the current admission
/// either.
#[tokio::test]
async fn a_stale_publication_keeps_the_psk_of_the_current_admission() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let stale = built_from(&shared, &epochs).await;
    let (mut removal, seen) = built_from(&shared, &epochs).await;
    removal.peers.clear();
    let (mut readmission, _) = built_from(&shared, &epochs).await;
    readmission.peers[0].preshared_key = None;
    apply(&wireguard, (removal, seen), &shared, &epochs, None).await;
    let fresh = (readmission, built_from(&shared, &epochs).await.1);
    apply(&wireguard, fresh, &shared, &epochs, None).await;
    shared.write().await.peers[0].preshared_key = Some("psk-of-the-new-admission".into());

    apply(&wireguard, stale, &shared, &epochs, None).await;

    let current = Some("psk-of-the-new-admission");
    assert_eq!(running_psk(&shared).await.as_deref(), current);
    assert_eq!(synced(&wireguard).last(), Some(&carried(current)));
}

/// Same WireGuard key, other admission identity, one publication: the peer
/// leaves the data plane, then comes back without a PSK.
#[tokio::test]
async fn an_identity_change_removes_the_peer_then_puts_it_back_without_a_psk() {
    let cases: [(&str, NetworkConfig, Change); 3] = [
        ("TLS pin", pinned_network(), |peer| {
            peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
        }),
        ("PQ pin", pinned_network(), |peer| {
            peer.key_negotiation_pq_certificate_sha256 = Some("c".repeat(64));
        }),
        ("pins added", configured_network(), |peer| {
            peer.key_negotiation_certificate_sha256 = Some("a".repeat(64));
            peer.key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
        }),
    ];
    for (case, running, change) in cases {
        let shared = Arc::new(RwLock::new(running));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        let (mut published, seen) = built_from(&shared, &epochs).await;
        change(&mut published.peers[0]);

        apply(&wireguard, (published, seen), &shared, &epochs, None).await;

        assert_eq!(synced(&wireguard), [vec![], carried(None)], "{case}");
        assert_eq!(running_psk(&shared).await, None, "{case}");
        assert_eq!(epochs.current(PEER_KEY), 1, "{case}");
    }
}

/// D-118: `POST /api/network` may carry a `wg_private_key`. Replacing the
/// identity in use would leave it unsealed, the interface under the former one
/// and the static-PSK table closed; rotation has its own command.
#[tokio::test]
async fn a_publication_does_not_replace_the_identity_in_use() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let in_use = shared.read().await.wg_private_key.duplicate();
    let (mut published, seen) = built_from(&shared, &epochs).await;
    published.wg_private_key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into();

    apply(&wireguard, (published, seen), &shared, &epochs, None).await;

    assert!(
        shared.read().await.wg_private_key == in_use,
        "the identity in use was replaced"
    );
}

/// D-118: a gateway with no identity yet takes the first one published.
#[tokio::test]
async fn a_publication_provisions_a_first_identity() {
    let mut unprovisioned = configured_network();
    let first = unprovisioned.wg_private_key.duplicate();
    unprovisioned.wg_private_key = aether::SecretString::default();
    let shared = Arc::new(RwLock::new(unprovisioned));
    let epochs = AdmissionEpochs::default();
    let wireguard = RecordingWireguard::default();
    let (mut published, seen) = built_from(&shared, &epochs).await;
    published.wg_private_key = first.duplicate();

    apply(&wireguard, (published, seen), &shared, &epochs, None).await;

    assert!(shared.read().await.wg_private_key == first);
}

#[tokio::test]
async fn a_change_of_settings_retires_no_peer() {
    let cases: [(&str, Change, &str); 7] = [
        ("name", |peer| peer.name = "renamed".into(), "psk-test"),
        (
            "keepalive",
            |peer| peer.persistent_keepalive_secs = 7,
            "psk-test",
        ),
        (
            "address",
            |peer| peer.address = "100.64.1.3/32".into(),
            "psk-test",
        ),
        (
            "address_v6",
            |peer| peer.address_v6 = "fd00::3".parse().ok(),
            "psk-test",
        ),
        ("admin", |peer| peer.admin = !peer.admin, "psk-test"),
        (
            "floor raised",
            |peer| peer.minimum_key_negotiation_mode = Some(ProtectionMode::MlKem),
            "psk-test",
        ),
        (
            "static PSK",
            |peer| peer.preshared_key = Some("another-static-psk".into()),
            "another-static-psk",
        ),
    ];
    for (case, change, psk) in cases {
        let shared = Arc::new(RwLock::new(pinned_network()));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        let (mut published, seen) = built_from(&shared, &epochs).await;
        change(&mut published.peers[0]);

        apply(&wireguard, (published, seen), &shared, &epochs, None).await;

        assert_eq!(synced(&wireguard), [carried(Some(psk))], "{case}");
        assert_eq!(epochs.current(PEER_KEY), 0, "{case}");
    }
}

/// Either synchronization of an identity change can be refused: the tunnel
/// goes down, fail-closed, and nothing is published.
#[tokio::test]
async fn a_refused_synchronization_of_an_identity_change_fails_closed() {
    for refused in [1, 2] {
        let shared = Arc::new(RwLock::new(pinned_network()));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        wireguard.refused_sync.store(refused, Ordering::Relaxed);
        let state = Arc::new(RwLock::new(TunnelState::Connecting));
        let (mut published, seen) = built_from(&shared, &epochs).await;
        published.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));

        let outcome = within(publish_over(
            &wireguard,
            &state,
            (published, seen),
            &shared,
            &epochs,
            None,
        ))
        .await;

        assert!(outcome.is_err(), "synchronization {refused}");
        assert_eq!(synced(&wireguard).len(), refused);
        assert_eq!(*state.read().await, TunnelState::Down);
        assert!(!wireguard.is_up(), "the interface must be removed");
        assert_eq!(epochs.current(PEER_KEY), 0);
        assert_eq!(
            shared.read().await.peers[0].key_negotiation_certificate_sha256,
            Some("a".repeat(64))
        );
    }
}

#[tokio::test]
async fn an_identity_change_empties_the_slot_of_the_peer() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::new()).await;
    let shared = gateway.network();
    assert!(gateway.caches_a_static_psk().await);
    let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
    published.peers[0].key_negotiation_pq_certificate_sha256 = Some("c".repeat(64));
    let wireguard = brought_up(&shared).await;

    apply(
        &wireguard,
        (published, seen),
        &shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;

    assert!(within(gateway.sweep_leaves_an_empty_slot()).await);
    assert!(!gateway.caches_a_static_psk().await);
}

/// The restore of a rollback in flight is refused, and the slot is not left
/// `preparing` for it.
#[tokio::test]
async fn a_restore_in_flight_at_an_identity_change_leaves_a_free_slot() {
    let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
    let shared = gateway.network();
    let preparation = gateway.spawn_prepare();
    let candidate = within(gateway.installs.recv())
        .await
        .expect("candidate request");
    apply_request(candidate, &shared, gateway.epochs()).await;
    assert!(within(preparation).await.expect("preparation task"));
    let rollback = gateway.spawn_rollback();
    let restore = within(gateway.installs.recv())
        .await
        .expect("restore request");

    let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
    published.peers[0].key_negotiation_pq_certificate_sha256 = Some("c".repeat(64));
    apply(
        &brought_up(&shared).await,
        (published, seen),
        &shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;
    apply_request(restore, &shared, gateway.epochs()).await;
    within(rollback).await.expect("rollback task");

    assert_eq!(running_psk(&shared).await, None);
    assert!(within(gateway.sweep_leaves_a_free_slot()).await);
}

/// A connection authenticated before the publication reserves nothing after
/// it: the identity it proved may no longer be the admitted one.
#[tokio::test]
async fn a_reservation_after_a_retiring_publication_is_refused() {
    for readmitted in [false, true] {
        let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
        let shared = gateway.network();
        let slots = gateway.hold_slots().await;
        let mut preparation = gateway.spawn_prepare();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!preparation.is_finished(), "waiting for the slots");

        if readmitted {
            within(remove_and_readmit(
                &shared,
                gateway.epochs(),
                Some(gateway.handler()),
            ))
            .await;
        } else {
            let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
            published.peers[0].key_negotiation_pq_certificate_sha256 = Some("c".repeat(64));
            apply(
                &brought_up(&shared).await,
                (published, seen),
                &shared,
                gateway.epochs(),
                Some(gateway.handler()),
            )
            .await;
        }
        drop(slots);

        within(async {
            tokio::select! {
                _ = gateway.installs.recv() => {
                    panic!("a candidate was posed (readmitted: {readmitted})")
                }
                prepared = &mut preparation => {
                    assert!(!prepared.expect("preparation task"));
                }
            }
        })
        .await;
        assert!(within(gateway.sweep_leaves_a_free_slot()).await);
    }
}

/// D-78: the registry alone decides which certificates of a recorded peer are
/// accepted. New pins would cut it and leave its former certificate valid:
/// they are refused, and the rest of the publication is applied.
#[tokio::test]
async fn new_pins_the_registry_contradicts_are_refused_and_the_rest_applied() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
    let shared = gateway.network();
    let psk = running_psk(&shared).await;
    assert!(psk.is_some());
    let wireguard = brought_up(&shared).await;

    let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
    let pins = published.peers[0].duplicate();
    published.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
    published.peers[0].key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
    published.allow_client_internet = !published.allow_client_internet;
    let internet = published.allow_client_internet;
    apply(
        &wireguard,
        (published, seen),
        &shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;

    assert!(shared.read().await.peers[0].same_admission_identity(&pins));
    assert_eq!(shared.read().await.allow_client_internet, internet);
    assert_eq!(running_psk(&shared).await, psk, "the peer is not cut");
    assert_eq!(
        synced(&wireguard).len(),
        1,
        "no removal from the data plane"
    );
    assert!(gateway.holds_a_committed_slot().await);
    assert!(
        !gateway.record_on_disk_is_marked().await,
        "a peer kept is not marked"
    );
}

/// `peer remove` then `peer add` within one look of the watcher reads as a
/// change of pins, but it replaces the record: queued or recorded, the new
/// identity is applied.
#[tokio::test]
async fn new_pins_of_a_console_readmission_are_applied() {
    for recorded in [false, true] {
        let gateway =
            within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
        let shared = gateway.network();
        let wireguard = brought_up(&shared).await;
        let (tls, pq) = within(gateway.readmit_on_the_console(recorded)).await;

        let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
        published.peers[0].key_negotiation_certificate_sha256 = Some(tls.clone());
        published.peers[0].key_negotiation_pq_certificate_sha256 = Some(pq);
        apply(
            &wireguard,
            (published, seen),
            &shared,
            gateway.epochs(),
            Some(gateway.handler()),
        )
        .await;

        assert_eq!(
            shared.read().await.peers[0].key_negotiation_certificate_sha256,
            Some(tls),
            "recorded: {recorded}"
        );
        assert_eq!(running_psk(&shared).await, None, "recorded: {recorded}");
    }
}

/// A queued admission the daemon will refuse replaces no record: the pins it
/// carries stay contradicted.
#[tokio::test]
async fn a_queued_admission_the_daemon_will_refuse_replaces_nothing() {
    for case in ["another key", "empty window", "leaf of another peer"] {
        let gateway =
            within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
        let shared = gateway.network();
        let wireguard = brought_up(&shared).await;
        let (tls, pq) = within(gateway.queue_on_the_console(|pq| match case {
            "another key" => pq.wireguard_public_key = SECOND_PEER_KEY.into(),
            "empty window" => pq.not_after_unix = pq.not_before_unix,
            _ => {}
        }))
        .await;
        if case == "leaf of another peer" {
            within(gateway.give_to_another_peer(&tls)).await;
        }
        let former = shared.read().await.peers[0].duplicate();

        let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
        published.peers[0].key_negotiation_certificate_sha256 = Some(tls);
        published.peers[0].key_negotiation_pq_certificate_sha256 = Some(pq);
        apply(
            &wireguard,
            (published, seen),
            &shared,
            gateway.epochs(),
            Some(gateway.handler()),
        )
        .await;

        assert!(shared.read().await.peers[0].same_pins(&former), "{case}");
    }
}

/// A renewal through the certificate registry writes no pin: a publication
/// that follows it retires nothing, and the peer keeps its PSK and its slot.
#[tokio::test]
async fn a_registry_rotation_retires_no_peer() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
    let shared = gateway.network();
    let psk = running_psk(&shared).await;
    assert!(psk.is_some());
    let wireguard = brought_up(&shared).await;
    within(gateway.rotate_registry_identity()).await;

    let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
    published.peers[0].name = "renewed workstation".into();
    apply(
        &wireguard,
        (published, seen),
        &shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;

    let syncs = synced(&wireguard);
    assert_eq!(syncs.len(), 1, "no removal from the data plane");
    assert_eq!(syncs[0][0].1, psk);
    assert_eq!(running_psk(&shared).await, psk);
    assert_eq!(
        gateway
            .epochs()
            .current(&shared.read().await.peers[0].public_key),
        0
    );
    assert!(gateway.holds_a_committed_slot().await);
    within(gateway.renew()).await;
    assert!(gateway.holds_a_committed_slot().await);
}

/// A negotiation gateway whose PSK requests go through `install_peer_psk`,
/// over a data plane that refuses its `refused`-th peer write.
struct ServedGateway {
    gateway: crate::key_negotiation::tests::InterceptedGateway,
    shared: Arc<RwLock<NetworkConfig>>,
    wireguard: Arc<RecordingWireguard>,
}

impl ServedGateway {
    fn new(refused: usize) -> Self {
        let mut gateway = crate::key_negotiation::tests::InterceptedGateway::new();
        let shared = gateway.network();
        let wireguard = Arc::new(RecordingWireguard::default());
        wireguard
            .refused_configure
            .store(refused, Ordering::Relaxed);
        // As the daemon does at startup.
        gateway
            .epochs()
            .record_static_bases(&shared.try_read().expect("not yet shared"));
        let (_, mut closed) = mpsc::channel(1);
        std::mem::swap(&mut closed, &mut gateway.installs);
        let network = Arc::clone(&shared);
        let epochs = gateway.epochs().clone();
        let backend = Arc::clone(&wireguard);
        tokio::spawn(async move {
            let (events, _) = broadcast::channel(8);
            let ipv6 = Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured));
            while let Some(request) = closed.recv().await {
                install_peer_psk(request, &network, &epochs, backend.as_ref(), &ipv6, &events)
                    .await;
            }
        });
        Self {
            gateway,
            shared,
            wireguard,
        }
    }

    /// Brings the interface up, then publishes a change unrelated to PSKs.
    async fn reload_another_setting(&self) {
        let (iface, _) =
            wg_config(&configured_network(), &Ipv6TunnelStatus::NotConfigured).expect("projection");
        let (_, peers) = wg_config(&*self.shared.read().await, &Ipv6TunnelStatus::NotConfigured)
            .expect("projection");
        self.wireguard
            .up(&iface, &peers)
            .await
            .expect("dry-run bring-up");
        let (mut published, seen) = built_from(&self.shared, self.gateway.epochs()).await;
        published.peers[0].name = "renamed".into();
        apply(
            &self.wireguard,
            (published, seen),
            &self.shared,
            self.gateway.epochs(),
            None,
        )
        .await;
    }

    async fn reconnect(&self) {
        let mut network = self.shared.read().await.duplicate();
        let complete = configured_network();
        network.wg_iface = complete.wg_iface;
        network.wg_private_key = complete.wg_private_key;
        network.wg_address = complete.wg_address;
        network.wg_listen_port = complete.wg_listen_port;
        let (events, _) = broadcast::channel(8);
        within(do_connect(
            &network,
            self.wireguard.as_ref(),
            &Arc::new(RwLock::new(TunnelState::Down)),
            &events,
            &DryRunBackend,
            &network.firewall_policy(),
            true,
            &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        ))
        .await
        .expect("reconnection");
    }
}

/// The candidate is posed, then writing the previous PSK back is refused:
/// no later write of the configuration may pose the candidate (§11.3).
#[tokio::test]
async fn a_refused_restore_leaves_the_previous_psk_for_later_writes() {
    let served = ServedGateway::new(2);
    let peer = crate::key_negotiation::tests::client_key();
    let previous = running_psk(&served.shared).await;
    assert!(previous.is_some());
    assert!(within(served.gateway.spawn_prepare())
        .await
        .expect("preparation task"));
    assert_ne!(running_psk(&served.shared).await, previous);

    within(served.gateway.spawn_rollback())
        .await
        .expect("rollback task");

    assert_eq!(served.wireguard.configured.lock().expect("writes").len(), 2);
    assert_eq!(running_psk(&served.shared).await, previous);

    served.reload_another_setting().await;
    let expected = vec![(peer.to_string(), previous)];
    assert_eq!(
        synced(&served.wireguard),
        std::slice::from_ref(&expected),
        "reload"
    );

    served.reconnect().await;
    assert_eq!(
        *served
            .wireguard
            .brought_up_with
            .lock()
            .expect("recorded bring-up"),
        expected,
        "reconnection"
    );
}

/// A refused `release` is not a restore: the committed PSK stays.
#[tokio::test]
async fn a_refused_release_keeps_the_committed_psk() {
    let served = ServedGateway::new(2);
    let previous = running_psk(&served.shared).await;
    assert!(within(served.gateway.spawn_prepare())
        .await
        .expect("preparation task"));
    within(served.gateway.commit()).await;
    let committed = running_psk(&served.shared).await;
    assert_ne!(committed, previous);

    let released = within(served.gateway.spawn_release())
        .await
        .expect("release task");

    assert!(!released, "the data plane refused the clear");
    assert_eq!(running_psk(&served.shared).await, committed);
}

/// The file goes A, B, then back to A while B is still queued: A must be
/// published behind B, or B's added peer stays admitted. In a child process,
/// as the configuration path is process-wide.
#[tokio::test(start_paused = true)]
async fn a_return_to_the_running_configuration_overtakes_a_queued_publication() {
    const CHILD: &str = "HELIOS_TEST_NETWORK_REVERT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::\
                 a_return_to_the_running_configuration_overtakes_a_queued_publication",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }
    fn publication(received: &mut mpsc::Receiver<OrchestratorCmd>) -> Publication {
        match received.try_recv().expect("a publication") {
            OrchestratorCmd::LoadNetworkConfig(config, seen) => (*config, seen),
            _ => panic!("expected a network reload"),
        }
    }

    let a = configured_network();
    let mut b = a.duplicate();
    b.peers
        .push(two_peer_test_network().peers.pop().expect("second peer"));
    a.save_redacted().expect("A on disk");
    let shared = Arc::new(RwLock::new(a.duplicate()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(Arc::clone(&shared), epochs.clone(), sender, config_stamp());
    tokio::task::yield_now().await;

    b.save_redacted().expect("B on disk");
    poll().await;
    a.save_redacted().expect("back to A on disk");
    poll().await;

    for expected_peers in [2, 1] {
        let next = publication(&mut received);
        assert_eq!(next.0.peers.len(), expected_peers);
        apply(&wireguard, next, &shared, &epochs, None).await;
    }
    assert_eq!(shared.read().await.peers.len(), 1);
    assert_eq!(synced(&wireguard).last().map(Vec::len), Some(1));
    for _ in 0..3 {
        poll().await;
    }
    assert!(received.try_recv().is_err(), "nothing changed on disk");

    // Once a publication is applied, a change made through the API (running
    // configuration and file together) is not published a second time.
    b.save_redacted().expect("B on disk again");
    poll().await;
    let next = publication(&mut received);
    apply(&wireguard, next, &shared, &epochs, None).await;
    poll().await;
    shared.write().await.peers[0].name = "renamed".into();
    let through_the_api = shared.read().await.duplicate();
    through_the_api.save_redacted().expect("API rewrite");
    poll().await;
    assert!(received.try_recv().is_err(), "applied twice");
}

/// D-81: the watcher does not publish a file another writer is replacing: a
/// removal would be followed by the older file, still holding the peer. A lock
/// that stays taken is waited for once only.
#[tokio::test(start_paused = true)]
async fn the_watcher_waits_once_for_the_writer_that_holds_the_file() {
    const CHILD: &str = "HELIOS_TEST_WATCHER_LOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::\
                 the_watcher_waits_once_for_the_writer_that_holds_the_file",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }
    fn published(received: &mut mpsc::Receiver<OrchestratorCmd>) -> Option<usize> {
        match received.try_recv().ok()? {
            OrchestratorCmd::LoadNetworkConfig(config, _) => Some(config.peers.len()),
            _ => panic!("expected a network reload"),
        }
    }

    let running = configured_network();
    running.save_redacted().expect("network.toml");
    let shared = Arc::new(RwLock::new(running.duplicate()));
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(shared, AdmissionEpochs::default(), sender, config_stamp());
    tokio::task::yield_now().await;

    let mut two = running.duplicate();
    two.peers
        .push(two_peer_test_network().peers.pop().expect("second peer"));
    let mut none = running.duplicate();
    none.peers.clear();
    let writer = NetworkConfig::lock().expect("the file");
    writer.save_redacted(&two).expect("a first write");
    poll().await;
    assert_eq!(published(&mut received), None, "read under the writer");
    writer.save_redacted(&none).expect("the removal");
    drop(writer);
    poll().await;
    assert_eq!(published(&mut received), Some(0));

    let kept = NetworkConfig::lock().expect("the file");
    kept.save_redacted(&two).expect("a write");
    poll().await;
    assert_eq!(published(&mut received), None);
    poll().await;
    assert_eq!(
        published(&mut received),
        Some(2),
        "held back by a kept lock"
    );
}

/// A commit raises peer A's floor while the publication that removes peer B
/// is still being applied: the file already holds the publication, the running
/// configuration does not yet. The watcher reads the file either before or
/// after the publication is applied; neither may bring B back.
async fn a_floor_raise_during_a_removal(watcher_reads_first: bool, test: &str) {
    const CHILD: &str = "HELIOS_TEST_FLOOR_DURING_REMOVAL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                &format!("orchestrator::tests::publication::{test}"),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }

    let mut running = pinned_network();
    running
        .peers
        .push(two_peer_test_network().peers.pop().expect("second peer"));
    running.save_redacted().expect("A and B on disk");
    let shared = Arc::new(RwLock::new(running.duplicate()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(Arc::clone(&shared), epochs.clone(), sender, config_stamp());
    tokio::task::yield_now().await;

    // The API writes the file, then hands the publication over.
    let (mut removal, seen) = built_from(&shared, &epochs).await;
    removal.peers.truncate(1);
    removal.save_redacted().expect("publication on disk");
    assert!(
        crate::key_negotiation::tests::raise_floor_as_a_commit_does(
            &shared,
            PEER_KEY,
            ProtectionMode::MlKem,
        )
        .await,
        "peer A is still admitted"
    );

    if watcher_reads_first {
        poll().await;
    }
    apply(&wireguard, (removal, seen), &shared, &epochs, None).await;
    for _ in 0..3 {
        poll().await;
        while let Ok(OrchestratorCmd::LoadNetworkConfig(config, seen)) = received.try_recv() {
            apply(&wireguard, (*config, seen), &shared, &epochs, None).await;
        }
    }

    assert_eq!(shared.read().await.peers.len(), 1, "B was readmitted");
    assert_eq!(synced(&wireguard).last().map(Vec::len), Some(1));
    let restarted = NetworkConfig::load().expect("the file loads");
    assert_eq!(restarted.peers.len(), 1, "B comes back at restart");
    assert_eq!(restarted.peers[0].public_key, PEER_KEY);
    assert_eq!(
        restarted.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
}

#[tokio::test(start_paused = true)]
async fn a_floor_raise_does_not_readmit_a_removed_peer_through_the_watcher() {
    a_floor_raise_during_a_removal(
        false,
        "a_floor_raise_does_not_readmit_a_removed_peer_through_the_watcher",
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_floor_raise_does_not_bring_a_removed_peer_back_at_restart() {
    a_floor_raise_during_a_removal(
        true,
        "a_floor_raise_does_not_bring_a_removed_peer_back_at_restart",
    )
    .await;
}

type Gateway = crate::key_negotiation::tests::InterceptedGateway;

/// Applies the gateway's next PSK request with `install_peer_psk`.
async fn serve(gateway: &mut Gateway, wireguard: &RecordingWireguard) {
    let request = within(gateway.installs.recv())
        .await
        .expect("a PSK request");
    serve_request(gateway, wireguard, request).await;
}

async fn serve_request(
    gateway: &Gateway,
    wireguard: &RecordingWireguard,
    request: InstallPskRequest,
) {
    let (events, _) = broadcast::channel(8);
    install_peer_psk(
        request,
        &gateway.network(),
        gateway.epochs(),
        wireguard,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    )
    .await;
}

/// A prepared candidate on a data plane refusing its second peer write, the
/// restore.
async fn prepared_before_a_refused_restore() -> (Gateway, RecordingWireguard) {
    let mut gateway = Gateway::new();
    let wireguard = RecordingWireguard::default();
    wireguard.refused_configure.store(2, Ordering::Relaxed);
    let preparation = gateway.spawn_prepare();
    serve(&mut gateway, &wireguard).await;
    assert!(within(preparation).await.expect("preparation task"));
    (gateway, wireguard)
}

/// A publication built while the candidate was posed, and applied before the
/// restore, carries the candidate into memory. The refused restore must not
/// leave it there.
#[tokio::test]
async fn a_refused_restore_overrides_a_publication_carrying_the_candidate() {
    let previous = running_psk(&Gateway::new().network()).await;
    let (mut gateway, wireguard) = prepared_before_a_refused_restore().await;
    let shared = gateway.network();
    let candidate = running_psk(&shared).await;
    assert_ne!(candidate, previous);
    let publication = built_from(&shared, gateway.epochs()).await;

    let rollback = gateway.spawn_rollback();
    let restore = within(gateway.installs.recv())
        .await
        .expect("the restore request");
    apply(&wireguard, publication, &shared, gateway.epochs(), None).await;
    assert_eq!(running_psk(&shared).await, candidate);
    serve_request(&gateway, &wireguard, restore).await;
    within(rollback).await.expect("rollback task");

    assert_eq!(wireguard.configured.lock().expect("writes").len(), 2);
    assert_eq!(running_psk(&shared).await, previous);
}

/// A restore decided under an admission retired since writes nothing: neither
/// the candidate nor the previous PSK comes back.
#[tokio::test]
async fn a_restore_of_a_retired_admission_writes_nothing() {
    let (mut gateway, wireguard) = prepared_before_a_refused_restore().await;
    let shared = gateway.network();
    let (mut readmission, _) = built_from(&shared, gateway.epochs()).await;
    readmission.peers[0].preshared_key = None;
    let (mut removal, seen) = built_from(&shared, gateway.epochs()).await;
    removal.peers.clear();

    let rollback = gateway.spawn_rollback();
    let restore = within(gateway.installs.recv())
        .await
        .expect("the restore request");
    apply(&wireguard, (removal, seen), &shared, gateway.epochs(), None).await;
    let fresh = (readmission, built_from(&shared, gateway.epochs()).await.1);
    apply(&wireguard, fresh, &shared, gateway.epochs(), None).await;
    serve_request(&gateway, &wireguard, restore).await;
    within(rollback).await.expect("rollback task");

    assert_eq!(wireguard.configured.lock().expect("writes").len(), 1);
    assert_eq!(running_psk(&shared).await, None);
}

/// The file goes A, B, A while B is queued, so the publication of A was built
/// before B was applied: it takes B's peer away, not its floor or its pins
/// (§14: no hot reload lowers the floor).
#[tokio::test]
async fn a_publication_built_before_a_floor_was_raised_does_not_lower_it() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let a = built_from(&shared, &epochs).await;
    let (mut b, seen) = built_from(&shared, &epochs).await;
    let pins = pinned_network().peers.remove(0);
    b.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::MlKem);
    b.peers[0].key_negotiation_certificate_sha256 = pins.key_negotiation_certificate_sha256.clone();
    b.peers[0].key_negotiation_pq_certificate_sha256 =
        pins.key_negotiation_pq_certificate_sha256.clone();
    b.peers
        .push(two_peer_test_network().peers.pop().expect("second peer"));

    apply(&wireguard, (b, seen), &shared, &epochs, None).await;
    apply(&wireguard, a, &shared, &epochs, None).await;

    let running = shared.read().await;
    assert_eq!(running.peers.len(), 1, "B's peer is removed");
    let peer = &running.peers[0];
    assert_eq!(
        peer.minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
    assert_eq!(
        peer.key_negotiation_certificate_sha256,
        pins.key_negotiation_certificate_sha256
    );
    assert_eq!(
        peer.key_negotiation_pq_certificate_sha256,
        pins.key_negotiation_pq_certificate_sha256
    );
}

/// A commit may raise a floor while a publication synchronizes the data plane,
/// after its first adoption: publishing must not write it over (§11.1).
#[tokio::test]
async fn a_floor_raised_during_a_publication_is_kept() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let (mut published, seen) = built_from(&shared, &epochs).await;
    published.peers[0].name = "renamed".into();
    wireguard
        .floor_raised_during_sync
        .set(Arc::clone(&shared))
        .expect("set once");

    apply(&wireguard, (published, seen), &shared, &epochs, None).await;

    let running = shared.read().await;
    assert_eq!(running.peers[0].name, "renamed");
    assert_eq!(
        running.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::MlKem)
    );
}

/// A publication whose source, `network.toml` or a request body, is the
/// running configuration without its PSKs, as changed by `change`.
async fn built_from_source(
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
    change: impl FnOnce(&mut aether::WgPeer),
) -> Publication {
    let running = shared_network.read().await;
    let mut source = running.duplicate();
    for peer in &mut source.peers {
        peer.preshared_key = None;
    }
    change(&mut source.peers[0]);
    let basis = admission_epochs.publication_basis(&running, Some(&source));
    source.adopt_runtime_secrets_from(&running);
    (source, basis)
}

/// Applies `publication` to a served gateway and returns the running PSK,
/// which the data plane must have been given too.
async fn apply_served(served: &ServedGateway, publication: Publication) -> Option<String> {
    let (iface, _) =
        wg_config(&configured_network(), &Ipv6TunnelStatus::NotConfigured).expect("projection");
    let (_, peers) = wg_config(
        &*served.shared.read().await,
        &Ipv6TunnelStatus::NotConfigured,
    )
    .expect("projection");
    served
        .wireguard
        .up(&iface, &peers)
        .await
        .expect("dry-run bring-up");
    apply(
        &served.wireguard,
        publication,
        &served.shared,
        served.gateway.epochs(),
        None,
    )
    .await;
    let running = running_psk(&served.shared).await;
    let synced = synced(&served.wireguard).pop().expect("a synchronization");
    assert_posed(&synced[0], &served.shared, "memory and data plane agree").await;
    running
}

async fn prepare(served: &ServedGateway) {
    assert!(within(served.gateway.spawn_prepare())
        .await
        .expect("preparation task"));
}

/// Built during `preparing`, applied after the restore, accepted or refused:
/// the candidate, never committed, must not come back (§11.3).
#[tokio::test]
async fn a_publication_built_during_preparing_does_not_repose_the_candidate() {
    for refused in [0, 2] {
        let served = ServedGateway::new(refused);
        let previous = running_psk(&served.shared).await;
        prepare(&served).await;
        let publication = built_from(&served.shared, served.gateway.epochs()).await;
        assert_ne!(publication.0.peers[0].preshared_key, None);
        within(served.gateway.spawn_rollback())
            .await
            .expect("rollback task");

        let running = apply_served(&served, publication).await;

        assert_eq!(running, previous, "refused write: {refused}");
    }
}

#[tokio::test]
async fn a_publication_built_before_a_commit_does_not_undo_it() {
    let served = ServedGateway::new(0);
    let publication = built_from(&served.shared, served.gateway.epochs()).await;
    prepare(&served).await;
    within(served.gateway.commit()).await;
    let committed = running_psk(&served.shared).await;

    assert_eq!(apply_served(&served, publication).await, committed);
}

#[tokio::test]
async fn a_publication_built_before_a_release_does_not_repose_the_released_psk() {
    let served = ServedGateway::new(0);
    prepare(&served).await;
    within(served.gateway.commit()).await;
    let publication = built_from(&served.shared, served.gateway.epochs()).await;
    assert!(within(served.gateway.spawn_release())
        .await
        .expect("release task"));
    let released = running_psk(&served.shared).await;

    assert_eq!(apply_served(&served, publication).await, released);
}

/// A refused pose is written to memory and then taken back: a publication
/// built in between carries a PSK that never reached the data plane.
#[tokio::test]
async fn a_publication_built_during_a_refused_pose_does_not_pose_it() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    wireguard.refused_configure.store(1, Ordering::Relaxed);
    wireguard
        .read_during_configure
        .set((Arc::clone(&shared), epochs.clone()))
        .expect("set once");
    let (events, _) = broadcast::channel(8);
    let (reply, response) = tokio::sync::oneshot::channel();
    install_peer_psk(
        InstallPskRequest {
            public_key: PEER_KEY.into(),
            admission_epoch: 0,
            address: "100.64.1.2/32".into(),
            psk: Some("psk-refused".into()),
            restoration: false,
            reply,
        },
        &shared,
        &epochs,
        &wireguard,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    )
    .await;
    assert!(response.await.expect("acknowledged").is_err());
    let publication = wireguard
        .published_during_configure
        .lock()
        .expect("recorded publication")
        .take()
        .expect("built during the write");

    apply(&wireguard, publication, &shared, &epochs, None).await;

    assert_eq!(running_psk(&shared).await.as_deref(), Some("psk-test"));
}

/// The operator changes the static PSK while a candidate is posed: the change
/// applies, and the rollback of the candidate does not undo it.
#[tokio::test]
async fn a_static_psk_changed_by_the_operator_survives_a_negotiation_in_flight() {
    for refused in [0, 2] {
        let served = ServedGateway::new(refused);
        let publication = built_from_source(&served.shared, served.gateway.epochs(), |peer| {
            peer.preshared_key = Some("psk-of-the-operator".into());
        })
        .await;
        prepare(&served).await;
        let operator = Some("psk-of-the-operator".to_string());

        assert_eq!(apply_served(&served, publication).await, operator);
        within(served.gateway.spawn_rollback())
            .await
            .expect("rollback task");

        assert_eq!(running_psk(&served.shared).await, operator, "{refused}");
        served.reconnect().await;
        let posed = served
            .wireguard
            .brought_up_with
            .lock()
            .expect("recorded bring-up")
            .clone();
        assert_eq!(posed[0].1, operator, "{refused}");
    }
}

/// A source that only repeats the PSK already running changes nothing: the
/// commit that followed wins.
#[tokio::test]
async fn a_source_repeating_the_running_psk_does_not_undo_a_commit() {
    let served = ServedGateway::new(0);
    let previous = running_psk(&served.shared).await;
    let publication = built_from_source(&served.shared, served.gateway.epochs(), |peer| {
        peer.preshared_key = previous.map(aether::SecretString::new);
    })
    .await;
    prepare(&served).await;
    within(served.gateway.commit()).await;
    let committed = running_psk(&served.shared).await;

    assert_eq!(apply_served(&served, publication).await, committed);
}

/// A publication queued behind the operator's change, and built before it was
/// applied, does not bring the old static PSK back.
#[tokio::test]
async fn a_queued_publication_does_not_undo_a_static_psk_change() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let change = built_from_source(&shared, &epochs, |peer| {
        peer.preshared_key = Some("psk-of-the-operator".into());
    })
    .await;
    let queued = built_from(&shared, &epochs).await;

    apply(&wireguard, change, &shared, &epochs, None).await;
    apply(&wireguard, queued, &shared, &epochs, None).await;

    assert_eq!(
        running_psk(&shared).await.as_deref(),
        Some("psk-of-the-operator")
    );
}

/// A static PSK supplied with a new admission identity is kept when it is new,
/// and dropped when it is the one of the old identity (§11.1, D-93).
#[tokio::test]
async fn a_new_identity_keeps_only_a_new_static_psk() {
    let new_pins: Change = |peer| {
        peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
        peer.key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
    };
    let cases = [
        ("pins changed", pinned_network(), "psk-new", Some("psk-new")),
        ("pins changed", pinned_network(), "psk-test", None),
        (
            "pins added",
            configured_network(),
            "psk-new",
            Some("psk-new"),
        ),
        ("pins added", configured_network(), "psk-test", None),
    ];
    for (case, running, supplied, expected) in cases {
        let shared = Arc::new(RwLock::new(running));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        let publication = built_from_source(&shared, &epochs, |peer| {
            new_pins(peer);
            peer.preshared_key = Some(supplied.into());
        })
        .await;

        apply(&wireguard, publication, &shared, &epochs, None).await;

        assert_eq!(
            running_psk(&shared).await.as_deref(),
            expected,
            "{case}: {supplied}"
        );
        assert_eq!(synced(&wireguard), [vec![], carried(expected)], "{case}");
    }
}

/// The file still holds the old static PSK while a commit replaced it in
/// memory: a new identity must not bring it back.
#[tokio::test]
async fn a_new_identity_does_not_bring_back_the_psk_read_before_a_commit() {
    let served = ServedGateway::new(0);
    let previous = running_psk(&served.shared).await;
    let publication = built_from_source(&served.shared, served.gateway.epochs(), |peer| {
        peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
        peer.preshared_key = previous.map(aether::SecretString::new);
    })
    .await;
    prepare(&served).await;
    within(served.gateway.commit()).await;

    assert_eq!(apply_served(&served, publication).await, None);
}

/// Applies `publication` over a data plane that is up, and returns the
/// warnings it logged.
async fn apply_warnings(
    wireguard: &RecordingWireguard,
    publication: Publication,
    shared_network: &Arc<RwLock<NetworkConfig>>,
    admission_epochs: &AdmissionEpochs,
) -> Vec<String> {
    let (events, mut received) = broadcast::channel(32);
    within(publish_logged(
        wireguard,
        &Arc::new(RwLock::new(TunnelState::Connecting)),
        publication,
        shared_network,
        admission_epochs,
        None,
        &events,
    ))
    .await
    .expect("publication");
    let mut warnings = Vec::new();
    while let Ok(event) = received.try_recv() {
        if let HeliosEvent::Log { level, message } = event {
            if level == "warn" {
                warnings.push(message);
            }
        }
    }
    warnings
}

/// The static PSK a negotiation replaced, still in the file when it is read
/// again, comes back neither under the same identity, where it asks for
/// nothing, nor under a new one.
#[tokio::test]
async fn a_replaced_static_psk_supplied_again_is_not_applied() {
    for reidentified in [false, true] {
        for supplied in ["the old one", "a new one"] {
            let served = ServedGateway::new(0);
            let old = running_psk(&served.shared).await.expect("static PSK");
            prepare(&served).await;
            within(served.gateway.commit()).await;
            let committed = running_psk(&served.shared).await;
            let psk = if supplied == "the old one" {
                old.clone()
            } else {
                "psk-of-the-operator".to_string()
            };
            let publication = built_from_source(&served.shared, served.gateway.epochs(), |peer| {
                if reidentified {
                    peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
                }
                peer.preshared_key = Some(psk.as_str().into());
            })
            .await;
            let wireguard = brought_up(&served.shared).await;

            let warnings = apply_warnings(
                &wireguard,
                publication,
                &served.shared,
                served.gateway.epochs(),
            )
            .await;

            let expected = match (supplied, reidentified) {
                ("a new one", _) => Some(psk.clone()),
                (_, true) => None,
                (_, false) => committed,
            };
            let case = format!("{supplied}, reidentified: {reidentified}");
            assert_eq!(running_psk(&served.shared).await, expected, "{case}");
            let posed = synced(&wireguard).pop().expect("a synchronization");
            assert_eq!(posed.len(), 1, "{case}");
            assert_posed(&posed[0], &served.shared, &case).await;
            let refusals: Vec<_> = warnings
                .iter()
                .filter(|warning| warning.contains("held before"))
                .collect();
            assert_eq!(
                refusals.len(),
                usize::from(supplied == "the old one" && reidentified),
                "{case}: {warnings:?}"
            );
            assert!(warnings.iter().all(|warning| !warning.contains(&old)));
        }
    }
}

/// A readmission published after the removal does not bring back a PSK of the
/// old admission either, whatever the file still says.
#[tokio::test]
async fn a_readmission_does_not_bring_back_a_psk_of_the_old_admission() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let readmitted = configured_network();
    let (mut removal, seen) = built_from(&shared, &epochs).await;
    removal.peers.clear();
    apply(&wireguard, (removal, seen), &shared, &epochs, None).await;
    let basis = {
        let running = shared.read().await;
        epochs.publication_basis(&running, Some(&readmitted))
    };

    let warnings = apply_warnings(&wireguard, (readmitted, basis), &shared, &epochs).await;

    assert_eq!(running_psk(&shared).await, None);
    assert_eq!(synced(&wireguard).last(), Some(&carried(None)));
    assert!(warnings
        .iter()
        .any(|warning| warning.contains("held before")));
}

/// A PSK supplied by a publication built before the peer was removed and
/// readmitted is discarded, and said so.
#[tokio::test]
async fn a_supplied_psk_of_a_retired_admission_is_reported() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let stale = built_from_source(&shared, &epochs, |peer| {
        peer.preshared_key = Some("psk-of-the-operator".into());
    })
    .await;
    within(remove_and_readmit(&shared, &epochs, None)).await;

    let warnings = apply_warnings(&wireguard, stale, &shared, &epochs).await;

    assert_ne!(
        running_psk(&shared).await.as_deref(),
        Some("psk-of-the-operator")
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("retired since")),
        "{warnings:?}"
    );
}

/// The commit that raises a peer's floor edits `network.toml` and leaves the
/// static PSK written there. The watcher publishes the edited file: the
/// negotiated PSK stays (D-94 with D-91). In a child process, as the
/// configuration path is process-wide.
#[tokio::test(start_paused = true)]
async fn a_floor_raise_editing_the_file_does_not_repose_the_static_psk() {
    const CHILD: &str = "HELIOS_TEST_FLOOR_KEEPS_PSK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::\
                 a_floor_raise_editing_the_file_does_not_repose_the_static_psk",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    let served = ServedGateway::new(0);
    let peer = crate::key_negotiation::tests::client_key();
    let static_psk = running_psk(&served.shared).await.expect("static PSK");
    {
        let mut running = served.shared.write().await;
        let complete = configured_network();
        running.wg_iface = complete.wg_iface;
        running.wg_private_key = complete.wg_private_key;
        running.wg_address = complete.wg_address;
        running.wg_listen_port = complete.wg_listen_port;
        running.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::StaticPsk);
        running.save_redacted().expect("network.toml");
    }
    let path = NetworkConfig::path();
    let written = std::fs::read_to_string(&path).expect("network.toml");
    let line = format!("public_key = \"{peer}\"");
    assert!(written.contains(&line), "{written}");
    let psk_line = format!("preshared_key = \"{static_psk}\"");
    std::fs::write(
        &path,
        written.replace(&line, &format!("{line}\n{psk_line}")),
    )
    .expect("the operator's static PSK");
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(
        Arc::clone(&served.shared),
        served.gateway.epochs().clone(),
        sender,
        config_stamp(),
    );
    tokio::task::yield_now().await;

    prepare(&served).await;
    within(served.gateway.commit()).await;
    let negotiated = running_psk(&served.shared).await;
    assert_ne!(negotiated.as_deref(), Some(static_psk.as_str()));
    let edited = std::fs::read_to_string(&path).expect("network.toml");
    assert!(edited.contains("ml_kem"), "the commit edited the file");
    assert!(edited.contains(&static_psk), "and left the static PSK");
    time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let OrchestratorCmd::LoadNetworkConfig(config, basis) =
        received.try_recv().expect("the edited file is published")
    else {
        panic!("expected a network reload");
    };

    let (iface, peers) = wg_config(
        &*served.shared.read().await,
        &Ipv6TunnelStatus::NotConfigured,
    )
    .expect("projection");
    served
        .wireguard
        .up(&iface, &peers)
        .await
        .expect("dry-run bring-up");
    let warnings = apply_warnings(
        &served.wireguard,
        (*config, basis),
        &served.shared,
        served.gateway.epochs(),
    )
    .await;

    assert_eq!(running_psk(&served.shared).await, negotiated);
    assert_eq!(
        synced(&served.wireguard).last(),
        Some(&vec![(peer.to_string(), negotiated)])
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// The PSK of a refused pose reached the running configuration: it was held,
/// and a source naming it does not supply a new one.
#[tokio::test]
async fn a_psk_of_a_refused_pose_is_not_new() {
    let shared = Arc::new(RwLock::new(configured_network()));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    wireguard.refused_configure.store(1, Ordering::Relaxed);
    let (events, _) = broadcast::channel(8);
    let (reply, response) = tokio::sync::oneshot::channel();
    install_peer_psk(
        InstallPskRequest {
            public_key: PEER_KEY.into(),
            admission_epoch: 0,
            address: "100.64.1.2/32".into(),
            psk: Some("psk-refused".into()),
            restoration: false,
            reply,
        },
        &shared,
        &epochs,
        &wireguard,
        &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
        &events,
    )
    .await;
    assert!(response.await.expect("acknowledged").is_err());
    let publication = built_from_source(&shared, &epochs, |peer| {
        peer.preshared_key = Some("psk-refused".into());
    })
    .await;

    apply(&wireguard, publication, &shared, &epochs, None).await;

    assert_eq!(running_psk(&shared).await.as_deref(), Some("psk-test"));
}

/// Publishes a source carrying `psk` for the served peer, changed by `change`,
/// and returns the running PSK and the warnings.
async fn supply(
    served: &ServedGateway,
    psk: &str,
    change: impl FnOnce(&mut aether::WgPeer),
) -> (Option<String>, Vec<String>) {
    let publication = built_from_source(&served.shared, served.gateway.epochs(), |peer| {
        change(peer);
        peer.preshared_key = Some(psk.into());
    })
    .await;
    let (iface, _) =
        wg_config(&configured_network(), &Ipv6TunnelStatus::NotConfigured).expect("projection");
    let (_, peers) = wg_config(
        &*served.shared.read().await,
        &Ipv6TunnelStatus::NotConfigured,
    )
    .expect("projection");
    served
        .wireguard
        .up(&iface, &peers)
        .await
        .expect("dry-run bring-up");
    let warnings = apply_warnings(
        &served.wireguard,
        publication,
        &served.shared,
        served.gateway.epochs(),
    )
    .await;
    let running = running_psk(&served.shared).await;
    let posed = synced(&served.wireguard).pop().expect("a synchronization");
    assert_posed(&posed[0], &served.shared, "memory and data plane agree").await;
    (running, warnings)
}

/// The operator reloads the same master file, to admit another peer: the
/// static PSK it repeats asks for nothing over the negotiated one.
#[tokio::test]
async fn a_master_file_reloaded_after_a_negotiation_keeps_it_and_applies_the_rest() {
    let served = ServedGateway::new(0);
    let base = running_psk(&served.shared).await.expect("static PSK");
    prepare(&served).await;
    within(served.gateway.commit()).await;
    let negotiated = running_psk(&served.shared).await;
    let mut master = served.shared.read().await.duplicate();
    master.peers[0].preshared_key = Some(base.as_str().into());
    master
        .peers
        .push(two_peer_test_network().peers.pop().expect("second peer"));
    let basis = served
        .gateway
        .epochs()
        .publication_basis(&*served.shared.read().await, Some(&master));
    let wireguard = brought_up(&served.shared).await;

    let warnings = apply_warnings(
        &wireguard,
        (master, basis),
        &served.shared,
        served.gateway.epochs(),
    )
    .await;

    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(running_psk(&served.shared).await, negotiated);
    assert_eq!(served.shared.read().await.peers.len(), 2);
    let posed = synced(&wireguard).pop().expect("a synchronization");
    assert_eq!(posed.len(), 2);
    assert_eq!(posed[0].1, negotiated);
}

/// With no negotiated PSK in place, after a release, the static PSK last
/// supplied is posed again, as a restart would.
#[tokio::test]
async fn the_static_psk_supplied_again_after_a_release_is_posed() {
    let served = ServedGateway::new(0);
    let base = running_psk(&served.shared).await.expect("static PSK");
    assert_eq!(supply(&served, &base, |_| {}).await.0, Some(base.clone()));
    prepare(&served).await;
    within(served.gateway.commit()).await;
    assert!(within(served.gateway.spawn_release())
        .await
        .expect("release task"));
    assert_eq!(running_psk(&served.shared).await, None);

    let (running, warnings) = supply(&served, &base, |_| {}).await;

    assert_eq!(running, Some(base));
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Once the operator supplied another static PSK, the previous one is old.
#[tokio::test]
async fn a_static_psk_older_than_the_last_supplied_is_refused() {
    let served = ServedGateway::new(0);
    let first = running_psk(&served.shared).await.expect("static PSK");
    let (second, _) = supply(&served, "psk-of-the-operator", |_| {}).await;

    let (running, warnings) = supply(&served, &first, |_| {}).await;

    assert_eq!(running, second);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("held before")),
        "{warnings:?}"
    );
    assert!(warnings.iter().all(|warning| !warning.contains(&first)));
}

/// The new identity, or admission, that did not get the static PSK does not
/// get it from the next reading of the same source either.
#[tokio::test]
async fn a_static_psk_stays_refused_after_the_identity_it_was_refused_to() {
    let served = ServedGateway::new(0);
    let base = running_psk(&served.shared).await.expect("static PSK");
    prepare(&served).await;
    within(served.gateway.commit()).await;
    let new_pins: Change = |peer| {
        peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
    };
    for reading in 0..2 {
        assert_eq!(supply(&served, &base, new_pins).await.0, None, "{reading}");
    }

    let (shared, epochs) = (&served.shared, served.gateway.epochs());
    let admitted = shared.read().await.duplicate();
    let (mut removal, seen) = built_from(shared, epochs).await;
    removal.peers.clear();
    apply(&served.wireguard, (removal, seen), shared, epochs, None).await;
    for reading in 0..2 {
        let mut source = admitted.duplicate();
        source.peers[0].preshared_key = Some(base.as_str().into());
        let basis = epochs.publication_basis(&*shared.read().await, Some(&source));
        apply(&served.wireguard, (source, basis), shared, epochs, None).await;
        assert_eq!(running_psk(shared).await, None, "{reading}");
    }
}

/// An operator's PSK covered by the candidate already on its way, then by the
/// restore of the former static one, is posed again when supplied again.
#[tokio::test]
async fn the_last_supplied_psk_is_posed_over_a_former_static_one() {
    let served = ServedGateway::new(0);
    let former = running_psk(&served.shared).await.expect("static PSK");
    supply(&served, "psk-of-the-operator", |_| {}).await;
    let (events, _) = broadcast::channel(8);
    for (psk, restoration) in [("candidate", false), (former.as_str(), true)] {
        let (reply, response) = tokio::sync::oneshot::channel();
        install_peer_psk(
            InstallPskRequest {
                public_key: crate::key_negotiation::tests::client_key().into(),
                admission_epoch: 0,
                address: "100.64.1.2/32".into(),
                psk: Some(psk.into()),
                restoration,
                reply,
            },
            &served.shared,
            served.gateway.epochs(),
            served.wireguard.as_ref(),
            &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
            &events,
        )
        .await;
        response.await.expect("acknowledged").expect("written");
    }
    assert_eq!(running_psk(&served.shared).await, Some(former));

    let (running, warnings) = supply(&served, "psk-of-the-operator", |_| {}).await;

    assert_eq!(running.as_deref(), Some("psk-of-the-operator"));
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// The running PSK repeated with a new identity is dropped like the one a
/// source omits, and the drop is said, naming the peer only by its key.
#[tokio::test]
async fn a_psk_dropped_by_a_new_identity_is_reported() {
    let served = ServedGateway::new(0);
    let running = running_psk(&served.shared).await.expect("static PSK");

    let (psk, warnings) = supply(&served, &running, |peer| {
        peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
    })
    .await;

    assert_eq!(psk, None);
    let key = crate::key_negotiation::tests::client_key();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("new admission identity") && warning.contains(key)),
        "{warnings:?}"
    );
    assert!(warnings.iter().all(|warning| !warning.contains(&running)));
}

/// §11.2, step 4: the client's trust is read after every wait of the commit,
/// the one for the lock of `network.toml` included. In a child process, as the
/// configuration path is process-wide.
#[tokio::test]
async fn a_trust_lost_while_the_commit_waits_for_the_file_refuses_it() {
    const CHILD: &str = "HELIOS_TEST_TRUST_AFTER_LOCK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::\
                 a_trust_lost_while_the_commit_waits_for_the_file_refuses_it",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated commit test starts");
        assert!(status.success(), "isolated commit test must succeed");
        return;
    }

    let served = ServedGateway::new(0);
    {
        let mut running = served.shared.write().await;
        let complete = configured_network();
        running.wg_iface = complete.wg_iface;
        running.wg_private_key = complete.wg_private_key;
        running.wg_address = complete.wg_address;
        running.wg_listen_port = complete.wg_listen_port;
        running.peers[0].minimum_key_negotiation_mode = Some(ProtectionMode::StaticPsk);
        running.save_redacted().expect("network.toml");
    }
    prepare(&served).await;
    let mut name = NetworkConfig::path().into_os_string();
    name.push(".lock");
    let held = std::fs::File::options()
        .write(true)
        .open(name)
        .expect("lock file");
    held.try_lock().expect("free");

    let commit = served.gateway.spawn_commit().await;
    time::sleep(Duration::from_millis(500)).await;
    served.shared.write().await.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
    drop(held);

    assert!(!within(commit).await.expect("commit task"), "committed");
    assert_eq!(
        served.shared.read().await.peers[0].minimum_key_negotiation_mode,
        Some(ProtectionMode::StaticPsk)
    );
}

/// A file whose peer key the data plane cannot read is refused by the watcher:
/// nothing reaches the orchestrator, which would remove the interface and
/// exit on the failed synchronization (D-108).
#[tokio::test(start_paused = true)]
async fn a_malformed_peer_key_on_disk_is_never_published() {
    const CHILD: &str = "HELIOS_TEST_MALFORMED_KEY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::a_malformed_peer_key_on_disk_is_never_published",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    let running = configured_network();
    running.save_redacted().expect("public config");
    let path = NetworkConfig::path();
    let shared = Arc::new(RwLock::new(running));
    let epochs = AdmissionEpochs::default();
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(Arc::clone(&shared), epochs, sender, config_stamp());
    tokio::task::yield_now().await;

    let edited = std::fs::read_to_string(&path)
        .expect("public config")
        .replace(PEER_KEY, "malformed-key");
    std::fs::write(&path, edited).expect("operator edit");
    time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    assert!(received.try_recv().is_err(), "the file must be refused");
    assert_eq!(shared.read().await.peers[0].public_key, PEER_KEY);
}

/// The daemon loads `network.toml` long before the watcher starts: a change made
/// in between is read, not taken for what was loaded (D-107).
#[tokio::test(start_paused = true)]
async fn a_change_made_between_the_load_and_the_watcher_is_applied() {
    const CHILD: &str = "HELIOS_TEST_CHANGE_DURING_START_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::a_change_made_between_the_load_and_the_watcher_is_applied",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .output()
            .expect("isolated watcher test starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "isolated watcher test failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    configured_network().save_redacted().expect("network.toml");
    let loaded = config_stamp();
    let shared = Arc::new(RwLock::new(configured_network()));
    // `peer remove`, while the start is still under way.
    let mut removed = configured_network();
    removed.peers.clear();
    removed.save_redacted().expect("revocation");
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(
        Arc::clone(&shared),
        AdmissionEpochs::default(),
        sender,
        loaded,
    );
    for _ in 0..3 {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }

    match received.try_recv() {
        Ok(OrchestratorCmd::LoadNetworkConfig(config, _)) => {
            assert!(config.peers.is_empty(), "the removal is what is applied");
        }
        _ => panic!("the removal was never read"),
    }
}

/// The order in which the watcher and the API's publication arrive does not
/// matter once the file's value is held: the PSK the API supplied runs (D-107).
#[tokio::test]
async fn a_held_file_psk_never_replaces_the_one_the_api_supplied() {
    for file_first in [false, true] {
        let shared = Arc::new(RwLock::new(configured_network()));
        let epochs = AdmissionEpochs::default();
        let wireguard = brought_up(&shared).await;
        let api = built_from_source(&shared, &epochs, |peer| {
            peer.preshared_key = Some("psk-from-the-api".into());
        })
        .await;
        epochs.record_replaced_psk(PEER_KEY, &"psk-by-hand".into(), true);
        let file = || {
            built_from_source(&shared, &epochs, |peer| {
                peer.preshared_key = Some("psk-by-hand".into());
            })
        };

        if file_first {
            apply(&wireguard, file().await, &shared, &epochs, None).await;
            apply(&wireguard, api, &shared, &epochs, None).await;
        } else {
            apply(&wireguard, api, &shared, &epochs, None).await;
            apply(&wireguard, file().await, &shared, &epochs, None).await;
        }

        assert_eq!(
            running_psk(&shared).await.as_deref(),
            Some("psk-from-the-api"),
            "file first: {file_first}"
        );
    }
}

/// The identity in use is the one the daemon holds, sealed or taken from the
/// file at start: a different `wg_private_key` found in the file at a reload is
/// not published over it (D-107). A gateway holding none takes the file's.
#[tokio::test(start_paused = true)]
async fn a_reload_never_replaces_the_identity_in_use() {
    const CHILD: &str = "HELIOS_TEST_IDENTITY_AT_RELOAD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::a_reload_never_replaces_the_identity_in_use",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .output()
            .expect("isolated watcher test starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "isolated watcher test failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }
    let stale = || aether::SecretString::new("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=");

    let running = configured_network();
    running.save_redacted().expect("public config");
    let in_use = running.wg_private_key.expose().to_owned();
    let shared = Arc::new(RwLock::new(running));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(Arc::clone(&shared), epochs.clone(), sender, config_stamp());
    tokio::task::yield_now().await;

    let mut file = configured_network();
    file.wg_private_key = stale();
    file.save_for_development()
        .expect("another key in the file");
    poll().await;
    assert!(received.try_recv().is_err(), "only the key differs");

    file.peers[0].name = "renamed".into();
    file.save_for_development().expect("an edit beside it");
    poll().await;
    let Ok(OrchestratorCmd::LoadNetworkConfig(config, basis)) = received.try_recv() else {
        panic!("the edit is published");
    };
    assert_eq!(config.wg_private_key.expose(), in_use);
    apply(&wireguard, (*config, basis), &shared, &epochs, None).await;
    assert_eq!(shared.read().await.peers[0].name, "renamed");
    assert_eq!(shared.read().await.wg_private_key.expose(), in_use);

    // No identity in use: the key an operator writes is still read.
    let mut unkeyed = configured_network();
    unkeyed.wg_private_key = aether::SecretString::default();
    unkeyed.save_redacted().expect("no key anywhere");
    let shared = Arc::new(RwLock::new(unkeyed));
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(
        Arc::clone(&shared),
        AdmissionEpochs::default(),
        sender,
        config_stamp(),
    );
    tokio::task::yield_now().await;
    file.save_for_development().expect("the operator's key");
    poll().await;
    let Ok(OrchestratorCmd::LoadNetworkConfig(config, _)) = received.try_recv() else {
        panic!("the key is published");
    };
    assert_eq!(config.wg_private_key.expose(), stale().expose());
}

/// The operator is told that the key written in the file is not the one in
/// use, without a byte of either (D-107).
#[tokio::test(start_paused = true)]
async fn a_reload_warns_of_a_key_it_does_not_apply() {
    const CHILD: &str = "HELIOS_TEST_IDENTITY_WARNING_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::a_reload_warns_of_a_key_it_does_not_apply",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .output()
            .expect("isolated watcher test starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "isolated watcher test failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    #[derive(Clone, Default)]
    struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Journal {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("journal").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Journal {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("journal")).into_owned()
        }
        fn warnings(&self) -> usize {
            self.text()
                .matches("differs from the identity in use")
                .count()
        }
    }
    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }
    const OTHER_KEY: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

    let journal = Journal::default();
    let writer = journal.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);

    let running = configured_network();
    running.save_redacted().expect("public config");
    let in_use = running.wg_private_key.expose().to_owned();
    let shared = Arc::new(RwLock::new(running));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(Arc::clone(&shared), epochs.clone(), sender, config_stamp());
    tokio::task::yield_now().await;

    let mut file = configured_network();
    for (name, with_key) in [("the same key", true), ("no key in the file", false)] {
        file.peers[0].name = name.into();
        if with_key {
            file.save_for_development().expect("network.toml");
        } else {
            file.save_redacted().expect("network.toml");
        }
        poll().await;
        let Ok(OrchestratorCmd::LoadNetworkConfig(config, basis)) = received.try_recv() else {
            panic!("the edit is published: {name}");
        };
        apply(&wireguard, (*config, basis), &shared, &epochs, None).await;
        assert_eq!(journal.warnings(), 0, "{name}");
    }

    file.wg_private_key = aether::SecretString::new(OTHER_KEY);
    file.save_for_development()
        .expect("another key in the file");
    for _ in 0..3 {
        poll().await;
    }
    assert_eq!(journal.warnings(), 1, "{}", journal.text());
    assert!(received.try_recv().is_err(), "only the key differs");
    for key in [OTHER_KEY, in_use.as_str()] {
        assert!(!journal.text().contains(key.trim_end_matches('=')));
    }
}

/// ECA-73: a reload of the file the start read applies, its SSH source inside
/// the tunnel network still set aside; a file adding one is not applied, and
/// the source is named.
#[tokio::test(start_paused = true)]
async fn a_reload_refuses_a_new_ssh_source_inside_the_tunnel() {
    const CHILD: &str = "HELIOS_TEST_TUNNEL_SSH_SOURCE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::a_reload_refuses_a_new_ssh_source_inside_the_tunnel",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .output()
            .expect("isolated watcher test starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "isolated watcher test failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    #[derive(Clone, Default)]
    struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Journal {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("journal").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }
    const SET_ASIDE: &str = "100.102.179.1/32";
    const ADDED: &str = "100.70.0.9/32";

    let journal = Journal::default();
    let writer = journal.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);

    // Written by hand, as a file from before the rule: no save writes it.
    let write = |file: &NetworkConfig, sources: &[&str]| {
        file.save_redacted().expect("network.toml");
        let path = NetworkConfig::path();
        let written: String = std::fs::read_to_string(&path)
            .expect("network.toml")
            .lines()
            .filter(|line| !line.starts_with("allow_ssh_from"))
            .map(|line| format!("{line}\n"))
            .collect();
        let sources = sources
            .iter()
            .map(|source| format!("\"{source}\""))
            .collect::<Vec<_>>();
        std::fs::write(
            &path,
            format!("allow_ssh_from = [{}]\n{written}", sources.join(", ")),
        )
        .expect("network.toml");
    };
    let mut file = configured_network();
    file.admin_ifaces = vec!["nordlynx".into()];
    write(&file, &[SET_ASIDE]);
    let mut running = configured_network();
    running.admin_ifaces = vec!["nordlynx".into()];
    running.ssh_sources_set_aside = vec![SET_ASIDE.into()];
    let shared = Arc::new(RwLock::new(running));
    let epochs = AdmissionEpochs::default();
    let wireguard = brought_up(&shared).await;
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(Arc::clone(&shared), epochs.clone(), sender, config_stamp());
    tokio::task::yield_now().await;

    file.peers[0].name = "renamed".into();
    write(&file, &[SET_ASIDE]);
    poll().await;
    let Ok(OrchestratorCmd::LoadNetworkConfig(config, basis)) = received.try_recv() else {
        panic!("the edit is published");
    };
    assert!(
        config.allow_ssh_from.is_empty(),
        "{:?}",
        config.allow_ssh_from
    );
    assert_eq!(config.ssh_sources_set_aside, [SET_ASIDE]);
    apply(&wireguard, (*config, basis), &shared, &epochs, None).await;

    file.peers[0].name = "renamed again".into();
    write(&file, &[SET_ASIDE, ADDED]);
    for _ in 0..3 {
        poll().await;
    }
    assert!(received.try_recv().is_err(), "a new source is applied");
    let text = String::from_utf8_lossy(&journal.0.lock().expect("journal")).into_owned();
    assert!(
        text.contains(ADDED) && text.contains("keeping the running configuration"),
        "{text}"
    );
    assert_eq!(shared.read().await.peers[0].name, "renamed");
}

const SECOND_PEER_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

/// Removes the only peer by one publication, then publishes `peer` again.
async fn removed_then_published(
    gateway: &crate::key_negotiation::tests::CommittedGateway,
    wireguard: &RecordingWireguard,
    shared: &Arc<RwLock<NetworkConfig>>,
    change: impl FnOnce(&mut aether::WgPeer),
) {
    let mut peer = shared.read().await.peers[0].duplicate();
    peer.preshared_key = None;
    change(&mut peer);
    let (mut published, seen) = built_from(shared, gateway.epochs()).await;
    published.peers.clear();
    apply(
        wireguard,
        (published, seen),
        shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;
    let (mut published, seen) = built_from(shared, gateway.epochs()).await;
    published.peers.push(peer);
    apply(
        wireguard,
        (published, seen),
        shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;
}

/// V5 spec §11.1: the record outlives the removal of its peer. Admitted again
/// under pins it contradicts, the peer would be cut and its former certificate
/// still accepted: it is not admitted.
#[tokio::test]
async fn a_readmission_under_pins_the_registry_contradicts_is_not_admitted() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
    let shared = gateway.network();
    let wireguard = brought_up(&shared).await;

    removed_then_published(&gateway, &wireguard, &shared, |peer| {
        peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
        peer.key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
    })
    .await;

    assert!(shared.read().await.peers.is_empty());
    assert_eq!(synced(&wireguard).last().map(Vec::len), Some(0));
    assert!(
        gateway.record_on_disk_is_marked().await,
        "kept for the next start"
    );
}

/// ECA-48: after a renewal the line the peer was admitted with names a
/// generation the record no longer holds. Removed then restored with it, the
/// peer is refused: it takes `peer add`.
#[tokio::test]
async fn a_renewed_peer_restored_with_its_former_line_is_not_admitted() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
    let shared = gateway.network();
    let wireguard = brought_up(&shared).await;
    within(gateway.rotate_registry_identity()).await;

    removed_then_published(&gateway, &wireguard, &shared, |_| {}).await;

    assert!(shared.read().await.peers.is_empty());
    assert!(gateway.record_on_disk_is_marked().await);
}

/// The mark goes with the refusal: pins the record accepts, restored after a
/// refused readmission, or a readmission on the console, admit the peer and
/// leave no mark.
#[tokio::test]
async fn pins_the_registry_accepts_lift_the_mark_of_a_refusal() {
    for case in ["restored", "queued", "recorded"] {
        let gateway =
            within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
        let shared = gateway.network();
        let wireguard = brought_up(&shared).await;
        let former = shared.read().await.peers[0].duplicate();
        removed_then_published(&gateway, &wireguard, &shared, |peer| {
            peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
            peer.key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
        })
        .await;
        assert!(gateway.record_on_disk_is_marked().await, "{case}");

        let mut again = former.duplicate();
        again.preshared_key = None;
        if case != "restored" {
            let (tls, pq) = within(gateway.readmit_on_the_console(case == "recorded")).await;
            again.key_negotiation_certificate_sha256 = Some(tls);
            again.key_negotiation_pq_certificate_sha256 = Some(pq);
        }
        let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
        published.peers.push(again);
        apply(
            &wireguard,
            (published, seen),
            &shared,
            gateway.epochs(),
            Some(gateway.handler()),
        )
        .await;

        assert_eq!(shared.read().await.peers.len(), 1, "{case}");
        assert!(!gateway.record_on_disk_is_marked().await, "{case}");
    }
}

/// The refusal survives a restart, whether the peer was removed from a running
/// gateway or from a stopped one. A console readmission lifts it.
#[tokio::test]
async fn a_start_refuses_the_pins_that_a_removed_peer_s_record_contradicts() {
    for stopped in [false, true] {
        let gateway =
            within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
        let shared = gateway.network();
        let wireguard = brought_up(&shared).await;
        let declared = shared.read().await.duplicate();
        let mut contradicted = declared.duplicate();
        contradicted.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
        let mut without = declared.duplicate();
        without.peers.clear();

        if stopped {
            assert_eq!(gateway.admitted_at_a_start(&without, true).await, 0);
        } else {
            removed_then_published(&gateway, &wireguard, &shared, |peer| {
                peer.key_negotiation_certificate_sha256 = Some("c".repeat(64));
            })
            .await;
        }
        for _ in 0..2 {
            assert_eq!(
                gateway.admitted_at_a_start(&contradicted, true).await,
                0,
                "stopped: {stopped}"
            );
        }

        let mut readmitted = contradicted;
        let (tls, pq) = within(gateway.readmit_on_the_console(false)).await;
        readmitted.peers[0].key_negotiation_certificate_sha256 = Some(tls);
        readmitted.peers[0].key_negotiation_pq_certificate_sha256 = Some(pq);
        assert_eq!(gateway.admitted_at_a_start(&readmitted, true).await, 1);
    }
}

/// `network.toml` never follows a renewal: the pins of a peer that was never
/// removed are out of date after one, and a start keeps it. So does the start
/// that follows a missing file, which removed nobody, and a readmission its
/// record accepted.
#[tokio::test]
async fn a_start_keeps_a_renewed_peer_that_was_not_removed() {
    for case in ["never removed", "missing file", "readmitted"] {
        let gateway =
            within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
        let shared = gateway.network();
        let wireguard = brought_up(&shared).await;
        let declared = shared.read().await.duplicate();
        match case {
            "missing file" => {
                let mut nobody = declared.duplicate();
                nobody.peers.clear();
                assert_eq!(gateway.admitted_at_a_start(&nobody, false).await, 0);
            }
            "readmitted" => removed_then_published(&gateway, &wireguard, &shared, |_| {}).await,
            _ => {}
        }
        within(gateway.renew_the_recorded_identity()).await;

        assert_eq!(
            gateway.admitted_at_a_start(&declared, true).await,
            1,
            "{case}"
        );
    }
}

/// The same pair the record holds, and a console readmission queued or
/// recorded, are admitted again.
#[tokio::test]
async fn a_readmission_the_registry_does_not_contradict_is_admitted() {
    for case in ["same pins", "queued", "recorded"] {
        let gateway =
            within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
        let shared = gateway.network();
        let wireguard = brought_up(&shared).await;
        let pins = match case {
            "same pins" => None,
            _ => Some(within(gateway.readmit_on_the_console(case == "recorded")).await),
        };

        removed_then_published(&gateway, &wireguard, &shared, |peer| {
            if let Some((tls, pq)) = pins {
                peer.key_negotiation_certificate_sha256 = Some(tls);
                peer.key_negotiation_pq_certificate_sha256 = Some(pq);
            }
        })
        .await;

        assert_eq!(shared.read().await.peers.len(), 1, "{case}");
        assert!(!gateway.record_on_disk_is_marked().await, "{case}");
    }
}

/// A peer added under the pins another one keeps, its own new ones refused, is
/// left out: two peers cannot share a certificate. The rest is applied.
#[tokio::test]
async fn a_peer_added_under_pins_another_keeps_is_not_admitted() {
    let gateway = within(crate::key_negotiation::tests::CommittedGateway::with_registry()).await;
    let shared = gateway.network();
    let wireguard = brought_up(&shared).await;
    let (mut published, seen) = built_from(&shared, gateway.epochs()).await;
    let kept = published.peers[0].duplicate();
    let mut added = kept.duplicate();
    added.name = "second".into();
    added.public_key = SECOND_PEER_KEY.into();
    added.address = "100.64.1.9/32".into();
    added.preshared_key = None;
    published.peers[0].key_negotiation_certificate_sha256 = Some("c".repeat(64));
    published.peers[0].key_negotiation_pq_certificate_sha256 = Some("d".repeat(64));
    published.peers.push(added);
    published.allow_client_internet = !published.allow_client_internet;
    let internet = published.allow_client_internet;

    apply(
        &wireguard,
        (published, seen),
        &shared,
        gateway.epochs(),
        Some(gateway.handler()),
    )
    .await;

    let running = shared.read().await;
    assert_eq!(running.peers.len(), 1);
    assert!(running.peers[0].same_pins(&kept));
    assert_eq!(running.allow_client_internet, internet);
    running.validate_peer_identities().expect("no shared pin");
}

/// V5 spec §11.2: past the one period it waits, the watcher reads without the
/// lock. A file replaced between that read and the sending, by a revocation
/// written past the kept lock, is not followed by what it held before.
#[tokio::test(start_paused = true)]
async fn the_watcher_does_not_send_a_file_replaced_since_it_was_read() {
    const CHILD: &str = "HELIOS_TEST_WATCHER_STALE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().expect("temporary configuration directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "orchestrator::tests::publication::\
                 the_watcher_does_not_send_a_file_replaced_since_it_was_read",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                "HELIOS_NETWORK_CONFIG",
                directory.path().join("network.toml"),
            )
            .status()
            .expect("isolated watcher test starts");
        assert!(status.success(), "isolated watcher test must succeed");
        return;
    }

    async fn poll() {
        time::advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    let running = two_peer_test_network();
    running.save_redacted().expect("running on disk");
    let shared = Arc::new(RwLock::new(running.duplicate()));
    let (sender, mut received) = mpsc::channel(4);
    spawn_network_config_watcher(
        Arc::clone(&shared),
        AdmissionEpochs::default(),
        sender,
        config_stamp(),
    );
    tokio::task::yield_now().await;

    let mut edited = running.duplicate();
    edited.peers[0].name = "renamed".into();
    edited.save_redacted().expect("an edit not read yet");
    let held = NetworkConfig::try_lock().expect("lock file").expect("free");
    // The watcher reads, then waits for the running configuration.
    let commit = shared.write().await;
    poll().await;
    poll().await;
    edited.peers.truncate(1);
    drop(held);
    edited.save_redacted().expect("the revocation");
    let held = NetworkConfig::try_lock().expect("lock file").expect("free");
    drop(commit);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(received.try_recv().is_err(), "the replaced file was sent");

    poll().await;
    poll().await;
    let Ok(OrchestratorCmd::LoadNetworkConfig(config, _)) = received.try_recv() else {
        panic!("expected the file as it now is");
    };
    assert_eq!(config.peers.len(), 1);
    drop(held);
}
