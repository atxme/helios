//! The firewall block of the peers past their PSK ceiling.

use super::*;
use std::net::IpAddr;

/// Records what each application cuts, and refuses while asked to.
#[derive(Default)]
struct BlockRecorder {
    applied: std::sync::Mutex<Vec<(TunnelState, Vec<IpAddr>)>>,
    refusing: AtomicBool,
}

impl BlockRecorder {
    fn last(&self) -> Option<(TunnelState, Vec<IpAddr>)> {
        self.applied.lock().expect("record").last().cloned()
    }

    fn count(&self) -> usize {
        self.applied.lock().expect("record").len()
    }
}

#[async_trait::async_trait]
impl FirewallBackend for BlockRecorder {
    fn capabilities(&self) -> FirewallCapabilities {
        FirewallCapabilities { mss_clamp: true }
    }

    async fn apply(&self, policy: &FirewallPolicy, state: TunnelState) -> aether::Result<()> {
        if self.refusing.load(Ordering::SeqCst) {
            return Err(aether::HeliosError::Firewall("test refusal".into()));
        }
        self.applied
            .lock()
            .expect("record")
            .push((state, policy.blocked_peers.clone()));
        Ok(())
    }

    async fn teardown(&self) -> aether::Result<()> {
        Ok(())
    }
}

struct Bench {
    fw: BlockRecorder,
    feeds: ConsoleFeeds,
    network: Arc<RwLock<NetworkConfig>>,
    policy: FirewallPolicy,
    shared_policy: Arc<RwLock<FirewallPolicy>>,
    events: broadcast::Sender<HeliosEvent>,
    received: broadcast::Receiver<HeliosEvent>,
}

fn addresses(values: &[&str]) -> Vec<IpAddr> {
    values
        .iter()
        .map(|value| {
            let host = value.split('/').next().expect("host");
            host.parse().expect("test address")
        })
        .collect()
}

impl Bench {
    fn new() -> Self {
        let mut network = dual_stack_network();
        network.peers[0].preshared_key = None;
        let policy = network.firewall_policy();
        let (events, received) = broadcast::channel(32);
        Self {
            fw: BlockRecorder::default(),
            feeds: ConsoleFeeds::default(),
            shared_policy: Arc::new(RwLock::new(policy.clone())),
            network: Arc::new(RwLock::new(network)),
            policy,
            events,
            received,
        }
    }

    fn want_first_peer(&self) {
        self.feeds.ceiling.want([self.key()].into_iter().collect());
    }

    fn key(&self) -> String {
        self.network.try_read().expect("idle network").peers[0]
            .public_key
            .clone()
    }

    async fn peer_addresses(&self) -> Vec<IpAddr> {
        let network = self.network.read().await;
        let peer = &network.peers[0];
        let v6 = peer.address_v6.map(aether::net::format_vip_v6);
        let mut texts = vec![peer.address.as_str()];
        texts.extend(v6.as_deref());
        addresses(&texts)
    }

    async fn apply(&mut self, enforced: bool) {
        apply_ceiling_blocks(
            &self.feeds.ceiling,
            &self.network,
            TunnelState::Up,
            &self.fw,
            &mut self.policy,
            &self.shared_policy,
            &self.events,
            enforced,
        )
        .await;
    }

    async fn reload(&mut self, incoming: NetworkConfig) {
        let (internal_tx, _internal_rx) = mpsc::channel(1);
        handle_external_cmd(
            OrchestratorCmd::LoadNetworkConfig(Box::new(incoming), Default::default()),
            &self.network,
            true,
            &helios_wireguard::DryRunBackend::new(),
            &Arc::new(RwLock::new(TunnelState::Up)),
            &self.events,
            &self.fw,
            &mut self.policy,
            &internal_tx,
            &self.shared_policy,
            &helios_tpm::BootDecision::Disabled,
            &helios_tpm::TpmSettings::default(),
            &Arc::new(RwLock::new(Ipv6TunnelStatus::NotConfigured)),
            &self.feeds,
            &AdmissionEpochs::default(),
            None,
            &mut Default::default(),
        )
        .await
        .expect("reload");
    }

    fn errors(&mut self) -> usize {
        let mut errors = 0;
        while let Ok(event) = self.received.try_recv() {
            if matches!(event, HeliosEvent::Log { ref level, .. } if level == "error") {
                errors += 1;
            }
        }
        errors
    }
}

#[tokio::test]
async fn a_refused_block_is_not_announced_and_is_applied_on_the_next_attempt() {
    let mut bench = Bench::new();
    bench.want_first_peer();
    bench.fw.refusing.store(true, Ordering::SeqCst);
    bench.apply(true).await;
    assert!(bench.feeds.ceiling.applied().is_empty());
    assert!(bench.policy.blocked_peers.is_empty());
    assert_eq!(bench.errors(), 1);

    bench.fw.refusing.store(false, Ordering::SeqCst);
    bench.apply(true).await;
    let expected = bench.peer_addresses().await;
    assert_eq!(expected.len(), 2, "both families");
    assert_eq!(bench.fw.last(), Some((TunnelState::Up, expected.clone())));
    assert_eq!(bench.feeds.ceiling.applied(), [bench.key()].into());
    assert_eq!(bench.shared_policy.read().await.blocked_peers, expected);
    bench.apply(true).await;
    assert_eq!(bench.fw.count(), 1, "nothing changed: nothing is rewritten");

    bench.feeds.ceiling.want(Default::default());
    bench.fw.refusing.store(true, Ordering::SeqCst);
    bench.apply(true).await;
    assert_eq!(
        bench.feeds.ceiling.applied(),
        [bench.key()].into(),
        "a refused lift leaves the block announced"
    );
    bench.fw.refusing.store(false, Ordering::SeqCst);
    bench.apply(true).await;
    assert_eq!(bench.fw.last(), Some((TunnelState::Up, Vec::new())));
    assert!(bench.feeds.ceiling.applied().is_empty());
}

#[tokio::test]
async fn a_disabled_firewall_blocks_and_announces_nothing() {
    let mut bench = Bench::new();
    bench.want_first_peer();
    bench.apply(false).await;
    assert_eq!(bench.fw.count(), 0);
    assert!(bench.feeds.ceiling.applied().is_empty());
    assert_eq!(bench.errors(), 1);
}

#[tokio::test]
async fn every_later_application_keeps_the_block() {
    let mut bench = Bench::new();
    bench.want_first_peer();
    bench.apply(true).await;
    let blocked = bench.peer_addresses().await;

    let shared_state = Arc::new(RwLock::new(TunnelState::Up));
    transition(
        &shared_state,
        &bench.events,
        TunnelState::Connecting,
        &bench.fw,
        &bench.policy,
    )
    .await
    .expect("transition");
    assert_eq!(
        bench.fw.last(),
        Some((TunnelState::Connecting, blocked.clone()))
    );

    apply_mss_clamp(&bench.fw, &mut bench.policy, TunnelState::Up, 1300)
        .await
        .expect("clamp");
    assert_eq!(bench.fw.last(), Some((TunnelState::Up, blocked.clone())));

    let previous = bench.network.read().await.wan_ifaces.clone();
    refresh_wan_ifaces(
        previous,
        vec!["wlan9".into()],
        &bench.network,
        &shared_state,
        &bench.events,
        &bench.fw,
        &mut bench.policy,
        &bench.shared_policy,
    )
    .await;
    assert_eq!(
        bench.fw.last(),
        Some((TunnelState::Connecting, blocked.clone()))
    );

    stop_data_plane(
        &shared_state,
        &bench.events,
        &bench.fw,
        &bench.policy,
        FirewallMode::Enforced,
        &helios_wireguard::DryRunBackend::new(),
    )
    .await;
    assert_eq!(bench.fw.last(), Some((TunnelState::Down, blocked)));
}

#[tokio::test]
async fn a_reload_keeps_the_block_and_follows_a_changed_address() {
    let mut bench = Bench::new();
    bench.want_first_peer();
    bench.apply(true).await;
    let old = bench.peer_addresses().await;

    let mut incoming = bench.network.read().await.duplicate();
    incoming.peers[0].address = "100.64.1.77/32".into();
    bench.reload(incoming).await;

    let (_, applied) = bench.fw.last().expect("the reload applied");
    for address in old.iter().chain(&addresses(&["100.64.1.77"])) {
        assert!(applied.contains(address), "{address}: {applied:?}");
    }
    bench.apply(true).await;
    assert_eq!(bench.policy.blocked_peers, bench.peer_addresses().await);
}

#[tokio::test]
async fn a_removed_peer_leaves_the_block() {
    let mut bench = Bench::new();
    bench.want_first_peer();
    bench.apply(true).await;

    let mut incoming = bench.network.read().await.duplicate();
    incoming.peers.remove(0);
    bench.reload(incoming).await;
    bench.apply(true).await;

    assert_eq!(bench.fw.last(), Some((TunnelState::Up, Vec::new())));
    assert!(bench.feeds.ceiling.applied().is_empty());
}

#[tokio::test]
async fn a_reload_frees_an_address_given_to_another_peer() {
    let mut bench = Bench::new();
    bench.want_first_peer();
    bench.apply(true).await;
    let old = bench.peer_addresses().await;

    let mut incoming = bench.network.read().await.duplicate();
    let mut newcomer = dual_stack_network().peers.remove(0);
    newcomer.name = "newcomer".into();
    newcomer.public_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into();
    incoming.peers[0].address = "100.64.1.77/32".into();
    incoming.peers[0].address_v6 = Some("fd3c:91a2:7e04::77".parse().expect("v6"));
    incoming.peers.push(newcomer);
    bench.reload(incoming).await;

    let (_, applied) = bench.fw.last().expect("the reload applied");
    assert_eq!(applied, bench.peer_addresses().await);
    for address in &old {
        assert!(
            !applied.contains(address),
            "{address} is another peer's now"
        );
    }
}

#[tokio::test]
async fn every_console_message_names_the_peer() {
    let mut bench = Bench::new();
    let key = bench.key();
    bench.want_first_peer();
    bench.apply(false).await;
    bench.fw.refusing.store(true, Ordering::SeqCst);
    bench.apply(true).await;
    bench.fw.refusing.store(false, Ordering::SeqCst);
    bench.apply(true).await;
    bench.feeds.ceiling.want(Default::default());
    bench.apply(true).await;

    let mut messages = Vec::new();
    while let Ok(event) = bench.received.try_recv() {
        if let HeliosEvent::Log { message, .. } = event {
            messages.push(message);
        }
    }
    assert_eq!(messages.len(), 4, "{messages:?}");
    for message in messages {
        assert!(message.contains(&key), "{message}");
    }
}
