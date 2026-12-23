//! The data plane held fail-closed while `heliosd` starts.
//!
//! The orchestrator engages the kill-switch and owns the interface, but only
//! once every earlier step succeeded. [`guard_startup`] covers those steps.

use std::path::Path;

use super::*;

/// Builds the backend that removes the interface a previous instance left.
type WireguardFactory =
    Box<dyn Fn(&str) -> anyhow::Result<Box<dyn WireguardBackend>> + Send + Sync>;

/// What this process may act on before the orchestrator owns the data plane.
pub(crate) struct DataPlane {
    /// `None`: nothing to enforce (`--dev`, maintenance mode).
    firewall: Option<anyhow::Result<Box<dyn FirewallBackend>>>,
    /// `None`: no real interface to remove (`--dev`).
    wireguard: Option<WireguardFactory>,
}

impl DataPlane {
    pub(crate) fn for_mode(dry_run: bool, firewall_mode: FirewallMode) -> Self {
        if dry_run {
            return Self {
                firewall: None,
                wireguard: None,
            };
        }
        Self {
            firewall: firewall_mode
                .enforced()
                .then(|| firewall_backend(dry_run, firewall_mode)),
            wireguard: Some(Box::new(move |name| wireguard_backend(dry_run, name))),
        }
    }

    /// Removes the interface, its peers and their PSKs: without a daemon,
    /// nothing would expire, reclaim or revoke them.
    async fn remove_inherited_interface(&self, name: &str) {
        let Some(wireguard) = &self.wireguard else {
            return;
        };
        let removed = match wireguard(name) {
            Ok(backend) => backend.down().await.map_err(anyhow::Error::from),
            Err(error) => Err(error),
        };
        match removed {
            Ok(()) => warn!("startup failed: WireGuard interface {name} removed"),
            Err(error) if Path::new("/sys/class/net").join(name).exists() => tracing::error!(
                "startup failed: inherited WireGuard interface not removed, {name} may still \
                 carry its peers and PSKs: {error:#}"
            ),
            // The usual case after a boot: there is nothing to remove.
            Err(error) => warn!(
                "startup failed: inherited WireGuard interface not removed, no {name} link \
                 found: {error:#}"
            ),
        }
    }
}

#[cfg(test)]
impl DataPlane {
    /// A real-mode plane whose firewall only journals `<state> <wan>`.
    pub(crate) fn recording(journal: Arc<std::sync::Mutex<Vec<String>>>) -> Self {
        struct Journalled(Arc<std::sync::Mutex<Vec<String>>>);

        #[async_trait::async_trait]
        impl FirewallBackend for Journalled {
            fn capabilities(&self) -> helios_firewall::FirewallCapabilities {
                helios_firewall::FirewallCapabilities::default()
            }

            async fn apply(
                &self,
                policy: &FirewallPolicy,
                state: TunnelState,
            ) -> aether::Result<()> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(format!("{state:?} {}", policy.wan_ifaces.join(",")));
                Ok(())
            }

            async fn teardown(&self) -> aether::Result<()> {
                Ok(())
            }
        }

        Self {
            firewall: Some(Ok(Box::new(Journalled(journal)))),
            wireguard: None,
        }
    }
}

/// The kill-switch of the startup sequence.
pub(crate) struct KillSwitch<'a> {
    plane: &'a DataPlane,
    engaged: AtomicBool,
}

impl KillSwitch<'_> {
    /// Engages the kill-switch with `policy`. Nothing to do where the plane
    /// holds no firewall.
    pub(crate) async fn engage(&self, policy: &FirewallPolicy) -> anyhow::Result<()> {
        let Some(firewall) = &self.plane.firewall else {
            return Ok(());
        };
        firewall
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error:#}"))?
            .engage_kill_switch(policy)
            .await
            .context("engaging the startup kill-switch")?;
        self.engaged.store(true, Ordering::Release);
        Ok(())
    }

    /// For a startup that failed before [`Self::engage`] succeeded: the
    /// administration openings of `recovery`, dropping the ones the backend
    /// refuses, down to the policy of an empty configuration.
    async fn engage_fallback(&self, recovery: &NetworkConfig) {
        if self.plane.firewall.is_none() || self.engaged.load(Ordering::Acquire) {
            return;
        }
        let recovered = recovery.firewall_policy();
        let mut interfaces_only = recovered.clone();
        interfaces_only.allow_ssh_from.clear();
        interfaces_only.nordvpn_meshnet = None;
        let closed = NetworkConfig::default().firewall_policy();
        for policy in [recovered, interfaces_only, closed] {
            match self.engage(&policy).await {
                Ok(()) => {
                    warn!(
                        admin_ifaces = %policy.admin_ifaces.join(","),
                        ssh_sources = %policy.allow_ssh_from.join(","),
                        "startup failed: fallback kill-switch engaged, no traffic is relayed"
                    );
                    return;
                }
                Err(error) => tracing::error!("startup failed: kill-switch NOT engaged: {error:#}"),
            }
        }
    }
}

/// The administration openings still readable from `network.toml`.
pub(crate) fn recovery_config() -> NetworkConfig {
    // A legacy file holds the gateway key in the clear: wiped with the buffer.
    let raw = std::fs::read_to_string(NetworkConfig::path())
        .map(zeroize::Zeroizing::new)
        .unwrap_or_default();
    let mut recovery = NetworkConfig::recovery_from_toml(&raw);
    if let Err(error) = crate::commands::wan::resolve_uplink(&mut recovery) {
        warn!("startup failed: WAN interface unresolved: {error:#}");
    }
    recovery
}

/// Runs the whole startup, and leaves the data plane closed if it fails: the
/// kill-switch engaged, and no WireGuard interface left without a daemon.
///
/// `start` engages the kill-switch itself as soon as it knows the policy.
pub(crate) async fn guard_startup(
    plane: &DataPlane,
    recovery: impl FnOnce() -> NetworkConfig,
    start: impl AsyncFnOnce(&KillSwitch<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let kill_switch = KillSwitch {
        plane,
        engaged: AtomicBool::new(false),
    };
    let result = start(&kill_switch).await;
    if result.is_err() {
        let recovery = recovery();
        kill_switch.engage_fallback(&recovery).await;
        plane.remove_inherited_interface(&recovery.wg_iface).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use aether::PolicyMode;
    use helios_wireguard::{InterfaceConfig, PeerConfig, PeerStatus};

    use super::*;

    const DEADLINE: Duration = Duration::from_secs(5);
    const PEER_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const GATEWAY_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    #[derive(Clone, Default)]
    struct Journal(Arc<Mutex<Vec<String>>>);

    impl Journal {
        fn push(&self, entry: impl Into<String>) {
            self.0.lock().expect("journal").push(entry.into());
        }

        fn entries(&self) -> Vec<String> {
            self.0.lock().expect("journal").clone()
        }
    }

    struct RecordingFirewall {
        journal: Journal,
        applied: Arc<Mutex<Vec<(FirewallPolicy, TunnelState)>>>,
        /// Refuses any policy carrying an SSH source, as a backend refuses a
        /// policy it cannot translate.
        refuse_ssh_sources: bool,
    }

    #[async_trait::async_trait]
    impl FirewallBackend for RecordingFirewall {
        fn capabilities(&self) -> helios_firewall::FirewallCapabilities {
            helios_firewall::FirewallCapabilities::default()
        }

        async fn apply(&self, policy: &FirewallPolicy, state: TunnelState) -> aether::Result<()> {
            if self.refuse_ssh_sources && !policy.allow_ssh_from.is_empty() {
                return Err(aether::HeliosError::Firewall("test refusal".into()));
            }
            self.journal.push("firewall");
            self.applied
                .lock()
                .expect("applied")
                .push((policy.clone(), state));
            Ok(())
        }

        async fn teardown(&self) -> aether::Result<()> {
            Ok(())
        }
    }

    /// An interface inherited from a previous instance, peer and PSK included.
    #[derive(Clone)]
    struct Inherited {
        wg: Arc<helios_wireguard::DryRunBackend>,
        journal: Journal,
    }

    #[async_trait::async_trait]
    impl WireguardBackend for Inherited {
        async fn up(
            &self,
            config: &InterfaceConfig,
            peers: &[PeerConfig],
        ) -> helios_wireguard::Result<()> {
            self.wg.up(config, peers).await
        }

        async fn down(&self) -> helios_wireguard::Result<()> {
            self.journal.push("interface down");
            self.wg.down().await
        }

        async fn sync_peers(&self, peers: &[PeerConfig]) -> helios_wireguard::Result<()> {
            self.wg.sync_peers(peers).await
        }

        async fn configure_peer(&self, peer: &PeerConfig) -> helios_wireguard::Result<()> {
            self.wg.configure_peer(peer).await
        }

        async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
            self.wg.peers().await
        }

        fn is_up(&self) -> bool {
            self.wg.is_up()
        }

        fn kind(&self) -> &'static str {
            "inherited-test"
        }
    }

    struct Bench {
        plane: DataPlane,
        journal: Journal,
        applied: Arc<Mutex<Vec<(FirewallPolicy, TunnelState)>>>,
        inherited: Inherited,
        removed: Arc<Mutex<Vec<String>>>,
    }

    async fn bench(refuse_ssh_sources: bool) -> Bench {
        let journal = Journal::default();
        let applied = Arc::new(Mutex::new(Vec::new()));
        let removed = Arc::new(Mutex::new(Vec::new()));
        let inherited = Inherited {
            wg: Arc::new(helios_wireguard::DryRunBackend::new()),
            journal: journal.clone(),
        };
        inherited
            .up(
                &InterfaceConfig {
                    name: "wg-old".into(),
                    private_key: zeroize::Zeroizing::new(GATEWAY_KEY.into()),
                    listen_port: WG_LISTEN_PORT,
                    addresses: vec!["100.64.0.1/10".into()],
                    mtu: None,
                },
                &[PeerConfig {
                    public_key: PEER_KEY.into(),
                    allowed_ips: vec!["100.64.1.2/32".into()],
                    preshared_key: Some(zeroize::Zeroizing::new(GATEWAY_KEY.into())),
                    persistent_keepalive_secs: 25,
                }],
            )
            .await
            .expect("inherited interface");
        let firewall = RecordingFirewall {
            journal: journal.clone(),
            applied: Arc::clone(&applied),
            refuse_ssh_sources,
        };
        let (names, wg) = (Arc::clone(&removed), inherited.clone());
        let plane = DataPlane {
            firewall: Some(Ok(Box::new(firewall))),
            wireguard: Some(Box::new(move |name| {
                names.lock().expect("names").push(name.to_string());
                Ok(Box::new(wg.clone()))
            })),
        };
        Bench {
            plane,
            journal,
            applied,
            inherited,
            removed,
        }
    }

    fn recovery(raw: &'static str) -> impl FnOnce() -> NetworkConfig {
        move || NetworkConfig::recovery_from_toml(raw)
    }

    async fn failed_start(bench: &Bench, raw: &'static str) -> anyhow::Error {
        tokio::time::timeout(
            DEADLINE,
            guard_startup(&bench.plane, recovery(raw), async |_| {
                anyhow::bail!("invalid configuration")
            }),
        )
        .await
        .expect("the guard ends")
        .expect_err("the startup error is returned")
    }

    fn applied(bench: &Bench) -> Vec<(FirewallPolicy, TunnelState)> {
        bench.applied.lock().expect("applied").clone()
    }

    #[tokio::test]
    async fn a_startup_that_fails_before_the_policy_is_known_blocks_all_transit() {
        let bench = bench(false).await;

        let error = failed_start(&bench, "wan_iface = [broken").await;

        assert_eq!(error.to_string(), "invalid configuration");
        let applied = applied(&bench);
        assert_eq!(applied.len(), 1, "{applied:?}");
        let (policy, state) = &applied[0];
        assert_eq!(*state, TunnelState::Down);
        assert_eq!(policy.mode, PolicyMode::FailClosed);
        assert!(!policy.allow_client_internet);
        assert!(policy.lan_ifaces.is_empty() && policy.wan_ifaces.is_empty());
        let rules = helios_firewall::render(policy, *state).expect("the fallback renders");
        assert!(rules
            .chain(helios_firewall::ruleset::ChainKind::Forward)
            .all(|rule| !rule.to_string().contains("iifname \"wg-old\"")));
    }

    #[tokio::test]
    async fn the_fallback_kill_switch_keeps_the_administration_openings_of_the_file() {
        let bench = bench(false).await;

        failed_start(
            &bench,
            "wg_iface = \"wg-old\"\nwan_iface = \"wan-test\"\nadmin_ifaces = [\"tailscale0\"]\n\
             allow_ssh_from = [\"192.0.2.0/24\"]\nallow_dhcp_on_wan = true\n\
             allow_gateway_egress = true\nlan_ifaces = [\"lan0\"]\n\
             allow_client_internet = true\nwg_listen_port = \"not a port\"\n\
             [nordvpn_meshnet]\ntraffic_routing_peer_cidrs = [\"100.64.0.0/10\"]\n",
        )
        .await;

        let (policy, state) = applied(&bench).pop().expect("engaged");
        assert_eq!(policy.admin_ifaces, ["tailscale0"]);
        assert_eq!(policy.allow_ssh_from, ["192.0.2.0/24"]);
        assert_eq!(policy.wan_ifaces, ["wan-test"]);
        assert!(policy.allow_dhcp_on_wan && policy.allow_gateway_egress);
        assert!(policy.lan_ifaces.is_empty() && !policy.allow_client_internet);
        let rules = helios_firewall::render(&policy, state).expect("the fallback renders");
        assert_eq!(
            rules
                .chain(helios_firewall::ruleset::ChainKind::Forward)
                .filter(|rule| rule.to_string().contains("nordlynx"))
                .count(),
            0,
            "the fallback relays nothing for the Meshnet"
        );
    }

    #[tokio::test]
    async fn a_refused_recovery_opening_still_engages_the_kill_switch() {
        let bench = bench(true).await;

        failed_start(
            &bench,
            "admin_ifaces = [\"tailscale0\"]\nallow_ssh_from = [\"10.0.0.0/33\"]\n",
        )
        .await;

        let (policy, state) = applied(&bench).pop().expect("engaged");
        assert_eq!(state, TunnelState::Down);
        assert_eq!(policy.admin_ifaces, ["tailscale0"]);
        assert!(policy.allow_ssh_from.is_empty());
    }

    #[tokio::test]
    async fn a_failed_startup_removes_the_inherited_interface_behind_the_kill_switch() {
        let bench = bench(false).await;

        failed_start(&bench, "wg_iface = \"wg-old\"\n").await;

        assert!(!bench.inherited.is_up());
        assert!(bench.inherited.peers().await.expect("peers").is_empty());
        assert_eq!(*bench.removed.lock().expect("names"), ["wg-old"]);
        assert_eq!(bench.journal.entries(), ["firewall", "interface down"]);
    }

    #[tokio::test]
    async fn a_failure_after_the_engagement_keeps_the_engaged_policy() {
        let bench = bench(false).await;
        let network = NetworkConfig {
            admin_ifaces: vec!["nordlynx".into()],
            ..NetworkConfig::default()
        };
        let policy = network.firewall_policy();

        tokio::time::timeout(
            DEADLINE,
            guard_startup(&bench.plane, recovery(""), async |kill_switch| {
                kill_switch.engage(&policy).await?;
                anyhow::bail!("unreadable identity")
            }),
        )
        .await
        .expect("the guard ends")
        .expect_err("the startup error is returned");

        let applied = applied(&bench);
        assert_eq!(applied.len(), 1, "{applied:?}");
        assert_eq!(applied[0].0.admin_ifaces, ["nordlynx"]);
        assert!(!bench.inherited.is_up());
    }

    #[tokio::test]
    async fn a_successful_startup_removes_nothing() {
        let bench = bench(false).await;

        tokio::time::timeout(
            DEADLINE,
            guard_startup(&bench.plane, recovery(""), async |_| Ok(())),
        )
        .await
        .expect("the guard ends")
        .expect("clean run");

        assert!(bench.inherited.is_up());
        assert!(applied(&bench).is_empty());
    }

    #[tokio::test]
    async fn dev_mode_holds_no_real_backend_and_maintenance_mode_no_firewall() {
        for mode in [FirewallMode::Enforced, FirewallMode::DisabledForMaintenance] {
            let dev = DataPlane::for_mode(true, mode);
            assert!(dev.firewall.is_none() && dev.wireguard.is_none());
        }
        let real = DataPlane::for_mode(false, FirewallMode::Enforced);
        assert!(real.firewall.is_some() && real.wireguard.is_some());
        let maintenance = DataPlane::for_mode(false, FirewallMode::DisabledForMaintenance);
        assert!(maintenance.firewall.is_none() && maintenance.wireguard.is_some());
    }
}
