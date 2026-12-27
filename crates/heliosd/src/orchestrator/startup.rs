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
    ///
    /// Never one of `overlays`, and only a link the backend reads as a
    /// WireGuard device: a mistyped `wg_iface` must not take down the
    /// operator's way back in.
    async fn remove_inherited_interface(&self, name: &str, overlays: &[String]) {
        let Some(wireguard) = &self.wireguard else {
            return;
        };
        if overlays.iter().any(|overlay| overlay == name.trim()) {
            tracing::error!(
                "startup failed: WireGuard interface {name} left in place, network.toml also \
                 names it as an overlay"
            );
            return;
        }
        let removed = match wireguard(name) {
            Ok(backend) => match backend.peers().await {
                Ok(_) => backend.down().await.map_err(anyhow::Error::from),
                Err(error) => Err(anyhow::Error::from(error)),
            },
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

/// The administration openings still readable from `network.toml`, and the
/// overlay interfaces it names.
pub(crate) fn recovery_config() -> (NetworkConfig, Vec<String>) {
    // A legacy file holds the gateway key in the clear: wiped with the buffer.
    let raw = std::fs::read_to_string(NetworkConfig::path())
        .map(zeroize::Zeroizing::new)
        .unwrap_or_default();
    recover(&raw, Path::new("/sys/class/net"), Path::new("/proc"))
}

/// [`recovery_config`] against the host described by `sys_class_net` and
/// `proc_dir`.
fn recover(raw: &str, sys_class_net: &Path, proc_dir: &Path) -> (NetworkConfig, Vec<String>) {
    // Without the route table, a virtual uplink would read as an overlay.
    let facts = crate::uplink::observe(sys_class_net, proc_dir)
        .ok()
        .filter(|facts| !facts.is_empty() && proc_dir.join("net/route").is_file());
    let uplink_like: Option<Vec<String>> = facts.as_ref().map(|facts| {
        facts
            .iter()
            .filter(|iface| iface.physical || iface.default_route_metric.is_some())
            .map(|iface| iface.name.clone())
            .collect()
    });
    let auto = match facts.as_deref().map(crate::uplink::select) {
        Some(Ok(selection)) => selection.interfaces,
        Some(Err(error)) => {
            warn!("startup failed: no uplink for `wan_iface = \"auto\"`: {error}");
            Vec::new()
        }
        None => Vec::new(),
    };
    (
        NetworkConfig::recovery_from_toml(raw, &auto, uplink_like.as_deref()),
        NetworkConfig::overlay_ifaces_in_toml(raw),
    )
}

/// Runs the whole startup, and leaves the data plane closed if it fails: the
/// kill-switch engaged, and no WireGuard interface left without a daemon.
///
/// `start` engages the kill-switch itself as soon as it knows the policy.
///
/// Only a returned error is covered. A panic before the engagement, an argument
/// error, or a signal leaves the data plane as it was found.
pub(crate) async fn guard_startup(
    plane: &DataPlane,
    recovery: impl FnOnce() -> (NetworkConfig, Vec<String>),
    start: impl AsyncFnOnce(&KillSwitch<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let kill_switch = KillSwitch {
        plane,
        engaged: AtomicBool::new(false),
    };
    let result = start(&kill_switch).await;
    if let Err(error) = &result {
        // A running daemon that stops went through its own shutdown.
        if error.downcast_ref::<RuntimeFailure>().is_none() {
            let (recovery, overlays) = recovery();
            kill_switch.engage_fallback(&recovery).await;
            plane
                .remove_inherited_interface(&recovery.wg_iface, &overlays)
                .await;
        }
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

    /// A host with one wired uplink, `eth-phys`, and its default route.
    fn host() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("temp dir");
        let iface = root.path().join("sys/eth-phys");
        std::fs::create_dir_all(iface.join("device")).expect("device");
        std::fs::write(iface.join("carrier"), "1").expect("carrier");
        std::fs::create_dir_all(root.path().join("proc/net")).expect("proc");
        std::fs::write(
            root.path().join("proc/net/route"),
            "Iface\nvpn0\t00000000\t0\t0\t0\t0\t50\t00000000\t0\t0\t0\n",
        )
        .expect("route");
        std::fs::create_dir_all(root.path().join("sys/vpn0")).expect("vpn");
        root
    }

    fn recovery(raw: &'static str) -> impl FnOnce() -> (NetworkConfig, Vec<String>) {
        move || {
            let host = host();
            recover(raw, &host.path().join("sys"), &host.path().join("proc"))
        }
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

    /// Runs the daemon's own startup on `bench`, whose identity must never be
    /// asked for: the refusal comes first.
    async fn refused_before_the_tpm(bench: &Bench, network: NetworkConfig) -> String {
        let mut asked = false;
        let error = tokio::time::timeout(
            DEADLINE,
            guard_startup(&bench.plane, recovery(""), async |kill_switch| {
                crate::daemon::run(
                    network,
                    None,
                    false,
                    FirewallMode::Enforced,
                    kill_switch,
                    |_| {
                        asked = true;
                        Err(helios_tpm::TpmError::Connection("asked".into()))
                    },
                )
                .await
            }),
        )
        .await
        .expect("the guard ends")
        .expect_err("the startup error is returned");
        assert!(!asked, "the TPM was asked: {error:#}");
        format!("{error:#}")
    }

    /// Nothing follows a kill-switch the kernel refuses: the unseal is the next
    /// step, and the ports and the interface come after it.
    #[tokio::test]
    async fn a_refused_kill_switch_stops_the_start_before_the_tpm() {
        let bench = bench(true).await;
        let network = NetworkConfig {
            wan_ifaces: vec!["wan-test".into()],
            allow_ssh_from: vec!["192.0.2.0/24".into()],
            ..NetworkConfig::default()
        };

        let error = refused_before_the_tpm(&bench, network).await;

        assert!(
            error.contains("engaging the startup kill-switch"),
            "{error}"
        );
        assert!(error.contains("test refusal"), "{error}");
    }

    #[tokio::test]
    async fn an_uncompilable_policy_stops_the_start_before_the_tpm() {
        let bench = bench(false).await;
        let network = NetworkConfig {
            wan_ifaces: vec!["wan-test".into()],
            split_tunnel_cidrs: vec!["10.0.0.0/33".into()],
            ..NetworkConfig::default()
        };

        let error = refused_before_the_tpm(&bench, network).await;

        assert!(error.contains("split_tunnel_cidrs[0]"), "{error}");
        // Only the fallback of a failed start, which carries no such list.
        let applied = applied(&bench);
        assert_eq!(applied.len(), 1, "{applied:?}");
        assert!(applied[0].0.split_tunnel_cidrs.is_empty());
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

    #[tokio::test]
    async fn an_overlay_interface_is_never_removed() {
        for raw in [
            "wg_iface = \"wg-old\"\nadmin_ifaces = [\"wg-old\"]\n",
            "wg_iface = \"wg-old\"\nallow_gateway_egress = true\n[nordvpn_meshnet]\n\
             iface = \"wg-old\"\n",
        ] {
            let bench = bench(false).await;

            failed_start(&bench, raw).await;

            assert!(bench.inherited.is_up(), "{raw}");
            assert!(bench.removed.lock().expect("names").is_empty(), "{raw}");
        }
    }

    #[tokio::test]
    async fn a_link_the_backend_cannot_read_as_wireguard_is_not_removed() {
        let mut bench = bench(false).await;
        let journal = bench.journal.clone();
        bench.plane.wireguard = Some(Box::new(move |_| {
            Ok(Box::new(NotWireguard(journal.clone())))
        }));

        failed_start(&bench, "wg_iface = \"wg-old\"\n").await;

        assert_eq!(bench.journal.entries(), ["firewall"]);
    }

    struct NotWireguard(Journal);

    #[async_trait::async_trait]
    impl WireguardBackend for NotWireguard {
        async fn up(&self, _: &InterfaceConfig, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
            panic!("a failed startup brings nothing up");
        }

        async fn down(&self) -> helios_wireguard::Result<()> {
            self.0.push("interface down");
            Ok(())
        }

        async fn sync_peers(&self, _: &[PeerConfig]) -> helios_wireguard::Result<()> {
            panic!("a failed startup synchronizes nothing");
        }

        async fn configure_peer(&self, _: &PeerConfig) -> helios_wireguard::Result<()> {
            panic!("a failed startup configures nothing");
        }

        async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
            Err(helios_wireguard::WgError::Unavailable(
                "not wireguard".into(),
            ))
        }

        fn is_up(&self) -> bool {
            true
        }

        fn kind(&self) -> &'static str {
            "not-wireguard"
        }
    }

    #[test]
    fn a_fallback_without_a_readable_wan_opens_no_host_uplink() {
        let (recovery, _) = recovery("admin_ifaces = [\"eth-phys\", \"vpn0\", \"ts0\"]\n")();
        assert_eq!(recovery.admin_ifaces, ["ts0"]);

        let auto = recovery_of("wan_iface = \"auto\"\nadmin_ifaces = [\"eth-phys\", \"ts0\"]\n");
        assert_eq!(auto.wan_ifaces, ["eth-phys"]);
        assert_eq!(auto.admin_ifaces, ["ts0"]);
    }

    #[test]
    fn a_fallback_on_an_unobservable_host_opens_no_interface() {
        let empty = tempfile::tempdir().expect("temp dir");
        let (recovery, _) = recover(
            "admin_ifaces = [\"ts0\"]\n",
            &empty.path().join("sys"),
            &empty.path().join("proc"),
        );
        assert!(recovery.admin_ifaces.is_empty());
    }

    fn recovery_of(raw: &'static str) -> NetworkConfig {
        recovery(raw)().0
    }

    #[tokio::test]
    async fn an_error_of_the_running_daemon_is_not_treated_as_a_failed_startup() {
        let bench = bench(false).await;

        tokio::time::timeout(
            DEADLINE,
            guard_startup(&bench.plane, recovery(""), async |_| {
                Err(anyhow::anyhow!("reload").context(RuntimeFailure))
            }),
        )
        .await
        .expect("the guard ends")
        .expect_err("the runtime error is returned");

        assert!(bench.journal.entries().is_empty());
        assert!(bench.inherited.is_up());
    }
}
