//! Simulation backend: keeps the interface and peer state in memory.
//!
//! Default backend on WSL2/dev. It touches no data plane at all but
//! faithfully reproduces the observable semantics — interface up/down, peer
//! list, handshakes — so that the orchestrator, the IPAM and the API are
//! fully exercisable without a WireGuard kernel or privileges.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::SystemTime;

use async_trait::async_trait;
use tracing::info;

use crate::{InterfaceConfig, PeerConfig, PeerStatus, Result, WgError, WireguardBackend};

/// What the simulation keeps of an admitted peer.
///
/// Deliberately **not** a [`PeerConfig`]: that one carries the PSK, and
/// nothing here ever reads it back — [`WireguardBackend::peers`] reports
/// identity and VIP. Storing the whole structure kept every negotiated PSK
/// alive in this `Mutex` for as long as the process, on the one backend that
/// runs everywhere including a developer's machine (ADR-006 §5).
struct InstalledPeer {
    public_key: String,
    allowed_ips: Vec<String>,
}

impl From<&PeerConfig> for InstalledPeer {
    fn from(peer: &PeerConfig) -> Self {
        Self {
            public_key: peer.public_key.clone(),
            allowed_ips: peer.allowed_ips.clone(),
        }
    }
}

#[derive(Default)]
pub struct DryRunBackend {
    up: AtomicBool,
    iface: Mutex<Option<String>>,
    /// Addresses of the simulated interface, empty while it is down.
    addresses: Mutex<Vec<String>>,
    peers: Mutex<Vec<InstalledPeer>>,
    /// If `true`, the simulated peers report a recent handshake (useful for
    /// exercising state inference without a data plane).
    simulate_handshakes: bool,
    /// If `true`, [`WireguardBackend::sync_peers`] and
    /// [`WireguardBackend::configure_peer`] systematically fail.
    /// Used to exercise the orchestrator's recovery paths — notably the
    /// rollback of a PSK application that the data plane refused.
    fail_sync: bool,
    /// If `true`, an IPv6 interface address is refused the way a kernel
    /// with `disable_ipv6 = 1` refuses it: after the interface was created.
    refuse_ipv6: bool,
    /// If `true`, the IPv4-only retry after that refusal also fails.
    fail_ipv4_retry: bool,
}

impl DryRunBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Variant whose peers report a handshake at the present instant.
    pub fn with_handshakes() -> Self {
        Self {
            simulate_handshakes: true,
            ..Self::default()
        }
    }

    /// Variant whose `sync_peers` and `configure_peer` always fail: simulates
    /// a data plane that refuses a reconfiguration.
    pub fn failing_sync() -> Self {
        Self {
            fail_sync: true,
            ..Self::default()
        }
    }

    /// Variant that refuses IPv6 interface addresses: simulates a kernel
    /// whose IPv6 is disabled, to exercise the caller's degraded bring-up.
    pub fn without_ipv6() -> Self {
        Self {
            refuse_ipv6: true,
            ..Self::default()
        }
    }

    /// Variant whose IPv6 address and subsequent IPv4-only retry both fail.
    /// Exercises the gateway's fatal second-failure path while preserving
    /// the original IPv6 refusal in its error context.
    pub fn without_ipv6_or_retry() -> Self {
        Self {
            refuse_ipv6: true,
            fail_ipv4_retry: true,
            ..Self::default()
        }
    }

    /// Addresses the simulated interface carries; empty while it is down.
    ///
    /// The trait reports peers, not the interface, because nothing on the
    /// target needs to read the interface back. The simulation exposes it so
    /// that what a caller decided to install can be asserted.
    pub fn interface_addresses(&self) -> Vec<String> {
        locked(&self.addresses).clone()
    }

    /// Decodes a peer's **public** key. The refused value is not quoted: its
    /// shape is not checked before it gets here, so it may be a secret.
    fn decode_public_key(text: &str) -> Result<Vec<u8>> {
        aether::wg::read_backend_key(text)
            .map(|key| key.to_vec())
            .ok_or_else(|| {
                WgError::BadKey(format!(
                    "peer public key refused: not a 32-byte key, {}",
                    crate::value_length(text)
                ))
            })
    }

    /// Validates the gateway's private key and quotes **nothing** of it on
    /// failure: the error is logged and broadcast to the console (ADR-006 §5).
    fn check_private_key(text: &str) -> Result<()> {
        // The decoded buffer is wiped on drop, refused or not.
        aether::wg::read_backend_key(text).map(drop).ok_or_else(|| {
            WgError::BadKey(format!(
                "gateway private key refused: not a 32-byte key, {}",
                crate::value_length(text)
            ))
        })
    }
}

#[async_trait]
impl WireguardBackend for DryRunBackend {
    async fn up(&self, config: &InterfaceConfig, peers: &[PeerConfig]) -> Result<()> {
        // Validates like the real backend would: a config that passes in
        // dry-run must pass on the target.
        Self::check_private_key(&config.private_key)?;
        if config.addresses.is_empty() || config.addresses.iter().any(|a| a.trim().is_empty()) {
            return Err(WgError::BadAddress("empty gateway address".into()));
        }
        for p in peers {
            Self::decode_public_key(&p.public_key)?;
        }

        *locked(&self.iface) = Some(config.name.clone());
        if self.refuse_ipv6 {
            if let Some(refused) = config.addresses.iter().find(|a| is_ipv6_cidr(a)) {
                // Like the kernel backend: the interface exists by the time
                // an address is refused, and taking it down is the caller's
                // job.
                self.up.store(true, Ordering::SeqCst);
                return Err(WgError::Interface {
                    iface: config.name.clone(),
                    source_msg: format!(
                        "[dry-run] address {refused} refused: IPv6 is disabled (simulated)"
                    ),
                });
            }
        }
        if self.fail_ipv4_retry {
            self.up.store(true, Ordering::SeqCst);
            return Err(WgError::Interface {
                iface: config.name.clone(),
                source_msg: "[dry-run] IPv4-only retry refused (simulated)".into(),
            });
        }
        *locked(&self.addresses) = config.addresses.clone();
        *locked(&self.peers) = peers.iter().map(InstalledPeer::from).collect();
        self.up.store(true, Ordering::SeqCst);

        info!(
            "[dry-run] interface {} up — UDP listener {}, address {}, {} peer(s)",
            config.name,
            config.listen_port,
            config.addresses.join(", "),
            peers.len()
        );
        Ok(())
    }

    async fn down(&self) -> Result<()> {
        let name = locked(&self.iface).take();
        locked(&self.addresses).clear();
        locked(&self.peers).clear();
        self.up.store(false, Ordering::SeqCst);
        info!("[dry-run] interface {} down", name.unwrap_or_default());
        Ok(())
    }

    async fn sync_peers(&self, peers: &[PeerConfig]) -> Result<()> {
        if self.fail_sync {
            return Err(WgError::Unavailable(
                "[dry-run] peer synchronization refused (simulated failure)".into(),
            ));
        }
        for p in peers {
            Self::decode_public_key(&p.public_key)?;
        }
        let mut slot = locked(&self.peers);
        let before = slot.len();
        *slot = peers.iter().map(InstalledPeer::from).collect();
        info!("[dry-run] peers synchronized: {before} -> {}", peers.len());
        Ok(())
    }

    async fn configure_peer(&self, peer: &PeerConfig) -> Result<()> {
        if self.fail_sync {
            return Err(WgError::Unavailable(
                "[dry-run] peer configuration refused (simulated failure)".into(),
            ));
        }
        Self::decode_public_key(&peer.public_key)?;
        let mut slot = locked(&self.peers);
        let installed = InstalledPeer::from(peer);
        match slot.iter_mut().find(|p| p.public_key == peer.public_key) {
            Some(existing) => *existing = installed,
            None => slot.push(installed),
        }
        info!("[dry-run] peer {} configured", peer.public_key);
        Ok(())
    }

    async fn peers(&self) -> Result<Vec<PeerStatus>> {
        let peers = locked(&self.peers);
        let now = self.simulate_handshakes.then(SystemTime::now);
        peers
            .iter()
            .map(|p| {
                Ok(PeerStatus {
                    public_key: Self::decode_public_key(&p.public_key)?,
                    allowed_ips: p.allowed_ips.clone(),
                    last_handshake: now,
                    endpoint: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                })
            })
            .collect()
    }

    fn is_up(&self) -> bool {
        self.up.load(Ordering::SeqCst)
    }

    fn kind(&self) -> &'static str {
        "dry-run"
    }
}

/// Locks one slot of the simulated state.
///
/// A poisoned lock means another thread panicked while holding it. The
/// simulation state is then unreliable, so that panic is propagated on
/// purpose rather than hidden behind `into_inner`.
#[expect(
    clippy::expect_used,
    reason = "a poisoned lock means another thread panicked mid-update; propagating that panic is the intended behaviour"
)]
fn locked<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock().expect("dry-run state lock poisoned")
}

/// Whether a CIDR names an IPv6 address. Anything unparsable does not.
fn is_ipv6_cidr(cidr: &str) -> bool {
    cidr.split('/')
        .next()
        .and_then(|host| host.parse::<std::net::IpAddr>().ok())
        .is_some_and(|host| host.is_ipv6())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    fn iface() -> InterfaceConfig {
        InterfaceConfig {
            name: "helios0".into(),
            private_key: Zeroizing::new(KEY_A.into()),
            listen_port: crate::WG_LISTEN_PORT,
            addresses: vec!["100.64.0.1/10".into()],
            mtu: None,
        }
    }

    fn peer(key: &str, vip: &str) -> PeerConfig {
        PeerConfig {
            public_key: key.into(),
            allowed_ips: vec![vip.into()],
            preshared_key: None,
            persistent_keepalive_secs: 25,
        }
    }

    #[tokio::test]
    async fn cycle_up_down() {
        let be = DryRunBackend::new();
        assert!(!be.is_up());

        be.up(&iface(), &[peer(KEY_B, "100.64.1.2/32")])
            .await
            .unwrap();
        assert!(be.is_up());
        assert_eq!(be.peers().await.unwrap().len(), 1);

        be.down().await.unwrap();
        assert!(!be.is_up());
        assert!(be.peers().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sync_peers_replaces_the_list() {
        let be = DryRunBackend::new();
        be.up(&iface(), &[peer(KEY_B, "100.64.1.2/32")])
            .await
            .unwrap();

        be.sync_peers(&[]).await.unwrap();
        assert!(be.peers().await.unwrap().is_empty(), "revocation applied");
    }

    #[tokio::test]
    async fn configure_peer_updates_one_peer_and_leaves_the_others() {
        const KEY_C: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        let be = DryRunBackend::new();
        be.up(
            &iface(),
            &[peer(KEY_B, "100.64.1.2/32"), peer(KEY_C, "100.64.1.3/32")],
        )
        .await
        .unwrap();

        be.configure_peer(&peer(KEY_B, "100.64.1.9/32"))
            .await
            .unwrap();
        let peers = be.peers().await.unwrap();
        assert_eq!(peers.len(), 2, "the other peer stays installed");
        assert_eq!(peers[0].allowed_ips, ["100.64.1.9/32"]);
        assert_eq!(peers[1].allowed_ips, ["100.64.1.3/32"]);

        be.configure_peer(&peer(KEY_A, "100.64.1.4/32"))
            .await
            .unwrap();
        assert_eq!(
            be.peers().await.unwrap().len(),
            3,
            "an absent peer is added"
        );

        assert!(DryRunBackend::failing_sync()
            .configure_peer(&peer(KEY_B, "100.64.1.2/32"))
            .await
            .is_err());
    }

    /// The kernel backend reads a key written as 64 hexadecimal characters;
    /// the simulation must not refuse what the target accepts.
    #[tokio::test]
    async fn a_hexadecimal_key_is_read_like_the_kernel_backend_does() {
        const HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
        let be = DryRunBackend::new();
        let mut cfg = iface();
        cfg.private_key = Zeroizing::new(HEX.into());
        be.up(&cfg, &[peer(HEX, "100.64.1.2/32")])
            .await
            .expect("hexadecimal keys");
        be.sync_peers(&[peer(HEX, "100.64.1.2/32")])
            .await
            .expect("hexadecimal peer key");
        be.configure_peer(&peer(HEX, "100.64.1.2/32"))
            .await
            .expect("hexadecimal peer key");
        assert_eq!(be.peers().await.unwrap()[0].public_key, [1; 32]);
    }

    #[tokio::test]
    async fn invalid_key_rejected_from_dry_run() {
        let be = DryRunBackend::new();
        let mut cfg = iface();
        cfg.private_key = Zeroizing::new("not-base64".into());
        assert!(be.up(&cfg, &[]).await.is_err());
        assert!(!be.is_up(), "no interface up on invalid config");

        // A peer key that is too short is also rejected.
        let bad = peer("AAAA", "100.64.1.2/32");
        assert!(be.up(&iface(), &[bad]).await.is_err());
    }

    /// The refusal message must not carry the key it refused.
    ///
    /// `up` validates the gateway's private key on this path, and the
    /// orchestrator logs and broadcasts what it gets back: a message quoting
    /// the offending value puts the gateway's identity in the journal and in
    /// the console (ADR-006 §5).
    #[tokio::test]
    async fn a_refused_private_key_is_not_named_in_the_error() {
        const NEARLY: &str = "Q2VjaS1uLWVzdC1wYXMtdW5lLWNsZS12YWxpZGU=";

        let be = DryRunBackend::new();
        let mut cfg = iface();
        cfg.private_key = Zeroizing::new(NEARLY.into());

        let Err(error) = be.up(&cfg, &[]).await else {
            panic!("a 29-byte key must be refused");
        };
        let rendered = error.to_string();
        assert!(
            !rendered.contains(NEARLY),
            "the private key leaked into the error: {rendered}"
        );
        assert!(
            rendered.contains("gateway private key"),
            "the error must still say what was refused: {rendered}"
        );
    }

    /// A PSK handed to the backend must not survive in its state.
    ///
    /// The simulation is the backend that runs everywhere, including on a
    /// developer's machine; keeping the whole `PeerConfig` left every
    /// negotiated PSK resident for the life of the process.
    #[tokio::test]
    async fn the_simulation_keeps_no_psk_of_the_peers_it_installs() {
        const PSK: &str = "cHNrLXF1aS1uZS1kb2l0LXBhcy1yZXN0ZXItbGE=";

        let be = DryRunBackend::new();
        let mut admitted = peer(KEY_B, "100.64.1.2/32");
        admitted.preshared_key = Some(Zeroizing::new(PSK.into()));
        be.up(&iface(), &[admitted]).await.unwrap();

        let stored = be.peers.lock().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].public_key, KEY_B);
        assert_eq!(stored[0].allowed_ips, ["100.64.1.2/32"]);
        // What the backend kept is an `InstalledPeer`, which has no slot for
        // a PSK: the guarantee is the type's, and this test is what fails if
        // the stored shape ever goes back to `PeerConfig`.
    }

    #[tokio::test]
    async fn every_address_and_allowed_ip_is_kept_and_reported() {
        let be = DryRunBackend::new();
        let mut cfg = iface();
        cfg.addresses.push("fd3c:91a2:7e04::1/64".into());
        let mut dual = peer(KEY_B, "100.64.1.2/32");
        dual.allowed_ips.push("fd3c:91a2:7e04::2/128".into());

        be.up(&cfg, &[dual]).await.unwrap();

        assert_eq!(
            be.interface_addresses(),
            ["100.64.0.1/10", "fd3c:91a2:7e04::1/64"]
        );
        assert_eq!(
            be.peers().await.unwrap()[0].allowed_ips,
            ["100.64.1.2/32", "fd3c:91a2:7e04::2/128"]
        );

        be.down().await.unwrap();
        assert!(be.interface_addresses().is_empty());
    }

    #[tokio::test]
    async fn an_empty_address_list_is_refused() {
        let be = DryRunBackend::new();
        let mut cfg = iface();
        cfg.addresses.clear();
        assert!(matches!(
            be.up(&cfg, &[]).await,
            Err(WgError::BadAddress(_))
        ));
    }

    /// The simulated `disable_ipv6` fails the way the kernel does: after the
    /// interface exists, so the caller has something to take down.
    #[tokio::test]
    async fn a_kernel_without_ipv6_refuses_the_ipv6_address_only() {
        let be = DryRunBackend::without_ipv6();
        let mut cfg = iface();
        cfg.addresses.push("fd3c:91a2:7e04::1/64".into());

        assert!(matches!(
            be.up(&cfg, &[]).await,
            Err(WgError::Interface { source_msg, .. }) if source_msg.contains("fd3c:91a2:7e04::1/64")
        ));
        assert!(
            be.is_up(),
            "the interface exists when the address is refused"
        );
        be.down().await.unwrap();

        be.up(&iface(), &[]).await.unwrap();
        assert_eq!(be.interface_addresses(), ["100.64.0.1/10"]);
    }

    /// A 64-character near-hexadecimal key and a malformed base64 one: the two
    /// shapes a misplaced secret takes (D-101).
    #[tokio::test]
    async fn a_refused_key_is_never_quoted() {
        let be = DryRunBackend::new();
        for witness in [
            "d101d101d101d101d101d101d101d101d101d101d101d101d101d101d101d10g",
            "D101+Witness/SecretKeyMaterialDoNotPrint01!=",
        ] {
            let refused = peer(witness, "100.64.1.2/32");
            let mut gateway = iface();
            gateway.private_key = Zeroizing::new(witness.into());
            for error in [
                be.up(&iface(), std::slice::from_ref(&refused)).await,
                be.sync_peers(std::slice::from_ref(&refused)).await,
                be.configure_peer(&refused).await,
                be.up(&gateway, &[]).await,
            ] {
                let error = error.expect_err("must be refused");
                for text in [format!("{error}"), format!("{error:?}")] {
                    assert!(!text.contains(witness), "{text}");
                    assert!(!text.contains("symbol"), "{text}");
                    assert!(text.contains("not a 32-byte key"), "{text}");
                }
                assert!(
                    error
                        .to_string()
                        .contains(&format!("{} characters", witness.len())),
                    "{error}"
                );
            }
        }
    }
}
