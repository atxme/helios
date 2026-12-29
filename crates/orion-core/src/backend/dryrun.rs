//! Simulation backend: mounts a "fake" WireGuard adapter.
//!
//! This is the default backend on WSL2/dev (no WireGuard stack required). It
//! faithfully models the **adapter lifecycle** — Orion's security property
//! (ADR-001 §3 bis) — so that its rules are actually testable without hardware
//! or privileges.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;

use aether::client_dns::ClientDnsProposal;
use aether::{SecretString, TunnelState};
use async_trait::async_trait;

use crate::config::ClientProfile;
use crate::dns::{decide, DnsDecision};
use crate::events::{ClientEvent, DnsCheck};

use super::{handshake_age, EventSink, HandshakeReading, VpnBackend};

/// Sentinel: "transfer counter unreadable".
const NO_COUNTER: u64 = u64::MAX;

/// Backend simulating tunnel mounting and adapter state.
pub struct DryRunBackend {
    /// Simulated handshake delay (short in tests).
    pub negotiate_delay: Duration,
    /// `true` = `up()` fails after mounting the adapter (invariant test).
    fail_after_adapter: bool,
    /// Is the adapter mounted? Models Wintun / the WireGuard interface.
    adapter_up: AtomicBool,
    /// Instant of the last simulated handshake, as a data plane reports it:
    /// a raw value, not an age, so that proof compares two of them.
    last_handshake: std::sync::Mutex<Option<std::time::SystemTime>>,
    /// The handshake reference of the last simulated pose, until it is taken.
    pose_reference: std::sync::Mutex<Option<HandshakeReading>>,
    /// `true` = reading the handshake fails (tests only).
    #[cfg(test)]
    fail_handshake_read: AtomicBool,
    /// `true` = no new handshake ever completes (tests only).
    #[cfg(test)]
    hold_handshakes: AtomicBool,
    /// PSKs the peer was re-registered with, in order.
    rekeyed: std::sync::Mutex<Vec<Option<SecretString>>>,
    /// `true` = every `rekey_peer` fails (rollback tests).
    fail_rekey: AtomicBool,
    /// Re-registrations left before the adapter is found gone (tests only).
    #[cfg(test)]
    vanish_after: std::sync::Mutex<Option<u32>>,
    /// Set by the discovery, taken by the controller (tests only).
    #[cfg(test)]
    vanished: AtomicBool,
    /// `true` = `rekey_peer` poses the peer, then fails as a routing step that
    /// follows the pose does (tests only).
    #[cfg(test)]
    fail_routing: AtomicBool,
    /// `true` = `up` poses the peer, then fails as a routing step that follows
    /// the pose does (tests only).
    #[cfg(test)]
    fail_up_routing: AtomicBool,
    /// `true` = `up` fails before touching the adapter or the peer (tests
    /// only).
    #[cfg(test)]
    refuse_up: AtomicBool,
    /// `true` = `down` fails and the adapter stays (tests only).
    #[cfg(test)]
    refuse_down: AtomicBool,
    /// `true` = `hold_traffic` fails and mounts nothing (tests only).
    #[cfg(test)]
    refuse_hold: AtomicBool,
    /// The gateway addresses the simulated tunnel swallows (tests only).
    #[cfg(test)]
    swallowed: std::sync::Mutex<Vec<std::net::IpAddr>>,
    /// The profiles `hold_traffic` received, in order (tests only).
    #[cfg(test)]
    held: std::sync::Mutex<Vec<ClientProfile>>,
    /// Simulated bytes sent plus received since the peer was registered.
    transfer: AtomicU64,
    /// Run once, right after the next transfer reading (tests only).
    #[cfg(test)]
    after_transfer_read: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once, right after the next handshake reading (tests only).
    #[cfg(test)]
    after_handshake_read: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Held by a test to suspend `down` (tests only).
    #[cfg(test)]
    down_gate: Arc<tokio::sync::Mutex<()>>,
    /// The profile of the last peer re-registration (tests only).
    #[cfg(test)]
    last_rekeyed: std::sync::Mutex<Option<ClientProfile>>,
    /// The profile of the last `up` that was accepted (tests only).
    #[cfg(test)]
    last_upped: std::sync::Mutex<Option<ClientProfile>>,
    /// The tunnel MTU the simulation reports, `None` until a test sets one.
    tunnel_mtu: std::sync::Mutex<Option<u32>>,
    /// The resolver proposal the gateway sent, with the name of the profile it
    /// came from, until `down` forgets it.
    gateway_dns: std::sync::Mutex<Option<(String, ClientDnsProposal)>>,
    /// Last DNS decision applied to the simulated resolver.
    #[cfg_attr(not(test), allow(dead_code, reason = "read back by the tests only"))]
    dns_applied: std::sync::Mutex<Option<DnsDecision>>,
    /// `true` = the simulated resolver refuses every decision (tests only).
    #[cfg(test)]
    fail_set_dns: AtomicBool,
    /// Calls that reached the simulated resolver (tests only).
    #[cfg(test)]
    dns_calls: AtomicU64,
}

impl Default for DryRunBackend {
    fn default() -> Self {
        Self {
            negotiate_delay: Duration::from_millis(700),
            fail_after_adapter: false,
            adapter_up: AtomicBool::new(false),
            last_handshake: std::sync::Mutex::new(None),
            pose_reference: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_handshake_read: AtomicBool::new(false),
            #[cfg(test)]
            hold_handshakes: AtomicBool::new(false),
            rekeyed: std::sync::Mutex::new(Vec::new()),
            fail_rekey: AtomicBool::new(false),
            #[cfg(test)]
            vanish_after: std::sync::Mutex::new(None),
            #[cfg(test)]
            vanished: AtomicBool::new(false),
            #[cfg(test)]
            fail_routing: AtomicBool::new(false),
            #[cfg(test)]
            fail_up_routing: AtomicBool::new(false),
            #[cfg(test)]
            refuse_up: AtomicBool::new(false),
            #[cfg(test)]
            refuse_down: AtomicBool::new(false),
            #[cfg(test)]
            refuse_hold: AtomicBool::new(false),
            #[cfg(test)]
            swallowed: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            held: std::sync::Mutex::new(Vec::new()),
            transfer: AtomicU64::new(0),
            #[cfg(test)]
            after_transfer_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            after_handshake_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            down_gate: Arc::default(),
            #[cfg(test)]
            last_rekeyed: std::sync::Mutex::new(None),
            #[cfg(test)]
            last_upped: std::sync::Mutex::new(None),
            tunnel_mtu: std::sync::Mutex::new(None),
            gateway_dns: std::sync::Mutex::new(None),
            dns_applied: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_set_dns: AtomicBool::new(false),
            #[cfg(test)]
            dns_calls: AtomicU64::new(0),
        }
    }
}

impl DryRunBackend {
    /// Variant that mounts the adapter then fails at handshake — reproduces the
    /// "UDP 51820 blocked" attack scenario from ADR §3 bis.
    pub fn failing() -> Self {
        Self {
            negotiate_delay: Duration::from_millis(10),
            fail_after_adapter: true,
            ..Self::default()
        }
    }

    /// Forces the age of the last handshake (drives polling tests).
    pub fn set_handshake_age(&self, age: Option<Duration>) {
        // The fixture ages are test durations, far from the start of the SystemTime range.
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "a test fixture age is subtracted from the current time, which is far above the SystemTime lower bound"
        )]
        let aged = age.map(|age| std::time::SystemTime::now() - age);
        *self.handshake_slot() = aged;
    }

    /// Forces the stamp of the last handshake, which may be later than now.
    #[cfg(test)]
    pub(crate) fn set_handshake_at(&self, at: std::time::SystemTime) {
        *self.handshake_slot() = Some(at);
    }

    /// Runs `hook` between the next transfer reading and its use.
    #[cfg(test)]
    pub(crate) fn after_next_transfer_read(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_transfer_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Makes `down` fail with the adapter left in place, until told otherwise.
    #[cfg(test)]
    pub(crate) fn refuse_down(&self, refuse: bool) {
        self.refuse_down.store(refuse, Ordering::SeqCst);
    }

    /// Makes `hold_traffic` fail with nothing mounted, until told otherwise.
    #[cfg(test)]
    pub(crate) fn refuse_hold(&self, refuse: bool) {
        self.refuse_hold.store(refuse, Ordering::SeqCst);
    }

    /// Makes the simulated tunnel swallow what goes to `gateways`.
    #[cfg(test)]
    pub(crate) fn swallow(&self, gateways: &[std::net::IpAddr]) {
        *self
            .swallowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = gateways.to_vec();
    }

    /// The profiles the traffic was held for, in order.
    #[cfg(test)]
    pub(crate) fn held(&self) -> Vec<ClientProfile> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(ClientProfile::duplicate)
            .collect()
    }

    /// Suspends `down` until the guard is dropped.
    #[cfg(test)]
    pub(crate) fn hold_down(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.down_gate)
            .try_lock_owned()
            .expect("no other holder")
    }

    /// The profile the peer was last re-registered from.
    #[cfg(test)]
    pub(crate) fn last_rekeyed(&self) -> Option<ClientProfile> {
        self.last_rekeyed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(ClientProfile::duplicate)
    }

    /// The profile `up` last accepted.
    #[cfg(test)]
    pub(crate) fn last_upped(&self) -> Option<ClientProfile> {
        self.last_upped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(ClientProfile::duplicate)
    }

    /// Runs `hook` between the next handshake reading and its use.
    #[cfg(test)]
    pub(crate) fn after_next_handshake_read(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_handshake_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Makes every handshake read fail, as an unreadable data plane does.
    #[cfg(test)]
    pub(crate) fn fail_handshake_reads(&self) {
        self.fail_handshake_read.store(true, Ordering::SeqCst);
    }

    /// No new handshake completes from now on, as when the peer does not
    /// hold the PSK just posed.
    #[cfg(test)]
    pub(crate) fn hold_handshakes(&self) {
        self.hold_handshakes.store(true, Ordering::SeqCst);
    }

    fn record_pose_reference(&self, reference: HandshakeReading) {
        *self
            .pose_reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reference);
    }

    fn handshake_slot(&self) -> std::sync::MutexGuard<'_, Option<std::time::SystemTime>> {
        self.last_handshake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records a handshake happening now, strictly later than any before:
    /// a real data plane never reports an older value for a newer one.
    fn handshake_now(&self) {
        #[cfg(test)]
        if self.hold_handshakes.load(Ordering::SeqCst) {
            return;
        }
        let mut slot = self.handshake_slot();
        let now = std::time::SystemTime::now();
        *slot = Some(match *slot {
            // A reading one nanosecond after `previous` stays far below the SystemTime upper bound.
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "previous is a past SystemTime reading, so adding one nanosecond cannot reach the SystemTime upper bound"
            )]
            Some(previous) if previous >= now => previous + Duration::from_nanos(1),
            _ => now,
        });
    }

    /// PSKs the peer was re-registered with, in order.
    ///
    /// Each entry is an explicit copy of a secret: for tests and the
    /// simulation only, never logged.
    pub fn rekeyed_psks(&self) -> Vec<Option<SecretString>> {
        self.rekeyed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|psk| psk.as_ref().map(SecretString::duplicate))
            .collect()
    }

    /// The adapter is found gone at the re-registration that follows
    /// `successes` accepted ones, as the real backend finds it.
    #[cfg(test)]
    pub(crate) fn vanish_after_rekeys(&self, successes: u32) {
        *self.vanish_after.lock().expect("test lock") = Some(successes);
    }

    #[cfg(test)]
    fn found_gone(&self) -> bool {
        let mut left = self.vanish_after.lock().expect("test lock");
        match left.as_mut() {
            Some(0) => {
                *left = None;
                self.adapter_up.store(false, Ordering::SeqCst);
                self.vanished.store(true, Ordering::SeqCst);
                *self.handshake_slot() = None;
                true
            }
            Some(successes) => {
                *successes -= 1;
                false
            }
            None => false,
        }
    }

    /// Makes every following `rekey_peer` fail (rollback tests).
    pub fn fail_rekeys(&self, fail: bool) {
        self.fail_rekey.store(fail, Ordering::SeqCst);
    }

    /// Makes every following `rekey_peer` pose the peer and then fail.
    #[cfg(test)]
    pub(crate) fn fail_routing_after_rekey(&self, fail: bool) {
        self.fail_routing.store(fail, Ordering::SeqCst);
    }

    /// Makes every following `up` fail with nothing posed, after its delay.
    #[cfg(test)]
    pub(crate) fn refuse_before_posing(&self) {
        self.refuse_up.store(true, Ordering::SeqCst);
    }

    /// Makes every following `up` pose the peer and then fail.
    #[cfg(test)]
    pub(crate) fn fail_routing_after_up(&self) {
        self.fail_up_routing.store(true, Ordering::SeqCst);
    }

    /// Sets the tunnel MTU the simulation reports (`None` = unknown).
    pub fn set_tunnel_mtu(&self, mtu: Option<u32>) {
        *self
            .tunnel_mtu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = mtu;
    }

    /// Forces the transfer counter (`None` = unreadable).
    pub fn set_transfer_bytes(&self, bytes: Option<u64>) {
        self.transfer
            .store(bytes.unwrap_or(NO_COUNTER), Ordering::SeqCst);
    }

    /// Last DNS decision applied to the simulated resolver, if any.
    #[cfg(test)]
    pub fn last_dns_decision(&self) -> Option<DnsDecision> {
        self.dns_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// How many decisions reached the simulated resolver (tests only).
    #[cfg(test)]
    pub fn dns_driver_calls(&self) -> u64 {
        self.dns_calls.load(Ordering::SeqCst)
    }

    /// Makes every following DNS decision fail, as a driver refusing it would
    /// (tests only).
    #[cfg(test)]
    pub fn fail_set_dns(&self, fail: bool) {
        self.fail_set_dns.store(fail, Ordering::SeqCst);
    }

    /// The simulated resolver: records the decision, or refuses it.
    fn set_dns(&self, decision: &DnsDecision) -> anyhow::Result<()> {
        #[cfg(test)]
        self.dns_calls.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        if self.fail_set_dns.load(Ordering::SeqCst) {
            anyhow::bail!("[dry-run] résolveurs refusés par le pilote");
        }
        *self
            .dns_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(decision.clone());
        Ok(())
    }

    /// Applies `decision` and reports the verdict, as the real backend does.
    /// A refusal is an event, never an error: the adapter stays mounted.
    fn apply_dns(&self, decision: &DnsDecision, sink: &EventSink) {
        let check = match self.set_dns(decision) {
            Ok(()) => decision.check(),
            Err(e) => DnsCheck::Failed {
                reason: format!("résolveurs DNS non appliqués : {e}"),
            },
        };
        sink(ClientEvent::dns(check));
    }

    /// The retained proposal for `profile`, copied out of the lock. A proposal
    /// retained for another profile describes another gateway: it is dropped,
    /// never applied to this one.
    fn retained_for(&self, profile: &ClientProfile) -> Option<ClientDnsProposal> {
        let mut retained = self
            .gateway_dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(retained.as_ref(), Some((name, _)) if *name == profile.name) {
            return retained.as_ref().map(|(_, proposal)| proposal.clone());
        }
        *retained = None;
        None
    }

    /// Are `decision`'s servers the ones already applied? Then the driver is
    /// not called again: the same list written twice opens a window with no
    /// rule on Windows, for nothing.
    fn already_applied(&self, decision: &DnsDecision) -> bool {
        let applied = self
            .dns_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(
            (decision, applied.as_ref()),
            (
                DnsDecision::Apply { servers: wanted, .. },
                Some(DnsDecision::Apply { servers: current, .. }),
            ) if wanted == current
        )
    }
}

#[async_trait]
impl VpnBackend for DryRunBackend {
    #[cfg(test)]
    fn swallowing_network(
        &self,
        profile: &ClientProfile,
        gateway: std::net::IpAddr,
    ) -> Option<String> {
        self.swallowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&gateway)
            .then(|| profile.allowed_ips.clone())
    }

    async fn up(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()> {
        // The data-plane form: an ML-KEM profile must carry the negotiated PSK
        // by now, or the tunnel would come up on the static key pair alone
        // (ADR-006, ADR-005). The simulation applies the same rule as the real
        // backend on purpose — a check the dry run skipped would be a check
        // nobody exercises in the regression.
        profile.validate_for_data_plane()?;
        #[cfg(test)]
        {
            *self
                .last_upped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(profile.duplicate());
        }
        // Same rule as the real backend: the controller hands over a literal
        // endpoint, and a name reaching this point is a resolution skipped.
        crate::endpoint_resolution::literal_endpoint(&profile.endpoint)
            .map_err(|e| anyhow::anyhow!("endpoint `{}` invalide : {e}", profile.endpoint))?;

        #[cfg(test)]
        if self.refuse_up.load(Ordering::SeqCst) {
            tokio::time::sleep(self.negotiate_delay).await;
            return Err(super::NothingPosed::wrap(anyhow::anyhow!(
                "[dry-run] création de l'interface refusée"
            )));
        }

        // 1. The adapter mounts BEFORE any network attempt: from this instant,
        //    AllowedIPs (by default 0.0.0.0/0, ::/0) captures traffic and
        //    WireGuard drops it as long as the session isn't established.
        //    Nothing it captures can leak in clear.
        self.adapter_up.store(true, Ordering::SeqCst);
        sink(ClientEvent::state(TunnelState::Connecting));
        sink(ClientEvent::log(
            "info",
            format!(
                "[dry-run] adaptateur monté ({}) — handshake vers {}",
                profile.allowed_ips, profile.endpoint
            ),
        ));

        // The resolvers are set on the mounted adapter, as the real backend
        // does, before the handshake can be attempted.
        let decision = decide(profile, self.retained_for(profile).as_ref());
        self.apply_dns(&decision, sink);

        tokio::time::sleep(self.negotiate_delay).await;

        // 2. Simulated failure: returns an error WITHOUT touching the adapter.
        if self.fail_after_adapter {
            anyhow::bail!("[dry-run] handshake impossible (UDP 51820 bloqué ?)");
        }

        // The simulated pose creates a fresh peer, as the real one does: any
        // earlier handshake is gone, so the reference is `Never`.
        *self.handshake_slot() = None;
        self.record_pose_reference(HandshakeReading::Never);
        self.handshake_now();
        #[cfg(test)]
        if self.fail_up_routing.load(Ordering::SeqCst) {
            anyhow::bail!("[dry-run] routage du pair refusé");
        }
        sink(ClientEvent::state(TunnelState::Up));
        let pq = if profile.has_preshared_key() {
            "slot PresharedKey renseigné"
        } else {
            "slot PresharedKey vide (Curve25519 seul)"
        };
        sink(ClientEvent::log(
            "info",
            format!("[dry-run] tunnel établi — {pq}"),
        ));
        // No `Capture` verdict: there is no adapter to read back, and a
        // `Complete` here would be a verification that never happened. The
        // screen then shows the requested list without any claim about it.
        Ok(())
    }

    async fn hold_traffic(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()> {
        profile.validate_for_data_plane()?;
        crate::endpoint_resolution::literal_endpoint(&profile.endpoint)
            .map_err(|e| anyhow::anyhow!("endpoint `{}` invalide : {e}", profile.endpoint))?;
        #[cfg(test)]
        {
            self.held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(profile.duplicate());
            if self.refuse_hold.load(Ordering::SeqCst) {
                return Err(super::NothingPosed::wrap(anyhow::anyhow!(
                    "[dry-run] création de l'interface refusée"
                )));
            }
        }
        self.adapter_up.store(true, Ordering::SeqCst);
        // A fresh peer whose key nobody else holds: no handshake completes.
        *self.handshake_slot() = None;
        self.record_pose_reference(HandshakeReading::Never);
        let decision = decide(profile, self.retained_for(profile).as_ref());
        self.apply_dns(&decision, sink);
        sink(ClientEvent::log(
            "info",
            format!(
                "[dry-run] trafic du profil retenu ({}) jusqu'à la fin de la connexion",
                profile.allowed_ips
            ),
        ));
        Ok(())
    }

    async fn apply_gateway_dns(
        &self,
        profile: &ClientProfile,
        proposal: ClientDnsProposal,
        sink: &EventSink,
    ) -> anyhow::Result<()> {
        // A proposal that lands once the adapter is down is stale: the next
        // `up` asks the gateway again.
        // The check and the store happen under the lock `down` also takes, so a
        // `down` cannot interleave between them.
        let mut retained = self
            .gateway_dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.adapter_up.load(Ordering::SeqCst) {
            return Ok(());
        }
        *retained = Some((profile.name.clone(), proposal));
        let decision = decide(profile, retained.as_ref().map(|(_, proposal)| proposal));
        if self.already_applied(&decision) {
            sink(ClientEvent::dns(decision.check()));
            return Ok(());
        }
        self.apply_dns(&decision, sink);
        Ok(())
    }

    async fn down(&self, sink: &EventSink) -> anyhow::Result<()> {
        #[cfg(test)]
        let _gate = self.down_gate.lock().await;
        #[cfg(test)]
        if self.refuse_down.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!(
                "[dry-run] suppression de l'interface refusée"
            ));
        }
        let mut retained = self
            .gateway_dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.adapter_up.store(false, Ordering::SeqCst);
        *retained = None;
        drop(retained);
        *self.handshake_slot() = None;
        sink(ClientEvent::log("info", "[dry-run] adaptateur démonté"));
        sink(ClientEvent::state(TunnelState::Down));
        Ok(())
    }

    async fn rekey_peer(&self, profile: &ClientProfile, sink: &EventSink) -> anyhow::Result<()> {
        profile.validate_for_data_plane()?;
        crate::endpoint_resolution::literal_endpoint(&profile.endpoint)
            .map_err(|e| anyhow::anyhow!("endpoint `{}` invalide : {e}", profile.endpoint))?;
        if !self.adapter_up.load(Ordering::SeqCst) {
            anyhow::bail!("[dry-run] aucun adaptateur monté : aucun pair à réinscrire");
        }
        #[cfg(test)]
        if self.found_gone() {
            sink(ClientEvent::log("warn", "[dry-run] l'interface a disparu"));
            anyhow::bail!("[dry-run] interface disparue");
        }
        if self.fail_rekey.load(Ordering::SeqCst) {
            anyhow::bail!("[dry-run] réinscription du pair refusée");
        }
        self.rekeyed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(profile.preshared_key.as_ref().map(SecretString::duplicate));
        self.transfer.store(0, Ordering::SeqCst);
        #[cfg(test)]
        {
            *self
                .last_rekeyed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(profile.duplicate());
        }
        // Re-registering the peer drops its session: the new peer has no
        // handshake until one is made with the renewed PSK.
        *self.handshake_slot() = None;
        self.record_pose_reference(HandshakeReading::Never);
        self.handshake_now();
        sink(ClientEvent::log(
            "info",
            "[dry-run] pair réinscrit — session WireGuard réinitialisée".to_string(),
        ));
        #[cfg(test)]
        if self.fail_routing.load(Ordering::SeqCst) {
            anyhow::bail!("[dry-run] routage du pair refusé");
        }
        Ok(())
    }

    async fn transfer_bytes(&self) -> Option<u64> {
        let read = match self.transfer.load(Ordering::SeqCst) {
            NO_COUNTER => None,
            bytes => Some(bytes),
        };
        #[cfg(test)]
        {
            let hook = self
                .after_transfer_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        read
    }

    async fn last_handshake_age(&self) -> Option<Duration> {
        let last = (*self.handshake_slot())?;
        // Whole seconds, as the simulation always reported them.
        let age = handshake_age(last, std::time::SystemTime::now())?;
        Some(Duration::from_secs(age.as_secs()))
    }

    fn take_pose_reference(&self) -> HandshakeReading {
        self.pose_reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or(HandshakeReading::Unknown)
    }

    async fn last_handshake(&self) -> anyhow::Result<Option<std::time::SystemTime>> {
        #[cfg(test)]
        if self.fail_handshake_read.load(Ordering::SeqCst) {
            anyhow::bail!("[dry-run] lecture du plan de données impossible");
        }
        let read = *self.handshake_slot();
        #[cfg(test)]
        {
            let hook = self
                .after_handshake_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        Ok(read)
    }

    #[cfg(test)]
    fn take_vanished_adapter(&self) -> bool {
        self.vanished.swap(false, Ordering::SeqCst)
    }

    fn adapter_is_up(&self) -> bool {
        self.adapter_up.load(Ordering::SeqCst)
    }

    fn tunnel_mtu(&self) -> Option<u32> {
        *self
            .tunnel_mtu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn kind(&self) -> &'static str {
        "dry-run"
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn collector() -> (EventSink, Arc<Mutex<Vec<ClientEvent>>>) {
        let log: Arc<Mutex<Vec<ClientEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let l = Arc::clone(&log);
        let sink: EventSink = Arc::new(move |ev| l.lock().unwrap().push(ev));
        (sink, log)
    }

    fn profile() -> ClientProfile {
        ClientProfile {
            name: "test".into(),
            endpoint: "203.0.113.10:51820".into(),
            private_key: "cHJpdmF0ZQ==".into(),
            peer_public_key: "cHVibGlj".into(),
            ..ClientProfile::default()
        }
    }

    fn states(log: &Arc<Mutex<Vec<ClientEvent>>>) -> Vec<TunnelState> {
        log.lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                ClientEvent::StateChanged { state } => Some(*state),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn simulation_reaches_up() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::from_millis(10),
            ..DryRunBackend::default()
        };
        let (sink, log) = collector();
        backend.up(&profile(), &sink).await.unwrap();

        assert_eq!(states(&log), vec![TunnelState::Connecting, TunnelState::Up]);
        assert!(backend.adapter_is_up());
    }

    #[tokio::test]
    async fn down_returns_to_down_and_unmounts() {
        let backend = DryRunBackend::default();
        let (sink, log) = collector();
        backend.up(&profile(), &sink).await.unwrap();
        backend.down(&sink).await.unwrap();

        assert_eq!(states(&log).last(), Some(&TunnelState::Down));
        assert!(!backend.adapter_is_up());
        assert!(backend.last_handshake_age().await.is_none());
    }

    /// The backend itself must not unmount on failure (ADR-001 §3 bis).
    #[tokio::test]
    async fn failure_leaves_the_adapter_mounted() {
        let backend = DryRunBackend::failing();
        let (sink, _log) = collector();
        assert!(backend.up(&profile(), &sink).await.is_err());
        assert!(
            backend.adapter_is_up(),
            "the adapter must survive a handshake failure"
        );
    }

    /// A Helios profile that passes the data-plane checks, on the signed
    /// client fixture: ML-KEM mode, and the PSK a committed negotiation leaves
    /// in place. Signing needs `certificate-signing`, as in `config`'s tests.
    #[cfg(feature = "certificate-signing")]
    pub(crate) fn helios() -> ClientProfile {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        let domain = crate::test_domain::domain();
        // The fixture's own validity window is pinned to 2023 and `validate`
        // reads the real clock: the gateway leaf is reissued to be valid now,
        // by the same CA-PQ.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after 1970")
            .as_secs();
        let mut leaf = domain.gateway_leaf.clone();
        leaf.not_before_unix = now - 3_600;
        leaf.not_after_unix = now + 10 * 86_400;
        leaf.ml_dsa_87_signature.clear();
        let leaf = aether::key_negotiation::issue_pq_certificate(leaf, &domain.ca_pq_private)
            .expect("gateway leaf");

        let mut settings = crate::test_domain::settings(&domain);
        settings.gateway_pq_certificate =
            STANDARD.encode(serde_json::to_vec(&leaf).expect("gateway leaf"));
        let mut helios = profile();
        helios.profile_type = Some(crate::config::ProfileKind::HeliosKeyNegotiation);
        helios.peer_public_key = crate::test_domain::gateway_key().to_base64();
        helios.key_negotiation = Some(settings);
        helios.preshared_key = Some("cGVlcnBza3BlZXJwc2twZWVycHNrcGVlcnBzazEyMw==".into());
        helios.preshared_key_is_negotiated = true;
        helios
    }

    fn dns_events(log: &Arc<Mutex<Vec<ClientEvent>>>) -> Vec<DnsCheck> {
        log.lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                ClientEvent::Dns { dns } => Some(dns.clone()),
                _ => None,
            })
            .collect()
    }

    #[cfg(feature = "certificate-signing")]
    #[tokio::test]
    async fn up_applies_the_default_then_the_gateway_proposal() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        let (sink, log) = collector();
        let helios = helios();
        backend.up(&helios, &sink).await.unwrap();
        assert_eq!(
            backend.last_dns_decision(),
            Some(DnsDecision::Apply {
                servers: aether::client_dns::DEFAULT_CLIENT_DNS.to_vec(),
                origin: crate::dns::DnsOrigin::Default,
            })
        );

        backend
            .apply_gateway_dns(
                &helios,
                ClientDnsProposal {
                    servers: vec!["1.0.0.1".parse().unwrap()],
                },
                &sink,
            )
            .await
            .unwrap();
        assert_eq!(
            backend.last_dns_decision(),
            Some(DnsDecision::Apply {
                servers: vec!["1.0.0.1".parse().unwrap()],
                origin: crate::dns::DnsOrigin::Gateway,
            })
        );
        assert_eq!(
            dns_events(&log).last(),
            Some(&DnsCheck::Applied {
                servers: vec!["1.0.0.1".parse().unwrap()],
                origin: crate::dns::DnsOrigin::Gateway,
            })
        );
    }

    #[cfg(feature = "certificate-signing")]
    #[tokio::test]
    async fn down_forgets_the_gateway_proposal() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        let (sink, _log) = collector();
        let helios = helios();
        backend.up(&helios, &sink).await.unwrap();
        backend
            .apply_gateway_dns(
                &helios,
                ClientDnsProposal {
                    servers: vec!["1.0.0.1".parse().unwrap()],
                },
                &sink,
            )
            .await
            .unwrap();
        backend.down(&sink).await.unwrap();
        backend.up(&helios, &sink).await.unwrap();

        assert_eq!(
            backend.last_dns_decision(),
            Some(DnsDecision::Apply {
                servers: aether::client_dns::DEFAULT_CLIENT_DNS.to_vec(),
                origin: crate::dns::DnsOrigin::Default,
            })
        );
    }

    /// A proposal that arrives after the tunnel went down (a fetch that was
    /// in flight when the task was aborted) must not be retained or applied.
    #[cfg(feature = "certificate-signing")]
    #[tokio::test]
    async fn a_late_proposal_after_down_is_ignored() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        let (sink, log) = collector();
        let helios = helios();
        backend.up(&helios, &sink).await.unwrap();
        backend.down(&sink).await.unwrap();
        let decision_before = backend.last_dns_decision();
        let events_before = dns_events(&log).len();

        backend
            .apply_gateway_dns(
                &helios,
                ClientDnsProposal {
                    servers: vec!["1.0.0.1".parse().unwrap()],
                },
                &sink,
            )
            .await
            .unwrap();

        assert_eq!(backend.last_dns_decision(), decision_before);
        assert_eq!(dns_events(&log).len(), events_before);
    }

    /// A profile switch without `down` mounts the next profile with the
    /// retained proposal of the previous gateway: it is not carried over.
    #[cfg(feature = "certificate-signing")]
    #[tokio::test]
    async fn a_proposal_retained_for_another_profile_is_not_carried_into_the_next_mount() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        let (sink, _log) = collector();
        let first = helios();
        backend.up(&first, &sink).await.unwrap();
        backend
            .apply_gateway_dns(
                &first,
                ClientDnsProposal {
                    servers: vec!["1.0.0.1".parse().unwrap()],
                },
                &sink,
            )
            .await
            .unwrap();

        let second = ClientProfile {
            name: "autre passerelle".into(),
            ..helios()
        };
        backend.up(&second, &sink).await.unwrap();

        assert_eq!(
            backend.last_dns_decision(),
            Some(DnsDecision::Apply {
                servers: aether::client_dns::DEFAULT_CLIENT_DNS.to_vec(),
                origin: crate::dns::DnsOrigin::Default,
            })
        );
    }

    /// A proposal equal to the servers already on the adapter is reported as
    /// the gateway's, without a second call to the driver.
    #[cfg(feature = "certificate-signing")]
    #[tokio::test]
    async fn an_identical_gateway_proposal_does_not_reach_the_driver_again() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        let (sink, log) = collector();
        let helios = helios();
        backend.up(&helios, &sink).await.unwrap();
        let calls_after_up = backend.dns_driver_calls();

        backend
            .apply_gateway_dns(
                &helios,
                ClientDnsProposal {
                    servers: aether::client_dns::DEFAULT_CLIENT_DNS.to_vec(),
                },
                &sink,
            )
            .await
            .unwrap();

        assert_eq!(backend.dns_driver_calls(), calls_after_up);
        assert_eq!(
            dns_events(&log).last(),
            Some(&DnsCheck::Applied {
                servers: aether::client_dns::DEFAULT_CLIENT_DNS.to_vec(),
                origin: crate::dns::DnsOrigin::Gateway,
            })
        );
    }

    #[tokio::test]
    async fn a_dns_failure_does_not_fail_up() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        backend.fail_set_dns(true);
        let (sink, log) = collector();
        backend.up(&profile(), &sink).await.unwrap();

        assert!(backend.adapter_is_up());
        assert!(matches!(
            dns_events(&log).as_slice(),
            [DnsCheck::Failed { reason }] if reason.contains("pilote")
        ));
    }

    #[tokio::test]
    async fn invalid_profile_fails_without_mounting_the_adapter() {
        let backend = DryRunBackend::default();
        let (sink, _log) = collector();
        // Empty profile: no keys → refused before any side effect.
        assert!(backend.up(&ClientProfile::default(), &sink).await.is_err());
        assert!(!backend.adapter_is_up());
    }

    /// The simulation refuses a name like the real backend does: the
    /// controller resolves it first, and a test that skipped that step must
    /// not pass here only to fail on a machine with WireGuard.
    #[tokio::test]
    async fn a_hostname_endpoint_is_refused_before_mounting() {
        let backend = DryRunBackend::default();
        let (sink, _log) = collector();
        let mut named = profile();
        named.endpoint = "gateway.example:51820".into();
        assert!(backend.up(&named, &sink).await.is_err());
        assert!(!backend.adapter_is_up());
    }

    #[tokio::test]
    async fn rekeying_re_registers_the_peer_and_restarts_its_counters() {
        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        let (sink, _log) = collector();
        let mut profile = profile();
        backend.up(&profile, &sink).await.unwrap();
        backend.set_transfer_bytes(Some(4096));
        backend.set_handshake_age(Some(Duration::from_secs(90)));

        profile.preshared_key = Some("cGVlcnBza3BlZXJwc2twZWVycHNrcGVlcnBzazEyMw==".into());
        backend.rekey_peer(&profile, &sink).await.unwrap();

        assert_eq!(
            backend.rekeyed_psks(),
            vec![profile.preshared_key.as_ref().map(SecretString::duplicate)]
        );
        assert_eq!(
            backend.transfer_bytes().await,
            Some(0),
            "a re-registered peer counts from zero"
        );
        assert_eq!(backend.last_handshake_age().await, Some(Duration::ZERO));
    }

    #[tokio::test]
    async fn rekeying_needs_a_mounted_adapter_and_can_be_made_to_fail() {
        let backend = DryRunBackend::default();
        let (sink, _log) = collector();
        assert!(
            backend.rekey_peer(&profile(), &sink).await.is_err(),
            "no adapter"
        );

        let backend = DryRunBackend {
            negotiate_delay: Duration::ZERO,
            ..DryRunBackend::default()
        };
        backend.up(&profile(), &sink).await.unwrap();
        backend.fail_rekeys(true);
        assert!(backend.rekey_peer(&profile(), &sink).await.is_err());
        assert!(backend.rekeyed_psks().is_empty());
    }
}
