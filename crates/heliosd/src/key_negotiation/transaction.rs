//! Per-peer PSK slots: ownership, generations and the handler state they live in.

use super::*;

pub(super) struct Transaction {
    pub(super) public_key: String,
    pub(super) address: String,
    pub(super) client_pq_public_key: String,
    pub(super) mode: ProtectionMode,
    pub(super) server_challenge: [u8; SERVER_CHALLENGE_LEN],
    /// Slot generation this transaction **reserved**, not merely observed.
    ///
    /// Anything that acts on the slot later must present it. A rollback whose
    /// generation no longer matches is a no-op, because something newer has
    /// happened to that peer in the meantime.
    pub(super) generation: u64,
    /// Last handshake the data plane reported once the candidate PSK had
    /// taken effect, read before the client is answered.
    ///
    /// The commit demands a strictly later value. Reading it after the pose
    /// is what makes that value proof of the candidate: WireGuard mixes the
    /// configured PSK into every handshake, so once the candidate is in the
    /// slot no handshake can complete with the previous PSK, and the client
    /// cannot handshake with the candidate before it is answered. A
    /// reference read earlier left a window in which a routine handshake
    /// with the previous PSK passed for that proof (ETAT-03). This is the only thing in
    /// the protocol that proves the peer holds the WireGuard private key: the
    /// QUIC and ML-DSA layers prove possession of the TLS and PQ identities,
    /// which are three separate keys. Without it, an attacker holding a
    /// stolen client identity — but not its WireGuard key — can have the
    /// gateway install a PSK of their choosing and cut the real client off.
    pub(super) handshake_at_pose: Option<std::time::SystemTime>,
    /// When the candidate was posed, on both clocks. The lifetime counts from
    /// the pose (§12.3), not from the commit that may follow it by up to the
    /// confirmation delay (AUD-08 D-14).
    pub(super) posed_at: std::time::Instant,
    pub(super) posed_boot: Option<std::time::Duration>,
    pub(super) posed_wall: std::time::SystemTime,
    /// The client's certificate as the request presented it, and the TLS
    /// fingerprint it was presented under. The commit re-reads the client's
    /// trust from these, at the instant it is made (spec §11.2, step 4).
    pub(super) client_certificate: PqCertificate,
    pub(super) certificate_sha256: String,
}

/// What the gateway currently holds in a peer's WireGuard PSK slot.
///
/// v4 needed nothing like this: the QUIC link was the ownership record, and
/// it vanished with the client. v5 has no link, so the slot's meaning is
/// written down — and the two kinds of PSK a slot can hold are **not**
/// interchangeable, which is the distinction v4 never had to make.
pub(super) enum SlotState {
    /// Nothing posed, or a candidate that never committed.
    Empty,
    /// A `static_psk` negotiation committed.
    ///
    /// The value in the slot is configuration, belonging to both peers before
    /// the transaction started and after it ended. It has no transactional
    /// owner, so nothing may release it, no deadline expires it, and data-plane
    /// reclamation must leave it alone: clearing it would delete an operator's
    /// configured secret because a laptop was closed for five minutes, and no
    /// renegotiation would put it back — only the operator could.
    ConfiguredStatic,
    /// A fresh `ml_kem` PSK, owned by the transaction that derived it.
    Committed(InstalledPsk),
    /// A candidate is posed and its transaction has not resolved yet.
    ///
    /// From the moment the candidate reaches the data plane it is the slot's
    /// logical owner (spec §11.1), which is the whole point of naming this
    /// state: without it the table still described the *displaced* PSK while
    /// the wire already carried the new one, so a `release` naming the old
    /// transaction — or a reclamation decided on an old, stale handshake —
    /// matched, cleared the data plane, and wiped a candidate that was about
    /// to commit. The gateway would then have signed a commit for a PSK no
    /// longer posed.
    ///
    /// Everything after `transaction_id` is rollback data. Nothing may act on
    /// it, and it lives **here** rather than only in the transaction record
    /// so that undoing a candidate needs no transaction record at all: a
    /// `prepare` destroyed between installing the candidate and recording it
    /// is still fully undoable, because the slot itself says what to put
    /// back.
    Preparing {
        transaction_id: [u8; 16],
        /// The challenge this gateway drew for the reserving connection. The
        /// identifier is the client's choice and a replay carries it too; the
        /// challenge is what tells the reservation's own rollback from the
        /// guard of a refused replay (AUD-08 D-09).
        server_challenge: [u8; SERVER_CHALLENGE_LEN],
        previous: Box<SlotState>,
        address: String,
        previous_psk: Option<SecretString>,
        /// Whether the candidate's installation has been **begun**.
        ///
        /// Set before the call, not after it, so that it is true even when
        /// the call is cancelled or fails: at that point the gateway does not
        /// know what the data plane holds, and §11.3's rest period is owed
        /// either way. Deriving this from the transaction record instead
        /// would lose it, because an interrupted preparation can have no
        /// transaction record yet and the slot is the only state guaranteed
        /// to survive the task that began the write.
        install_attempted: bool,
        /// An `ml_kem` candidate as it was posed, dated when its installation
        /// was begun. It is judged against the ceiling only while its restore
        /// is refused and no committed PSK is in service (§12.3).
        candidate: Option<Box<InstalledPsk>>,
    },
    /// The peer left admission (spec §11.1, priority 1).
    ///
    /// Terminal until the key is admitted again. Entering it destroys the
    /// candidate and the rollback data, and drops every transaction of the
    /// peer, so no rollback, `release` or reclamation decided earlier can put
    /// anything back: they all find a generation they do not hold and a slot
    /// that is not theirs.
    Revoked,
}

impl SlotState {
    /// A named copy, because a slot can hold a secret and [`SecretString`]
    /// deliberately has no `Clone`.
    ///
    /// `Preparing` carries the PSK to put back on rollback, which makes the
    /// whole slot a secret-bearing type. ADR-006 §5 asks that the copies such
    /// a type needs be operations a reviewer can grep for rather than ones
    /// the compiler performs silently, so the derive is replaced by this.
    fn duplicate(&self) -> Self {
        match self {
            Self::Empty => Self::Empty,
            Self::ConfiguredStatic => Self::ConfiguredStatic,
            Self::Committed(installed) => Self::Committed(installed.clone()),
            Self::Preparing {
                transaction_id,
                server_challenge,
                previous,
                address,
                previous_psk,
                install_attempted,
                candidate,
            } => Self::Preparing {
                transaction_id: *transaction_id,
                server_challenge: *server_challenge,
                previous: Box::new(previous.duplicate()),
                address: address.clone(),
                previous_psk: previous_psk.as_ref().map(SecretString::duplicate),
                install_attempted: *install_attempted,
                candidate: candidate.clone(),
            },
            Self::Revoked => Self::Revoked,
        }
    }
}

/// A PSK the gateway holds for a peer, and when it started holding it.
///
/// Ownership is what lets a delayed `release` be told from a current one, and
/// `installed_at` is what gives the 24-hour deadline something to measure.
#[derive(Clone)]
pub struct InstalledPsk {
    pub transaction_id: [u8; 16],
    pub public_key: String,
    pub address: String,
    /// When the candidate was posed, on the monotonic clock.
    pub installed_at: std::time::Instant,
    /// The same instant on the clock that runs through a suspend, which
    /// `Instant` does not: it is what §12.3 measures the lifetime with. `None`
    /// if it could not be read, which makes the PSK due at once.
    pub installed_boot: Option<std::time::Duration>,
    /// The same instant on the wall clock.
    ///
    /// It is kept beside the suspend-inclusive clock because a hypervisor
    /// pause may be counted by neither monotonic clock. §12.3 takes the
    /// earliest deadline, at the price that a forward step of 24 hours retires
    /// the PSK of a peer that is present.
    pub installed_wall: std::time::SystemTime,
    /// `rx + tx` of the peer when the commit was decided.
    ///
    /// The gateway never re-registers a peer for a new PSK, so its counters
    /// run on across PSKs: what this one carried is the difference. Read at
    /// the commit (§12.3, AUD-08 D-15); `None` only when the backend did not
    /// list the peer then, and the reclaimer's first snapshot sets it.
    pub bytes_baseline: Option<u64>,
    /// What the data plane last reported as the peer's handshake, and since
    /// when. Read at the commit, then updated by every reclamation check.
    pub(super) handshake_seen: HandshakeSighting,
    pub(super) ceiling: Ceiling,
}

/// Where a committed PSK stands against its ceiling. It dies with the PSK.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Ceiling {
    /// A withdrawal due for age or volume has been refused by the data
    /// plane. It stays owed whatever the counters do next. A refused
    /// withdrawal for silence is not one: the peer may come back.
    withdrawal_refused: bool,
    /// Consecutive failed reads of the counters since that refusal.
    failed_reads: u8,
    /// Latched: neither a clock stepped back nor a reset counter lifts it.
    cause: Option<CeilingCause>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum CeilingCause {
    Age,
    Volume,
    /// A refused withdrawal whose volume can no longer be read.
    Unreadable,
}

impl InstalledPsk {
    /// Whether the peer is to be cut. `total` is its counter, `blind` a
    /// refused withdrawal whose counters stopped answering.
    fn hold_ceiling(&mut self, total: Option<u64>, blind: bool, clocks: Clocks) -> bool {
        // Sets the baseline of a PSK no reclamation check has looked at yet.
        if let Some(total) = total {
            let _ = self.charge_transfer(total);
        }
        if self.ceiling.cause.is_none() {
            let carried = total
                .zip(self.bytes_baseline)
                .and_then(|(total, baseline)| total.checked_sub(baseline));
            self.ceiling.cause = if self.age(clocks) >= PSK_CEILING_AGE {
                Some(CeilingCause::Age)
            } else if carried.is_some_and(|carried| carried >= PSK_CEILING_BYTES) {
                Some(CeilingCause::Volume)
            } else {
                blind.then_some(CeilingCause::Unreadable)
            };
            if let Some(cause) = self.ceiling.cause {
                tracing::error!(
                    peer = %self.public_key,
                    ?cause,
                    "PSK past its ceiling and not withdrawn: the peer is to be cut"
                );
            }
        }
        self.ceiling.cause.is_some()
    }
}

impl SlotState {
    /// The PSK the ceiling judges: the committed one this slot keeps in
    /// service, a renewal in flight included, or else the `ml_kem` candidate
    /// whose restore is `owed`, which carries traffic just the same.
    fn under_ceiling(&mut self, owed: Option<&RestoreOwed>) -> Option<&mut InstalledPsk> {
        match self {
            Self::Committed(installed) => Some(installed),
            Self::Preparing {
                transaction_id,
                previous,
                candidate,
                ..
            } => match &mut **previous {
                Self::Committed(installed) => Some(installed),
                _ => candidate
                    .as_deref_mut()
                    .filter(|_| owed.is_some_and(|(owner, _)| owner == transaction_id)),
            },
            Self::ConfiguredStatic | Self::Empty | Self::Revoked => None,
        }
    }
}

/// The transaction and challenge a refused restore is asked again under.
pub(super) type RestoreOwed = ([u8; 16], [u8; SERVER_CHALLENGE_LEN]);

/// A handshake value and the monotonic instant it was first read.
///
/// The value is a wall clock stamp, so its distance to the present grows with
/// every step of that clock. How long it has stayed unchanged does not.
#[derive(Clone, Copy)]
pub(super) struct HandshakeSighting {
    pub(super) value: Option<std::time::SystemTime>,
    pub(super) at: std::time::Instant,
}

/// Why a committed PSK is reclaimed.
///
/// The journal line is this type's `Display`, so the text an operator reads
/// is unchanged. The typed form is what lets the rotation tally tell a PSK
/// that aged out or hit its ceiling (a renewal that did not happen) from one
/// whose peer simply went away, which is not a rotation at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReclaimReason {
    /// The PSK reached [`MAX_PSK_LIFETIME`] without a renewal.
    Lifetime,
    /// The PSK carried the byte ceiling without a renewal.
    Bytes { carried_gib: u64 },
    /// A withdrawal refused earlier, or past the ceiling, and still owed.
    Owed,
    /// No handshake since the commit for this many seconds: the peer left.
    Stale { silent_seconds: u64 },
}

impl std::fmt::Display for ReclaimReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lifetime => write!(
                formatter,
                "PSK reached its {} h lifetime without a renewal",
                MAX_PSK_LIFETIME.as_secs() / 3600
            ),
            Self::Bytes { carried_gib } => write!(
                formatter,
                "PSK carried {} GiB, its {} GiB ceiling, without a renewal",
                carried_gib,
                aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT >> 30
            ),
            Self::Owed => write!(formatter, "PSK whose refused withdrawal is still owed"),
            Self::Stale { silent_seconds } => write!(
                formatter,
                "no WireGuard handshake for {} s, past the {} s reclamation threshold",
                silent_seconds,
                helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS
            ),
        }
    }
}

impl InstalledPsk {
    /// How long this PSK has been posed: the largest of the clocks, so the
    /// deadline is the earliest any of them allows. A wall clock behind the
    /// pose reads as no time at all, never as a later deadline. A missing
    /// suspend-inclusive reading reads as the largest age there is.
    pub(super) fn age(&self, now: Clocks) -> std::time::Duration {
        let monotonic = now.monotonic.saturating_duration_since(self.installed_at);
        let walled = now
            .wall
            .duration_since(self.installed_wall)
            .unwrap_or_default();
        let booted = match (now.boot, self.installed_boot) {
            (Some(now), Some(posed)) => now.saturating_sub(posed),
            _ => std::time::Duration::MAX,
        };
        monotonic.max(walled).max(booted)
    }
}

/// What the reclamation rule reads of a peer: one handshake and transfer
/// observation, from the reclaimer's snapshot or a live read after a rollback.
#[derive(Clone, Copy)]
pub(super) struct PeerReading {
    pub(super) last_handshake: Option<std::time::SystemTime>,
    pub(super) transfer_bytes: Option<u64>,
}

impl InstalledPsk {
    /// The reclamation rule of spec §12.3, shared by the periodic reclaimer and
    /// the rollback that restores this PSK. `None` reading means the data plane
    /// did not report the peer; only the lifetime can still apply then.
    pub(super) fn due_reclamation(
        &mut self,
        reading: Option<PeerReading>,
        clocks: Clocks,
    ) -> Option<ReclaimReason> {
        let (now, wall) = (clocks.monotonic, clocks.wall);
        let age = self.age(clocks);
        if age >= MAX_PSK_LIFETIME {
            return Some(ReclaimReason::Lifetime);
        }
        if self.ceiling.cause.is_some() || self.ceiling.withdrawal_refused {
            return Some(ReclaimReason::Owed);
        }
        // A peer the data plane has never reported is not stale — it is one
        // the snapshot has not caught up with, typically right after the
        // commit. Only an observed, aged handshake counts.
        let reading = reading?;
        if let Some(total) = reading.transfer_bytes {
            if let Some(reason) = self.charge_transfer(total) {
                return Some(reason);
            }
        }
        let last_handshake = reading.last_handshake?;
        if self.handshake_seen.value != Some(last_handshake) {
            self.handshake_seen = HandshakeSighting {
                value: Some(last_handshake),
                at: now,
            };
        }
        // Silence is the smaller of two measures: the wall clock distance to
        // the handshake, and the monotonic time the reported value has stayed
        // unchanged. A step of the wall clock moves only the first, so it
        // cannot make a peer silent (§12.4). The second starts at the commit
        // at the earliest: a snapshot up to ten seconds old may still carry
        // the handshake of a previous session, which reads as a change.
        // `Instant` stands still while suspended, which only delays.
        let handshake_age = wall
            .duration_since(last_handshake)
            .ok()?
            .min(now.saturating_duration_since(self.handshake_seen.at));
        (handshake_age.as_secs() >= helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS).then_some(
            ReclaimReason::Stale {
                silent_seconds: handshake_age.as_secs(),
            },
        )
    }

    /// Counts what this PSK has carried and names the ceiling once reached.
    ///
    /// A counter below the baseline means the peer was re-created (hot
    /// reload): counting restarts from it rather than reading a wrap-around
    /// as a huge transfer. The lifetime still bounds the slot meanwhile.
    pub(super) fn charge_transfer(&mut self, total: u64) -> Option<ReclaimReason> {
        // `checked_sub` is `None` exactly when the counter went backwards.
        let carried = match self
            .bytes_baseline
            .and_then(|baseline| total.checked_sub(baseline))
        {
            Some(carried) => carried,
            None => {
                self.bytes_baseline = Some(total);
                return None;
            }
        };
        (carried >= aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT).then_some(
            ReclaimReason::Bytes {
                carried_gib: carried >> 30,
            },
        )
    }
}

/// A peer's slot, and a counter that orders every change to it.
///
/// The generation is what makes late actors safe. Three of them can arrive
/// after the fact — a rollback for a transaction that already ended, a
/// `release` delayed on the network, a reclamation decided from a snapshot
/// taken seconds ago — and each would otherwise clear a slot a *newer*
/// negotiation had just filled, tearing down a tunnel that was working.
pub(super) struct PeerSlot {
    pub(super) generation: u64,
    pub(super) state: SlotState,
    /// End of the rest period a post-installation rollback arms (spec §4.5).
    ///
    /// Ten seconds during which this peer poses nothing new. A negotiation
    /// identity that has been stolen but is not backed by the peer's
    /// WireGuard key can never commit — the handshake proof stops it — but
    /// without this it can pose and roll back a candidate as fast as the
    /// round-trip allows, keeping a working slot in permanent oscillation.
    pub(super) resting_until: Option<std::time::Instant>,
    /// Admission epoch read when the slot was last reserved. Every PSK write
    /// of the slot carries it, never a later reading.
    pub(super) admission_epoch: u64,
}

impl Default for PeerSlot {
    fn default() -> Self {
        Self {
            generation: 0,
            state: SlotState::Empty,
            resting_until: None,
            admission_epoch: 0,
        }
    }
}

/// Rest imposed on a peer by a rollback that had already posed a candidate.
const POST_INSTALL_REST: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Default)]
pub(super) struct TransactionState {
    pub(super) active: HashMap<[u8; 16], Transaction>,
    /// Slot state per peer, by WireGuard public key.
    slots: HashMap<String, PeerSlot>,
    pub(super) peers: HashSet<String>,
    pub(super) replay_order: VecDeque<[u8; 16]>,
    pub(super) replay_set: HashSet<[u8; 16]>,
    /// Peers whose restore was decided and not yet accepted by the data plane,
    /// with the transaction and challenge that own the reservation.
    restores_owed: HashMap<String, ([u8; 16], [u8; SERVER_CHALLENGE_LEN])>,
}

impl TransactionState {
    pub(super) fn slot(&mut self, public_key: &str) -> &mut PeerSlot {
        self.slots.entry(public_key.to_string()).or_default()
    }

    /// Every slot the table holds, read-only, for the console's projection.
    pub(super) fn peer_slots(&self) -> impl Iterator<Item = (&str, &PeerSlot)> {
        self.slots
            .iter()
            .map(|(public_key, slot)| (public_key.as_str(), slot))
    }

    /// Aligns a peer's slot with whether admission still holds its key.
    ///
    /// A peer that left admission is revoked: generation incremented, every
    /// transaction and reservation of the peer dropped, candidate and
    /// rollback data destroyed. A revoked peer whose key is admitted again
    /// starts over from an empty slot, under a new generation. Returns
    /// whether this call revoked the slot. If revocation reaches `u64::MAX`,
    /// it still destroys the old ownership state and leaves the slot terminal,
    /// but returns `Internal`; re-admission at that generation is refused.
    ///
    /// Removal reaches the gateway as a new `network.toml`, applied by the
    /// orchestrator, which drops the peer from the data plane and refuses any
    /// later PSK write for it. The orchestrator also records the removal at
    /// the publication ([`GatewayHandler::retire_removed`]), so a readmission
    /// that follows cannot skip it. The slot settles it here, under the lock
    /// every slot transition holds, so that no actor decides on a slot that
    /// still describes a peer nobody admits.
    pub(super) fn settle_admission(
        &mut self,
        public_key: &str,
        admitted: bool,
    ) -> Result<bool, PublicError> {
        let slot = self.slot(public_key);
        match (admitted, matches!(slot.state, SlotState::Revoked)) {
            (false, false) => {
                let next_generation = slot.generation.checked_add(1);
                slot.state = SlotState::Revoked;
                slot.resting_until = None;
                if let Some(generation) = next_generation {
                    slot.generation = generation;
                }
                self.peers.remove(public_key);
                self.active
                    .retain(|_, transaction| transaction.public_key != public_key);
                if next_generation.is_some() {
                    Ok(true)
                } else {
                    // Revocation is terminal even when its generation cannot
                    // advance. Keeping the peer revoked and deleting its
                    // reservations is safer than wrapping and reviving stale
                    // owners; the caller also receives the firm exhaustion
                    // error and clears the static PSK baseline.
                    Err(PublicError::Internal)
                }
            }
            (true, true) => {
                let Some(generation) = slot.generation.checked_add(1) else {
                    return Err(PublicError::Internal);
                };
                slot.generation = generation;
                slot.state = SlotState::Empty;
                Ok(false)
            }
            _ => Ok(false),
        }
    }
}

pub struct GatewayHandler {
    pub(super) network: Arc<RwLock<NetworkConfig>>,
    pub(super) psk_tx: mpsc::Sender<InstallPskRequest>,
    /// Shared with the orchestrator, which advances it at each removal.
    pub(super) admission_epochs: helios_api::AdmissionEpochs,
    /// Fresh reads of the data plane, for the handshake proof at the commit.
    pub(super) handshake_tx: mpsc::Sender<aether::ObserveHandshakeRequest>,
    pub(super) gateway_public_key: String,
    pub(super) client_pq_ca_public_key: Vec<u8>,
    /// The certificate registry, when this gateway has a trust domain.
    ///
    /// Its records supersede the admission pins in `network.toml`, including
    /// for peers revoked before their first renewal.
    pub(super) registry: Option<crate::certificates::SharedRegistry>,
    pub(super) gateway_pq_certificate: PqCertificate,
    /// Fingerprint of the certificate this daemon actually serves.
    ///
    /// Computed once at startup from the loaded certificate, not read from a
    /// file at request time: a rotation the daemon has not restarted for must
    /// make requests fail against what is *served*, which is exactly the
    /// discrepancy the startup log names.
    pub(super) served_certificate_fingerprint: String,
    pub(super) gateway_pq_private_key: Zeroizing<Vec<u8>>,
    pub(super) static_psks: RwLock<HashMap<String, SecretString>>,
    /// Peers a published configuration dropped or re-identified, not yet
    /// settled by a slot.
    ///
    /// Written synchronously by the orchestrator at the publication, under
    /// the network write guard (a leaf lock: nothing is taken under it). It
    /// cannot wait for the transaction lock: a backend write holds that lock
    /// while the orchestrator answers its PSK request. Read under the lock by
    /// [`GatewayHandler::settle_admission`] and by the revocation sweep. A mark
    /// is cleared only once its revocation has completed, so a settlement
    /// cancelled midway leaves it for the next one.
    pub(super) retired: std::sync::Mutex<HashSet<String>>,
    /// Shared so a backend write and the table update recording it can run
    /// in a task of their own, out of reach of the caller's cancellation.
    pub(super) transactions: Arc<Mutex<TransactionState>>,
    /// The last slot projection read under `transactions`, served when the
    /// lock is busy so the console's status never waits on a negotiation.
    ///
    /// A standard mutex, held only to copy a `Vec` in or out, never across
    /// an await.
    pub(super) slot_projection: std::sync::Mutex<Vec<helios_api::key_negotiation::PskSlotView>>,
    /// Set by the operator on a gateway whose identity is revoked: nothing is
    /// negotiated any more (spec §10.2).
    pub(super) cut: NegotiationCut,
    /// Rotation outcomes of the last 24 hours, for the console's tally.
    pub(super) rotations: RotationLog,
    /// Where the reclaimer names the peers past their ceiling.
    pub(super) ceiling: helios_api::CeilingBlocks,
    /// When this handler was built: the tally's window cannot be longer.
    pub(super) started: std::time::Instant,
}

/// The admission pins the commit's trust re-read saw on the peer in the
/// running configuration (spec §11.2, step 4).
pub(super) struct AdmissionPins {
    pub(super) tls: Option<String>,
    pub(super) pq: Option<String>,
}

impl AdmissionPins {
    pub(super) fn of(peer: &aether::WgPeer) -> Self {
        Self {
            tls: peer.key_negotiation_certificate_sha256.clone(),
            pq: peer.key_negotiation_pq_certificate_sha256.clone(),
        }
    }

    fn are(&self, tls: Option<&str>, pq: Option<&str>) -> bool {
        self.tls.as_deref() == tls && self.pq.as_deref() == pq
    }
}

/// Whether the registry refuses the new pins of `peer`, the running ones then
/// staying in force (spec §11.1). An admission still queued by the console
/// replaces the record, so it is not contradicted.
fn registry_refuses_pins(
    registry: &helios_provisioning::certificates::CertificateRegistry,
    peer: &aether::WgPeer,
) -> bool {
    registry.state().contradicts_pins(peer)
        && !crate::certificates::admission_is_queued(registry, peer)
}

/// Records, for each named record, whether its pins are refused (spec §11.1).
/// A failed write is only reported: the refusal stands for this process, and is
/// asked again at the next publication and at the next start.
fn record_pin_refusals(
    registry: &mut helios_provisioning::certificates::CertificateRegistry,
    marks: &[(String, bool)],
) {
    if let Err(error) = registry.mark_pins_refused(marks) {
        tracing::error!(
            %error,
            "the certificate registry did not record which pins are refused: \
             a restart would not remember it"
        );
    }
}

/// Brings the marks of the registry up to date with `running`: set for a record
/// whose peer it does not declare, lifted once the peer runs under pins the
/// registry does not refuse.
fn follow_admissions(
    registry: &mut helios_provisioning::certificates::CertificateRegistry,
    running: &NetworkConfig,
) {
    let marks: Vec<(String, bool)> = registry
        .state()
        .peers
        .iter()
        .map(|(key, record)| {
            let refused = running
                .peers
                .iter()
                .find(|peer| peer.public_key.trim() == key)
                .is_none_or(|peer| record.pins_refused && registry_refuses_pins(registry, peer));
            (key.clone(), refused)
        })
        .collect();
    record_pin_refusals(registry, &marks);
}

/// Takes out of the configuration the daemon starts with the peers whose record
/// is marked, and still refuses their pins, then brings the marks up to date
/// (spec §11.1). Nothing else is compared at a start: a renewal leaves the pins
/// behind, unmarked.
///
/// `declared` says whether `network.toml` exists: a missing file removes
/// nobody, and must not make its restored copy refuse every renewed peer.
pub(crate) async fn leave_out_refused_peers(
    registry: &crate::certificates::SharedRegistry,
    network: &mut NetworkConfig,
    declared: bool,
) {
    let mut registry = registry.lock().await;
    network.peers.retain(|peer| {
        let marked = registry
            .state()
            .peers
            .get(peer.public_key.trim())
            .is_some_and(|record| record.pins_refused);
        let refused = marked && registry_refuses_pins(&registry, peer);
        if refused {
            tracing::error!(
                peer = %peer.public_key,
                "peer not admitted: it was removed, or its pins were refused, before this start. \
                 Put in network.toml the pins of its current certificates, or remove it and admit \
                 it again with `heliosd peer add --allow-readmission` (the only way if they are \
                 revoked); until then the API refuses every change but a revocation"
            );
        }
        !refused
    });
    if declared {
        follow_admissions(&mut registry, network);
    }
}

pub(super) fn elevate_security_floor(
    network: &mut NetworkConfig,
    public_key: &str,
    mode: ProtectionMode,
) -> Result<Option<ProtectionMode>, PublicError> {
    let peer = network
        .peers
        .iter_mut()
        .find(|peer| peer.public_key == public_key)
        .ok_or(PublicError::Rejected)?;
    // A plain WireGuard peer never negotiates: the protocol refuses it before
    // a mode is committed. Reaching here without a floor is an inconsistent
    // state, refused rather than given a floor it was never admitted with.
    let current = peer
        .minimum_key_negotiation_mode
        .ok_or(PublicError::Rejected)?;
    if mode == current || !mode.satisfies(current) {
        return Ok(None);
    }
    peer.minimum_key_negotiation_mode = Some(mode);
    Ok(Some(current))
}

impl GatewayHandler {
    /// Resolve only the TLS fingerprint proved by mTLS, never a request key.
    /// Return the PQ partner from the same generation (spec §3.3).
    pub(super) async fn registered_identity<'a>(
        &self,
        network: &'a NetworkConfig,
        certificate_sha256: &str,
        now_unix: u64,
    ) -> Option<(&'a aether::WgPeer, String)> {
        let pinned = || {
            network.peers.iter().find(|peer| {
                peer.key_negotiation_certificate_sha256.as_deref() == Some(certificate_sha256)
            })
        };
        let peer = if let Some(registry) = &self.registry {
            let fingerprint =
                aether::certificates::encoding::Fingerprint::parse_hex(certificate_sha256).ok()?;
            let registry = registry.lock().await;
            let state = registry.state();
            if let Some(identity) = state.resolve_negotiation_identity(&fingerprint, now_unix) {
                let peer = network
                    .peers
                    .iter()
                    .find(|peer| peer.public_key == identity.wg_public_key)?;
                return Some((peer, identity.pq_certificate_fingerprint.to_hex()));
            }
            // A missed fingerprint can mean revocation, retirement or expiry.
            // Check ownership under the same lock before trusting either pin.
            let peer = pinned()?;
            if state.peers.contains_key(&peer.public_key) {
                return None;
            }
            peer
        } else {
            pinned()?
        };
        Some((peer, peer.key_negotiation_pq_certificate_sha256.clone()?))
    }

    /// The tunnel source VIP identifies the caller. Only a missing record
    /// permits fallback to the admission pin. An empty set denies release.
    pub(super) async fn registered_pq_fingerprints(
        &self,
        wg_public_key: &str,
        now_unix: u64,
    ) -> Option<Vec<String>> {
        let registry = self.registry.as_ref()?.lock().await;
        let peer = registry.state().peers.get(wg_public_key)?;
        Some(
            peer.state
                .acceptable_pq_fingerprints(now_unix)
                .into_iter()
                .map(|fingerprint| fingerprint.to_hex())
                .collect(),
        )
    }

    /// Every ML-DSA-87 key that may legitimately have signed a client leaf.
    ///
    /// The one on disk is always in the set, and that is not belt and braces:
    /// a peer's **first** generation was issued by the operator CA that
    /// `init-key-negotiation` installed, and the registry does not necessarily
    /// hold that key at all — `init-trust-domain` receives the domain anchor
    /// from Astra, which is a different key. Dropping it would refuse every
    /// client that has never renewed, which is all of them on a fresh domain.
    ///
    /// The registry adds the anchor, its successor during a CA overlap, and
    /// the delegated issuer an ordinary renewal is actually issued under.
    pub(super) async fn client_leaf_issuers(&self, now_unix: u64) -> Vec<Vec<u8>> {
        let mut issuers = vec![self.client_pq_ca_public_key.clone()];
        if let Some(registry) = self.registry.as_ref() {
            for key in registry.lock().await.state().client_leaf_issuers(now_unix) {
                let bytes = key.as_bytes().to_vec();
                if !issuers.contains(&bytes) {
                    issuers.push(bytes);
                }
            }
        }
        issuers
    }

    /// Those of `checked` whose new pins in `published` the certificate
    /// registry refuses ([`registry_refuses_pins`]). The records of the
    /// `added` ones are marked for the next start; a peer the running
    /// configuration keeps is not.
    pub async fn contradicted_pins(
        &self,
        published: &NetworkConfig,
        checked: &[String],
        added: &[String],
    ) -> Vec<String> {
        let Some(registry) = self.registry.as_ref().filter(|_| !checked.is_empty()) else {
            return Vec::new();
        };
        // One lock for both reads: the queue is emptied after the record.
        let mut registry = registry.lock().await;
        let refused: Vec<String> = published
            .peers
            .iter()
            .filter(|peer| checked.contains(&peer.public_key))
            .filter(|peer| registry_refuses_pins(&registry, peer))
            .map(|peer| peer.public_key.clone())
            .collect();
        // Now, not once the rest is published: the firewall may refuse it.
        let marks: Vec<(String, bool)> = refused
            .iter()
            .filter(|key| added.contains(key))
            .map(|key| (key.clone(), true))
            .collect();
        record_pin_refusals(&mut registry, &marks);
        refused
    }

    /// The order to stop negotiating, for the service that receives it.
    pub fn negotiation_cut(&self) -> NegotiationCut {
        self.cut.clone()
    }

    /// Refuses once the operator has cut the negotiations.
    pub(super) fn refuse_if_cut(&self, transaction: &[u8], peer: &str) -> Result<(), PublicError> {
        if self.cut.ordered() {
            tracing::warn!(
                transaction = %hex_prefix(transaction),
                %peer,
                "key negotiation refused: the operator cut the negotiations of this gateway, whose \
                 identity is revoked or retired"
            );
            return Err(PublicError::Rejected);
        }
        Ok(())
    }

    /// Brings the marks of the certificate registry up to date with `running`,
    /// the configuration just published ([`leave_out_refused_peers`]).
    pub async fn follow_admissions(&self, running: &NetworkConfig) {
        if let Some(registry) = self.registry.as_ref() {
            follow_admissions(&mut *registry.lock().await, running);
        }
    }

    /// Records the peers a published configuration dropped or re-identified.
    ///
    /// Synchronous and never awaited with the transaction lock, so the
    /// orchestrator can call it at the publication. The revocation itself
    /// happens in the next settlement of each peer, which runs before any
    /// readmission of that peer is looked at.
    pub fn retire_removed(&self, removed: impl IntoIterator<Item = String>) {
        let mut retired = self
            .retired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        retired.extend(removed);
    }

    /// [`TransactionState::settle_admission`] against the live configuration.
    ///
    /// Called with the transaction lock held, first thing in every section
    /// that acts on a slot. The configuration guard is released before this
    /// returns: callers go on to the data plane, whose writer takes it.
    ///
    /// A peer that a published configuration dropped is revoked first, even
    /// when a later configuration admits it again: its readmission starts
    /// from an empty slot.
    pub(super) async fn settle_admission(
        &self,
        state: &mut TransactionState,
        public_key: &str,
    ) -> Result<(), PublicError> {
        let admitted = self
            .network
            .read()
            .await
            .peers
            .iter()
            .any(|peer| peer.public_key == public_key);
        if self.is_retired(public_key) {
            // The mark goes only once its revocation has completed. A
            // settlement cancelled while it waits for the cache lock leaves
            // the mark for the next one, and a readmission can then never
            // see the old slot without it.
            let outcome = self.settle_slot(state, public_key, false).await;
            self.clear_retirement(public_key);
            outcome?;
            if !admitted {
                return Ok(());
            }
        }
        self.settle_slot(state, public_key, admitted).await
    }

    fn is_retired(&self, public_key: &str) -> bool {
        self.retired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(public_key)
    }

    fn clear_retirement(&self, public_key: &str) {
        self.retired
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(public_key);
    }

    async fn settle_slot(
        &self,
        state: &mut TransactionState,
        public_key: &str,
        admitted: bool,
    ) -> Result<(), PublicError> {
        let was_revoked = matches!(&state.slot(public_key).state, SlotState::Revoked);
        let newly_revoked = !admitted && !was_revoked;
        let (result, removed_static_psk) = if !admitted || was_revoked {
            // Acquire the cache lock before changing the slot. Cancellation
            // while waiting therefore leaves the old state intact; once both
            // are held, settlement and cache removal have no await between
            // them. Repeated sweeps also clear a cache left by an interrupted
            // older attempt, and readmission clears it before reviving a slot.
            let mut static_psks = self.static_psks.write().await;
            let result = state.settle_admission(public_key, admitted);
            (result, static_psks.remove(public_key).is_some())
        } else {
            (state.settle_admission(public_key, admitted), false)
        };
        if newly_revoked || removed_static_psk {
            tracing::warn!(
                peer = %public_key,
                "peer no longer admitted or is being readmitted: its cached PSK baseline was discarded"
            );
        }
        if let Err(error) = result {
            tracing::error!(
                peer = %public_key,
                admitted,
                "admission settlement refused: peer generation is exhausted"
            );
            return Err(error);
        }
        Ok(())
    }

    async fn install(
        &self,
        public_key: String,
        admission_epoch: u64,
        address: String,
        psk: Option<SecretString>,
    ) -> Result<(), PublicError> {
        let (reply, response) = oneshot::channel();
        self.psk_tx
            .send(InstallPskRequest {
                public_key,
                admission_epoch,
                address,
                psk,
                restoration: false,
                reply,
            })
            .await
            .map_err(|_| PublicError::Internal)?;
        response
            .await
            .map_err(|_| PublicError::Internal)?
            .map_err(|_| PublicError::Internal)
    }

    /// Writes the data plane, then records the result in the table, as one
    /// operation no cancellation can split (AUD-08 D-27).
    ///
    /// The caller decides under the lock and hands that lock over. Run inline,
    /// a caller dropped while waiting for the acknowledgement left a write
    /// that the backend still carried out and a table that never heard of it:
    /// a released or reclaimed PSK stayed `committed` in the table, and the
    /// next preparation took it as the slot to restore on rollback. The task
    /// below owns the lock until both sides agree, whatever happens to the
    /// caller. `record` runs only once the write is acknowledged, then `then`
    /// runs in the same task, after the lock is released.
    async fn write_then_record(
        &self,
        state: tokio::sync::OwnedMutexGuard<TransactionState>,
        public_key: String,
        address: String,
        write: SlotWrite,
        record: impl FnOnce(&mut TransactionState) + Send + 'static,
        then: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), PublicError> {
        let psk_tx = self.psk_tx.clone();
        tokio::spawn(async move {
            let mut state = state;
            write_slot(&psk_tx, &mut state, public_key, address, write).await?;
            record(&mut state);
            drop(state);
            then.await;
            Ok(())
        })
        .await
        .map_err(|_| PublicError::Internal)?
    }

    /// Last handshake the data plane reports for this peer, read **now**.
    ///
    /// A backend that cannot be read is an error, never `Ok(None)`: the
    /// commit turns this value into proof, and proof that a read failed is
    /// not proof that a handshake did not happen.
    pub(super) async fn observe_handshake(
        &self,
        public_key: &str,
    ) -> Result<Option<std::time::SystemTime>, PublicError> {
        Ok(self.observe_peer(public_key).await?.last_handshake)
    }

    /// The peer's handshake and transfer counters, read **now**, in one
    /// backend read. Same error contract as [`Self::observe_handshake`].
    pub(super) async fn observe_peer(
        &self,
        public_key: &str,
    ) -> Result<aether::PeerObservation, PublicError> {
        read_peer(&self.handshake_tx, public_key).await
    }

    /// Undoes everything a transaction that did not commit left behind.
    ///
    /// # Why it is keyed by transaction identifier
    ///
    /// Because it has to work in the one case where no generation was ever
    /// handed back to a caller: a `prepare` destroyed part-way through, after
    /// it reserved the slot — possibly after it posed the candidate — and
    /// before it recorded anything. The slot names its own owner, so
    /// ownership is checked against that and nothing else. A transaction that
    /// no longer owns the slot undoes nothing, which is the whole point of
    /// the state.
    ///
    /// # Ordering
    ///
    /// The data plane is restored first and the table follows, under one
    /// lock, exactly as in [`Self::clear_slot`] and for the same reason. If
    /// the restore fails the slot stays `preparing` **and** the peer stays
    /// reserved: the gateway could not put back what it displaced, so it
    /// refuses to let anything else pose on top of a data plane it no longer
    /// describes. The peer stays fail-closed: no other preparation can pose on
    /// the slot until one of these happens. The restore succeeds, asked again
    /// by the owner or, at each poll, by
    /// [`Self::resume_refused_restores`]. An operator acts (removal or
    /// readmission). Or, before the restore succeeds, the owner's confirm
    /// proves the handshake with the candidate the data plane still holds;
    /// the test `a_fail_closed_peer_is_committed_by_its_owners_proven_confirm`
    /// pins
    /// it. The configuration in memory holds the previous PSK since the
    /// refused restore, and a confirm writes nothing: a later write of the
    /// peer from memory poses the previous PSK over the committed candidate,
    /// and handshakes then fail until the client renegotiates (§11.3). The alternative to staying reserved is a slot nothing points at.
    pub(super) async fn abandon(
        &self,
        transaction_id: [u8; 16],
        server_challenge: [u8; SERVER_CHALLENGE_LEN],
        reserved_generation: Option<u64>,
        public_key: &str,
    ) {
        let mut state = Arc::clone(&self.transactions).lock_owned().await;
        // A revoked peer has nothing to put back: its rollback data died with
        // the revocation, and the data plane no longer holds the peer.
        if let Err(error) = self.settle_admission(&mut state, public_key).await {
            tracing::error!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                ?error,
                "rollback stopped: admission settlement failed; peer remains fail-closed"
            );
            return;
        }
        // A reservation known by its generation is undone only while the slot
        // still holds that generation: another one means the slot has moved
        // on, and nothing of this rollback's may be written (contract §11.1).
        // Checked before the ownership match, so the stale-record removal
        // below cannot touch a slot at another generation either.
        //
        // `None` means the caller never received the generation (its `prepare`
        // was destroyed after reserving; see `RollbackGuard`). Then only the
        // transaction and challenge below identify the reservation. That is
        // enough: the challenge is drawn per connection, and the generation
        // cannot move while the slot stays `preparing` for this transaction.
        let slot_generation = state.slot(public_key).generation;
        if reserved_generation.is_some_and(|expected| expected != slot_generation) {
            tracing::debug!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "rollback ignored: the slot no longer holds the reserved generation"
            );
            return;
        }
        let (previous, address, previous_psk, install_attempted) =
            match &state.slot(public_key).state {
                SlotState::Preparing {
                    transaction_id: owner,
                    server_challenge: reserved_by,
                    previous,
                    address,
                    previous_psk,
                    install_attempted,
                    ..
                } if *owner == transaction_id && *reserved_by == server_challenge => (
                    (**previous).duplicate(),
                    address.clone(),
                    previous_psk.as_ref().map(SecretString::duplicate),
                    *install_attempted,
                ),
                // Someone else owns the slot, or this transaction already
                // resolved. Either way there is nothing of ours to undo. Drop
                // only this stale record: the peer reservation may already
                // belong to the newer transaction and must not be removed by
                // an actor that cannot prove it owns the slot.
                // The record goes only if this connection made it: a refused
                // replay carries the same identifier and must not erase the
                // reserving connection's record (AUD-08 D-09).
                _ => {
                    if state
                        .active
                        .get(&transaction_id)
                        .is_some_and(|record| record.server_challenge == server_challenge)
                    {
                        state.active.remove(&transaction_id);
                    }
                    return;
                }
            };
        let Some(next_generation) = state.slot(public_key).generation.checked_add(1) else {
            tracing::error!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "key-negotiation rollback refused: peer generation is exhausted; peer remains fail-closed"
            );
            return;
        };
        // Recorded before the write, under the same lock: a refusal leaves it
        // for the reclaimer, even if this caller is destroyed (§11.3).
        state
            .restores_owed
            .insert(public_key.to_string(), (transaction_id, server_challenge));
        let peer = public_key.to_string();
        let record = move |state: &mut TransactionState| {
            state.restores_owed.remove(&peer);
            state.active.remove(&transaction_id);
            state.peers.remove(&peer);
            let slot = state.slot(&peer);
            slot.state = previous;
            slot.generation = next_generation;
            // Read from the slot, never from the presence of a transaction
            // record. A failed rollback may be retried, and the slot is the
            // ownership record that outlives every attempt to undo it.
            if install_attempted {
                // POST_INSTALL_REST is a 10-second constant added to the
                // monotonic clock; no client input reaches it, so it cannot overflow.
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "POST_INSTALL_REST is a 10-second constant added to the monotonic clock, which cannot overflow by that"
                )]
                let resting_until = std::time::Instant::now() + POST_INSTALL_REST;
                slot.resting_until = Some(resting_until);
            }
        };
        // What the restored state already owes is applied by the writing task:
        // this caller can be destroyed at any await.
        let check = self.restored_slot_check();
        let peer = public_key.to_string();
        let apply_due = async move { check.apply(&peer, next_generation).await };
        if let Err(error) = self
            .write_then_record(
                state,
                public_key.to_string(),
                address,
                SlotWrite::Restore(previous_psk),
                record,
                apply_due,
            )
            .await
        {
            tracing::error!(
                peer = %public_key,
                ?error,
                "key-negotiation rollback failed; peer remains fail-closed, the restore is asked again at the next poll"
            );
        }
    }

    /// Asks again for every restore the data plane refused (§11.3).
    ///
    /// A slot left `preparing` is one no withdrawal looks at, so the PSK it
    /// displaced would otherwise stay in service until the daemon restarts.
    pub(super) async fn resume_refused_restores(&self) {
        let owed: Vec<_> = {
            let mut state = self.transactions.lock().await;
            let TransactionState {
                slots,
                restores_owed,
                ..
            } = &mut *state;
            // A reservation that was committed, revoked or replaced owes
            // nothing any more.
            restores_owed.retain(|public_key, (transaction, _)| {
                matches!(
                    slots.get(public_key).map(|slot| &slot.state),
                    Some(SlotState::Preparing { transaction_id, .. })
                        if transaction_id == transaction
                )
            });
            restores_owed
                .iter()
                .map(|(public_key, owner)| (public_key.clone(), *owner))
                .collect()
        };
        for (public_key, (transaction_id, server_challenge)) in owed {
            self.abandon(transaction_id, server_challenge, None, &public_key)
                .await;
        }
    }

    /// Installs a prepared candidate only while the reservation still owns it.
    ///
    /// The ownership check, backend write, reference handshake read,
    /// static-PSK cache learning and the `active` insertion are one
    /// serialized operation. Connection
    /// cancellation can roll the reservation back while material is being
    /// derived; without this final check that cancelled task would resume,
    /// install its candidate, and record a transaction for a slot it no
    /// longer owned. Learning the cache here also prevents a delayed writer
    /// from restoring a baseline after admission revocation.
    ///
    /// The transaction record is built from the handshake read after the
    /// pose, so it cannot exist without that reference.
    #[expect(
        clippy::too_many_arguments,
        reason = "the eight inputs are each used at a different step of the one serialized operation described above; a struct would hide which step reads which"
    )]
    pub(super) async fn install_candidate(
        &self,
        transaction_id: [u8; 16],
        public_key: &str,
        address: &str,
        generation: u64,
        mode: ProtectionMode,
        psk: Option<SecretString>,
        learned_static_psk: Option<SecretString>,
        record: impl FnOnce(Option<std::time::SystemTime>) -> Transaction,
    ) -> Result<(), PublicError> {
        let mut state = self.transactions.lock().await;
        self.settle_admission(&mut state, public_key).await?;
        let slot = state.slot(public_key);
        let still_ours = slot.generation == generation
            && matches!(
                &slot.state,
                SlotState::Preparing {
                    transaction_id: owner,
                    ..
                } if *owner == transaction_id
            );
        if !still_ours {
            tracing::warn!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                reserved = generation,
                current = slot.generation,
                "key negotiation cancelled before the candidate reached the data plane"
            );
            return Err(PublicError::Rejected);
        }
        let SlotState::Preparing {
            install_attempted,
            candidate,
            ..
        } = &mut slot.state
        else {
            return Err(PublicError::Internal);
        };
        *install_attempted = true;
        *candidate = (mode == ProtectionMode::MlKem).then(|| {
            Box::new(InstalledPsk {
                transaction_id,
                public_key: public_key.to_string(),
                address: address.to_string(),
                installed_at: std::time::Instant::now(),
                installed_boot: Clocks::read().boot,
                installed_wall: std::time::SystemTime::now(),
                // Counted from the first reading after a refused restore.
                bytes_baseline: None,
                ceiling: Ceiling::default(),
                handshake_seen: HandshakeSighting {
                    value: None,
                    at: std::time::Instant::now(),
                },
            })
        });
        let admission_epoch = slot.admission_epoch;

        // Keep the state lock across the backend write. `release`, rollback,
        // reclamation and another preparation all use the same lock, so none
        // can observe ownership and then act on a different physical slot.
        self.install(
            public_key.to_string(),
            admission_epoch,
            address.to_string(),
            psk,
        )
        .await?;
        // The candidate is in the slot and the client has not been answered:
        // every handshake reported from here on was made with the candidate.
        // A read that fails leaves nothing to compare against, so the
        // caller's rollback undoes the pose.
        let handshake_at_pose = match self.observe_handshake(public_key).await {
            Ok(observed) => observed,
            Err(error) => {
                tracing::warn!(
                    transaction = %hex_prefix(&transaction_id),
                    peer = %public_key,
                    "key negotiation refused: the data plane could not be read after posing \
                     the candidate PSK, so no commit could be proven"
                );
                return Err(error);
            }
        };
        if let Some(static_psk) = learned_static_psk {
            self.static_psks
                .write()
                .await
                .insert(public_key.to_string(), static_psk);
        }
        state
            .active
            .insert(transaction_id, record(handshake_at_pose));
        Ok(())
    }

    /// Applies a signed release as one linearizable slot transition.
    ///
    /// Classification and action share the lock. If confirmation commits
    /// before it is acquired, this clears that committed PSK; if the release
    /// acquires it first, the slot is not yet `Committed` and this is a no-op.
    /// Splitting observation from the write let both sides believe they had
    /// won.
    ///
    /// # Why `preparing` is untouched
    ///
    /// §11.1 priority 2: a release only withdraws a `committed` state whose
    /// owner it names exactly. A candidate belongs to the connection
    /// preparing it, and that connection already has an exit path for every
    /// way it can end — its rollback guard, which survives even the
    /// destruction of its task. Letting a second message cancel a candidate
    /// gave the same slot two writers with no ordering between them, and the
    /// v5 client sends no release before its commit anyway: the only callers
    /// left would be a stale command or a forged one.
    ///
    /// Returns whether the slot was actually cleared. The caller logs it; it
    /// never reaches the wire, where a cleared slot and a no-op are the same
    /// `204`.
    pub(super) async fn release_owned_slot(
        &self,
        transaction_id: [u8; 16],
        public_key: &str,
    ) -> Result<bool, PublicError> {
        let mut state = Arc::clone(&self.transactions).lock_owned().await;
        self.settle_admission(&mut state, public_key).await?;
        let address = match &state.slot(public_key).state {
            SlotState::Committed(installed) if installed.transaction_id == transaction_id => {
                installed.address.clone()
            }
            _ => return Ok(false),
        };
        let Some(next_generation) = state.slot(public_key).generation.checked_add(1) else {
            tracing::error!(
                transaction = %hex_prefix(&transaction_id),
                peer = %public_key,
                "PSK release refused: peer generation is exhausted"
            );
            return Err(PublicError::Internal);
        };
        let peer = public_key.to_string();
        self.write_then_record(
            state,
            public_key.to_string(),
            address,
            SlotWrite::Clear,
            move |state| empty_slot(state, &peer, next_generation),
            std::future::ready(()),
        )
        .await?;
        Ok(true)
    }

    /// Clears a peer's slot on the data plane, then in the table.
    ///
    /// # Why the lock is held across the backend write
    ///
    /// Every install already funnels through a single mpsc consumer, so
    /// serialising here costs nothing the channel was not already costing. It
    /// buys the property the state machine needs: between deciding that this
    /// slot may be cleared and both the data plane and the table agreeing on
    /// it, no other actor can slip a newer PSK in and have it silently wiped.
    ///
    /// # Why the table is updated last
    ///
    /// The earlier order — drop the record, then ask the backend — lost the
    /// record whenever the backend write failed. The PSK stayed posed with
    /// nothing left pointing at it: a retried `release` answered "released"
    /// without clearing anything, and reclamation no longer knew the slot
    /// existed. An orphaned secret is exactly what neither end can repair.
    ///
    /// `expected` is the generation the caller observed. A mismatch means
    /// something newer owns the slot, and this is a deliberate no-op.
    ///
    /// Returns whether a PSK was actually cleared: `false` for every no-op,
    /// so that nothing is counted or journalled for a slot left as it was.
    pub(super) async fn clear_slot(
        &self,
        public_key: &str,
        expected: u64,
    ) -> Result<bool, PublicError> {
        let mut state = Arc::clone(&self.transactions).lock_owned().await;
        self.settle_admission(&mut state, public_key).await?;
        let slot = state.slot(public_key);
        if slot.generation != expected {
            tracing::debug!(
                peer = %public_key,
                observed = expected,
                current = slot.generation,
                "not clearing a slot a newer transaction owns"
            );
            return Ok(false);
        }
        let address = match &slot.state {
            SlotState::Committed(installed) => installed.address.clone(),
            // Configuration data, not a transactional secret: §12.2 of the
            // spec puts it outside this lifecycle entirely.
            SlotState::ConfiguredStatic | SlotState::Empty => return Ok(false),
            // A candidate belongs to its transaction, and clearing it here
            // would be exactly the erase the generation exists to prevent: a
            // reclamation or a delayed release matching a slot that has moved
            // on. Undoing a candidate has one entry point — the rollback guard
            // of the connection preparing it, which puts back what the
            // candidate displaced.
            SlotState::Preparing { .. } => return Ok(false),
            // Revocation already took the peer off the data plane.
            SlotState::Revoked => return Ok(false),
        };
        let Some(next_generation) = slot.generation.checked_add(1) else {
            tracing::error!(
                peer = %public_key,
                "peer slot clear refused: peer generation is exhausted"
            );
            return Err(PublicError::Internal);
        };
        let peer = public_key.to_string();
        self.write_then_record(
            state,
            public_key.to_string(),
            address,
            SlotWrite::Clear,
            move |state| empty_slot(state, &peer, next_generation),
            std::future::ready(()),
        )
        .await?;
        Ok(true)
    }

    /// Revokes every slot whose peer left admission (spec §11.1, priority 1).
    ///
    /// Each slot section already settles its own peer before acting. This
    /// sweep covers the slots nothing touches, so that a removed peer's
    /// rollback data and static PSK outlive its removal by one reclaimer
    /// period at most.
    pub(super) async fn revoke_unadmitted(&self) {
        let mut state = self.transactions.lock().await;
        let admitted: HashSet<String> = self
            .network
            .read()
            .await
            .peers
            .iter()
            .map(|peer| peer.public_key.clone())
            .collect();
        // Slots of peers that left admission, and every peer a publication
        // retired: a peer readmitted since then, or one with no slot yet,
        // still has its mark settled here, so no mark outlives a sweep. A
        // peer with no slot gets a revoked one, which is harmless.
        let mut settle: HashSet<String> = state
            .slots
            .keys()
            .filter(|key| !admitted.contains(*key))
            .cloned()
            .collect();
        settle.extend(
            self.retired
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .cloned(),
        );
        for public_key in settle {
            match self.settle_admission(&mut state, &public_key).await {
                Ok(()) => {}
                Err(error) => {
                    tracing::error!(
                        peer = %public_key,
                        ?error,
                        "revocation sweep found generation exhaustion; peer remains terminal and sweep continues"
                    );
                }
            }
        }
    }

    /// The peers whose PSK is past its ceiling and not withdrawn.
    ///
    /// Read after the withdrawals of the same pass: a PSK they cleared cuts
    /// nobody. A peer whose withdrawal was refused is read **now**, as the
    /// snapshot keeps its last counters when the data plane stops answering.
    pub(super) async fn past_ceiling(
        &self,
        observed: &[helios_wireguard::PeerStatus],
    ) -> std::collections::BTreeSet<String> {
        let refused: Vec<String> = {
            let mut state = self.transactions.lock().await;
            let now = Clocks::read();
            let TransactionState {
                slots,
                restores_owed,
                ..
            } = &mut *state;
            slots
                .iter_mut()
                .filter_map(|(public_key, slot)| {
                    let owed = restores_owed.get(public_key);
                    let installed = slot.state.under_ceiling(owed)?;
                    // A refused restore of an expired PSK is a refused
                    // withdrawal: nothing else can ask for one.
                    installed.ceiling.withdrawal_refused |=
                        owed.is_some() && installed.age(now) >= MAX_PSK_LIFETIME;
                    installed
                        .ceiling
                        .withdrawal_refused
                        .then(|| public_key.clone())
                })
                .collect()
        };
        let mut live = HashMap::with_capacity(refused.len());
        for public_key in refused {
            let total = self
                .observe_peer(&public_key)
                .await
                .ok()
                .and_then(|observation| observation.transfer_bytes);
            live.insert(public_key, total);
        }
        let snapshot: HashMap<String, u64> = observed
            .iter()
            .map(|peer| {
                let total = peer.rx_bytes.saturating_add(peer.tx_bytes);
                (peer.public_key_b64(), total)
            })
            .collect();
        let mut state = self.transactions.lock().await;
        let now = Clocks::read();
        let TransactionState {
            slots,
            restores_owed,
            ..
        } = &mut *state;
        slots
            .iter_mut()
            .filter_map(|(public_key, slot)| {
                let installed = slot.state.under_ceiling(restores_owed.get(public_key))?;
                let (total, blind) = match live.get(public_key) {
                    Some(Some(total)) => {
                        installed.ceiling.failed_reads = 0;
                        (Some(*total), false)
                    }
                    // One failed read cuts nobody. The snapshot is not asked
                    // instead: it may predate a counter reset.
                    Some(None) => {
                        let failed = installed.ceiling.failed_reads.saturating_add(1);
                        installed.ceiling.failed_reads = failed;
                        (None, failed >= BLIND_AFTER_FAILED_READS)
                    }
                    None => (snapshot.get(public_key).copied(), false),
                };
                let cut = installed.hold_ceiling(total, blind, now);
                // A `preparing` slot has no reclamation check: while its
                // restore is refused, the volume falls due here.
                if restores_owed.contains_key(public_key) {
                    let due = total.and_then(|total| installed.charge_transfer(total));
                    installed.ceiling.withdrawal_refused |= due.is_some();
                }
                cut.then(|| public_key.clone())
            })
            .collect()
    }

    /// PSKs that should be dropped, with the generation and reason.
    ///
    /// Read-only: it decides, the caller acts. Splitting the two keeps the
    /// lock on the transaction table short and out of the data-plane call —
    /// and the generation returned here is what makes acting later safe.
    ///
    /// Only [`SlotState::Committed`] slots are candidates. A
    /// [`SlotState::ConfiguredStatic`] one holds an operator's configured
    /// secret with no transactional owner: neither the handshake threshold
    /// nor the 24-hour deadline applies to it, and clearing it would destroy
    /// configuration that no renegotiation could restore.
    pub(super) async fn reclaimable(
        &self,
        observed: &[helios_wireguard::PeerStatus],
    ) -> Vec<(String, u64, ReclaimReason)> {
        let now = Clocks::read();
        // Indexed once, before the lock every negotiation also takes: a search
        // per committed slot Base64-encoded every observed key at each
        // comparison, while holding it. The first entry for a key wins, as the
        // linear search did.
        let mut observed_by_key = std::collections::HashMap::with_capacity(observed.len());
        for peer in observed {
            observed_by_key.entry(peer.public_key_b64()).or_insert(peer);
        }
        let mut state = self.transactions.lock().await;
        state
            .slots
            .values_mut()
            .filter_map(|slot| {
                let SlotState::Committed(installed) = &mut slot.state else {
                    return None;
                };
                let generation = slot.generation;
                let reading = observed_by_key
                    .get(&installed.public_key)
                    .map(|peer| PeerReading {
                        last_handshake: peer.last_handshake,
                        transfer_bytes: Some(peer.rx_bytes.saturating_add(peer.tx_bytes)),
                    });
                installed
                    .due_reclamation(reading, now)
                    .map(|reason| (installed.public_key.clone(), generation, reason))
            })
            .collect()
    }

    /// Applies one reclamation decided by [`Self::reclaimable`], and journals
    /// it. A rollback applies the same rule through [`RestoredSlotCheck`].
    pub(super) async fn reclaim(&self, public_key: &str, generation: u64, reason: ReclaimReason) {
        match self.clear_slot(public_key, generation).await {
            Ok(true) => {
                journal_reclamation(public_key, reason);
                record_expiry(&self.rotations, reason);
            }
            Ok(false) => {}
            Err(_) => {
                tracing::error!(
                    peer = %public_key,
                    %reason,
                    "could not clear a reclaimed PSK slot"
                );
                let mut state = self.transactions.lock().await;
                let slot = state.slot(public_key);
                if slot.generation == generation {
                    if let SlotState::Committed(installed) = &mut slot.state {
                        installed.ceiling.withdrawal_refused |=
                            !matches!(reason, ReclaimReason::Stale { .. });
                    }
                }
            }
        }
    }

    fn restored_slot_check(&self) -> RestoredSlotCheck {
        RestoredSlotCheck {
            transactions: Arc::clone(&self.transactions),
            psk_tx: self.psk_tx.clone(),
            handshake_tx: self.handshake_tx.clone(),
            rotations: self.rotations.clone(),
            admission_epochs: self.admission_epochs.clone(),
        }
    }

    /// [`RestoredSlotCheck::apply`] on this handler's slots.
    #[cfg(test)]
    pub(super) async fn reclaim_restored(&self, public_key: &str, restored_generation: u64) {
        self.restored_slot_check()
            .apply(public_key, restored_generation)
            .await;
    }

    /// The lock a commit needs to raise the floor, `None` when there is none
    /// to raise. A commit takes it before its last checks: the wait for it
    /// must not separate them from the signature.
    pub(super) async fn floor_lock(
        &self,
        public_key: &str,
        mode: ProtectionMode,
    ) -> Result<Option<NetworkConfigLock>, PublicError> {
        // Only a floor to raise writes the file, and waits for its lock. The
        // lock comes first, off the runtime, so that the configuration is not
        // held while it is waited for.
        {
            let network = self.network.read().await;
            let unchanged = network.peers.iter().any(|peer| {
                peer.public_key == public_key
                    && peer
                        .minimum_key_negotiation_mode
                        .is_some_and(|current| current == mode || !mode.satisfies(current))
            });
            if unchanged {
                return Ok(None);
            }
        }
        tokio::task::spawn_blocking(NetworkConfig::lock)
            .await
            .map_err(|error| error.to_string())
            .and_then(|locked| locked.map_err(|error| error.to_string()))
            .map_err(|error| {
                tracing::error!(
                    peer = %public_key,
                    %error,
                    "confirmation failed: the security floor cannot be persisted"
                );
                PublicError::Internal
            })
            .map(Some)
    }

    /// Raises the floor in memory and in `network.toml`, under the lock of
    /// [`Self::floor_lock`].
    ///
    /// The file must still hold the peer under `seen`, the pins of the
    /// commit's trust re-read: a floor proven under one identity is not
    /// written on another. One exception: the running configuration still
    /// holds `seen`, and the file holds both pins, which the registry refuses,
    /// so `seen` stays in force.
    pub(super) async fn raise_security_floor(
        &self,
        file: Option<NetworkConfigLock>,
        public_key: &str,
        mode: ProtectionMode,
        seen: &AdmissionPins,
    ) -> Result<(), PublicError> {
        let Some(file) = file else {
            return Ok(());
        };
        let mut network = self.network.write().await;
        // Asked about the pins of the file. Lock order: the configuration,
        // then the registry. Taken before the floor moves in memory: nothing
        // may suspend, and so be cancelled, between that and the file write.
        let registry = match &self.registry {
            Some(registry) => Some(registry.lock().await),
            None => None,
        };
        let raised = elevate_security_floor(&mut network, public_key, mode).inspect_err(|_| {
            tracing::warn!(
                peer = %public_key,
                "confirmation refused: this peer left the configuration, or no longer negotiates, \
                 before its floor could be raised"
            );
        })?;
        let Some(previous) = raised else {
            return Ok(());
        };

        // The running entry, while it still carries the pins of the re-read.
        let running = network
            .peers
            .iter()
            .find(|peer| peer.public_key == public_key)
            .filter(|peer| {
                seen.are(
                    peer.key_negotiation_certificate_sha256.as_deref(),
                    peer.key_negotiation_pq_certificate_sha256.as_deref(),
                )
            })
            .map(aether::WgPeer::duplicate);
        let negotiating = |tls: Option<&str>, pq: &str| {
            seen.are(tls, Some(pq))
                || tls.is_some()
                    && registry
                        .as_ref()
                        .zip(running)
                        .is_some_and(|(registry, mut published)| {
                            published.key_negotiation_certificate_sha256 = tls.map(str::to_string);
                            published.key_negotiation_pq_certificate_sha256 = Some(pq.to_string());
                            registry_refuses_pins(registry, &published)
                        })
        };

        // The file, not `network`, is edited: while a publication is being
        // applied, the running configuration is older than the file.
        let refusal = match file.raise_peer_floor(public_key, mode, negotiating) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                tracing::warn!(
                    peer = %public_key,
                    "confirmation refused: network.toml no longer holds this negotiating peer"
                );
                PublicError::Rejected
            }
            Err(error) => {
                tracing::error!(
                    peer = %public_key,
                    %error,
                    "confirmation failed: the security floor cannot be persisted"
                );
                PublicError::Internal
            }
        };
        if let Some(peer) = network
            .peers
            .iter_mut()
            .find(|peer| peer.public_key == public_key)
        {
            peer.minimum_key_negotiation_mode = Some(previous);
        }
        Err(refusal)
    }
}

/// What a write outside a candidate's pose does to a slot.
enum SlotWrite {
    /// A `release` or a reclamation.
    Clear,
    /// The rollback of a candidate: the PSK it displaced, or none.
    Restore(Option<SecretString>),
}

/// Writes one PSK to the data plane and waits for its acknowledgement. The
/// caller holds the slot table, whose admission epoch the write names.
async fn write_slot(
    psk_tx: &mpsc::Sender<InstallPskRequest>,
    state: &mut TransactionState,
    public_key: String,
    address: String,
    write: SlotWrite,
) -> Result<(), PublicError> {
    let (psk, restoration) = match write {
        SlotWrite::Clear => (None, false),
        SlotWrite::Restore(psk) => (psk, true),
    };
    let admission_epoch = state.slot(&public_key).admission_epoch;
    let (reply, response) = oneshot::channel();
    psk_tx
        .send(InstallPskRequest {
            public_key,
            admission_epoch,
            address,
            psk,
            restoration,
            reply,
        })
        .await
        .map_err(|_| PublicError::Internal)?;
    response
        .await
        .map_err(|_| PublicError::Internal)?
        .map_err(|_| PublicError::Internal)
}

async fn read_peer(
    handshake_tx: &mpsc::Sender<aether::ObserveHandshakeRequest>,
    public_key: &str,
) -> Result<aether::PeerObservation, PublicError> {
    let (reply, response) = oneshot::channel();
    handshake_tx
        .send(aether::ObserveHandshakeRequest {
            public_key: public_key.to_string(),
            reply,
        })
        .await
        .map_err(|_| PublicError::Internal)?;
    response
        .await
        .map_err(|_| PublicError::Internal)?
        .map_err(|_| PublicError::Internal)
}

/// Records a slot whose PSK the data plane no longer holds.
fn empty_slot(state: &mut TransactionState, public_key: &str, next_generation: u64) {
    let slot = state.slot(public_key);
    slot.state = SlotState::Empty;
    slot.generation = next_generation;
}

fn journal_reclamation(public_key: &str, reason: ReclaimReason) {
    tracing::warn!(
        peer = %public_key,
        %reason,
        "reclaimed a negotiated PSK"
    );
}

/// Only an aged or over-carried PSK is a rotation that did not happen. A
/// silent peer is gone, and counts for nothing here. Called only once the
/// clear took effect: a slot that was not cleared is not an expiry.
fn record_expiry(rotations: &RotationLog, reason: ReclaimReason) {
    if matches!(
        reason,
        ReclaimReason::Lifetime | ReclaimReason::Bytes { .. } | ReclaimReason::Owed
    ) {
        rotations.record(RotationEvent::Expired, std::time::Instant::now());
    }
}

/// Applies at once what a restored slot already owes (AUD-08 D-16).
///
/// A rollback puts a `committed` PSK back, and its expiry or reclamation may
/// have come due while the slot was `preparing`. §11.1 priority 3 requires
/// them to apply immediately after the rollback, not at the next reclaimer
/// poll. It owns its handles so that it runs in the task that wrote the
/// restore, which outlives a cancelled caller (D-72).
struct RestoredSlotCheck {
    transactions: Arc<Mutex<TransactionState>>,
    psk_tx: mpsc::Sender<InstallPskRequest>,
    handshake_tx: mpsc::Sender<aether::ObserveHandshakeRequest>,
    rotations: RotationLog,
    admission_epochs: helios_api::AdmissionEpochs,
}

impl RestoredSlotCheck {
    /// Only a `committed` slot still at `restored_generation` is considered.
    ///
    /// The clear does not settle admission: the write names the slot's epoch,
    /// so the data plane refuses it for a peer removed or readmitted since,
    /// and the revocation sweep owns that slot.
    async fn apply(self, public_key: &str, restored_generation: u64) {
        let reading = match read_peer(&self.handshake_tx, public_key).await {
            Ok(observation) => Some(PeerReading {
                last_handshake: observation.last_handshake,
                transfer_bytes: observation.transfer_bytes,
            }),
            // Lifetime does not need a reading; the other rules wait for the poll.
            Err(_) => None,
        };
        let mut state = self.transactions.lock().await;
        let slot = state.slot(public_key);
        // The reading was taken before the lock. A negotiation that committed
        // since the restore holds a newer generation, and the reading
        // describes the state that restore put back, not this one.
        if slot.generation != restored_generation {
            return;
        }
        let SlotState::Committed(installed) = &mut slot.state else {
            return;
        };
        let Some(reason) = installed.due_reclamation(reading, Clocks::read()) else {
            return;
        };
        let address = installed.address.clone();
        let admission_epoch = slot.admission_epoch;
        let Some(next_generation) = restored_generation.checked_add(1) else {
            tracing::error!(
                peer = %public_key,
                "peer slot clear refused: peer generation is exhausted"
            );
            return;
        };
        // Decision, write and record under one lock. Unlike `clear_slot`,
        // admission is not settled here: the write names the slot's epoch, the
        // data plane refuses it once that admission is retired, and the
        // revocation sweep takes the slot.
        if write_slot(
            &self.psk_tx,
            &mut state,
            public_key.to_string(),
            address,
            SlotWrite::Clear,
        )
        .await
        .is_err()
        {
            if let SlotState::Committed(installed) = &mut state.slot(public_key).state {
                installed.ceiling.withdrawal_refused |=
                    !matches!(reason, ReclaimReason::Stale { .. });
            }
            if self.admission_epochs.current(public_key) != admission_epoch {
                tracing::info!(
                    peer = %public_key,
                    "PSK clear refused: the peer's admission was retired; \
                     the revocation sweep takes the slot"
                );
            } else {
                tracing::error!(
                    peer = %public_key,
                    %reason,
                    "could not clear a reclaimed PSK slot"
                );
            }
            return;
        }
        empty_slot(&mut state, public_key, next_generation);
        journal_reclamation(public_key, reason);
        record_expiry(&self.rotations, reason);
    }
}
