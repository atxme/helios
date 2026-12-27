//! Random sequences of operations on one peer's PSK slot, checked after every step.
//!
//! A seed fixes a floor, a trace of [`Op`]s and the gateway they run against.
//! Operations may be refused, and a refusal is only recorded: the interpreter
//! never panics on an `Err` the product produced. What fails the test is a
//! breached invariant, and the failure names the seed, the step and every
//! operation played so far.

use super::super::*;
use super::fixtures::*;
use super::generation_limits::NetworkConfigEnvironment;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seeds run when `HELIOS_SEQUENCE_SEEDS` is unset. Committed PSKs are rare
/// (the next preparation or removal ends them), so release and reclamation
/// need this many seeds to appear often enough to be checked.
const DEFAULT_SEEDS: u64 = 64;
/// Operations per seed when `HELIOS_SEQUENCE_STEPS` is unset.
const DEFAULT_STEPS: usize = 24;
/// The default run must commit at least this many `static_psk` negotiations
/// (about half of the fourteen measured at 64 seeds).
const MIN_STATIC_COMMITS: u64 = 7;
/// The default run must complete at least this many effective rollbacks
/// (about half of the thirty measured at 64 seeds).
const MIN_EFFECTIVE_ROLLBACKS: u64 = 15;
/// The default run must release at least this many committed PSKs in-tunnel
/// (about half of the twelve measured at 64 seeds).
const MIN_EFFECTIVE_RELEASES: u64 = 6;
/// The default run must clear at least this many committed PSKs by reclamation
/// (about half of the seven measured at 64 seeds).
const MIN_RECLAIM_CLEARS: u64 = 3;
/// The default run must decide at least this many reclamations for a silent
/// peer, so that the model keeps reaching the handshake rule.
const MIN_STALE_HANDSHAKE_DECISIONS: u64 = 3;
/// The default run must apply at least this many stale reclamation decisions
/// that the generation guard turns into no-ops (one of the three measured).
const MIN_STALE_RECLAIM_NOOPS: u64 = 1;
/// The default run must refuse at least this many releases that name a
/// committed PSK displaced by a preparation in flight (about half of the five
/// measured at 64 seeds).
const MIN_DISPLACED_RELEASE_REFUSALS: u64 = 2;
/// The default run must release at least this many PSKs while the slot is
/// `ConfiguredStatic`, which must be refused (about half of the eighteen
/// measured at 64 seeds).
const MIN_CONFIGURED_RELEASES: u64 = 9;
/// The default run must revoke at least this many peers (about half of the
/// thirty-nine measured at 64 seeds).
const MIN_REVOCATIONS: u64 = 19;
/// The default run must refuse at least this many replays (about half of the
/// thirty-five measured at 64 seeds).
const MIN_REFUSED_REPLAYS: u64 = 17;
/// The default run must leave the slot and the reserving connection's `active`
/// record untouched by at least this many refused replays (about half of the
/// nine measured at 64 seeds).
const MIN_REPLAY_ROLLBACKS_LEFT_RESERVATION: u64 = 4;
/// The default run must enter the fail-closed state for at least this many peers
/// (about half of the eight measured at 64 seeds).
const MIN_FAIL_CLOSED_PEERS: u64 = 4;
/// The default run must interrupt at least this many preparations before their
/// candidate write (about half of the eleven measured at 64 seeds).
const MIN_INTERRUPTED_BEFORE_WRITE: u64 = 5;
/// The default run must interrupt at least this many preparations after their
/// candidate write (about half of the fourteen measured at 64 seeds).
const MIN_INTERRUPTED_AFTER_WRITE: u64 = 7;
/// The default run must fail at least this many data-plane writes (about half
/// of the twenty measured at 64 seeds).
const MIN_FAILED_WRITES: u64 = 10;
/// How far the model pins the product's real-clock rest. Long enough that
/// only the model decides when it ends, never the wall clock.
const PINNED_REST: std::time::Duration = std::time::Duration::from_secs(3600);
/// The challenge of the second connection. Distinct from [`TEST_CHALLENGE`],
/// so a rollback or confirmation from one connection cannot pass for the other.
const SECOND_CHALLENGE: [u8; SERVER_CHALLENGE_LEN] = [9; SERVER_CHALLENGE_LEN];

/// Event counts of a run, keyed by what happened.
type Counters = BTreeMap<String, u64>;

/// splitmix64: every seed, zero included, starts a full-period stream.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "an empty range cannot be drawn from");
        self.next_u64() % n
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Connection {
    A,
    B,
}

impl Connection {
    fn challenge(self) -> [u8; SERVER_CHALLENGE_LEN] {
        match self {
            Self::A => TEST_CHALLENGE,
            Self::B => SECOND_CHALLENGE,
        }
    }
}

/// Which transaction identifier an operation names.
///
/// A preparation's `Last` and `Previous` resolve against every identifier
/// named so far, so a replay of an old identifier is part of the sequence.
/// A confirmation's, rollback's or release's resolve against the accepted
/// preparations, and `Fresh` names an identifier nobody prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxChoice {
    Fresh,
    Last,
    Previous,
    /// The most recent `ml_kem` commit: a release of it while a later
    /// preparation is in flight is the crossing the displaced-release count reads.
    Committed,
    /// The most recent `static_psk` commit: a release of it names the peer's
    /// configured PSK, which the product must not clear (invariant 4).
    LastStatic,
}

/// The floor a readmitted peer comes back with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadmitFloor {
    /// The product path: admission writes a new record, and admission only
    /// accepts the `ml_kem` floor (`admission.rs:172-173`, `:270`).
    Enrolled,
    /// An operator re-adds the record by hand with the floor it had. Rare:
    /// admission never writes it, but `network.toml` may carry it.
    HandEdited,
}

#[derive(Debug, Clone)]
enum Op {
    Prepare {
        connection: Connection,
        mode: ProtectionMode,
        transaction: TxChoice,
    },
    /// The client's WireGuard handshake, as the data plane reports it.
    Handshake,
    /// `owned` sends the settle from the connection that reserved the
    /// in-flight preparation, when there is one; otherwise `connection` stands.
    Confirm {
        transaction: TxChoice,
        connection: Connection,
        owned: bool,
    },
    Rollback {
        transaction: TxChoice,
        connection: Connection,
        owned: bool,
    },
    /// The rest a rolled-back candidate armed has elapsed. Drawn like any
    /// other operation, so the sequence decides when a peer may pose again.
    Rest,
    /// A recipe, not a new kind of step: a preparation (`Fresh`), an observed
    /// handshake, then a confirmation of that preparation from the same
    /// connection. Each of the three goes through the same oracle path as the
    /// standalone operation, so a committed slot exists on purpose.
    Commit {
        mode: ProtectionMode,
        connection: Connection,
    },
    /// The client's signed `release` of a committed PSK, sent in the tunnel
    /// (`release_in_tunnel`). `Last` names the newest accepted preparation,
    /// `Previous` one replaced by a later one, `Fresh` one nobody prepared.
    Release { transaction: TxChoice },
    /// The first half of a reclaimer pass (`server.rs`): the committed PSK
    /// ages by `age_secs` on the monotonic clock, then the revocation sweep,
    /// then `reclaimable` on a snapshot whose peer last handshook
    /// `handshake_age_secs` ago. Its decisions wait, with their generations,
    /// for a `ReclaimApply`.
    ReclaimDecide {
        age_secs: u64,
        handshake_age_secs: u64,
        /// Whether the decisions wait for a `ReclaimApply`. Otherwise they are
        /// applied at once, as the product's reclaimer does in one pass.
        defer: bool,
    },
    /// The second half: `clear_slot` on every decision still waiting, each
    /// with the generation it was taken at. The slot may have moved on since.
    ReclaimApply,
    /// The operator removes the peer from admission. The revocation sweep
    /// that follows is part of the operation.
    RemovePeer,
    /// The operator admits the removed key again.
    Readmit { floor: ReadmitFloor },
    /// A preparation under the identifier of the last one the product recorded
    /// as seen, sent from the connection that does not hold the reservation,
    /// followed by that connection's rollback guard (`a_refused_replay_cannot_roll_back_the_reservation_it_replayed`).
    Replay { mode: ProtectionMode },
    /// A preparation whose connection is dropped while its candidate write is
    /// gated, then the guard's rollback. `before` gates the write before it
    /// takes effect, otherwise after. `write_number` counts the writes the
    /// step makes; a preparation makes one, so the generator always draws 1.
    InterruptPrepare {
        connection: Connection,
        mode: ProtectionMode,
        before: bool,
        write_number: usize,
    },
    /// Every data-plane write from here on is acknowledged as a failure
    /// (`true`), or writes succeed again (`false`).
    FailWrites(bool),
    /// Every handshake observation from here on fails (`true`), or succeeds
    /// again (`false`).
    FailObservations(bool),
}

/// Draws a preparation's identifier: mostly fresh, sometimes a replay.
fn prepare_choice(rng: &mut Rng) -> TxChoice {
    match rng.below(20) {
        0..=11 => TxChoice::Fresh,
        12..=16 => TxChoice::Last,
        _ => TxChoice::Previous,
    }
}

/// Draws a confirmation's, rollback's or release's identifier: mostly the
/// accepted preparation it is meant for, sometimes an unknown one.
fn settle_choice(rng: &mut Rng) -> TxChoice {
    match rng.below(10) {
        0..=1 => TxChoice::Fresh,
        2..=7 => TxChoice::Last,
        _ => TxChoice::Previous,
    }
}

/// Seconds a committed PSK is aged by: a short gap, the stale threshold, or
/// the whole lifetime, so that reclamation sees each reason.
fn age_secs(rng: &mut Rng) -> u64 {
    match rng.below(3) {
        0 => rng.below(120),
        1 => helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS,
        _ => MAX_PSK_LIFETIME.as_secs(),
    }
}

/// Seconds since the peer's last handshake in a reclaimer snapshot: recent,
/// at the stale threshold, or far past it.
fn handshake_age_secs(rng: &mut Rng) -> u64 {
    match rng.below(3) {
        0 => rng.below(60),
        1 => helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS,
        _ => helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS * 16,
    }
}

/// The mode of a preparation: one draw, half each.
fn mode_choice(rng: &mut Rng) -> ProtectionMode {
    if rng.below(2) == 0 {
        ProtectionMode::StaticPsk
    } else {
        ProtectionMode::MlKem
    }
}

/// Draws `steps` operations out of 100: 14 % prepare, 8 % handshake, 8 %
/// confirm, 8 % commit (recipe), 8 % rollback, 2 % rest, 8 % release (half
/// of them naming the last commit), 10 % reclaim decision, 10 % reclaim apply,
/// 3 % remove, 7 % readmit, 3 % replay, 5 % interrupted preparation, 4 %
/// write-failure switch, 2 % observation-failure switch. Settles are
/// owner-biased 80 %; readmission is hand-edited 5 % of the time; a failure
/// switch is turned on or off by an even draw.
fn generate(rng: &mut Rng, steps: usize) -> Vec<Op> {
    let mut ops = Vec::with_capacity(steps);
    for _ in 0..steps {
        let connection = if rng.below(2) == 0 {
            Connection::A
        } else {
            Connection::B
        };
        let owned = rng.below(10) < 8;
        let op = match rng.below(100) {
            0..=13 => Op::Prepare {
                connection,
                mode: mode_choice(rng),
                transaction: prepare_choice(rng),
            },
            14..=21 => Op::Handshake,
            22..=29 => Op::Confirm {
                transaction: settle_choice(rng),
                connection,
                owned,
            },
            30..=37 => Op::Commit {
                mode: mode_choice(rng),
                connection,
            },
            38..=45 => Op::Rollback {
                transaction: settle_choice(rng),
                connection,
                owned,
            },
            46..=47 => Op::Rest,
            48..=55 => Op::Release {
                transaction: match rng.below(4) {
                    0 | 1 => TxChoice::Committed,
                    2 => TxChoice::LastStatic,
                    _ => settle_choice(rng),
                },
            },
            56..=65 => Op::ReclaimDecide {
                age_secs: age_secs(rng),
                handshake_age_secs: handshake_age_secs(rng),
                defer: rng.below(3) == 0,
            },
            66..=75 => Op::ReclaimApply,
            76..=78 => Op::RemovePeer,
            79..=85 => Op::Readmit {
                floor: if rng.below(20) == 0 {
                    ReadmitFloor::HandEdited
                } else {
                    ReadmitFloor::Enrolled
                },
            },
            86..=88 => Op::Replay {
                mode: mode_choice(rng),
            },
            89..=93 => Op::InterruptPrepare {
                connection,
                mode: mode_choice(rng),
                before: rng.below(2) == 0,
                write_number: 1,
            },
            94..=97 => Op::FailWrites(rng.below(2) == 0),
            _ => Op::FailObservations(rng.below(2) == 0),
        };
        ops.push(op);
    }
    ops
}

/// What the harness knows about the sequence, built from the outcomes it
/// observed and never read back from the slot it is checking.
struct Tracker {
    /// The floor as the model knows it: the first committed `ml_kem` raises it
    /// to `ml_kem` for good (`elevate_security_floor`, `transaction.rs:403`).
    floor: ProtectionMode,
    minted: u64,
    /// Identifiers the preparations named, in order, refused ones included.
    named: Vec<[u8; 16]>,
    /// Identifiers of the preparations that were accepted, in order.
    accepted: Vec<[u8; 16]>,
    /// Identifiers the product records as seen: those whose preparation reached
    /// the reservation, accepted or refused after it. It records them inside
    /// the locked reservation (`protocol.rs:298`), so an identifier refused
    /// before it (floor, removal, rest, a transaction in flight) is not a
    /// replay and may be prepared later.
    reserved: Vec<[u8; 16]>,
    /// Per identifier that reached the reservation: the slot as the reservation
    /// found it, settled (a readmitted peer's `Revoked` reads `Empty`). An
    /// effective rollback must restore exactly this state, not only its PSK.
    pre_reservation: HashMap<[u8; 16], Seen>,
    /// Whether a preparation was accepted during the step being played.
    prepared_this_step: bool,
    /// Identifiers of the `ml_kem` preparations that were committed.
    committed: HashSet<[u8; 16]>,
    /// The same identifiers in commit order; the last one is `TxChoice::Committed`.
    committed_log: Vec<[u8; 16]>,
    /// Identifiers of the `static_psk` preparations that were committed, in order.
    static_committed_log: Vec<[u8; 16]>,
    /// Per successful preparation: its mode and the PSK it left on the data
    /// plane, which is the last write after the pose was acknowledged.
    candidates: HashMap<[u8; 16], (ProtectionMode, Option<String>)>,
    /// Per successful preparation: the PSK the data plane held before the pose.
    displaced: HashMap<[u8; 16], Option<String>>,
    /// Per successful preparation: whether a committed PSK was in the slot
    /// when it started.
    prior_committed: HashMap<[u8; 16], bool>,
    /// The identifier of the successful preparation that is not yet resolved.
    in_flight: Option<[u8; 16]>,
    /// The connection that reserved the in-flight preparation.
    in_flight_connection: Option<Connection>,
    /// The identifier of the last preparation the product accepted on its
    /// ordinary path (not interrupted, not refused). Its `active` record must
    /// exist until its owner settles it (invariant 6).
    accepted_in_flight: Option<[u8; 16]>,
    /// Whether the model says the rest of a rolled-back candidate is armed.
    /// Set by an effective rollback, cleared by `Op::Rest` and by an accepted
    /// preparation, which is the only thing that lifts it in the product.
    resting: bool,
    /// Whether the model says the peer is out of admission: from `RemovePeer`
    /// until `Readmit`.
    revoked: bool,
    /// Whether the static PSK baseline the product keeps for the peer is gone.
    /// The revocation drops it (`static_psks.remove`, `transaction.rs:530`) and
    /// nothing restores it, so a static preparation then fails after its
    /// reservation (`aether-key-negotiation/src/server.rs:91`).
    baseline_lost: bool,
    /// The data plane's write count from which no `Some` PSK may be written
    /// while the slot is `Revoked`: set at removal, and again at readmission
    /// once the re-created peer's clearing write is logged.
    quiet_since: usize,
    /// The record `RemovePeer` took out of `network.peers`, which `Readmit`
    /// puts back.
    removed: Option<aether::WgPeer>,
    /// Whether the peer was readmitted at least once in this sequence.
    readmitted: bool,
    /// Reclaimer decisions taken and not yet applied, with the generation each
    /// was taken at.
    pending_reclaims: Vec<(String, u64, ReclaimReason)>,
    /// The handshake a silent peer reports, fixed at its first use.
    silent_report: Option<Option<SystemTime>>,
    /// What the data plane must hold while the slot is `Empty`: the configured
    /// PSK, or nothing once a clear (`clear_slot`, `release_owned_slot`) or a
    /// readmission has taken the PSK away.
    empty_value: Option<String>,
    /// The peer's configured floor at the last step it was admitted.
    observed_floor: Option<ProtectionMode>,
    /// Whether the harness has switched data-plane writes to failing, the
    /// switch `Op::FailWrites` sets. Mirrors the plane, which the harness
    /// does not read back.
    writes_failing: bool,
    /// Whether the harness has switched handshake observations to failing.
    observations_failing: bool,
    /// Per data-plane write, in order: whether it was acknowledged. A write
    /// the plane logged while `writes_failing` was set was refused, and the
    /// product must not treat it as having taken effect (`sync_writes`).
    write_acked: Vec<bool>,
    /// Per preparation that posed a candidate: whether the candidate's own write
    /// was acknowledged. Only an acknowledged candidate is what the data plane holds.
    candidate_acked: HashMap<[u8; 16], bool>,
    /// The peer is fail-closed: a rollback of the in-flight candidate could not
    /// restore the data plane, so the slot stays `Preparing` and the reservation
    /// stays held (`abandon`, `transaction.rs`). Set by `enter_fail_closed`,
    /// cleared once the slot leaves `Preparing`.
    fail_closed: bool,
    /// Breaches found by operations, reported by the next invariant check.
    breaches: Vec<String>,
    /// Index of the trace entry being played, which [`Harness::note`] prefixes to
    /// every outcome line.
    step: usize,
    /// One line per event, each prefixed with the index of the trace entry it
    /// belongs to. An entry may add several lines, or none.
    outcomes: Vec<String>,
    counters: Counters,
}

impl Tracker {
    fn new(floor: ProtectionMode, configured: &str) -> Self {
        Self {
            floor,
            minted: 0,
            named: Vec::new(),
            accepted: Vec::new(),
            reserved: Vec::new(),
            pre_reservation: HashMap::new(),
            prepared_this_step: false,
            committed: HashSet::new(),
            committed_log: Vec::new(),
            static_committed_log: Vec::new(),
            candidates: HashMap::new(),
            displaced: HashMap::new(),
            prior_committed: HashMap::new(),
            in_flight: None,
            in_flight_connection: None,
            accepted_in_flight: None,
            resting: false,
            revoked: false,
            baseline_lost: false,
            quiet_since: 0,
            removed: None,
            readmitted: false,
            pending_reclaims: Vec::new(),
            silent_report: None,
            empty_value: Some(configured.to_string()),
            observed_floor: None,
            writes_failing: false,
            observations_failing: false,
            write_acked: Vec::new(),
            candidate_acked: HashMap::new(),
            fail_closed: false,
            breaches: Vec::new(),
            step: 0,
            outcomes: Vec::new(),
            counters: Counters::new(),
        }
    }
}

/// The slot as the handler records it, reduced to what the invariants read.
#[derive(Debug, Clone, PartialEq)]
enum Seen {
    Empty,
    ConfiguredStatic,
    Committed([u8; 16]),
    Preparing {
        transaction: [u8; 16],
        challenge: [u8; SERVER_CHALLENGE_LEN],
        install_attempted: bool,
        previous: Option<String>,
    },
    /// The peer left admission: no PSK may be written to the data plane from
    /// then on (invariant 5, checked in `check_invariants`).
    Revoked,
}

struct Harness {
    /// Shared so an interrupted preparation can run in its own task.
    handler: Arc<GatewayHandler>,
    plane: TestDataPlane,
    fixture: PqFixture,
    static_psk: String,
    tracker: Tracker,
}

fn mode_key(mode: ProtectionMode) -> &'static str {
    match mode {
        ProtectionMode::StaticPsk => "static_psk",
        ProtectionMode::MlKem => "ml_kem",
    }
}

impl Harness {
    /// Writes `network.toml` as the API or the CLI does before the daemon
    /// applies a change: a commit raises the floor in the file (§11.2 step 4).
    async fn write_network_file(&self) {
        self.handler
            .network
            .read()
            .await
            .save_for_development()
            .expect("write the sequence's network.toml");
    }

    fn mint(&mut self) -> [u8; 16] {
        self.tracker.minted += 1;
        let mut identifier = [0xC0; 16];
        identifier[..8].copy_from_slice(&self.tracker.minted.to_be_bytes());
        identifier
    }

    /// Resolves a choice against the named identifiers, or against the
    /// accepted preparations only, which is what a confirmation or a rollback
    /// of a real transaction needs.
    fn resolve(&mut self, choice: TxChoice, accepted_only: bool) -> [u8; 16] {
        let pool = if accepted_only {
            &self.tracker.accepted
        } else {
            &self.tracker.named
        };
        let resolved = match choice {
            TxChoice::Fresh => None,
            TxChoice::Last => pool.last().copied(),
            TxChoice::Previous => pool.len().checked_sub(2).map(|index| pool[index]),
            TxChoice::Committed => self.tracker.committed_log.last().copied(),
            TxChoice::LastStatic => self.tracker.static_committed_log.last().copied(),
        };
        resolved.unwrap_or_else(|| self.mint())
    }

    /// The connection a settle uses: the in-flight owner's when asked for it.
    fn settle_connection(&self, connection: Connection, owned: bool) -> Connection {
        match (owned, self.tracker.in_flight_connection) {
            (true, Some(owner)) => owner,
            _ => connection,
        }
    }

    fn count(&mut self, key: impl Into<String>) {
        *self.tracker.counters.entry(key.into()).or_insert(0) += 1;
    }

    /// Records one outcome line for the trace entry being played.
    fn note(&mut self, line: String) {
        let step = self.tracker.step;
        self.tracker.outcomes.push(format!("step {step}: {line}"));
    }

    /// The challenge of the `active` record of `identifier`, if the table holds one.
    async fn active_challenge(&self, identifier: &[u8; 16]) -> Option<[u8; SERVER_CHALLENGE_LEN]> {
        let state = self.handler.transactions.lock().await;
        state
            .active
            .get(identifier)
            .map(|record| record.server_challenge)
    }

    /// Tags every write the data plane logged since the last call with whether
    /// it was acknowledged. The failure switch changes only in `Op::FailWrites`,
    /// which writes nothing, so each write takes the switch in force when it
    /// was logged.
    ///
    /// The test plane's missing-peer branch logs a write and refuses it whatever
    /// the failure switch says. No unmutated operation reaches it: the revocation
    /// sweep writes nothing for a peer the network no longer admits, and a
    /// preparation for such a peer is refused before its write. The branch exists
    /// so that a mutation writing to an unadmitted peer is logged, and invariant 5
    /// (which reads raw writes) reports it. The switch's tag on those writes cannot
    /// change a check: readmission logs an acknowledged `None` write that resets the
    /// effective PSK, and nothing acknowledged is read while the peer is revoked.
    async fn sync_writes(&mut self) {
        let logged = self.plane.writes().await.len();
        while self.tracker.write_acked.len() < logged {
            let acknowledged = !self.tracker.writes_failing;
            self.tracker.write_acked.push(acknowledged);
            if !acknowledged {
                self.count("write.failed");
            }
        }
    }

    /// The writes the data plane acknowledged, in order. A refused write is
    /// logged too (`TestDataPlane::writes`), but it did not take effect.
    async fn acknowledged_writes(&mut self) -> Vec<Option<String>> {
        self.sync_writes().await;
        let writes = self.plane.writes().await;
        writes
            .into_iter()
            .zip(self.tracker.write_acked.iter())
            .filter_map(|(write, acknowledged)| acknowledged.then_some(write))
            .collect()
    }

    /// The PSK the data plane carries: the last acknowledged write, or the
    /// configured static PSK before any acknowledged write.
    async fn effective(&mut self) -> Option<String> {
        match self.acknowledged_writes().await.pop() {
            Some(last) => last,
            None => Some(self.static_psk.clone()),
        }
    }

    /// The value the logged write at `index` carried, refused or not.
    async fn written_at(&self, index: usize) -> Option<String> {
        self.plane.writes().await.get(index).cloned().flatten()
    }

    /// Whether the logged write at `index` was acknowledged.
    async fn write_acknowledged(&mut self, index: usize) -> bool {
        self.sync_writes().await;
        self.tracker
            .write_acked
            .get(index)
            .copied()
            .unwrap_or(false)
    }

    /// The slot as a reservation would find it: the product settles a readmitted
    /// peer's `Revoked` slot to `Empty` at its next slot operation (`settle_admission`).
    fn settled(&self, seen: &Seen) -> Seen {
        if *seen == Seen::Revoked && !self.tracker.revoked {
            Seen::Empty
        } else {
            seen.clone()
        }
    }

    /// The PSK values the slot names in `seen`: what a `Some` write may carry
    /// while the slot is in that state.
    fn named_psks(&self, seen: &Seen) -> Vec<Option<String>> {
        match seen {
            Seen::Empty => vec![self.tracker.empty_value.clone()],
            Seen::ConfiguredStatic => vec![Some(self.static_psk.clone())],
            Seen::Committed(transaction) => self
                .tracker
                .candidates
                .get(transaction)
                .map(|(_, candidate)| candidate.clone())
                .into_iter()
                .collect(),
            Seen::Preparing {
                transaction,
                install_attempted,
                previous,
                ..
            } => {
                let mut named = vec![previous.clone()];
                if *install_attempted {
                    named.extend(
                        self.tracker
                            .candidates
                            .get(transaction)
                            .map(|(_, candidate)| candidate.clone()),
                    );
                }
                named
            }
            Seen::Revoked => Vec::new(),
        }
    }

    /// The slot is fail-closed: a rollback could not restore the data plane.
    ///
    /// The product's own statement is the ordering section of the `abandon`
    /// doc: the slot stays `preparing`, the peer stays reserved, and the peer
    /// stays fail-closed until its owner confirms or rolls back, or an operator
    /// acts. The code is the failed-write log in `abandon`: the table record
    /// runs only once the write is acknowledged, so a refused
    /// write leaves the slot `Preparing` under the same transaction with its
    /// `install_attempted` and displaced PSK, and `state.peers` still reserved
    /// (`protocol.rs:210-216` then refuses other preparations for the peer).
    /// Counted once per entry.
    fn enter_fail_closed(&mut self) {
        if !self.tracker.fail_closed {
            self.tracker.fail_closed = true;
            self.count("fail_closed.peer");
        }
    }

    async fn seen(&self) -> Seen {
        let mut state = self.handler.transactions.lock().await;
        match &state.slot(CLIENT_KEY).state {
            SlotState::Empty => Seen::Empty,
            SlotState::ConfiguredStatic => Seen::ConfiguredStatic,
            SlotState::Committed(installed) => Seen::Committed(installed.transaction_id),
            SlotState::Preparing {
                transaction_id,
                server_challenge,
                install_attempted,
                previous_psk,
                ..
            } => Seen::Preparing {
                transaction: *transaction_id,
                challenge: *server_challenge,
                install_attempted: *install_attempted,
                previous: previous_psk.as_ref().map(|psk| psk.expose().to_string()),
            },
            SlotState::Revoked => Seen::Revoked,
        }
    }

    /// The slot's generation, as the product counts it.
    async fn generation(&self) -> u64 {
        let mut state = self.handler.transactions.lock().await;
        state.slot(CLIENT_KEY).generation
    }

    /// Live transactions of the table, and whether the peer is reserved.
    async fn table(&self) -> (usize, bool) {
        let state = self.handler.transactions.lock().await;
        (state.active.len(), state.peers.contains(CLIENT_KEY))
    }

    /// Whether the product holds a rest for the peer (`resting_until`).
    async fn rest_armed(&self) -> bool {
        let mut state = self.handler.transactions.lock().await;
        state.slot(CLIENT_KEY).resting_until.is_some()
    }

    /// Lifts the rest, as the elapsed clock would.
    async fn clear_rest(&self) {
        let mut state = self.handler.transactions.lock().await;
        state.slot(CLIENT_KEY).resting_until = None;
    }

    /// Replaces the real-clock rest an effective rollback armed by one that
    /// outlasts every sequence, so the model alone decides when it ends.
    async fn pin_rest(&self) {
        let mut state = self.handler.transactions.lock().await;
        state.slot(CLIENT_KEY).resting_until = Some(std::time::Instant::now() + PINNED_REST);
    }

    fn breach(&mut self, message: String) {
        self.tracker.breaches.push(message);
    }

    /// The peer's configured floor, as the network holds it now.
    async fn configured_floor(&self) -> Option<ProtectionMode> {
        let network = self.handler.network.read().await;
        network
            .peers
            .iter()
            .find(|peer| peer.public_key == CLIENT_KEY)
            .and_then(|peer| peer.minimum_key_negotiation_mode)
    }

    /// Plays one trace entry. A recipe is played as its three steps, each
    /// checked on its own.
    async fn apply(&mut self, op: &Op) {
        match op {
            Op::Commit { mode, connection } => {
                self.count("commit.recipe");
                self.step(&Op::Prepare {
                    connection: *connection,
                    mode: *mode,
                    transaction: TxChoice::Fresh,
                })
                .await;
                self.step(&Op::Handshake).await;
                self.step(&Op::Confirm {
                    transaction: TxChoice::Last,
                    connection: *connection,
                    owned: true,
                })
                .await;
                // A static commit leaves the slot `ConfiguredStatic`: the client's
                // release of that PSK is the crossing invariant 4 is about, so the
                // recipe plays it straight away.
                if *mode == ProtectionMode::StaticPsk {
                    self.step(&Op::Release {
                        transaction: TxChoice::LastStatic,
                    })
                    .await;
                }
            }
            _ => self.step(op).await,
        }
    }

    /// Plays one operation, then checks three things about it:
    ///
    /// - invariant 4: a configured PSK slot only leaves `ConfiguredStatic`
    ///   through an accepted preparation (which poses over it) or a revocation.
    ///   A refused or rolled-back preparation must leave it as it was, which
    ///   the rollback state check (invariant 3) enforces; a fail-closed peer is
    ///   the model's own exception;
    /// - fail-closed: while the peer is fail-closed, only its own confirmation
    ///   or rollback, or the operator's removal and readmission, may move the
    ///   slot (`abandon` keeps the reservation until its owner confirms or rolls
    ///   back, or an operator acts);
    /// - no `Some` write of a PSK the slot does not name, before or after the
    ///   operation. The first write of a preparation is its candidate, which
    ///   the preparation names while it runs.
    async fn step(&mut self, op: &Op) {
        let before = self.seen().await;
        let fail_closed_before = self.tracker.fail_closed;
        let writes_before = self.plane.writes().await.len();
        self.tracker.prepared_this_step = false;
        self.apply_op(op).await;
        self.sync_writes().await;
        if before == Seen::ConfiguredStatic
            && !matches!(op, Op::RemovePeer)
            && !self.tracker.prepared_this_step
            && !self.tracker.fail_closed
        {
            let after = self.seen().await;
            if after != Seen::ConfiguredStatic {
                self.breach(format!(
                    "invariant 4: the configured PSK slot became {after:?} after {op:?}"
                ));
            }
        }
        let after = self.seen().await;
        if fail_closed_before
            && !matches!(
                op,
                Op::Confirm { .. } | Op::Rollback { .. } | Op::RemovePeer | Op::Readmit { .. }
            )
            && after != before
        {
            self.breach(format!(
                "fail-closed: the peer stays fail-closed until its owner confirms or rolls back, \
                 or an operator acts, yet {op:?} moved its slot from {before:?} to {after:?}"
            ));
        }
        let mut allowed = self.named_psks(&before);
        allowed.extend(self.named_psks(&after));
        let preparing = matches!(
            op,
            Op::Prepare { .. } | Op::Replay { .. } | Op::InterruptPrepare { .. }
        );
        let written = self.plane.writes().await;
        for (index, write) in written.iter().enumerate().skip(writes_before) {
            // A preparation's first write is its candidate, named by that preparation.
            if preparing && index == writes_before {
                continue;
            }
            if write.is_some() && !allowed.contains(write) {
                self.breach(format!(
                    "data plane: {write:?} was written after {op:?}, which the slot does not \
                     name (slot {before:?} -> {after:?}, names {allowed:?})"
                ));
            }
        }
    }

    async fn apply_op(&mut self, op: &Op) {
        match op {
            Op::Prepare {
                connection,
                mode,
                transaction,
            } => self.prepare(*connection, *mode, *transaction).await,
            Op::Replay { mode } => self.replay(*mode).await,
            Op::InterruptPrepare {
                connection,
                mode,
                before,
                write_number,
            } => {
                self.interrupt_prepare(*connection, *mode, *before, *write_number)
                    .await
            }
            Op::FailWrites(failing) => {
                if *failing {
                    self.plane.start_failing().await;
                } else {
                    self.plane.stop_failing().await;
                }
                self.tracker.writes_failing = *failing;
                self.count(if *failing {
                    "failure.writes.start"
                } else {
                    "failure.writes.stop"
                });
                self.note(format!("data-plane writes failing: {failing}"));
            }
            Op::FailObservations(failing) => {
                if *failing {
                    self.plane.fail_observations().await;
                } else {
                    self.plane.restore_observations().await;
                }
                self.tracker.observations_failing = *failing;
                self.count(if *failing {
                    "failure.observations.start"
                } else {
                    "failure.observations.stop"
                });
                self.note(format!("handshake observations failing: {failing}"));
            }
            Op::Handshake => {
                self.plane.handshake_happens().await;
                self.note("handshake observed".into());
            }
            Op::Confirm {
                transaction,
                connection,
                owned,
            } => self.confirm(*transaction, *connection, *owned).await,
            Op::Rollback {
                transaction,
                connection,
                owned,
            } => self.rollback(*transaction, *connection, *owned).await,
            Op::Rest => {
                self.clear_rest().await;
                self.tracker.resting = false;
                self.count("rest.elapsed");
                self.note("the rest elapsed".into());
            }
            Op::Commit { .. } => {
                unreachable!("a commit recipe is expanded by `apply` before it reaches `apply_op`")
            }
            Op::Release { transaction } => self.release(*transaction).await,
            Op::ReclaimDecide {
                age_secs,
                handshake_age_secs,
                defer,
            } => {
                self.reclaim_decide(*age_secs, *handshake_age_secs, *defer)
                    .await
            }
            Op::ReclaimApply => self.reclaim_apply().await,
            Op::RemovePeer => self.remove_peer().await,
            Op::Readmit { floor } => self.readmit(*floor).await,
        }
    }

    /// Whether `after` is `before` after a readmission and nothing else: the
    /// first slot operation once the peer is admitted again settles its
    /// `Revoked` slot to `Empty` (`settle_admission`), which writes nothing to
    /// the data plane and is not an effect of the operation that caused it.
    fn readmission_settle(&self, before: &Seen, after: &Seen) -> bool {
        *before == Seen::Revoked && *after == Seen::Empty && !self.tracker.revoked
    }

    /// The client's signed `release`. Only a release that names the committed
    /// PSK of the peer may move the slot: it clears it, with one `None` write.
    /// Any other release leaves the slot and the data plane as they were.
    async fn release(&mut self, choice: TxChoice) {
        let transaction = self.resolve(choice, true);
        let before = self.seen().await;
        let writes_before = self.acknowledged_writes().await.len();
        if before == Seen::ConfiguredStatic {
            self.count("release.on_configured");
        }
        let result = release_in_tunnel(&self.handler, &self.fixture, transaction).await;
        let after = self.seen().await;
        let writes_after = self.acknowledged_writes().await;
        match &result {
            Ok(()) => self.count("release.accepted"),
            Err(refusal) => self.count(format!("release.refused.{refusal:?}")),
        }
        if self.tracker.writes_failing && before == Seen::Committed(transaction) {
            self.count("release.failed_write");
        }
        if before == Seen::Committed(transaction) && after == Seen::Empty {
            self.count("release.effective");
            self.tracker.empty_value = None;
            if writes_after.len() != writes_before + 1 || writes_after.last() != Some(&None) {
                self.breach(format!(
                    "invariant 1: the release of {} emptied the slot without exactly one \
                     clearing write",
                    hex(&transaction)
                ));
            }
        } else {
            // A release that names the committed PSK displaced by the preparation
            // in flight is the crossing that matters: the preparing slot keeps its
            // own record, so the release must do nothing.
            if matches!(before, Seen::Preparing { .. })
                && self.tracker.committed.contains(&transaction)
            {
                self.count("release.displaced_refused");
            }
            if (before != after && !self.readmission_settle(&before, &after))
                || writes_after.len() != writes_before
            {
                // Acknowledged writes only: a refused clear may be logged, but it moved nothing.
                self.breach(format!(
                    "release: {} names no committed PSK of the peer, yet the slot went from \
                     {before:?} to {after:?}",
                    hex(&transaction)
                ));
            }
        }
        self.note(format!("release {} -> {result:?}", hex(&transaction)));
    }

    /// The first half of a reclaimer pass, in the product's order (`server.rs`):
    /// the committed PSK ages, the revocation sweep runs, and `reclaimable`
    /// decides on a snapshot. The decisions are kept with their generations.
    async fn reclaim_decide(&mut self, age_secs: u64, handshake_age_secs: u64, defer: bool) {
        if self.seen().await == Seen::ConfiguredStatic {
            self.count("reclaim.decided_on_configured");
        }
        let aged = {
            let mut state = self.handler.transactions.lock().await;
            match &mut state.slot(CLIENT_KEY).state {
                SlotState::Committed(installed) => {
                    match installed
                        .installed_at
                        .checked_sub(Duration::from_secs(age_secs))
                    {
                        Some(at) => {
                            installed.installed_at = at;
                            // Time passes for the sighting too.
                            if let Some(seen) = installed
                                .handshake_seen
                                .at
                                .checked_sub(Duration::from_secs(age_secs))
                            {
                                installed.handshake_seen.at = seen;
                            }
                            true
                        }
                        None => false,
                    }
                }
                _ => false,
            }
        };
        self.count(if aged { "age.applied" } else { "age.skipped" });
        self.handler.revoke_unadmitted().await;
        let mut observed = vec![peer_status(handshake_age_secs)];
        // A silent peer keeps reporting one same handshake. A slot hearing it
        // for the first time is modelled as having heard it since its commit;
        // afterwards the recorded sighting has to persist between decisions.
        if handshake_age_secs >= helios_wireguard::PSK_RECLAIM_AFTER_STALE_SECS {
            let report = &mut self.tracker.silent_report;
            let value = *report.get_or_insert(observed[0].last_handshake);
            observed[0].last_handshake = value;
            if let SlotState::Committed(installed) = &mut self
                .handler
                .transactions
                .lock()
                .await
                .slot(CLIENT_KEY)
                .state
            {
                if installed.handshake_seen.value != value {
                    installed.handshake_seen = HandshakeSighting {
                        value,
                        at: installed.installed_at,
                    };
                }
            }
        }
        for (public_key, generation, reason) in self.handler.reclaimable(&observed).await {
            let key = match reason {
                ReclaimReason::Lifetime => "reclaim.lifetime",
                ReclaimReason::Bytes { .. } => "reclaim.bytes",
                ReclaimReason::Stale { .. } => "reclaim.stale",
                ReclaimReason::Owed => "reclaim.owed",
            };
            self.count(key);
            self.count("reclaim.decided");
            self.note(format!(
                "decided to reclaim {public_key} ({reason}) at generation {generation}"
            ));
            self.tracker
                .pending_reclaims
                .push((public_key, generation, reason));
        }
        if !defer {
            let pending = std::mem::take(&mut self.tracker.pending_reclaims);
            self.apply_reclaims(pending).await;
        }
    }

    /// The second half: `clear_slot` on every decision still waiting.
    async fn reclaim_apply(&mut self) {
        let pending = std::mem::take(&mut self.tracker.pending_reclaims);
        self.apply_reclaims(pending).await;
    }

    /// `clear_slot` with the generation each decision was taken at. A decision
    /// whose generation still matches a committed slot clears it, with one
    /// `None` write. Any other decision is a no-op, and the slot and the data
    /// plane must be exactly as they were.
    async fn apply_reclaims(&mut self, pending: Vec<(String, u64, ReclaimReason)>) {
        for (public_key, generation, reason) in pending {
            let current = self.generation().await;
            let before = self.seen().await;
            let writes_before = self.acknowledged_writes().await.len();
            let expect_clear = current == generation && matches!(before, Seen::Committed(_));
            let result = self.handler.clear_slot(&public_key, generation).await;
            let after = self.seen().await;
            let writes_after = self.acknowledged_writes().await;
            let refused = match result {
                Ok(cleared) => {
                    if cleared != expect_clear {
                        self.breach(format!(
                            "reclaim: clear_slot reported cleared={cleared} for {public_key} \
                             in {before:?}"
                        ));
                    }
                    false
                }
                Err(_) if self.tracker.writes_failing => {
                    // A refused clear leaves the slot as it was (`clear_slot`,
                    // `write_then_record`), and the write it attempted is not acknowledged.
                    self.count("reclaim.failed_write");
                    true
                }
                Err(error) => {
                    self.breach(format!(
                        "reclaim: clear_slot refused a decision on {public_key} with {error:?}, \
                         and no failure is injected in this module"
                    ));
                    true
                }
            };
            if refused {
                if after != before || writes_after.len() != writes_before {
                    self.breach(format!(
                        "reclaim: a refused clear of {public_key} moved the slot from {before:?} \
                         to {after:?}"
                    ));
                }
            } else if expect_clear {
                if after == Seen::Empty
                    && writes_after.len() == writes_before + 1
                    && writes_after.last() == Some(&None)
                {
                    self.count("reclaim.cleared");
                    self.tracker.empty_value = None;
                } else {
                    self.breach(format!(
                        "invariant 1: reclaiming {public_key} ({reason}) at its current \
                         generation left the slot {after:?} with writes {:?}",
                        &writes_after[writes_before.min(writes_after.len())..]
                    ));
                }
            } else {
                let moved = after != before && !self.readmission_settle(&before, &after);
                if moved || writes_after.len() != writes_before {
                    self.breach(format!(
                        "reclaim: a stale decision on {public_key} (generation {generation}, \
                         now {current}) moved the slot from {before:?} to {after:?}"
                    ));
                }
                if current != generation {
                    self.count("reclaim.stale_noop");
                } else {
                    self.count("reclaim.noop");
                }
            }
            self.note(format!(
                "applied the decision on {public_key} ({reason}) at generation {generation} \
                 (now {current}): slot {after:?}"
            ));
        }
    }

    /// The operator removes the peer from `network.peers`, then the revocation
    /// sweep runs. Afterwards the slot is `Revoked`, nothing is in flight, the
    /// rest is gone, and the static baseline is lost (`settle_admission`).
    async fn remove_peer(&mut self) {
        let removed = {
            let mut network = self.handler.network.write().await;
            let index = network
                .peers
                .iter()
                .position(|peer| peer.public_key == CLIENT_KEY);
            index.map(|index| network.peers.remove(index))
        };
        let Some(removed) = removed else {
            self.count("remove.noop");
            return;
        };
        // The peer is out of the network from here, so the quiet window opens
        // before the sweep: any write the sweep makes is inside it.
        self.tracker.quiet_since = self.plane.writes().await.len();
        self.write_network_file().await;
        // Reading the slot creates it, so the sweep has a slot to revoke.
        let before = self.seen().await;
        self.handler.revoke_unadmitted().await;
        self.tracker.removed = Some(removed);
        self.tracker.revoked = true;
        self.tracker.baseline_lost = true;
        self.tracker.in_flight = None;
        self.tracker.in_flight_connection = None;
        self.tracker.resting = false;
        self.count("revocation");
        self.note(format!("the peer left admission (its slot was {before:?})"));
    }

    /// The operator admits the removed key again.
    ///
    /// `Enrolled` is the product path: admission writes a new record with the
    /// `ml_kem` floor (`admission.rs:172-173`, `:270`) and no PSK. `HandEdited`
    /// puts the record back with the floor it had. Either way the peer's keys,
    /// address and fingerprints come from the removed record. The slot stays
    /// `Revoked` until something settles it, as in the product: the next slot
    /// operation sees the peer admitted again.
    async fn readmit(&mut self, floor: ReadmitFloor) {
        let Some(mut peer) = self.tracker.removed.take() else {
            self.count("readmit.noop");
            return;
        };
        match floor {
            ReadmitFloor::Enrolled => {
                peer.minimum_key_negotiation_mode = Some(ProtectionMode::MlKem);
                self.tracker.floor = ProtectionMode::MlKem;
                self.count("readmit.enrolled");
            }
            ReadmitFloor::HandEdited => self.count("readmit.hand_edited"),
        }
        peer.preshared_key = None;
        self.handler.network.write().await.peers.push(peer);
        self.write_network_file().await;
        // The re-created peer's write is the admission's, not a failing backend
        // write, so it is acknowledged whatever the switch says.
        self.sync_writes().await;
        self.plane.recreate_without_psk().await;
        self.tracker.write_acked.push(true);
        self.tracker.revoked = false;
        self.tracker.empty_value = None;
        self.tracker.readmitted = true;
        self.tracker.quiet_since = self.plane.writes().await.len();
        self.count("readmission");
        self.note(format!(
            "the peer was admitted again ({floor:?}) without a PSK"
        ));
    }

    async fn prepare(&mut self, connection: Connection, mode: ProtectionMode, choice: TxChoice) {
        let identifier = self.resolve(choice, false);
        self.prepare_identifier(connection, mode, identifier).await;
    }

    /// Sends a preparation under `identifier` and checks its outcome. Returns
    /// whether the product accepted it.
    async fn prepare_identifier(
        &mut self,
        connection: Connection,
        mode: ProtectionMode,
        identifier: [u8; 16],
    ) -> bool {
        let replayed = self.tracker.reserved.contains(&identifier);
        self.tracker.named.push(identifier);
        let static_psk = (mode == ProtectionMode::StaticPsk).then_some(self.static_psk.as_str());
        let request = request_on_connection(
            identifier,
            &self.fixture,
            mode,
            static_psk,
            connection.challenge(),
        );
        let slot_before = self.seen().await;
        let settled_before = self.settled(&slot_before);
        let displaced = self.effective().await;
        let writes_before = self.plane.writes().await.len();
        let in_flight = self.tracker.in_flight;
        let resting = self.tracker.resting;
        let revoked = self.tracker.revoked;
        let below_floor =
            mode == ProtectionMode::StaticPsk && self.tracker.floor == ProtectionMode::MlKem;
        let result = self
            .handler
            .prepare(CERTIFICATE_FINGERPRINT.into(), PUBLIC_SOURCE, request)
            .await;
        match result {
            Ok(_) => {
                if revoked {
                    self.breach(format!(
                        "invariant 5: {} was accepted for a peer that left admission",
                        hex(&identifier)
                    ));
                }
                if replayed {
                    self.breach(format!(
                        "invariant 6: a replayed identifier {} was accepted",
                        hex(&identifier)
                    ));
                }
                if self.tracker.readmitted {
                    self.count("prepare.after_readmission");
                }
                if let Some(open) = in_flight {
                    self.breach(format!(
                        "invariant 7: a preparation was accepted while {} is still in flight",
                        hex(&open)
                    ));
                }
                if resting {
                    self.breach(format!(
                        "rest: {} was accepted while the rest of a rolled-back candidate was armed",
                        hex(&identifier)
                    ));
                }
                if self.plane.writes().await.len() != writes_before + 1 {
                    self.breach(
                        "invariant 1: a preparation was accepted without exactly one candidate write"
                            .into(),
                    );
                }
                // The candidate is the write this preparation made, whether or not it
                // was acknowledged: an acknowledgement that does not match it is
                // invariant 2's to report, at the confirmation that relies on it.
                let candidate = self.written_at(writes_before).await;
                // Accept-time check of the candidate's shape: a static PSK is the
                // configured value, and an ml_kem PSK is fresh, not the configured one.
                let configured = self.static_psk.clone();
                match mode {
                    ProtectionMode::StaticPsk => {
                        if candidate.as_deref() != Some(configured.as_str()) {
                            let message = format!(
                                "invariant 1: static_psk candidate {} is {candidate:?}, \
                                 expected the configured PSK",
                                hex(&identifier)
                            );
                            self.breach(message);
                        }
                    }
                    ProtectionMode::MlKem => match candidate.as_deref() {
                        Some(psk) if psk != configured.as_str() => {}
                        _ => {
                            let message = format!(
                                "invariant 1: ml_kem candidate {} is {candidate:?}, \
                                 expected a fresh PSK distinct from the configured one",
                                hex(&identifier)
                            );
                            self.breach(message);
                        }
                    },
                }
                let acknowledged = self.write_acknowledged(writes_before).await;
                self.tracker
                    .candidate_acked
                    .insert(identifier, acknowledged);
                self.tracker
                    .candidates
                    .insert(identifier, (mode, candidate));
                self.tracker.displaced.insert(identifier, displaced);
                self.tracker
                    .prior_committed
                    .insert(identifier, matches!(slot_before, Seen::Committed(_)));
                self.tracker.in_flight = Some(identifier);
                self.tracker.in_flight_connection = Some(connection);
                self.tracker.accepted.push(identifier);
                self.tracker.accepted_in_flight = Some(identifier);
                self.tracker.reserved.push(identifier);
                self.tracker
                    .pre_reservation
                    .insert(identifier, settled_before.clone());
                self.tracker.prepared_this_step = true;
                // The product lifts a rest when it accepts a preparation.
                self.tracker.resting = false;
                self.count(format!("accepted.{}", mode_key(mode)));
                self.note(format!("prepared {} ({mode:?})", hex(&identifier)));
                true
            }
            Err(error) => {
                // Refusals are classified in the product's own order. Every kind
                // but the post-reservation ones is decided before the reservation.
                // A static preparation with no baseline left is refused after it
                // (`server.rs:91` behind `protocol.rs:316`), and its rollback guard
                // puts back what the slot displaced. Under failure injection a
                // refusal after the reservation is one whose write or observation
                // failed: its guard's restore may be refused as well.
                // A write was refused only if the data plane logged one this step that
                // was not acknowledged; an observation failed only if the candidate had
                // landed, since the observation follows the install.
                self.sync_writes().await;
                let refused_write = self
                    .tracker
                    .write_acked
                    .iter()
                    .skip(writes_before)
                    .any(|acknowledged| !acknowledged);
                let candidate_landed = self
                    .tracker
                    .write_acked
                    .get(writes_before)
                    .copied()
                    .unwrap_or(false);
                let kind = if revoked {
                    "refused.revoked"
                } else if below_floor {
                    "refused.floor"
                } else if replayed {
                    "refused.replay"
                } else if in_flight.is_some() {
                    "refused.in_flight"
                } else if resting {
                    "refused.rest"
                } else if mode == ProtectionMode::StaticPsk && self.tracker.baseline_lost {
                    "refused.post_reservation"
                } else if refused_write {
                    "refused.write_failed"
                } else if self.tracker.observations_failing && candidate_landed {
                    "refused.unobservable"
                } else {
                    "refused.other"
                };
                self.count(kind);
                // Pre-reservation refusals move nothing, not even a same-value write.
                // A post-reservation refusal may restore the displaced PSK, so only the
                // slot and the PSK the data plane holds must be as they were.
                let strict = !matches!(
                    kind,
                    "refused.post_reservation" | "refused.write_failed" | "refused.unobservable"
                );
                let slot_after = self.seen().await;
                // A refused restore leaves the slot `Preparing` under this identifier:
                // the fail-closed state (`abandon`). Only failure injection can cause it.
                let fail_closed_after = !strict
                    && self.tracker.writes_failing
                    && matches!(
                        &slot_after,
                        Seen::Preparing { transaction, .. } if *transaction == identifier
                    );
                let moved = slot_after != slot_before
                    && !self.readmission_settle(&slot_before, &slot_after)
                    && !fail_closed_after;
                let writes_after = self.plane.writes().await.len();
                let effective_after = self.effective().await;
                // Fail-closed, the data plane holds either what it held or the
                // candidate whose restore was refused; both are named by the slot.
                let attempted = self.written_at(writes_before).await;
                let effective_named = effective_after == displaced
                    || (fail_closed_after && effective_after == attempted);
                if moved || !effective_named || (strict && writes_after != writes_before) {
                    self.breach(format!(
                        "refusal ({kind}): {} was refused but the slot went from {slot_before:?} \
                         to {slot_after:?}, the data plane went from {displaced:?} to \
                         {effective_after:?}, and {} write(s) were logged",
                        hex(&identifier),
                        writes_after.saturating_sub(writes_before)
                    ));
                }
                if fail_closed_after {
                    self.enter_fail_closed();
                    // The slot now owns this candidate and its rollback data, as it
                    // does for an accepted preparation, so the model tracks both.
                    let acknowledged = self.write_acknowledged(writes_before).await;
                    self.tracker
                        .candidate_acked
                        .insert(identifier, acknowledged);
                    self.tracker
                        .candidates
                        .insert(identifier, (mode, attempted.clone()));
                    self.tracker.displaced.insert(identifier, displaced.clone());
                    self.tracker.in_flight = Some(identifier);
                    self.tracker.in_flight_connection = Some(connection);
                    self.tracker.accepted.push(identifier);
                }
                if !strict {
                    // Refused after the reservation, so the product recorded the identifier.
                    self.tracker.reserved.push(identifier);
                    self.tracker
                        .pre_reservation
                        .insert(identifier, settled_before.clone());
                }
                // A refusal after the candidate's install was begun is undone by a
                // restore that arms the rest (`abandon`, `install_attempted`,
                // the slot restore inside `abandon`). The two kinds that come after the install
                // are the failed write and the unreadable data plane.
                let installed = matches!(kind, "refused.write_failed" | "refused.unobservable");
                if installed && !fail_closed_after {
                    if !self.rest_armed().await {
                        self.breach(format!(
                            "rest: {} was refused after its install was begun, and its restore \
                             armed no rest",
                            hex(&identifier)
                        ));
                    }
                    self.pin_rest().await;
                    self.tracker.resting = true;
                }
                self.note(format!("prepare {} refused: {error:?}", hex(&identifier)));
                false
            }
        }
    }

    /// A refused replay: a preparation under the identifier of the last
    /// reservation, sent from the connection that does not hold it, and that
    /// connection's guard rolls it back afterwards.
    ///
    /// A refused replay's rollback must not touch the reservation of the
    /// connection it replayed (`a_refused_replay_cannot_roll_back_the_reservation_it_replayed`,
    /// `abandon`'s challenge check, `transaction.rs`). Invariant 6.
    async fn replay(&mut self, mode: ProtectionMode) {
        let Some(identifier) = self.tracker.reserved.last().copied() else {
            self.count("replay.noop");
            return;
        };
        let replaying = match self.tracker.in_flight_connection {
            Some(Connection::B) => Connection::A,
            _ => Connection::B,
        };
        let reserved = self.tracker.in_flight == Some(identifier);
        self.count("replay.attempted");
        let before = self.seen().await;
        let writes_before = self.plane.writes().await.len();
        if self.prepare_identifier(replaying, mode, identifier).await {
            // Already a breach (invariant 6) inside `prepare_identifier`.
            return;
        }
        self.count("replay.refused");
        let record_before = self.active_challenge(&identifier).await;
        self.settle_rollback(identifier, replaying.challenge())
            .await;
        let after = self.seen().await;
        let writes_after = self.plane.writes().await.len();
        let record_after = self.active_challenge(&identifier).await;
        if reserved {
            if record_after != record_before {
                // `abandon` removes a record only for the connection that made it, so
                // the reserving connection's `active` record must survive the replay.
                self.breach(format!(
                    "invariant 6: the refused replay of {} and its rollback changed the active \
                     record of the connection that holds it: challenge {record_before:?} -> \
                     {record_after:?}",
                    hex(&identifier)
                ));
            }
            if after == before && writes_after == writes_before && record_after == record_before {
                self.count("replay.rollback_left_reservation");
            } else if after != before || writes_after != writes_before {
                self.breach(format!(
                    "invariant 6: the refused replay of {} and its rollback moved the \
                     reservation of the connection that holds it: {before:?} -> {after:?}, \
                     {} write(s)",
                    hex(&identifier),
                    writes_after.saturating_sub(writes_before)
                ));
            }
        }
    }

    /// A preparation whose connection is dropped while its candidate write is
    /// gated (`pause_before_write` or `pause_after_write`), then the guard's
    /// rollback (`cancelled_prepare_after_backend_write_can_be_rolled_back`).
    ///
    /// Only a preparation that reaches its candidate write can be interrupted
    /// there. One refused before it (see [`Self::reaches_candidate_write`]) is
    /// played as a plain preparation instead, and counted.
    async fn interrupt_prepare(
        &mut self,
        connection: Connection,
        mode: ProtectionMode,
        before: bool,
        write_number: usize,
    ) {
        if !self.reaches_candidate_write(mode) {
            self.count("interrupt.not_reached");
            let identifier = self.resolve(TxChoice::Fresh, false);
            self.prepare_identifier(connection, mode, identifier).await;
            return;
        }
        let identifier = self.resolve(TxChoice::Fresh, false);
        self.tracker.named.push(identifier);
        // Reaching the candidate write means the reservation was taken, so the product recorded it.
        self.tracker.reserved.push(identifier);
        let settled_before = self.settled(&self.seen().await);
        self.tracker
            .pre_reservation
            .insert(identifier, settled_before);
        let static_psk = (mode == ProtectionMode::StaticPsk).then_some(self.static_psk.as_str());
        let request = request_on_connection(
            identifier,
            &self.fixture,
            mode,
            static_psk,
            connection.challenge(),
        );
        let displaced = self.effective().await;
        let writes_before = self.plane.writes().await.len();
        let gated = writes_before + write_number;
        let gate = if before {
            self.plane.pause_before_write(gated).await
        } else {
            self.plane.pause_after_write(gated).await
        };
        let handler = Arc::clone(&self.handler);
        let prepare = tokio::spawn(async move {
            handler
                .prepare(CERTIFICATE_FINGERPRINT.into(), PUBLIC_SOURCE, request)
                .await
        });
        let reached = tokio::time::timeout(Duration::from_secs(10), gate.wait_until_entered())
            .await
            .is_ok();
        if !reached {
            prepare.abort();
            self.breach(format!(
                "interrupt: the candidate write of {} was never reached although the model \
                 expected it",
                hex(&identifier)
            ));
            return;
        }
        // Where the gate holds the write: before it, the data plane still has what
        // it had; after it, the write has been logged.
        let held = self.plane.writes().await.len();
        let expected_held = if before {
            writes_before
        } else {
            writes_before + 1
        };
        if held != expected_held {
            self.breach(format!(
                "interrupt: the gated write of {} left {held} logged write(s), expected {expected_held}",
                hex(&identifier)
            ));
        }
        // The connection drops: its task is aborted while the write is held.
        prepare.abort();
        match prepare.await {
            Err(error) if error.is_cancelled() => {}
            _ => self.breach(format!(
                "interrupt: the preparation of {} was not cancelled",
                hex(&identifier)
            )),
        }
        gate.open();
        // The held write lands once the plane runs again; the guard's restore
        // queues behind it. Wait for it, so the candidate is known to the model.
        for _ in 0..100 {
            if self.plane.writes().await.len() > writes_before {
                break;
            }
            tokio::task::yield_now().await;
        }
        if self.plane.writes().await.len() <= writes_before {
            self.breach(format!(
                "interrupt: the held candidate write of {} never landed after release",
                hex(&identifier)
            ));
            return;
        }
        let candidate = self.written_at(writes_before).await;
        let acknowledged = self.write_acknowledged(writes_before).await;
        self.tracker
            .candidate_acked
            .insert(identifier, acknowledged);
        self.tracker
            .candidates
            .insert(identifier, (mode, candidate));
        self.tracker.displaced.insert(identifier, displaced);
        self.tracker.in_flight = Some(identifier);
        self.tracker.in_flight_connection = Some(connection);
        self.count(if before {
            "interrupt.before_write"
        } else {
            "interrupt.after_write"
        });
        self.settle_rollback(identifier, connection.challenge())
            .await;
        // Nothing may land once the step is over: the plane is idle after the
        // restore is acknowledged, so the count must not move.
        let settled = self.plane.writes().await.len();
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        if self.plane.writes().await.len() != settled {
            self.breach(format!(
                "interrupt: a backend write landed after the step that interrupted {} ended",
                hex(&identifier)
            ));
        }
    }

    /// Whether a preparation of `mode` reaches its candidate write from the
    /// current model state. Mirrors the refusals the product makes before the
    /// reservation, plus the static one with no baseline left, which is refused
    /// before any PSK is derived (`prepare_key_material`, `protocol.rs`).
    fn reaches_candidate_write(&self, mode: ProtectionMode) -> bool {
        let below_floor =
            mode == ProtectionMode::StaticPsk && self.tracker.floor == ProtectionMode::MlKem;
        let static_without_baseline =
            mode == ProtectionMode::StaticPsk && self.tracker.baseline_lost;
        !(self.tracker.revoked
            || below_floor
            || self.tracker.resting
            || self.tracker.in_flight.is_some()
            || static_without_baseline)
    }

    async fn confirm(&mut self, choice: TxChoice, connection: Connection, owned: bool) {
        let identifier = self.resolve(choice, true);
        let connection = self.settle_connection(connection, owned);
        let signed = authenticate_confirmation(
            connection.challenge(),
            identifier,
            &self.fixture.client_private_key,
        );
        let confirmation = match signed {
            Ok(confirmation) => confirmation,
            Err(error) => {
                self.breach(format!(
                    "the harness could not sign its own confirmation of {}: {error:?}",
                    hex(&identifier)
                ));
                self.note(format!("confirm {} not sent", hex(&identifier)));
                return;
            }
        };
        if self.tracker.writes_failing {
            self.count("confirm.under_failure");
        }
        match self.handler.confirm(confirmation).await {
            Ok(_) => {
                // Not an oracle: whether a fail-closed peer may still commit is a
                // product decision pending. The counter only shows how often it happens.
                if self.tracker.fail_closed {
                    self.count("commit.from_fail_closed");
                }
                // Invariant 2: a commit is signed for the candidate the data plane
                // holds, so the last acknowledged write must be that candidate.
                if let Some(candidate) = self
                    .tracker
                    .candidates
                    .get(&identifier)
                    .map(|(_, candidate)| candidate.clone())
                {
                    let effective = self.effective().await;
                    if candidate != effective {
                        self.breach(format!(
                            "invariant 2: confirm of {} returned Ok while the last acknowledged \
                             write is {effective:?}, the candidate it names is {candidate:?}",
                            hex(&identifier)
                        ));
                    }
                }
                if self.tracker.in_flight != Some(identifier) {
                    self.breach(format!(
                        "invariant 7: a commit for {} which is not the preparation in flight",
                        hex(&identifier)
                    ));
                }
                if let Some(mode) = self
                    .tracker
                    .candidates
                    .get(&identifier)
                    .map(|(mode, _)| *mode)
                {
                    self.count(format!("commit.{}", mode_key(mode)));
                    let over_committed =
                        self.tracker.prior_committed.get(&identifier) == Some(&true);
                    if over_committed {
                        self.count("commit.over_committed");
                        if mode == ProtectionMode::StaticPsk {
                            self.count("transition.committed_to_configured");
                        }
                    }
                    if mode == ProtectionMode::StaticPsk {
                        self.tracker.static_committed_log.push(identifier);
                    }
                    if mode == ProtectionMode::MlKem {
                        self.tracker.floor = ProtectionMode::MlKem;
                        if self.tracker.committed.insert(identifier) {
                            self.tracker.committed_log.push(identifier);
                        }
                    }
                }
                self.tracker.in_flight = None;
                self.tracker.in_flight_connection = None;
                self.note(format!("committed {}", hex(&identifier)));
            }
            Err(error) => self.note(format!("confirm {} refused: {error:?}", hex(&identifier))),
        }
    }

    async fn rollback(&mut self, choice: TxChoice, connection: Connection, owned: bool) {
        let identifier = self.resolve(choice, true);
        let connection = self.settle_connection(connection, owned);
        self.settle_rollback(identifier, connection.challenge())
            .await;
    }

    /// One rollback by the connection that holds `challenge`: the guard's
    /// rollback, or a refused connection's (`protocol.rs`, `rollback`).
    async fn settle_rollback(
        &mut self,
        identifier: [u8; 16],
        challenge: [u8; SERVER_CHALLENGE_LEN],
    ) {
        let mode = self
            .tracker
            .candidates
            .get(&identifier)
            .map(|(mode, _)| *mode);
        let before = self.seen().await;
        let writes_before = self.plane.writes().await.len();
        self.handler
            .rollback(identifier, challenge, None, CLIENT_KEY)
            .await;
        let after = self.seen().await;
        let owned = matches!(
            &before,
            Seen::Preparing { transaction, challenge: owner, .. }
                if *transaction == identifier && *owner == challenge
        );
        let restored = owned
            && !matches!(
                &after,
                Seen::Preparing { transaction, .. } if *transaction == identifier
            );
        if !restored {
            if owned {
                // The owner's restore was refused, and the slot did not move. Only a
                // refused write can cause that: the slot stays `Preparing` with the
                // reservation held, which is the fail-closed state.
                if self.tracker.writes_failing {
                    self.enter_fail_closed();
                } else {
                    self.breach(format!(
                        "rollback: the owner of {} was not restored and no write failed",
                        hex(&identifier)
                    ));
                }
                if after != before {
                    self.breach(format!(
                        "rollback: the owner of {} was refused, yet the slot went from \
                         {before:?} to {after:?}",
                        hex(&identifier)
                    ));
                }
            } else {
                // A rollback that does not own the slot is a no-op: the slot and
                // the data plane must be exactly as they were.
                let writes_after = self.plane.writes().await.len();
                let moved = after != before && !self.readmission_settle(&before, &after);
                if moved || writes_after != writes_before {
                    self.breach(format!(
                        "rollback: {} does not own the slot, yet the slot went from {before:?} \
                         to {after:?}",
                        hex(&identifier)
                    ));
                }
            }
            self.note(format!(
                "rollback {} did not restore anything",
                hex(&identifier)
            ));
            return;
        }
        // The state the reservation displaced is what an effective rollback restores:
        // `abandon` puts back `previous` as a whole, not only its PSK.
        if let Some(expected) = self.tracker.pre_reservation.get(&identifier).cloned() {
            if after != expected {
                self.breach(format!(
                    "invariant 3: rollback of {} left the slot {after:?}, the slot its \
                     reservation displaced was {expected:?}",
                    hex(&identifier)
                ));
            }
        }
        // Invariant 3: a rollback that takes effect puts back exactly the PSK
        // the data plane held before this preparation posed its candidate.
        let effective = self.effective().await;
        match self.tracker.displaced.get(&identifier).cloned() {
            Some(expected) if expected == effective => {}
            Some(expected) => self.breach(format!(
                "invariant 3: rollback of {} left {effective:?} on the data plane, \
                 the PSK it displaced was {expected:?}",
                hex(&identifier)
            )),
            None => self.breach(format!(
                "invariant 3: rollback of {} which the harness never saw posed",
                hex(&identifier)
            )),
        }
        // The rest: a rollback that took effect after an install arms one
        // (`abandon`'s slot restore). Pinned so only the model ends it.
        if !self.rest_armed().await {
            self.breach(format!(
                "rest: the effective rollback of {} armed no rest",
                hex(&identifier)
            ));
        }
        self.pin_rest().await;
        self.tracker.resting = true;
        if let Some(mode) = mode {
            self.count(format!("rollback.{}", mode_key(mode)));
        }
        if self.tracker.in_flight == Some(identifier) {
            self.tracker.in_flight = None;
            self.tracker.in_flight_connection = None;
        }
        self.note(format!("rolled back {}", hex(&identifier)));
    }

    /// Checks the invariants that hold after every operation.
    ///
    /// # Invariant 1: slot state ⇒ expected last write
    ///
    /// The expected value of the data plane is the last write, or the
    /// configured static PSK before any write. Per slot state, as the product
    /// produces them:
    ///
    /// - `Empty` ⇒ the configured PSK, or nothing (`None`) after a clear. Entered
    ///   at construction and by a rollback to an empty previous slot
    ///   (`abandon`'s record closure). Clearing to `None` is the other `Empty`
    ///   entry: `clear_slot` for a reclaimed PSK, and `release_owned_slot` for a
    ///   signed release. Readmission also leaves `Empty` with no PSK, as
    ///   admission creates the peer without one (`admission.rs:270`). The
    ///   model's `empty_value` tracks which of the two it is.
    /// - `ConfiguredStatic` ⇒ the configured PSK. Set on a committed
    ///   `static_psk` (`protocol.rs:697`); its candidate is that same value.
    /// - `Committed(installed)` ⇒ the candidate posed by the transaction that
    ///   owns it. Set by confirm (`protocol.rs:696`), which writes nothing; the
    ///   candidate was written by `install_candidate`.
    /// - `Preparing` with `install_attempted` ⇒ the owner's candidate, which
    ///   for `ml_kem` differs from the PSK it displaces. Set by
    ///   `install_candidate` before its write.
    /// - `Preparing` without `install_attempted` ⇒ the displaced PSK the slot
    ///   itself records. Set by `prepare` (`protocol.rs:319`) before any write.
    /// - `Revoked` ⇒ no `Some` write after revocation (`transaction.rs:325`).
    ///   Reached by `RemovePeer` through `revoke_unadmitted`; checked against
    ///   the model's removal point, see invariant 5.
    ///
    /// Under failure injection only acknowledged writes reach the data plane
    /// (`sync_writes`). A candidate whose write was refused is not there, and the
    /// data plane holds what it displaced; a candidate whose write was acknowledged
    /// is there. Invariant 1 is checked against that expectation.
    ///
    /// # Invariant 2: a commit is for the candidate the data plane holds
    ///
    /// Checked in [`Self::confirm`] when a confirmation returns `Ok`: the last
    /// acknowledged write must be the candidate of that transaction. A commit
    /// signed for any other PSK hands the client a receipt for a secret the data
    /// plane does not hold.
    ///
    /// # Invariant 3: rollback restores the displaced PSK
    ///
    /// Checked in [`Self::rollback`] when a rollback takes effect. A rollback
    /// that does not own the slot must leave the slot and the data plane as
    /// they were.
    ///
    /// # Invariant 4: a configured PSK is never cleared by release or reclamation
    ///
    /// Checked in [`Self::step`] for every operation but a preparation and a
    /// revocation: a `ConfiguredStatic` slot must still be `ConfiguredStatic`
    /// after it. Its PSK is configuration, so `release_owned_slot` and
    /// `clear_slot` must not touch it.
    ///
    /// # Invariant 5: after revocation, no PSK until readmission
    ///
    /// Checked here, while the model says the peer is out, and after a
    /// readmission until the slot is settled: the slot is `Revoked`, and nothing
    /// written to the data plane since the removal (or the readmission's
    /// clearing write) is a `Some` PSK. A preparation accepted for the removed
    /// peer is caught in [`Self::prepare`].
    ///
    /// # Invariant 6: a refused replay cannot roll back the reservation it replayed
    ///
    /// Checked in [`Self::replay`]. The replayed identifier's rollback comes from
    /// a connection other than the reserving one, whose challenge differs; the
    /// slot and the data plane must be exactly as they were, and the reservation
    /// must still be the reserving connection's. The `active` record of the
    /// reserving connection must not change either, which is checked around the
    /// replay's rollback. Separately, after every step, an accepted preparation that
    /// is still in flight must keep its `active` record.
    ///
    /// # Invariant 8: the configured floor never goes down
    ///
    /// Checked here whenever the peer is admitted: the floor the network holds
    /// is never below the floor observed at an earlier step, across removal and
    /// readmission, and it equals the floor the committed history implies.
    async fn check_invariants(&mut self, seed: u64, step: usize, trace: &[Op]) {
        let seen = self.seen().await;
        if !matches!(seen, Seen::Preparing { .. }) {
            // The slot left `Preparing`: whatever fail-closed meant, it is over.
            self.tracker.fail_closed = false;
        }
        let effective = self.effective().await;
        match &seen {
            Seen::Empty => {
                if effective != self.tracker.empty_value {
                    self.breach(format!(
                        "invariant 1: slot Empty but the data plane holds {effective:?}, \
                         expected {:?}",
                        self.tracker.empty_value
                    ));
                }
            }
            Seen::ConfiguredStatic => {
                let configured = Some(self.static_psk.clone());
                if effective != configured {
                    self.breach(format!(
                        "invariant 1: slot {seen:?} but the data plane holds {effective:?}, \
                         expected the configured PSK"
                    ));
                }
            }
            Seen::Committed(transaction) => {
                let recorded = self.tracker.candidates.get(transaction).cloned();
                match recorded {
                    Some((_, candidate)) if candidate == effective => {}
                    Some((_, candidate)) => {
                        let message = format!(
                            "invariant 1: committed {} but the data plane holds {effective:?}, \
                             the candidate it posed was {candidate:?}",
                            hex(transaction)
                        );
                        self.breach(message);
                    }
                    None => {
                        let message = format!(
                            "invariant 1: committed {} which the harness never saw posed",
                            hex(transaction)
                        );
                        self.breach(message);
                    }
                }
            }
            Seen::Preparing {
                transaction,
                install_attempted,
                previous,
                ..
            } => {
                if *install_attempted {
                    let recorded = self.tracker.candidates.get(transaction).cloned();
                    match recorded {
                        Some((mode, candidate)) => {
                            // Only acknowledged writes reach the data plane. The candidate
                            // is there if its own write was acknowledged; otherwise it was
                            // refused and the data plane still holds what it displaced.
                            let acknowledged = self
                                .tracker
                                .candidate_acked
                                .get(transaction)
                                .copied()
                                .unwrap_or(false);
                            let expected = if acknowledged {
                                candidate.clone()
                            } else {
                                self.tracker.displaced.get(transaction).cloned().flatten()
                            };
                            if expected != effective {
                                let message = format!(
                                    "invariant 1: {} is being installed but the data plane \
                                     holds {effective:?}, expected {expected:?} (the candidate \
                                     is {candidate:?}, its write acknowledged: {acknowledged})",
                                    hex(transaction)
                                );
                                self.breach(message);
                            }
                            if mode == ProtectionMode::MlKem && candidate == *previous {
                                let message = format!(
                                    "invariant 1: the ml_kem candidate of {} equals the PSK \
                                     it displaces",
                                    hex(transaction)
                                );
                                self.breach(message);
                            }
                        }
                        None => {
                            let message = format!(
                                "invariant 1: {} is being installed without a recorded candidate",
                                hex(transaction)
                            );
                            self.breach(message);
                        }
                    }
                } else if effective != *previous {
                    self.breach(format!(
                        "invariant 1: {} is not installed yet but the data plane holds \
                         {effective:?}, the slot records {previous:?}",
                        hex(transaction)
                    ));
                }
            }
            // The write check that goes with it is below: it applies whether
            // or not the peer is admitted yet, since the product settles lazily.
            Seen::Revoked => {}
        }

        // Invariant 5, and the `Revoked` clause of invariant 1: from the moment
        // the peer leaves admission its slot is `Revoked`, and no `Some` PSK
        // reaches the data plane while the slot is `Revoked`, including after a
        // readmission and before the next slot operation settles it.
        if self.tracker.revoked && seen != Seen::Revoked {
            self.breach(format!(
                "invariant 5: the peer left admission but its slot is {seen:?}, not Revoked"
            ));
        }
        if self.tracker.revoked || seen == Seen::Revoked {
            let writes = self.plane.writes().await;
            let posed = writes
                .iter()
                .skip(self.tracker.quiet_since)
                .find(|write| write.is_some())
                .cloned();
            if let Some(posed) = posed {
                let context = if self.tracker.revoked {
                    "after the peer left admission"
                } else {
                    "while the slot is Revoked after readmission"
                };
                self.breach(format!(
                    "invariant 5: a PSK {posed:?} was written {context}"
                ));
            }
        }

        // Invariant 8: the configured floor never goes down, and it is the one
        // the committed history implies. Readmission can raise it, never lower
        // it: admission only writes the `ml_kem` floor (`admission.rs:172`).
        if let Some(floor) = self.configured_floor().await {
            if let Some(previous) = self.tracker.observed_floor {
                if !floor.satisfies(previous) {
                    self.breach(format!(
                        "invariant 8: the configured floor went from {previous:?} down to {floor:?}"
                    ));
                }
            }
            if floor != self.tracker.floor {
                self.breach(format!(
                    "invariant 8: the configured floor is {floor:?}, the committed history \
                     says {:?}",
                    self.tracker.floor
                ));
            }
            self.tracker.observed_floor = Some(floor);
        }

        // Invariant 6, record side: a preparation the product accepted on its
        // ordinary path keeps its `active` record until its owner settles it, so a
        // refused replay or an unrelated rollback cannot erase it.
        if let Some(open) = self.tracker.in_flight {
            if self.tracker.accepted_in_flight == Some(open)
                && self.active_challenge(&open).await.is_none()
            {
                self.breach(format!(
                    "invariant 6: the accepted preparation {} is in flight but its active record \
                     is gone",
                    hex(&open)
                ));
            }
        }

        let (active, reserved) = self.table().await;
        if active > 1 {
            self.breach(format!(
                "invariant 7: {active} transactions are in the table for one peer"
            ));
        }
        let owner = match &seen {
            Seen::Preparing { transaction, .. } => Some(*transaction),
            _ => None,
        };
        if reserved != owner.is_some() {
            self.breach(format!(
                "invariant 7: the peer reservation is {reserved} but the slot is {seen:?}"
            ));
        }
        if owner != self.tracker.in_flight {
            self.breach(format!(
                "invariant 7: the harness has {:?} in flight, the slot names {owner:?}",
                self.tracker.in_flight.as_ref().map(hex)
            ));
        }

        let armed = self.rest_armed().await;
        if armed != self.tracker.resting {
            self.breach(format!(
                "rest: the product holds a rest of {armed} but the model says {}",
                self.tracker.resting
            ));
        }

        let breaches = std::mem::take(&mut self.tracker.breaches);
        if breaches.is_empty() {
            return;
        }
        panic!(
            "slot invariant violated\n  seed: {seed} \
             (replay: HELIOS_SEQUENCE_SEED={seed} HELIOS_SEQUENCE_STEPS={})\n  \
             step: {step}\n  floor: {:?}\n  breaches:\n    {}\n  outcomes: {:#?}\n  \
             trace: {:#?}",
            trace.len(),
            self.tracker.floor,
            breaches.join("\n    "),
            self.tracker.outcomes,
            &trace[..=step],
        );
    }
}

/// The handshake report of the reclaimer's snapshot for the test peer.
fn peer_status(handshake_age_secs: u64) -> helios_wireguard::PeerStatus {
    let last_handshake = SystemTime::now()
        .checked_sub(Duration::from_secs(handshake_age_secs))
        .unwrap_or(UNIX_EPOCH);
    helios_wireguard::PeerStatus {
        public_key: base64::engine::general_purpose::STANDARD
            .decode(CLIENT_KEY)
            .expect("the fixture key is base64"),
        endpoint: None,
        last_handshake: Some(last_handshake),
        allowed_ips: Vec::new(),
        rx_bytes: 0,
        tx_bytes: 0,
    }
}

/// The first eight bytes of an identifier in hex, enough to tell them apart.
fn hex(identifier: &[u8; 16]) -> String {
    identifier[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Plays one seed: a floor, a trace, and every step checked. Returns what
/// the run counted.
async fn run_seed(seed: u64, steps: usize) -> Counters {
    let mut rng = Rng(seed);
    let floor = if rng.below(2) == 0 {
        ProtectionMode::StaticPsk
    } else {
        ProtectionMode::MlKem
    };
    let trace = generate(&mut rng, steps);
    let static_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    // The fixture is the expensive part (ML-DSA-87 keys): one per seed.
    let fixture = pq_fixture();
    let (handler, plane) = gateway_with(&fixture, &static_psk, floor);
    let mut harness = Harness {
        handler: Arc::new(handler),
        plane,
        fixture,
        tracker: Tracker::new(floor, &static_psk),
        static_psk,
    };
    harness.write_network_file().await;
    for (step, op) in trace.iter().enumerate() {
        harness.tracker.step = step;
        harness.apply(op).await;
        harness.check_invariants(seed, step, &trace).await;
    }
    harness.tracker.counters
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be an unsigned integer, got {value:?}"))
    })
}

#[tokio::test(start_paused = true)]
async fn random_sequences_keep_the_slot_invariants() {
    let directory = tempfile::tempdir().expect("temporary network-config directory");
    let _network_config = NetworkConfigEnvironment::set(&directory.path().join("network.toml"));
    let steps = env_u64("HELIOS_SEQUENCE_STEPS")
        .map(|steps| steps as usize)
        .unwrap_or(DEFAULT_STEPS);
    let single = env_u64("HELIOS_SEQUENCE_SEED");
    let seed_count = env_u64("HELIOS_SEQUENCE_SEEDS").unwrap_or(DEFAULT_SEEDS);
    let seeds: Vec<u64> = match single {
        Some(seed) => vec![seed],
        None => (0..seed_count).collect(),
    };
    let default_run = single.is_none() && seed_count == DEFAULT_SEEDS && steps == DEFAULT_STEPS;

    let mut counters = Counters::new();
    for seed in &seeds {
        for (key, count) in run_seed(*seed, steps).await {
            *counters.entry(key).or_insert(0) += count;
        }
    }
    eprintln!(
        "sequence counters over {} seed(s) x {steps} step(s): {counters:#?}",
        seeds.len()
    );

    if default_run {
        let count = |key: &str| counters.get(key).copied().unwrap_or(0);
        let static_commits = count("commit.static_psk");
        let rollbacks = count("rollback.static_psk") + count("rollback.ml_kem");
        assert!(
            static_commits >= MIN_STATIC_COMMITS,
            "the default run committed {static_commits} static_psk negotiation(s), \
             below the minimum {MIN_STATIC_COMMITS}"
        );
        assert!(
            rollbacks >= MIN_EFFECTIVE_ROLLBACKS,
            "the default run completed {rollbacks} effective rollback(s), \
             below the minimum {MIN_EFFECTIVE_ROLLBACKS}"
        );
        assert!(
            count("release.effective") >= MIN_EFFECTIVE_RELEASES,
            "the default run released {} committed PSK(s), below the minimum \
             {MIN_EFFECTIVE_RELEASES}",
            count("release.effective")
        );
        assert!(
            count("reclaim.cleared") >= MIN_RECLAIM_CLEARS,
            "the default run reclaimed {} PSK slot(s), below the minimum {MIN_RECLAIM_CLEARS}",
            count("reclaim.cleared")
        );
        assert!(
            count("reclaim.stale") >= MIN_STALE_HANDSHAKE_DECISIONS,
            "the default run decided {} reclamation(s) for a silent peer, below the minimum \
             {MIN_STALE_HANDSHAKE_DECISIONS}",
            count("reclaim.stale")
        );
        assert!(
            count("reclaim.stale_noop") >= MIN_STALE_RECLAIM_NOOPS,
            "the default run applied {} stale reclamation decision(s) as no-ops, below the \
             minimum {MIN_STALE_RECLAIM_NOOPS}",
            count("reclaim.stale_noop")
        );
        assert!(
            count("release.displaced_refused") >= MIN_DISPLACED_RELEASE_REFUSALS,
            "the default run refused {} release(s) of a displaced PSK, below the minimum \
             {MIN_DISPLACED_RELEASE_REFUSALS}",
            count("release.displaced_refused")
        );
        assert!(
            count("release.on_configured") >= MIN_CONFIGURED_RELEASES,
            "the default run released {} PSK(s) on a configured slot, below the minimum \
             {MIN_CONFIGURED_RELEASES}",
            count("release.on_configured")
        );
        assert!(
            count("revocation") >= MIN_REVOCATIONS,
            "the default run revoked {} peer(s), below the minimum {MIN_REVOCATIONS}",
            count("revocation")
        );
        assert!(
            count("replay.refused") >= MIN_REFUSED_REPLAYS,
            "the default run refused {} replay(s), below the minimum {MIN_REFUSED_REPLAYS}",
            count("replay.refused")
        );
        assert!(
            count("interrupt.before_write") >= MIN_INTERRUPTED_BEFORE_WRITE,
            "the default run interrupted {} preparation(s) before their write, below the \
             minimum {MIN_INTERRUPTED_BEFORE_WRITE}",
            count("interrupt.before_write")
        );
        assert!(
            count("interrupt.after_write") >= MIN_INTERRUPTED_AFTER_WRITE,
            "the default run interrupted {} preparation(s) after their write, below the \
             minimum {MIN_INTERRUPTED_AFTER_WRITE}",
            count("interrupt.after_write")
        );
        assert!(
            count("write.failed") >= MIN_FAILED_WRITES,
            "the default run failed {} data-plane write(s), below the minimum {MIN_FAILED_WRITES}",
            count("write.failed")
        );
        assert!(
            count("fail_closed.peer") >= MIN_FAIL_CLOSED_PEERS,
            "the default run left {} peer(s) fail-closed, below the minimum {MIN_FAIL_CLOSED_PEERS}",
            count("fail_closed.peer")
        );
        assert!(
            count("replay.rollback_left_reservation") >= MIN_REPLAY_ROLLBACKS_LEFT_RESERVATION,
            "the default run left the reservation of a replayed identifier intact {} time(s), \
             below the minimum {MIN_REPLAY_ROLLBACKS_LEFT_RESERVATION}",
            count("replay.rollback_left_reservation")
        );
        // Every refusal is classified: an unclassified one is either a product
        // refusal the harness does not understand or a harness mistake, and the
        // default run must not hide either.
        assert_eq!(
            count("refused.other"),
            0,
            "the default run met {} refusal(s) the harness does not classify \
             (`refused.other`); rerun the failing seeds, one at a time, to find them",
            count("refused.other")
        );
    }
}
