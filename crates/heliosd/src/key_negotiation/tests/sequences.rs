//! Random sequences of operations on one peer's PSK slot, checked after every step.
//!
//! A seed fixes a floor, a trace of [`Op`]s and the gateway they run against.
//! Operations may be refused, and a refusal is only recorded: the interpreter
//! never panics on an `Err` the product produced. What fails the test is a
//! breached invariant, and the failure names the seed, the step and every
//! operation played so far.

use super::super::*;
use super::fixtures::*;
use std::collections::HashMap;

/// Seeds run when `HELIOS_SEQUENCE_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 32;
/// Operations per seed when `HELIOS_SEQUENCE_STEPS` is unset.
const DEFAULT_STEPS: usize = 24;
/// The challenge of the second connection. Distinct from [`TEST_CHALLENGE`],
/// so a rollback or confirmation from one connection cannot pass for the other.
const SECOND_CHALLENGE: [u8; SERVER_CHALLENGE_LEN] = [9; SERVER_CHALLENGE_LEN];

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
/// A confirmation's or rollback's resolve against the accepted preparations,
/// and `Fresh` names an identifier nobody prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxChoice {
    Fresh,
    Last,
    Previous,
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
    Confirm {
        transaction: TxChoice,
        connection: Connection,
    },
    Rollback {
        transaction: TxChoice,
        connection: Connection,
    },
}

/// Draws a preparation's identifier: mostly fresh, sometimes a replay.
fn prepare_choice(rng: &mut Rng) -> TxChoice {
    match rng.below(20) {
        0..=11 => TxChoice::Fresh,
        12..=16 => TxChoice::Last,
        _ => TxChoice::Previous,
    }
}

/// Draws a confirmation's or rollback's identifier: mostly the accepted
/// preparation it is meant for, sometimes an unknown one.
fn settle_choice(rng: &mut Rng) -> TxChoice {
    match rng.below(10) {
        0..=1 => TxChoice::Fresh,
        2..=7 => TxChoice::Last,
        _ => TxChoice::Previous,
    }
}

/// Draws `steps` operations. Weights: 35 % prepare, 25 % handshake,
/// 20 % confirm, 20 % rollback.
fn generate(rng: &mut Rng, steps: usize) -> Vec<Op> {
    let mut ops = Vec::with_capacity(steps);
    for _ in 0..steps {
        let connection = if rng.below(2) == 0 {
            Connection::A
        } else {
            Connection::B
        };
        let op = match rng.below(20) {
            0..=6 => Op::Prepare {
                connection,
                mode: if rng.below(2) == 0 {
                    ProtectionMode::StaticPsk
                } else {
                    ProtectionMode::MlKem
                },
                transaction: prepare_choice(rng),
            },
            7..=11 => Op::Handshake,
            12..=15 => Op::Confirm {
                transaction: settle_choice(rng),
                connection,
            },
            _ => Op::Rollback {
                transaction: settle_choice(rng),
                connection,
            },
        };
        ops.push(op);
    }
    ops
}

/// What the harness knows about the sequence, built from the outcomes it
/// observed and never read back from the slot it is checking.
struct Tracker {
    floor: ProtectionMode,
    minted: u64,
    /// Identifiers the preparations named, in order, refused ones included.
    named: Vec<[u8; 16]>,
    /// Identifiers of the preparations that were accepted, in order.
    accepted: Vec<[u8; 16]>,
    /// Per successful preparation: its mode and the PSK it left on the data
    /// plane, which is the last write after the pose was acknowledged.
    candidates: HashMap<[u8; 16], (ProtectionMode, Option<String>)>,
    /// Per successful preparation: the PSK the data plane held before the pose.
    displaced: HashMap<[u8; 16], Option<String>>,
    /// The identifier of the successful preparation that is not yet resolved.
    in_flight: Option<[u8; 16]>,
    /// Breaches found by operations, reported by the next invariant check.
    breaches: Vec<String>,
    /// One line per operation played, aligned with the trace.
    outcomes: Vec<String>,
}

impl Tracker {
    fn new(floor: ProtectionMode) -> Self {
        Self {
            floor,
            minted: 0,
            named: Vec::new(),
            accepted: Vec::new(),
            candidates: HashMap::new(),
            displaced: HashMap::new(),
            in_flight: None,
            breaches: Vec::new(),
            outcomes: Vec::new(),
        }
    }
}

/// The slot as the handler records it, reduced to what the invariants read.
#[derive(Debug, Clone)]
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
    /// Unreachable until an operation can revoke a peer; its check belongs
    /// with that operation.
    Revoked,
}

struct Harness {
    handler: GatewayHandler,
    plane: TestDataPlane,
    fixture: PqFixture,
    static_psk: String,
    tracker: Tracker,
}

impl Harness {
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
        };
        resolved.unwrap_or_else(|| self.mint())
    }

    /// The simulated clock. A rolled-back candidate arms a ten-second rest on
    /// a real clock the harness cannot pause; the rest is covered by
    /// `a_rolled_back_candidate_rests_the_peer`, and left armed here it would
    /// refuse every later preparation of the sequence.
    async fn elapse_rest(&self) {
        let mut state = self.handler.transactions.lock().await;
        state.slot(CLIENT_KEY).resting_until = None;
    }

    /// The PSK the data plane carries: the last write, or the configured
    /// static PSK before any write.
    async fn effective(&self) -> Option<String> {
        match self.plane.writes().await.last() {
            Some(last) => last.clone(),
            None => Some(self.static_psk.clone()),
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

    /// Live transactions of the table, and whether the peer is reserved.
    async fn table(&self) -> (usize, bool) {
        let state = self.handler.transactions.lock().await;
        (state.active.len(), state.peers.contains(CLIENT_KEY))
    }

    fn breach(&mut self, message: String) {
        self.tracker.breaches.push(message);
    }

    async fn apply(&mut self, op: &Op) {
        self.elapse_rest().await;
        match op {
            Op::Prepare {
                connection,
                mode,
                transaction,
            } => self.prepare(*connection, *mode, *transaction).await,
            Op::Handshake => {
                self.plane.handshake_happens().await;
                self.tracker.outcomes.push("handshake observed".into());
            }
            Op::Confirm {
                transaction,
                connection,
            } => self.confirm(*transaction, *connection).await,
            Op::Rollback {
                transaction,
                connection,
            } => self.rollback(*transaction, *connection).await,
        }
    }

    async fn prepare(&mut self, connection: Connection, mode: ProtectionMode, choice: TxChoice) {
        let identifier = self.resolve(choice, false);
        self.tracker.named.push(identifier);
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
        let in_flight = self.tracker.in_flight;
        let result = self
            .handler
            .prepare(CERTIFICATE_FINGERPRINT.into(), PUBLIC_SOURCE, request)
            .await;
        match result {
            Ok(_) => {
                if let Some(open) = in_flight {
                    self.breach(format!(
                        "invariant 7: a preparation was accepted while {} is still in flight",
                        hex(&open)
                    ));
                }
                if self.plane.writes().await.len() != writes_before + 1 {
                    self.breach(
                        "invariant 1: a preparation was accepted without exactly one candidate write"
                            .into(),
                    );
                }
                let candidate = self.effective().await;
                self.tracker
                    .candidates
                    .insert(identifier, (mode, candidate.clone()));
                self.tracker.displaced.insert(identifier, displaced);
                self.tracker.in_flight = Some(identifier);
                self.tracker.accepted.push(identifier);
                self.tracker
                    .outcomes
                    .push(format!("prepared {} ({mode:?})", hex(&identifier)));
            }
            Err(error) => self
                .tracker
                .outcomes
                .push(format!("prepare {} refused: {error:?}", hex(&identifier))),
        }
    }

    async fn confirm(&mut self, choice: TxChoice, connection: Connection) {
        let identifier = self.resolve(choice, true);
        let confirmation = authenticate_confirmation(
            connection.challenge(),
            identifier,
            &self.fixture.client_private_key,
        )
        .expect("the harness signs its own confirmation");
        match self.handler.confirm(confirmation).await {
            Ok(_) => {
                if self.tracker.in_flight != Some(identifier) {
                    self.breach(format!(
                        "invariant 7: a commit for {} which is not the preparation in flight",
                        hex(&identifier)
                    ));
                }
                self.tracker.in_flight = None;
                self.tracker
                    .outcomes
                    .push(format!("committed {}", hex(&identifier)));
            }
            Err(error) => self
                .tracker
                .outcomes
                .push(format!("confirm {} refused: {error:?}", hex(&identifier))),
        }
    }

    async fn rollback(&mut self, choice: TxChoice, connection: Connection) {
        let identifier = self.resolve(choice, true);
        let challenge = connection.challenge();
        let before = self.seen().await;
        self.handler
            .rollback(identifier, challenge, CLIENT_KEY)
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
            self.tracker.outcomes.push(format!(
                "rollback {} did not restore anything",
                hex(&identifier)
            ));
            return;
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
        if self.tracker.in_flight == Some(identifier) {
            self.tracker.in_flight = None;
        }
        self.tracker
            .outcomes
            .push(format!("rolled back {}", hex(&identifier)));
    }

    /// Checks the invariants that hold after every operation.
    ///
    /// # Invariant 1: slot state ⇒ expected last write
    ///
    /// The expected value of the data plane is the last write, or the
    /// configured static PSK before any write. Per slot state, as the product
    /// produces them:
    ///
    /// - `Empty` ⇒ the configured PSK. Entered at construction and by a
    ///   rollback to an empty previous slot (`abandon`'s record closure,
    ///   `transaction.rs:735`). Clearing to `None` is also an `Empty` exit in
    ///   `clear_slot` (`transaction.rs:957`) and `release_owned_slot`
    ///   (`transaction.rs:888`), which no operation of this module reaches yet.
    /// - `ConfiguredStatic` ⇒ the configured PSK. Set on a committed
    ///   `static_psk` (`protocol.rs:697`); its candidate is that same value.
    /// - `Committed(installed)` ⇒ the candidate posed by the transaction that
    ///   owns it. Set by confirm (`protocol.rs:696`), which writes nothing; the
    ///   candidate was written by `install_candidate` (`transaction.rs:812`).
    /// - `Preparing` with `install_attempted` ⇒ the owner's candidate, which
    ///   for `ml_kem` differs from the PSK it displaces. Set by
    ///   `install_candidate` before its write (`transaction.rs:807`).
    /// - `Preparing` without `install_attempted` ⇒ the displaced PSK the slot
    ///   itself records. Set by `prepare` (`protocol.rs:319`) before any write.
    /// - `Revoked` ⇒ no `Some` write after revocation (`transaction.rs:325`).
    ///   Reached only through admission operations, not in this module yet.
    ///
    /// # Invariant 3: rollback restores the displaced PSK
    ///
    /// Checked in [`Self::rollback`] when a rollback takes effect.
    ///
    /// # Invariant 7: at most one preparation in flight per peer
    ///
    /// Checked here and in [`Self::prepare`]: the table holds at most one
    /// transaction, the reservation agrees with the slot, and the harness's own
    /// in-flight identifier is the one the slot `Preparing` names.
    async fn check_invariants(&mut self, seed: u64, step: usize, trace: &[Op]) {
        let seen = self.seen().await;
        let effective = self.effective().await;
        match &seen {
            Seen::Empty | Seen::ConfiguredStatic => {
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
                            if candidate != effective {
                                let message = format!(
                                    "invariant 1: {} is being installed but the data plane \
                                     holds {effective:?}, the candidate is {candidate:?}",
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
            // Unreachable from this module's operations, see `Seen::Revoked`.
            Seen::Revoked => {}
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

/// The first eight bytes of an identifier in hex, enough to tell them apart.
fn hex(identifier: &[u8; 16]) -> String {
    identifier[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Plays one seed: a floor, a trace, and every step checked.
async fn run_seed(seed: u64, steps: usize) {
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
        handler,
        plane,
        fixture,
        static_psk,
        tracker: Tracker::new(floor),
    };
    for (step, op) in trace.iter().enumerate() {
        harness.apply(op).await;
        harness.check_invariants(seed, step, &trace).await;
    }
}

/// Points the network configuration at a scratch file for the test's duration.
///
/// A floor raise writes `network.toml`; under the test lock, as in
/// `generation_limits`, so the production path is never touched.
struct NetworkConfigFile {
    _lock: std::sync::MutexGuard<'static, ()>,
    previous: Option<std::ffi::OsString>,
}

impl NetworkConfigFile {
    fn set(path: &std::path::Path) -> Self {
        let lock = crate::NETWORK_CONFIG_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = std::env::var_os("HELIOS_NETWORK_CONFIG");
        std::env::set_var("HELIOS_NETWORK_CONFIG", path);
        Self {
            _lock: lock,
            previous,
        }
    }
}

impl Drop for NetworkConfigFile {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(previous) => std::env::set_var("HELIOS_NETWORK_CONFIG", previous),
            None => std::env::remove_var("HELIOS_NETWORK_CONFIG"),
        }
    }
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
    let _network_config = NetworkConfigFile::set(&directory.path().join("network.toml"));
    let steps = env_u64("HELIOS_SEQUENCE_STEPS")
        .map(|steps| steps as usize)
        .unwrap_or(DEFAULT_STEPS);
    let seeds = match env_u64("HELIOS_SEQUENCE_SEED") {
        Some(seed) => vec![seed],
        None => (0..env_u64("HELIOS_SEQUENCE_SEEDS").unwrap_or(DEFAULT_SEEDS)).collect(),
    };
    for seed in seeds {
        run_seed(seed, steps).await;
    }
}
