//! Random sequences of operations on one peer's PSK slot, checked after every step.
//!
//! A seed fixes a floor, a trace of [`Op`]s and the gateway they run against.
//! Operations may be refused, and a refusal is only recorded: the interpreter
//! never panics on an `Err` the product produced. What fails the test is a
//! breached invariant, and the failure names the seed, the step and every
//! operation played so far.

use super::super::*;
use super::fixtures::*;
use std::collections::{BTreeMap, HashMap};

/// Seeds run when `HELIOS_SEQUENCE_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 32;
/// Operations per seed when `HELIOS_SEQUENCE_STEPS` is unset.
const DEFAULT_STEPS: usize = 24;
/// The default run must commit at least this many `static_psk` negotiations.
const MIN_STATIC_COMMITS: u64 = 3;
/// The default run must complete at least this many effective rollbacks.
const MIN_EFFECTIVE_ROLLBACKS: u64 = 13;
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

/// Draws `steps` operations. Weights: 35 % prepare, 20 % handshake,
/// 20 % confirm, 15 % rollback, 10 % rest. Settles are owner-biased 80 %.
fn generate(rng: &mut Rng, steps: usize) -> Vec<Op> {
    let mut ops = Vec::with_capacity(steps);
    for _ in 0..steps {
        let connection = if rng.below(2) == 0 {
            Connection::A
        } else {
            Connection::B
        };
        let owned = rng.below(10) < 8;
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
            7..=10 => Op::Handshake,
            11..=14 => Op::Confirm {
                transaction: settle_choice(rng),
                connection,
                owned,
            },
            15..=17 => Op::Rollback {
                transaction: settle_choice(rng),
                connection,
                owned,
            },
            _ => Op::Rest,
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
    /// Whether the model says the rest of a rolled-back candidate is armed.
    /// Set by an effective rollback, cleared by `Op::Rest` and by an accepted
    /// preparation, which is the only thing that lifts it in the product.
    resting: bool,
    /// Breaches found by operations, reported by the next invariant check.
    breaches: Vec<String>,
    /// One line per operation played, aligned with the trace.
    outcomes: Vec<String>,
    counters: Counters,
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
            prior_committed: HashMap::new(),
            in_flight: None,
            in_flight_connection: None,
            resting: false,
            breaches: Vec::new(),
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

fn mode_key(mode: ProtectionMode) -> &'static str {
    match mode {
        ProtectionMode::StaticPsk => "static_psk",
        ProtectionMode::MlKem => "ml_kem",
    }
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

    async fn apply(&mut self, op: &Op) {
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
                self.tracker.outcomes.push("the rest elapsed".into());
            }
        }
    }

    async fn prepare(&mut self, connection: Connection, mode: ProtectionMode, choice: TxChoice) {
        let identifier = self.resolve(choice, false);
        let replayed = self.tracker.named.contains(&identifier);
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
        let displaced = self.effective().await;
        let writes_before = self.plane.writes().await.len();
        let in_flight = self.tracker.in_flight;
        let resting = self.tracker.resting;
        let below_floor =
            mode == ProtectionMode::StaticPsk && self.tracker.floor == ProtectionMode::MlKem;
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
                let candidate = self.effective().await;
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
                // The product lifts a rest when it accepts a preparation.
                self.tracker.resting = false;
                self.count(format!("accepted.{}", mode_key(mode)));
                self.tracker
                    .outcomes
                    .push(format!("prepared {} ({mode:?})", hex(&identifier)));
            }
            Err(error) => {
                // Refusals are classified in the product's own order: floor
                // (before the reservation), replay, in flight, then rest.
                let kind = if below_floor {
                    "refused.floor"
                } else if replayed {
                    "refused.replay"
                } else if in_flight.is_some() {
                    "refused.in_flight"
                } else if resting {
                    "refused.rest"
                } else {
                    "refused.other"
                };
                self.count(kind);
                // Every refusal is decided before the reservation: none may move
                // the slot or the data plane.
                let slot_after = self.seen().await;
                if slot_after != slot_before || self.plane.writes().await.len() != writes_before {
                    self.breach(format!(
                        "refusal: {} was refused but the slot went from {slot_before:?} to \
                         {slot_after:?}",
                        hex(&identifier)
                    ));
                }
                self.tracker
                    .outcomes
                    .push(format!("prepare {} refused: {error:?}", hex(&identifier)));
            }
        }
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
                self.tracker
                    .outcomes
                    .push(format!("confirm {} not sent", hex(&identifier)));
                return;
            }
        };
        match self.handler.confirm(confirmation).await {
            Ok(_) => {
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
                    if mode == ProtectionMode::MlKem {
                        self.tracker.floor = ProtectionMode::MlKem;
                    }
                }
                self.tracker.in_flight = None;
                self.tracker.in_flight_connection = None;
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

    async fn rollback(&mut self, choice: TxChoice, connection: Connection, owned: bool) {
        let identifier = self.resolve(choice, true);
        let connection = self.settle_connection(connection, owned);
        let challenge = connection.challenge();
        let mode = self
            .tracker
            .candidates
            .get(&identifier)
            .map(|(mode, _)| *mode);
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
        // The rest: a rollback that took effect after an install arms one
        // (`abandon`, `transaction.rs:741`). Pinned so only the model ends it.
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
    ///
    /// # Rest (not one of the eight invariants)
    ///
    /// The product holds a rest (`resting_until`) exactly when the model says
    /// one is armed. Preparations accepted during it are breaches, checked in
    /// [`Self::prepare`]; refusals must leave the slot and data plane untouched.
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
    harness.tracker.counters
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
        let static_commits = counters.get("commit.static_psk").copied().unwrap_or(0);
        let rollbacks: u64 = ["rollback.static_psk", "rollback.ml_kem"]
            .iter()
            .map(|key| counters.get(*key).copied().unwrap_or(0))
            .sum();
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
    }
}
