# Séquences aléatoires sur le serveur de négociation v5 — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** jouer des séquences aléatoires reproductibles d'opérations sur `GatewayHandler` et vérifier les invariants des slots PSK après chaque pas.

**Architecture:** un module de test `crates/heliosd/src/key_negotiation/tests/sequences.rs` : générateur à graine, `enum Op`, interpréteur qui applique une `Op` au handler et au `TestDataPlane`, un `Tracker` qui retient ce que le harnais sait (candidat posé, PSK statique, révocation…) et une fonction `check_invariants` appelée après chaque opération. Aucune modification du produit.

**Tech Stack:** Rust, tokio (tests `#[tokio::test]`), fixtures existantes de `tests/fixtures.rs`.

**Spec:** `docs/superpowers/specs/2026-12-07-sequences-negociation-design.md`

## Global Constraints

- Worktree `~/helios-wt/negotiation-sequences`, branche `test/negotiation-sequences` ; cargo uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Aucune nouvelle dépendance (AGENTS.md) ; générateur pseudo-aléatoire maison (xorshift64* ou splitmix64), graine `u64`.
- Aucune modification de code produit. Un invariant violé par le produit : s'arrêter, consigner la graine et la trace, statut NEEDS_CONTEXT. Ne jamais affaiblir un invariant pour faire passer un test sans l'accord du contrôleur.
- Code, commentaires, messages en anglais ; commits conventionnels en anglais ; pas de `TODO`.
- Variables d'environnement : `HELIOS_SEQUENCE_SEEDS` (nombre de graines, défaut fixé par la tâche 1), `HELIOS_SEQUENCE_SEED` (rejouer une seule graine), `HELIOS_SEQUENCE_STEPS` (longueur, défaut 24).
- En échec : le message d'assertion contient la graine, l'index du pas et la trace complète des `Op` jouées (format `Debug`).
- Pas de `sleep` réel : temps simulé via les champs du handler que les tests existants manipulent déjà (`installed_at`, handshakes d'âge choisi, `tick` du plan de données).

## Review Focus

1. Un oracle trop laxiste passe toujours : chaque invariant doit avoir été vu échouer au moins une fois sur une mutation temporaire (rapporter la mutation et la sortie, puis l'annuler).
2. Les graines doivent être reproductibles : même graine ⇒ même trace, indépendamment de l'ordre d'exécution des tests.
3. Le coût : la régression ne doit pas prendre plus de ~60 s pour ce module en profil test ; mesurer et caler le défaut de `HELIOS_SEQUENCE_SEEDS`.
4. Les futures abandonnées (tâche 3) ne doivent pas laisser de tâche tokio orpheline qui écrit après la fin du pas.
5. Panne injectée : bien distinguer écritures acquittées et écritures en échec dans l'oracle.

---

### Task 1: noyau — générateur, opérations de base, invariants 1, 3, 7

**Files:**
- Create: `crates/heliosd/src/key_negotiation/tests/sequences.rs`
- Modify: `crates/heliosd/src/key_negotiation/tests/mod.rs` (`mod sequences;`)

**Interfaces (produites, réutilisées par les tâches 2 et 3):**
- `struct Rng(u64)` avec `fn next_u64(&mut self) -> u64` et `fn below(&mut self, n: u64) -> u64`.
- `#[derive(Debug, Clone)] enum Op` ; tâche 1 : `Prepare { connection: Connection, mode: ProtectionMode, transaction: TxChoice }`, `Handshake`, `Confirm { transaction: TxChoice, connection: Connection }`, `Rollback { transaction: TxChoice, connection: Connection }`. `enum Connection { A, B }` (challenges distincts, `TEST_CHALLENGE` pour A, un autre tableau fixe pour B). `enum TxChoice { Fresh, Last, Previous }` résolu contre l'historique des identifiants.
- `fn generate(rng: &mut Rng, steps: usize) -> Vec<Op>`.
- `struct Harness { handler, plane, fixture, static_psk: String, tracker: Tracker }` ; `async fn apply(&mut self, op: &Op)` ; `async fn check_invariants(&mut self, seed: u64, step: usize, trace: &[Op])`.
- `async fn run_seed(seed: u64, steps: usize)` et le test `#[tokio::test] async fn random_sequences_keep_the_slot_invariants()` qui lit les variables d'environnement.

- [ ] **Step 1:** lire `fixtures.rs` (en entier), `transaction.rs` (`SlotState`, `abandon`, `clear_slot`, `install_candidate`, `settle_admission`) et `tests/transaction.rs` (les tests `unconfirmed_transaction_restores_the_previous_slot`, `undelivered_commit_restores_the_previous_slot`, `a_refused_replay_cannot_roll_back_the_reservation_it_replayed`). Consigner en commentaire, en tête de `check_invariants`, la correspondance exacte « état du slot ⇒ dernière écriture attendue » (invariant 1 de la spec) telle que le code la produit.
- [ ] **Step 2:** écrire générateur, `Op`, interpréteur pour les quatre opérations, `Tracker` (candidat posé par chaque préparation réussie = dernière écriture après `prepare` Ok), invariants 1, 3, 7. Une `Op` peut légitimement échouer (prepare refusé, confirm sans handshake…) : l'interpréteur ne panique jamais sur un `Err` produit, il le note dans le tracker.
- [ ] **Step 3:** prouver que chaque invariant mord : pour 1, 3 et 7, une mutation temporaire de l'oracle ou de l'état (p. ex. forcer `tracker.candidate` faux) fait échouer le test avec graine et trace ; noter la sortie, annuler la mutation.
- [ ] **Step 4:** mesurer le temps d'une graine de 24 pas en profil test ; fixer le défaut de `HELIOS_SEQUENCE_SEEDS` pour rester sous ~30 s ; `scripts/wsl-cargo test -p heliosd random_sequences` → PASS ; clippy `-p heliosd --all-targets --all-features -- -D warnings` ; fmt.
- [ ] **Step 5: commit** `test(heliosd): replay random sequences against the PSK slot lifecycle`.

### Task 2: release, récupération, révocation, réadmission — invariants 4, 5, 8

**Files:** Modify `crates/heliosd/src/key_negotiation/tests/sequences.rs`

- [ ] **Step 1:** ajouter `Op::Release { transaction: TxChoice }` (via `release_in_tunnel`), `Op::Age { secs: u64 }` (vieillit `installed_at` d'un slot `Committed`, comme `a_slot_without_a_handshake_since_its_commit_is_reclaimed`), `Op::Reclaim { handshake_age_secs: u64 }` (`reclaimable` puis `clear_slot` sur chaque résultat avec sa génération), `Op::RemovePeer` (retrait de `network.peers` + `revoke_unadmitted`), `Op::Readmit` (remise du pair tel que `network()` le construit ; lire `a_readmitted_peer_negotiates_from_an_empty_slot` pour la séquence exacte). Le générateur pondère pour que chaque opération apparaisse dans la plupart des graines.
- [ ] **Step 2:** invariants 4, 5, 8 (plancher : lire `raise_security_floor` / `elevate_security_floor` et le champ `minimum_key_negotiation_mode` de `network.peers`) ; étendre l'oracle 1 à `Revoked` et à `Empty` après effacement.
- [ ] **Step 3:** prouver que 4, 5, 8 mordent (mutation temporaire, sortie notée, annulée).
- [ ] **Step 4:** tests, clippy, fmt ; temps mesuré, défaut ajusté si besoin.
- [ ] **Step 5: commit** `test(heliosd): add release, reclamation and revocation to the slot sequences`.

### Task 3: rejeu, pannes, interruptions — invariants 2, 6

**Files:** Modify `crates/heliosd/src/key_negotiation/tests/sequences.rs`

- [ ] **Step 1:** `Op::Replay` (même identifiant que la dernière préparation, connexion B, puis rollback par B ; lire `a_refused_replay_cannot_roll_back_the_reservation_it_replayed`), `Op::FailWrites(bool)` / `Op::FailObservations(bool)` (`start_failing`/`stop_failing`, `fail_observations` — vérifier comment les rétablir), `Op::InterruptPrepare { before: bool, write_number: usize }` : `pause_before_write`/`pause_after_write`, lancer `prepare` dans une tâche, attendre `wait_until_entered`, **abandonner** la tâche (`JoinHandle::abort` puis `await`), ouvrir la porte, puis jouer le rollback que la garde de connexion jouerait (lire `tests/transaction_cancellation.rs` pour la séquence exacte qu'emploie le produit).
- [ ] **Step 2:** invariants 2 (un `confirm` Ok ⇒ la dernière écriture acquittée est le candidat de cette transaction) et 6 ; adapter l'oracle 1/3 sous panne (spec : seules les écritures acquittées comptent ; jamais d'écriture `Some` d'un PSK que le slot ne nomme pas).
- [ ] **Step 3:** prouver que 2 et 6 mordent ; vérifier qu'aucune écriture n'arrive après la fin d'un pas (compter les écritures avant/après un `yield` supplémentaire).
- [ ] **Step 4:** tests, clippy, fmt ; puis une passe longue locale : `HELIOS_SEQUENCE_SEEDS=2000 scripts/wsl-cargo test -p heliosd random_sequences -- --nocapture` ; rapporter durée et résultat.
- [ ] **Step 5: commit** `test(heliosd): replay, fail and interrupt the slot sequences`.

### Task 4: documentation

**Files:** Modify `docs/testing/TESTING.md` (section qui décrit les tests de `heliosd` ou le fuzzing — lire et choisir la plus proche)

- [ ] **Step 1:** décrire en français, en quelques phrases : ce que jouent les séquences, les huit invariants (une ligne chacun), comment rejouer une graine (`HELIOS_SEQUENCE_SEED`) et lancer une passe longue.
- [ ] **Step 2: commit** `docs(testing): describe the PSK slot sequence tests`.
