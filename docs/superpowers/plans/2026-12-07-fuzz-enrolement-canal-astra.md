# Fuzzing de l'enrôlement et du canal Astra, doc fail-closed — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** fermer les deux trous de fuzzing relevés le 7 décembre 2026 (fichiers d'enrôlement, canal privé Astra–Helios) et aligner la documentation de `abandon` sur le comportement réel d'un pair fail-closed.

**Architecture:** deux nouvelles cibles `cargo-fuzz` dans `fuzz/` (hors workspace, nightly), sur le modèle de `gateway_api.rs` ; une correction de commentaire et de message de journal dans `heliosd`, figée par un test déterministe.

**Tech Stack:** Rust, libfuzzer-sys 0.4, axum 0.8 + tower `oneshot`, tokio (runtime courant via `helios_fuzz::block_on`), serde_json.

**Spec:** pas de document de conception séparé — décisions prises par le responsable le 7 décembre 2026 dans la session :
- fuzzer les fichiers d'enrôlement (`crates/aether/src/key_negotiation/enrollment.rs`) et le canal privé Astra–Helios (`crates/astra-channel`) ;
- pair fail-closed confirmable : **corriger la documentation** (option 1), pas le produit. Une confirmation du propriétaire qui prouve le handshake avec le candidat que le plan de données porte encore peut valider le slot ; c'est sûr (le plan de données porte ce candidat) et c'est désormais le comportement documenté et testé.

## Global Constraints

- Worktree `~/helios-wt/fuzz-enrolment-astra`, branche `feat/fuzz-enrolment-astra`. Cargo du workspace uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Fuzz : construire/lancer depuis `fuzz/` avec `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev <cible> -- -max_total_time=<s> -print_funcs=0 -rss_limit_mb=1024` (toujours `--dev`, toujours `-print_funcs=0`, toujours le plafond cgroup : sans eux la VM WSL tombe). Une campagne de nuit tourne déjà en parallèle : ne jamais lancer plus d'une cible à la fois, jamais plus de 300 s.
- `fuzz/Cargo.lock` doit rester synchronisé : après tout changement de `fuzz/Cargo.toml`, `(cd fuzz && cargo +nightly update --workspace --offline)` (ou sans `--offline` si une crate manque au cache), puis vérifier `(cd fuzz && cargo +nightly metadata --locked --offline --format-version 1 >/dev/null)`.
- Aucune nouvelle dépendance externe (AGENTS.md) : seules des crates du dépôt (`astra-channel`) et celles déjà listées dans `fuzz/Cargo.toml` (ajouter `async-trait` seulement si le trait l'exige, c'est déjà une dépendance du workspace).
- Aucune modification de code produit hors de la tâche 1 (commentaire + message de journal). Une cible qui trouve un plantage produit : s'arrêter, garder l'artefact, statut NEEDS_CONTEXT avec l'entrée minimisée.
- Code, commentaires et messages en anglais ; `fuzz/README.md` en français, typographie du fichier (’, espaces insécables comme les lignes voisines). Commits conventionnels en anglais, pas de `TODO`.
- Seeds : fichiers sous `fuzz/seeds/<cible>/`, aucun chemin personnel, aucun nom en `*-key.bin`/`*-private.der`, aucune clé WireGuard réelle (scanner `scripts/check-public-repository.py`).

## Review Focus

1. Un oracle qui n'atteint jamais le code utile passe toujours : chaque cible doit montrer, sur une courte exécution, que des entrées atteignent le chemin « décodé avec succès » / « handler appelé » (compteurs ou seeds valides construites par le code, pas seulement des octets aléatoires).
2. Le canal Astra : une route qui reçoit un corps illisible ne doit **jamais** appeler le handler ; une route inconnue répond 404 sans appel ; un corps > `MAX_INTERNAL_BODY_BYTES` ne doit pas appeler le handler.
3. Aller-retour : un objet décodé, ré-encodé puis re-décodé redonne un objet égal (enrôlement : `PartialEq` disponible sur invitation/demande, pas sur l'export — comparer la valeur JSON).
4. Le test fail-closed doit vraiment passer par l'échec de la restauration (écritures en échec), pas par un rollback réussi.
5. Le lockfile de fuzz et la table du README listent les nouvelles cibles.

---

### Task 1: pair fail-closed — documentation alignée et test qui la fige

**Files:**
- Modify: `crates/heliosd/src/key_negotiation/transaction.rs` (doc de `abandon` vers les lignes 663-669 ; message `"key-negotiation rollback failed; peer remains fail-closed until operator action"` vers la ligne 751)
- Test: `crates/heliosd/src/key_negotiation/tests/transaction.rs`

- [ ] **Step 1:** lire `abandon` (transaction.rs ~640-760), `write_then_record`, et dans `protocol.rs` le `confirm` (~490-710 : recherche du record `active` ~510-537, contrôle du challenge, preuve du handshake, compare-and-swap ~611-630, commit ~657-707). Lire dans `tests/transaction.rs` comment les tests existants préparent, observent un handshake (`Handshake`/`tick` du `TestDataPlane`), confirment, et injectent les pannes (`start_failing`/`stop_failing` du plan de données de test) — p. ex. `unconfirmed_transaction_restores_the_previous_slot`, `undelivered_commit_restores_the_previous_slot`.
- [ ] **Step 2: test** `a_fail_closed_peer_is_committed_by_its_owners_proven_confirm` : préparation acceptée (connexion A) ; écritures en échec ; rollback par le propriétaire → la restauration échoue (assert : slot toujours `Preparing` avec la même transaction, une écriture refusée journalisée, le pair reste réservé : une autre préparation est refusée) ; écritures rétablies ; handshake observé avec le candidat ; `confirm` du propriétaire → `Ok` ; assert : slot `Committed` sur ce candidat, la dernière écriture acquittée est le candidat, plus aucune réservation (une nouvelle préparation n'est plus refusée pour « en cours »). Le lancer : il doit passer **sans** changement produit (c'est le comportement actuel, cf. harnais de séquences, compteur `commit.from_fail_closed`).
- [ ] **Step 3:** réécrire la phrase de la doc de `abandon` : le pair reste fail-closed — aucune autre préparation ne peut poser sur le slot — jusqu'à ce que l'une de trois choses arrive : une action opérateur (retrait/réadmission), un nouveau rollback du propriétaire dont la restauration aboutit, ou la confirmation du propriétaire qui prouve le handshake avec le candidat que le plan de données porte encore (sûr : c'est exactement ce que le plan de données porte). Citer le test par son nom. Message de journal : `"key-negotiation rollback failed; peer remains fail-closed until its owner confirms or rolls back, or an operator acts"`. Rien d'autre ne change.
- [ ] **Step 4:** `scripts/wsl-cargo test -p heliosd` (tout), clippy `-p heliosd --all-targets --all-features -- -D warnings`, `cargo fmt --all -- --check`.
- [ ] **Step 5: commit** `docs(heliosd): say how a fail-closed slot is left, and pin the owner's confirm` (le commit touche un `.rs` : c'est voulu).

### Task 2: cible `enrollment_files`

**Files:**
- Create: `fuzz/fuzz_targets/enrollment_files.rs`, `fuzz/seeds/enrollment_files/*`
- Modify: `fuzz/Cargo.toml` (`[[bin]]` comme les voisins), `fuzz/Cargo.lock` si besoin, `fuzz/README.md` (ligne de la table « Couche | Cible | Propriété exercée » : couche « Enrôlement »)

**Interfaces consommées** (`aether::key_negotiation`, déjà en dépendance avec `features = ["fuzzing", "key-negotiation-signing"]`) : `decode_invitation_file(&str)`, `decode_request_file(&str)`, `decode_enrolment_export_file(&str)`, `encode_*`, `EnrollmentInvitation::{validate, fingerprint, signed_bytes, is_open_at, verify}`, `EnrollmentRequest::{validate, fingerprint, signed_bytes, verify(&invitation)}`, `verify_wireguard_proof`. Lire leurs signatures dans `enrollment.rs` (ne pas deviner) ; vérifier leur ré-export dans `crates/aether/src/key_negotiation/mod.rs`.

- [ ] **Step 1:** cible : le premier octet choisit le décodeur (3 cas), le reste est interprété en UTF-8 (`std::str::from_utf8`, sinon retour). Propriétés :
  - aucun panic quel que soit l'octet ;
  - si le décodage réussit : `encode_*` puis `decode_*` redonne un objet égal (invitation, demande : `==` ; export : comparer `serde_json::to_value`) ; `fingerprint()` et `signed_bytes()` sont stables entre deux appels et entre l'objet et sa copie ré-décodée ;
  - invitation décodée : `is_open_at(t)` pour quelques `t` tirés des octets ne panique pas ; demande décodée : `verify` contre une invitation fixe construite par la cible (ou décodée d'une seed) ne panique pas et ne réussit pas pour une signature arbitraire — **si** `verify` réussit, c'est un constat : NEEDS_CONTEXT ;
  - un BOM UTF-8 en tête est accepté de la même manière qu'en son absence (décoder avec et sans BOM : même résultat Ok/Err).
- [ ] **Step 2:** seeds valides : générer par un petit test ou un `#[cfg]` temporaire *non commité* les sorties de `encode_invitation_file` / `encode_request_file` / `encode_enrolment_export_file` pour des objets valides (s'inspirer des tests d'`enrollment.rs` qui signent avec une CA de test), préfixées de l'octet sélecteur ; plus une seed JSON profondément imbriquée (≈ 10 000 `[`) dans le champ `trust` de l'export pour exercer RUSTSEC-2026-0650 (corrigé par serde_json 1.0.157 : doit être refusé sans débordement de pile).
- [ ] **Step 3:** `fuzz/Cargo.toml` + lockfile ; README.
- [ ] **Step 4:** exécution courte (Global Constraints) de 180 s : aucun crash ; rapporter `cov`, `ft`, `corp`, `exec/s` de la dernière ligne et la preuve que le chemin « décodé avec succès » est atteint (p. ex. compteur temporaire non commité, ou `-runs` sur les seeds seules avec un `eprintln!` temporaire retiré ensuite).
- [ ] **Step 5: commit** `test(fuzz): fuzz the enrolment files`.

### Task 3: cible `astra_channel`

**Files:**
- Create: `fuzz/fuzz_targets/astra_channel.rs`, `fuzz/seeds/astra_channel/*`
- Modify: `fuzz/Cargo.toml` (dépendance `astra-channel = { path = "../crates/astra-channel" }`, `async-trait` si nécessaire, `[[bin]]`), `fuzz/Cargo.lock`, `fuzz/README.md` (ligne « Canal Astra–Helios »)

**Interfaces consommées** (`crates/astra-channel/src/gateway_routes.rs` et `lib.rs`) : `router(Arc<dyn AstraChannelHandler>) -> Router`, traits `AstraStageHandler` + `AstraChannelHandler` (8 méthodes), constantes de chemins (`STAGE_PATH`, `STAGE_COMMIT_PATH`, `REVOKE_PATH`, `STATE_ROUTE`, `PEERS_PATH`, `GATEWAY_IDENTITY_PATH`, `GATEWAY_PUBLISHED_PATH`, `DISTRIBUTION_PATH`, `INTERNAL_PREFIX`), `MAX_INTERNAL_BODY_BYTES`, `InternalRefusal::status`, `TrustUpdateRefusal`. Modèle de faux handler : `SpyHandler` de `crates/astra-channel/src/tests.rs:121-195`. Modèle de cible HTTP : `fuzz/fuzz_targets/gateway_api.rs` (`oneshot`, `helios_fuzz::block_on`). Vérifier ce que `lib.rs` ré-exporte ; si une constante n'est pas publique, ne pas la rendre publique : réécrire le chemin littéral dans la cible avec un commentaire qui cite la constante.

- [ ] **Step 1:** faux handler `Recorder` : compte les appels par méthode ; sa réponse est choisie par la cible (un octet : `Ok` avec une valeur fixe valide quand le type de retour le permet — `peer_keys` → liste vide ou une clé, `()` pour les routes sans corps de réponse —, sinon l'une des 7 `TrustUpdateRefusal`). Les méthodes qui renvoient un objet complexe (`stage_from_astra`, `peer_state`, `gateway_identity`) refusent toujours (comme `SpyHandler`).
- [ ] **Step 2:** cible : octet 0 = route (les 8 routes + 1 chemin inconnu choisi dans les octets sous `INTERNAL_PREFIX` ou hors préfixe), octet 1 = réponse du handler, reste = corps (POST) ou segment `<identity>` (GET state, encodé en pourcentage si nécessaire ; une URI invalide = retour). Propriétés :
  - corps POST illisible pour le type de la route (vérifier en décodant le même corps avec `serde_json::from_slice::<Type>` dans la cible) ⇒ statut 400 **et** aucun appel au handler ;
  - corps lisible ⇒ exactement un appel à la bonne méthode, et le statut est celui attendu : succès (`200` pour stage, `204` pour les POST sans contenu) si le handler a dit `Ok`, sinon `InternalRefusal::from(refus).status()` ;
  - GET state : `WireGuardKey::parse` échoue ⇒ 400 sans appel ; sinon un appel ;
  - route inconnue ⇒ 404, aucun appel ; mauvaise méthode sur une route connue ⇒ 405, aucun appel ;
  - de temps en temps (un bit), un corps de `MAX_INTERNAL_BODY_BYTES + 1` octets (remplissage du corps fuzzé) ⇒ 413 et aucun appel ;
  - une réponse `200` de `peers` se relit en `PeerKeysView` (le type que lit `gateway_client.rs:82`).
- [ ] **Step 3:** seeds : un corps JSON valide par route POST (construits à partir des types — `GatewayTransitionPublished` est trivial ; pour les objets signés, sérialiser une valeur construite par les helpers de test d'`aether` si accessibles, sinon un JSON de la bonne forme aux signatures fausses : il doit atteindre le handler car la route ne vérifie pas la signature), préfixés des deux octets ; un chemin inconnu ; une identité valide (clé WireGuard de test **non** réelle : 32 octets nuls en base64, comme `gateway_api.rs`).
- [ ] **Step 4:** `fuzz/Cargo.toml` + lockfile ; README ; exécution courte de 180 s (aucun crash ; `cov/ft/corp/exec/s` ; preuve que chaque route est atteinte avec un handler appelé — compteur temporaire non commité).
- [ ] **Step 5: commit** `test(fuzz): fuzz the private Astra channel routes`.
