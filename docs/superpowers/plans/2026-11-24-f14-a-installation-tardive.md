# F14-a — Installation tardive d'une rotation de CA : plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une transition `CA-PQ` ou CA TLS déjà signée s'installe sur la gateway jusqu'à `not_after` exclu, et la reprise d'Orion la pose sans clé.

**Architecture:** les deux machines à états d'`aether` reçoivent une limite d'installation que chaque appelant nomme ; le registre de la gateway passe `Retirement`, le poste passe `Activation`. La table de reprise d'Orion compare à `not_after` au lieu d'`activation_at`, et l'IHM nomme le retard.

**Tech Stack:** Rust (aether, helios-provisioning, heliosd, orion-core, astra-operator, orion), TypeScript/React (apps/orion, vitest).

**Spec:** `docs/superpowers/specs/2026-11-24-f14-a-installation-tardive-design.md`

## Global Constraints

- Limites exactes : `Activation` refuse si `now_unix >= activation_at` ; `Retirement` refuse si `now_unix >= not_after`.
- Le comportement et les messages des **postes** ne changent pas : `"CA rotation activates in the past"`, `"TLS CA rotation activates in the past"`.
- Messages de `Retirement` : `"CA rotation retires in the past"`, `"TLS CA rotation retires in the past"` (`CertificateError::IllegalStateTransition`).
- Ordre des contrôles inchangé : révocation, rejeu (`AlreadyPresent`), rotation en cours, `verify`, puis limite.
- Aucun nouvel objet signé, aucune route, option ni dépendance ; aucune clé demandée par la reprise ; aucune transition d'identité gateway (`install_transition`) touchée.
- `with_retained_outgoing_ca_pq` reste réservé aux révocations.
- Textes d'IHM exacts : « Installation en retard : possible jusqu'au … » (apostrophe `’` comme les textes voisins) ; « Délai d’installation passé : à vérifier à la connexion » (inchangé) ; « Délai dépassé le `not_after`. Intervention manuelle requise. »
- Commentaires de code et journaux en anglais, documentation et IHM en français.
- Builds et tests Rust : `CARGO_BUILD_JOBS=2 scripts/wsl-cargo …`. Ne jamais modifier une version à la main. Commits `feat`/`docs`/`test` sans `!`.

## Review Focus

1. **La règle des postes relâchée par erreur :** un poste doit refuser à `activation_at`. Test : Task 1, `a_client_still_refuses_a_ca_rotation_from_activation`.
2. **Bornes exactes :** accepté à `not_after - 1`, refusé à `not_after`. Tests : Tasks 1 et 3.
3. **Horloge du poste en retard sur celle de la gateway, ou gateway ancienne :** `409`, journal conservé, aucune boucle. Test : Task 3, `a_late_install_refused_by_the_gateway_keeps_the_journal`.
4. **Objet forgé présenté en retard :** les refus de `verify` restent. Test : Task 1, `a_late_install_still_verifies_everything`.
5. **Journal `Signed` après `activation_at` :** Astra ne l'a peut-être jamais reçu ; ne pas promettre une installation. Test : Task 4, `a late signed journal only asks to be checked`.

---

### Task 1: Limite d'installation dans les machines à états et leurs appelants

**Files:**
- Modify: `crates/aether/src/certificates/state/mod.rs` (après `InstallOutcome`), `state/gateway_identity.rs:522`, `state/client_identity.rs:21`
- Modify: `crates/helios-provisioning/src/certificates/transitions.rs:26`, `trust.rs:20`, `crates/orion-core/src/certificates.rs:337,347`
- Modify (appelants de test) : `crates/astra/src/door/tests/overlap_revocation.rs:206`, `crates/aether/src/certificates/state/tests.rs` (2048, 2088, 2110, 2196, si le helper appelle la fonction)
- Test: `crates/aether/src/certificates/state/tests.rs`, `crates/helios-provisioning/src/certificates/tests/{transitions,trust}.rs`, `crates/orion-core/src/certificates/tests.rs`

**Interfaces:**
- Produces: `pub enum aether::certificates::state::InstallLimit { Activation, Retirement }` (`Debug, Clone, Copy, PartialEq, Eq`), avec `pub(crate) fn instant(self, window: &TransitionWindow) -> u64`
- Produces: `GatewayIdentityState::apply_ca_transition(&mut self, transition, ledger, limit: InstallLimit, now_unix)` ; `ClientTlsCaState::apply_transition(&mut self, transition, ca_pq, trust_domain_id, ca_epoch, ledger, limit: InstallLimit, now_unix)`. Les signatures du registre (`install_ca_transition`, `install_client_tls_ca_transition`) ne changent pas.

- [ ] **Step 1: Tests qui échouent.** `aether`, un module par CA, transitions signées par les fixtures existantes :
  - `retirement_accepts_from_activation_until_not_after` : `Installed` à `activation_at` et à `not_after - 1` (états neufs) ; `Err(IllegalStateTransition("… retires in the past"))` à `not_after`, état inchangé.
  - `activation_refuses_from_activation` : `Err(IllegalStateTransition("… activates in the past"))` à `activation_at`.
  - `a_late_install_is_acceptable_at_once_and_promoted_at_not_after` : après installation à `activation_at + 1`, `acceptable_anchors(activation_at + 1)` a 2 éléments ; la promotion rend `false` à `not_after - 1`, `true` à `not_after`, et l'époque avance de 1.
  - `a_late_install_still_verifies_everything` : signature altérée, époque +2, ancre révoquée au `TrustLedger`, rotation déjà en cours : toutes `Err` à `activation_at + 1` sous `Retirement`.
  - `a_late_replay_is_already_present` : même transition rejouée à `activation_at + 1` → `AlreadyPresent`.

  `helios-provisioning` : `a_late_ca_transition_is_persisted` et `a_late_client_tls_ca_transition_is_persisted` (installer en retard, rouvrir le registre, l'ancre suivante y est) ; `a_transition_past_not_after_writes_nothing` pour chaque CA (octets du fichier identiques).

  `orion-core` : `a_client_still_refuses_a_ca_rotation_from_activation`, pour les deux objets par `apply`.
- [ ] **Step 2: Constater l'échec.** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p aether --all-features certificates::state` → ne compile pas (`InstallLimit` absent).
- [ ] **Step 3: Implémenter** l'enum et le paramètre. Adapter les docs de `install_ca_transition` (« or one whose activation is already in the past » → retrait). Tous les appelants de production hors registre passent `Activation`.
- [ ] **Step 4: Vérifier.** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p aether -p helios-provisioning -p orion-core -p astra --all-features` → PASS ; clippy `-D warnings` sur ces crates, `--all-targets --all-features` ; `cargo fmt --check`.
- [ ] **Step 5: Commit** `feat(aether): let the gateway install a CA rotation until its retirement`

### Task 2: Gateway : journal et chemins d'installation

**Files:**
- Modify: `crates/heliosd/src/certificates/gateway_identity.rs:186-258`, `crates/heliosd/src/commands/trust.rs:136,220`
- Test: `crates/heliosd/src/certificates/tests.rs` (près de 1713), `crates/heliosd/src/commands/trust/command_tests.rs` (près de 300)

**Interfaces:**
- Consumes: registre de Task 1, signatures inchangées.

- [ ] **Step 1: Tests qui échouent ou gardent.** Route CA TLS (`certificates/tests.rs`) : `a_late_client_tls_ca_transition_is_installed_through_the_tunnel` : fenêtre dont `activation_at` est passé et `not_after` futur → `Ok`, `already_present == false` ; rejouée → `already_present == true`. Même chose pour la CA-PQ, `a_late_ca_transition_is_installed_through_the_tunnel`. Commandes hors ligne : `a_late_rotation_installs_offline` (CA-PQ) et un cas passé `not_after` → erreur contenant `retires in the past`.
- [ ] **Step 2: Lancer.** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p heliosd late` ; un test déjà vert grâce à Task 1 est une garde, le dire dans le rapport.
- [ ] **Step 3: Implémenter le journal.** Si `outcome == Installed` et `now >= activation_at` : `tracing::warn!` distinct qui dit que l'installation est tardive et porte `not_after`. Pour la CA TLS, il ajoute que `heliosd` doit redémarrer pour offrir la racine suivante. Les commandes hors ligne font de même sur leur `warn!`. Aucun redémarrage automatique.
- [ ] **Step 4: Vérifier.** `test -p heliosd --all-features`, clippy `-D warnings`, fmt.
- [ ] **Step 5: Commit** `feat(heliosd): report a late CA rotation install`

### Task 3: Reprise d'Orion

**Files:**
- Modify: `crates/astra-operator/src/rotation_journal.rs` (`next_step`, doc de `InstallDeadlinePassed`, doc de module l. 14-20), `crates/astra-operator/src/operations/rotation.rs:76`, `apps/orion/src-tauri/src/operator/rotations.rs` (docs de `JournalView`)
- Test: `rotation_journal.rs` (~1490-1515), `operations/rotation/tests.rs` (1845, 2276, 2655), `apps/orion/src-tauri/src/operator/ceremony/rotation/tests.rs` (2096, 3403)

**Interfaces:**
- Produces: `next_step` : journal `Applied`, ancre nommée autre que la suivante → `InstallDeadlinePassed` si `facts.now >= journal.not_after`, sinon `Install`. `GatewayAnchor::Named(next)` reste testé avant l'horloge.

- [ ] **Step 1: Tests.**
  - `applied_late_installs_until_not_after` : `Install` à `ACTIVATION`, `NOT_AFTER - 1` ; `InstallDeadlinePassed` à `NOT_AFTER` (remplace `applied_past_activation_and_not_on_the_gateway_is_a_dead_end`).
  - `advance` : `a_late_resume_installs_and_finishes`, pour les deux CA et pour un journal sans campagne : installation refusée (503) à `NOW`, reprise à `activation_at` → un seul appel d'installation, `Finished`, aucun toucher de clé.
  - `a_late_install_refused_by_the_gateway_keeps_the_journal` : `install_refused = Some(409)` à `activation_at` → `Err`, journal identique sur disque ; côté Tauri `Refusal::GatewayRefused { status: 409 }`.
  - Les tests existants du blocage (1845, 2276, 2655 ; Tauri 2096, 3403) passent à `journal.not_after` et gardent leurs autres assertions.
- [ ] **Step 2: Constater l'échec.** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p astra-operator rotation` → FAIL sur les nouveaux tests.
- [ ] **Step 3: Implémenter** la comparaison, puis corriger les commentaires périmés : la transition reste la seule copie ; on ne re-signe pas une époque qu'Astra tient déjà ; `MIN_PREPARE_DAYS` garde sa valeur `1`, sa raison devient le délai laissé aux postes.
- [ ] **Step 4: Vérifier.** `test -p astra-operator -p orion --all-features`, clippy `-D warnings`, fmt.
- [ ] **Step 5: Commit** `feat(orion): resume a CA rotation install until its retirement`

### Task 4: Textes de l'IHM

**Files:**
- Modify: `apps/orion/src/views/astra/rotationRows.ts` (58-62, 240-262, 720-770), `apps/orion/src/views/astra/RotationSteps.tsx:296-345`, commentaire de `AstraView.tsx:418`
- Test: `rotationRows.test.ts`, `RotationSteps.test.tsx`, `AstraView.test.tsx`, `OperatorCeremony.refusals.test.ts`

**Interfaces:**
- Produces: `export function installLine(journal: Pick<RotationJournalView, 'stage' | 'activationAt' | 'notAfter'>, now: number): string`, employée par `resumeRow`, `journalLine` et `RotationSteps` :

| Condition | Texte |
| --- | --- |
| `now < activationAt` | `installation avant le <activationAt>` / `à installer avant le …`, formes actuelles conservées à leur place |
| `activationAt <= now < notAfter`, étape `accepted` ou `applied` | `Installation en retard : possible jusqu’au <formatDateTime(notAfter)>` |
| `activationAt <= now < notAfter`, étape `signed` | `INSTALL_DEADLINE_TO_CHECK` |
| `now >= notAfter` | `INSTALL_DEADLINE_TO_CHECK` |

  (`installLine` rend les trois dernières lignes ; l'appelant garde sa propre forme avant `activationAt`.) `stopSentence('install_deadline_passed', journal)` rend `Délai dépassé le <formatDateTime(notAfter)>. Intervention manuelle requise.` sans « Coupure le ».

- [ ] **Step 1: Tests.** Chaque ligne du tableau, aux bornes `activationAt`, `notAfter - 1`, `notAfter`, dans `journalLine` et `resumeRow` ; `a late signed journal only asks to be checked` ; avertissement de `RotationSteps` en retard non bloquant, et « À installer avant le » absent une fois `activationAt` passé ; `stopSentence` porte la date de `notAfter` et plus « Coupure ».
- [ ] **Step 2: Constater l'échec.** `npm run test:unit --prefix apps/orion` → FAIL.
- [ ] **Step 3: Implémenter.** `RotationSteps` n'a pas toujours de journal : sans journal, l'étape est `applied` si `deposited`, sinon `signed`.
- [ ] **Step 4: Vérifier.** `npm run test:unit --prefix apps/orion` et `npm run build --prefix apps/orion` → PASS.
- [ ] **Step 5: Commit** `feat(orion): say how long a late CA rotation can still install`

### Task 5: Documentation

**Files:**
- Modify: `docs/specification/ROTATION-CERTIFICATS.md` (§9.2, §9.4), `docs/RENOUVELLEMENT-CERTIFICATS.md` (~1376), `docs/ROADMAP.md` (F14-a), `docs/superpowers/specs/2026-11-04-f14-lot5b-rotations-design.md` (§5.4 et §10.8, renvoi d'une ligne chacun), `docs/testing/MANUAL-TESTING.md` (recette « R. F14-a », à côté de « Q. F5 » et dans sa forme)

- [ ] **Step 1: Écrire.** §9.2 et §9.4 : la gateway installe une transition jusqu'à `not_after` exclu, vérifications inchangées ; le poste refuse à partir d'`activation_at` (§8.1.1). RENOUVELLEMENT : remplacer la limite par la règle des 37 jours, le redémarrage de `heliosd` pour la CA TLS, la gateway à jour avant Orion, et l'impasse restante après `not_after`. ROADMAP : « implémenté sur `feat/f14a-installation-tardive` », validation sur cible à faire. Recette : rotation acceptée, gateway hors d'atteinte jusqu'après `activation_at`, reconnexion, installation constatée, et refus après `not_after`.
- [ ] **Step 2: Vérifier.** `grep -rn "n'a pas de réparation" docs --include=*.md` ne rend plus que les deux specs datées, avec leur renvoi.
- [ ] **Step 3: Commit** `docs: late CA rotation install`
