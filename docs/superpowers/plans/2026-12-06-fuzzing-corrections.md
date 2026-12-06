# Corrections du fuzzing — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** rendre la campagne de fuzzing fiable (aucun faux positif), et faire porter les octets fuzzés sur des surfaces réelles, avec les invariants d'AGENTS.md comme oracles.

**Architecture:** corrections ciblées des cibles `fuzz/fuzz_targets/*`, un contrôle de borne dans `aether-key-negotiation::prepare_key_material`, la matrice d'autorisation de l'API sortie du fuzzing vers un test exhaustif de `helios-api`, documentation WSL du README.

**Tech Stack:** Rust (libFuzzer via `cargo-fuzz` 0.13.2, nightly, hors workspace), axum/tower pour l'API.

**Spec (conception courte, validée le 6 décembre 2026 par le responsable)** — constat de la campagne courte du 6 décembre (30 s par cible, `main` à `a9575e41`) :

1. `negotiation_material` plante : la cible tire `confirmation_timeout` dans 1–256 s (`1 + data[114]`), le protocole le borne à `MIN_CONFIRMATION_TIMEOUT_SECS..=MAX_CONFIRMATION_TIMEOUT_SECS` (1–45, `aether::key_negotiation`). `prepare_key_material` n'accepte que `> 0`, fait l'encapsulation ML-KEM, puis la dérivation revalide la réponse et rend `PublicError::Protocol`. Bug de la cible ; côté produit, la borne doit être vérifiée en tête de `prepare_key_material`, avant toute cryptographie (en `static_psk`, la gateway produirait sinon une réponse que le client refuse). L'appelant de production passe `DEFAULT_CONFIRMATION_TIMEOUT` (`heliosd/src/key_negotiation/protocol.rs:368`).
2. `gateway_api` : les octets fuzzés ne servent qu'à une requête refusée avant toute lecture du corps ; la partie autorisée est un espace fini (un octet de contrôle → 256 cas) que le fuzzing n'apporte rien à explorer (212 exec/s). La matrice d'autorisation devient un test exhaustif de `helios-api` ; la cible fuzzée envoie désormais ses octets comme **corps** de requêtes administrateur autorisées.
3. `gateway_config` vérifie « pas de NAT hors `Up` » mais pas le premier invariant de la section « Gateway and data plane » d'AGENTS.md, « Gateway traffic is allowed only for `TunnelState::Up` ». Forme exacte, déjà testée pour une politique dans `helios-firewall/src/ruleset/tests/egress.rs` (`tunnel_forward`, `IPV6_REJECTION`) : hors `Up`, aucune règle de la chaîne `forward` qui a l'interface du tunnel (`wg_iface`) en entrée n'a le verdict `accept`. Les règles d'autres interfaces (routage de pairs par une autre interface, p. ex. `nordlynx`) ne sont pas concernées.
4. README : sous WSL, `-print_funcs=0` et un plafond mémoire sont indispensables (sans eux, symbolisation à ~5 exec/90 s, et plusieurs processus avec le `-rss_limit_mb=2048` par défaut font tomber la VM).

Non-objectifs : réécrire les autres cibles ; changer le déclencheur CI (le cron hebdomadaire existe déjà, ne pas en ajouter) ; toucher `formal/`.

## Global Constraints

- Worktree `~/helios-wt/fuzzing`, branche `fix/fuzzing` ; compilation du workspace par `scripts/wsl-cargo` ; le fuzzing par `../scripts/wsl-cargo +nightly fuzz build --dev` / `fuzz run --dev` depuis `fuzz/` (profil dev : le trousseau de développement est refusé en release).
- Code, commentaires, journaux en anglais ; doc en français ; commits conventionnels en anglais avec la ligne `Co-Authored-By` de l'attribution du harnais ; pas de `TODO` ; aucune version modifiée à la main.
- Borne du délai de confirmation : `aether::key_negotiation::{MIN_CONFIRMATION_TIMEOUT_SECS, MAX_CONFIRMATION_TIMEOUT_SECS}` (1 et 45), jamais de littéraux.
- Erreur publique pour un délai hors borne : `PublicError::Protocol` (même classe que le contrôle `> 0` existant).
- Toute exécution de fuzzing locale : `-print_funcs=0 -rss_limit_mb=1024`, une cible à la fois, sous `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M`.

## Review Focus

1. Délai exactement à 45 s accepté, 46 refusé, 0 refusé — Task 1.
2. Un corps administrateur mal formé ne doit jamais produire de 5xx ni de commande — Task 2 (cible et test).
3. `CaptivePortal` est un état hors `Up` : l'invariant du forwarding s'y applique aussi, sauf si le rendu prouve le contraire (alors le dire et l'exclure explicitement) — Task 3.
4. Le test exhaustif d'autorisation doit couvrir IPv4 connue, IPv4 inconnue, IPv4 mappée en IPv6, IPv6 inconnue, avec et sans `Origin`, même origine et autre origine — Task 2.
5. Le fixture `thread_local` de `gateway_api` ne doit pas laisser fuir d'état d'une itération à l'autre (canaux vidés, drapeau admin remis) — Task 2.

---

### Task 1: borne du délai de confirmation (produit + cible)

**Files:**
- Modify: `crates/aether-key-negotiation/src/server.rs` (ou le fichier qui définit `prepare_key_material`), contrôle en tête, à la place du filtre `> 0`.
- Test: `crates/aether-key-negotiation/src/tests/material.rs`
- Modify: `fuzz/fuzz_targets/negotiation_material.rs` (calcul de `timeout`, ~l. 70)

**Interfaces:** inchangées (`prepare_key_material(request, gateway_wg_public_key, gateway_nonce, static_psk, confirmation_timeout: Duration) -> Result<PreparedKeyMaterial, PublicError>`).

- [ ] **Step 1: test qui échoue** `a_confirmation_timeout_outside_the_protocol_bounds_is_refused_before_any_cryptography` : avec la requête `static_psk` valide des tests voisins, `Duration::from_secs(u64::from(MAX_CONFIRMATION_TIMEOUT_SECS))` → `Ok` ; `MAX + 1` → `Err(PublicError::Protocol)` ; `0` → `Err(PublicError::Protocol)` ; même chose en `ml_kem` pour `MAX + 1`.
- [ ] **Step 2:** `scripts/wsl-cargo test -p aether-key-negotiation confirmation_timeout` → FAIL (le `MAX + 1` en `static_psk` passe aujourd'hui).
- [ ] **Step 3:** remplacer le filtre `> 0` par la plage `MIN..=MAX` ; dans la cible, `let timeout = Duration::from_secs(u64::from(MIN_CONFIRMATION_TIMEOUT_SECS + u32::from(data.get(114).copied().unwrap_or_default()) % MAX_CONFIRMATION_TIMEOUT_SECS));` (ou équivalent qui couvre exactement 1..=45).
- [ ] **Step 4:** `scripts/wsl-cargo test -p aether-key-negotiation` → PASS ; clippy `-p aether-key-negotiation --all-targets --all-features -- -D warnings` ; fmt. Rejouer l'entrée qui plantait (artefact de la campagne courte du 6 décembre) : `cd fuzz && ../scripts/wsl-cargo +nightly fuzz run --dev negotiation_material <artefact> -- -print_funcs=0 -rss_limit_mb=1024` → pas de plantage.
- [ ] **Step 5: commit** `fix(key-negotiation): refuse a confirmation timeout outside the protocol bounds` (produit + test + cible).

### Task 2: autorisation de l'API — test exhaustif, et corps fuzzés

**Files:**
- Test: `crates/helios-api/src/security_tests.rs` (helpers `state()`, `admin_request` voisins)
- Modify: `fuzz/fuzz_targets/gateway_api.rs`

**Interfaces:** aucune nouvelle API produit.

- [ ] **Step 1: test** `every_admin_mutation_requires_an_admin_peer_a_known_source_and_a_matching_origin` : énumère `admin ∈ {true,false}` × source ∈ {`100.64.1.2` (connue), `100.64.1.3` (inconnue), `::ffff:100.64.1.2` (connue, mappée), `2001:db8::2` (inconnue)} × origine ∈ {absente, même origine, autre origine} × action ∈ {`/api/tunnel/start`, `/api/tunnel/stop`, `/api/captive-portal/release`, `/api/split-tunnel` avec un corps valide, `/api/firewall/rules` avec un corps valide} ; attendu : autorisé ⇔ `admin && connue && (pas d'Origin || même origine)` ; autorisé → `200` et exactement une commande de la bonne variante (`Connect`, `Disconnect`, `AcknowledgeCaptivePortal`, `SetSplitTunnel(_)`, `ApplyFirewallRules(_)`) ; refusé → `401` ou `403` et aucune commande. Reprendre la construction de la cible actuelle (`ConnectInfo`, en-têtes `Host`/`Origin`). Ce test documente le comportement actuel : il doit passer d'emblée ; s'il échoue, c'est un écart produit à signaler (NEEDS_CONTEXT), pas à corriger en silence.
- [ ] **Step 2:** `scripts/wsl-cargo test -p helios-api every_admin_mutation` → PASS.
- [ ] **Step 3: cible** : garder la requête non authentifiée (source `192.0.2.1`, `Origin` tiré des octets) ; remplacer la boucle des 64 octets de contrôle par : le premier octet choisit la route parmi `/api/split-tunnel`, `/api/firewall/rules`, `/api/peers` (et toute autre route POST administrateur JSON de `helios-api` que le routeur expose, à lister dans le rapport), le reste des octets est le **corps**, envoyé par le pair administrateur connu sans `Origin`. Oracles : statut jamais `5xx` ; si `2xx`, au plus une commande et une seule ; si `4xx`, aucune commande ; aucun `InstallPskRequest` ; canaux vides en fin d'itération ; drapeau `admin` remis à `true` à chaque itération.
- [ ] **Step 4:** build et 30 s de la cible (contraintes globales) ; aucun plantage ; noter exec/s dans le rapport.
- [ ] **Step 5: commit** `test(helios-api): enumerate the admin authorization matrix` puis `test(fuzz): fuzz the bodies of authorized admin requests`.

### Task 3: invariant du forwarding hors `Up` dans `gateway_config`

**Files:**
- Modify: `fuzz/fuzz_targets/gateway_config.rs` (`exercise`)

- [ ] **Step 1:** dans la boucle des états, si `state != TunnelState::Up` : `assert!(!rules.chain(ChainKind::Forward).any(|r| r.matches.contains(&Match::InIface(policy_wg_iface.clone())) && r.verdict == Verdict::Accept))` (nommer l'interface depuis la politique ou `config.wg_iface` ; types de `helios_firewall::ruleset`). Vérifier dans `helios-firewall/src/ruleset.rs` que `CaptivePortal` n'ouvre pas le forwarding du tunnel ; sinon l'exclure explicitement et l'écrire dans le rapport. Ne pas itérer `rules.rules` après l'avoir consommé (adapter l'ordre).
- [ ] **Step 2:** build et 30 s de la cible ; aucun plantage.
- [ ] **Step 3: commit** `test(fuzz): hold the tunnel forwarding shut outside Up`.

### Task 4: README du fuzzing sous WSL

**Files:**
- Modify: `fuzz/README.md` (paragraphe « Sous WSL »)

- [ ] **Step 1:** décrire la commande WSL complète : `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev <cible> -- -max_total_time=180 -print_funcs=0 -rss_limit_mb=1024`, une cible à la fois, et pourquoi (symbolisation, mémoire de la VM).
- [ ] **Step 2: commit** `docs(fuzz): run campaigns under WSL without taking the VM down`.

### Task 5: campagne courte et régression

- [ ] **Step 1:** campagne courte 30 s par cible sur la tête de branche (script de campagne courte) : 13 cibles sans plantage.
- [ ] **Step 2:** `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 bash scripts/regression.sh` → vert.

### Task 6: `fuzz/Cargo.lock` suivi par les montées de version

Constat (6 décembre, sur `main` à `a9575e41`) : `fuzz/Cargo.lock` porte encore `aether 5.2.3` alors que le manifeste est en 5.4.0 ; l'étape CI `cargo +nightly metadata --locked` (`fuzz.yml`, « Vérifier les targets ») échoue donc avec `cannot update the lock file ... because --locked was passed`. Cause : `scripts/version.py` (`apply`, `version_files`) ne réécrit que le `Cargo.lock` racine ; le crate `fuzz/` est hors workspace et a son propre lockfile.

**Files:**
- Modify: `scripts/version.py` (`version_files`, `apply`)
- Test: `scripts/tests/test_version.py`
- Modify: `fuzz/Cargo.lock` (resynchronisé)

- [ ] **Step 1: test qui échoue** dans `scripts/tests/test_version.py`, sur le modèle des tests voisins de `apply`/`version_files` : un dépôt synthétique avec `Cargo.lock` et `fuzz/Cargo.lock` contenant le même membre en version ancienne ; après `apply`, les deux lockfiles portent la nouvelle version, et une entrée registre de même nom (avec ligne `source`) reste intacte ; `version_files` liste `fuzz/Cargo.lock` quand il existe. Absent → `apply` ne plante pas et `version_files` ne le liste pas.
- [ ] **Step 2:** `python3 -m pytest scripts/tests/test_version.py -q` (ou la commande que le fichier de test documente) → FAIL.
- [ ] **Step 3:** réutiliser `set_lock_versions` pour `fuzz/Cargo.lock` s'il existe ; l'ajouter à `version_files` s'il existe. Aucune autre logique.
- [ ] **Step 4:** tests → PASS. Resynchroniser `fuzz/Cargo.lock` : `cd fuzz && cargo +nightly metadata --offline --format-version 1 >/dev/null` ; le diff ne doit changer que des versions de membres du dépôt (entrées sans ligne `source`) — sinon annuler et signaler. Puis `cargo +nightly metadata --locked --format-version 1 >/dev/null` → exit 0.
- [ ] **Step 5: commit** `fix(version): keep the fuzz lockfile in step with workspace bumps`.
