# Orion headless Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `orion --headless` sous Linux sert le canal du moteur sur stdin/stdout, avec un coffre de test, pour qu'une campagne Python pilote le vrai Orion et vérifie le slot PSK des deux côtés.

**Architecture:** Une feature `headless` relayée `orion → orion-engine → orion-core`. `orion-core` porte la racine de test et le scellement de test des identités ; `orion-engine` un constructeur `EngineService::open_headless` ; le binaire `orion` un aiguillage `--headless` qui appelle `serve_until` sur stdin/stdout. Une bibliothèque Python parle ce canal ; `target_campaign.py` s'en sert.

**Tech Stack:** Rust (tokio, serde_json, aether-vault), Python 3 bibliothèque standard.

**Spec:** `docs/superpowers/specs/2026-12-01-orion-headless-design.md`

## Global Constraints

- Linux seulement : tout le code nouveau est sous `#[cfg(all(feature = "headless", not(windows)))]` (ou `target_os = "linux"` là où le backend l'exige). `compile_error!` si `headless` est activé pour `target_os = "windows"`.
- Aucun changement de comportement sans la feature : `EngineService::open`, la fenêtre, `engine_host`, le format DPAPI ne bougent pas. `PROTOCOL_VERSION` reste `4`, aucune nouvelle `EngineCommand`, aucun nouveau champ de vue.
- Jeton : variable `ORION_HEADLESS_TOKEN`, 64 chiffres hexadécimaux, lue par `SessionToken::parse`, dans `main` avant tout runtime ou thread, non retirée.
- Coffre persistant : `--vault-dir` et `--vault-key` toujours ensemble ; clé = fichier de 32 octets bruts, propriétaire = utilisateur courant, mode exactement `0600`, pas un lien symbolique ; dossier existant, propriétaire = utilisateur courant, mode `0700`. Orion ne crée jamais le fichier de clé.
- Coffre éphémère : racine de 32 octets tirée par `aether::random`, jamais écrite ; dossier `0700` sous `$XDG_RUNTIME_DIR`, à défaut `std::env::temp_dir()`, effacé à la sortie.
- Avertissement `WARN` à chaque démarrage, texte exact : `COFFRE DE TEST : aucune protection des secrets ; machine d'essai seulement` (suivi du chemin du coffre persistant s'il y en a un).
- stdout ne porte que des trames ; journal dans `<dossier du coffre>/orion.log` ou `--log <fichier>`.
- Fin de session (fin de stdin, `SIGTERM`, `SIGINT`) : `Disconnect`, puis `LockEvent::EngineExit`, puis effacement du coffre éphémère, code `0`. Trame illisible ou trop grande : même démontage, code non nul.
- Messages utilisateur en français ; commentaires et noms de code en anglais, comme le dépôt.
- Builds : `CARGO_BUILD_JOBS=2 scripts/wsl-cargo …`, jamais un `target/` local.
- Aucun PSK ni clé privée dans un journal, un rapport ou un message d'erreur, côté Rust comme côté Python.

## Review Focus

- Un fichier de clé ou un dossier aux mauvais droits ou au mauvais propriétaire doit être refusé avant toute lecture du coffre (tâche 1).
- Le coffre éphémère ne doit rien laisser de lisible : dossier effacé à la sortie normale, et une racine différente à chaque lancement (tâches 1 et 3).
- Un `--dry-run` absent avec une build sans `wireguard` doit refuser au lieu de simuler en silence (tâche 3).
- Toute identité scellée hors fenêtre (`for_current_user` dans `certificate_*`, `trust_update`) doit passer par le scellement de test une fois installé, pas par le stub DPAPI qui refuse (tâche 1).
- La bibliothèque Python ne doit jamais bloquer pour toujours : chaque attente a un délai, et la fermeture finit par `SIGKILL` (tâche 4).

---

### Task 1: orion-core — racine de test, scellement de test, emplacements

**Files:**
- Modify: `crates/orion-core/Cargo.toml` (feature `headless = []`)
- Create: `crates/orion-core/src/vault/test_root.rs` (+ `mod` dans `vault/mod.rs` sous cfg)
- Modify: `crates/orion-core/src/identity_store.rs` (`seal`/`unseal` hors Windows)
- Modify: `crates/orion-core/src/protected_root.rs` (`install` sous cfg headless, `EnginePaths::under_test_vault`)
- Test: `crates/orion-core/src/vault/test_root/tests.rs`, tests dans `identity_store` et `protected_root`

**Interfaces:**
- Produces:
  - `pub struct TestRoot` : `TestRoot::ephemeral() -> Result<TestRoot, String>` (crée le dossier et tire la racine), `TestRoot::persistent(dir: &Path, key_file: &Path) -> Result<TestRoot, String>` (contrôles des Global Constraints, lit la clé), `fn dir(&self) -> &Path`, `fn is_ephemeral(&self) -> bool`, `fn provider(&self) -> Box<dyn RootKeyProvider>`, `fn identity_key(&self) -> Zeroizing<[u8; 32]>`. `Drop` efface le dossier s'il est éphémère.
  - `pub struct TestRootKeyProvider` (`RootKeyProvider`, `hardware_backed() == false`).
  - `pub fn install_test_sealing(key: Zeroizing<[u8; 32]>) -> Result<(), String>` dans `identity_store` (une seule fois par processus, `OnceLock`).
  - `EnginePaths::under_test_vault(dir: &Path) -> EnginePaths` : `root = dir`, `vault = dir/vault`, `config = dir/profiles.toml`, `identities = dir/identities`, `log = dir/orion.log`, `user_sid = None`, `user_process = None`.
  - `protected_root::install` disponible aussi sous `cfg(all(feature = "headless", not(windows)))`.

- [ ] **Step 1: Write the failing tests** (`test_root/tests.rs`)
  - `ephemeral_roots_differ_and_dir_is_private` : deux `TestRoot::ephemeral()` donnent deux `root_key()` différentes ; le dossier existe en mode `0o700`.
  - `ephemeral_dir_is_removed_on_drop`.
  - `persistent_reads_the_key_and_is_stable` : clé de 32 octets en `0600`, dossier `0700` ; deux `persistent(..)` donnent la même racine.
  - `persistent_refuses_bad_key_files` : 31 octets, 33 octets, mode `0640`, lien symbolique, fichier absent ; chacun `Err` dont le message nomme le chemin et la raison, et le fichier absent n'est pas créé.
  - `persistent_refuses_a_shared_dir` : dossier en `0755` refusé.
  - `provider_is_not_hardware_backed`.
- [ ] **Step 2: Write the failing tests** (`identity_store`, `#[cfg(all(test, feature = "headless", not(windows)))]`)
  - `test_sealing_round_trips` : après `install_test_sealing(k)`, `unseal(&seal(b"x")?)? == b"x"`.
  - `test_sealed_blob_is_not_plaintext_and_is_domain_bound` : le blob ne contient pas le clair ; `aether_vault::open` avec un autre domaine refuse.
  - Sans installation, `seal` répond toujours `UnsupportedPlatform` (test dans un processus séparé : `#[test]` qui n'installe rien, dans un binaire de test différent, ou contrôle de la fonction interne `sealing_key()` qui rend `None`).
- [ ] **Step 3: Run** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --features headless test_root identity_store` — Expected: FAIL (types absents).
- [ ] **Step 4: Implement.**
  - `TestRootKeyProvider::root_key` rend la racine en mémoire (`DeviceRootKey::from_unwrapped`).
  - Le scellement de test utilise `aether_vault::seal`/`open` avec `Unlock::Key`, le domaine `"orion-headless-identity-v1"` et un `Context` vide ; la clé d'identité est dérivée de la racine (HKDF-SHA-512 ou la dérivation déjà présente dans `vault::keys`, étiquette `"orion-headless identity"`), jamais la racine elle-même.
  - `seal`/`unseal` hors Windows : sous la feature, si `install_test_sealing` a été appelé, scellement de test ; sinon l'erreur actuelle, inchangée.
  - Les contrôles de droits utilisent `std::os::unix::fs::MetadataExt` (`uid`, `mode`) et `symlink_metadata`, comparés à `libc::geteuid()` ou à l'équivalent déjà employé dans le dépôt.
- [ ] **Step 5: Run** la même commande, puis `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --all-features` et `clippy -p orion-core --all-targets --all-features -- -D warnings`, plus `clippy -p orion-core --all-targets -- -D warnings` (sans feature). Expected: PASS, aucun avertissement.
- [ ] **Step 6: Commit** `feat(orion-core): add the headless test vault and identity sealing`

### Task 2: orion-engine — `EngineService::open_headless`

**Files:**
- Modify: `crates/orion-engine/Cargo.toml` (feature `headless = ["orion-core/headless"]`)
- Modify: `crates/orion-engine/src/service.rs`
- Test: `crates/orion-engine/src/service/headless_tests.rs`

**Interfaces:**
- Consumes: `TestRoot`, `EnginePaths::under_test_vault`, `install_test_sealing` (tâche 1).
- Produces: `pub fn open_headless(root: &TestRoot, backend: Arc<dyn VpnBackend>, log_path: Option<PathBuf>, app_version: &'static str) -> Result<Arc<EngineService>, String>` sous `cfg(all(feature = "headless", not(windows)))`.

- [ ] **Step 1: Write the failing tests** (backend `DryRunBackend::default()`, `TestRoot::ephemeral()`)
  - `headless_posture_states_no_hardware` : `VaultPosture` → `hardware_backed == false`, dérogations logiciel et volume posées.
  - `headless_profile_survives_a_reopen_with_the_same_key` : `TestRoot::persistent`, `SaveProfile` d'un brouillon valide, nouveau `open_headless` sur le même dossier et la même clé, `GetConfig` liste le profil.
  - `headless_profile_is_unreadable_under_another_key` : même dossier, autre clé : le profil n'est pas lu (erreur ou liste vide, mais jamais le contenu).
  - `headless_paths_stay_in_the_test_vault` : après `SaveProfile`, aucun fichier hors de `root.dir()` (comparer `HOME` temporaire vide avant/après).
  - `headless_nomad_is_refused` : `MakeNomad` → `Err`.
- [ ] **Step 2: Run** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-engine --features headless headless` — Expected: FAIL.
- [ ] **Step 3: Implement** `open_headless` en factorisant `assemble` : un paramètre interne qui choisit le fournisseur de racine et les deux dérogations, de sorte que le chemin de `open` reste identique ligne pour ligne dans son comportement. `open_headless` : `install_test_sealing(root.identity_key())`, `protected_root::install(EnginePaths::under_test_vault(root.dir()))`, pas de `relocate_legacy_vault`, pas de `LocalSettings::load`, `allowing_software_keystore(true)`, `allowing_unencrypted_volume(true)`, l'avertissement exact des Global Constraints. Les tests existants de `open` passent sans modification.
- [ ] **Step 4: Run** la commande du step 2, puis `test -p orion-engine --all-features` et `clippy -p orion-engine --all-targets --all-features -- -D warnings`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(orion-engine): open the engine on the headless test vault`

### Task 3: binaire orion — aiguillage `--headless`

**Files:**
- Modify: `apps/orion/src-tauri/Cargo.toml` (feature `headless = ["orion-engine/headless"]`)
- Create: `apps/orion/src-tauri/src/headless.rs` (+ `headless/tests.rs`)
- Modify: `apps/orion/src-tauri/src/main.rs` (aiguillage avant `init_logging` et le serveur Vite ; `compile_error!` Windows ; troisième point du commentaire d'en-tête)

**Interfaces:**
- Consumes: `open_headless` (tâche 2), `TestRoot` (tâche 1), `orion_engine::serve::serve_until`, `SessionToken::parse`.
- Produces:
  - `HeadlessArgs::parse(args: &[String]) -> Result<Option<HeadlessArgs>, String>` (`None` si `--headless` absent) ; champs `vault: Option<(PathBuf, PathBuf)>`, `dry_run: bool`, `log: Option<PathBuf>`.
  - `pub fn run(args: HeadlessArgs, token: SessionToken) -> i32`.
  - `async fn run_session<R, W>(reader: R, writer: W, token: &SessionToken, engine: Arc<EngineService>, stop: impl Future<Output = ()>) -> i32` : testable sur `duplex`.
  - Codes de sortie : `0` fin propre, `BAD_ARGUMENTS` (existant) pour les arguments, et deux nouveaux à côté de ceux de `lifecycle` : `HEADLESS_STARTUP_FAILED = 70`, `HEADLESS_SESSION_BROKEN = 71`.

- [ ] **Step 1: Write the failing tests**
  - `parse_*` : sans `--headless` → `None` ; `--headless` seul ; `--vault-dir` sans `--vault-key` → `Err` ; option inconnue → `Err` ; `--dry-run` et `--log` lus.
  - `session_answers_get_state` : sur `tokio::io::duplex`, `Hello` avec le bon jeton puis `Request{GetState}` → `Reply` `Ok`.
  - `session_refuses_a_wrong_token` : `run_session` rend `HEADLESS_SESSION_BROKEN`.
  - `session_end_disconnects_and_exits_zero` : `SaveProfile`, `Connect` (dry-run), fermeture du côté client → code `0`, et `GetState` d'un second moteur sur le même coffre persistant montre le tunnel non monté.
  - `malformed_frame_exits_non_zero`.
- [ ] **Step 2: Run** `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion --features headless headless` — Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `main` : lit `ORION_HEADLESS_TOKEN` et `HeadlessArgs` en premier ; sans feature, `--headless` → message « mode headless absent de cette build » et `BAD_ARGUMENTS`.
  - `run` : `TestRoot` (persistant ou éphémère), journal fichier (`init_logging(Some(...))`), `aether::random::configure()`, backend : `--dry-run` → `DryRunBackend`, sinon `default_backend()` et refus si la build n'a pas `wireguard` (message nommé, `HEADLESS_STARTUP_FAILED`), `open_headless`, runtime tokio, `run_session(stdin, stdout, ...)` avec `stop` = `SIGTERM` ou `SIGINT` (`tokio::signal::unix`).
  - Après la session : `engine.handle(EngineCommand::Disconnect, &queue)`, puis `engine.on_lock_event(LockEvent::EngineExit, &queue)`, puis `drop(root)`.
- [ ] **Step 4: Run** la commande du step 2, puis `CARGO_BUILD_JOBS=2 scripts/wsl-cargo build -p orion --features headless`, `clippy -p orion --all-targets --features headless -- -D warnings` et `clippy -p orion --all-targets -- -D warnings`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(orion): serve the engine channel headless on stdin and stdout`

### Task 4: bibliothèque Python et régression

**Files:**
- Create: `scripts/orion_headless.py`
- Create: `scripts/tests/test_orion_headless.py`
- Modify: `scripts/regression.sh` (une étape avant l'audit)

**Interfaces:**
- Consumes: le binaire de la tâche 3.
- Produces: `OrionHeadless(binary, vault_dir=None, vault_key=None, dry_run=False, log=None)` (contexte), `call(command: dict, timeout: float = 30) -> dict`, `wait_event(predicate, timeout: float = 60) -> dict`, `close(timeout: float = 15) -> int`, `EngineError(Exception)`, `PROTOCOL_VERSION = 4`. Une commande est le dict sérialisé par serde, par exemple `{"command": "get_state"}` : le réalisateur relève la forme exacte dans `command/tests.rs` (`command_name`) et l'écrit dans la docstring.

- [ ] **Step 1: Write the failing tests** (`unittest`)
  - `test_protocol_version_matches_rust` : lit `crates/orion-engine/src/wire.rs`, extrait `PROTOCOL_VERSION`, égal à la constante Python.
  - Contre un faux moteur (petit script Python lancé en sous-processus, qui joue `Hello`, répond et pousse un événement) : `call` rend la réponse ; une réponse `Err` lève `EngineError` ; `wait_event` rend l'événement voulu et met de côté les autres ; `wait_event` lève `TimeoutError` qui liste les types vus ; `close` sur un faux moteur qui ignore stdin finit par le tuer et rend un code non nul.
  - `test_real_binary_dry_run` : ignoré si `ORION_HEADLESS_BIN` est absent ; sinon `get_state`, `save_profile` d'un brouillon minimal, `connect` en dry-run, attente d'un événement d'état, `close() == 0`.
  - `test_secrets_are_not_logged` : avec un `logging` capturé, un `call` qui porte un champ `contents` n'écrit jamais sa valeur.
- [ ] **Step 2: Run** `python3 -m unittest scripts/tests/test_orion_headless.py -v` — Expected: FAIL (module absent).
- [ ] **Step 3: Implement** le module (bibliothèque standard seule : `subprocess`, `threading` ou `selectors` pour lire stdout sans bloquer, `secrets` pour le jeton, `json`). Les limites de taille reprennent `limits` de `wire.rs`.
- [ ] **Step 4: Regression.** Dans `scripts/regression.sh`, avant l'audit : `cargo build -p orion --features headless` puis `ORION_HEADLESS_BIN=<cible debug>/orion python3 -m unittest scripts/tests/test_orion_headless.py`. Le chemin de la cible vient de `cargo metadata` ou de la variable déjà utilisée par le dépôt (`CARGO_TARGET_DIR`).
- [ ] **Step 5: Run** les tests Python avec et sans `ORION_HEADLESS_BIN`. Expected: PASS ; sans la variable, le test réel est `skipped`.
- [ ] **Step 6: Commit** `test(orion): drive headless Orion from Python`

### Task 5: campagne

**Files:**
- Modify: `scripts/target_campaign.py`
- Create: `scripts/orion_headless_enroll.py`
- Test: tests existants de `scripts/tests/` s'il y en a pour la campagne ; sinon un test unitaire des fonctions pures nouvelles (empreinte, décision hors portée / échec).

**Interfaces:**
- Consumes: `OrionHeadless` (tâche 4).
- Produces: une catégorie `orion` (opt-in, `--only orion`) avec le scénario « PSK réellement posé dans le slot WireGuard », qui remplace le scénario actuellement « hors portée » de la catégorie `campagne` (supprimé de `campagne`).

- [ ] **Step 1: Write the failing tests** pour deux fonctions pures : `empreinte_psk(sortie_wg: str, cle_pair: str) -> str | None` (SHA-256 hexadécimal du PSK du pair dans une sortie `wg show <iface> preshared-keys`, `None` si `(none)` ou absent ; la valeur du PSK n'est jamais rendue) et `verdict_protection(evenement: dict) -> Etat` (`MlKem` → OK, `Static`/`None` → ÉCHEC).
- [ ] **Step 2: Run** `python3 -m unittest scripts/tests/test_target_campaign_orion.py -v` — Expected: FAIL.
- [ ] **Step 3: Implement** le scénario, étapes du §5.5 de la spec :
  - hors portée, avec la raison, si `ORION_HEADLESS_VAULT_DIR`, `ORION_HEADLESS_VAULT_KEY` ou `ORION_HEADLESS_PROFILE` manquent ;
  - build `cargo build --release -p orion --features headless,wireguard`, puis `sudo -n setcap cap_net_admin+ep` sur ce binaire (la règle de `--bootstrap` et `--aide-sudoers` s'étend à ce `setcap`, écrit littéralement) ;
  - `SelectProfile`, `Connect`, attente `Up` et `Protection` ; empreintes client (`sudo -n wg show <iface> preshared-keys` en local) et gateway (`sudo wg show <iface> preshared-keys` par `ctx.cible.executer`) renseignées et égales ;
  - `RenewPsk`, attente `Renewal{in_flight: false}`, empreintes changées et égales ;
  - `Disconnect`, interface cliente disparue, `close() == 0`.
- [ ] **Step 4: Implement** `scripts/orion_headless_enroll.py` : crée le dossier (`0700`) et la clé (`0600`) s'ils manquent, lance Orion headless persistant, `BeginEnrollment` (invitation et empreinte CA passées en arguments), `ExportPendingRequest` vers un fichier, attend que l'opérateur fournisse le document signé (chemin en argument ou invite), `ImportProfile`, affiche le nom du profil. Aucun secret affiché.
- [ ] **Step 5: Run** les tests Python et `python3 scripts/target_campaign.py --only preflight`. Expected: PASS.
- [ ] **Step 6: Commit** `test(campaign): check the client PSK slot through headless Orion`

### Task 6: documentation

**Files:**
- Modify: `docs/testing/TESTING.md` (« Limite connue : le slot PSK côté client »)
- Modify: `docs/adr/ADR-006-*.md` (amendement daté du 1er décembre 2026)
- Modify: `docs/ROADMAP.md` (ligne « mode headless d'Orion » de l'outillage)

- [ ] **Step 1: Écrire.** TESTING.md : le mode headless, la préparation unique (`orion_headless_enroll.py`, toucher d'une clé opérateur une fois, pair de test dédié dans `network.toml`), la catégorie `orion` et ses variables, le `setcap`, et la phrase « à confirmer sur cible » pour les DNS (§5.1 de la spec). ADR-006 : le coffre de test, sa portée (build `headless`, Linux, jamais livrée), pourquoi il ne contredit pas §3. ROADMAP : « implémenté sur `feat/orion-headless` », validation sur cible à faire.
- [ ] **Step 2: Vérifier.** `grep -n "hors de portée\|hors portée" docs/testing/TESTING.md` ne décrit plus le slot PSK client comme hors portée.
- [ ] **Step 3: Commit** `docs: headless Orion for Python campaigns`
