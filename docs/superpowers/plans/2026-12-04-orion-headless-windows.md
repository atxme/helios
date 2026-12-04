# Orion headless sous Windows — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** qualifier le moteur Orion réel sous Windows depuis WSL : un relais `orion.exe --headless` (build debug d'essai) lance le moteur élevé comme la fenêtre, un scénario Python le pilote contre la gateway, et une mesure de couverture Windows en sort.

**Architecture:** le relais réutilise le lancement du moteur de la fenêtre (`engine_launch`), puis copie les octets entre stdin/stdout et le tube nommé : le `Hello` du pilote atteint le moteur tel quel. Le pilote Python reste dans WSL (interopérabilité Windows), réutilise `scripts/orion_headless.py`, compile dans un dépôt Windows à un commit exact, et vérifie le plan de données côté gateway (ssh) et côté Windows (`curl.exe`).

**Tech Stack:** Rust (Tauri app `orion`, `windows-sys` 0.61, tokio named pipes), Python 3 stdlib, `cargo-llvm-cov`, WSL interop (`cmd.exe`, `tasklist.exe`, `curl.exe`, `wslpath`).

**Spec:** `docs/superpowers/specs/2026-12-04-orion-headless-windows-design.md`

## Global Constraints

- Le moteur qualifié est celui que lance la fenêtre : mêmes arguments `EngineArgs` (quatre options, inchangées), même admission (PID, heure de création, même image), même coffre, même backend.
- Aucune build release ni MSI ne contient le relais : le `compile_error!` release Windows sur la feature `headless` reste en place ; tout le code du relais est `cfg(feature = "headless")`.
- Pas de `--vault-dir`, `--vault-key`, `--dry-run` ni `--log` pour le relais Windows : refusés avec `BAD_ARGUMENTS` (2).
- Codes de sortie : `HEADLESS_STARTUP_FAILED` = 70 (avant session, dont refus UAC et autre Orion lancé), `HEADLESS_SESSION_BROKEN` = 71.
- Jeton dans `ORION_HEADLESS_TOKEN`, jamais affiché ; il apparaît sur la ligne de commande du moteur, comme avec la fenêtre (accepté).
- Le pilote ne modifie jamais le dépôt Windows (ni `fetch`, ni `checkout`, ni écriture suivie) ; il refuse un `HEAD` différent du commit à qualifier ou des modifications suivies.
- Le profil d'essai est donné au pilote (`ORION_WINDOWS_PROFILE`), jamais deviné ; `poste-windows` n'est jamais touché.
- Une seule session moteur par campagne (un accord UAC) ; refus ou délai UAC = échec, jamais « sauté ».
- Aucun secret (jeton, PSK, clés privées) dans les sorties : les sorties `wg show … preshared-keys` ne sont lues que par `empreinte_psk`.
- Aucun nouveau déclencheur CI ; fusion par `scripts/version.py merge` ; régression locale avant fusion.
- Compilation Linux : `scripts/wsl-cargo`, `CARGO_BUILD_JOBS=2`. Code `cfg(windows)` : vérifié par `cargo` Windows dans le clone de qualification (ci-dessous), jamais depuis WSL.

## Environnement d'exécution (préparé par le contrôleur avant la tâche 1)

- Clone de qualification Windows : `/mnt/c/Users/Christophe/helios-qualif` (`C:\Users\Christophe\helios-qualif`), créé par `git clone ~/helios /mnt/c/Users/Christophe/helios-qualif`. Ce n'est **pas** le dépôt de l'opérateur (`StudioProjects\helios`), qu'on ne touche pas.
- Synchronisation d'un état du worktree vers ce clone (commiter d'abord) :
  `git -C /mnt/c/Users/Christophe/helios-qualif fetch -q ~/helios-wt/headless-windows HEAD && git -C /mnt/c/Users/Christophe/helios-qualif checkout -q --detach FETCH_HEAD`
- Commande Windows type :
  `cmd.exe /c "cd /d C:\Users\Christophe\helios-qualif && cargo clippy -p orion --features headless,wireguard --all-targets -- -D warnings"`
  (le premier build peut lancer `npm ci` via `build.rs`.)

## Review Focus

1. Le jeton ne traverse pas l'interop si `WSLENV` ne le liste pas : le relais doit sortir en `BAD_ARGUMENTS` avec « ORION_HEADLESS_TOKEN absente », et `wslenv_with` doit l'ajouter sans dupliquer ni perdre les entrées existantes (tâche 4).
2. `tasklist.exe` en français (« INFORMATION : aucune tâche… ») ou sans correspondance : aucun PID détecté, pas de faux « Orion déjà lancé » (tâche 5).
3. Le pilote ferme stdin sans `disconnect` (pilote tué) : le relais rend 0 seulement si le moteur est sorti dans le délai ; sinon 71 (tâche 1, `relay_exit_code`).
4. Le pair du profil absent de la gateway (adresse du profil introuvable dans `allowed-ips`) : échec nommé, pas une empreinte `None` comparée à une autre (tâche 6, `pair_par_adresse`).
5. Rapport `llvm-cov` Windows aux chemins `C:\…\crates\…` : la comparaison doit les ramener à `crates/…` comme sous Linux (tâche 7, `lignes_par_fichier`).

---

### Task 1: décisions portables du relais et CLI headless partagée

**Files:**
- Create: `apps/orion/src-tauri/src/headless_cli.rs` (déplacé de `headless.rs` : `HeadlessArgs`, `HeadlessArgs::parse`, `value`, `once`, `token_from_env`, `TOKEN_ENV`, `HEADLESS_STARTUP_FAILED`, `HEADLESS_SESSION_BROKEN`, et leurs tests)
- Create: `apps/orion/src-tauri/src/headless_relay.rs` (décisions pures ici ; partie Win32 à la tâche 2)
- Modify: `apps/orion/src-tauri/src/headless.rs` (utilise `crate::headless_cli::*`)
- Modify: `apps/orion/src-tauri/src/main.rs` (déclarations de modules)

**Interfaces:**
- Produces:
  - `mod headless_cli` sous `#[cfg(feature = "headless")]` (Linux et Windows), contenu inchangé ; `headless` (Linux) l'importe.
  - `mod headless_relay` sous `#[cfg(all(feature = "headless", any(windows, test)))]` :
    - `pub fn windows_refusal(args: &HeadlessArgs) -> Option<&'static str>`
    - `pub enum RelayEnd { PilotClosed { engine_exited: bool }, EngineClosed { engine_exit: Option<u32> } }` (`Debug, Clone, Copy, PartialEq, Eq`)
    - `pub fn relay_exit_code(end: RelayEnd) -> i32`
    - `pub fn other_orion(own_pid: u32, running: &[(u32, String)]) -> Option<u32>` : premier PID d'un processus nommé `orion.exe` (insensible à la casse) autre que `own_pid`.
    - `pub const ENGINE_EXIT_WAIT: Duration = Duration::from_secs(60);`
    - `pub const OTHER_ORION: &str = "un autre Orion tourne sur ce poste : le quitter avant la campagne";`

- [ ] **Step 1: écrire les tests (dans `headless_relay.rs`, `#[cfg(test)] mod tests`)**

```rust
#[test]
fn the_real_engine_refuses_test_vault_dry_run_and_log() {
    let parse = |w: &[&str]| HeadlessArgs::parse(&w.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap().unwrap();
    assert_eq!(windows_refusal(&parse(&["--headless"])), None);
    assert!(windows_refusal(&parse(&["--headless", "--dry-run"])).unwrap().contains("--dry-run"));
    assert!(windows_refusal(&parse(&["--headless", "--vault-dir", "a", "--vault-key", "b"])).unwrap().contains("--vault-dir"));
    assert!(windows_refusal(&parse(&["--headless", "--log", "x"])).unwrap().contains("--log"));
}

#[test]
fn the_pilot_ending_the_session_is_success_only_if_the_engine_exits() {
    assert_eq!(relay_exit_code(RelayEnd::PilotClosed { engine_exited: true }), 0);
    assert_eq!(relay_exit_code(RelayEnd::PilotClosed { engine_exited: false }), HEADLESS_SESSION_BROKEN);
}

#[test]
fn the_engine_ending_first_is_success_only_on_a_requested_shutdown() {
    assert_eq!(relay_exit_code(RelayEnd::EngineClosed { engine_exit: Some(0) }), 0);
    assert_eq!(relay_exit_code(RelayEnd::EngineClosed { engine_exit: Some(1) }), HEADLESS_SESSION_BROKEN);
    assert_eq!(relay_exit_code(RelayEnd::EngineClosed { engine_exit: None }), HEADLESS_SESSION_BROKEN);
}

#[test]
fn another_orion_is_found_by_image_name_but_not_ourselves() {
    let running = vec![(4, "System".to_string()), (10, "ORION.EXE".to_string()), (20, "orion.exe".to_string())];
    assert_eq!(other_orion(10, &running), Some(20));
    assert_eq!(other_orion(10, &running[..2]), None);
    assert_eq!(other_orion(10, &[(30, "orion-essai.exe".to_string())]), None);
}
```

Les messages de `windows_refusal` nomment l'option et disent pourquoi (« le moteur réel ouvre son propre coffre », « le moteur réel n'a pas de backend simulé », « le moteur tient son propre journal »).

- [ ] **Step 2: vérifier l'échec** — `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion --features headless,wireguard headless_relay` → erreurs de compilation (module absent).
- [ ] **Step 3: déplacer la CLI vers `headless_cli.rs`, écrire les quatre fonctions et les deux constantes.** Le déplacement ne change ni comportement ni tests existants de `headless`.
- [ ] **Step 4: vérifier** — même commande : tests verts ; puis `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion --all-features` et `scripts/wsl-cargo clippy -p orion --all-features --all-targets -- -D warnings` verts ; `cargo fmt -p orion -- --check` propre.
- [ ] **Step 5: commit** — `refactor(orion): share the headless CLI and add the relay decisions`

### Task 2: relais Windows et lancement partagé du moteur

**Files:**
- Modify: `apps/orion/src-tauri/src/engine_launch.rs` (extraire `launch_engine`)
- Modify: `apps/orion/src-tauri/src/headless_relay.rs` (partie `cfg(windows)`)
- Modify: `apps/orion/src-tauri/src/main.rs` (aiguillage Windows ; commentaires du `compile_error!` : la build debug Windows avec `headless` porte désormais le relais)
- Modify: `apps/orion/src-tauri/Cargo.toml` (feature `windows-sys` `"Win32_System_Diagnostics_ToolHelp"`, avec un commentaire comme les autres)

**Interfaces:**
- Consumes: tâche 1 (`windows_refusal`, `RelayEnd`, `relay_exit_code`, `other_orion`, `ENGINE_EXIT_WAIT`, `OTHER_ORION`, `headless_cli::*`).
- Produces:
  - `#[cfg(windows)] pub(crate) async fn launch_engine(token: &SessionToken) -> Result<(NamedPipeClient, EngineProcess), String>` dans `engine_launch.rs` : tout ce que fait `start()` jusqu'au contrôle `server_process_id` inclus (refus du dossier modifiable en release, nom de tube, `EngineArgs` avec **ce** jeton, `let_administrators_observe_the_ui`, `launch`, `wait_for_pipe`). `start()` devient `launch_engine(&token)` puis `connect` et `GetState`, sans changement de comportement.
  - `#[cfg(all(windows, feature = "headless"))] pub fn run(args: HeadlessArgs, token: SessionToken) -> i32` dans `headless_relay.rs`.

- [ ] **Step 1: écrire `run`.** Ordre : `windows_refusal` → `BAD_ARGUMENTS` ; énumération des processus (`CreateToolhelp32Snapshot`, `Process32FirstW`/`NextW`) puis `other_orion(std::process::id(), …)` → message `OTHER_ORION` sur stderr, 70 ; runtime tokio courant ; `launch_engine(&token)` → erreur sur stderr, 70 ; puis deux copies concurrentes : stdin → tube (à la fin de stdin, `shutdown` de l'écriture du tube) et tube → stdout. Fin : si stdin s'est fermé d'abord, attendre la fin du tube puis `wait_for_exit_within(ENGINE_EXIT_WAIT)` → `RelayEnd::PilotClosed` ; si le tube s'est fermé d'abord → `RelayEnd::EngineClosed { engine_exit: process.exit_code() }` après une attente bornée de la sortie. Rendre `relay_exit_code(end)`. Aucun journal Tauri, rien d'autre que des trames sur stdout.
- [ ] **Step 2: aiguillage dans `main`.** Sous `#[cfg(all(feature = "headless", windows))]`, même forme que le bloc Linux : `HeadlessArgs::parse`, `token_from_env`, `std::process::exit(headless_relay::run(args, token))`. Le refus « mode headless absent de cette build » ne vaut plus que sans la feature.
- [ ] **Step 3: vérifier sous Linux** — `scripts/wsl-cargo test -p orion --all-features` et clippy `-D warnings` verts (le code Windows n'y compile pas ; les tests portables passent).
- [ ] **Step 4: vérifier sous Windows** — commit, synchroniser le clone de qualification, puis :
  `cmd.exe /c "cd /d C:\Users\Christophe\helios-qualif && cargo clippy -p orion --features headless,wireguard --all-targets -- -D warnings && cargo test -p orion --features headless,wireguard"` → vert.
  Puis `cmd.exe /c "cd /d C:\Users\Christophe\helios-qualif && target\debug\orion.exe --headless"` → code 2 et « ORION_HEADLESS_TOKEN absente » ; `… orion.exe --headless --dry-run` (avec `set ORION_HEADLESS_TOKEN=` d'un jeton valide de 64 hex) → code 2 et message `--dry-run`.
- [ ] **Step 5: commit** — `feat(orion): relay the engine channel in the Windows headless test build`

### Task 3: fichiers de couverture du moteur élevé

**Files:**
- Modify: `apps/orion/src-tauri/src/main.rs`

**Interfaces:**
- Produces: `#[cfg(all(windows, coverage))] fn direct_coverage_profiles()`, appelée en première ligne de `main`. Elle appelle `__llvm_profile_set_filename` (déclaration `extern "C" { fn __llvm_profile_set_filename(name: *const std::ffi::c_char); }`) avec `<dossier parent du dossier de l'exécutable>\orion-%p-%m.profraw` (exécutable `target\llvm-cov-target\debug\orion.exe` → `target\llvm-cov-target\orion-%p-%m.profraw`). La chaîne est gardée en vie jusqu'à la fin du processus (`Box::leak` d'un `CString`). Sans effet hors build `cargo llvm-cov` (`cfg(coverage)`) et hors Windows.

- [ ] **Step 1: écrire la fonction et son appel**, avec un commentaire : l'élévation par `runas` ne transmet pas `LLVM_PROFILE_FILE`, et le moteur change de dossier de travail (DLL WireGuard-NT) ; le relais et le moteur écrivent donc là où `cargo llvm-cov report` les cherche.
- [ ] **Step 2: vérifier sous Linux** — clippy et tests `-p orion --all-features` verts (fonction non compilée).
- [ ] **Step 3: vérifier sous Windows (exige `cargo-llvm-cov` côté Windows ; s'il manque, s'arrêter et le signaler au contrôleur)** — synchroniser, puis :
  `cmd.exe /c "cd /d C:\Users\Christophe\helios-qualif && cargo llvm-cov clean --profraw-only && cargo llvm-cov run --no-report -p orion --bin orion --features headless,wireguard -- --headless"` → sortie en code 2 (pas de jeton) ; puis `dir target\llvm-cov-target\orion-*.profraw` → au moins un fichier.
- [ ] **Step 4: commit** — `feat(orion): write coverage profiles next to the instrumented Windows build`

### Task 4: le jeton traverse l'interop WSL

**Files:**
- Modify: `scripts/orion_headless.py`
- Create: `scripts/tests/test_orion_headless_wslenv.py`
- Modify: `scripts/regression.sh` (ajouter ce test à côté de `test_orion_coverage_e2e.py`)

**Interfaces:**
- Produces: `def wslenv_with(existing: str | None, name: str = TOKEN_ENV) -> str` ; `start()` pose `env["WSLENV"] = wslenv_with(env.get("WSLENV"))`. Sans effet sous Linux pur (variable ignorée).

- [ ] **Step 1: tests**

```python
class WslenvTest(unittest.TestCase):
    def test_absent_gives_the_token_alone(self):
        self.assertEqual(orion_headless.wslenv_with(None), "ORION_HEADLESS_TOKEN")
        self.assertEqual(orion_headless.wslenv_with(""), "ORION_HEADLESS_TOKEN")

    def test_existing_entries_are_kept(self):
        self.assertEqual(orion_headless.wslenv_with("USERPROFILE/p:PATH/l"), "USERPROFILE/p:PATH/l:ORION_HEADLESS_TOKEN")

    def test_the_token_is_not_listed_twice_even_with_a_flag(self):
        self.assertEqual(orion_headless.wslenv_with("ORION_HEADLESS_TOKEN/u"), "ORION_HEADLESS_TOKEN/u")
        self.assertEqual(orion_headless.wslenv_with("A:ORION_HEADLESS_TOKEN"), "A:ORION_HEADLESS_TOKEN")
```

- [ ] **Step 2: vérifier l'échec** — `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_orion_headless_wslenv.py'` → `AttributeError`.
- [ ] **Step 3: implémenter `wslenv_with` et l'appel dans `start()`.**
- [ ] **Step 4: vérifier** — le test vert ; `test_orion_headless.py` inchangé (`ORION_HEADLESS_BIN` non posé : sauté ou vert).
- [ ] **Step 5: commit** — `feat(headless): forward the session token to Windows through WSLENV`

### Task 5: le poste Windows vu de WSL

**Files:**
- Create: `scripts/orion_windows.py`
- Create: `scripts/tests/test_orion_windows.py`
- Modify: `scripts/regression.sh` (ajouter le test)

**Interfaces:**
- Produces (dans `orion_windows.py`, bibliothèque standard seulement) :
  - `class QualifError(Exception)` — un prérequis du poste n'est pas tenu.
  - `def parse_tasklist(csv_text: str) -> list[int]` — PID des lignes CSV de `tasklist.exe /FI "IMAGENAME eq orion.exe" /FO CSV /NH` ; toute ligne non CSV (message « aucune tâche », en français ou en anglais) est ignorée.
  - `def orion_pids() -> list[int]` — lance `tasklist.exe` et passe sa sortie à `parse_tasklist`.
  - `def check_commit(head: str, dirty: bool, expected: str) -> None` — `QualifError` si `head != expected` (message avec les deux SHA courts) ou si `dirty`.
  - `def repo_state(repo: str) -> tuple[str, bool]` — `git -C repo rev-parse HEAD` et `git -C repo status --porcelain --untracked-files=no` non vide.
  - `def windows_path(path: str) -> str` — `wslpath -w`.
  - `def cargo(repo: str, args: list[str], timeout: int = 3600) -> subprocess.CompletedProcess` — `cmd.exe /c "cd /d <windows_path(repo)> && cargo <args>"`, sortie capturée.
  - `def relay_binary(repo: str, instrumented: bool = False) -> str` — `<repo>/target/debug/orion.exe` ou `<repo>/target/llvm-cov-target/debug/orion.exe`.
  - `def http_reached(code: str) -> bool` — vrai pour un code HTTP à trois chiffres autre que `000`.
  - `def probe_tunnel(url: str) -> bool` — `curl.exe -s -o NUL -w %{http_code} --max-time 10 <url>` puis `http_reached`.

- [ ] **Step 1: tests**

```python
CSV = '"orion.exe","1234","Console","1","50 000 Ko"\r\n"orion.exe","5678","Console","1","80 000 Ko"\r\n'

class TasklistTest(unittest.TestCase):
    def test_pids_are_read_from_csv(self):
        self.assertEqual(ow.parse_tasklist(CSV), [1234, 5678])
    def test_no_match_message_gives_nothing_in_any_language(self):
        self.assertEqual(ow.parse_tasklist("INFORMATION : aucune tâche en service ne correspond aux critères spécifiés.\r\n"), [])
        self.assertEqual(ow.parse_tasklist("INFO: No tasks are running which match the specified criteria.\r\n"), [])

class CommitTest(unittest.TestCase):
    def test_the_expected_clean_commit_passes(self):
        ow.check_commit("a" * 40, False, "a" * 40)
    def test_another_commit_is_refused_with_both_names(self):
        with self.assertRaises(ow.QualifError) as ctx:
            ow.check_commit("a" * 40, False, "b" * 40)
        self.assertIn("aaaaaaa", str(ctx.exception)); self.assertIn("bbbbbbb", str(ctx.exception))
    def test_tracked_changes_are_refused(self):
        with self.assertRaises(ow.QualifError):
            ow.check_commit("a" * 40, True, "a" * 40)

class ProbeTest(unittest.TestCase):
    def test_only_a_real_http_code_counts(self):
        self.assertTrue(ow.http_reached("200")); self.assertTrue(ow.http_reached("404"))
        self.assertFalse(ow.http_reached("000")); self.assertFalse(ow.http_reached(""))

class BinaryTest(unittest.TestCase):
    def test_paths(self):
        self.assertEqual(ow.relay_binary("/mnt/c/r"), "/mnt/c/r/target/debug/orion.exe")
        self.assertEqual(ow.relay_binary("/mnt/c/r", instrumented=True), "/mnt/c/r/target/llvm-cov-target/debug/orion.exe")
```

- [ ] **Step 2: vérifier l'échec**, **Step 3: implémenter**, **Step 4: vérifier** — `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_orion_windows.py'` vert ; puis, sur le poste réel, `python3 -c 'import sys; sys.path.insert(0,"scripts"); import orion_windows as o; print(o.orion_pids(), o.repo_state("/mnt/c/Users/Christophe/helios-qualif"))'` s'exécute sans erreur.
- [ ] **Step 5: commit** — `feat(campaign): reach the Windows workstation from WSL`

### Task 6: catégorie `orion-windows` de la campagne

**Files:**
- Modify: `scripts/target_campaign.py`
- Modify: `scripts/tests/test_target_campaign_orion.py` (tests purs ajoutés)
- Modify: `docs/testing/TESTING.md` (section « Orion sous Windows : qualification du moteur », à côté de la catégorie `orion`)

**Interfaces:**
- Consumes: tâche 4 (`OrionHeadless` avec `WSLENV`), tâche 5 (`orion_windows`), helpers existants `empreinte_psk`, `ctx.cible.executer`, `premiere_ligne`, `IFACE_PASSERELLE_DEFAUT`, `ENV_IFACE_PASSERELLE`.
- Produces:
  - `ENV_WINDOWS_REPO = "ORION_WINDOWS_REPO"` (chemin Linux du dépôt Windows), `ENV_WINDOWS_PROFILE = "ORION_WINDOWS_PROFILE"`, `URL_API_TUNNEL = "http://100.64.0.1:8080/api/status"`.
  - `def pair_par_adresse(sortie_allowed_ips: str, adresse: str) -> str | None` — clé publique du pair dont une allowed-ip égale `adresse` (forme `x.x.x.x/32` ; une adresse sans préfixe vaut `/32`), d'après `wg show <iface> allowed-ips`.
  - `def poignee_depuis(sortie_handshakes: str, cle: str, depuis: int) -> bool` — vrai si la ligne de `cle` dans `wg show <iface> latest-handshakes` porte un horodatage `>= depuis` (0 = jamais).
  - `"orion-windows"` ajouté à `CATEGORIES` et à `CATEGORIES_SUR_DEMANDE`.
  - scénario `@scenario("moteur Orion Windows réel : tunnel, PSK ML-KEM posé et renouvelé", "orion-windows")`.

- [ ] **Step 1: tests purs**

```python
ALLOWED = "AAA=\t100.68.121.241/32\nBBB=\t100.68.1.7/32 fd00::7/128\n"
def test_peer_is_found_by_its_tunnel_address(self):
    self.assertEqual(tc.pair_par_adresse(ALLOWED, "100.68.1.7/32"), "BBB=")
    self.assertEqual(tc.pair_par_adresse(ALLOWED, "100.68.1.7"), "BBB=")
def test_an_unknown_address_has_no_peer(self):
    self.assertIsNone(tc.pair_par_adresse(ALLOWED, "100.68.9.9/32"))
HS = "AAA=\t1700000000\nBBB=\t0\n"
def test_handshake_after_the_mark(self):
    self.assertTrue(tc.poignee_depuis(HS, "AAA=", 1700000000))
    self.assertFalse(tc.poignee_depuis(HS, "AAA=", 1700000001))
    self.assertFalse(tc.poignee_depuis(HS, "BBB=", 0))
    self.assertFalse(tc.poignee_depuis(HS, "CCC=", 0))
def test_windows_category_is_opt_in(self):
    self.assertIn("orion-windows", tc.CATEGORIES_SUR_DEMANDE)
```

- [ ] **Step 2: vérifier l'échec**, **Step 3: implémenter le scénario.** Déroulé, chaque échec rendu en `Etat.ECHEC` avec un message nommé, et `Etat.HORS_PORTEE` seulement si `ORION_WINDOWS_REPO` ou `ORION_WINDOWS_PROFILE` manque :
  1. `check_commit(*repo_state(repo), expected=git rev-parse HEAD du dépôt WSL qui lance la campagne)` ;
  2. `orion_pids()` non vide → échec « quitter l'Orion quotidien » ;
  3. `cargo(repo, ["build", "-p", "orion", "--features", "headless,wireguard"])` ;
  4. `OrionHeadless(relay_binary(repo))` (ni coffre ni `dry_run`), `start()` — l'accord UAC est demandé ici ; un code de sortie 70 = échec en citant l'UAC ou un autre Orion ;
  5. `get_config` → vue du profil `ORION_WINDOWS_PROFILE` (absent → échec) ; `select_profile`, `connect`, attente `Up` (60 s) puis `protection` `ml_kem` (60 s) ;
  6. gateway : `wg show <iface> allowed-ips` → `pair_par_adresse(…, adresse du profil)` (absent → échec nommé) ; `wg show <iface> preshared-keys` → `empreinte_psk` renseignée ;
  7. `date +%s` sur la gateway → `depuis` ; `renew_psk` ; attente `renewal` `in_flight: false` (120 s) ; empreinte gateway **changée** ; `poignee_depuis(latest-handshakes, pair, depuis)` vrai ; `probe_tunnel(URL_API_TUNNEL)` vrai ;
  8. dans un `finally` : `disconnect`, `close()` = 0, puis `orion_pids()` vide.
  Les `details` portent les empreintes courtes (12 hex) avant et après, comme la catégorie `orion`.
- [ ] **Step 4: vérifier** — `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_target_campaign_orion.py'` vert ; `python3 scripts/target_campaign.py --help` liste `orion-windows`.
- [ ] **Step 5: commit** — `feat(campaign): qualify the real Windows engine against the gateway`

### Task 7: couverture des sessions Windows

**Files:**
- Modify: `scripts/orion_coverage_e2e.py` (`session_reelle` sans coffre possible ; chemins Windows dans `lignes_par_fichier`)
- Modify: `scripts/tests/test_orion_coverage_e2e.py`
- Create: `scripts/orion_windows_coverage.py`
- Modify: `docs/testing/TESTING.md` (même section que la tâche 6)

**Interfaces:**
- Consumes: tâche 3 (profils écrits dans `target\llvm-cov-target`), tâche 5 (`orion_windows`), `orion_coverage_e2e.comparer`, `tableau`.
- Produces:
  - `session_reelle(binaire, dossier, cle, profil)` accepte `dossier=None, cle=None` : alors `OrionHeadless(binaire)` sans coffre.
  - `lignes_par_fichier(rapport, racine)` ramène `\` à `/` dans les chemins **et** dans `racine` avant de retirer le préfixe (comparaison insensible à la casse de la lettre de lecteur).
  - `python3 scripts/orion_windows_coverage.py --repo <chemin Linux du dépôt Windows> --profile <profil> --output-dir <dossier WSL>` : contrôle du commit (`check_commit`) et d'aucun Orion lancé ; `cargo llvm-cov --version` absent → arrêt avec « cargo install cargo-llvm-cov --locked » ; `llvm-cov clean --profraw-only` ; build instrumentée par `llvm-cov run --no-report -p orion --bin orion --features headless,wireguard -- --headless` (preuve : « ORION_HEADLESS_TOKEN » dans la sortie et binaire présent) ; second `clean --profraw-only` ; `session_reelle(relay_binary(repo, instrumented=True), None, None, profil)` ; rapport `e2e.json` ; mise de côté des `*.profraw` ; `llvm-cov --no-report -p orion-core -p orion-engine -p orion --all-features` ; rapport `unit.json` ; remise des profils ; `merged.json`, HTML ; `compare` vers `summary.txt`. Les rapports sont écrits dans `<repo>\target\coverage-e2e\` puis copiés dans `--output-dir`.

- [ ] **Step 1: tests**

```python
def test_windows_paths_lose_the_repository_root(self):
    fichiers = e2e.lignes_par_fichier(
        rapport(("C:\\Users\\X\\q\\crates\\orion-core\\src\\a.rs", 10, 4),), "c:\\Users\\X\\q"
    )
    self.assertEqual(fichiers, {"crates/orion-core/src/a.rs": (10, 4)})
```

et, pour `session_reelle` sans coffre, un test avec un `OrionHeadless` factice (monkeypatch de `e2e.OrionHeadless`) qui vérifie qu'il est construit sans `vault_dir`.
- [ ] **Step 2: vérifier l'échec**, **Step 3: implémenter**, **Step 4: vérifier** — `test_orion_coverage_e2e.py` vert ; `python3 scripts/orion_windows_coverage.py --help` s'affiche.
- [ ] **Step 5: commit** — `feat(coverage): measure the real Windows engine end to end`

### Validation finale (contrôleur, avec l'opérateur)

Hors tâches SDD : elle demande l'enrôlement FIDO2 de `poste-essai-windows`, l'accord UAC et l'Orion quotidien quitté.
1. Enrôler `poste-essai-windows` dans le coffre réel (fenêtre Orion, « Accepter une demande » Astra).
2. `ORION_WINDOWS_REPO=/mnt/c/Users/Christophe/helios-qualif ORION_WINDOWS_PROFILE=poste-essai-windows python3 scripts/target_campaign.py --host <gateway> --only orion-windows` → réussi.
3. `python3 scripts/orion_windows_coverage.py --repo … --profile poste-essai-windows --output-dir ~/tmp/cov-win` → `summary.txt`.
