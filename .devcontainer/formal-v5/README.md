# Conteneur de la campagne de vérification formelle v5

Environnement d’exécution de la campagne décrite dans [`formal/`](../../formal/README.md).
Il contient aussi tout ce qu’il faut pour compiler et tester le dépôt Helios
complet : workspace Rust (Orion compris), `web/`, `apps/orion/`, scripts,
audit des dépendances et fuzzing. Tous les outils sont épinglés par version
et empreinte SHA-256 dans le [`Dockerfile`](Dockerfile). `TOOLS-PIN`
enregistre l’empreinte de l’image et la sortie de `verify-tools`.

**Toute personne ou tout agent qui exécute la campagne lit la section
[Particularités](#particularités) avant la première commande.** Chacune
correspond à un échec déjà rencontré.

**Aucune machine de test réelle n’est disponible pour cette campagne** : ni
gateway Linux avec WireGuard noyau, ni poste Windows avec WireGuard-NT et
Orion. Tout s’exécute dans ce conteneur sous WSL2. Ne pas chercher à joindre
une cible, ne pas en simuler une et ne jamais présenter une exécution locale
comme une validation sur cible. Voir [Limites](#limites).

## Lancement

Prérequis sur l’hôte : WSL2 avec au moins 30 Go de mémoire allouée à la VM
(`.wslconfig`), Docker (Docker Desktop avec intégration WSL2 ou Docker
Engine dans WSL) et VS Code avec l’extension Dev Containers, ou la CLI
`devcontainer`.

1. Dans le système de fichiers WSL (par exemple `~/`), **pas sous `/mnt/c`** :
   `git clone git@github.com:atxme/helios.git && cd helios && git checkout docs/verification-formelle-v5`.
2. Ouvrir ce dossier dans VS Code (`code .` depuis WSL), puis
   *Reopen in Container* et choisir « Helios formal v5 ». La CLI équivalente
   est `devcontainer up --workspace-folder . --config .devcontainer/formal-v5/devcontainer.json`.
3. Le premier démarrage construit l’image (environ 4,3 Go) puis exécute
   `verify-tools`. Chaque ligne doit afficher une version et la dernière
   `smoke  tamarin proof OK`. Sinon, ne pas lancer la campagne.
4. Dans le terminal du conteneur : `claude`, se connecter une fois, puis une
   session par batch avec `formal/CLAUDE-PROMPT.md`.

## Particularités

### Hôte et Git

- **Cloner dans WSL, jamais sous `/mnt/c`.** Sous `/mnt/c`, les compilations
  sont très lentes et un `core.autocrlf` Windows peut convertir les scripts en
  CRLF, ce qui casse `bash`. Le dépôt impose LF (`.gitattributes`).
- **Ouvrir un clone, pas un worktree de l’hôte.** Le `.git` d’un worktree
  pointe vers un chemin de l’hôte absent du conteneur : Git y échoue
  (`not a git repository`).
- **Worktrees des agents dans le conteneur.** Les créer sous
  `/workspaces/helios-worktrees/<lot>` sur des branches `formal-v5/<lot>`
  (`git worktree add ../helios-worktrees/<lot> -b formal-v5/<lot>`). Ce
  dossier est un volume : il survit à une reconstruction.
- **Push.** VS Code transmet l’agent SSH et les identifiants Git de l’hôte.
  Avec la CLI seule, faire `gh auth login` dans le conteneur. Pousser
  uniquement sur `docs/verification-formelle-v5` et `formal-v5/<lot>`,
  jamais sur `main`.
- **Le conteneur reste allumé** à la fermeture de VS Code
  (`shutdownAction: none`), pour ne pas tuer les exécutions détachées.
  L’arrêter explicitement (`docker stop`) quand la campagne est en pause.

### Mémoire et outils de preuve

- Sous WSL2, une saturation de la mémoire arrête la VM entière, sans trace.
  Le conteneur est plafonné à 24 Gio et 16 cœurs (`runArgs` de
  [`devcontainer.json`](devcontainer.json)) ; réduire ces valeurs si la VM
  a moins de 30 Go.
- Chaque exécution lourde a en plus son propre plafond, 8 Gio par défaut,
  et deux au plus tournent en même temps
  ([APPROVAL.md](../../formal/governance/gov-approval/APPROVAL.md)) :

  | Outil | Commande et plafond |
  | --- | --- |
  | Tamarin | `tamarin-prover --prove f.spthy +RTS -M8G -RTS`. **Jamais `prlimit --as`** : le runtime GHC réserve un très grand espace d’adressage et échoue. |
  | TLC | `tlc Spec.tla` (enveloppe du conteneur, `-Xmx8g` par défaut, modifiable par `TLC_JAVA_OPTS`). |
  | Apalache | `JVM_ARGS=-Xmx8g apalache-mc check …` (4 Gio par défaut sinon). |
  | ProVerif | `prlimit --as=8589934592 proverif f.pv` |
  | TChecker | `prlimit --as=8589934592 tck-reach …` (aussi `tck-liveness`, `tck-syntax`, `tck-simulate`). |
  | Kani | `prlimit --as=8589934592 "$(git rev-parse --show-toplevel)/scripts/wsl-cargo" kani` depuis le crate de harnais. |

- **Tamarin dépend de `LANG=C.UTF-8` et `MAUDE_LIB=/opt/maude`**, déjà
  définis dans l’image. Sans eux : `unable to locate file: prelude.maude`,
  puis `Parse error`, ou `commitBuffer: invalid argument`. Ne pas les
  écraser dans un script.
- **Pas de `-Xmx` en argument de `tlc`** : l’enveloppe le rejette
  (`unrecognized option`). Régler le tas par `TLC_JAVA_OPTS`. Fixer aussi
  `-workers` et `-N` : `nproc` rend 20 pour un quota de 16 cœurs.
- **Le RSS de Tamarin dépasse `-M8G`** (jusqu’à 8,75 Gio mesurés en B02) :
  compter 9 Gio par exécution Tamarin sous le plafond du conteneur.
- UPPAAL est absent (licence). Le temps se modélise en TLA+ discret (TLC,
  Apalache) ou en automates temporisés avec TChecker.

### Exécutions longues

- Au-delà de 30 minutes, lancer en détaché, journal dans les artefacts :
  `nohup <commande> > "$HELIOS_FORMAL_ARTIFACTS/<lot>/<run>.log" 2>&1 &`,
  puis noter commande, PID et chemin du journal dans le point de reprise.
- Les artefacts (`$HELIOS_FORMAL_ARTIFACTS` = `~/.cache/helios-formal`) sont
  un volume local : ils ne quittent pas cette machine. Les résultats
  versionnés en citent le chemin et l’empreinte SHA-256.

### Code Helios

- Rust 1.100.0 et Node 26.13.1 sont ceux de
  [`tools/build-env/Dockerfile`](../../tools/build-env/Dockerfile). Les
  paquets natifs reprennent [`scripts/setup-dev.sh`](../../scripts/setup-dev.sh) :
  WebKitGTK et GTK pour Orion, nftables, TPM (`tss2`), udev, D-Bus et clang.
- **Construire `web/` avant le workspace.** `helios-api` embarque `web/dist` ;
  sans lui : `no associated function … named get found for struct Assets`.
- **Pas de build `--release` du workspace** : `crates/aether/build.rs`
  refuse le trousseau de développement en release. Rester en profil dev.
- **Cargo passe par `scripts/wsl-cargo`** (ou `regression.sh`). Le conteneur
  tourne sur le noyau WSL, donc le budget de 65 Gio du dépôt s’applique au
  cache `~/.cache/helios-target`. Ne pas définir d’autre `CARGO_TARGET_DIR`.
  En cas de refus du budget, vider le cache du conteneur avec
  `cargo clean --target-dir "$HOME/.cache/helios-target"`, relancer, et le
  noter dans le point de reprise : ce nettoyage est autorisé par
  [APPROVAL.md](../../formal/governance/gov-approval/APPROVAL.md). Ne jamais
  relever le budget (`HELIOS_WSL_BUILD_OVER_BUDGET`) ni nettoyer un cache
  hors du conteneur.
- **`regression.sh`** : `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 bash scripts/regression.sh`.
  Plus de parallélisme sature la mémoire.

```sh
npm ci --prefix web && npm run build --prefix web
scripts/wsl-cargo test -p <crate>
CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 bash scripts/regression.sh
npm ci --prefix apps/orion && npm run test:unit --prefix apps/orion
```

Vérifié dans l’image : `cargo check --workspace --all-targets --all-features`,
tests de `helios-api`, `aether-key-negotiation` et tests unitaires de `web/`
et `apps/orion`.

### Kani et fuzzing

- **Kani sans toucher au code produit.** Les harnais vivent dans un crate
  hors workspace sous `formal/implementation/<lot>/`, avec une table
  `[workspace]` vide et des dépendances par chemin vers les crates visés.
  Ils n’atteignent que l’API publique ; vérifier une fonction privée devient
  une proposition documentée, pas une modification du produit. Kani utilise
  sa propre toolchain nightly, installée dans l’image.
- **Lancer Kani par `scripts/wsl-cargo`** (commande du tableau ci-dessus) :
  il réutilise le cache Cargo partagé au lieu de créer un `target/` dans le
  crate de harnais. La première exécution compile les dépendances et prend
  plus de dix minutes.
- **Borner les boucles.** Une comparaison de chaînes ou de tranches
  (`match` sur `&str`, `==` sur des octets) passe par `memcmp`, qui est une
  boucle. Sans `#[kani::unwind(N)]` avec `N` supérieur à la plus longue
  donnée comparée, Kani rend `VERIFICATION:- FAILED` sur une
  `unwinding assertion` : ce n’est pas un contre-exemple. Lire la propriété
  en échec avant de conclure.
- **Pas de `kani::any()` sur un type Helios** : il n’implémente pas
  `kani::Arbitrary`, et le harnais ne peut pas l’ajouter hors du crate.
  Choisir une valeur par un index arbitraire dans un tableau de variantes,
  ou construire la valeur à partir d’entrées arbitraires.

  Exemple vérifié dans l’image sur `aether::TunnelState` :

  ```rust
  #[kani::proof]
  #[kani::unwind(16)]
  fn parse_roundtrip_and_traffic_only_when_up() {
      const STATES: [TunnelState; 5] = [
          TunnelState::Down, TunnelState::Connecting, TunnelState::Up,
          TunnelState::Failed, TunnelState::CaptivePortal,
      ];
      let index: usize = kani::any();
      kani::assume(index < STATES.len());
      let s = STATES[index];
      assert_eq!(TunnelState::parse(s.as_str()), Some(s));
      assert_eq!(s.traffic_allowed(), s == TunnelState::Up);
  }
  ```
- **Fuzzing** : `cargo +nightly fuzz build --dev` puis
  `cargo +nightly fuzz run --dev <cible> -- -print_funcs=0 -rss_limit_mb=384 -max_total_time=<s>`.
  `--dev` évite le refus du trousseau en release, `-print_funcs=0` évite une
  symbolisation qui ramène le débit à quelques exécutions par minute. Une
  cible à la fois.

### Limites

**Pas de machine de test réelle**, par décision du responsable humain
([APPROVAL.md](../../formal/governance/gov-approval/APPROVAL.md)). Le
conteneur ne la remplace pas : WireGuard noyau, WireGuard-NT, nftables, TPM
et l’interface graphique d’Orion restent hors de portée, comme sous WSL2
([`TESTING.md`](../../docs/testing/TESTING.md)). En conséquence :

- `EXP-PLAN` à `EXP-12` produisent des protocoles de mesure, l’analyse des
  sources des backends et des limites documentées, sans mesure sur cible.
- `ETAT-03` et toute conclusion qui dépend d’un backend réel restent
  conditionnelles ou ouvertes, avec les mesures qui permettraient de les
  lever.
- Un test réussi dans le conteneur ou en mode dry-run ne vaut pas validation
  matérielle ; le verdict indique toujours ce qui a réellement été exécuté.

Si le site Inria de ProVerif est indisponible, l’image se replie sur le
cache d’archives opam avec la même empreinte. Une autre source en échec
fait échouer la construction : relancer plus tard, ne jamais retirer une
vérification d’empreinte.

## Volumes

Quatre volumes Docker survivent à une reconstruction de l’image : la session
Claude (`~/.claude`), les artefacts (`~/.cache/helios-formal`), le cache
Cargo (`~/.cache/helios-target`) et les worktrees des agents
(`/workspaces/helios-worktrees`).

## Outils et licences

| Outil | Version | Licence |
| --- | --- | --- |
| Tamarin | 1.12.0 | GPL-3.0 |
| Maude | 3.5.1 | GPL-2.0 |
| ProVerif | 2.05 | GPL-2.0 ou ultérieure |
| TLA+ (TLC) | 1.7.4 | MIT |
| Apalache | 0.62.4 | Apache-2.0 |
| TChecker | 0.8 | MIT |
| Kani | 0.68.0 | Apache-2.0 ou MIT |
| Rust | 1.100.0 | Apache-2.0 ou MIT |
| Node.js | 26.13.1 | MIT |
| cargo-audit | 0.22.2 | Apache-2.0 ou MIT |
| cargo-fuzz | 0.13.2 | Apache-2.0 ou MIT |
| OpenJDK | 21 | GPL-2.0 avec exception de liaison |

Ces outils sont utilisés, pas redistribués avec Helios. Les modèles et
résultats de la campagne ne relèvent pas de leurs licences. Ne pas versionner
l’image ni les binaires. UPPAAL n’est pas inclus : il exige une licence.
