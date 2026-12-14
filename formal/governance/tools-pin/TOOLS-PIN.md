---
task: TOOLS-PIN
batch: B02
repo_sha: 5b2e71a3 (tête de `docs/verification-formelle-v5` à l’entrée ; branche `formal-v5/tools-pin`)
inputs:
  - {path: .devcontainer/formal-v5/Dockerfile, sha256: b7212ead460a93617cf7a6cdb377727019432a316b5f7a32f73391a0bb3efe7c}
  - {path: .devcontainer/formal-v5/devcontainer.json, sha256: 9a5308f693cf0ca122e90f372022aeb6dfad34f25304467ccdf39d640e1502a4}
  - {path: .devcontainer/formal-v5/verify-tools, sha256: f0e052e79cfe1956a2c00caaba0a89bafefaa26f38316321844faf2e4169d7bf}
tool: {name: verify-tools + smoke, version: voir §1}
command: voir chaque section
bounds: modèles jouets ; une session ; charge mesurée 180 s
verdict: établie sous hypothèses  # inventaire et fumée établis sur ce conteneur seulement ; limites en §9
limits: image non identifiable de l’intérieur (§1.3) ; push impossible (§6) ; charge à 8 Gio non atteinte par TLC (§4)
reviewer: Fable (reproduction des commandes)
artifacts: voir §10
---
# TOOLS-PIN : état figé de la chaîne d’outils (batch B02)

Tout a été exécuté dans le conteneur de la campagne (WSL2, noyau
`6.6.87.2-microsoft-standard-WSL2`), le 2026-11-28. Dossier de travail :
`A=$HOME/.cache/helios-formal/tools-pin` (= `$HELIOS_FORMAL_ARTIFACTS/tools-pin`).
Les modèles sont sous `formal/governance/tools-pin/smoke/` (copiés dans
`$A/work` avant exécution : `cp -r smoke/. $A/work/`). Les durées et pics
viennent de `smoke/measure.py` (pas de `/usr/bin/time` dans l’image :
`getrusage(RUSAGE_CHILDREN).ru_maxrss`, en KiB ; plancher d’environ 11 MiB dû
à l’enveloppe Python, à lire comme « moins de 12 MiB »).

## 1. Inventaire figé

### 1.1 `verify-tools` (`verify-tools > $A/verify-tools.out 2>&1`, code de retour 0)

Sortie brute complète : `verify-tools.out` (aucune ligne FAILED). Lignes
déterminantes, copiées telles quelles : `tlc  TLC2 Version 2.19 of 08 August
2024 (rev: 5a47802)`, `audit  cargo-audit-audit 0.22.2`, `smoke  tamarin proof OK`.

### 1.2 Versions, chemins, empreintes

Le Dockerfile épingle l’empreinte de l’**archive** téléchargée, pas celle du
binaire : seules deux archives subsistent dans l’image (jar TLC, bundle Kani) et
se comparent. Pour les autres, la colonne « attendu » est celle de l’archive,
non comparable au SHA-256 observé du binaire (« n.c. »). Mesures :
`$A/sha256-tools.txt`.

| Outil | Version observée | Chemin résolu | SHA-256 observé | Attendu (Dockerfile) | Écart |
| --- | --- | --- | --- | --- | --- |
| tamarin-prover | 1.12.0 | `/usr/local/bin/tamarin-prover` | `9d3fcbaa…acc9` | 1.12.0 ; archive `201be06f…69c6` | version OK ; empreinte n.c. |
| maude | 3.5.1 | `/opt/maude/maude` | `9dd4044e…8655` | 3.5.1 ; zip `72ed1ca8…f92c` | version OK ; n.c. |
| proverif | 2.05 | `/usr/local/bin/proverif` | `882390b1…67a0` | 2.05 ; archive `4871f53c…abc4` (construit depuis les sources) | version OK ; n.c. |
| TLC (`tla2tools.jar`) | `TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)` | `/opt/tla/tla2tools.jar` | `936a2620…0e88` | 1.7.4 ; jar `936a2620…0e88` | **empreinte identique** ; voir note a |
| apalache-mc | 0.62.4 | `/opt/apalache-0.62.4/bin/apalache-mc` (jar `lib/apalache.jar` : `e5223915…9262`) | script `f8d46437…6fe4` | 0.62.4 ; archive `b781b53b…2ef4` | version OK ; n.c. |
| tck-reach / liveness / syntax / simulate | pas d’option de version ; `0.8` déduit du chemin | `/opt/tchecker-0.8/bin/tck-*` | reach `43cc6f58…c464`, liveness `60f547ac…5c6b`, syntax `21ee7f63…ea61`, simulate `253022c2…2e90` | 0.8 ; archive `8ff847bf…70e2` | version non observable (note b) ; n.c. |
| cargo-kani / kani | `Kani Rust Verifier 0.68.0 (cargo plugin)`, `CBMC 6.11.0` | `~/.cargo/bin/cargo-kani` | `f3b326e7…0f70` | 0.68.0 ; bundle `32e2b484…43d3` | bundle `/opt/kani-bundle.tar.gz` **identique** |
| toolchain de Kani | `nightly-2026-08-21-x86_64-unknown-linux-gnu` (`~/.kani/kani-0.68.0/rust-toolchain-version`) | `~/.rustup/toolchains/nightly-2026-08-21-…` | non relevée | « sa propre toolchain » | OK |
| rustc stable | `rustc 1.100.0 (0ef1bc386 2026-11-09)` | `~/.cargo/bin/rustc` → rustup ; `~/.rustup/toolchains/1.100.0-…/bin/rustc` | `50734229…8db0` | 1.100.0 | OK |
| rustc nightly | `rustc 1.102.0-nightly (c82ce1563 2026-11-27)` | `~/.rustup/toolchains/nightly-…/bin/rustc` | `01f34d7f…f10e` | flottant (annoncé) | dérive attendue : à figer à chaque lot de fuzzing |
| cargo | `cargo 1.100.0 (3acc79c0c 2026-11-05)` ; nightly `cargo 1.102.0-nightly (ae8f06eb4 2026-11-21)` | `~/.cargo/bin/cargo` | stable `84d55d77…d808` | 1.100.0 | OK |
| java | `openjdk version "21.0.13.1" 2026-11-17` | `/usr/lib/jvm/java-21-openjdk-amd64/bin/java` | `8fa62e1f…6a5b` | `openjdk-21-jre-headless` (apt, non épinglé) | OK, version non épinglée |
| node | `v26.13.1` | `/usr/local/node/bin/node` | `d931c649…a9` | 26.13.1 ; archive `5c063e46…c864` | OK ; n.c. |
| npm | `11.20.0` | `/usr/local/node/bin/npm` | non relevée | livré avec Node | OK |
| cargo-audit | `cargo-audit-audit 0.22.2` | `~/.cargo/bin/cargo-audit` | `53e5796f…7ac9` | 0.22.2 | OK |
| cargo-fuzz | `cargo-fuzz 0.13.2` | `~/.cargo/bin/cargo-fuzz` | `686c034a…b457` | 0.13.2 | OK |
| python3 / PyYAML | `Python 3.12.3` / `6.0.1` | `/usr/bin/python3.12` | `e50d468e…150f` | apt `python3 python3-yaml`, non épinglé | OK |
| git | `git version 2.51.1` | `/usr/local/bin/git` | `2dae8066…974f` | apt `git` (`/usr/bin/git` = 2.43.0) | **écart** : le `PATH` résout une version du système de base, pas celle d’apt |
| claude | `2.1.332 (Claude Code)` | `~/.local/share/claude/versions/2.1.332` | `a2df1f41…d026` | installeur flottant (`install.sh`) | dérive attendue |
| `tlc` (enveloppe) | n/a | `/usr/local/bin/tlc` | `1391827a…d2b1` | `${TLC_JAVA_OPTS:--Xmx8g -XX:+UseParallelGC}` | conforme |

Empreintes complètes : `$A/sha256-tools.txt` (SHA-256 `a2bbc761…fdd1`, §10).
Notes. a) README : « TLA+ (TLC) 1.7.4 » ; le jar rend « TLC2 Version 2.19 ».
Le jar est bit à bit celui épinglé ; que la release 1.7.4 embarque TLC 2.19 est
une déduction non vérifiée dans le dépôt. b) `tck-reach -h` n’imprime aucune
version ; aucune option `--version` n’apparaît dans l’aide.

Écarts Dockerfile ↔ observé ↔ README : (1) git, ci-dessus ; (2) Rust stable et
Node : identiques partout ; (3) nightly et claude flottants, déjà déclarés ;
(4) README (§Lancement) demande un clone dans WSL ; ici `/workspaces/helios`
est un montage lié d’un dossier de l’hôte (`mountinfo`, `…/tmp/helios` sous le
répertoire personnel de l’hôte), `.git` y fonctionne : aucun effet constaté ;
(5) aucun autre écart de version entre Dockerfile, `verify-tools` et tableau
« Outils et licences » du README.

Empreintes des fichiers de l’image (`sha256sum .devcontainer/formal-v5/…`,
identiques à `/usr/local/bin/verify-tools`) : `Dockerfile`
`b7212ead460a93617cf7a6cdb377727019432a316b5f7a32f73391a0bb3efe7c`,
`devcontainer.json` `9a5308f693cf0ca122e90f372022aeb6dfad34f25304467ccdf39d640e1502a4`,
`verify-tools` `f0e052e79cfe1956a2c00caaba0a89bafefaa26f38316321844faf2e4169d7bf`.

### 1.3 Empreinte de l’image : **non établie de l’intérieur**

Observé (`$A/image-observables.txt`) : `/etc/hostname` = `6071fba287c5` ;
`mountinfo` donne un `overlay` sur `/var/lib/docker/overlay2/…` et
`/var/lib/docker/containers/6071fba287c5dc2f824c5298758ae15009502d20610cf566099cfa0d8e66dde6/hostname`
(identifiant **du conteneur**, pas de l’image) ; `/.dockerenv` présent ;
`/etc/os-release` : Ubuntu 24.04.3 LTS ; PID 1 : `/sbin/docker-init`. Aucune
variable ni fichier de marquage ne porte l’identifiant ou le condensé de
l’image. Aucune empreinte n’est donc inscrite ici. **Commandes hôte à lancer
par le responsable** : `docker inspect --format '{{.Id}} {{.Image}}' 6071fba287c5`
puis `docker image inspect --format '{{.Id}} {{.RepoDigests}}' <id image>`,
et consigner le résultat dans le point de reprise. Le `FROM … @sha256:d94c97dd…6eae`
du Dockerfile épingle la base, pas l’image construite.

## 2. Tests de fumée (positif / négatif)

Préambule : `A=$HOME/.cache/helios-formal/tools-pin; S=<worktree>/formal/governance/tools-pin/smoke; cp -r $S/. $A/work/; cd $A/work; M="python3 measure.py"`.
`$A/run.sh NOM CMD…` n’est qu’un enrobage de journalisation (`$A/logs/NOM.log`, `sha256sum` en §10).
Fils : Tamarin `-N8`, TLC `-workers 4` (Load : 8), reste monofil. Chaque test : code de retour de la commande.

| Outil | Commande exacte | Positif | Négatif | Durée / pic (positif ; négatif) |
| --- | --- | --- | --- | --- |
| Tamarin 1.12.0 | `$M timeout 600 tamarin-prover --prove smoke.spthy +RTS -M8G -N8 -RTS` (rc 0) | `pos_exists (exists-trace): verified (2 steps)` ; `pos_all (all-traces): verified (2 steps)` | `neg_all (all-traces): falsified - found trace (2 steps)` ; `neg_secret (all-traces): falsified - found trace (3 steps)` | 0,07 s ; 42 400 KiB |
| ProVerif 2.05 | `$M timeout 300 prlimit --as=8589934592 proverif pv-pos.pv` / `pv-neg.pv` (rc 0, 0) | `RESULT not attacker(s[]) is true.` | `RESULT not attacker(s[]) is false.` | < 0,01 s ; < 12 MiB |
| TLC 2.19 | `$M timeout 600 tlc -workers 4 -metadir $A/work/meta-ok -config CounterOk.cfg Counter.tla` (rc 0) ; `… -config CounterBad.cfg …` (rc 12) | `Model checking completed. No error has been found.` (`5 states generated, 4 distinct states found`) | `Error: Invariant InvBad is violated.` suivi de `x = 0` … `x = 3` | 0,70 s ; 124 568 KiB / 0,64 s ; 123 304 KiB |
| Apalache 0.62.4 | `JVM_ARGS=-Xmx8g $M timeout 900 apalache-mc check --length=5 --inv=InvOk --out-dir=$A/work/apa-ok --run-dir=$A/work/apa-ok/run Counter.tla` (rc 0) ; `--inv=InvBad` (rc 12) | `The outcome is: NoError` ; `Checker reports no error up to computation length 5` ; `EXITCODE: OK` | `The outcome is: Error` ; `Checker has found an error` ; `EXITCODE: ERROR (12)` | 1,11 s ; 235 540 KiB / 1,16 s ; 224 680 KiB |
| TChecker `tck-syntax` | `$M timeout 60 prlimit --as=8589934592 tck-syntax -c toy.tck` (rc 0) | `Syntax OK` | n/a | < 0,01 s |
| TChecker `tck-reach` | `… tck-reach -a reach -l goal toy.tck` / `-l never` (rc 0, 0) | `REACHABLE true` | `REACHABLE false` | < 0,01 s ; < 12 MiB |
| TChecker `tck-liveness` | `… tck-liveness -a couvscc -l goal toy.tck` / `-l never` (rc 0, 0) | `CYCLE true` | `CYCLE false` | < 0,01 s |
| TChecker `tck-simulate` | `tck-simulate -1 toy.tck` | état initial affiché (`vloc: <l0>`, `zone: (x==0)`), sans plafond ni mesure | n/a | non mesuré |
| Kani 0.68.0 | `cd $A/kani-smoke; CARGO_BUILD_JOBS=2 $M timeout 1800 prlimit --as=8589934592 /workspaces/helios-worktrees/tools-pin/scripts/wsl-cargo kani` (rc 1, **attendu** : un harnais échoue ; script `$A/run-kani.sh`) | `proofs::pos_add_commutes` : `** 0 of 3 failed`, `VERIFICATION:- SUCCESSFUL` | `proofs::neg_false_assertion` : `Status: FAILURE`, `"assertion failed: a < 255"`, `VERIFICATION:- FAILED` ; bilan `Complete - 1 successfully verified harnesses, 1 failures, 2 total.` | 0,55 s au total ; 116 228 KiB |

Exemple d’invariant Apalache en exécution : `PASS #13: BoundedChecker`.
`Counter.tla` est le même module pour TLC et Apalache (annotation de type en
commentaire). Cas ProVerif et Tamarin : le négatif exhibe bien une trace ou
`false`, donc les outils distinguent. Remarques Kani : `wsl-cargo` n’a **pas**
refusé le crate hors du dépôt (`==> Cache Cargo WSL : … total Helios 0.0 GiB
avant build`, puis `après build`) ; aucun refus de budget, donc **aucun
`cargo clean`** ; le crate n’a pas de dépendance, donc la première
compilation (« plus de dix minutes ») **n’a pas été exercée** ; avertissement
bénin copié : `warning: use of an unstable feature … #![feature(register_tool)]`.
`du -sh ~/.cache/helios-target` : 452K après ce test.

Versions seulement : `cargo audit --version` → `cargo-audit-audit 0.22.2` ;
`cargo fuzz --version` → `cargo-fuzz 0.13.2` ; `node --version` → `v26.13.1` ;
`npm --version` → `11.20.0`. Ni audit ni fuzz n’ont été exécutés (hors lot).

## 3. Particularités du README, vérifiées en passant

`LANG=C.UTF-8` et `MAUDE_LIB=/opt/maude` présents (Tamarin fonctionne) ;
`prlimit --as` jamais utilisé avec Tamarin ; `TLC_JAVA_OPTS` et `JVM_ARGS` non
définis ; `apalache-mc` honore `JVM_ARGS` (`JVM_ARGS=${JVM_ARGS:-""}`, ligne 23 du script).
**Piège relevé hors README** : l’enveloppe `tlc` n’accepte pas `-Xmx8g` en
argument (`Error: unrecognized option: -Xmx8g`) ; le plafond se règle par
`TLC_JAVA_OPTS` (défaut `-Xmx8g -XX:+UseParallelGC`).

## 4. Mesure de charge (condition B01, P1-6)

Script rejouable : `smoke/loadtest.sh 180` (modèles `Load.tla`/`Load.cfg` et
`load.spthy`, copiés dans `$A/work`). Deux exécutions simultanées pendant 180 s
au plus : `timeout 180 tlc -workers 8 -deadlock -metadir $A/work/meta-load -config Load.cfg Load.tla`
(`-Xmx8g` par défaut de l’enveloppe) et `timeout 180 tamarin-prover --prove load.spthy +RTS -M8G -N8 -RTS`.
Échantillonnage toutes les 2 s de `/sys/fs/cgroup/memory.current` et des RSS.

| Mesure | Valeur |
| --- | --- |
| `memory.events` avant / après | `low 0 high 0 max 0 oom 0 oom_kill 0 oom_group_kill 0` / identique |
| `memory.current` avant | 2 141 736 960 o (2,0 Gio) |
| **Pic échantillonné de `memory.current`** | **14 330 572 800 o = 13,35 Gio** (t = 68 s) |
| `memory.peak` après (valeur du cgroup depuis son démarrage) | 14 341 570 560 o = 13,36 Gio (11 552 833 536 avant) |
| Marge sous `memory.max` (25 769 803 776 o) | 11 439 230 976 o = **10,65 Gio** |
| RSS max TLC (JVM) | 3 699 368 KiB (3,5 Gio) ; progression : `34,431,766 distinct states found` à 19:21:36, non terminé à 180 s |
| RSS max Tamarin | 8 664 112 KiB (8,26 Gio) à 96 s ; mort à ~102 s |
| Fin de Tamarin | `tamarin-prover: Heap exhausted; … Current maximum heap size is 8589934592 bytes (8192 MB).` |

Lecture : le plafond `-M8G` fonctionne (arrêt propre du processus, pas de
`oom_kill`), mais le **RSS de Tamarin dépasse `-M8G`** (8,26 Gio ici ; 9 179 792
KiB = 8,75 Gio dans un premier essai, Tamarin seul, `memory.current` 11,55 Gio, journaux
`$A/logs/load-run1-invalid/` : TLC y avait échoué sur l’option `-Xmx8g` erronée, essai
écarté sauf pour ce chiffre Tamarin). La mesure **n’a pas atteint le pire cas** :
TLC n’a utilisé que 3,5 Gio de RSS (tas non saturé) et Tamarin s’est arrêté à
~102 s. Le pire cas théorique (Tamarin ~9 Gio de RSS + JVM à 8 Gio de tas, plus
cache de pages) n’est **pas mesuré** ; ce n’est pas une extrapolation validée.
`free -g` pendant la charge : `used 13`, `available 16` (vue VM). Aucun
comportement de swap observé (`memory.swap.current` 0 avant).
Journaux : `load-tlc.log`, `load-tamarin.log`, `load-samples.txt` (94 lignes).

## 5. Relevé d’environnement (`$A/env.txt`)

| Élément | Valeur |
| --- | --- |
| `memory.max` / `memory.swap.max` | 25 769 803 776 (24 Gio) / 1 073 741 824 (1 Gio) |
| `cpu.max` / `pids.max` | `1600000 100000` (16 cœurs) / 37595 |
| `nproc` | 20 (la VM : fixer les fils explicitement) |
| `free -g` (au repos) | total 30, libre 21, swap 8 (vue VM, pas le cgroup) |
| `df -h` | `/` overlay 1007G, utilisé 151G, **libre 806G** ; `~/.cache/helios-formal`, `~/.cache/helios-target`, `/workspaces/helios-worktrees` : tous sur `/dev/sdd`, même disque |
| `du -sh` | `~/.cache/helios-target` 452K ; `~/.cache/helios-formal` 429M (après nettoyage des répertoires d’états TLC ; 1,1 G avec) ; worktree `tools-pin` 22M ; `/workspaces/helios` 38M |
| Variables | `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `MAUDE_LIB=/opt/maude`, `TLC_JAVA_OPTS` non définie, `JVM_ARGS` non définie, `CARGO_BUILD_JOBS=2`, `HELIOS_FORMAL_ARTIFACTS=/home/vscode/.cache/helios-formal` |
| `ulimit -a` | `-s 8192`, `-n 1048576`, `-u unlimited`, `-v unlimited`, `-l 65536` ; voir `env.txt` |

Conforme à `devcontainer.json` (`--memory=24g`, `--memory-swap=25g`, `--cpus=16`)
et à `APPROVAL.md`. Le 806 G libre est celui de la VM ; l’espace réel du disque hôte
n’est pas visible d’ici.

## 6. Accès Git et réseau (`$A/git-net.txt`, une tentative chacune)

| Commande | Sortie exacte | Code |
| --- | --- | --- |
| `timeout 30 git ls-remote origin` | `Host key verification failed.` / `fatal: Could not read from remote repository.` / `Please make sure you have the correct access rights` / `and the repository exists.` | 128 |
| `timeout 30 git push --dry-run origin HEAD:refs/heads/formal-v5/tools-pin` | identique | 128 |
| `curl -sS -o /dev/null -w '%{http_code}' https://github.com` | `200` | 0 |
| idem `https://eprint.iacr.org` | `200` | 0 |

`origin` = `git@github.com:atxme/helios.git` (SSH). `SSH_AUTH_SOCK` non défini,
`~/.ssh` absent, `gh` absent, `git config user.name/email` vides. Le push
reste donc **indisponible** (P0-1 de l’arbitrage B01 confirmé) ; aucun
contournement tenté. Action du responsable : agent SSH ou identifiants Git
et `known_hosts` dans le conteneur (ou remote HTTPS authentifié).

## 7. Validateur de registre

`validate_registry.py` (146 lignes, python3 + PyYAML 6.0.1), lancé depuis la racine du dépôt :

```
$ python3 formal/governance/tools-pin/validate_registry.py ; echo rc=$?
tasks=111 batches=56 errors=0
next eligible batch: B02
rc=0
```

Tests négatifs sur copies dans `$A/neg/` (réécrites par `yaml.safe_dump`, le
registre recopié sans modification de graphe passe sans erreur) :

```
$ python3 formal/governance/tools-pin/validate_registry.py --registry $A/neg/registry-cycle.yaml   # AUD-01 -> AUD-03 ajouté en dépendance de AUD-01
tasks=111 batches=56 errors=1
ERROR depends_on cycle through AUD-01          (rc=1)
$ python3 formal/governance/tools-pin/validate_registry.py --registry $A/neg/registry-ok.yaml --batches $A/neg/batches-after.yaml   # `after` de B05 vidé
tasks=111 batches=56 errors=1
ERROR B05: task AUD-03 depends on AUD-01, whose last batch B04 is not B05 or an ancestor   (rc=1)
```

Cohérent avec l’avis opérationnel B01 (111 tâches, 56 batches, 0 violation).
Limites : l’en-tête de résultats (`RESULT-HEADER.md`) n’est pas contrôlé ; les
champs `owner`/`reviewer` ne le sont pas ; un statut de batch inconnu est une erreur.

## 8. Plafonds par type d’exécution et reproduction

| Outil | Commande type avec plafond | Fils | Durée max session / notée | Journaux |
| --- | --- | --- | --- | --- |
| Tamarin | `timeout 1800 tamarin-prover --prove f.spthy +RTS -M8G -N8 -RTS` (jamais `prlimit --as`) | 8 (`-N8`) | 30 min / 4 h (réévaluation 1 h) | `$A/<lot>/<run>.log` |
| TLC | `timeout 1800 tlc -workers 8 -metadir $A/<lot>/states -config M.cfg M.tla` (`-Xmx8g` par l’enveloppe ; `TLC_JAVA_OPTS` pour le changer, jamais `-Xmx` en argument) | 8 (`-workers`) | idem | idem |
| Apalache | `JVM_ARGS=-Xmx8g timeout 1800 apalache-mc check --length=N --inv=I --out-dir=$A/<lot>/apa M.tla` | JVM (non réglé) | idem | idem + `--out-dir` |
| ProVerif | `timeout 1800 prlimit --as=8589934592 proverif f.pv` | 1 | idem | idem |
| TChecker | `timeout 1800 prlimit --as=8589934592 tck-reach -a reach -l L m.tck` | 1 | idem | idem |
| Kani | `cd <crate>; CARGO_BUILD_JOBS=2 timeout 1800 prlimit --as=8589934592 <repo>/scripts/wsl-cargo kani` | 2 jobs Cargo | 30 min / 4 h ; 1re compilation avec dépendances Helios non mesurée | idem |
| Cargo | `scripts/wsl-cargo …`, `CARGO_BUILD_JOBS=2`, ni `--release`, ni `CARGO_TARGET_DIR` | 2 | 30 min | idem |
| Détaché (>30 min) | `nohup … > $A/<lot>/<run>.log 2>&1 &` ; compte parmi les 2 lourdes | selon l’outil | 4 h notée | idem + PID au point de reprise |

Règles communes : 2 lourdes au plus ; une seule lourde pendant un build Cargo
(arbitrage B01) ; nombre de fils fixé explicitement ; un résultat noté se cite par commande, SHA du
modèle, version (§1.2) et SHA-256 du journal. Rejouer ce lot : `verify-tools`, §2 (commandes
du tableau), `smoke/loadtest.sh 180`, le validateur (§7), `sha256sum -c smoke/SHA256SUMS`.

**Plafond disque proposé** (à valider par le responsable) : 806 G libres sur
un disque partagé par les quatre volumes ; le disque virtuel WSL ne se réduit pas
seul. Proposition : artefacts `$HELIOS_FORMAL_ARTIFACTS` **50 Gio** (alerte à 40),
worktrees **20 Gio** (un worktree sans cache coûte ~22 Mio mesurés), cache Cargo 65 Gio
(budget existant), soit 135 Gio au plus (< 17 % du libre, > 650 Gio de réserve). Motif
mesuré : 3 min de TLC sur `Load` ont écrit 840 Mio d’états (`-metadir`) ; une
exécution TLC longue peut donc dépasser plusieurs dizaines de Gio (ordre de
grandeur non mesuré à cette échelle) : toujours mettre `-metadir` sous les artefacts,
le purger après le verdict, et vérifier `du -sh $HELIOS_FORMAL_ARTIFACTS` à chaque point de reprise.

## 9. Limites et non vérifié

- Empreinte de l’image inconnue (§1.3) ; base épinglée par le Dockerfile non vérifiable d’ici.
- Empreintes d’archives Dockerfile non comparables aux binaires (sauf jar TLC et bundle Kani) ; version de TChecker non observable.
- Fumée sur modèles jouets : aucune valeur de performance sur les modèles de la campagne. Première compilation Kani avec dépendances Helios non exercée.
- Charge : pire cas à 2 × 8 Gio non atteint (§4) ; 180 s ; un seul essai valide ; `memory.peak` non remis à zéro.
- Pic RSS mesuré par `ru_maxrss` du plus gros descendant attendu, hors `memory.current` pour la charge.
- `cargo-audit`, `cargo-fuzz`, `npm` : version seulement. `regression.sh`, build du workspace, fuzzing : hors lot, non exécutés.
- Push et `ls-remote` indisponibles ; la branche reste locale.
- Relecture : Fable reproduit les commandes ; ce n’est pas une revue indépendante (arbitrage P1-8).

## 10. Artefacts (hors Git, `$A` = `~/.cache/helios-formal/tools-pin`)

| Fichier | SHA-256 |
| --- | --- |
| `verify-tools.out` | `dc896c6f2f7cf5f8817adc85e2b82562613da5e3b05517683a196616e155a5cc` |
| `sha256-tools.txt` | `a2bbc7613fc2dd983e8a225f1ca57cfb5fc362764fb9bca7ba8911ee40edfdd1` |
| `image-observables.txt` | `a2e2c4fc647907f02e1a0ec482dbcddc0aa871675c26fbac11accc8f95b6f208` |
| `git-net.txt` | `0e6016954c7c83336197a9ff288d5098cf7cb5b4fd09f9078b80047959eab6cb` |
| `env.txt` | `a6c00c718825096645b8379034c25189e5cb76d4a008d3c36ab2953a71f44d2e` |
| `logs/tamarin.log` | `6ad4f8f56cf2b4c9749ea1d9a49c63448e76ddee8de0b7e1f5894e122e5d5bd9` |
| `logs/pv-pos.log` / `pv-neg.log` | `2bd065a8…7f1c` / `1152daa1…b8fa` (voir `sha256sum`) |
| `logs/tlc-ok.log` / `tlc-bad.log` | `af79f6aa…3537` / `d9ab4436…bb0e` |
| `logs/apa-ok.log` / `apa-bad.log` | `82297772…7f0b` / `c0f54752…76a4` |
| `logs/tck-*.log` | `sha256sum $A/logs/tck-*.log` |
| `logs/kani.log` | `63e0b6f37032e058fc17ae42d539311fc01f129b4ed7fd3cfccaee124a6152cc` |
| `logs/load-samples.txt` | `eeeadb047800f639d7761c45ae42e85456c5df7272bd4c9043cf0a0be4165277` |
| `logs/load-tlc.log` / `load-tamarin.log` | `a2c496eb…7be5` / `77fdb64d…ac` (`sha256sum $A/logs/load-*`) |

## 11. Hôte WSL2 (`DEC-20`, 2026-12-14)

La campagne s’exécute désormais sur l’hôte, sans le conteneur. Installation :
`bash formal/governance/tools-pin/install-host.sh` (préfixe
`~/.local/opt/helios-formal`, lanceurs dans `~/.local/bin`, aucun `sudo`),
mêmes versions et SHA-256 que le `Dockerfile`, qui reste la référence.
Artefacts : `$A` = `~/.cache/helios-formal/host-pin`.

### 11.1 `verify-tools-host` (`$A/verify-tools-host.out`, `31d276de…2947`, code de retour 0)

```text
tamarin      tamarin-prover 1.12.0
maude        3.5.1
proverif     Proverif 2.05 (construit avec OCaml 5.4.0)
tlc          TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
apalache     0.62.4
java         openjdk version "21.0.13.1" 2026-11-17
rustc        rustc 1.100.0 (0ef1bc386 2026-11-09)
kani         Kani Rust Verifier 0.68.0 (cargo plugin)
node         v26.13.1
audit        cargo-audit-audit 0.22.2
fuzz         cargo-fuzz 0.13.2
nightly      rustc 1.102.0-nightly (739adecd4 2026-11-24)
smoke        tamarin proof OK
```

### 11.2 Fumée de B02 rejouée (commandes du §2, Apalache à `JVM_ARGS=-Xmx6g`)

| Outil | Positif | Négatif | Journal (SHA-256) |
| --- | --- | --- | --- |
| Tamarin | `pos_exists`, `pos_all` : `verified (2 steps)` | `neg_all` : `falsified (2 steps)` ; `neg_secret` : `falsified (3 steps)` | `fe1bb248…1bd0` |
| TLC | rc 0, `No error has been found.` | rc 12, `Invariant InvBad is violated.` | `51fde32b…7c6317` / `ed37eed1…68c2` |
| Apalache | rc 0, `The outcome is: NoError` | rc 12, `The outcome is: Error` | `1ecbc233…f21` / `8ce68f5c…bd0` |
| TChecker | `Syntax OK` ; `REACHABLE true` ; `CYCLE true` | `REACHABLE false` | `bbafef10…4b1a` ; `943e49f2…7f21` ; `7b77a218…5f7d` ; `c3d4b521…ebf7` |
| Kani | `pos_add_commutes` : `VERIFICATION:- SUCCESSFUL` | `neg_false_assertion` : `VERIFICATION:- FAILED` ; rc 1 attendu | `470bfe27…645b` |
| ProVerif | `RESULT not attacker(s[]) is true.` | `RESULT not attacker(s[]) is false.` | `b178f571…6ef0` / `783177bc…1376` |

`sha256sum -c smoke/SHA256SUMS` : conforme. Résultats identiques au §2.

### 11.3 Différences avec le conteneur et plafonds sur l’hôte

- **Mémoire : 15 Gio** (VM WSL2) au lieu de 30. TLC à `-Xmx6g` par le
  lanceur, Apalache à `JVM_ARGS=-Xmx6g`, Tamarin à `+RTS -M6G`, ProVerif et
  TChecker à `prlimit --as=6442450944`. **Une seule exécution lourde à la
  fois**, aucune pendant un build Cargo ou `regression.sh`.
- **Java 21** désigné explicitement (`FORMAL_JAVA_HOME`) : la Java par défaut
  de l’hôte est la 25.
- Système Ubuntu 26.04 au lieu de 24.04 ; binaires Tamarin, Maude, TChecker et
  bundle Kani identiques aux archives épinglées.
- **ProVerif construit avec OCaml 5.4.0** (paquet système `ocaml` sur Ubuntu
  26.04, `ocaml-nox` avant ; le conteneur avait l’OCaml d’Ubuntu 24.04),
  installé par le responsable ; même archive source épinglée.
- Kani passe par `scripts/wsl-cargo` (cache partagé, budget 65 Gio) comme
  dans le conteneur.
