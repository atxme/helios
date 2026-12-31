# Régression sélective en développement

## Audit et référence avant modification

Révision `bae8f009`, worktree neuf, WSL2, 15 Gio de RAM, Cargo 1.101,
cache partagé existant, sans nettoyage. Commandes à la racine :

```sh
git log -100 --no-merges --name-only --format='%h %s'
cargo metadata --offline --format-version 1 --no-deps
/usr/bin/time -v bash scripts/regression.sh
PYTHONDONTWRITEBYTECODE=1 /usr/bin/time -v python3 -m unittest discover -s scripts/tests
du -sb web/node_modules apps/orion/node_modules
```

- Sur 100 commits hors fusion, 31 uniquement Markdown. Les 16 changements
  de Cargo.lock sont 73 paires de lignes de version, tous des bumps.
  16 changements du verrou web, 12 d'Orion, 15 de fuzz. L'ancien plan CI
  sélectionne les 22 membres pour chacun des 16 verrous Rust. Les versions
  alimentent aussi les binaires et l'installateur. Garder les contrôles
  plutôt que déduire une équivalence du sujet du commit. La fermeture de
  version.py ne suit que les dépendances normales des produits livrés.
- 341 déclarations Cargo dont 72 internes (58 normales, 13 de test,
  une de build). La fermeture inverse inclut 22 membres pour aether,
  6 pour orion-core, 2 pour helios-api et xtask, 1 pour helios.
  Les dépendances renommées, optionnelles et conditionnelles restent
  dans le graphe par chemin. Les 2 Clippy et 3 passes de tests de check.sh
  sont complémentaires. L'unification active la signature sur aether et
  le TPM matériel désactive des tests du simulateur de heliosd. Un sous-ensemble
  toutes features ne reproduit pas l'unification du workspace.
- Deux npm ci locaux (166 et 176 paquets, 21 et 22 s, 170 et 211 Mo
  installés), deux Vitest et deux builds TypeScript/Vite, même pour du
  Markdown. En PR complète, quatre npm ci et trois builds dont deux web.
  Le shell Windows a besoin de son propre environnement. Linux lance
  aussi le simulateur heliosd pour tout lot Rust.
- Socle puis verrou nightly de fuzz, audits npm, daemon isolé, provisioning,
  mise à jour et bundle signés, contrôle des journaux, trousseaux release
  négatif et positif, Orion headless, audit Rust et deny sur deux workspaces.
  Les six cargo run et le build de campaign.sh ne sont pas sept recompilations
  démontrées. Ne pas substituer un binaire issu d'une autre configuration.
  Neuf modules Python sur 17 dans la campagne initiale. La découverte CI
  joue aussi les tests du plan, des versions et de la publication.
- Première exécution sous Node 24.17 hors prérequis, cache initial 28,6 Gio,
  3 jobs autorisés. Web 257/257 en 16,78 s, Orion 682/683 en 71,94 s
  (délai App.test.tsx), arrêt avant Cargo, zéro compilation Rust.
  CPU utilisateur + système 630,98 s, RSS maximal 637828 Kio. Découverte
  Python séparée en parallèle, 271 dont 2 ignorés, 52,824 s, CPU 38,74 s,
  RSS 38212 Kio. Saut d'horloge pendant les deux chronométrages, durée
  murale GNU time inexploitable. Aucun total FULL réussi déduit de cet essai.

## Architecture et lots décidés avant implémentation

1. Garder le graphe de ci-plan.py et lui ajouter une politique commune à
   liste positive. Git compare la base à l'état courant, supprime la détection
   de renommage et inclut les nouveaux fichiers. Toute incertitude remonte
   à FULL. Ne jamais interpréter un chemin Git comme une commande.
2. FAST pour une boucle directe, IMPACTED pour la fermeture inverse avec
   les assets web vers helios-api puis heliosd et les sources Orion vers
   Tauri. Conserver les variantes et la distinction Linux/Windows.
   FULL reste obligatoire avant fusion, pour les frontières critiques,
   les manifests, les verrous, les outils et toute entrée inconnue
   (dont config/network.toml, deploy et les entrées de xtask).
3. Réemployer les commandes de check.sh et regression.sh. Mutualiser le
   build web sur le même runner quand le job Rust en a besoin. EXTENDED
   distingue les campagnes locales, distantes et indisponibles.
4. Comparer les plans sur historique, muter des entrées contrôlées et
   confronter les résultats aux suites entières. Tout échec causal absent
   du sous-ensemble impose de retirer la règle avant extension.

## Cache et exécutions concurrentes

Réutilisation des **verdicts** désactivée, taux nul. Une clé fiable devrait
couvrir le contenu (fichiers ajoutés, supprimés et déplacés compris), les
tests, fixtures, ressources et sorties générées, le graphe résolu et ses
verrous, les features unifiées par invocation, le profil, les flags, la
toolchain et les outils natifs, l'hôte et la cible, les entrées des scripts
de build et l'environnement observable. L'identifiant Git seul ignore
l'index et le travail en cours. Les avis de sécurité, le réseau, le matériel,
les horloges et les secrets externes ne donnent pas de clé sûre ici. Aucun
secret dans un index ou un journal de cache.

Conserver les caches de compilation existants. WSL attribue au plus trois
jobs avec 3 Gio de réserve et 2,5 Gio par job, deux pour une compilation
démarrée pendant une autre. Avertissement à 90 Gio, refus à 100 Gio sur le
cumul des cibles. Ne pas ouvrir de cible en plus des deux caches, nettoyer
ou relever le plafond automatiquement. Le verrou de wsl-cargo couvre une
invocation et prend le cache libre. `regression.sh` en mode FULL,
`campaign.sh`, `netns-bench.sh` et `lab.sh` le tiennent jusqu'à leur fin :
une troisième compilation attend, de même qu'une seconde lancée depuis le
même worktree. Les campagnes, qui écoutent sur un port
fixe, passent l'une après l'autre. Un `cargo` lancé directement ne prend
aucun verrou : passer par wsl-cargo. Les scripts de déploiement et
d'installation le tiennent aussi jusqu'à leur fin.
`clean-wsl-targets` laisse un
cache verrouillé, mais supprime les autres cibles sans vérifier.
La vérification initiale du budget précède le verrou. Les profils
LLVM ont un verrou distinct. Hors de ces scripts, les binaires utilisés
après compilation peuvent être remplacés : réserver les campagnes qui les
consomment à un seul agent à la fois, sans couverture concurrente, et suivre la consigne
[de changement de worktree](../testing/TESTING.md). Les mesures globales
du disque incluent les autres agents.

## Sélection par test individuel

La couverture actuelle regroupe les profils par processus et module,
puis exporte JSON, HTML et, en mode Rust, LCOV. Les vues workspace,
bibliothèques et E2E ne relient pas une fonction à un test précis.
Une cartographie dynamique demanderait de collecter séparément les
profils de chaque cas, les indexer par fonction et configuration, puis
les refaire après changement de graphe ou de macro. Les 5 809 occurrences
textuelles de marqueurs Rust simples ou Tokio donnent un ordre de
grandeur, sans compter les cas paramétrés ni retirer les exclusions cfg.
Le lancement par cas ajouterait des milliers de démarrages de processus
par reconstruction complète. Le coût disque de ces profils n'a pas été
mesuré. La branche nouvelle, le dispatch indirect, une fixture partagée et
le code généré peuvent échapper à la trace précédente. Une carte statique
devrait ajouter au minimum les appels possibles, les tests nouveaux et
les consommateurs externes avant tout filtrage.

[Testtrim](https://github.com/testtrim/testtrim) rapproche couverture et
changements et propose des politiques pour le réseau.
[RustyRTS](https://github.com/tum-i4/rustyrts) propose plusieurs granularités
dont les approches statique et dynamique. Son
[évaluation ICST](https://conf.researchr.org/details/icst-2025/icst-2025-papers/30/RustyRTS-Regression-Test-Selection-for-Rust)
rapporte des échecs manqués sur mutations. Ces chiffres ne mesurent pas Helios.
Sur notre échantillon, les 31 plans réduits ne lancent déjà aucun test Rust.
Le gain supplémentaire du filtrage individuel sur ces plans est donc nul.
Les 69 autres exigent FULL. Aucune industrialisation. Réexaminer si une
cohorte Rust admissible et coûteuse apparaît et comparer alors construction,
rafraîchissement, stockage et temps réellement économisé à couverture égale.

## Comparaison des plans

Rejeu des chemins de chaque commit contre son parent, graphe fixe de
`bae8f009`. Les nombres désignent des sélections avant conditions de push.
Ils ne mesurent ni des jobs exécutés ni des compilations. Les 100 diffs
conservent tous les contrôles CI précédents. Une application naïve de FULL
à chaque job aurait porté le nombre de couples commit-crate Linux à 1 449.
La CI garde donc le graphe pour les seules sources et tests Rust identifiés,
sans dispense de FULL local. En PR complète le web est construit une fois
au lieu de deux, soit trois npm ci et deux builds frontend au total.
Le job Linux porte désormais aussi le coût du Vitest web.

| Mesure sur 100 diffs | Avant | Après |
|---|---:|---:|
| FULL local si chaque itération utilisait la commande historique | 100 | 69 |
| Crates Linux proposés en CI, cumul | 496 | 512 |
| Crates Windows proposés en CI, cumul | 110 | 111 |
| Audits CI proposés | 16 | 17 |
| Builds web en PR simulée, cumul | 61 | 45 |

Pour reproduire depuis cette branche, utiliser Python à la racine.
La fonction plan sans options correspond au calcul historique.

```python
import collections, json, runpy, subprocess

def read(*cmd):
    return subprocess.check_output(cmd).decode()

engine = runpy.run_path("scripts/ci-plan.py")
meta = json.loads(read("cargo", "metadata", "--offline", "--no-deps", "--format-version", "1"))
totals = collections.Counter()
for rev in read("git", "log", "-100", "--no-merges", "--format=%H", "bae8f009").split():
    paths = read("git", "diff", "--name-only", "--no-renames", "-z", rev+"^", rev).strip("\0").split("\0")
    old = engine["plan"](meta, paths)
    local, mode, _ = engine["select"](meta, paths, "impacted")
    ci = engine["ci_checks"](meta, paths, local)
    totals[mode] += 1
    for field, value in old.items():
        if isinstance(value, bool):
            assert not value or ci[field], (rev, field)
        else:
            assert set(value.split()) <= set(ci[field].split()), (rev, field)
    for label, item in (("avant", old), ("après", ci)):
        for target in ("linux", "windows"):
            totals[label, target] += item[target].count("-p ")
        totals[label, "audit"] += item["audit"]
    totals["avant", "web"] += old["web"] + old["embed_web"]
    totals["après", "web"] += ci["web"] or ci["embed_web"]
print(totals)
```

| Diff historique | Décision locale vérifiée |
|---|---|
| 70d4574a, documentation | contrôles communs |
| 08218b8a, thème et tests | FAST web, IMPACTED ajoute helios-api et heliosd |
| 0088a784, tests de vitesse | FAST orion-core, IMPACTED six crates et deux interfaces |
| 374e307f et 26dc2093, vitesse et moteur | FULL |
| 220750fc, contraste et autres composants | FULL |
| 0e3cf0db et e3498334, identité et certificats | FULL |
| bae8f009, versions et verrous | FULL |

Ces relectures ne réexécutent pas les anciens binaires. Le banc Python
vérifie aussi les dépendances conditionnelles, la suppression d'un
propriétaire, les changements de manifest, la configuration, les entrées
Windows et la transmission d'un échec du shell.

## Mesures d'exécution

Node 26.15.1, Linux WSL2. Horloge monotone autour du processus, CPU utilisateur
plus système et RSS maximal des enfants via wait4 ou getrusage. Le RSS est
un maximum par processus, pas la somme simultanée. Une mesure par cas,
cache chaud variable, campagnes concurrentes sur la machine. Les essais
d'injection utilisent les mêmes commandes que les témoins, avec restauration
du fichier après comparaison. Aucun résultat de validation relu du cache.

| Essai | Durée (s) | CPU (s) | RSS (Kio) | Résultat observé |
|---|---:|---:|---:|---|
| Référence FULL, Rust 1.101 | 255,80 | 596,30 | 706944 | 940 tests UI réussis, arrêt au premier Clippy |
| IMPACTED documentaire | 1,93 | 1,77 | 27120 | 59 tests Python dont 1 ignoré, zéro npm et Cargo build |
| FAST web, témoin | 24,66 | 85,44 | 649260 | 257 tests UI réussis et build, zéro compilation Rust |
| FAST web, défaut | 22,55 | 79,42 | 432036 | 1 échec sur 257 |
| FULL, même défaut web | 28,01 | 85,33 | 431044 | même échec, arrêt |
| IMPACTED, défaut VTP | 1,47 | 1,36 | 26936 | incohérence refusée |
| FULL, même défaut VTP | 2,36 | 2,48 | 27128 | même refus, arrêt |

Le premier Clippy de la référence a produit 137 lignes Compiling et 185
Checking avant le refus de `unnecessary_lazy_evaluations` dans
`crates/orion-core/src/speedtest/udp.rs` ligne 349. Le cumul Cargo est passé
de 30,2 à 32,2 Gio. Ce défaut de compatibilité préexistant est hors des
plans documentaires et web. Ils ne peuvent donc pas qualifier un dépôt sain.

Injecter dans le worktree isolé l'ancienne valeur 14 au lieu de 12 pour
l'assertion CARD_RADIUS dans web/src/theme.test.ts, puis un espace final
pour le témoin. Pour le second défaut, remplacer la référence système de
la ligne 12 du VTP par celle de la ligne 13. Comparer à chaque fois
`bash scripts/regression.sh --mode fast --base HEAD` (impacted pour le VTP)
et `bash scripts/regression.sh`. Les deux défauts injectés ont été détectés
des deux côtés, zéro omission observée sur ces deux cas. Aucun taux de
détection général ne peut être extrapolé. Les essais interrompus ne
constituent pas une référence exhaustive verte.

### Reproduire un chronométrage

Utiliser Node 26 et Rust 1.100 pour comparer les exécutions. Préparer un
worktree dédié, conserver le même cache et noter les autres utilisateurs
du cache. Répéter avec le même diff en retirant les options de sélection
pour FULL. Le code de sortie de chaque passe doit rester visible.

```sh
RUSTUP_TOOLCHAIN=1.100.0 python3 - --mode impacted --base HEAD <<'PY'
import resource, subprocess, sys, time
start = time.monotonic()
status = subprocess.call(["bash", "scripts/regression.sh", *sys.argv[1:]])
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
print("seconds", time.monotonic() - start, "cpu", usage.ru_utime + usage.ru_stime,
      "maxrss_kib", usage.ru_maxrss)
sys.exit(status)
PY
```

Compter les lignes Cargo Compiling et Checking séparément. Les invocations
quiet ne publient pas ce détail. Pour libtest, séparer les rapports avec
des tests filtrés lancés en sous-processus. Compter les passages par
configuration, car les mêmes tests peuvent s'exécuter sous plusieurs jeux
de features. Relever les totaux du wrapper WSL avant et après compilation.

### FULL avec les versions de CI

Le rejeu local sous Rust 1.100 et Node 26.15.1 a réussi en **1 518,74 s**
(25 min 19 s), CPU 2 192,91 s, RSS maximal 1 606 452 Kio. Les deux Clippy
ont duré 89 et 77 s de temps Cargo. La compilation des tests du workspace a
pris 216 s. Le journal contient 174 lignes Compiling et 53 Checking, hors
commandes silencieuses. Le budget partagé est passé de 32,3 à 47,8 Gio.
Deux processus Cargo se sont disputé le verrou de compilation pendant les
mesures. Ce delta inclut d'autres builds et l'installation de cargo-deny
0.22.3 par le wrapper. Il n'est pas imputable à cette seule campagne.

| Passage | Réussis | Ignorés |
|---|---:|---:|
| Web et Orion Vitest | 940 | 0 |
| aether isolé | 455 | 0 |
| Workspace toutes features | 5 983 | 4 |
| heliosd par défaut | 899 | 0 |
| Python dans FULL | 186 | 1 |

Les 60 cas filtrés de sous-processus sont hors total. Le provisioning
dry-run, les deux campagnes signées, les contrôles de trousseau, le client
headless et les audits ont terminé avec succès. Six avertissements admis
par cargo audit. Les deux contrôles cargo deny sont verts.

Cette passe a démarré après l'intégration du sélecteur au socle et avant
la dernière révision de la projection CI. Elle incluait alors 20 tests du
plan. Les 22 tests finaux sont passés séparément. La découverte Python
finale a recensé 278 cas, dont 2 ignorés, et les 72 tests de scripts/local-tests
ont réussi. La référence verte mesure le coût de la commande exhaustive
conservée. Aucun rapport d'accélération avant/après à machine et révision
identiques n'est déduit des essais interrompus. Les mesures de boucle
courte portent sur les seuls périmètres indiqués. Ni Windows, ni le matériel,
ni les campagnes spécialisées ne sont validés par cet essai.

### Boucle Rust ciblée

À partir de `63663e7b`, avec les changements documentaires en cours, ajouter
un commentaire en tête de `crates/orion-core/src/speedtest/tests.rs`, lancer
FAST contre HEAD avec Rust 1.100, puis retirer le commentaire. Les deux
Clippy ont pris 28,13 et 19,88 s, la compilation des tests 43,09 s.
Les 1 134 noms de tests réussis apparaissent également dans le journal
FULL, avec deux cas ignorés dans chaque passage d'orion-core. Les binaires
diffèrent sous l'effet de la sélection des packages et de leurs features.

| Indicateur | FULL | FAST orion-core |
|---|---:|---:|
| Temps écoulé | 1 518,74 s | 423,95 s |
| CPU | 2 192,91 s | 241,38 s |
| RSS maximal par processus | 1 606 452 Kio | 1 576 652 Kio |
| Passages Rust réussis, hors sous-processus filtrés | 7 337 | 1 134 |
| Lignes Compiling / Checking | 174 / 53 | 6 / 66 |
| Cache partagé observé | 32,3 → 47,8 Gio | 47,9 → 50,6 Gio |
| Installations npm explicites dans check.sh | 2 | 0 |

Sur ces deux exécutions, la boucle a pris 72 % de temps écoulé et 89 % de
temps CPU en moins. Pic RSS comparable. Environ trois minutes ont précédé
le premier Clippy en présence d'un autre build. Les 66 lignes Checking
montrent que le sous-ensemble peut aussi faire vérifier davantage de
dépendances sous d'autres features. Le cache était plus chaud au second
passage. Ces écarts mesurent deux parcours réels, sans isoler le seul
effet du sélecteur. Aucun verdict n'a été partagé.
