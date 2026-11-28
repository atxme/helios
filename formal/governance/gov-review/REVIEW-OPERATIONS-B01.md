# Revue opérationnelle indépendante, écarts du batch B01

Révision examinée `4c442fa72ee5df3c5c57586ca093b07afbf75a8e` (tête de
`docs/verification-formelle-v5`). Révision de la revue précédente
`922c782be2c5d9f13355b69a43339ef7818e00ed`. Rapport de référence :
`REVIEW-OPERATIONS.md`. Relecteur opérationnel B, travail seul, sans lecture
de l’autre rapport ni de la consolidation. Revue des écarts
(`git diff 922c782b..4c442fa7 -- formal/ .devcontainer/`), en lecture seule,
dans le conteneur de la campagne (WSL2). Aucun outil de preuve ni build lancé.

## Suivi des constats antérieurs

| Constat antérieur | État | Preuve |
| --- | --- | --- |
| P0 admission de `GOV-REVIEW` bloquée par `GOV-PLAN` `proposed` | Traité pour l’admission, ouvert pour le calcul d’exécutabilité | `GOV-PLAN` et `GOV-APPROVAL` passent `accepted` (`TASK-REGISTRY.yaml:119,137`), `GOV-REVIEW` dépend de `GOV-APPROVAL` (`:124`). Seules deux valeurs de statut sont employées ; aucun texte ne définit les statuts de tâche ni leurs transitions (voir P1-3). |
| P0 budgets CPU, mémoire, durée, disque, cibles, budget Cargo | Partiel | Tableau `APPROVAL.md:37-46` (24 Gio, 16 cœurs, 8 Gio par exécution, 2 lourdes, 8 fils, 4 h, `CARGO_BUILD_JOBS=2`). Pas de plafond disque pour artefacts et worktrees. Cibles : tranchées (aucune, `APPROVAL.md:61`). Incohérences restantes : P1-4, P1-6. |
| P0 `PROP-SCHEMA` avant les premières remises | Ouvert | `DEC-05` reformulée (`DECISIONS.md:13`) mais `PROP-SCHEMA` reste en B14 (`BATCHES.yaml:176-193`), après B02 à B13 (voir P1-1). |
| P0 périmètre `formal/` de `GOV-PLAN`, indépendance non contrôlée | Traité pour le périmètre, ouvert pour l’indépendance | `GOV-PLAN.write_scope` est une liste de 12 fichiers (`:106-118`), un seul chevauchement (`APPROVAL.md` avec le dossier de `GOV-APPROVAL`). Branche et worktree par lot : `formal/AGENTS.md:44-45`. Distinction producteur/relecteur toujours non vérifiée mécaniquement. |
| P1 reprise, tentatives, empreintes, péremption | Partiel | Points de reprise décrits (`CLAUDE-PROMPT.md:194-198`, `MASTER-PLAN.md` « Continuité »). Péremption affirmée (`CLAUDE-PROMPT.md:169-171`) sans mécanisme ni empreinte d’entrée (`IND-02`, B55). |
| P1 intégrateur de noyau Tamarin et TLA+ | Traité | `BATCHES.yaml` B19 et B29 (« Désigner l’intégrateur »), `AGENTS.md:90-91`. |
| P1 `ETAT-03`, garantie versionnée d’`IFC-04` | Traité | `CMP-05` ajoutée (`TASK-REGISTRY.yaml:943`), B30 lit `IFC-04`, B53 consomme `TLA-04`, `TIM-06`, `EXP-03`, `EXP-04`, `RUST-08`. |
| P2 suivi généré après stabilisation des formats | Ouvert | `IND-01` en B14 (`:176-193`), `IND-02` en B55. Distinction prêt / revu / périmé non définie. |

## P0 · Exécution autonome

**P0-1 Clôture impossible : le push échoue dans ce conteneur.** `formal/AGENTS.md:80-83`
et `CLAUDE-PROMPT.md:24,194` exigent « commiter et pousser » à chaque batch.
`git push --dry-run origin HEAD:refs/heads/formal-v5/gov-review-b` rend
`Host key verification failed. fatal: Could not read from remote repository.`
(remote SSH `git@github.com:atxme/helios.git`, `SSH_AUTH_SOCK` vide, pas de
`~/.ssh`, pas de `gh`). Le README (`:52-55`) suppose un agent SSH transmis par
VS Code. Cas de blocage : chaque session finit avec un point de reprise non
poussé, et un agent peut s’acharner sur le push. Correction : ajouter à
`verify-tools` ou à B02 un test `git ls-remote origin` et `git push --dry-run`
bloquant avant B03 ; définir un mode dégradé (commit local, ligne « push en
attente » dans le point de reprise, pas de nouvelle tentative au-delà d’une).
Je n’ai pas pu vérifier la configuration de la machine de lancement réelle.

**P0-2 Aucun statut de reprise après arrêt brutal ni batch bloqué.** Statuts de
batch : `planned`, `in_progress`, `partial`, `done` (`BATCHES.yaml:5`).
La règle de sélection (`AGENTS.md:58-59`) ne prend que `planned` ou `partial`.
Rien ne dit qui pose `in_progress` ni quand. Une session coupée par la limite
d’usage après `in_progress` laisse un batch jamais repris, et tous ses
descendants (strictement `after: done`) sont bloqués. Inversement, un batch
`partial` de tête (B02, B27) est repris indéfiniment : ni `blocked`, ni
`open`, ni plafond de tentatives, alors que `AGENTS.md:27-31` demande de
poursuivre les travaux indépendants. Correction : définir les statuts de batch
et de tâche avec transitions (`in_progress` posé et commité au début, repris
comme `partial` s’il date de plus d’une fenêtre) ; ajouter `blocked` ou
`done_open` et une règle « après deux `partial` consécutifs, passer au batch
suivant dont les `after` sont satisfaits ou `done_open` ».

## P1 · Cohérence et dimensionnement

1. **Schéma et validateur tardifs (B14).** B02 à B13 remettent des livrables
   sans `PROP-SCHEMA`/`IND-01` (B14), et aucun validateur n’existe avant B14
   alors que chaque clôture édite à la main `TASK-REGISTRY.yaml` et
   `BATCHES.yaml`. Une erreur YAML casse la sélection suivante.
   `CLAUDE-PROMPT.md:83` confie à B02 la validation du YAML et du graphe,
   mais `BATCHES.yaml:22-32` ne la liste pas. Correction : mettre dans B02 le
   validateur minimal du contrôle 2.a/2.b (graphe, `after`↔`depends_on`) sous
   `formal/governance/tools-pin/`, exécuté à chaque clôture. Format minimal
   pour B02 à B13 (voir 2.e).
2. **Exécution détachée sans batch de récolte.** `AGENTS.md:75-79` récolte
   « au batch suivant du même domaine ». B28 (Tamarin), B35 (TLA+), B39 (temps)
   sont les derniers batches de leur domaine et incluent la revue qui consomme
   le résultat (`BATCHES.yaml:364-377` pour B27 détaché, `:491` pour B35). Rien
   à récolter après eux. Correction : prévoir un batch de récolte nommé, ou
   interdire le détaché dans le dernier batch d’un domaine et réserver la
   fenêtre.
3. **Statuts de tâche indéfinis.** `status` n’est défini que pour les batches ;
   les tâches n’ont que `planned` (défaut) et `accepted`. `AGENTS.md:80-83`
   dit « mettre à jour les statuts du registre » sans valeurs. Correction :
   énumérer (`planned`, `in_progress`, `delivered`, `accepted`, `blocked`) et
   distinguer statut opérationnel et verdict scientifique (déjà posé par
   `TASK-REGISTRY.yaml:15-17`).
4. **Plafond d’agents contradictoire.** `APPROVAL.md:72` « 6 au plus, dont 2
   exécutions lourdes » ; `AGENTS.md:69-70` et `DECISIONS.md` DEC-10 « deux au
   plus en parallèle ». `CLAUDE-PROMPT.md:44-45` dit que les plafonds
   autorisés « font foi », ce qui rend 6 lisible comme permis. Correction :
   préciser que 6 est le plafond autorisé et 2 la consigne de batch.
5. **Livrables du registre incompatibles avec « aucune cible ».** `EXP-01`,
   `EXP-03`, `EXP-06`, `EXP-11`, `EXP-12`, `CMP-05` exigent « Trace… »,
   « Mesures… », « traces sur cible » (`TASK-REGISTRY.yaml:1112,1132,1164,
   1216,1226,943`) alors que `APPROVAL.md:61-66` limite à protocoles et
   limites. Un producteur peut être tenté de simuler une mesure ; un relecteur
   ne peut pas déclarer le lot livré. Correction : réécrire les livrables en
   « protocole + analyse des sources + verdict ouvert avec mesure requise » ou
   ajouter un champ `target: none_available`.
6. **Mémoire effective sous 24 Gio.** Deux exécutions lourdes à 8 Gio chacune
   plafonnent le tas JVM (`-Xmx`) ou le tas GHC (`-M8G`), pas la RSS totale :
   Maude, mémoire hors tas JVM, sessions Claude et builds viennent s’ajouter,
   et une exécution détachée d’un batch précédent peut compter comme
   troisième. Un dépassement du cgroup tue un processus arbitraire, dont
   possiblement la session. Fils : 2 × 8 = 16 cœurs, soit tout le quota, sans
   marge pour `CARGO_BUILD_JOBS=2`. Non mesuré sous charge. Correction :
   compteur d’exécutions lourdes (fichier verrou dans `$HELIOS_FORMAL_ARTIFACTS`)
   et marge documentée (par ex. 2 lourdes à 7 Gio ou 1 lourde pendant un build).
7. **Règle racine « Keep the main checkout on `main` ».** `AGENTS.md:75` (dépôt)
   contre `/workspaces/helios`, checkout du conteneur sur
   `docs/verification-formelle-v5` (vérifié). La branche dédiée ne peut être
   extraite dans un second worktree : Fable intègre dans ce checkout, ce qui
   est une modification de tâche faite dans le checkout principal. `formal/AGENTS.md:37-50`
   ne mentionne pas l’exception. Correction : l’écrire dans `APPROVAL.md`
   (décision du responsable humain) ou intégrer depuis un worktree dédié via
   `git merge` + fast-forward.
8. **Rôles et modèles.** Le registre dit « Deux Opus indépendants »
   (`TASK-REGISTRY.yaml:128`) et `BATCHES.yaml:18` « Sonnet » ; atténué par
   `AGENTS.md:73-74` (rôles = responsabilités). B02, B10, B50, B55, B56 n’ont
   qu’un agent : la règle « relecteur distinct par batch » (DEC-10) ne tient
   que si le coordinateur produit et un sous-agent relit, à écrire. B52 et B53
   ne prévoient Opus que « si le compte le permet » : aucune règle ne dit
   quel verdict est alors délivré.

## P2

- Même branche pour deux batches d’un lot : `formal-v5/aud-01` (B03, B04) et
  `formal-v5/aud-08` (B07, B08) ; collision si la branche n’est pas supprimée,
  et chemins `gov-review-a`/`-b` hors du schéma `<lot>`. Fixer le nommage.
- Le dossier `formal/governance/checkpoints/` n’existe pas : le premier batch
  le crée et aucun gabarit n’est fourni. Ajouter un gabarit (voir 2.e).
- `nproc` renvoie 20 alors que le quota est de 16 cœurs : les outils qui
  dimensionnent sur `nproc` sont étranglés. Fixer `-N`, `CARGO_BUILD_JOBS` et
  fils explicitement.
- `APPROVAL.md:27-28` annonce 20 cœurs, 30 Go : c’est la VM, pas le conteneur ;
  ne pas confondre `free -g` (30) avec `memory.max` (24).
- Pas de plafond disque pour `$HELIOS_FORMAL_ARTIFACTS` ni les worktrees.
- Prompt et registre : `CLAUDE-PROMPT.md:73-83` mentionne B02 « accès aux
  cibles » alors qu’aucune cible n’existe.

## Contrôles reproductibles

Scripts : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/review-b/reg.py`
et `bat.py` (jetables, exécutés depuis la racine du worktree avec
`python3 …`, PyYAML 6.0.1). Cœur du contrôle 2.b :

```python
R=yaml.safe_load(open('formal/TASK-REGISTRY.yaml')); B=yaml.safe_load(open('formal/BATCHES.yaml'))
dep={t['id']:t['depends_on'] for t in R['tasks']}; done=set(B['done_before_batches'])
onb=defaultdict(list)
for b in B['batches']:
    for t in b['tasks']: onb[t].append(b['id'])
g={b['id']:set(b['after']) for b in B['batches']}
def A(x): return set().union(*[{p}|A(p) for p in g[x]]) if g[x] else set()
viol=[(b['id'],t,d) for b in B['batches'] for t in b['tasks'] for d in dep[t]
      if d not in done and onb[d][-1] not in A(b['id'])|{b['id']}]
```

- **2.a Registre.** Sortie clé : `tasks 111 dups []`, phases de type `str`
  uniquement (clés et tâches), `missing deps []`, `order ok 111` (pas de cycle),
  `no write_scope []`. `owner` explicite sur 8 tâches, `reviewer` sur 6,
  `status` sur 2 ; les autres héritent de la phase (`phases` toutes pourvues
  en `owner` et `reviewer`) et de `defaults.status: planned`. Clôture
  transitive d’`IND-04` : 111 tâches, aucune hors clôture. Chevauchements de
  `write_scope` (égalité ou préfixe de dossier) : 1, `gov-approval/APPROVAL.md`
  contre `gov-approval/` (`GOV-PLAN`/`GOV-APPROVAL`, les deux `accepted`).
  Les quelque 100 autres tâches ont des périmètres disjoints.
- **2.b Batches.** 56 batches, tous `planned`, sans doublon. Aucune tâche
  inconnue, aucune tâche du registre hors batch (hors `GOV-APPROVAL`,
  `GOV-PLAN`). Tâches sur deux batches : `AUD-01` (B03, B04), `AUD-08` (B07,
  B08). `after` acyclique. **Violations `after`↔`depends_on` : 0** en prenant,
  pour chaque dépendance D, le batch qui clôt D (dernier de la liste) : tout
  consommateur d’`AUD-01` ou `AUD-08` est en aval de B04 ou B08 (par exemple
  B05 après B04, B09 après B04 et B05, B13 après B08). Aucune dépendance
  ne vise seulement B03 ou B07. Ordre intra-batch compatible. Simulation de la
  règle `AGENTS.md:58-59` sur les 56 batches : ordre B01, B02, …, B56, sans
  blocage, aucun batch non atteint ; aucune violation de dépendance au niveau
  tâche dans cet ordre. Le plan est exécutable *si aucun batch n’échoue*
  (P0-2).
- **2.c Cohérence entre documents.** Agents : 6 (`APPROVAL.md:72`) contre 2
  (`AGENTS.md:69`, DEC-10) : P1-4. Modèles : Opus du registre contre Sonnet des
  batches, expliqué par `AGENTS.md:73-74` : P1-8. Durées : 30 min en session
  (`AGENTS.md:75`, README `:88`) et 4 h notée avec réévaluation à 1 h
  (`APPROVAL.md:43`) sont compatibles (détaché au-delà de 30 min), sauf P1-2.
  Mémoire : 8 Gio par exécution, 24 Gio conteneur partout (`APPROVAL.md:34,40`,
  README `:63`, `devcontainer.json`). Worktrees : `/workspaces/helios-worktrees/<lot>`
  (README `:48-51`), cohérent avec `formal/AGENTS.md:44-45`. Checkpoints :
  `formal/governance/checkpoints/` partout (`AGENTS.md:65,81`, prompt, plan,
  `coordination_scope` `TASK-REGISTRY.yaml:40`) ; absent du dépôt (P2).
  `GOV-REVIEW.write_scope: formal/governance/gov-review/` (`:127`) couvre mon
  livrable. Statuts : voir P0-2 et P1-3. `CLAUDE-PROMPT.md`, `formal/AGENTS.md`
  et `BATCHES.yaml` s’accordent sur « une session, un batch » et sur la règle de
  sélection.
- **2.d Conteneur** (lectures `/sys/fs/cgroup`) : `memory.max=25769803776`
  (24 Gio), `memory.swap.max=1073741824` (1 Gio, cohérent avec
  `--memory-swap=25g`), `cpu.max=1600000 100000` (16 cœurs), `pids.max=37595`,
  `nproc=20`, `free -g` : 30 total, 22 libres, swap 8 (vue de la VM). Limites
  effectives conformes aux annonces ; `nproc` et `free` ne les reflètent pas.
  `HELIOS_FORMAL_ARTIFACTS=/home/vscode/.cache/helios-formal`, répertoire
  présent, `vscode:vscode`, `755`, vide. `/workspaces/helios-worktrees` et
  `~/.cache/helios-target` présents, `vscode:vscode`, `755`. Disque :
  `/dev/sdd`, 806 Go libres (annonce : 813). `git remote -v` :
  `origin git@github.com:atxme/helios.git`. Push à blanc : échec,
  `Host key verification failed.` (P0-1). HTTPS sortant fonctionnel
  (`curl` : 200 vers `eprint.iacr.org` et `github.com`), donc `CMP-01` (B50)
  n’est pas bloqué par le réseau ici ; non vérifié sur la machine de lancement.
  Conflit avec la règle racine « main checkout » : P1-7.
- **2.e Formats machine.** Existe aujourd’hui : registre et batches YAML
  chargeables, `verify-tools` (versions et fumée Tamarin), critères en prose
  (`ACCEPTANCE-CRITERIA.md`). N’existe pas : schéma de résultats
  (`PROP-SCHEMA`, B14), validateur du registre et des batches (B14), import et
  suivi (`IND-01`, B14), empreintes d’entrée et propagation de péremption
  (`IND-02`, B55). Aucun script de validation sous `formal/`. Pour B02 à B13,
  format minimal importable proposé : un en-tête YAML dans chaque livrable
  (`task`, `batch`, `repo_sha`, `inputs: [{path, git_blob_or_sha256}]`,
  `tool: {name, version}`, `command`, `bounds`, `verdict`
  ∈ {établie sous hypothèses, contredite dans le modèle, ouverte}, `limits`,
  `reviewer`, `artifacts: [{path, sha256}]`), plus le même contenu dans le
  point de reprise. Les ancres de lignes de l’index `AUD-01` (B03, B04) doivent
  citer le SHA de la source (`baseline_revision`), sinon elles se périment sans
  signal.
- **2.f Dimensionnement et blocages.** Non mesurable sans exécution ; jugement
  sur pièces. B27 : équivalence Tamarin « souvent longues », mono-tâche, bien
  détaché (`BATCHES.yaml:364`) mais sans récolte (P1-2). B35 : configurations
  intégrées TLA+ et revue dans la même fenêtre. B41 : premier build Kani
  « plus de dix minutes » (README `:138-139`) avec `CARGO_BUILD_JOBS=2`, plus
  les harnais de `RUST-01` et `RUST-02`, dans la limite de 30 min ; risque de
  `partial` au premier passage. B28 et B54 : reproduction des résultats
  critiques de B19 à B27 et B41 à B49 sous 2 exécutions lourdes. B14 : trois
  livrables (jalon, schéma, suivi) sur le chemin critique. B37, B48 et B49 :
  quatre tâches chacun. UPPAAL absent : non bloquant (`TIM-00` choisit
  TLA+ ou TChecker, `APPROVAL.md:54-57`). Cibles absentes : `EXP-*`, `CMP-03`,
  `CMP-05` ne peuvent livrer que des protocoles (P1-5).

## Classement des blocages d’une session autonome

1. Arrêt sûr : push impossible (P0-1) ; batch `in_progress` orphelin ou
   `partial` répété (P0-2) ; YAML cassé par une édition manuelle (P1-1).
2. Arrêt probable : dépassement cgroup (P1-6) ; limite d’usage atteinte avant
   la clôture ; première compilation Kani dépassant 30 min (B41) ; refus du
   budget Cargo de 65 Gio (cache vidé par autorisation `APPROVAL.md:45`, donc
   non bloquant, mais à consigner).
3. Blocage logique : livrable exigeant une cible (P1-5) ; détaché sans récolte
   (P1-2) ; Opus indisponible sur B52 et B53 (P1-8).
4. Dérive : agents au-delà de 2 (P1-4), règle `main` (P1-7), statuts libres
   (P1-3).

## Avis et limites

Le graphe est cohérent : 0 violation `after`↔`depends_on`, ordre simulé
exécutable, registre strictement valide. Avis : lancer B02 seulement après
correction de P0-1 et de P0-2 ; P1-1 et P1-2 avant B14 ; P1-5 avant B46. Cette
revue ne couvre ni la validité scientifique des dépendances, ni la
disponibilité réelle des outils (inventaire laissé à `TOOLS-PIN`), ni la
durée réelle des exécutions, ni la configuration de la machine de lancement
(le push, le réseau et les limites ont été mesurés dans ce conteneur
seulement), ni le `Dockerfile` en dehors de la lecture de `verify-tools`.

## Lecture croisée du rapport scientifique (après remise)

Lu : `REVIEW-SCIENTIFIC-B01.md` au commit 74e04c94. Mon avis ci-dessus reste inchangé.

1. **Nuances d’exécutabilité.**
   - N5 (relecteur recevant le modèle complet) contredit `AGENTS.md:69-74` (« diff du batch »). Coût : le contexte d’un relecteur grossit, surtout en B28 et B54 où il reproduit B19 à B27 et B41 à B49 ; réaliste pour B52 et B53 (un lot chacun), à prévoir en scindant B28 et B54 (`B28a/b`, règle `AGENTS.md:84-85`). Le critère « Opus si le compte le permet » n’est pas mesurable ici ; la règle « revue spécialisée absente = lot ouvert » est applicable sans coût.
   - N8 (TAM-04 à TAM-12 dépendent du pilote) : correction cheap, aucun batch de plus. Seuls B23 (TAM-01), B24 (TAM-06/08) et B26 (TAM-09/10) n’ont pas B21 parmi leurs ancêtres ; B22, B25 et B27 l’ont déjà. Ajouter B21 à ces trois `after` laisse l’ordre de liste valide. Effet de bord : un B21 `partial` bloque alors toute la chaîne Tamarin, ce qui aggrave P0-2 tant que `blocked`/`done_open` manque.
   - N4 (second relecteur pour lever une objection) : B28 et B54 ont déjà deux relecteurs ; B35, B39, B52, B53 en ont un. Un troisième agent dépasse la consigne de 2 en parallèle (P1-4) ; il faut le séquencer dans la fenêtre ou ouvrir un batch de levée d’objection par domaine, soit jusqu’à 4 batches de plus.
   - N6 et N10 (champ « garanties importées », colonne mutation → lot) : propres, mais ils alourdissent B14, déjà à trois livrables ; je propose de scinder B14 (`B14a` jalon, `B14b` schéma et validateur).
2. **Renforcements.** N6 et la ligne « suivi/périmé » de mon P1-1 convergent : schéma, import et empreintes viennent trop tard (B14, B55). N11 (EXP livrent des protocoles, à étiqueter « protocole ») confirme mon P1-5. N12 recoupe mon P1-8 (rôles, affectation réelle à consigner). N1 (verdict `conditionnelle` inexistant) appuie P0-2 sur les statuts indéfinis.
3. **Points à trancher par le coordinateur.**
   - A écrit que l’accès aux sources des backends (B46) est « non vérifié, hors ligne ? » : mesuré ici, HTTPS sortant répond 200 (`eprint.iacr.org`, `github.com`). Le push reste, lui, bloquant (P0-1).
   - A recommande de suspendre l’annonce de verdicts « établi » ou « conditionnel » sur ETAT-03 ; je recommande de ne pas suspendre les batches, seulement la clôture de B53, ce qui est cohérent avec « poursuivre sous conditions ».
   - Ordre des corrections avant B14 : A place N1, N2, N6, N7 dans le schéma de B14 ; je place d’abord un format minimal en B02 (P1-1). Les deux sont compatibles si le minimal est un en-tête de B02 que B14 étend, à décider.
   - Verdict `conditionnelle` : N1 propose de le mapper vers « établie sous hypothèses H_b » ; `CLAUDE-PROMPT.md:181` et `APPROVAL.md:61-65` doivent alors être alignés, sinon mon statut `delivered` et le verdict scientifique se contredisent.
4. **Avis final.** Inchangé dans le fond : lancer B02 après P0-1 et P0-2. J’ajoute que N8 et le séquencement de N4 doivent être décidés avant B19, car ils modifient `after` et le nombre de batches.
