# Règles pour la vérification formelle d’Helios–Orion v5

Appliquer les [règles du dépôt](../AGENTS.md). Utiliser le
[registre](TASK-REGISTRY.yaml) pour les lots, le
[plan](MASTER-PLAN.md) pour l’ordonnancement et les
[critères d’acceptation](ACCEPTANCE-CRITERIA.md) pour la revue.

## Autonomie du coordinateur scientifique

Après l’autorisation initiale unique `GOV-APPROVAL`, Fable orchestre toute
la campagne jusqu’à la remise du dossier `IND-04`. Les points de contrôle
intermédiaires relèvent de Fable et de la revue scientifique indépendante.
Fable traite les demandes de clarification et les arbitrages méthodologiques
dans sa délégation. Le responsable humain décide de l’acceptation finale
du dossier.

- Fable peut créer, subdiviser, réordonner et réaffecter les tâches,
  mobiliser des spécialistes et des relecteurs, choisir les outils,
  modifier la stratégie, ajuster les ressources dans les limites autorisées
  et relancer les vérifications.
- Fable arbitre la méthode et les interprétations de travail. Il peut
  explorer plusieurs interprétations et introduire des hypothèses
  identifiées et justifiées. Chaque décision est motivée, versionnée,
  reliée à ses sources et soumise à la revue appropriée. Toute
  divergence avec les sources normatives ou le Rust reste visible. Les
  sources normatives ne sont pas modifiées pour obtenir une preuve.
- Une ambiguïté, un résultat négatif, un désaccord ou une dépendance
  indisponible limite les seuls résultats qui en dépendent. Isoler le
  périmètre concerné, chercher des alternatives, produire un résultat
  conditionnel ou ouvert si nécessaire, et poursuivre les travaux
  indépendants avec les interfaces déjà instruites.
- La campagne se termine lorsque les obligations sont instruites et
  revues, lorsque les travaux encore réalisables sont épuisés ou
  lorsqu’une limite autorisée empêche la poursuite. Présenter au
  responsable humain les limites, contre-exemples et arbitrages résiduels.

## Branche de la campagne

Tout le travail de la campagne vit sur la branche dédiée
`docs/verification-formelle-v5`. Aucun livrable de la campagne ne va sur
`main`. Seules les corrections (`DEC-19`) partent de `main` sur une branche
`fix/formal-<lot>`, que le responsable fusionne ; aucune pull request.

- Chaque agent d’écriture part de la tête de la branche dédiée, sur une
  branche `formal-v5/<lot>` dans un worktree isolé.
- Fable intègre les contributions revues dans la branche dédiée, puis
  supprime les branches `formal-v5/<lot>` intégrées.
- Depuis `DEC-19`, la campagne corrige elle-même chaque écart, contrat ou
  code, selon [`corrections/METHODE.md`](governance/corrections/METHODE.md)
  (voir *Corrections*, en fin de fichier).

## Batches

La campagne s’exécute par batches définis dans [BATCHES.yaml](BATCHES.yaml).
Un batch tient dans une fenêtre d’usage Claude de 5 heures, sous-agents
compris.

- **Une session, un batch.** Prendre le premier batch `planned` ou `partial`
  dont tous les batches `after` sont `done`. Ne pas en commencer un second
  dans la même session.
- **Environnement.** Depuis `DEC-20`, sur l’hôte WSL2 (outils de
  `tools-pin/install-host.sh`, §11 de TOOLS-PIN) ; les *Particularités* du
  [conteneur](../.devcontainer/formal-v5/README.md) valent hors chemins et mémoire.
  Transmettre aux sous-agents les règles qui concernent leur lot.
- **Lectures bornées.** Lire d’abord
  [`checkpoints/ETAT.md`](governance/checkpoints/ETAT.md), état courant et
  consignes en vigueur, tenu à jour à chaque clôture. Lire le dernier point de reprise sous
  `formal/governance/checkpoints/`, puis seulement les `reads` du batch.
  Dès qu’ils existent, passer par l’index des clauses d’`AUD-01` et la carte
  du code d’`AUD-08` au lieu des sources complètes.
- **Agents.** Lancer au plus les agents listés pour le batch, deux au plus en
  parallèle, Sonnet par défaut. Opus seulement là où le batch l’indique et si
  le compte le permet. Le relecteur est un sous-agent distinct : il reçoit le
  diff du batch et les critères d’acceptation, pas le raisonnement du
  producteur. Il reçoit aussi les fichiers complets du modèle, la
  configuration, la sortie brute des outils et les hypothèses importées.
  Les rôles « Opus … » du registre désignent des responsabilités,
  pas un modèle imposé. L’affectation réelle est notée au point de reprise.
- **Conditions de revue.** Lire les lignes du batch dans le tableau
  *Conditions par batch* de
  [l’arbitrage B01](governance/gov-review/ARBITRAGE-B01.md).
- **Statuts.** Batch : `planned`, `in_progress`, `partial`, `done`. La session
  pose et commite `in_progress` au début ; un batch trouvé `in_progress` au
  démarrage se reprend comme `partial`. `done` clôt le batch même si des
  verdicts sont ouverts. Après deux sessions `partial` sans livrable nouveau,
  remettre les tâches restantes avec un verdict ouvert et leur limite, puis
  clore. Tâche : `planned`, `in_progress`, `delivered` (remise, revue en
  attente), `accepted` (revue et intégrée), `blocked` (motif au point de
  reprise). Le statut d’une tâche ne dit rien de son verdict scientifique.
- **Charge.** Les exécutions détachées comptent parmi les deux exécutions
  lourdes. Une seule exécution lourde pendant un build Cargo. Fixer le nombre
  de fils explicitement : `nproc` rend la VM, pas le quota du conteneur.
- **Exécutions longues.** Limiter une exécution d’outil à 30 minutes
  dans la session. Au-delà, la lancer en détaché sous le plafond mémoire
  d’[APPROVAL.md](governance/gov-approval/APPROVAL.md), consigner la commande
  et le journal dans le point de reprise et récolter le résultat au batch
  suivant du même domaine. Si une tâche du batch consomme ce résultat, le
  batch reste `partial` et la session suivante le récolte.
- **Clôture.** Après le dernier livrable, ou dès que la session signale
  l’approche de la limite d’usage, mettre à jour les statuts du registre et
  du batch, écrire `formal/governance/checkpoints/<batch>.md`, commiter et
  pousser. Un batch inachevé passe `partial` avec la suite exacte. Si le
  push échoue, ne tenter qu’une fois, garder le commit local et écrire
  « push en attente » avec l’erreur dans le point de reprise.
- **Découpage.** Un batch qui ne tient pas dans une fenêtre est scindé
  (`B07a`, `B07b`) dans `BATCHES.yaml`, avec ses dépendances recalculées.

## Exécution et revue

- Attribuer chaque lot à un propriétaire et à un relecteur distinct.
  Utiliser la branche et le worktree prévus ci-dessus par agent d’écriture.
  Protéger le périmètre du lot et désigner un intégrateur pour les
  noyaux partagés de modèles.
- Relier la clause normative, l’obligation, les scénarios, les hypothèses,
  les contrats, le modèle et la correspondance Rust. Toute restriction
  ou modification de portée doit être visible. Une hypothèse ne peut
  pas imposer le résultat recherché.
- Vérifier la non-vacuité et employer les mutations uniquement sur les
  modèles de vérification. Garder les résultats négatifs et les
  résultats ouverts. Une recherche interrompue reste ouverte. Une
  correspondance de trace n’établit pas à elle seule la conformité du Rust.
- Conserver dans Git des points de reprise réguliers. Indiquer les
  versions, décisions, paramètres, résultats partiels, lots affectés et
  prochaines opérations reproductibles. Garder les secrets et artefacts
  volumineux hors Git.

## Corrections

Règle du responsable (`DEC-18`, `DEC-19`, 2026-12-05) : chaque écart relevé
se résout. **Si le contrat est mal formulé, on corrige le contrat ; sinon on
corrige le code.** Aucun écart ne reste un simple constat. Méthode complète :
[`corrections/METHODE.md`](governance/corrections/METHODE.md).

- **Lire au démarrage**, juste après `ETAT.md` :
  [`CORRECTIONS.md`](governance/CORRECTIONS.md) (corrections déjà fusionnées
  et entrées qu’elles touchent) et le registre
  [`corrections/fixes.yaml`](governance/corrections/fixes.yaml) (une fiche
  par écart, avec son état).
- **Écart corrigé** (`fusionne` dans le registre) : la carte du code
  d’`AUD-08` et les variantes « implémentation » (`AUD-GATE` R-G5) qui le
  portent décrivent un code qui n’existe plus. Les réexaminer avant de les
  modéliser (`DEC-16`, « À réexaminer »).
- **Trois rôles séparés** : Fable classe (fiche), un implémenteur corrige
  (Haiku pour le code, Sonnet pour le contrat), un relecteur Sonnet distinct
  valide le classement **avant** la correction, puis la correction.
- **Règle de classement** : `contrat` si le texte se contredit, est périmé,
  exige l’inobservable ou est ambigu et l’ADR tranche ; `code` si le contrat
  est clair et le code s’en écarte ; **`escalade`** au responsable si la
  correction affaiblit une garantie, touche un invariant de l’ADR-005 ou de
  l’`AGENTS.md` racine, change le format sur le fil ou la compatibilité. Une
  correction de contrat n’affaiblit jamais une propriété sans le responsable.
  Une décision du responsable (`decided_by: responsable`) ne se rediscute pas.
- **Branche** `fix/formal-<lot>` partie de **`main`**, jamais de la branche
  dédiée. Code : test qui reproduit l’écart d’abord, puis correctif, `fmt`,
  `clippy -D warnings`, régression complète ; règles de l’`AGENTS.md` racine
  (anglais dans le code, pas de `TODO`, aucune version modifiée à la main).
- **La campagne ne fusionne jamais vers `main`.** Elle remet la branche et
  inscrit la fusion dans « Actions en attente côté responsable » d’`ETAT.md`.
  Le responsable fusionne par `python3 scripts/version.py merge <branche>`.
- **Au retour** (session suivant la fusion) : fusionner `main` dans la
  branche dédiée (**fusion, jamais rebase**), passer les fiches en
  `fusionne`, compléter `CORRECTIONS.md` (§2 et §4 ;
  `check_corrections.py --impacts D-xx`), réexaminer les entrées touchées ou
  nommer le batch qui le fera.
- **Écart découvert plus tard** (contre-exemple, revue, mesure) : une fiche
  `a_classer` dans le registre, puis un batch `FIX` créé par Fable.
- Chaque point de reprise cite les corrections qui touchent les entrées du
  batch. `check_corrections.py` passe avec les autres validateurs avant
  chaque commit de la branche dédiée.
- **Relecture hebdomadaire** (`DEC-20`) : à chaque clôture de batch et à
  chaque remise de branche `fix/formal-*`, ajouter une ligne à la file de
  [gov-review/RELECTURE-HEBDO.md](governance/gov-review/RELECTURE-HEBDO.md)
  dans le même commit que le point de reprise. Fable la traite une fois par
  semaine ; les sessions de l’hôte ne l’attendent pas.
- **Isolement de la campagne** (`DEC-21`) : rien ne fusionne vers `main` tant
  que la campagne n’est pas finie, corrections de code et de contrat
  comprises. Les branches `fix/formal-<lot>` partent de la branche dédiée et
  y reviennent par une fusion faite par la session hôte, sans
  `scripts/version.py` ni changement de version ; cela remplace, pour la
  remise et le retour, les deux règles « La campagne ne fusionne jamais vers
  `main` » et « Au retour » ci-dessus. `main` continue d’être fusionnée dans la
  branche dédiée.
