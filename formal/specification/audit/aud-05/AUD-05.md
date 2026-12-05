---
task: AUD-05
batch: B09
repo_sha: f3260fa21a3f2dd9af59a6b76a0cd75c97a32fe9   # tête de la branche docs/verification-formelle-v5 ; sources normatives lues à fced071d8946c6a9c04ce050b06a9d36b11aafc3 (docs/ identique aux deux révisions)
inputs:
  - path: AGENTS.md   # lu
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328
  - path: formal/AGENTS.md   # lu
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md   # lu
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md   # lu en entier
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/checkpoints/ETAT.md   # lu en entier
    git_blob_or_sha256: 9270ad24e3a73d78bd38746e25d300efe25ad26a
  - path: formal/governance/OPEN-QUESTIONS.md   # lu
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf
  - path: formal/governance/DECISIONS.md   # lu
    git_blob_or_sha256: d868d6ec1fa65be263d2b5721d3f7e5a6f41f7e7
  - path: formal/governance/gov-review/ARBITRAGE-B01.md   # lu
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01
  - path: formal/TASK-REGISTRY.yaml   # lu par script (identifiants de lots, baseline)
    git_blob_or_sha256: d250e4075e28bac6bcf19a3e8ea9569fb86a08ea
  - path: formal/specification/audit/aud-01/README.md   # §0, §1, §4 (32 points) lus
    git_blob_or_sha256: 005867d9eef00f448f9930106291fb420f7d7bec
  - path: formal/specification/audit/aud-01/README-11-15.md   # §4 (38 points) lu
    git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d
  - path: formal/specification/audit/aud-01/README-16-22.md   # §4 (68 points) lu
    git_blob_or_sha256: a101c852117d8b979a7ee60fe3f9ac040009552d
  - path: formal/specification/audit/aud-01/clauses-00.yaml   # interrogé par identifiant de clause (script), non relu en entier
    git_blob_or_sha256: 73b26661bf8297c678d7857e30501ccb662ad108
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml   # interrogé par identifiant de clause (script), non relu en entier
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml   # interrogé par identifiant de clause (script), non relu en entier
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml   # interrogé par identifiant de clause (script), non relu en entier
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744
  - path: formal/specification/audit/aud-01/REVIEW-B03.md   # recherche ciblée (ambiguïtés, avis final), non relu en entier
    git_blob_or_sha256: dee3482d0d18250c40ba4b670b1fc80d73789275
  - path: formal/specification/audit/aud-01/REVIEW-B04a.md   # recherche ciblée (ambiguïtés, avis final), non relu en entier
    git_blob_or_sha256: 7d524e9ea981068c0b4f4600cb7042f09f3503f9
  - path: formal/specification/audit/aud-01/REVIEW-B04b.md   # recherche ciblée (ambiguïtés, avis final), non relu en entier
    git_blob_or_sha256: 5378399e19942cdc34955a731dab0144d326beca
  - path: formal/specification/audit/aud-01/check_index.py   # lu en entier (modèle du contrôle de citations)
    git_blob_or_sha256: 80af4bb3a4a23beaef4a6d82522f39c09b4bec76
  - path: formal/specification/audit/aud-02/AUD-02.md   # §1, §2, §4, §9 lus ; decisions.yaml non relu
    git_blob_or_sha256: 96b05e8a51a131ae4f8fecc8ea9203f24f202dde
  - path: formal/specification/audit/aud-03/AUD-03.md   # §4 et §5 (verdicts, écarts K-01 à K-19, L-01 à L-06) lus ; check_coverage.py lu pour la forme
    git_blob_or_sha256: d5ad4a290bc19fb7d9698d85a8b9f5a92e7b6f05
  - path: formal/specification/audit/aud-03/check_coverage.py   # lu (modèle de forme)
    git_blob_or_sha256: 4af0b1733c8085c0e9c42619be7fdd853ac93638
  - path: formal/specification/audit/aud-07/AUD-07.md   # §4, §6, §7, §8 lus
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d
  - path: formal/specification/audit/aud-07/anchors.yaml   # interrogé par identifiant d'ancre (script)
    git_blob_or_sha256: cfbd3798f24ab2835f220285c4c985cfbf1cd42b
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md   # liste des écarts D-01 à D-30 lue (indices de lecture), code Rust non lu
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2
  - path: formal/specification/audit/aud-08/AUD-08-orion.md   # liste des écarts D-31 à D-53 lue (indices de lecture), code Rust non lu
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lu aux lignes de chaque entrée bloquante ou structurante (voir §10) ; reste consulté par l'index
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # lignes 1-313 lues (modèle de menace, hypothèses, obligations)
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: docs/specification/ROTATION-CERTIFICATS.md   # lignes citées par les ancres d'AUD-07 uniquement
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md   # lignes 1-30 et 948-962 lues ; le reste par AUD-02
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-05/check_ambiguities.py
bounds: n/a (lecture manuelle ; aucun outil de preuve, aucun build ; auto-contrôle par échantillon de 14 entrées, graine 90517)
verdict: ouverte
limits: >-
  Audit par lecture : 91 ambiguïtés relevées, aucune arbitrée, aucun verdict sur une obligation du protocole. Les énoncés cités sont ceux de l'index AUD-01
  (lignes et citations contrôlées mécaniquement contre la source) ; les sections rouvertes à la main sont listées au §10, les autres entrées ne reposent que sur l'index.
  Code Rust non relu (les indices de lecture viennent d'AUD-08). ROTATION-CERTIFICATS.md lu seulement aux ancres d'AUD-07. Non couvert : ADR-001, ADR-002, ADR-008,
  TESTING.md. Reprise possible : arbitrage des lectures au jalon AUD-GATE, relecture indépendante de la qualification des gravités.
reviewer: à désigner par le coordinateur (agent distinct du producteur, lancé après la remise) ; aucune revue à ce stade
artifacts: n/a (aucun artefact hors Git)
---

**Statut.** Production du lot `AUD-05` (batch B09, phase 01), non revue. Le relecteur reçoit ce fichier, `ambiguities.yaml` et `check_ambiguities.py`.
Aucun arbitrage : les lectures sont étiquetées « fail-closed » (la plus prudente selon le producteur) ou « suivie par le Rust » (indice tiré d'AUD-08) ;
ces étiquettes ne fixent pas le sens du texte. Le coordinateur arbitre au jalon `AUD-GATE`.

# AUD-05 / B09 : ambiguïtés du contrat v5

Fichiers : `AUD-05.md` (ce fichier), `ambiguities.yaml` (mêmes entrées, lisibles par machine), `check_ambiguities.py` (contrôle mécanique).
Sources à la baseline `fced071d` : contrat `docs/specification/NEGOCIATION-DE-CLE-V5.md` (3145 lignes), catalogue
`docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md`, `docs/specification/ROTATION-CERTIFICATS.md`, ADR-005. Les lignes citées sont celles de la baseline.

## 1. Méthode

1. **Reprise des 138 points de l'index.** Les points numérotés des §4 de `README.md` (32), `README-11-15.md` (38) et `README-16-22.md` (68) sont
   identifiés `IDX-A-nn`, `IDX-B-nn`, `IDX-C-nn`. Le contrôle compte ces points dans les trois fichiers : le décompte réel est bien de 138 (32 + 38 + 68, numérotation
   continue sans trou), aucun écart à expliquer. Chacun reçoit une disposition (§4) : `retenue` (il est la première origine d'une ambiguïté), `fusionnée` (il n'est que
   l'une des origines d'une ambiguïté dont un autre point est la première origine), `renvoyée-AUD-04`, `renvoyée-AUD-06` ou `écartée` avec motif.
2. **Critère de rétention.** Un énoncé retenu admet au moins deux lectures raisonnables qui conduisent à des modèles ou à des verdicts différents. Deux énoncés qui se
   contredisent vont à AUD-04 ; une exigence nécessaire et écrite nulle part va à AUD-06 ; un écart avec le Rust relève d'AUD-08. Un point mixte est retenu pour sa part
   interprétative et son autre part est portée en renvoi (`renvoi aussi` au §4).
3. **Retour au texte.** Chaque entrée retenue cite ses énoncés par identifiant de clause AUD-01 (fichier, lignes, SHA `fced071d`, citation exacte). Les lignes et citations sont
   reprises de l'index puis contrôlées par le script contre la source à la baseline (`git show`). Pour les entrées `bloquante` et `structurante`, le texte source a été rouvert
   aux sections listées au §10 ; la lecture ne s'est pas fiée au résumé de l'index.
4. **Recherche d'ambiguïtés nouvelles.** Orientée par ce que les modèles doivent coder : événements (pose, acquittement, handshake, publication, lecture), début et fin des
   délais, périodicité, sens d'« avant » et d'« après » la pose, quantification sur les pairs, générations et modes, observables d'un rejet, portée de « persisté » et de
   « durable ». Les pistes viennent aussi d'AUD-03 (24 obligations « à préciser », §7), d'AUD-07 (§7 : termes `E-03`, `E-07`, `E-08`, `E-09`, `E-12`, `E-16`) et d'AUD-02
   (statut du corps v4, `AMB-89`).
5. **Lectures.** Chaque entrée donne au moins deux lectures codables. Les étiquettes sont posées par le producteur : « fail-closed » pour la lecture qui refuse ou protège
   davantage en cas de doute ; « suivie par le Rust » seulement quand une entrée d'AUD-08 (`D-xx`) en donne l'indice. Le code Rust n'a pas été relu pour ce lot.
6. **Gravité.** `bloquante` : aucun modèle sans choix ; `structurante` : change un verdict ou l'ensemble des exécutions à explorer ; `locale` : change un cas ou une valeur
   sans changer l'architecture du modèle ; `rédactionnelle` : sans effet sur les modèles de protocole.
7. **Questions.** Chaque entrée est rattachée à une question existante (`Q-01` à `Q-09`) ou à une question nouvelle proposée (`Q-10` à `Q-16`, §5), dont la portée est donnée.

## 2. Synthèse

| Question | bloquante | structurante | locale | rédactionnelle | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Q-01 | 3 | 4 | 0 | 0 | 7 |
| Q-02 | 0 | 3 | 0 | 0 | 3 |
| Q-03 | 1 | 1 | 0 | 0 | 2 |
| Q-04 | 1 | 2 | 0 | 0 | 3 |
| Q-05 | 0 | 2 | 0 | 0 | 2 |
| Q-06 | 0 | 7 | 2 | 0 | 9 |
| Q-07 | 0 | 3 | 4 | 0 | 7 |
| Q-08 | 1 | 3 | 1 | 0 | 5 |
| Q-09 | 0 | 0 | 0 | 0 | 0 |
| Q-10 (proposée) | 0 | 2 | 0 | 0 | 2 |
| Q-11 (proposée) | 0 | 2 | 3 | 0 | 5 |
| Q-12 (proposée) | 0 | 4 | 1 | 0 | 5 |
| Q-13 (proposée) | 0 | 6 | 13 | 0 | 19 |
| Q-14 (proposée) | 0 | 2 | 6 | 0 | 8 |
| Q-15 (proposée) | 0 | 3 | 1 | 0 | 4 |
| Q-16 (proposée) | 0 | 1 | 7 | 2 | 10 |
| **Total** | **6** | **45** | **38** | **2** | **91** |

Par gravité :

- **bloquante** (6) : AMB-01, AMB-02, AMB-03, AMB-30, AMB-39, AMB-41
- **structurante** (45) : AMB-04, AMB-05, AMB-06, AMB-07, AMB-08, AMB-09, AMB-10, AMB-11, AMB-12, AMB-13, AMB-14, AMB-15, AMB-18, AMB-19, AMB-21, AMB-22, AMB-25, AMB-27, AMB-29, AMB-33, AMB-36, AMB-37, AMB-38, AMB-40, AMB-42, AMB-43, AMB-44, AMB-48, AMB-49, AMB-50, AMB-51, AMB-52, AMB-58, AMB-60, AMB-61, AMB-63, AMB-67, AMB-68, AMB-71, AMB-73, AMB-74, AMB-81, AMB-87, AMB-89, AMB-90
- **locale** (38) : AMB-16, AMB-17, AMB-20, AMB-23, AMB-24, AMB-26, AMB-28, AMB-31, AMB-32, AMB-34, AMB-35, AMB-45, AMB-46, AMB-47, AMB-53, AMB-54, AMB-55, AMB-56, AMB-57, AMB-59, AMB-62, AMB-64, AMB-65, AMB-66, AMB-69, AMB-70, AMB-72, AMB-75, AMB-76, AMB-77, AMB-78, AMB-79, AMB-82, AMB-84, AMB-85, AMB-86, AMB-88, AMB-91
- **rédactionnelle** (2) : AMB-80, AMB-83

Par nature :

| Nature | Nombre |
| --- | ---: |
| terme non défini | 21 |
| instant ou ordre non fixé | 18 |
| population ou quantificateur | 18 |
| observable | 6 |
| valeur ou unité | 11 |
| portée d'un mode | 6 |
| comportement sur erreur | 7 |
| autre | 4 |

Questions existantes et ambiguïtés rattachées :

- **Q-01** (Provenance et ordre des événements autour de la preuve de handshake) : AMB-01, AMB-02, AMB-03, AMB-05, AMB-06, AMB-07, AMB-08
- **Q-02** (Espacement et budget des tentatives (§11.4 contre §12.5)) : AMB-10, AMB-11, AMB-61
- **Q-03** (Données observées et divulgations pour le premier handshake et le déchiffrement tardif) : AMB-41, AMB-42
- **Q-04** (Observables des rejets (code, forme, fermeture, temps)) : AMB-38, AMB-39, AMB-40
- **Q-05** (Points de trace du challenge consommé et de la requête acceptée) : AMB-36, AMB-37
- **Q-06** (Début, franchissement, observation et retrait effectif des seuils) : AMB-09, AMB-12, AMB-13, AMB-14, AMB-15, AMB-17, AMB-19, AMB-24, AMB-58
- **Q-07** (Points de réévaluation de la confiance côté Helios et Orion) : AMB-46, AMB-47, AMB-67, AMB-68, AMB-69, AMB-70, AMB-71
- **Q-08** (Durabilité : persistance avant signature, restauration, abaissement local du plancher) : AMB-29, AMB-30, AMB-31, AMB-63, AMB-90
- **Q-09** (Versions d'outils, limites de calcul, cibles et backends) : aucune ambiguïté rattachée

Les six entrées `bloquantes` sont celles où le modèle ne peut pas être écrit sans choisir : la séquence d'observation (`AMB-01`), la définition de la pose (`AMB-02`),
l'instant d'un handshake (`AMB-03`), la durabilité de « persisté » (`AMB-30`), les données protégées au premier handshake (`AMB-41`) et les observables d'un rejet (`AMB-39`).

## 3. Entrées

Chaque entrée : énoncés (source `fced071d`), lectures admissibles (au moins deux), effets, obligations et lots concernés, étiquettes de prudence, indices Rust, références.
Les mêmes données sont dans `ambiguities.yaml`.

### AMB-01 · Séquence d'observation de handshake « monotone », « nouvelle », « strictement supérieure »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **bloquante** | observable | Q-01 | IDX-B-07 |

Énoncés (source `fced071d`).

- `C-11.2-12` · contrat l. 1601-1602 : « L'observation WireGuard n'est pas comparée à l'horloge système. Le contrôleur »
- `C-11.2-13` · contrat l. 1601-1602 : « mémorise la valeur brute du dernier handshake avant la pose et le watcher lui »
- `C-11.2-14` · contrat l. 1602-1604 : « attribue une séquence monotone chaque fois que le backend publie une nouvelle »
- `C-11.2-15` · contrat l. 1604 : « valeur non nulle. Le commit exige une séquence strictement supérieure. Une »
- `C-11.2-17` · contrat l. 1605-1606 : « elle ne peut pas fabriquer une preuve. »
- `C-13-87` · contrat l. 2325-2326 : « d'observation WireGuard a progressé depuis la pose. »
- `C-13-89` · contrat l. 2328-2330 : « ne poursuit le commit que si la séquence mémorisée à l'étape 6 a progressé dans »

Lectures admissibles.

- **L1** : La séquence est un compteur du watcher, incrémenté à chaque publication d'une valeur brute non nulle différente de la précédente (y compris une valeur plus ancienne que la précédente, par exemple après une correction d'horloge). « Strictement supérieure » compare ce compteur à sa valeur mémorisée avant la pose. Une correction d'horloge peut donc produire une nouvelle séquence sans nouveau handshake réel.
- **L2** (fail-closed, étiquette du producteur) : La séquence n'est attribuée que si la valeur brute publiée est strictement supérieure à la dernière valeur brute vue ; une valeur égale ou inférieure ne produit rien. La preuve exige alors un handshake dont l'horodatage brut dépasse celui mémorisé avant la pose ; une correction d'horloge vers le passé ne peut que bloquer.
- **L3** (suivie par le Rust, indice AUD-08) : Aucun watcher n'attribue de séquence : le commit compare directement deux valeurs brutes lues à la demande (valeur mémorisée avant la pose, valeur lue à l'étape 3). « Séquence » n'est alors qu'un nom pour cette comparaison de valeurs optionnelles du backend, avec les mêmes faux positifs et négatifs que l'horloge du backend.

Effets. L1 rend la preuve forgeable par un événement qui n'est pas un handshake (publication d'une valeur différente) : ETAT-03 n'est pas établie sans hypothèse sur le backend, et C-11.2-17 (« ne peut pas fabriquer une preuve ») devient une hypothèse. L2 rend la preuve plus sûre mais ajoute des faux négatifs (rollbacks sûrs) qui changent la vivacité de VIE-07 et VIE-03. L3 retire le watcher du modèle (une seule étape de lecture) et fait dépendre ETAT-03 du contrat du backend (HYP-09, HYP-18) ; le verdict sous le contrat d'interface le plus permissif est alors « contredite dans le modèle » (DEC-11).

Obligations : `ETAT-03`, `AUT-03`, `VIE-06`. Lots : `PROP-ETAT`, `TLA-03`, `TLA-04`, `TIM-06`, `CMP-05`, `EXP-01`, `EXP-02`, `EXP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Indice Rust (jamais fixe le sens du texte) : L3 : AUD-08 D-01 et D-33 (comparaison de deux `Option<SystemTime>`, aucune séquence attribuée dans les fichiers lus). Indice seulement ; le texte du §11.2 décrit un watcher.

Références : AUD-03 K-05, AUD-03 L-04, DEC-12.

### AMB-02 · Événement « pose » du candidat : plusieurs instants possibles (réservation, appel, acquittement, publication)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **bloquante** | instant ou ordre non fixé | Q-01 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-11.1-26` · contrat l. 1550-1551 : « `preparing` remplace l'ancien nom `active`. Dès l'installation, le candidat est »
- `C-11.1-23` · contrat l. 1547 : « \| `preparing` \| `generation`, transaction candidate, état précédent, observation WireGuard initiale, délai, événement différé éventuel \| candidat posé ; précédent conservé seulement pour rollback \| »
- `C-13-63` · contrat l. 2288-2289 : « Immédiatement avant la mutation, Helios mémorise l'observation de handshake du »
- `C-13-64` · contrat l. 2289-2290 : « backend dans l'état `preparing`. Il envoie ensuite une `InstallPskRequest` au »
- `C-13-65` · contrat l. 2290-2292 : « modifie la configuration runtime en mémoire, le pair WireGuard du backend et le »
- `C-13-66` · contrat l. 2294 : « La réponse de préparation ne part qu'après l'acquittement du plan de données. »
- `C-11.2-04` · contrat l. 1590-1592 : « WireGuard postérieure à celle mémorisée immédiatement avant la pose du »
- `C-13-87` · contrat l. 2325-2326 : « d'observation WireGuard a progressé depuis la pose. »
- `C-12.3-57` · contrat l. 1959-1961 : « exigées à l'étape 8 sont des observations **plus récentes que la pose du slot** »

Lectures admissibles.

- **L1** : La pose est l'appel de pose au contrôleur du plan de données (`InstallPskRequest`) ; « immédiatement avant la pose » désigne l'instant juste avant cet appel, après la réservation de la génération et le passage en `preparing`. Le backend porte encore l'ancien PSK pendant la durée de l'appel.
- **L2** : La pose est l'effet réel sur le plan de données (configuration en mémoire, pair du backend, slot noyau), qui peut précéder ou suivre l'acquittement renvoyé à Helios. L'instant de référence « avant la pose » est alors antérieur à un effet qui peut déjà avoir eu lieu quand l'appel est annulé ou échoue.
- **L3** : La pose est l'événement d'acquittement du plan de données : la référence de la preuve est l'acquittement, et un handshake antérieur à l'acquittement mais postérieur à l'effet réel est lu comme « avant la pose ».
- **L4** : Côté Orion, « la pose » est l'installation du profil temporaire (étape 7 ou 8 selon la numérotation) ; la référence de « depuis la pose » (étape 8) et de « plus récentes que la pose du slot » (§12.3) n'est pas celle de la gateway et n'est liée à elle par aucun ordre.

Effets. Le choix fixe quelles exécutions sont des handshakes « postérieurs à la pose » : L1 admet un handshake fait avec l'ancien PSK pendant l'appel (D-03), L2 et L3 déplacent la frontière. ETAT-02 (distinguer pose réelle, acquittement backend et publication) et ETAT-03 ne sont pas formulables sans choisir ; TLA-03 et EXP-05 ont besoin de la même décision. Le catalogue (ETAT-02, MEN-15, MEN-16) exige les trois événements distincts alors que le contrat n'en nomme que deux.

Obligations : `ETAT-02`, `ETAT-03`, `AUT-03`, `ETAT-05`. Lots : `SPEC-EVENTS`, `PROP-ETAT`, `TLA-03`, `TLA-04`, `TIM-06`, `EXP-03`, `EXP-05`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2 pour la référence de preuve : prendre la borne antérieure la plus tôt possible (avant tout effet) ne peut que refuser des preuves valides.

Indice Rust (jamais fixe le sens du texte) : L1 : AUD-08 D-03 (la référence est lue avant l'appel de pose, le backend porte l'ancien PSK pendant l'intervalle).

Références : AUD-03 ETAT-02, AUD-03 K-05, AUD-03 L-03, AUD-03 K-18.

### AMB-03 · Handshake « apparu après la pose » : début, fin, publication et lecture du handshake ne sont pas distingués

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **bloquante** | instant ou ordre non fixé | Q-01 | IDX-B-07 |

Énoncés (source `fced071d`).

- `C-11.2-18` · contrat l. 1608-1609 : « Un handshake apparu après la pose a nécessairement utilisé le candidat : »
- `C-11.2-21` · contrat l. 1611-1612 : « signée autorise la transition ; l'observation locale prouve que le pair détient »
- `C-11.2-13` · contrat l. 1601-1602 : « mémorise la valeur brute du dernier handshake avant la pose et le watcher lui »
- `C-11.3-09` · contrat l. 1636-1644 : « - aucun nouveau handshake n'est observé par la gateway dans le délai ; »
- `C-13-04` · contrat l. 2199-2201 : « D-->>H: nouvelle observation du même handshake »

Lectures admissibles.

- **L1** : Le handshake est daté par son achèvement tel que le backend le publie : tout handshake publié après la pose est « apparu après la pose », même si son échange a commencé avant ; il a alors pu mêler l'ancien PSK. Le texte « a nécessairement utilisé le candidat » vaut seulement pour un handshake dont tout l'échange est postérieur à la pose.
- **L2** (fail-closed, étiquette du producteur) : Le handshake est daté par son début d'échange : seul un handshake commencé après la pose compte ; un handshake commencé avant et achevé après est exclu de la preuve (faux négatif sûr, rollback), ce que le backend peut ne pas distinguer.
- **L3** (suivie par le Rust, indice AUD-08) : La preuve est la valeur brute lue sur le backend à un instant d'observation sans lien exigé avec l'instant du handshake : une lecture tardive d'un handshake achevé avant la pose, publié seulement après (retard de publication), passe le test de séquence. Le contrat ne borne pas ce retard.

Effets. Quatre instants sont en jeu (début du handshake, achèvement, publication par le backend, lecture par Helios) et le contrat n'en nomme aucun comme référence. L1 et L3 admettent une preuve obtenue avec l'ancien PSK (contre-exemple à ETAT-03 sous le contrat d'interface le plus permissif) ; L2 exige que le backend expose le début. Le choix détermine le contrat IFC-04 à modéliser et les expériences EXP-04 (observations anciennes ou retardées). L'assertion « WireGuard mélange le PSK configuré dans chaque nouveau handshake » (hypothèse HYP-09) ne tranche pas ce point.

Obligations : `ETAT-03`, `AUT-03`, `VIE-06`. Lots : `SPEC-EVENTS`, `SPEC-INTERFACES`, `PROP-ETAT`, `TLA-03`, `TIM-06`, `CMP-05`, `EXP-01`, `EXP-02`, `EXP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Indice Rust (jamais fixe le sens du texte) : L3 : AUD-08 D-03 (un handshake fait avec l'ancien PSK donne `after > before`) ; à confirmer sur cible.

Références : AUD-03 L-03, AUD-03 K-05, HYP-09, HYP-18, MEN-15.

### AMB-04 · « Dans le délai » : début et fin du délai de la preuve de handshake côté gateway

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-11 (proposée) | IDX-B-07 |

Énoncés (source `fced071d`).

- `C-11.3-05` · contrat l. 1636-1641 : « - le délai de confirmation expire ; »
- `C-11.3-09` · contrat l. 1636-1644 : « - aucun nouveau handshake n'est observé par la gateway dans le délai ; »
- `C-13-89` · contrat l. 2328-2330 : « ne poursuit le commit que si la séquence mémorisée à l'étape 6 a progressé dans »
- `C-13-88` · contrat l. 2328 : « Après réception de la confirmation, Helios interroge à son tour le backend. Il »
- `C-04.5-12` · contrat l. 748 : « \| délai de confirmation WireGuard \| 45 secondes, refusé hors borne par Orion \| »
- `C-11.5-11` · contrat l. 1688-1689 : « Orion, ne recevant rien, épuise le délai et renégocie »

Lectures admissibles.

- **L1** : Le délai est celui de confirmation (`confirmation_timeout_secs`, au plus 45 s), mesuré à partir de l'envoi de la réponse de préparation (ou de sa réception par Orion) ; la gateway attend un nouveau handshake jusqu'à son échéance, en bloquant sur le sérialiseur du pair.
- **L2** : Le délai est mesuré depuis la pose du candidat côté gateway (étape 6) ; il court donc avant l'envoi de la réponse et du voyage de la confirmation, et le temps laissé à l'observation après réception de la confirmation est ce qu'il reste.
- **L3** (suivie par le Rust, indice AUD-08) : Il n'existe pas d'attente après la confirmation : « dans le même délai » signifie « au moment de la lecture qui suit la réception de la confirmation » et le délai de confirmation borne seulement l'arrivée de la confirmation.

Effets. Les trois lectures donnent des ensembles différents d'exécutions où le commit a lieu ou le rollback survient (aucun nouveau handshake observé « dans le délai » est cause de rollback, C-11.3-09). Elles changent TIM-02 (délai de confirmation), TLA-04 et la vivacité VIE-08 : sous L3 un handshake qui arrive 100 ms après la lecture provoque un rollback sûr, sous L1 il est attendu. Le contrat ne nomme ni début ni fin et le paragraphe de §11.5 qualifie seulement le comportement d'Orion (« épuise le délai »).

Obligations : `ETAT-03`, `ETAT-05`, `FIL-03`, `VIE-08`. Lots : `TIM-00`, `TIM-02`, `TLA-04`, `TLA-05`, `TIM-06`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L3

Indice Rust (jamais fixe le sens du texte) : L3 : AUD-08 D-21 (une seule lecture après la confirmation, ni attente ni nouvelle tentative).

Références : AUD-03 K-05.

### AMB-05 · « La même observation » des deux côtés et référence de la preuve côté Orion

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | observable | Q-01 | IDX-B-07, IDX-B-18 |

Énoncés (source `fced071d`).

- `C-13-04` · contrat l. 2199-2201 : « D-->>H: nouvelle observation du même handshake »
- `C-13-85` · contrat l. 2324 : « Orion installe le profil temporaire sans démonter l'adaptateur et interroge le »
- `C-13-86` · contrat l. 2324-2325 : « backend toutes les 250 ms. La confirmation n'est autorisée que si sa séquence »
- `C-13-87` · contrat l. 2325-2326 : « d'observation WireGuard a progressé depuis la pose. »
- `C-13-91` · contrat l. 2330-2332 : « du plan de données ; la seconde observation, locale à la gateway, apporte cette »
- `C-12.3-57` · contrat l. 1959-1961 : « exigées à l'étape 8 sont des observations **plus récentes que la pose du slot** »
- `C-13-92` · contrat l. 2332-2333 : « preuve. Une identité TLS/ML-DSA privée de la clé WireGuard peut encore provoquer »
- `C-13-93` · contrat l. 2332-2333 : « une pose candidate, mais jamais la committer ni relever le plancher. »

Lectures admissibles.

- **L1** : Deux observations indépendantes, une par backend (Orion et gateway), chacune avec sa propre séquence et sa propre référence (la pose locale), portant sur le même handshake WireGuard réel ; la confirmation ne prouve que l'observation côté Orion et le commit que celle côté gateway. Il n'y a aucun identifiant commun du handshake.
- **L2** (fail-closed, étiquette du producteur) : Une seule observation logique : « nouvelle observation du même handshake » (diagramme) exige que les deux côtés aient vu le même handshake ; un handshake observé par un seul côté ne vaut pas preuve.
- **L3** : Côté Orion, « depuis la pose » (étape 8) est la pose du profil temporaire ; au renouvellement la preuve doit être « plus récente que la pose du slot » : la référence est l'installation de l'ancien PSK ou du nouveau selon l'ordre de retrait/réinscription du pair.

Effets. La population des observations (deux lectures ou une seule) change la structure de TLA-03/TLA-04 et l'argument de composition CMP-05 : sous L1 l'adversaire contrôle des vues différentes sur les deux bouts, sous L2 la gateway et Orion doivent partager un identifiant de handshake qui n'existe pas dans le contrat. La référence côté Orion (L3) fixe ce que prouve la confirmation (AUT-03). Une identité sans clé WireGuard peut provoquer une pose candidate (C-13-92) ; ce qui reste de cette pose sans commit relève d'AMB-07.

Obligations : `ETAT-03`, `AUT-03`, `AUT-02`. Lots : `SPEC-EVENTS`, `TLA-03`, `TLA-04`, `TIM-06`, `CMP-05`, `EXP-01`, `EXP-02`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Indice Rust (jamais fixe le sens du texte) : L1 : AUD-08 D-33 et D-34 (référence côté Orion prise avant la construction du profil et de la montée ; aucune séquence).

Références : AUD-03 K-05, AUD-08 D-34.

### AMB-06 · « A nécessairement utilisé le candidat » : appartenance du handshake au PSK candidat selon le mode

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | portée d'un mode | Q-01 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-11.2-18` · contrat l. 1608-1609 : « Un handshake apparu après la pose a nécessairement utilisé le candidat : »
- `C-11.2-21` · contrat l. 1611-1612 : « signée autorise la transition ; l'observation locale prouve que le pair détient »
- `C-12.3-48` · contrat l. 1941-1943 : « dans **chaque** handshake, pas seulement le premier. Les clés de transport déjà »
- `C-12.3-49` · contrat l. 1942-1943 : « dérivées, elles, ne dépendent plus de lui. Deux conséquences en découlent, et la »
- `C-13-82` · contrat l. 2311-2318 : « Cette distinction est obligatoire. Un PSK négocié et un PSK statique occupent le »
- `C-13-83` · contrat l. 2318-2319 : « même slot WireGuard mais n'ont pas la même sémantique, et `validate()` refuse un »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : L'énoncé vaut pour `ml_kem` seulement : le PSK candidat y est inédit, donc un nouveau handshake après la pose atteste l'usage du candidat. En `static_psk`, le slot reçoit toujours la valeur configurée ; l'égalité du PSK ne dit rien d'une transaction, donc la preuve atteste seulement un handshake avec le PSK statique.
- **L2** : L'énoncé vaut pour les deux modes sans distinction (le contrat ne le restreint pas) : un handshake observé après la pose en `static_psk` prouve l'appartenance à la transaction courante, bien que le PSK soit identique à celui de toutes les transactions précédentes.
- **L3** : Au renouvellement, l'appartenance est celle de la session WireGuard courante : un handshake peut avoir lieu avec le nouveau PSK parce que les deux bouts ont posé le candidat, mais aussi une session déjà établie avec l'ancien PSK continue (les clés de transport ne dépendent plus du PSK), de sorte que « handshake après la pose » n'établit pas à lui seul que la session de transport actuelle dérive du candidat.

Effets. DEC-12 impose deux énoncés distincts (fraîcheur de l'observation, appartenance au PSK candidat) par mode, mais le contrat n'en écrit qu'un, sans condition de mode. L1 fait de l'appartenance en `static_psk` un énoncé non revendiqué ; L2 la revendique et rend la propriété vide de contenu dans ce mode ; L3 ajoute une qualification propre au renouvellement (TLA-09). Non-vacuité exigée par mode (ARBITRAGE-B01, conditions B15, B16).

Obligations : `ETAT-03`, `CLE-02`, `VIE-02`. Lots : `PROP-ETAT`, `TLA-04`, `TLA-09`, `TIM-06`, `CMP-05`, `TAM-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : DEC-12, ARBITRAGE-B01 N3, AUD-03 K-05.

### AMB-07 · Effet d'une pose candidate non suivie de commit sur un slot committé existant

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | comportement sur erreur | Q-01 | IDX-B-18 |

Énoncés (source `fced071d`).

- `C-13-92` · contrat l. 2332-2333 : « preuve. Une identité TLS/ML-DSA privée de la clé WireGuard peut encore provoquer »
- `C-13-93` · contrat l. 2332-2333 : « une pose candidate, mais jamais la committer ni relever le plancher. »
- `C-11.1-26` · contrat l. 1550-1551 : « `preparing` remplace l'ancien nom `active`. Dès l'installation, le candidat est »
- `C-11.1-27` · contrat l. 1551-1552 : « le propriétaire logique du slot ; l'identifiant précédent ne désigne plus que »
- `C-04.5-37` · contrat l. 787-790 : « arme en outre dix secondes de repos pour ce pair : une identité de négociation »
- `C-12.3-55` · contrat l. 1954 : « seulement indésirable. La session de transport en cours n'est pas affectée, et »

Lectures admissibles.

- **L1** : Dès l'installation, le candidat remplace le PSK du slot dans le plan de données ; le PSK précédent n'est conservé que comme donnée de rollback. Tout nouveau handshake WireGuard échoue donc jusqu'au rollback (au plus le délai de confirmation, puis 10 s de repos) ; une identité TLS/ML-DSA sans clé WireGuard peut ainsi couper un tunnel existant pendant ce temps, répétitivement.
- **L2** : La session de transport en cours n'est pas affectée (§12.3) : seule la renégociation de clés suivante échoue ; la pose candidate n'a d'effet observable qu'au prochain rekey, et l'identité abusive ne coupe pas le trafic de données en cours si le rollback intervient avant ce rekey.
- **L3** : La pose candidate ne peut atteindre un slot `committed` d'un autre état de confiance : le classement tunnel (§7.6) et le plancher refusent avant la pose ; le seul effet est la consommation de ressources.

Effets. Détermine si l'indisponibilité provoquée par une identité volée privée de la clé WireGuard est une propriété de sûreté violée (L1), un effet de vivacité borné (L2) ou exclue (L3). Change les scénarios de compromission « clés TLS et ML-DSA du même client, clé WireGuard intacte » et les verdicts ETAT-01, ETAT-05, OBS-03. Le contrat dit ce que la pose candidate ne peut pas faire (committer, relever le plancher), pas ce qu'elle fait au tunnel. La question d'une exigence nécessaire mais non écrite (disponibilité) est renvoyée à AUD-06.

Obligations : `ETAT-01`, `ETAT-05`, `ETAT-03`, `OBS-03`. Lots : `TLA-01`, `TLA-02`, `TLA-05`, `TAM-07`, `EXP-03`, `EXP-05`.

Références : AUD-03 L-01.

### AMB-08 · Lecture du backend par la gateway : lecture unique ou attente jusqu'à l'échéance

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-01 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-13-88` · contrat l. 2328 : « Après réception de la confirmation, Helios interroge à son tour le backend. Il »
- `C-13-89` · contrat l. 2328-2330 : « ne poursuit le commit que si la séquence mémorisée à l'étape 6 a progressé dans »
- `C-11.2-04` · contrat l. 1590-1592 : « WireGuard postérieure à celle mémorisée immédiatement avant la pose du »
- `C-13-86` · contrat l. 2324-2325 : « backend toutes les 250 ms. La confirmation n'est autorisée que si sa séquence »
- `C-12.4-05` · contrat l. 2057-2060 : « \| période d'observation \| 10 secondes \| »

Lectures admissibles.

- **L1** (suivie par le Rust, indice AUD-08) : Helios interroge le backend une seule fois après réception de la confirmation et décide sur cette lecture ; une observation absente à cet instant donne un rollback.
- **L2** : Helios interroge le backend de façon répétée (cadence propre à la gateway, non fixée) jusqu'à l'échéance du délai de confirmation, comme le fait Orion toutes les 250 ms ; le commit a lieu dès qu'une observation postérieure apparaît.
- **L3** : La lecture est la dernière valeur publiée par un observateur périodique (période d'observation de 10 s), donc potentiellement vieille de dix secondes au plus (C-12.4-10) ; la preuve est celle de cet instantané.

Effets. La périodicité de lecture est un paramètre du modèle temporel (TIM-06 : retard d'observation WireGuard). L1 rend le commit sensible à l'ordre confirmation / handshake ; L2 et L3 introduisent un retard borné ou non selon la cadence. Le contrat ne définit la cadence que côté Orion (250 ms) et pour la récupération (10 s). Change la vivacité de VIE-08 et les contre-exemples de TIM-06.

Obligations : `ETAT-03`, `VIE-08`, `VIE-06`. Lots : `TIM-00`, `TIM-06`, `TLA-04`, `TLA-12`, `EXP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Indice Rust (jamais fixe le sens du texte) : L1 : AUD-08 D-21 (une seule lecture après la confirmation).

### AMB-09 · « Âge de handshake », « handshake réussi » et « tunnel censé être monté » : grandeur et référence non définies

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-06 | IDX-B-05, IDX-A-22 |

Énoncés (source `fced071d`).

- `C-04.5-24` · contrat l. 760 : « \| âge de handshake déclenchant la renégociation Orion \| 150 secondes \| »
- `C-04.5-25` · contrat l. 761 : « \| âge de handshake déclenchant la récupération gateway \| 300 secondes \| »
- `C-12.3-33` · contrat l. 1916-1918 : « rapporte plus de handshake réussi depuis 150 secondes alors que le tunnel est »
- `C-12.4-07` · contrat l. 2063-2065 : « handshake n'a réussi depuis cinq minutes voit son PSK `ml_kem` retiré et »
- `C-12.4-20` · contrat l. 2091-2092 : « l'état du tunnel et donc du kill-switch. Le protocole n'introduit pas un seuil »
- `C-12.5-27` · contrat l. 2166 : « Le déclencheur exige un **reçu de commit `ml_kem`**. Un slot `static_psk` est »

Lectures admissibles.

- **L1** : L'âge est la différence entre l'instant courant de l'observateur (horloge murale) et l'horodatage du dernier handshake rapporté par le backend ; il augmente au recul d'horloge de façon incorrecte et une valeur absente vaut « jamais ».
- **L2** (fail-closed, étiquette du producteur) : L'âge est mesuré sur l'horloge monotone de l'observateur depuis l'instant où il a lu pour la première fois la valeur courante du dernier handshake ; il ne dépend pas des corrections de l'horloge murale mais ignore l'âge initial inconnu d'une valeur déjà ancienne.
- **L3** : « Tunnel censé être monté » (C-12.3-33) est l'état logique `Up` d'Orion ; pendant `preparing`, après un rollback ou avant la première observation, l'âge n'est pas défini et aucun déclencheur ne s'applique.

Effets. VIE-03, VIE-06 et VIE-07 comparent l'âge à 150 s et 300 s sans que la grandeur soit définie. Le comportement sur erreur de lecture du backend, sur valeur nulle et sur recul d'horloge (MEN-19, TIM-09) change selon la lecture. Le catalogue demande de vérifier ces cas en VIE-03/VIE-06.

Obligations : `VIE-06`, `VIE-07`, `VIE-03`. Lots : `TIM-00`, `TIM-05`, `TIM-08`, `TIM-09`, `TLA-10`, `TLA-12`, `EXP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Indice Rust (jamais fixe le sens du texte) : L1 : AUD-08 D-33 (âge murale comparé à une durée monotone côté Orion) et D-53 (une erreur de lecture vaut « aucun handshake »).

Références : AUD-03 K-08.

### AMB-10 · Intervalle entre tentatives après désynchronisation : deux secondes, onze secondes ou repos de dix secondes

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | valeur ou unité | Q-02 | IDX-B-01 |

Énoncés (source `fced071d`).

- `C-11.4-07` · contrat l. 1660-1661 : « Orion tente trois négociations complètes, avec deux secondes entre les »
- `C-12.5-21` · contrat l. 2158-2161 : « n'est pas celui de deux secondes que cette section nommait à l'origine : chaque »
- `C-12.5-22` · contrat l. 2159-2161 : « tentative est elle-même la boucle bornée de la négociation, dont le délai entre »
- `C-12.5-24` · contrat l. 2161-2163 : « secondes de repos après un rollback — une reprise à l'intérieur de cette »
- `C-11.3-14` · contrat l. 1649-1651 : « installation du candidat, le pair entre dans la période de repos de dix »
- `C-04.5-15` · contrat l. 751 : « \| repos après rollback post-installation \| 10 secondes par pair \| »
- `C-13-46` · contrat l. 2264 : « 11. absence de transaction concurrente et de période de repos pour ce pair ; »

Lectures admissibles.

- **L1** : Deux boucles distinctes avec deux espacements : §11.4 règle les tentatives de négociation après un échec suivant la pose locale (2 s) ; §12.5 règle les tentatives de réparation après vieillissement du handshake, chacune étant elle-même une boucle de négociation (11 s). Aucune des deux valeurs n'en remplace l'autre.
- **L2** (fail-closed, étiquette du producteur) : Les onze secondes de §12.5 remplacent les deux secondes de §11.4 pour toute reprise (« n'est pas celui de deux secondes »), §11.4 étant la version d'origine non mise à jour ; l'espacement vaut dix secondes de repos plus une seconde.
- **L3** : L'espacement est de deux secondes mais toute reprise qui tombe dans le repos de dix secondes est refusée « par construction » ; le code de refus, le comptage de la tentative refusée dans les trois et son effet sur le budget ne sont pas fixés (la tentative refusée consomme ou ne consomme pas).

Effets. VIE-07 (« tentatives bornées ») et TIM-08 (reconnexion et récupération) ne peuvent dire combien de temps un client met à épuiser son budget ni si une tentative refusée en repos compte. L1 donne deux modèles de boucle, L2 un seul paramétré, L3 introduit une transition de refus supplémentaire. Ce point est la question Q-02 ; l'incompatibilité littérale des deux valeurs est renvoyée à AUD-04 (REN-01).

Obligations : `VIE-07`, `VIE-08`, `ETAT-05`. Lots : `TIM-00`, `TIM-08`, `TLA-12`, `TLA-07`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-31 : le code est conforme au §12.5 (onze secondes) ; D-31 la qualifie d'incohérence rédactionnelle du contrat.

Références : Q-02, AUD-03 K-08.

### AMB-11 · « Trois tentatives », budget et décompte (total, initiale comprise, tentative refusée, renouvellement)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-02 | IDX-B-02, IDX-A-21, IDX-C-39 |

Énoncés (source `fced071d`).

- `C-11.4-06` · contrat l. 1660-1661 : « Orion tente trois négociations complètes, avec deux secondes entre les »
- `C-11.4-09` · contrat l. 1663-1664 : « Après trois échecs, le tunnel reste en erreur et l'utilisateur doit se »
- `C-12.5-17` · contrat l. 2155-2156 : « Cette renégociation reste **bornée** : trois tentatives, puis le tunnel passe »
- `C-12.5-18` · contrat l. 2155-2156 : « Cette renégociation reste **bornée** : trois tentatives, puis le tunnel passe »
- `C-12.5-25` · contrat l. 2163-2164 : « fenêtre est refusée par construction. Le budget n'est rendu que par un »
- `C-12.5-26` · contrat l. 2163-2164 : « handshake réussi, jamais par le fait d'avoir tenté une réparation. »
- `C-02.2-02` · contrat l. 431-433 : « - une reconnexion illimitée après échec — la renégociation automatique existe, »
- `C-12.3-40` · contrat l. 1929-1930 : « Après un rollback ou un délai dépassé, Orion retente dans le tunnel après 1, 2, »
- `C-12.3-41` · contrat l. 1929-1930 : « 4, 8 puis 15 minutes, délai plafonné à 15 minutes, jusqu'à 100 % de la limite. »
- `C-12.3-93` · contrat l. 2026-2029 : « et non corrigée en silence. L'issue de repli pré-arbitrée est unique : renoncer »
- `C-07.6-14` · contrat l. 1177-1179 : « - **Aucun repli vers le port public.** Un renouvellement qui échoue est retenté »

Lectures admissibles.

- **L1** : Trois est le nombre total de négociations complètes, la première comprise ; le compteur est propre à chaque épisode de désynchronisation (§11.4) ou de vieillissement (§12.5) et se remet à zéro seulement par un handshake réussi.
- **L2** : Trois est le nombre de reprises après l'échec initial : quatre négociations au total ; la boucle interne de négociation (borne par rollback et repos) est comptée à part, de sorte que « tentative » peut désigner la boucle entière ou une négociation.
- **L3** : Le budget de trois ne vise que les reprises à la suite d'un échec d'Orion ; le renouvellement automatique dans le tunnel suit son propre calendrier (1, 2, 4, 8, 15 minutes jusqu'à 100 % de la limite) sans nombre de tentatives, et n'entre pas dans le budget ; l'issue de repli unique (reconnexion) s'applique au premier échec du critère.

Effets. Détermine la borne de VIE-07 (tentatives bornées), l'atteignabilité de l'état d'erreur et le nombre d'exécutions à explorer dans TLA-12 et TIM-08. Le terme « budget » (C-12.5-25) n'est défini nulle part ; sous L1 il se rend par handshake réussi, sous L2 l'espacement des tentatives interagit avec le repos de dix secondes. Le catalogue (VIE-07) exige les hypothèses nécessaires à toute borne de récupération.

Obligations : `VIE-07`, `VIE-08`, `VIE-02`. Lots : `TIM-08`, `TLA-12`, `TLA-09`, `TLA-07`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-02, AUD-03 K-08.

### AMB-12 · Point de départ des échéances de durée de vie et de volume (pose, commit, retour du commit, premier instantané)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-06 | IDX-B-06 |

Énoncés (source `fced071d`).

- `C-12.3-16` · contrat l. 1893-1894 : « La gateway enregistre au commit `rx_bytes + tx_bytes` du pair comme point de »
- `C-12.3-17` · contrat l. 1893-1895 : « départ et retire le slot committé à 100 % du temps ou du volume, dans la boucle »
- `C-12.3-23` · contrat l. 1901-1902 : « La gateway mesure les 24 heures depuis la pose du candidat avec une source de »
- `C-12.3-22` · contrat l. 1898-1899 : « temps, il retient l'échéance la plus proche des horloges monotone et murale. »
- `C-12.3-26` · contrat l. 1904-1906 : « code combine temps monotone et temps mural et retient l'échéance la plus »
- `C-11.1-22` · contrat l. 1546 : « \| `committed` \| `generation`, `transaction_id`, instant de pose \| PSK `ml_kem` propriétaire et définitif \| »
- `C-11.1-42` · contrat l. 1572 : « Après commit, elles sont annulées par la preuve et le nouvel instant de pose ; »
- `C-12.3-97` · contrat l. 2035 : « À 24 heures depuis la pose, ou à 100 Gio, la gateway vide le slot. Le tunnel meurt au »

Lectures admissibles.

- **L1** : Les 24 heures et le volume sont comptés depuis la pose du candidat (instant de l'étape 6 pour la gateway, de l'étape 7 pour Orion) ; le point de départ des octets, enregistré « au commit », est lu à cet instant de pose pour ce qui concerne les octets consommés pendant `preparing`.
- **L2** : La durée est comptée depuis la pose du candidat, mais le point de départ des octets (`rx_bytes + tx_bytes`) est celui du commit ; les deux échéances ont des origines différentes d'au plus la durée de la transaction (jusqu'à 45 s).
- **L3** : L'origine est l'« instant de pose » stocké dans l'état `committed` ; il est remplacé par « le nouvel instant de pose » d'une transaction ultérieure uniquement à son commit, et pas par une pose qui échoue ; côté Orion, l'origine est l'instant de réception ou de vérification du commit.

Effets. Change d'au plus la durée d'une négociation la date de retrait d'un slot, donc le verdict de VIE-03 (premier seuil atteint) sur les bords et les traces de TIM-03/TIM-04 (un rollback avant le seuil, un événement différé pendant `preparing`). « Instant de pose » apparaît dans deux sens (pose du candidat, commit) ; l'annulation des échéances mémorisées « par la preuve et le nouvel instant de pose » exige de choisir. Le catalogue (VIE-03) demande de traiter l'événement différé.

Obligations : `VIE-03`, `VIE-06`, `ETAT-05`. Lots : `TIM-03`, `TIM-04`, `TIM-05`, `TLA-09`, `EXP-12`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : Retrait le plus tôt : prendre l'origine la plus ancienne (pose du candidat) pour les deux échéances.

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-14, D-15 (côté gateway l'origine est prise au commit pour la durée et au premier instantané du récupérateur pour les octets), D-35 (côté Orion au retour du commit).

Références : Q-06, AUD-03 VIE-03.

### AMB-13 · Franchissement d'un seuil, observation périodique et retrait effectif (retard, opération en cours)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-06 | IDX-B-24, IDX-C-24, IDX-B-05 |

Énoncés (source `fced071d`).

- `C-04.5-23` · contrat l. 759 : « \| période d'observation du plan de données \| 10 secondes \| »
- `C-12.4-05` · contrat l. 2057-2060 : « \| période d'observation \| 10 secondes \| »
- `C-12.4-07` · contrat l. 2063-2065 : « handshake n'a réussi depuis cinq minutes voit son PSK `ml_kem` retiré et »
- `C-12.4-10` · contrat l. 2067-2070 : « prouvé un handshake frais avec ce PSK, alors que l'instantané observé, vieux »
- `C-12.4-23` · contrat l. 2095-2096 : « à 300 secondes elle détruit son secret. Une ressource ne se libère pas au même »
- `C-12.4-32` · contrat l. 2117-2118 : « Le remède opérationnel d'un poste perdu n'est ni la fenêtre ni l'échéance : »
- `C-12.3-17` · contrat l. 1893-1895 : « départ et retire le slot committé à 100 % du temps ou du volume, dans la boucle »
- `C-12.3-97` · contrat l. 2035 : « À 24 heures depuis la pose, ou à 100 Gio, la gateway vide le slot. Le tunnel meurt au »
- `C-11.1-41` · contrat l. 1571 : « 3. Échéance et récupération constatées pendant `preparing` sont mémorisées. »
- `C-11.1-43` · contrat l. 1573 : « après rollback, elles s'appliquent immédiatement à l'état restauré. »
- `C-17.3-02` · contrat l. 2713-2715 : « Il ne détecte pas **immédiatement** la disparition brutale d'un client : cinq »

Lectures admissibles.

- **L1** : Le retrait a lieu exactement au franchissement du seuil (300 s d'âge de handshake, 24 h, 100 Gio) : le modèle retire le slot à l'instant où la grandeur atteint la valeur ; la période de 10 s n'est qu'une approximation de mise en œuvre.
- **L2** (suivie par le Rust, indice AUD-08) : Le retrait a lieu à la première observation (période de 10 s) postérieure au franchissement : le délai effectif est compris entre le seuil et le seuil plus une période, plus la durée d'une éventuelle opération en cours sur le pair (sérialiseur), et le constat « cinq minutes d'âge » est lui-même un instantané vieux de dix secondes au plus.
- **L3** : Si une transaction `preparing` est en cours au franchissement, le retrait est mémorisé et exécuté après rollback (ou annulé par le commit) ; aucune borne n'est posée sur le retard total, qui peut dépasser la période si la négociation dure jusqu'à 90 s.

Effets. Le retard admissible est la question Q-06 : L1 donne des bornes exactes (verdict « établie » sur le temps), L2 et L3 donnent des bornes relatives au retard de la boucle, qui ne sont vérifiables que sous des hypothèses de progression (HYP-16) et d'horloge (HYP-15). Concerne VIE-03, VIE-06, TIM-03 à TIM-07 et les expériences EXP-04 et EXP-12. Le contrat n'énonce pas le retard autorisé du « cinq minutes » de C-17.3-02 (300 s plus au plus une période).

Obligations : `VIE-03`, `VIE-06`, `VIE-05`. Lots : `TIM-00`, `TIM-03`, `TIM-05`, `TIM-07`, `TLA-10`, `EXP-04`, `EXP-12`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : Retard maximal le plus petit et retrait au plus tôt admissible : L1 pour la sûreté du secret, L2 pour la disponibilité.

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-16, D-17 (cadence de 10 s ; « événement différé » absent de l'état `preparing`, ré-évaluation au sondage suivant).

Références : Q-06, AUD-03 K-08.

### AMB-14 · Instant de début du silence compté pour la récupération de 300 s

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-06 | IDX-B-24 |

Énoncés (source `fced071d`).

- `C-12.4-09` · contrat l. 2067 : « Ce silence se compte au plus tôt depuis le commit du slot. La confirmation a »
- `C-12.4-10` · contrat l. 2067-2070 : « prouvé un handshake frais avec ce PSK, alors que l'instantané observé, vieux »
- `C-11.1-42` · contrat l. 1572 : « Après commit, elles sont annulées par la preuve et le nouvel instant de pose ; »
- `C-12.4-07` · contrat l. 2063-2065 : « handshake n'a réussi depuis cinq minutes voit son PSK `ml_kem` retiré et »

Lectures admissibles.

- **L1** : Le silence se compte depuis l'instant du commit du slot ou depuis le dernier handshake observé si celui-ci est postérieur au commit ; un handshake antérieur au commit (même récent) ne compte jamais.
- **L2** : « Au plus tôt depuis le commit » ne vise que la borne inférieure : le silence peut aussi se compter depuis un autre instant postérieur (restauration après rollback, fin de la période de repos, réinstallation par une nouvelle pose) sans que le contrat donne la règle ; l'âge est alors max(commit, dernier handshake) ou une autre combinaison.
- **L3** : Le début du silence est l'instant d'attribution de la séquence du handshake de la preuve, non celui du commit : le handshake prouvé à l'étape 3 fournit l'origine du silence.

Effets. Détermine si un slot fraîchement commité peut être retiré dans les 300 s qui suivent (VIE-06 : « un instantané antérieur au commit du propriétaire courant ne retire pas prématurément son slot »). L2 laisse indéterminée l'origine pour un slot restauré par rollback (état committé inchangé).

Obligations : `VIE-06`, `VIE-05`. Lots : `TIM-05`, `TLA-10`, `TLA-05`, `EXP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 VIE-06.

### AMB-15 · Unité « Gio » (2^30 ou 10^9 octets) et approximations d'octets des seuils

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | valeur ou unité | Q-06 | IDX-A-24, IDX-B-03, IDX-B-06 |

Énoncés (source `fced071d`).

- `C-04.5-17` · contrat l. 753 : « \| plafond d'octets d'un PSK `ml_kem` \| 100 Gio, constante non signée ([§12.3](#123-politique-de-renouvellement)) \| »
- `C-12.3-05` · contrat l. 1878 : « \| plafond d'octets d'un PSK `ml_kem` \| 100 Gio (`rx_bytes + tx_bytes` du pair), constante `aether`, **non signée** \| »
- `C-12.3-07` · contrat l. 1879 : « \| renouvellement déclenché par Orion \| à 80 % de la durée de vie (19 h 12) **ou** de 80 % du plafond (80 Gio), le premier atteint \| »
- `C-12.3-08` · contrat l. 1880 : « \| fenêtre restante pour renouveler \| 4 h 48 ou 20 Gio, incluses dans les limites \| »
- `C-12.3-73` · contrat l. 1985-1986 : « et peut donc décaler ; un tunnel qui écoule 80 Gio plus vite en subit davantage »

Lectures admissibles.

- **L1** : Gio est l'unité binaire : 100 Gio = 100 x 2^30 octets, seuil de renouvellement 80 x 2^30 octets, fenêtre restante 20 x 2^30 octets.
- **L2** : Gio désigne 10^9 octets (usage décimal courant), malgré la graphie « Gio » ; le calcul de la micro-coupure à 1 Gbit/s (« environ une toutes les 11 minutes ») ne départage pas : 80 Gio valent 10,7 minutes si Gio = 10^9 octets et 11,5 minutes si Gio = 2^30 octets.
- **L3** : Le plafond est la somme `rx_bytes + tx_bytes` sans autre précision : un compteur 32 bits, une remise à zéro ou un pair recréé changent la base (le contrat traite seulement le cas « compteur courant inférieur au point de départ »).

Effets. L'écart de 7,4 % entre les deux unités déplace les seuils d'octets de 80 et 100 Gio : TIM-04, TIM-05 et EXP-12 doivent fixer l'unité avant tout verdict numérique. Pour un modèle où le volume est abstrait, la question disparaît ; pour les bornes de VIE-03 elle change le premier seuil atteint sur un tunnel rapide.

Obligations : `VIE-03`. Lots : `TIM-04`, `TIM-05`, `TIM-03`, `EXP-12`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : Seuil le plus bas : 10^9 octets par Gio pour le retrait, 2^30 pour la fenêtre de renouvellement.

Références : Q-06.

### AMB-16 · Bornes informelles (« quelques secondes », « moins de trois minutes », « typiquement moins d'une seconde »)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-15 (proposée) | IDX-B-03 |

Énoncés (source `fced071d`).

- `C-11.5-13` · contrat l. 1690-1691 : « une reconnexion de quelques secondes là où le tunnel était déjà utilisable. »
- `C-12.3-94` · contrat l. 2029-2030 : « devient franche et assumée de quelques secondes. Supprimer la preuve n'est pas »
- `C-12.5-15` · contrat l. 2150-2152 : « redémarrage de gateway est donc réparé en moins de trois minutes, sans geste de »
- `C-12.3-69` · contrat l. 1980-1981 : « interrompu le temps d'un handshake WireGuard, typiquement moins d'une seconde »
- `C-12.3-88` · contrat l. 2012-2017 : « \| interruption du trafic applicatif \| < 1 seconde \| »
- `C-12.3-73` · contrat l. 1985-1986 : « et peut donc décaler ; un tunnel qui écoule 80 Gio plus vite en subit davantage »

Lectures admissibles.

- **L1** : Ces expressions sont descriptives : seuls les critères du tableau d'acceptation (< 5 s, < 1 s, 20 sur 20) sont des bornes à vérifier ; « quelques secondes » et « moins de trois minutes » ne portent aucune obligation.
- **L2** : « Moins de trois minutes » est une borne de vivacité normative dérivée des seuils (150 s, repos, durée de négociation) ; le modèle temporel doit en démontrer la validité (150 s plus 10 s plus 11 s plus la durée d'une négociation).
- **L3** : « Quelques secondes » est l'effet observable d'une reconnexion qui commence après l'épuisement du délai de confirmation (jusqu'à 45 s) : la borne réelle est supérieure à plusieurs secondes.

Effets. Sous L2 un lot temporel doit établir ou réfuter la borne de trois minutes (VIE-07, TIM-08) ; sous L1 aucun verdict n'est attendu. Le même texte (§21) interdit de citer un chiffre d'interruption tant que V1 n'a pas été exécuté (renvoi AUD-04).

Obligations : `VIE-07`, `VIE-03`, `VIE-09`. Lots : `TIM-08`, `TIM-04`, `EXP-12`, `EXP-03`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-08.

### AMB-17 · Valeurs WireGuard supposées par le contrat (120 s, 180 s, 5 s) sans être fixées par lui

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-06 | IDX-A-22, IDX-B-05 |

Énoncés (source `fced071d`).

- `C-04.5-27` · contrat l. 764-766 : « bout desquelles WireGuard abandonne lui-même une session : Orion répare avant, »
- `C-04.5-28` · contrat l. 766-768 : « 120 secondes de la période de rekey, sous peine de traiter un tunnel sain comme »
- `C-12.4-13` · contrat l. 2076-2078 : « lui-même une session au bout de 180 secondes sans handshake : à 300 secondes, »
- `C-12.3-56` · contrat l. 1954-1957 : « un handshake malchanceux tombé dans la fenêtre est réémis par WireGuard cinq »
- `C-12.1-10` · contrat l. 1761-1762 : « à WireGuard. WireGuard renouvelle ses clés de session selon ses propres »
- `C-12.1-20` · contrat l. 1789-1790 : « deux minutes tant que le pair répond, et l'échec de ces rekeys est précisément »

Lectures admissibles.

- **L1** : Les valeurs 120 s (rekey), 180 s (abandon de session) et 5 s (réémission de handshake) sont des constantes de WireGuard que le modèle prend comme paramètres du contrat d'interface du backend (HYP-09, HYP-15) ; un autre backend (WireGuard-NT) peut en changer.
- **L2** : Elles font partie du contrat v5 : un backend qui s'en écarte viole le protocole ; les seuils 150 s et 300 s sont choisis par rapport à elles et leur ordre (150 < 180 < 300) est une propriété à vérifier dans le modèle.

Effets. L1 fait de l'ordre 120 < 150 < 180 < 300 une hypothèse sur le backend, importée par TIM-05 et TLA-12 ; L2 en fait une propriété du protocole (non vérifiable sur WireGuard-NT sans mesure). Sans choix, les propriétés « à 300 secondes, la gateway ne détruit jamais quelque chose qui fonctionnait encore » (C-12.4-14) restent conditionnelles.

Obligations : `VIE-06`, `VIE-07`, `VIE-03`. Lots : `TIM-05`, `TIM-08`, `TLA-12`, `EXP-02`, `EXP-04`.

Références : AUD-03 K-08, HYP-15.

### AMB-18 · Délais de phase (10, 5, 15, 45, 50, 90 s) : somme, ordre, point de départ et sens de « Retry »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-11 (proposée) | IDX-A-09, IDX-B-16 |

Énoncés (source `fced071d`).

- `C-04.5-09` · contrat l. 745 : « \| délai d'ouverture QUIC \| 10 secondes \| »
- `C-04.5-10` · contrat l. 746 : « \| délai de réponse au `challenge_request` \| 5 secondes \| »
- `C-04.5-11` · contrat l. 747 : « \| délai de réponse de préparation \| 15 secondes \| »
- `C-04.5-12` · contrat l. 748 : « \| délai de confirmation WireGuard \| 45 secondes, refusé hors borne par Orion \| »
- `C-04.5-13` · contrat l. 749 : « \| durée absolue d'une connexion après Retry \| 90 secondes, non renouvelable \| »
- `C-04.5-14` · contrat l. 750 : « \| idle timeout QUIC \| 50 secondes \| »
- `C-04.5-35` · contrat l. 784-785 : « absolue de 90 secondes. Aucun nouveau challenge, aucune nouvelle trame et aucun »
- `C-13-22` · contrat l. 2232 : « 8. durée absolue de 90 secondes. »

Lectures admissibles.

- **L1** : Les délais s'appliquent en séquence ; l'échéance absolue de 90 s court dès la fin du Retry et borne l'ensemble : si les phases consomment moins de 90 s, le slack n'est pas consommé ; si elles dépassent (10 + 5 + 15 + 45 = 75 s, plus la connexion), la connexion est coupée par l'échéance absolue.
- **L2** (fail-closed, étiquette du producteur) : Chaque délai est indépendant et son horloge repart à chaque phase ; l'échéance de 90 s est une barrière absolue qui peut intervenir pendant n'importe quelle phase, y compris celle de confirmation, et son rang « 8 » dans la liste d'ordre de l'Étape 2 est celui de la mise en place du minuteur, non de sa vérification.
- **L3** : « Durée absolue d'une connexion après Retry » commence à la fin de la validation d'adresse (Retry) et non à l'ouverture QUIC ; le délai d'ouverture (10 s) couvre l'ouverture avant Retry et n'entre pas dans les 90 s.

Effets. TIM-01, TIM-02 et TIM-10 doivent instancier l'horloge de chaque phase ; la lecture L3 ajoute un instant (fin du Retry) qui n'est pas nommé dans §13. OBS-03 (le permis global est libéré à l'échéance absolue) dépend de l'origine du minuteur. Le contrat ne dit pas ce que « Retry » désigne au-delà de la validation d'adresse ; le temps de transaction en régime nominal (quelques centaines de millisecondes, C-04.5-45) n'a pas de rôle normatif.

Obligations : `OBS-03`, `FRA-01`, `FIL-03`. Lots : `TIM-00`, `TIM-01`, `TIM-02`, `TIM-10`, `TLA-11`, `EXP-11`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-12.

### AMB-19 · Portée de « le timeout QUIC n'existe plus » face à l'idle timeout de 50 s et aux délais de phase

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-06 | IDX-B-10, IDX-A-10 |

Énoncés (source `fced071d`).

- `C-12.2-39` · contrat l. 1854-1855 : « contrôle**, lui, n'est plus jamais interprété : le timeout QUIC n'existe plus et »
- `C-12.2-40` · contrat l. 1855-1856 : « ne doit être remplacé par aucun équivalent. La distinction est le fond de la v5 »
- `C-04.5-14` · contrat l. 750 : « \| idle timeout QUIC \| 50 secondes \| »
- `C-04.5-20` · contrat l. 756 : « \| keep-alive QUIC \| **aucun** \| »
- `C-04.5-21` · contrat l. 757 : « \| expiration du lien QUIC \| **sans objet** \| »
- `C-11.3-05` · contrat l. 1636-1641 : « - le délai de confirmation expire ; »
- `C-07.6-18` · contrat l. 1186-1188 : « micro-coupure du [§12.3](#123-politique-de-renouvellement) grâce à son délai »

Lectures admissibles.

- **L1** : « Timeout QUIC » désigne seulement le délai de vivacité du lien (le 35 s v4) ; l'idle timeout de 50 s, les délais de phase (10, 5, 15, 45 s) et l'échéance absolue restent des paramètres de ressource et de protocole, et le délai de confirmation expiré est une cause de rollback légitime.
- **L2** (fail-closed, étiquette du producteur) : Aucun silence de la connexion de contrôle n'est interprété comme un signal de vivacité ni de panne du tunnel : les délais de phase et l'idle timeout ne servent qu'à libérer des ressources ; seul l'événement « délai de confirmation expiré » a un effet d'état (rollback), les autres fermant la connexion sans effet sur le slot committé.
- **L3** : L'idle timeout de 50 s est un équivalent proscrit pour toute connexion de contrôle servant autre chose que la transaction (renouvellement dans le tunnel compris) : la micro-coupure du renouvellement « traversée grâce à » ces 50 s dépend alors d'un timeout dont le contrat exclut l'interprétation.

Effets. Sous L1 le modèle contient un idle timeout et des délais de phase qui ferment la connexion et déclenchent des rollbacks ; sous L2 les mêmes fermetures n'ont pas d'effet sur `committed` ; L3 introduit une tension (renouvellement dépendant de l'idle). Concerne ETAT-06 (la fermeture QUIC ne déclenche pas de rollback après signature), VIE-05 et TIM-02. La contradiction éventuelle entre « sans objet » et les 50 s est renvoyée à AUD-04.

Obligations : `ETAT-06`, `VIE-05`, `FIL-03`, `OBS-04`. Lots : `TIM-00`, `TIM-02`, `TLA-04`, `TLA-12`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-08.

### AMB-20 · Fenêtre de limitation « par fenêtre de 60 secondes » : fixe ou glissante ; clé de comptage

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-11 (proposée) | IDX-A-11 |

Énoncés (source `fced071d`).

- `C-04.5-05` · contrat l. 741 : « \| handshakes par adresse \| 8 par fenêtre de 60 secondes, par IPv4 ou préfixe IPv6 `/64` \| »
- `C-04.5-06` · contrat l. 742 : « \| négociations par identité admise \| 8 par fenêtre de 60 secondes \| »
- `C-04.5-36` · contrat l. 785-787 : « seconde limite porte sur l'empreinte admise et donc sur le pair, indépendamment »
- `C-13-17` · contrat l. 2228 : « 5. résolution de l'empreinte TLS vers son unique pair admis, puis limite par »

Lectures admissibles.

- **L1** : Fenêtre fixe de 60 s alignée sur une horloge : 8 admissions par fenêtre ; un client peut en obtenir 16 en 2 s à cheval sur deux fenêtres.
- **L2** (fail-closed, étiquette du producteur) : Fenêtre glissante : jamais plus de 8 admissions dans un intervalle quelconque de 60 s ; le comptage par seau à jetons n'est ni confirmé ni exclu.
- **L3** : La clé de comptage par identité est l'empreinte TLS admise (donc une même identité à deux empreintes, génération active et suivante, a deux budgets) ou le pair (un seul budget) ; la clé par adresse est l'IPv4 ou le préfixe IPv6 `/64` sans traitement des adresses mappées ou tunnelées.

Effets. Change le nombre maximal de négociations qu'un adversaire obtient sur une période (OBS-03, TIM-10) : bornes de ressources de TLA-11. Aucun verdict de sûreté de protocole n'en dépend, mais le « plafond » démontré diffère de 2 en pire cas.

Obligations : `OBS-03`. Lots : `TLA-11`, `TIM-10`, `EXP-11`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-12.

### AMB-21 · Horloge de référence de la dérive de ±30 s (qui compare, avec quelle horloge, à quel instant)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-10 (proposée) | IDX-A-32, IDX-C-23, IDX-B-27, IDX-C-29 |

Énoncés (source `fced071d`).

- `C-04.5-01` · contrat l. 737 : « \| dérive maximale de l'horloge \| ±30 secondes \| »
- `C-07.1-11` · contrat l. 974 : « \| `timestamp_unix` \| non nul, dérive maximale ±30 s \| »
- `C-10.2-10` · contrat l. 1497-1498 : « gateway ne le remplace pas par son heure locale ; son horloge sert seulement au »
- `C-17.2-08` · contrat l. 2699-2704 : « rendre visible une erreur d'exploitation, typiquement une horloge de poste »
- `C-15.2-49` · contrat l. 2473-2474 : « - un `request_id` aléatoire de 16 octets et un horodatage compris dans la »

Lectures admissibles.

- **L1** : La gateway compare le `timestamp_unix` de la requête à sa propre horloge murale (« son horloge sert seulement au contrôle de fraîcheur ») ; le contrôle est fait une fois à l'étape 4 (contrôle 2) ; la dérive est signée par la valeur de l'horloge d'Orion à l'émission.
- **L2** : La référence est une horloge unique du protocole (temps UTC supposé synchronisé à ±30 s sur les deux bouts) ; un message interne « nomme l'horloge » fautive (gateway ou poste) sans que le contrat dise laquelle : le modèle doit représenter les deux horloges et leur écart.
- **L3** : Les autres horodatages à fenêtre (requête d'enrôlement dans la fenêtre d'invitation, validité des certificats) utilisent une horloge propre à leur vérificateur sans tolérance fixée par le contrat (300 s de tolérance du préambule seulement, statut non tranché).

Effets. FRA-04 (horodatages signés soumis à la fenêtre) et TIM-09 (recul d'horloge) ne peuvent poser « une horloge » que si le modèle choisit une référence ; HYP-15 demande de dire quelle horloge sert chaque acteur. L1 suffit pour la gateway mais ne dit pas ce que fait Orion. L3 étend la question à IDE-04 et ENR-02.

Obligations : `FRA-04`, `IDE-04`, `ENR-02`, `VIE-03`. Lots : `TIM-00`, `TIM-01`, `TIM-09`, `PROP-IDE`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : HYP-15, AUD-03 K-13, AUD-03 K-15.

### AMB-22 · « Période de validité courante » et « instant courant » d'un certificat PQ : unité, instant et fréquence de lecture

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-10 (proposée) | IDX-A-16 |

Énoncés (source `fced071d`).

- `C-03.4-31` · contrat l. 528-529 : « - `not_before_unix <= not_after_unix`, une durée de 825 jours au plus et la »
- `C-03.4-32` · contrat l. 528-529 : « période de validité courante, par comparaisons vérifiées sans soustraction ; »
- `C-03.4-10` · contrat l. 504 : « \| `not_before_unix` \| début de validité \| »
- `C-04.5-01` · contrat l. 737 : « \| dérive maximale de l'horloge \| ±30 secondes \| »
- `R-WIRE2` · ROTATION l. 4082-4084 : « l'empreinte demandée est autorisée à l'instant courant et correspond à la leaf »
- `R-CLOCK-ONE` · ROTATION l. 1240-1241 : « Le client prend une seule valeur d'horloge au début de la validation et »

Lectures admissibles.

- **L1** : La validité est évaluée une fois par connexion (à l'ouverture mTLS) et de nouveau à la requête, avec une seule lecture d'horloge par validation ; les valeurs `not_before_unix` et `not_after_unix` sont en secondes depuis l'époque Unix, bornes incluses.
- **L2** : La validité est évaluée à chaque étape où le certificat est cité (requête, confirmation, commit, `release`, renouvellement), chacune avec sa lecture d'horloge ; une expiration entre l'ouverture et la mutation est détectée.
- **L3** : La dérive de ±30 s s'applique aussi à la validité (un certificat expire 30 s plus tard) ou jamais ; l'unité et le sens des comparaisons « sans soustraction » aux bords ne sont pas dits.

Effets. Détermine les points de réévaluation de l'état de confiance de la question Q-07 : AUD-07 relève que « instant courant » est non défini (E-07) et que l'instant de relecture est non nommé aux points P07, P15, P18. L1 et L2 changent le sort d'une transaction en vol qui traverse une expiration (IDE-03, IDE-04, ETAT-07). Concerne TAM-09, TLA-08.

Obligations : `IDE-04`, `IDE-03`, `ETAT-07`. Lots : `TAM-02`, `TAM-09`, `TLA-08`, `PROP-IDE`, `TIM-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-07 E-07, AUD-07 P07, AUD-07 P15, AUD-07 P18, Q-07.

### AMB-23 · Bornes du délai de confirmation : « strictement positif » (réponse) contre [1, 45] s (Orion) ; borne de la gateway

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-11 (proposée) | IDX-A-01, IDX-C-08 |

Énoncés (source `fced071d`).

- `C-07.2-10` · contrat l. 1024 : « \| `confirmation_timeout_secs` \| strictement positif \| »
- `C-07.2-14` · contrat l. 1030 : « **Orion accepte `confirmation_timeout_secs` seulement dans `[1, 45]` secondes.** »
- `C-07.2-18` · contrat l. 1030-1032 : « légitime ; elle n'est jamais ramenée silencieusement à une borne. Orion refuse »
- `C-04.5-12` · contrat l. 748 : « \| délai de confirmation WireGuard \| 45 secondes, refusé hors borne par Orion \| »
- `C-13-73` · contrat l. 2303-2304 : « signature ML-DSA-87 gateway. Il exige ensuite »

Lectures admissibles.

- **L1** : La table de la réponse décrit la syntaxe du champ (entier non nul) ; la borne de politique `[1, 45]` est imposée par Orion seulement ; une gateway est libre d'émettre toute valeur strictement positive et Orion refuse hors borne.
- **L2** : La gateway s'impose aussi `[1, 45]` à l'émission ; une réponse hors borne émise par une gateway honnête est un défaut de la gateway ; « strictement positif » est un simple rappel de syntaxe.
- **L3** : Le délai de 45 s du tableau 4.5 est la valeur nominale émise ; l'absence de borne basse au tableau 4.5 laisse la gateway libre d'émettre 1 s.

Effets. FIL-03 est formulée côté Orion ; le contrat d'une gateway qui émet 46 ou 0 n'est pas un énoncé de FIL-03. Change l'ensemble des réponses signées valides à considérer dans TAM-04 et TIM-02 (un adversaire gateway signe une valeur hors borne).

Obligations : `FIL-03`, `AUT-01`. Lots : `TIM-02`, `TLA-04`, `TAM-04`.

Références : AUD-03 FIL-03.

### AMB-24 · Événements déclencheurs de renégociation d'Orion (« détecté par le poste », « incident déclaré par l'opérateur »)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-06 | IDX-C-64 |

Énoncés (source `fced071d`).

- `C-00-25` · contrat l. 273 : « Politique de renouvellement : 24 h, plus événements »
- `C-12.3-29` · contrat l. 1909-1911 : « - reconnexion utilisateur ; »
- `C-12.3-30` · contrat l. 1909-1912 : « - changement de réseau détecté par le poste ; »
- `C-12.3-31` · contrat l. 1909-1913 : « - rotation de l'identité cliente ; »
- `C-12.3-32` · contrat l. 1909-1914 : « - incident déclaré par l'opérateur. »
- `C-12.3-33` · contrat l. 1916-1918 : « rapporte plus de handshake réussi depuis 150 secondes alors que le tunnel est »

Lectures admissibles.

- **L1** : Les quatre événements (reconnexion utilisateur, changement de réseau détecté par le poste, rotation de l'identité cliente, incident déclaré par l'opérateur) sont des entrées non déterministes du modèle d'Orion, sans condition sur le temps ni sur l'état ; le modèle les laisse libres à chaque instant.
- **L2** : Chaque événement ne déclenche une renégociation que dans un état précis (tunnel `Up` en `ml_kem`) ; en `static_psk`, en `preparing` ou en erreur il n'a aucun effet, et « incident déclaré par l'opérateur » n'a pas de canal défini côté Orion.

Effets. Détermine l'ensemble des exécutions de renouvellement (TLA-09, VIE-02) et le sens de « 24 h, plus événements » (C-00-25) : le seul seuil de durée est celui de 80 %. L'événement « incident déclaré » n'a ni canal ni acteur dans le contrat.

Obligations : `VIE-02`, `VIE-03`. Lots : `TLA-09`, `TIM-04`, `TAM-10`.

Références : AUD-03 VIE-02.

### AMB-25 · « Aucun rollback après son émission » : émission du commit = signature, envoi ou fin d'écriture

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-13 (proposée) | IDX-B-37, IDX-C-13 |

Énoncés (source `fced071d`).

- `C-11-02` · contrat l. 1516-1517 : « **Le commit signé est le point de non-retour.** Il n'existe aucun rollback »
- `C-11.2-07` · contrat l. 1595 : « 5. signer le commit — point de non-retour ; »
- `C-11.2-08` · contrat l. 1596-1597 : « 6. détruire les données de restauration et, sans changer la génération, passer »
- `C-11.2-09` · contrat l. 1596-1597 : « en `committed` pour `ml_kem` ou `configured_static` pour `static_psk` ; »
- `C-11.2-10` · contrat l. 1598 : « 7. envoyer le commit ; »
- `C-11.2-11` · contrat l. 1599 : « 8. fermer la connexion QUIC après la fin d'écriture du flux. »
- `C-11.2-24` · contrat l. 1616-1617 : « échec **après la signature réussie de l'étape 5** ne retombe jamais sur le slot. Le tunnel »
- `C-11.1-49` · contrat l. 1580-1582 : « restauration sont détruites au moment où le commit est signé, et non après une »

Lectures admissibles.

- **L1** : L'émission est la signature (étape 5) : toute défaillance à partir de l'étape 5 est sans rollback ; un échec lors de la destruction des données de restauration, du changement d'état (étape 6) ou de l'envoi (étape 7) laisse le slot dans son état courant (candidat conservé), jamais restauré.
- **L2** : L'émission est l'envoi du commit (étape 7) : entre la signature et l'envoi, un échec de l'étape 6 est encore « avant l'émission » et peut déclencher un rollback sûr, alors que « ne retombe jamais sur le slot » (C-11.2-24) vise seulement les échecs après la signature ; les deux phrases ne se recouvrent pas.
- **L3** : L'émission est la fin d'écriture du flux (étape 8) : la perte d'un commit signé non encore écrit autorise la restauration du slot précédent, ce qui reproduit la double sémantique de la v4 que le contrat veut supprimer.

Effets. ETAT-06 (« après la signature, la perte du commit ... ne déclenchent pas de rollback ») et ETAT-05 (restauration avant le point de non-retour) n'ont pas la même frontière selon la lecture ; le catalogue reprend « la signature » (cat. ETAT-06) et AUD-03 K-03 relève l'écart de quantificateur. Le sort d'un échec entre signature et envoi (étape 6) n'est pas dit : sous L1 le slot reste `preparing` ou passe `committed` selon l'avancement, sous L2 il est restauré. Les modèles TLA-04, TLA-05 et la trace Rust (RUST-04) doivent fixer cette frontière.

Obligations : `ETAT-06`, `ETAT-05`, `ETAT-02`. Lots : `SPEC-EVENTS`, `PROP-ETAT`, `TLA-04`, `TLA-05`, `TAM-04`, `RUST-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1 pour la sûreté du point de non-retour (aucune restauration après la signature) ; la lecture la plus prudente pour la sûreté du plancher est la même (plancher persisté avant la signature).

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-06 : après un échec du second bloc suivant la signature, le Rust ne restaure rien (le commit signé est écarté sans émission, plancher élevé), conforme à L1.

Références : AUD-03 K-03.

### AMB-26 · Trois numérotations d'étapes coexistantes (§1, §13/§12.3/§11.5, §11.2) : « étape 7 » désigne trois événements

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-13 (proposée) | IDX-B-15 |

Énoncés (source `fced071d`).

- `C-01-22` · contrat l. 385-395 : « Le protocole suit cette règle d'ordre : »
- `C-01-23` · contrat l. 393 : « 7. prouver des **deux côtés** qu'un handshake WireGuard a réussi après la pose ; »
- `C-13-63` · contrat l. 2288-2289 : « Immédiatement avant la mutation, Helios mémorise l'observation de handshake du »
- `C-12.3-50` · contrat l. 1947-1948 : « PSK à l'étape 6, avant d'envoyer la réponse ; Orion pose le sien à l'étape 7, »
- `C-12.3-51` · contrat l. 1948-1949 : « PSK à l'étape 6, avant d'envoyer la réponse ; Orion pose le sien à l'étape 7, »
- `C-11.5-03` · contrat l. 1677 : « \| slot WireGuard \| nouveau PSK, définitif \| nouveau PSK, posé à l'étape 7 \| »
- `C-11.2-10` · contrat l. 1598 : « 7. envoyer le commit ; »

Lectures admissibles.

- **L1** : Chaque section a sa numérotation propre et les renvois « étape n » sont locaux à leur section ; aucune correspondance n'est à poser entre les neuf étapes de §1, les neuf étapes de §13 (pose gateway = 6, pose Orion = 7, preuve = 8) et les huit opérations de commit de §11.2.
- **L2** (fail-closed, étiquette du producteur) : La numérotation de §13 est la référence du contrat : « étape 6 » (pose gateway), « étape 7 » (pose Orion) et « étape 8 » (preuve) valent dans §12.3 et §11.5 ; la liste de §1 est un résumé qui doit se lire à travers elle (décalage de deux pour les étapes 4 et 5 de §1).

Effets. SPEC-EVENTS doit nommer les événements sans numéros ; un modèle qui reprend « étape 7 » de §1 (preuve de handshake) ou de §13 (pose Orion) ou de §11.2 (envoi du commit) change la sémantique. Aucune lecture ne change un verdict si les événements sont nommés ; le risque est une erreur de transcription entre lots. Les lignes de §11.2 imbriquent encore deux opérations (4a/4b, 6a/6b) sous un même numéro.

Obligations : `ETAT-02`, `ETAT-03`, `AUT-03`. Lots : `SPEC-EVENTS`, `RUST-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

### AMB-27 · Causes de rollback « si, et seulement si » : liste fermée contre causes hors liste

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-13 (proposée) | IDX-B-08 |

Énoncés (source `fced071d`).

- `C-11.3-01` · contrat l. 1636-1637 : « Helios restaure le slot précédent si, et seulement si, l'un de ces événements »
- `C-11.3-04` · contrat l. 1636-1640 : « - la lecture de la confirmation échoue ou la connexion se ferme ; »
- `C-11.3-13` · contrat l. 1648-1649 : « aussi son état en cas d'échec de `sync_peers`. Après un rollback survenu après »
- `C-11.2-22` · contrat l. 1614-1615 : « Tout échec avant que l'étape 5 ait produit une signature valide — y compris »
- `C-11.2-23` · contrat l. 1615-1616 : « précédent est restauré seulement si la génération est toujours courante. Un »
- `C-11.1-47` · contrat l. 1577-1578 : « génération et la même transaction. Sinon il est un no-op. »
- `C-13-67` · contrat l. 2295-2296 : « Une erreur de pose refuse la négociation avec `internal` et ne produit aucune »
- `C-12.1-07` · contrat l. 1752-1756 : « - toute libération ou rollback de PSK déclenché par une fermeture de connexion ; »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : La liste est exhaustive pour les événements de protocole listés : tout rollback gateway a pour cause un des huit événements ; l'échec de `sync_peers`, l'erreur de pose (`internal`), l'échec d'interrogation du backend et la génération non courante sont soit des sous-cas de ces événements (« la réponse ne peut pas être envoyée »), soit des restaurations du backend qui ne sont pas des rollbacks de slot.
- **L2** : La liste vaut pour les événements postérieurs à une pose réussie : une pose ratée ou un échec avant la pose relève d'un autre chemin (refus sans pose, rollback no-op) hors liste, sans contradiction.
- **L3** : La liste est une exigence exclusive qui interdit tout autre rollback : l'erreur de pose, l'échec d'interrogation du backend et l'échec de `sync_peers` sont des écarts du contrat ; la fermeture de connexion (cause) coexiste avec « aucune libération ou rollback déclenché par une fermeture » (§12.1).

Effets. ETAT-05 (échec, timeout et annulation restaurent le slot) change de domaine : sous L3 tout rollback hors liste est une violation, sous L1 et L2 il est conforme. AUD-03 K-04 relève la même formulation exclusive. La fermeture comme cause avant la signature, mais non après (§12.1), oblige à lire « fermeture » selon l'instant (cf. AMB-25).

Obligations : `ETAT-05`, `ETAT-06`, `VIE-08`. Lots : `PROP-ETAT`, `TLA-05`, `RUST-04`, `EXP-05`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-24 : le code déclenche le rollback pour des causes hors de la liste, toutes avant la signature ; indice d'une lecture non exclusive (L1 ou L2), non du sens du texte.

Références : AUD-03 K-04, REN-02.

### AMB-28 · Destruction des données de restauration : « au moment où le commit est signé » ou à l'étape 6

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | instant ou ordre non fixé | Q-13 (proposée) | IDX-B-08, IDX-C-04 |

Énoncés (source `fced071d`).

- `C-11.1-49` · contrat l. 1580-1582 : « restauration sont détruites au moment où le commit est signé, et non après une »
- `C-11.2-08` · contrat l. 1596-1597 : « 6. détruire les données de restauration et, sans changer la génération, passer »
- `C-13-62` · contrat l. 2283-2284 : « Le slot précédent est conservé en mémoire dans la transaction, jusqu'à la »
- `C-12.2-43` · contrat l. 1861-1862 : « et l'ancien n'existe plus qu'en mémoire de transaction, comme donnée de »
- `C-16-09` · contrat l. 2635 : « \| slot précédent conservé pour rollback \| à la signature du commit, ou après restauration \| »

Lectures admissibles.

- **L1** : La destruction est atomique avec la signature : à l'instant où le commit est signé, la donnée de restauration n'existe plus (étape 5 et 6a indivisibles pour l'observateur de l'état du slot).
- **L2** : La destruction est l'étape 6a, postérieure à la signature (5) et antérieure à l'envoi (7) : entre 5 et 6a existe un instant où le commit est signé et où la donnée de restauration existe encore, mais où aucun rollback n'est permis.
- **L3** : « Détruit » (§11.1) et « effacé » (§16) ne sont pas équivalents : détruit = n'est plus référencé, effacé = écrasé en mémoire ; le rollback sans effet (génération non courante) laisse la donnée non effacée.

Effets. Distingue deux états observables entre 5 et 6a, que les modèles de commit doivent représenter ou fusionner (TLA-04, TLA-05) ; sans effet sur le verdict de ETAT-06 si le rollback est interdit après 5. Le vocabulaire (détruit/effacé) se rattache à AMB-53 pour CLE-05.

Obligations : `ETAT-05`, `ETAT-06`, `CLE-05`. Lots : `TLA-04`, `TLA-05`, `RUST-06`.

Références : Q-13.

### AMB-29 · Élévation du plancher : à l'étape 4 avant la signature ou à « un commit réussi » ; « plus fort » que quoi

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-08 | IDX-B-11 |

Énoncés (source `fced071d`).

- `C-14-07` · contrat l. 2356-2357 : « Un commit réussi élève le plancher au mode utilisé, et la persistance précède la »
- `C-14-08` · contrat l. 2356-2357 : « Un commit réussi élève le plancher au mode utilisé, et la persistance précède la »
- `C-11.2-05` · contrat l. 1593-1594 : « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et »
- `C-11.2-06` · contrat l. 1593-1594 : « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et »
- `C-11.5-05` · contrat l. 1679 : « \| plancher \| élevé et persisté \| inchangé \| »
- `C-11.2-30` · contrat l. 1622-1625 : « qui monte alors que le client ne verra jamais le commit reste **exact** : le »
- `C-11.2-31` · contrat l. 1623-1625 : « que le plancher enregistre — une capacité démontrée, pas une session réussie. Un »

Lectures admissibles.

- **L1** : Le plancher est élevé et persisté à l'étape 4 (avant la signature) au mode de la transaction si celui-ci est strictement plus fort que le plancher courant du pair ; « un commit réussi » désigne un commit qui atteint l'étape 4, y compris si le commit n'est jamais signé ni livré ; l'élévation survit à l'échec ultérieur.
- **L2** : « Un commit réussi » (§14) est un commit signé et livré : l'élévation est la conséquence d'un commit réussi, ce qui contredit l'ordre « persistance avant signature » ; l'élévation à l'étape 4 est une pré-élévation conditionnelle annulable si la signature échoue.
- **L3** : « Si le mode est plus fort » compare le mode de la requête au plancher du pair ; un mode égal ne déclenche ni élévation ni persistance ; le contrat ne dit pas si la persistance a lieu sans élévation (écriture inutile ou nécessaire à la durabilité).

Effets. ETAT-04 et ETAT-09 : le « plancher durable avant la signature » n'est établi que sous L1 ; sous L2 un échec de signature après persistance laisse un plancher élevé sans commit, ce que le contrat revendique « exact » (C-11.2-30). Cette lecture dépend de la définition de « persisté » (AMB-30). La contradiction littérale §14 / §11.2 est renvoyée à AUD-04 (REN-03).

Obligations : `ETAT-04`, `ETAT-09`, `ETAT-08`. Lots : `PROP-ETAT`, `TLA-04`, `TLA-06`, `EXP-06`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-08, AUD-03 L-01, REN-03.

### AMB-30 · « Persisté », « durable » et « synchronisation disque » : portée de la durabilité (fichier, répertoire, redémarrage)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **bloquante** | terme non défini | Q-08 | IDX-B-11, IDX-C-18 |

Énoncés (source `fced071d`).

- `C-11.2-06` · contrat l. 1593-1594 : « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et »
- `C-11.2-28` · contrat l. 1622 : « La persistance du plancher précède la signature, et c'est délibéré. Un »
- `C-14-08` · contrat l. 2356-2357 : « Un commit réussi élève le plancher au mode utilisé, et la persistance précède la »
- `C-14-12` · contrat l. 2361-2362 : « explicite de `network.toml` puis un redémarrage de `heliosd`, qui supprime »
- `C-12.5-01` · contrat l. 2122-2123 : « Un PSK négocié n'est jamais persisté. Un redémarrage de `heliosd` relit »
- `C-12.3-101` · contrat l. 2042-2043 : « L'âge d'un PSK n'est **pas persisté** : il vit dans l'état runtime de la »
- `C-17.1-27` · contrat l. 2683 : « \| downgrade réseau \| planchers persistants des deux côtés \| »
- `C-15.2-70` · contrat l. 2507-2508 : « l'invitation `consumed` et synchronise ce registre **avant** d'émettre un »

Lectures admissibles.

- **L1** : « Persister et attendre la synchronisation disque » est une écriture atomique de `network.toml` suivie d'un `fsync` du fichier (et du répertoire) ; après retour, la valeur survit à tout redémarrage ordinaire, à un crash du processus et à une coupure de courant ; seule la restauration d'un instantané plus ancien ou une altération externe l'efface (Q-08).
- **L2** : La persistance est celle du backend de fichiers de la gateway sans garantie de durabilité du système de fichiers : « synchronisation » désigne l'appel système de synchronisation ; la durabilité réelle est une hypothèse sur le support de stockage (HYP-05), non une propriété du protocole.
- **L3** : Le plancher « persisté » est un état durable distinct du plancher runtime : le redémarrage « supprime l'état runtime plus fort » (§14) et relit le plancher du fichier ; l'élévation persistée sans édition de `network.toml` n'est pas relue au démarrage, ou l'est sans condition ; « durable » (catalogue ETAT-08) n'est pas « persisté » (contrat).

Effets. ETAT-04 (« durable avant la signature, une panne ne valide jamais un commit dont le plancher manque ») et ETAT-08 (le redémarrage conserve le plancher durable) ne se formulent qu'avec un modèle de panne choisi : ce qui est durable après l'étape 4 (L1), ce qui dépend d'une hypothèse de stockage (L2), ce qui est relu au redémarrage (L3). La question Q-08 distingue l'interruption d'une écriture, la restauration administrative et l'altération. Sans choix, ENR-04, ETAT-04, ETAT-08 et EXP-06 n'ont pas de modèle de panne.

Obligations : `ETAT-04`, `ETAT-08`, `ENR-04`, `ETAT-09`. Lots : `PROP-ETAT`, `TLA-06`, `TLA-07`, `EXP-06`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-07 (retiré) : synchronisation disque présente dans `private_file.rs` ; la garantie du système de fichiers reste hors lecture.

Références : Q-08, HYP-05, DEC-12.

### AMB-31 · « La gateway refuse toute connexion suivante » : pair concerné et condition formelle

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-08 | IDX-B-11 |

Énoncés (source `fced071d`).

- `C-11.5-20` · contrat l. 1715 : « Le plancher monte pour une session qu'Orion compte comme échouée. Si l'opérateur »
- `C-11.5-21` · contrat l. 1715-1719 : « gateway refuse toute connexion suivante, avec `rejected` et sans motif sur le »
- `C-14-04` · contrat l. 2352-2354 : « sous ce plancher **avant** de poser un slot, avec `rejected` — la v4 répondait »
- `C-14-11` · contrat l. 2360-2362 : « adopte le plancher runtime le plus fort. Une baisse exige une édition locale »

Lectures admissibles.

- **L1** : Seules les connexions du pair dont le plancher a été élevé et dont le mode demandé est strictement inférieur au plancher sont refusées (`rejected`) ; les autres pairs ne sont pas concernés.
- **L2** : Toute connexion suivante du client concerné est refusée, quel que soit le mode demandé, tant que le profil client n'est pas remis à niveau (par exemple après baisse du mode du profil, quel que soit le mode demandé).
- **L3** : La condition est le critère de plancher de §14 (mode demandé < plancher du pair), l'effet décrit en §11.5 n'étant qu'un cas particulier ; la phrase « toute connexion suivante » n'ajoute pas de règle.

Effets. Population de la propriété de plancher (ETAT-09, TAM-09) : L2 est strictement plus forte que L1. Le catalogue exige « les deux côtés refusent la baisse réseau du mode » sans dire si un pair peut être refusé pour un mode égal ou supérieur.

Obligations : `ETAT-09`, `ETAT-04`. Lots : `PROP-ETAT`, `TLA-06`, `TLA-07`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L3

Références : Q-08.

### AMB-32 · Génération épuisée : issue de la réadmission, « baseline », « cache PSK runtime » non définis

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | comportement sur erreur | Q-13 (proposée) | IDX-B-12 |

Énoncés (source `fced071d`).

- `C-11.1-03` · contrat l. 1522-1523 : « mutation logique de son slot. Son débordement est une erreur ferme de service, »
- `C-11.1-07` · contrat l. 1527-1528 : « Si le compteur est épuisé au moment d'une révocation, le retrait reste »
- `C-11.1-12` · contrat l. 1531-1532 : « aucune réadmission ni écriture backend décidée par une ancienne transaction ne »
- `C-11.1-14` · contrat l. 1535-1536 : « La transition de révocation et l'effacement du cache PSK runtime sont une seule »
- `C-11.1-16` · contrat l. 1537-1538 : « acquis avant la mutation. Une réadmission ne réutilise jamais la baseline de »
- `C-11.1-24` · contrat l. 1548 : « \| `revoked` \| `generation` \| pair retiré ; état terminal jusqu'à une nouvelle admission locale \| »
- `C-11.2-09` · contrat l. 1596-1597 : « en `committed` pour `ml_kem` ou `configured_static` pour `static_psk` ; »

Lectures admissibles.

- **L1** : Le compteur de génération est une propriété du processus : une réadmission après épuisement est possible seulement après redémarrage de `heliosd` (le compteur repart de zéro avec tous les slots) ; `revoked` reste terminal jusqu'à ce redémarrage, et « nouvelle admission locale » est une admission par `peer add` suivie d'un redémarrage.
- **L2** (fail-closed, étiquette du producteur) : Une réadmission peut avoir lieu sans redémarrage mais ne réutilise jamais le compteur : le pair reçoit un nouveau slot dans un état `revoked` sans transition possible tant que le compteur est à son maximum ; le pair est définitivement inutilisable pour la durée du processus.
- **L3** : L'incrément « avant toute mutation » (C-11.1-02) a des exceptions : l'étape 6 de §11.2 passe en `committed` sans changer la génération, et à l'épuisement l'incrément est impossible ; l'« erreur ferme » n'a ni code ni effet sur le pair.

Effets. ETAT-01 (le débordement ne réutilise aucun jeton) et ETAT-07 (révocation en fin d'espace de générations) ont des états atteignables différents : sous L1 l'état terminal est levé par un événement externe, sous L2 il ne l'est jamais. La portée est locale (espace de 2^64 valeurs) ; elle compte pour la couverture d'ETAT-07 dans TLA-08.

Obligations : `ETAT-01`, `ETAT-07`. Lots : `TLA-01`, `TLA-08`, `RUST-03`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

### AMB-33 · « Priorités » de §11.1 : rang d'arbitrage ou numérotation ; états de départ de chaque priorité

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-13 (proposée) | IDX-B-13 |

Énoncés (source `fced071d`).

- `C-11.1-33` · contrat l. 1561 : « Les priorités sont normatives : »
- `C-11.1-34` · contrat l. 1563-1564 : « 1. `peer remove` incrémente la génération, passe en `revoked`, détruit candidat »
- `C-11.1-36` · contrat l. 1566-1567 : « 2. Un `release` reçu dans WireGuard retire seulement un état `committed` dont »
- `C-11.1-37` · contrat l. 1566-1568 : « il nomme exactement le propriétaire. Pendant `preparing`, la commande est »
- `C-11.1-38` · contrat l. 1566-1569 : « un no-op : seule la garde de rollback de la transaction peut restaurer »
- `C-11.1-41` · contrat l. 1571 : « 3. Échéance et récupération constatées pendant `preparing` sont mémorisées. »
- `C-11.1-46` · contrat l. 1577-1578 : « 5. Un rollback n'est exécuté que si l'état est encore `preparing` avec la même »
- `C-11.1-17` · contrat l. 1538-1539 : « les PSK courants sont relus sous le sérialiseur du slot ; les attentes de »
- `C-11.1-26` · contrat l. 1550-1551 : « `preparing` remplace l'ancien nom `active`. Dès l'installation, le candidat est »
- `C-11.1-23` · contrat l. 1547 : « \| `preparing` \| `generation`, transaction candidate, état précédent, observation WireGuard initiale, délai, événement différé éventuel \| candidat posé ; précédent conservé seulement pour rollback \| »

Lectures admissibles.

- **L1** : Les cinq priorités sont un ordre d'arbitrage entre opérations concurrentes : à égalité d'accès au sérialiseur, la priorité 1 (`peer remove`) l'emporte sur la priorité 2, etc. ; la cinquième est une garde, pas une opération, et le tableau ne liste aucune transition.
- **L2** : Les « priorités » sont des règles de comportement par opération ; elles s'appliquent dans l'ordre d'arrivée par le sérialiseur sans préemption : « prioritaire » signifie que l'effet de l'opération est conservé quel que soit l'ordre (idempotence), pas qu'elle passe devant les autres dans la file.
- **L3** : `preparing` couvre deux moments distincts : la réservation (génération incrémentée, mode et PSK relus) et l'installation (propriété logique du candidat) ; les priorités 2 (release) et 3 (échéance) ne disent pas à quel moment elles s'appliquent, ni ce que fait un `release` reçu en `empty` ou `revoked`.

Effets. Détermine la forme du modèle de transitions de TLA-01 (une file arbitrée ou un ordre quelconque avec confluence) et les traces à explorer en ETAT-07 : une révocation concurrente à une pose est sûre sous L2 seulement si les effets sont confluents. Le tableau des états ne contient pas de transition ; elles sont portées par des phrases dispersées.

Obligations : `ETAT-01`, `ETAT-07`, `ETAT-05`, `VIE-04`. Lots : `SPEC-STATE`, `TLA-01`, `TLA-02`, `TLA-08`, `RUST-03`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 K-04.

### AMB-34 · Sérialiseur « de toutes les opérations qui peuvent modifier le pair » : redémarrage, commit côté Orion, effets Orion

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-13 (proposée) | IDX-B-14 |

Énoncés (source `fced071d`).

- `C-11.1-29` · contrat l. 1554-1557 : « Toutes les opérations qui peuvent modifier le pair passent par **le même »
- `C-12.2-45` · contrat l. 1865 : « Toutes les causes du tableau empruntent le sérialiseur de §11.1. « Atomique » »
- `C-12.2-17` · contrat l. 1829 : « \| redémarrage de `heliosd` ([§12.5](#125-redémarrage-de-la-gateway)) \| tous les slots vidés \| PSK conservé jusqu'à renégociation \| »
- `C-11.1-31` · contrat l. 1558-1559 : « verrou, mais toute écriture backend est validée par un compare-and-swap sur la »

Lectures admissibles.

- **L1** : Le sérialiseur est par clé WireGuard dans le processus de la gateway ; le redémarrage de `heliosd` n'est pas une opération du pair mais la fin du processus (il vide l'état) ; les effets côté Orion ne passent par aucun sérialiseur et ne sont pas ordonnés avec ceux de la gateway.
- **L2** : Toutes les causes de retrait du tableau §12.2 (redémarrage compris) empruntent le sérialiseur ; une instance ré-initialisée par le redémarrage rejoue la table des pairs sous le même sérialiseur : le redémarrage est donc une opération sérialisée qui précède toute autre.

Effets. Place du redémarrage dans le modèle de transitions de TLA-07 (événement externe ou transition sérialisée) ; sans effet sur la sûreté d'ETAT-01. Les opérations d'Orion sont hors sérialiseur : TLA-09 doit en modéliser l'ordre propre.

Obligations : `ETAT-01`, `ETAT-08`. Lots : `TLA-01`, `TLA-07`, `TLA-09`.

### AMB-35 · Acteur de la fermeture QUIC : la gateway après l'écriture (étape 8) ou Orion après vérification du commit

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | autre | Q-13 (proposée) | IDX-B-09 |

Énoncés (source `fced071d`).

- `C-11.2-11` · contrat l. 1599 : « 8. fermer la connexion QUIC après la fin d'écriture du flux. »
- `C-12.1-01` · contrat l. 1745-1746 : « Après avoir vérifié le commit, Orion **ferme explicitement la connexion QUIC** »
- `C-12.1-02` · contrat l. 1746-1747 : « avec une fermeture applicative propre. La gateway libère les ressources de la »
- `C-12.1-03` · contrat l. 1749 : « Cette fermeture n'a **aucun effet sur le slot PSK**. C'est l'inverse exact de la »
- `C-07.4-03` · contrat l. 1064-1065 : « terminée, puis **ferme la connexion QUIC**. »
- `C-01-25` · contrat l. 395 : « 9. **fermer la connexion QUIC**. »
- `C-13-95` · contrat l. 2338 : « Orion vérifie le commit, déclare `TunnelState::Up`, puis ferme la connexion. »

Lectures admissibles.

- **L1** : Les deux fermetures existent : la gateway ferme après la fin d'écriture du flux (étape 8 de §11.2) ; Orion ferme explicitement après vérification (C-12.1-01) ; la première fermeture gagne et la seconde est sans effet ; « cette fermeture n'a aucun effet sur le slot » vaut pour les deux.
- **L2** : Orion est seul acteur de la fermeture (« ferme explicitement ») ; l'étape 8 de §11.2 décrit ce que la gateway fait de son côté (libération des ressources) sans fermer ; la gateway ne ferme que sur `rejected`.
- **L3** : La fermeture par Orion peut intervenir avant la vérification du commit (alors la fermeture est une cause d'abandon côté Orion) ; l'ordre « vérifier, puis fermer » n'est pas imposé à la gateway.

Effets. Une fermeture avant la fin de l'envoi peut perdre le commit : ETAT-06 (la fermeture ne déclenche pas de rollback après signature) est satisfaite dans les trois cas, mais l'ensemble des traces de perte du commit (§11.5) change. Touche TLA-04 et RUST-04.

Obligations : `ETAT-06`, `VIE-05`. Lots : `TLA-04`, `TLA-12`, `RUST-04`.

Indice Rust (jamais fixe le sens du texte) : AUD-08 D-32 : Orion ferme avant la vérification du commit et avant `Up` (écart signalé).

### AMB-36 · Moment de la consommation du challenge (réception, décision d'acceptation, dernier contrôle) et sens d'« accepté »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-05 | IDX-B-16, IDX-A-26 |

Énoncés (source `fced071d`).

- `C-06.1-12` · contrat l. 917-918 : « 5. Il est **consommé atomiquement** au moment où la gateway accepte la requête »
- `C-06.1-13` · contrat l. 918-919 : « qui le porte : la consommation et la décision d'acceptation sont la même »
- `C-06.1-18` · contrat l. 925 : « succès le consomme, un refus ferme la connexion et détruit le challenge. »
- `C-13-02` · contrat l. 2192 : « H->>H: challenge consommé, pair, empreintes, gateway visée, signature, plancher »
- `C-13-37` · contrat l. 2255 : « 3. challenge présent dans l'état de la connexion, non expiré, non consommé ; »
- `C-13-47` · contrat l. 2265-2266 : « 12. **consommation atomique du challenge** et réservation de la génération, »
- `C-01-22` · contrat l. 385-395 : « Le protocole suit cette règle d'ordre : »

Lectures admissibles.

- **L1** : Consommation = décision d'acceptation, c'est-à-dire le douzième contrôle de l'Étape 4 (après signature et plancher) : un challenge n'est détruit par consommation que sur succès ; sur refus à un rang antérieur il est détruit avec la connexion (règle 7) ; le contrôle 3 vérifie seulement « non consommé ».
- **L2** (suivie par le Rust, indice AUD-08) : Consommation dès la lecture de la première requête applicative (avant tout contrôle) : le challenge est consommé même si la requête est refusée ; « accepter » est un événement séparé (`RequestAccepted`) qui suit les douze contrôles ; il existe un intervalle où le challenge est consommé sans acceptation.
- **L3** : Consommation au contrôle 3 (« présent, non expiré, non consommé » est le test-et-prise) ; le contrôle 12 ne fait que réserver la génération ; le diagramme (challenge consommé en premier) suit cette lecture.

Effets. Q-05 : il faut fixer les points de trace `ChallengeConsumed` et `RequestAccepted`. L1 identifie les deux événements ; sous L2 la propriété FRA-02 (au plus une acceptation par challenge) reste vraie mais l'événement de consommation est distinct de l'acceptation, et un modèle d'accord injectif ne peut plus lier consommation et acceptation ; L3 déplace la consommation avant la vérification de signature (oracle). Le pilote TAM-FRA-02 est le lot qui tranche la trace ; DEC-14 y subordonne six lots.

Obligations : `FRA-02`, `FRA-01`, `FRA-04`, `AUT-02`. Lots : `TAM-FRA-02`, `TAM-05`, `TLA-02`, `RUST-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Indice Rust (jamais fixe le sens du texte) : L2 : AUD-08 D-10 (la consommation `Option::take` précède validation et décision d'acceptation ; l'atomicité est tenue par construction).

Références : Q-05, AUD-08 D-10, DEC-14.

### AMB-37 · « Élimination » du rejeu authentifié : portée (connexion, gateway, redémarrage, cache secondaire)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-05 | IDX-A-30, IDX-C-12 |

Énoncés (source `fced071d`).

- `C-02.1-05` · contrat l. 420 : « - une **élimination** du rejeu authentifié, et non plus une réduction ; »
- `C-06.2-01` · contrat l. 941-942 : « Le cache de 4096 identifiants de transaction est **conservé**, mais il change de »
- `C-07.1-18` · contrat l. 986 : « La gateway ne vérifie **pas** que `client_nonce` n'a jamais été vu. C'est »
- `C-17.1-05` · contrat l. 2661 : « \| **rejeu d'une requête authentifiée** \| **challenge gateway à usage unique, consommé atomiquement** \| »
- `C-17.2-10` · contrat l. 2706-2707 : « C'est lui qui rend le rejeu impossible »
- `C-06.1-14` · contrat l. 919-920 : « opération, sous le même verrou. Deux requêtes concurrentes portant le même »

Lectures admissibles.

- **L1** : Un rejeu authentifié est une seconde acceptation d'une même requête signée ; il est éliminé sur la connexion qui porte le challenge (un challenge appartient à une connexion, une gateway et un processus) ; une requête rejouée sur une autre connexion ou après redémarrage porte un challenge inconnu et est refusée.
- **L2** : La portée inclut la même requête présentée à une autre gateway (liaison par gateway visée signée), après redémarrage (le challenge ne survit pas) et sans le cache de 4096 identifiants ; `client_nonce` non contrôlé n'ouvre aucune fenêtre parce que le challenge est à usage unique.
- **L3** : « Élimination » est une revendication (security-claim) sans énoncé : l'impossibilité (« impossible et non simplement improbable ») vaut sous l'hypothèse d'un tirage honnête d'un challenge de 32 octets ; deux challenges égaux sur deux connexions de la même gateway ne sont pas exclus structurellement.

Effets. FRA-02 (portabilité entre connexions, redémarrage, cache secondaire, ARBITRAGE-B01) exige la portée ; le contrat ne la donne pas. Population adverse de TAM-05/TAM-FRA-02 : L1 suffit pour une preuve de trace sur une session, L2 exige un modèle multi-gateway et multi-processus, L3 conditionne à HYP-04 (fraîcheur des valeurs honnêtes).

Obligations : `FRA-02`, `FRA-03`, `FRA-01`. Lots : `TAM-FRA-02`, `TAM-05`, `TLA-02`, `TAM-07`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : Q-05, HYP-04, ARBITRAGE-B01.

### AMB-38 · Portée de `protocol`, `rejected` et `internal` ; code des erreurs non nommées (flux, second challenge, limites, repos)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | comportement sur erreur | Q-04 | IDX-A-03, IDX-A-04, IDX-A-05, IDX-B-17, IDX-C-36 |

Énoncés (source `fced071d`).

- `C-05.3-03` · contrat l. 856 : « \| `protocol` \| trame, encodage ou version invalides \| avant toute authentification \| »
- `C-05.3-04` · contrat l. 857 : « \| `rejected` \| demande refusée \| tout refus **avant** installation du slot \| »
- `C-05.3-05` · contrat l. 858 : « \| `internal` \| échec après authentification \| à l'installation du slot ou après \| »
- `C-05.3-06` · contrat l. 860-863 : « `rejected` couvre indistinctement : pair inconnu, empreinte TLS incorrecte, »
- `C-04.2-16` · contrat l. 626-628 : « entrée de la bonne longueur mais non canonique est un refus `rejected`, jamais »
- `C-04.1-18` · contrat l. 567-568 : « flux unidirectionnel. Un second flux est une erreur de protocole et ferme la »
- `C-06.1-09` · contrat l. 912-913 : « connexion détient exactement un challenge. Un second `challenge_request` »
- `C-13-51` · contrat l. 2271 : « Tout échec produit un unique `rejected`, puis ferme la connexion et détruit le »
- `C-13-14` · contrat l. 2225 : « 2. limite de 8 handshakes par IPv4 ou préfixe IPv6 `/64` et par minute ; »
- `C-12.5-24` · contrat l. 2161-2163 : « secondes de repos après un rollback — une reprise à l'intérieur de cette »

Lectures admissibles.

- **L1** : Les trois codes ne couvrent que les erreurs applicatives ; « avant toute authentification » (`protocol`) désigne avant le mTLS terminé ; tous les refus après mTLS et avant l'installation (second flux, second challenge, limites, repos, représentation non canonique) sont `rejected` ; une erreur de transport QUIC (flux, ouverture) se manifeste par une fermeture de connexion sans code public.
- **L2** : `protocol` désigne toute erreur de forme (trame, encodage, version, flux supplémentaire, second `challenge_request`) y compris après le mTLS et avant l'authentification applicative ; `rejected` est réservé aux refus de décision (pair, signature, challenge, plancher) ; la représentation non canonique est `protocol` (encodage invalide) et non `rejected`.
- **L3** : Un refus sans code nommé (dépassement de limite de l'étape 2, reprise pendant le repos, budget épuisé) ferme la connexion silencieusement (aucun message d'erreur applicatif) ; la réponse « uniforme » de §5.3 ne vaut que pour les causes listées de `rejected`.

Effets. OBS-01 (« les codes et formes de rejet ne révèlent pas les motifs privés ») et FIL-01 (rejet avant mutation du slot) changent de domaine : l'ensemble des observables de rejet dépend de la répartition des causes entre les trois codes et de l'absence de code. Q-04 demande de fixer les observables. Les incompatibilités littérales (« tout échec produit un unique `rejected` » contre `protocol`, `internal`) sont renvoyées à AUD-04.

Obligations : `OBS-01`, `FIL-01`, `FRA-04`. Lots : `SPEC-ADVERSARY`, `TAM-11`, `TLA-11`, `RUST-10`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-04, REN-04.

### AMB-39 · « Ne peut pas distinguer ces causes par le code ou la forme de la réponse » : observables couverts (temps, fermeture, quantités)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **bloquante** | observable | Q-04 | IDX-A-06, IDX-C-07 |

Énoncés (source `fced071d`).

- `C-05.3-06` · contrat l. 860-863 : « `rejected` couvre indistinctement : pair inconnu, empreinte TLS incorrecte, »
- `C-05.3-07` · contrat l. 863-864 : « peut pas distinguer ces causes par le code ou la forme de la réponse. »
- `C-05.3-11` · contrat l. 873-874 : « L'uniformité du code ne prétend pas rendre des chemins cryptographiques de »
- `C-05.3-12` · contrat l. 874-875 : « coûts différents strictement constants. La gateway ferme la connexion après »
- `C-17.3-11` · contrat l. 2725-2727 : « Il ne rend pas tous les chemins de rejet strictement constants en temps ; il »
- `C-17.3-12` · contrat l. 2725-2727 : « empêche l'identité admise de choisir un autre pair à sonder »
- `C-17.3-13` · contrat l. 2726-2727 : « autre pair à sonder et borne le nombre »
- `C-17.1-12` · contrat l. 2668 : « \| **énumération des pairs par les erreurs** \| **connexion liée au pair par mTLS, trois codes publics, motifs au journal protégé** \| »

Lectures admissibles.

- **L1** : Observables = le code d'erreur et le format de la réponse (octets de la trame) ; la fermeture est un événement unique après tout refus ; le temps, la taille des échanges et la quantité de trafic sont hors revendication (le contrat dit explicitement qu'il ne rend pas les coûts constants).
- **L2** (fail-closed, étiquette du producteur) : Observables = la trace complète vue par l'observateur réseau (code, forme, moment et ordre de fermeture, nombre de paquets) ; deux exécutions qui diffèrent seulement par un état privé (pair inconnu contre signature invalide) doivent être indistinguables en trace, à l'exception d'un temps non constant que le contrat concède.
- **L3** : Observateurs distincts : le WAN anonyme ne voit que `rejected` ; le pair admis voit en plus `internal` et les statuts de `release` ; l'équivalence ne vaut que pour l'observateur non admis, et l'identité admise est bornée par la résolution mTLS (« ne choisit pas le pair qu'elle sonde »).

Effets. Q-04 : « fixer les observables et les paires d'exécutions à comparer ». L1 donne une propriété de trace sur les messages (Tamarin) ; L2 une équivalence d'observation à définir précisément (temps, fermeture) ; L3 sépare les observateurs. Sans choix, TAM-11 (équivalence observationnelle) et EXP-10 (temps de rejet) n'ont pas d'énoncé. Le catalogue demande de distinguer revendication de trace et mesure temporelle.

Obligations : `OBS-01`, `OBS-02`, `CLE-03`. Lots : `SPEC-ADVERSARY`, `TAM-11`, `EXP-10`, `RUST-10`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : Q-04, AUD-03 K-18, MEN-22.

### AMB-40 · Statuts HTTP du `release` : « ne révèlent jamais l'état du slot » et observateur concerné

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | observable | Q-04 | IDX-A-07, IDX-C-65 |

Énoncés (source `fced071d`).

- `C-07.5-33` · contrat l. 1132 : « Les statuts HTTP sont bornés et ne révèlent jamais l'état du slot : »
- `C-07.5-36` · contrat l. 1138 : « \| `401` \| source non résolue vers un pair admis \| »
- `C-07.5-37` · contrat l. 1139 : « \| `403` \| identité du corps, certificat ou signature refusés \| »
- `C-07.5-40` · contrat l. 1142 : « \| `500` \| écriture du plan de données ou transition interne échouée \| »
- `C-00-14` · contrat l. 266 : « Trois codes seulement ; les motifs restent au journal protégé »
- `C-17.1-12` · contrat l. 2668 : « \| **énumération des pairs par les erreurs** \| **connexion liée au pair par mTLS, trois codes publics, motifs au journal protégé** \| »

Lectures admissibles.

- **L1** : Le statut ne révèle pas l'état du slot : `204` pour toute commande authentifiée (retrait ou no-op) ; les statuts `401`, `403` et `500` concernent l'identité, le canal et une panne, non l'état du slot ; l'état du slot reste privé même si `500` (échec d'écriture) est distinguable de `204` pour un pair authentifié.
- **L2** : « Jamais » vaut pour tout observateur y compris le pair authentifié : `500` (échec d'écriture ou de transition) révèle qu'un slot existait et qu'une transition a échoué ; la phrase est alors contredite par le tableau.
- **L3** : L'observateur visé est celui qui n'est pas le propriétaire de la VIP (autre pair) : seuls les statuts d'un autre pair, sans source résolue, sont uniformes ; `401` (source non résolue) n'est observé que par un client hors tunnel.

Effets. OBS-02 (uniformité entre retrait réussi et commande authentifiée sans effet) : sous L2 aucun modèle ne vérifie la phrase « jamais » sans la reformuler. AUD-03 K-11 relève l'incohérence ; la contradiction littérale 500 / « jamais » est renvoyée à AUD-04 ; l'ambiguïté d'observateur reste ici. Le « trois codes seulement » de §0 (C-00-14) ignore les statuts HTTP.

Obligations : `OBS-02`, `OBS-01`, `VIE-04`. Lots : `TAM-11`, `TLA-10`, `RUST-10`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : Q-04, AUD-03 K-11, REN-05.

### AMB-41 · « Protection du premier handshake contre récolter maintenant, déchiffrer plus tard » : données protégées et horizon

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **bloquante** | observable | Q-03 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-02.1-01` · contrat l. 414-415 : « - une protection du premier handshake contre « récolter maintenant, déchiffrer »
- `C-17.1-01` · contrat l. 2657 : « \| protection du premier handshake \| ML-KEM-1024 avant WireGuard \| »
- `C-17.1-04` · contrat l. 2660 : « \| confusion de pair \| clés WireGuard des deux bouts dans la requête, la réponse et le HKDF \| »
- `C-10-01` · contrat l. 1439 : « Cette section s'applique au mode `ml_kem`. `static_psk` installe exactement le »
- `C-04.4-02` · contrat l. 713 : « **La v5 tranche : ML-DSA-87, catégorie 5, sur toute la PKI de négociation.** »

Lectures admissibles.

- **L1** : La revendication protège le PSK `ml_kem` seul : un adversaire qui enregistre TLS et WireGuard puis casse plus tard la cryptographie classique ne retrouve pas le PSK (confidentialité du secret partagé ML-KEM sous HYP-03 et HYP-14), donc le premier handshake WireGuard reste protégé en tant qu'échange de clés ; elle ne dit rien du contenu des paquets de données déjà chiffrés sous les clés de transport.
- **L2** (fail-closed, étiquette du producteur) : La revendication couvre aussi le trafic WireGuard capturé : le premier handshake et les clés de transport qui en dérivent restent inconnus de l'adversaire tardif ; elle exige un argument de composition avec le handshake WireGuard et ses clés de transport (CMP-03), au-delà du secret symbolique du PSK.
- **L3** : La revendication ne vaut que pour la première connexion (le « premier handshake ») et pas pour les renouvellements ni pour les rekeys ultérieurs (le PSK entre dans chaque handshake mais les clés de transport déjà dérivées n'en dépendent plus) ; l'horizon de sécurité de chaque secret (24 h, ML-KEM) n'est pas fixé.

Effets. Q-03 : le contrat ne fixe pas à lui seul les données observées ni les divulgations autorisées. L1 se prouve en symbolique (CLE-02, TAM-06, TAM-12) ; L2 impose en plus CMP-03 (composition avec le trafic capturé) ; L3 restreint la portée au premier handshake et laisse hors énoncé le renouvellement. Le contrat ne conditionne pas la ligne à un mode (AMB-43). Aucune revendication post-quantique n'est portée par la négociation en `static_psk` (ARBITRAGE-B01 N7).

Obligations : `CLE-02`, `CLE-05`, `CLE-01`. Lots : `SPEC-ADVERSARY`, `TAM-06`, `TAM-12`, `CMP-02`, `CMP-03`, `CMP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : Q-03, AUD-03 K-07, ARBITRAGE-B01 N7, HYP-17.

### AMB-42 · Corrélation de sessions `static_psk` : « ne peut plus relier deux transactions » contre « évaluer » ; métadonnées visibles

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | observable | Q-03 | IDX-C-10 |

Énoncés (source `fced071d`).

- `C-09.1-12` · contrat l. 1411-1413 : « voit une valeur différente à chaque négociation et ne peut plus relier deux »
- `C-09.1-14` · contrat l. 1415-1417 : « donc sa propriété de fond : compromettre le secret compromet toutes les »
- `C-09.1-11` · contrat l. 1410-1411 : « Helios connaît les PSK statiques configurés pour ce pair. Il recalcule »
- `C-17.1-10` · contrat l. 2666 : « \| **corrélation de deux sessions `static_psk`** \| **engagement HMAC lié à la transaction** \| »
- `C-16-11` · contrat l. 2637 : « \| clé HMAC de l'engagement PSK statique \| après calcul, des deux côtés \| »

Lectures admissibles.

- **L1** : L'observateur compare uniquement les valeurs d'engagement HMAC de deux sessions ; il ne peut pas les relier, tant que le PSK statique reste inconnu ; les métadonnées visibles (adresses, identités TLS, tailles, temps) sont hors énoncé.
- **L2** : L'observateur dispose en plus des métadonnées visibles (identités déjà visibles sur le canal) : « ne peut plus relier » signifie que l'engagement n'ajoute aucun signal de corrélation par rapport à ces métadonnées ; le catalogue (CLE-03) demande d'évaluer ce signal, non de l'établir.
- **L3** : La claim est conditionnée par la compromission du PSK statique : à partir de sa divulgation, toutes les sessions passées et futures sont corrélables ou rejouables à volonté ; l'énoncé vaut seulement avant divulgation.

Effets. CLE-03 (Équivalence, Secret, Audit) et TAM-08/TAM-11 : L1 se vérifie par équivalence sur deux systèmes différant du seul PSK ; L2 impose le modèle des métadonnées de MEN-14 ; L3 impose une grille de divulgation (MEN-28). Le contrat n'énumère pas les observables pour cette revendication. AUD-03 K-16 relève « évaluer » contre « ne peut plus relier ».

Obligations : `CLE-03`, `OBS-01`, `CLE-05`. Lots : `SPEC-ADVERSARY`, `TAM-08`, `TAM-11`, `RUST-06`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : Q-03, Q-04, AUD-03 K-16, MEN-14.

### AMB-43 · Revendications et essais non conditionnés au mode (§17.1, §20.1) alors que `static_psk` n'a ni ML-KEM ni HKDF

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | portée d'un mode | Q-12 (proposée) | IDX-A-13, IDX-C-11, IDX-C-35 |

Énoncés (source `fced071d`).

- `C-17.1-01` · contrat l. 2657 : « \| protection du premier handshake \| ML-KEM-1024 avant WireGuard \| »
- `C-17.1-02` · contrat l. 2658 : « \| substitution de `kem_public_key` \| signature ML-DSA-87 de la requête \| »
- `C-17.1-03` · contrat l. 2659 : « \| substitution du ciphertext \| signature ML-DSA-87 de la réponse \| »
- `C-17.1-04` · contrat l. 2660 : « \| confusion de pair \| clés WireGuard des deux bouts dans la requête, la réponse et le HKDF \| »
- `C-10-01` · contrat l. 1439 : « Cette section s'applique au mode `ml_kem`. `static_psk` installe exactement le »
- `C-10-11` · contrat l. 1439-1440 : « Cette section s'applique au mode `ml_kem`. `static_psk` installe exactement le »
- `C-19-20` · contrat l. 2805-2806 : « Le mode `static_psk` reste un mode v5 explicite pour les »
- `C-20.1-01` · contrat l. 2841 : « - dérivation identique des deux côtés, sur les deux modes ; »
- `C-07.1-20` · contrat l. 990-993 : « nonce, par bogue ou par malveillance, n'obtiendrait donc jamais deux fois le »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Les lignes valent pour `ml_kem` seulement ; en `static_psk` aucune de ces propriétés n'est revendiquée (pas de KEM, pas de dérivation, pas de confusion de pair par HKDF) ; la propriété correspondante en `static_psk` est « non revendiquée » et ne constitue pas un verdict.
- **L2** : Les lignes valent pour les deux modes par le mécanisme du mode : en `static_psk`, la substitution de `kem_public_key` ou du ciphertext est sans objet, et la confusion de pair est empêchée par les clés WireGuard liées dans l'engagement HMAC et dans les signatures ; la revendication est alors satisfaite par vacuité d'un côté et par l'engagement de l'autre.
- **L3** : La fraîcheur du PSK par le nonce client (« n'obtiendrait jamais deux fois le même PSK ») vaut pour tout mode : en `static_psk` le slot reçoit toujours la valeur configurée ; l'énoncé doit être lu comme limité aux PSK négociés.

Effets. Non-vacuité par mode (ARBITRAGE-B01, conditions B15 et B16) : chaque propriété formelle doit être formulée par mode ; L1 supprime des obligations en `static_psk`, L2 les redéfinit. Concerne CLE-01 à CLE-03, ETAT-03, TAM-03, TAM-08 et le plan de validation §20.1 (dérivation « sur les deux modes »). Sans choix, une propriété vraie « parce que l'antécédent est inaccessible » en `static_psk` serait comptée comme établie.

Obligations : `CLE-01`, `CLE-02`, `CLE-03`, `ETAT-03`. Lots : `PROP-CLE`, `TAM-03`, `TAM-06`, `TAM-08`, `TLA-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-03, AUD-03 K-07, ARBITRAGE-B01 N7.

### AMB-44 · Lignes du tableau 17.1 énoncées sans les conditions d'exploitation que le corps pose (keep-alive, reçu, entropie, DPAPI, non validé)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | portée d'un mode | Q-15 (proposée) | IDX-C-09, IDX-C-14, IDX-C-15, IDX-C-16, IDX-C-17, IDX-C-19, IDX-C-20 |

Énoncés (source `fced071d`).

- `C-17.1-11` · contrat l. 2667 : « \| **recherche exhaustive sur un PSK statique** \| **32 octets issus d'un pipeline TRNG → DRBG** \| »
- `C-17.1-21` · contrat l. 2677 : « \| **vieillissement d'un PSK** \| **durée de vie de 24 h et renouvellement complet** \| »
- `C-17.1-22` · contrat l. 2678 : « \| **slot conservé pour un pair disparu** \| **récupération à 300 s d'âge de handshake** \| »
- `C-17.1-23` · contrat l. 2679 : « \| **tunnel mort après redémarrage gateway** \| **renégociation Orion à 150 s d'âge de handshake** \| »
- `C-17.1-26` · contrat l. 2682 : « \| fuite après échec Orion \| adaptateur conservé, paquets rejetés \| »
- `C-17.1-28` · contrat l. 2684 : « \| vol du fichier d'identité Windows \| DPAPI lié au compte \| »
- `C-17.1-30` · contrat l. 2686 : « \| **demande d'enrôlement non autorisée ou rejouée** \| **invitation opérateur ciblée, expirante et consommée atomiquement** \| »
- `C-12.4-15` · contrat l. 2081-2082 : « Cette récupération suppose un keep-alive persistant. Cette hypothèse n'est pas »
- `C-12.5-27` · contrat l. 2166 : « Le déclencheur exige un **reçu de commit `ml_kem`**. Un slot `static_psk` est »
- `C-20.0-09` · contrat l. 2832-2834 : « été exécutée avec un verdict PASS sur chaque critère, le renouvellement en place »
- `C-11.4-01` · contrat l. 1655-1656 : « Un échec après la pose locale peut laisser le nouveau PSK côté Orion et le slot »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Chaque ligne du tableau est une revendication complète dont la condition vit dans le corps ; le modèle formalise la ligne avec les conditions du corps comme hypothèses nommées (keep-alive persistant, reçu de commit `ml_kem`, secret issu du pipeline d'aléa, PSK vérifié par l'outillage), et le verdict est « établie sous hypothèses » avec ces hypothèses.
- **L2** : La ligne seule est le texte normatif : sans condition, elle est plus forte que le corps ; le modèle vérifie la ligne telle quelle et les conditions du corps sont des restrictions de portée à approuver (révision de propriété, DEC-13), avec un résultat « contredit » possible en l'absence de keep-alive ou de reçu.
- **L3** : Certaines lignes (« vieillissement d'un PSK », « slot conservé », « tunnel mort ») sont des revendications de conception dont le statut « non validé » (essai V1 non mené) les place hors verdict de protocole : elles portent « ouverte » tant que l'essai n'est pas exécuté.

Effets. ACCEPTANCE-CRITERIA : « un changement de quantificateur, de population, d'observable ou de condition de compromission est une révision de propriété à approuver ». Le choix détermine si le verdict est « établie sous hypothèses », « contredite dans le modèle » ou « ouverte » pour VIE-03, VIE-06, VIE-07, CLE-06, ENR-04, OBS-05. L'écart de mécanisme (entropie réellement issue du pipeline, DPAPI nommé nulle part dans le corps) est aussi porté par AUD-03.

Obligations : `VIE-03`, `VIE-06`, `VIE-07`, `CLE-06`, `ENR-04`, `OBS-05`, `VIE-09`. Lots : `PROP-VIE`, `TLA-10`, `TLA-12`, `TIM-05`, `TIM-08`, `RUST-07`, `EXP-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 K-19, DEC-13, DEC-11.

### AMB-45 · « Avant toute vérification cryptographique » : les contrôles d'entrée FIPS 203/204 sont-ils cryptographiques ?

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | instant ou ordre non fixé | Q-13 (proposée) | IDX-C-22 |

Énoncés (source `fced071d`).

- `C-17.2-06` · contrat l. 2699-2702 : « écarter une requête retardée avant toute vérification cryptographique, par »
- `C-13-34` · contrat l. 2251-2252 : « 1. version, représentations canoniques, formes, matériaux de mode, exclusivité »
- `C-13-35` · contrat l. 2253-2254 : « 2. fraîcheur de l'horodatage avec `abs_diff` ou calcul vérifié, avant toute »
- `C-17.2-03` · contrat l. 2694-2695 : « fenêtre de ±30 secondes et lié à la dérivation. »

Lectures admissibles.

- **L1** : Les contrôles d'entrée FIPS (longueurs, canonicité, arithmétique modulo q) ne sont pas des vérifications cryptographiques : la fraîcheur de l'horodatage passe avant « toute cryptographie » (signature, KEM, HMAC) ; l'ordre de l'Étape 4 (1 puis 2) est cohérent.
- **L2** : Les contrôles d'entrée FIPS sont cryptographiques (opération de calcul sur des clés) : l'ordre de l'Étape 4 contredit « avant toute vérification cryptographique », et la fraîcheur doit précéder le contrôle 1.

Effets. FRA-04 (« avant toute vérification cryptographique ») : la lecture L2 impose un ordre de contrôles différent dans TAM-05 et TIM-01 ; sans effet de sûreté mais change le coût d'un message hors fenêtre (OBS-03). AUD-03 K-18 relève le lien non défini avec la dérivation.

Obligations : `FRA-04`, `FIL-01`. Lots : `TAM-05`, `TIM-01`, `TLA-11`.

Références : AUD-03 K-18.

### AMB-46 · « Retirer un accès se fait par `helios peer remove` » : chemins de retrait (commande, API, fichier) et population des causes de révocation

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-07 | IDX-C-25 |

Énoncés (source `fced071d`).

- `C-17.3-07` · contrat l. 2721-2722 : « Il ne révoque pas par CRL ni OCSP ; retirer un accès se fait par »
- `C-17.3-08` · contrat l. 2721-2722 : « ni OCSP ; retirer un accès se fait par »
- `C-11.1-34` · contrat l. 1563-1564 : « 1. `peer remove` incrémente la génération, passe en `revoked`, détruit candidat »
- `C-12.2-14` · contrat l. 1826 : « \| révocation d'admission (`helios peer remove`) \| pair retiré \| — \| »
- `C-11.1-44` · contrat l. 1574-1575 : « 4. Le hot-reload adopte les secrets et le plancher runtime comme l'exige »

Lectures admissibles.

- **L1** : `peer remove` est la seule action de révocation d'admission ; les retraits par API d'administration ou par édition de `network.toml` suivie d'un rechargement à chaud sont des variantes qui produisent la même priorité 1 (incrément, `revoked`, retrait).
- **L2** : Le retrait par fichier (hot-reload) n'est pas une révocation de priorité 1 : le hot-reload adopte les secrets et le plancher et « ne remplace jamais un slot par la vue expurgée » ; un pair supprimé du fichier est retiré par réconciliation, non par `peer remove`.

Effets. ETAT-07 et TLA-08 : l'ensemble des événements de révocation (une ou plusieurs causes) change le nombre d'exécutions à explorer ; la propriété « aucun retour d'un propriétaire obsolète » doit couvrir chaque chemin d'arrivée (préambule : `peer remove`, API ou fichier). Le contrat ne dit pas si l'effacement du cache PSK de `peer remove` s'applique à la réconciliation.

Obligations : `ETAT-07`, `ETAT-01`. Lots : `TLA-08`, `TAM-09`, `RUST-03`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-07.

### AMB-47 · « Clé retirée par `peer remove` » : laquelle des trois clés (WireGuard, TLS, ML-DSA) et comment la réadmission la compare

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-07 | IDX-B-29 |

Énoncés (source `fced071d`).

- `C-15.2-74` · contrat l. 2509-2510 : « ne peut être réadmise que par une invitation portant `allow_readmission = true`. »
- `C-15.2-68` · contrat l. 2505-2506 : « WireGuard ; politique et absence de réadmission interdite. Il marque ensuite »
- `C-15.2-72` · contrat l. 2508-2509 : « certificat ou de modifier l'admission. Un échec ultérieur exige une nouvelle »

Lectures admissibles.

- **L1** : La clé retirée est la clé WireGuard du pair (identité du pair dans la gateway) : une demande qui présente cette clé WireGuard exige `allow_readmission = true`, quelles que soient les clés TLS et ML-DSA présentées.
- **L2** : La clé retirée est chacune des trois clés (WireGuard, TLS, ML-DSA) : toute demande qui réutilise l'une d'elles exige la réadmission autorisée ; une demande avec trois clés neuves pour un même nom n'est pas une réadmission.
- **L3** : La clé retirée est le couple (clé WireGuard, empreintes admises) à l'instant du retrait ; le registre de retraits n'est pas défini par le contrat (il vit sur la gateway, la demande est traitée sur le poste opérateur).

Effets. ENR-05 (« la réadmission d'une clé révoquée exige une invitation qui l'autorise explicitement ») et ETAT-07 : la population des clés sous restriction et le lieu de la comparaison (opérateur ou gateway) changent. Le lieu où l'opérateur connaît les retraits n'est pas dit (exigence implicite renvoyée à AUD-06).

Obligations : `ENR-05`, `ETAT-07`. Lots : `TAM-01`, `TLA-08`, `PROP-ENR`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : REN-20.

### AMB-48 · « Les PSK statiques configurés pour ce pair » (pluriel) : choix du PSK installé en cas de correspondances multiples

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-12 (proposée) | IDX-A-14 |

Énoncés (source `fced071d`).

- `C-09.1-11` · contrat l. 1410-1411 : « Helios connaît les PSK statiques configurés pour ce pair. Il recalcule »
- `C-09.1-13` · contrat l. 1415 : « Le slot reçoit la valeur configurée telle quelle. Le mode `static_psk` garde »
- `C-09.1-12` · contrat l. 1411-1413 : « voit une valeur différente à chaque négociation et ne peut plus relier deux »
- `C-10-11` · contrat l. 1439-1440 : « Cette section s'applique au mode `ml_kem`. `static_psk` installe exactement le »

Lectures admissibles.

- **L1** : Un pair porte exactement un PSK statique ; le pluriel du texte décrit la généralité de l'implémentation (liste de taille 1) ; « pour chacun » est vide ou trivial et la correspondance est unique.
- **L2** : Un pair peut porter plusieurs PSK statiques (rotation du secret hors bande) ; la gateway recalcule l'engagement pour chacun, en temps constant ; la valeur installée est celle de la correspondance (un seul PSK correspond car les engagements diffèrent) ; si deux correspondent, le choix est indéfini.
- **L3** : Plusieurs PSK statiques sont admis et celui du slot après commit (`configured_static`) est « la valeur configurée » sans identifiant : le slot ne retient pas lequel a servi ; Orion et la gateway peuvent installer des valeurs différentes si les listes diffèrent.

Effets. CLE-03 (« seul le PSK configuré correspondant est installé ») et TAM-08 : sous L1 le modèle est un PSK par pair ; sous L2 et L3 un ensemble de PSK avec un choix qui peut diverger des deux côtés (preuve de handshake dépendante du choix). AUD-03 K-16 et DEC-12 (pas d'appartenance par égalité de PSK en `static_psk`).

Obligations : `CLE-03`, `ETAT-03`, `CLE-05`. Lots : `TAM-08`, `TLA-04`, `RUST-06`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : DEC-12.

### AMB-49 · Plancher d'un pair `static_psk` et admission « sans exception » en `ml_kem` : population des pairs admis

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | portée d'un mode | Q-12 (proposée) | IDX-B-33, IDX-C-33 |

Énoncés (source `fced071d`).

- `C-14-23` · contrat l. 2381 : « Toute nouvelle admission reçoit `ml_kem` comme plancher, sans exception. La »
- `C-19-19` · contrat l. 2804-2805 : « toute nouvelle admission reçoit »
- `C-19-20` · contrat l. 2805-2806 : « Le mode `static_psk` reste un mode v5 explicite pour les »
- `C-19-21` · contrat l. 2805-2807 : « déploiements qui possèdent déjà ce secret hors bande, mais aucune admission »
- `C-14-01` · contrat l. 2342-2346 : « static_psk < ml_kem »
- `C-14-04` · contrat l. 2352-2354 : « sous ce plancher **avant** de poser un slot, avec `rejected` — la v4 répondait »
- `C-14-11` · contrat l. 2360-2362 : « adopte le plancher runtime le plus fort. Une baisse exige une édition locale »
- `C-15.2-24` · contrat l. 2442 : « \| `minimum_mode` \| `ml_kem` \| »

Lectures admissibles.

- **L1** : Tout pair nouvellement admis a le plancher `ml_kem` ; un déploiement `static_psk` doit abaisser le plancher du pair par édition de `network.toml` puis redémarrage avant d'employer ce mode ; l'état initial d'un pair `static_psk` admis est donc inatteignable sans action locale (la propriété « pair `static_psk` négocie avec succès » exige cette action).
- **L2** : L'admission automatique reçoit `ml_kem` (« sans exception ») mais un pair préexistant ou configuré à la main en `static_psk` garde son plancher `static_psk` ; « toute nouvelle admission » vise l'admission par invitation (§15) seulement, non les pairs du fichier.
- **L3** : Le plancher d'un pair `static_psk` n'est pas dit : le contrat ne définit ni sa valeur initiale ni l'effet d'une négociation `static_psk` sur l'élévation du plancher (un commit réussi élève au mode utilisé : `static_psk` ne baisse ni n'élève).

Effets. Non-vacuité pour `static_psk` (ARBITRAGE-B01 : « configuration `static_psk` compatible, plancher `ml_kem` des nouvelles admissions ») : sous L1 les exécutions `static_psk` ne sont atteignables que par un événement administratif ; sous L2 elles le sont directement. ETAT-09 (refus de la baisse) et ENR-05 (plancher `ml_kem` de toute admission conforme) en dépendent. La tension « sans exception » contre le mode `static_psk` reste renvoyée à AUD-04.

Obligations : `ETAT-09`, `ENR-05`, `ETAT-04`, `CLE-03`. Lots : `PROP-ETAT`, `TLA-06`, `TAM-08`, `TLA-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : ARBITRAGE-B01, REN-06.

### AMB-50 · PSK statique : « n'expire pas » contre un retrait à 24 h ou 100 Gio dont le mode n'est pas nommé

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | portée d'un mode | Q-12 (proposée) | IDX-B-20 |

Énoncés (source `fced071d`).

- `C-12.2-03` · contrat l. 1812-1814 : « reste une donnée de configuration des deux pairs : il n'expire pas, n'est pas »
- `C-12.3-04` · contrat l. 1877 : « \| durée de vie maximale d'un PSK `ml_kem` \| 24 heures \| »
- `C-12.3-05` · contrat l. 1878 : « \| plafond d'octets d'un PSK `ml_kem` \| 100 Gio (`rx_bytes + tx_bytes` du pair), constante `aether`, **non signée** \| »
- `C-12.3-97` · contrat l. 2035 : « À 24 heures depuis la pose, ou à 100 Gio, la gateway vide le slot. Le tunnel meurt au »
- `C-04.5-19` · contrat l. 755 : « \| retrait ferme par échéance \| à 24 heures ou 100 Gio, sans grâce supplémentaire \| »
- `C-12.3-17` · contrat l. 1893-1895 : « départ et retire le slot committé à 100 % du temps ou du volume, dans la boucle »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Durée de vie, plafond d'octets, renouvellement et retrait ferme concernent le PSK `ml_kem` seulement ; en `static_psk` le slot `configured_static` n'expire jamais (la phrase « à 24 heures la gateway vide le slot » sous-entend `ml_kem`).
- **L2** : Le tableau 4.5 et la phrase de §12.3 « à 24 heures depuis la pose, ou à 100 Gio, la gateway vide le slot » valent pour tout slot ayant un instant de pose ; un slot `configured_static` n'a pas d'instant de pose ni de propriétaire (état minimal : génération), donc aucun retrait ne s'applique.
- **L3** : Le retrait à 100 Gio s'applique aussi à un slot statique (usure par volume) mais pas la durée ; le contrat ne dit pas si le compteur d'octets concerne le PSK statique.

Effets. VIE-03 (« la gateway retire au premier plafond ») : population des slots concernés. Sous L3 un retrait de PSK statique viderait la configuration de l'opérateur, ce que §12.2 exclut explicitement pour le `release`. Détermine le domaine de TIM-03/TIM-04 en `static_psk`.

Obligations : `VIE-03`, `VIE-04`. Lots : `TIM-03`, `TIM-05`, `TLA-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-06.

### AMB-51 · Causes de retrait du PSK « et seulement ceux-là » : redémarrage, rollback, effacement local d'Orion, désinstallation

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-13 (proposée) | IDX-B-19 |

Énoncés (source `fced071d`).

- `C-12.2-11` · contrat l. 1819-1820 : « les cas suivants, et seulement ceux-là : »
- `C-12.2-12` · contrat l. 1824 : « \| `release` signé reçu dans WireGuard ([§7.5](#75-libération-signée-dans-le-tunnel)) \| slot vidé \| PSK zéroïsé \| »
- `C-12.2-14` · contrat l. 1826 : « \| révocation d'admission (`helios peer remove`) \| pair retiré \| — \| »
- `C-12.2-15` · contrat l. 1827 : « \| vieillissement du handshake ([§12.4](#124-récupération-dun-slot-sans-client)) \| slot vidé après 300 s \| — \| »
- `C-12.2-17` · contrat l. 1829 : « \| redémarrage de `heliosd` ([§12.5](#125-redémarrage-de-la-gateway)) \| tous les slots vidés \| PSK conservé jusqu'à renégociation \| »
- `C-01-28` · contrat l. 399-402 : « retire un PSK `ml_kem` est un message `release` signé transporté **dans le »
- `C-07.5-42` · contrat l. 1145-1148 : « posé jusqu'à sa récupération par vieillissement du handshake, son remplacement, »
- `C-07.5-31` · contrat l. 1128-1129 : « zéroïse sa copie et démonte l'adaptateur dans tous les cas. La gateway »
- `C-12.3-100` · contrat l. 2037-2038 : « handshake. Le journal nomme l'échéance ; c'est le seul retrait de PSK que le »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : La liste vaut pour le slot gateway `committed` ; le rollback d'un candidat, l'effacement local d'Orion (déconnexion, désinstallation) et la perte du PSK d'Orion ne sont pas des retraits de slot gateway ; le tableau donne l'effet côté Orion seulement quand Orion agit.
- **L2** : La liste vaut pour les deux bouts : tout effacement du PSK d'Orion hors des six causes est un défaut ; la révocation et le vieillissement ne retirent pas le PSK d'Orion (« — »), qui détient alors un PSK que la gateway n'a plus, sans que l'état d'Orion soit spécifié.
- **L3** : Les deux colonnes sont indépendantes : « seulement ceux-là » ne concerne que la colonne gateway ; la liste de C-01-28 (cinq causes sans redémarrage) est un sous-ensemble, et le redémarrage est une cause particulière sans demande du client.

Effets. VIE-05 (la perte de la réponse au `release` ne bloque pas la déconnexion ; retrait par vieillissement, remplacement, révocation ou échéance) : l'ensemble des événements de retrait à modéliser et l'état d'Orion après révocation ou vieillissement (TLA-10). AUD-03 K-08 relève la même formulation exclusive. Le sort du PSK d'Orion lors d'une révocation n'est pas décrit.

Obligations : `VIE-05`, `VIE-04`, `ETAT-07`. Lots : `PROP-VIE`, `TLA-10`, `TLA-07`, `TLA-12`, `TAM-10`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 K-08, REN-07.

### AMB-52 · « Jamais deux PSK valides simultanément pour un même pair » : sens de « valide » face à la fenêtre de désaccord

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-13 (proposée) | IDX-B-38, IDX-C-51 |

Énoncés (source `fced071d`).

- `C-12.2-44` · contrat l. 1862-1863 : « restauration, jusqu'à la signature du commit. Il n'y a jamais deux PSK valides »
- `C-12.2-43` · contrat l. 1861-1862 : « et l'ancien n'existe plus qu'en mémoire de transaction, comme donnée de »
- `C-12.3-52` · contrat l. 1949-1951 : « dès qu'il l'a dérivé. Entre les deux, les PSK diffèrent et tout handshake »
- `C-21-28` · contrat l. 3060-3061 : « WireGuard. L'interruption vaut un handshake ; la supprimer demanderait deux »

Lectures admissibles.

- **L1** : « Valide » = installé dans le slot de la gateway : à tout instant le slot ne contient qu'un PSK ; l'ancien PSK en mémoire de transaction n'est qu'une donnée de restauration ; la fenêtre où les PSK des deux bouts diffèrent ne contredit pas l'énoncé (deux slots distincts, un PSK chacun).
- **L2** : « Valide » = utilisable pour un handshake réussi avec ce pair : pendant la fenêtre de désaccord (gateway sur le nouveau, Orion sur l'ancien), aucun PSK n'est valide pour les deux ; mais l'ancien PSK en mémoire de transaction jusqu'à la signature peut être réinstallé par un rollback : deux PSK ont chacun une valeur utilisable à des instants différents.
- **L3** : « Valide » = connu comme PSK courant par au moins un acteur : à la fin de l'étape 7, la gateway tient le nouveau et Orion tient encore l'ancien ; il existe donc deux PSK valides simultanément pour le pair, l'énoncé est alors faux aux instants intermédiaires.

Effets. Détermine l'invariant « au plus un PSK valide » dans TLA-09 et TLA-04 : vrai sous L1 (propriété d'un seul slot), vérifiable ou faux sous L2 et L3 selon les instants. Concerne VIE-02 (échec respecte l'ancien propriétaire), ETAT-05 et ETAT-07. La limite connue §21 (« deux slots PSK simultanés non offerts par WireGuard ») s'appuie sur le même terme.

Obligations : `VIE-02`, `ETAT-05`, `ETAT-01`. Lots : `TLA-01`, `TLA-04`, `TLA-09`, `TAM-10`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-08.

### AMB-53 · Vocabulaire d'effacement : « zéroïsé », « vidé », « écrasé », « détruit », « effacé » ; « retrait du slot » et rollback

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-13 (proposée) | IDX-C-02, IDX-C-03, IDX-C-04 |

Énoncés (source `fced071d`).

- `C-16-07` · contrat l. 2633 : « \| PSK négocié, côté Orion \| à la déconnexion, au remplacement, à la désinstallation \| »
- `C-16-08` · contrat l. 2634 : « \| PSK négocié, côté gateway \| au retrait du slot, quelle qu'en soit la cause \| »
- `C-16-09` · contrat l. 2635 : « \| slot précédent conservé pour rollback \| à la signature du commit, ou après restauration \| »
- `C-12.2-12` · contrat l. 1824 : « \| `release` signé reçu dans WireGuard ([§7.5](#75-libération-signée-dans-le-tunnel)) \| slot vidé \| PSK zéroïsé \| »
- `C-12.2-15` · contrat l. 1827 : « \| vieillissement du handshake ([§12.4](#124-récupération-dun-slot-sans-client)) \| slot vidé après 300 s \| — \| »
- `C-12.4-07` · contrat l. 2063-2065 : « handshake n'a réussi depuis cinq minutes voit son PSK `ml_kem` retiré et »
- `C-11.3-12` · contrat l. 1648 : « La restauration réinstalle le PSK précédent ou vide le slot. Le backend restaure »
- `C-11.1-34` · contrat l. 1563-1564 : « 1. `peer remove` incrémente la génération, passe en `revoked`, détruit candidat »

Lectures admissibles.

- **L1** : Tous ces verbes désignent le même effet pour le modèle : la valeur du PSK n'est plus accessible dans l'état logique ; la zéroïsation mémoire est une propriété d'audit (CLE-05, RUST-06), non une transition du protocole ; « retrait du slot, quelle qu'en soit la cause » comprend rollback, révocation et échéance.
- **L2** : « Zéroïsé » et « effacé » désignent une écriture explicite de zéros du conteneur à effacement ; « vidé », « écrasé » et « détruit » désignent le retrait de la référence : une transition « slot vidé » ne garantit pas l'effacement mémoire, et seul le tableau §16 le prescrit ; le rollback réinstalle le précédent ou vide le slot : il retire le candidat mais n'est pas un « retrait du slot ».
- **L3** : Le côté gateway n'a la mention « zéroïsé » que pour la récupération (§12.4) ; les autres causes (release, échéance) disent « slot vidé » : la prescription d'effacement vient du seul tableau §16 (« au retrait du slot, quelle qu'en soit la cause »).

Effets. CLE-05 (« effacés aux étapes spécifiées ; distinguer la propriété du protocole sur ses sorties de la garantie effective de zéroïsation ») : l'ensemble des instants d'effacement et leur ordre avec les transitions du slot. Pour un modèle de protocole sans mémoire, la question disparaît ; pour RUST-06 elle fixe ce qu'il faut observer. Le contrat n'a pas de ligne §16 pour Orion à la révocation ni au vieillissement.

Obligations : `CLE-05`, `ETAT-05`, `ETAT-07`. Lots : `PROP-CLE`, `TLA-05`, `RUST-06`, `EXP-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 K-16, Q-13.

### AMB-54 · Liste fermée des secrets de §16 : « chaque secret listé », « matériel de mode », copie de calcul du PSK statique

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-13 (proposée) | IDX-C-01, IDX-C-05, IDX-C-06 |

Énoncés (source `fced071d`).

- `C-16-02` · contrat l. 2624-2626 : « listé ci-dessous est tenu dans un conteneur à effacement »
- `C-16-10` · contrat l. 2636 : « \| PSK statique chargé en mémoire \| à l'arrêt du processus \| »
- `C-16-11` · contrat l. 2637 : « \| clé HMAC de l'engagement PSK statique \| après calcul, des deux côtés \| »
- `C-16-12` · contrat l. 2638 : « \| clés privées descellées du TPM \| à l'arrêt du processus \| »
- `C-16-17` · contrat l. 2648-2649 : « Le tampon JSON de sérialisation d'un message est effacé après envoi lorsqu'il »
- `C-07.1-22` · contrat l. 995 : « Les matériaux de mode restent mutuellement exclusifs : »
- `C-15.2-60` · contrat l. 2497-2498 : « éphémère conservée et la clé publique WireGuard demandée, compare le HMAC en »

Lectures admissibles.

- **L1** : La liste de §16 est fermée : seuls les secrets listés sont tenus dans un conteneur à effacement ; la clé privée X25519 d'invitation, le secret `Z`, les clés Orion (DPAPI) et le PSK statique côté Orion ne sont pas des lignes de §16 et leur effacement est prescrit ailleurs sans cette mention.
- **L2** : La liste est un minimum : tout secret du protocole (y compris ceux nommés ailleurs : `Z`, clé d'invitation, PSK statique côté Orion) relève de la règle de conteneur à effacement ; les lignes C-16-10 et C-16-11 désignent deux copies du même secret (copie chargée, copie de calcul HMAC).
- **L3** : « Matériel de mode » (règle 3, tampon JSON effacé après envoi) désigne les champs `kem_public_key` et `static_psk_commitment`, qui ne sont pas des secrets (clé publique KEM, engagement) ; l'effacement du tampon est alors une précaution, pas une propriété de secret.

Effets. CLE-05 et RUST-06 : le domaine de la propriété d'effacement (liste fermée ou ouverte) change le nombre de secrets à tracer ; sans effet sur les modèles symboliques (TAM-06). Le processus (gateway ou Orion) n'est nommé dans aucune ligne C-16-10 ou C-16-11.

Obligations : `CLE-05`, `ENR-07`. Lots : `RUST-06`, `EXP-08`, `TAM-06`.

Références : AUD-03 K-16.

### AMB-55 · `release` « sur l'API interne » ou « dans le tunnel » ; « sans commit vérifié et sans tunnel établi » ; « gagne la course »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-13 (proposée) | IDX-B-21 |

Énoncés (source `fced071d`).

- `C-12.2-18` · contrat l. 1831-1833 : « Une déconnexion VPN explicite en mode `ml_kem` déclenche un `release` sur l'API »
- `C-12.2-23` · contrat l. 1831-1835 : « reçu de commit et une identité utilisable sont encore disponibles : la »
- `C-12.2-33` · contrat l. 1845 : « aucun `release` n'est envoyé sans commit vérifié et sans tunnel établi. Si le »
- `C-12.2-34` · contrat l. 1845-1847 : « commit gagne la course mais que son reçu n'atteint pas l'état d'Orion, le slot »
- `C-07.5-07` · contrat l. 1083-1084 : « L'adresse vient de `heliosd_url`, doit être une adresse de la gateway routée »

Lectures admissibles.

- **L1** : L'« API interne » est l'API HTTP de la gateway atteinte par le tunnel (adresse issue de `heliosd_url`), donc « sur l'API interne » et « dans le tunnel » désignent le même canal ; « aucun `release` n'est envoyé sans commit vérifié et sans tunnel établi » exige les deux conditions (un `release` sans l'une d'elles est interdit).
- **L2** : « Sans commit vérifié et sans tunnel établi » est une négation conjointe : seul le cas où les deux manquent est interdit ; avec un commit vérifié mais sans tunnel (ou l'inverse), le `release` est permis (tentative bornée), et l'échec ne bloque pas la déconnexion.
- **L3** : « Le commit gagne la course » désigne l'ordre entre le commit gateway (signature, étape 5) et l'annulation de la tâche d'Orion : Orion a annulé mais le commit a été signé, le reçu n'atteint pas Orion ; le slot reste `committed` sans reçu, donc sans `release` possible.

Effets. VIE-04 et VIE-05 : l'ensemble des exécutions où Orion envoie un `release` dépend de la lecture de la conjonction ; L3 fixe l'état d'Orion dans la course. Touche TLA-10 et TAM-10 (renouvellement et `release`) ; la désinstallation « fait de même » sans répéter la condition `ml_kem`.

Obligations : `VIE-04`, `VIE-05`. Lots : `TLA-10`, `TAM-10`, `EXP-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 K-17.

### AMB-56 · Ordre entre démontage de l'adaptateur et zéroïsation locale à la déconnexion (trois formulations)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | instant ou ordre non fixé | Q-13 (proposée) | IDX-B-36, IDX-C-40 |

Énoncés (source `fced071d`).

- `C-12.2-19` · contrat l. 1831-1833 : « interne **avant** le démontage de l'adaptateur, puis la zéroïsation locale. La »
- `C-12.2-20` · contrat l. 1831-1833 : « interne **avant** le démontage de l'adaptateur, puis la zéroïsation locale. La »
- `C-07.5-31` · contrat l. 1128-1129 : « zéroïse sa copie et démonte l'adaptateur dans tous les cas. La gateway »
- `C-12.2-23` · contrat l. 1831-1835 : « reçu de commit et une identité utilisable sont encore disponibles : la »
- `C-20.1-88` · contrat l. 2943-2944 : « secondes avant `down()`, puis démontage et zéroïsation même sans réponse ; »

Lectures admissibles.

- **L1** (suivie par le Rust, indice AUD-08) : `release` (borné à 2 s), puis zéroïsation de la copie, puis démontage de l'adaptateur (ordre de §7.5) : la copie du PSK n'existe plus quand l'adaptateur est démonté.
- **L2** : `release`, puis démontage de l'adaptateur, puis zéroïsation locale (§12.2 : « avant le démontage de l'adaptateur, puis la zéroïsation locale ») : entre le démontage et la zéroïsation, la copie du PSK existe encore dans le processus sans adaptateur.
- **L3** : L'ordre entre zéroïsation et démontage est libre : les deux ont lieu « dans tous les cas » après le `release` ou son échec ; le modèle laisse les deux ordres possibles.

Effets. Sans effet sur la sûreté du protocole ; change la fenêtre pendant laquelle une copie du PSK survit au démontage (CLE-05, RUST-06) et l'état atteignable en cas de défaillance entre les deux actions (EXP-08). AUD-08 D-40 : le Rust suit §7.5.

Obligations : `CLE-05`, `VIE-05`. Lots : `RUST-06`, `TLA-10`, `EXP-08`.

Indice Rust (jamais fixe le sens du texte) : L1 : AUD-08 D-40 (ordre envoi, zéroïsation, démontage).

### AMB-57 · Attente « d'au plus deux secondes » du `release` : ce qui est borné (requête HTTP ou séquence complète) et absence du tableau 4.5

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-11 (proposée) | IDX-A-23 |

Énoncés (source `fced071d`).

- `C-07.5-29` · contrat l. 1127-1128 : « attend au plus deux secondes, journalise « demandé » si la réponse se perd, puis »
- `C-12.2-21` · contrat l. 1831-1833 : « tentative est bornée à deux secondes et son échec ne retarde jamais davantage »
- `C-04.1-38` · contrat l. 604 : « l'API HTTP interne et est borné séparément à 32 Kio avant désérialisation. »
- `C-07.5-11` · contrat l. 1089 : « Le corps, borné à 32 Kio avant désérialisation, est : »

Lectures admissibles.

- **L1** (suivie par le Rust, indice AUD-08) : Les deux secondes bornent l'attente de la réponse HTTP du `release` (une requête) ; la résolution de l'identité locale, l'ouverture de connexion et la signature sont hors borne.
- **L2** : Les deux secondes bornent l'ensemble de la tentative de `release` (chargement de l'identité, signature, envoi, attente) ; la déconnexion n'est retardée « jamais davantage ».

Effets. VIE-05 (la déconnexion locale n'est pas bloquée) : le délai maximal de déconnexion à modéliser (TIM-08, TLA-10). AUD-08 D-52 : `RELEASE_TIMEOUT` ne couvre que la requête.

Obligations : `VIE-05`. Lots : `TLA-10`, `TIM-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Indice Rust (jamais fixe le sens du texte) : L1 : AUD-08 D-52 (`identities.load` sans borne lisible).

### AMB-58 · Keep-alive : « des deux côtés 25 s, posé par la gateway », « chemin supporté », qui détient le keep-alive d'un « client qui désactiverait le sien »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-06 | IDX-B-22, IDX-C-49 |

Énoncés (source `fced071d`).

- `C-04.5-22` · contrat l. 758 : « \| keep-alive persistant WireGuard, des deux côtés \| 25 secondes, posé par la gateway \| »
- `C-12.1-16` · contrat l. 1783 : « \| pair gateway → client, 25 s \| garantit les handshakes que la gateway observe \| »
- `C-12.1-17` · contrat l. 1784 : « \| profil Orion → gateway, 25 s \| traversée de NAT, inchangé depuis la v4 \| »
- `C-12.1-27` · contrat l. 1799-1800 : « keep-alive, et applique 25 secondes par défaut. Un `0` explicite est un refus, »
- `C-12.4-15` · contrat l. 2081-2082 : « Cette récupération suppose un keep-alive persistant. Cette hypothèse n'est pas »
- `C-12.4-17` · contrat l. 2085-2086 : « négocié sans keep-alive ne peut donc pas exister par un chemin supporté, et un »
- `C-21-12` · contrat l. 3039-3041 : « hors de portée : un client qui désactiverait le sien conserve la détection, »
- `C-17.3-03` · contrat l. 2713-2715 : « minutes d'âge de handshake, et rien du tout si le pair n'a pas de keep-alive »

Lectures admissibles.

- **L1** : Deux keep-alive distincts : celui du pair gateway vers le client (25 s, posé par la gateway, garantit les handshakes observés) et celui du profil Orion vers la gateway (valeur du profil, traversée de NAT) ; « le sien » (C-21-12) désigne le keep-alive du client, dont la désactivation laisse intacte la détection côté gateway, qui n'en dépend pas.
- **L2** : Le keep-alive de 25 s est unique et posé par la gateway « des deux côtés » (tableau 4.5) : le profil d'Orion le reçoit de la gateway ; un client qui désactive le sien ne désactive donc rien d'utile, et « rien du tout si le pair n'a pas de keep-alive persistant » (C-17.3-03) ne vise que le pair gateway.
- **L3** : « Chemin supporté » et « validé au chargement » : la garantie « un pair négocié sans keep-alive ne peut pas exister » vaut pour l'admission, le chargement et la relecture à chaud (le résultat de ce dernier cas n'est dit que par l'essai §20.1) ; un pair créé par un chemin non supporté (édition à chaud) n'est pas exclu avant la prochaine validation.

Effets. VIE-06 (« la récupération d'un pair absent dépend d'une observation valide et de la politique de keep-alive ») : la population des pairs qui ont un keep-alive persistant à modéliser (tous, ou ceux admis par un chemin supporté) et la valeur de la période de handshake garantie (environ deux minutes). Sans keep-alive la récupération ne couvre pas le pair : la propriété est alors conditionnelle.

Obligations : `VIE-06`, `VIE-07`, `VIE-01`. Lots : `TLA-10`, `TLA-12`, `TIM-05`, `EXP-04`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L3

Références : AUD-03 K-08, REN-16.

### AMB-59 · « C'est la seule différence de procédure entre une première connexion et un renouvellement » (§12.3) face à §7.6

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-13 (proposée) | IDX-B-23 |

Énoncés (source `fced071d`).

- `C-12.3-67` · contrat l. 1975-1976 : « différence de procédure entre une première connexion et un renouvellement. »
- `C-12.3-37` · contrat l. 1924-1925 : « réutilisé d'une négociation précédente. Le renouvellement automatique se »
- `C-07.6-07` · contrat l. 1166-1167 : « - **Classement par la gateway.** Une connexion dont l'adresse source est la VIP »
- `C-07.6-10` · contrat l. 1171-1172 : «   le mode demandé est `ml_kem`. Tout autre cas reçoit l'erreur publique »

Lectures admissibles.

- **L1** : La phrase vise la différence dans le plan de données (le handshake forcé après pose) ; le transport dans le tunnel, la socket liée à la VIP, le classement et la validation de l'hôte (§7.6) sont des différences de chemin réseau, non de procédure de négociation.
- **L2** : La phrase vise la procédure de négociation (messages, étapes, vérifications) : le renouvellement rejoue la transaction inchangée ; les différences de §7.6 (chemin) et de §12.3 (handshake forcé) sont toutes deux couvertes ; « seule » est une approximation.

Effets. VIE-01 et TLA-09 : le modèle de renouvellement est « la transaction de §13 plus le handshake forcé » (L1) ou « plus les restrictions du chemin tunnel » (L2) ; sans effet sur le verdict si les restrictions de §7.6 sont modélisées dans tous les cas.

Obligations : `VIE-01`, `VIE-02`. Lots : `TLA-09`, `TAM-10`.

### AMB-60 · Critère d'acceptation du renouvellement : « chemin sain », V1 « obligatoire », politique « rouverte », deux politiques d'échec, « deux backends »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | autre | Q-15 (proposée) | IDX-B-25, IDX-C-34, IDX-C-43, IDX-C-44 |

Énoncés (source `fced071d`).

- `C-12.3-84` · contrat l. 2004-2005 : « Tout ce qui précède est un raisonnement sur le comportement de WireGuard, pas »
- `C-12.3-85` · contrat l. 2005-2007 : « [TESTING](../testing/TESTING.md), renouvellement à chaud, sur cible, avec trafic »
- `C-12.3-92` · contrat l. 2026-2027 : « Si le critère n'est pas tenu, **la politique de renouvellement est rouverte**, »
- `C-12.3-93` · contrat l. 2026-2029 : « et non corrigée en silence. L'issue de repli pré-arbitrée est unique : renoncer »
- `C-12.3-87` · contrat l. 2012-2016 : « \| handshake observé après la réinitialisation de session \| < 5 secondes \| »
- `C-20-02` · contrat l. 2815-2816 : « ne peut pas être déclarée implémentée sans les essais suivants. »
- `C-20.0-09` · contrat l. 2832-2834 : « été exécutée avec un verdict PASS sur chaque critère, le renouvellement en place »
- `C-20.0-11` · contrat l. 2836-2837 : « Tous restent obligatoires avant de »
- `C-20.2-14` · contrat l. 2977-2984 : « réinitialisation et observé **sur les deux backends**, interruption sous une »
- `C-20.2-21` · contrat l. 2987-2991 : « n'y aboutit pas laisse l'ancienne clé en place jusqu'à son échéance et »
- `C-20.2-22` · contrat l. 2987-2991 : « reprogramme un essai. La recette est dans »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Le renouvellement en place est « livré mais non validé » : aucun verdict de sûreté du protocole n'en dépend, le critère V1 est un essai de cible à exécuter et le verdict VIE-03/VIE-09 reste « ouverte » tant que V1 n'a pas un PASS sur chaque critère sur les deux backends ; l'issue de repli (reconnexion) est la politique si V1 échoue, l'échec en production laisse l'ancienne clé en place et reprogramme un essai.
- **L2** : Le renouvellement est une partie du protocole à vérifier dans le modèle (preuve de handshake, rollback, retente à 1, 2, 4, 8, 15 minutes) ; V1 ne porte que sur les valeurs temporelles de WireGuard (durée de coupure, handshake sous 5 s) : le modèle suppose les critères satisfaits (hypothèse nommée) et le verdict est « établie sous hypothèses ».
- **L3** : « Chemin sain » est le chemin sans perte ni latence injectées ; « chemin dégradé » est exclu par la décision du 2026-10-24 : une recette de chemin dégradé n'est pas requise, mais la marge de 45 s et ses neuf tentatives restent une justification ; deux politiques d'échec coexistent selon qu'il s'agit d'un échec de mesure (repli) ou d'un échec en production (ancienne clé conservée).
- **L4** : Population des backends : « observé sur les deux backends » (§20.2) vaut pour tous les critères du tableau de §12.3, y compris le handshake sous 5 secondes que §12.3 ne dit pas pour les deux backends (il le dit pour les preuves de l'étape 8 sur les deux backends) ; ou il ne vaut que pour la preuve de handshake et les autres critères se mesurent sur un seul backend.

Effets. Détermine si VIE-03, VIE-09 et TLA-09 portent le renouvellement comme propriété du modèle sous hypothèses de plan de données ou comme composante cible ouverte (DEC-11 : composante de nature Cible sans trace sur cible = ouverte et agrégat ouvert). Fixe les hypothèses H pour EXP-03, EXP-09, EXP-12. Le statut de V1 dans « tous les essais obligatoires » reste à arbitrer ; la contradiction littérale décision du 24 octobre et recette du préambule est renvoyée à AUD-04.

Obligations : `VIE-03`, `VIE-09`, `VIE-01`, `VIE-02`. Lots : `TLA-09`, `TIM-03`, `EXP-03`, `EXP-09`, `EXP-12`, `EXP-PLAN`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : DEC-11, ARBITRAGE-B01, REN-08.

### AMB-61 · Redémarrage de la gateway : « reçu de commit `ml_kem` », reçu précédent conservé, déclencheur à 150 s et borne « trois tentatives »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-02 | IDX-B-26 |

Énoncés (source `fced071d`).

- `C-12.5-27` · contrat l. 2166 : « Le déclencheur exige un **reçu de commit `ml_kem`**. Un slot `static_psk` est »
- `C-12.5-30` · contrat l. 2172 : « Le reçu précédent reste détenu jusqu'au commit de son remplaçant. Une »
- `C-12.5-31` · contrat l. 2172-2174 : « renégociation qui échoue avant ce commit ne prouve pas que l'ancien slot a »
- `C-12.5-32` · contrat l. 2173-2174 : « disparu : si son handshake revient, Orion repasse à `Up`, et une déconnexion »
- `C-12.5-17` · contrat l. 2155-2156 : « Cette renégociation reste **bornée** : trois tentatives, puis le tunnel passe »
- `C-12.3-33` · contrat l. 1916-1918 : « rapporte plus de handshake réussi depuis 150 secondes alors que le tunnel est »
- `C-12.5-13` · contrat l. 2144-2147 : « réussi depuis 150 secondes alors que le tunnel est censé être monté, il »
- `C-17.1-23` · contrat l. 2679 : « \| **tunnel mort après redémarrage gateway** \| **renégociation Orion à 150 s d'âge de handshake** \| »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Le « reçu de commit » est le commit signé que le client a vérifié (état `Up` d'Orion pour un slot `ml_kem`) ; le déclencheur à 150 s n'agit que si Orion détient un tel reçu ; sans reçu (profil `static_psk` ou premier commit perdu) aucune renégociation par vieillissement ne part.
- **L2** : Le reçu est conservé à travers les échecs de renégociation jusqu'au commit du remplaçant : une renégociation échouée ne supprime pas l'ancien reçu, et si le handshake de l'ancien slot revient Orion repasse à `Up` ; le déclencheur peut alors se redéclencher sans borne de reprises sur plusieurs périodes de 150 s (la borne de trois est par épisode).
- **L3** : « Tunnel censé être monté » (§12.3, sans condition de reçu) est la condition générale du déclencheur ; §12.5 y ajoute le reçu ; le déclencheur de §12.3 est donc plus large que celui de §12.5 pour un slot non `ml_kem`.

Effets. VIE-07 (« les tentatives sont bornées et le dernier reçu valide reste utilisable jusqu'à son remplacement ») : l'ensemble des exécutions de réparation de TLA-07/TLA-12 et l'atteignabilité de l'état d'erreur dépendent du reçu et du décompte. La ligne 17.1-23 est énoncée sans la condition du reçu.

Obligations : `VIE-07`, `ETAT-08`, `VIE-08`. Lots : `TLA-07`, `TLA-12`, `TIM-08`, `EXP-12`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-02, AUD-03 K-08.

### AMB-62 · Valeurs d'encodage non définies (`role:u8`, `mode:u8`, `mode_id`, `minimum_mode:u8`, `allow_readmission:u8`, `format_version` de la demande)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-16 (proposée) | IDX-A-17, IDX-B-27, IDX-C-30, IDX-C-59 |

Énoncés (source `fced071d`).

- `C-08.1-01` · contrat l. 1255-1266 : « \|\| len(ml_dsa_87_public_key):u32 \|\| ml_dsa_87_public_key »
- `C-10.2-05` · contrat l. 1486-1487 : « `mode_security_level` est le même octet que dans les messages signés et les »
- `C-10.2-06` · contrat l. 1491 : « \| `static_psk` \| `0x01` \| »
- `C-10.2-07` · contrat l. 1492 : « \| `ml_kem` \| `0x02` \| »
- `C-15.3-01` · contrat l. 2534-2547 : « "helios-key-negotiation-enrollment-invitation-v5" »
- `C-15.3-02` · contrat l. 2549-2561 : « "helios-key-negotiation-enrollment-request-v5" »
- `C-15.2-15` · contrat l. 2433 : « \| `format_version` \| `1` \| »
- `C-15.3-11` · contrat l. 2577-2579 : « `format_version = 5`, `invitation_id`, `request_id`, `request_fingerprint`, »
- `C-19-05` · contrat l. 2790 : « \| `mode = classic`, valeur filaire `0x00` ou valeur réservée dans un message v5 \| refus au décodage et à l'admission v5 \| »
- `C-P-118` · contrat l. 189-191 : « l'ordre de ses clés. Un manifeste de coffre Orion antérieur dont l'octet »

Lectures admissibles.

- **L1** : Les valeurs `mode:u8` des messages signés, `mode_security_level` (0x01, 0x02), `minimum_mode:u8` et `mode_id` du manifeste de coffre sont la même énumération (statique 1, ML-KEM 2, 0 refusé en message, lu comme `ml_kem` dans le coffre) ; `role:u8`, `allow_readmission:u8` et le `format_version` de la demande suivent la convention de la plus proche valeur donnée.
- **L2** (fail-closed, étiquette du producteur) : Ces champs ont des domaines distincts sans table commune : `mode_id` (coffre) n'est pas `mode:u8` (message) ; `role:u8` n'a pas de valeurs données ; `format_version` vaut 1 pour l'invitation et 5 pour le document, la demande n'a pas de valeur normative dans le contrat.

Effets. FIL-02 (« les octets authentifiés distinguent les objets et les versions ») : sans valeurs, un modèle ne peut pas distinguer deux objets de sens différent qui portent le même octet ; ETAT-09 (valeur filaire `0x00` refusée) en dépend. Le préambule lit `0` comme `ml_kem` dans un manifeste de coffre alors que `0x00` est refusé dans un message.

Obligations : `FIL-02`, `FIL-01`, `ETAT-09`, `IDE-04`. Lots : `PROP-IDE`, `TAM-04`, `RUST-01`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

### AMB-63 · Consommation d'invitation « atomique », « synchronisée » et expirée « à la première commande suivante » : ordre E-F-G-H et durabilité

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-08 | IDX-B-28 |

Énoncés (source `fced071d`).

- `C-15.2-31` · contrat l. 2452-2453 : « `~/.helios/enrollment-invitations`. La clé est détruite à la consommation, à »
- `C-15.2-33` · contrat l. 2454-2455 : « ouvre le registre ensuite (`invite`, `accept`, `list`, `revoke`), chaque fiche »
- `C-15.2-34` · contrat l. 2455-2456 : « étant réécrite sous son verrou de consommation. La gateway ne reçoit jamais »
- `C-15.2-69` · contrat l. 2506-2507 : « WireGuard ; politique et absence de réadmission interdite. Il marque ensuite »
- `C-15.2-70` · contrat l. 2507-2508 : « l'invitation `consumed` et synchronise ce registre **avant** d'émettre un »
- `C-15.2-71` · contrat l. 2507-2508 : « certificat ou de modifier l'admission. Un échec ultérieur exige une nouvelle »
- `C-15.2-72` · contrat l. 2508-2509 : « certificat ou de modifier l'admission. Un échec ultérieur exige une nouvelle »
- `C-15.2-73` · contrat l. 2509 : « invitation : il ne rouvre jamais l'ancienne. Une clé retirée par `peer remove` »
- `C-15.2-75` · contrat l. 2512-2513 : « « Accepter une demande… » dans Orion (« Astra › Enrôlement ») traite la demande, écrit les deux feuilles et »
- `C-17.1-30` · contrat l. 2686 : « \| **demande d'enrôlement non autorisée ou rejouée** \| **invitation opérateur ciblée, expirante et consommée atomiquement** \| »

Lectures admissibles.

- **L1** : « Synchronise » est l'écriture durable (`fsync`) du registre avant l'émission du certificat et avant la modification de l'admission ; la consommation est atomique sous le verrou de la fiche ; un échec ultérieur (émission, admission, écriture du `.orion`) ne rouvre pas l'invitation ; l'ordre est : vérifier, consommer et synchroniser, émettre, admettre, écrire.
- **L2** : L'admission (imprimer la ligne `heliosd peer add`, étape G) précède l'écriture du `.orion` (H) mais l'émission des certificats (F) peut précéder la consommation selon le texte « Accepter une demande… » qui « traite la demande, écrit les deux feuilles et imprime la ligne » : l'ordre entre consommation, écriture des feuilles et impression de la ligne n'est pas celui du diagramme.
- **L3** : La clé d'invitation est détruite à l'expiration seulement à la première commande qui ouvre le registre ; entre l'expiration et cette commande, l'invitation est `issued` et sa clé existe : « expirante » (§17.1) et « durable » s'entendent à l'instant de cette commande, non à l'instant d'expiration ; « chaque fiche » vise toutes les fiches ou les seules expirées.

Effets. ENR-04 (« la consommation est atomique et durable avant émission ou modification de l'admission, et un échec ultérieur ne rouvre pas l'invitation ») : le point de durabilité est le point de panne à modéliser (Q-08, EXP-06) ; L2 change l'ordre des événements de TLA-06. ENR-02 (invitation « non révoquée, valide ») dépend de la lecture de l'expiration.

Obligations : `ENR-04`, `ENR-02`, `ENR-05`. Lots : `TLA-06`, `TAM-01`, `EXP-06`, `RUST-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : Q-08, MEN-03, AUD-03 K-13.

### AMB-64 · Refus du résultat X25519 nul : acteur (Orion seul ou aussi l'opérateur) et moment

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | comportement sur erreur | Q-14 (proposée) | IDX-B-29, IDX-C-41 |

Énoncés (source `fced071d`).

- `C-15.2-57` · contrat l. 2495-2496 : « Orion vérifie la signature de l'invitation **avant** cette opération et refuse »
- `C-15.2-58` · contrat l. 2496-2497 : « un secret X25519 tout nul. L'opérateur recalcule `Z` avec la clé privée »
- `C-15.2-59` · contrat l. 2497-2498 : « éphémère conservée et la clé publique WireGuard demandée, compare le HMAC en »
- `C-20.1-94` · contrat l. 2950-2951 : « - preuve de possession WireGuard fausse ou secret X25519 nul refusés ; CSR et »

Lectures admissibles.

- **L1** : Seul Orion refuse un secret X25519 tout nul (avant d'émettre la preuve) ; l'opérateur recalcule `Z` et compare le HMAC sans test de nullité : un `Z` nul côté opérateur n'est pas refusé par le texte (la comparaison HMAC échoue ou réussit selon la demande).
- **L2** : Les deux acteurs refusent un `Z` nul (l'opérateur en cas de clé WireGuard de faible ordre de la demande) ; l'essai §20.1 « secret X25519 nul refusé » ne nomme pas le refuseur.

Effets. ENR-03 (« un résultat X25519 nul est refusé ») : acteur de la propriété ; sous L1 un adversaire qui fournit une clé de faible ordre produit une preuve HMAC calculable sans clé privée et l'opérateur l'accepte, ce qu'une garantie « preuve de possession » ne doit pas permettre. AUD-03 K-14.

Obligations : `ENR-03`, `FIL-01`. Lots : `TAM-01`, `RUST-09`, `PROP-ENR`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-14, HYP-20.

### AMB-65 · « Le brouillon s'affiche » sans correspondance, mais la signature est vérifiée « avant d'afficher le profil »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | autre | Q-14 (proposée) | IDX-B-29 |

Énoncés (source `fced071d`).

- `C-15.2-85` · contrat l. 2526-2528 : « correspondance, le brouillon s'affiche et nomme les clés attendues, mais reste »
- `C-15.3-15` · contrat l. 2587 : « 2. vérifie la signature opérateur avant d'afficher le profil ; »
- `C-15.3-14` · contrat l. 2585-2586 : « document — une CA fournie seulement par le document n'est jamais une ancre ; »

Lectures admissibles.

- **L1** : « Profil » (vérifié avant d'afficher) et « brouillon » (affiché sans correspondance) sont deux objets : le brouillon est un affichage non vérifié, non connectable, qui nomme les clés attendues ; le profil connectable n'existe qu'après signature et correspondance vérifiées.
- **L2** (fail-closed, étiquette du producteur) : La signature opérateur est vérifiée avant tout affichage, brouillon compris ; sans correspondance de demande, l'affichage montre les clés attendues sans le contenu du document ; la phrase du brouillon ne donne aucune exception à l'ordre de §15.3.

Effets. ENR-06 (« sans correspondance, le profil reste non connectable ») : la propriété porte sur la connectabilité, non sur l'affichage ; l'ambiguïté n'a d'effet que sur l'observable « affichage d'un document non vérifié ». L'ordre « vérifier avant d'afficher » est dit en conflit apparent avec le brouillon (renvoi AUD-04 si les deux lectures sont jugées incompatibles).

Obligations : `ENR-06`, `ENR-01`. Lots : `TAM-01`, `RUST-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-14.

### AMB-66 · « Le JSON ne sert jamais de message signé » face à la signature du `.orion` sur la forme JCS de l'objet

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-16 (proposée) | IDX-B-30 |

Énoncés (source `fced071d`).

- `C-08-09` · contrat l. 1208 : « Les signatures ML-DSA utilisent une sérialisation binaire dédiée. Le JSON ne »
- `C-08-32` · contrat l. 1208-1209 : « sert jamais de message signé. »
- `C-15.3-08` · contrat l. 2567-2569 : « sur la forme JCS de RFC 8785 de l'objet **sans** le champ `operator_signature` : »
- `C-15.3-09` · contrat l. 2567-2575 : « "helios-key-negotiation-orion-document-v5" »
- `C-08-21` · contrat l. 1227-1228 : « Le message `M` conserve ce même domaine comme préfixe : `ctx` et le préfixe »

Lectures admissibles.

- **L1** : Le message signé est toujours l'octet binaire de préfixe de domaine suivi de longueurs : pour le `.orion`, le message est `domaine || len:u32 || jcs`, et le JCS n'est que le contenu d'un champ de longueur variable ; le JSON n'est pas « le message signé », il en est une partie.
- **L2** : Les signatures de type message (requête, réponse, confirmation, commit, `release`) n'ont jamais le JSON comme message ; le document `.orion` est la seule exception où le message signé contient le JSON canonique entier ; « jamais » vaut pour le protocole de négociation, non pour l'enrôlement.
- **L3** : La phrase est un principe général sans exception : le `.orion` y contrevient ; la forme JCS est une sérialisation que le signataire et le vérificateur doivent produire à l'identique (RFC 8785), ce qui impose un canonicaliseur que la table des `ctx` (§8) ne décrit pas.

Effets. FIL-02 (canonisation, objets et versions distincts) : un modèle d'octets signés pour `.orion` est `domaine || len || JCS` sous L1 et L2, et doit modéliser la canonicalisation JCS (entiers, Unicode, ordre des clés) sous L3 ; ENR-06 et MEN-04 (« différences d'interprétation JSON »). La contradiction littérale est renvoyée à AUD-04.

Obligations : `FIL-02`, `ENR-06`. Lots : `PROP-IDE`, `TAM-01`, `RUST-01`, `RUST-09`.

Références : REN-09, MEN-04.

### AMB-67 · « Génération » : compteur runtime du pair, génération cliente TLS/PQ, époque de décision gateway, époque de CA

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-07 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-11.1-01` · contrat l. 1521-1522 : « Chaque pair possède une génération runtime `u64`, incrémentée avant toute »
- `C-03.3-04` · contrat l. 477-478 : « Orion présente un certificat X.509 signé par la `CA-TLS` active ou suivante »
- `V-GEN` · contrat l. 1521-1525 : « Chaque pair possède une génération runtime `u64`, incrémentée avant toute »
- `R-CNT-GW` · ROTATION l. 1256 : « `gateway_decision_epoch` par clé WireGuard gateway ; la leaf active conserve `active_gateway_identity_epoch` »
- `R-CNT-CL` · ROTATION l. 1257 : « `client_identity_generation` par clé WireGuard cliente »
- `V-TLS-CL2` · contrat l. 477-484 : « calcule son empreinte SHA-256 DER et la compare à la génération TLS/PQ admise »

Lectures admissibles.

- **L1** : « Génération » désigne quatre variables indépendantes : le compteur runtime `u64` du pair (remis à zéro au redémarrage), la génération cliente TLS/PQ admise, l'époque de décision de la gateway et l'époque de CA ; chaque occurrence se lit selon son contexte (état du slot, appariement mTLS, rotation) et une variable de modèle par sens est requise.
- **L2** : Une seule notion de génération existe dans le protocole v5 (le compteur du pair, §11.1) ; les générations de certificats sont un objet de la spécification de rotation, hors v5 ; « génération TLS/PQ admise » (§3.3) désigne l'état d'admission (empreintes), non un compteur.
- **L3** : Le compteur runtime du pair et la génération de certificat sont liés : un changement de génération cliente (promotion) incrémente le compteur runtime de l'admission ; les deux se confondent dans l'ordre des opérations du sérialiseur (hot-reload).

Effets. IDE-03 (« TLS et PQ appartiennent à la même génération cliente admise »), ETAT-01 (jeton de propriété) et TAM-09 : une variable IFC-02 ne peut pas être posée sans distinguer ces sens (AUD-07 E-08). Sous L2 les modèles de rotation ne portent pas de générations de certificat ; sous L1 ils les portent séparément ; L3 impose un lien non écrit. Le catalogue (IDE-03) demande d'inclure le chevauchement et le retrait.

Obligations : `IDE-03`, `ETAT-01`, `ETAT-07`, `IDE-02`. Lots : `SPEC-STATE`, `TAM-09`, `TLA-01`, `TLA-08`, `PROP-IDE`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-07 E-08, Q-07.

### AMB-68 · « Activation » : redémarrage gateway, bascule d'Orion, activation des leafs sous nouvelle CA, commit qui rend la génération utilisable

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-07 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `R-ORD-GW7` · ROTATION l. 3003 : « 7. À `activation_at`, redémarrer `heliosd` sur la nouvelle identité. »
- `R-ORD-CL9` · ROTATION l. 3034-3035 : « 9. Orion bascule à `activation_at` et une connexion v5 réussie marque la »
- `R-ORD-CA6` · ROTATION l. 3074-3075 : « 6. Préparer les nouvelles leafs, puis les activer dans leur propre transition. »
- `R-ACTIV2` · ROTATION l. 1772-1774 : « utilisée ; l'ancienne reste admise jusqu'à `not_after`. Si `activation_at` est »
- `R-STATUS-EXPIRED` · ROTATION l. 2358 : « `pending_commit`, `overlap`, `promoted`, `expired`, `revoked` \| »
- `R-RB-STATES` · ROTATION l. 1335 : « transition. Elle est refusée dans `active`, `promoted`, `expired` ou `revoked`. »

Lectures admissibles.

- **L1** : Quatre événements d'activation distincts, non ordonnés par une horloge commune : l'activation gateway est un redémarrage opérateur après `activation_at` (la gateway n'a pas d'événement d'admission propre), la bascule d'Orion a lieu à `activation_at` sur son horloge, la CA et les leafs s'activent par transitions propres et le commit rend la génération utilisable ; le modèle les laisse indépendants.
- **L2** : « Activation » désigne partout la promotion de la génération `next` en `active` à `activation_at` ; l'ordre « diffusion, puis activation » est le seul ordre à modéliser et les redémarrages ne sont que sa mise en œuvre côté gateway.
- **L3** : L'état `expired` existe dans le registre d'Astra mais pas dans la machine d'état de la gateway (le rollback est « refusé dans `expired` ») : une génération expirée n'est ni activée ni retirée par un événement nommé côté gateway.

Effets. Q-07 et IDE-03 : les points de réévaluation de la confiance côté Helios et Orion dépendent de l'événement « activation » choisi (AUD-07 P22 à P24, ND-01 à ND-04). Sans choix, TAM-09 et TLA-08 ne peuvent ordonner diffusion, activation et retrait.

Obligations : `IDE-03`, `ETAT-07`, `IDE-04`. Lots : `SPEC-EVENTS`, `TAM-09`, `TLA-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-07 E-09, AUD-07 E-12, AUD-07 ND-01, REN-18.

### AMB-69 · « Persister la génération avant que le client ne la reçoive » : génération candidate (`pending_grant`) ou `next`

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-07 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `A-GW-AUTH` · docs/adr/ADR-008-ASTRA-AUTORITE-CERTIFICATS.md l. 889-890 : « opérateur. La gateway reste l'autorité sur l'admission et doit persister la »
- `R-ORD-CL5` · ROTATION l. 3024-3026 : « 5. Helios vérifie l'autorisation, persiste et synchronise le »

Lectures admissibles.

- **L1** : « Persister la génération » désigne la persistance du grant candidat (`pending_grant`) avant la remise au client ; `next` n'existe qu'après le commit d'Orion ; la génération « reçue » par le client est donc un grant, non une génération admise.
- **L2** : « Persister la génération » désigne la persistance de la génération `next` elle-même avant la réception : la gateway considère `next` comme admise dès la persistance et avant le commit d'Orion, ce que l'état d'implémentation (`pending_grant`) contredit.

Effets. IDE-03 et ETAT-07 (persistance avant réception, MEN-26) : l'ensemble des états durables atteignables après panne (ND-09, ND-10) ; effet local sur TLA-06 et TLA-08.

Obligations : `IDE-03`, `ETAT-07`, `ETAT-08`. Lots : `TLA-06`, `TLA-08`, `SPEC-STATE`.

Références : AUD-07 E-16.

### AMB-70 · « Une leaf gateway active et une suivante » : TLS, PQ ou la paire

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-07 | IDX-A-29 |

Énoncés (source `fced071d`).

- `C-03.4-19` · contrat l. 514 : « Le profil épingle la CA déjà confirmée hors bande et conserve au plus une leaf »
- `C-03.4-20` · contrat l. 514-516 : « gateway active et une suivante, conformément à la »
- `V-PQ-PIN` · contrat l. 514-517 : « Le profil épingle la CA déjà confirmée hors bande et conserve au plus une leaf »
- `R-GW-TWO` · ROTATION l. 1080-1081 : « ouverte d'empreintes. Pendant une transition, Orion accepte au plus deux leafs »
- `R-NEXT-DEF` · ROTATION l. 1078-1079 : « Les champs `next_*` sont soit tous absents pour une famille inchangée, soit »

Lectures admissibles.

- **L1** : La leaf gateway est la leaf PQ seulement (le certificat TLS de la gateway est un certificat auto-signé épinglé séparément) : le profil conserve au plus une leaf PQ active et une suivante ; la famille TLS suit sa propre règle d'épinglage.
- **L2** : La leaf gateway est la paire (TLS, PQ) : les deux familles évoluent ensemble et au plus deux paires coexistent ; or la spécification de rotation admet « au plus deux leafs TLS gateway et deux leafs PQ gateway » (quatre couples possibles, dont des couples mixtes) et une transition mono-famille détermine la paire ; le cas d'une transition TLS+PQ atomique en chevauchement n'est pas traité.

Effets. IDE-03 (côté Orion, la leaf gateway est autorisée par le profil et la transaction se lie à la leaf exacte) : le nombre d'états de confiance d'Orion à modéliser et la population du couple (TLS, PQ) de la gateway acceptée en chevauchement (AUD-07 E-03, ND-15).

Obligations : `IDE-03`, `IDE-01`. Lots : `TAM-02`, `TAM-09`, `TLA-08`.

Références : AUD-07 E-03, Q-07.

### AMB-71 · « Génération consécutive », « transition valide », ancre unique ou deux CA pendant la migration

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | terme non défini | Q-07 | IDX-B-31, IDX-C-26 |

Énoncés (source `fced071d`).

- `C-15.3-18` · contrat l. 2590-2592 : « tout certificat PQ non autorisé par une transition valide de »
- `C-15.3-19` · contrat l. 2592-2594 : « épinglée et de génération consécutive est appliquée sans nouvelle »
- `C-03.4-19` · contrat l. 514 : « Le profil épingle la CA déjà confirmée hors bande et conserve au plus une leaf »
- `C-03.4-20` · contrat l. 514-516 : « gateway active et une suivante, conformément à la »
- `C-18-06` · contrat l. 2741-2742 : « Émettre une nouvelle CA opérateur `CA-PQ` en ML-DSA-87, à côté de l'ancienne, »
- `C-18-26` · contrat l. 2761-2762 : « puis retirer l'acceptation de l'ancienne CA. »
- `C-18-37` · contrat l. 2775-2776 : « La CA opérateur n'est jamais remplacée à la légère : la gateway n'en épingle »
- `C-15.4-14` · contrat l. 2616 : « L'identité est chargée une fois au démarrage. Une rotation exige »
- `C-15.4-15` · contrat l. 2616-2617 : « L'identité est chargée une fois au démarrage. Une rotation exige »

Lectures admissibles.

- **L1** : « Génération consécutive » est n+1 de la génération de décision signée par la CA déjà épinglée ; « transition valide » est une transition du sélecteur de rotation de `ROTATION-CERTIFICATS.md` ; la gateway n'épingle qu'une CA en régime stable et deux seulement pendant la migration (étape 1 à étape 7).
- **L2** (fail-closed, étiquette du producteur) : La gateway n'épingle jamais deux CA (« n'en épingle qu'une ») : l'étape 1 (nouvelle CA « à côté de l'ancienne ») concerne le poste opérateur, la gateway ne voit l'ancienne CA qu'avant le redémarrage de l'étape 5 ; entre 5 et 7 elle n'accepte qu'une CA.
- **L3** : Les deux CA sont acceptées entre le redémarrage de l'étape 5 et l'étape 7 (« retirer l'acceptation de l'ancienne CA ») ; « au plus une leaf active et une suivante » ne compte que les leafs sous une CA donnée ; l'ancre peut donc être double pendant la migration.

Effets. IDE-03, TAM-09, TLA-08 : le nombre d'ancres et de générations simultanément valides est un paramètre de modèle ; la transition d'import est appliquée « sans nouvelle confirmation » sous une définition de « consécutive » qui vit dans `ROTATION-CERTIFICATS.md`. ENR-06 (transitions autorisées ou confirmation hors bande). L'opposition au préambule (transition refusée entre invitation et document) est renvoyée à AUD-04.

Obligations : `ENR-06`, `IDE-03`, `IDE-04`, `ENR-01`. Lots : `TAM-01`, `TAM-09`, `TLA-08`, `PROP-ENR`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : Q-07, REN-10.

### AMB-72 · « Scelle les deux clés privées au TPM » : comportement sans TPM, et « credentials de GatewayBootstrap » non définis

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | comportement sur erreur | Q-14 (proposée) | IDX-B-32 |

Énoncés (source `fced071d`).

- `C-15.4-03` · contrat l. 2604-2606 : « gateway et une clé **ML-DSA-87** gateway, scelle les deux clés privées au TPM et »
- `C-15.4-07` · contrat l. 2608-2609 : « opérateur vérifie la preuve de possession, exige les deux credentials de »
- `C-15.4-13` · contrat l. 2613-2614 : « vers la gateway ; l'échange se fait par fichiers, avant qu'Astra possède un »
- `C-16-12` · contrat l. 2638 : « \| clés privées descellées du TPM \| à l'arrêt du processus \| »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Sans TPM utilisable l'initialisation échoue (erreur ferme) et aucune clé n'est créée en clair ; le scellement est une précondition de l'amorçage, conformément à la règle du dépôt (aucun repli silencieux).
- **L2** : Sans TPM le texte ne dit rien : l'initialisation peut utiliser le stockage protégé de repli de la plateforme (clés legacy en clair tolérées) ; « scelle » désigne un état d'implémentation, pas une exigence.

Effets. ENR-08 (amorçage gateway) et OBS-05 (stockage protégé traçable aux garanties du TPM) : la garantie « clé privée gateway scellée » est universelle ou conditionnelle au TPM. Hors modèle symbolique ; compte pour RUST-06 et EXP-08. Une exigence nécessaire non écrite relève d'AUD-06.

Obligations : `ENR-08`, `OBS-05`, `CLE-05`. Lots : `TLA-06`, `RUST-06`, `EXP-08`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

### AMB-73 · Profil `classic` portant un champ de négociation Helios : « ambigu et refusé », sans moment ni code d'erreur

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | comportement sur erreur | Q-14 (proposée) | IDX-A-27, IDX-C-31 |

Énoncés (source `fced071d`).

- `C-01-21` · contrat l. 381-383 : « empreinte, un plancher ou un autre champ de négociation Helios est ambigu et »
- `C-01-31` · contrat l. 383 : « refusé, jamais « nettoyé » automatiquement. »
- `C-01-19` · contrat l. 378-380 : « `key_negotiation` ne suffit jamais à transformer un profil Helios en profil »
- `C-14-15` · contrat l. 2367-2370 : « déjà enregistré comme Helios, supprimer le bloc `key_negotiation`, remplacer »
- `C-14-16` · contrat l. 2367-2370 : « profil `classic` est traité comme un downgrade et refusé. »
- `C-14-17` · contrat l. 2367-2370 : « son discriminant par `classic` ou réutiliser son identifiant stable dans un »
- `C-19-15` · contrat l. 2797-2799 : « Un ancien profil est « connu comme Helios » dès qu'il porte ou a porté, sous le »
- `C-19-05` · contrat l. 2790 : « \| `mode = classic`, valeur filaire `0x00` ou valeur réservée dans un message v5 \| refus au décodage et à l'admission v5 \| »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Le refus a lieu à l'import ou au chargement du profil (validation de configuration) avec une erreur de configuration locale ; le profil n'est jamais connecté ; aucun code public n'est produit (aucune connexion).
- **L2** : Le refus a lieu à la connexion (au moment du choix du protocole) : un profil ambigu est chargé mais refusé à `connect`, avec une erreur côté Orion ; les mêmes champs dans un profil enregistré comme Helios sont traités par la règle du plancher (downgrade refusé), indépendamment du profil `classic`.
- **L3** : « Connu comme Helios » dépend d'un historique (« porte ou a porté, sous le même identifiant stable, une ancre ») : l'historique et le moment du classement ne sont pas stockés par le contrat ; un profil Helios dont l'ancre a été supprimée est classé « classic » après reconstruction.

Effets. ETAT-09 (« Orion conserve le plancher d'un profil Helios et refuse sa conversion implicite en `classic`. Aucun mode v5 ni format hérité ne permet de contourner le refus ») : l'ensemble des chemins de conversion à explorer (import, chargement, connexion, réécriture) et le lieu du refus ; MEN-29.

Obligations : `ETAT-09`, `FIL-01`. Lots : `TLA-06`, `PROP-ETAT`, `RUST-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : MEN-29, AUD-03 K-18.

### AMB-74 · Résultat d'un rechargement à chaud invalide (PSK mal formé, keep-alive nul) : « échoue » non défini

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | comportement sur erreur | Q-14 (proposée) | IDX-A-15, IDX-C-38 |

Énoncés (source `fced071d`).

- `C-09.1-03` · contrat l. 1373 : « négociation : une gateway dont un pair porte un PSK mal formé ne démarre pas. »
- `C-12.1-29` · contrat l. 1802-1804 : « règle. Un fichier édité à la main pour désactiver le keep-alive d'un pair »
- `C-12.4-18` · contrat l. 2086-2087 : « `network.toml` édité à la main pour en créer un fait échouer le démarrage. »
- `C-20.1-78` · contrat l. 2934-2937 : « intervalle non nul, un `0` explicite est refusé, et le chargement comme la »
- `C-11.1-45` · contrat l. 1575-1576 : « `NetworkConfig::adopt_runtime_secrets_from` ; il ne remplace jamais un slot »
- `C-14-09` · contrat l. 2359 : « Le plancher ne redescend pas par hot-reload : la relecture de configuration »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : La relecture invalide est rejetée en entier : le démon continue de servir l'état précédent (les slots et le plancher runtime sont conservés) et journalise l'erreur ; seul un démarrage à froid sur fichier invalide échoue.
- **L2** : La relecture invalide arrête le démon (« échoue » = même effet que le démarrage) : tous les slots négociés sont vidés, le plancher runtime plus fort est supprimé par le redémarrage suivant, ce qui abaisse la protection en mode dégradé.
- **L3** : La relecture adopte les parties valides et refuse le pair fautif en le nommant ; les autres pairs ne sont pas affectés ; l'état du pair fautif est celui du fichier précédent.

Effets. ETAT-07 et ETAT-08 (rechargement adopte secrets runtime et plancher) : la sûreté « le plancher ne redescend pas par hot-reload » dépend de ce qu'un rechargement qui échoue laisse en place ; L2 peut abaisser le plancher runtime par un arrêt sur fichier invalide.

Obligations : `ETAT-07`, `ETAT-08`, `ETAT-04`. Lots : `TLA-06`, `TLA-07`, `TLA-08`, `RUST-03`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 K-08.

### AMB-75 · « Identifiant, nonce ou challenge entièrement nul est refusé à la réception » : population des champs concernés

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-14 (proposée) | IDX-A-25 |

Énoncés (source `fced071d`).

- `C-04.3-30` · contrat l. 698 : « Un identifiant, nonce ou challenge entièrement nul est refusé à la réception, »
- `C-07.1-04` · contrat l. 967 : « \| `transaction_id` \| 16 octets, pas tous nuls \| »
- `C-03.4-04` · contrat l. 498 : « \| `serial` \| série aléatoire de 16 octets, non nulle \| »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Le refus vaut pour tous les identifiants, nonces et challenges reçus par la gateway ou Orion : `transaction_id`, `client_nonce`, `gateway_nonce`, `server_challenge`, `invitation_id`, `request_id`, séries de certificats ; la table de §7.1 ne l'énonce que pour `transaction_id`.
- **L2** : Le refus vaut pour les champs dont la table de format l'énonce (`transaction_id`, série non nulle, `invitation_id`) ; un `client_nonce` nul n'est pas refusé (le challenge à usage unique rend le nonce non critique pour le rejeu) ; la phrase de §4.3 est une consigne générale.

Effets. FIL-01 (rejet avant mutation du slot) et CLE-04 (traitement de l'échec d'aléa) : le domaine des valeurs acceptées à modéliser ; un `client_nonce` nul change la fraîcheur du PSK (CLE-02) si le nonce entre dans le sel HKDF. Effet local.

Obligations : `FIL-01`, `CLE-04`, `CLE-02`. Lots : `PROP-IDE`, `TAM-03`, `RUST-01`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

### AMB-76 · « Clé WireGuard valide » : sens de « valide » (taille, canonicité, faible ordre)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-14 (proposée) | IDX-A-19 |

Énoncés (source `fced071d`).

- `C-07.1-06` · contrat l. 969 : « \| `client_wg_public_key` \| clé WireGuard valide \| »
- `C-04.1-22` · contrat l. 577 : « Les représentations filaires sont canoniques : base64 RFC 4648 standard avec »

Lectures admissibles.

- **L1** : « Valide » = 32 octets décodés en base64 canonique (contrôle de §4.1) ; aucune vérification de point (faible ordre, X25519 nul) n'est prescrite par le contrat de la requête.
- **L2** : « Valide » comprend l'exclusion des clés de faible ordre ou du point nul (clé WireGuard utilisable) ; la requête qui porte une telle clé est refusée avant mutation du slot.

Effets. FIL-01 et ENR-03 : l'ensemble des clés WireGuard acceptées ; sous L1 une clé de faible ordre peut être liée à un pair (résolution mTLS) ; effet local sur l'unicité IDE-02.

Obligations : `FIL-01`, `IDE-02`, `ENR-03`. Lots : `PROP-IDE`, `TAM-02`, `RUST-01`, `RUST-05`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

### AMB-77 · Pipeline d'aléa : « TRNG → DRBG », « source d'entropie plateforme » ; CTR-DRBG « ni dérivé ni semé en pleine entropie »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | terme non défini | Q-14 (proposée) | IDX-C-37, IDX-C-64 |

Énoncés (source `fced071d`).

- `C-04.3-01` · contrat l. 633-641 : « Tout matériel aléatoire du protocole — `transaction_id`, `client_nonce`, »
- `C-04.3-06` · contrat l. 644-648 : « avec **fonction de dérivation** (`use_df = true`, SP 800-90Ar1 §10.2.1.3.2), ou »
- `C-04.3-07` · contrat l. 645 : « CTR-DRBG, deux instanciations sont acceptables et une seule doit être annoncée : »
- `C-04.3-37` · contrat l. 650-651 : « démarrage annonce laquelle est en service ; il n'existe pas de troisième forme, »
- `C-20.1-33` · contrat l. 2884-2885 : « rendu en erreur ; fournisseur absent, CTR-DRBG ni dérivé ni semé en pleine »
- `C-00-09` · contrat l. 261 : « Pipeline TRNG → seed/reseed → DRBG → PSK, échec ferme sans repli »
- `C-17.1-11` · contrat l. 2667 : « \| **recherche exhaustive sur un PSK statique** \| **32 octets issus d'un pipeline TRNG → DRBG** \| »

Lectures admissibles.

- **L1** : Le « pipeline TRNG → DRBG » désigne, sous trois noms, la source d'entropie de la plateforme suivie d'un CTR-DRBG instancié selon l'une des deux formes admises ; l'absence d'une seule des deux conditions (dérivation, pleine entropie) suffit au refus (« ni... ni » = « pas l'un des deux »).
- **L2** : Le « TRNG » est une source matérielle distincte de la source d'entropie plateforme et n'existe pas dans §4.3 ; « ni dérivé ni semé en pleine entropie » refuse seulement le cas où les deux manquent ; une instanciation à moitié conforme est admise.

Effets. CLE-06 (le fournisseur d'aléa respecte les exigences d'instanciation, les pannes empêchent l'émission) et CLE-04 : l'interface IFC de l'aléa (une instanciation conforme ou non) ; hors modèle symbolique, argument d'audit. La limite connue (reseed, résistance à la prédiction) reste renvoyée à AUD-04.

Obligations : `CLE-06`, `CLE-04`. Lots : `RUST-07`, `TAM-00`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

### AMB-78 · Tableaux d'entiers JSON (`[u8; 16]`, `[u8; 32]`, `Vec<u8>`) : canonicité non énoncée face à la canonicité base64/hex

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-16 (proposée) | IDX-A-02 |

Énoncés (source `fced071d`).

- `C-04.1-22` · contrat l. 577 : « Les représentations filaires sont canoniques : base64 RFC 4648 standard avec »
- `C-05.1-03` · contrat l. 817-818 : « Les tableaux `[u8; 16]`, `[u8; 32]` et `Vec<u8>` utilisent l'encodage JSON de »
- `C-05.1-04` · contrat l. 818-819 : « signatures représentées par des chaînes sont en base64. »
- `C-04.1-26` · contrat l. 581-583 : « différente est refusée, même si un décodeur permissif pourrait produire les »

Lectures admissibles.

- **L1** : Un tableau d'entiers JSON a une seule représentation (entiers décimaux 0..255, sans espace significatif) : la règle de canonicité de §4.1 ne vise que base64 et hexadécimal, et le tableau est canonique par construction.
- **L2** (fail-closed, étiquette du producteur) : Un tableau d'entiers JSON admet plusieurs écritures (entiers avec zéros, exposants, flottants égaux à un entier) : « toute autre représentation est refusée » s'applique aussi, et le décodeur doit refuser celles qui ne sont pas la forme canonique ; le contrat ne définit pas cette forme.

Effets. FIL-01 et FIL-02 : l'ensemble des représentations qui produisent les mêmes octets (équivalence de décodage) change ; effet limité aux champs de §5.1 qui sont des tableaux d'entiers.

Obligations : `FIL-01`, `FIL-02`. Lots : `PROP-IDE`, `RUST-01`, `RUST-05`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

### AMB-79 · Taille de trame : l'en-tête de 4 octets compris ou non dans « 65536 » ; facteur « deux et demi »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | valeur ou unité | Q-16 (proposée) | IDX-A-12 |

Énoncés (source `fced071d`).

- `C-04.1-08` · contrat l. 555 : « \| taille maximale d'une trame \| `65536` octets \| »
- `C-05.1-02` · contrat l. 815 : « La longueur autorisée va de 1 à 65536 octets inclus. »
- `C-04.1-19` · contrat l. 570-571 : « La fenêtre de réception du flux et celle de la connexion valent chacune »
- `C-04.1-35` · contrat l. 599 : « La borne de 64 Kio est conservée ; elle laisse un facteur deux et demi sur le »

Lectures admissibles.

- **L1** : La longueur de 65536 octets est celle de la charge utile (hors en-tête de 4 octets) : la trame totale est 4 + 65536 octets, d'où la fenêtre de 196620 = 3 x (4 + 65536) ; « longueur autorisée de 1 à 65536 » vise la charge.
- **L2** : La « taille maximale d'une trame » de 65536 octets comprend l'en-tête : la charge utile maximale est 65532 octets ; « de 1 à 65536 » comprend alors l'en-tête ; la fenêtre de 196620 est calculée avec l'autre convention.

Effets. OBS-04 (limites de trame, contrôle avant allocation) : une différence d'une valeur de 4 octets ; sans conséquence sur la sûreté mais change la plus grande trame valide à tester.

Obligations : `OBS-04`, `FIL-01`. Lots : `TLA-11`, `RUST-05`, `EXP-07`.

### AMB-80 · Port 8080 du `release` : valeur normative ou exemple ; port de l'URL `heliosd_url`

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **rédactionnelle** | valeur ou unité | Q-16 (proposée) | IDX-A-31 |

Énoncés (source `fced071d`).

- `C-07.5-05` · contrat l. 1079 : « POST http://<adresse-WireGuard-gateway>:8080/api/key-negotiation/release »
- `C-07.5-07` · contrat l. 1083-1084 : « L'adresse vient de `heliosd_url`, doit être une adresse de la gateway routée »

Lectures admissibles.

- **L1** : Le port 8080 est la valeur normative du `release` ; « l'adresse vient de `heliosd_url` » vise l'hôte seulement.
- **L2** : Le port est celui de `heliosd_url` ; le 8080 du bloc est l'exemple de la configuration par défaut ; la source du port est la configuration du profil.

Effets. Aucun effet sur les modèles de protocole ; concerne EXP-09 (pare-feu et routage) et la configuration de test des essais de cible.

Obligations : `VIE-04`, `OBS-04`. Lots : `EXP-09`, `RUST-10`.

### AMB-81 · « Toutes les signatures » / « relier aux messages précédents » : liaison de challenge, gateway et identités selon le message

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-16 (proposée) | IDX-A-18, IDX-C-62 |

Énoncés (source `fced071d`).

- `C-00-12` · contrat l. 264 : « Challenge, gateway et identités dans toutes les signatures et dans le HKDF »
- `C-07.5-20` · contrat l. 1114 : « Il n'y a ni `server_challenge`, ni horodatage. WireGuard rejette les paquets »
- `C-08.4-01` · contrat l. 1321-1328 : « La confirmation est signée sur : »
- `C-08.3-01` · contrat l. 1302-1315 : « \|\| optional(kem_ciphertext) »
- `C-02.1-04` · contrat l. 418-419 : « - une liaison entre identité WireGuard cliente, **identité de la gateway »
- `citation directe` · catalogue l. 258 : « Relier ces garanties aux messages précédents et à la génération courante du slot. »

Lectures admissibles.

- **L1** : La liaison désigne la clôture de transaction par `transaction_id` et challenge : la confirmation et le commit signent version, challenge et `transaction_id` (pas la gateway ni les clés) ; « dans toutes les signatures » s'entend « dans toutes les signatures qui ont un challenge » ; le `release` n'a ni challenge ni horodatage et se lie par `installed_transaction_id`.
- **L2** : La liaison exige l'accord sur le contenu (mode, clés, ciphertext) : la confirmation et le commit sans clés ni gateway ne lient pas ces valeurs et le font indirectement par le challenge consommé (une seule requête) ; « relier » est plus fort qu'une simple clôture.
- **L3** : « Toutes les signatures » est littéral : le `release`, la confirmation et le commit doivent aussi porter challenge, gateway et identités ; l'absence est un écart du texte (renvoi AUD-04).

Effets. AUT-01 et AUT-02 (accord injectif, authentification) : la définition de l'accord à prouver en Tamarin (sur quels champs) ; AUD-03 K-09 (AUT-02 non comparable). Sous L1 la preuve d'accord sur la clé de la gateway par la confirmation est portée par la réponse, non par la confirmation ; sous L2 elle doit l'être par la confirmation.

Obligations : `AUT-01`, `AUT-02`, `FRA-03`. Lots : `PROP-IDE`, `TAM-04`, `RUST-01`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-09, AUD-03 K-02.

### AMB-82 · Classement « tunnel » : VIP `/32` IPv4 ou `/128` IPv6 face à « l'unique VIP `/32` » ; « erreur publique générique » non nommée

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-16 (proposée) | IDX-A-20 |

Énoncés (source `fced071d`).

- `C-07.6-07` · contrat l. 1166-1167 : « - **Classement par la gateway.** Une connexion dont l'adresse source est la VIP »
- `C-07.5-15` · contrat l. 1105-1107 : « résout l'adresse source réelle vers l'unique VIP `/32` admise, sans consulter »
- `C-07.6-10` · contrat l. 1171-1172 : «   le mode demandé est `ml_kem`. Tout autre cas reçoit l'erreur publique »

Lectures admissibles.

- **L1** : Le `release` comme le renouvellement admettent les deux familles : « `/32` » du `release` est un cas IPv4 de l'énoncé général (`/32` ou `/128`) ; l'erreur publique générique du classement tunnel est `rejected`.
- **L2** : Le `release` n'est ouvert qu'aux pairs à VIP IPv4 `/32` (IPv6 hors v5 pour ce canal) ; le renouvellement admet les deux familles ; l'erreur générique n'est pas nommée et peut différer d'un code de §5.3.

Effets. VIE-01 et VIE-04 (VIP vers pair admis) : la population de pairs pour lesquels `release` et renouvellement s'appliquent ; MEN-27 (IPv4 et IPv6). Le code de l'erreur générique tient à AMB-38.

Obligations : `VIE-01`, `VIE-04`, `OBS-01`. Lots : `TLA-10`, `TAM-10`, `EXP-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

### AMB-83 · « Les empreintes v2 » et `helios peer list` qui montre « les invitations consommées »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **rédactionnelle** | terme non défini | Q-16 (proposée) | IDX-C-32 |

Énoncés (source `fced071d`).

- `C-19-23` · contrat l. 2810-2811 : « `helios peer list` doit montrer les invitations consommées, les empreintes »
- `C-03.4-37` · contrat l. 538 : « **Une seule représentation d'empreinte existe en v5.** L'ancienne empreinte »
- `C-08-12` · contrat l. 1217 : « \| certificat PQ v2 \| `helios-key-negotiation-pq-certificate-v2` \| »

Lectures admissibles.

- **L1** : « Empreintes v2 » désigne l'empreinte canonique du certificat PQ v2 (SHA-256 de la sérialisation binaire canonique), seule représentation v5 ; elle s'oppose à l'empreinte héritée `serde_json`.
- **L2** : « Empreintes v2 » désigne un format intermédiaire de la migration distinct de l'empreinte v5 ; deux représentations coexistent pendant la migration.

Effets. IDE-04 (« l'empreinte canonique fait foi ») : la population des empreintes admises pendant la migration. Effet local. La façon dont la gateway connaît les invitations consommées est renvoyée à AUD-06.

Obligations : `IDE-04`. Lots : `PROP-IDE`, `RUST-01`.

Références : REN-20.

### AMB-84 · « Les noms de structures et de fonctions cités sont ceux qu'attend le code Rust » : statut normatif des noms de code

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | portée d'un mode | Q-16 (proposée) | IDX-C-61, IDX-C-50 |

Énoncés (source `fced071d`).

- `C-P-161` · contrat l. 245-246 : « Les noms de structures et de fonctions cités sont ceux qu'attend le code Rust »
- `C-11.1-44` · contrat l. 1574-1575 : « 4. Le hot-reload adopte les secrets et le plancher runtime comme l'exige »
- `C-21-63` · contrat l. 3106 : « **Le cycle complet des certificats est implémenté.** »

Lectures admissibles.

- **L1** : Les noms de code cités sont des repères de lecture, non normatifs : seul le comportement décrit est contractuel ; une divergence de nom entre le contrat et le Rust n'est pas un écart (AUD-08 ne la compte pas).
- **L2** : Les noms de code cités font partie du contrat (« ceux qu'attend le code Rust après bascule ») : un renommage ou l'absence d'un nom cité est un écart de conformité à relever ; la correspondance Rust (RUST-08) doit les employer comme points de trace.

Effets. RUST-08 et AUD-08 : l'ensemble des écarts de nommage ; sans effet sur les modèles de protocole. Le renvoi « §12.5 » de §21 qui désigne `ROTATION-CERTIFICATS.md` et non le §12.5 du contrat est de la même famille (renvoi ambigu).

Obligations : `AUT-03`. Lots : `RUST-08`, `RUST-RESULTS`.

### AMB-85 · « Tout le protocole passe en catégorie 5 » face aux signatures d'artefacts éditeur en ML-DSA-65

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-16 (proposée) | IDX-C-63 |

Énoncés (source `fced071d`).

- `C-00-26` · contrat l. 274 : « **ML-DSA-87** : tout le protocole passe en catégorie 5 »
- `C-04.4-02` · contrat l. 713 : « **La v5 tranche : ML-DSA-87, catégorie 5, sur toute la PKI de négociation.** »
- `C-04.4-05` · contrat l. 721-723 : « [ADR-002](../adr/ADR-002-SIGNATURES-PQ.md) : Ed25519 **et** ML-DSA-65, trousseau »

Lectures admissibles.

- **L1** : « Le protocole » désigne la négociation et sa PKI (catégorie 5, ML-DSA-87) ; les signatures d'artefacts éditeur (ML-DSA-65, ADR-002) sont un autre protocole et ne sont pas concernées.
- **L2** : « Tout le protocole » inclut tout objet signé du système Helios ; les artefacts éditeur en catégorie 3 sont une exception non énoncée dans la ligne de §0.

Effets. IDE-04 et HYP-02 (domaines de signature séparés) : effet nul sur la preuve si les deux domaines sont séparés (AGENTS.md : ML-DSA-65 et ML-DSA-87 ne sont pas interchangeables).

Obligations : `IDE-04`. Lots : `PROP-IDE`, `TAM-00`.

### AMB-86 · Ordre des vérifications du `release` : phrase de §0 (« d'abord ... puis ») et liste complète de §7.5

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | instant ou ordre non fixé | Q-13 (proposée) | IDX-C-66 |

Énoncés (source `fced071d`).

- `C-00-48` · contrat l. 315-317 : « le tunnel encore monté. La gateway résout d'abord la VIP source vers son unique »
- `C-07.5-44` · contrat l. 1105-1110 : « clé WireGuard. L'API applique `require_peer` avant la vérification ML-DSA : elle »
- `C-07.5-17` · contrat l. 1109 : « clé de recherche. La clé gateway est comparée à l'identité locale. Enfin, le »
- `C-07.5-15` · contrat l. 1105-1107 : « résout l'adresse source réelle vers l'unique VIP `/32` admise, sans consulter »

Lectures admissibles.

- **L1** : La phrase de §0 est un résumé : source résolue, clé du message comparée, puis signature et propriétaire ; la liste de §7.5 est l'ordre normatif et ajoute la comparaison de la clé gateway avant la signature ; le propriétaire est contrôlé sous le sérialiseur, après la signature.
- **L2** : Les deux textes sont normatifs et non superposables : §0 place l'identifiant propriétaire avant ou avec la signature, §7.5 le place sous le sérialiseur ; un modèle doit choisir l'un des deux ordres.

Effets. VIE-04 (le `release` vérifie le pair issu de la source, le certificat PQ et la signature) : ordre d'événements de TLA-10 ; sans effet sur la sûreté tant que toutes les vérifications précèdent l'effet. AUD-03 K-17 et L-02.

Obligations : `VIE-04`. Lots : `TLA-10`, `RUST-10`.

Références : AUD-03 K-17, AUD-03 L-02.

### AMB-87 · « Fuite après échec Orion : adaptateur conservé, paquets rejetés » : cas couverts (échec avant la pose, après trois échecs, à la déconnexion)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | population ou quantificateur | Q-13 (proposée) | IDX-C-17 |

Énoncés (source `fced071d`).

- `C-17.1-26` · contrat l. 2682 : « \| fuite après échec Orion \| adaptateur conservé, paquets rejetés \| »
- `C-11.4-01` · contrat l. 1655-1656 : « Un échec après la pose locale peut laisser le nouveau PSK côté Orion et le slot »
- `C-11.4-03` · contrat l. 1656-1657 : « précédent côté gateway. Les handshakes WireGuard échouent alors. Orion conserve »
- `C-11.4-05` · contrat l. 1657-1658 : « fuite vers l'interface physique. »
- `C-07.5-31` · contrat l. 1128-1129 : « zéroïse sa copie et démonte l'adaptateur dans tous les cas. La gateway »
- `C-12.2-19` · contrat l. 1831-1833 : « interne **avant** le démontage de l'adaptateur, puis la zéroïsation locale. La »
- `citation directe` · catalogue l. 302 : « Un échec de négociation côté Orion conserve la protection de routage annoncée. »

Lectures admissibles.

- **L1** : La protection est celle de l'échec après la pose locale (désynchronisation) : l'adaptateur reste monté, les paquets sont rejetés par WireGuard et il n'y a pas de fuite ; avant la pose, aucun adaptateur n'est monté ou il l'est sur l'ancien PSK (pas de fuite) ; après trois échecs le tunnel reste en erreur (fermé).
- **L2** : La protection vise tout échec de négociation d'Orion, y compris avant la pose et à la déconnexion : à la déconnexion, le démontage de l'adaptateur est volontaire et n'est pas un échec ; « conserve la protection de routage » exclut tout trafic sur l'interface physique à tout instant du chemin d'erreur.
- **L3** : Le contrat est muet avant la pose et après trois échecs (AUD-03 K-06) : la protection de routage est une propriété du kill-switch (ADR-001) que la négociation ne modifie pas ; hors du périmètre du protocole.

Effets. VIE-09 (composante Cible) : l'ensemble des états d'échec où la propriété doit être vérifiée ; la durée et l'effet de la coupure relèvent de l'essai sur WireGuard Linux et WireGuard-NT. Change le nombre de chemins d'échec de TLA-09 et le protocole EXP-09.

Obligations : `VIE-09`, `ETAT-05`. Lots : `TLA-09`, `EXP-03`, `EXP-09`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2

Références : AUD-03 K-06.

### AMB-88 · « Pour chaque chemin applicable » (VIE-08, catalogue) : population des chemins nominaux à atteindre

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-12 (proposée) | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-07.6-01` · contrat l. 1152-1155 : « inchangée** (challenge, requête signée, réponse, confirmation, commit) : mêmes »
- `C-12.3-35` · contrat l. 1922-1923 : « Chaque renouvellement est une **transaction complète** : nouveau challenge, »
- `C-15.2-75` · contrat l. 2512-2513 : « « Accepter une demande… » dans Orion (« Astra › Enrôlement ») traite la demande, écrit les deux feuilles et »
- `citation directe` · catalogue l. 301 : « Un scénario nominal doit pouvoir aller de l'admission au commit, puis au renouvellement ou au retrait, pour chaque chemin applicable. »

Lectures admissibles.

- **L1** : Les chemins applicables sont les combinaisons (mode `ml_kem` ou `static_psk`) x (première connexion, renouvellement dans le tunnel, reconnexion publique) x (admission par invitation ou par fichier) ; un scénario nominal doit exister pour chaque combinaison permise par le plancher.
- **L2** : Les chemins applicables sont ceux que le contrat nomme (première connexion ML-KEM, renouvellement, `release`, retrait, redémarrage) ; `static_psk` n'a que le chemin « négociation statique puis `configured_static` » sans renouvellement ni retrait par `release`.

Effets. VIE-08 et TLA-12 : la liste des scénarios à rendre atteignables (non-vacuité par mode, ARBITRAGE-B01) ; le catalogue ne définit pas « applicable ». AUD-03 VIE-08 (à préciser).

Obligations : `VIE-08`, `ENR-04`. Lots : `TLA-12`, `TLA-05`, `PROP-VIE`.

Références : AUD-03 VIE-08, ARBITRAGE-B01.

### AMB-89 · Statut du corps v4 de l'ADR-005 : « historique » (non caduc), amendements, dispositions « non confirmées »

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | autre | Q-15 (proposée) | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `citation directe` · ADR-005 l. 9 : « Le corps de cet ADR décrit le protocole **v4**, conservé comme historique. »
- `citation directe` · ADR-005 l. 953 : « Restent en vigueur, tels que décrits dans le corps de l'ADR : le second port »

Lectures admissibles.

- **L1** (fail-closed, étiquette du producteur) : Seules les dispositions v4 que la liste de l'amendement du 6 août (« Restent en vigueur ») nomme, ou qu'un amendement reprend, sont en vigueur ; les 79 dispositions « incertaines » d'AUD-02 ne fondent aucune exigence et la valeur filaire vient du contrat.
- **L2** : Le corps v4 reste en vigueur sauf renversement par un amendement (« historique » ne veut pas dire « caduc ») : les 79 dispositions incertaines valent comme exigences d'architecture (ADR = intention) et chacune doit être rapprochée du contrat v5.
- **L3** : L'ADR fixe l'intention et le contrat le comportement filaire (AGENTS.md, source de vérité) ; aucun ordre entre l'ADR et le contrat n'est donné en cas de désaccord ; la disposition la plus protectrice s'applique jusqu'à arbitrage.

Effets. Le périmètre normatif de la campagne : sous L1 le catalogue ne porte aucune exigence tirée des 79 dispositions incertaines ; sous L2 il en porte ; l'arbitrage appartient au coordinateur (AUD-GATE). Concerne la fidélité normative (ACCEPTANCE-CRITERIA) pour les obligations qui citent l'ADR (CLE-03, VIE-05, ETAT-06).

Obligations : `CLE-03`, `VIE-05`, `ETAT-06`, `ENR-02`. Lots : `AUD-GATE`, `SPEC-HYPOTHESES`, `PROP-GATE`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L3

Références : AUD-02, REN-17.

### AMB-90 · Plusieurs lectures du plancher (contrôle 6, réservation sous sérialiseur, étape 4 du commit) : laquelle fait foi

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **structurante** | instant ou ordre non fixé | Q-08 | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-13-40` · contrat l. 2259 : « 6. vérification du plancher du pair ; »
- `C-13-47` · contrat l. 2265-2266 : « 12. **consommation atomique du challenge** et réservation de la génération, »
- `C-11.1-17` · contrat l. 1538-1539 : « les PSK courants sont relus sous le sérialiseur du slot ; les attentes de »
- `C-11.2-05` · contrat l. 1593-1594 : « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et »
- `C-14-05` · contrat l. 2352-2354 : « sous ce plancher **avant** de poser un slot, avec `rejected` — la v4 répondait »

Lectures admissibles.

- **L1** : Le contrôle 6 (hors sérialiseur) est un filtre précoce ; la valeur qui fait foi est celle relue à la réservation sous le sérialiseur du slot (« le mode minimal et les PSK courants sont relus ») : un plancher élevé entre-temps par une autre transaction refuse la requête à ce moment.
- **L2** : Le contrôle 6 fait foi : le plancher n'est pas relu à la réservation (la relecture ne porte que sur les PSK courants) ; une élévation concurrente après le contrôle 6 n'est détectée qu'à l'étape 4 du commit, où l'élévation compare au plancher alors courant (« si le mode est plus fort »).
- **L3** : Chaque point lit le plancher courant et décide par rapport à lui ; une requête admise au contrôle 6 puis dépassée par l'élévation d'une transaction concurrente peut être commitée à un mode inférieur au plancher alors courant si aucune relecture n'a lieu avant la signature.

Effets. ETAT-04, ETAT-09 et ETAT-01 : s'il existe un intervalle entre la vérification et la réservation où un plancher peut monter, la propriété « le plancher ne redescend pas » dépend de la relecture sous sérialiseur ; L3 admet une exécution qui contredit le cliquet. Population : deux négociations concurrentes d'un même pair (une seule peut être `preparing`, C-11.1-28).

Obligations : `ETAT-09`, `ETAT-04`, `ETAT-01`. Lots : `TLA-01`, `TLA-02`, `TLA-06`, `RUST-03`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L1

Références : AUD-03 L-01, Q-08.

### AMB-91 · « Absence de transaction concurrente » : état `preparing` du pair ou toute négociation en cours (connexion avant réservation)

| Gravité | Nature | Question | Origine |
| --- | --- | --- | --- |
| **locale** | population ou quantificateur | Q-13 (proposée) | nouvelle (non relevée par l'index) |

Énoncés (source `fced071d`).

- `C-13-45` · contrat l. 2264 : « 11. absence de transaction concurrente et de période de repos pour ce pair ; »
- `C-11.1-28` · contrat l. 1552 : « la donnée de rollback. Une seule transaction peut être `preparing` par pair. »
- `C-04.5-07` · contrat l. 743 : « \| **négociations** simultanées \| 128 \| »
- `C-04.5-36` · contrat l. 785-787 : « seconde limite porte sur l'empreinte admise et donc sur le pair, indépendamment »
- `C-13-47` · contrat l. 2265-2266 : « 12. **consommation atomique du challenge** et réservation de la génération, »

Lectures admissibles.

- **L1** : Une transaction concurrente est une transaction `preparing` du même pair (état du slot) : une seconde connexion du même pair qui n'a pas encore réservé n'est pas concurrente ; elle est refusée à la réservation si le slot est pris (contrôle 11 puis 12 sous sérialiseur).
- **L2** : Une transaction concurrente est toute négociation en cours pour ce pair, y compris une connexion authentifiée qui a ouvert un challenge mais pas encore envoyé sa requête ; le contrôle 11a refuse la seconde requête tant que la première connexion vit (jusqu'à 90 s).

Effets. TLA-02 (négociations concurrentes) : le nombre de connexions simultanées d'un même pair qui peuvent atteindre l'étape 12, et donc l'ensemble des entrelacements à explorer ; limite par identité (8 par minute) et limite globale (128) ne tranchent pas. Concerne ETAT-01 et OBS-03.

Obligations : `ETAT-01`, `OBS-03`, `FRA-01`. Lots : `TLA-02`, `TLA-01`, `TLA-11`.

Lecture la plus prudente (fail-closed, étiquette du producteur, sans arbitrage) : L2


## 4. Traçabilité des 138 entrées d'origine

Chaque ligne reprend un point des §4 des README de l'index. `retenue` : première origine d'une ambiguïté ; `fusionnée` : l'une des origines d'une ambiguïté (la cible est
indiquée) ; `renvoyée` : renvoi `REN-nn` (§6) ; `écartée` : motif donné. Aucune entrée ne disparaît sans trace.

| Entrée | Libellé | Disposition | Cible ou motif |
| --- | --- | --- | --- |
| IDX-A-01 | confirmation_timeout_secs : « strictement positif » contre [1, 45] s | retenue | AMB-23 |
| IDX-A-02 | Canonicité base64/hex contre tableaux d'entiers JSON | retenue | AMB-78 |
| IDX-A-03 | Code d'erreur d'une représentation non canonique | retenue | AMB-38 ; renvoi aussi : REN-04 |
| IDX-A-04 | Moment et code des erreurs de protocole après mTLS (second flux, second challenge) | fusionnée | AMB-38 |
| IDX-A-05 | Périmètre de rejected et internal ; limites sans code nommé | fusionnée | AMB-38 |
| IDX-A-06 | Indistinguabilité de rejected : portée des observables | retenue | AMB-39 |
| IDX-A-07 | Statuts HTTP du release contre « ne révèlent jamais l'état du slot » | retenue | AMB-40 ; renvoi aussi : REN-05 |
| IDX-A-08 | Reseed : 2^20 appels, prédiction par appel, contre limite connue du préambule | renvoyée-AUD-04 | REN-11 |
| IDX-A-09 | Délais 45 s, 90 s, somme de 75 s, « retry » non défini | retenue | AMB-18 |
| IDX-A-10 | Idle timeout QUIC de 50 s, aucun keep-alive QUIC, délai de confirmation de 45 s | fusionnée | AMB-19 |
| IDX-A-11 | Fenêtres de limitation : glissante ou fixe ; clé IPv4 ou /64 | retenue | AMB-20 |
| IDX-A-12 | Taille de trame 65536 : en-tête compris ou non ; facteur deux et demi | retenue | AMB-79 |
| IDX-A-13 | Fraîcheur du PSK par le nonce client sans restriction au mode ml_kem | retenue | AMB-43 |
| IDX-A-14 | PSK statiques multiples et choix du PSK installé | retenue | AMB-48 |
| IDX-A-15 | PSK statique mal formé : rechargement à chaud non dit | retenue | AMB-74 |
| IDX-A-16 | Validité temporelle du certificat PQ : unité, dérive, 825 jours | retenue | AMB-22 |
| IDX-A-17 | Encodages non définis : role:u8, mode:u8 | retenue | AMB-62 |
| IDX-A-18 | Liaisons des signatures : champs non signés relevés comme faits | retenue | AMB-81 |
| IDX-A-19 | « Clé WireGuard valide » non défini | retenue | AMB-76 |
| IDX-A-20 | Classement tunnel /32 ou /128 ; erreur publique générique non nommée | retenue | AMB-82 |
| IDX-A-21 | Nombre de reprises : trois tentatives contre « retenté dans le tunnel » | fusionnée | AMB-11 |
| IDX-A-22 | Seuils de vivacité 150, 300, 180, 120 s : valeurs de WireGuard | retenue | AMB-09, AMB-17 |
| IDX-A-23 | Attente du release de deux secondes ; corps de 32 Kio répété | retenue | AMB-57 |
| IDX-A-24 | Plafond de 100 Gio, 80 % contre 90 % historique, 24 h répétées | retenue | AMB-15 |
| IDX-A-25 | Rejet des valeurs nulles : population des champs | retenue | AMB-75 |
| IDX-A-26 | Nombre et gestion du challenge : destruction à refus, à expiration, à fermeture | fusionnée | AMB-36 |
| IDX-A-27 | Profil classic ambigu : ni moment ni code d'erreur | retenue | AMB-73 |
| IDX-A-28 | ctx d'enrôlement de la table de §8 dont les formats relèvent de §15 | écartée | Renvoi vers §15 résolu par B04a (README-11-15 point 30) ; la tension résiduelle est le point IDX-B-30. |
| IDX-A-29 | Ancre de confiance du profil renvoyée à ROTATION-CERTIFICATS.md | retenue | AMB-70 |
| IDX-A-30 | Statut de l'élimination du rejeu authentifié | retenue | AMB-37 |
| IDX-A-31 | Port 8080 du release | retenue | AMB-80 |
| IDX-A-32 | Référence d'horloge de la dérive de ±30 s | retenue | AMB-21 |
| IDX-B-01 | Intervalle entre renégociations : 2 s, 11 s, repos de 10 s | retenue | AMB-10 ; renvoi aussi : REN-01 |
| IDX-B-02 | Nombre de tentatives : trois, budget, retentes de 1 à 15 minutes | retenue | AMB-11 |
| IDX-B-03 | « Quelques secondes », « moins de trois minutes », micro-coupure, 80 Gio à 1 Gbit/s | retenue | AMB-15, AMB-16 |
| IDX-B-04 | Valeurs numériques vérifiées exactes ; « huit fois plus longue » approximatif | écartée | Arithmétique vérifiée exacte par l'index ; l'approximation « huit fois » (8,57) n'a aucune lecture alternative qui change un modèle. |
| IDX-B-05 | Seuils de vivacité, période d'observation, « tunnel censé être monté » | retenue | AMB-09, AMB-13, AMB-17 |
| IDX-B-06 | Horloges et point de départ : monotone ou murale, pose ou commit, limite visée | retenue | AMB-12, AMB-15 |
| IDX-B-07 | Séquence « monotone » d'observations ; « nouvelle » ; « strictement supérieure » | retenue | AMB-01, AMB-03, AMB-04, AMB-05 |
| IDX-B-08 | Causes de rollback « si, et seulement si » contre causes hors liste | retenue | AMB-27, AMB-28 ; renvoi aussi : REN-02 |
| IDX-B-09 | Acteur de la fermeture QUIC | retenue | AMB-35 |
| IDX-B-10 | « Le timeout QUIC n'existe plus » contre idle timeout et délais de phase | retenue | AMB-19 |
| IDX-B-11 | Plancher : moment d'élévation, « plus fort », persistance, « toute connexion suivante » | retenue | AMB-29, AMB-30, AMB-31 ; renvoi aussi : REN-03 |
| IDX-B-12 | Génération épuisée : réadmission, baseline, cache PSK runtime | retenue | AMB-32 |
| IDX-B-13 | Priorités de §11.1 : sens, états de départ, release en empty ou revoked | retenue | AMB-33 |
| IDX-B-14 | Sérialiseur : redémarrage et effets côté Orion | retenue | AMB-34 |
| IDX-B-15 | Trois numérotations d'étapes coexistantes | retenue | AMB-26 |
| IDX-B-16 | Ordre des contrôles de la requête et consommation du challenge | retenue | AMB-18, AMB-36 |
| IDX-B-17 | Code d'erreur de l'Étape 4 : unique rejected contre protocol et internal | fusionnée | AMB-38 ; renvoi aussi : REN-04 |
| IDX-B-18 | « Séquence a progressé » des deux côtés ; pose candidate sans clé WireGuard | retenue | AMB-05, AMB-07 ; renvoi aussi : REN-26 |
| IDX-B-19 | Causes de retrait du PSK : liste fermée contre autres retraits | retenue | AMB-51 ; renvoi aussi : REN-07 |
| IDX-B-20 | PSK statique : « n'expire pas » contre 24 h et 100 Gio | retenue | AMB-50 |
| IDX-B-21 | release : API interne ou tunnel ; « sans commit vérifié et sans tunnel » ; course | retenue | AMB-55 |
| IDX-B-22 | Keep-alive : 25 s posé par la gateway contre valeur du profil ; chemin supporté | retenue | AMB-58 ; renvoi aussi : REN-16 |
| IDX-B-23 | « Seule différence de procédure » du renouvellement contre §7.6 | retenue | AMB-59 |
| IDX-B-24 | Récupération 300 s : kill-switch, peer remove, début du silence | retenue | AMB-13, AMB-14 |
| IDX-B-25 | Critère d'acceptation du renouvellement : chemin sain, politique rouverte | retenue | AMB-60 |
| IDX-B-26 | Redémarrage : reçu de commit ml_kem, reçu précédent, borne de trois | retenue | AMB-61 |
| IDX-B-27 | Valeurs de format d'enrôlement et fenêtre d'invitation | fusionnée | AMB-21, AMB-62 |
| IDX-B-28 | Registre des invitations : expiration, « synchronise », ordre E-F-G-H | retenue | AMB-63 |
| IDX-B-29 | Contrôles d'enrôlement : X25519 nul, « politique », clé retirée, brouillon affiché | retenue | AMB-47, AMB-64, AMB-65 |
| IDX-B-30 | Signature du .orion : JCS contre sérialisation binaire ; domaines | retenue | AMB-66 ; renvoi aussi : REN-09 |
| IDX-B-31 | Rotation et ancre : génération consécutive, transition valide | retenue | AMB-71 ; renvoi aussi : REN-10 |
| IDX-B-32 | Gateway : scellement TPM sans TPM, credentials GatewayBootstrap | retenue | AMB-72 |
| IDX-B-33 | Admission et plancher : ml_kem sans exception contre static_psk et profil classic | retenue | AMB-49 ; renvoi aussi : REN-06 |
| IDX-B-34 | Reprise de points de B03 (21, 22, 23, 24, 28, 29) | fusionnée | AMB-11, AMB-15, AMB-17, AMB-57, AMB-66, AMB-70 ; Entrée de renvoi ; chaque point repris est traité à l'entrée de B03 correspondante. |
| IDX-B-35 | Aléa de l'enrôlement : aucune exigence de reseed | renvoyée-AUD-06 | REN-21 |
| IDX-B-36 | Ordre démontage et zéroïsation entre §7.5 et §12.2 | retenue | AMB-56 |
| IDX-B-37 | « Après son émission » : signature, envoi ou fin d'écriture | retenue | AMB-25 |
| IDX-B-38 | « Jamais deux PSK valides » contre fenêtre de désaccord | retenue | AMB-52 |
| IDX-C-01 | Deux lignes pour le PSK statique (chargé, clé HMAC) : copie de calcul | retenue | AMB-54 |
| IDX-C-02 | Moments d'effacement du PSK négocié côté Orion | retenue | AMB-53 |
| IDX-C-03 | « Au retrait du slot, quelle qu'en soit la cause » : zéroïsé ou vidé | fusionnée | AMB-53 |
| IDX-C-04 | Slot précédent : détruit (§11.1) contre effacé (§16) | fusionnée | AMB-28, AMB-53 |
| IDX-C-05 | Clés privées descellées du TPM ; liste fermée des secrets | fusionnée | AMB-54 |
| IDX-C-06 | Règles 2 et 3 de §16 : « matériel de mode » non défini | fusionnée | AMB-54 |
| IDX-C-07 | 17.1-12 : trois codes publics contre statuts HTTP du release | fusionnée | AMB-39 |
| IDX-C-08 | 17.1-13 : borne du délai signé non nommée | fusionnée | AMB-23 |
| IDX-C-09 | 17.1-11 : recherche exhaustive du PSK statique, pipeline TRNG | retenue | AMB-44 |
| IDX-C-10 | 17.1-10 : corrélation de sessions static_psk | retenue | AMB-42 |
| IDX-C-11 | 17.1-01 à -04 : lignes sans condition de mode | fusionnée | AMB-43 |
| IDX-C-12 | 17.1-05, -06 : portée du rejeu authentifié | fusionnée | AMB-37 |
| IDX-C-13 | 17.1-20 : état incohérent après commit, « après son émission » | fusionnée | AMB-25 |
| IDX-C-14 | 17.1-21 : vieillissement, mécanisme non validé | fusionnée | AMB-44 |
| IDX-C-15 | 17.1-22 : récupération à 300 s sans condition de keep-alive | fusionnée | AMB-44 |
| IDX-C-16 | 17.1-23 : renégociation à 150 s sans condition de reçu | fusionnée | AMB-44 |
| IDX-C-17 | 17.1-26 : fuite après échec Orion, cas couverts | retenue | AMB-44, AMB-87 |
| IDX-C-18 | 17.1-27 : planchers « persistants » nuancés | fusionnée | AMB-30 |
| IDX-C-19 | 17.1-28 : DPAPI non décrit dans le corps | fusionnée | AMB-44 |
| IDX-C-20 | 17.1-30 : invitation « consommée atomiquement » | fusionnée | AMB-44 |
| IDX-C-21 | Lignes en gras du tableau 17.1 : v4 non lue | écartée | Constat de limite de lecture (la v4 n'est pas dans le périmètre) ; sans lecture alternative modélisable ; la comparaison v4 / v5 relève d'AUD-02. |
| IDX-C-22 | 17.2-06 : « avant toute vérification cryptographique » et contrôles FIPS | retenue | AMB-45 |
| IDX-C-23 | 17.2-08 : horloge nommée ; référence de la dérive | fusionnée | AMB-21 |
| IDX-C-24 | 17.3-02 : « cinq minutes d'âge » approximatif | fusionnée | AMB-13 |
| IDX-C-25 | 17.3-07, -08 : retrait par peer remove contre « API ou fichier » | retenue | AMB-46 |
| IDX-C-26 | Migration : une ou deux CA entre redémarrage et retrait | fusionnée | AMB-71 |
| IDX-C-27 | Fenêtre d'indisponibilité de la migration | écartée | La migration v4 vers v5 n'est portée par aucune obligation du catalogue autre que le refus des anciens formats ; la durée d'indisponibilité n'est pas un observable des modèles. |
| IDX-C-28 | Outils de migration : options et ordre « vérifie à nouveau » / « remplace » | écartée | Procédure d'exploitation hors catalogue ; aucune obligation (ETAT-09 et FIL-01 portent le refus des formats hérités, non l'ordre des commandes). |
| IDX-C-29 | « Calendrier de sécurité dépendant de l'horloge » (§19) | fusionnée | AMB-21 |
| IDX-C-30 | Valeur filaire 0x00 et mode_id 0 lu comme ml_kem | fusionnée | AMB-62 |
| IDX-C-31 | « Porte ou a porté une ancre » : historique et code du refus | fusionnée | AMB-73 |
| IDX-C-32 | « Empreintes v2 » ; peer list et invitations consommées | retenue | AMB-83 ; renvoi aussi : REN-20 |
| IDX-C-33 | Plancher ml_kem de toute admission contre mode static_psk | fusionnée | AMB-49 |
| IDX-C-34 | V1 compté ou non dans « tous » les essais obligatoires | fusionnée | AMB-60 |
| IDX-C-35 | 20.1-01 : dérivation sur les deux modes | fusionnée | AMB-43 |
| IDX-C-36 | 20.1-39 : « exactement rejected » contre protocol et internal | fusionnée | AMB-38 |
| IDX-C-37 | 20.1-29, -33 : reseed 2^20 ou 4096 ; « ni dérivé ni semé » | retenue | AMB-77 |
| IDX-C-38 | 20.1-78 : relecture à chaud qui « échoue » non défini | fusionnée | AMB-74 |
| IDX-C-39 | 20.1-71 : trois tentatives contre retentes de 1 à 15 minutes | fusionnée | AMB-11 |
| IDX-C-40 | 20.1-88 : troisième ordre démontage et zéroïsation | fusionnée | AMB-56 |
| IDX-C-41 | 20.1-94 : refuseur du secret X25519 nul | fusionnée | AMB-64 |
| IDX-C-42 | 20.2-19 : décision du 24 octobre contre recette du préambule | renvoyée-AUD-04 | REN-08 |
| IDX-C-43 | 20.2-21, -22 contre 12.3-93 : deux politiques d'échec | fusionnée | AMB-60 |
| IDX-C-44 | 20.2-14 : « sur les deux backends » absent du critère de §12.3 | fusionnée | AMB-60 |
| IDX-C-45 | 20.2-26, -27 : journal gateway du vieillissement non prescrit | renvoyée-AUD-06 | REN-22 |
| IDX-C-46 | 20.2-34 : taille de clé privée 4032 non citée | écartée | Valeur historique sans lecture alternative : seule 4896 est normative (C-04.2-07) ; la valeur 4032 n'a aucun rôle dans un modèle. |
| IDX-C-47 | 21-01, -02 : six limites sur treize disent ce qui les lèverait | écartée | Observation sur la complétude du §21 ; aucune lecture alternative d'un énoncé normatif. |
| IDX-C-48 | 21-34 : aucun chiffre cité contre chiffres du §12.3 | renvoyée-AUD-04 | REN-12 |
| IDX-C-49 | 21-12 : « le sien » : quel keep-alive | fusionnée | AMB-58 |
| IDX-C-50 | 21-63 : « cycle complet implémenté » ; renvoi « §12.5 » vers ROTATION | fusionnée | AMB-84 ; renvoi aussi : REN-13 |
| IDX-C-51 | 21-35 à -38 : « moins de trois minutes », « valide » | fusionnée | AMB-52 |
| IDX-C-52 | 22-19 : list et revoke sans credential contre préambule | renvoyée-AUD-04 | REN-14 |
| IDX-C-53 | 22-02 : table cible contre état daté | écartée | Statut daté d'une ligne de correspondance au code ; sans effet sur un modèle (AUD-08 porte l'écart au code). |
| IDX-C-54 | Reseed 4096 (préambule) contre 2^20 (§4.3) | renvoyée-AUD-04 | REN-11 |
| IDX-C-55 | Limite connue du préambule contre exigences must de §4.3 | renvoyée-AUD-04 | REN-11 |
| IDX-C-56 | Date de la note du préambule contre événements datés | écartée | Métadonnée de lecture du préambule ; l'index note déjà « non daté » ou la date citée ; aucun modèle n'en dépend. |
| IDX-C-57 | Admission du pair : API d'administration contre ligne imprimée | renvoyée-AUD-04 | REN-15 |
| IDX-C-58 | Transition de rotation entre invitation et document : refusée ou appliquée | renvoyée-AUD-04 | REN-10 |
| IDX-C-59 | mode_id 0 lu comme ml_kem | fusionnée | AMB-62 |
| IDX-C-60 | Statut : partiellement implémenté contre implémenté | renvoyée-AUD-04 | REN-13 |
| IDX-C-61 | Noms de structures et de fonctions cités comme ceux du code Rust | retenue | AMB-84 |
| IDX-C-62 | §0 : « toutes les signatures » contre release, confirmation, commit | fusionnée | AMB-81 |
| IDX-C-63 | §0 : « tout le protocole » en catégorie 5 contre ML-DSA-65 | retenue | AMB-85 |
| IDX-C-64 | §0 : pipeline TRNG ; « événements » non défini | retenue | AMB-24, AMB-77 |
| IDX-C-65 | §0 : « trois codes seulement » contre statuts HTTP | fusionnée | AMB-40 |
| IDX-C-66 | §0 : ordre des vérifications du release | retenue | AMB-86 |
| IDX-C-67 | §0 : micro-coupure « nommée et bornée » | écartée | Constat d'état de validation (le critère n'est pas mesuré, C-21-29) ; ce n'est pas un énoncé à deux lectures. |
| IDX-C-68 | Annulation d'une partie du §5 de B03 (constats G, H, M) | écartée | Correction de l'index lui-même ; les équivalents sont dans §11.1, §11.2, §12.3 et §4.5. |

## 5. Questions nouvelles proposées

Les questions `Q-01` à `Q-09` du fichier `OPEN-QUESTIONS.md` restent inchangées. Le coordinateur décide de l'ouverture des sept questions ci-dessous.

- **Q-10 · Horloges de référence et instants courants.** Quelle horloge compare chaque horodatage (dérive de ±30 s, validité des certificats PQ, fenêtre d'invitation), à quel instant (connexion, requête, étape) et avec quelle unité et quelle tolérance. Conclusions concernées : `FRA-04`, `IDE-04`, `ENR-02`, `TIM-01`, `TIM-09`. Ambiguïtés : AMB-21, AMB-22.
- **Q-11 · Délais de phase et d'attente.** Instants de début et de fin des délais de phase (confirmation, préparation, durée absolue après Retry), fenêtres de limitation, bornes de l'attente du `release`, bornes du délai signé. Conclusions concernées : `FIL-03`, `OBS-03`, `VIE-05`, `TIM-01`, `TIM-02`, `TIM-10`. Ambiguïtés : AMB-04, AMB-18, AMB-20, AMB-23, AMB-57.
- **Q-12 · Portée des modes `ml_kem` et `static_psk`.** Pour chaque règle et chaque revendication, mode concerné ; plancher et admission d'un pair `static_psk` ; PSK statiques multiples ; retrait et échéance du slot statique ; population des chemins applicables. Conclusions concernées : `CLE-01`, `CLE-02`, `CLE-03`, `ETAT-03`, `ETAT-09`, `VIE-03`, `VIE-08`. Ambiguïtés : AMB-43, AMB-48, AMB-49, AMB-50, AMB-88.
- **Q-13 · Événements, ordre et vocabulaire de la transaction.** Définition nommée des événements de §11 et §13 (émission du commit, fermeture, destruction, retrait, effacement, priorités, étapes), causes exclusives de rollback et de retrait, ordre des vérifications et des actions de déconnexion. Conclusions concernées : `ETAT-01`, `ETAT-02`, `ETAT-05`, `ETAT-06`, `VIE-02`, `VIE-04`, `VIE-05`, `CLE-05`. Ambiguïtés : AMB-25, AMB-26, AMB-27, AMB-28, AMB-32, AMB-33, AMB-34, AMB-35, AMB-45, AMB-51, AMB-52, AMB-53, AMB-54, AMB-55, AMB-56, AMB-59, AMB-86, AMB-87, AMB-91.
- **Q-14 · Comportement sur erreur de chargement et de configuration.** Effet d'un rechargement à chaud invalide, absence de TPM, profil `classic` ambigu, valeurs nulles, clés WireGuard invalides, refuseur du secret X25519 nul, conditions d'instanciation de l'aléa. Conclusions concernées : `ETAT-07`, `ETAT-08`, `ETAT-09`, `ENR-03`, `ENR-08`, `FIL-01`, `CLE-04`, `CLE-06`. Ambiguïtés : AMB-64, AMB-65, AMB-72, AMB-73, AMB-74, AMB-75, AMB-76, AMB-77.
- **Q-15 · Statut des revendications, des critères d'acceptation et du corps v4 de l'ADR-005.** Conditions attachées aux lignes du tableau 17.1, statut de l'essai V1 et du critère d'acceptation du renouvellement dans les verdicts, statut du corps v4 de l'ADR face aux amendements et au contrat. Conclusions concernées : `VIE-03`, `VIE-06`, `VIE-07`, `VIE-09`, `CLE-06`, `OBS-05`. Ambiguïtés : AMB-16, AMB-44, AMB-60, AMB-89.
- **Q-16 · Encodages, valeurs de format et portée des liaisons signées.** Valeurs des champs `u8`, canonicité des tableaux d'entiers, taille de trame, port du `release`, signature JCS contre sérialisation binaire, quantificateur « toutes les signatures », noms de code cités. Conclusions concernées : `FIL-01`, `FIL-02`, `AUT-01`, `AUT-02`, `IDE-04`, `OBS-04`. Ambiguïtés : AMB-62, AMB-66, AMB-78, AMB-79, AMB-80, AMB-81, AMB-82, AMB-83, AMB-84, AMB-85.

## 6. Renvois vers AUD-04 et AUD-06

Éléments rencontrés qui ne sont pas des ambiguïtés au sens de ce lot. Chacun est repris, avec ses énoncés, pour le lot cible ; aucun n'est traité ici.
`AUD-04` : deux énoncés incompatibles entre eux. `AUD-06` : exigence nécessaire écrite nulle part. Un écart avec le Rust relève d'`AUD-08` et n'est pas listé.

| Renvoi | Cible | Constat | Origine | Énoncés |
| --- | --- | --- | --- | --- |
| REN-01 | AUD-04 | Deux valeurs d'espacement (2 s en §11.4, 11 s en §12.5) ; C-12.5-21 attribue les « deux secondes » à §12.5 alors qu'elles sont en §11.4 | IDX-B-01 | C-11.4-07 l. 1660-1661; C-12.5-21 l. 2158-2161 |
| REN-02 | AUD-04 | « Si, et seulement si » (C-11.3-01) contre les causes hors liste (C-11.3-13, erreur de pose, génération non courante) | IDX-B-08 | C-11.3-01 l. 1636-1637; C-11.3-13 l. 1648-1649 |
| REN-03 | AUD-04 | « Un commit réussi élève le plancher » (§14) contre l'élévation à l'étape 4 avant la signature (§11.2) | IDX-B-11 | C-14-07 l. 2356-2357; C-11.2-05 l. 1593-1594 |
| REN-04 | AUD-04 | « Tout échec produit un unique `rejected` » contre `protocol` et `internal` | IDX-B-17, IDX-A-03, IDX-C-36 | C-13-51 l. 2271; C-05.3-03 l. 856 |
| REN-05 | AUD-04 | « Ne révèlent jamais l'état du slot » contre le statut `500` | IDX-A-07, IDX-C-65 | C-07.5-33 l. 1132; C-07.5-40 l. 1142 |
| REN-06 | AUD-04 | « Toute nouvelle admission reçoit `ml_kem` comme plancher, sans exception » contre le mode `static_psk` maintenu en v5 | IDX-C-33, IDX-B-33 | C-14-23 l. 2381; C-19-20 l. 2805-2806 |
| REN-07 | AUD-04 | « Et seulement ceux-là » (C-12.2-11) contre l'effacement local d'Orion (C-07.5-31) et « seul retrait que le client ne demande pas » (C-12.3-100) | IDX-B-19 | C-12.2-11 l. 1819-1820; C-12.3-100 l. 2037-2038 |
| REN-08 | AUD-04 | Décision du 24 octobre (chemin dégradé écarté) contre la recette du préambule et C-12.3-91 | IDX-C-42 | C-20.2-19 l. 2987-2989; C-12.3-91 l. 2021-2024 |
| REN-09 | AUD-04 | « Le JSON ne sert jamais de message signé » contre la signature du `.orion` sur la forme JCS | IDX-B-30 | C-08-32 l. 1208-1209; C-15.3-08 l. 2567-2569 |
| REN-10 | AUD-04 | Transition de rotation entre invitation et document refusée (préambule) contre appliquée sans nouvelle confirmation (§15.3) | IDX-C-58, IDX-B-31 | C-P-96 l. 153-154; C-15.3-19 l. 2592-2594 |
| REN-11 | AUD-04 | Reseed au plus 2^20 appels (§4.3) contre 4096 générations (préambule) ; prédiction par appel exigée (`must`) contre « limite connue » | IDX-A-08, IDX-C-54, IDX-C-55 | C-04.3-23 l. 682; C-P-47 l. 83-86; C-P-54 l. 93-94 |
| REN-12 | AUD-04 | « Aucun chiffre d'interruption ne doit être cité » contre les chiffres cités en §12.3 | IDX-C-48 | C-21-34 l. 3066-3071; C-12.3-69 l. 1980-1981 |
| REN-13 | AUD-04 | Statut « partiellement implémenté » contre « le cycle complet des certificats est implémenté » | IDX-C-50, IDX-C-60 | C-P-01 l. 3; C-21-63 l. 3106 |
| REN-14 | AUD-04 | `list` et `revoke` sans credential (§22) contre « sous un credential opérateur matériel » (préambule) | IDX-C-52 | C-22-19 l. 3140; C-P-74 l. 123-125 |
| REN-15 | AUD-04 | Admission par l'API d'administration (amendement du 27 octobre) contre la ligne `peer add` imprimée (amendement du 23 octobre) | IDX-C-57 | C-P-70 l. 113-114; C-P-88 l. 140-141 |
| REN-16 | AUD-04 | Keep-alive « des deux côtés 25 s posé par la gateway » contre « côté Orion : valeur du profil » | IDX-B-22 | C-04.5-22 l. 758; C-12.1-17 l. 1784 |
| REN-17 | AUD-04 | Préfixes de longueur des clés WireGuard dans `info` (corps v4) contre `K_O:32 \|\| K_H:32` sans préfixe (contrat) ; empreinte SHA-256 contre engagement HMAC | AUD-02 V-11, AUD-02 V-01 | citation l. 220; citation l. 1475 |
| REN-18 | AUD-04 | Astra « planifie » le redémarrage de la gateway contre « rien ne redémarre le démon à la place de l'opérateur » | AUD-07 E-17 | R-SM-ASTRA-PLANS l. 1543; R-IMPL-NODAEMON l. 3764-3766 |
| REN-19 | AUD-04 | Texte normatif de chevauchement d'ancres contre état implémenté (redémarrage du listener, absence de l'application des promotions dans l'ordre normatif) | AUD-07 E-14 | R-IMPL-ANCHORS l. 3297-3302 |
| REN-20 | AUD-06 | Comment `helios peer list` (gateway) connaît les invitations consommées (registre sur le poste opérateur) ; lieu de la comparaison d'une clé retirée à la réadmission | IDX-C-32, IDX-B-29 | C-19-23 l. 2810-2811; C-15.2-74 l. 2509-2510 |
| REN-21 | AUD-06 | Aucune exigence d'aléa ni de reseed pour les clés générées par l'enrôlement (poste client, X25519 éphémère) | IDX-B-35 | C-15.1-09 l. 2404-2405; C-15.2-52 l. 2477-2478 |
| REN-22 | AUD-06 | Journal de la gateway nommant le vieillissement du handshake : exigé par l'essai, prescrit par aucune clause | IDX-C-45 | C-20.2-27 l. 2996-2998; C-12.5-16 l. 2151-2153 |
| REN-23 | AUD-06 | Silences relevés par AUD-07 : sérialiseur du commit client, refus d'une leaf suivante avant `activation_at`, étape de l'appariement TLS/PQ, retrait du PSK sur événement de certificat, effet d'une révocation signée, époque de CA, borne inférieure côté mTLS, points de réévaluation non spécifiés (P08, P13, P15, P16, P18, P19) | AUD-07 E-01, AUD-07 E-02, AUD-07 E-04, AUD-07 E-05, AUD-07 E-06, AUD-07 E-13, AUD-07 E-15, AUD-07 P08, AUD-07 P13, AUD-07 P15, AUD-07 P16, AUD-07 P18, AUD-07 P19 | R-COMMIT-SERIAL l. 1754-1756; V-PSK-LIST l. 1819-1820 |
| REN-24 | AUD-06 | « Responsabilité de nettoyage » d'une restauration échouée : exigence du catalogue sans clause de corps | AUD-03 K-04 | citation l. 284 |
| REN-25 | AUD-06 | Plancher sans preuve de handshake : seul le commit est dit exiger la preuve ; relever le plancher sans preuve n'est interdit que par C-13-93 | AUD-03 L-01 | C-13-93 l. 2332-2333; C-11.2-05 l. 1593-1594 |
| REN-26 | AUD-06 | Disponibilité du tunnel existant face à une pose candidate d'une identité sans clé WireGuard : exigence non écrite | IDX-B-18 | C-13-92 l. 2332-2333; C-04.5-44 l. 788-790 |

## 7. Obligations « à préciser » d'AUD-03

AUD-03 qualifie 24 obligations de « à préciser ». Le tableau relie chacune aux ambiguïtés du contrat qui la portent. Certains défauts d'AUD-03 sont des défauts du catalogue
(quantificateur ou population plus faible ou plus forte) et ne sont pas des ambiguïtés du contrat : ils restent dans AUD-03 (K-01 à K-04, K-10, K-13).

| Obligation à préciser (AUD-03) | Ambiguïtés du contrat qui la portent |
| --- | --- |
| `AUT-02` | AMB-81 |
| `CLE-02` | AMB-41, AMB-43 |
| `CLE-03` | AMB-42, AMB-48 |
| `CLE-05` | AMB-53, AMB-54 |
| `ENR-02` | AMB-21, AMB-63 |
| `ENR-03` | AMB-64 |
| `ENR-06` | AMB-65, AMB-71, AMB-66 |
| `ETAT-02` | AMB-02 |
| `ETAT-03` | AMB-01, AMB-02, AMB-03, AMB-04, AMB-05, AMB-06, AMB-08 |
| `ETAT-09` | AMB-49, AMB-73, AMB-62, AMB-90 |
| `FRA-04` | AMB-45, AMB-21 |
| `IDE-02` | AMB-67, AMB-76 |
| `IDE-03` | AMB-67, AMB-68, AMB-71, AMB-70 |
| `IDE-04` | AMB-22, AMB-62 |
| `OBS-01` | AMB-39, AMB-38 |
| `OBS-02` | AMB-40 |
| `OBS-03` | AMB-20, AMB-18, AMB-91 |
| `OBS-05` | AMB-44, AMB-72 |
| `VIE-04` | AMB-86, AMB-55 |
| `VIE-05` | AMB-51 |
| `VIE-06` | AMB-13, AMB-14, AMB-58, AMB-09 |
| `VIE-07` | AMB-10, AMB-11, AMB-61 |
| `VIE-08` | AMB-88 |
| `VIE-09` | AMB-87 |

## 8. Statistiques

Décomptes (reproduits à l'identique par le contrôle) :

- ambiguïtés : 91
- gravité bloquante : 6 ; structurante : 45 ; locale : 38 ; rédactionnelle : 2
- entrées d'origine : 138 (README.md 32, README-11-15.md 38, README-16-22.md 68)
- dispositions : retenue 71 ; fusionnée 45 ; renvoyée-AUD-04 9 ; renvoyée-AUD-06 2 ; écartée 11
- nouvelles par rapport à l'index : 11
- renvois : AUD-04 19 ; AUD-06 7
- questions nouvelles proposées : 7

Nombre de lectures : au moins deux par entrée (total donné par le contrôle). Nouvelles par rapport à l'index : `AMB-02`, `AMB-06`, `AMB-08`, `AMB-41`, `AMB-67`, `AMB-68`, `AMB-69`, `AMB-88`,
`AMB-89`, `AMB-90` et `AMB-91` (origine « nouvelle » dans `ambiguities.yaml`). Plusieurs entrées retenues précisent aussi un point de l'index par une lecture
supplémentaire, par exemple `AMB-03`, `AMB-05`, `AMB-07`, `AMB-08`.

## 9. Auto-contrôle (réellement exécuté)

**Échantillon des 138 entrées d'origine.** Tirage `random.Random(90517).sample` de 14 entrées, triées : `IDX-A-02`, `IDX-A-03`, `IDX-A-04`, `IDX-A-08`, `IDX-B-02`, `IDX-B-12`, `IDX-B-17`,
`IDX-B-25`, `IDX-C-12`, `IDX-C-14`, `IDX-C-24`, `IDX-C-43`, `IDX-C-44`, `IDX-C-58`. Pour chacune, le point a été relu dans son README, puis comparé à sa disposition, à l'ambiguïté cible
et aux énoncés et lectures de celle-ci (identifiants de clauses cités, lignes de la source).

| Entrée | Disposition relue | Résultat |
| --- | --- | --- |
| `IDX-A-02` | retenue, tableaux d'entiers JSON | conforme |
| `IDX-A-03` | retenue, codes d'erreur | conforme (énoncés C-05.3-03 et C-04.2-16 cités) |
| `IDX-A-04` | fusionnée dans les codes d'erreur | conforme (second flux et second `challenge_request` cités) |
| `IDX-A-08` | renvoyée AUD-04 (reseed) | conforme : « doit » de §4.3 contre « limite connue » du préambule, deux énoncés incompatibles |
| `IDX-B-02` | retenue, nombre de tentatives | conforme |
| `IDX-B-12` | retenue, génération épuisée | conforme |
| `IDX-B-17` | fusionnée dans les codes d'erreur, renvoi aussi AUD-04 | conforme |
| `IDX-B-25` | retenue, critère d'acceptation | conforme |
| `IDX-C-12` | fusionnée dans le rejeu authentifié | conforme |
| `IDX-C-14` | fusionnée dans les conditions des lignes du §17.1 | conforme (C-20.0-09 cité) |
| `IDX-C-24` | fusionnée dans le retrait observé périodiquement | conforme |
| `IDX-C-43` | fusionnée dans le critère d'acceptation | conforme |
| `IDX-C-44` | fusionnée dans le critère d'acceptation | **défaut** : la population des backends (« sur les deux backends », C-20.2-14, face à C-12.3-87) n'avait pas de lecture propre ; lecture L4 ajoutée à `AMB-60` |
| `IDX-C-58` | renvoyée AUD-04 (rotation entre invitation et document) | conforme |

Résultat : 13 entrées sur 14 conformes à la première lecture, 1 défaut corrigé. Corrections trouvées pendant la construction et le contrôle, hors échantillon : `IDX-A-26` et `IDX-C-29` étaient
d'abord écartées alors qu'elles sont des origines d'ambiguïtés (reclassées `fusionnée` par le contrôle de construction) ; l'arithmétique de `AMB-15` (80 Gio à 1 Gbit/s : 10,7 minutes à 10^9 octets
par Gio, 11,5 minutes à 2^30) a été reprise après calcul ; trois étiquettes « suivie par le Rust » posées sans indice AUD-08 ou à tort ont été retirées (`AMB-27`, où `D-24` ne donne qu'un indice de lecture non exclusive ; `AMB-15` ; `AMB-19`).

**Textes rouverts.** Pour chaque entrée `bloquante` ou `structurante`, le texte source a été rouvert aux lignes listées au §10 avant la rédaction ; les entrées reposant sur le seul index sont celles de
gravité `locale` ou `rédactionnelle` (voir §10 pour les sections non rouvertes).

**Contrôle négatif.** Le script a été exécuté sur une copie altérée de `ambiguities.yaml` (citation modifiée, gravité hors énumération, une seule lecture, lot inconnu, clause hors index, identifiant
dupliqué, une entrée de traçabilité supprimée) : 16 erreurs détectées, dont chacune des sept altérations ; le fichier d'origine a été restauré (0 erreur).

## 10. Sections du contrat rouvertes pour les entrées `bloquante` et `structurante`

Lignes de `docs/specification/NEGOCIATION-DE-CLE-V5.md` relues à la baseline avant de rédiger les entrées correspondantes : 408-424 (§2.1), 470-541 (§3.3, §3.4), 733-803 (§4.5),
845-880 (§5.3), 884-947 (§6), 984-994 (§7.1), 1067-1193 (§7.5, §7.6), 1195-1226 et 1319-1350 (§8), 1364-1436 (§9), 1509-1739 (§11 en entier), 1743-2175 (§12.1 à §12.5 en entier), 2177-2385
(§13, §14), 2409-2600 (§15.2, §15.3), 2651-2727 (§17), 2729-2812 (§18, §19), 2818-2838 et 2982-2992 (§20.0, §20.2), 3104-3111 (§21), 376-384 (§1), 560-569 (§4.1) et 624-629 (§4.2). Catalogue :
lignes 1-313. ROTATION-CERTIFICATS.md : lignes 1078-1082, 1254-1258, 1333-1336, 1770-1775, 3001-3036 et 3072-3076. ADR-005 : lignes 1-30 et 948-962.

Non rouvertes à la main (entrées `locale` ou `rédactionnelle` seulement) : §4.3 (aléa), §10, §16 (tableau), §20.1, §22, ROTATION hors ancres. Leurs citations restent contrôlées contre la
source par le script.

## 11. Sortie de `check_ambiguities.py`

Commande, depuis la racine du dépôt : `python3 formal/specification/audit/aud-05/check_ambiguities.py`.

```text
ambiguities: 91 (readings: 248)
by severity: bloquante=6, structurante=45, locale=38, rédactionnelle=2
by nature: autre=4, comportement sur erreur=7, instant ou ordre non fixé=18, observable=6, population ou quantificateur=18, portée d'un mode=6, terme non défini=21, valeur ou unité=11
by question: Q-01=7, Q-02=3, Q-03=2, Q-04=3, Q-05=2, Q-06=9, Q-07=7, Q-08=5, Q-10=2, Q-11=5, Q-12=5, Q-13=19, Q-14=8, Q-15=4, Q-16=10
origin entries parsed from the READMEs: A=32 B=38 C=68 total=138
trace dispositions: retenue=71, fusionnée=45, renvoyée-AUD-04=9, renvoyée-AUD-06=2, écartée=11
new relative to the index: 11
statements checked: clause=525 anchor=17 direct=5
renvois: AUD-04=19 AUD-06=7
proposed questions: 7
aud-03 obligations to clarify mapped: 24
counts consistent with AUD-05.md: yes
errors: 0
```

## 12. Limites et suite

- **Pas d'arbitrage.** Chaque entrée garde plusieurs lectures. Les étiquettes « fail-closed » et « suivie par le Rust » sont des indications du producteur, non des décisions.
- **Gravités et rattachements** : jugements du producteur, à confirmer par le relecteur. Les gravités `bloquante` et `structurante` supposent les formulations du catalogue
  (`ETAT-03`, `VIE-03`, `OBS-01` en particulier) et les règles `DEC-11` à `DEC-13`.
- **Index comme point de départ.** Les identifiants, lignes et citations viennent de l'index AUD-01, accepté avec réserves ; une part des entrées de l'index n'a subi que des contrôles
  mécaniques. Le contrôle ne vérifie pas que l'énoncé choisi soutient la lecture proposée : seul le relecteur le fait.
- **Code Rust non relu.** Les « indices Rust » reprennent les entrées `D-xx` d'AUD-08 ; ils n'ont pas été vérifiés dans le code.
- **Sources non lues** : ADR-001, ADR-002, ADR-008, `TESTING.md`, `ROTATION-CERTIFICATS.md` hors lignes ancrées par AUD-07.
- **À faire** : arbitrage des lectures au jalon `AUD-GATE` ; décision sur l'ouverture des sept questions `Q-10` à `Q-16` ; traitement des renvois `REN-nn` par AUD-04 et AUD-06 ;
  mise à jour des interfaces (`SPEC-EVENTS`, `SPEC-INTERFACES`) avec les définitions d'événements arbitrées pour `AMB-01` à `AMB-05`.
