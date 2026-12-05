---
task: SPEC-GATE
batch: B14
reviewed_commit: 4a1e75f9
method: >-
  Relecteur distinct du producteur, lecture seule. Rejeu de check_spec_gate.py et des six check_*.py ; 33 mutations de
  check_spec_gate.py sur copie hors dépôt ; recalcul indépendant de chaque décompte par un script PyYAML distinct du
  sien ; lecture des secondes passes de REVIEW-B11, B12, B13 et des checkpoints B13 ; lecture de DEC-11 à DEC-17,
  ACCEPTANCE-CRITERIA, MASTER-PLAN, TASK-REGISTRY (SPEC-GATE, proposals_integrated_after_gate), AUD-GATE §8 ;
  contrôle des blobs par git rev-parse ; diff des deux fichiers intégrés ; contrôles ciblés dans events.yaml,
  state.yaml, interfaces.yaml, hypotheses.yaml, adversary.yaml. Aucun build, aucun outil de preuve, aucun réseau.
verdict: accepté sous corrections listées
---

# REVIEW-B14 : SPEC-GATE

Aucun P0. Trois P1. Aucun verdict d'obligation n'est rendu par le jalon : le texte tient bien cette ligne, sauf aux endroits du P1-2.

## 1. Commandes et sorties

```text
$ python3 formal/specification/reference/spec-gate/check_spec_gate.py
portions: 6 {'bloquante': 2, 'non-bloquante': 4}
rules: 5; integrated proposals: 2
errors: 0
```

Les six scripts de portion (dernières lignes) :

```text
check_events.py      errors: 0   (events: 156 {'défini par le texte': 77, 'lecture de travail (gate)': 44, 'ouvert': 35} ; linearization points: 17)
check_state.py       errors: 0   (transitions: 104 ; candidate invariants: 4)
check_adversary.py   errors: 0   (capacités: 67  profils: 55 ; revendiquées 179, hors revendication 63, ouvertes 181)
check_hypotheses.py  errors: 0   (hypothèses: 20  candidates: 21  fiches H-ETAT03: 4)
check_interfaces.py  errors: 2, code de sortie 1
  ERROR IFC-08.c1: citation introuvable à la ligne 16 de formal/specification/INTERFACE-CONTRACTS.md
  ERROR IFC-08.c7: citation introuvable à la ligne 65 de formal/specification/MODEL-SEMANTICS.md
check_semantics.py   errors: 0   (780 cases ; 11 règles de portée)
```

`check_interfaces.py` passait à `errors: 0` à la clôture de B13 (checkpoint B13, REVIEW-B13 S1). Il échoue sur la tête relue. Voir P1-1.

Recalcul indépendant (script à part, PyYAML) : tous les décomptes de `spec-gate.yaml` sont exacts. Événements 156 (77 / 44 / 35), 17 points de linéarisation, tous `atomicity_asserted: false` ; 68 variables, 104 transitions à déclencheur unique, 17 avec groupe LIN, 5 états initiaux, 4 invariants candidats, 24 `writer_exceptions` ; 67 capacités, 55 profils, 19 profils de noyau ; 20 hypothèses, 21 candidates, 4 fiches, 3 refus (HC-11, HC-13, HC-16) ; 11 contrats, 121 clauses (4 / 42 / 39 / 17 / 11 / 8) ; 156 événements, 5 outils, 780 cases. Les chiffres cités dans `SPEC-GATE.md` (156, 35, 17, 24, 20, 81, 121, 19, 3, 67, 68, 104) concordent. Exception : « 19 énoncés » est 19 clauses pour 18 énoncés distincts (P3-1).

Blobs d'`inputs` : les 12 concordent avec `git rev-parse HEAD~1:<path>` et avec `HEAD:<path>` (le commit de tête ne touche aucun d'eux). `HEAD~1` est la lecture exacte (« lu avant le commit »). `repo_sha: 204aafef` = `HEAD~1`. Versions d'outil `3.12.3 / 6.0.1` : exactes ici.

## 2. Mutations de `check_spec_gate.py` (copie hors dépôt)

| # | Mutation | Détectée |
| --- | --- | --- |
| M1 | `events: 156` -> 155 dans `counts` | oui |
| M1b | `clauses: 121` -> 120 | oui |
| M1c | `35 événements` et `81 clauses` changés dans la prose du `.md` | **non** |
| M1d | `24 écrivains` -> 25 dans le texte d'une réserve du YAML | **non** |
| M2 | id de portion renommé | oui |
| M2b | dernière portion retirée | oui |
| M3 | niveau inconnu (`moyenne`) | oui |
| M4 | bloquante avec `blocking_scope` vide | oui |
| M4b | `spec-state` passée bloquante avec périmètre, `.md` non mis à jour | oui (ligne du tableau) |
| M4c / M15 | `spec-hypotheses` rétrogradée, périmètre gardé | oui |
| M5 | verdict de revue faux dans le YAML | oui, seulement par la ligne du `.md` |
| M5b / M5c | verdict d'un fichier REVIEW altéré | oui |
| M6 | niveau modifié dans une ligne du tableau `.md` | oui |
| M6b | colonne « Ce que la réserve vise » modifiée | **non** |
| M6c | énoncé d'une règle SG modifié dans le `.md` | **non** |
| M7 | liste de réserves vidée | oui |
| M7b | une réserve retirée (sur plusieurs) | **non** |
| M7c | la réserve N-1 de B12 retirée | **non** |
| M8 | fichier intégré manquant | oui |
| M8b | section d'en-tête retirée de `MODEL-SEMANTICS.md` | **non** |
| M8c | règle SG-5 renommée en SG-4 | oui (doublon) |
| M8d | texte de SG-2 affaibli dans le YAML | **non** |
| M9 / M9b | « noyau de 19 profils » changé dans `usable` / le `.md` | **non** |
| M10 | `baseline_revision` faux | **non** |
| M11 | portion réordonnée / renommée | oui |
| M12 | verdict `accepté` (au lieu de `accepté avec réserves`) dans YAML et `.md` | **non** (test par sous-chaîne : `verdict: accepté` est contenu dans `verdict: accepté avec réserves`) |
| M13 | `REVIEW-B13.md` retiré du champ `review` de `spec-state` | **non** |
| M14 | texte `usable` de `spec-state` falsifié | **non** |
| M16 | texte initial d'`INTERFACE-CONTRACTS.md` modifié | **non** |

Total 32 exécutions (M1 à M16 avec variantes) : 17 détectées, 15 non. Les non-détections sont celles d'un script qui ne contrôle que décomptes, références et lignes de tableau, comme son docstring le dit. Aucune n'est un défaut de réalisation. Deux ne sont pas dites dans les `limits` : le test de verdict par sous-chaîne (M12) et l'absence de contrôle de la réserve (M7b, M7c : le contrôle exige seulement une liste non vide).

## 3. Constats

### P0

Aucun.

### P1 (à corriger avant acceptation)

**P1-1. L'intégration casse `check_interfaces.py` et le script du jalon ne le voit pas.**
Source : `git show HEAD -- formal/specification/INTERFACE-CONTRACTS.md MODEL-SEMANTICS.md` (+9 et +12 lignes en tête) ; `interfaces.yaml` IFC-08.c1 (`lines: [16, 16]`, ligne 5179) et IFC-08.c7 (`lines: [65, 65]`, ligne 5395) ; la citation est maintenant à la ligne 25 de `INTERFACE-CONTRACTS.md` et à la ligne 77 de `MODEL-SEMANTICS.md` (`grep -n`). `check_spec_gate.py` ne lance aucun des six scripts. Confiance : élevée (mesuré).
Objection. Le jalon casse un contrôle d'une portion acceptée « sans erreur », sans le dire. SG-3 dit qu'un changement périme les résultats : ici le jalon lui-même change le référentiel. Aucun autre YAML ne cite de ligne de ces deux fichiers (grep).
Correction. Soit mettre les deux numéros à jour dans `interfaces.yaml` (+9, +12) et l'écrire comme correction de B14, soit placer les deux sections en fin de fichier. Faire exécuter les six `check_*.py` par `check_spec_gate.py` (code de sortie et dernière ligne `errors: 0`), ou au moins le dire dans `limits`.

**P1-2. La conclusion centrale est incohérente avec elle-même, avec R-1 de B13 et avec les critères.**
Source : `SPEC-GATE.md` §1 (avant le tableau) : « avec le verdict « ouverte » pour ce qui en dépend » ; §1 (après) et SG-2 : « au mieux « établie sous hypothèses » » ; checkpoint B13, ligne R-1 : « s'importent comme suppositions, verdict « ouverte » pour la part qui en dépend » ; `ACCEPTANCE-CRITERIA.md` (« Une composante de nature Cible sans trace exécutée sur une cible réelle est ouverte » ; « l'agrégat ouvert ») ; DEC-11 (« À réexaminer : toute formulation « conditionnelle » des obligations Cible, dont `ETAT-03` ») ; DEC-17 (4) (« `ETAT-03` reste ouverte ») ; `SPEC-GATE.md` §2 (« un contre-exemple à `ETAT-03` y est attendu »). Confiance : élevée sur l'incohérence ; moyenne sur la bonne formule (le dossier DEC-11/DEC-12/DEC-17 est lui-même en tension).
Objections.
1. Deux verdicts incompatibles pour la même situation, dans la même section.
2. « Au mieux établie sous hypothèses » est trop fort pour ce qui touche une hypothèse ou une clause « mesure sur cible requise » (6 hypothèses, 17 clauses, les 4 fiches `H-ETAT03`) : les critères donnent « ouverte ». Le jalon ne le dit pas et ne renvoie pas à DEC-17 (4).
3. La phrase de §1 (« verdict ouverte pour ce qui en dépend ») interdit en creux « contredite dans le modèle ». C'est faux : `IFC-04-permissive` est dans la part bloquante d'`SPEC-INTERFACES`, et DEC-11/DEC-16 (R-G2) veulent qu'un contre-exemple sous ce contrat soit rapporté « contredite dans le modèle » avec sa portée. §2 l'attend d'ailleurs.
4. « Son état « ouverte » » mélange un verdict et un état de justification (vocabulaire réel : `non justifiée`, `mesure sur cible requise`, `décision d'exploitation`, `relayée d'un audit`...).
Correction. Réécrire en borne supérieure par nature de composante : (a) un résultat positif qui importe une part bloquante porte la supposition nommée avec son état de justification et s'écrit au plus « établie sous hypothèses » ; (b) si une composante de nature Cible en dépend sans trace sur cible, le verdict est « ouverte » (critères, DEC-17 (4) pour `ETAT-03`) ; (c) un contre-exemple reste « contredite dans le modèle » avec sa portée (DEC-11, DEC-16) ; (d) une propriété qui n'importe aucune de ces parts n'est pas touchée. Aligner `SPEC-GATE.md`, `spec-gate.yaml` (`SG-2`, `usable` de `spec-hypotheses`) et le tableau §1.

**P1-3. Le critère de niveau n'est pas énoncé et son application est hétérogène.**
Source : `spec-gate.yaml` (commentaire sur `level` : définit seulement l'effet de « bloquante ») ; `SPEC-GATE.md` §1 (« la même cause : le référentiel énonce, il ne justifie pas ») ; `spec-gate.yaml` `spec-adversary.reserves[0]` (« sous réserve bloquante locale ») ; `SPEC-ADVERSARY.md` et `adversary.yaml` (le mot n'y figure pas : grep) ; checkpoint B12 (« À corriger avant tout usage d'un profil d'hôte ») ; DEC-17 (« À réexaminer : tout résultat sous un profil d'hôte tant que la réserve N-1 n'est pas levée ») ; `SPEC-GATE.md` §3 ; `check_spec_gate.py` (« blocking_scope on a non-blocking portion » est une erreur). Confiance : élevée.
Objections.
1. Aucun critère de classement n'est écrit. AUD-GATE §8 en avait un (« une ambiguïté bloquante touche l'obligation »), par obligation.
2. « Réserve bloquante locale » est une étiquette du jalon, absente de B12. Elle décrit une part bloquante dans une portion classée non bloquante, et le script interdit de l'exprimer.
3. §3 (« Ce qui ne l'est pas en l'état ») liste des éléments inutilisables dans des portions non bloquantes : profils d'hôte (`SPEC-ADVERSARY`), population `static_psk` (`SPEC-STATE`, état initial), affirmations d'outils (`SPEC-SEMANTICS`). Un lecteur qui ne lit que le tableau §1 les croit utilisables avec réserve.
4. Au critère « énonce sans justifier », `SPEC-SEMANTICS` (capacités d'outils non exécutées) est au même rang que `SPEC-HYPOTHESES`. À l'inverse, `SPEC-HYPOTHESES` « bloquante » ajoute peu : DEC-12 impose déjà que tout import sous hypothèse hérite de l'hypothèse. Le niveau n'a de portée propre que pour `SPEC-INTERFACES` et pour les profils d'hôte.
Correction. Écrire le critère (proposition : « bloquante » = une part du livrable ne peut pas être importée comme acquis par un lot sans qu'une décision, une lecture ou une mesure manque, et la part est délimitée »). Permettre un périmètre par part (champ `blocking_parts` avec `id`, motif, condition de levée) à l'intérieur d'une portion, et lever l'erreur du script en conséquence. Classer alors : `SPEC-ADVERSARY` bloquante sur les profils d'hôte (levée = N-1 de B12), `SPEC-STATE` bloquante sur `static_psk` comme population (levée = NV-01 et NV-02), `SPEC-SEMANTICS` non bloquante avec SG-4 comme condition d'usage. Corriger §3 pour ne pas contredire le tableau.

### P2

**P2-1. « 81 clauses sur 121 » est un bon chiffre mal choisi.**
Source : `interfaces.yaml`, croisement `justification` x `kind` (mesuré) : sur 59 garanties, 1 « écrite dans le texte », 8 `non justifiée`, 20 `relayée d'un audit`, 15 `mesure sur cible requise`, 8 `lecture du code`, 7 `source tierce à lire`. Les 81 incluent 53 clauses qui ne sont pas des garanties (25 + 22 non-garanties, 6 conditions de transfert). `source tierce à lire` (8) est aussi non lu. Confiance : élevée.
Objection. Ce qui s'importe comme supposition, ce sont les garanties. Sur elles, 58 sur 59 ne sont pas des faits de texte. Le chiffre 81 surestime le périmètre en nombre de clauses et sous-estime la part non lue des garanties. `blocking_scope` dit aussi « les contrats sont des suppositions à instruire » sans dire lesquelles.
Correction. Donner les chiffres par nature de clause (garanties / non-garanties / conditions de transfert) et dire que les non-garanties sont des limites de portée, importables comme telles.

**P2-2. Vocabulaire de statut différent de celui du plan et du registre.**
Source : `MASTER-PLAN.md` (« statut par portion, utilisable, conditionnelle ou ouverte ») ; `TASK-REGISTRY.yaml` SPEC-GATE `deliverable` (« statut utilisable, conditionnel ou ouvert pour chaque portion ») ; `SPEC-GATE.md` §1 (aucune / non-bloquante / bloquante). Confiance : élevée.
Objection. Le jalon change la grille sans le dire ni donner la correspondance. Un lot aval qui cherche « utilisable » ne trouve pas de portion de ce statut.
Correction. Une phrase et une colonne : « aucune » = utilisable ; « non-bloquante » = conditionnelle (réserve nommée) ; « bloquante » = ouverte sur la part visée.

**P2-3. Fidélité aux revues : réserves transformées, perdues ou périmées.**
Confiance : élevée sauf mention.
- *Reprises :* B12 N-1, N-2, N-3 ; B13 R-2 à R-6 ; R-1 (devenu le titre du niveau bloquant d'interfaces). Rien n'est levé sans le dire (§6 : « aucune n'est levée »). Les verdicts cités (accepté avec réserves, six fois) sont exacts.
- *Perdues :* B12 N-4 (mutations H13, N1, N3, N9 non détectées, deux plantages A3b et A6) ; B12 N-5 (textes périmés d'`ADV-IMP-04` et d'`ADV-KEM-SK` ; non vérifié ici s'ils sont corrigés) ; B11/B13 N-03 (contrôle lexical de la durabilité en garde, dit dans `limits` de SPEC-STATE) ; côté `SPEC-INTERFACES`, R-5 (circularité reformulée non détectée), seulement citée dans §6.
- *Durcies sans source :* §6 fait de R-2 (P3 dans B13, « lots TLA ») une action « avant la première projection TLA+ », et de R-5 une condition de « tout résultat noté ». REVIEW-B13 ne l'exige pas. L'étiquette « bloquante locale » de B12 est inventée (P1-3).
- *Périmée :* « 81 événements hors échantillon n'ont pas été relus » vient de la première passe de B11 ; la seconde a relu 25 transitions nouvelles et les événements modifiés (confiance moyenne sur l'effet de chiffre).
- *Incomplète :* « Les 35 événements ouverts gardent leur question (Q-05, Q-06, Q-07, Q-11, Q-13) » ; les 35 événements citent 12 questions distinctes dont Q-17 (8), Q-08 (7), Q-03 (6), Q-01 (4).
Correction. Ajouter N-4, N-5, N-03, R-5 côté interfaces ; marquer comme « ajouts du jalon » les préconditions de §6 ou les retirer ; retirer le chiffre 81 ou le rattacher à la première passe ; citer toutes les questions ou renvoyer à `events.yaml`.

**P2-4. Règles SG insuffisantes sur trois points que les revues appellent.**
Source : `ACCEPTANCE-CRITERIA.md` (« Un changement de quantificateur, de population, d'observable ou de condition de compromission est approuvé par le relecteur du lot (DEC-13) ») ; DEC-16 (« À réexaminer : tout résultat qui cite une lecture de `gate.yaml` si `conflicts.yaml`, `ambiguities.yaml` ou `implicit.yaml` changent ») ; DEC-17 (1) ; `SPEC-GATE.md` §3 (population vide en `static_psk`). Confiance : élevée sur l'absence ; moyenne sur la forme.
Objections et corrections proposées.
- *Péremption.* SG-3 ne vise que le changement d'une part du référentiel. Rien sur : la levée d'une réserve (N-1 de B12, R-1 de B13) qui change le statut d'une portion ; un changement des registres d'audit (DEC-16) ; la mise à jour d'un niveau de ce jalon. Ajouter SG-6 : tout changement d'un registre ou d'un niveau périme les résultats qui citent la part, avec la liste des résultats à réexaminer au point de reprise.
- *Approbation.* SG-3 dit « le coordinateur intègre après revue ». Un changement de population, de quantificateur, d'observable ou de condition de compromission demande l'approbation du relecteur du lot, pas la seule revue du livrable. Ajouter SG-7.
- *`static_psk`.* §3 le dit inutilisable mais aucune règle ne le contrôle : tout résultat `static_psk` cite `NV-01`, `NV-02` (DEC-17 (1) l'exige déjà pour `ADV-IMP-04`) et déclare la population non vide par une propriété de non-vacuité (SR-11 le fait par mode, sans nommer ce cas). Ajouter SG-8.

**P2-5. SG-1 est inapplicable sans révision nommée ; texte YAML et `.md` de SG-2 divergent.**
Source : `SPEC-GATE.md` §4 SG-1 (« par identifiant et par révision ») ; l'en-tête donne `repo_sha: 204aafef` (tête de campagne, pas révision du référentiel) ; SG-2 : le YAML ajoute « jamais sans elle », le `.md` non (M6c et M8d non détectées). Confiance : élevée.
Correction. Dire que la révision citée est la liste des blobs des six YAML (déjà dans `inputs`) ou le SHA du commit d'intégration de B14. Faire contrôler l'égalité des règles `.md`/YAML.

**P2-6. « Touche » n'est pas défini.**
Source : conclusion centrale de §1, SG-2. Les hypothèses et les clauses citent leurs obligations (`obligations` dans `hypotheses.yaml` et `interfaces.yaml`). Le jalon ne fournit pas la table obligation -> parts bloquantes. Chaque lot doit la reconstruire, sans règle commune. Confiance : moyenne (la table est calculable ; elle n'est pas fournie).
Correction. Produire par script la table obligation -> hypothèses/clauses bloquantes, ou dire que chaque lot la déclare dans `inputs`.

**P2-7. Intégration dans `MODEL-SEMANTICS.md` et `INTERFACE-CONTRACTS.md` : renvoi exact, mais incomplet.**
Source : diff : 21 insertions, 0 suppression, texte initial intact ; liens tous valides (vérifié par script) ; chiffres des deux sections exacts. Mais :
1. `MODEL-SEMANTICS.md` ligne 68 garde « Une transition d'un outil peut produire plusieurs événements si son atomicité normative est justifiée ». SPEC-INTERFACES §12 et SPEC-SEMANTICS §11 proposent de la retirer (« seuls les points LIN-xx « à vérifier » autorisent une action unique »). Ni la section ni le jalon ne le reprennent ; la phrase contredit le référentiel.
2. « Remplacé, pour tout usage » est trop large : `state.yaml` (l. 352, 778) cite encore « Identités et domaines d'état » (`MODEL-SEMANTICS.md`) et « Frontière de ETAT-03 » (`INTERFACE-CONTRACTS.md`) comme sources externes ; l'« Exemple de décomposition FRA-02 » et les champs de correspondance de trace n'ont pas de remplaçant nommé.
3. Propositions sans suite écrite : « Frontière de ETAT-03 » à compléter par le refus d'`IFC-04.r1` à `r4` ; « Règle de composition » (dit « conditionnels », vocabulaire que les critères n'ont pas) à remplacer par `import_register` ; règles SR-01 à SR-11, NV-R, nommage `-Pnn`/`-Enn`.
Objection. Un renvoi suffit si chaque proposition est soit appliquée, soit déclarée « non reprise, motif ». Ici trois familles restent muettes.
Correction. Ajouter dans chaque en-tête la liste des passages remplacés et la liste des passages gardés en vigueur ; annoter ligne 68 ; reprendre ces propositions dans une table du `.md` du jalon (§5) avec « appliquée / renvoyée / non reprise ».
Confiance : élevée sur la ligne 68 et les citations de `state.yaml` ; moyenne sur l'insuffisance du renvoi.

### P3

**P3-1.** « 19 énoncés d'interface refusés » (§2) : le script d'interfaces donne « 19 listed, 18 distinct statements » ; SPEC-INTERFACES le dit (« 19 clauses refusées, 18 énoncés distincts »). Écrire « 19 clauses refusées (18 énoncés) ».

**P3-2.** `SPEC-GATE.md` §8 « Commande » montre la commande sans sa sortie. Ajouter les trois lignes.

**P3-3.** En-tête : `inputs` omet les fichiers lus et cités (`DECISIONS.md`, `ACCEPTANCE-CRITERIA.md`, `TASK-REGISTRY.yaml`, `AUD-GATE.md`, les six `.md`, les deux fichiers intégrés avant modification). `reviewer` ne renvoie pas à ce fichier. `limits` ne dit pas que le jalon modifie deux fichiers hors de son dossier (autorisé par le registre) ni que le test de verdict est par sous-chaîne. Les `limits` existantes sont honnêtes et ne sur-revendiquent pas ; elles disent le jugement non vérifié par le script.

**P3-4.** `usable` de `spec-adversary` : « ADV-IMP-04 admis sous les conditions de DEC-17 » omet « revendications sous `ml_kem` dérivées, à confirmer » et « préconditions NV-01 et NV-02 en `static_psk` ».

**P3-5.** La vérification du test de verdict par sous-chaîne (`check_spec_gate.py`, `f"verdict: {...}" in head`) : exiger l'égalité de ligne (`^verdict: ...$`).

## 4. Vérifications d'affirmations (sections « utilisable » et « pas utilisable »)

| Affirmation | Résultat |
| --- | --- |
| « Aucun événement ne lie un handshake au PSK candidat » | vraie : les quatre événements qui parlent du handshake et du candidat (`HandshakeCompleted`, `HandshakeProofEvaluated`, `OrionHandshakeProofEvaluated`, `NegotiationAttemptFailed`) le nient ou ne le lient pas ; aucune garde ni effet de transition ne le lie (`TR-C01`, `TR-A03`, `TR-A05`). |
| « 19 énoncés d'interface refusés » | 19 clauses, 18 énoncés (P3-1). « 3 hypothèses candidates refusées » : vraie (HC-11, 13, 16). |
| « Séparations exigées par AUD-GATE faites » | vraie pour les cinq (pose : 5 événements ; handshake : 4 ; `PeerRemoveIssued`/`SlotRevoked` ; `FloorSyncCallReturned` vs `FloorDurabilityEffective` ; `PersistedFloorLoaded` vs plancher runtime). Lu dans les noms et SPEC-EVENTS §3 ; instants non relus un à un. |
| « Noyau de 19 profils » | vrai (19 noms distincts). `ADV-IMP-04` admis : conforme à DEC-17 (P3-4). |
| « IFC-04 permissif d'abord ; ETAT-03 sous le strict seulement sous la fiche (SR-10) » | conforme à SR-10 ; mais voir P1-2 sur DEC-17 (4). |
| 17 points de linéarisation, aucun n'établit une atomicité | vrai (`atomicity_asserted: false` x17). |
| Inutilisable oublié | non repris : la ligne 68 de `MODEL-SEMANTICS.md` (P2-7) ; N-4 et N-5 de B12 (P2-3) ; les 8 clauses `source tierce à lire` et les 8 garanties `lecture du code` ne sont pas nommées inutilisables (P2-1). |

## 5. Niveaux de réserve : avis

`SPEC-INTERFACES` bloquante : justifiée (1 garantie sur 59 est un fait de texte). `SPEC-HYPOTHESES` bloquante : exacte en fait, redondante avec DEC-12 en effet. `SPEC-ADVERSARY` : doit porter une part bloquante (profils d'hôte), le jalon le pense déjà (« bloquante locale ») mais ne peut pas l'écrire. `SPEC-STATE` : non bloquante, sauf la part `static_psk`. `SPEC-EVENTS` (35 ouverts, nommés par DEC-16) et `SPEC-SEMANTICS` (SG-4 comme condition) : non bloquantes, défendables. Les 24 écrivains sans transition ne justifient pas « bloquante » : B13 les classe P3 (« dette de données »).

## 6. Ce que le script ne couvre pas

Le niveau de chaque portion ; la prose du `.md` hors des lignes du tableau ; le champ `usable` ; le texte des réserves (présence d'une liste seulement) ; les règles SG (`.md` contre YAML) ; les blobs d'`inputs` ; l'état des six `check_*.py` (P1-1) ; le contenu des sections ajoutées aux deux fichiers intégrés et l'intégrité de leur texte initial ; la cohérence avec `ACCEPTANCE-CRITERIA.md` et DEC-11 à DEC-17.

## 7. Ce que je n'ai pas relu

Les six livrables en entier (lecture ciblée, par script) ; les trois rapports de revue hors secondes passes, réserves et verdicts ; le contrat, le catalogue, le Rust, `ROTATION-CERTIFICATS.md` ; les checkpoints B11 et B12 (seul B13 relu en entier, B12 par grep) ; `ARBITRAGE-B01.md` ; l'argument d'inclusion des contrats `IFC-04` ; N-5 de B12 (état des textes périmés). Pas de relecture des instants d'événements un à un. Confiance globale : élevée sur P1-1 (mesuré), élevée sur P1-2 (textes cités), moyenne sur la formule de correction de P1-2 et sur P1-3 (jugement de conception).
