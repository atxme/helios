---
task: SPEC-GATE
batch: B14
repo_sha: 204aafef   # tête de campagne à l'ouverture de B14 ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}   # lu par script
  - {path: formal/specification/reference/spec-state/state.yaml, git_blob_or_sha256: c44c4718ead899e3e7e22f7e77c50fbe8e9d8651}   # lu par script
  - {path: formal/specification/reference/spec-adversary/adversary.yaml, git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27}   # lu par script
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}   # lu par script
  - {path: formal/specification/reference/spec-interfaces/interfaces.yaml, git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade}   # lu par script
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}   # lu par script
  - {path: formal/specification/reference/REVIEW-B11.md, git_blob_or_sha256: dca424bb93a9e1bde2121a0367f9835ccff4b239}   # rapports des relecteurs, repris d'après leurs remises
  - {path: formal/specification/reference/REVIEW-B12.md, git_blob_or_sha256: dc451e796138ba04c1ecb3f18e3e4d2eca8e017c}
  - {path: formal/specification/reference/REVIEW-B13.md, git_blob_or_sha256: dce89a67f190733a0644f77af04fa1858881eceb}
  - {path: formal/governance/checkpoints/B11.md, git_blob_or_sha256: d73238daffcb99ccb0584801037568475eb891f0}
  - {path: formal/governance/checkpoints/B12.md, git_blob_or_sha256: acc770889c7c1f8c4e587c522a0da8e53d7e74b0}
  - {path: formal/governance/checkpoints/B13.md, git_blob_or_sha256: 9e48e06bed8cb1fdb1eb1e1d8458a1d58256829d}
tool:
  name: python3 + PyYAML
  version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/reference/spec-gate/check_spec_gate.py
bounds: n/a (jalon par lecture des registres et des revues ; aucun outil de preuve, aucun build)
verdict: ouverte
limits: >-
  Jalon de second rang. Le coordinateur n'a relu en entier ni les six livrables du référentiel ni les trois
  rapports de revue : il s'appuie sur les décomptes recalculés par script, sur les remises des producteurs et
  des relecteurs et sur les points de reprise B11 à B13. Il n'a rouvert ni le contrat, ni le catalogue, ni le
  Rust. Le statut donné à chaque portion est un jugement du coordinateur, que le contrôle mécanique ne vérifie
  pas ; il ne contrôle pas non plus la prose de ce document hors des lignes générées, et compare le verdict de
  revue au seul champ d'en-tête des rapports. Aucune obligation n'est instruite.
reviewer: "relecteur Sonnet indépendant de B14, deux passes, accepté avec réserves (REVIEW-B14-SPEC-GATE.md)"
artifacts: n/a (aucun artefact hors Git)
---

# SPEC-GATE / B14 : jalon du référentiel commun

Ce jalon dit ce que les lots de modélisation peuvent tenir pour acquis dans
le référentiel produit par B11 à B13, et ce qu'ils ne peuvent importer que
comme supposition. Il ne rend **aucun verdict** sur une obligation : une
réserve porte sur le référentiel, c'est-à-dire sur des définitions et des
contrats, jamais sur ce que l'instruction d'une obligation établira.

Fichiers : ce document, [`spec-gate.yaml`](spec-gate.yaml) (fait foi) et
[`check_spec_gate.py`](check_spec_gate.py).

## 1. Critère et statut par portion

- **bloquante** : aucune part de la portion ne s'importe comme acquise, parce
  que ce que la portion fournit aux résultats (la justification d'une
  hypothèse, la garantie d'une dépendance) n'est pas fondé.
- **non-bloquante** : la portion fournit des définitions utilisables telles
  quelles ; des parts délimitées peuvent rester inutilisables.
- **aucune** : ni réserve ni part inutilisable.

Le plan et le registre parlent de portions « utilisable, conditionnelle ou
ouverte » : `aucune` correspond à utilisable, `non-bloquante` à
conditionnelle, `bloquante` à ouverte. Ces mots qualifient une portion du
référentiel, jamais une obligation : « ouverte » n'est pas ici le verdict du
même nom.

Les points ouverts de `SPEC-EVENTS` et les affirmations d'outil de
`SPEC-SEMANTICS` ne sont pas déclarés en parts inutilisables : ils sont
couverts par des règles (`DEC-16` pour une lecture nommée, SG-4 pour les
outils).

| Portion | Revue | Réserve | Parts inutilisables en l'état |
| --- | --- | --- | --- |
| `SPEC-EVENTS` | accepté avec réserves | non-bloquante | aucune |
| `SPEC-STATE` | accepté avec réserves | non-bloquante | État initial et transitions du mode static_psk |
| `SPEC-ADVERSARY` | accepté avec réserves | non-bloquante | Profils d'hôte compromis (ADV-HOST-*), hors noyau |
| `SPEC-HYPOTHESES` | accepté avec réserves | bloquante | aucune |
| `SPEC-INTERFACES` | accepté avec réserves | bloquante | aucune |
| `SPEC-SEMANTICS` | accepté avec réserves | non-bloquante | aucune |

Les deux réserves bloquantes ont la même cause : le référentiel **énonce** ce
dont les propriétés dépendent, il ne le **justifie** pas. Les hypothèses
cryptographiques attendent la lecture des sources primaires (`CMP-02`). Sur
les 59 clauses de garantie des contrats d'interface, une seule cite le
contrat ; les autres attendent une source normative relue ou une mesure sur
cible, et aucune cible n'est disponible.

## 2. Effet sur les verdicts

Une propriété dépend d'une part du référentiel quand sa fiche cite, directement ou par une garantie importée, une hypothèse, une fiche résiduelle ou une clause d'interface de cette part, ou quand elle emploie un élément listé en blocking_parts : un profil d'hôte ADV-HOST-*, ou une variable, une transition ou un état initial du mode static_psk.

- Un contre-exemple se rapporte « contredite dans le modèle » avec sa portée, quelle que soit la réserve ; sous IFC-04-permissive il est attendu et doit être rapporté s'il est obtenu (DEC-11, DEC-16).
- « Établie sous hypothèses » reste possible si chaque hypothèse ou clause importée est nommée avec son état de justification ; elle ne vaut jamais sans elles.
- Une propriété qui importe une fiche H-ETAT03 ou une clause dont l'état est « mesure sur cible requise » peut être « établie sous hypothèses » avec cet import nommé et son état (SR-10, que ce jalon précise sans la durcir) ; l'agrégat d'une obligation de nature Cible reste « ouvert » tant qu'aucune trace sur cible n'existe, et ETAT-03 reste ouverte (DEC-11, DEC-17).
- Une propriété qui ne dépend d'aucune part sous réserve bloquante n'est pas limitée par ce jalon.

## 3. Ce qui est utilisable

- **Vocabulaire.** 156 événements, 68 variables et 104 transitions à
  déclencheur unique. Les séparations exigées par AUD-GATE sont faites : cinq
  événements autour de la pose, quatre par handshake, révocation en deux
  temps, synchronisation distincte de la durabilité, plancher persisté
  distinct du plancher runtime.
- **Adversaire.** 67 capacités et un noyau de 19 profils. `ADV-IMP-04` est
  admis sous les conditions de `DEC-17`, rappelées dans `spec-gate.yaml`.
- **Garde-fous contre la circularité.** 19 clauses d'interface (18 énoncés
  distincts) et 3 hypothèses candidates sont refusées parce qu'elles
  reviendraient à supposer une obligation. D'après la revue de B11, aucun
  événement ne lie un handshake au PSK candidat.
- **`IFC-04` en contrats nommés.** Le permissif est instruit d'abord et un
  contre-exemple à `ETAT-03` y est attendu, à vérifier. Sous le strict, un
  résultat sur `ETAT-03` porte la fiche `H-ETAT03` (règle SR-10).
- **Règles de portée.** SR-01 à SR-11 et les règles de non-vacuité
  s'imposent à toute fiche de propriété et de résultat.

## 4. Règles d'usage pour les lots aval

| Règle | Énoncé |
| --- | --- |
| SG-1 | Un lot cite le référentiel par identifiant et par révision du dépôt (SHA de la branche dédiée au moment de la lecture) ; il ne redéfinit ni événement, ni variable, ni profil, ni hypothèse, ni clause. |
| SG-2 | Une part sous réserve bloquante, portion entière ou blocking_parts, s'importe comme supposition nommée avec son état de justification ; le verdict suit la règle de verdict de ce jalon. |
| SG-3 | Un lot qui doit préciser ou corriger le référentiel le propose dans son livrable ; le coordinateur intègre après revue. |
| SG-4 | Le premier lot de chaque outil vérifie, sur un exemple minimal exécuté, les affirmations de SPEC-SEMANTICS sur cet outil avant de s'y appuyer. |
| SG-5 | Aucun résultat n'est noté tant que PROP-SCHEMA n'est pas accepté. |
| SG-6 | Tout changement d'un registre du référentiel ou de l'audit, d'une décision DEC ou d'un niveau de ce jalon périme les résultats qui lisent la part modifiée, jusqu'à réexamen ou réexécution. |
| SG-7 | Un changement de quantificateur, de population, d'observable ou de condition de compromission par rapport au catalogue ou au référentiel est une révision de propriété, approuvée par le relecteur du lot et non par son auteur (DEC-13). |
| SG-8 | Une propriété en mode static_psk cite NV-01 et NV-02, dit que sa population peut être vide et fournit son atteignabilité ; sans exécution nominale atteinte, elle n'est pas établie. |

## 5. Propositions intégrées

Le registre prévoit l'intégration, après ce jalon, des propositions faites à
`MODEL-SEMANTICS.md` et `INTERFACE-CONTRACTS.md`. Chacun reçoit une section
finale « Statut après SPEC-GATE » : en cas d'écart, les registres du
référentiel font foi. Leur texte initial **n'est pas réécrit**, parce que les
livrables du référentiel le citent encore par numéro de ligne. Restent donc
sans suite, dans leurs livrables : le retrait de la phrase sur l'atomicité
d'une transition, la reprise de l'exemple `FRA-02`, et les propositions sur
« Frontière de ETAT-03 » et « Règle de composition ».

## 6. Réserves par portion

Reprises des secondes passes de revue. Aucune n'est levée par ce jalon ; le
lot qui doit traiter chacune est donné par les points de reprise B11 à B13.

**`SPEC-EVENTS`** (REVIEW-B11.md)

- Les 35 événements ouverts gardent leur question (Q-01, Q-03, Q-05, Q-06, Q-07, Q-11, Q-12, Q-13 selon l'événement, champ status_ref d'events.yaml) ; un modèle qui en fixe l'instant nomme sa lecture.
- Les 17 points de linéarisation sont des questions à vérifier ; aucun n'établit une atomicité.
- Rotation, enrôlement et les événements hors des échantillons des deux passes de revue n'ont pas été relus.

**`SPEC-STATE`** (REVIEW-B11.md, REVIEW-B13.md)

Part inutilisable : État initial et transitions du mode static_psk. Préconditions NV-01 et NV-02 non établies ; la population peut être vide. Levée par : Une source ou une mesure qui établit un chemin d'admission static_psk des deux côtés.

- 24 écrivains sont déclarés sans transition qui écrive (R-2 de B13), à resserrer par les lots TLA.
- Les quatre invariants candidats ne sont pas des acquis ; IMP-13 reste une propriété à prouver.
- Le contrôle de la garde d'admission reste lexical (N-03 de B11, levée en partie par B13).
- TR-A04d garde un ordre en prose (R-6 de B13).

**`SPEC-ADVERSARY`** (REVIEW-B12.md)

Part inutilisable : Profils d'hôte compromis (ADV-HOST-*), hors noyau. La part revendiquée omet la qualification de la ligne 103 du catalogue ; sous ADV-HOST-OP elle est fausse ou vide (N-1 de B12). Levée par : Correction de la part revendiquée, relue.

- Le noyau ne porte pas la revendication d'IDE-04 ni d'OBS-05 (N-3 de B12) ; PROP-IDE et PROP-OBS sortent du noyau avec motif.
- Sept scénarios MEN sont ambigus ; 181 couples obligation-profil sont ouverts faute d'énoncé par profil dans le texte.
- Les scripts ne contrôlent pas le contenu des arguments et plantent sur deux mutations (N-4 de B12).
- Deux descriptions de profil sont périmées, ADV-IMP-04 et ADV-KEM-SK (N-5 de B12).

**`SPEC-HYPOTHESES`** (REVIEW-B12.md)

Périmètre de la réserve bloquante : Aucune des 20 hypothèses du catalogue n'est justifiée par une preuve importée complète. Les quatre fiches H-ETAT03 ne sont pas déchargées et ne peuvent pas l'être sans mesure sur cible ; cette part recoupe DEC-12 et DEC-17.

- Les sources cryptographiques primaires n'ont été lues par aucun lot ; elles relèvent de CMP-02.
- La lecture L1 d'AMB-89 est une règle de population rouverte disposition par disposition (DEC-17).
- `freshness` et `membership` ne sont définis qu'ici (N-2 de B12) ; PROP-ETAT les reprend.
- Les arguments de circularité ne sont contrôlés que par relecture.

**`SPEC-INTERFACES`** (REVIEW-B13.md)

Périmètre de la réserve bloquante : Sur 59 clauses de garantie, une seule cite le contrat ; 20 sont relayées d'un audit, 8 non justifiées, 15 attendent une mesure sur cible, 8 viennent d'une lecture du code et 7 d'une source tierce à lire. Sur l'ensemble des 121 clauses, garanties, non-garanties et conditions de transfert confondues, 81 sont relayées ou non justifiées.

- ROTATION-CERTIFICATS.md n'a été rouvert par aucun lot du référentiel ; les clauses d'IFC-02 sont relayées d'AUD-07.
- IFC-04-linux et IFC-04-wgnt n'ont pas de source propre ; B46 lit les sources des backends.
- L'inclusion du strict et de l'implémentation dans le permissif est un argument écrit, non vérifié par un modèle.
- Le contrôle de `permissive_counterpart` n'exige pas qu'il soit non vide (R-3 de B13).
- Une circularité reformulée ou un test de circularité creux ne sont pas détectés par script (R-5 de B13) ; ils relèvent de la relecture de chaque lot.

**`SPEC-SEMANTICS`** (REVIEW-B13.md)

- Ce qui est dit des capacités fines de Tamarin, Apalache, TChecker et Kani est de la connaissance générale ; SG-4 en fait une vérification du premier lot de chaque outil.
- 11 cases « porté » n'ont ni transition ni justification (R-4 de B13).
- Le choix entre « abstrait » et « hors portée » est une proposition ; chaque lot vérifie la condition de projection qu'il invoque.
- Une condition de projection réécrite en résultat n'est pas détectée par script (R-5 de B13).

## 7. Ce qui n'a pas été fait

- Aucune relecture intégrale des livrables ni des sources normatives par le
  coordinateur pour ce jalon.
- Aucune table obligation par obligation des parts sous réserve bloquante :
  elle se déduit des fiches de propriété, qui n'existent pas encore.
- Aucune vérification de l'argument d'inclusion des contrats `IFC-04`.
- Aucune exécution d'outil de preuve, aucune mesure, aucune obligation
  instruite.

## 8. Commande

```text
$ python3 formal/specification/reference/spec-gate/check_spec_gate.py
portions: 6 {'bloquante': 2, 'non-bloquante': 4}
rules: 8; integrated proposals: 2
errors: 0
```

## 9. Corrections après revue

Seconde passe : « accepté avec réserves », aucun P0 ni P1. Ses réserves N-1
(définition de « dépend » étendue aux parts inutilisables) et N-2 (règle de
verdict alignée sur SR-10) sont appliquées par le coordinateur après cette
passe et n'ont pas été relues ; N-3 et N-4 sont dites au §1.
Restent ouvertes : la liste des questions des événements ouverts se lit dans
`status_ref` d'`events.yaml` et non ici ; le contrôle ne détecte ni une
réserve retirée du registre, ni la prose libre, ni une modification du texte
initial des deux fichiers intégrés.

Première passe de `REVIEW-B14-SPEC-GATE.md` : « accepté sous corrections
listées », 3 P1. P1-1 : les sections de statut sont déplacées en fin des
deux fichiers intégrés, ce qui ne décale plus les lignes citées par
`interfaces.yaml` ; le contrôle exécute désormais les six scripts de
portion. P1-2 : la règle de verdict est réécrite (§2) et ne confond plus
verdict et état de justification. P1-3 : le critère de niveau est écrit et
les parts inutilisables des portions non bloquantes sont déclarées. Les P2
et P3 sont appliqués : décompte des garanties, table de correspondance du
vocabulaire, réserves perdues reprises, règles SG-6 à SG-8, définition de
« dépend », intégration décrite sans la sur-vendre.
