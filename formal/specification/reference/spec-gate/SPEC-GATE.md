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
  pas. Aucune obligation n'est instruite.
reviewer: relecteur Sonnet indépendant de B14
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

## 1. Statut par portion

Niveaux de réserve : `aucune`, `non-bloquante`, `bloquante`. Une réserve
bloquante interdit d'importer la part visée autrement que comme supposition
nommée, avec le verdict « ouverte » pour ce qui en dépend.

| Portion | Revue | Réserve | Ce que la réserve vise |
| --- | --- | --- | --- |
| `SPEC-EVENTS` | accepté avec réserves | non-bloquante | 35 événements sur 156 ont un instant ouvert ; 17 points de linéarisation à vérifier. |
| `SPEC-STATE` | accepté avec réserves | non-bloquante | 24 écrivains sans transition ; invariants candidats ; état initial `static_psk`. |
| `SPEC-ADVERSARY` | accepté avec réserves | non-bloquante | Profils d'hôte hors noyau inutilisables en l'état ; noyau incomplet pour `IDE-04` et `OBS-05`. |
| `SPEC-HYPOTHESES` | accepté avec réserves | bloquante | Aucune des 20 hypothèses n'a de preuve importée complète ; quatre fiches `H-ETAT03` non déchargées. |
| `SPEC-INTERFACES` | accepté avec réserves | bloquante | 81 clauses sur 121 ne sont ni lues dans une source normative ni mesurées. |
| `SPEC-SEMANTICS` | accepté avec réserves | non-bloquante | Affirmations sur les outils à vérifier par le premier lot de chacun. |

Les deux réserves bloquantes ont la même cause : le référentiel **énonce** ce
dont les propriétés dépendent, il ne le **justifie** pas. Les hypothèses
cryptographiques attendent la lecture des sources primaires (`CMP-02`), les
clauses d'interface attendent une source normative relue ou une mesure sur
cible, et aucune cible n'est disponible. La conséquence est simple et
s'applique à toute la campagne : le meilleur verdict atteignable pour une
obligation qui touche l'une de ces parts est « établie sous hypothèses »,
avec l'hypothèse ou la clause nommée et son état « ouverte ».

## 2. Ce qui est utilisable

- **Vocabulaire.** 156 événements, 68 variables et 104 transitions à
  déclencheur unique. Les séparations exigées par AUD-GATE sont faites : cinq
  événements autour de la pose, quatre par handshake, révocation en deux
  temps, synchronisation distincte de la durabilité, plancher persisté
  distinct du plancher runtime.
- **Adversaire.** 67 capacités et un noyau de 19 profils. `ADV-IMP-04` est
  admis sous les conditions de `DEC-17`.
- **Garde-fous contre la circularité.** 19 énoncés d'interface et 3
  hypothèses candidates sont refusés parce qu'ils reviendraient à supposer
  une obligation. Aucun événement ne lie un handshake au PSK candidat.
- **`IFC-04` en trois contrats nommés.** Le permissif est instruit d'abord
  et un contre-exemple à `ETAT-03` y est attendu, à vérifier. Sous le
  strict, `ETAT-03` n'est établie que sous la fiche `H-ETAT03`, non
  déchargée (règle SR-10).
- **Règles de portée.** SR-01 à SR-11 et les règles de non-vacuité
  s'imposent à toute fiche de propriété et de résultat.

## 3. Ce qui ne l'est pas en l'état

- Les profils d'hôte compromis (hors noyau) : la part revendiquée y est mal
  délimitée.
- Le mode `static_psk` comme population : aucun chemin établi, ni côté
  gateway (`NV-01`) ni côté Orion (`NV-02`). Une propriété `static_psk`
  cite ces préconditions et peut porter sur une population vide.
- Les clauses d'`IFC-02` (Astra) comme garanties : elles sont relayées
  d'AUD-07, `ROTATION-CERTIFICATS.md` n'ayant été rouvert par aucun lot du
  référentiel.
- `IFC-04-linux` et `IFC-04-wgnt` : sans source propre ; B46 lit les
  sources des backends.
- Ce que SPEC-SEMANTICS dit des capacités fines de Tamarin, Apalache,
  TChecker et Kani : connaissance générale, non exécutée.

## 4. Règles d'usage pour les lots aval

| Règle | Énoncé |
| --- | --- |
| SG-1 | Un lot cite le référentiel par identifiant et par révision ; il ne redéfinit ni événement, ni variable, ni profil, ni hypothèse, ni clause. |
| SG-2 | Une part sous réserve bloquante s'importe comme supposition nommée ; le résultat qui en dépend est au mieux « établie sous hypothèses » avec cette supposition ouverte. |
| SG-3 | Un lot qui doit préciser ou corriger le référentiel le propose dans son livrable ; le coordinateur intègre après revue et le changement périme les résultats qui lisent la part modifiée. |
| SG-4 | Le premier lot de chaque outil vérifie, sur un exemple minimal exécuté, les affirmations de SPEC-SEMANTICS sur cet outil avant de s'y appuyer. |
| SG-5 | Aucun résultat n'est noté tant que `PROP-SCHEMA` n'est pas accepté. |

## 5. Propositions intégrées

Le registre prévoit l'intégration, après ce jalon, des propositions faites à
`MODEL-SEMANTICS.md` et `INTERFACE-CONTRACTS.md`. Chacun reçoit une section
d'en-tête qui renvoie aux registres du référentiel, lesquels font foi. Leur
texte initial est conservé pour l'historique : la table de correspondance des
20 événements initiaux est dans SPEC-EVENTS §4, les contrats `IFC-01` à
`IFC-11` dans `interfaces.yaml`.

## 6. Réserves reprises des revues

Elles sont listées par portion dans `spec-gate.yaml`. Aucune n'est levée par
ce jalon. Trois demandent une action avant un usage précis :

- avant tout résultat sous un profil d'hôte : corriger la part revendiquée
  (N-1 de B12) ;
- avant la première projection TLA+ : resserrer les 24 écrivains sans
  transition (R-2 de B13) ;
- avant tout résultat noté : format de `PROP-SCHEMA` accepté, avec le
  contrôle des arguments de circularité par relecture (R-5 de B13).

## 7. Ce qui n'a pas été fait

- Aucune relecture intégrale des livrables ni des sources normatives par le
  coordinateur pour ce jalon.
- Aucune vérification de l'argument d'inclusion des contrats `IFC-04`.
- Aucune exécution d'outil de preuve, aucune mesure, aucune obligation
  instruite.

## 8. Commande

```text
$ python3 formal/specification/reference/spec-gate/check_spec_gate.py

```
