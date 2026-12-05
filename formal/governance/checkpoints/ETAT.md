# État courant de la campagne

Point d’entrée d’une nouvelle session. Mis à jour à chaque clôture de batch
et à chaque interruption prévisible. Dernière mise à jour : 2026-12-05,
à l’ouverture de B14 et B46 en parallèle.

## Démarrer

```sh
git status -sb && git log --oneline -3
python3 formal/governance/tools-pin/validate_registry.py   # prochain batch éligible
git worktree list && git branch --list 'formal-v5/*'       # travaux en vol
```

Lire ensuite ce fichier, le point de reprise du batch en cours ou du dernier
batch clos, puis les `reads` du batch dans `formal/BATCHES.yaml` et sa ligne
dans les conditions de
[l’arbitrage B01](../gov-review/ARBITRAGE-B01.md).

## Consignes du responsable de l’environnement (2026-11-28)

- **Pas de push par l’agent.** Le conteneur n’a pas d’accès Git au remote.
  Commits en local seulement ; le responsable pousse lui-même en fin de
  campagne. Ne pas retenter le push.
- **Plusieurs batches par session autorisés** (« commit en local et
  continue »), en dérogation à la règle « une session, un batch ».
- **Reprise le 2026-12-05** : le responsable de l’environnement a demandé de
  continuer. B09 a été exécuté par une session lancée sur l’hôte WSL2, hors
  du conteneur (arrêté depuis le 2026-11-29), avec `python3` 3.12.3 et
  PyYAML 6.0.1 identiques à ceux du conteneur. Ses commits portent l’identité
  Git de l’hôte.
- **Suite dans le conteneur** : le responsable relance une session `claude`
  dans le conteneur pour B10 et les batches suivants. Les worktrees de
  l’hôte sont supprimés ; ceux des agents se créent sous
  `/workspaces/helios-worktrees/<lot>`.
- **Historique réécrit le 2026-12-05** depuis l’hôte (adresse d’auteur des
  commits de B09) : les 21 derniers SHA ont changé. Table de correspondance :
  [REECRITURE-2026-12-05.md](REECRITURE-2026-12-05.md). Les SHA cités par
  `B09.md` et par les livrables de B09 sont les anciens.
- **Usage réinitialisé le 2026-12-05** par le responsable de l’environnement,
  après une interruption de B11 par la limite hebdomadaire Sonnet. B11 a
  repris à sa seconde passe de revue.
- **Batches en parallèle autorisés** (2026-12-05) : des batches sans
  dépendance entre eux peuvent tourner en même temps, avec **4 agents actifs au plus**
  (consigne du responsable, plus stricte que les 6 d’`APPROVAL.md`), dont 2
  exécutions lourdes. Chaque batch
  garde son producteur, son relecteur distinct et son worktree.
- Identité Git absente du conteneur : les commits portent
  `Claude Fable 5.2 <noreply@anthropic.com>` (sous-agents :
  `Claude Sonnet 5.5`), posée par variables d’environnement
  `GIT_AUTHOR_*` / `GIT_COMMITTER_*`.

## Batches

| Batch | Tâches | État | Point de reprise |
| --- | --- | --- | --- |
| B01 | `GOV-REVIEW` | clos | [B01.md](B01.md) |
| B02 | `TOOLS-PIN` | clos | [B02.md](B02.md) |
| B03 | `AUD-01` §1 à §10 | clos | [B03.md](B03.md) |
| B04a | `AUD-01` §11 à §15 | clos | [B04a.md](B04a.md) |
| B04b | `AUD-01` §16 à §22 et préambule | clos | [B04b.md](B04b.md) |
| B06 | `AUD-07` | clos | [B06.md](B06.md) |
| B07 | `AUD-08` gateway | clos | [B07.md](B07.md) |
| B08 | `AUD-08` Orion et enrôlement | clos | [B08.md](B08.md) |
| B50 | `CMP-01` | clos, revue spécialisée en attente | [B50.md](B50.md) |
| B05 | `AUD-02`, `AUD-03` | clos | [B05.md](B05.md) |
| B09 | `AUD-04`, `AUD-05`, `AUD-06` | clos | [B09.md](B09.md) |
| B10 | `AUD-09`, `AUD-GATE` | clos | [B10.md](B10.md) |
| B11 | `SPEC-EVENTS`, `SPEC-STATE` | clos | [B11.md](B11.md) |
| B12 | `SPEC-ADVERSARY`, `SPEC-HYPOTHESES` | clos | [B12.md](B12.md) |
| B13 | `SPEC-INTERFACES`, `SPEC-SEMANTICS` | clos | [B13.md](B13.md) |
| **B14** | `SPEC-GATE`, `PROP-SCHEMA`, `IND-01` | **en cours** (ouvert le 2026-12-05) | |
| **B46** | `EXP-PLAN`, `EXP-01`, `EXP-02` | **en cours** (ouvert le 2026-12-05, en parallèle de B14) | |
| B15 et suivants | | non ouverts | |

B04 a été scindé en B04a et B04b. B50 a été avancé (aucune dépendance).

## Résultats à connaître avant de modéliser

Tous sont des constats d’audit par lecture, sans exécution ni backend réel.
Aucun verdict n’a encore été rendu sur une obligation du protocole.

- Index du contrat : 1787 clauses, règles de lecture au
  [README de l’index](../../specification/audit/aud-01/README.md), §0.
- Preuve de handshake (`ETAT-03`) : le code compare deux horodatages, pas la
  séquence monotone du §11.2 ; la référence est lue avant la pose du candidat
  (écarts `D-01`, `D-03`, `D-33`, `D-34`).
- Commit et rollback : écarts `D-05`, `D-24`, `D-25`, `D-32`, `D-39`.
- Frontière Astra : 9 points de réévaluation de la confiance non spécifiés
  par les textes ([AUD-07](../../specification/audit/aud-07/AUD-07.md), §4).
- Composition : 13 trous dans la chaîne ML-KEM → HKDF → PSK → WireGuard
  ([NOTIONS.md](../../models/composition/cmp-01/NOTIONS.md)).
- Amendements de l’ADR-005 : une disposition du corps v4 n’est en vigueur que
  si un amendement la nomme
  ([AUD-02](../../specification/audit/aud-02/AUD-02.md)).
- Couverture du §17 : 15 propriétés sur 32 portées en entier par une
  obligation, 23 exigences du contrat sans obligation
  ([AUD-03](../../specification/audit/aud-03/AUD-03.md)).
- Contradictions normatives : 58 relevées, dont 6 réelles et 14 incertaines,
  sans arbitrage
  ([AUD-04](../../specification/audit/aud-04/AUD-04.md)).
- Ambiguïtés : 101, dont 5 bloquantes (séquence d’observation, « la pose »,
  « handshake apparu après la pose », « persisté », données protégées au
  premier handshake) ; questions `Q-10` à `Q-18` proposées, non ouvertes
  ([AUD-05](../../specification/audit/aud-05/AUD-05.md)).
- Exigences implicites : 33, dont 4 nécessaires ; `IMP-01` et `IMP-02` sont
  des candidats de contenu pour `H-ETAT03`, pas une décharge
  ([AUD-06](../../specification/audit/aud-06/AUD-06.md)).
- Lectures de travail du référentiel : 20 contradictions, 5 ambiguïtés
  bloquantes et 33 exigences implicites arbitrées, sans verdict ; lire
  [AUD-GATE](../../specification/audit/aud-gate/AUD-GATE.md) et son
  `gate.yaml` avant tout énoncé. Réserve bloquante sur le référentiel de 12
  obligations ([AUD-09](../../specification/audit/aud-09/AUD-09.md)).
  Questions `Q-10` à `Q-19` ouvertes.
- Vocabulaire commun : 156 événements et 82 transitions à déclencheur
  unique, sans atomicité affirmée
  ([SPEC-EVENTS](../../specification/reference/spec-events/SPEC-EVENTS.md),
  [SPEC-STATE](../../specification/reference/spec-state/SPEC-STATE.md)).
  La réserve N-01 de B11 est levée par B13 (104 transitions).
- Adversaire et hypothèses : 67 capacités, 55 profils dont un noyau de 19 ;
  20 hypothèses du catalogue, dont aucune n’est justifiée par une preuve
  importée complète ; 21 candidates ; quatre fiches `H-ETAT03` non
  déchargées
  ([SPEC-ADVERSARY](../../specification/reference/spec-adversary/SPEC-ADVERSARY.md),
  [SPEC-HYPOTHESES](../../specification/reference/spec-hypotheses/SPEC-HYPOTHESES.md)).
  `static_psk` reste sans chemin établi (`NV-01`, `NV-02`).
- Contrats d’interface : 11 contrats, 121 clauses, dont 81 sont des
  suppositions (39 non justifiées, 42 relayées d’un audit) et 4 seulement
  citent le contrat. `IFC-04` existe en trois versions nommées, la permissive
  d’abord ; sous la stricte, `ETAT-03` n’est établie que sous la fiche
  `H-ETAT03`, non déchargée
  ([SPEC-INTERFACES](../../specification/reference/spec-interfaces/SPEC-INTERFACES.md),
  [SPEC-SEMANTICS](../../specification/reference/spec-semantics/SPEC-SEMANTICS.md)).
- Règles de verdict et de lecture : `DEC-11` à `DEC-17`
  ([journal](../DECISIONS.md)).

## Actions en attente côté responsable

1. `git push origin docs/verification-formelle-v5` (annoncé depuis l’hôte
   le 2026-12-05 après réécriture ; les commits de B10 sont locaux). L’hôte a les droits d’écriture depuis le 2026-11-28 ; le
   conteneur n’a toujours pas d’accès au remote.
2. Empreinte de l’image du conteneur : relevée sur l’hôte le 2026-12-05
   ([B09.md](B09.md), *Relevé sur l’hôte*), à reporter dans `TOOLS-PIN.md`.
3. PDF des sources ePrint et extracteur de texte PDF pour `CMP-02`
   ([B50.md](B50.md)).
4. Confirmer ou réécrire l’identité d’auteur des commits avant publication.
