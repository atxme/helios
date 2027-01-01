---
task: TIM-01
batch: B36
repo_sha: 3868e594
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 2e5d836a83e3c894145c2338956b8567b4633412}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: 4cdc8bf6c008f587a1baecf1525b8df7dcb24f0a}
  - {path: formal/properties/prop-etat/prop-etat.yaml, git_blob_or_sha256: 78f8712c695302769e6be573c40838f91eac578a}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/aether-key-negotiation/src/lib.rs, git_blob_or_sha256: 565487bd78544bf1f3caacfa30eb8378cefc7793}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: d83486d9d8708c72798b4492fa8313a7bcc1c7c4}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/heliosd/src/key_negotiation/transaction.rs, git_blob_or_sha256: eb4cdd7689395b48445a0c505cae32d41b9137a3}
  - {path: formal/models/timed/tim-01/conn.tck, git_blob_or_sha256: 379cf8644f04eb4f4edebed4a541d256e66dbba1}
  - {path: formal/models/timed/tim-01/relay.tck, git_blob_or_sha256: ec2cc8258eefe493a91972bbe6adecb7d5428f85}
  - {path: formal/models/timed/tim-01/rest.tck, git_blob_or_sha256: 2a4a9a6c6430016021ed4f22eb01aff69eee3b08}
  - {path: formal/models/timed/tim-01/check_tim01.py, git_blob_or_sha256: 1e60469d66c3b49c5935362c8d8694022553a9d4}
  - {path: formal/models/timed/replay_timed.py, git_blob_or_sha256: 393a1ede91c10c4d63eb0f6104f4c87f70f0d77e}
tool:
  name: tchecker
  version: "TChecker 0.8 (tck-reach sha256 43cc6f58…c464)"
command: python3 -B formal/models/timed/tim-01/check_tim01.py
bounds: une connexion (trois successives dans relay.tck), un pair ; temps dense en secondes ; écart d’horloge client dans {-31, -30, 0, 30, 31}, constant ; 2 Gio et 120 s par exécution
verdict: ouverte
limits: sans suspension ni saut d’horloge ; authentification abstraite ; FRA-04-P04 ouverte ; voir « Limites »
reviewer: aucune relecture à ce stade
artifacts: journaux non conservés ; la commande les régénère
---

# TIM-01 : expiration du challenge

Auteur : producteur de B36 (Claude Sonnet 5.6). Représentation choisie par
[TIM-00](../tim-00/TIM-00.md).

## Borne, horloges et points d’émission

| Objet | Origine | Borne | Code |
| --- | --- | --- | --- |
| validité du challenge | acceptation du flux bidirectionnel | 45 s, borne incluse (`now > deadline` refuse) | `server.rs:456`, `:862` |
| durée de la connexion | début de la tâche, après Retry, poignée de main comprise | 90 s, non renouvelable | `server.rs:340`, `:389` |
| lecture de la première requête | acceptation du flux | ce qui reste des 90 s | `server.rs:467` |
| fraîcheur | horloge murale de la gateway au contrôle | ±30 s, en secondes entières | `messages.rs:464`, `:555` |
| repos | restauration enregistrée après une pose tentée | 10 s | `transaction.rs:457`, `:1182` |

Le challenge est émis une fois par connexion, à la demande
`challenge_request`, à un instant libre après l’acceptation du flux. Il peut
donc être émis déjà expiré (observation `challenge-issued-already-expired`,
atteinte) : `expires_in_secs = 45` n’est qu’une borne haute, ce que le §6.1
point 4 énonce.

Les horloges du code sont `code_life` et `code_challenge`. Les horloges
`mon_life`, `mon_stream` et `mon_issue` ne sont jamais réarmées par une
mutation : les propriétés se mesurent sur elles seules.

## Verdicts

Le verdict d’ensemble est ouvert, parce que `FRA-04-P04` l’est
(`ACCEPTANCE-CRITERIA.md`). Les verdicts par propriété sont ceux du tableau.

| Propriété | Énoncé vérifié | Mutation qui la contredit | Verdict |
| --- | --- | --- | --- |
| `FRA-01-P04` | acceptation seulement si consommation à 45 s au plus de l’acceptation du flux | `no_deadline`, `rearm_at_request` | établie sous hypothèses |
| `FRA-01-P05` | 45 s au plus entre émission et consommation | `no_deadline`, `rearm_at_request` | établie sous hypothèses |
| `FRA-01-P08` | acceptation et confirmation à 90 s au plus du permis | `rearm_per_frame` | établie sous hypothèses |
| `FRA-04-P01` | acceptation seulement si l’horodatage est à ±30 s | `one_sided_check` | établie sous hypothèses |
| `ETAT-05-P05` | pas de pose avant 10 s après un rollback, hors révocation ou redémarrage | `no_rest` | établie sous hypothèses |
| `FRA-04-P04` | requête d’un client honnête acceptée seulement sur le challenge émis | aucune | ouverte |

Atteignabilité établie : `FRA-01-E02` (rejeu après échéance),
`FRA-01-E05`, `FRA-04-E01`, `FRA-04-E02` (requête retenue refusée, puis
nouvelle requête acceptée avec un horodatage voisin), acceptation à 45 s
exactement, reprise après le repos.

`FRA-04-P04` repose sur la liaison du challenge par la signature. La poser en
hypothèse imposerait le résultat : elle reste ouverte ici et revient à TAM-05.

## Hypothèses

Le résultat temporel se déclare sous le contrat `IFC-06`, restreint : source de
temps écoulé monotone (`IFC-06.c1`), aucun saut d’horloge murale. Le contrat
permissif (`IFC-06.c2`) n’est pas instruit ici. Les états sont ceux de
`SPEC-HYPOTHESES` ; `H-*` désigne une hypothèse propre au modèle, absente du
catalogue.

| ID | Hypothèse | État |
| --- | --- | --- |
| `HYP-15` | horloges dans les bornes du modèle : les échéances d’`Instant` et de `tokio` sont atteintes à temps, sans suspension de l’hôte (TIM-07), et l’écart entre horloges murales client et gateway est constant pendant la connexion (TIM-09) | mesure sur cible requise |
| `HYP-02` | la signature lie la requête à son challenge ; la comparaison de challenge est exacte | non justifiée |
| `H-SCHED` | la tâche est ordonnancée à l’échéance, sans retard (`IFC-06.c4` ne le garantit pas) | non justifiée |
| `H-READ` | la lecture de l’horloge de fraîcheur a lieu à l’arrivée de la requête | non justifiée |

## Limites

- La fraîcheur est calculée en secondes entières dans le code : l’âge réel
  accepté peut dépasser 30 s de moins d’une seconde. Le modèle, dense, borne
  la différence des instants et non de leurs troncatures.
- Le contrôle à 45 s inclut l’instant exact de l’échéance.
- Un seul pair ; aucune concurrence entre connexions au-delà de l’enchaînement
  de `relay.tck` ; aucune vivacité.
- `relay.tck` et le témoin de repos sont des atteignabilités de modèle, pas des
  traces observées.
- La correspondance Rust est une lecture ; aucun test n’a été exécuté.
