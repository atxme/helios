---
task: TIM-02
batch: B36
repo_sha: 3868e594
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 2e5d836a83e3c894145c2338956b8567b4633412}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 0c87eb35264ed230a14c348466da4531b4241ceb}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: 8c363a7ddb661dba57bbb6935e58f8a99b35e845}
  - {path: crates/aether-key-negotiation/src/client.rs, git_blob_or_sha256: 014a93a5ca2491c50809b3633ff5b6cfe08a7deb}
  - {path: crates/aether-key-negotiation/src/endpoint.rs, git_blob_or_sha256: 53959970d977a5bf6aa647201b3a9ceec69b14fd}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: d83486d9d8708c72798b4492fa8313a7bcc1c7c4}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/orion-core/src/backend/negotiation.rs, git_blob_or_sha256: 41b16a101c7fbc578d9d69c6a8896a3ad94cce8a}
  - {path: formal/models/timed/tim-02/confirm.tck, git_blob_or_sha256: b390769d34c771faa3f677d3eb6b6082afaf887d}
  - {path: formal/models/timed/tim-02/check_tim02.py, git_blob_or_sha256: 833717222e6ab35a9d6978654cec007f86595003}
  - {path: formal/models/timed/replay_timed.py, git_blob_or_sha256: 393a1ede91c10c4d63eb0f6104f4c87f70f0d77e}
tool:
  name: tchecker
  version: "TChecker 0.8 (tck-reach sha256 43cc6f58…c464)"
command: python3 -B formal/models/timed/tim-02/check_tim02.py
bounds: une transaction, une gateway, un Orion ; temps dense en secondes ; délai signé dans {0, 1, 30, 45, 46} ; délais réseau libres, perte comprise ; 2 Gio et 120 s par exécution
verdict: établie sous hypothèses
limits: une phrase du §4.5 est contredite dans le modèle ; idle QUIC et suspension non modélisés ; voir « Limites »
reviewer: aucune relecture à ce stade
artifacts: journaux non conservés ; la commande les régénère
---

# TIM-02 : délai de confirmation

Auteur : producteur de B36 (Claude Sonnet 5.6). Représentation choisie par
[TIM-00](../tim-00/TIM-00.md).

## Bornes et origines

| Borne | Origine | Valeur | Code |
| --- | --- | --- | --- |
| lecture de la confirmation (gateway) | envoi de la réponse | 45 s, réduite à ce qui reste des 90 s | `server.rs:676` |
| preuve de handshake (gateway) | pose du candidat (`posed_at`) | 45 s, avec une dernière lecture | `protocol.rs:636` |
| délai signé accepté (Orion) | vérification de la réponse | `[1, 45]` s, refus hors borne | `messages.rs:680` |
| attente du handshake (Orion) | sa propre pose | le délai signé | `negotiation.rs:873`, `:932` |
| attente du commit (Orion) | envoi de la confirmation | 5 s | `endpoint.rs:149`, `client.rs:60` |

Ordre : Orion vérifie la réponse, pose, observe le handshake, confirme ; la
gateway prouve le handshake puis signe le commit.

## Verdicts

Les noms `ORDER-*` et `BOUND-*` sont propres à ce lot ; ils ne sont pas des
fiches de `PROP-IDE`.

| Propriété | Mutation qui la contredit | Verdict |
| --- | --- | --- |
| `FIL-03-P01` : réponse acceptée seulement avec un délai dans `[1, 45]`, repris tel quel | `clamp_to_45` | établie sous hypothèses |
| `FIL-03-P06` : aucune pose avant la vérification | `install_before_check` | établie sous hypothèses |
| `ORDER-confirmation-after-handshake` | `blind_confirm` | établie sous hypothèses |
| `ORDER-commit-after-confirmation-and-proof` | `no_proof`, `no_confirmation` | établie sous hypothèses |
| `BOUND-commit-45s-after-response` | `no_confirmation_timeout` | établie sous hypothèses |
| `BOUND-commit-90s-of-connection` | `no_lifetime` | établie sous hypothèses |
| `TEXT-4.5-no-late-proof-commit` | sans objet | contredite dans le modèle |

`FIL-03-E01` et `FIL-03-E02` sont atteintes.

## Écarts et observations

- **Écart de classement `contrat` (§4.5 contre §11.2, §11.3 et §13).** Le §4.5
  dit qu’Orion ferme s’il n’a pas reçu le commit cinq secondes après sa
  confirmation et qu’« une preuve plus tardive ne trouve donc plus de candidat à
  valider ». Les §11.2, §11.3 et §13, que le code suit, bornent la preuve par le
  délai de confirmation et par la fermeture observée par la gateway, non par
  l’attente d’Orion. Dans le modèle, la fermeture est un message qui peut tarder
  ou se perdre : la gateway lit jusqu’à 45 s après la pose et committe sur un
  handshake enregistré après l’abandon d’Orion. La conclusion ne vaut que sous
  ce retard. La divergence de verdict est celle que le §11.5 tolère. Noté, non
  corrigé ; `DEC-18` demande une fiche de correction, non ouverte par ce lot.
- **Commit au-delà de 45 s après la pose** (`commit-later-than-45s-after-pose`,
  atteint). La lecture de la confirmation compte depuis l’envoi de la réponse,
  postérieur à la pose, et une dernière lecture suit toujours la confirmation.
  Le §4.5 ne nomme pas l’origine des 45 s (question Q-11, ouverte).
- **La gateway expire avant Orion** (`gateway-expires-while-orion-still-waits`,
  atteint). Orion compte depuis sa pose, plus tardive. La gateway restaure et
  refuse : échec fermé.
- **`IMP-23` ouverte.** Elle porte sur l’idle timeout QUIC de 50 s entre la
  réception de la réponse par Orion et l’envoi de sa confirmation. Le modèle
  exclut cet idle ; `AUD-GATE` la donne vérifiable par TIM-02.

## Hypothèses

Le résultat temporel se déclare sous le contrat `IFC-06`, restreint : source de
temps écoulé monotone (`IFC-06.c1`), aucun saut d’horloge murale. Le contrat
permissif (`IFC-06.c2`) n’est pas instruit ici. Les états sont ceux de
`SPEC-HYPOTHESES` ; `H-*` désigne une hypothèse propre au modèle, absente du
catalogue.

| ID | Hypothèse | État |
| --- | --- | --- |
| `HYP-15` | horloges dans les bornes du modèle : les échéances d’`Instant` et de `tokio` sont atteintes à temps, sans suspension de l’hôte (TIM-07) | mesure sur cible requise |
| `HYP-18` | la référence de handshake est connue et postérieure à la pose des deux côtés ; une lecture voit le handshake dès qu’il est enregistré | mesure sur cible requise |
| `HYP-02` | les signatures de la confirmation et du commit ne sont pas forgées | non justifiée |
| `H-SCHED` | la tâche est ordonnancée à l’échéance, sans retard (`IFC-06.c4` ne le garantit pas) | non justifiée |
| `H-PROOF-SIGN` | aucun temps ne s’écoule entre la lecture de la preuve et la signature du commit ; la vérification des signatures n’a pas de durée | non justifiée |
| `H-GW-AFTER` | la gateway enregistre le handshake après Orion, à un instant libre | non justifiée |

`H-PROOF-SIGN` porte `BOUND-commit-45s-after-response` et
`BOUND-commit-90s-of-connection` : dans le modèle, le commit est l’instant de la
preuve. Le code attend entre les deux le verrou de `network.toml`, par un appel
bloquant sans délai (`heliosd`, `key_negotiation/transaction.rs:1715-1735`), et
le §11.2 place une synchronisation disque avant la signature. Sans cette
hypothèse, les deux bornes ne valent que pour la lecture de la preuve.

## Limites

- Une transaction ; ni rejeu, ni révocation, ni concurrence.
- Les attentes d’ouverture (10 s), de challenge (5 s), de préparation (15 s),
  l’attente de remise du commit (5 s) et l’idle QUIC (50 s) ne sont pas
  modélisés ; leur effet sur la confirmation reste ouvert.
- La durée de vie de 90 s est celle de la connexion côté gateway ; son origine
  est l’instant initial du modèle.
- `FIL-03-P01` et `P06` sont vérifiées sur l’abstraction des gardes d’Orion ;
  la correspondance Rust est une lecture, aucun test n’a été exécuté.
- `FIL-03-P02` à `P05` ne relèvent pas de ce lot (TLA-04, RUST-02).
