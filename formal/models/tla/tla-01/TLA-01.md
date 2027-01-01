---
task: TLA-01
batch: B29
repo_sha: 0dffcb27
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-etat/prop-etat.yaml, git_blob_or_sha256: 78f8712c695302769e6be573c40838f91eac578a}
  - {path: formal/specification/reference/spec-state/state.yaml, git_blob_or_sha256: 0227e8204060286d1f4e12cda267ee7be2467a8e}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/heliosd/src/key_negotiation/transaction.rs, git_blob_or_sha256: eb4cdd7689395b48445a0c505cae32d41b9137a3}
  - {path: formal/models/tla/tla-01/Slot.tla, git_blob_or_sha256: 03d43ed054f4e93f8f75d659f024fc0509d5bba6}
  - {path: formal/models/tla/tla-01/check_slot.py, git_blob_or_sha256: bf746af72f0a31348bebe848ba3f0450ffe47e89}
  - {path: formal/models/tla/replay_tla.py, git_blob_or_sha256: 952be066a5f3dd688ce6bc3c46deb5ab9f2ebac8}
tool:
  name: tlc
  version: "TLC2 2.19 (rev 5a47802) ; tla2tools.jar sha256 936a2620…0e88"
command: python3 -B formal/models/tla/tla-01/check_slot.py
bounds: 3 transactions, générations 0 à 5, 1 redémarrage, 1 pair ; 4 fils TLC ; 1200 s par variante ; hôte WSL2
verdict: établie sous hypothèses
limits: un pair ; chaque section sous le verrou est atomique, écriture backend comprise ; aucune vivacité ; voir « Abstractions et limites »
reviewer: à désigner (relecteur distinct de B29) ; non relu
artifacts: journaux non conservés ; la commande les régénère
---

# TLA-01 : réservation et propriété des slots

Auteur : producteur de B29 (Claude Sonnet 5.6).

[`Slot.tla`](Slot.tla) porte un pair et trois transactions concurrentes. Une
action est une section sous le verrou des transactions : réservation
(`prepare`), pose (`install_candidate`), contrôle puis signature (`confirm`),
restauration (`abandon`), `release`, récupération, règlement d'admission,
redémarrage. La connexion peut finir à tout instant avant le commit ; le garde
de rollback agit alors plus tard. Un garde qui se déclenche après un commit est
admis : c'est une sur-approximation.

Les propriétés sont calculées sur des variables fantômes écrites par les seuls
événements (dernière réservation sans fin, génération annoncée, dernière
mutation), jamais par les variables de garde, comme le demande la limite de
`PROP-ETAT`.

## Ce qui est vérifié

Variante fidèle : `TypeOK` et les quatre invariants tiennent sur 1 484 389
états distincts.

| Fiche | Invariant | Contredit par | Retire |
| --- | --- | --- | --- |
| `ETAT-01-P01` | `ETAT_01_P01` | `split_reserve` | l'atomicité du test du slot et de la réservation |
| `ETAT-01-P02` | `ETAT_01_P02` | `install_no_gen_no_owner` | génération et propriétaire à la pose |
| | | `sign_no_gen_no_active` | génération et enregistrement actif à la signature |
| | | `restore_no_gen_no_owner`, `restore_no_owner` | génération et propriétaire, ou propriétaire seul, à la restauration |
| `ETAT-01-P03` | `ETAT_01_P03` | `no_inc_commit` | l'incrément au commit |
| `ETAT-01-P04` | `ETAT_01_P04` | `late_exhaustion` | le refus à la réservation qui atteint le maximum et le contrôle avant signature |

`ETAT_01_P03` ne compte pas comme un résultat indépendant pour la croissance
ordinaire : chaque action écrit `gen + 1`. La variante fidèle vérifie seulement
qu'aucun enchaînement avec révocation, réadmission, restauration ou redémarrage
ne reprend une valeur.

**Non-vacuité.** TLC atteint `ETAT-01-E01`, `E02`, `E03`, une seconde
réservation, un renouvellement, une révocation, une réadmission (puis un
commit), un redémarrage, un refus de réservation, des refus de pose, de
signature et de restauration par un non-propriétaire, et une restauration
refusée par le backend.

## Gardes redondantes

Retirer une seule des gardes suivantes ne contredit pas `ETAT_01_P02`, vérifié
par les variantes `redundant_*` : la génération ou le propriétaire à la pose ;
la génération ou l'enregistrement actif à la signature ; la génération à la
restauration.

Deux points diffèrent de la mutation de la fiche (`MUT-07`, voir
[B29](../../../governance/checkpoints/B29.md)) :

- à la signature, une troisième garde agit : la révocation retire
  l'enregistrement actif (`state.active`), que `confirm` exige
  (`protocol.rs:809`). Retirer propriétaire et génération n'y suffit pas ;
- à la restauration, le propriétaire n'est pas redondant : un `prepare` détruit
  avant son retour ne connaît pas la génération (`reserved_generation = None`),
  et seule la comparaison de la transaction protège le slot.

## Abstractions et limites

- La pose et la restauration sont atomiques avec leur acquittement ; l'effet et
  le retour séparés relèvent de TLA-03, le rollback et ses pannes de TLA-05.
  L'annulation d'un `prepare` pendant l'attente de l'acquittement n'est pas
  modélisée.
- Les deux premières sections de `confirm` sont une seule action. Preuve de
  handshake, plancher, confiance et signatures ne sont pas modélisés : ils
  peuvent échouer (la connexion finit) ou réussir.
- `admission_epoch` n'est pas modélisé ; son refus d'une pose périmée est une
  pose qui échoue.
- Le cache anti-rejeu n'évince rien (4096 identifiants dans le code).
- Retrait et réadmission sont libres, bornés par le compteur. Le cache PSK
  statique et le PSK lui-même n'existent pas.
- `GenerationCounterExhausted` n'est émis qu'au refus de réservation.
- `ETAT-01-P03` ne contraint pas l'incrément de réadmission, qui n'a pas
  d'événement (limite de `PROP-ETAT`).
- Bornes : un seul pair, trois transactions, compteur à 5, un redémarrage.
  Rien n'est établi au-delà. La détection d'interblocage est désactivée.
  Aucune hypothèse d'équité : seules des propriétés de sûreté et
  d'atteignabilité sont évaluées.
- Fiches non couvertes : `ETAT-02` à `ETAT-09` ; `ETAT-01-P02` pour la
  révocation et la réadmission reste aussi portée par TLA-08. `release`,
  échéance et récupération n'ont pas de propriétaire transactionnel dans
  `ETAT-01-P02`.
- La correspondance Rust est une lecture ; aucun test n'a été exécuté.
