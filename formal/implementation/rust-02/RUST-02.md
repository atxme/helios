---
task: RUST-02
batch: B41
repo_sha: 0dffcb27
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: 4cdc8bf6c008f587a1baecf1525b8df7dcb24f0a}
  - {path: crates/aether/src/key_negotiation/mod.rs, git_blob_or_sha256: ab83e785165850895eb02f44e7bb8dbdb88e335a}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: d83486d9d8708c72798b4492fa8313a7bcc1c7c4}
  - {path: crates/aether/src/key_negotiation/tests.rs, git_blob_or_sha256: f230b118c6de06b7e9aa20475b6be1b477402406}
  - {path: crates/aether/src/key_negotiation/tests/rust01.rs, git_blob_or_sha256: 5305e045bccd69279e4f9b396724e6b32676ad2f}
  - {path: crates/aether/src/key_negotiation/kani_proofs.rs, git_blob_or_sha256: 9c52b45a1eacdd2d8239d1d71aae748f5fa7dbed}
  - {path: crates/aether/build.rs, git_blob_or_sha256: af884a741c49b1b919ebd79368c9a22f8a4f7eeb}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 15e7a86cf5ad390c684708d20013ad37c63510cf}
  - {path: crates/orion-core/src/key_negotiation.rs, git_blob_or_sha256: a86d4597f46863905c05157ffebb8960f2c379c4}
  - {path: formal/implementation/rust-01/replay.py, git_blob_or_sha256: 736725e847eca079e0b4a8635e09024d6ffc49bb}
  - {path: formal/implementation/rust-02/replay.py, git_blob_or_sha256: 33929eecbf38061f2d98c053b931d84c128bb0ef}
tool:
  name: kani
  version: "0.68.0 (CBMC 6.11.0), toolchain nightly-2026-08-21 ; tests cargo 1.100.0"
command: python3 -B formal/implementation/rust-02/replay.py
bounds: délais et durées sur tout u32, horodatages sur tout u64 ; clés WireGuard fixes ; unwind 70 ; hôte WSL2
verdict: ouverte
limits: Détail du verdict : établie sous hypothèses au niveau des fonctions ; les atteignabilités E01 à E03 sont partielles. règle de texte des clés supposée dans le harnais de réponse ; chemins Orion et gateway complets non rejoués ; aucune installation observée
reviewer: une relecture indépendante de 12d8efca ; les retouches qui la suivent ne sont pas relues
artifacts: journaux non conservés ; la commande les régénère
---

# RUST-02 : bornes et calculs

Auteur : producteur de B41 (Claude Sonnet 5.6). `A/` vaut
`crates/aether/src/key_negotiation/`, `H/` vaut
`crates/heliosd/src/key_negotiation/`, « K » un harnais de `A/kani_proofs.rs`.
Les lignes sont celles de `repo_sha`.

| Carte | Clause du contrat, en bref | Code | Contrôle | État |
| --- | --- | --- | --- | --- |
| `FIL-03-P01` | délai dans [1, 45], jamais borné (§7.2) | `A/messages.rs:646`, `A/mod.rs:126`, `:135` ; `crates/orion-core/src/key_negotiation.rs:883` | K `response_is_accepted_only_within_its_bounds`, `rust02_a_signed_response_with_a_forbidden_delay_…` (0, 1, 45, 46), `a_confirmation_timeout_outside_the_local_range_…` | établie ; qu'Orion emploie la valeur signée telle quelle (`:883`) est lu |
| `FIL-03-P02` | 86 400 en `ml_kem`, 0 en `static_psk` (§7.2) | `A/messages.rs:646` | K `response_is_accepted_…`, `an_announced_psk_lifetime_must_match_the_mode` | établie |
| `FIL-03-P03` | le mode demandé seul (§7.2) | `A/messages.rs:646` | K `response_is_accepted_…` (les deux modes de part et d'autre), `response_refuses_mode_downgrade_…` | établie |
| `FIL-03-P04` | la requête ne porte que les champs de son mode (§7.1) | `A/messages.rs:468` ; `H/protocol.rs:56` | `each_mode_rejects_material_from_another_mode`, `rust01_mode_material_…` | établie (`null` vaut absence, E3 de `RUST-01`) |
| `FIL-03-P05` | `kem_ciphertext` en `ml_kem` seul (§7.2) | `A/messages.rs:646` | K `response_is_accepted_…` (présence libre), `rust01_mode_material_…` | établie |
| `FIL-03-E01` | réponse nominale acceptée puis installée | `orion-core/src/key_negotiation.rs:837` | `rust02_a_signed_response_…` (délais 1 et 45) | partielle : acceptation seule, aucune installation |
| `FIL-03-E02` | délai interdit signé, refusé sans installation | `A/messages.rs:354`, `orion-core/src/key_negotiation.rs:837` | `rust02_a_signed_response_…` | partielle : le refus est testé ; l'absence d'installation se lit au `?` qui suit `verify` |
| `FIL-03-E03` | mode ou durée incompatibles refusés | `A/messages.rs:646` | K, `response_refuses_mode_downgrade_…`, `an_announced_psk_lifetime_…` | partielle : au niveau de la fonction |
| `FRA-04-P02` | fraîcheur totale et exacte sur `u64` (§13 rang 6) | `A/messages.rs:553`, `:468` (horodatage nul), `:275` | K `freshness_is_total_and_exact_over_u64` (2^128 couples), `a_request_outside_the_clock_window_…` | arithmétique établie par Kani ; la lecture de l'horloge et son passage au contrôle (`H/protocol.rs:85`, `:154`) sont établis par lecture seule |
| `FRA-04-P03` | hors fenêtre refusé avant toute cryptographie | `A/messages.rs:275` | `rust02_a_stale_request_is_refused_before_any_cryptography` | établie pour `verify_against` |
| `FRA-04-E01` | dans la fenêtre accepté, hors fenêtre refusé | `A/messages.rs:553` | `a_request_outside_the_clock_window_…`, `rust02_a_stale_request_…` | partielle : deux appels de fonction, pas deux connexions |
| `FRA-04-E03` | requête retardée refusée à l'étage `freshness` | `A/messages.rs:275` | `rust02_a_stale_request_…` | partielle : le journal de la gateway ne distingue pas cet étage de la signature et du certificat (`H/protocol.rs:154`) |

Hors cartes : les seuils de renouvellement sont figés par
`renewal_thresholds_sit_at_eighty_percent_of_each_bound`, lancé avec les tests
d'`aether` mais hors du rejeu.

## Observation

La gateway appelle `assert_addressed_to` (`H/protocol.rs:66`, rang 4 du §13)
avant de comparer la clé de la requête à celle du pair admis (`:113`, rang 3).
Les deux refus répondent `rejected` ; aucune différence observable n'est
alléguée. Confiance basse sur l'intérêt du constat.

## Épreuve des contrôles

Mutations appliquées au code de production puis retirées ; chacune a fait
échouer le contrôle visé.

| Mutation | Contrôle qui échoue |
| --- | --- |
| délai ramené dans [1, 45] avant le test | `rust02_a_signed_response_with_a_forbidden_delay_is_refused` |
| fraîcheur contrôlée après la confiance du certificat | `rust02_a_stale_request_is_refused_before_any_cryptography` |
| `drift >= 30` au lieu de `> 30` | K `freshness_is_total_and_exact_over_u64` |
| refus du changement de mode retiré | K `response_is_accepted_only_within_its_bounds` |

## Rejouer

`python3 -B formal/implementation/rust-02/replay.py` applique les mêmes refus
que celui de `RUST-01`.
