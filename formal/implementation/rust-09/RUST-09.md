---
task: RUST-09
batch: B44
repo_sha: ba211097
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 2e5d836a83e3c894145c2338956b8567b4633412}
  - {path: formal/properties/prop-enr/prop-enr.yaml, git_blob_or_sha256: d8a468c189a57f860fc9dcb308952fa04a149d50}
  - {path: crates/orion-core/src/enrollment.rs, git_blob_or_sha256: 5997467f4848095b836be01b2d9dad7d5cfa41e2}
  - {path: crates/aether/src/key_negotiation/enrollment.rs, git_blob_or_sha256: a5dab8c54132d052ce357a6c525e8fbff48a1262}
  - {path: crates/astra-operator/src/enrollment.rs, git_blob_or_sha256: e93ee54cf3038834f52f468cd8ba1b3fbd75b06c}
  - {path: crates/astra-operator/src/signing/enrollment.rs, git_blob_or_sha256: 0e986b960b82a3300dc7412433968ed207adbaf3}
  - {path: crates/aether/src/private_file.rs, git_blob_or_sha256: 86d282780917a002461f9640a994af45fcbbcf85}
  - {path: crates/aether/src/key_negotiation/enrollment/document.rs, git_blob_or_sha256: a66b5f066ffbde100c695908713a5047c710656a}
  - {path: crates/orion-core/src/config.rs, git_blob_or_sha256: 7afcec0e501ace072e5678b4f935205ca9c36fd8}
  - {path: crates/orion-engine/src/service/profiles.rs, git_blob_or_sha256: 70fa4554c1d9611e3f986c6cae75754d2de21448}
  - {path: apps/orion/src/views/ProfilesView.tsx, git_blob_or_sha256: e9bd97b1b93cff91b3296b42d6f23bb6dc676c6a}
  - {path: crates/orion-core/src/profile_import/json.rs, git_blob_or_sha256: 7edc0697ebe555215be423a60614ecaffa597a97}
  - {path: crates/aether/src/key_negotiation/enrollment/admission.rs, git_blob_or_sha256: c91c5c1cbdb6b53c124522e1d1558181264c4ef9}
  - {path: crates/aether/src/key_negotiation/enrollment/device_code.rs, git_blob_or_sha256: 4c607f9641db31036bb91695927582d0c7cf99a0}
  - {path: crates/aether/src/certificates/gateway.rs, git_blob_or_sha256: 70c22e2e75e7cd8ab672ef3b6b773c633bddcb47}
  - {path: crates/aether/src/key_negotiation/enrollment/tests.rs, git_blob_or_sha256: d02bf5a8af470b9cd7dec8401cf9d6a8f707d0aa}
  - {path: crates/orion-core/src/enrollment/tests.rs, git_blob_or_sha256: 692c0a770fd6c3c0393de831b5cfe520fa32a17d}
  - {path: crates/orion-core/src/profile_import/tests/json_document.rs, git_blob_or_sha256: 45c36a658d9b0b8ce61b8e0b12cefb0e9773223d}
  - {path: crates/astra-operator/tests/enrollment.rs, git_blob_or_sha256: 2cdbe80b39b2256f856ae6213437a9f4c4a6c05b}
  - {path: crates/astra-operator/src/enrollment/tests.rs, git_blob_or_sha256: 8ed43155262ed5c833256904048bfc902290a72e}
  - {path: formal/implementation/rust-09/replay.py, git_blob_or_sha256: ba02d655a73872ae59d98f352a562d2331e30eff}
  - {path: formal/implementation/rust-06/replay.py, git_blob_or_sha256: 269d2802523765362ad0697bc9363b89104c4463}
tool:
  name: cargo test
  version: "cargo 1.100.0"
command: python3 -B -I formal/implementation/rust-09/replay.py
bounds: tests unitaires et d'intégration nommés ; noms des champs des huit structures échangées ; hôte WSL2
verdict: ouverte
limits: le scellement DPAPI et le parcours Windows ne sont pas exercés ; le code d'appareil (§15.6) et le guichet (§15.5) ne sont pas audités au-delà de leurs structures ; le contrôle des fichiers échangés porte sur les noms de champs et sur les tests, pas sur toute sérialisation possible ; aucune épreuve de mutation
reviewer: une relecture indépendante de 72aeade7, sans point bloquant, verdict « ouverte » confirmé ; les retouches qui la suivent ne sont pas relues
artifacts: journaux non conservés ; la commande les régénère
---

# RUST-09 : enrôlement, import et amorçage

Auteur : producteur de B44 (Claude Sonnet 5.6).

Vérification des preuves de possession, du refus d'un secret X25519 nul, de la
signature sur la forme JCS à l'import et de l'absence de clé privée dans les
fichiers échangés. Le verdict est « ouverte » : un écart au réimport reste à
trancher et le parcours réel d'un poste n'est pas joué.

Aucune carte des registres ne désigne RUST-09 comme porteur. Le tableau liste
les douze cartes des obligations ENR-03, ENR-06 et ENR-07 que le registre des
tâches lui attribue.

## Lire le tableau

Les états sont ceux de la fiche RUST-06.

| Carte | Clause du contrat, en bref | Code | Contrôle | État |
| --- | --- | --- | --- | --- |
| `ENR-03-P01` | possession des clés WireGuard et ML-DSA prouvée ; CSR signée par la clé TLS | `enrollment.rs`, `astra-operator/enrollment.rs` | preuve, auto-signature et CSR refusées si fausses ; contrôle avant consommation | établie |
| `ENR-03-P02` | les certificats portent les clés de la demande vérifiée | `signing/enrollment.rs` | feuilles comparées à la demande | établie |
| `ENR-03-P03` | secret X25519 nul refusé par Orion et l'opérateur ; invitation vérifiée d'abord | `shared_secret`, `prepare_request` | point d'ordre faible, même fonction des deux côtés | établie : le refus n'a pas de test propre côté opérateur |
| `ENR-03-E01` | une demande honnête est acceptée | `consume` | consommation nominale | établie |
| `ENR-06-P01` | aucun champ importé hors signature | `document.rs` | JCS de l'objet sans la signature, champs inconnus et dupliqués refusés | établie |
| `ENR-06-P02` | profil connectable lié à une demande en attente et à ses trois clés | `match_document` | refus de chaque divergence avant scellement | établie |
| `ENR-06-P03` | un réimport ne change pas silencieusement l'identité de la gateway | `profiles.rs`, `config.rs` | faits de l'écart E1 | écart : E1 |
| `ENR-06-E01` | un document honnête est importé et une transition appliquée | `enrollment.rs` | document honnête mis en correspondance | partielle : la transition de rotation n'est pas jouée |
| `ENR-07-P01` | les clés privées du client ne sortent pas par les fichiers | structures échangées | absence des clés dans invitation, demande et profil | établie |
| `ENR-07-P02` | aucune clé privée de l'opérateur dans les fichiers | structures échangées | noms des champs des huit structures | établie (lecture) |
| `ENR-07-P03` | clé éphémère détruite à la consommation | `consume` | registre réécrit sans la clé | établie : les anciens blocs du disque ne sont pas effacés |
| `ENR-07-E01` | enrôlement complet sous observation | | étapes testées séparément | partielle : aucun parcours de bout en bout observé |

## Écarts

Aucun n'est corrigé ici.

- **E1. Réimport sans comparaison d'identité.** §15.3, point 4 : à l'import,
  Orion refuse tout changement silencieux de la clé WireGuard de la gateway ou
  tout certificat PQ non autorisé par une transition de rotation ; tout autre
  changement exige une confirmation hors bande et un nouveau profil.
  `match_document` ne compare le document qu'à la nouvelle invitation. À
  l'enregistrement, le profil de même nom est remplacé :
  `check_replacement_of` ne compare que le type de profil, et l'écran annonce
  seulement « Enregistrer remplacera le profil existant. ». La nouvelle
  invitation a bien demandé la confirmation hors bande de l'empreinte de la
  CA ; un changement de gateway entre l'ancien et le nouveau profil n'est
  pourtant ni signalé ni refusé.

  L'amendement de la V5 (lignes 150 à 154) dit que le point 4 est appliqué
  strictement : les valeurs du document doivent être celles de l'invitation
  confirmée. Le code fait exactement cela. L'écart porte sur le texte du point 4
  du §15.3 (« changement silencieux », « un nouveau profil »). Le propriétaire
  doit choisir : avertir ou refuser dans Orion, ou aligner le §15.3 sur
  l'amendement.

  Preuves : `orion-core/src/enrollment.rs`, ligne 415 (`match_document` ne
  compare qu'à la nouvelle invitation) ; `orion-core/src/config.rs`, ligne 688
  (`check_replacement_of` ne compare que le type) ;
  `orion-engine/src/service/profiles.rs`, lignes 537 à 547 (l'import en attente
  l'emporte, le type est contrôlé, puis le profil est enregistré) ;
  `ProfilesView.tsx`, lignes 563 et 1018 (l'écran dit seulement que le
  remplacement a lieu).

  Gravité limitée : une gateway changée exige encore une invitation signée sous
  une CA dont l'utilisateur a confirmé l'empreinte.

## Portée de la relecture

La relecture de 72aeade7 a porté sur E1, donc sur `ENR-06-P03`. Les onze autres
lignes du tableau n'ont pas été auditées.

## Hypothèses

- ML-DSA-87, X25519, SHA-256 et la bibliothèque JCS se comportent comme leurs
  spécifications ; aucune cryptanalyse n'est faite.
- La CA-PQ épinglée est celle que l'opérateur a confirmée hors bande.
- `write_private_atomic` rend l'écriture du registre durable sur le système de
  fichiers de l'opérateur.
- WSL2 ne vaut pas un poste Windows.

## Épreuve des contrôles

Aucune épreuve de mutation n'a été faite. `replay.py` échoue si une entrée
épinglée change, si le tableau ne liste pas toutes les cartes des trois
obligations, si une structure échangée reçoit un champ au nom de secret, si un
fait du code (écart compris) ne tient plus ou si un test nommé ne passe pas.

## Rejouer

```bash
python3 -B -I formal/implementation/rust-09/replay.py
```
