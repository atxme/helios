---
task: TAM-02
batch: B20
repo_sha: 6ca04c6187e96eeac0aba886361f2915922fa8a0
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: dec0681ad59e4d22bbed5e60218f5ce0701fd872}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 04191da0e2084ba1501c38dab6f1e264c3986cac}
  - {path: formal/models/tamarin/tam-02/admission.spthy, git_blob_or_sha256: f828b0225e707dfbeaa4405f8db690626d8b4037}
  - {path: formal/models/tamarin/tam-02/check_admission.py, git_blob_or_sha256: f9d4b43dc69fac486c103ae7df6d7382388fc57a}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-02/check_admission.py
bounds: 90 s par variante, +RTS -N2 -M2G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses
limits: Abstraction d’admission et d’identité seulement ; voir les sections Abstractions et Limites. Aucune correspondance Rust.
reviewer: à désigner
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-02 : admission et identité

Auteur : session hôte (Claude Sonnet 5.6).

## Ce qui est vérifié

Douze lemmes et trois traces d'atteignabilité. Un lemme porte le nom de la fiche
de `PROP-IDE` dont il est la projection ; la projection est plus faible que la
fiche (abstractions ci-dessous). Il ne clôt pas la fiche.

| Lemme | Projection de la fiche |
| --- | --- |
| `ide_01_p05_trust_read` | un canal ouvert porte l'empreinte d'un pair admis |
| `ide_01_p06_revoked_no_channel` | aucun canal après la révocation |
| `ide_01_p13_tls_key_needed` | sans divulgation de la clé TLS, le canal vient du client |
| `ide_02_p01_resolve_first` | résolution avant challenge |
| `ide_02_p07_resolve_owner` | la résolution désigne le propriétaire de l'empreinte |
| `ide_02_p08_wg_of_peer` | la clé WireGuard acceptée est celle du pair |
| `ide_02_p09_commit_owner` | un commit suit une empreinte TLS de ce pair |
| `ide_03_p01_same_admission` | TLS et PQ d'une même admission |
| `ide_03_p05_commit_trust` | aucun commit après la révocation |
| `ide_03_p11_targeted_leaf` | Orion n'accepte que la feuille visée |
| `ide_04_p05_cert_wg` | le certificat accepté porte la clé WireGuard d'un pair admis |
| `ide_04_p11_pq_admitted` | l'empreinte PQ acceptée est admise |

## Mutations

| Mutation | Lemmes contredits |
| --- | --- |
| `NO_REVOKE_AT_OPEN` | `ide_01_p06` |
| `NO_RECHECK` | `ide_03_p05` |
| `NO_TARGET` | `ide_03_p11` |
| `RESOLVE_BY_WG` | `ide_02_p07` |
| `ANY_PQ` | `ide_03_p01`, `ide_04_p11` |
| `NO_WG_CHECK` seule | aucun |
| `SPLIT_SETS` seule | aucun |
| `NO_WG_CHECK` et `ANY_PQ` | `ide_02_p08`, `ide_03_p01`, `ide_04_p05`, `ide_04_p11` |
| `NO_WG_CHECK` et `SPLIT_SETS` | `ide_02_p08`, `ide_03_p01`, `ide_04_p05` |

### Contrôles redondants

`PROP-IDE` attend qu'`IDE-02-P08` tombe quand la comparaison de la clé WireGuard
déclarée est retirée. Ici elle ne tombe pas : l'empreinte admise est celle du
certificat, et ce certificat fixe déjà la clé WireGuard. De même, des ensembles
TLS et PQ indépendants ne suffisent pas tant que la clé WireGuard est comparée.
Les deux contrôles se couvrent ; le modèle ne permet pas de dire lequel est de
trop. La mutation de la fiche est à relire par `REV-TAM` : elle suppose une
admission qui ne fixe pas le certificat.

## Abstractions

- Canal : authentifié et privé pour qui détient la clé TLS du client (HYP-01).
  Il remplace `channel.inc` de TAM-00, qui ne donne pas l'empreinte cliente à la
  gateway après l'ouverture. Ni TLS, ni nom de serveur, ni épinglage gateway.
- Signatures parfaites (HYP-02) ; une seule CA-PQ, jamais divulguée.
- Une admission par pair, sans renouvellement d'identité ; révocation
  définitive.
- La confiance est lue à l'ouverture et au commit : deux restrictions sur la
  révocation.
- Ni ML-KEM, ni dérivation, ni slot, ni horloge : TAM-03 et les blocs `TLA`.

## Limites

- Fiches IDE portées par TAM-02 et non modélisées ici : `IDE-01-P07` à `P12`
  (nom, état de confiance et épinglage d'Orion, usurpation de gateway),
  `IDE-03-P10`, `IDE-04-P04` et `P10`.
- Aucun profil adverse complet : divulgation des clés TLS et PQ d'un client et
  certificat réémis seulement ; pas de divulgation de la gateway ni de la CA.
- HYP-20 : la preuve de possession à l'enrôlement n'est pas modélisée.
