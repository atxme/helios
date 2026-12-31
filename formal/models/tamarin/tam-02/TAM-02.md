---
task: TAM-02
batch: B20
repo_sha: ec219d1c
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 263ab1218b8a011016538ccfeb1614181f6c168a}
  - {path: formal/models/tamarin/tam-02/admission.spthy, git_blob_or_sha256: 9ff5a3a1096ed7af8e7b5f8c9ac2491642c3adf4}
  - {path: formal/models/tamarin/tam-02/check_admission.py, git_blob_or_sha256: 8359b41ab8296b78863ba03633ccf3466f98856a}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-02/check_admission.py
bounds: 150 s par variante, vérification de dérivation 80 s, +RTS -N2 -M2G -RTS, sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses  # pour les seuls lemmes contredits par une mutation
limits: Abstraction d’admission et d’identité seulement ; voir les sections. Aucune correspondance Rust.
reviewer: relecteur distinct, deux passes
artifacts: journaux non conservés ; la commande les régénère
---

# TAM-02 : admission et identité

Auteur : session hôte (Claude Sonnet 5.6).

## Ce qui est vérifié

Un lemme porte le nom de la fiche de `PROP-IDE` dont il est la projection. La
projection est partielle : elle ne clôt aucune fiche.

| Lemme | Ce qu'il dit | Écart avec la fiche | Contredit par |
| --- | --- | --- | --- |
| `ide_01_p06_read_at_open` | une lecture de confiance de la connexion précède le canal et ne porte pas la révocation | ce qu'une lecture voit est supposé (restriction `reading_is_current`) ; le lemme porte sur la place de la lecture | `STALE_OPEN` |
| `ide_02_p07_resolve_owner` | la résolution désigne le seul propriétaire de l'empreinte | aucun | `RESOLVE_BY_WG` |
| `ide_02_p08_wg_of_peer` | la clé WireGuard acceptée est celle d'un pair admis sous cette identité | la résolution n'est pas répétée dans l'énoncé | `NO_WG_CHECK` avec `ANY_PQ`, `SPLIT_SETS` ou `NO_CERT_WG` |
| `ide_02_p09_commit_owner` | un commit suit une empreinte TLS de ce pair | sans la requête intermédiaire | `RESOLVE_BY_WG` avec `NO_PEER_RECHECK` |
| `ide_03_p01_same_admission` | TLS et PQ d'une même admission | sans génération cliente : une admission par pair | `ANY_PQ`, `RESOLVE_BY_WG` avec `NO_PEER_RECHECK`, `NO_WG_CHECK` avec `SPLIT_SETS` |
| `ide_03_p05_read_before_commit` | une lecture de confiance sépare l'acceptation du commit | même réserve que `ide_01_p06` ; l'horloge n'y est pas | `NO_RECHECK` |
| `ide_03_p11_targeted_leaf` | Orion n'accepte que la feuille visée | aucune feuille frauduleuse : CA-PQ honnête | `NO_TARGET` avec `NO_GW_TARGET` |
| `ide_04_p05_certificate_key` | la clé du certificat est celle de la requête, et son empreinte est admise | moitié cliente seulement | `ANY_PQ`, `NO_CERT_WG` avec `NO_WG_CHECK`, `NO_WG_CHECK` avec `SPLIT_SETS` |
| `ide_04_p11_pq_admitted` | l'empreinte PQ acceptée est admise pour ce pair | sans rotation | `ANY_PQ`, `NO_WG_CHECK` avec `SPLIT_SETS` |

Cinq traces d'atteignabilité, dont une requête acceptée sur une connexion
ouverte par l'adversaire et un commit après une révocation survenue entre la
dernière lecture et la signature : la course que les fiches admettent.

### Tenus par construction

`ide_01_p05_trust_read`, `ide_01_p13_tls_key_needed` et
`ide_02_p01_resolve_first` sont vrais par la forme des règles : aucune mutation
ne les atteint. Ils décrivent l'abstraction du canal et ne sont **pas** des
résultats. La mutation de `IDE-01-P05` (vérificateur périmé après rotation de la
CA) ne s'exprime pas dans ce modèle.

## Contrôles redondants

Retirés seuls, `NO_TARGET`, `NO_GW_TARGET`, `NO_PEER_RECHECK`, `NO_WG_CHECK`, `NO_CERT_WG` et
`SPLIT_SETS` ne contredisent rien : un autre contrôle tient le même fait. Cela
dépend du modèle, où `Admit` prend la clé WireGuard et le certificat d'un même
enrôlement et où l'empreinte admise est celle du certificat. Les mutations des
fiches qui visent l'un de ces contrôles seul sont à relire par `REV-TAM`.

## Abstractions et adversaire

- Canal : authentifié et privé pour qui détient la clé TLS du client (HYP-01).
  Ni TLS, ni nom de serveur, ni épinglage de la gateway.
- La réponse n'est pas protégée par le canal : l'adversaire peut en présenter
  une à Orion ; seules la signature et la feuille comptent.
- Signatures parfaites (HYP-02) ; une CA-PQ, jamais divulguée ; aucune clé de
  gateway divulguée.
- L'adversaire obtient : la clé TLS ou PQ d'un client, les identités enrôlées
  non admises, un certificat réémis pour la clé WireGuard d'un pair. Une
  identité non admise n'ouvre aucun canal : seuls son certificat et sa clé PQ
  lui servent. Aucune clé privée WireGuard n'est divulguée ni employée.
- Une admission par pair, sans renouvellement ; révocation définitive.
- Plus permissif que le contrat : l'admission n'est pas relue à l'acceptation de
  la requête (§13 étape 4), seulement à l'ouverture et au commit.
- Ni ML-KEM, ni dérivation, ni slot, ni horloge : TAM-03 et les blocs `TLA`.

## Fiches portées et non modélisées

`IDE-01-P07` à `P12` (nom, état de confiance et épinglage d'Orion, usurpation de
gateway), `IDE-03-P10`, `IDE-04-P04` et `P10`. HYP-20 (preuve de possession à
l'enrôlement) n'est pas modélisée.
