---
task: TAM-02
batch: B20
repo_sha: ec219d1c
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: d1e06b776b8724b1ff589d250bd7c4e33c54e112}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 0c87eb35264ed230a14c348466da4531b4241ceb}
  - {path: formal/models/tamarin/tam-02/admission.spthy, git_blob_or_sha256: 9ff5a3a1096ed7af8e7b5f8c9ac2491642c3adf4}
  - {path: formal/models/tamarin/tam-02/check_admission.py, git_blob_or_sha256: 8359b41ab8296b78863ba03633ccf3466f98856a}
  - {path: formal/models/tamarin/replay_strict.py, git_blob_or_sha256: 781fbb97fc59bcc723e565997f501f96bd304896}
  - {path: formal/models/tamarin/tam-02/orion.spthy, git_blob_or_sha256: 71932843fff594399207a6d688d8fec900500d36}
  - {path: formal/models/tamarin/tam-02/check_orion.py, git_blob_or_sha256: 47cbc0aa94c348915da4c2b0db1c86939f918662}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-02/check_admission.py && python3 -B formal/models/tamarin/tam-02/check_orion.py
bounds: admission 150 s par variante (+RTS -M2G), Orion 200 s (+RTS -M4G), sans borne de sessions ; hôte WSL2
verdict: établie sous hypothèses  # pour les seuls lemmes contredits par une mutation
limits: Abstraction d’admission et d’identité seulement ; voir les sections. Aucune correspondance Rust.
reviewer: relecteur distinct, deux passes sur l’admission, une sur le côté Orion ; corrections non relues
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

## Côté Orion : `orion.spthy`

Second modèle de la même tâche : ce qu'Orion exige avant de prendre son
interlocuteur pour la gateway du profil. `python3 -B
formal/models/tamarin/tam-02/check_orion.py` rejoue ses 14 variantes. La feuille
TLS de la gateway est auto-signée (§3.3) : l'adversaire en fabrique une à tout
nom.

| Lemme | Ce qu'il dit | Écart avec la fiche | Contredit par |
| --- | --- | --- | --- |
| `ide_01_p07_profile_name` | le nom de la feuille acceptée est celui du profil | deux profils de même nom absents ; la mutation de la fiche seule ne le contredit pas | `NO_NAME` avec `NO_PIN` ou `NO_ROOT` |
| `ide_01_p08_root_of_the_read_state` | avec état de confiance, la feuille est une racine lue dans la tentative | une seule racine, pas de paire suivante | `NO_ROOT`, `PIN_WITH_STATE`, `NO_READ` |
| `ide_01_p09_not_revoked` | cette lecture ne la révoque pas et précède toute révocation | ce qu'une lecture voit est supposé ; pas d'état illisible | `NO_REVOCATION`, `STALE_STATE`, `NO_ROOT`, `PIN_WITH_STATE`, `NO_READ` |
| `ide_01_p10_enrolment_pin` | sans état, seule la feuille d'enrôlement | aucun | `NO_PIN` |
| `ide_01_p12_gateway_leaf` | aucune clé TLS de la gateway divulguée : la feuille est la sienne | aucun au-delà des abstractions | `NO_ROOT`, `NO_PIN`, `NO_NAME` avec l'un d'eux |
| `ide_01_p12_possession` | et le détenteur de sa clé a répondu à cette tentative | possession réduite à une signature du nonce | `NO_POSSESSION` |
| `ide_03_p10_pq_leaf_of_the_read_state` | le certificat PQ accepté est celui de l'état lu dans la tentative | certificat accepté, pas réponse vérifiée (`TAM-03`) | `NO_PQ_AUTHORISED`, `NO_READ` |
| `ide_04_p04_pq_leaf_issued` | le certificat PQ accepté a été émis par CA-PQ | CA unique ; la mutation de la fiche seule ne le contredit pas ; l'exception du §3.4 (feuille auto-signée épinglée sans ancre) est absente | `NO_PQ_CHAIN` avec `NO_PQ_AUTHORISED` |

Le nom seul et la chaîne PQ seule sont redondants ici : l'épinglage, les racines
ou l'empreinte autorisée tiennent le même fait. `ide_01_p07_profile_name` et
`ide_04_p04_pq_leaf_issued` sont à relire par `REV-TAM` pour cette raison.

Cinq traces : avec et sans état, après rotation, avec une clé TLS de gateway
divulguée, et une révocation entre la lecture et l'authentification (course que
les fiches admettent).

Abstractions propres à ce modèle :

- De TLS, seule la signature du nonce par la clé de la feuille.
- Le certificat PQ ne porte que la clé : ni nom, ni clé WireGuard, ni rôle, ni
  validité (§3.4). La moitié gateway de `IDE-04-P05` reste non couverte.
- Un état porte une racine et un certificat PQ, avec au plus une rotation. Pas
  de révocation du certificat PQ.
- Sans état, le profil épingle aussi le certificat PQ.
- La fraîcheur d'une lecture est supposée (`reading_is_current`).
- CA-PQ jamais divulguée, sans rotation (la « CA en vigueur » de `IDE-04-P04`
  n'est pas couverte).
- Un nom de serveur par profil.

## Fiches portées et non modélisées

`IDE-01-P11` (usurpation jusqu'au commit : négociation, `TAM-03`) et `IDE-04-P10`
(contrôles du certificat sur l'instantané et l'horloge du commit : seule la
lecture est modélisée, `ide_03_p05`). HYP-20 (preuve de possession à
l'enrôlement) n'est pas modélisée.
