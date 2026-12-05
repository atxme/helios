---
task: AUD-09
batch: B10
repo_sha: 2ae1f28a   # tête de campagne à l'ouverture de B10 ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - {path: formal/specification/audit/aud-03/AUD-03.md, git_blob_or_sha256: d5ad4a290bc19fb7d9698d85a8b9f5a92e7b6f05}   # lu en entier
  - {path: formal/specification/audit/aud-03/coverage.yaml, git_blob_or_sha256: 9aab4769691ed24a6a741287a25324453431cc41}   # lu par script
  - {path: formal/specification/audit/aud-04/conflicts.yaml, git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031}   # lu par script ; 20 entrées non apparentes lues une à une
  - {path: formal/specification/audit/aud-05/ambiguities.yaml, git_blob_or_sha256: 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c}   # lu par script ; 5 bloquantes et 16 entrées de Q-13 lues une à une
  - {path: formal/specification/audit/aud-06/implicit.yaml, git_blob_or_sha256: 704ce0077821fe532441c4fab07bf5e19853b3b1}   # lu par script ; 33 entrées lues par titre, statut et proposition
  - {path: formal/specification/audit/aud-07/AUD-07.md, git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d}   # lu en entier
  - {path: formal/specification/audit/aud-08/AUD-08-gateway.md, git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2}   # §9 lu en entier
  - {path: formal/specification/audit/aud-08/AUD-08-orion.md, git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871}   # §10 lu en entier
  - {path: formal/governance/gov-review/ARBITRAGE-B01.md, git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01}   # lu en entier
  - {path: formal/governance/checkpoints/B09.md, git_blob_or_sha256: n/a}   # point de reprise, lu en entier
tool:
  name: python3 + PyYAML
  version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-09/build_balance.py --check
bounds: n/a (bilan par lecture et par décompte des registres ; aucun outil de preuve, aucun build)
verdict: ouverte
limits: >-
  Bilan de second rang : il s'appuie sur les registres acceptés et sur leurs revues, sans rouvrir le contrat,
  le catalogue, ROTATION-CERTIFICATS.md, l'ADR-005 ni le Rust. AUD-04.md, AUD-05.md, AUD-06.md et les deux
  cartes du code n'ont pas été relus en entier : leurs registres ont été lus par script et les entrées citées
  ici une à une. Les revues B05 à B09 sont reprises d'après les statuts de revue des livrables et le point de
  reprise B09, pas relues. Aucune obligation n'est instruite.
reviewer: relecteur Sonnet indépendant de B10 (REVIEW-B10.md)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-09 / B10 : bilan de couverture de l'audit normatif

**Statut de revue.** Accepté avec réserves par le relecteur indépendant
([REVIEW-B10.md](../aud-gate/REVIEW-B10.md)), après une première passe « accepté sous
corrections » (4 P1, 8 P2, 8 P3) et une seconde sur le texte corrigé : aucun
P0 ni P1 ouvert. Réserves ouvertes : la lecture L1 d'`AMB-89` reste une
proposition jusqu'à l'approbation du relecteur de `SPEC-HYPOTHESES` ; trois
décisions `variantes` ne citent qu'une option ; la suppression d'un groupe
d'écarts du code n'est pas détectée par le contrôle.

Ce bilan dit ce que les lots `AUD-01` à `AUD-08` couvrent, ce qu'ils laissent
de côté et pourquoi, et quelles propriétés ils amènent à proposer. Il ne rend
aucun verdict sur une obligation : tous les décomptes sont des décomptes
d'entrées de registre, pas une couverture de preuve (arbitrage B01, N9). Les
arbitrages sont dans [AUD-GATE](../aud-gate/AUD-GATE.md).

Fichiers : ce document, [`balance.yaml`](balance.yaml) (bilan par obligation,
généré) et [`build_balance.py`](build_balance.py).

## 1. État des lots audités

| Lot | Objet | Revue | Réserves encore ouvertes |
| --- | --- | --- | --- |
| `AUD-01` | Index du contrat, 1787 clauses | acceptée (B03, B04a, B04b) | Le champ `obligations` de l'index est une proposition ; AUD-03 §8 en propose des corrections, non appliquées. |
| `AUD-02` | Amendements de l'ADR-005 | acceptée (B05) | 79 dispositions classées `unclear` (78 dans le corps v4), sans statut arbitré avant ce batch (`AMB-89`). |
| `AUD-03` | Matrice clause-obligation du §17 | acceptée avec réserves | Quatre points non corrigés : note L-01 absente de l'`issue` d'`ETAT-04`, quatre rattachements de complaisance, cinq clauses ni rattachées ni listées, champ `group` non validé par le script. |
| `AUD-04` | 58 contradictions | acceptée avec réserves | Cinq réserves P3 (renvoi interne, origine de `CT-36`, `REN-19`, exemptions écrites à la main, notes périmées de deux points). |
| `AUD-05` | 101 ambiguïtés | acceptée avec réserves | Étiquette « fail-closed » douteuse sur `AMB-95`, `AMB-98`, `AMB-01` ; `AMB-101` peut-être sous-classée ; `AMB-97` L1 sans appui ; environ 80 entrées relues par script seulement. |
| `AUD-06` | 33 exigences implicites | acceptée avec réserves | `IMP-04` dépend du profil d'adversaire ; `IMP-14` nécessaire dans l'étendue du catalogue seulement ; `IMP-30`, `IMP-36` décisions d'exploitation ; marge d'`IMP-06`. |
| `AUD-07` | Frontière Astra | acceptée avec réserves | Constats M8 à M11 ; ROTATION-CERTIFICATS.md lu par fenêtres. |
| `AUD-08` | Carte du code, 54 écarts numérotés | acceptée avec réserves | Lecture seule, aucune exécution ; quatre textes de points d'annulation côté Orion. |

Les réserves sont reprises telles quelles. Aucune n'est levée ici.

## 2. Bilan par obligation

`balance.yaml` croise, pour chacune des 51 obligations, le verdict d'AUD-03,
les contradictions réelles ou incertaines, les ambiguïtés par gravité, les
exigences implicites et les questions. Le champ `referentiel_reserve`
qualifie le **référentiel audité** de l'obligation, c'est-à-dire son énoncé
et ses sources. **Ce n'est pas un verdict** : il ne dit rien de ce que
l'instruction de l'obligation établira.

| Réserve sur le référentiel | Règle | Obligations |
| --- | --- | --- |
| bloquante | au moins une ambiguïté bloquante la touche | 12 |
| non bloquante | sinon : verdict AUD-03 autre que « fidèle », contradiction réelle ou incertaine, ambiguïté structurante, exigence implicite nécessaire ou à confirmer | 38 |
| aucune | sinon | 1 (`ENR-07`) |

Les 12 obligations sous réserve bloquante : `AUT-03`, `ETAT-02`, `ETAT-03`,
`ETAT-05`, `VIE-06` (preuve de handshake, `Q-01`) ; `ETAT-04`, `ETAT-08`,
`ETAT-09`, `ENR-04` (durabilité, `Q-08`) ; `CLE-01`, `CLE-02`, `CLE-05`
(objet protégé, `Q-03`).

Ce classement est mécanique et sévère. Une seule ambiguïté structurante
suffit à poser une réserve, et il ne dit pas quelle part de l'énoncé est
touchée. Une contradiction est rattachée à une obligation par l'union des
conséquences de toutes ses options, retenues ou non par AUD-GATE, et le
classement n'est pas recalculé après arbitrage : une contradiction réelle
pèse autant qu'un verdict AUD-03 « à préciser ».

| Bloc | Obligations | réserve bloquante | réserve non bloquante | aucune |
| --- | --- | --- | --- | --- |
| `AUT` | 3 | 1 | 2 | 0 |
| `CLE` | 6 | 3 | 3 | 0 |
| `ENR` | 8 | 1 | 6 | 1 |
| `ETAT` | 9 | 6 | 3 | 0 |
| `FIL` | 3 | 0 | 3 | 0 |
| `FRA` | 4 | 0 | 4 | 0 |
| `IDE` | 4 | 0 | 4 | 0 |
| `OBS` | 5 | 0 | 5 | 0 |
| `VIE` | 9 | 1 | 8 | 0 |

## 3. Lacunes

Une lacune est une exigence, une source ou une vérification que l'audit n'a
pas couverte et qui reste à instruire.

### 3.1 Exigences du contrat sans obligation

AUD-03 §6 relève 69 clauses « à instruire », soit 23 lacunes distinctes. Les
huit plus lourdes : keep-alive posé par la gateway ; socket de négociation
hors tunnel avant la montée de l'interface ; plancher non relevé sans preuve
de handshake et horloge qui ne fabrique pas de preuve ; causes exclusives de
retrait du PSK `ml_kem` et `release` ; drapeau `preshared_key_is_negotiated` ;
clé gateway, ordre et adresse du `release` ; déclencheurs d'Orion et cycle de
vie du PSK statique ; frontière `classic` et signature du brouillon `.orion`.
Les propositions du §5 les reprennent.

Quatre obligations sont plus faibles que le contrat sur un quantificateur ou
une liste : `IDE-01` (K-01), `AUT-01` (K-02), `ETAT-06` (K-03), `ETAT-05`
(K-04). Dix-sept lignes du §17.1 sur 32 ne sont portées qu'en partie.

### 3.2 Sources non lues ou lues en partie

- ROTATION-CERTIFICATS.md : un quart à un tiers lu par les lots de B09,
  fenêtres listées par AUD-07. Non lus : §1, §5, §8 hors fenêtres, §16, §17.
- ADR-005 : amendements lus par AUD-02, corps lu en partie. 79 dispositions
  sont classées `unclear` par AUD-02 : AUD-GATE retient qu'elles ne fondent
  aucune exigence (`AMB-89`, lecture L1). Elles ne sont donc rapprochées du
  contrat par aucun lot ; c'est une lacune assumée, que la lecture L2
  comblerait.
- ADR-001, ADR-002, ADR-004, ADR-006 à ADR-008 (hors trois fenêtres),
  `docs/testing/TESTING.md` : non lus.
- Catalogue : scénarios `MEN` et hypothèses `HYP` non rapprochés du contrat
  clause par clause.
- Rust : lu, jamais exécuté ; dépendances (`defguard_wireguard_rs`, `quinn`,
  pile TLS) non lues.

### 3.3 Frontière Astra

Neuf points de réévaluation de la confiance sur 24 ne sont pas spécifiés
(AUD-07 §4 : P03, P08, P13, P15, P16, P18, P19, P23, P24). Le sort d'un PSK
commité quand sa génération de certificat expire, est remplacée ou est
révoquée par un objet signé n'est pas dit (E-05, E-06, N-A07). L'acteur du
redémarrage d'activation n'est pas fixé (E-17).

### 3.4 Composition

`CMP-01` relève 13 trous dans la chaîne ML-KEM, HKDF, PSK, WireGuard et sa
revue spécialisée est en attente. Aucune revendication post-quantique n'est
formulée par objet (PSK, clés de transport, trafic capturé) ni par mode.

### 3.5 Composantes de nature Cible

Treize obligations portent une nature Cible. Aucune cible n'est disponible :
leur agrégat reste ouvert pour la campagne (`DEC-11`). Seize exigences
implicites sur 33 ne sont vérifiables que par mesure sur cible, dont les deux
qui fondent le contenu de `H-ETAT03` (`IMP-01`, `IMP-02`).

### 3.6 Écarts du code sans obligation correspondante

`D-36` (aucune zéroïsation à l'échéance côté Orion, aucune borne des
relances), `D-37` (trois déclencheurs de renégociation absents), `D-44` et
`D-49` (unicité des empreintes non contrôlée), `D-48` et `D-54` (chemin
hérité `POST /api/provision`, hors protocole v5, vivant). Ce sont des
constats de lecture, pas des vulnérabilités établies.

### 3.7 Limites connues du contrat

Le §21 annonce que chaque limite dit ce qui la lèverait ; 6 limites sur 13
le font (`CT-41`). Sept ne le font pas. AUD-04 en nomme trois (redémarrage
de `heliosd`, `release`, divergence de verdict) ; les quatre autres ne sont
pas listées ici et se lisent dans l'index AUD-01 du §21.

### 3.8 Profondeur de revue

Les statuts, gravités et poids des registres de B09 sont des jugements de
producteur revus par échantillon. Les corrections d'AUD-03 n'ont pas toutes
été revérifiées. Ce bilan lui-même est de second rang (voir `limits`).

## 4. Exclusions motivées

| Exclu | Volume | Motif | Reste visible dans |
| --- | --- | --- | --- |
| Exigences d'exploitation ou de test | 59 clauses | Ni propriété de protocole ni invariant d'état ; relèvent de la recette | `coverage.yaml`, `EXP-PLAN` |
| Détails d'encodage | 15 clauses | Portés par une obligation de niveau supérieur | `coverage.yaml`, `RUST-01` |
| Hors périmètre déclaré | 5 clauses | Déclaré par le contrat | `coverage.yaml` |
| Non-revendications du §17.3 | 10 énoncés | Le contrat ne les revendique pas : déni de service par saturation, détection immédiate de disparition, accord des deux bouts sur le verdict, perte du commit, CRL et OCSP, poste compromis, DNS | AUD-03 §3, avec le risque de sur-revendication |
| C-17.2-05, C-17.2-08 | 2 énoncés | Présentation et message d'exploitation | AUD-03 §2 |
| Contradictions apparentes | 38 sur 58 | Levées par lecture, justification écrite par entrée | `conflicts.yaml` |
| Candidats d'exigence implicite écartés | 26 | Déjà écrits, circulaires ou hors périmètre, motif par entrée | `implicit.yaml`, `dismissed` |
| Points de l'index écartés | 19 (AUD-04), 8 (AUD-05) | Motif par point | registres `triage` et `trace` |
| Chemin hérité `POST /api/provision` | 1 surface | Hors protocole v5 ; hors modèle, relevé comme surface | `RUST-10` |
| Validation sur cible | 13 obligations | Aucune cible : protocole de mesure et verdict ouvert | lots `EXP-*` |

La frontière `classic` n'est **pas** exclue : AUD-03 l'a reclassée en lacune à
instruire (proposition P-10).

Une exclusion du modèle n'est pas une conclusion de sûreté. Les
non-revendications restent des risques de sur-revendication à contrôler quand
une propriété voisine est énoncée (`C-17.3-04`, `-05`, `-07`, `-11`).

## 5. Propositions de propriétés

Ces propositions sont des **candidats** pour les lots `PROP-*`. Elles
n'ajoutent rien au catalogue, qui reste la liste canonique des 51 obligations
(`DEC-01`). `PROP-*` décide de les rattacher à une obligation existante comme
propriété élémentaire, de les porter comme propriété hors catalogue ou de les
écarter avec un motif.

| ID | Proposition | Source | Nature | Lots |
| --- | --- | --- | --- | --- |
| P-01 | Le keep-alive est posé par la gateway pour tout pair admis ; c'est la prémisse du retrait à 300 s. | C-12.1-19, -23, -25 à -29, C-12.4-16 à -18 | état | `PROP-VIE`, `TLA-10` |
| P-02 | Le socket de négociation sort hors tunnel avant la montée de l'interface. | C-13-07, -08 ; `IMP-11` | cible | `PROP-VIE`, `EXP-09` |
| P-03 | Sans preuve de handshake, ni commit ni relèvement du plancher, énoncé par mode. | C-13-93, L-01 ; `IMP-04` | état | `PROP-ETAT`, `TLA-04` |
| P-04 | Une correction d'horloge ne produit pas de preuve de handshake. | C-11.2-17, L-04 | temps | `PROP-ETAT`, `TIM-09` |
| P-05 | Le PSK `ml_kem` n'est retiré que pour une cause du §12.2 ; aucun `release` sans commit vérifié ni tunnel ; `release` avant démontage. | C-12.2-11, -19, -33, -36, C-07.5-04 | état | `PROP-VIE`, `TLA-10` |
| P-06 | Un PSK statique n'est jamais traité comme un PSK négocié (`preshared_key_is_negotiated`). | C-13-82, -84 | état | `PROP-ETAT`, `TLA-01` |
| P-07 | Une identité sans clé WireGuard n'interrompt le tunnel existant que dans une borne nommée (repos de 10 s, budget d'admission). Non-revendication du contrat. | `REN-27`, `AMB-07` | vivacité bornée | `PROP-VIE`, `TLA-12` |
| P-08 | La gateway compare la clé gateway du corps du `release` à son identité locale et applique les vérifications dans l'ordre écrit. Les clauses côté Orion (C-07.5-07 à -10, C-07.6-06, -24) restent à instruire à part. | C-07.5-14, -17, -44 ; K-17 | accord | `PROP-VIE`, `TAM-10` |
| P-09 | Chaque déclencheur de renégociation d'Orion mène à une négociation ; cycle de vie du PSK statique. | C-12.3-29 à -33, C-12.2-03, -04 ; `D-37` | vivacité | `PROP-VIE`, `TLA-09` |
| P-10 | Aucun chemin `classic` ne pose de PSK par le protocole v5 et aucun pair v5 ne retombe en `classic`. | C-01-13, -14, C-19-06 à -09 ; `D-48`, `D-54` | état, audit | `PROP-ETAT`, `RUST-10` |
| P-11 | Le brouillon `.orion` n'est exploité qu'après vérification de sa signature. | C-15.2-76, -77 ; K-14 | accord | `PROP-ENR`, `TAM-01` |
| P-12 | Un rollback n'a lieu que pour une cause de la liste du §11.3 (sens « seulement si »). | `CT-12`, `AMB-27` ; `D-24` | état | `PROP-ETAT`, `TLA-05` |
| P-13 | Le plancher persisté est monotone sous tout écrivain légitime, hors abaissement local explicite. | `IMP-13` | état | `PROP-ETAT`, `TLA-06` |
| P-14 | La pose d'un PSK ne change ni la session ni le PSK d'un autre pair. | `IMP-05` | état | `PROP-ETAT`, `TLA-02` |
| P-15 | Orion mène au plus une négociation à la fois par profil. | `IMP-19` | état | `PROP-VIE`, `TLA-09` |
| P-16 | Le rechargement d'un PSK statique invalide ne laisse jamais le pair sans PSK ni ne le dégrade en silence. | `IMP-21` | état | `PROP-CLE`, `TLA-08` |
| P-17 | Les empreintes TLS et PQ sont uniques, génération active et suivante comprises, à l'admission, au chargement et au hot-reload. | contrat l. 480-484 ; K-15 ; `D-44`, `D-49` | état, audit | `PROP-IDE`, `RUST-09` |
| P-18 | La gateway refuse un couple TLS et PQ de générations différentes, à une étape nommée de la validation. | AUD-07 P06, E-04 | accord | `PROP-IDE`, `TAM-09` |
| P-19 | Sort du PSK commité quand sa génération de certificat expire ou est révoquée par un objet signé : deux variantes (survie, retrait). | AUD-07 E-05, E-06, N-A07 | état | `PROP-VIE`, `TLA-08` |
| P-20 | La signature de la requête engage `client_nonce` et `timestamp_unix`. | K-02 | accord | `PROP-IDE`, `TAM-04` |
| P-21 | La reprise TLS et le 0-RTT sont interdits, et non seulement sans effet sur l'identité. | K-01 ; `IMP-35` | cible, audit | `PROP-IDE`, `RUST-10` |
| P-22 | Aucun rollback après l'émission du commit, pour tout échec postérieur à la signature. | K-03 ; `D-06`, `D-25` | état | `PROP-ETAT`, `TLA-05` |
| P-23 | L'aléa de protocole et d'enrôlement vient de la source prescrite ; l'état du DRBG n'est pas dupliqué. | C-04.3-09 à -12, -15, -16 ; `IMP-26`, `IMP-33` | audit | `PROP-CLE`, `RUST-07` |
| P-24 | Les comparaisons de secrets sont à temps constant. | C-09.1-16, C-13-57, C-15.2-59 | audit, cible | `PROP-OBS`, `EXP-10` |

`P-07` et `P-19` portent sur des points que le contrat ne tranche pas : elles
sont instruites comme explorations, sans valeur d'obligation. `P-22` a un
candidat de contre-exemple à la portée de l'implémentation (`D-25`) : il est
à instruire, il n'est pas établi.

## 6. Résidu des renvois entre lots

La table des renvois reçus par AUD-06 suit AUD-05 à une révision antérieure.
Deux renvois d'AUD-05 n'y ont pas de ligne propre : `REN-26` (règle de
pare-feu du port de négociation sur `wg_iface`), traité par une demi-ligne de
`DIS-10`, et `REN-27` (disponibilité face à une pose d'identité sans clé
WireGuard), que `DIS-25` porte sous l'ancienne étiquette `REN-26`. AUD-06
n'est pas modifié : AUD-GATE consigne la correspondance et la suite donnée
(`referral_residue` de `gate.yaml`), `REN-26` vers `IMP-11` et `EXP-09`,
`REN-27` vers la proposition P-07.

## 7. Ce qui n'a pas été fait

- Aucune relecture du contrat, du catalogue ni du Rust pour ce bilan.
- Aucun rapprochement des 24 propositions avec les énoncés exacts des
  obligations : c'est le travail de `PROP-*`.
- Aucune vérification que les 23 lacunes d'AUD-03 sont toutes reprises par
  une proposition : les huit plus lourdes le sont, les « autres lacunes »
  d'AUD-03 §6 (validation de profil, clauses isolées) restent dans
  `coverage.yaml`.
- Aucune obligation instruite, aucun outil de preuve exécuté.

## 8. Commandes

```text
$ python3 formal/specification/audit/aud-09/build_balance.py
obligations=51 counts={'aucune': 1, 'bloquante': 12, 'non-bloquante': 38} unknown=[]
$ python3 formal/specification/audit/aud-09/build_balance.py --check
balance.yaml up to date
```
