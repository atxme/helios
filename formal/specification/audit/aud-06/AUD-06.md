---
task: AUD-06
batch: B09
repo_sha: f3260fa21a3f2dd9af59a6b76a0cd75c97a32fe9   # tête de la branche docs/verification-formelle-v5 (f3260fa2) ; sources normatives lues à fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: AGENTS.md
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328   # git rev-parse f3260fa2:AGENTS.md ; lu en entier
  - path: formal/AGENTS.md
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3   # git rev-parse f3260fa2:formal/AGENTS.md ; lu en entier
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf   # git rev-parse f3260fa2:formal/ACCEPTANCE-CRITERIA.md ; lu en entier
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5   # git rev-parse f3260fa2:formal/governance/tools-pin/RESULT-HEADER.md ; lu en entier
  - path: formal/governance/checkpoints/ETAT.md
    git_blob_or_sha256: 9270ad24e3a73d78bd38746e25d300efe25ad26a   # git rev-parse f3260fa2:formal/governance/checkpoints/ETAT.md ; lu en entier
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f   # git rev-parse f3260fa2:docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md ; catalogue, lu en entier (376 lignes)
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse f3260fa2:docs/specification/NEGOCIATION-DE-CLE-V5.md ; contrat à la baseline fced071d ; lignes 14-235, 470-535, 638-800, 900-935, 1037-1135, 1360-1425, 1500-2460, 2477-2500, 2596-2700 et 3003-3012 lues ; reste interrogé par recherche de termes
  - path: formal/specification/audit/aud-01/README.md
    git_blob_or_sha256: 005867d9eef00f448f9930106291fb420f7d7bec   # git rev-parse f3260fa2:formal/specification/audit/aud-01/README.md ; lignes 1-140 lues (§0, §1, début du §4)
  - path: formal/specification/audit/aud-01/README-11-15.md
    git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d   # git rev-parse f3260fa2:formal/specification/audit/aud-01/README-11-15.md ; points 5, 19, 28, 31, 35 lus ; reste non lu
  - path: formal/specification/audit/aud-01/README-16-22.md
    git_blob_or_sha256: a101c852117d8b979a7ee60fe3f9ac040009552d   # git rev-parse f3260fa2:formal/specification/audit/aud-01/README-16-22.md ; points 5, 19, 28, 31, 35, 45, 46 lus ; reste non lu
  - path: formal/specification/audit/aud-01/clauses-00.yaml
    git_blob_or_sha256: 73b26661bf8297c678d7857e30501ccb662ad108   # git rev-parse f3260fa2:formal/specification/audit/aud-01/clauses-00.yaml ; interrogé par script (identifiants, lignes, citations)
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87   # git rev-parse f3260fa2:formal/specification/audit/aud-01/clauses-01-10.yaml ; interrogé par script ; clause C-09.1-03 lue
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8   # git rev-parse f3260fa2:formal/specification/audit/aud-01/clauses-11-15.yaml ; interrogé par script ; clauses C-11-01 à C-11-03 et C-15.4-03 lues
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744   # git rev-parse f3260fa2:formal/specification/audit/aud-01/clauses-16-22.yaml ; interrogé par script
  - path: formal/specification/audit/aud-02/AUD-02.md
    git_blob_or_sha256: 96b05e8a51a131ae4f8fecc8ea9203f24f202dde   # git rev-parse f3260fa2:formal/specification/audit/aud-02/AUD-02.md ; lignes 20-233 lues
  - path: formal/specification/audit/aud-02/decisions.yaml
    git_blob_or_sha256: 695dfac491bba7841b555e289d8819ad06ec2b3e   # git rev-parse f3260fa2:formal/specification/audit/aud-02/decisions.yaml ; 79 dispositions `unclear` extraites par script et lues par résumé
  - path: formal/specification/audit/aud-03/AUD-03.md
    git_blob_or_sha256: d5ad4a290bc19fb7d9698d85a8b9f5a92e7b6f05   # git rev-parse f3260fa2:formal/specification/audit/aud-03/AUD-03.md ; lu en entier sauf l'en-tête (lignes 1-39)
  - path: formal/specification/audit/aud-03/REVIEW-B05-AUD-03.md
    git_blob_or_sha256: 1336c9fae8637e3de17441bdc28bbd22fd4e5ca7   # git rev-parse f3260fa2:formal/specification/audit/aud-03/REVIEW-B05-AUD-03.md ; lignes 1-70 lues
  - path: formal/specification/audit/aud-07/AUD-07.md
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d   # git rev-parse f3260fa2:formal/specification/audit/aud-07/AUD-07.md ; §1 à §4 et §7, §8 lus
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2   # git rev-parse f3260fa2:formal/specification/audit/aud-08/AUD-08-gateway.md ; §2, §5 à §10 lus
  - path: formal/specification/audit/aud-08/AUD-08-orion.md
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871   # git rev-parse f3260fa2:formal/specification/audit/aud-08/AUD-08-orion.md ; §3, §4, §10, §11 lus
  - path: formal/models/composition/cmp-01/NOTIONS.md
    git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e   # git rev-parse f3260fa2:formal/models/composition/cmp-01/NOTIONS.md ; lu en entier (90 lignes)
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf   # git rev-parse f3260fa2:formal/governance/OPEN-QUESTIONS.md ; lu en entier
  - path: formal/governance/DECISIONS.md
    git_blob_or_sha256: d868d6ec1fa65be263d2b5721d3f7e5a6f41f7e7   # git rev-parse f3260fa2:formal/governance/DECISIONS.md ; DEC-10 à DEC-15 lus ; reste interrogé par recherche
  - path: formal/TASK-REGISTRY.yaml
    git_blob_or_sha256: d250e4075e28bac6bcf19a3e8ea9569fb86a08ea   # git rev-parse f3260fa2:formal/TASK-REGISTRY.yaml ; identifiants de tâches et ligne AUD-06 lus
  - path: formal/specification/audit/aud-04/AUD-04.md
    git_blob_or_sha256: 76b123ffc2f60ce53eab193d7ce3ca852a826ef5   # git rev-parse cc603eae:formal/specification/audit/aud-04/AUD-04.md ; remis, non revu ; §4 et §5 lus
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-06/check_implicit.py
bounds: >-
  n/a (lecture et rédaction ; aucun outil de preuve, aucun build ; auto-contrôle par tirage de 12 entrées, graine 9060)
verdict: ouverte
limits: >-
  Registre d'exigences inférées, non revu : un relecteur distinct est lancé après la remise. Le contrôle mécanique garantit identifiants, énumérations, citations littérales, bornes de lignes et décomptes, pas la nécessité d'une exigence ni l'exhaustivité du relevé.
  Le contrat n'a pas été relu en entier (§1, §2, §5, §7.1-7.2, §8, §10.1, §15.2-15.3, §17 à §22 interrogés seulement par l'index et par recherche de termes) ; ROTATION-CERTIFICATS.md, les ADR, TESTING.md, le Rust et les modèles formels ne sont pas lus ;
  aucun comportement de WireGuard, de QUIC, du noyau, de WireGuard-NT, du TPM ni de DPAPI n'a été observé. AUD-05 tourne en parallèle : ses renvois ne sont pas traités. Aucune adoption n'est arbitrée (AUD-GATE).
  Reprise possible : relecture indépendante, puis intégration des renvois d'AUD-05 et arbitrage de chaque entrée à AUD-GATE.
reviewer: relecteur distinct du producteur, lancé après la remise (à désigner par le coordinateur)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-06 / B09 : exigences implicites du contrat v5

Fichiers : `implicit.yaml` (les 29 entrées, lisibles par machine), `check_implicit.py` (contrôle), ce fichier. Sources lues à la baseline `fced071d` ; chemins de lignes du contrat (3145 lignes) et identifiants `C-…` de l'index AUD-01. **Ce registre ne décide rien** : le coordinateur arbitre l'adoption de chaque entrée au jalon AUD-GATE. Le texte de ce fichier est rendu depuis `implicit.yaml` par un générateur local non versionné ; seul le YAML fait foi.

## 0. À retenir

- 29 exigences implicites : 5 `nécessaire`, 11 `plausible`, 13 `à confirmer`. Aucune n'est rendue `nécessaire` sans scénario concret que le texte n'exclut pas (§3, champs « scénario » et « non exclu par un texte »).
- Les 5 `nécessaire` touchent toutes des propriétés dont la preuve échouerait en silence : la preuve de handshake d'`ETAT-03` (IMP-01, IMP-02, IMP-04), la persistance du plancher (IMP-13) et l'ordonnancement des écritures backend (IMP-14).
- Aucune ne reformule une obligation : chaque entrée dit de quelle propriété elle est une condition nécessaire et pourquoi elle n'en est pas l'équivalent (champ « non-circularité »). Les entrées dont la substance est déjà une `HYP-xx` sont écartées (§4) ; 27 recouvrements partiels sont notés (§7).
- Les 23 renvois d'AUD-04 vers AUD-06 sont traités un par un (§5) : 8 retenus, 4 fusionnés, 11 écartés avec motif. Une prémisse d'AUD-04 est corrigée (RN-22 : le rejet des valeurs nulles est écrit à la ligne 698 pour tout identifiant, nonce ou challenge).
- Plusieurs entrées `à confirmer` ne peuvent être closes que par une mesure sur cible (WireGuard Linux et WireGuard-NT, TPM, DPAPI) : elles ne se résolvent pas par lecture.

## 1. Méthode

**Définition retenue.** Une exigence implicite est une exigence qu'aucun texte normatif n'énonce et sans laquelle une propriété revendiquée (§17 du contrat, obligation du catalogue) ne tient pas, ou qu'un énoncé écrit présuppose pour avoir un sens. Sont hors périmètre et renvoyés : les énoncés incompatibles (AUD-04), les énoncés à plusieurs lectures (AUD-05), les écarts entre le Rust et le contrat (AUD-08). Une exigence écrite mais sans obligation (23 lacunes d'AUD-03) n'est citée que si elle repose elle-même sur un présupposé non écrit.

**Procédure.**

1. Lecture du catalogue en entier (51 obligations, 30 scénarios `MEN`, 20 hypothèses `HYP`), puis du mode d'emploi de l'index AUD-01 (README §0 et §1). Règles appliquées : ne pas filtrer sur `must` seul, lire la `quote` quand un intervalle de lignes est partagé, tenir le champ `obligations` pour une proposition, rouvrir le contrat aux lignes avant de fonder un énoncé.
2. Lecture ciblée du contrat aux zones où une preuve échouerait en silence : §4.3 (aléa), §4.5 (délais), §7.3 à §7.5, §9.1, §11 à §14 en entier, extraits de §15 et §16, préambule. Les autres sections sont interrogées par l'index et par recherche de termes (limites, §11).
3. Recherche des présupposés par famille : environnement (horloge, stockage, atomicité, ordre de livraison), composants tiers, invariants d'état non écrits, exclusion mutuelle, bornes de ressource, redémarrage et annulation, hypothèses sur l'opérateur, composition cryptographique.
4. Pour chaque candidat, quatre épreuves : (a) **nécessité** : une propriété nommée est-elle fausse, ou son énoncé privé de sens, sans l'exigence ; (b) **exclusion par un texte** : recherche de termes dans tout le contrat et lecture du voisinage ; (c) **non-circularité** : l'exigence n'est pas l'obligation reformulée (`formal/ACCEPTANCE-CRITERIA.md`, « Absence de circularité ») ; (d) **recouvrement** avec une `HYP-xx`, une question `Q-xx` ou l'hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). Un candidat dont la substance est déjà une `HYP-xx`, qui est écrit, ou qui est une contradiction, une ambiguïté ou un écart de code est écarté avec son motif (§4).
5. Exploitation des entrées : AUD-02 (règle de lecture R1 à R4 : aucune exigence n'est tirée d'une disposition v4 `unclear` ; elles servent d'indices, §6), AUD-03 (lacunes et écart L-01), AUD-07 §4 (points de réévaluation), AUD-08 (comportement du Rust cité comme indice, jamais comme source), CMP-01 (13 trous), `OPEN-QUESTIONS.md` (Q-01 à Q-09), `DECISIONS.md` (DEC-11, DEC-12), AUD-04 (renvois, §5).

**Statuts.** `nécessaire` : la propriété nommée est fausse sans l'exigence, scénario concret à l'appui. `plausible` : une lecture raisonnable de la propriété ou de l'énoncé la requiert ; la preuve n'échoue pas forcément sans elle. `à confirmer` : le besoin est réel mais dépend d'un fait que le dépôt ne permet pas d'établir (comportement d'un composant tiers, décision normative ou mesure sur cible). Le statut ne dit rien de l'adoption.

**Devenir proposé.** Quatre valeurs, sans décision : `hypothese` (nouvelle hypothèse de modèle), `propriete` (nouvelle propriété à prouver), `ifc` (clause d'un contrat d'interface), `limite` (limite documentée).

## 2. Tableau de synthèse

Entrées par famille et par statut.

| Famille | nécessaire | plausible | à confirmer | Total | Entrées |
| --- | ---: | ---: | ---: | ---: | --- |
| comportement d'un composant tiers (`third-party`) | 2 | 2 | 5 | 9 | IMP-01, IMP-02, IMP-03, IMP-06, IMP-07, IMP-08, IMP-11, IMP-27, IMP-28 |
| invariant d'état jamais écrit (`state-invariant`) | 1 | 3 | 2 | 6 | IMP-04, IMP-05, IMP-18, IMP-21, IMP-25, IMP-29 |
| stockage et durabilité (`storage`) | 1 | 1 | 0 | 2 | IMP-13, IMP-20 |
| atomicité (`atomicity`) | 0 | 0 | 3 | 3 | IMP-15, IMP-16, IMP-17 |
| ordre de livraison et d'exécution (`delivery`) | 1 | 0 | 0 | 1 | IMP-14 |
| exclusion mutuelle (`mutual-exclusion`) | 0 | 1 | 0 | 1 | IMP-19 |
| redémarrage et annulation (`restart-cancel`) | 0 | 0 | 1 | 1 | IMP-12 |
| horloge (`clock`) | 0 | 1 | 0 | 1 | IMP-22 |
| borne de ressource (`resource-bound`) | 0 | 1 | 0 | 1 | IMP-23 |
| hypothèse sur l'opérateur (`operator`) | 0 | 1 | 0 | 1 | IMP-24 |
| composition cryptographique (`crypto-composition`) | 0 | 1 | 2 | 3 | IMP-09, IMP-10, IMP-26 |
| **Total** | 5 | 11 | 13 | 29 | |

Lecture : la famille « horloge » ne compte qu'une entrée parce que les autres présupposés d'horloge sont déjà des `HYP-15` ou sont écrits (DIS-11) ; la famille « composant tiers » concentre les entrées qui ne se closent que par mesure.

| Id | Exigence (titre) | Statut | Dépend de (principal) | Recouvrement |
| --- | --- | --- | --- | --- |
| IMP-01 | Aucun handshake à l'ancien PSK n'aboutit entre la référence et la prise d'effet de la pose | nécessaire | ETAT-03, AUT-03, C-17.1-19 | HYP-09, HYP-18, Q-01, H-ETAT03-… |
| IMP-02 | La valeur d'observation du pair ne change que sur un handshake réellement abouti | nécessaire | ETAT-03, AUT-03, C-17.1-19 | HYP-18, HYP-15, Q-01, H-ETAT03-… |
| IMP-03 | Deux handshakes distincts d'un même pair produisent deux valeurs d'observation distinctes | plausible | ETAT-03, VIE-02, VIE-08 | HYP-18, Q-01 |
| IMP-04 | En static_psk, la preuve de handshake n'atteste pas la détention de la clé WireGuard par le requérant | nécessaire | ETAT-03, C-17.1-19, C-17.1-27 | HYP-09, Q-03, H-ETAT03-… |
| IMP-05 | La pose d'un PSK n'altère ni la session ni le PSK des autres pairs, et la configuration runtime reflète le backend | plausible | IDE-02, ETAT-01, ETAT-07 | HYP-18 |
| IMP-06 | Un pair sous keep-alive de 25 s produit un handshake observable au moins toutes les 150 s tant qu'il répond | à confirmer | VIE-06, VIE-07, C-17.1-22 | HYP-15, HYP-08, HYP-16, Q-06 |
| IMP-07 | La réinscription du pair provoque un handshake dans le délai de confirmation | à confirmer | VIE-02, VIE-08, VIE-09 | HYP-09, HYP-18, HYP-16 |
| IMP-08 | Sans session valide, WireGuard n'émet rien en clair et le routage capturé persiste pendant la désynchronisation | plausible | VIE-09, C-17.1-26, MEN-21 | HYP-08 |
| IMP-09 | Un PSK qui change sur la même paire WireGuard est couvert par l'analyse de sécurité de WireGuard | à confirmer | CLE-02, MEN-13, MEN-28 | HYP-09, HYP-14, Q-03 |
| IMP-10 | ML-KEM lie le chiffré au secret partagé, ce qui justifie l'absence du chiffré dans info | à confirmer | AUT-01, CLE-01, C-17.1-03 | HYP-03, HYP-02 |
| IMP-11 | Le socket de négociation épinglé à l'interface physique n'est pas capté par les routes du tunnel | à confirmer | C-17.1-01, VIE-01, OBS-05 | HYP-01 |
| IMP-12 | Le PSK négocié ne survit pas dans le noyau à l'arrêt de heliosd, ou les bornes de vie sont suspendues pendant la panne | à confirmer | C-17.1-21, VIE-03, ETAT-08 | HYP-16, Q-08 |
| IMP-13 | Les écritures de network.toml sont sérialisées et ne réécrivent pas un plancher plus bas que le plancher durable | nécessaire | ETAT-04, ETAT-08, ETAT-09 | HYP-05, HYP-11, Q-08 |
| IMP-14 | Les opérations backend d'un même pair s'exécutent dans l'ordre d'émission, sans dépassement entre émission et effet | nécessaire | ETAT-05, ETAT-07, VIE-04 | HYP-18, HYP-06 |
| IMP-15 | Une écriture backend sur plusieurs pairs est appliquée entièrement ou restaurée, et l'échec de restauration est détecté | à confirmer | ETAT-02, ETAT-05, VIE-08 | HYP-18, HYP-06 |
| IMP-16 | L'état d'admission lu à la validation reste celui qui décide jusqu'à la signature du commit | à confirmer | IDE-03, ETAT-07, MEN-06 | Q-07 |
| IMP-17 | Orion lit un instantané stable de l'état de confiance de la gateway pendant une transaction | à confirmer | IDE-03, FRA-03, MEN-07 | HYP-10, Q-07 |
| IMP-18 | Un slot ml_kem committé survit à la fin de la génération de certificat qui l'a négocié | à confirmer | ETAT-07, MEN-28, MEN-07 | Q-07 |
| IMP-19 | Orion mène au plus une négociation à la fois par profil, et « sa transaction courante » est bien définie | plausible | ETAT-06, VIE-02, VIE-07 | aucun |
| IMP-20 | Le plancher d'un profil Helios côté Orion est durable et son historique survit à la suppression et au redémarrage | plausible | ETAT-09, C-17.1-27, MEN-29 | HYP-05, Q-08 |
| IMP-21 | La relecture à chaud d'un PSK statique invalide ne laisse jamais le pair sans PSK ni ne le dégrade en silence | plausible | CLE-03, ETAT-07, C-17.1-11 | aucun |
| IMP-22 | Les horloges d'Orion et de la gateway restent à ±30 s l'une de l'autre | plausible | FRA-04, VIE-07, VIE-08 | HYP-15 |
| IMP-23 | La somme du temps de pose d'Orion et du délai de confirmation tient sous l'idle timeout QUIC de 50 s | plausible | VIE-08, VIE-07, ETAT-05 | HYP-16 |
| IMP-24 | Les clients légitimes ne partagent pas une adresse source au-delà du budget de 8 négociations par minute | plausible | OBS-03, VIE-07, C-17.1-15 | HYP-16, HYP-07 |
| IMP-25 | Un refus d'essai tombé dans le repos de dix secondes ne consomme pas le budget de trois tentatives | à confirmer | VIE-07, VIE-08, MEN-19 | Q-02 |
| IMP-26 | Les clés X25519 de l'enrôlement et la clé WireGuard cliente sortent du même pipeline d'aléa que les autres clés | plausible | ENR-03, CLE-04, C-17.1-29 | HYP-20, HYP-19, HYP-04 |
| IMP-27 | Le scellement TPM de la clé gateway est disponible et son absence est une erreur fermée | à confirmer | OBS-05, ENR-07, CLE-05 | HYP-11 |
| IMP-28 | Le stockage protégé Windows lie les clés du client au compte, non exportables par un autre compte | à confirmer | OBS-05, C-17.1-28, MEN-24 | HYP-11 |
| IMP-29 | Les secrets absents de la liste de §16 sont effacés et non journalisés au même titre que ceux qu'elle liste | plausible | CLE-05, ENR-07, C-17.1-29 | HYP-11 |

## 3. Entrées

Chaque citation donne l'identifiant de clause de l'index AUD-01, le fichier (`docs/specification/NEGOCIATION-DE-CLE-V5.md`), les lignes, le SHA `fced071d` et la citation exacte ; elles sont toutes vérifiées par `check_implicit.py`. « Rust (AUD-08) » est un indice sur le comportement du code, jamais une source normative.

### IMP-01 · Aucun handshake à l'ancien PSK n'aboutit entre la référence et la prise d'effet de la pose

- **Exigence.** Entre l'instant où la gateway mémorise l'observation de référence du pair et l'instant où le PSK candidat est effectif dans le backend, aucun handshake du pair mélangeant l'ancien PSK ne peut aboutir et être publié par le backend. Équivalent opérationnel : toute observation postérieure à la référence est postérieure à la prise d'effet de la pose.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `AUT-03` (obligation), `C-17.1-19` (ligne du §17), `MEN-15` (scénario), `MEN-30` (scénario).
- **Argument de nécessité.** ETAT-03 conclut qu'une observation « postérieure à la référence » atteste un handshake avec le candidat. Cette conclusion n'est vraie que si l'intervalle référence-pose est vide de handshakes aboutis avec l'ancien PSK : l'énoncé écrit assimile « postérieur à la référence » à « postérieur à la pose » sans dire pourquoi l'intervalle est vide.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1590-1592, SHA `fced071d` : « WireGuard postérieure à celle mémorisée immédiatement avant la pose du »
  - `C-11.2-18`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1608-1609, SHA `fced071d` : « Un handshake apparu après la pose a nécessairement utilisé le candidat : »
  - `C-13-63`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2288-2289, SHA `fced071d` : « Immédiatement avant la mutation, Helios mémorise l'observation de handshake du »
- **Statut.** nécessaire. Sans cette exigence, l'implication de ETAT-03 est fausse sur une trace où le pair légitime rekeye avec l'ancien PSK dans l'intervalle. Aucun texte ne rend l'intervalle vide : « immédiatement » n'est pas une exclusion.
- **Scénario où la propriété tombe.** Tunnel établi sous le PSK P0. Une identité cliente dont seules les clés TLS et ML-DSA sont volées ouvre une négociation `ml_kem`. La gateway lit la référence R (handshake H0 de la session légitime), dérive, signe sa réponse, prend son verrou, puis envoie la pose. Le client légitime rekeye avec P0 pendant ces opérations : la valeur publiée passe à H1 > R avant que P1 soit effectif. La confirmation de l'attaquant arrive, la gateway lit H1 > R, signe le commit et relève le plancher sans que l'attaquant détienne la clé WireGuard ni que H1 ait mélangé P1.
- **Non exclu par un texte.** §11.2 (l. 1608-1612) affirme la conclusion sans exclure l'intervalle ; §13 étape 6 (l. 2288-2289) ne dit pas que la pose est atomique avec la lecture de référence ; la liste fermée des causes de rollback (§11.3) n'y répond pas.
- **Non-circularité.** L'obligation ETAT-03 est une implication de trace sur le commit ; l'exigence porte sur l'ordonnancement du plan de données (aucun handshake à l'ancien PSK dans une fenêtre). La poser ne donne ni la validité de la confirmation, ni la stricte supériorité de la séquence, ni l'appartenance de l'observation au pair : ETAT-03 reste à prouver et un modèle sans l'exigence fournit le contre-exemple décrit.
- **Recouvrement** (partiel). Avec hypothèses `HYP-09`, `HYP-18` ; questions `Q-01` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). HYP-09 (le handshake utilise le PSK sélectionné par WireGuard) et HYP-18 (le backend expose observations et acquittements) ne portent pas l'ordre pose/handshake : le catalogue le dit (« ne rattache aucun handshake observé par Helios à un candidat »). DEC-12 nomme la résiduelle H-ETAT03 sans en donner le contenu : IMP-01 en est un candidat de contenu, non une définition.
- **Rust (AUD-08).** écarts D-03, D-01, D-21. Le code lit la référence avant la dérivation et la pose (H/protocol.rs:359), puis compare deux horodatages ; rien n'exclut un handshake à l'ancien PSK entre 359 et 345 (AUD-08 gateway §5). Indice, non source.
- **Devenir proposé** (non décidé) : `ifc`. Clause du contrat d'interface IFC-04 (ordre pose, acquittement, observation) et hypothèse résiduelle H-ETAT03 à contenu explicite ; propriété à prouver : « tout commit signé suit une observation sans handshake concurrent à l'ancien PSK ».
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-04`, `TIM-06`, `CMP-05`, `EXP-01`, `EXP-02`, `EXP-04`.
- **Indices exploités.** AUD-03 : K-05, L-03 ; CMP-01 : G13.

### IMP-02 · La valeur d'observation du pair ne change que sur un handshake réellement abouti

- **Exigence.** La valeur que le backend publie pour un pair (horodatage ou séquence du dernier handshake) ne change que lorsqu'un nouveau handshake de ce pair aboutit. Ni la reconfiguration du pair, ni sa recréation, ni un saut de l'horloge système, ni une erreur de lecture suivie d'une lecture réussie ne produisent une valeur « nouvelle non nulle ».
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `AUT-03` (obligation), `C-17.1-19` (ligne du §17), `MEN-19` (scénario).
- **Argument de nécessité.** Le contrat écrit qu'une correction d'horloge ne peut fabriquer une preuve, parce que le watcher n'attribue une séquence qu'à une « nouvelle valeur non nulle ». L'affirmation ne tient que si une valeur nouvelle signifie handshake nouveau. ETAT-03 demande de justifier la relation entre la preuve et le contrat du backend.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1601-1606, SHA `fced071d` : « L'observation WireGuard n'est pas comparée à l'horloge système. Le contrôleur »
  - `C-11.2-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1603-1604, SHA `fced071d` : « attribue une séquence monotone chaque fois que le backend publie une nouvelle »
  - `C-11.2-17`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1605-1606, SHA `fced071d` : « elle ne peut pas fabriquer une preuve. »
- **Statut.** nécessaire. La propriété « aucune preuve sans handshake » est fausse sans elle pour un backend qui dérive la valeur de l'heure courante moins un âge.
- **Scénario où la propriété tombe.** Un backend rapporte `last_handshake = maintenant - âge`. Entre la lecture de référence et la lecture de contrôle, l'horloge système avance de dix secondes sans qu'aucun handshake survienne : la seconde valeur dépasse la première, le watcher attribue une séquence supérieure et le commit est signé sans handshake.
- **Non exclu par un texte.** L'énoncé « une correction d'horloge ne peut pas fabriquer une preuve » (l. 1605-1606) est la conséquence revendiquée, non une garantie du backend : il n'exige pas que la valeur publiée soit insensible à l'horloge.
- **Non-circularité.** ETAT-03 relie commit et handshake ; IMP-02 fixe une propriété de l'observable (invariance sans handshake). Elle n'implique ni l'attribution du handshake au candidat (IMP-01), ni la validité des preuves de la confirmation.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`, `HYP-15` ; questions `Q-01` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). HYP-18 laisse déclarer « les remises à zéro possibles » ; HYP-15 ne vise que les horloges propres au modèle. Aucune des deux n'énonce que la valeur publiée est invariante sans handshake.
- **Rust (AUD-08).** écarts D-01, D-33, D-53, D-22. Gateway : `Option<SystemTime>` lu à la demande, sans séquence (D-01). Orion : âge murale comparé à une durée monotone et erreur de lecture confondue avec `None` (D-33, D-53). Le comportement du noyau et de WireGuard-NT n'est pas lisible dans les fichiers examinés.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC-04 sur la provenance et la monotonie de l'observation ; mesure EXP-04 (observations anciennes, retardées, remises à zéro) ; propriété à prouver : « séquence strictement croissante seulement sur handshake réel ».
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-04`, `TIM-06`, `TIM-09`, `CMP-05`, `EXP-01`, `EXP-02`, `EXP-04`.
- **Indices exploités.** AUD-03 : K-05, L-04 ; CMP-01 : G13.

### IMP-03 · Deux handshakes distincts d'un même pair produisent deux valeurs d'observation distinctes

- **Exigence.** La résolution de l'observation du backend permet de distinguer deux handshakes consécutifs du même pair : un handshake postérieur à la référence produit une valeur strictement supérieure, même s'il survient dans la même unité de temps que le précédent.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `VIE-02` (obligation), `VIE-08` (obligation).
- **Argument de nécessité.** Le commit exige une séquence « strictement supérieure ». Si deux handshakes rapprochés portent la même valeur brute, l'égalité est un faux négatif : sûr, mais le chemin nominal et le renouvellement deviennent inatteignables pour ces traces. Condition de non-vacuité de l'antécédent d'ETAT-03.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-15`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1603-1604, SHA `fced071d` : « valeur non nulle. Le commit exige une séquence strictement supérieure. Une »
  - `C-12.3-61`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1970-1976, SHA `fced071d` : « La règle est donc explicite : **lors d'un renouvellement, Orion force un »
- **Statut.** plausible. Une lecture raisonnable du critère « strictement supérieure » la requiert pour que l'étape 8 soit satisfaisable. La sûreté n'en dépend pas (faux négatif), la vivacité et l'atteignabilité oui. La résolution réelle du noyau et de WireGuard-NT n'est pas visible dans le dépôt.
- **Non-circularité.** Condition sur la granularité de l'observable, non sur le commit : elle ne dit rien de l'appartenance du handshake au candidat.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18` ; questions `Q-01`. HYP-18 demande de déclarer la provenance et le retard, pas la résolution.
- **Rust (AUD-08).** écarts D-01, D-21. L'égalité de deux valeurs donne `false` côté gateway (H/protocol.rs:532-536) ; Orion compare `age <= elapsed` (B/negotiation.rs:486-489). La résolution de `last_handshake` est à observer sur cible (AUD-08 §5).
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse d'atteignabilité du modèle (non-vacuité), déclarée par backend ; mesure sur cible (EXP-01, EXP-02) pour la résolution.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-12`, `TIM-06`, `EXP-01`, `EXP-02`.
- **Indices exploités.** AUD-03 : K-05.

### IMP-04 · En static_psk, la preuve de handshake n'atteste pas la détention de la clé WireGuard par le requérant

- **Exigence.** En mode `static_psk`, le candidat est identique au PSK déjà posé : un handshake observé après la pose peut provenir de la session légitime du pair sans que le requérant y participe. Aucune propriété ne peut donc s'appuyer sur la preuve de handshake pour attribuer ce handshake à la transaction du requérant dans ce mode ; la revendication « le commit exige la clé privée WireGuard » est restreinte à `ml_kem`.
- **Famille.** `state-invariant`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `C-17.1-19` (ligne du §17), `C-17.1-27` (ligne du §17), `MEN-15` (scénario).
- **Argument de nécessité.** Le contrat appuie l'attribution du handshake sur le fait que WireGuard mélange le candidat dans chaque handshake nouveau. En `static_psk` le candidat est la valeur déjà configurée : cette attribution tombe, et la garde « une identité privée de la clé WireGuard ne peut jamais committer » ne vaut plus.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-21`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1608-1612, SHA `fced071d` : « aussi la clé privée WireGuard et le candidat. »
  - `C-13-93`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2332-2333, SHA `fced071d` : « une pose candidate, mais jamais la committer ni relever le plancher. »
  - `C-12.1-16`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1783, SHA `fced071d` : « | pair gateway → client, 25 s | garantit les handshakes que la gateway observe | »
- **Statut.** nécessaire. La propriété est fausse en `static_psk` sans cette restriction : la gateway pose elle-même un keep-alive de 25 s qui garantit des handshakes réguliers du pair légitime.
- **Scénario où la propriété tombe.** Pair `static_psk` connecté. Un attaquant muni des clés TLS et ML-DSA du client et du PSK statique (secret de configuration que le client partage avec la gateway, et que l'engagement HMAC exige), mais sans la clé WireGuard, déclenche une négociation en observant le WAN. La pose réinstalle le PSK déjà en place, le client légitime rekeye dans la fenêtre de 45 s, la gateway lit une valeur supérieure et signe le commit : l'énoncé de la ligne 2332-2333 est faux pour ce mode. Sans le PSK statique, l'engagement échoue avant la pose (étape 5) et le scénario ne se produit pas.
- **Non exclu par un texte.** §12.2 (« prouve le handshake ») et l'étape 8 ne restreignent pas la garde au mode `ml_kem` ; DEC-12 impose deux énoncés par mode sans que le contrat le dise.
- **Non-circularité.** La restriction délimite la portée de ETAT-03 par mode ; elle ne reformule pas l'obligation et n'établit pas le résultat en `ml_kem`, qui dépend de IMP-01 et IMP-02.
- **Recouvrement** (partiel). Avec hypothèses `HYP-09` ; questions `Q-03` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). DEC-12 sépare fraîcheur et appartenance « par mode » ; AUD-03 K-07 relève l'absence de grille objet par mode dans le contrat. Le texte du contrat ne porte pas la restriction.
- **Rust (AUD-08).** écarts D-03. En `static_psk` le candidat égale le PSK déjà configuré (AUD-08 orion §3, K/key_negotiation.rs:453-457) : « la preuve ne change rien ».
- **Devenir proposé** (non décidé) : `propriete`. Énoncés ETAT-03 séparés par mode (DEC-12) : appartenance au candidat en `ml_kem` seulement ; en `static_psk`, propriété de vivacité du pair seulement ; limite documentée pour la revendication de la ligne 2332-2333.
- **Lots du registre.** `PROP-ETAT`, `TLA-04`, `TAM-08`, `SPEC-HYPOTHESES`.
- **Indices exploités.** AUD-03 : K-07, K-05.

### IMP-05 · La pose d'un PSK n'altère ni la session ni le PSK des autres pairs, et la configuration runtime reflète le backend

- **Exigence.** L'installation du candidat d'un pair ne modifie ni le PSK, ni la session, ni l'état d'un autre pair du même plan de données ; la configuration runtime en mémoire que le contrôleur projette dans le backend est identique à l'état réel du backend pour tous les pairs au moment de chaque synchronisation.
- **Famille.** `state-invariant`, composant `wireguard`.
- **Propriétés qui en dépendent.** `IDE-02` (obligation), `ETAT-01` (obligation), `ETAT-07` (obligation).
- **Argument de nécessité.** La garantie « un pair admis ne peut modifier, retirer ni renouveler le slot d'un autre pair » suppose que la pose d'un pair n'a pas d'effet de bord. La pose modifie la configuration runtime en mémoire et le noyau : si la synchronisation réapplique la valeur mémorisée de tous les pairs, une valeur périmée d'un autre pair serait réinstallée.
- **Énoncés écrits qui la présupposent.**
  - `C-13-65`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2291-2292, SHA `fced071d` : « modifie la configuration runtime en mémoire, le pair WireGuard du backend et le »
  - `C-11.1-31`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1557-1559, SHA `fced071d` : « verrou, mais toute écriture backend est validée par un compare-and-swap sur la »
- **Statut.** plausible. Une lecture raisonnable de la garantie d'isolation entre pairs la requiert ; le contrat parle d'un sérialiseur par pair, pas de la granularité de l'écriture backend.
- **Non-circularité.** Invariant de cohérence mémoire-backend ; IDE-02 et ETAT-01 portent la propriété d'identité et de propriété du slot, qu'il ne reformule pas.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`. HYP-18 ne mentionne que l'observation et l'acquittement d'une opération, non l'effet sur les autres pairs.
- **Rust (AUD-08).** écarts D-18, D-27. `wg_config` projette tous les pairs avec leur PSK en mémoire puis `sync_peers` (O/data_plane.rs:36-65, 333-345, AUD-08 gateway §2) ; un verrou global tient pendant l'attente backend (D-18).
- **Devenir proposé** (non décidé) : `hypothese`. Invariant de modèle « une synchronisation ne change que le pair visé » ; propriété TLA+ de non-interférence.
- **Lots du registre.** `SPEC-STATE`, `TLA-02`, `TLA-03`, `RUST-04`.
- **Indices exploités.** AUD-07 : E-01.

### IMP-06 · Un pair sous keep-alive de 25 s produit un handshake observable au moins toutes les 150 s tant qu'il répond

- **Exigence.** Pour un pair négocié dont la gateway pose un keep-alive de 25 s, tant que le pair répond, WireGuard (noyau Linux et WireGuard-NT) produit un handshake aboutissant au plus toutes les 150 s ; les temporisations de WireGuard (rekey à 120 s, abandon à 180 s) encadrent les seuils de 150 s et 300 s.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `VIE-06` (obligation), `VIE-07` (obligation), `C-17.1-22` (ligne du §17), `C-17.1-23` (ligne du §17), `MEN-19` (scénario).
- **Argument de nécessité.** Les deux seuils de vivacité lisent l'âge du dernier handshake. Si un tunnel sain peut rester plus de 150 s sans handshake, Orion renégocie un tunnel sain ; si le seuil de 300 s est atteint sur un pair vivant, la gateway détruit son PSK.
- **Énoncés écrits qui la présupposent.**
  - `C-12.1-19`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1788-1791, SHA `fced071d` : « 25 secondes vers chaque pair négocié, elle provoque un rekey environ toutes les »
  - `C-12.4-15`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2081, SHA `fced071d` : « Cette récupération suppose un keep-alive persistant. Cette hypothèse n'est pas »
  - `C-04.5-26`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 764-766, SHA `fced071d` : « se lisent tous deux sur le plan de données. Ils encadrent les 180 secondes au »
- **Statut.** à confirmer. Le contrat énonce la conséquence (« un rekey environ toutes les deux minutes ») comme garantie de sa propre configuration, mais elle repose sur des temporisations de WireGuard que le dépôt ne fixe pas (README AUD-01 11-15, point 5) et que la section correspondante de CMP-01 (G13) n'a pas lue. Non vérifiable dans le dépôt.
- **Non-circularité.** Hypothèse sur la cadence des handshakes d'un composant tiers ; VIE-06 est la propriété de retrait à 300 s, qui en dépend sans la contenir. Les deux ne sont pas équivalentes : VIE-06 reste fausse si la récupération est mal bornée.
- **Recouvrement** (partiel). Avec hypothèses `HYP-15`, `HYP-08`, `HYP-16` ; questions `Q-06`. HYP-15 parle des bornes d'horloge et de compteur, HYP-16 de progression réseau ; la cadence des rekeys sous keep-alive n'est dans aucune. Le point « keep-alive posé par la gateway » est écrit (l. 1783-1791) mais porté par aucune obligation (AUD-03 lacune 1) ; renvoi AUD-04 RN-27 fusionné ici.
- **Rust (AUD-08).** Aucun écart numéroté. Le poseur du keep-alive n'est pas cartographié par AUD-08 ; les valeurs 120 s et 180 s sont celles de WireGuard et ne sont pas fixées dans le code lu.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse HYP-15 étendue ou nouvelle hypothèse « cadence de rekey » par backend ; mesure EXP-12 ; obligation à ajouter pour le keep-alive (AUD-03 lacune 1).
- **Lots du registre.** `SPEC-HYPOTHESES`, `TIM-05`, `TIM-08`, `EXP-12`, `TLA-12`.
- **Indices exploités.** AUD-03 : lacune-1 ; CMP-01 : G13.

### IMP-07 · La réinscription du pair provoque un handshake dans le délai de confirmation

- **Exigence.** Lors d'un renouvellement, le retrait puis la réinscription du pair par Orion provoque effectivement l'initiation d'un handshake WireGuard dans le délai de confirmation (au plus 45 s), sur le noyau Linux et sur WireGuard-NT, sans autre trafic ni geste de l'utilisateur.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `VIE-02` (obligation), `VIE-08` (obligation), `VIE-09` (obligation).
- **Argument de nécessité.** L'étape 8 n'est satisfaisable en renouvellement que si un handshake survient ; le contrat l'obtient par la réinitialisation de session. Sans cette exigence le renouvellement échoue systématiquement et le scénario nominal de VIE-08 est inatteignable pour le renouvellement.
- **Énoncés écrits qui la présupposent.**
  - `C-12.3-61`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1970-1976, SHA `fced071d` : « La règle est donc explicite : **lors d'un renouvellement, Orion force un »
  - `C-12.3-59`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1963-1965, SHA `fced071d` : « la configuration d'un pair ne réinitialise pas sa session. Orion attendrait donc »
  - `C-12.3-84`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2004-2005, SHA `fced071d` : « Tout ce qui précède est un raisonnement sur le comportement de WireGuard, pas »
- **Statut.** à confirmer. Le contrat déclare lui-même le raisonnement « conditionnel » et la mesure V1 non faite : l'hypothèse est donc écrite comme limite (§20.2), mais le texte ne dit pas que sans handshake spontané la réinscription en provoque un (keep-alive, trafic résiduel). AUD-04 B04a-25 (« critère jamais mesuré ») est fusionné ici.
- **Non-circularité.** Comportement du composant WireGuard après retrait-réinscription ; VIE-02 porte l'accord et le respect de l'ancien propriétaire, que l'exigence ne reformule pas.
- **Recouvrement** (partiel). Avec hypothèses `HYP-09`, `HYP-18`, `HYP-16`. Le critère V1 (§12.3, §20.2) est une limite documentée, non une HYP du catalogue ; le catalogue classe VIE-09 en nature Cible.
- **Rust (AUD-08).** écarts D-34, D-39. Le renouvellement retire puis réinscrit le pair (B/wireguard.rs:990-993) et attend en boucle de 250 ms ; l'effet sur `last_handshake` n'est pas visible dans les fichiers lus (AUD-08 orion §3).
- **Devenir proposé** (non décidé) : `limite`. Limite documentée reprise par EXP-03 et EXP-12 ; le verdict de VIE-02 et VIE-08 pour le renouvellement reste conditionnel à la mesure V1.
- **Lots du registre.** `TLA-09`, `EXP-01`, `EXP-02`, `EXP-03`, `EXP-12`.
- **Indices exploités.** AUD-03 : K-06.

### IMP-08 · Sans session valide, WireGuard n'émet rien en clair et le routage capturé persiste pendant la désynchronisation

- **Exigence.** Lorsque les deux bouts n'ont pas le même PSK, ou que la montée de l'interface échoue en cours de route, aucun paquet n'est émis en clair vers l'interface physique : l'adaptateur WireGuard et les routes qu'il capture restent en place jusqu'à une action explicite de l'utilisateur.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `VIE-09` (obligation), `C-17.1-26` (ligne du §17), `MEN-21` (scénario).
- **Argument de nécessité.** Le contrat justifie l'absence de fuite par le rejet des paquets par WireGuard pendant la désynchronisation. Cette justification suppose à la fois le comportement de rejet de WireGuard et la persistance des routes capturées, y compris après un échec partiel de la configuration.
- **Énoncés écrits qui la présupposent.**
  - `C-11.4-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1656-1658, SHA `fced071d` : « l'adaptateur monté ; les paquets sont rejetés par WireGuard ; il n'y a pas de »
  - `C-11.4-05`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1658, SHA `fced071d` : « fuite vers l'interface physique. »
- **Statut.** plausible. Une lecture raisonnable de VIE-09 (« protection de routage annoncée ») la requiert ; AUD-03 relève que le mécanisme « adaptateur conservé, paquets rejetés » n'est énoncé par aucune obligation (ligne partielle 17.1-26).
- **Non-circularité.** Comportement du plan de données et du routage ; VIE-09 est la propriété d'état d'Orion après échec de négociation, dont cette hypothèse est une condition de réalisation, non une paraphrase.
- **Recouvrement** (partiel). Avec hypothèses `HYP-08`. HYP-08 couvre l'authentification et l'intégrité du tunnel, non l'absence d'émission en clair ni le maintien des routes ; MEN-27 renvoie ces garanties aux essais sur cible (EXP-09).
- **Rust (AUD-08).** Aucun écart numéroté. Un échec de `backend.up` laisse un état « indéterminé (interface créée, configuration échouée) » et aucune restauration du PSK précédent (AUD-08 orion §4, B/negotiation.rs:450-453). Non lu : la persistance des routes.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur le comportement du plan de données et du routage en échec partiel ; essais EXP-09.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-09`, `EXP-09`, `RUST-10`.
- **Indices exploités.** AUD-03 : K-06 ; AUD-02 : A-V4-71.

### IMP-09 · Un PSK qui change sur la même paire WireGuard est couvert par l'analyse de sécurité de WireGuard

- **Exigence.** Les résultats de sécurité invoqués pour WireGuard avec PSK s'appliquent à une paire dont le PSK est renouvelé (rekey de session, renouvellement à 80 % de 24 h, rollback vers l'ancien PSK) et dérivé d'une KDF au lieu d'être tiré uniformément une fois par paire.
- **Famille.** `crypto-composition`, composant `wireguard`.
- **Propriétés qui en dépendent.** `CLE-02` (obligation), `MEN-13` (scénario), `MEN-28` (scénario).
- **Argument de nécessité.** La revendication de protection du premier handshake et d'isolation entre transactions repose sur des modèles de WireGuard où le PSK est un secret fixé par paire. Le protocole change ce secret à chaque transaction sur une paire qui garde ses clés statiques.
- **Énoncés écrits qui la présupposent.**
  - `C-12.1-11`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1761-1763, SHA `fced071d` : « temporisations ; il ne remplace jamais le PSK configuré, qui entre dans chaque »
  - `C-12.2-44`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1862-1863, SHA `fced071d` : « restauration, jusqu'à la signature du commit. Il n'y a jamais deux PSK valides »
- **Statut.** à confirmer. CMP-01 relève les trous G1 (PSK issu d'une KDF) et G4 (PSK renouvelé) : aucune source lue ne traite le cas. Le contrat ne l'énonce pas comme hypothèse.
- **Non-circularité.** Hypothèse de composition sur un composant tiers ; CLE-02 est la propriété de confidentialité et d'isolation du protocole, qui reste à établir sous cette hypothèse.
- **Recouvrement** (partiel). Avec hypothèses `HYP-09`, `HYP-14` ; questions `Q-03`. HYP-14 vise l'extraction et la séparation de HKDF, HYP-09 le PSK sélectionné par un handshake ; ni l'une ni l'autre ne couvre la rotation du PSK d'une même paire. Trous CMP-01 : G1, G4 (G6 écarté, voir notions_gaps).
- **Rust (AUD-08).** Aucun écart numéroté. AUD-08 ne traite pas la composition.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse nommée portée par CMP-03 et validée par CMP-04 ; hérite des verdicts conditionnels de DEC-11.
- **Lots du registre.** `CMP-02`, `CMP-03`, `CMP-04`, `TAM-06`, `TAM-12`.
- **Indices exploités.** CMP-01 : G1, G1b, G4 ; AUD-02 : A-V4-145.

### IMP-10 · ML-KEM lie le chiffré au secret partagé, ce qui justifie l'absence du chiffré dans info

- **Exigence.** ML-KEM-1024, pour des clés honnêtes, lie le secret partagé au chiffré (liaison K-CT) : un chiffré différent de celui que la gateway a produit ne conduit pas au même secret chez Orion.
- **Famille.** `crypto-composition`.
- **Propriétés qui en dépendent.** `AUT-01` (obligation), `CLE-01` (obligation), `C-17.1-03` (ligne du §17).
- **Argument de nécessité.** Le contrat justifie l'exclusion du chiffré de `info` par sa liaison au secret ML-KEM « et » à la signature de la réponse. La deuxième justification suffit si ML-DSA est sûr ; la première est un présupposé sur ML-KEM que HYP-03 ne nomme pas.
- **Énoncés écrits qui la présupposent.**
  - `C-10.2-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1503-1504, SHA `fced071d` : « Le ciphertext n'est pas ajouté à `info` : il est déjà lié au secret ML-KEM et à »
- **Statut.** à confirmer. Pour 17.1-03 la signature de la réponse suffit sous HYP-02 : l'exigence n'est donc pas nécessaire à la propriété de substitution, mais à la justification écrite et à CLE-01 si la clé de signature est compromise. CMP-01 G11 : ML-KEM est LEAK-BIND mais pas MAL-BIND (résumé seulement).
- **Non-circularité.** Propriété de la primitive ; AUT-01 est l'accord injectif sur les messages signés, qui n'en est pas la reformulation.
- **Recouvrement** (partiel). Avec hypothèses `HYP-03`, `HYP-02`. HYP-03 parle de confidentialité du secret partagé, non de liaison ; trou CMP-01 G11.
- **Rust (AUD-08).** Aucun écart numéroté. Non traité par AUD-08.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse de liaison ML-KEM précisée par CMP-02, ou suppression de la justification redondante par amendement.
- **Lots du registre.** `CMP-02`, `CMP-04`, `TAM-03`, `TAM-04`.
- **Indices exploités.** CMP-01 : G11.

### IMP-11 · Le socket de négociation épinglé à l'interface physique n'est pas capté par les routes du tunnel

- **Exigence.** Le socket UDP de négociation, ouvert avant la montée de l'interface WireGuard et épinglé à l'interface de négociation, ne migre pas vers une route capturée par le tunnel pendant la transaction, sur Linux et sur Windows.
- **Famille.** `third-party`, composant `os-network`.
- **Propriétés qui en dépendent.** `C-17.1-01` (ligne du §17), `VIE-01` (obligation), `OBS-05` (obligation), `MEN-27` (scénario).
- **Argument de nécessité.** La protection du premier handshake exige que la négociation précède tout trafic WireGuard et ne traverse pas le tunnel qu'elle sert à protéger. Le contrat l'obtient par l'épinglage du socket et suppose que l'épinglage tient.
- **Énoncés écrits qui la présupposent.**
  - `C-13-08`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2212-2214, SHA `fced071d` : « négociation. Le socket est préparé **avant** la montée de l'interface WireGuard, »
  - `C-20.2-37`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 3010-3011, SHA `fced071d` : « - comportement réseau d'une installation publique : Retry, fragmentation du »
- **Statut.** à confirmer. La clause est écrite ; son présupposé (comportement de la pile QUIC et du routage de l'OS) est renvoyé aux essais cibles au §20.2. AUD-03 lacune 2 (C-13-07, C-13-08) la relève comme non portée par une obligation.
- **Non-circularité.** Condition d'environnement sur la pile réseau ; 17.1-01 et VIE-01 sont des propriétés du protocole qui en dépendent.
- **Recouvrement** (partiel). Avec hypothèses `HYP-01`. HYP-01 porte sur le canal QUIC/mTLS honnête ; MEN-27 et OBS-05 renvoient routage et pare-feu aux essais sans le traiter comme hypothèse.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur routage et épinglage de socket par plateforme ; EXP-09 pour les mesures.
- **Lots du registre.** `SPEC-INTERFACES`, `EXP-07`, `EXP-09`.
- **Indices exploités.** AUD-03 : lacune-2.

### IMP-12 · Le PSK négocié ne survit pas dans le noyau à l'arrêt de heliosd, ou les bornes de vie sont suspendues pendant la panne

- **Exigence.** Entre l'arrêt (arrêt ordinaire ou plantage) de `heliosd` et son redémarrage, le PSK négocié posé dans le noyau est soit retiré, soit tenu pour hors borne : l'échéance de 24 h, le plafond de 100 Gio et la récupération à 300 s ne sont appliqués que par le processus qui porte le slot.
- **Famille.** `restart-cancel`, composant `os-network`.
- **Propriétés qui en dépendent.** `C-17.1-21` (ligne du §17), `VIE-03` (obligation), `ETAT-08` (obligation), `MEN-30` (scénario).
- **Argument de nécessité.** Le contrat dit que le redémarrage vide les slots au démarrage et que l'âge n'est pas persisté. Pendant l'arrêt, le noyau peut conserver le PSK et continuer à rekeyer avec lui : la borne de 24 h ne tient que si l'arrêt ne dure pas.
- **Énoncés écrits qui la présupposent.**
  - `C-12.5-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2122-2124, SHA `fced071d` : « **tous les slots négociés sont donc vidés au démarrage**. Le mécanisme »
  - `C-12.3-101`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2042-2045, SHA `fced071d` : « L'âge d'un PSK n'est **pas persisté** : il vit dans l'état runtime de la »
- **Statut.** à confirmer. Lecture raisonnable : le texte décrit le vidage au démarrage sans dire ce que devient le noyau pendant l'arrêt ; la réponse dépend de la durée de vie de l'interface WireGuard par rapport à `heliosd` (non lue).
- **Non-circularité.** Condition sur le cycle de vie du plan de données ; VIE-03 est la borne de vie, qui en dépend sans la reformuler.
- **Recouvrement** (partiel). Avec hypothèses `HYP-16` ; questions `Q-08`. MEN-18 et MEN-30 posent la panne du processus ; ETAT-08 porte le redémarrage. Q-08 traite la durabilité des états persistants, non l'état du noyau pendant l'arrêt.
- **Rust (AUD-08).** Aucun écart numéroté. Le démarrage reconstruit les slots depuis `network` (H/server.rs:42-50, AUD-08 gateway §8) ; la vie de l'interface noyau pendant l'arrêt n'est pas lue.
- **Devenir proposé** (non décidé) : `limite`. Hypothèse de disponibilité (HYP-16) ou limite documentée ; mesure EXP-06 (persistance après crash) pour l'état du noyau.
- **Lots du registre.** `TLA-07`, `TIM-03`, `EXP-06`, `EXP-12`.

### IMP-13 · Les écritures de network.toml sont sérialisées et ne réécrivent pas un plancher plus bas que le plancher durable

- **Exigence.** Toute écriture du fichier qui porte le plancher (élévation au commit, `peer add` ou `peer remove`, API, réécriture de `heliosd run`) lit l'état courant du fichier sous exclusion mutuelle avec les autres écrivains, et aucune écriture ultérieure ne fait redescendre le plancher persisté à partir d'une vue antérieure ou expurgée.
- **Famille.** `storage`.
- **Propriétés qui en dépendent.** `ETAT-04` (obligation), `ETAT-08` (obligation), `ETAT-09` (obligation), `C-17.1-27` (ligne du §17), `MEN-18` (scénario), `MEN-26` (scénario).
- **Argument de nécessité.** ETAT-04 exige un plancher durable avant la signature ; ETAT-08 et ETAT-09 exigent qu'il survive au redémarrage. Cela suppose que le fichier où il est persisté n'est pas ensuite réécrit à un niveau inférieur par un autre chemin qui l'a lu avant l'élévation. Le contrat ne traite que le hot-reload, en mémoire.
- **Énoncés écrits qui la présupposent.**
  - `C-14-07`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2356-2357, SHA `fced071d` : « Un commit réussi élève le plancher au mode utilisé, et la persistance précède la »
  - `C-14-09`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2359-2362, SHA `fced071d` : « Le plancher ne redescend pas par hot-reload : la relecture de configuration »
  - `C-P-115`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 186-187, SHA `fced071d` : « chargement, et `heliosd run` le réécrit avant son premier chargement : un »
  - `C-P-101`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 161-163, SHA `fced071d` : « nouveau `network.toml` : l'orchestrateur retire le pair du plan de données et »
- **Statut.** nécessaire. ETAT-08 et ETAT-09 sont faux sans elle dès que deux écrivains coexistent ; le contrat en nomme plusieurs (commit, `heliosd run`, `peer remove`, API ou fichier) sans les sérialiser entre eux.
- **Scénario où la propriété tombe.** `helios peer add` lit `network.toml` (plancher du pair P = `static_psk`) puis attend. Le pair P commite en `ml_kem` : le plancher `ml_kem` est écrit et synchronisé, le commit est signé. `peer add` termine et réécrit le fichier entier à partir de sa lecture ancienne : le plancher de P redescend à `static_psk` sur disque. Le runtime garde `ml_kem` (adoption au hot-reload), mais au redémarrage suivant le plancher durable manque : un client réseau peut redescendre à `static_psk`.
- **Non exclu par un texte.** §11.1 point 4 et §14 ne parlent que de l'adoption en mémoire par le hot-reload (l. 1574-1576, 2359-2362) ; la synchronisation disque du plancher (l. 1593-1594) ne dit rien d'un second écrivain. La règle du dépôt qui interdit de reconstruire le fichier depuis une vue expurgée (AGENTS.md) n'est pas une source normative du contrat.
- **Non-circularité.** ETAT-04 porte l'ordre persistance avant signature, ETAT-08 la conservation au redémarrage : l'exigence ajoute l'absence d'écriture concurrente régressive, qui ne découle d'aucune des deux et que le modèle doit représenter explicitement (écrivains multiples).
- **Recouvrement** (partiel). Avec hypothèses `HYP-05`, `HYP-11` ; questions `Q-08`. HYP-05 ne couvre que la survie d'une écriture durable ; HYP-11 et Q-08 traitent la restauration d'un instantané et l'altération hors contrat, pas l'écrasement par un écrivain légitime concurrent. MEN-26 distingue panne et restauration administrative.
- **Rust (AUD-08).** Aucun écart numéroté. L'élévation passe par `save_projected` sous le verrou d'écriture de `network`, distinct du verrou `transactions` (AUD-08 gateway §8, T-13). Les autres écrivains de `network.toml` ne sont pas cartographiés.
- **Devenir proposé** (non décidé) : `propriete`. Propriété d'état persistant à prouver en TLA+ avec écrivains multiples (TLA-06) ; ou hypothèse explicite d'écrivain unique si le contrat le décide.
- **Lots du registre.** `SPEC-STATE`, `TLA-06`, `TLA-07`, `TLA-08`, `EXP-06`.
- **Indices exploités.** AUD-02 : A-V4-88, A-V4-89, A-V4-105.

### IMP-14 · Les opérations backend d'un même pair s'exécutent dans l'ordre d'émission, sans dépassement entre émission et effet

- **Exigence.** Pour un pair donné, deux opérations backend validées par compare-and-swap sont exécutées par le backend dans l'ordre de leur validation : une opération émise plus tard ne prend pas effet avant une opération émise plus tôt, même si le demandeur de la première a été annulé ou si son acquittement n'est pas reçu.
- **Famille.** `delivery`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-05` (obligation), `ETAT-07` (obligation), `VIE-04` (obligation), `MEN-16` (scénario), `MEN-17` (scénario).
- **Argument de nécessité.** Le compare-and-swap valide la génération à l'émission. Il ne prévient pas une inversion entre émission et effet : si la restauration du rollback dépasse la pose en vol, le backend garde le candidat alors que l'état logique est restauré.
- **Énoncés écrits qui la présupposent.**
  - `C-11.1-31`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1557-1559, SHA `fced071d` : « verrou, mais toute écriture backend est validée par un compare-and-swap sur la »
  - `C-11.3-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1648-1649, SHA `fced071d` : « La restauration réinstalle le PSK précédent ou vide le slot. Le backend restaure »
  - `C-11.1-46`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1577-1578, SHA `fced071d` : « 5. Un rollback n'est exécuté que si l'état est encore `preparing` avec la même »
- **Statut.** nécessaire. ETAT-05 (restauration du slot précédent) est fausse sans elle sur une trace d'annulation après émission de la pose.
- **Scénario où la propriété tombe.** Pose du candidat émise ; Orion ferme la connexion avant l'acquittement. La garde de rollback est déclenchée et émet la restauration du PSK précédent. Si le backend exécute la restauration avant la pose en vol, la pose s'applique ensuite : le slot logique est restauré (`Empty` ou `configured_static`), le noyau porte le candidat que personne ne possède.
- **Non exclu par un texte.** La clause de compare-and-swap (l. 1557-1559) interdit à une opération « devenue obsolète » de toucher le backend mais ne dit rien des opérations déjà émises ; le préambule réunit vérification, écriture backend et insertion en « une seule section sérialisée » (l. 46-47), que l'annulation d'une tâche quitte alors que la requête est en vol ; MEN-16 pose le scénario (« une opération backend peut agir avant que son retour soit reçu ») sans l'exclure.
- **Non-circularité.** ETAT-05 énonce le résultat du rollback ; l'exigence porte sur l'ordonnancement du backend (file par pair), qui n'est ni déduite ni équivalente à ETAT-05 : on peut la fausser dans un modèle et obtenir le contre-exemple.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`, `HYP-06`. HYP-18 demande de déclarer « l'effet d'une réponse tardive » ; HYP-06 est l'ordonnancement des nettoyages exécutables. L'ordre relatif de deux écritures émises n'est dans aucune.
- **Rust (AUD-08).** écarts D-27, D-18, D-26. Une requête envoyée est exécutée même si le demandeur est détruit ; les écritures passent par un canal `mpsc` consommé par l'orchestrateur (O/data_plane.rs:358, AUD-08 gateway §2), ce qui donne l'ordre FIFO ; la génération est incrémentée après l'écriture backend (D-27).
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur l'ordre de livraison et d'exécution des écritures backend par pair ; expérience EXP-05 (annulation après effet backend) ; hypothèse de modèle FIFO par pair.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-03`, `TLA-05`, `RUST-04`, `EXP-05`.
- **Indices exploités.** AUD-03 : K-04.

### IMP-15 · Une écriture backend sur plusieurs pairs est appliquée entièrement ou restaurée, et l'échec de restauration est détecté

- **Exigence.** L'opération de synchronisation du backend est tout-ou-rien du point de vue du pair visé, et la restauration que le backend exécute en cas d'échec ne peut elle-même échouer sans que l'échec soit détectable par le contrôleur et conserve une responsabilité de nettoyage.
- **Famille.** `atomicity`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-02` (obligation), `ETAT-05` (obligation), `VIE-08` (obligation), `MEN-16` (scénario).
- **Argument de nécessité.** Le contrat écrit que « le backend restaure aussi son état en cas d'échec de `sync_peers` » sans dire ce qu'il advient si la restauration échoue. ETAT-05 exige une responsabilité de nettoyage persistante, que le contrat ne porte par aucune clause (AUD-03 K-04).
- **Énoncés écrits qui la présupposent.**
  - `C-11.3-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1648-1649, SHA `fced071d` : « La restauration réinstalle le PSK précédent ou vide le slot. Le backend restaure »
  - `C-13-65`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2290-2292, SHA `fced071d` : « modifie la configuration runtime en mémoire, le pair WireGuard du backend et le »
- **Statut.** à confirmer. Lecture raisonnable de ETAT-05 et ETAT-02 : le texte suppose la restauration réussie ; le comportement sur échec n'est écrit nulle part (AUD-08 D-26).
- **Non-circularité.** Condition sur le backend ; ETAT-05 est la propriété sur le slot et sur la responsabilité de nettoyage.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`, `HYP-06`. HYP-18 admet les échecs ; ETAT-05 et VIE-08 exigent le nettoyage et la sortie de `preparing`, sans clause de corps (AUD-03 K-04).
- **Rust (AUD-08).** écarts D-26, D-24. Si la restauration backend échoue, le slot reste `Preparing`, le pair réservé, et seuls un retrait de pair ou un redémarrage le libèrent ; la garde est désarmée (D-26).
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur l'atomicité de `sync_peers` et la signalisation d'échec de restauration ; propriété TLA-05.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-03`, `TLA-05`, `EXP-05`.
- **Indices exploités.** AUD-03 : K-04.

### IMP-16 · L'état d'admission lu à la validation reste celui qui décide jusqu'à la signature du commit

- **Exigence.** Pour une transaction ouverte, soit l'état de confiance du client (génération de certificat, révocation, expiration) est stable de l'étape 8 de validation jusqu'à la signature du commit, soit sa dernière relecture avant la signature est exigée ; en l'absence de relecture, la transaction peut aboutir après la perte d'autorisation de son identité.
- **Famille.** `atomicity`, composant `astra`.
- **Propriétés qui en dépendent.** `IDE-03` (obligation), `ETAT-07` (obligation), `MEN-06` (scénario), `MEN-07` (scénario).
- **Argument de nécessité.** « L'état de confiance local commande l'admission » (MEN-06) et « seules les paires de génération prévues valent » (MEN-07) ne disent pas à quel instant l'état est lu. Le contrat ne relit que l'appartenance au `network.toml` et la génération runtime ; le sort d'une transaction en vol au franchissement d'une expiration ou d'une activation n'est pas écrit.
- **Énoncés écrits qui la présupposent.**
  - `C-13-41`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2260-2261, SHA `fced071d` : « 7. certificat PQ client signé par `CA-PQ` ; »
  - `C-13-42`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2261, SHA `fced071d` : « 8. empreinte du certificat PQ admise pour le pair ; »
  - `C-13-47`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2265-2266, SHA `fced071d` : « 12. **consommation atomique du challenge** et réservation de la génération, »
  - `C-P-101`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 163-167, SHA `fced071d` : « refuse dès lors toute pose de PSK pour lui. Le slot l'apprend sous le verrou »
- **Statut.** à confirmer. Recouvre entièrement Q-07 et les points AUD-07 P08, P13, P15, P18 (valeur « non spécifié ») : l'exigence manquante est de spécifier, non d'inférer. Pour `peer remove`, la relecture est écrite (préambule l. 163-167, point 1 du §11.1).
- **Non-circularité.** Exigence de cohérence entre deux instants de lecture ; IDE-03 énonce l'appariement des générations à un point de décision, non la durée de validité de la lecture.
- **Recouvrement** (partiel). Avec questions `Q-07`. Q-07 est précisément la question des points de réévaluation ; E-01 et E-04 d'AUD-07 relèvent le silence sur le sérialiseur du commit client et sur l'étape de l'appariement.
- **Rust (AUD-08).** écarts D-12. Aucune relecture du registre ni des épingles entre `verify_against` et la pose, ni jusqu'au commit ; seules l'appartenance à `network.peers` et la génération sont relues (D-12, AUD-08 gateway §7).
- **Devenir proposé** (non décidé) : `ifc`. Contrat d'interface IFC-02 (états de confiance visibles et instants de lecture) ; propriété TLA-08.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-08`, `TAM-09`, `TIM-07`.
- **Indices exploités.** AUD-03 : L-07 ; AUD-07 : P08, P13, P15, P18, E-01, E-04, E-07.

### IMP-17 · Orion lit un instantané stable de l'état de confiance de la gateway pendant une transaction

- **Exigence.** L'état de confiance de la gateway (leaf active et suivante, pin, `activation_at`) que lit Orion à l'ouverture, à la vérification de la réponse et à la vérification du commit est le même instantané du profil pendant toute la transaction ; une mise à jour de confiance concurrente n'est appliquée qu'entre transactions.
- **Famille.** `atomicity`, composant `astra`.
- **Propriétés qui en dépendent.** `IDE-03` (obligation), `FRA-03` (obligation), `MEN-07` (scénario).
- **Argument de nécessité.** La vérification d'Orion contre « l'état actif/suivant du profil » ne dit pas si cet état est relu entre l'ouverture du canal, la réponse et le commit. Si le profil change entre ces instants, la leaf vérifiée peut ne plus être celle qui a servi au mTLS.
- **Énoncés écrits qui la présupposent.**
  - `C-13-71`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2300-2303, SHA `fced071d` : « l'autorisation de son empreinte dans l'état actif/suivant du profil et la »
- **Statut.** à confirmer. Recouvre Q-07 et AUD-07 P03, P10, P16, P19 (« non spécifié ») ; aucun texte ne fixe l'instant de lecture côté Orion (AUD-07 E-02).
- **Non-circularité.** Condition de cohérence de lecture côté Orion ; IDE-03 n'énonce pas la stabilité de l'instantané.
- **Recouvrement** (partiel). Avec hypothèses `HYP-10` ; questions `Q-07`. HYP-10 porte l'ancre confirmée hors bande, non la mise à jour de l'état actif/suivant.
- **Rust (AUD-08).** écarts D-42. La négociation compare à la seule leaf du profil ; l'état de confiance actif/suivant n'est lu que par l'inventaire, la récupération et la mise à jour de confiance (D-42, AUD-08 orion §10).
- **Devenir proposé** (non décidé) : `ifc`. IFC-02, côté Orion ; propriété TLA-08.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-08`, `TAM-09`.
- **Indices exploités.** AUD-03 : L-07 ; AUD-07 : P03, P10, P16, P19, E-02.

### IMP-18 · Un slot ml_kem committé survit à la fin de la génération de certificat qui l'a négocié

- **Exigence.** L'expiration, le remplacement ou la promotion d'une génération de certificat, et la révocation d'un objet signé sans `peer remove`, ne retirent pas le PSK `ml_kem` committé : le slot subsiste jusqu'à l'une des six causes de retrait, soit au plus 24 h après la pose.
- **Famille.** `state-invariant`, composant `astra`.
- **Propriétés qui en dépendent.** `ETAT-07` (obligation), `MEN-28` (scénario), `MEN-07` (scénario).
- **Argument de nécessité.** Les scénarios d'identité « désormais retirée » (MEN-28) supposent un effet de la révocation sur le PSK. La liste fermée du contrat ne contient aucun événement de certificat : seule la voie `peer remove` coupe le slot.
- **Énoncés écrits qui la présupposent.**
  - `C-12.2-11`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1819-1820, SHA `fced071d` : « les cas suivants, et seulement ceux-là : »
  - `C-12.2-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1826, SHA `fced071d` : « | révocation d'admission (`helios peer remove`) | pair retiré | — | »
- **Statut.** à confirmer. Lecture littérale de la liste fermée (AUD-07 P22, E-05) ; l'intention pour `not_after` et pour la révocation par objet signé n'est pas écrite (E-06). Le §17.3 pose « retirer un accès se fait par `helios peer remove` ».
- **Non-circularité.** Précise ce que la liste de causes de retrait implique pour les événements de certificat ; ETAT-07 porte la non-restauration d'un pair retiré, non la durée de vie d'un slot après perte d'autorisation.
- **Recouvrement** (partiel). Avec questions `Q-07`. Q-07 inclut le sort d'une transaction en vol ; la survie d'un slot committé relève des constats AUD-07 §8 (point 2). Hypothèse opérateur : le retrait d'un accès passe par `peer remove`.
- **Rust (AUD-08).** Aucun écart numéroté. Non traité par AUD-08.
- **Devenir proposé** (non décidé) : `limite`. Limite documentée ou règle de retrait à décider par AUD-GATE ; propriété TLA-08 selon la décision.
- **Lots du registre.** `SPEC-ADVERSARY`, `TLA-08`, `TAM-09`.
- **Indices exploités.** AUD-03 : lacune-4, K-08 ; AUD-07 : P22, E-05, E-06 ; AUD-02 : A-V4-124.

### IMP-19 · Orion mène au plus une négociation à la fois par profil, et « sa transaction courante » est bien définie

- **Exigence.** Pour un profil donné, Orion n'a qu'une transaction en cours (première connexion, renouvellement, réparation sur handshake vieilli ou reconnexion) : deux négociations ne s'entrelacent ni sur l'adaptateur ni sur le reçu détenu, et le reçu précédent n'est remplacé qu'au commit de la suivante.
- **Famille.** `mutual-exclusion`.
- **Propriétés qui en dépendent.** `ETAT-06` (obligation), `VIE-02` (obligation), `VIE-07` (obligation).
- **Argument de nécessité.** ETAT-06 demande qu'Orion n'accepte un commit que pour « sa transaction courante » ; la sérialisation des négociations d'Orion n'est écrite que pour l'action manuelle de renouvellement. Les déclencheurs (utilisateur, vieillissement, échéance) peuvent sinon se croiser.
- **Énoncés écrits qui la présupposent.**
  - `C-12.3-45`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1934-1935, SHA `fced071d` : « `ml_kem` et désactivée tant qu'un renouvellement est en cours, de son départ à »
  - `C-12.5-30`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2172-2175, SHA `fced071d` : « Le reçu précédent reste détenu jusqu'au commit de son remplaçant. Une »
- **Statut.** plausible. Lecture raisonnable de « transaction courante » ; le contrat ne définit pas ce que serait l'ensemble des transactions concurrentes d'Orion.
- **Non-circularité.** Exigence d'exclusion côté client ; ETAT-06 énonce la règle d'acceptation du commit, qui la présuppose sans la reformuler.
- **Recouvrement** (aucun).  Aucune HYP ni question ne vise la concurrence côté Orion ; le catalogue ne la mentionne que pour la gateway.
- **Rust (AUD-08).** écarts D-41. Le chemin initial n'a aucune garde et `abort_task` annule la tâche ; une connexion vers un autre profil jette le reçu sans `release` (D-41, AUD-08 orion §4).
- **Devenir proposé** (non décidé) : `propriete`. Invariant d'état Orion à porter par SPEC-STATE puis TLA-09 ; ou hypothèse de modèle d'une négociation à la fois.
- **Lots du registre.** `SPEC-STATE`, `TLA-09`, `TLA-12`, `RUST-04`.

### IMP-20 · Le plancher d'un profil Helios côté Orion est durable et son historique survit à la suppression et au redémarrage

- **Exigence.** Orion conserve durablement le plancher le plus fort connu d'un identifiant de profil Helios ; la suppression du bloc de négociation, la réutilisation de l'identifiant stable ou un redémarrage ne l'effacent pas, et l'historique « porte ou a porté une ancre » est lu depuis un stockage qui survit à ces événements.
- **Famille.** `storage`.
- **Propriétés qui en dépendent.** `ETAT-09` (obligation), `C-17.1-27` (ligne du §17), `MEN-29` (scénario).
- **Argument de nécessité.** Le refus de convertir un profil Helios en `classic` suppose qu'Orion sache qu'un identifiant a été Helios. Le contrat ne dit pas où cet historique est conservé ni sa durabilité.
- **Énoncés écrits qui la présupposent.**
  - `C-14-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2366-2370, SHA `fced071d` : « `ClientConfig::upsert` conserve le plancher le plus fort connu. Pour un profil »
  - `C-14-15`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2368-2370, SHA `fced071d` : « déjà enregistré comme Helios, supprimer le bloc `key_negotiation`, remplacer »
- **Statut.** plausible. Lecture raisonnable de ETAT-09 côté Orion ; AUD-04 B04b-31 (lieu, moment et code du refus non dits) est retenu ici pour la part « conservation ». Le contrat autorise explicitement un profil `classic` distinct, d'identifiant neuf.
- **Non-circularité.** Exigence de conservation de l'état ; ETAT-09 énonce le refus de la baisse et de la conversion, qui en dépend.
- **Recouvrement** (partiel). Avec hypothèses `HYP-05` ; questions `Q-08`. HYP-05 couvre la durabilité d'une écriture reconnue ; le magasin d'Orion n'est pas nommé.
- **Rust (AUD-08).** écarts D-46. D-46 (retiré) : l'import qui crée un profil Helios est le document signé v5, dont `ml_kem` est le plancher maximal, si bien que suppression puis réimport ne peut pas abaisser le plancher (AUD-08 orion §10). Le plancher est élevé après le commit, de façon asynchrone (AUD-08 orion §11).
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse de durabilité du magasin de profils d'Orion (HYP-05 étendue) ; propriété TLA-06 côté Orion.
- **Lots du registre.** `SPEC-HYPOTHESES`, `TLA-06`, `PROP-ETAT`.
- **Indices exploités.** AUD-03 : K-18.

### IMP-21 · La relecture à chaud d'un PSK statique invalide ne laisse jamais le pair sans PSK ni ne le dégrade en silence

- **Exigence.** Si la relecture de `network.toml` à chaud présente un PSK statique mal formé (longueur autre que 32 octets), la gateway conserve l'état précédent ou retire le pair, mais ne pose ni PSK nul ni PSK tronqué et ne continue pas silencieusement sans la protection configurée.
- **Famille.** `state-invariant`.
- **Propriétés qui en dépendent.** `CLE-03` (obligation), `ETAT-07` (obligation), `C-17.1-11` (ligne du §17).
- **Argument de nécessité.** Le contrat dit qu'un PSK mal formé empêche le démarrage ; il est muet sur le rechargement. L'adoption de l'état runtime au hot-reload exige un comportement défini pour une entrée invalide.
- **Énoncés écrits qui la présupposent.**
  - `C-09.1-03`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1371-1373, SHA `fced071d` : « négociation : une gateway dont un pair porte un PSK mal formé ne démarre pas. »
  - `C-11.1-44`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1574-1576, SHA `fced071d` : « 4. Le hot-reload adopte les secrets et le plancher runtime comme l'exige »
- **Statut.** plausible. Renvoi AUD-04 RN-21 (C-09.1-03) et B03-15 retenu. Les règles du dépôt demandent un comportement fermé aux frontières de sécurité, ce qui n'est pas une source du contrat ; une lecture raisonnable de §9.1 l'étend au rechargement.
- **Non-circularité.** Comportement sur entrée invalide au rechargement ; CLE-03 porte l'engagement et la résistance hors ligne en `static_psk`, non le traitement d'une configuration défectueuse.
- **Recouvrement** (aucun).  Aucune HYP ni question ne vise le rechargement d'un PSK invalide ; AUD-03 liste C-09.1-03 et -06 comme lacune.
- **Rust (AUD-08).** Aucun écart numéroté. L'adoption au rechargement (`adopt_runtime_secrets_from`) n'est pas dans les fichiers lus (AUD-08 gateway §8) ; non trouvé.
- **Devenir proposé** (non décidé) : `propriete`. Propriété de non-dégradation au rechargement à porter par PROP-CLE et TLA-08 ; ou limite documentée.
- **Lots du registre.** `PROP-CLE`, `TLA-08`, `RUST-05`.

### IMP-22 · Les horloges d'Orion et de la gateway restent à ±30 s l'une de l'autre

- **Exigence.** L'opérateur maintient les horloges murales d'Orion et de la gateway à moins de 30 s l'une de l'autre (synchronisation de temps) sur toute la durée de vie du déploiement ; l'écart reste sous la borne de dérive acceptée pour `timestamp_unix`.
- **Famille.** `clock`.
- **Propriétés qui en dépendent.** `FRA-04` (obligation), `VIE-07` (obligation), `VIE-08` (obligation), `MEN-19` (scénario).
- **Argument de nécessité.** Toute requête hors de la fenêtre est refusée par `rejected`, indistinguable des autres refus : un écart de plus de 30 s interdit toute négociation, donc le scénario nominal de VIE-08 et la reprise de VIE-07. La sûreté n'en dépend pas.
- **Énoncés écrits qui la présupposent.**
  - `C-04.5-01`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 737, SHA `fced071d` : « | dérive maximale de l'horloge | ±30 secondes | »
  - `C-07.1-11`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 974, SHA `fced071d` : « | `timestamp_unix` | non nul, dérive maximale ±30 s | »
- **Statut.** plausible. Condition de vivacité d'exploitation ; le contrat fixe la borne sans dire qui la tient. La référence de l'horloge est une question d'ambiguïté (AUD-05, RN-14).
- **Non-circularité.** Hypothèse d'exploitation sur la synchronisation ; FRA-04 porte la vérification de la fenêtre, pas la synchronisation des horloges.
- **Recouvrement** (partiel). Avec hypothèses `HYP-15`. HYP-15 vise les bornes d'erreur des horloges dans le modèle ; l'hypothèse d'exploitation « les deux bouts restent synchronisés » n'y figure pas explicitement.
- **Rust (AUD-08).** Aucun écart numéroté. Non traité par AUD-08.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse d'exploitation nommée (HYP-15 précisée) ; limite documentée pour le diagnostic opaque.
- **Lots du registre.** `SPEC-HYPOTHESES`, `TIM-00`, `TIM-09`.

### IMP-23 · La somme du temps de pose d'Orion et du délai de confirmation tient sous l'idle timeout QUIC de 50 s

- **Exigence.** En l'absence de keep-alive QUIC, le temps écoulé entre la réception de la réponse de préparation par Orion et l'envoi de sa confirmation (vérification, dérivation, pose locale, attente du handshake) reste inférieur à 50 s ; au-delà, la connexion expire et la gateway restaure le slot.
- **Famille.** `resource-bound`, composant `quic`.
- **Propriétés qui en dépendent.** `VIE-08` (obligation), `VIE-07` (obligation), `ETAT-05` (obligation).
- **Argument de nécessité.** Le délai de confirmation maximal accepté est de 45 s mais l'attente démarre après la pose locale, tandis que l'idle timeout de 50 s court depuis le dernier paquet. Une confirmation valide mais tardive est atteignable par le contrat sans être livrable.
- **Énoncés écrits qui la présupposent.**
  - `C-04.5-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 748, SHA `fced071d` : « | délai de confirmation WireGuard | 45 secondes, refusé hors borne par Orion | »
  - `C-04.5-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 750, SHA `fced071d` : « | idle timeout QUIC | 50 secondes | »
  - `C-04.5-20`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 756, SHA `fced071d` : « | keep-alive QUIC | **aucun** | »
- **Statut.** plausible. Renvoi AUD-04 B03-10 retenu (« marge non discutée », aucun énoncé opposé). Une lecture raisonnable exige la marge pour que toute valeur de `[1, 45]` soit réalisable ; l'effet est sur la vivacité, le rollback étant sûr.
- **Non-circularité.** Contrainte de ressource temporelle sur QUIC ; les propriétés d'état (ETAT-05) et de vivacité (VIE-08) en dépendent sans la reformuler.
- **Recouvrement** (partiel). Avec hypothèses `HYP-16`. L'idle timeout de 50 s est un paramètre écrit ; AUD-04 CT-39 traite l'opposition avec « le timeout QUIC n'existe plus ». La marge n'est dans aucune HYP.
- **Rust (AUD-08).** Aucun écart numéroté. Orion attend en boucle de 250 ms jusqu'à l'échéance calculée après le retour de `up` (AUD-08 orion §3) ; l'idle timeout de 50 s est limité à la transaction (A/endpoint.rs:109).
- **Devenir proposé** (non décidé) : `hypothese`. Contrainte de paramètres à vérifier en modèle temporel (TIM-02) ; mesure EXP-07.
- **Lots du registre.** `TIM-02`, `TIM-10`, `EXP-07`.

### IMP-24 · Les clients légitimes ne partagent pas une adresse source au-delà du budget de 8 négociations par minute

- **Exigence.** Le nombre de négociations légitimes par IPv4 (ou préfixe IPv6 `/64`) et par minute reste sous 8, y compris derrière un NAT ou un CGNAT partagé ; sinon des clients légitimes sont refusés par le budget par adresse.
- **Famille.** `operator`, composant `quic`.
- **Propriétés qui en dépendent.** `OBS-03` (obligation), `VIE-07` (obligation), `C-17.1-15` (ligne du §17), `MEN-23` (scénario).
- **Argument de nécessité.** Le budget par adresse borne l'abus par une source réelle (C-17.1-15) ; il suppose que le trafic honnête ne le sature pas. La récupération de VIE-07 et les renouvellements consomment ce budget.
- **Énoncés écrits qui la présupposent.**
  - `C-04.5-05`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 741, SHA `fced071d` : « | handshakes par adresse | 8 par fenêtre de 60 secondes, par IPv4 ou préfixe IPv6 `/64` | »
  - `C-13-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2225, SHA `fced071d` : « 2. limite de 8 handshakes par IPv4 ou préfixe IPv6 `/64` et par minute ; »
- **Statut.** plausible. Condition d'équité et de disponibilité ; le contrat ne revendique pas la disponibilité sous saturation (§17.3-01). MEN-23 demande de distinguer capacité, mémoire, équité entre pairs et saturation hors contrat.
- **Non-circularité.** Hypothèse d'exploitation sur la population de clients par adresse ; OBS-03 porte les bornes d'admission elles-mêmes.
- **Recouvrement** (partiel). Avec hypothèses `HYP-16`, `HYP-07`. HYP-07 définit les capacités de l'adversaire, HYP-16 la disponibilité ; la population honnête par adresse n'est dans aucune. La fenêtre glissante ou fixe est une ambiguïté (AUD-05, RN-09).
- **Rust (AUD-08).** Aucun écart numéroté. Non traité par AUD-08.
- **Devenir proposé** (non décidé) : `limite`. Limite documentée ; paramétrage du modèle de ressources (TLA-11, EXP-11).
- **Lots du registre.** `TLA-11`, `EXP-11`, `TIM-10`.
- **Indices exploités.** AUD-03 : K-12.

### IMP-25 · Un refus d'essai tombé dans le repos de dix secondes ne consomme pas le budget de trois tentatives

- **Exigence.** Une tentative refusée parce qu'elle tombe dans la période de repos de 10 s n'est pas comptée dans les trois tentatives du budget de réparation, ne rouvre pas le repos et ne rend pas le budget ; seul un handshake réussi rend le budget.
- **Famille.** `state-invariant`.
- **Propriétés qui en dépendent.** `VIE-07` (obligation), `VIE-08` (obligation), `MEN-19` (scénario).
- **Argument de nécessité.** VIE-07 exige des tentatives bornées et une récupération sous conditions annoncées. Le contrat dit qu'une reprise dans la fenêtre est refusée « par construction » sans dire si le refus est une tentative.
- **Énoncés écrits qui la présupposent.**
  - `C-12.5-21`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2159-2164, SHA `fced071d` : « n'est pas celui de deux secondes que cette section nommait à l'origine : chaque »
  - `C-12.5-24`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2162-2164, SHA `fced071d` : « secondes de repos après un rollback — une reprise à l'intérieur de cette »
  - `C-11.3-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1650-1651, SHA `fced071d` : « installation du candidat, le pair entre dans la période de repos de dix »
- **Statut.** à confirmer. Renvoi AUD-04 RN-23 retenu. Le comptage de la tentative refusée, le code et l'effet sur le budget sont non dits ; la divergence deux et onze secondes est en Q-02 et AUD-04 CT-01.
- **Non-circularité.** Règle de comptage de budget ; VIE-07 énonce la borne de tentatives sans fixer ce que compte une tentative.
- **Recouvrement** (partiel). Avec questions `Q-02`. Q-02 porte les délais et le repos imposé ; le comptage de la tentative refusée n'y est pas.
- **Rust (AUD-08).** écarts D-31, D-30. Boucle de 3 tentatives, 11 s entre deux ; `connect()` n'a aucune mémoire d'un rollback récent, le repos n'est respecté que par le sommeil de la boucle (AUD-08 orion §4 et §11).
- **Devenir proposé** (non décidé) : `propriete`. Règle de comptage à fixer en TIM-08 et TLA-12 ; limite documentée si non tranchée.
- **Lots du registre.** `TIM-08`, `TLA-12`, `TLA-05`.
- **Indices exploités.** AUD-03 : K-08.

### IMP-26 · Les clés X25519 de l'enrôlement et la clé WireGuard cliente sortent du même pipeline d'aléa que les autres clés

- **Exigence.** La clé WireGuard cliente générée à l'enrôlement et la clé X25519 éphémère de l'invitation proviennent du pipeline d'aléa de §4.3 (DRBG de force 256 bits, reseed avant clé privée, erreur ferme), au même titre que les clés ML-DSA-87, ML-KEM et TLS.
- **Famille.** `crypto-composition`.
- **Propriétés qui en dépendent.** `ENR-03` (obligation), `CLE-04` (obligation), `C-17.1-29` (ligne du §17), `C-17.1-31` (ligne du §17).
- **Argument de nécessité.** La preuve de possession WireGuard par HMAC sous `Z = X25519(...)` n'a de valeur que si le secret X25519 de la clé éphémère d'invitation est imprévisible. L'exigence d'aléa du §4.3 énumère les clés ML-DSA-87, ML-KEM et TLS, sans nommer X25519.
- **Énoncés écrits qui la présupposent.**
  - `C-04.3-35`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 683-684, SHA `fced071d` : « après chaque fork, et avant toute génération de clé privée »
  - `C-15.2-51`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2477-2478, SHA `fced071d` : « WireGuard n'offre pas de signature. La preuve utilise donc **la clé X25519 »
  - `C-15.2-22`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2440, SHA `fced071d` : « | `wireguard_proof_public_key` | clé X25519 éphémère dédiée, 32 octets | »
- **Statut.** plausible. Renvoi AUD-04 B04a-35 retenu : l'enrôlement génère des clés sans énoncé d'aléa propre ; la liste de la ligne 683 omet les clés X25519. Le catalogue (CLE-04) vise « les clés » de façon générique.
- **Non-circularité.** Exigence sur la provenance des clés ; ENR-03 énonce l'accord sur la possession et les contrôles de forme, non l'entropie du secret.
- **Recouvrement** (partiel). Avec hypothèses `HYP-20`, `HYP-19`, `HYP-04`. HYP-20 suppose le secret X25519 de la preuve honnête inconnu ; HYP-19 les secrets tirés honnêtement. Le contrat ne relie pas leur tirage au pipeline §4.3 (AUD-03 lacune « provenance de l'aléa », C-04.3-09 à -16).
- **Rust (AUD-08).** Aucun écart numéroté. AGENTS.md désigne `aether::random` comme entrée unique ; l'appel pour l'enrôlement n'est pas cartographié par AUD-08 (RUST-06 et RUST-09).
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse HYP-19 précisée par clé, ou obligation d'audit RUST-09 sur la provenance de l'aléa d'enrôlement.
- **Lots du registre.** `PROP-CLE`, `TAM-01`, `RUST-06`, `RUST-09`.
- **Indices exploités.** AUD-03 : lacune-aléa.

### IMP-27 · Le scellement TPM de la clé gateway est disponible et son absence est une erreur fermée

- **Exigence.** `heliosd init-key-negotiation` et le démarrage de `heliosd` ne produisent ni ne chargent aucune clé privée de négociation en clair hors mode développement : si le TPM est absent, illisible ou impossible à desceller, la commande ou le démarrage échoue.
- **Famille.** `third-party`, composant `tpm`.
- **Propriétés qui en dépendent.** `OBS-05` (obligation), `ENR-07` (obligation), `CLE-05` (obligation).
- **Argument de nécessité.** La garantie de protection des clés privées de la gateway repose sur le scellement TPM, que le contrat énonce comme une action sans dire le comportement sans TPM.
- **Énoncés écrits qui la présupposent.**
  - `C-15.4-03`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2604-2606, SHA `fced071d` : « gateway et une clé **ML-DSA-87** gateway, scelle les deux clés privées au TPM et »
  - `C-16-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2638, SHA `fced071d` : « | clés privées descellées du TPM | à l'arrêt du processus | »
- **Statut.** à confirmer. Renvoi AUD-04 RN-26 et B04a-32 retenu. Le corps v4 disait « le démarrage échoue ; hors `--dev` aucune identité en clair ne remplace le TPM » (A-V4-22, `unclear`, non repris) ; AGENTS.md pose la règle au niveau du dépôt, non au niveau du contrat.
- **Non-circularité.** Condition sur le composant TPM et le comportement de repli ; OBS-05 demande de tracer le stockage protégé aux garanties du TPM sans dire comment.
- **Recouvrement** (partiel). Avec hypothèses `HYP-11`. HYP-11 distingue les accès au processus et à l'état protégé ; la disponibilité du TPM n'y est pas. Le §20.2 renvoie le scellement réel aux essais cibles (l. 3006).
- **Rust (AUD-08).** Aucun écart numéroté. Le chemin TPM n'est pas cartographié par AUD-08 (non lu).
- **Devenir proposé** (non décidé) : `ifc`. Contrat d'interface TPM et OS (RUST-06, EXP-08) ; limite documentée pour le comportement sans TPM.
- **Lots du registre.** `SPEC-INTERFACES`, `RUST-06`, `RUST-09`, `EXP-08`.
- **Indices exploités.** AUD-02 : A-V4-22, A-V4-103b.

### IMP-28 · Le stockage protégé Windows lie les clés du client au compte, non exportables par un autre compte

- **Exigence.** Sur Windows, le stockage protégé des trois clés privées clientes (DPAPI ou équivalent) les lie au compte de l'utilisateur avec une entropie applicative : un processus d'un autre compte, ou une copie du fichier d'identité hors du compte, ne les déchiffre pas.
- **Famille.** `third-party`, composant `os-storage`.
- **Propriétés qui en dépendent.** `OBS-05` (obligation), `C-17.1-28` (ligne du §17), `MEN-24` (scénario).
- **Argument de nécessité.** La ligne 17.1-28 (vol du fichier d'identité) a pour seul mécanisme « DPAPI lié au compte ». Aucune clause de §1 à §15 ne décrit DPAPI comme mécanisme v5.
- **Énoncés écrits qui la présupposent.**
  - `C-17.1-28`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2684, SHA `fced071d` : « | vol du fichier d'identité Windows | DPAPI lié au compte | »
  - `C-20.2-35`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 3008-3009, SHA `fced071d` : « - **DPAPI réel** : génération des trois clés privées clientes dans le stockage »
- **Statut.** à confirmer. Renvoi AUD-04 B04b-19 retenu. Le §20.2 renvoie à un essai sous Windows non exécutable sous WSL2 ; AUD-03 K-19 relève que OBS-05 ne nomme pas DPAPI.
- **Non-circularité.** Comportement d'un composant de l'OS ; OBS-05 porte la traçabilité du stockage protégé et ne contient pas la garantie du composant.
- **Recouvrement** (partiel). Avec hypothèses `HYP-11`. HYP-11 situe les limites d'accès à l'état protégé sans nommer le mécanisme ni le rattachement au compte.
- **Rust (AUD-08).** Aucun écart numéroté. Le scellement est cité dans AUD-08 orion comme stockage protégé ; le mécanisme DPAPI n'est pas cartographié (non lu).
- **Devenir proposé** (non décidé) : `ifc`. Contrat d'interface OS (stockage protégé) ; mesure EXP-08.
- **Lots du registre.** `SPEC-INTERFACES`, `RUST-06`, `EXP-08`.
- **Indices exploités.** AUD-03 : K-19 ; AUD-02 : A-V4-92, A-V4-107, A-V4-121, A-V4-138.

### IMP-29 · Les secrets absents de la liste de §16 sont effacés et non journalisés au même titre que ceux qu'elle liste

- **Exigence.** La clé privée X25519 d'invitation, le secret `Z`, le PSK tenu par Orion pendant la préparation et tout autre secret transitoire non listé en §16 sont tenus dans un conteneur à effacement, effacés après usage et absents des diagnostics.
- **Famille.** `state-invariant`.
- **Propriétés qui en dépendent.** `CLE-05` (obligation), `ENR-07` (obligation), `C-17.1-29` (ligne du §17).
- **Argument de nécessité.** CLE-05 exige l'effacement « aux étapes spécifiées » ; la liste de §16 est fermée et ne contient pas ces secrets. Leur effacement est prescrit hors de §16 sans la mention du conteneur.
- **Énoncés écrits qui la présupposent.**
  - `C-16-01`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2624-2626, SHA `fced071d` : « La zéroïsation n'est plus laissée aux destructeurs par défaut. Chaque secret »
  - `C-15.2-31`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2452, SHA `fced071d` : « `~/.helios/enrollment-invitations`. La clé est détruite à la consommation, à »
  - `C-15.2-58`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2496-2498, SHA `fced071d` : « un secret X25519 tout nul. L'opérateur recalcule `Z` avec la clé privée »
- **Statut.** plausible. Renvoi AUD-04 B04b-05 retenu : la liste fermée est incomplète (AUD-01 README-16-22, point 5). Une lecture raisonnable de CLE-05 exige la même hygiène ; la zéroïsation effective reste une garantie séparée.
- **Non-circularité.** Complète le périmètre des secrets couverts ; CLE-05 énonce la propriété du protocole sur ses sorties, qu'elle ne reformule pas.
- **Recouvrement** (partiel). Avec hypothèses `HYP-11`. Les règles 1 et 2 de §16 (pas de `Clone`, pas de journal) s'appliquent à « un secret » en général ; la règle du tableau seulement aux secrets listés. AUD-03 K-16 relève l'omission du PSK statique par CLE-05.
- **Rust (AUD-08).** écarts D-50. D-50 : la clé ML-KEM privée est tenue jusqu'à la fin du bras, après la dérivation, contre le contrat ; l'effacement par `Drop` n'est pas lisible (AUD-08 orion §10).
- **Devenir proposé** (non décidé) : `propriete`. Propriété d'audit sur les secrets non listés (RUST-06, EXP-08) ; ou liste de §16 à compléter par amendement.
- **Lots du registre.** `PROP-CLE`, `RUST-06`, `EXP-08`.
- **Indices exploités.** AUD-03 : K-16.

## 4. Candidats écartés

Éléments rencontrés qui ne sont pas des exigences implicites, avec leur motif. `written` : écrit dans le contrat ; `covered-by-hyp` : substance déjà portée par une `HYP-xx` ; `covered-by-obligation` : portée par une obligation ; `not-necessary` : aucune propriété n'en dépend ; `aud04` : contradiction ; `rotation-spec` et `implementation-detail` : hors périmètre.

| Id | Objet | Motif | Raison | Références |
| --- | --- | --- | --- | --- |
| DIS-01 | Code public d'un second flux ou d'un second challenge_request (RN-20, B03-04) | `not-necessary` | L'observateur doit détenir une identité mTLS admise pour atteindre ce chemin ; l'état révélé est celui de sa propre connexion. Aucune propriété de 17.1-12 n'en dépend. Les observables de OBS-01 relèvent de AUD-05 et de Q-04. | OBS-01, Q-04 |
| DIS-02 | Rejet des valeurs nulles de client_nonce et gateway_nonce (RN-22, B03-25) | `written` | L'exigence est écrite pour tout identifiant, nonce ou challenge : « Un identifiant, nonce ou challenge entièrement nul est refusé à la réception » (§4.3, l. 698). La prémisse d'AUD-04 (écrite pour transaction_id seulement) ne tient pas ; le sel contient en outre le challenge frais, donc un nonce client répété n'affaiblit pas la fraîcheur. | CLE-04, CLE-06 |
| DIS-03 | Code d'erreur et effet d'une génération épuisée (RN-24) | `not-necessary` | La partie sûreté est écrite (débordement : erreur ferme, aucun retour à zéro, retrait prioritaire, §11.1 l. 1521-1531). Aucune propriété ne dépend du code ; une génération u64 épuisée n'est pas atteignable en pratique. Renvoi AUD-04 CT-18. | ETAT-01, ETAT-07 |
| DIS-04 | Plancher d'un pair static_psk (RN-25) | `aud04` | La valeur static_psk fait partie de l'ordre écrit (§14 l. 2345-2350) ; l'exception à « sans exception » (l. 2371) est une contradiction de AUD-04 (CT-19). Aucune condition implicite supplémentaire. | ETAT-09 |
| DIS-05 | Attente de deux secondes du release absente du tableau 4.5 (B03-23) | `written` | La borne de deux secondes est écrite aux §7.5 (l. 1127-1129) et §12.2 ; la valeur est répétée sans écart. Lacune de tableau d'index, sans exigence manquante. | VIE-05 |
| DIS-06 | Profil classic : moment et code du refus (B03-27) | `covered-by-obligation` | FIL-01 exige le rejet des modes incompatibles avant mutation du slot ; la frontière classic est écrite au §19. Le code relève de AUD-04 CT-36 et AUD-05. | FIL-01, ETAT-09 |
| DIS-07 | Condition de génération du PSK statique (B04b-09, ligne 17.1-11) | `covered-by-hyp` | HYP-19 porte la distribution et l'entropie des secrets tirés honnêtement, notamment le PSK statique ; le contrat écrit lui-même que l'exigence de génération est portée par l'outillage (§9.1 l. 1376-1380). Reste une limite documentée. | HYP-19, CLE-03 |
| DIS-08 | Options --staging-dir et promote-key-negotiation absentes de §15.4 (B04b-28) | `rotation-spec` | L'ordre de promotion et sa reprise sont portés par la spécification de rotation (promotion rejouable, AUD-07 §2, ligne « Retrait ») ; le contrat renvoie à cette spécification (§15.4 l. 2618-2620). Hors périmètre du contrat. | ENR-08 |
| DIS-09 | Journal de la gateway pour le vieillissement du handshake (B04b-45) | `written` | Le journal de la récupération, avec le pair et l'âge, est écrit au §12.4 (l. 2065). Exigence d'exploitation, motif « exploitation ou test » d'AUD-03 ; aucune propriété du §17 n'en dépend. | VIE-06 |
| DIS-10 | Taille de clé 4032 non citée et règle de pare-feu partielle (B04b-46) | `implementation-detail` | 4032 est l'ancienne taille de clé privée (§20.2 l. 3006-3007), 4896 est la valeur écrite (C-04.2-07) ; le pare-feu est renvoyé aux essais cibles par OBS-05 et MEN-27. Aucune condition implicite. | OBS-05, OBS-04 |
| DIS-11 | Base temporelle des durées de vie (24 h, 100 Gio, seuils) | `covered-by-hyp` | La source monotone incluant la suspension est écrite (§12.3 l. 1901-1906) et HYP-15 demande de déclarer l'horloge de chaque acteur ; les écarts du code relèvent de AUD-08 (D-14, D-35). | HYP-15, VIE-03 |
| DIS-12 | Collision du couple (génération, transaction_id) entre redémarrages | `covered-by-hyp` | La génération repart de zéro au redémarrage (§11.1 l. 1523-1525) : l'unicité du couple repose sur le caractère frais de transaction_id, portée par HYP-04 (« redémarrages ») et CLE-04. | HYP-04, CLE-04 |
| DIS-13 | Terminaison d'une écriture backend sous verrou global | `covered-by-hyp` | HYP-16 déclare les opérations qui aboutissent éventuellement ; la granularité du verrou est un écart de AUD-08 (D-18), non une exigence implicite. | HYP-16 |
| DIS-14 | Résolution VIP vers pair du release et anti-usurpation de la source | `covered-by-hyp` | HYP-08 renvoie explicitement l'identification d'un pair à partir d'une VIP aux garanties de la frontière déployée, et MEN-27 aux essais de routage et de pare-feu. | HYP-08, MEN-27 |
| DIS-15 | Consommation atomique et durable d'une invitation (exclusion entre processus) | `covered-by-obligation` | ENR-04 écrit la consommation atomique et durable ; chaque invitation a son verrou (§15.2 l. 2455-2456) ; durabilité par HYP-05 et restauration par Q-08. | ENR-04, HYP-05, Q-08 |
| DIS-16 | Restauration d'une sauvegarde ancienne de network.toml ou du registre | `covered-by-hyp` | Scénario distinct déjà posé par HYP-05, MEN-26 et Q-08 ; l'abaissement local explicite du plancher est le seul chemin décrit (§14 l. 2359-2362). | HYP-05, MEN-26, Q-08 |
| DIS-17 | Canal QUIC/mTLS honnête, reprise TLS et 0-RTT, validation d'adresse par Retry | `covered-by-hyp` | HYP-01 porte le canal honnête ; Retry et limites QUIC relèvent des essais EXP-07 (OBS-03, OBS-04 de nature Cible). | HYP-01, OBS-03 |
| DIS-18 | Points de réévaluation P23 et P24 d'AUD-07 (promotions locales d'Orion, horloge à chaque requête) | `implementation-detail` | Seules des sources d'état d'implémentation (type I) les portent ; aucun texte normatif ne les exige. Ils relèvent de AUD-08 (D-43). | Q-07 |
| DIS-19 | Obligation de mesurer le critère V1 et acteur qui rouvre la politique (B04a-25) | `written` | Le critère, son statut non mesuré et le repli unique sont écrits (§12.3 l. 2002-2010 et suivantes) ; la part non écrite (comportement de WireGuard) est reprise par IMP-07. | VIE-09 |
| DIS-20 | Drapeau preshared_key_is_negotiated entre PSK négocié et PSK statique | `written` | Exigence écrite : « Cette distinction est obligatoire » (§13 étape 7) ; aucun présupposé non écrit relevé (AUD-03 lacune 5). | ETAT-02, CLE-03 |
| DIS-21 | Déclencheurs de renégociation d'Orion et cycle de vie du PSK statique | `written` | Écrits au §12.3 (événements d'Orion) et §12.2 (PSK statique) ; l'absence de porteur dans le code est un écart de AUD-08 (D-37), non une exigence implicite. | VIE-02, VIE-03 |

## 5. Traitement des renvois d'AUD-04

Source : `AUD-04.md` au commit `cc603eae` (remis, **non revu**), §4 (8 renvois `RN-20` à `RN-27`) et §5 (15 points « renvoi AUD-06 »). `check_implicit.py` relit ces deux tableaux et vérifie que les 23 identifiants sont traités.

| Renvoi | Disposition | Cible | Motif |
| --- | --- | --- | --- |
| RN-20 | écarté | DIS-01 | Voir DIS-01. |
| RN-21 | retenu | IMP-21 | Rechargement à chaud d'un PSK statique mal formé. |
| RN-22 | écarté | DIS-02 | Exigence écrite (l. 698) ; prémisse corrigée. |
| RN-23 | retenu | IMP-25 | Comptage d'une tentative refusée dans le repos. |
| RN-24 | écarté | DIS-03 | Voir DIS-03. |
| RN-25 | écarté | DIS-04 | Contradiction AUD-04 CT-19. |
| RN-26 | retenu | IMP-27 | Comportement sans TPM. |
| RN-27 | fusionné | IMP-06 | Keep-alive posé par la gateway : écrit, non porté (AUD-03 lacune 1) ; seul son présupposé sur WireGuard est implicite. |
| B03-10 | retenu | IMP-23 | Marge idle timeout et délai de confirmation. |
| B03-15 | fusionné | IMP-21 | Même objet que RN-21. |
| B03-23 | écarté | DIS-05 | Voir DIS-05. |
| B03-25 | écarté | DIS-02 | Même objet que RN-22. |
| B03-27 | écarté | DIS-06 | Voir DIS-06. |
| B04a-25 | fusionné | IMP-07 | Critère V1 non mesuré : présupposé sur WireGuard. |
| B04a-32 | fusionné | IMP-27 | Même objet que RN-26. |
| B04a-35 | retenu | IMP-26 | Aléa des clés d'enrôlement ; la liste de §4.3 omet X25519. |
| B04b-05 | retenu | IMP-29 | Liste de §16 fermée et incomplète. |
| B04b-09 | écarté | DIS-07 | Voir DIS-07. |
| B04b-19 | retenu | IMP-28 | DPAPI non décrit comme mécanisme v5. |
| B04b-28 | écarté | DIS-08 | Voir DIS-08. |
| B04b-31 | retenu | IMP-20 | Conservation de l'historique d'un profil Helios. |
| B04b-45 | écarté | DIS-09 | Voir DIS-09. |
| B04b-46 | écarté | DIS-10 | Voir DIS-10. |

Bilan : 8 retenus (RN-21, RN-23, RN-26, B03-10, B04a-35, B04b-05, B04b-19, B04b-31), 4 fusionnés (RN-27, B03-15, B04a-25, B04a-32), 11 écartés. **Prémisse corrigée.** AUD-04 range RN-22 parmi les exigences non écrites (« écrit pour `transaction_id` seulement ») ; le §4.3 écrit à la ligne 698 que « un identifiant, nonce ou challenge entièrement nul est refusé à la réception » (DIS-02). Le §4 d'AUD-04 doit donc être corrigé, ou le renvoi retiré, par le coordinateur.

## 6. Autres sources exploitées

### 6.1 AUD-07 §4 : les 9 points « non spécifié »

| Point | Disposition | Cible | Motif |
| --- | --- | --- | --- |
| P03 | fusionné | IMP-17 | Instant de lecture du pin par Orion à l'ouverture. |
| P08 | fusionné | IMP-16 | Compteur de révocation de la leaf PQ non nommé aux étapes. |
| P13 | fusionné | IMP-16 | Expiration, remplacement ou promotion avant la pose. |
| P15 | fusionné | IMP-16 | Confirmation : aucune relecture de confiance. |
| P16 | fusionné | IMP-17 | Orion n'a pas de relecture avant l'envoi de la confirmation. |
| P18 | fusionné | IMP-16 | Commit : aucune relecture avant la signature. |
| P19 | fusionné | IMP-17 | Orion vérifie le commit sous l'état au moment de la vérification. |
| P23 | écarté | DIS-18 | Type I seulement. |
| P24 | écarté | DIS-18 | Type I seulement. |

Les 17 écarts E-01 à E-17 de la frontière Astra sont lus ; E-01, E-02, E-04, E-05, E-06, E-07 nourrissent IMP-05, IMP-16, IMP-17 et IMP-18, les autres relèvent d'AUD-04 ou d'AUD-05 (E-17 : CT-27) ou ne touchent pas une propriété du §17.

### 6.2 CMP-01 : les 13 trous de la chaîne ML-KEM → HKDF → PSK → WireGuard

| Trou | Disposition | Cible | Motif |
| --- | --- | --- | --- |
| G1 | fusionné | IMP-09 | PSK issu d'une KDF, non tiré uniformément. |
| G1b | écarté | HYP-14 | Enchaînement KEM puis extracteur : couvert par HYP-14 et instruit par CMP-02. |
| G2 | écarté | HYP-17 | Adversaire quantique contre X25519 avec PSK secret : composition CMP-03, scénario de déchiffrement tardif. |
| G3 | écarté | HYP-17 | PSK divulgué après la session : ordre des divulgations, MEN-28 et CMP-03. |
| G4 | fusionné | IMP-09 | PSK renouvelé sur la même paire. |
| G5 | écarté | HYP-13 | HMAC comme engagement : HYP-13, CLE-03 et CMP-02. |
| G6 | écarté | HYP-09 | Clé qui sert dans le handshake lui-même : composition CMP-03 et CMP-05. |
| G7 | écarté | HYP-17 | Secret du trafic capturé : dimensionnement, CMP-03. |
| G8 | écarté | HYP-14 | HKDF et HMAC-SHA-512 face à un quantique : HYP-14. |
| G9 | écarté | HYP-14 | Séparation de domaines par info : HYP-14 (séparation) et CLE-01. |
| G10 | écarté | HYP-03 | Écart entre preuves de Kyber et ML-KEM normalisé : HYP-03. |
| G11 | fusionné | IMP-10 | Liaison ML-KEM LEAK-BIND et non MAL-BIND. |
| G12 | écarté | HYP-02 | SUF-CMA de ML-DSA : HYP-02. |
| G13 | fusionné | IMP-06 | Rekeys et horloges WireGuard : cadence des handshakes ; les observations sont portées par IMP-01 à IMP-03. |

Les trous de composition proprement dits (G1b, G2, G3, G5 à G10, G12) relèvent de CMP-02 à CMP-05 et de `HYP-02`, `HYP-03`, `HYP-13`, `HYP-14`, `HYP-17` : ce ne sont pas des exigences implicites au sens de ce lot.

### 6.3 AUD-03 : les huit lacunes principales

| Lacune | Objet | Disposition | Cible | Motif |
| --- | --- | --- | --- | --- |
| 1 | Keep-alive posé par la gateway | fusionné | IMP-06 | Exigence écrite sans obligation ; présupposé de cadence implicite. |
| 2 | Socket de négociation hors tunnel avant la montée de l'interface | fusionné | IMP-11 | Exigence écrite sans obligation ; présupposé sur le routage implicite. |
| 3 | Plancher non relevé sans preuve de handshake ; horloge qui ne fabrique pas de preuve | fusionné | IMP-02 | Écrit (C-13-93, C-11.2-17) ; le présupposé sur l'observable est implicite. |
| 4 | Causes exclusives de retrait du PSK ml_kem | fusionné | IMP-18 | Liste fermée écrite ; effet des événements de certificat implicite. |
| 5 | Drapeau preshared_key_is_negotiated | écarté | DIS-20 | Exigence écrite (§13 étape 7) sans présupposé non écrit relevé. |
| 6 | release : clé gateway, ordre, adresse | écarté | DIS-14 | Écrit au §7.5 ; la résolution de la source est couverte par HYP-08. |
| 7 | Déclencheurs d'Orion ; cycle de vie du PSK statique | écarté | DIS-21 | Écrits au §12.3 ; l'absence de porteur dans le code relève de AUD-08 (D-37). |
| 8 | Frontière classic | écarté | DIS-06 | Écrite au §19 ; couverte par FIL-01. |

L'écart L-01 (un plancher relevé sans preuve de handshake, C-13-93) est une exigence écrite sans obligation ; IMP-04 en tire le seul présupposé non écrit (la preuve ne vaut qu'en `ml_kem`).

### 6.4 AUD-02 : les 79 dispositions `unclear`

Règle appliquée : aucune exigence n'est tirée d'une disposition `unclear` (R3) ; elles servent d'indices. Les 79 sont classées, chacune exactement une fois (contrôlé).

| Disposition | Cible | Dispositions | Note |
| --- | --- | --- | --- |
| retained | IMP-27 | A-V4-22, A-V4-103b | Comportement sans TPM : disposition v4 incertaine que v5 suppose sans la reprendre. |
| retained | IMP-28 | A-V4-92, A-V4-107, A-V4-121, A-V4-138 | DPAPI : mécanisme cité par le corps v4, non décrit comme mécanisme v5. |
| retained | IMP-13 | A-V4-88, A-V4-89, A-V4-105 | Plancher dans network.toml, relu à chaud sans abaissement, y compris après redémarrage : le contrat écrit l'adoption en mémoire, pas la sérialisation des écrivains. |
| retained | IMP-08 | A-V4-71 | Adaptateur conservé monté, invariant anti-fuite : écrit en v5 (§11.4) avec son présupposé sur WireGuard. |
| retained | IMP-09 | A-V4-145 | « Le PSK couvre déjà toutes les sessions dérivées » : présupposé de composition sur un PSK renouvelé. |
| retained | IMP-18 | A-V4-124 | Retirer un accès passe par peer remove : écrit au §17.3, effet des événements de certificat non écrit. |
| aud04 | CT-44 | A-V4-27b, A-V4-30, A-V4-59, A-V4-61 | Engagement du PSK statique contre empreinte SHA-256. |
| aud04 | CT-45 | A-V4-48b | Préfixes de longueur dans info. |
| aud04 | CT-51 | A-V4-65, A-V4-68 | ACK de commit et rollback sur accusé non livré. |
| aud04 | CT-01 | A-V4-69 | Espacement des tentatives. |
| aud04 | CT-46 | A-V4-126 | DNS du client. |
| aud04 | CT-29 | A-V4-140, A-AM1-49 | État d'avancement du cycle des certificats. |
| written | n/a | A-V4-03b, A-V4-04, A-V4-08, A-V4-10, A-V4-11, A-V4-14, A-V4-15, A-V4-16, A-V4-19, A-V4-34, A-V4-36, A-V4-37, A-V4-38a, A-V4-40, A-V4-44, A-V4-46, A-V4-48a, A-V4-54b, A-V4-56b, A-V4-58b, A-V4-60, A-V4-63b, A-V4-64b, A-V4-77, A-V4-86, A-V4-95b, A-V4-102b, A-V4-106, A-V4-108, A-V4-110, A-V4-114b, A-V4-115, A-V4-119, A-V4-122, A-V4-127b, A-V4-128, A-V4-130b, A-V4-131, A-V4-139, A-V4-142 | Repris et écrits dans le contrat v5 (§3, §4.5, §5, §9, §10, §11, §13, §14, §15, §17, §19, §20.2) : aucune exigence supplémentaire à inférer. |
| not-carried | n/a | A-V4-17, A-V4-20, A-V4-21, A-V4-24, A-V4-25, A-V4-42, A-V4-70, A-V4-93, A-V4-98, A-V4-100, A-V4-104, A-V4-133, A-V4-134, A-V4-146 | Disposition v4 non reprise (configuration du listener, ECDSA, emplacement des fichiers, interface, essais) : aucune propriété v5 ne la suppose. |
| catalogue | n/a | A-V4-123, A-V4-125 | Compromission de la CA opérateur et analyse de trafic : couvertes par le modèle de menace du catalogue (lignes 45-49, 101), absentes de §17.3. |

## 7. Recouvrements avec `HYP`, `Q` et l'hypothèse résiduelle

Un recouvrement est **partiel** : l'hypothèse ou la question porte une partie du sujet, pas l'exigence. Un recouvrement total ferait écarter le candidat (§4).

| Hypothèse | Entrées | Ce qu'elle couvre et ce qu'elle laisse |
| --- | --- | --- |
| `HYP-01` | IMP-11 | canal QUIC/mTLS honnête, non le routage ni l'épinglage du socket |
| `HYP-02` | IMP-10 | non-forgeabilité de ML-DSA, non la liaison du chiffré par ML-KEM |
| `HYP-03` | IMP-10 | confidentialité du secret ML-KEM, non sa liaison au chiffré |
| `HYP-04` | IMP-26 | fraîcheur symbolique des valeurs, non l'entropie ni les clés X25519 d'enrôlement |
| `HYP-05` | IMP-13, IMP-20 | survie d'une écriture durable, non l'écrasement par un autre écrivain ni le magasin d'Orion |
| `HYP-06` | IMP-14, IMP-15 | nettoyage exécutable finalement planifié, non l'ordre des écritures backend |
| `HYP-07` | IMP-24 | capacités de l'adversaire, non la population honnête par adresse |
| `HYP-08` | IMP-06, IMP-08 | authentification du tunnel, non l'absence d'émission en clair ni la cadence des rekeys |
| `HYP-09` | IMP-01, IMP-04, IMP-07, IMP-09 | PSK sélectionné par un handshake, non l'ordre pose/handshake ni la rotation du PSK d'une paire |
| `HYP-10` | IMP-17 | ancre confirmée hors bande, non l'état actif/suivant du profil |
| `HYP-11` | IMP-13, IMP-27, IMP-28, IMP-29 | limites d'accès à l'état protégé, non l'écriture concurrente légitime ni la disponibilité du TPM |
| `HYP-14` | IMP-09 | extraction et séparation de HKDF, non la rotation du PSK d'une même paire |
| `HYP-15` | IMP-02, IMP-06, IMP-22 | bornes d'horloge et de compteur, non la synchronisation des deux bouts ni la cadence des rekeys |
| `HYP-16` | IMP-06, IMP-07, IMP-12, IMP-23, IMP-24 | progression réseau et backend, non l'état du noyau pendant l'arrêt |
| `HYP-18` | IMP-01, IMP-02, IMP-03, IMP-05, IMP-07, IMP-14, IMP-15 | observations et acquittements du backend, non la résolution, la monotonie ni l'ordre d'exécution |
| `HYP-19` | IMP-26 | entropie des secrets tirés honnêtement, non leur rattachement au pipeline §4.3 |
| `HYP-20` | IMP-26 | secret X25519 d'une preuve honnête inconnu, non son tirage |

Hypothèses sans entrée liée : `HYP-12`, `HYP-13`, `HYP-17`.

| Question | Entrées | Remarque |
| --- | --- | --- |
| `Q-01` | IMP-01, IMP-02, IMP-03 | contrat d'observation WireGuard (IMP-01 à IMP-03) |
| `Q-02` | IMP-25 | délais de reprise (IMP-25) |
| `Q-03` | IMP-04, IMP-09 | composition et déchiffrement tardif (IMP-04, IMP-09) |
| `Q-06` | IMP-06 | bornes de retrait et observation périodique (IMP-06) |
| `Q-07` | IMP-16, IMP-17, IMP-18 | points de réévaluation (IMP-16 à IMP-18) |
| `Q-08` | IMP-12, IMP-13, IMP-20 | durabilité et restauration (IMP-12, IMP-13, IMP-20) |

Questions sans entrée liée : `Q-04`, `Q-05`, `Q-09` (Q-04 et Q-05 relèvent d'AUD-05 ; Q-09 est un choix d'outillage).

**Hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12).** Les entrées IMP-01, IMP-02 et IMP-04 (IMP-01, IMP-02, IMP-04) en sont des candidats de contenu. DEC-12 la nomme et la dit non équivalente à l'obligation, sans en donner l'énoncé ; le retrait de ces exigences dans une copie du modèle doit donner le contre-exemple décrit au champ « scénario ».

## 8. Renvois vers AUD-04 et AUD-05

Éléments rencontrés pendant ce lot, non traités ici, à fusionner par le coordinateur avec les renvois d'AUD-05 (non disponibles, non attendus).

**Vers AUD-04 (contradiction apparente).**

- Ordre de la révocation : le §11.1, priorité 1 (l. 1563-1565), dit que `peer remove` « incrémente la génération, passe en `revoked`, détruit candidat et précédent, **puis** retire le pair », alors que l'amendement du 19 octobre du préambule (l. 161-163) fait retirer le pair du plan de données par l'orchestrateur avant que le slot l'apprenne. AUD-08 D-17 note que l'ordre n'est pas démontrable. Non présent dans AUD-04.
- Marge de l'idle timeout QUIC face à « le timeout QUIC n'existe plus » : déjà CT-39 ; IMP-23 en porte la part non contradictoire (la marge).
- Deux et onze secondes entre tentatives : déjà CT-01 et Q-02 ; IMP-25 en porte la part non contradictoire (le comptage).

**Vers AUD-05 (formulation à plusieurs lectures).**

- « Pose » : envoi, acquittement ou effet dans le noyau (l. 1591, 2288-2294) ; commande la lecture d'IMP-01 et d'`ETAT-02`.
- « Immédiatement avant la pose » et « immédiatement avant la mutation » (l. 1591, 2288) : instant de lecture de la référence avant ou après dérivation, signature et prise de verrou ; commande l'étendue de la fenêtre d'IMP-01.
- « Le candidat » en `static_psk` (l. 1608-1612) : valeur posée ou valeur distincte du PSK en place ; commande IMP-04.
- « Atomique » (l. 1860, §12.2) : vis-à-vis de l'état logique, du backend ou du noyau ; commande IMP-14 et IMP-15.
- « Sur un chemin sain » (l. 2012) : non défini ; commande le critère V1 d'IMP-07.

## 9. Statistiques

Décomptes recalculés par `check_implicit.py` (une ligne `clé: valeur` par décompte, reprise ci-dessous et comparée par le script).

```text
entries: 29
status nécessaire: 5
status plausible: 11
status à confirmer: 13
family third-party: 9
family state-invariant: 6
family storage: 2
family atomicity: 3
family delivery: 1
family mutual-exclusion: 1
family restart-cancel: 1
family clock: 1
family resource-bound: 1
family operator: 1
family crypto-composition: 3
overlap with HYP (entries): 24
overlap with HYP (distinct): 17
overlap with Q (entries): 13
overlap with residual hypothesis (entries): 3
overlap none: 2
citations: 70
dismissed candidates: 21
AUD-04 referrals: 23 (retenu 8, fusionné 4, écarté 11)
AUD-07 points: 9
CMP-01 gaps: 14
AUD-02 unclear: 79
```

## 10. Auto-contrôle

Graine 9060, 12 entrées tirées par `random.Random(9060).sample` sur la liste triée des identifiants : IMP-16, IMP-14, IMP-27, IMP-26, IMP-05, IMP-01, IMP-06, IMP-04, IMP-03, IMP-22, IMP-23, IMP-10. Le script reproduit le tirage.

Les 70 citations ont été vérifiées mécaniquement (citation littérale sur les lignes citées, clause de l'index qui recouvre ces lignes). Pour les 12 entrées tirées, les lignes citées ont été rouvertes dans le contrat à la baseline et lues en contexte. Deux défauts trouvés et corrigés : IMP-04 (le scénario omettait que l'engagement du PSK statique impose à l'attaquant de connaître ce PSK ; sans lui la négociation échoue avant la pose) et IMP-26 (l'intervalle cité s'arrêtait avant la ligne qui énumère les clés ML-DSA-87, ML-KEM et TLS). Aucun autre défaut relevé. Pour les cinq entrées nécessaires, le scénario a été confronté à une recherche des termes d'exclusion dans tout le contrat (« en vol », « ancien PSK », « sérialiseur », « verrou », « network.toml », « aucun handshake ») : aucun texte ne l'exclut.

## 11. Limites

- **Non revu.** Un relecteur distinct reverra ces fichiers sans le raisonnement du producteur ; les statuts, les scénarios et la non-circularité sont des jugements.
- **Contrat partiellement relu.** §1, §2, §5, §7.1 à §7.2, §8, §10.1, §15.2 (corps) et §15.3, §17 à §22 n'ont pas été lus en entier ; d'autres présupposés peuvent s'y trouver. Les clauses de l'index n'ont pas été rouvertes une à une : environ 20 % des entrées de l'index n'ont subi que des contrôles mécaniques (AUD-01 README §0, règle 7).
- **Rien n'est observé.** Aucun comportement de WireGuard (noyau, WireGuard-NT), de QUIC, de TLS, du TPM ni de DPAPI n'a été mesuré ; les entrées `à confirmer` de la famille « composant tiers » attendent les mesures `EXP-01` à `EXP-12`. Le comportement du Rust est cité d'après AUD-08, lui-même établi par lecture.
- **Autres textes non lus.** `ROTATION-CERTIFICATS.md`, les ADR, `TESTING.md`, les modèles formels, `REVIEW-B05-AUD-03.md` (lignes 71 et suivantes) et les README de l'index (hors points cités) ne sont pas lus. Les présupposés propres à la rotation des certificats sont ceux d'AUD-07, repris sans relecture de la spécification.
- **AUD-04 non revu.** Les renvois traités viennent d'un livrable remis le 5 décembre et non revu ; une correction de ses §4 et §5 par la revue modifierait le §5 de ce fichier.
- **AUD-05 non disponible.** Les ambiguïtés qui commandent la lecture de plusieurs entrées (IMP-01, IMP-04, IMP-14, IMP-15) sont seulement signalées au §8.
- **Pas d'arbitrage.** Aucune entrée n'est adoptée ni rejetée ; `AUD-GATE` décide. Le statut `nécessaire` signifie que la propriété est fausse dans le modèle sans l'exigence, pas que le contrat doit être amendé.
- **Reprise.** Relecture indépendante ; fusion des renvois d'AUD-05 ; pour chaque entrée `à confirmer`, désigner la mesure ou la décision qui la clôt (colonne « devenir proposé »).

## 12. Sortie de `check_implicit.py` (telle quelle)

```text
entries: 29
status nécessaire: 5
status plausible: 11
status à confirmer: 13
family third-party: 9
family state-invariant: 6
family storage: 2
family atomicity: 3
family delivery: 1
family mutual-exclusion: 1
family restart-cancel: 1
family clock: 1
family resource-bound: 1
family operator: 1
family crypto-composition: 3
overlap with HYP (entries): 24
overlap with HYP (distinct): 17
overlap with Q (entries): 13
overlap with residual hypothesis (entries): 3
overlap none: 2
citations: 70
dismissed candidates: 21
AUD-04 referrals: 23 (retenu 8, fusionné 4, écarté 11)
AUD-07 points: 9
CMP-01 gaps: 14
AUD-02 unclear: 79
errors: 0
```
