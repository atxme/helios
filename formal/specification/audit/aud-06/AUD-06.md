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
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse f3260fa2:docs/specification/NEGOCIATION-DE-CLE-V5.md ; contrat à la baseline fced071d ; lignes 14-235, 470-535, 549-565, 631-800, 900-935, 1037-1135, 1360-1425, 1500-2460, 2477-2511, 2596-2705, 2760-2782, 2806-2812, 2864-2870 et 3003-3012 lues ; reste interrogé par recherche de termes
  - path: docs/specification/ROTATION-CERTIFICATS.md
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627   # git rev-parse f3260fa2:docs/specification/ROTATION-CERTIFICATS.md ; lignes 2966-2974, 3744-3760 et 4288-4296 lues après la revue ; reste non lu
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2   # git rev-parse f3260fa2:docs/adr/ADR-005-NEGOCIATION-DE-CLE.md ; lignes 114-121 et 487-491 lues après la revue ; reste non lu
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
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d   # git rev-parse f3260fa2:formal/specification/audit/aud-07/AUD-07.md ; §1 à §4, §7 et §8 lus
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2   # git rev-parse f3260fa2:formal/specification/audit/aud-08/AUD-08-gateway.md ; §2, §5 à §10 lus
  - path: formal/specification/audit/aud-08/AUD-08-orion.md
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871   # git rev-parse f3260fa2:formal/specification/audit/aud-08/AUD-08-orion.md ; §3, §4, §10 et §11 lus
  - path: formal/models/composition/cmp-01/NOTIONS.md
    git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e   # git rev-parse f3260fa2:formal/models/composition/cmp-01/NOTIONS.md ; lu en entier (90 lignes)
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf   # git rev-parse f3260fa2:formal/governance/OPEN-QUESTIONS.md ; lu en entier
  - path: formal/governance/DECISIONS.md
    git_blob_or_sha256: d868d6ec1fa65be263d2b5721d3f7e5a6f41f7e7   # git rev-parse f3260fa2:formal/governance/DECISIONS.md ; DEC-10 à DEC-15 lus ; reste interrogé par recherche
  - path: formal/TASK-REGISTRY.yaml
    git_blob_or_sha256: d250e4075e28bac6bcf19a3e8ea9569fb86a08ea   # git rev-parse f3260fa2:formal/TASK-REGISTRY.yaml ; identifiants de tâches et ligne AUD-06 lus
  - path: formal/specification/audit/aud-04/AUD-04.md
    git_blob_or_sha256: 91d2b99998f6afeca9a01843331f01dae3be70b3   # git rev-parse f8510f3d:formal/specification/audit/aud-04/AUD-04.md ; version corrigée après sa revue (remplace cc603eae) ; §4, §5, §10, §11 et entrées CT-55, CT-56 lus
  - path: formal/specification/audit/aud-05/AUD-05.md
    git_blob_or_sha256: 9e4002daa957439309cd4e858a8b971a3e4cb95a   # git rev-parse 9636899a:formal/specification/audit/aud-05/AUD-05.md ; remis, en cours de correction ; §4 (lignes 2802-2868) et §6 (renvois REN-01 à REN-26) lus
  - path: formal/specification/audit/aud-06/REVIEW-B09-AUD-06.md
    git_blob_or_sha256: d669198f82ab2c66a30123860f05ad9da48b5a4f   # git rev-parse cfde001c:formal/specification/audit/aud-06/REVIEW-B09-AUD-06.md ; revue de la première remise (876aab33), lue en entier ; non modifiée
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-06/check_implicit.py
bounds: >-
  n/a (lecture et rédaction ; aucun outil de preuve, aucun build ; auto-contrôles par tirage, graines 9061)
verdict: ouverte
limits: >-
  Registre d'exigences inférées, corrigé après la revue indépendante (accepté sous corrections) ; les corrections ne sont pas re-vérifiées par le relecteur et les objections P1 ne sont levées ni par un second relecteur ni par l'auteur seul (DEC-13).
  Le contrôle mécanique garantit identifiants, énumérations, citations littérales, bornes de lignes, rendu et décomptes, pas la nécessité d'une exigence ni l'exhaustivité du relevé.
  Le contrat (3145 lignes) n'a pas été relu en entier ; ROTATION-CERTIFICATS.md (lignes 2966-2974, 3744-3760, 4288-4296), l'ADR-005 (lignes 114-121, 487-491), AUD-04 (f8510f3d) et AUD-05 (9636899a) ne sont lus que par sections ; ADR-006 à ADR-008, TESTING.md, le Rust et les modèles formels ne sont pas lus.
  Aucun comportement de WireGuard, de QUIC, de TLS, du noyau, de WireGuard-NT, du TPM ni de DPAPI n'a été observé : les entrées vérifiables par mesure sur cible restent ouvertes. AUD-04 et AUD-05 sont en cours de correction. Aucune adoption n'est arbitrée (AUD-GATE).
  Reprise possible : seconde relecture des objections P1, arbitrage de chaque entrée à AUD-GATE, mesures EXP-01 à EXP-12.
reviewer: relecteur indépendant de B09 (Claude Sonnet 5.5), distinct du producteur ; revue REVIEW-B09-AUD-06.md à cfde001c (accepté sous corrections) ; objections P1 non levées par un second relecteur
artifacts: n/a (aucun artefact hors Git)
---

# AUD-06 / B09 : exigences implicites du contrat v5

Fichiers : `implicit.yaml` (les 33 entrées, lisibles par machine), `check_implicit.py` (contrôle), `render_aud06.py` (rendu de ce fichier), ce fichier. Sources lues à la baseline `fced071d` ; lignes du contrat (3145 lignes) et identifiants `C-…` de l'index AUD-01. **Ce registre ne décide rien** : le coordinateur arbitre l'adoption de chaque entrée au jalon AUD-GATE. Ce fichier est rendu depuis `implicit.yaml` par `render_aud06.py` ; `check_implicit.py` exige que le rendu soit identique octet pour octet.

**Statut de revue.** Corrigé après la revue indépendante `REVIEW-B09-AUD-06.md` (`cfde001c` : accepté sous corrections, 0 P0, 3 P1, 12 P2, 8 P3, 6 exigences manquantes). Chaque constat est traité au §10 (fait, partiel ou contesté). Les corrections ne sont pas re-vérifiées par le relecteur ; les trois objections P1 sont levées par leur auteur seulement et restent soumises à `DEC-13`.

## 0. À retenir

- 33 exigences implicites : 4 `nécessaire`, 22 `plausible`, 7 `à confirmer`. Les statuts mesurent la **nécessité** ; un second axe, `vérifiable par`, dit comment on la clôt (lecture, modèle, mesure sur cible, décision). Les deux axes ne sont plus confondus (revue P2-6).
- Les 4 `nécessaire` (IMP-01, IMP-02, IMP-13, IMP-14) portent sur la preuve de handshake d'`ETAT-03`, la persistance du plancher et l'ordonnancement des écritures backend ; chacune a un scénario concret que le texte n'exclut pas. IMP-04 est repassée `à confirmer` : sa fausseté suppose un adversaire (TLS, ML-DSA et PSK statique) que le catalogue ne nomme pas.
- Retirées du registre après la revue : IMP-07 (écrite comme critère conditionnel), IMP-18 (liste fermée écrite, bascule de gateway par redémarrage) et IMP-22 (l'erreur d'horloge est écrite comme erreur d'exploitation). Ajoutées : IMP-30 à IMP-36 (écrivain unique du plan de données, contrat de persistance du plancher, écrasement du PSK au démarrage, duplication d'état du DRBG, piles QUIC et TLS, connaissance des clés retirées).
- Les renvois sont traités sur les versions corrigées : AUD-04 à `f8510f3d` (RN-15 à RN-19, 8 points) et AUD-05 à `9636899a` (REN-20 à REN-26, 2 points, plus IDX-C-28 et IDX-C-46) (§5).
- Les entrées dont la substance est déjà une `HYP-xx` sont écartées (§4). Les recouvrements restants sont tous partiels, sauf IMP-16 et IMP-17, qui recouvrent entièrement `Q-07` et sont présentées comme points de décision.

## 1. Méthode

**Définition retenue.** Une exigence implicite est une exigence qu'aucun texte normatif n'énonce et sans laquelle une propriété revendiquée (§17 du contrat, obligation du catalogue) ne tient pas, ou qu'un énoncé écrit présuppose pour avoir un sens. Hors périmètre et renvoyés : énoncés incompatibles (AUD-04), énoncés à plusieurs lectures (AUD-05), écarts entre le Rust et le contrat (AUD-08). Une exigence écrite mais sans obligation (23 lacunes d'AUD-03) n'est citée que si elle repose elle-même sur un présupposé non écrit ; une exigence écrite dans un texte non normatif ou historique (corps v4 de l'ADR-005, règles R2 et R3 d'AUD-02) n'est pas tenue pour écrite : elle est citée comme indice.

**Procédure.**

1. Lecture du catalogue en entier (51 obligations, 30 scénarios `MEN`, 20 hypothèses `HYP`) et du mode d'emploi de l'index AUD-01 (README §0 et §1) ; règles appliquées : ne pas filtrer sur `must` seul, lire la `quote` quand un intervalle est partagé, tenir le champ `obligations` pour une proposition, rouvrir le contrat aux lignes avant de fonder un énoncé.
2. Lecture ciblée du contrat là où une preuve échouerait en silence (§4.3, §4.5, §7.3 à §7.5, §9.1, §11 à §14 en entier, extraits de §15, §16 et du préambule), puis, après la revue, de `ROTATION-CERTIFICATS.md` (bascule de gateway, révocation de client, essais) et de l'ADR-005 (lignes citées par le relecteur). Le reste est interrogé par l'index et par recherche de termes (§11).
3. Recherche des présupposés par famille : environnement (horloge, stockage, atomicité, ordre de livraison), composants tiers, invariants d'état non écrits, exclusion mutuelle, bornes de ressource, redémarrage et annulation, hypothèses sur l'opérateur, composition cryptographique.
4. Quatre épreuves par candidat : (a) **nécessité** (une propriété nommée est fausse, ou un énoncé écrit privé de sens, sans l'exigence) ; (b) **exclusion par un texte** (recherche de termes dans tout le contrat et lecture du voisinage) ; (c) **non-circularité** (l'exigence n'est pas l'obligation reformulée ; `formal/ACCEPTANCE-CRITERIA.md`) ; (d) **recouvrement** avec une `HYP-xx`, une question `Q-xx` ou l'hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). Un candidat déjà écrit, déjà couvert par une `HYP-xx`, contradictoire, ambigu ou écart de code est écarté avec son motif (§4).
5. Exploitation des entrées : AUD-02 (aucune exigence tirée d'une disposition `unclear`, §6.4), AUD-03, AUD-07 §4, AUD-08 (indice, jamais source), CMP-01, `OPEN-QUESTIONS.md`, `DECISIONS.md`, AUD-04 et AUD-05 (renvois, §5).

**Axe 1, nécessité (`status`).** `nécessaire` : la propriété nommée est fausse sans l'exigence sous un adversaire ou un profil de panne du catalogue, scénario concret à l'appui. `plausible` : une lecture raisonnable de la propriété ou de l'énoncé la requiert ; la preuve n'échoue pas forcément sans elle. `à confirmer` : la nécessité dépend d'une décision normative ou d'une capacité adverse que le catalogue ne fixe pas, ou d'un argument non établi. Le statut ne dit rien de l'adoption ni de la difficulté de vérification.

**Axe 2, vérifiabilité (`verifiable_by`).** `reading` : la lecture du dépôt suffit à fixer l'exigence ; `model` : elle se tranche par une propriété ou une hypothèse de modèle ; `target` : elle exige une mesure sur cible (WireGuard Linux et WireGuard-NT, QUIC, TLS, TPM, DPAPI) ; `decision` : elle exige une décision normative ou d'exploitation. Règle uniforme : le fait que le dépôt ne montre pas un comportement tiers relève de l'axe 2, jamais de l'axe 1.

**Devenir proposé.** `hypothese`, `propriete`, `ifc` (clause d'un contrat d'interface), `limite` (limite documentée) ou `question` (décision à prendre) ; jamais décidé ici.

## 2. Tableau de synthèse

Entrées par famille et par statut.

| Famille | nécessaire | plausible | à confirmer | Total | Entrées |
| --- | ---: | ---: | ---: | ---: | --- |
| comportement d'un composant tiers (`third-party`) | 2 | 8 | 1 | 11 | IMP-01, IMP-02, IMP-03, IMP-06, IMP-08, IMP-11, IMP-27, IMP-28, IMP-33, IMP-34, IMP-35 |
| invariant d'état jamais écrit (`state-invariant`) | 0 | 3 | 2 | 5 | IMP-04, IMP-05, IMP-21, IMP-25, IMP-29 |
| stockage et durabilité (`storage`) | 1 | 2 | 0 | 3 | IMP-13, IMP-20, IMP-31 |
| atomicité (`atomicity`) | 0 | 1 | 2 | 3 | IMP-15, IMP-16, IMP-17 |
| ordre de livraison et d'exécution (`delivery`) | 1 | 0 | 0 | 1 | IMP-14 |
| exclusion mutuelle (`mutual-exclusion`) | 0 | 2 | 0 | 2 | IMP-19, IMP-30 |
| redémarrage et annulation (`restart-cancel`) | 0 | 2 | 0 | 2 | IMP-12, IMP-32 |
| horloge (`clock`) | 0 | 0 | 0 | 0 | aucune |
| borne de ressource (`resource-bound`) | 0 | 1 | 0 | 1 | IMP-23 |
| hypothèse sur l'opérateur (`operator`) | 0 | 1 | 1 | 2 | IMP-24, IMP-36 |
| composition cryptographique (`crypto-composition`) | 0 | 2 | 1 | 3 | IMP-09, IMP-10, IMP-26 |
| **Total** | 4 | 22 | 7 | 33 | |

Entrées par statut (nécessité) et par vérifiabilité.

| Vérifiable | nécessaire | plausible | à confirmer | Total |
| --- | ---: | ---: | ---: | ---: |
| par lecture (`reading`) | 0 | 3 | 0 | 3 |
| par modèle (`model`) | 2 | 3 | 1 | 6 |
| par mesure sur cible (`target`) | 2 | 13 | 1 | 16 |
| par décision (`decision`) | 0 | 3 | 5 | 8 |

La famille « composant tiers » concentre les entrées qui ne se closent que par mesure ; la famille « horloge » est vide depuis le retrait d'IMP-22 (DIS-11, DIS-22).

| Id | Exigence (titre) | Statut | Vérifiable | Dépend de (principal) | Recouvrement |
| --- | --- | --- | --- | --- | --- |
| IMP-01 | Aucun handshake à l'ancien PSK n'aboutit entre la référence et la prise d'effet de la pose | nécessaire | target | ETAT-03, AUT-03, C-17.1-19 | HYP-09, HYP-18, Q-01, H-ETAT03-… |
| IMP-02 | La valeur d'observation du pair ne change que sur un handshake réellement abouti | nécessaire | target | ETAT-03, AUT-03, C-17.1-19 | HYP-18, HYP-15, Q-01, H-ETAT03-… |
| IMP-03 | L'observation du backend distingue deux handshakes consécutifs et est publiée avec une latence bornée | plausible | target | ETAT-03, VIE-02, VIE-08 | HYP-18, Q-01, H-ETAT03-… |
| IMP-04 | En static_psk, un adversaire qui connaît le PSK statique peut faire committer sans détenir la clé WireGuard | à confirmer | decision | ETAT-03, C-17.1-19, C-17.1-27 | HYP-09, Q-03, H-ETAT03-… |
| IMP-05 | La pose d'un PSK n'altère ni la session ni le PSK des autres pairs | plausible | reading | ETAT-01, ETAT-07, MEN-17 | aucun |
| IMP-06 | Sous keep-alive de 25 s, intervalle de handshake, période d'observation et latence de lecture restent sous 150 s | plausible | target | VIE-06, VIE-07, C-17.1-22 | HYP-15, Q-06 |
| IMP-08 | Sans session valide, WireGuard n'émet rien en clair et le routage capturé persiste pendant la désynchronisation | plausible | target | VIE-09, C-17.1-26, MEN-21 | aucun |
| IMP-09 | Un PSK qui change sur la même paire WireGuard est couvert par l'analyse de sécurité de WireGuard | à confirmer | model | CLE-02, MEN-13, MEN-28 | HYP-09, HYP-14, Q-03 |
| IMP-10 | ML-KEM lie le chiffré au secret partagé, ce qui justifie l'absence du chiffré dans info | plausible | model | AUT-01, CLE-01, C-17.1-03 | HYP-03, HYP-02 |
| IMP-11 | Le socket de négociation épinglé à l'interface physique n'est pas capté par les routes du tunnel | plausible | target | C-17.1-01, VIE-01, OBS-05 | HYP-08 |
| IMP-12 | Le PSK négocié ne survit pas dans le noyau à l'arrêt de heliosd, ou les bornes de vie sont suspendues pendant la panne | plausible | target | C-17.1-21, VIE-03, ETAT-08 | Q-08 |
| IMP-13 | Le plancher persisté est monotone sous tout écrivain légitime, hors abaissement local explicite | nécessaire | model | ETAT-04, ETAT-08, ETAT-09 | HYP-05, Q-08 |
| IMP-14 | Une opération compensatrice n'est émise qu'après quiescence ou annulation effective de l'opération backend en vol | nécessaire | model | ETAT-05, ETAT-07, VIE-04 | HYP-18 |
| IMP-15 | La synchronisation backend est tout-ou-rien pour le pair visé et l'échec de sa propre restauration est observable | plausible | target | ETAT-02, ETAT-05, MEN-16 | HYP-18 |
| IMP-16 | Point de décision Q-07 : instant de lecture de l'état de confiance du client pendant une transaction | à confirmer | decision | IDE-03, ETAT-07, MEN-06 | Q-07 |
| IMP-17 | Point de décision Q-07 : instantané de l'état de confiance de la gateway lu par Orion pendant une transaction | à confirmer | decision | IDE-03, FRA-03, MEN-07 | Q-07 |
| IMP-19 | Orion mène au plus une négociation à la fois par profil, et « sa transaction courante » est bien définie | plausible | model | ETAT-06, VIE-02, VIE-07 | aucun |
| IMP-20 | Le plancher d'un profil Helios côté Orion est durable et son historique survit à la suppression et au redémarrage | plausible | model | ETAT-09, C-17.1-27, MEN-29 | HYP-05, Q-08 |
| IMP-21 | La relecture à chaud d'un PSK statique invalide ne laisse jamais le pair sans PSK ni ne le dégrade en silence | plausible | decision | CLE-03, ETAT-07, C-17.1-11 | aucun |
| IMP-23 | La somme du temps de pose d'Orion et du délai de confirmation tient sous l'idle timeout QUIC de 50 s | plausible | target | VIE-08, VIE-07, ETAT-05 | aucun |
| IMP-24 | Les clients légitimes ne partagent pas une adresse source au-delà du budget de 8 négociations par minute | plausible | decision | OBS-03, VIE-07, C-17.1-15 | HYP-07 |
| IMP-25 | Un refus d'essai tombé dans le repos de dix secondes ne consomme pas le budget de trois tentatives | à confirmer | decision | VIE-07, VIE-08, MEN-19 | Q-02 |
| IMP-26 | Reseed avant la génération des clés X25519 et de la clé WireGuard cliente | plausible | reading | ENR-03, CLE-04, C-17.1-29 | HYP-19, HYP-20 |
| IMP-27 | Le TPM descelle effectivement la clé gateway, ou échoue : aucune clé en clair ne le remplace hors développement | plausible | target | OBS-05, ENR-07, CLE-05 | aucun |
| IMP-28 | DPAPI lie effectivement les clés du client au compte utilisateur | plausible | target | OBS-05, C-17.1-28, MEN-24 | HYP-11 |
| IMP-29 | Les secrets absents de la liste de §16 sont effacés et non journalisés au même titre que ceux qu'elle liste | plausible | reading | CLE-05, ENR-07, C-17.1-29 | HYP-11 |
| IMP-30 | Une seule instance de heliosd pilote le plan de données et network.toml, sans autre écrivain | plausible | decision | ETAT-01, ETAT-07, FRA-02 | aucun |
| IMP-31 | Contrat de persistance du plancher : remplacement atomique et synchronisation du fichier et du répertoire | plausible | target | ETAT-04, ETAT-08, ENR-04 | HYP-05, Q-08 |
| IMP-32 | Le démarrage de heliosd écrase le PSK d'un pair déjà configuré dans un plan de données qui a survécu au processus | plausible | target | ETAT-08, ETAT-05, VIE-03 | aucun |
| IMP-33 | L'état du DRBG n'est pas dupliqué par une restauration d'instantané, un clone ou une reprise après suspension | à confirmer | target | CLE-04, CLE-06, FRA-01 | HYP-04 |
| IMP-34 | La pile QUIC applique Retry, l'échéance absolue non renouvelable et les limites de flux déclarés | plausible | target | OBS-03, OBS-04, FRA-01 | aucun |
| IMP-35 | La pile TLS impose TLS 1.3 mutuel sans reprise ni 0-RTT et valide chaîne, validité et nom | plausible | target | IDE-01, IDE-02, MEN-06 | HYP-01 |
| IMP-36 | Le composant qui applique la règle de réadmission connaît les clés retirées par peer remove | à confirmer | decision | ENR-05, ETAT-07, MEN-03 | aucun |

## 3. Entrées

Chaque citation donne l'identifiant de clause de l'index AUD-01, le fichier, les lignes, le SHA `fced071d` et la citation exacte ; `check_implicit.py` les vérifie toutes. « Rust (AUD-08) » est un indice, jamais une source normative. Identifiants non contigus : les entrées retirées ne sont pas réutilisées.

### IMP-01 · Aucun handshake à l'ancien PSK n'aboutit entre la référence et la prise d'effet de la pose

- **Exigence.** (a) Entre l'instant où la gateway mémorise l'observation de référence du pair et l'instant où le PSK candidat est effectif dans le backend, aucun handshake mélangeant l'ancien PSK ne peut aboutir et être publié ; (b) la lecture de référence est à jour : tout handshake abouti avant cette lecture est déjà publié par le backend. Ensemble : toute valeur publiée postérieure à la référence provient d'un handshake postérieur à la prise d'effet de la pose. L'exigence est vide en `static_psk`, où le candidat égale l'ancien PSK (voir IMP-04).
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `AUT-03` (obligation), `C-17.1-19` (ligne du §17), `MEN-15` (scénario), `MEN-30` (scénario).
- **Argument de nécessité.** ETAT-03 conclut qu'une observation « postérieure à la référence » atteste un handshake avec le candidat. Cette conclusion n'est vraie que si l'intervalle référence-pose est vide de handshakes aboutis avec l'ancien PSK : l'énoncé écrit assimile « postérieur à la référence » à « postérieur à la pose » sans dire pourquoi l'intervalle est vide.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1590-1592, SHA `fced071d` : « WireGuard postérieure à celle mémorisée immédiatement avant la pose du »
  - `C-11.2-18`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1608-1609, SHA `fced071d` : « Un handshake apparu après la pose a nécessairement utilisé le candidat : »
  - `C-13-63`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2288-2289, SHA `fced071d` : « Immédiatement avant la mutation, Helios mémorise l'observation de handshake du »
  - `C-11.2-13`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1601-1602, SHA `fced071d` : « mémorise la valeur brute du dernier handshake avant la pose et le watcher lui »
- **Statut (nécessité) et vérifiabilité.** nécessaire ; vérifiable par mesure sur cible. Sans cette exigence, l'implication d'ETAT-03 est fausse sur une trace où le pair légitime rekeye avec l'ancien PSK dans l'intervalle, ou dont un handshake abouti avant la référence n'est publié qu'après elle (retard de publication, HYP-18). Cherché dans le contrat sans succès : « Il n'y a jamais deux PSK valides » (l. 1862) dit que la pose est atomique, pas que la lecture de référence et la pose le sont ; « immédiatement avant la mutation » (l. 2288) n'est pas une exclusion.
- **Scénario où la propriété tombe.** Tunnel établi sous le PSK P0. Une identité cliente dont seules les clés TLS et ML-DSA sont volées ouvre une négociation `ml_kem`. La gateway lit la référence R (handshake H0 de la session légitime), dérive, signe sa réponse, prend son verrou, puis envoie la pose. Le client légitime rekeye avec P0 pendant ces opérations : la valeur publiée passe à H1 > R avant que P1 soit effectif. La confirmation de l'attaquant arrive, la gateway lit H1 > R, signe le commit et relève le plancher sans que l'attaquant détienne la clé WireGuard ni que H1 ait mélangé P1.
- **Non exclu par un texte.** §11.2 (l. 1608-1612) affirme la conclusion sans exclure l'intervalle ; §13 étape 6 (l. 2288-2289) ne dit pas que la pose est atomique avec la lecture de référence ; la liste fermée des causes de rollback (§11.3) n'y répond pas.
- **Non-circularité.** ETAT-03 est une implication de trace sur le commit ; IMP-01 porte sur l'ordonnancement du plan de données. Conjonction : IMP-01, IMP-02 et HYP-09 donnent presque directement la clause « un handshake observé après la pose a utilisé le candidat » ; c'est voulu, ces trois éléments sont les candidats de contenu de l'hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12) et ne doivent jamais être déchargés sans mesure sur cible. Ils ne donnent ni la validité de la confirmation, ni la liaison à la transaction et au challenge, ni l'identité du pair interrogé, ni la stricte supériorité de la séquence : ETAT-03 reste à prouver, sous cette hypothèse, et un résultat qui l'emploie est « établie sous hypothèses », jamais inconditionnel.
- **Recouvrement** (partiel). Avec hypothèses `HYP-09`, `HYP-18` ; questions `Q-01` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). HYP-09 (le handshake utilise le PSK sélectionné) ne rattache aucun handshake observé à un candidat ; HYP-18 est le réceptacle naturel d'une clause sur le retard et la provenance des observations. DEC-12 nomme la résiduelle sans en donner le contenu : IMP-01, IMP-02 et IMP-03 en sont les candidats.
- **Rust (AUD-08).** écarts D-03, D-01, D-21. Le code lit la référence avant la dérivation et la pose (H/protocol.rs:359), puis compare deux horodatages ; rien n'exclut un handshake à l'ancien PSK entre 359 et 345 (AUD-08 gateway §5). Indice, non source.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC-04 (ordre pose, acquittement, observation, fraîcheur de la lecture de référence) et contenu explicite de H-ETAT03 ; propriété à prouver : « tout commit signé suit une observation sans handshake concurrent à l'ancien PSK ».
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-04`, `TIM-06`, `CMP-05`, `EXP-01`, `EXP-02`, `EXP-04`.
- **Indices exploités.** AUD-03 : K-05, L-03 ; CMP-01 : G13.

### IMP-02 · La valeur d'observation du pair ne change que sur un handshake réellement abouti

- **Exigence.** Toute valeur non nulle que le backend publie pour un pair après la lecture de référence correspond à un handshake abouti de ce pair, postérieur à la dernière remise à zéro de l'observation ; ni la reconfiguration du pair, ni sa recréation, ni un saut de l'horloge système, ni une erreur de lecture suivie d'une lecture réussie ne produisent une valeur « nouvelle non nulle ».
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `AUT-03` (obligation), `C-17.1-19` (ligne du §17), `MEN-19` (scénario).
- **Argument de nécessité.** Le contrat écrit qu'une correction d'horloge ne peut fabriquer une preuve, parce que le watcher n'attribue une séquence qu'à une « nouvelle valeur non nulle ». L'affirmation ne tient que si une valeur nouvelle signifie handshake nouveau. ETAT-03 demande de justifier la relation entre la preuve et le contrat du backend : IMP-02 est une clause de ce contrat d'interface.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1601-1606, SHA `fced071d` : « L'observation WireGuard n'est pas comparée à l'horloge système. Le contrôleur »
  - `C-11.2-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1603-1604, SHA `fced071d` : « attribue une séquence monotone chaque fois que le backend publie une nouvelle »
  - `C-11.2-17`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1605-1606, SHA `fced071d` : « elle ne peut pas fabriquer une preuve. »
- **Statut (nécessité) et vérifiabilité.** nécessaire ; vérifiable par mesure sur cible. La propriété « aucune preuve sans handshake » est fausse sans elle pour un backend qui dérive la valeur de l'heure courante moins un âge.
- **Scénario où la propriété tombe.** Condition d'un contrat d'interface, non fait établi du backend. Pour un backend qui rapporte `maintenant - âge` (comportement possible, non observé), un saut de l'horloge système de dix secondes entre la lecture de référence et la lecture de contrôle fait dépasser la seconde valeur sur la première sans handshake : le watcher attribue une séquence supérieure et le commit est signé sans handshake. Le backend gateway lu publie un horodatage absolu (D-01) ; le noyau et WireGuard-NT ne sont pas lus.
- **Non exclu par un texte.** L'énoncé « une correction d'horloge ne peut pas fabriquer une preuve » (l. 1605-1606) est la conséquence revendiquée, non une garantie du backend : il n'exige pas que la valeur publiée soit insensible à l'horloge.
- **Non-circularité.** ETAT-03 relie commit et handshake ; IMP-02 fixe une propriété de l'observable. Avec IMP-01 et HYP-09 elle forme presque la clause « handshake avec le candidat » : ces éléments sont les candidats de contenu de `H-ETAT03-<backend>-<mode>` (DEC-12), jamais déchargés sans mesure sur cible ; la validité de la confirmation, la liaison à la transaction et au pair restent à prouver (voir IMP-01).
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`, `HYP-15` ; questions `Q-01` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). HYP-18 est le réceptacle de cette exigence (déclarer provenance, retard, remises à zéro) : la part « provenance » y est presque totalement couverte, à condition que la déclaration porte l'invariance sans handshake ; HYP-15 ne vise que les horloges du modèle.
- **Rust (AUD-08).** écarts D-01, D-33, D-53, D-22. Gateway : `Option<SystemTime>` lu à la demande, sans séquence (D-01). Orion : âge murale comparé à une durée monotone et erreur de lecture confondue avec `None` (D-33, D-53). Le comportement du noyau et de WireGuard-NT n'est pas lisible dans les fichiers examinés.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC-04 sur la provenance et la monotonie de l'observation ; mesure EXP-04 (observations anciennes, retardées, remises à zéro) ; propriété à prouver : « séquence strictement croissante seulement sur handshake réel ».
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-04`, `TIM-06`, `TIM-09`, `CMP-05`, `EXP-01`, `EXP-02`, `EXP-04`.
- **Indices exploités.** AUD-03 : K-05, L-04 ; CMP-01 : G13.

### IMP-03 · L'observation du backend distingue deux handshakes consécutifs et est publiée avec une latence bornée

- **Exigence.** (a) La résolution de l'observation du backend permet de distinguer deux handshakes consécutifs du même pair : un handshake postérieur à la référence produit une valeur strictement supérieure, même dans la même unité de temps ; (b) un handshake abouti est publié dans un délai borné, inférieur à la marge du délai de confirmation de 45 s.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `VIE-02` (obligation), `VIE-08` (obligation).
- **Argument de nécessité.** Le commit exige une séquence « strictement supérieure » et la gateway interroge le backend après la confirmation. Si deux handshakes rapprochés portent la même valeur brute, ou si la publication tarde, l'égalité ou l'absence est un faux négatif : sûr, mais le chemin nominal et le renouvellement deviennent inatteignables pour ces traces. Condition de non-vacuité de l'antécédent d'ETAT-03. Le retard de publication touche aussi la sûreté par la fraîcheur de la référence (IMP-01 b).
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-15`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1603-1604, SHA `fced071d` : « valeur non nulle. Le commit exige une séquence strictement supérieure. Une »
  - `C-12.3-61`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1970-1976, SHA `fced071d` : « La règle est donc explicite : **lors d'un renouvellement, Orion force un »
  - `C-13-86`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2324-2326, SHA `fced071d` : « backend toutes les 250 ms. La confirmation n'est autorisée que si sa séquence »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Une lecture raisonnable du critère « strictement supérieure » et de l'étape 8 la requiert. La sûreté n'en dépend pas pour (a) et (b) (faux négatifs) ; la vivacité et l'atteignabilité oui. La résolution et la latence réelles du noyau et de WireGuard-NT ne sont pas visibles dans le dépôt : l'axe de vérifiabilité est la mesure sur cible.
- **Non-circularité.** Condition sur la granularité de l'observable, non sur le commit : elle ne dit rien de l'appartenance du handshake au candidat.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18` ; questions `Q-01` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). HYP-18 demande de déclarer la provenance et le retard, sans fixer leur contenu ; IMP-03 est candidate à la résiduelle de DEC-12 pour la non-vacuité de l'antécédent (revue P3-7).
- **Rust (AUD-08).** écarts D-01, D-21. L'égalité de deux valeurs donne `false` côté gateway (H/protocol.rs:532-536) ; Orion compare `age <= elapsed` (B/negotiation.rs:486-489). La résolution de `last_handshake` est à observer sur cible (AUD-08 §5).
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse d'atteignabilité du modèle (non-vacuité), déclarée par backend ; mesure sur cible (EXP-01, EXP-02) pour la résolution.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-12`, `TIM-06`, `EXP-01`, `EXP-02`, `EXP-04`.
- **Indices exploités.** AUD-03 : K-05.

### IMP-04 · En static_psk, un adversaire qui connaît le PSK statique peut faire committer sans détenir la clé WireGuard

- **Exigence.** En `static_psk`, pour un adversaire qui possède les clés TLS et ML-DSA du client et connaît le PSK statique, un handshake observé après la pose peut provenir du pair légitime : le candidat égale le PSK déjà posé. La phrase « une identité privée de la clé WireGuard ne peut jamais committer » (l. 2332-2333) n'est donc établie qu'en `ml_kem`, ou pour un adversaire ignorant le PSK statique. Cette capacité (TLS, ML-DSA et PSK statique, sans clé WireGuard) n'est pas nommée par les lignes d'adversaire du catalogue (l. 90-93).
- **Famille.** `state-invariant`.
- **Propriétés qui en dépendent.** `ETAT-03` (obligation), `C-17.1-19` (ligne du §17), `C-17.1-27` (ligne du §17), `MEN-15` (scénario).
- **Argument de nécessité.** Le contrat appuie l'attribution du handshake sur le fait que WireGuard mélange le candidat dans chaque handshake nouveau. En `static_psk` le candidat est la valeur déjà configurée : cette attribution tombe pour un adversaire qui passe l'engagement HMAC (étape 5), donc qui connaît le PSK statique.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-21`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1608-1612, SHA `fced071d` : « aussi la clé privée WireGuard et le candidat. »
  - `C-13-93`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2332-2333, SHA `fced071d` : « une pose candidate, mais jamais la committer ni relever le plancher. »
  - `C-12.1-16`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1783, SHA `fced071d` : « | pair gateway → client, 25 s | garantit les handshakes que la gateway observe | »
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par décision. Après réouverture du texte (revue P1-3) : sans la connaissance du PSK statique l'engagement échoue avant la pose (étape 5, l. 2275-2281) et la phrase tient ; la propriété n'est fausse que sous une capacité hors catalogue. Le statut devient `nécessaire` si AUD-GATE admet cet adversaire dans le catalogue ; sinon l'entrée est une limite de portée d'une revendication écrite, déjà visée par DEC-12 (deux énoncés par mode) et AUD-03 K-07.
- **Scénario conditionnel.** Pair `static_psk` connecté. Un attaquant muni des clés TLS et ML-DSA du client et du PSK statique, sans la clé WireGuard, déclenche une négociation en observant le WAN. La pose réinstalle le PSK en place, le client légitime rekeye dans la fenêtre de 45 s, la gateway lit une valeur supérieure et signe le commit. Sans le PSK statique, l'engagement échoue avant la pose.
- **Non-circularité.** La restriction délimite la portée de ETAT-03 par mode ; elle ne reformule pas l'obligation et n'établit rien en `ml_kem`, qui dépend de IMP-01 et IMP-02.
- **Recouvrement** (partiel). Avec hypothèses `HYP-09` ; questions `Q-03` ; hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). DEC-12 sépare fraîcheur et appartenance « par mode » ; AUD-03 K-07 relève l'absence de grille objet par mode dans le contrat. Le texte du contrat ne porte pas la restriction.
- **Rust (AUD-08).** écarts D-03. En `static_psk` le candidat égale le PSK déjà configuré (AUD-08 orion §3, K/key_negotiation.rs:453-457) : « la preuve ne change rien ».
- **Devenir proposé** (non décidé) : `limite`. Limite de portée de la revendication des lignes 2332-2333 ; énoncés ETAT-03 séparés par mode (DEC-12) ; décision d'AUD-GATE sur l'adversaire « TLS, ML-DSA et PSK statique ».
- **Lots du registre.** `PROP-ETAT`, `TLA-04`, `TAM-08`, `SPEC-HYPOTHESES`.
- **Indices exploités.** AUD-03 : K-07, K-05.

### IMP-05 · La pose d'un PSK n'altère ni la session ni le PSK des autres pairs

- **Exigence.** L'écriture backend qui installe ou restaure le PSK d'un pair ne modifie ni le PSK, ni la session, ni l'état d'un autre pair du même plan de données.
- **Famille.** `state-invariant`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-01` (obligation), `ETAT-07` (obligation), `MEN-17` (scénario).
- **Argument de nécessité.** La garantie « un pair admis ne peut modifier, retirer ni renouveler le slot d'un autre pair » porte sur l'autorisation (IDE-02, ETAT-01, ETAT-07) ; son pendant sur le plan de données est qu'une écriture backend n'a pas d'effet de bord sur un autre pair. La pose modifie la configuration runtime, le pair du backend et le slot du noyau, et le contrat parle d'un sérialiseur par pair, non de la granularité de l'écriture.
- **Énoncés écrits qui la présupposent.**
  - `C-13-65`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2291-2292, SHA `fced071d` : « modifie la configuration runtime en mémoire, le pair WireGuard du backend et le »
  - `C-11.1-31`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1557-1559, SHA `fced071d` : « verrou, mais toute écriture backend est validée par un compare-and-swap sur la »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par lecture. Lecture raisonnable de l'isolation entre pairs. La seconde moitié de la version initiale (configuration mémoire identique au backend) était un invariant d'implémentation : retirée (revue P3-4).
- **Non-circularité.** Condition sur la granularité de l'écriture du backend ; ETAT-01 et ETAT-07 portent la propriété du slot et la non-restauration, que l'exigence ne reformule pas.
- **Recouvrement** (aucun). HYP-18 ne mentionne que l'observation et l'acquittement d'une opération, non l'effet sur les autres pairs.
- **Rust (AUD-08).** écarts D-18, D-27. `wg_config` projette tous les pairs avec leur PSK en mémoire puis `sync_peers` (O/data_plane.rs:36-65, 333-345, AUD-08 gateway §2) ; un verrou global tient pendant l'attente backend (D-18).
- **Devenir proposé** (non décidé) : `hypothese`. Invariant de modèle « une synchronisation ne change que le pair visé » ; propriété TLA+ de non-interférence.
- **Lots du registre.** `SPEC-STATE`, `TLA-02`, `TLA-03`, `RUST-04`.
- **Indices exploités.** AUD-07 : E-01.

### IMP-06 · Sous keep-alive de 25 s, intervalle de handshake, période d'observation et latence de lecture restent sous 150 s

- **Exigence.** Pour un pair négocié dont la gateway pose un keep-alive de 25 s, tant que le pair répond, l'intervalle maximal entre deux handshakes aboutis, augmenté de la période d'observation (10 s) et de la latence de lecture du backend, reste inférieur à 150 s (seuil d'Orion) et à 300 s (seuil de la gateway), sur le noyau Linux et sur WireGuard-NT. Avec un rekey à 120 s, la marge côté Orion est de l'ordre de 20 s moins la latence de lecture (calcul à partir des valeurs écrites, non observé).
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `VIE-06` (obligation), `VIE-07` (obligation), `C-17.1-22` (ligne du §17), `C-17.1-23` (ligne du §17), `MEN-19` (scénario).
- **Argument de nécessité.** Les deux seuils de vivacité lisent l'âge du dernier handshake. Si un tunnel sain peut rester plus de 150 s sans handshake, Orion renégocie un tunnel sain ; si le seuil de 300 s est atteint sur un pair vivant, la gateway détruit son PSK.
- **Énoncés écrits qui la présupposent.**
  - `C-12.1-19`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1788-1791, SHA `fced071d` : « 25 secondes vers chaque pair négocié, elle provoque un rekey environ toutes les »
  - `C-12.4-15`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2081, SHA `fced071d` : « Cette récupération suppose un keep-alive persistant. Cette hypothèse n'est pas »
  - `C-04.5-26`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 764-766, SHA `fced071d` : « se lisent tous deux sur le plan de données. Ils encadrent les 180 secondes au »
  - `C-04.5-23`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 759, SHA `fced071d` : « | période d'observation du plan de données | 10 secondes | »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Le contrat énonce la conséquence (« un rekey environ toutes les deux minutes ») comme garantie de sa propre configuration, mais elle repose sur des temporisations de WireGuard que le dépôt ne fixe pas (README AUD-01 11-15, point 5 ; CMP-01 G13). Argument de nécessité de même force que IMP-03 : un tunnel sain traité comme mort provoque des renégociations (Orion) ou la destruction du PSK (gateway). L'incertitude porte sur la vérifiabilité, non sur la nécessité.
- **Non-circularité.** Hypothèse sur la cadence des handshakes d'un composant tiers ; VIE-06 est la propriété de retrait à 300 s, qui en dépend sans la contenir. Les deux ne sont pas équivalentes : VIE-06 reste fausse si la récupération est mal bornée.
- **Recouvrement** (partiel). Avec hypothèses `HYP-15` ; questions `Q-06`. HYP-15 parle des bornes d'horloge et de compteur, non de la cadence des rekeys sous keep-alive ; Q-06 pose début, franchissement et observation périodique. Le point « keep-alive posé par la gateway » est écrit mais porté par aucune obligation (AUD-03 lacune 1 ; AUD-04 RN-18 fusionné ici).
- **Rust (AUD-08).** Aucun écart numéroté. Le poseur du keep-alive n'est pas cartographié par AUD-08 ; les valeurs 120 s et 180 s sont celles de WireGuard et ne sont pas fixées dans le code lu.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse HYP-15 étendue ou nouvelle hypothèse « cadence de rekey » par backend ; mesure EXP-12 ; obligation à ajouter pour le keep-alive (AUD-03 lacune 1).
- **Lots du registre.** `SPEC-HYPOTHESES`, `TIM-05`, `TIM-08`, `EXP-12`, `TLA-12`.
- **Indices exploités.** AUD-03 : lacune-1 ; CMP-01 : G13.

### IMP-08 · Sans session valide, WireGuard n'émet rien en clair et le routage capturé persiste pendant la désynchronisation

- **Exigence.** Lorsque les deux bouts n'ont pas le même PSK, ou que la montée de l'interface échoue en cours de route, aucun paquet n'est émis en clair vers l'interface physique : l'adaptateur WireGuard et les routes qu'il capture restent en place jusqu'à une action explicite de l'utilisateur.
- **Famille.** `third-party`, composant `wireguard`.
- **Propriétés qui en dépendent.** `VIE-09` (obligation), `C-17.1-26` (ligne du §17), `MEN-21` (scénario).
- **Argument de nécessité.** Le contrat justifie l'absence de fuite par le rejet des paquets par WireGuard pendant la désynchronisation. Cette justification suppose à la fois le comportement de rejet de WireGuard et la persistance des routes capturées, y compris après un échec partiel de la configuration.
- **Énoncés écrits qui la présupposent.**
  - `C-11.4-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1656-1658, SHA `fced071d` : « l'adaptateur monté ; les paquets sont rejetés par WireGuard ; il n'y a pas de »
  - `C-11.4-05`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1658, SHA `fced071d` : « fuite vers l'interface physique. »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Une lecture raisonnable de VIE-09 (« protection de routage annoncée ») la requiert ; AUD-03 relève que le mécanisme « adaptateur conservé, paquets rejetés » n'est énoncé par aucune obligation (ligne partielle 17.1-26).
- **Non-circularité.** Comportement du plan de données et du routage ; VIE-09 est la propriété d'état d'Orion après échec de négociation, dont cette hypothèse est une condition de réalisation, non une paraphrase.
- **Recouvrement** (aucun). HYP-08 couvre l'authentification et l'intégrité du tunnel, non l'absence d'émission en clair ni le maintien des routes ; MEN-27 renvoie ces garanties aux essais sur cible (EXP-09).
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
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par modèle. CMP-01 relève les trous G1 (PSK issu d'une KDF) et G4 (PSK renouvelé) : aucune source lue ne traite le cas. Le contrat ne l'énonce pas comme hypothèse.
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par modèle. Pour 17.1-03 la signature de la réponse suffit sous HYP-02 : l'exigence n'est pas nécessaire à la propriété de substitution, mais à la justification écrite (l. 1503-1504 « déjà lié au secret ML-KEM et à la signature ») et à CLE-01 si la clé de signature est compromise. CMP-01 G11 : ML-KEM est LEAK-BIND mais pas MAL-BIND (résumé seulement).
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. La clause est écrite ; son présupposé (comportement de la pile QUIC et du routage de l'OS) est renvoyé aux essais cibles au §20.2. AUD-03 lacune 2 (C-13-07, C-13-08) la relève comme non portée par une obligation.
- **Non-circularité.** Condition d'environnement sur la pile réseau ; 17.1-01 et VIE-01 sont des propriétés du protocole qui en dépendent.
- **Recouvrement** (partiel). Avec hypothèses `HYP-08`. HYP-08, 2e colonne, renvoie l'identification d'un pair à la frontière déployée ; MEN-27 et OBS-05 renvoient routage et pare-feu aux essais (EXP-09). HYP-01 (canal honnête) n'est pas concernée (revue P3-1).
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Lecture raisonnable : le texte décrit le vidage au démarrage sans dire ce que devient le noyau pendant l'arrêt ; la réponse dépend de la durée de vie de l'interface WireGuard par rapport à `heliosd` (non lue).
- **Non-circularité.** Condition sur le cycle de vie du plan de données ; VIE-03 est la borne de vie, qui en dépend sans la reformuler.
- **Recouvrement** (partiel). Avec questions `Q-08`. MEN-18 et MEN-30 posent la panne du processus ; ETAT-08 porte le redémarrage. Q-08 traite la durabilité des états persistants, non l'état du noyau pendant l'arrêt.
- **Rust (AUD-08).** Aucun écart numéroté. Le démarrage reconstruit les slots depuis `network` (H/server.rs:42-50, AUD-08 gateway §8) ; la vie de l'interface noyau pendant l'arrêt n'est pas lue.
- **Devenir proposé** (non décidé) : `limite`. Hypothèse de disponibilité (HYP-16) ou limite documentée ; mesure EXP-06 (persistance après crash) pour l'état du noyau.
- **Lots du registre.** `TLA-07`, `TIM-03`, `EXP-06`, `EXP-12`.

### IMP-13 · Le plancher persisté est monotone sous tout écrivain légitime, hors abaissement local explicite

- **Exigence.** Le plancher persisté d'un pair ne redescend sous l'effet d'aucune écriture légitime du fichier qui le porte (élévation au commit, `peer add`, `peer remove`, API, réécriture de `heliosd run`), sauf l'abaissement local explicite suivi d'un redémarrage (§14). Mécanismes possibles, non imposés : exclusion mutuelle des écrivains avec relecture sous verrou, ou fusion par maximum.
- **Famille.** `storage`.
- **Propriétés qui en dépendent.** `ETAT-04` (obligation), `ETAT-08` (obligation), `ETAT-09` (obligation), `C-17.1-27` (ligne du §17), `MEN-18` (scénario), `MEN-26` (scénario).
- **Argument de nécessité.** ETAT-04 exige un plancher durable avant la signature ; ETAT-08 et ETAT-09 exigent qu'il survive au redémarrage. Cela suppose que le fichier n'est pas ensuite réécrit à un niveau inférieur par un autre chemin qui l'a lu avant l'élévation. Le contrat ne traite que l'adoption en mémoire au hot-reload.
- **Énoncés écrits qui la présupposent.**
  - `C-14-07`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2356-2357, SHA `fced071d` : « Un commit réussi élève le plancher au mode utilisé, et la persistance précède la »
  - `C-14-09`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2359-2362, SHA `fced071d` : « Le plancher ne redescend pas par hot-reload : la relecture de configuration »
  - `C-P-115`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 186-187, SHA `fced071d` : « chargement, et `heliosd run` le réécrit avant son premier chargement : un »
  - `C-P-101`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 161-163, SHA `fced071d` : « nouveau `network.toml` : l'orchestrateur retire le pair du plan de données et »
- **Statut (nécessité) et vérifiabilité.** nécessaire ; vérifiable par modèle. ETAT-08 et ETAT-09 sont faux sans elle dès que deux écrivains coexistent ; le contrat en nomme plusieurs (commit, `heliosd run`, `peer remove`, API ou fichier) sans les sérialiser entre eux.
- **Scénario où la propriété tombe.** `helios peer add` lit `network.toml` (plancher du pair P = `static_psk`) puis attend. Le pair P commite en `ml_kem` : le plancher `ml_kem` est écrit et synchronisé, le commit est signé. `peer add` termine et réécrit le fichier entier à partir de sa lecture ancienne : le plancher de P redescend à `static_psk` sur disque. Le runtime garde `ml_kem` (adoption au hot-reload), mais au redémarrage suivant le plancher durable manque : un client réseau peut redescendre à `static_psk`.
- **Non exclu par un texte.** §11.1 point 4 et §14 ne parlent que de l'adoption en mémoire par le hot-reload (l. 1574-1576, 2359-2362) ; la synchronisation disque du plancher (l. 1593-1594) ne dit rien d'un second écrivain. La règle du dépôt qui interdit de reconstruire le fichier depuis une vue expurgée (AGENTS.md) n'est pas une source normative du contrat.
- **Non-circularité.** ETAT-04 porte l'ordre persistance avant signature, ETAT-08 la conservation au redémarrage : la monotonie sous écrivains multiples ne découle d'aucune des deux et le modèle doit représenter explicitement les écrivains. M-2 (IMP-31) porte le contrat de persistance de chaque écriture ; IMP-13 la composition de plusieurs écritures.
- **Recouvrement** (partiel). Avec hypothèses `HYP-05` ; questions `Q-08`. HYP-05 ne couvre que la survie d'une écriture durable ; Q-08 et MEN-26 traitent la restauration d'un instantané et l'altération hors contrat, pas l'écrasement par un écrivain légitime concurrent.
- **Rust (AUD-08).** Aucun écart numéroté. L'élévation passe par `save_projected` sous le verrou d'écriture de `network`, distinct du verrou `transactions` (AUD-08 gateway §8, T-13). Les autres écrivains de `network.toml` ne sont pas cartographiés.
- **Devenir proposé** (non décidé) : `propriete`. Propriété d'état persistant à prouver en TLA+ avec écrivains multiples (TLA-06) ; ou hypothèse explicite d'écrivain unique si le contrat le décide.
- **Lots du registre.** `SPEC-STATE`, `TLA-06`, `TLA-07`, `TLA-08`, `EXP-06`.
- **Indices exploités.** AUD-02 : A-V4-88, A-V4-89, A-V4-105.

### IMP-14 · Une opération compensatrice n'est émise qu'après quiescence ou annulation effective de l'opération backend en vol

- **Exigence.** Pour un pair donné, aucune opération backend compensatrice (restauration du rollback, retrait) n'est émise tant qu'une opération précédente du même pair est en vol ; ou, de façon équivalente, une opération émise plus tôt ne prend pas effet après une opération émise plus tard. Version forte, option d'`ifc` : exécution FIFO par pair.
- **Famille.** `delivery`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-05` (obligation), `ETAT-07` (obligation), `VIE-04` (obligation), `MEN-16` (scénario), `MEN-17` (scénario).
- **Argument de nécessité.** Le compare-and-swap valide la génération à l'émission. Il ne prévient pas une inversion entre émission et effet : si la restauration du rollback dépasse la pose en vol, le backend garde le candidat alors que l'état logique est restauré. Le fondement du scénario est le catalogue (`Pannes et ordonnancement`, l. 67-70, et MEN-16 : « une opération backend peut agir avant que son retour soit reçu »), non le contrat seul, qui réunit vérification, écriture et insertion en « une seule section sérialisée » (l. 46-47).
- **Énoncés écrits qui la présupposent.**
  - `C-11.1-31`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1557-1559, SHA `fced071d` : « verrou, mais toute écriture backend est validée par un compare-and-swap sur la »
  - `C-11.3-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1648-1649, SHA `fced071d` : « La restauration réinstalle le PSK précédent ou vide le slot. Le backend restaure »
  - `C-11.1-46`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1577-1578, SHA `fced071d` : « 5. Un rollback n'est exécuté que si l'état est encore `preparing` avec la même »
- **Statut (nécessité) et vérifiabilité.** nécessaire ; vérifiable par modèle. ETAT-05 est fausse sans elle sur une trace d'annulation après émission de la pose, que le catalogue exige de faire varier (annulations, réponses tardives). Version faible retenue (quiescence) après revue P2-4 ; la FIFO est plus forte que nécessaire.
- **Scénario où la propriété tombe.** Pose du candidat émise ; Orion ferme la connexion avant l'acquittement. La garde de rollback est déclenchée et émet la restauration du PSK précédent. Si le backend exécute la restauration avant la pose en vol, la pose s'applique ensuite : le slot logique est restauré (`Empty` ou `configured_static`), le noyau porte le candidat que personne ne possède.
- **Non exclu par un texte.** La clause de compare-and-swap (l. 1557-1559) interdit à une opération « devenue obsolète » de toucher le backend mais ne dit rien des opérations déjà émises ; le préambule réunit vérification, écriture backend et insertion en « une seule section sérialisée » (l. 46-47), que l'annulation d'une tâche quitte alors que la requête est en vol ; MEN-16 pose le scénario (« une opération backend peut agir avant que son retour soit reçu ») sans l'exclure.
- **Non-circularité.** ETAT-05 énonce le résultat du rollback ; l'exigence porte sur l'ordonnancement du backend (file par pair), qui n'est ni déduite ni équivalente à ETAT-05 : on peut la fausser dans un modèle et obtenir le contre-exemple.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`. HYP-18 demande de déclarer « l'effet d'une réponse tardive » ; l'ordre relatif de deux écritures émises n'est pas dans son énoncé.
- **Rust (AUD-08).** écarts D-27, D-18, D-26. Une requête envoyée est exécutée même si le demandeur est détruit ; les écritures passent par un canal `mpsc` consommé par l'orchestrateur (O/data_plane.rs:358, AUD-08 gateway §2), ce qui donne l'ordre FIFO ; la génération est incrémentée après l'écriture backend (D-27).
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur l'ordre de livraison et d'exécution des écritures backend par pair ; expérience EXP-05 (annulation après effet backend) ; hypothèse de modèle FIFO par pair.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-03`, `TLA-05`, `RUST-04`, `EXP-05`.
- **Indices exploités.** AUD-03 : K-04.

### IMP-15 · La synchronisation backend est tout-ou-rien pour le pair visé et l'échec de sa propre restauration est observable

- **Exigence.** L'opération de synchronisation du backend est tout-ou-rien du point de vue du pair visé, et l'échec de la restauration que le backend exécute lui-même en cas d'échec est rendu observable par le contrôleur (erreur distincte d'un succès).
- **Famille.** `atomicity`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-02` (obligation), `ETAT-05` (obligation), `MEN-16` (scénario).
- **Argument de nécessité.** Le contrat écrit que « le backend restaure aussi son état en cas d'échec de `sync_peers` » sans dire ce qu'il advient si cette restauration échoue. Sans signalisation de cet échec, aucun nettoyage ultérieur ne peut être déclenché, quelle que soit l'obligation.
- **Énoncés écrits qui la présupposent.**
  - `C-11.3-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1648-1649, SHA `fced071d` : « La restauration réinstalle le PSK précédent ou vide le slot. Le backend restaure »
  - `C-13-65`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2290-2292, SHA `fced071d` : « modifie la configuration runtime en mémoire, le pair WireGuard du backend et le »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Lecture raisonnable de ETAT-02 et ETAT-05 : le texte suppose la restauration réussie ; le comportement sur échec n'est écrit nulle part (AUD-08 D-26). Retrait de la moitié « conserve une responsabilité de nettoyage » (revue P1-1) : c'est l'obligation ETAT-05 et MEN-16 ; elle n'a pas de clause de corps (AUD-03 K-04, AUD-05 REN-24) et relève de la décision d'AUD-GATE, non d'une hypothèse.
- **Non-circularité.** Condition sur le composant tiers (atomicité de la synchronisation, observabilité de l'échec de restauration). La responsabilité de nettoyage persistante reste portée par ETAT-05 et n'est ni supposée ni garantie par IMP-15.
- **Recouvrement** (partiel). Avec hypothèses `HYP-18`. HYP-18 admet les échecs et demande de déclarer provenance et acquittement ; l'atomicité par pair et l'observabilité de l'échec de restauration n'y figurent pas.
- **Rust (AUD-08).** écarts D-26, D-24. Si la restauration backend échoue, le slot reste `Preparing`, le pair réservé, et seuls un retrait de pair ou un redémarrage le libèrent ; la garde est désarmée (D-26).
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur l'atomicité de `sync_peers` et la signalisation d'échec de restauration ; propriété TLA-05.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-03`, `TLA-05`, `EXP-05`.
- **Indices exploités.** AUD-03 : K-04.

### IMP-16 · Point de décision Q-07 : instant de lecture de l'état de confiance du client pendant une transaction

- **Exigence.** La spécification fixe, pour une transaction ouverte, l'instant de lecture de l'état de confiance du client (génération de certificat, expiration, révocation par objet signé), entre l'étape 8 de validation et la signature du commit. Hors périmètre : `peer remove` (relecture écrite, préambule l. 163-167 et §11.1 point 1) et une transition de leaf gateway (bascule par redémarrage, qui annule les transactions).
- **Famille.** `atomicity`, composant `astra`.
- **Propriétés qui en dépendent.** `IDE-03` (obligation), `ETAT-07` (obligation), `MEN-06` (scénario), `MEN-07` (scénario).
- **Argument de nécessité.** « L'état de confiance local commande l'admission » (MEN-06) et « seules les paires de génération prévues valent » (MEN-07) ne disent pas à quel instant l'état est lu. Le contrat ne relit que l'appartenance au `network.toml` et la génération runtime.
- **Énoncés écrits qui la présupposent.**
  - `C-13-41`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2260-2261, SHA `fced071d` : « 7. certificat PQ client signé par `CA-PQ` ; »
  - `C-13-42`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2261, SHA `fced071d` : « 8. empreinte du certificat PQ admise pour le pair ; »
  - `C-13-47`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2265-2266, SHA `fced071d` : « 12. **consommation atomique du challenge** et réservation de la génération, »
  - `C-P-101`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 163-167, SHA `fced071d` : « refuse dès lors toute pose de PSK pour lui. Le slot l'apprend sous le verrou »
  - Autre texte (indice ou précision), `docs/specification/ROTATION-CERTIFICATS.md`, l. 3756-3757, SHA `fced071d` : « des négociations y détiennent des slots de PSK. Toute bascule programmée est »
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par décision. Recouvre entièrement Q-07 et les points AUD-07 P08, P13, P15, P18, P24 : l'exigence manquante est de décider, non d'inférer ; l'entrée est un point de décision et non un candidat d'hypothèse (revue P2-8). Côté gateway, les transitions de leaf sont des redémarrages (ROTATION-CERTIFICATS l. 3756-3757 ; contrat l. 2616 ; §12.5), ce qui réduit la portée à l'état client.
- **Non-circularité.** Exigence de cohérence entre deux instants de lecture ; IDE-03 énonce l'appariement des générations à un point de décision, non la durée de validité de la lecture.
- **Recouvrement** (total). Avec questions `Q-07`. Q-07 est précisément la question des points de réévaluation ; E-01, E-04 et E-07 d'AUD-07 relèvent le silence sur le sérialiseur du commit client, l'étape de l'appariement et « l'instant courant ».
- **Rust (AUD-08).** écarts D-12. Aucune relecture du registre ni des épingles entre `verify_against` et la pose, ni jusqu'au commit ; seules l'appartenance à `network.peers` et la génération sont relues (D-12, AUD-08 gateway §7).
- **Devenir proposé** (non décidé) : `question`. Décision de Q-07 à prendre à AUD-GATE ; contrat d'interface IFC-02 (états de confiance visibles et instants de lecture) ; propriété TLA-08 selon la décision.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-08`, `TAM-09`, `TIM-07`.
- **Indices exploités.** AUD-03 : L-07 ; AUD-07 : P08, P13, P15, P18, P24, E-01, E-04, E-07, E-13, E-15.

### IMP-17 · Point de décision Q-07 : instantané de l'état de confiance de la gateway lu par Orion pendant une transaction

- **Exigence.** La spécification fixe si l'état de confiance de la gateway (leaf active et suivante, pin, `activation_at`) que lit Orion à l'ouverture, à la vérification de la réponse et à celle du commit est un même instantané du profil pendant toute la transaction, ou si les promotions locales échues sont appliquées en cours de transaction.
- **Famille.** `atomicity`, composant `astra`.
- **Propriétés qui en dépendent.** `IDE-03` (obligation), `FRA-03` (obligation), `MEN-07` (scénario).
- **Argument de nécessité.** La vérification d'Orion contre « l'état actif/suivant du profil » ne dit pas si cet état est relu entre l'ouverture du canal, la réponse et le commit. Si le profil change entre ces instants, la leaf vérifiée peut ne plus être celle qui a servi au mTLS.
- **Énoncés écrits qui la présupposent.**
  - `C-13-71`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2300-2303, SHA `fced071d` : « l'autorisation de son empreinte dans l'état actif/suivant du profil et la »
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par décision. Recouvre Q-07 et AUD-07 P03, P10, P16, P19, P23 (« non spécifié ») ; aucun texte ne fixe l'instant de lecture côté Orion (AUD-07 E-02). Point de décision, non candidat d'hypothèse (revue P2-8).
- **Non-circularité.** Condition de cohérence de lecture côté Orion ; IDE-03 n'énonce pas la stabilité de l'instantané.
- **Recouvrement** (total). Avec questions `Q-07`. HYP-10 (ancre confirmée hors bande) ne porte pas la mise à jour de l'état actif/suivant ; Q-07 couvre la portée d'une session ouverte sous un état antérieur.
- **Rust (AUD-08).** écarts D-42. La négociation compare à la seule leaf du profil ; l'état de confiance actif/suivant n'est lu que par l'inventaire, la récupération et la mise à jour de confiance (D-42, AUD-08 orion §10).
- **Devenir proposé** (non décidé) : `question`. Décision de Q-07 à prendre à AUD-GATE ; IFC-02, côté Orion ; propriété TLA-08.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-08`, `TAM-09`.
- **Indices exploités.** AUD-03 : L-07 ; AUD-07 : P03, P10, P16, P19, P23, E-02.

### IMP-19 · Orion mène au plus une négociation à la fois par profil, et « sa transaction courante » est bien définie

- **Exigence.** Pour un profil donné, Orion n'a qu'une transaction en cours (première connexion, renouvellement, réparation sur handshake vieilli ou reconnexion) : deux négociations ne s'entrelacent ni sur l'adaptateur ni sur le reçu détenu, et le reçu précédent n'est remplacé qu'au commit de la suivante.
- **Famille.** `mutual-exclusion`.
- **Propriétés qui en dépendent.** `ETAT-06` (obligation), `VIE-02` (obligation), `VIE-07` (obligation).
- **Argument de nécessité.** ETAT-06 demande qu'Orion n'accepte un commit que pour « sa transaction courante » ; la sérialisation des négociations d'Orion n'est écrite que pour l'action manuelle de renouvellement. Les déclencheurs (utilisateur, vieillissement, échéance) peuvent sinon se croiser.
- **Énoncés écrits qui la présupposent.**
  - `C-12.3-45`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1934-1935, SHA `fced071d` : « `ml_kem` et désactivée tant qu'un renouvellement est en cours, de son départ à »
  - `C-12.5-30`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2172-2175, SHA `fced071d` : « Le reçu précédent reste détenu jusqu'au commit de son remplaçant. Une »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par modèle. Lecture raisonnable de « transaction courante » ; le contrat ne définit pas ce que serait l'ensemble des transactions concurrentes d'Orion.
- **Non-circularité.** Exigence d'exclusion côté client ; ETAT-06 énonce la règle d'acceptation du commit, qui la présuppose sans la reformuler.
- **Recouvrement** (aucun). Aucune HYP ni question ne vise la concurrence côté Orion ; le catalogue ne la mentionne que pour la gateway.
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par modèle. Lecture raisonnable de ETAT-09 côté Orion ; AUD-04 B04b-31 (lieu, moment et code du refus non dits) est retenu ici pour la part « conservation ». Le contrat autorise explicitement un profil `classic` distinct, d'identifiant neuf.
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par décision. Renvoi AUD-04 RN-21 (C-09.1-03) et B03-15 retenu. Les règles du dépôt demandent un comportement fermé aux frontières de sécurité, ce qui n'est pas une source du contrat ; une lecture raisonnable de §9.1 l'étend au rechargement.
- **Non-circularité.** Comportement sur entrée invalide au rechargement ; CLE-03 porte l'engagement et la résistance hors ligne en `static_psk`, non le traitement d'une configuration défectueuse.
- **Recouvrement** (aucun). Aucune HYP ni question ne vise le rechargement d'un PSK invalide ; AUD-03 liste C-09.1-03 et -06 comme lacune.
- **Rust (AUD-08).** Aucun écart numéroté. L'adoption au rechargement (`adopt_runtime_secrets_from`) n'est pas dans les fichiers lus (AUD-08 gateway §8) ; non trouvé.
- **Devenir proposé** (non décidé) : `propriete`. Propriété de non-dégradation au rechargement à porter par PROP-CLE et TLA-08 ; ou limite documentée.
- **Lots du registre.** `PROP-CLE`, `TLA-08`, `RUST-05`.

### IMP-23 · La somme du temps de pose d'Orion et du délai de confirmation tient sous l'idle timeout QUIC de 50 s

- **Exigence.** En l'absence de keep-alive QUIC, le temps écoulé entre la réception de la réponse de préparation par Orion et l'envoi de sa confirmation (vérification, dérivation, pose locale, attente du handshake) reste inférieur à 50 s ; au-delà, la connexion expire et la gateway restaure le slot.
- **Famille.** `resource-bound`, composant `quic`.
- **Propriétés qui en dépendent.** `VIE-08` (obligation), `VIE-07` (obligation), `ETAT-05` (obligation).
- **Argument de nécessité.** Le délai de confirmation maximal accepté est de 45 s mais l'attente démarre après la pose locale, tandis que l'idle timeout de 50 s court depuis le dernier paquet. Une confirmation valide mais tardive est atteignable par le contrat sans être livrable.
- **Énoncés écrits qui la présupposent.**
  - `C-04.5-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 748, SHA `fced071d` : « | délai de confirmation WireGuard | 45 secondes, refusé hors borne par Orion | »
  - `C-04.5-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 750, SHA `fced071d` : « | idle timeout QUIC | 50 secondes | »
  - `C-04.5-20`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 756, SHA `fced071d` : « | keep-alive QUIC | **aucun** | »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Renvoi AUD-04 B03-10 retenu (« marge non discutée », aucun énoncé opposé). Une lecture raisonnable exige la marge pour que toute valeur de `[1, 45]` soit réalisable ; l'effet est sur la vivacité, le rollback étant sûr.
- **Non-circularité.** Contrainte de ressource temporelle sur QUIC ; les propriétés d'état (ETAT-05) et de vivacité (VIE-08) en dépendent sans la reformuler.
- **Recouvrement** (aucun). L'idle timeout de 50 s est un paramètre écrit ; AUD-04 CT-39 traite l'opposition avec « le timeout QUIC n'existe plus » ; la marge n'est dans aucune HYP (HYP-16 écartée : revue P3-1).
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par décision. Condition d'équité et de disponibilité ; le contrat ne revendique pas la disponibilité sous saturation (§17.3-01). MEN-23 demande de distinguer capacité, mémoire, équité entre pairs et saturation hors contrat.
- **Non-circularité.** Hypothèse d'exploitation sur la population de clients par adresse ; OBS-03 porte les bornes d'admission elles-mêmes.
- **Recouvrement** (partiel). Avec hypothèses `HYP-07`. HYP-07 définit les capacités de l'adversaire ; la population honnête par adresse n'est dans aucune hypothèse. La fenêtre glissante ou fixe est une ambiguïté (AUD-05).
- **Rust (AUD-08).** Aucun écart numéroté. Non traité par AUD-08.
- **Devenir proposé** (non décidé) : `limite`. Limite documentée ; paramétrage du modèle de ressources (TLA-11, EXP-11).
- **Lots du registre.** `TLA-11`, `EXP-11`, `TIM-10`.
- **Indices exploités.** AUD-03 : K-12.

### IMP-25 · Un refus d'essai tombé dans le repos de dix secondes ne consomme pas le budget de trois tentatives

- **Exigence.** Une tentative refusée parce qu'elle tombe dans la période de repos de 10 s (reconnexion manuelle ou tout essai hors de la boucle automatique, dont l'espacement de 11 s met l'essai hors du repos) n'est pas comptée dans le budget de trois tentatives, ne rouvre pas le repos et ne rend pas le budget ; seul un handshake réussi rend le budget (écrit, l. 2163-2164).
- **Famille.** `state-invariant`.
- **Propriétés qui en dépendent.** `VIE-07` (obligation), `VIE-08` (obligation), `MEN-19` (scénario).
- **Argument de nécessité.** VIE-07 exige des tentatives bornées et une récupération sous conditions annoncées. Le contrat dit qu'une reprise dans la fenêtre est refusée « par construction » sans dire si le refus est une tentative.
- **Énoncés écrits qui la présupposent.**
  - `C-12.5-21`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2159-2164, SHA `fced071d` : « n'est pas celui de deux secondes que cette section nommait à l'origine : chaque »
  - `C-12.5-24`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2162-2164, SHA `fced071d` : « secondes de repos après un rollback — une reprise à l'intérieur de cette »
  - `C-11.3-14`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1650-1651, SHA `fced071d` : « installation du candidat, le pair entre dans la période de repos de dix »
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par décision. Renvoi AUD-04 RN-16 retenu. La part « seul un handshake réussi rend le budget » est écrite ; reste le comptage d'une tentative refusée, le code et l'effet sur le budget. La divergence deux et onze secondes est en Q-02 et AUD-04 CT-01 (revue P3-3 : le scénario ne concerne que les reprises hors boucle automatique).
- **Non-circularité.** Règle de comptage de budget ; VIE-07 énonce la borne de tentatives sans fixer ce que compte une tentative.
- **Recouvrement** (partiel). Avec questions `Q-02`. Q-02 porte les délais et le repos imposé ; le comptage de la tentative refusée n'y est pas.
- **Rust (AUD-08).** écarts D-31, D-30. Boucle de 3 tentatives, 11 s entre deux ; `connect()` n'a aucune mémoire d'un rollback récent, le repos n'est respecté que par le sommeil de la boucle (AUD-08 orion §4 et §11).
- **Devenir proposé** (non décidé) : `propriete`. Règle de comptage à fixer en TIM-08 et TLA-12 ; limite documentée si non tranchée.
- **Lots du registre.** `TIM-08`, `TLA-12`, `TLA-05`.
- **Indices exploités.** AUD-03 : K-08.

### IMP-26 · Reseed avant la génération des clés X25519 et de la clé WireGuard cliente

- **Exigence.** La règle de reseed « avant toute génération de clé privée ML-DSA-87, ML-KEM ou TLS » s'applique aussi aux clés privées X25519 (clé éphémère d'invitation) et à la clé WireGuard cliente générée à l'enrôlement. La résistance à la prédiction (« pour une clé privée », l. 685-686) est générique et couvre déjà ces clés.
- **Famille.** `crypto-composition`.
- **Propriétés qui en dépendent.** `ENR-03` (obligation), `CLE-04` (obligation), `C-17.1-29` (ligne du §17), `C-17.1-31` (ligne du §17).
- **Argument de nécessité.** La clause universelle du §4.3 (« Tout matériel aléatoire du protocole [...] suit le même pipeline », l. 633-635) couvre le tirage et la clause de résistance à la prédiction vise « une clé privée » sans énumération ; seule la règle de reseed énumère les clés (l. 683-684) et omet X25519 et WireGuard. La preuve de possession par HMAC sous `Z = X25519(...)` n'a de valeur que si le secret X25519 est imprévisible.
- **Énoncés écrits qui la présupposent.**
  - `C-04.3-01`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 633-635, SHA `fced071d` : « Tout matériel aléatoire du protocole — `transaction_id`, `client_nonce`, »
  - `C-04.3-35`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 683-684, SHA `fced071d` : « après chaque fork, et avant toute génération de clé privée »
  - `C-15.2-51`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2477-2478, SHA `fced071d` : « WireGuard n'offre pas de signature. La preuve utilise donc **la clé X25519 »
  - `C-15.2-22`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2440, SHA `fced071d` : « | `wireguard_proof_public_key` | clé X25519 éphémère dédiée, 32 octets | »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par lecture. Le résidu est étroit (revue P2-9) : la clause universelle, CLE-04 (« les clés »), HYP-19 et HYP-20 couvrent presque tout ; reste la liste de reseed. Vérifié contre le texte : la résistance à la prédiction est générique (l. 685-686), ce que la revue ne distinguait pas. Renvois AUD-04 B04a-35 retenu, AUD-05 REN-21 fusionné.
- **Non-circularité.** Exigence sur la provenance des clés ; ENR-03 énonce l'accord sur la possession et les contrôles de forme, non l'entropie du secret.
- **Recouvrement** (partiel). Avec hypothèses `HYP-19`, `HYP-20`. Recouvrement presque total : HYP-20 suppose le secret X25519 de la preuve honnête inconnu, HYP-19 l'entropie des secrets tirés honnêtement, CLE-04 vise « les clés ». Ne reste que la liste de reseed (l. 683-684).
- **Rust (AUD-08).** Aucun écart numéroté. AGENTS.md désigne `aether::random` comme entrée unique ; l'appel pour l'enrôlement n'est pas cartographié par AUD-08 (RUST-06 et RUST-09).
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse HYP-19 précisée par clé, ou obligation d'audit RUST-09 sur la provenance de l'aléa d'enrôlement.
- **Lots du registre.** `PROP-CLE`, `TAM-01`, `RUST-06`, `RUST-09`.
- **Indices exploités.** AUD-03 : lacune-aléa.

### IMP-27 · Le TPM descelle effectivement la clé gateway, ou échoue : aucune clé en clair ne le remplace hors développement

- **Exigence.** Le composant TPM descelle effectivement les clés privées de négociation de la gateway ou échoue explicitement ; `heliosd init-key-negotiation` et le démarrage ne produisent ni ne chargent aucune clé privée en clair hors mode développement lorsque le TPM est absent, illisible ou impossible à desceller.
- **Famille.** `third-party`, composant `tpm`.
- **Propriétés qui en dépendent.** `OBS-05` (obligation), `ENR-07` (obligation), `CLE-05` (obligation).
- **Argument de nécessité.** La protection des clés privées de la gateway repose sur le scellement TPM. Le contrat énonce l'action (« scelle les deux clés privées au TPM »), pas le comportement sans TPM ; le corps v4 de l'ADR-005 l'énonçait (l. 117-120) mais AUD-02 range cette disposition `unclear` (A-V4-22) : non reprise par un amendement, aucune exigence n'en est tirée (règles R2 et R3). Reste implicite l'effectivité du composant tiers.
- **Énoncés écrits qui la présupposent.**
  - `C-15.4-03`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2604-2606, SHA `fced071d` : « gateway et une clé **ML-DSA-87** gateway, scelle les deux clés privées au TPM et »
  - `C-16-12`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2638, SHA `fced071d` : « | clés privées descellées du TPM | à l'arrêt du processus | »
  - Autre texte (indice ou précision), `docs/adr/ADR-005-NEGOCIATION-DE-CLE.md`, l. 118-120, SHA `fced071d` : « - matériel absent, illisible ou impossible à desceller → le démarrage du »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Revue P2-10 : l'énoncé « échec fermé » est écrit à l'ADR-005 (corps historique v4, `unclear`) et au niveau du dépôt (AGENTS.md) ; contestation partielle : le corps v4 n'est pas en vigueur d'après AUD-02, donc non source du contrat v5 ; il est cité comme indice. L'entrée est reformulée en hypothèse sur le composant tiers (disponibilité et effectivité du TPM). Renvois AUD-04 RN-17 retenu.
- **Non-circularité.** Condition sur le composant TPM et le comportement de repli ; OBS-05 demande de tracer le stockage protégé aux garanties du TPM sans dire comment.
- **Recouvrement** (aucun). HYP-11 (limites de contrôle local) ne porte pas l'effectivité du TPM ; le §20.2 (l. 3006) renvoie le scellement réel aux essais cibles.
- **Rust (AUD-08).** Aucun écart numéroté. Le chemin TPM n'est pas cartographié par AUD-08 (non lu).
- **Devenir proposé** (non décidé) : `ifc`. Contrat d'interface TPM et OS (RUST-06, EXP-08) portant l'effectivité du scellement ; limite documentée pour le comportement sans TPM.
- **Lots du registre.** `SPEC-INTERFACES`, `RUST-06`, `RUST-09`, `EXP-08`.
- **Indices exploités.** AUD-02 : A-V4-22, A-V4-103b.

### IMP-28 · DPAPI lie effectivement les clés du client au compte utilisateur

- **Exigence.** Sur Windows, le stockage protégé des trois clés privées clientes (DPAPI ou équivalent) les lie au compte de l'utilisateur avec une entropie applicative : un processus d'un autre compte, ou une copie du fichier d'identité hors du compte, ne les déchiffre pas.
- **Famille.** `third-party`, composant `os-storage`.
- **Propriétés qui en dépendent.** `OBS-05` (obligation), `C-17.1-28` (ligne du §17), `MEN-24` (scénario).
- **Argument de nécessité.** La ligne 17.1-28 (vol du fichier d'identité) a pour seul mécanisme « DPAPI lié au compte » (l. 2684) ; le corps v4 de l'ADR-005 le décrivait (l. 489-490, A-V4-92 `unclear`, non reprise), et aucune clause de §1 à §15 du contrat ne le décrit comme mécanisme v5. Reste implicite l'effectivité du composant de l'OS.
- **Énoncés écrits qui la présupposent.**
  - `C-17.1-28`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2684, SHA `fced071d` : « | vol du fichier d'identité Windows | DPAPI lié au compte | »
  - `C-20.2-35`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 3008-3009, SHA `fced071d` : « - **DPAPI réel** : génération des trois clés privées clientes dans le stockage »
  - Autre texte (indice ou précision), `docs/adr/ADR-005-NEGOCIATION-DE-CLE.md`, l. 490, SHA `fced071d` : « DPAPI, liée au compte de l'utilisateur et à une entropie propre à cet usage. »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Revue P2-10 : la disposition figure au corps historique de l'ADR-005 (non en vigueur d'après AUD-02, R2 et R3) ; citée comme indice. Le §20.2 renvoie à un essai sous Windows non exécutable sous WSL2 ; AUD-03 K-19 relève que OBS-05 ne nomme pas DPAPI. AUD-04 B04b-19 retenu.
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
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par lecture. Renvoi AUD-04 B04b-05 retenu : la liste fermée est incomplète (AUD-01 README-16-22, point 5). Une lecture raisonnable de CLE-05 exige la même hygiène ; la zéroïsation effective reste une garantie séparée.
- **Non-circularité.** Complète le périmètre des secrets couverts ; CLE-05 énonce la propriété du protocole sur ses sorties, qu'elle ne reformule pas.
- **Recouvrement** (partiel). Avec hypothèses `HYP-11`. Les règles 1 et 2 de §16 (pas de `Clone`, pas de journal) s'appliquent à « un secret » en général ; la règle du tableau seulement aux secrets listés. AUD-03 K-16 relève l'omission du PSK statique par CLE-05.
- **Rust (AUD-08).** écarts D-50. D-50 : la clé ML-KEM privée est tenue jusqu'à la fin du bras, après la dérivation, contre le contrat ; l'effacement par `Drop` n'est pas lisible (AUD-08 orion §10).
- **Devenir proposé** (non décidé) : `propriete`. Propriété d'audit sur les secrets non listés (RUST-06, EXP-08) ; ou liste de §16 à compléter par amendement.
- **Lots du registre.** `PROP-CLE`, `RUST-06`, `EXP-08`.
- **Indices exploités.** AUD-03 : K-16.

### IMP-30 · Une seule instance de heliosd pilote le plan de données et network.toml, sans autre écrivain

- **Exigence.** Pendant l'exécution de `heliosd`, aucun autre processus (`wg set`, `wg-quick`, second démon, outil d'administration) ne modifie les pairs, les PSK ou `network.toml` de l'interface qu'il pilote, et une seule instance de `heliosd` pilote une interface donnée.
- **Famille.** `mutual-exclusion`, composant `os-network`.
- **Propriétés qui en dépendent.** `ETAT-01` (obligation), `ETAT-07` (obligation), `FRA-02` (obligation), `VIE-04` (obligation).
- **Argument de nécessité.** Le sérialiseur et le compare-and-swap du §11.1 sont internes au processus (« un acteur ou un verrou ») : ils ne protègent pas contre un second écrivain, alors que ETAT-01 exige une propriété unique du slot.
- **Énoncés écrits qui la présupposent.**
  - `C-11.1-29`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1554-1555, SHA `fced071d` : « Toutes les opérations qui peuvent modifier le pair passent par **le même »
  - `C-11.1-31`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1557-1559, SHA `fced071d` : « verrou, mais toute écriture backend est validée par un compare-and-swap sur la »
  - `C-20.1-18`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2868-2869, SHA `fced071d` : « - **rejeu inter-gateway** : deux instances `heliosd` distinctes partageant la »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par décision. Lecture raisonnable de ETAT-01 ; seul l'essai inter-gateway (l. 2868-2869) évoque deux instances, pour le rejeu. Manque M-1 de la revue.
- **Non-circularité.** Hypothèse d'exploitation sur le périmètre d'écriture ; ETAT-01 porte la propriété du slot sous les écrivains que le modèle représente.
- **Recouvrement** (aucun). HYP-11 (limites de contrôle local) n'énonce pas l'exclusivité de l'écrivain du plan de données.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse d'exploitation nommée (écrivain unique) ou limite documentée ; modèle TLA-02 avec ou sans écrivain externe.
- **Lots du registre.** `SPEC-HYPOTHESES`, `TLA-02`, `RUST-04`.
- **Indices exploités.** AUD-07 : E-01.

### IMP-31 · Contrat de persistance du plancher : remplacement atomique et synchronisation du fichier et du répertoire

- **Exigence.** Le remplacement du fichier qui porte le plancher est atomique vis-à-vis d'une panne (après panne, l'ancien ou le nouveau contenu, jamais un fichier tronqué ni privé du plancher d'un autre pair), et la « synchronisation disque » exigée avant la signature couvre le contenu du fichier et son entrée de répertoire.
- **Famille.** `storage`, composant `os-storage`.
- **Propriétés qui en dépendent.** `ETAT-04` (obligation), `ETAT-08` (obligation), `ENR-04` (obligation), `MEN-18` (scénario), `MEN-26` (scénario).
- **Argument de nécessité.** ETAT-04 (« une panne avant ou après la synchronisation ne valide jamais un commit dont le plancher manque ») suppose que l'écriture durable ne laisse pas un état intermédiaire illisible ou régressif. HYP-05 suppose un « contrat de persistance » que personne n'écrit.
- **Énoncés écrits qui la présupposent.**
  - `C-11.2-05`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1593-1594, SHA `fced071d` : « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et »
  - `C-11.2-28`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1622, SHA `fced071d` : « La persistance du plancher précède la signature, et c'est délibéré. Un plancher »
  - `C-11.3-10`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 1645, SHA `fced071d` : « - la persistance du plancher échoue ; »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Proche de nécessaire pour ETAT-04 sous le profil « pannes du disque » du catalogue ; l'échec de la persistance comme cause de rollback est écrit (l. 1645), pas la sémantique du remplacement. Manque M-2 de la revue.
- **Non-circularité.** Contrat du stockage ; ETAT-04 est l'ordre persistance-signature et la non-validation sans plancher, qui en dépendent sans la reformuler.
- **Recouvrement** (partiel). Avec hypothèses `HYP-05` ; questions `Q-08`. HYP-05 suppose « le contrat de persistance » sans le définir ; MEN-18 et MEN-26 demandent de distinguer la panne qui interrompt une écriture ; Q-08 pose la question sans la fermer.
- **Rust (AUD-08).** Aucun écart numéroté. AUD-08 gateway §8 lit une écriture par fichier temporaire, `sync_all` avant `rename` et `fsync` du répertoire sous Unix (C/private_file.rs:72-115, 176-186) ; `sync_parent` est un no-op hors Unix. Indice, non source.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC-05 sur la durabilité du plancher (remplacement atomique, fsync du fichier et du répertoire) ; mesure EXP-06.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-06`, `TLA-07`, `EXP-06`.

### IMP-32 · Le démarrage de heliosd écrase le PSK d'un pair déjà configuré dans un plan de données qui a survécu au processus

- **Exigence.** La resynchronisation du démarrage de `heliosd` remplace le PSK de tout pair déjà configuré dans l'interface WireGuard (noyau ou WireGuard-NT) qui a survécu au processus, au lieu de n'ajouter que les pairs absents : après le démarrage, aucun PSK négocié antérieur ne subsiste.
- **Famille.** `restart-cancel`, composant `wireguard`.
- **Propriétés qui en dépendent.** `ETAT-08` (obligation), `ETAT-05` (obligation), `VIE-03` (obligation), `MEN-30` (scénario).
- **Argument de nécessité.** « Tous les slots négociés sont donc vidés au démarrage » ne tient que si la resynchronisation remplace le PSK d'un pair déjà présent ; une pose en vol au moment d'un crash laisse un candidat dans le noyau.
- **Énoncés écrits qui la présupposent.**
  - `C-12.5-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2122-2124, SHA `fced071d` : « **tous les slots négociés sont donc vidés au démarrage**. Le mécanisme »
  - `C-12.5-03`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2122-2123, SHA `fced071d` : « `network.toml`, qui n'en contient aucun, et resynchronise la table des pairs : »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Le texte décrit le vidage sans dire que la resynchronisation écrase ; IMP-12 ne traite que l'intervalle d'arrêt. Manque M-3 de la revue.
- **Non-circularité.** Comportement d'un composant tiers à la resynchronisation ; ETAT-08 est le vidage des slots négociés, qui en dépend.
- **Recouvrement** (aucun). Aucune HYP ni question ne vise l'effet de la resynchronisation sur un plan de données persistant.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur la sémantique de remplacement de `sync_peers` (remplace ou ajoute) ; mesures EXP-03 et EXP-06.
- **Lots du registre.** `SPEC-INTERFACES`, `TLA-07`, `EXP-03`, `EXP-06`.

### IMP-33 · L'état du DRBG n'est pas dupliqué par une restauration d'instantané, un clone ou une reprise après suspension

- **Exigence.** L'état du DRBG du fournisseur n'est pas dupliqué par une restauration d'instantané de machine virtuelle, un clone de conteneur ou une reprise après suspension : deux exécutions issues du même instantané n'émettent pas les mêmes `transaction_id`, challenges, nonces ou clés.
- **Famille.** `third-party`, composant `os-platform`.
- **Propriétés qui en dépendent.** `CLE-04` (obligation), `CLE-06` (obligation), `FRA-01` (obligation), `FRA-02` (obligation).
- **Argument de nécessité.** Le contrat traite le `fork` ; il ne dit rien des duplications d'état hors `fork`, qui rejoueraient les valeurs fraîches dont dépendent l'unicité du challenge et l'isolation des PSK.
- **Énoncés écrits qui la présupposent.**
  - `C-04.3-28`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 692-693, SHA `fced071d` : « Dans le processus enfant d'un fork, le contexte fournisseur hérité est invalide »
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par mesure sur cible. Le comportement du fournisseur d'aléa après duplication d'état n'est pas lisible dans le dépôt (environnement de développement WSL2 compris). Manque M-5 de la revue.
- **Non-circularité.** Condition d'environnement sur l'état du fournisseur ; CLE-06 porte l'instanciation, le reseed et le fork, FRA-02 l'unicité du challenge.
- **Recouvrement** (partiel). Avec hypothèses `HYP-04`. HYP-04 pose la distinction symbolique des valeurs fraîches « entre redémarrages » ; CLE-06 cite « fork » et « instanciation » sans couvrir l'instantané ni le clone.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `hypothese`. Hypothèse HYP-04 étendue aux duplications d'état, ou limite documentée ; audit RUST-07 de la détection de duplication.
- **Lots du registre.** `SPEC-HYPOTHESES`, `PROP-CLE`, `RUST-07`.
- **Indices exploités.** AUD-03 : lacune-aléa.

### IMP-34 · La pile QUIC applique Retry, l'échéance absolue non renouvelable et les limites de flux déclarés

- **Exigence.** La pile QUIC valide l'adresse source par Retry avant tout travail protégé, borne l'échéance absolue de connexion sans la prolonger par progrès partiel, et impose les limites de flux, de trames et de fenêtres déclarées ; une adresse source falsifiée n'atteint pas TLS.
- **Famille.** `third-party`, composant `quic`.
- **Propriétés qui en dépendent.** `OBS-03` (obligation), `OBS-04` (obligation), `FRA-01` (obligation), `C-17.1-14` (ligne du §17).
- **Argument de nécessité.** Les bornes d'admission d'OBS-03 et d'OBS-04 sont tenues par la pile, non par le protocole : si Retry ou l'échéance absolue ne sont pas effectifs, les budgets par adresse et le permis ne bornent plus rien.
- **Énoncés écrits qui la présupposent.**
  - `C-13-13`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2224, SHA `fced071d` : « 1. Retry QUIC pour valider l'adresse source ; »
  - `C-13-23`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2234, SHA `fced071d` : « Une adresse source falsifiée n'atteint donc jamais TLS. »
  - `C-04.5-35`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 784-785, SHA `fced071d` : « absolue de 90 secondes. Aucun nouveau challenge, aucune nouvelle trame et aucun »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. Obligations de nature Cible dans le catalogue ; DIS-17 (étiquette corrigée) écartait à tort ce sujet sous HYP-01. Manque M-6 de la revue.
- **Non-circularité.** Hypothèse sur la pile tierce ; OBS-03 et OBS-04 sont les bornes du protocole, qui en dépendent.
- **Recouvrement** (aucun). HYP-01 ne porte que la liaison d'une livraison authentifiée à sa connexion, non l'effectivité de Retry, de l'échéance ni des limites de flux.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur l'effectivité de Retry et des limites QUIC ; mesure EXP-07.
- **Lots du registre.** `SPEC-INTERFACES`, `EXP-07`, `EXP-11`.

### IMP-35 · La pile TLS impose TLS 1.3 mutuel sans reprise ni 0-RTT et valide chaîne, validité et nom

- **Exigence.** La pile TLS appliquée à la connexion QUIC impose TLS 1.3 mutuel sans reprise de session ni 0-RTT, et valide la chaîne, la période de validité et le nom du certificat présenté (client sous la `CA-TLS` active ou suivante ; gateway contre le pin du profil).
- **Famille.** `third-party`, composant `tls`.
- **Propriétés qui en dépendent.** `IDE-01` (obligation), `IDE-02` (obligation), `MEN-06` (scénario).
- **Argument de nécessité.** Le contrat interdit la reprise et le 0-RTT pour qu'aucune identité héritée d'un ticket ne contourne l'admission courante ; l'interdiction n'a d'effet que si la pile l'applique effectivement.
- **Énoncés écrits qui la présupposent.**
  - `C-04.1-04`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 551, SHA `fced071d` : « | reprise TLS / données 0-RTT | désactivées | »
  - `C-04.1-15`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 563-565, SHA `fced071d` : « La reprise TLS et le 0-RTT sont interdits. Chaque connexion refait le mTLS et »
  - `C-13-16`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2227, SHA `fced071d` : « 4. TLS 1.3 mutuel sans reprise ni 0-RTT ; »
- **Statut (nécessité) et vérifiabilité.** plausible ; vérifiable par mesure sur cible. IDE-01 est de nature Cible ; AUD-03 K-01 relève que l'obligation est plus faible que l'interdiction. Manque M-6 de la revue.
- **Non-circularité.** Hypothèse sur la pile tierce ; IDE-01 énonce l'usage de l'ALPN, de TLS 1.3 mutuel et de l'authentification courante, qui en dépend.
- **Recouvrement** (partiel). Avec hypothèses `HYP-01`. HYP-01 porte la liaison de la livraison à l'identité TLS vérifiée « tant que ses conditions de sécurité tiennent » ; la désactivation effective de la reprise et du 0-RTT n'est pas énoncée.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `ifc`. Clause IFC sur les paramètres effectifs de la pile TLS ; mesure EXP-07.
- **Lots du registre.** `SPEC-INTERFACES`, `EXP-07`.
- **Indices exploités.** AUD-03 : K-01.

### IMP-36 · Le composant qui applique la règle de réadmission connaît les clés retirées par peer remove

- **Exigence.** Le composant qui applique la règle de réadmission (l'opérateur, à l'émission du certificat et à l'admission) connaît l'ensemble des clés retirées par `peer remove` sur la gateway, y compris lorsque le registre des invitations se trouve sur un autre poste que la gateway.
- **Famille.** `operator`.
- **Propriétés qui en dépendent.** `ENR-05` (obligation), `ETAT-07` (obligation), `MEN-03` (scénario), `C-17.1-30` (ligne du §17).
- **Argument de nécessité.** « Une clé retirée par `peer remove` ne peut être réadmise que par une invitation portant `allow_readmission = true` » exige que la comparaison dispose de la liste des clés retirées ; le registre des invitations est sur le poste opérateur et `peer remove` s'exécute sur la gateway.
- **Énoncés écrits qui la présupposent.**
  - `C-15.2-74`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2509-2510, SHA `fced071d` : « ne peut être réadmise que par une invitation portant `allow_readmission = true`. »
  - `C-19-23`, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, l. 2810-2811, SHA `fced071d` : « `helios peer list` doit montrer les invitations consommées, les empreintes »
- **Statut (nécessité) et vérifiabilité.** à confirmer ; vérifiable par décision. Renvoi AUD-05 REN-20 retenu : le lieu de la comparaison n'est pas dit ; la réponse dépend d'une décision d'architecture opérateur-gateway.
- **Non-circularité.** Condition sur l'information disponible à l'opérateur ; ENR-05 porte la règle de réadmission explicite, qui la présuppose.
- **Recouvrement** (aucun). Aucune HYP ni question ne vise la circulation de l'ensemble des clés retirées entre gateway et opérateur.
- **Rust (AUD-08).** Aucun écart numéroté. Non cartographié par AUD-08.
- **Devenir proposé** (non décidé) : `question`. Décision d'architecture à prendre à AUD-GATE (lieu de la liste des clés retirées) ; propriété TLA-08 côté admission.
- **Lots du registre.** `TLA-08`, `PROP-ENR`, `TAM-01`.

## 4. Candidats écartés

Éléments rencontrés qui ne sont pas des exigences implicites, avec leur motif. `written` : écrit ; `covered-by-hyp` : substance déjà portée par une `HYP-xx` ; `covered-by-obligation` : portée par une obligation ; `not-necessary` : aucune propriété n'en dépend ; `aud04` : contradiction ; `rotation-spec` et `implementation-detail` : hors périmètre.

| Id | Objet | Motif | Raison | Références |
| --- | --- | --- | --- | --- |
| DIS-01 | Code public d'un second flux ou d'un second challenge_request (RN-20, B03-04) | `not-necessary` | L'observateur doit détenir une identité mTLS admise pour atteindre ce chemin ; l'état révélé est celui de sa propre connexion. Aucune propriété de 17.1-12 n'en dépend. Les observables de OBS-01 relèvent de AUD-05 et de Q-04. | OBS-01, Q-04 |
| DIS-02 | Rejet des valeurs nulles de client_nonce et gateway_nonce (RN-22, B03-25) | `written` | L'exigence est écrite pour tout identifiant, nonce ou challenge : « Un identifiant, nonce ou challenge entièrement nul est refusé à la réception » (§4.3, l. 698). La prémisse d'AUD-04 (écrite pour transaction_id seulement) ne tient pas ; le sel contient en outre le challenge frais, donc un nonce client répété n'affaiblit pas la fraîcheur. | CLE-04, CLE-06 |
| DIS-03 | Code d'erreur et effet d'une génération épuisée (RN-24) | `not-necessary` | La partie sûreté est écrite (débordement : erreur ferme, aucun retour à zéro, retrait prioritaire, §11.1 l. 1521-1531). Aucune propriété ne dépend du code ; une génération u64 épuisée n'est pas atteignable en pratique. Renvoi AUD-04 CT-18. | ETAT-01, ETAT-07 |
| DIS-04 | Plancher d'un pair static_psk (RN-25) | `aud04` | La valeur static_psk fait partie de l'ordre écrit (§14 l. 2345-2350) ; l'exception à « sans exception » (l. 2371) est une contradiction de AUD-04 (CT-19). Aucune condition implicite supplémentaire. | ETAT-09 |
| DIS-05 | Attente de deux secondes du release absente du tableau 4.5 (B03-23) | `written` | La borne de deux secondes est écrite aux §7.5 (l. 1127-1129) et §12.2 ; la valeur est répétée sans écart. Lacune de tableau d'index, sans exigence manquante. | VIE-05 |
| DIS-06 | Profil classic : moment et code du refus (B03-27) | `covered-by-obligation` | FIL-01 exige le rejet des modes incompatibles avant mutation du slot ; la frontière classic est écrite au §19. Le code relève de AUD-04 CT-36 et AUD-05. Réponse à AUD-04 (revue : « tient (AUD-06) ») : le refus d'un profil `classic` au point d'entrée v5 est porté par FIL-01 ; le code et le moment du refus ne sont pas des conditions de propriété et restent à AUD-04 (CT-36) et AUD-05. | FIL-01, ETAT-09 |
| DIS-07 | Condition de génération du PSK statique (B04b-09, ligne 17.1-11) | `covered-by-hyp` | HYP-19 porte la distribution et l'entropie des secrets tirés honnêtement, notamment le PSK statique ; le contrat écrit lui-même que l'exigence de génération est portée par l'outillage (§9.1 l. 1376-1380). Reste une limite documentée. | HYP-19, CLE-03 |
| DIS-08 | Options --staging-dir et promote-key-negotiation absentes de §15.4 (B04b-28, IDX-C-28) | `written` | Corrigé après la revue (P3-5) : les deux gestes et l'ordre « vérifie à nouveau, remplace atomiquement, puis synchronise le répertoire » sont écrits au §18 (l. 2769-2773) ; `ROTATION-CERTIFICATS.md` ne mentionne littéralement ni l'une ni l'autre option (recherche faite). Exigence écrite, hors §15.4 seulement. | ENR-08 |
| DIS-09 | Journal de la gateway pour le vieillissement du handshake (B04b-45, IDX-C-45, REN-22) | `written` | Le journal de la récupération, avec le pair et l'âge, est écrit au §12.4 (l. 2065). Exigence d'exploitation, motif « exploitation ou test » d'AUD-03 ; aucune propriété du §17 n'en dépend. | VIE-06 |
| DIS-10 | Taille de clé 4032 non citée et règle de pare-feu partielle (B04b-46, IDX-C-46) | `implementation-detail` | 4032 est l'ancienne taille de clé privée (§20.2 l. 3006-3007), 4896 est la valeur écrite (C-04.2-07) ; le pare-feu est renvoyé aux essais cibles par OBS-05 et MEN-27. Aucune condition implicite. | OBS-05, OBS-04 |
| DIS-11 | Base temporelle des durées de vie et tolérance d'horloge entre Orion et la gateway | `covered-by-hyp` | La source monotone incluant la suspension est écrite (§12.3 l. 1901-1906) ; HYP-15 demande de déclarer l'horloge de chaque acteur ; le contrat traite une horloge de poste dérivée comme « erreur d'exploitation » visible (§17.2 l. 2703-2704) et fixe la dérive de ±30 s (l. 737). L'ancienne entrée IMP-22 (synchronisation des deux bouts) est écartée pour cette raison (revue P2-12 b) ; les écarts du code relèvent de AUD-08 (D-14, D-35). | HYP-15, VIE-03 |
| DIS-12 | Collision du couple (génération, transaction_id) entre redémarrages | `covered-by-hyp` | La génération repart de zéro au redémarrage (§11.1 l. 1523-1525) : l'unicité du couple repose sur le caractère frais de transaction_id, portée par HYP-04 (« redémarrages ») et CLE-04. | HYP-04, CLE-04 |
| DIS-13 | Terminaison d'une écriture backend sous verrou global | `covered-by-hyp` | HYP-16 déclare les opérations qui aboutissent éventuellement ; la granularité du verrou est un écart de AUD-08 (D-18), non une exigence implicite. | HYP-16 |
| DIS-14 | Résolution VIP vers pair du release et anti-usurpation de la source | `covered-by-hyp` | HYP-08 renvoie explicitement l'identification d'un pair à partir d'une VIP aux garanties de la frontière déployée, et MEN-27 aux essais de routage et de pare-feu. | HYP-08, MEN-27 |
| DIS-15 | Consommation atomique et durable d'une invitation (exclusion entre processus) | `covered-by-obligation` | ENR-04 écrit la consommation atomique et durable ; chaque invitation a son verrou (§15.2 l. 2455-2456) ; durabilité par HYP-05 et restauration par Q-08. | ENR-04, HYP-05, Q-08 |
| DIS-16 | Restauration d'une sauvegarde ancienne de network.toml ou du registre | `covered-by-hyp` | Scénario distinct déjà posé par HYP-05, MEN-26 et Q-08 ; l'abaissement local explicite du plancher est le seul chemin décrit (§14 l. 2359-2362). | HYP-05, MEN-26, Q-08 |
| DIS-17 | Liaison d'une livraison authentifiée au canal QUIC/mTLS honnête | `covered-by-hyp` | Corrigé après la revue (P2-12 a) : HYP-01 ne porte que la liaison d'une livraison authentifiée à sa connexion et à l'identité TLS vérifiée. L'effectivité des piles (Retry, échéance absolue, limites de flux, TLS 1.3 sans reprise ni 0-RTT, validation de chaîne) n'est couverte par aucune HYP : reprise par IMP-34 (QUIC) et IMP-35 (TLS). | HYP-01, OBS-03, IDE-01 |
| DIS-19 | Critère V1 non mesuré, politique rouverte sans acteur, et exigence que la réinscription du pair provoque un handshake (B04a-25 ; ancienne IMP-07) | `written` | Le critère, son statut non mesuré et le repli unique sont écrits (§12.3 l. 2002-2010), et la règle de forcer un handshake par retrait puis réinscription est écrite (l. 1970-1976) avec la mention qu'elle reste conditionnelle (l. 2004-2005). L'ancienne IMP-07 en était la reprise : retirée (revue P2-11) ; le résidu (un keep-alive persistant de 25 s, l. 758, suffit-il à initier le handshake) est une question de mesure V1, portée par EXP-03 et EXP-12. | VIE-02, VIE-09 |
| DIS-20 | Drapeau preshared_key_is_negotiated entre PSK négocié et PSK statique | `written` | Exigence écrite : « Cette distinction est obligatoire » (§13 étape 7) ; aucun présupposé non écrit relevé (AUD-03 lacune 5). | ETAT-02, CLE-03 |
| DIS-21 | Déclencheurs de renégociation d'Orion et cycle de vie du PSK statique | `written` | Écrits au §12.3 (événements d'Orion) et §12.2 (PSK statique) ; l'absence de porteur dans le code est un écart de AUD-08 (D-37), non une exigence implicite. | VIE-02, VIE-03 |
| DIS-22 | Synchronisation des horloges d'Orion et de la gateway à ±30 s (ancienne IMP-22) | `written` | Voir DIS-11 : l'erreur d'horloge est écrite comme erreur d'exploitation visible (§17.2 l. 2703-2704), la borne de ±30 s l'est au §4.5, HYP-15 porte les bornes d'horloge du modèle. | FRA-04, HYP-15 |
| DIS-23 | Le PSK ml_kem committé survit à la fin de la génération de certificat (ancienne IMP-18, retirée après la revue P1-2) | `written` | La liste fermée « dans les cas suivants, et seulement ceux-là » (§12.2 l. 1820) est écrite ; AUD-07 P22 la classe « interdit/figé » ; le test de rotation cliente sous trafic sans changement du PSK (ROTATION-CERTIFICATS l. 4293) la confirme ; côté gateway, une bascule de leaf est un redémarrage qui vide les slots (ROTATION l. 3756-3757 ; contrat l. 2616 ; §12.5). Reste l'intention pour `not_after` et la révocation par objet signé côté client : ambiguïté renvoyée à AUD-05 (AUD-07 E-05, E-06 ; REN-23), `peer remove` restant la révocation immédiate de référence (ROTATION l. 2971). | ETAT-07, MEN-28, Q-07 |
| DIS-24 | Plancher relevé sans preuve de handshake (AUD-05 REN-25, AUD-03 L-01) | `written` | L'ordre du §11.2 place l'exigence de l'observation (étape 3) avant l'élévation du plancher (étape 4, l. 1590-1594) et l'étape 8 du §13 écrit qu'une identité privée de la clé WireGuard ne peut ni committer ni relever le plancher (l. 2332-2333) : exigence écrite. L'absence d'obligation (L-01) relève d'AUD-03 ; la portée par mode, d'IMP-04. | ETAT-03, ETAT-04 |
| DIS-25 | Disponibilité du tunnel existant face à une pose candidate d'une identité sans clé WireGuard (AUD-05 REN-26) | `not-necessary` | Qualification en sûreté, vivacité bornée ou exclusion : décision normative proposée par AUD-05 (question sur le profil d'adversaire), non inférable. Les bornes écrites existent : repos de 10 s après rollback (§4.5 l. 787-790), budget de 8 négociations par minute et par identité, échéance absolue de 90 s. | ETAT-01, OBS-03 |
| DIS-26 | Responsabilité de nettoyage d'une restauration échouée (AUD-05 REN-24) | `covered-by-obligation` | Exigence portée par ETAT-05 et MEN-16 sans clause de corps (AUD-03 K-04) : la poser comme exigence implicite serait circulaire (revue P1-1). La part observable de l'échec de restauration est reprise par IMP-15. | ETAT-05, MEN-16 |
| DIS-27 | Code public d'un dépassement de limite du §4.5 (AUD-04 RN-19) | `not-necessary` | Le contrat ne nomme pas de code ; aucune propriété du §17 n'en dépend : la limite par adresse précède TLS (l. 2224-2234) et celle par identité n'est atteignable qu'avec une identité admise, dont l'état n'est pas celui d'un autre pair (17.1-12). La distinction éventuelle des observables relève de Q-04, d'OBS-01 et d'AUD-04 CT-56. | OBS-01, Q-04 |

## 5. Traitement des renvois d'AUD-04 et d'AUD-05

### 5.1 AUD-04, version corrigée `f8510f3d`

Source : `AUD-04.md` à `f8510f3d` (corrigé après sa revue ; ses renvois vers AUD-06 sont RN-15 à RN-19 et 8 points de l'index, au lieu de 8 et 15 à la première version `cc603eae`). La liste des identifiants attendus est consignée dans `implicit.yaml` (`sources.aud04`) ; `check_implicit.py` ne lit pas Git pour AUD-04, dont la version n'est pas un ancêtre de cette branche. AUD-04 a accepté les motifs d'écart de la première version et retiré RN-20, RN-22, RN-24 et RN-25 de ses renvois.

| Renvoi | Disposition | Cible | Motif |
| --- | --- | --- | --- |
| RN-15 | retenu | IMP-21 | Rechargement à chaud d'un PSK statique mal formé (ancien RN-21). |
| RN-16 | retenu | IMP-25 | Comptage d'une tentative refusée dans le repos (ancien RN-23). |
| RN-17 | retenu | IMP-27 | Comportement sans TPM (ancien RN-26) ; reformulé en effectivité du composant. |
| RN-18 | fusionné | IMP-06 | Keep-alive posé par la gateway : écrit, non porté (AUD-03 lacune 1) ; seul son présupposé sur WireGuard est implicite (ancien RN-27). |
| RN-19 | écarté | DIS-27 | Code public d'un dépassement de limite du §4.5 : aucune propriété n'en dépend (nouveau renvoi, version f8510f3d). |
| B03-10 | retenu | IMP-23 | Marge idle timeout et délai de confirmation. |
| B03-15 | fusionné | IMP-21 | Même objet que RN-15. |
| B04a-25 | écarté | DIS-19 | Critère V1 non mesuré : écrit comme limite conditionnelle ; ancienne IMP-07 retirée après la revue (P2-11). |
| B04a-32 | fusionné | IMP-27 | Même objet que RN-17. |
| B04a-35 | retenu | IMP-26 | Aléa des clés d'enrôlement ; résidu : liste de reseed de §4.3. |
| B04b-05 | retenu | IMP-29 | Liste de §16 fermée et incomplète. |
| B04b-19 | retenu | IMP-28 | DPAPI non décrit comme mécanisme v5 ; reformulé en effectivité du composant. |
| B04b-31 | retenu | IMP-20 | Conservation de l'historique d'un profil Helios. |

Bilan : 8 retenus, 3 fusionnés, 2 écartés. Correspondance avec la première version : RN-15 = RN-21, RN-16 = RN-23, RN-17 = RN-26, RN-18 = RN-27 ; RN-19 est nouveau (code des dépassements de limite : écarté, DIS-27). L'ordre de la révocation (§8 de la première version) est devenu CT-55 d'AUD-04.

### 5.2 AUD-05, version `9636899a`

Source : `AUD-05.md` à `9636899a` (remis, en cours de correction), section « Renvois vers AUD-04 et AUD-06 » : 7 renvois (REN-20 à REN-26) et 2 points de l'index renvoyés (`renvoyée-AUD-06`), plus IDX-C-28 et IDX-C-46, qu'AUD-04 renvoyait à AUD-06 et qu'AUD-05 écarte. Identifiants consignés dans `implicit.yaml` (`sources.aud05`).

| Renvoi | Disposition | Cible | Motif |
| --- | --- | --- | --- |
| REN-20 | retenu | IMP-36 | Lieu de la comparaison d'une clé retirée à la réadmission : l'opérateur doit connaître les clés retirées. |
| REN-21 | fusionné | IMP-26 | Aléa de l'enrôlement (X25519, WireGuard) : même objet que B04a-35. |
| REN-22 | écarté | DIS-09 | Journal de la gateway : écrit au §12.4 (l. 2065) ; exigence d'exploitation. |
| REN-23 | fusionné | IMP-16 | Silences AUD-07 : points de réévaluation (IMP-16, IMP-17) ; E-05 et E-06 renvoyés à AUD-05 (DIS-23) ; E-13 et E-15 sont des silences d'appariement et de borne inférieure fusionnés à IMP-16. |
| REN-24 | fusionné | IMP-15 | Responsabilité de nettoyage : part observable reprise par IMP-15, part obligation écartée (DIS-26, circularité). |
| REN-25 | écarté | DIS-24 | Plancher sans preuve : écrit (§11.2 ordre, §13 étape 8) ; la portée par mode est IMP-04. |
| REN-26 | écarté | DIS-25 | Disponibilité face à une pose d'identité sans clé WireGuard : décision de qualification, bornes écrites. |
| IDX-B-35 | fusionné | IMP-26 | Aléa de l'enrôlement (point de l'index renvoyé par AUD-05). |
| IDX-C-45 | écarté | DIS-09 | Journal du vieillissement du handshake (point de l'index renvoyé par AUD-05). |
| IDX-C-28 | écarté | DIS-08 | Options de migration : écrit au §18 (AUD-05 et AUD-04 l'écartent). |
| IDX-C-46 | écarté | DIS-10 | Taille 4032 : valeur historique (AUD-05 et AUD-04 l'écartent). |

Bilan : 1 retenus, 4 fusionnés, 6 écartés. Les REN d'AUD-05 sont susceptibles de changer avec sa revue ; les motifs ci-dessus citent les textes, non l'état d'AUD-05.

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
| P23 | fusionné | IMP-17 | Promotions locales d'Orion avant négociation : mécanisme par lequel l'état de confiance change sous IMP-17 (le texte normatif ne le dit pas ; revue DIS-18). |
| P24 | fusionné | IMP-16 | Bornage par l'horloge à chaque requête : instant de lecture de l'état de confiance (E-07), point de décision de IMP-16. |

Les 17 écarts E-01 à E-17 de la frontière Astra sont lus ; E-01, E-02, E-04, E-07, E-13 et E-15 nourrissent IMP-16 et IMP-17, E-05 et E-06 sont renvoyés à AUD-05 (DIS-23), E-17 relève d'AUD-04 (CT-27).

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

Les trous de composition proprement dits relèvent de CMP-02 à CMP-05 et de `HYP-02`, `HYP-03`, `HYP-13`, `HYP-14`, `HYP-17` : ce ne sont pas des exigences implicites au sens de ce lot.

### 6.3 AUD-03 : les huit lacunes principales

| Lacune | Objet | Disposition | Cible | Motif |
| --- | --- | --- | --- | --- |
| 1 | Keep-alive posé par la gateway | fusionné | IMP-06 | Exigence écrite sans obligation ; présupposé de cadence implicite. |
| 2 | Socket de négociation hors tunnel avant la montée de l'interface | fusionné | IMP-11 | Exigence écrite sans obligation ; présupposé sur le routage implicite. |
| 3 | Plancher non relevé sans preuve de handshake ; horloge qui ne fabrique pas de preuve | fusionné | IMP-02 | Écrit (C-13-93, C-11.2-17) ; le présupposé sur l'observable est implicite. |
| 4 | Causes exclusives de retrait du PSK ml_kem | écarté | DIS-23 | Liste fermée écrite (§12.2) ; effet des événements de certificat : ambiguïté renvoyée à AUD-05 (DIS-23). |
| 5 | Drapeau preshared_key_is_negotiated | écarté | DIS-20 | Exigence écrite (§13 étape 7) sans présupposé non écrit relevé. |
| 6 | release : clé gateway, ordre, adresse | écarté | DIS-14 | Écrit au §7.5 ; la résolution de la source est couverte par HYP-08. |
| 7 | Déclencheurs d'Orion ; cycle de vie du PSK statique | écarté | DIS-21 | Écrits au §12.3 ; l'absence de porteur dans le code relève de AUD-08 (D-37). |
| 8 | Frontière classic | écarté | DIS-06 | Écrite au §19 ; couverte par FIL-01. |

L'écart L-01 (plancher relevé sans preuve de handshake) est écrit (DIS-24) ; IMP-04 en tire le seul présupposé non écrit (la portée par mode).

### 6.4 AUD-02 : les 79 dispositions `unclear`

Règle appliquée : aucune exigence n'est tirée d'une disposition `unclear` (R3) ; elles servent d'indices. Les 79 sont classées, chacune exactement une fois (contrôlé).

| Disposition | Cible | Dispositions | Note |
| --- | --- | --- | --- |
| retained | IMP-27 | A-V4-22, A-V4-103b | Comportement sans TPM : disposition v4 incertaine que v5 suppose sans la reprendre. |
| retained | IMP-28 | A-V4-92, A-V4-107, A-V4-121, A-V4-138 | DPAPI : mécanisme cité par le corps v4, non décrit comme mécanisme v5. |
| retained | IMP-13 | A-V4-88, A-V4-89, A-V4-105 | Plancher dans network.toml, relu à chaud sans abaissement, y compris après redémarrage : le contrat écrit l'adoption en mémoire, pas la sérialisation des écrivains. |
| retained | IMP-08 | A-V4-71 | Adaptateur conservé monté, invariant anti-fuite : écrit en v5 (§11.4) avec son présupposé sur WireGuard. |
| retained | IMP-09 | A-V4-145 | « Le PSK couvre déjà toutes les sessions dérivées » : présupposé de composition sur un PSK renouvelé. |
| aud04 | CT-44 | A-V4-27b, A-V4-30, A-V4-59, A-V4-61 | Engagement du PSK statique contre empreinte SHA-256. |
| aud04 | CT-45 | A-V4-48b | Préfixes de longueur dans info. |
| aud04 | CT-51 | A-V4-65, A-V4-68 | ACK de commit et rollback sur accusé non livré. |
| aud04 | CT-01 | A-V4-69 | Espacement des tentatives. |
| aud04 | CT-46 | A-V4-126 | DNS du client. |
| aud04 | CT-29 | A-V4-140, A-AM1-49 | État d'avancement du cycle des certificats. |
| written | n/a | A-V4-03b, A-V4-04, A-V4-08, A-V4-10, A-V4-11, A-V4-14, A-V4-15, A-V4-16, A-V4-19, A-V4-34, A-V4-36, A-V4-37, A-V4-38a, A-V4-40, A-V4-44, A-V4-46, A-V4-48a, A-V4-54b, A-V4-56b, A-V4-58b, A-V4-60, A-V4-63b, A-V4-64b, A-V4-77, A-V4-86, A-V4-95b, A-V4-102b, A-V4-106, A-V4-108, A-V4-110, A-V4-114b, A-V4-115, A-V4-119, A-V4-122, A-V4-127b, A-V4-128, A-V4-130b, A-V4-131, A-V4-139, A-V4-142, A-V4-124 | Repris et écrits dans le contrat v5 (§3, §4.5, §5, §9, §10, §11, §13, §14, §15, §17, §19, §20.2) : aucune exigence supplémentaire à inférer. A-V4-124 (peer remove ; ni CRL ni OCSP) : écrit au §17.3, voir DIS-23. |
| not-carried | n/a | A-V4-17, A-V4-20, A-V4-21, A-V4-24, A-V4-25, A-V4-42, A-V4-70, A-V4-93, A-V4-98, A-V4-100, A-V4-104, A-V4-133, A-V4-134, A-V4-146 | Disposition v4 non reprise (configuration du listener, ECDSA, emplacement des fichiers, interface, essais) : aucune propriété v5 ne la suppose. |
| catalogue | n/a | A-V4-123, A-V4-125 | Compromission de la CA opérateur et analyse de trafic : couvertes par le modèle de menace du catalogue (lignes 45-49, 101), absentes de §17.3. |

## 7. Recouvrements avec `HYP`, `Q` et l'hypothèse résiduelle

Les 24 recouvrements de la première version ont été revus un à un après la revue (P3-1 et §5.2 de la revue) : les liens sans rapport ont été retirés (HYP-01 d'IMP-11, HYP-08 d'IMP-06 et d'IMP-08, HYP-16 d'IMP-12, d'IMP-23 et d'IMP-24, HYP-06 d'IMP-14 et d'IMP-15, HYP-11 d'IMP-13 et d'IMP-27, HYP-10 d'IMP-17, HYP-04 d'IMP-26, HYP-18 d'IMP-05). Un recouvrement est **partiel** : l'hypothèse ou la question porte une partie du sujet, pas l'exigence ; **total** : la question porte tout le sujet (IMP-16, IMP-17 avec `Q-07`).

| Hypothèse | Entrées | Ce qu'elle couvre et ce qu'elle laisse |
| --- | --- | --- |
| `HYP-01` | IMP-35 | liaison d'une livraison à la connexion, non la désactivation effective de la reprise et du 0-RTT |
| `HYP-02` | IMP-10 | non-forgeabilité de ML-DSA, non la liaison du chiffré par ML-KEM |
| `HYP-03` | IMP-10 | confidentialité du secret ML-KEM, non sa liaison au chiffré |
| `HYP-04` | IMP-33 | fraîcheur symbolique des valeurs, non la duplication d'état hors fork |
| `HYP-05` | IMP-13, IMP-20, IMP-31 | survie d'une écriture durable, non le contrat de persistance, ni l'écrasement par un autre écrivain, ni le magasin d'Orion |
| `HYP-07` | IMP-24 | capacités de l'adversaire, non la population honnête par adresse |
| `HYP-08` | IMP-11 | authentification du tunnel et frontière déployée, non le routage ni l'absence d'émission en clair |
| `HYP-09` | IMP-01, IMP-04, IMP-09 | PSK sélectionné par un handshake, non l'ordre pose/handshake ni la rotation du PSK d'une paire |
| `HYP-11` | IMP-28, IMP-29 | limites d'accès à l'état protégé, non l'écriture concurrente légitime |
| `HYP-14` | IMP-09 | extraction et séparation de HKDF, non la rotation du PSK d'une même paire |
| `HYP-15` | IMP-02, IMP-06 | bornes d'horloge et de compteur, non la cadence des rekeys |
| `HYP-18` | IMP-01, IMP-02, IMP-03, IMP-14, IMP-15 | réceptacle des observations et acquittements du backend ; ne fixe ni la résolution, ni la monotonie, ni l'ordre d'exécution |
| `HYP-19` | IMP-26 | entropie des secrets tirés honnêtement (recouvrement presque total pour IMP-26) |
| `HYP-20` | IMP-26 | secret X25519 d'une preuve honnête inconnu (recouvrement presque total pour IMP-26) |

Hypothèses sans entrée liée : `HYP-06`, `HYP-10`, `HYP-12`, `HYP-13`, `HYP-16`, `HYP-17`.

| Question | Entrées | Remarque |
| --- | --- | --- |
| `Q-01` | IMP-01, IMP-02, IMP-03 | contrat d'observation WireGuard |
| `Q-02` | IMP-25 | délais de reprise |
| `Q-03` | IMP-04, IMP-09 | composition et déchiffrement tardif |
| `Q-06` | IMP-06 | bornes de retrait et observation périodique |
| `Q-07` | IMP-16, IMP-17 | points de réévaluation (recouvrement total) |
| `Q-08` | IMP-12, IMP-13, IMP-20, IMP-31 | durabilité et restauration |

Questions sans entrée liée : `Q-04`, `Q-05`, `Q-09`.

**Hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12) et non-circularité de la conjonction.** IMP-01, IMP-02 et IMP-03 (IMP-01, IMP-02, IMP-03, IMP-04) sont les candidats de contenu de la résiduelle ; IMP-04 en délimite la portée par mode. Prises ensemble avec `HYP-09`, IMP-01 et IMP-02 donnent presque directement la clause « un handshake observé après la pose a utilisé le candidat » de `ETAT-03` (revue P2-1). Ce n'est pas une circularité à condition de les traiter comme la résiduelle : elles ne contiennent ni la validité de la confirmation, ni la liaison à la transaction et au challenge, ni l'identité du pair interrogé, ni la stricte supériorité de la séquence ; elles ne sont jamais déchargées sans mesure sur cible, et tout résultat qui les emploie est « établie sous hypothèses » et hérite de l'hypothèse (DEC-12). Le retrait d'IMP-01 ou d'IMP-02 dans une copie du modèle doit donner le contre-exemple décrit à leur champ « scénario ».

## 8. Renvois vers AUD-04 et AUD-05

Éléments rencontrés pendant ce lot, non traités ici.

**Vers AUD-04.** L'ordre de la révocation (§11.1 l. 1563-1565 contre le préambule l. 161-163) est devenu CT-55 d'AUD-04 ; l'idle timeout face à « le timeout QUIC n'existe plus » est CT-39 ; deux et onze secondes sont CT-01.

**Vers AUD-05.** « Pose » (envoi, acquittement ou effet, l. 1591, 2288-2294) ; « immédiatement avant la pose » (l. 1591, 2288) ; « le candidat » en `static_psk` (l. 1608-1612) ; « atomique » (l. 1860) ; « sur un chemin sain » (l. 2012) ; intention pour `not_after` et pour la révocation par objet signé côté client (AUD-07 E-05, E-06, DIS-23).

## 9. Statistiques

Décomptes recalculés par `check_implicit.py` (une ligne `clé: valeur` par décompte, reprise ci-dessous et comparée par le script ; le rendu entier est aussi comparé).

```text
entries: 33
status nécessaire: 4
status plausible: 22
status à confirmer: 7
verifiable by reading: 3
verifiable by model: 6
verifiable by target: 16
verifiable by decision: 8
family third-party: 11
family state-invariant: 5
family storage: 3
family atomicity: 3
family delivery: 1
family mutual-exclusion: 2
family restart-cancel: 2
family clock: 0
family resource-bound: 1
family operator: 2
family crypto-composition: 3
overlap with HYP (entries): 19
overlap with HYP (distinct): 14
overlap with Q (entries): 13
overlap with residual hypothesis (entries): 4
overlap total: 2
overlap none: 10
citations: 84
other sources: 3
dismissed candidates: 26
AUD-04 referrals: 13 (retenu 8, fusionné 3, écarté 2)
AUD-05 referrals: 11 (retenu 1, fusionné 4, écarté 6)
AUD-07 points: 9
CMP-01 gaps: 14
AUD-02 unclear: 79
review findings: 29 (fait 27, partiel 2, contesté 0)
```

## 10. Corrections après revue

Une ligne par constat de `REVIEW-B09-AUD-06.md` (`cfde001c`). `fait` : corrigé ; `partiel` : corrigé en partie, le reste contesté ; `contesté` : non suivi, avec la preuve dans le texte source. Avant toute correction, le texte source a été rouvert : contrat (l. 1620-1650, 1820, 2616, 2122-2124, 2509-2510, 2769-2773), `ROTATION-CERTIFICATS.md` (l. 2971, 3756-3757, 4293), ADR-005 (l. 118-120, 490).

| Constat | Décision | Entrées touchées | Détail |
| --- | --- | --- | --- |
| P1-1 | fait | IMP-15, DIS-26 | Énoncé restreint à l'atomicité de la synchronisation et à l'observabilité de l'échec de restauration ; la « responsabilité de nettoyage » (ETAT-05, MEN-16) est retirée de l'énoncé et de `non_circularity`, statut ramené à `plausible` (vérifiable par mesure sur cible). |
| P1-2 | fait | IMP-18 (retirée), DIS-23, IMP-16 | Textes rouverts : contrat l. 1820 (liste fermée écrite), l. 2616 et §12.5 (bascule de gateway par redémarrage), `ROTATION-CERTIFICATS.md` l. 3756-3757, 2971 et 4293. IMP-18 retirée du registre et rangée `written` ; l'ambiguïté résiduelle (`not_after`, révocation par objet signé) est renvoyée à AUD-05 ; IMP-16 cite les redémarrages. Décompte 29 → 26 avant ajouts. |
| P1-3 | fait | IMP-04 | Énoncé reformulé avec l'adversaire explicite (TLS, ML-DSA et PSK statique) ; l. 2275-2281 rouvertes : sans PSK statique l'engagement échoue avant la pose. Statut `nécessaire` → `à confirmer`, devenir `limite`, renvoi à DEC-12 et AUD-03 K-07. Le nombre de `nécessaire` passe de 5 à 4. Redevient `nécessaire` si AUD-GATE admet cet adversaire. |
| P2-1 | fait | IMP-01, IMP-02, IMP-03, §7 | Conjonction IMP-01 + IMP-02 + HYP-09 écrite au champ `non_circularity` et au §7 ; ces entrées sont les candidats de contenu de `H-ETAT03` (DEC-12), jamais déchargées sans mesure ; ce qui reste à prouver est listé. IMP-03 ajoutée à la liste (P3-7). |
| P2-2 | fait | IMP-01, IMP-03 | Condition de fraîcheur de la lecture de référence ajoutée (b) ; exigence dite vide en `static_psk`. Cherché sans succès dans le contrat une clause qui exclut la course (l. 1862, 2288 ne l'excluent pas). |
| P2-3 | fait | IMP-02 | Version unilatérale adoptée (« toute valeur non nulle publiée après la référence correspond à un handshake abouti postérieur à la dernière remise à zéro ») ; scénario présenté comme condition d'un contrat d'interface ; HYP-18 dite réceptacle. |
| P2-4 | partiel | IMP-14 | Version faible adoptée (quiescence avant opération compensatrice), FIFO en option d'`ifc`, fondement cité (catalogue l. 67-70, MEN-16, préambule l. 46-47). Statut `nécessaire` maintenu : le catalogue exige de faire varier annulations et réponses tardives ; le contrat seul ne suffit pas, ce que l'entrée dit désormais. |
| P2-5 | fait | IMP-13 | Reformulée en monotonie du plancher persisté sous tout écrivain légitime ; l'exclusion mutuelle devient un mécanisme possible. Lien avec IMP-31 (M-2) explicité. |
| P2-6 | fait | toutes | Axe `vérifiable par` ajouté (lecture, modèle, mesure sur cible, décision) et règle uniforme énoncée (§1). Réexamen : IMP-03, IMP-06, IMP-08, IMP-11, IMP-12 `plausible` ; IMP-07 retirée ; IMP-06 relevée à `plausible` (nécessité de même force qu'IMP-03). |
| P2-7 | fait | IMP-06 | Énoncé avec la marge : intervalle maximal + période d'observation (l. 759) + latence de lecture < 150 s (Orion) et < 300 s (gateway) ; renvoi à Q-06. |
| P2-8 | fait | IMP-16, IMP-17 | Recouvrement `total` avec Q-07 ; entrées présentées comme points de décision (devenir `question`) ; énoncé non disjonctif ; part écrite (`peer remove`) et redémarrages de gateway cités. |
| P2-9 | fait | IMP-26 | Clause universelle du §4.3 (l. 633-635) citée ; énoncé réduit à la liste de reseed (l. 683-684). Précisé après réouverture du texte : la résistance à la prédiction (l. 685-686) est générique (« pour une clé privée »), donc seul le reseed est énuméré ; recouvrement dit presque total avec HYP-19, HYP-20 et CLE-04. |
| P2-10 | partiel | IMP-27, IMP-28 | ADR-005 l. 118-120 et 490 rouverts et cités. Contesté : ces passages sont du corps v4, que AUD-02 range `unclear` (A-V4-22, A-V4-92) et que les règles R2 et R3 interdisent de tenir pour en vigueur ; ils sont des indices, non des textes écrits du contrat v5. Suivi : entrées reformulées en effectivité du composant tiers (TPM, DPAPI), arguments de nécessité rectifiés. |
| P2-11 | fait | IMP-07 (retirée), DIS-19 | Règle et condition écrites (l. 1970-1976, 2004-2010) : entrée retirée et fusionnée à DIS-19 ; le résidu (keep-alive de 25 s suffisant pour initier) relève de la mesure V1 (EXP-03, EXP-12). |
| P2-12 | fait | DIS-17, DIS-11, DIS-22, IMP-34, IMP-35 | DIS-17 requalifiée (HYP-01 ne couvre que la liaison) ; entrées `quic` (IMP-34) et `tls` (IMP-35) ajoutées ; IMP-22 retirée (erreur d'horloge écrite au §17.2 l. 2703-2704), DIS-11 harmonisée et DIS-22 ajoutée. |
| P3-1 | fait | IMP-11, IMP-06, IMP-12, IMP-23, §7 | Liens HYP revus un à un (les 24 recouvrements) ; liens sans rapport retirés (liste au §7). |
| P3-2 | fait | IMP-10 | Statut `plausible`, vérifiable par modèle ; l'argument dit que 17.1-03 tient par la signature (HYP-02). |
| P3-3 | fait | IMP-25 | La part écrite (budget rendu par un handshake réussi, espacement de 11 s) est séparée ; le scénario ne concerne que les reprises hors boucle automatique. |
| P3-4 | fait | IMP-05 | Énoncé réduit à l'absence d'effet de bord d'une écriture backend sur un autre pair ; invariant mémoire-backend retiré ; dépendance à IDE-02 retirée. |
| P3-5 | fait | DIS-08 | Contrat §18 l. 2769-2773 rouvert : les deux options et l'ordre (vérifie, remplace atomiquement, synchronise le répertoire) y sont écrits ; `ROTATION-CERTIFICATS.md` ne les mentionne pas. Motif corrigé en `written`. |
| P3-6 | fait | §5 | Renvois d'AUD-04 repris sur `f8510f3d` (RN-15 à RN-19 et 8 points) ; RN-19 traité (DIS-27). |
| P3-7 | fait | §7, IMP-03 | Redondances du rendu supprimées ; IMP-03 ajoutée aux candidats de `H-ETAT03`. |
| P3-8 | fait | render_aud06.py, check_implicit.py | Générateur versionné ; le script re-rend `AUD-06.md` et exige l'égalité octet pour octet ; lecture de Git pour AUD-04 supprimée au profit des listes consignées dans le YAML avec le SHA d'origine. |
| M-1 | fait | IMP-30 | Écrivain unique du plan de données et de network.toml ; l. 1554-1559 et 2868-2869 rouvertes. |
| M-2 | fait | IMP-31 | Contrat de persistance du plancher (remplacement atomique, fsync fichier et répertoire) ; la cause de rollback « la persistance du plancher échoue » est écrite (l. 1645), pas la sémantique du remplacement. |
| M-3 | fait | IMP-32 | Le démarrage écrase le PSK d'un pair déjà configuré ; l. 2122-2124 rouvertes : le texte dit « vidés au démarrage » sans dire que la resynchronisation remplace. |
| M-4 | fait | IMP-01, IMP-03 | Fusionnée : fraîcheur de la référence (IMP-01 b) et latence de publication (IMP-03 b). |
| M-5 | fait | IMP-33 | Duplication d'état du DRBG hors fork ; l. 692-693 rouvertes : seul le fork est traité. |
| M-6 | fait | IMP-34, IMP-35 | Piles QUIC et TLS ; l. 551, 563-565, 784-785, 2224-2234 rouvertes ; DIS-17 requalifiée. |

## 11. Auto-contrôle

Graine 9061, 12 entrées tirées par `random.Random(9061).sample` sur la liste triée des identifiants courants : IMP-01, IMP-32, IMP-08, IMP-29, IMP-26, IMP-34, IMP-14, IMP-17, IMP-02, IMP-13, IMP-25, IMP-19. Le script reproduit le tirage.

Les 84 citations ont été vérifiées mécaniquement (citation littérale sur les lignes citées, clause de l'index qui recouvre ces lignes, autres textes lus à la baseline) ; le rendu de AUD-06.md est comparé octet pour octet au rendu du script. Pour les 12 entrées tirées (IMP-01, IMP-32, IMP-08, IMP-29, IMP-26, IMP-34, IMP-14, IMP-17, IMP-02, IMP-13, IMP-25, IMP-19), les lignes citées ont été rouvertes dans le contrat à la baseline et lues en contexte. Un défaut trouvé et corrigé : IMP-26 attribuait aussi à l'énumération des clés la résistance à la prédiction, alors que le contrat la formule de façon générique (l. 685-686) ; l'entrée est réduite au reseed. Aucun autre défaut relevé dans les citations tirées. Les corrections issues de la revue ont chacune été confrontées au texte source avant d'être appliquées (contrat, ROTATION-CERTIFICATS, ADR-005) ; deux points ont été contestés ou nuancés (P2-4, P2-10).

## 12. Limites

- **Corrections non re-vérifiées.** Le relecteur n'a pas rouvert les corrections ; les objections P1 (IMP-04, IMP-15, IMP-18) sont levées par l'auteur seul, ce qui ne suffit pas à `DEC-13`.
- **Contrat partiellement relu.** §1, §2, §5, §7.1 à §7.2, §8, §10.1, §15.2 (corps), §15.3, §17 à §22 sont interrogés par l'index et par recherche de termes ; d'autres clauses écrites peuvent rendre une entrée non implicite.
- **Rien n'est observé.** Aucun comportement de WireGuard, de QUIC, de TLS, du TPM ni de DPAPI n'a été mesuré ; les entrées vérifiables par mesure sur cible attendent `EXP-01` à `EXP-12`. Le Rust est cité d'après AUD-08, lui-même établi par lecture.
- **Textes lus par sections.** `ROTATION-CERTIFICATS.md`, ADR-005, AUD-04 (`f8510f3d`) et AUD-05 (`9636899a`) ; ADR-006 à ADR-008, `TESTING.md` et les modèles formels ne sont pas lus. Les présupposés propres à la rotation sont ceux d'AUD-07.
- **AUD-04 et AUD-05 en évolution.** Une nouvelle correction de leurs renvois modifierait le §5.
- **Pas d'arbitrage.** Aucune entrée n'est adoptée ni rejetée ; `AUD-GATE` décide. `nécessaire` signifie que la propriété est fausse dans le modèle sans l'exigence, pas que le contrat doit être amendé.

## 13. Sortie de `check_implicit.py` (telle quelle)

```text
entries: 33
status nécessaire: 4
status plausible: 22
status à confirmer: 7
verifiable by reading: 3
verifiable by model: 6
verifiable by target: 16
verifiable by decision: 8
family third-party: 11
family state-invariant: 5
family storage: 3
family atomicity: 3
family delivery: 1
family mutual-exclusion: 2
family restart-cancel: 2
family clock: 0
family resource-bound: 1
family operator: 2
family crypto-composition: 3
overlap with HYP (entries): 19
overlap with HYP (distinct): 14
overlap with Q (entries): 13
overlap with residual hypothesis (entries): 4
overlap total: 2
overlap none: 10
citations: 84
other sources: 3
dismissed candidates: 26
AUD-04 referrals: 13 (retenu 8, fusionné 3, écarté 2)
AUD-05 referrals: 11 (retenu 1, fusionné 4, écarté 6)
AUD-07 points: 9
CMP-01 gaps: 14
AUD-02 unclear: 79
review findings: 29 (fait 27, partiel 2, contesté 0)
errors: 0
```
