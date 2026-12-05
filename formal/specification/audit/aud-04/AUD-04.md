---
task: AUD-04
batch: B09   # phase 01
repo_sha: cc603eae8ee162644eae17e3bc04b9acdb69d215   # remise initiale (branche formal-v5/aud-04, issue de f3260fa2) sur laquelle portent les corrections ; sources normatives lues à la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3 (blobs identiques à f3260fa2 pour tous les fichiers de docs/) ; revue lue à 605adf49, AUD-05 à 9636899a, AUD-06 à 876aab33
inputs:
  - path: CLAUDE.md
    git_blob_or_sha256: 02c5d4d294eb145474adb486b53c8e2c2fb840c9
  - path: AGENTS.md
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328
  - path: formal/AGENTS.md
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/checkpoints/ETAT.md
    git_blob_or_sha256: 9270ad24e3a73d78bd38746e25d300efe25ad26a
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2
  - path: docs/specification/ROTATION-CERTIFICATS.md
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/audit/aud-01/README.md
    git_blob_or_sha256: 005867d9eef00f448f9930106291fb420f7d7bec
  - path: formal/specification/audit/aud-01/README-11-15.md
    git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d
  - path: formal/specification/audit/aud-01/README-16-22.md
    git_blob_or_sha256: a101c852117d8b979a7ee60fe3f9ac040009552d
  - path: formal/specification/audit/aud-01/clauses-00.yaml
    git_blob_or_sha256: 73b26661bf8297c678d7857e30501ccb662ad108
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744
  - path: formal/specification/audit/aud-02/AUD-02.md
    git_blob_or_sha256: 96b05e8a51a131ae4f8fecc8ea9203f24f202dde
  - path: formal/specification/audit/aud-02/decisions.yaml
    git_blob_or_sha256: 695dfac491bba7841b555e289d8819ad06ec2b3e
  - path: formal/specification/audit/aud-02/REVIEW-B05-AUD-02.md
    git_blob_or_sha256: c124ce4cc81a6fa16f6b07d132dad7e3c41bb928
  - path: formal/specification/audit/aud-03/AUD-03.md
    git_blob_or_sha256: d5ad4a290bc19fb7d9698d85a8b9f5a92e7b6f05
  - path: formal/specification/audit/aud-03/REVIEW-B05-AUD-03.md
    git_blob_or_sha256: 1336c9fae8637e3de17441bdc28bbd22fd4e5ca7
  - path: formal/specification/audit/aud-03/check_coverage.py
    git_blob_or_sha256: 4af0b1733c8085c0e9c42619be7fdd853ac93638
  - path: formal/specification/audit/aud-07/AUD-07.md
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d
  - path: formal/specification/audit/aud-07/anchors.yaml
    git_blob_or_sha256: cfbd3798f24ab2835f220285c4c985cfbf1cd42b
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf
  - path: formal/governance/DECISIONS.md
    git_blob_or_sha256: d868d6ec1fa65be263d2b5721d3f7e5a6f41f7e7
  - path: formal/TASK-REGISTRY.yaml
    git_blob_or_sha256: d250e4075e28bac6bcf19a3e8ea9569fb86a08ea
  - path: formal/specification/audit/aud-04/REVIEW-B09-AUD-04.md   # revue indépendante, git rev-parse 605adf49:<chemin>
    git_blob_or_sha256: 0270a0fe36fbbfc81e85e0def79e5dc28dd5d3de
  - path: formal/specification/audit/aud-05/AUD-05.md   # git rev-parse 9636899a:<chemin>, sections 5 et 6
    git_blob_or_sha256: 9e4002daa957439309cd4e858a8b971a3e4cb95a
  - path: formal/specification/audit/aud-06/AUD-06.md   # git rev-parse 876aab33:<chemin>, sections 4, 5 et 8
    git_blob_or_sha256: 8896d2845ef087f196928db78f95528f54862eac
  - path: formal/specification/audit/aud-04/AUD-04.md   # remise initiale cc603eae
    git_blob_or_sha256: 76b123ffc2f60ce53eab193d7ce3ca852a826ef5
  - path: formal/specification/audit/aud-04/conflicts.yaml   # remise initiale cc603eae
    git_blob_or_sha256: 89a75e7076a36d5daf6dd71dacca591c88196720
  - path: formal/specification/audit/aud-04/check_conflicts.py   # remise initiale cc603eae
    git_blob_or_sha256: 7f50dde0ad8ecf3a066c046dad868d2ecc05b312
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-04/check_conflicts.py
bounds: >-
  n/a (lecture et rédaction ; aucun outil de preuve, aucun build). Auto-contrôle par échantillon : graine 20261205, 12 entrées « apparente » sur 36 et 3 points écartés sur 16 tirés (remise initiale), plus relecture des entrées « réelle » ; après revue, relecture des textes sources avant chaque changement de statut.
verdict: ouverte
limits: >-
  Audit par lecture. Corrigé après la revue indépendante REVIEW-B09-AUD-04.md (accepté sous corrections, 0 P0, 2 P1, 5 P2, 4 P3, non rouverte par le relecteur) et après traitement des renvois d'AUD-05 (9636899a, en cours de revue) et d'AUD-06 (876aab33, non revu). Corrections non re-vérifiées par le relecteur. Contrat lu presque en entier ; ADR-005 lu aux amendements (l. 748-1111) et en extraits du corps ; ROTATION-CERTIFICATS.md lue en extraits (moins de 10 % des lignes) ; ADR-001, ADR-002, ADR-008, TESTING.md, le Rust et les modèles formels non lus. Le contrôle mécanique garantit les citations, les clauses, les bornes de lignes, les décomptes, la cohérence is_new et origine, et le recoupement des points du triage avec leurs entrées, non la justesse des statuts ni la complétude de la recherche. Aucun arbitrage, aucune correction du texte normatif, aucune conclusion sur le Rust ni sur une obligation.
reviewer: relecteur indépendant de REVIEW-B09-AUD-04.md (605adf49, distinct du producteur) ; corrections à re-vérifier
artifacts: n/a (aucun artefact hors Git)
---

# AUD-04 / B09 : contradictions normatives du contrat v5, de l'ADR-005 et de la rotation des certificats

**Statut de revue.** Accepté sous corrections par le relecteur indépendant ([REVIEW-B09-AUD-04.md](REVIEW-B09-AUD-04.md), 0 P0, 2 P1, 5 P2, 4 P3) ; les corrections sont au §10, non re-vérifiées par le relecteur. Les renvois d'AUD-05 et d'AUD-06 sont traités au §11. Ce livrable n'arbitre rien : l'arbitrage revient au coordinateur au jalon `AUD-GATE`. Verdict `ouverte`, comme tout audit.

Fichiers : `conflicts.yaml` (les entrées, lisibles par machine, avec le triage des 138 points d'AUD-01 et les renvois), `check_conflicts.py` (contrôle mécanique), ce fichier. Les sources normatives sont citées à la baseline `fced071d` (`fced071d8946c6a9c04ce050b06a9d36b11aafc3`) ; `git diff --name-only fced071d f3260fa2 -- docs` est vide, les sources lues à la tête de branche sont donc identiques.

## 0. À retenir

- **58 entrées** : 6 réelles, 38 apparentes, 14 incertaines. 4 sont nouvelles par rapport aux lots antérieurs (AUD-01, AUD-02, AUD-03, AUD-07, `OPEN-QUESTIONS.md`) : CT-33, CT-34 (recherche active) et CT-57, CT-58 (relevées par la revue) ; les autres reprennent un point déjà signalé, vérifié aux lignes citées.
- Les 138 points d'ambiguïté, de valeur divergente ou de tension des trois README d'AUD-01 sont triés au §5 : 64 relèvent d'une contradiction (entrée `CT-nn`, dont beaucoup sont « apparentes »), 47 sont renvoyés à AUD-05, 8 à AUD-06, 19 sont écartés avec leur motif.
- Les entrées « apparentes » ne sont pas supprimées : elles gardent la lecture qui dissout la tension, pour que le relecteur ou le coordinateur puisse la contester.
- Les entrées dont le poids pour la modélisation est « haute » sont : CT-01, CT-02, CT-12, CT-13, CT-14, CT-19, CT-33, CT-36.
- 14 entrées sont `incertaines` : le §8 dit ce qui permettrait de trancher chacune.
- Les renvois d'AUD-05 (19, plus 9 points de l'index) et d'AUD-06 (1 renvoi, 1 prémisse contestée) sont traités au §11 : tous sont couverts par une entrée, retenus comme nouvelle entrée (CT-55), ou écartés avec motif.

## 1. Méthode

**Périmètre.** Contradiction = deux énoncés normatifs (ou plus) qui ne peuvent être satisfaits ensemble, ou qui donnent des valeurs, ordres, populations ou conditions différents pour le même objet, entre : le contrat v5 et lui-même ; le contrat et l'ADR-005 en vigueur ; le contrat ou l'ADR-005 et `ROTATION-CERTIFICATS.md` ; le catalogue (obligations, `MEN`, `HYP`) et le contrat. Hors périmètre, renvoyés au §4 : un énoncé unique à plusieurs lectures (AUD-05), une exigence nécessaire mais non écrite (AUD-06), un écart du Rust (AUD-08, `D-01` à `D-54`).

**Procédure.**

1. Lecture des règles de l'index AUD-01 (README §0, §1, §4), d'AUD-02 (hiérarchie, règles R1 à R4, tensions V-xx, points C-1 à C-3), d'AUD-03 (écarts K et L, obligations « en écart », §17.3), d'AUD-07 (§7, écarts E-01 à E-17), de `OPEN-QUESTIONS.md` (Q-01 à Q-09) et de `DECISIONS.md` (DEC-11 à DEC-15).
2. Tri des 138 points des trois README d'AUD-01 (§5) : chacun est classé contradiction, renvoi AUD-05, renvoi AUD-06 ou écarté, avec son motif.
3. Retour au texte source, aux lignes citées, pour chaque entrée : les citations sont des sous-chaînes exactes d'une ligne, vérifiées par `check_conflicts.py` à la baseline. Les résumés de l'index n'ont pas servi à conclure.
4. Recherche active, par lecture du contrat (hors index) puis de l'ADR-005 (amendements) et de passages de `ROTATION-CERTIFICATS.md`, sur les thèmes demandés : délais et seuils (confirmation, retrait, renégociation, durées de vie), ordre des opérations autour de la pose, du commit et du rollback, plancher et persistance, admission et révocation, modes `ml_kem` et `static_psk`, comportement sur erreur et codes de rejet. Elle a produit deux entrées nouvelles (CT-33, CT-34) et mis en regard du contrat trois points déjà signalés par d'autres lots (CT-26, CT-27, CT-28) ; la revue et les renvois ont ajouté CT-55 à CT-58.
5. Pour chaque entrée : statut, règle de préséance si les textes en donnent une, au moins deux options d'arbitrage avec leurs conséquences sur les obligations, les `Q-xx` et les lots du registre.

**Statuts.** `réelle` : aucune lecture raisonnable ne permet de satisfaire ensemble les énoncés cités. `apparente` : une lecture raisonnable les concilie ; elle est écrite dans le champ `reading` et reste contestable. `incertaine` : la conciliation dépend d'une information que les textes lus ne donnent pas ; le champ `decides` dit laquelle. Un statut n'est pas un arbitrage.

**Règles de préséance disponibles** (aucune autre n'a été inventée) : ADR l. 12-13, « le plus récent fait foi en cas de contradiction », entre parties de l'ADR (règle R1 d'AUD-02) ; R2 à R4 d'AUD-02 : une disposition du corps v4 n'est `in-force` que si l'ADR la nomme, `unclear` ne fonde aucune exigence, pas de promotion d'un détail ; la valeur filaire vient du contrat ; arbitrage B01 N7 (aucune revendication post-quantique en `static_psk`). Le contrat n'a pas de règle de récence entre son préambule, ses amendements datés et son corps ; `ROTATION-CERTIFICATS.md` n'en a pas non plus vis-à-vis du contrat. Quand aucune règle ne s'applique, la ligne « Préséance » le dit.

**Options.** Les options sont des lectures de travail pour la modélisation, non des corrections du texte normatif. Les obligations sont celles du catalogue, les questions celles de `OPEN-QUESTIONS.md`, les lots ceux de `formal/TASK-REGISTRY.yaml` ; le script vérifie qu'ils existent. Le champ « poids pour la modélisation » est l'estimation du producteur de l'effet sur les modèles, non un verdict.

## 2. Tableau de synthèse

| Id | Objet | Type | Statut | Poids | Préséance écrite | Origine |
| --- | --- | --- | --- | --- | --- | --- |
| CT-01 | Espacement des reprises après désynchronisation : 2 s, 11 s et repos de 10 s | valeur divergente | réelle | haute | non | antérieure |
| CT-02 | Politique de reprise : trois tentatives, ou calendrier 1-2-4-8-15 minutes | condition | incertaine | haute | non | antérieure |
| CT-03 | Échec d'un renouvellement : reprogrammer l'essai, ou reconnexion complète | condition | apparente | moyenne | sans objet | antérieure |
| CT-04 | Recette V1 : « chemin sain puis dégradé » ou chemin dégradé écarté | conflit entre sources | réelle | moyenne | non | antérieure |
| CT-05 | « Aucun chiffre d'interruption ne doit être cité » face aux chiffres cités | contradiction logique | apparente | faible | non | antérieure |
| CT-06 | `confirmation_timeout_secs` : « strictement positif » ou borné à [1, 45] | valeur divergente | apparente | faible | sans objet | antérieure |
| CT-07 | Seuil de renouvellement : 21 h 36 (ADR, 6 août) ou 80 % (ADR, 9 octobre ; contrat) | valeur divergente | apparente | faible | oui | antérieure |
| CT-08 | Point de départ des durées : pose du candidat, commit, ou « nouvel instant de pose » | condition | apparente | moyenne | sans objet | antérieure |
| CT-09 | « Réparé en moins de trois minutes » face à 150 s plus des tentatives bornées par 90 s | valeur divergente | apparente | moyenne | sans objet | antérieure |
| CT-10 | Reseed « toutes les 4096 générations » face à un intervalle d'au plus 2^20 | valeur divergente | apparente | faible | sans objet | antérieure |
| CT-11 | « Limite connue » de l'implémentation face aux exigences `must` du §4.3 | contradiction logique | apparente | faible | sans objet | antérieure |
| CT-12 | Causes de rollback : « si, et seulement si » face à « tout échec avant l'étape 5 » | contradiction logique | incertaine | haute | non | antérieure |
| CT-13 | Moment de la consommation du challenge : étape 3, première ligne du diagramme, rang 12 de l'Étape 4 | ordre | apparente | haute | sans objet | antérieure |
| CT-14 | Plancher : « un commit réussi élève le plancher » face à une élévation avant la signature | ordre | apparente | haute | sans objet | antérieure |
| CT-15 | Fermeture de connexion : cause de rollback (§11.3) ou sans effet sur le slot (§12.1) | condition | apparente | moyenne | sans objet | antérieure |
| CT-16 | Ordre démontage de l'adaptateur et zéroïsation locale à la déconnexion | ordre | apparente | faible | oui | antérieure |
| CT-17 | « Il n'y a jamais deux PSK valides simultanément » face à la fenêtre de désaccord | contradiction logique | apparente | moyenne | sans objet | antérieure |
| CT-18 | Réadmission après épuisement de la génération : « nouvelle génération » ou compteur non réutilisable | contradiction logique | incertaine | moyenne | non | antérieure |
| CT-19 | `static_psk` : mode v5 « explicite » face à un plancher `ml_kem` sans exception | population | incertaine | haute | oui | antérieure |
| CT-20 | Tableau §17.1 et test §20.1 : mécanismes ML-KEM, HKDF, dérivation « sur les deux modes » | population | apparente | moyenne | oui | antérieure |
| CT-21 | Admission du pair à l'enrôlement : API d'administration dans le tunnel ou ligne `heliosd peer add` | conflit entre sources | réelle | moyenne | non | antérieure |
| CT-22 | Transition de rotation entre invitation et document : acceptée sans confirmation, ou refusée | conflit entre sources | incertaine | moyenne | non | antérieure |
| CT-23 | Document `.orion` : signature vérifiée avant affichage, ou brouillon affiché non vérifié | condition | apparente | faible | oui | antérieure |
| CT-24 | Gestes `list` et `revoke` : sous credential matériel (préambule) ou sans credential (§22) | valeur divergente | apparente | faible | sans objet | antérieure |
| CT-25 | « Le JSON ne sert jamais de message signé » face à la signature du document `.orion` sur sa forme JCS | contradiction logique | apparente | faible | sans objet | antérieure |
| CT-26 | Ancres de confiance : « la gateway n'en épingle qu'une » face à deux ancres en chevauchement | population | incertaine | moyenne | non | antérieure |
| CT-27 | Redémarrage de `heliosd` après une bascule : Astra le planifie ou l'ordonne, ou rien ne le déclenche | contradiction logique | incertaine | moyenne | non | antérieure |
| CT-28 | Révocation : « retirer un accès se fait par `helios peer remove` » face aux objets de révocation signés d'Astra | conflit entre sources | apparente | moyenne | sans objet | antérieure |
| CT-29 | État d'avancement du cycle des certificats : « partiellement implémenté », « implémenté », « ne doit pas être présenté comme implémenté » | conflit entre sources | apparente | faible | oui | antérieure |
| CT-30 | PSK statique : « n'expire pas » face au retrait ferme à 24 h et 100 Gio non limité au mode | population | apparente | faible | sans objet | antérieure |
| CT-31 | « N'obtiendrait jamais deux fois le même PSK » face au PSK statique installé à l'identique | population | apparente | faible | sans objet | antérieure |
| CT-32 | Déclencheur de renégociation à 150 s : sans condition (§12.3) ou exigeant un reçu `ml_kem` (§12.5) | condition | apparente | moyenne | sans objet | antérieure |
| CT-33 | Chemin de la renégociation à 150 s : tunnel (classement §7.6) ou port public | condition | incertaine | haute | non | nouvelle |
| CT-34 | « Aucun repli vers le port public » face à « le chemin existant (… négociation publique) reprend » | condition | apparente | moyenne | sans objet | nouvelle |
| CT-35 | « La seule différence de procédure entre une première connexion et un renouvellement » face au §7.6 | contradiction logique | apparente | faible | sans objet | antérieure |
| CT-36 | Code public d'une version, d'un encodage ou d'une forme invalide : `protocol` ou `rejected` | valeur divergente | réelle | haute | non | antérieure |
| CT-37 | Statuts HTTP du `release` : « ne révèlent jamais l'état du slot » face à `204` et `500` | contradiction logique | incertaine | moyenne | non | antérieure |
| CT-38 | « Trois codes seulement » face aux statuts HTTP du `release` | population | apparente | faible | sans objet | antérieure |
| CT-39 | « Le timeout QUIC n'existe plus » face à l'idle timeout de 50 s et aux délais de phase | contradiction logique | apparente | moyenne | sans objet | antérieure |
| CT-40 | Nombre de décisions de l'ADR renversées : « trois » (contrat) ou quatre (ADR) | valeur divergente | incertaine | faible | oui | antérieure |
| CT-41 | « Chacune dit ... ce qui la débloquerait » face aux limites connues qui ne le disent pas | contradiction logique | réelle | faible | non | antérieure |
| CT-42 | « Le seul retrait de PSK que le client ne demande pas » face au tableau des causes de retrait | contradiction logique | réelle | faible | non | antérieure |
| CT-43 | Causes de retrait du PSK « et seulement ceux-là » face au récit de §1, au rollback et à l'effacement local d'Orion | population | apparente | moyenne | sans objet | antérieure |
| CT-44 | Engagement du PSK statique : « retrouvé par comparaison d'empreinte » (ADR) ou engagement HMAC lié à la transaction (contrat) | conflit entre sources | incertaine | moyenne | oui | antérieure |
| CT-45 | `info` du HKDF : clés WireGuard préfixées par leur longueur (ADR v4) ou concaténées sans préfixe (contrat) | valeur divergente | apparente | moyenne | oui | antérieure |
| CT-46 | DNS du client : « hors tunnel, levé par F7 » (ADR) face à « il ne tunnelle pas le DNS » (contrat) | conflit entre sources | apparente | faible | oui | antérieure |
| CT-47 | Détection d'un client disparu : « récupération à 300 s » (tableau 17.1) face à « rien du tout » sans keep-alive (§17.3, §21) | condition | apparente | moyenne | sans objet | antérieure |
| CT-48 | Keep-alive de 25 s « des deux côtés, posé par la gateway » face au keep-alive du profil Orion | population | apparente | faible | sans objet | antérieure |
| CT-49 | « Tout le protocole passe en catégorie 5 » face au maintien de ML-DSA-65 pour les artefacts éditeur | population | apparente | faible | sans objet | antérieure |
| CT-50 | « Aucun calendrier de sécurité dépendant de l'horloge » face aux contrôles d'horloge du corps | contradiction logique | apparente | faible | sans objet | antérieure |
| CT-51 | Rollback sur ACK non livré : sémantique du corps v4 de l'ADR et point de non-retour du contrat | conflit entre sources | apparente | moyenne | oui | antérieure |
| CT-52 | Horodatage « avant toute cryptographie » face aux contrôles d'entrée FIPS du rang 1 | ordre | incertaine | faible | sans objet | antérieure |
| CT-53 | Essai V1 : « seul essai bloquant » précédant l'écriture (ADR 6 août) ou levé (ADR 9 octobre, contrat) ; « tous obligatoires » | conflit entre sources | apparente | faible | oui | antérieure |
| CT-54 | « Challenge, gateway et identités dans toutes les signatures » face au `release`, à la confirmation et au commit | population | apparente | moyenne | sans objet | antérieure |
| CT-55 | Ordre de la révocation d'un pair : état `revoked` puis retrait (§11.1) ou retrait du plan de données puis découverte par le slot (préambule) | ordre | incertaine | moyenne | non | antérieure |
| CT-56 | Code public d'un refus après installation du slot : `rejected` (§20.1), `internal` (§5.3) ou aucun code nommé | valeur divergente | incertaine | moyenne | non | antérieure |
| CT-57 | Leaf gateway auto-signée : « la v5 refuse » (§3.4) face à l'auto-signature admise jusqu'à la bascule (ROTATION) | conflit entre sources | apparente | moyenne | non | nouvelle |
| CT-58 | « Chaque pair porte un plancher » (§14) face à « un pair WireGuard ordinaire n'a aucun plancher » (amendement du 18 octobre) | population | apparente | faible | sans objet | nouvelle |

## 3. Entrées

Chaque énoncé est donné avec sa clause d'index AUD-01 (contrat), ou sa décision AUD-02 (ADR), ou son ancre AUD-07 (rotation), ou l'obligation du catalogue ; le fichier et les lignes sont ceux de la source à la baseline `fced071d`.

### CT-01 · Espacement des reprises après désynchronisation : 2 s, 11 s et repos de 10 s

**Type** : valeur divergente · **Statut** : réelle · **Thème** : délais et seuils · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README-11-15 §4 pt 1 ; Q-02 ; AUD-03 K-08 (VIE-07) (déjà signalée)

**Justification du statut.** Le §11.4 prescrit trois négociations espacées de deux secondes après un échec suivant la pose locale, cas où la gateway a restauré son slot après installation et arme donc le repos de dix secondes (§4.5, §11.3). Une reprise à deux secondes tombe dans le repos et est « refusée par construction » (§12.5). Le §12.5 reconnaît lui-même que la valeur de deux secondes est celle que « cette section nommait à l'origine », mais elle subsiste en §11.4 et §11.5 renvoie à §11.4. Le contrat porte donc deux valeurs pour l'espacement des tentatives d'un même cas, et la première est incompatible avec une règle du contrat. Le §11.4 n'a pas été aligné sur le §12.5 : « cette section nommait à l'origine » (§12.5 l. 2158-2159) désigne le §12.5 lui-même, alors que les deux secondes figurent au §11.4 (l. 1660-1661).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-11.4-07 | `NEGOCIATION-DE-CLE-V5.md` : 1660-1661 | « Orion tente trois négociations complètes, avec deux secondes entre les » |
| contrat v5 | C-11.3-14 | `NEGOCIATION-DE-CLE-V5.md` : 1649-1651 | « installation du candidat, le pair entre dans la période de repos de dix » |
| contrat v5 | C-04.5-15 | `NEGOCIATION-DE-CLE-V5.md` : 751-751 | « \| repos après rollback post-installation \| 10 secondes par pair \| » |
| contrat v5 | C-12.5-21 | `NEGOCIATION-DE-CLE-V5.md` : 2158-2159 | « n'est pas celui de deux secondes que cette section nommait à l'origine : chaque » |
| contrat v5 | C-12.5-24 | `NEGOCIATION-DE-CLE-V5.md` : 2161-2163 | « secondes de repos après un rollback — une reprise à l'intérieur de cette » |
| catalogue | questions à trancher | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 372-373 | « décrits aux §11.4 et §12.5 doivent être rapprochés avant d'en faire un invariant. » |

**Préséance.** Aucune règle écrite dans le contrat. Le catalogue (l. 372-373) demande lui-même de rapprocher les deux délais avant de fixer un invariant.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture de travail : la valeur de onze secondes du §12.5 remplace celle de deux secondes du §11.4 pour tout espacement entre tentatives ; le §11.4 est lu comme historique sur ce paramètre. Conséquences : obligations VIE-07, ETAT-05, VIE-08 ; questions Q-02 ; lots TIM-08, TLA-12, TLA-05.
- **B.** Lecture de travail : deux boucles distinctes coexistent (reprise utilisateur après désynchronisation en §11.4, réparation après vieillissement du handshake en §12.5) ; chaque boucle est modélisée avec sa valeur et l'effet d'une reprise tombée dans le repos (refus, comptage, budget) reste à fixer par le coordinateur. Conséquences : obligations VIE-07, ETAT-05, VIE-08 ; questions Q-02, Q-06 ; lots TIM-08, TLA-12, TLA-07, TLA-05.
- **C.** Ne fixer aucune valeur absolue : modéliser l'espacement comme un paramètre borné inférieurement par le repos de dix secondes, et rendre le verdict de VIE-07 conditionnel à ce paramètre (verdict « ouverte » sur la borne temporelle). Conséquences : obligations VIE-07 ; questions Q-02 ; lots TIM-08, TIM-05.

### CT-02 · Politique de reprise : trois tentatives, ou calendrier 1-2-4-8-15 minutes

**Type** : condition · **Statut** : incertaine · **Thème** : délais et seuils · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README-11-15 §4 pt 2 ; README-16-22 §4 pt 39 ; AUD-03 K-08 (déjà signalée)

**Justification du statut.** Après un échec suivant la pose locale, le §11.4 prévoit trois négociations puis une erreur définitive ; le §12.5 borne à trois la renégociation après vieillissement du handshake ; le §2.2 borne « la renégociation automatique » à trois tentatives ; le §12.3 dit qu'après un rollback ou un délai dépassé « Orion retente dans le tunnel après 1, 2, 4, 8 puis 15 minutes » jusqu'à 100 % de la limite, sans nombre. Un renouvellement qui échoue après la pose locale relève des deux premières règles (§7.6 renvoie au §11 pour le rollback) comme de la troisième. Si les règles visent des événements disjoints (première connexion et réparation d'une part, renouvellement d'autre part), il n'y a pas de conflit ; le texte ne le dit pas, et §11.4 n'est pas restreint à la première connexion.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-11.4-06 | `NEGOCIATION-DE-CLE-V5.md` : 1660-1661 | « Orion tente trois négociations complètes, avec deux secondes entre les » |
| contrat v5 | C-02.2-02 | `NEGOCIATION-DE-CLE-V5.md` : 431-432 | « mais reste bornée à trois tentatives » |
| contrat v5 | C-12.5-17 | `NEGOCIATION-DE-CLE-V5.md` : 2155-2156 | « Cette renégociation reste **bornée** : trois tentatives, puis le tunnel passe » |
| contrat v5 | C-12.3-40 | `NEGOCIATION-DE-CLE-V5.md` : 1929-1930 | « Après un rollback ou un délai dépassé, Orion retente dans le tunnel après 1, 2, » |
| contrat v5 | C-07.6-14 | `NEGOCIATION-DE-CLE-V5.md` : 1177-1178 | « - **Aucun repli vers le port public.** Un renouvellement qui échoue est retenté » |

**Préséance.** Aucune règle écrite. Le §12.3 (calendrier) est plus spécifique au renouvellement ; le §11.4 est plus spécifique à la désynchronisation ; la portée respective n'est pas déclarée.

**Ce qui permettrait de trancher.** Une phrase du contrat ou de l'ADR attribuant le §11.4 à la première connexion et le §12.3 aux renouvellements (ou l'inverse), ou la réponse de la décision Q-02 ; le code Rust (AUD-08) peut éclairer l'intention sans trancher le texte.

**Options d'arbitrage (non arbitrées).**

- **A.** Partition par événement : première connexion et réparation (§11.4, §12.5) bornées à trois tentatives ; renouvellement (§7.6, §12.3) selon le calendrier, sans borne de nombre jusqu'à l'échéance. Conséquences : obligations VIE-07, VIE-02, VIE-03 ; questions Q-02 ; lots TIM-08, TLA-09, TLA-12.
- **B.** Une seule politique pour toute reprise : trois tentatives au total, le calendrier du §12.3 étant lu comme l'espacement des tentatives d'un renouvellement (la borne de nombre s'applique). Conséquences : obligations VIE-07, VIE-02 ; questions Q-02 ; lots TIM-08, TLA-09, TLA-12.
- **C.** Laisser le nombre de tentatives en paramètre libre et conditionner VIE-07 (« tentatives bornées ») au choix de partition ; verdict ouvert tant que le coordinateur n'a pas tranché. Conséquences : obligations VIE-07 ; questions Q-02 ; lots TIM-08.

### CT-03 · Échec d'un renouvellement : reprogrammer l'essai, ou reconnexion complète

**Type** : condition · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 43 (déjà signalée)

**Justification du statut.** Deux politiques d'échec sont écrites pour le renouvellement : l'ancienne clé reste en place jusqu'à son échéance et un essai est reprogrammé (§20.2, calendrier du §12.3), ou la politique est abandonnée au profit d'une déconnexion puis reconnexion complètes (§12.3, §20.0).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-20.2-21 | `NEGOCIATION-DE-CLE-V5.md` : 2987-2991 | « n'y aboutit pas laisse l'ancienne clé en place jusqu'à son échéance et » |
| contrat v5 | C-12.3-93 | `NEGOCIATION-DE-CLE-V5.md` : 2026-2029 | « au renouvellement en place et effectuer une déconnexion puis une reconnexion » |
| contrat v5 | C-12.3-40 | `NEGOCIATION-DE-CLE-V5.md` : 1929-1930 | « 4, 8 puis 15 minutes, délai plafonné à 15 minutes, jusqu'à 100 % de la limite. » |

**Préséance.** Sans objet : la lecture ci-dessous suffit.

**Lecture qui dissout la tension.** Les deux phrases ne portent pas sur le même événement : l'une décrit ce qui advient si le critère d'acceptation V1 n'est pas tenu (§12.3 l. 2026-2029, §20.0), l'autre ce qui advient d'un renouvellement individuel qui échoue (§20.2). Le texte de §20.2 place lui-même la reprogrammation sous la décision du 24 octobre.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture par contexte : la reconnexion complète est l'issue d'un échec du critère V1 (décision de conception, avant production) ; la reprogrammation est le comportement d'un échec en production. Conséquences : obligations VIE-02, VIE-03, VIE-09 ; questions Q-02 ; lots TLA-09, TIM-08.
- **B.** Traiter les deux comme des politiques alternatives sélectionnables et modéliser les deux issues sous une variable de configuration, sans conclure sur laquelle s'applique. Conséquences : obligations VIE-02, VIE-03, VIE-09 ; questions Q-02, Q-09 ; lots TLA-09, EXP-03.

### CT-04 · Recette V1 : « chemin sain puis dégradé » ou chemin dégradé écarté

**Type** : conflit entre sources · **Statut** : réelle · **Thème** : délais et seuils · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 42 (déjà signalée)

**Justification du statut.** Le préambule décrit la recette V1 comme couvrant « chemin sain puis dégradé » ; le §12.3 admet que l'échec est « peu probable, pas impossible sur un chemin dégradé » ; le §20.2 écarte le rejeu sur chemin dégradé par décision du 24 octobre 2026. Deux énoncés sur le contenu de la même recette s'excluent. Le préambule porte une date antérieure (amendement du 2026-10-09) et n'a pas été mis à jour, mais le contrat n'écrit aucune règle de récence qui permettrait de l'affirmer.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-66 | `NEGOCIATION-DE-CLE-V5.md` : 106-107 | « Linux et WireGuard-NT, chemin sain puis dégradé) reste à exécuter sur cible » |
| contrat v5 | C-20.2-19 | `NEGOCIATION-DE-CLE-V5.md` : 2987-2989 | « Le rejeu sur un chemin dégradé — perte de paquets et latence injectées, là » |
| contrat v5 | C-20.2-20 | `NEGOCIATION-DE-CLE-V5.md` : 2987-2989 | « où la marge du délai de confirmation se consomme — est écarté par décision du » |
| contrat v5 | C-12.3-91 | `NEGOCIATION-DE-CLE-V5.md` : 2023-2024 | « le rend impossible sur un chemin dégradé, à forte perte ou à latence élevée. » |

**Préséance.** Aucune règle de récence dans le contrat ; l'ADR en a une (l. 12-13) valable entre amendements seulement.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture de travail : la décision du 24 octobre prévaut (plus récente et plus spécifique) ; la recette V1 se limite au chemin sain et l'échec sur chemin dégradé est une limite documentée, hors critère. Conséquences : obligations VIE-09, VIE-03, VIE-07 ; questions Q-06, Q-09 ; lots EXP-03, EXP-12, TIM-04.
- **B.** Lecture de travail : la recette garde le chemin dégradé comme essai de sensibilité non bloquant ; le modèle temporel explore le chemin dégradé comme scénario d'échec de renouvellement sans en faire un critère d'acceptation. Conséquences : obligations VIE-09, VIE-03, VIE-07 ; questions Q-06, Q-09 ; lots TIM-04, TIM-08, EXP-03.

### CT-05 · « Aucun chiffre d'interruption ne doit être cité » face aux chiffres cités

**Type** : contradiction logique · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 48 et pt 67 (déjà signalée)

**Justification du statut.** Le §21 interdit de citer un chiffre d'interruption tant que V1 n'a pas été exécutée ; le §0 annonce une micro-coupure « nommée et bornée » ; le §12.3 cite « typiquement moins d'une seconde » et « environ une toutes les 11 minutes ». Les seuils d'acceptation (< 1 s) sont des critères, non des mesures, mais les deux citations précédentes sont des chiffres d'interruption énoncés par le contrat.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-21-34 | `NEGOCIATION-DE-CLE-V5.md` : 3070-3071 | « qu'une suppression de la preuve. Tant qu'elle n'est pas faite, aucun chiffre » |
| contrat v5 | C-12.3-69 | `NEGOCIATION-DE-CLE-V5.md` : 1980-1981 | « interrompu le temps d'un handshake WireGuard, typiquement moins d'une seconde » |
| contrat v5 | C-12.3-73 | `NEGOCIATION-DE-CLE-V5.md` : 1986-1986 | « (à 1 Gbit/s soutenu, environ une toutes les 11 minutes). » |
| contrat v5 | C-00-31 | `NEGOCIATION-DE-CLE-V5.md` : 289-289 | « micro-coupure nommée et bornée » |

**Préséance.** Aucune règle écrite.

**Lecture qui dissout la tension.** Le §12.3 écrit lui-même (l. 2004-2006) que le raisonnement sur le renouvellement « n'est pas une mesure » et « reste conditionnel » : « typiquement moins d'une seconde » et « environ une toutes les 11 minutes » sont des attentes de conception présentées sous condition, alors que l'interdit du §21 vise la citation d'un chiffre comme résultat de mesure. La lecture est contestable, car l'interdit est écrit sans cette restriction.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture de travail : le modèle ne reprend aucun des chiffres cités (« moins d'une seconde », « 11 minutes ») comme fait ; seuls les seuils d'acceptation sont des paramètres ; la micro-coupure est un événement non borné dans le modèle. Conséquences : obligations VIE-09, VIE-03 ; questions Q-06, Q-09 ; lots EXP-03, TIM-04, TLA-09.
- **B.** Lecture de travail : les chiffres du §12.3 sont des attentes de conception non mesurées et sont reprises comme hypothèses nommées (non établies), la mesure V1 étant le seul moyen de les décharger. Conséquences : obligations VIE-09, VIE-03 ; questions Q-06, Q-09 ; lots EXP-03, EXP-12, TIM-04.

### CT-06 · `confirmation_timeout_secs` : « strictement positif » ou borné à [1, 45]

**Type** : valeur divergente · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README §4 pt 1 ; README-16-22 §4 pt 8 (déjà signalée)

**Justification du statut.** La table de la réponse impose seulement « strictement positif » ; Orion n'accepte que [1, 45].

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-07.2-10 | `NEGOCIATION-DE-CLE-V5.md` : 1024-1024 | « \| `confirmation_timeout_secs` \| strictement positif \| » |
| contrat v5 | C-07.2-14 | `NEGOCIATION-DE-CLE-V5.md` : 1030-1030 | « **Orion accepte `confirmation_timeout_secs` seulement dans `[1, 45]` secondes.** » |
| contrat v5 | C-04.5-12 | `NEGOCIATION-DE-CLE-V5.md` : 748-748 | « \| délai de confirmation WireGuard \| 45 secondes, refusé hors borne par Orion \| » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le tableau 7.2 décrit la forme du champ émis par la gateway ; la borne [1, 45] est un contrôle d'acceptation propre à Orion, énoncé juste après et repris par le catalogue (FIL-03). Une gateway qui émettrait 60 produirait une réponse refusée par Orion, ce qui est la situation que FIL-03 veut exclure et non une incohérence du contrat.

**Options d'arbitrage (non arbitrées).**

- **A.** Modéliser le champ comme un entier positif non borné côté gateway et la borne [1, 45] comme une garde d'Orion (conforme à FIL-03). Conséquences : obligations FIL-03 ; questions aucune ; lots TIM-02, RUST-02.
- **B.** Modéliser la gateway comme n'émettant que des valeurs de [1, 45], la table de la réponse étant lue comme un format non exhaustif. Conséquences : obligations FIL-03 ; questions aucune ; lots TIM-02.

### CT-07 · Seuil de renouvellement : 21 h 36 (ADR, 6 août) ou 80 % (ADR, 9 octobre ; contrat)

**Type** : valeur divergente · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README §4 pt 24 ; AUD-02 §4.2 (A-AM1-38 remplacée par A-AM3-02) (déjà signalée)

**Justification du statut.** L'amendement du 6 août de l'ADR fixe le déclenchement à 21 h 36 (90 % de 24 h) ; l'amendement du 9 octobre et le contrat fixent 80 % (19 h 12).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-AM1-38 | `ADR-005-NEGOCIATION-DE-CLE.md` : 919-920 | « à 21 h 36 et le retrait est ferme à 24 h, sans heure de grâce supplémentaire. » |
| ADR-005 | A-AM3-02 | `ADR-005-NEGOCIATION-DE-CLE.md` : 1094-1095 | « Le renouvellement du PSK est déclenché par Orion à 80 % de la durée de vie » |
| contrat v5 | C-04.5-18 | `NEGOCIATION-DE-CLE-V5.md` : 754-754 | « (90 % de la durée avant le 2026-10-09) » |

**Préséance.** ADR l. 12-13 : « le plus récent fait foi en cas de contradiction » (règle R1 d'AUD-02). L'amendement du 9 octobre l'emporte ; le contrat le dit lui-même (l. 754).

**Lecture qui dissout la tension.** Règle de récence R1 de l'ADR, appliquée par AUD-02 ; le contrat date lui-même le changement.

**Options d'arbitrage (non arbitrées).**

- **A.** Appliquer R1 : 80 % ; la valeur de 90 % n'est qu'historique. Conséquences : obligations VIE-03 ; questions Q-06 ; lots TIM-04, EXP-12.
- **B.** Conserver 90 % comme variante de configuration historique pour les résultats antérieurs au 2026-10-09 (sans effet sur la cible). Conséquences : obligations VIE-03 ; questions aucune ; lots TIM-04.

### CT-08 · Point de départ des durées : pose du candidat, commit, ou « nouvel instant de pose »

**Type** : condition · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 6 (déjà signalée)

**Justification du statut.** Les 24 heures se mesurent depuis la pose du candidat ; le volume de départ est enregistré au commit ; le silence de 300 s se compte depuis le commit ; l'échéance mémorisée est annulée par le nouvel instant de pose ; l'état `committed` porte l'instant de pose.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.3-16 | `NEGOCIATION-DE-CLE-V5.md` : 1893-1894 | « La gateway enregistre au commit `rx_bytes + tx_bytes` du pair comme point de » |
| contrat v5 | C-12.3-23 | `NEGOCIATION-DE-CLE-V5.md` : 1901-1902 | « La gateway mesure les 24 heures depuis la pose du candidat avec une source de » |
| contrat v5 | C-12.4-09 | `NEGOCIATION-DE-CLE-V5.md` : 2067-2067 | « Ce silence se compte au plus tôt depuis le commit du slot. La confirmation a » |
| contrat v5 | C-11.1-42 | `NEGOCIATION-DE-CLE-V5.md` : 1572-1572 | « Après commit, elles sont annulées par la preuve et le nouvel instant de pose ; » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Les trois paramètres sont des mesures distinctes (durée de vie, compteur d'octets, silence de handshake) : chaque phrase nomme son propre objet et sa propre origine, sans énoncer d'objet commun avec une origine différente. Reste une ambiguïté de vocabulaire (« pose » et « commit ») renvoyée à AUD-05.

**Options d'arbitrage (non arbitrées).**

- **A.** Trois horloges distinctes dans le modèle : durée (depuis la pose), volume (depuis le commit), silence (depuis le commit au plus tôt). Conséquences : obligations VIE-03, VIE-06 ; questions Q-06 ; lots TIM-03, TIM-05, TIM-06.
- **B.** Une seule origine (la pose), le commit n'étant qu'un point de lecture ; à confronter au Rust (AUD-08) avant adoption. Conséquences : obligations VIE-03, VIE-06 ; questions Q-06 ; lots TIM-03, TIM-05.

### CT-09 · « Réparé en moins de trois minutes » face à 150 s plus des tentatives bornées par 90 s

**Type** : valeur divergente · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 3 ; README-16-22 §4 pt 16 (déjà signalée)

**Justification du statut.** Le contrat annonce une réparation de la gateway redémarrée en moins de trois minutes (180 s). Le déclencheur est à 150 s et chaque tentative peut durer jusqu'à la durée absolue de 90 s, donc 180 s n'est pas dérivable des paramètres.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.5-15 | `NEGOCIATION-DE-CLE-V5.md` : 2150-2152 | « redémarrage de gateway est donc réparé en moins de trois minutes, sans geste de » |
| contrat v5 | C-12.5-13 | `NEGOCIATION-DE-CLE-V5.md` : 2146-2147 | « [§12.3](#123-politique-de-renouvellement) : si Orion ne voit plus de handshake » |
| contrat v5 | C-04.5-13 | `NEGOCIATION-DE-CLE-V5.md` : 749-749 | « \| durée absolue d'une connexion après Retry \| 90 secondes, non renouvelable \| » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La phrase décrit le régime nominal (§12.5 explique que le seuil client est plus court pour réparer avant la gateway) ; la borne en trois minutes est reprise comme critère d'essai au §20.2, non comme invariant dérivé. Elle n'est pas contredite, elle n'est pas démontrée.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire « moins de trois minutes » comme la durée typique d'un chemin sain (150 s plus une négociation nominale) et ne pas en faire un invariant. Conséquences : obligations VIE-07, ETAT-08 ; questions Q-06 ; lots TIM-08, TLA-07.
- **B.** Traiter la borne comme un critère d'acceptation (§20.2) à mesurer sur cible, et l'exclure du modèle comme borne établie. Conséquences : obligations VIE-07, ETAT-08 ; questions Q-06, Q-09 ; lots EXP-12, TIM-08.

### CT-10 · Reseed « toutes les 4096 générations » face à un intervalle d'au plus 2^20

**Type** : valeur divergente · **Statut** : apparente · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README §4 pt 8 ; README-16-22 §4 pt 54 (déjà signalée)

**Justification du statut.** Le préambule décrit une implémentation qui reseed toutes les 4096 générations ; le §4.3 exige un intervalle configuré d'au plus 2^20 appels.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-47 | `NEGOCIATION-DE-CLE-V5.md` : 85-86 | « sans DF, avec un seed de pleine entropie, état par thread, reseed toutes » |
| contrat v5 | C-04.3-23 | `NEGOCIATION-DE-CLE-V5.md` : 682-682 | « reseed      : intervalle fournisseur configuré <= 2^20 appels generate, » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La borne du §4.3 est un plafond (« <= 2^20 ») ; 4096 est inférieur à 2^20. Les deux énoncés sont compatibles : l'un décrit la valeur effective, l'autre la limite exigée.

**Options d'arbitrage (non arbitrées).**

- **A.** 4096 satisfait « au plus 2^20 » : l'état d'implémentation est conforme à la borne ; aucun conflit à porter dans le modèle ; aucun lot n'a de travail supplémentaire. Conséquences : obligations CLE-06 ; questions aucune ; lots aucun.
- **B.** Retenir 2^20 comme paramètre normatif du modèle et 4096 comme observation d'implémentation à rapprocher par AUD-08 : le contrat d'interface de l'aléa (IFC) porte alors 2^20 comme paramètre et la composition ML-KEM, HKDF, PSK une hypothèse de reseed. Conséquences : obligations CLE-06, CLE-04 ; questions aucune ; lots RUST-07, CMP-02.

### CT-11 · « Limite connue » de l'implémentation face aux exigences `must` du §4.3

**Type** : contradiction logique · **Statut** : apparente · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README §4 pt 8 ; README-16-22 §4 pt 55 (déjà signalée)

**Justification du statut.** Le préambule déclare que la résistance à la prédiction par appel et le reseed avant chaque clé privée « restent une limite connue » ; le §4.3 les exige.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-55 | `NEGOCIATION-DE-CLE-V5.md` : 93-94 | « avant chaque clé privée exigé par §4.3 restent donc une limite connue. » |
| contrat v5 | C-04.3-24 | `NEGOCIATION-DE-CLE-V5.md` : 685-685 | « generate    : prediction_resistance = true pour une clé privée ; » |
| contrat v5 | C-P-01 | `NEGOCIATION-DE-CLE-V5.md` : 3-5 | « un **contrat à finir d'implémenter**, pas une description du système. » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le contrat se déclare « contrat à finir d'implémenter » (l. 3-5) et le préambule dit en toutes lettres que la limite concerne l'implémentation, avec la condition de levée (l. 95-97). Une exigence normative et une déclaration d'écart d'implémentation ne s'opposent pas ; l'écart relève d'AUD-08.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire le préambule comme un constat d'état (écart d'implémentation, déjà portée par AUD-08) et le §4.3 comme la norme ; modèle de l'aléa fidèle à la norme. Conséquences : obligations CLE-06, CLE-04 ; questions aucune ; lots RUST-07.
- **B.** Modéliser le fournisseur avec la limite déclarée (pas de résistance à la prédiction par appel) comme hypothèse nommée non établie. Conséquences : obligations CLE-06, CLE-04 ; questions aucune ; lots RUST-07, CMP-02.

### CT-12 · Causes de rollback : « si, et seulement si » face à « tout échec avant l'étape 5 »

**Type** : contradiction logique · **Statut** : incertaine · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README-11-15 §4 pt 8 ; AUD-03 K-04 (ETAT-05) (déjà signalée)

**Justification du statut.** Le §11.3 dit que Helios restaure le slot « si, et seulement si » l'un des huit événements listés survient avant la signature. Le §11.2 dit que « tout échec avant » la signature déclenche le rollback conditionnel. Le §11.3 mentionne en outre, hors de la liste, que le backend restaure son état en cas d'échec de `sync_peers`. L'échec de l'interrogation du backend à l'étape 3 et la génération non courante à l'étape 1 (rollback sans effet) ne figurent pas dans la liste. Si les huit événements couvrent par famille tous les échecs possibles avant la signature (par exemple « aucun nouveau handshake n'est observé » pour un échec d'interrogation), les deux phrases concordent ; le texte ne le dit pas.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-11.3-01 | `NEGOCIATION-DE-CLE-V5.md` : 1636-1637 | « Helios restaure le slot précédent si, et seulement si, l'un de ces événements » |
| contrat v5 | C-11.2-22 | `NEGOCIATION-DE-CLE-V5.md` : 1614-1615 | « Tout échec avant que l'étape 5 ait produit une signature valide — y compris » |
| contrat v5 | C-11.3-13 | `NEGOCIATION-DE-CLE-V5.md` : 1648-1649 | « aussi son état en cas d'échec de `sync_peers`. Après un rollback survenu après » |
| catalogue | ETAT-05 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 284-284 | « restaurent le slot précédent ou le vident selon l'état de départ et la génération » |

**Préséance.** Aucune règle écrite.

**Ce qui permettrait de trancher.** Une phrase du contrat disant si l'échec de l'interrogation du backend (étape 3) et l'échec de `sync_peers` sont des causes du §11.3, ou la lecture des chemins d'erreur du Rust (AUD-08).

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture de travail : la liste du §11.3 énumère des familles ; tout échec avant la signature relève de l'une d'elles ou du no-op de génération non courante ; la propriété modélisée est « tout échec avant signature restaure ou est no-op ». Conséquences : obligations ETAT-05, ETAT-01 ; questions Q-08 ; lots TLA-05, RUST-04.
- **B.** Lecture de travail : liste exclusive stricte ; tout échec hors liste (échec d'interrogation du backend, `sync_peers`) est un résultat de modèle distinct, à rapporter comme divergence plutôt qu'à absorber. Conséquences : obligations ETAT-05, ETAT-01 ; questions Q-08 ; lots TLA-05, TLA-03, EXP-05.

### CT-13 · Moment de la consommation du challenge : étape 3, première ligne du diagramme, rang 12 de l'Étape 4

**Type** : ordre · **Statut** : apparente · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README-11-15 §4 pt 16 ; Q-05 (écart au Rust : AUD-08) (déjà signalée)

**Justification du statut.** Le §1 place la consommation à l'étape 3 (« authentifier l'identité applicative et consommer le challenge ») ; le diagramme de §13 liste « challenge consommé » en tête ; l'Étape 4 la met au rang 12 après la signature et exige seulement « non consommé » au rang 3 ; le §6.1 la fait coïncider avec la décision d'acceptation.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-01-22 | `NEGOCIATION-DE-CLE-V5.md` : 389-389 | « 3. authentifier l'identité applicative et consommer le challenge ; » |
| contrat v5 | C-06.1-12 | `NEGOCIATION-DE-CLE-V5.md` : 917-919 | « 5. Il est **consommé atomiquement** au moment où la gateway accepte la requête » |
| contrat v5 | C-13-02 | `NEGOCIATION-DE-CLE-V5.md` : 2192-2192 | « H->>H: challenge consommé, pair, empreintes, gateway visée, signature, plancher » |
| contrat v5 | C-13-37 | `NEGOCIATION-DE-CLE-V5.md` : 2255-2255 | « 3. challenge présent dans l'état de la connexion, non expiré, non consommé ; » |
| contrat v5 | C-13-47 | `NEGOCIATION-DE-CLE-V5.md` : 2265-2266 | « 12. **consommation atomique du challenge** et réservation de la génération, » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le diagramme de §13 n'est pas un ordre (il place la signature avant le plancher, alors que l'Étape 4 place le plancher au rang 6 et la signature au rang 9) ; le §1 situe la consommation à l'authentification applicative, comme le rang 12 qui suit la signature (rang 9). Les énoncés ordonnés (§1, §6.1, Étape 4) concordent : consommation au moment de la décision, après la signature et avant la préparation. Tout échec antérieur ferme la connexion et détruit le challenge (l. 2271-2272), si bien que la position exacte n'est pas observable sur le fil. L'écart du Rust (consommation avant validation, Q-05) est un écart d'implémentation (AUD-08).

**Options d'arbitrage (non arbitrées).**

- **A.** Point de trace unique `ChallengeConsumed` au rang 12 de l'Étape 4, atomique avec la réservation de la génération et la décision (conforme à §6.1 règle 5). Conséquences : obligations FRA-02, FRA-01, ETAT-01 ; questions Q-05 ; lots TAM-FRA-02, TLA-02, RUST-08.
- **B.** Deux événements `ChallengeChecked` (rang 3) et `ChallengeConsumed` (rang 12) ; le premier ne consomme pas. Conséquences : obligations FRA-02, FRA-01 ; questions Q-05 ; lots TAM-FRA-02, TAM-05, RUST-08.

### CT-14 · Plancher : « un commit réussi élève le plancher » face à une élévation avant la signature

**Type** : ordre · **Statut** : apparente · **Thème** : plancher et persistance · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README-11-15 §4 pt 11 ; AUD-03 L-01 (déjà signalée)

**Justification du statut.** Le §14 dit qu'un commit réussi élève le plancher, avec persistance avant la signature ; le §11.2 élève et persiste à l'étape 4, avant la signature (étape 5), et le §11.3 liste comme causes de rollback l'échec de persistance et l'impossibilité de signer, donc des rollbacks possibles après élévation.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-14-07 | `NEGOCIATION-DE-CLE-V5.md` : 2356-2357 | « Un commit réussi élève le plancher au mode utilisé, et la persistance précède la » |
| contrat v5 | C-11.2-05 | `NEGOCIATION-DE-CLE-V5.md` : 1593-1594 | « 4. élever le plancher si le mode est plus fort, puis **persister le plancher et » |
| contrat v5 | C-11.2-32 | `NEGOCIATION-DE-CLE-V5.md` : 1625-1627 | « plancher qui ne monte pas parce qu'un crash est survenu entre la signature et » |
| catalogue | ETAT-04 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 283-283 | « Une élévation durable peut survivre à l'échec de la livraison ou de la transaction. » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** « Un commit réussi élève le plancher » énonce une condition suffisante, non nécessaire : le §11.2 (l. 1622-1628) dit expressément pourquoi le plancher monte avant la signature (« une capacité démontrée, pas une session réussie ») et le catalogue (ETAT-04) retient une élévation qui survit à l'échec de la transaction. Le §14 renvoie lui-même au §11.2 pour l'ordre.

**Options d'arbitrage (non arbitrées).**

- **A.** Modéliser l'élévation à l'étape 4 (avant la signature) et admettre un plancher élevé sans commit livré, voire sans commit signé (rollback après étape 4). Conséquences : obligations ETAT-04, ETAT-06, ETAT-09 ; questions Q-08 ; lots TLA-04, TLA-06, TLA-07.
- **B.** Modéliser deux états du plancher (élevé en mémoire, durable) et ne considérer « commit réussi » que comme déclencheur de la persistance définitive. Conséquences : obligations ETAT-04, ETAT-08 ; questions Q-08 ; lots TLA-06, EXP-06.

### CT-15 · Fermeture de connexion : cause de rollback (§11.3) ou sans effet sur le slot (§12.1)

**Type** : condition · **Statut** : apparente · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 8 (déjà signalée)

**Justification du statut.** Le §11.3 fait de la fermeture de la connexion une cause de rollback avant la signature ; le §12.1 dit que disparaissent « toute libération ou rollback de PSK déclenché par une fermeture de connexion ».

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-11.3-04 | `NEGOCIATION-DE-CLE-V5.md` : 1640-1640 | « - la lecture de la confirmation échoue ou la connexion se ferme ; » |
| contrat v5 | C-12.1-07 | `NEGOCIATION-DE-CLE-V5.md` : 1756-1756 | « - toute libération ou rollback de PSK déclenché par une fermeture de connexion ; » |
| contrat v5 | C-12.1-03 | `NEGOCIATION-DE-CLE-V5.md` : 1749-1749 | « Cette fermeture n'a **aucun effet sur le slot PSK**. C'est l'inverse exact de la » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §12.1 s'ouvre sur « Après avoir vérifié le commit » et décrit la fermeture post-commit (« l'inverse exact de la v4 ») ; le §11.3 ne vise que les événements « avant la signature du commit ». Les deux phases ne se recouvrent pas.

**Options d'arbitrage (non arbitrées).**

- **A.** Portée temporelle : §11.3 avant la signature du commit, §12.1 après le commit ; le modèle sépare les deux phases. Conséquences : obligations ETAT-05, ETAT-06, VIE-05 ; questions aucune ; lots TLA-05, TLA-04.
- **B.** Ne retenir que la clause de §11.3 pour la phase `preparing` et traiter §12.1 comme historique de v4 sans portée modélisée. Conséquences : obligations ETAT-05, ETAT-06 ; questions aucune ; lots TLA-05.

### CT-16 · Ordre démontage de l'adaptateur et zéroïsation locale à la déconnexion

**Type** : ordre · **Statut** : apparente · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 36 ; README-16-22 §4 pt 40 (déjà signalée)

**Justification du statut.** Le §7.5 et l'ADR (amendement du 8 août) écrivent « zéroïse ... et démonte » ; le §12.2 écrit « avant le démontage de l'adaptateur, puis la zéroïsation locale » ; le §20.1 écrit « puis démontage et zéroïsation ». Aucun texte ne porte un « puis » sans ambiguïté entre les deux opérations.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-07.5-31 | `NEGOCIATION-DE-CLE-V5.md` : 1128-1129 | « zéroïse sa copie et démonte l'adaptateur dans tous les cas. La gateway » |
| contrat v5 | C-12.2-19 | `NEGOCIATION-DE-CLE-V5.md` : 1831-1832 | « interne **avant** le démontage de l'adaptateur, puis la zéroïsation locale. La » |
| contrat v5 | C-20.1-88 | `NEGOCIATION-DE-CLE-V5.md` : 2943-2944 | « secondes avant `down()`, puis démontage et zéroïsation même sans réponse ; » |
| ADR-005 | A-AM2-11 | `ADR-005-NEGOCIATION-DE-CLE.md` : 1061-1063 | « du PSK peut couper la réponse qui devait reprendre le même tunnel. Orion borne » |

**Préséance.** ADR l. 12-13 (récence) : l'amendement du 8 août est en vigueur ; il aligne sur la formulation de §7.5.

**Lecture qui dissout la tension.** Aucun des textes ne fixe un ordre strict entre les deux opérations : « et » (§7.5, ADR) ne sépare pas les deux gestes, « puis » du §12.2 suit « avant le démontage » et peut ne qualifier que le `release`, et le §20.1 énumère. Le seul point ordonné par tous est que la tentative de `release` précède. L'absence d'ordre est une ambiguïté (AUD-05), non un conflit.

**Options d'arbitrage (non arbitrées).**

- **A.** Ordre non contraint : les deux opérations suivent le `release` (tentative bornée à 2 s) et leur ordre relatif est laissé libre dans le modèle (sans effet sur la sûreté du PSK côté gateway). Conséquences : obligations VIE-05, CLE-05 ; questions aucune ; lots TLA-10, RUST-06.
- **B.** Zéroïsation puis démontage (formulation du §7.5 et de l'ADR 8 août) comme ordre normatif de travail. Conséquences : obligations VIE-05, CLE-05 ; questions aucune ; lots TLA-10, RUST-06, EXP-08.
- **C.** Démontage puis zéroïsation (formulations du §12.2 et du §20.1). Conséquences : obligations VIE-05, CLE-05 ; questions aucune ; lots TLA-10, RUST-06, EXP-08.

### CT-17 · « Il n'y a jamais deux PSK valides simultanément » face à la fenêtre de désaccord

**Type** : contradiction logique · **Statut** : apparente · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 38 ; README-16-22 §4 pt 51 (déjà signalée)

**Justification du statut.** Le §12.2 pose qu'il n'y a jamais deux PSK valides pour un pair ; le §12.3 décrit une fenêtre où les PSK des deux bouts diffèrent et le §12.2 garde l'ancien PSK en mémoire de transaction jusqu'à la signature.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.2-44 | `NEGOCIATION-DE-CLE-V5.md` : 1862-1863 | « restauration, jusqu'à la signature du commit. Il n'y a jamais deux PSK valides » |
| contrat v5 | C-12.3-52 | `NEGOCIATION-DE-CLE-V5.md` : 1949-1950 | « PSK diffèrent et tout handshake » |
| contrat v5 | C-12.2-43 | `NEGOCIATION-DE-CLE-V5.md` : 1860-1861 | « ancien n'existe plus qu'en mémoire de transaction, comme donnée de » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La phrase du §12.2 porte sur le slot de la gateway (« la gateway pose le nouveau PSK dans le slot ») ; la fenêtre du §12.3 est un désaccord transitoire entre les deux bouts, qui n'installe pas un second PSK côté gateway. Le terme « valide » est mal défini (ambiguïté renvoyée à AUD-05).

**Options d'arbitrage (non arbitrées).**

- **A.** « Valide » = installé dans le slot WireGuard de la gateway : une seule valeur par pair à tout instant ; l'ancien PSK en mémoire de transaction n'est pas « valide ». Conséquences : obligations ETAT-01, ETAT-02, ETAT-05 ; questions aucune ; lots TLA-01, TLA-03.
- **B.** « Valide » = capable d'authentifier un handshake côté gateway ou Orion : la fenêtre de désaccord est un événement du modèle. Conséquences : obligations ETAT-01, ETAT-02, ETAT-03 ; questions Q-01 ; lots TLA-03, EXP-03.

### CT-18 · Réadmission après épuisement de la génération : « nouvelle génération » ou compteur non réutilisable

**Type** : contradiction logique · **Statut** : incertaine · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 12 ; catalogue ETAT-07 (déjà signalée)

**Justification du statut.** L'amendement du 2026-10-19 et l'état `revoked` disent que l'état est terminal jusqu'à une nouvelle admission, qui repart d'un slot vide sous une nouvelle génération. Le §11.1 dit qu'à l'épuisement du compteur, le compteur reste à la valeur maximale et qu'aucune réadmission ne peut le réutiliser. Pour le seul cas d'épuisement, une réadmission ne peut pas à la fois recevoir une nouvelle génération et ne pas réutiliser le compteur ; l'issue n'est pas écrite. Le catalogue (ETAT-07) demande explicitement d'inclure ce cas.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-106 | `NEGOCIATION-DE-CLE-V5.md` : 172-174 | « jusqu'à une nouvelle admission de la clé, qui repart d'un slot vide sous une » |
| contrat v5 | C-11.1-12 | `NEGOCIATION-DE-CLE-V5.md` : 1530-1532 | « aucune réadmission ni écriture backend décidée par une ancienne transaction ne » |
| contrat v5 | C-11.1-24 | `NEGOCIATION-DE-CLE-V5.md` : 1548-1548 | « \| `revoked` \| `generation` \| pair retiré ; état terminal jusqu'à une nouvelle admission locale \| » |
| catalogue | ETAT-07 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 286-286 | « Inclure la révocation en fin d'espace de générations. » |

**Préséance.** Aucune règle écrite.

**Ce qui permettrait de trancher.** Une phrase du contrat disant ce que devient une réadmission au compteur maximal (refus, blocage jusqu'au redémarrage, ou remise à zéro), ou la lecture du chemin d'exécution du Rust (AUD-08) à ce point ; l'arbitrage est du coordinateur.

**Options d'arbitrage (non arbitrées).**

- **A.** Réadmission impossible tant que le processus n'est pas redémarré (le redémarrage remet les compteurs à zéro) : le cas d'épuisement est un état puits jusqu'à redémarrage. Conséquences : obligations ETAT-07, ETAT-01, ETAT-08 ; questions Q-08 ; lots TLA-01, TLA-08, TLA-07.
- **B.** Réadmission possible avec une génération nouvelle sans débordement (le compteur étant remis à zéro par la réadmission) : lecture contraire à « sans retour à zéro » du §11.1. Conséquences : obligations ETAT-07, ETAT-01 ; questions Q-08 ; lots TLA-01, TLA-08.
- **C.** Borner l'espace de générations dans le modèle fini et rapporter le cas comme limite d'exploration, sans conclure sur la réadmission. Conséquences : obligations ETAT-07, ETAT-01 ; questions Q-08 ; lots TLA-01, TLA-08.

### CT-19 · `static_psk` : mode v5 « explicite » face à un plancher `ml_kem` sans exception

**Type** : population · **Statut** : incertaine · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README-16-22 §4 pt 33 (reprise ; le champ `minimum_mode` de l'invitation et la règle d'Orion sont nouveaux) (déjà signalée)

**Justification du statut.** Le §14 donne `ml_kem` comme plancher de toute nouvelle admission « sans exception » ; l'invitation ne porte que `minimum_mode = ml_kem` ; Orion vérifie `mode >= minimum_mode` et ne conserve jamais un plancher plus faible ; la gateway refuse une requête sous le plancher, et `static_psk` est inférieur à `ml_kem`. Le §19 dit que `static_psk` « reste un mode v5 explicite » pour les déploiements qui possèdent le secret, sans dire comment un pair `static_psk` est admis ni comment son plancher est abaissé côté Orion. Le contrat ne dit pas si `static_psk` est atteignable par la voie d'enrôlement qu'il décrit.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-14-23 | `NEGOCIATION-DE-CLE-V5.md` : 2381-2381 | « Toute nouvelle admission reçoit `ml_kem` comme plancher, sans exception. La » |
| contrat v5 | C-19-20 | `NEGOCIATION-DE-CLE-V5.md` : 2805-2807 | « déploiements qui possèdent déjà ce secret hors bande, mais aucune admission » |
| contrat v5 | C-15.2-24 | `NEGOCIATION-DE-CLE-V5.md` : 2442-2442 | « \| `minimum_mode` \| `ml_kem` \| » |
| contrat v5 | C-14-04 | `NEGOCIATION-DE-CLE-V5.md` : 2352-2354 | « Chaque pair porte `minimum_key_negotiation_mode`. La gateway refuse une requête » |
| catalogue | ENR-05 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 241-241 | « Toute nouvelle admission conforme exige un certificat PQ et le plancher `ml_kem`. » |
| catalogue | ETAT-09 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 288-288 | « Aucun mode v5 ni format hérité ne permet de contourner le refus. » |

**Préséance.** Arbitrage B01 N7 (cité d'après AUD-03 §7) : aucune revendication post-quantique en `static_psk` ; il ne tranche pas l'atteignabilité du mode.

**Ce qui permettrait de trancher.** Une décision du coordinateur sur l'atteignabilité de `static_psk` (déploiement existant, abaissement local), accompagnée du chemin d'abaissement du plancher côté Orion, et une lecture de `ClientConfig::upsert` (AUD-08) pour savoir si un plancher d'Orion peut être posé à `static_psk` à l'import.

**Options d'arbitrage (non arbitrées).**

- **A.** `static_psk` est atteignable seulement par abaissement local explicite du plancher (édition de `network.toml` et redémarrage côté gateway ; chemin Orion à définir) : le mode est modélisé avec un plancher abaissé comme précondition. Conséquences : obligations CLE-03, ETAT-09, ENR-05, FIL-03 ; questions Q-03, Q-08 ; lots TAM-08, TLA-06, CMP-02.
- **B.** `static_psk` est inatteignable pour un pair enrôlé par invitation v5 : seul `ml_kem` est modélisé pour les propriétés de bout en bout ; `static_psk` reste un mode du protocole traité à l'interface (CLE-03) sans trace d'enrôlement. Conséquences : obligations CLE-03, ETAT-09, ENR-05 ; questions Q-03 ; lots TAM-08, TAM-01, CMP-02.
- **C.** Modéliser un plancher par pair paramétrable (`static_psk` ou `ml_kem`) sans prendre parti sur la manière dont il est posé, et déclarer le mode `static_psk` « ouvert » pour la partie admission. Conséquences : obligations CLE-03, ETAT-09, ENR-05 ; questions Q-03, Q-08 ; lots TAM-08, TLA-06.

### CT-20 · Tableau §17.1 et test §20.1 : mécanismes ML-KEM, HKDF, dérivation « sur les deux modes »

**Type** : population · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 11 et pt 35 ; AUD-03 K-07 (déjà signalée)

**Justification du statut.** Le tableau 17.1 et le §20.1 énoncent sans condition de mode des mécanismes qui n'existent qu'en `ml_kem` : le §10 dit que `static_psk` ne passe jamais dans la dérivation et le §1 qu'aucune propriété post-quantique n'est affichée pour `classic`.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-17.1-01 | `NEGOCIATION-DE-CLE-V5.md` : 2657-2657 | « \| protection du premier handshake \| ML-KEM-1024 avant WireGuard \| » |
| contrat v5 | C-20.1-01 | `NEGOCIATION-DE-CLE-V5.md` : 2841-2841 | « - dérivation identique des deux côtés, sur les deux modes ; » |
| contrat v5 | C-10-11 | `NEGOCIATION-DE-CLE-V5.md` : 1438-1440 | « secret configuré et ne le passe jamais dans cette dérivation. » |

**Préséance.** Arbitrage B01 N7 : aucune revendication post-quantique en `static_psk`, la grille objet par mode manquant au contrat.

**Lecture qui dissout la tension.** Le §10 ouvre sur sa portée (« s'applique au mode `ml_kem` ») et le §20.1 teste la dérivation « sur les deux modes » en incluant l'installation à l'identique du secret configuré ; la lecture implicite des lignes du tableau 17.1 comme `ml_kem` est celle de l'arbitrage B01 N7.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire les lignes du tableau 17.1 relatives à KEM, ciphertext et HKDF comme propres à `ml_kem` ; `static_psk` n'a que la liaison de l'engagement (CLE-03). Conséquences : obligations CLE-01, CLE-02, CLE-03, AUT-01 ; questions Q-03 ; lots TAM-03, TAM-08, CMP-02.
- **B.** Conserver la lettre du tableau et rapporter en `static_psk` une propriété vacue ou fausse comme divergence à porter au verdict, sans la requalifier. Conséquences : obligations CLE-02, CLE-03 ; questions Q-03 ; lots TAM-06, TAM-08.

### CT-21 · Admission du pair à l'enrôlement : API d'administration dans le tunnel ou ligne `heliosd peer add`

**Type** : conflit entre sources · **Statut** : réelle · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 57 (déjà signalée)

**Justification du statut.** L'amendement du 2026-10-27 écrit que « accepter » comprend l'admission du pair par l'API d'administration dans le tunnel (`admin: false`, plancher ML-KEM) ; l'amendement du 2026-10-23, le §15.2 et le diagramme décrivent l'admission par la ligne `heliosd peer add` imprimée par « Accepter une demande… ». Les deux mécanismes diffèrent par l'acteur (Orion par l'API, opérateur par la ligne imprimée), le canal et le moment, pour le même geste, et le §15.2 reprend le nom Orion « Accepter une demande… » de l'amendement du 27 octobre en gardant la ligne imprimée. `admin: false` n'existe que dans le préambule. Lecture par branche examinée après revue (les deux amendements décrivent deux branches non fusionnées, `feat/f14-orion-seul-client` et `feat/v5-enrolement`, la seconde plus ancienne) : elle ne dissout pas la tension, car le corps §15.2 (l. 2512-2513), qui n'est pas un état de branche, reprend le vocabulaire de l'amendement du 27 octobre (« Accepter une demande… » dans Orion, « Astra › Enrôlement ») tout en gardant la ligne `heliosd peer add` imprimée, et le diagramme (l. 2419) place `heliosd peer add` ; la première lecture reste donc `réelle`, la lecture par branche est consignée.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-70 | `NEGOCIATION-DE-CLE-V5.md` : 113-114 | « > `invite`, `accept` (avec l'admission du pair par l'API d'administration dans le » |
| contrat v5 | C-P-88 | `NEGOCIATION-DE-CLE-V5.md` : 140-141 | « > - l'admission passe par la ligne `heliosd peer add` qu'imprime » |
| contrat v5 | C-15.2-75 | `NEGOCIATION-DE-CLE-V5.md` : 2512-2513 | « imprime la ligne `heliosd peer add` qui admet le pair ; Orion assemble le brouillon » |
| catalogue | ENR-04 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 240-240 | « La consommation est atomique et durable avant émission ou modification de l'admission » |

**Préséance.** Aucune règle écrite. Les deux amendements sont datés (23 et 27 octobre) mais décrivent deux branches non fusionnées ; le corps (§15.2) n'est pas daté.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture de travail : l'amendement du 27 octobre (plus récent) remplace celui du 23 pour le geste d'admission ; le corps §15.2 est lu comme décrivant encore l'état antérieur. Conséquences : obligations ENR-04, ENR-05, ENR-08 ; questions Q-08 ; lots TAM-01, TLA-06, TLA-08, RUST-09.
- **B.** Lecture de travail : le corps §15.2 (cible) prévaut ; l'admission par la ligne imprimée est la seule modélisée, l'API dans le tunnel étant un état d'implémentation de la branche F14 à rapprocher par AUD-08. Conséquences : obligations ENR-04, ENR-05 ; questions Q-08 ; lots TAM-01, TLA-06, RUST-09.
- **C.** Modéliser l'admission comme un événement abstrait `PeerAdmitted` après consommation durable de l'invitation, sans fixer l'acteur ni le canal ; le verdict d'ENR-04 ne dépend alors que de l'ordre consommation puis admission. Conséquences : obligations ENR-04, ENR-05 ; questions Q-08 ; lots TAM-01, TLA-06.

### CT-22 · Transition de rotation entre invitation et document : acceptée sans confirmation, ou refusée

**Type** : conflit entre sources · **Statut** : incertaine · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 58 ; AUD-03 K-14 (ENR-06) (déjà signalée)

**Justification du statut.** Le préambule dit que le point 4 du §15.3 est appliqué « strictement » : toute transition de rotation survenue entre l'invitation et le document est refusée et exige une nouvelle invitation. Le point 4 du §15.3 dit qu'une transition signée par la CA déjà épinglée et de génération consécutive est appliquée sans nouvelle confirmation. Les deux énoncés donnent des conditions d'acceptation opposées pour le même objet. Le préambule présente son contenu comme un choix d'implémentation « que ce texte ne fixait pas » (l. 131), alors que le corps le fixe ; l'amendement peut se lire comme une implémentation plus stricte que la norme, qui admet sans confirmation une transition valide mais n'est pas tenue de le faire (le §15.3 dit « est appliquée », non « doit être appliquée »). Reclassée après revue : cette lecture existe, le texte ne la tranche pas.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-95 | `NEGOCIATION-DE-CLE-V5.md` : 150-154 | « > - le point 4 du [§15.3](#153-authentification-du-document) est appliqué » |
| contrat v5 | C-P-96 | `NEGOCIATION-DE-CLE-V5.md` : 153-154 | « >   confirmée. Une transition de rotation survenue entre l'invitation et le » |
| contrat v5 | C-15.3-19 | `NEGOCIATION-DE-CLE-V5.md` : 2592-2594 | « [rotation](ROTATION-CERTIFICATS.md). Une transition signée par la CA déjà » |
| catalogue | ENR-06 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 242-242 | « Les changements de confiance suivent les transitions autorisées ou la confirmation hors bande prévue. » |

**Préséance.** Aucune règle écrite.

**Ce qui permettrait de trancher.** Le statut normatif d'un amendement d'implémentation du préambule face au corps (norme plus stricte permise ou conflit), dit par le contrat ou par le coordinateur ; le Rust (AUD-08) dit seulement ce que fait la branche.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture de travail : le corps §15.3 (point 4) fait foi ; le refus du préambule est un durcissement d'implémentation de la branche non fusionnée (écart AUD-08). Conséquences : obligations ENR-06, IDE-03 ; questions Q-07 ; lots TAM-01, TAM-09, RUST-09.
- **B.** Lecture de travail : le préambule fait foi (refus strict) ; l'acceptation des transitions n'est modélisée qu'après l'import, via la mise à jour de confiance. Conséquences : obligations ENR-06, IDE-03 ; questions Q-07 ; lots TAM-01, TAM-09, RUST-09.
- **C.** Explorer les deux comportements comme deux profils d'une constante de configuration et rapporter l'obligation ENR-06 sous chacun. Conséquences : obligations ENR-06, IDE-03 ; questions Q-07 ; lots TAM-01, TAM-09.

### CT-23 · Document `.orion` : signature vérifiée avant affichage, ou brouillon affiché non vérifié

**Type** : condition · **Statut** : apparente · **Thème** : admission et révocation · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 29 ; AUD-03 K-14 (déjà signalée)

**Justification du statut.** Le §15.3 exige la vérification de la signature opérateur avant d'afficher le profil ; le §15.2 et le préambule disent qu'un document sans demande correspondante s'affiche en brouillon non vérifié.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-15.3-15 | `NEGOCIATION-DE-CLE-V5.md` : 2587-2587 | « 2. vérifie la signature opérateur avant d'afficher le profil ; » |
| contrat v5 | C-15.2-85 | `NEGOCIATION-DE-CLE-V5.md` : 2526-2528 | « correspondance, le brouillon s'affiche et nomme les clés attendues, mais reste » |
| contrat v5 | C-P-93 | `NEGOCIATION-DE-CLE-V5.md` : 147-148 | « > - un document qu'aucune demande en attente n'attend s'affiche en brouillon » |

**Préséance.** Spécifique avant général : le cas sans demande en attente est traité à part.

**Lecture qui dissout la tension.** Sans demande locale en attente, aucune ancre n'a été épinglée pour ce document (le §15.3 point 1 la retrouve « lors de l'invitation ») : la vérification de signature est impossible et le document n'est jamais présenté comme un profil (« brouillon non connectable », jamais importé comme confiance, §19). Le §15.3 point 2 vise le profil connectable ; le cas du brouillon est une exception expressément énoncée.

**Options d'arbitrage (non arbitrées).**

- **A.** Séparer deux affichages : le profil connectable (après vérification) et le brouillon non connectable (sans vérification) ; le modèle n'accorde de confiance qu'au premier. Conséquences : obligations ENR-06, IDE-04 ; questions aucune ; lots TAM-01, RUST-09.
- **B.** Exiger la vérification avant tout affichage et traiter le brouillon du préambule comme un défaut d'implémentation. Conséquences : obligations ENR-06 ; questions aucune ; lots TAM-01, RUST-09.

### CT-24 · Gestes `list` et `revoke` : sous credential matériel (préambule) ou sans credential (§22)

**Type** : valeur divergente · **Statut** : apparente · **Thème** : admission et révocation · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 52 (déjà signalée)

**Justification du statut.** Le préambule du 23 octobre place les cinq gestes sous un credential opérateur matériel ; le §22 dit que `list` et `revoke` n'en demandent pas, car ils ne font que restreindre.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-74 | `NEGOCIATION-DE-CLE-V5.md` : 124-125 | « > gestes de l'ancien `astra-signer enroll` (`invite`, `accept`, `sign-document`, `list`, » |
| contrat v5 | C-22-19 | `NEGOCIATION-DE-CLE-V5.md` : 3140-3140 | « `list` et `revoke` sans credential, car ils ne font que restreindre » |
| contrat v5 | C-P-71 | `NEGOCIATION-DE-CLE-V5.md` : 117-118 | « > mentions de `astra-signer enroll` et de `helios enroll document` ci-dessous » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le préambule du 2026-10-27 dit lui-même que les mentions de `astra-signer enroll` décrivent l'ancienne CLI, retirée ; l'amendement du 23 octobre décrit cet ancien état, le §22 la table cible. Les deux énoncés ne portent pas sur le même outil.

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture par états datés : le préambule du 23 octobre décrit l'ancienne CLI, retirée ; le §22 décrit la cible F14 ; seul le §22 est modélisé. Conséquences : obligations ENR-02, ENR-05, OBS-05 ; questions aucune ; lots TAM-01, RUST-09.
- **B.** Ne rien modéliser des credentials (hors périmètre de ces obligations) et noter l'écart comme sans effet. Conséquences : obligations ENR-02 ; questions aucune ; lots TAM-01.

### CT-25 · « Le JSON ne sert jamais de message signé » face à la signature du document `.orion` sur sa forme JCS

**Type** : contradiction logique · **Statut** : apparente · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 30 (déjà signalée)

**Justification du statut.** Le §8 pose que les signatures ML-DSA utilisent une sérialisation binaire dédiée et que le JSON ne sert jamais de message signé ; le §15.3 signe le document `.orion` sur la forme JCS (RFC 8785) de l'objet JSON, précédée d'un domaine et d'une longueur binaires. La table des `ctx` du §8 inclut ce document.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-08-09 | `NEGOCIATION-DE-CLE-V5.md` : 1208-1209 | « Les signatures ML-DSA utilisent une sérialisation binaire dédiée. Le JSON ne » |
| contrat v5 | C-15.3-08 | `NEGOCIATION-DE-CLE-V5.md` : 2567-2569 | « sur la forme JCS de RFC 8785 de l'objet **sans** le champ `operator_signature` : » |
| catalogue | ENR-06 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 242-242 | « L'import vérifie la signature JCS sous l'ancre épinglée » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le message effectivement signé est l'assemblage binaire `domaine || len(jcs_document):u32 || jcs_document` (l. 2571-2575), donc une sérialisation binaire dédiée dont un champ est la forme canonique JCS du document ; le JSON n'est pas signé « tel quel ».

**Options d'arbitrage (non arbitrées).**

- **A.** Lecture : le message signé est binaire (domaine, `len:u32`, octets JCS) ; les octets JCS sont un champ, non un message JSON : aucune exception à porter. Conséquences : obligations FIL-02, ENR-06 ; questions aucune ; lots TAM-01, RUST-01.
- **B.** Traiter la signature JCS comme exception explicite à la règle du §8 et vérifier séparément l'unicité de l'interprétation JSON (FIL-02). Conséquences : obligations FIL-02, ENR-06 ; questions aucune ; lots TAM-01, RUST-01, RUST-09.

### CT-26 · Ancres de confiance : « la gateway n'en épingle qu'une » face à deux ancres en chevauchement

**Type** : population · **Statut** : incertaine · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 26 ; AUD-07 (G-A15, N-A) pour la règle de rotation ; mise en regard du contrat et de ROTATION-CERTIFICATS.md (déjà signalée)

**Justification du statut.** Le §18 écrit que la gateway n'épingle qu'une CA opérateur, mais prescrit à l'étape 7 de « retirer l'acceptation de l'ancienne CA », ce qui suppose deux CA acceptées entre les étapes 5 et 7. La spécification de rotation admet, pendant le chevauchement d'une rotation de `CA-PQ`, `current_ca` et `next_ca` comme seules ancres admises, et jusqu'à deux ancres `CA-TLS` clientes. Le nombre de CA acceptées par la gateway n'est pas le même d'un texte à l'autre, et la phase visée n'est pas nommée (migration v4 vers v5, ou rotation ordinaire).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-18-25 | `NEGOCIATION-DE-CLE-V5.md` : 2761-2762 | « 7. Vérifier qu'aucune admission ne porte plus d'empreinte au format hérité, » |
| contrat v5 | C-18-37 | `NEGOCIATION-DE-CLE-V5.md` : 2775-2776 | « La CA opérateur n'est jamais remplacée à la légère : la gateway n'en épingle » |
| ROTATION | R-CA-OVERLAP | `ROTATION-CERTIFICATS.md` : 2725-2726 | « Pendant le chevauchement, `current_ca` et `next_ca` sont les deux seules ancres » |
| ROTATION | R-DEC-CATLS | `ROTATION-CERTIFICATS.md` : 70-70 | « \| rotation de `CA-TLS` cliente \| deux ancres au plus, transition autorisée par `CA-PQ` avant toute nouvelle leaf mTLS \| » |

**Préséance.** Aucune règle écrite entre le contrat et ROTATION-CERTIFICATS.md pour le nombre d'ancres ; la rotation est référencée par le contrat (§3.4) comme règle du cycle de vie.

**Ce qui permettrait de trancher.** Une phrase du contrat ou de ROTATION-CERTIFICATS.md nommant, pour la gateway, le nombre de CA acceptées aux étapes 5 à 7 du §18 ; ou la lecture du chargement de la configuration du listener (AUD-08).

**Options d'arbitrage (non arbitrées).**

- **A.** Distinguer migration et rotation : la migration v4 vers v5 ne garde qu'une CA épinglée côté gateway (la « ancienne CA » de l'étape 7 est celle de la v4, retirée avec les profils v4) ; la rotation ordinaire admet deux ancres. Conséquences : obligations IDE-03, IDE-04, ENR-01 ; questions Q-07 ; lots TAM-02, TAM-09.
- **B.** Modéliser au plus deux ancres pour toute CA pendant tout chevauchement (règle de rotation) et lire « n'en épingle qu'une » comme valable hors chevauchement. Conséquences : obligations IDE-03, IDE-04, ENR-01 ; questions Q-07 ; lots TAM-02, TAM-09, TLA-08.

### CT-27 · Redémarrage de `heliosd` après une bascule : Astra le planifie ou l'ordonne, ou rien ne le déclenche

**Type** : contradiction logique · **Statut** : incertaine · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-07 §7 E-17 (AUD-07 qualifie la tension de « contradiction » ; elle est rangée incertaine ici parce que la phrase « rien ne redémarre le démon » est une limite d'état d'implémentation, marque L, et « par décision » un arbitrage du §12.5) ; AUD-05 REN-18 (déjà signalée)

**Justification du statut.** La spécification de rotation écrit qu'Astra planifie ce redémarrage et qu'elle peut l'ordonner et l'observer ; elle écrit aussi que rien ne redémarre le démon à la place de l'opérateur et que le redémarrage reste un geste opérateur par décision. Le contrat dit que la rotation exige `systemctl restart heliosd` sans nommer l'acteur et renvoie à ROTATION pour l'ordre. Les textes qualifiés d'« état de l'implémentation » (marque I d'AUD-07) et de décision (§12.5) s'opposent au texte normatif du §6.3 et au §15, sans règle de préséance.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ROTATION | R-SM-ASTRA-PLANS | `ROTATION-CERTIFICATS.md` : 1543-1543 | « une fois ; Astra planifie ce redémarrage sans en changer l'ordre de sûreté. » |
| ROTATION | R-LIM-ORDER | `ROTATION-CERTIFICATS.md` : 4347-4348 | « l'identité servie est toujours chargée une fois au démarrage. Astra peut » |
| ROTATION | R-IMPL-NODAEMON | `ROTATION-CERTIFICATS.md` : 3765-3765 | « faire là. **Limite connue** : rien ne redémarre le démon à la place de » |
| ROTATION | R-OPERATOR-GESTE | `ROTATION-CERTIFICATS.md` : 3948-3948 | « - **Le redémarrage après une bascule** reste un geste opérateur, par décision » |
| contrat v5 | C-15.4-15 | `NEGOCIATION-DE-CLE-V5.md` : 2616-2617 | « L'identité est chargée une fois au démarrage. Une rotation exige » |

**Préséance.** Aucune règle écrite. La marque d'AUD-07 distingue normatif (N), état d'implémentation (I) et limite (L) : le §12.3 de ROTATION est un état daté du 30 août 2026, le §12.5 un arbitrage du 8 octobre.

**Ce qui permettrait de trancher.** L'arbitrage de la marque (état d'implémentation contre norme) pour ROTATION §12.3/§12.5, ou une phrase de ROTATION tranchant « planifie » et « ordonne » ; l'opérateur humain peut aussi le dire au jalon AUD-GATE.

**Options d'arbitrage (non arbitrées).**

- **A.** Le redémarrage est un événement exogène choisi par l'opérateur (non déterministe) ; Astra n'agit qu'en le notifiant ; les modèles de rotation laissent l'instant de redémarrage libre ; le redémarrage reste un événement exogène de TLA-07. Conséquences : obligations IDE-03, ETAT-07 ; questions Q-07 ; lots TAM-09, SPEC-INTERFACES.
- **B.** Astra déclenche le redémarrage dans le cycle normal ; les modèles de rotation fixent l'instant d'activation et le redémarrage comme une action d'Astra : il vide alors tous les slots négociés (ETAT-08) à un instant que la rotation choisit, ce qui lie le calendrier de rotation à VIE-07 (renégociation après redémarrage). Conséquences : obligations IDE-03, ETAT-07, ETAT-08, VIE-07 ; questions Q-07, Q-02 ; lots TAM-09, TLA-07, TLA-08, SPEC-INTERFACES.

### CT-28 · Révocation : « retirer un accès se fait par `helios peer remove` » face aux objets de révocation signés d'Astra

**Type** : conflit entre sources · **Statut** : apparente · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-03 L-07 et §3 (risque moyen de sur-revendication de C-17.3-07) ; AUD-07 E-06 ; mise en regard du contrat, de l'ADR et de ROTATION-CERTIFICATS.md (déjà signalée)

**Justification du statut.** Le contrat (§17.3) dit que le protocole ne révoque pas par CRL ni OCSP et que retirer un accès se fait par `helios peer remove` ; la spécification de rotation définit une révocation urgente par objet signé distribué (compteur, tombstones), et l'ADR note que la révocation de certificat n'est pas instantanée sans canal de fraîcheur.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-17.3-07 | `NEGOCIATION-DE-CLE-V5.md` : 2721-2721 | « - Il ne révoque pas par CRL ni OCSP ; retirer un accès se fait par » |
| ROTATION | R-REV-CLIENT2 | `ROTATION-CERTIFICATS.md` : 2971-2973 | « Pour un client, `peer remove` reste la révocation immédiate de référence. Le » |
| ROTATION | n/a | `ROTATION-CERTIFICATS.md` : 473-473 | « la gateway, par `POST /api/peers/revoke`, après avoir vérifié que le nom » |
| ADR-005 | A-AM1-70 | `ADR-005-NEGOCIATION-DE-CLE.md` : 1012-1012 | « - **La révocation de certificat n'est pas instantanée sans canal de fraîcheur » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La spécification de rotation dit elle-même que `peer remove` est la révocation immédiate de référence pour un client et que l'objet signé sert « surtout à distribuer et auditer » et ne doit jamais retarder le retrait de l'admission (l. 2971-2973). Le contrat écarte les listes de révocation, pas les objets signés d'identité ; les deux textes n'affirment pas le même objet. Le point de comparaison pertinent est le canal : ROTATION §0.11 (l. 473) retire l'admission par `POST /api/peers/revoke` depuis Orion, le contrat nomme `helios peer remove` (l. 2721-2722 ; préambule l. 161 : « API ou fichier »), et la table du §12.2 (l. 1826) ne nomme que la commande ; les deux désignent le même retrait d'admission, ce que ROTATION écrit pour l'API (« reste la révocation immédiate »).

**Options d'arbitrage (non arbitrées).**

- **A.** Deux niveaux : `peer remove` retire l'admission (révocation de référence, immédiate) ; l'objet signé d'Astra retire des empreintes et sert à distribuer et auditer. Conséquences : obligations ETAT-07, IDE-03, VIE-04 ; questions Q-07 ; lots TAM-09, TLA-08.
- **B.** Modéliser un seul événement de révocation (`peer remove`) et traiter l'objet d'Astra comme un canal d'information sans effet sur l'admission, à rapprocher par AUD-07. Conséquences : obligations ETAT-07, IDE-03 ; questions Q-07 ; lots TAM-09, SPEC-INTERFACES.

### CT-29 · État d'avancement du cycle des certificats : « partiellement implémenté », « implémenté », « ne doit pas être présenté comme implémenté »

**Type** : conflit entre sources · **Statut** : apparente · **Thème** : admission et révocation · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 50, 60 ; AUD-02 V-03 (déjà signalée)

**Justification du statut.** Le contrat se déclare « partiellement implémenté » (l. 3) et affirme que le cycle complet des certificats est implémenté (l. 222) ; la spécification de rotation se déclare « cycle de vie implémenté » ; l'amendement du 6 août de l'ADR interdit de présenter ces éléments comme déjà implémentés.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-P-01 | `NEGOCIATION-DE-CLE-V5.md` : 3-3 | « **Statut** : **partiellement implémenté**. Le protocole servi par le code est » |
| contrat v5 | C-P-151 | `NEGOCIATION-DE-CLE-V5.md` : 222-222 | « > Le **cycle complet des certificats est implémenté** : leaf PQ gateway » |
| ADR-005 | A-AM1-49 | `ADR-005-NEGOCIATION-DE-CLE.md` : 947-948 | « seul cycle cible. Aucun de ces éléments ne doit être présenté comme déjà » |
| ROTATION | n/a | `ROTATION-CERTIFICATS.md` : 3-3 | « **Statut** : **cycle de vie implémenté** (revu le 2026-08-09, amendé les » |

**Préséance.** L'ADR (l. 751-752) borne sa phrase : « Non implémenté au jour de cet amendement » ; la règle de récence de l'ADR (l. 12-13) ne s'applique qu'entre amendements.

**Lecture qui dissout la tension.** Les trois énoncés portent sur des objets ou des dates différents : le statut global du contrat (tout le protocole), le cycle de vie des certificats (ROTATION, daté), et l'état au 6 août de l'ADR (« Non implémenté au jour de cet amendement »). Aucun n'est une règle de comportement ; la contradiction n'a pas d'effet sur un modèle.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire les statuts comme des états datés sans effet normatif (AUD-02 V-03 : état, non décision de comportement) ; aucune propriété ne dépend d'eux. Conséquences : obligations VIE-08 ; questions Q-07 ; lots AUD-GATE.
- **B.** Retenir « partiellement implémenté » comme statut du contrat entier et ne pas s'appuyer sur « cycle complet implémenté » pour réduire les conclusions de rotation (AUD-07). Conséquences : obligations IDE-03, ETAT-07 ; questions Q-07 ; lots TAM-09, AUD-GATE.

### CT-30 · PSK statique : « n'expire pas » face au retrait ferme à 24 h et 100 Gio non limité au mode

**Type** : population · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 20 (déjà signalée)

**Justification du statut.** Le §12.2 dit que le PSK statique n'expire pas ; le tableau du §4.5 et la phrase du §12.3 sur le vidage du slot à 24 heures ne nomment pas le mode.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.2-03 | `NEGOCIATION-DE-CLE-V5.md` : 1813-1813 | « reste une donnée de configuration des deux pairs : il n'expire pas, n'est pas » |
| contrat v5 | C-04.5-19 | `NEGOCIATION-DE-CLE-V5.md` : 755-755 | « \| retrait ferme par échéance \| à 24 heures ou 100 Gio, sans grâce supplémentaire \| » |
| contrat v5 | C-12.3-97 | `NEGOCIATION-DE-CLE-V5.md` : 2035-2035 | « À 24 heures depuis la pose, ou à 100 Gio, la gateway vide le slot. Le tunnel meurt au » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §12.3 ouvre sur « durée de vie maximale d'un PSK `ml_kem` » et retire « le slot committé » (l. 1893-1895) ; `psk_lifetime_secs` vaut 0 en `static_psk` (§7.2) et le §12.2 dit que le commit statique revient à `configured_static` sans propriétaire. Les énoncés sans mode sont lus dans le périmètre `ml_kem` de leur section.

**Options d'arbitrage (non arbitrées).**

- **A.** L'échéance de 24 h et le plafond de 100 Gio ne s'appliquent qu'au slot `committed` ; l'état `configured_static` n'expire pas (psk_lifetime_secs = 0). Conséquences : obligations VIE-03, CLE-03, FIL-03 ; questions aucune ; lots TIM-03, TLA-09.
- **B.** Modéliser séparément la table du §4.5 (valeur par défaut des deux modes) et la règle du §12.2 (exception `static_psk`). Conséquences : obligations VIE-03, CLE-03 ; questions aucune ; lots TIM-03.

### CT-31 · « N'obtiendrait jamais deux fois le même PSK » face au PSK statique installé à l'identique

**Type** : population · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README §4 pt 13 (déjà signalée)

**Justification du statut.** Le §7.1 conclut qu'un client qui répète son nonce n'obtient jamais deux fois le même PSK ; le §9.1 dit que, en `static_psk`, le slot reçoit toujours la valeur configurée.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-07.1-20 | `NEGOCIATION-DE-CLE-V5.md` : 991-991 | « nonce, par bogue ou par malveillance, n'obtiendrait donc jamais deux fois le » |
| contrat v5 | C-09.1-13 | `NEGOCIATION-DE-CLE-V5.md` : 1415-1415 | « Le slot reçoit la valeur configurée telle quelle. Le mode `static_psk` garde » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le raisonnement du §7.1 porte sur « la fraîcheur de la dérivation » et le sel HKDF (l. 987-990), donc sur `ml_kem` ; le §10 dit que `static_psk` ne passe jamais par la dérivation. L'énoncé ne revendique pas de fraîcheur pour le PSK statique.

**Options d'arbitrage (non arbitrées).**

- **A.** La propriété de fraîcheur du §7.1 est énoncée pour la dérivation (`ml_kem`) ; en `static_psk`, aucune fraîcheur du PSK n'est revendiquée. Conséquences : obligations FRA-01, CLE-01, CLE-03 ; questions Q-03 ; lots TAM-05, TAM-08.
- **B.** Restreindre explicitement dans les propriétés FRA le quantificateur au mode `ml_kem`. Conséquences : obligations FRA-01, CLE-02 ; questions Q-03 ; lots TAM-05, TAM-06.

### CT-32 · Déclencheur de renégociation à 150 s : sans condition (§12.3) ou exigeant un reçu `ml_kem` (§12.5)

**Type** : condition · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 5 (déjà signalée)

**Justification du statut.** Le §12.3 énonce le déclencheur de renégociation sur vieillissement du handshake sans condition de mode ; le §12.5 exige un reçu de commit `ml_kem` et exclut `static_psk` et `classic`.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.3-33 | `NEGOCIATION-DE-CLE-V5.md` : 1916-1918 | « Orion renégocie enfin sur **vieillissement du handshake** : si le backend ne » |
| contrat v5 | C-12.5-27 | `NEGOCIATION-DE-CLE-V5.md` : 2166-2166 | « Le déclencheur exige un **reçu de commit `ml_kem`**. Un slot `static_psk` est » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §12.3 se termine sur « il est détaillé en §12.5 » (l. 1919-1920) : le §12.5 précise la condition que le §12.3 omet. Un énoncé général suivi d'un renvoi à sa version détaillée n'est pas un conflit.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire le §12.3 comme renvoyant au §12.5 pour le détail (« il est détaillé en §12.5 ») ; condition = reçu `ml_kem`. Conséquences : obligations VIE-07, VIE-02 ; questions aucune ; lots TLA-12, TIM-08.
- **B.** Modéliser deux variantes du déclencheur (avec ou sans condition) et rapporter la différence sur `static_psk`. Conséquences : obligations VIE-07, CLE-03 ; questions Q-03 ; lots TLA-12, TIM-08.

### CT-33 · Chemin de la renégociation à 150 s : tunnel (classement §7.6) ou port public

**Type** : condition · **Statut** : incertaine · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : haute · **Origine** : nouvelle (mise en regard de §7.6, §12.3 et §12.5 ; voisinage de AUD-01 README-11-15 §4 pt 5 et 23) (nouvelle)

**Justification du statut.** Après un redémarrage de la gateway, tous les slots négociés sont vidés (§12.5) et Orion renégocie à 150 s d'âge de handshake. Le §7.6 n'accepte une connexion de tunnel que si le slot du pair est committé en `ml_kem` : une renégociation via le tunnel est refusée par construction après un redémarrage. Le §7.6 interdit aussi tout repli sur le port public pendant un renouvellement, ce port étant « réservé à l'établissement initial et à la reconnexion ». Le §12.3 place les reprises « dans le tunnel » et ne dit pas par quel chemin part le déclencheur à 150 s ; le §12.5 ne le dit pas non plus. Si c'est le tunnel, la réparation décrite par le §12.5 est inopérante ; si c'est le port public, il faut que la renégociation à 150 s soit une « reconnexion » et non un « renouvellement ».

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-07.6-09 | `NEGOCIATION-DE-CLE-V5.md` : 1170-1171 | « jamais de clé de recherche), si son slot est **committé en `ml_kem`**, et si » |
| contrat v5 | C-07.6-14 | `NEGOCIATION-DE-CLE-V5.md` : 1177-1178 | « - **Aucun repli vers le port public.** Un renouvellement qui échoue est retenté » |
| contrat v5 | C-12.5-03 | `NEGOCIATION-DE-CLE-V5.md` : 2124-2124 | « **tous les slots négociés sont donc vidés au démarrage**. Le mécanisme » |
| contrat v5 | C-12.5-13 | `NEGOCIATION-DE-CLE-V5.md` : 2146-2147 | « [§12.3](#123-politique-de-renouvellement) : si Orion ne voit plus de handshake » |
| catalogue | VIE-01 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 294-294 | « Aucun renouvellement ne se replie sur le port public. » |

**Préséance.** Aucune règle écrite.

**Ce qui permettrait de trancher.** Une phrase du contrat nommant le chemin du déclencheur à 150 s (socket liée à la VIP ou socket hors tunnel), ou la lecture du code d'Orion (`orion-core::backend`, AUD-08) à cet endroit ; la décision du coordinateur sur la qualification « reconnexion » ou « renouvellement ».

**Options d'arbitrage (non arbitrées).**

- **A.** La renégociation à 150 s est une reconnexion par le port public (la socket de la première négociation, hors tunnel) : elle n'est pas un renouvellement au sens du §7.6 ; le modèle porte deux chemins. Conséquences : obligations VIE-01, VIE-07, ETAT-08 ; questions Q-02 ; lots TLA-09, TLA-12, TLA-07.
- **B.** La renégociation à 150 s passe par le tunnel quand la session WireGuard fonctionne encore sur ses clés de transport, et le classement du §7.6 la refuse après redémarrage : la réparation du §12.5 est alors non satisfaisable, à rapporter comme divergence. Conséquences : obligations VIE-01, VIE-07, ETAT-08 ; questions Q-02, Q-01 ; lots TLA-09, TLA-12, TLA-07, EXP-09.

### CT-34 · « Aucun repli vers le port public » face à « le chemin existant (… négociation publique) reprend »

**Type** : condition · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : moyenne · **Origine** : nouvelle (nouvelle)

**Justification du statut.** L'ADR, le §7.6 et le catalogue (VIE-01) interdisent tout repli sur le port public pendant un renouvellement ; le §12.3 dit qu'au-delà des reprises la gateway retire le slot et que le chemin existant, négociation publique, reprend.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-AM3-05 | `ADR-005-NEGOCIATION-DE-CLE.md` : 1102-1103 | « chemin ne peut donc ni amorcer un premier PSK ni abaisser le mode. Il n'existe » |
| contrat v5 | C-07.6-14 | `NEGOCIATION-DE-CLE-V5.md` : 1177-1179 | « dans le tunnel ; il n'emprunte jamais le port public, qui reste réservé à » |
| contrat v5 | C-12.3-42 | `NEGOCIATION-DE-CLE-V5.md` : 1931-1932 | « handshake, puis négociation publique) reprend. Orion propose aussi une action » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §7.6 réserve le port public « à l'établissement initial et à la reconnexion » (l. 1178-1179) ; la phrase du §12.3 décrit la reconnexion qui suit le retrait du slot par la gateway, pas un renouvellement qui se replierait.

**Options d'arbitrage (non arbitrées).**

- **A.** Séparer renouvellement (tunnel, sans repli) et reconnexion (public) : après le retrait du slot, ce n'est plus un renouvellement. Conséquences : obligations VIE-01, VIE-07 ; questions aucune ; lots TLA-09, TLA-12.
- **B.** Exclure du modèle de renouvellement toute action publique et traiter l'issue publique comme un nouvel état initial. Conséquences : obligations VIE-01 ; questions aucune ; lots TLA-09.

### CT-35 · « La seule différence de procédure entre une première connexion et un renouvellement » face au §7.6

**Type** : contradiction logique · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 23 (déjà signalée)

**Justification du statut.** Le §12.3 dit que le handshake forcé est la seule différence de procédure entre une première connexion et un renouvellement ; le §7.6 en liste d'autres (socket liée à la VIP, validation de l'hôte, classement par la gateway, plancher).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.3-67 | `NEGOCIATION-DE-CLE-V5.md` : 1975-1976 | « différence de procédure entre une première connexion et un renouvellement. » |
| contrat v5 | C-07.6-05 | `NEGOCIATION-DE-CLE-V5.md` : 1162-1163 | « - **Socket.** La socket QUIC est liée à la VIP du client. La socket de la » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La phrase du §12.3 est prononcée à propos de l'étape 8 (la preuve par handshake) et de la transaction rejouée « inchangée » (§7.6 l. 1152-1155 : « Seul le chemin réseau diffère ») ; les deux sections s'accordent sur ce point.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire « procédure » comme la procédure de la transaction sur le plan de données (pose, preuve, rollback) ; les différences de chemin réseau du §7.6 sont d'une autre nature. Conséquences : obligations VIE-01, VIE-02 ; questions aucune ; lots TLA-09.
- **B.** Modéliser séparément les différences de §7.6 comme conditions d'entrée du renouvellement. Conséquences : obligations VIE-01, VIE-02 ; questions aucune ; lots TLA-09, TAM-10.

### CT-36 · Code public d'une version, d'un encodage ou d'une forme invalide : `protocol` ou `rejected`

**Type** : valeur divergente · **Statut** : réelle · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : haute · **Origine** : AUD-01 README §4 pt 3, 4, 5 ; README-11-15 §4 pt 17 ; README-16-22 §4 pt 36 (déjà signalée)

**Justification du statut.** Le §5.3 réserve `protocol` à « trame, encodage ou version invalides », « avant toute authentification ». Le rang 1 de l'Étape 4 vérifie version, représentations canoniques et formes, avant la vérification de la signature (rang 9), et « tout échec » de l'Étape 4 produit un unique `rejected`. Le §4.2 dit qu'une entrée cryptographique non canonique est un refus `rejected`. Le §20.1 exige « exactement `rejected` » pour chaque cause de refus. La contradiction est restreinte à la version et aux formes d'un message applicatif de la requête ; le §5.2 (l. 842-843) montre que `protocol` s'applique après mTLS (type de message historique), ce qui écarte la lecture « avant mTLS » pour ces cas. RN-07 (AUD-05) dit que la portée de « avant toute authentification » commande la lecture de cette entrée : l'argument en deux branches ci-dessous montre que la tension survit à chacune des deux lectures, donc la dépendance n'est pas décisive. Un message dont la version est invalide, reçu après mTLS et avant l'authentification applicative, est à la fois `protocol` (§5.3) et `rejected` (Étape 4, §20.1). L'expression « avant toute authentification » n'écarte pas le conflit : si elle vise l'authentification applicative, le rang 1 en relève ; si elle vise mTLS, la version (portée par des messages postérieurs à mTLS) ne peut jamais produire `protocol`.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-05.3-03 | `NEGOCIATION-DE-CLE-V5.md` : 856-856 | « \| `protocol` \| trame, encodage ou version invalides \| avant toute authentification \| » |
| contrat v5 | C-05.2-07 | `NEGOCIATION-DE-CLE-V5.md` : 842-843 | « le §7.5. Le type QUIC historique `release` est une erreur `protocol`. » |
| contrat v5 | C-13-34 | `NEGOCIATION-DE-CLE-V5.md` : 2251-2252 | « 1. version, représentations canoniques, formes, matériaux de mode, exclusivité » |
| contrat v5 | C-13-51 | `NEGOCIATION-DE-CLE-V5.md` : 2271-2271 | « Tout échec produit un unique `rejected`, puis ferme la connexion et détruit le » |
| contrat v5 | C-04.2-16 | `NEGOCIATION-DE-CLE-V5.md` : 627-627 | « entrée de la bonne longueur mais non canonique est un refus `rejected`, jamais » |
| contrat v5 | C-20.1-39 | `NEGOCIATION-DE-CLE-V5.md` : 2892-2893 | « - uniformité des codes d'erreur : chaque cause de refus produit exactement » |

**Préséance.** Aucune règle écrite.

**Options d'arbitrage (non arbitrées).**

- **A.** `protocol` ne s'applique qu'avant l'achèvement de mTLS et aux trames (longueur, flux, type historique) ; toute invalidité du contenu d'un message applicatif, version comprise, est `rejected`. Conséquences : obligations OBS-01, FIL-01 ; questions Q-04 ; lots TAM-11, RUST-10, PROP-OBS.
- **B.** `protocol` s'applique à toute invalidité de forme (trame, encodage, version) avant la vérification de signature, y compris le rang 1 ; `rejected` commence à la vérification applicative. Conséquences : obligations OBS-01, FIL-01 ; questions Q-04 ; lots TAM-11, RUST-10, EXP-10.
- **C.** Rapporter les observables « code public » comme ensemble `{protocol, rejected}` pour les cas de rang 1 et ne pas conclure sur l'équivalence de ces cas (OBS-01 conditionnelle). Conséquences : obligations OBS-01 ; questions Q-04 ; lots TAM-11, EXP-10.

### CT-37 · Statuts HTTP du `release` : « ne révèlent jamais l'état du slot » face à `204` et `500`

**Type** : contradiction logique · **Statut** : incertaine · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README §4 pt 7 ; AUD-03 K-11 ; README-16-22 §4 pt 7 (déjà signalée)

**Justification du statut.** Le contrat dit que les statuts HTTP ne révèlent jamais l'état du slot, et que `204` est uniforme pour un retrait effectif ou un no-op. Le statut `500` est défini comme l'échec d'écriture du plan de données ou de transition interne : une écriture n'est tentée que si le slot est le propriétaire `committed` nommé. Un `500` distingue donc ce cas d'un no-op pour l'appelant authentifié, ce que contredit « jamais ». Si « transition interne échouée » couvre aussi des échecs indépendants de l'état (acquisition du sérialiseur), la déduction ne tient pas ; le texte ne dit pas quels échecs atteignent `500`.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-07.5-33 | `NEGOCIATION-DE-CLE-V5.md` : 1132-1132 | « Les statuts HTTP sont bornés et ne révèlent jamais l'état du slot : » |
| contrat v5 | C-07.5-34 | `NEGOCIATION-DE-CLE-V5.md` : 1136-1136 | « \| `204` \| commande authentifiée, qu'elle ait retiré le propriétaire courant ou produit un no-op \| » |
| contrat v5 | C-07.5-40 | `NEGOCIATION-DE-CLE-V5.md` : 1142-1142 | « \| `500` \| écriture du plan de données ou transition interne échouée \| » |
| catalogue | OBS-02 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 309-309 | « notamment la réponse uniforme entre retrait réussi et commande authentifiée sans effet » |

**Préséance.** Aucune règle écrite.

**Ce qui permettrait de trancher.** Une liste des échecs qui produisent `500` (au contrat ou dans le Rust, AUD-08), et une définition de ce qu'est « l'état du slot » pour un appelant déjà authentifié comme propriétaire.

**Options d'arbitrage (non arbitrées).**

- **A.** L'observable `release` de l'appelant authentifié est l'ensemble {204, 400, 401, 403, 413, 415, 500} ; `500` est modélisé comme échec spontané du backend indépendant de l'état : l'uniformité 204 tient pour les cas atteignables sans panne ; OBS-02 reste candidate à « établie sous hypothèses » (panne exclue). Conséquences : obligations OBS-02, VIE-04 ; questions Q-04 ; lots TLA-10, RUST-10.
- **B.** `500` n'est atteignable que sur le chemin « retrait effectif » : OBS-02 est rapportée comme contredite dans le modèle sur cette observable, avec sa portée ; l'équivalence de traces du modèle d'observation (TAM-11) et la mesure de temps de rejet (EXP-10) doivent porter cette observable. Conséquences : obligations OBS-02, OBS-01, VIE-04 ; questions Q-04 ; lots TAM-11, TLA-10, EXP-10.

### CT-38 · « Trois codes seulement » face aux statuts HTTP du `release`

**Type** : population · **Statut** : apparente · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README §4 pt 7 ; README-16-22 §4 pt 65 (déjà signalée)

**Justification du statut.** Le §0 annonce trois codes d'erreur publics seulement ; le §7.5 définit sept statuts HTTP pour le `release`.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-00-14 | `NEGOCIATION-DE-CLE-V5.md` : 266-266 | « Trois codes seulement ; les motifs restent au journal protégé » |
| contrat v5 | C-07.5-33 | `NEGOCIATION-DE-CLE-V5.md` : 1132-1132 | « Les statuts HTTP sont bornés et ne révèlent jamais l'état du slot : » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La ligne 11 du §0 vise les « codes d'erreur publics » du port de négociation (renvoi au §5.3) ; le `release` n'est plus un message de ce port (§5.2 : l'enveloppe ne contient pas de `release`), il est servi par l'API interne dans le tunnel.

**Options d'arbitrage (non arbitrées).**

- **A.** Les trois codes valent pour l'enveloppe QUIC de négociation ; les statuts HTTP sont un second ensemble d'observables (API interne dans le tunnel). Conséquences : obligations OBS-01, OBS-02 ; questions Q-04 ; lots TAM-11, RUST-10.
- **B.** Compter les deux ensembles comme un seul vocabulaire public pour l'équivalence de traces (conservateur). Conséquences : obligations OBS-01, OBS-02 ; questions Q-04 ; lots TAM-11, EXP-10.

### CT-39 · « Le timeout QUIC n'existe plus » face à l'idle timeout de 50 s et aux délais de phase

**Type** : contradiction logique · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 10 (déjà signalée)

**Justification du statut.** Le §12.2 dit que le timeout QUIC n'existe plus et ne doit être remplacé par aucun équivalent ; le tableau 4.5 fixe un idle timeout de 50 s et des délais de phase, et le §11.3 fait du délai de confirmation une cause de rollback.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.2-39 | `NEGOCIATION-DE-CLE-V5.md` : 1855-1855 | « lui, n'est plus jamais interprété : le timeout QUIC n'existe plus et » |
| contrat v5 | C-04.5-14 | `NEGOCIATION-DE-CLE-V5.md` : 750-750 | « \| idle timeout QUIC \| 50 secondes \| » |
| contrat v5 | C-11.3-05 | `NEGOCIATION-DE-CLE-V5.md` : 1641-1641 | « - le délai de confirmation expire ; » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §12.2 oppose « le silence du plan de données » (interprété) au « silence d'une connexion de contrôle » dans la gestion du cycle de vie du PSK après le commit, et cite pour la disparition la keep-alive de 10 s et le délai de 35 s de la v4 (l. 1752-1757) ; les délais de phase de la transaction ne sont pas une lecture de liveness.

**Options d'arbitrage (non arbitrées).**

- **A.** Le « timeout QUIC » supprimé est le lien de vivacité de la v4 (keep-alive de 10 s, délai de 35 s) après le commit ; les délais de phase et l'idle de 50 s sont des bornes de ressources pendant la transaction. Conséquences : obligations VIE-05, VIE-06, OBS-03 ; questions Q-06 ; lots TIM-01, TIM-02, TLA-11.
- **B.** Aucune clause du modèle d'état ne lit le silence de la connexion QUIC après le commit ; seules les bornes de phase sont modélisées. Conséquences : obligations VIE-05, VIE-06 ; questions Q-06 ; lots TLA-10, TIM-05.

### CT-40 · Nombre de décisions de l'ADR renversées : « trois » (contrat) ou quatre (ADR)

**Type** : valeur divergente · **Statut** : incertaine · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-02 V-10 (déjà signalée)

**Justification du statut.** Le contrat dit que trois changements renversent une décision de l'ADR-005 et en cite trois (fermeture de QUIC, niveau de signature, cache anti-rejeu). L'ADR dit que quatre décisions initiales renversent ou restreignent des choix acceptés, dont l'enrôlement (« Ce modèle est abandonné »), que la ligne 14 du tableau du contrat traite sans le compter. Sans effet sur un modèle. Reclassée après revue : l'ADR compte les décisions qui « renversent ou restreignent » et le contrat celles qui « renversent » ; ADR l. 868 dit pourtant que le modèle d'enrôlement est « abandonné », donc renversé, ce qui laisse le comptage du contrat court d'une unité sous cette lecture.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-00-28 | `NEGOCIATION-DE-CLE-V5.md` : 277-278 | « Trois de ces changements renversent une décision de l'ADR-005 : la fermeture de » |
| ADR-005 | A-AM1-02 | `ADR-005-NEGOCIATION-DE-CLE.md` : 756-757 | « Quatre décisions initiales, puis les corrections de la revue amont avant » |
| ADR-005 | A-AM1-22 | `ADR-005-NEGOCIATION-DE-CLE.md` : 868-868 | « **Ce modèle est abandonné.** Les trois clés privées du client — WireGuard, TLS » |

**Préséance.** ADR l. 9-13 : le plus récent fait foi pour les décisions de l'ADR ; le comptage du contrat n'est pas une décision.

**Ce qui permettrait de trancher.** Savoir si le « trois » du contrat compte les renversements de l'ADR ou les lignes de son propre tableau qui se disent renversantes ; sans effet sur une obligation.

**Options d'arbitrage (non arbitrées).**

- **A.** Retenir le comptage de l'ADR (quatre) ; le « trois » du contrat omet l'enrôlement ; aucune propriété ne dépend du nombre. Conséquences : obligations aucune ; questions aucune ; lots AUD-GATE.
- **B.** Ne retenir aucun comptage : le modèle cite chaque décision par son sujet. Les deux options sont sans effet sur les obligations, les questions et les lots de modélisation ; elles ne diffèrent que par ce que le dossier final affirme. Conséquences : obligations aucune ; questions aucune ; lots AUD-GATE.

### CT-41 · « Chacune dit ... ce qui la débloquerait » face aux limites connues qui ne le disent pas

**Type** : contradiction logique · **Statut** : réelle · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 47 et §6 (déjà signalée)

**Justification du statut.** Le §21 annonce que chaque limite dit ce qui est hors périmètre, pourquoi et ce qui la débloquerait. L'index AUD-01 relève 6 limites sur 13 qui nomment ce qui les lèverait ; les limites du redémarrage de `heliosd`, du `release` et de la divergence de verdict n'en donnent pas (le contrat dit que le choix est volontaire ou que le problème est sans solution par échange de messages). Aucun effet sur un modèle ; contradiction d'un énoncé du contrat sur sa propre section.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-21-02 | `NEGOCIATION-DE-CLE-V5.md` : 3023-3023 | « où elle apparaît. Chacune dit ce qui est hors périmètre, **pourquoi**, et ce qui » |
| contrat v5 | C-21-36 | `NEGOCIATION-DE-CLE-V5.md` : 3074-3074 | « gateway.** Les PSK négociés ne sont pas persistés, et ce choix est volontaire. » |
| contrat v5 | C-21-24 | `NEGOCIATION-DE-CLE-V5.md` : 3056-3056 | « messages, et la v5 choisit délibérément quel côté porte l'ambiguïté. » |
| contrat v5 | C-21-19 | `NEGOCIATION-DE-CLE-V5.md` : 3048-3048 | « la récupération par vieillissement. La réponse HTTP peut disparaître quand la » |

**Préséance.** Aucune règle écrite.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire la phrase d'ouverture comme un propos d'intention sans valeur normative ; les limites sont reprises une par une sans supposer une levée. Conséquences : obligations aucune ; questions Q-09 ; lots AUD-GATE.
- **B.** Compléter, hors périmètre de ce lot, le registre des limites par la cause de levée connue (information pour AUD-09). Conséquences : obligations aucune ; questions aucune ; lots AUD-09.

### CT-42 · « Le seul retrait de PSK que le client ne demande pas » face au tableau des causes de retrait

**Type** : contradiction logique · **Statut** : réelle · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 19 (déjà signalée)

**Justification du statut.** Le §12.3 dit que l'échéance est le seul retrait de PSK que le client ne demande pas. Le tableau du §12.2 liste aussi la révocation, le vieillissement du handshake et le redémarrage de `heliosd`, qu'aucune demande du client ne déclenche. Seuls le `release` et le remplacement viennent du client.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.3-100 | `NEGOCIATION-DE-CLE-V5.md` : 2037-2038 | « handshake. Le journal nomme l'échéance ; c'est le seul retrait de PSK que le » |
| contrat v5 | C-12.2-14 | `NEGOCIATION-DE-CLE-V5.md` : 1826-1827 | « \| révocation d'admission (`helios peer remove`) \| pair retiré \| — \| » |
| contrat v5 | C-12.2-17 | `NEGOCIATION-DE-CLE-V5.md` : 1829-1829 | « \| redémarrage de `heliosd` ([§12.5](#125-redémarrage-de-la-gateway)) \| tous les slots vidés \| PSK conservé jusqu'à renégociation \| » |

**Préséance.** Aucune règle écrite.

**Options d'arbitrage (non arbitrées).**

- **A.** Ignorer l'énoncé de §12.3 (commentaire) : la liste du §12.2 fait foi pour l'ensemble des causes de retrait. Conséquences : obligations VIE-05, VIE-03 ; questions aucune ; lots TLA-10.
- **B.** Lire « que le client ne demande pas » comme « qu'Orion apprend seulement par le vieillissement du handshake » ; à distinguer des causes (révocation, redémarrage) dont l'effet côté Orion est « — » ou « PSK conservé ». Conséquences : obligations VIE-05, VIE-03 ; questions aucune ; lots TLA-10, TIM-05.

### CT-43 · Causes de retrait du PSK « et seulement ceux-là » face au récit de §1, au rollback et à l'effacement local d'Orion

**Type** : population · **Statut** : apparente · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-11-15 §4 pt 19 ; AUD-07 E-05 (déjà signalée)

**Justification du statut.** Le §12.2 déclare six causes de retrait du PSK `ml_kem`, « et seulement ceux-là » ; le §1 en énumère cinq (sans redémarrage), le rollback d'un candidat retire un PSK posé et Orion zéroïse sa copie à la déconnexion dans tous les cas (§7.5), ce que le tableau ne liste pas.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-12.2-11 | `NEGOCIATION-DE-CLE-V5.md` : 1819-1820 | « Le PSK `ml_kem` est conservé des deux côtés après le commit. Il est retiré dans » |
| contrat v5 | C-01-28 | `NEGOCIATION-DE-CLE-V5.md` : 401-401 | « tunnel**, un remplacement, une révocation, une échéance, ou le constat que le » |
| contrat v5 | C-07.5-31 | `NEGOCIATION-DE-CLE-V5.md` : 1128-1129 | « zéroïse sa copie et démonte l'adaptateur dans tous les cas. La gateway » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La phrase d'ouverture du §12.2 est « Le PSK `ml_kem` est conservé des deux côtés après le commit. Il est retiré dans les cas suivants » : la liste vise les retraits d'un PSK committé. Le §1 est un résumé, le rollback ne retire qu'un candidat avant commit (§11.3), et l'effacement mémoire local d'Orion est régi par le §16 (« à la déconnexion, au remplacement, à la désinstallation »).

**Options d'arbitrage (non arbitrées).**

- **A.** La liste fermée du §12.2 porte sur le PSK committé côté gateway (après le commit) ; le rollback d'un candidat et l'effacement local d'Orion sont d'autres événements. Conséquences : obligations VIE-05, ETAT-05, CLE-05 ; questions aucune ; lots TLA-10, TLA-05.
- **B.** Étendre la liste dans le modèle pour inclure l'effacement local d'Orion et le rollback comme causes distinctes, sans contredire la liste du §12.2. Conséquences : obligations VIE-05, CLE-05 ; questions aucune ; lots TLA-10, TLA-05, RUST-06.

### CT-44 · Engagement du PSK statique : « retrouvé par comparaison d'empreinte » (ADR) ou engagement HMAC lié à la transaction (contrat)

**Type** : conflit entre sources · **Statut** : incertaine · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : moyenne · **Origine** : AUD-02 V-01 (déjà signalée)

**Justification du statut.** Le corps v4 de l'ADR identifie le PSK statique par comparaison d'empreinte ; le contrat v5 remplace l'empreinte par un engagement HMAC lié à la transaction. L'amendement de l'ADR (6 août) confirme « les deux modes v5 choisis par le client » tels que décrits dans le corps, ce qui peut se lire comme confirmant le sujet « modes » seulement (règle R4 : pas de promotion d'un détail) ou le mécanisme. AUD-02 a laissé la question ouverte, avec ses deux lectures. Ce statut diffère de celui de CT-45 pour une raison de texte : la phrase de l'ADR l. 953-954 (« les deux modes v5 choisis par le client et jamais substitués ») reprend l'intitulé du §1 du corps (l. 131, « Trois modes, choisis par le client, jamais substitués »), sous lequel se trouve la cellule `static_psk` (l. 136), donc le mécanisme « empreinte » est dans la section nommée ; la formule d'info de CT-45 est dans la section 3 (l. 200-222), avant la sous-section « Choix des paramètres » (l. 224) que l. 955-956 vise par « leur justification de paramètres ».

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-V4-27b | `ADR-005-NEGOCIATION-DE-CLE.md` : 136-136 | « \| `static_psk` \| PSK déjà configuré, retrouvé par comparaison d'empreinte \| » |
| ADR-005 | A-AM1-50 | `ADR-005-NEGOCIATION-DE-CLE.md` : 953-954 | « Restent en vigueur, tels que décrits dans le corps de l'ADR : le second port » |
| contrat v5 | C-09.1-08 | `NEGOCIATION-DE-CLE-V5.md` : 1393-1393 | « La v5 remplace l'empreinte par un engagement lié à la transaction : » |

**Préséance.** Règles R1 à R4 d'AUD-02 : en cas de doute (R3, R4), la disposition du corps v4 est `unclear` et la valeur filaire vient du contrat ; AUD-02 n'a pas tranché V-01.

**Ce qui permettrait de trancher.** Le coordinateur au jalon AUD-GATE sur la portée de l'ADR l. 953-954 (sujet ou mécanisme) ; AUD-02 ne le fait pas.

**Options d'arbitrage (non arbitrées).**

- **A.** R3/R4 : l'ADR ne confirme pas le mécanisme « empreinte » ; l'engagement HMAC du contrat s'applique seul. Conséquences : obligations CLE-03, CLE-04 ; questions Q-03 ; lots TAM-08, CMP-02.
- **B.** L'ADR en vigueur confirme l'empreinte : le contrat diverge et CLE-03 est instruite sur la lecture contraire comme divergence entre sources. Conséquences : obligations CLE-03 ; questions Q-03, Q-04 ; lots TAM-08, TAM-11.

### CT-45 · `info` du HKDF : clés WireGuard préfixées par leur longueur (ADR v4) ou concaténées sans préfixe (contrat)

**Type** : valeur divergente · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : moyenne · **Origine** : AUD-02 V-11 (point C-1 de la revue : à ranger comme écart v4 contre contrat) (déjà signalée)

**Justification du statut.** Le corps v4 de l'ADR préfixe les deux clés WireGuard de leur longueur dans `info` ; le contrat les concatène sans préfixe (32 octets chacune) et préfixe les champs de longueur variable. La sortie HKDF diffère octet pour octet. Ce statut diffère de celui de CT-44 pour une raison de texte : la formule d'`info` est dans la section 3 de l'ADR (l. 200-222), alors que l'amendement (l. 955-956) ne nomme que « ML-KEM-1024 et HKDF-SHA-512 avec leur justification de paramètres », c'est-à-dire la sous-section « Choix des paramètres » (l. 224 et suivantes), qui ne contient pas la formule ; contrairement à CT-44, aucun intitulé nommé par l. 953-954 ne couvre la formule.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-V4-48b | `ADR-005-NEGOCIATION-DE-CLE.md` : 219-220 | « WireGuard sont préfixées de leur longueur : aucun décalage de frontière entre » |
| contrat v5 | C-10.2-01 | `NEGOCIATION-DE-CLE-V5.md` : 1475-1476 | « \|\| K_O:32 » |
| contrat v5 | C-10.2-03 | `NEGOCIATION-DE-CLE-V5.md` : 1481-1481 | « Les champs de longueur variable sont préfixés par leur longueur. Cela fixe les » |

**Préséance.** AUD-02 R3 : une disposition du corps v4 non confirmée est `unclear`, aucune exigence n'en est tirée, et la valeur filaire vient du contrat (règle de lecture finale de la revue AUD-02).

**Lecture qui dissout la tension.** La disposition du corps v4 n'est pas en vigueur (statut `unclear`, `basis_scope: none` pour le préfixe) : l'amendement du 6 août ne la nomme pas et dit seulement « forme binaire de 32 octets » (l. 913-915), ce qui n'impose pas de préfixe. Il n'y a donc pas de conflit entre deux énoncés en vigueur ; la valeur filaire est celle du contrat (règle R3).

**Options d'arbitrage (non arbitrées).**

- **A.** Appliquer R3 : `info` du contrat (K_O:32 || K_H:32), sans préfixe. Conséquences : obligations CLE-01, FIL-02 ; questions aucune ; lots TAM-03, RUST-01.
- **B.** Garder la forme v4 comme variante et la comparer au Rust (AUD-08) avant de s'engager. Conséquences : obligations CLE-01, FIL-02 ; questions aucune ; lots RUST-01, CMP-02.

### CT-46 · DNS du client : « hors tunnel, levé par F7 » (ADR) face à « il ne tunnelle pas le DNS » (contrat)

**Type** : conflit entre sources · **Statut** : apparente · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : faible · **Origine** : AUD-02 V-02 (déjà signalée)

**Justification du statut.** L'ADR dit que la limite du DNS client a été levée le 21 novembre 2026 ; le contrat liste, parmi ce que le protocole ne prétend pas, le tunnelage du DNS client.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-V4-126 | `ADR-005-NEGOCIATION-DE-CLE.md` : 624-625 | « - **Le DNS du client**, hors tunnel à la rédaction de cet ADR. Levé par F7 le » |
| contrat v5 | C-17.3-10 | `NEGOCIATION-DE-CLE-V5.md` : 2724-2724 | « - Il ne tunnelle pas le DNS du client. » |

**Préséance.** AUD-02 : l'entrée A-V4-126 est `unclear` (corps v4) ; la levée est portée par ADR-001, non lu.

**Lecture qui dissout la tension.** L'énoncé du contrat porte sur ce que le protocole de négociation ne revendique pas ; la levée de l'ADR concerne le produit (ADR-001, amendement « DNS des postes »). Les deux n'ont pas le même objet.

**Options d'arbitrage (non arbitrées).**

- **A.** Le contrat décrit le protocole de négociation ; le DNS est une fonction du tunnel (ADR-001) : aucune propriété DNS n'est modélisée. Option sans effet sur les obligations, les questions et les lots. Conséquences : obligations aucune ; questions aucune ; lots AUD-GATE.
- **B.** Hors périmètre : le DNS n'est reliée à aucune obligation (AUD-03 17.3-10 : aucune obligation) ; seule la mention du dossier final change, sans effet sur les obligations ni les lots. Conséquences : obligations aucune ; questions aucune ; lots AUD-09.

### CT-47 · Détection d'un client disparu : « récupération à 300 s » (tableau 17.1) face à « rien du tout » sans keep-alive (§17.3, §21)

**Type** : condition · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 15, 49 (déjà signalée)

**Justification du statut.** La ligne du tableau 17.1 revendique sans condition la récupération à 300 s ; le §17.3 dit qu'il n'y a rien du tout si le pair n'a pas de keep-alive persistant ; le §21 dit qu'un client qui désactiverait le sien conserve la détection.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-17.1-22 | `NEGOCIATION-DE-CLE-V5.md` : 2678-2678 | « \| **slot conservé pour un pair disparu** \| **récupération à 300 s d'âge de handshake** \| » |
| contrat v5 | C-17.3-03 | `NEGOCIATION-DE-CLE-V5.md` : 2714-2714 | « minutes d'âge de handshake, et rien du tout si le pair n'a pas de keep-alive » |
| contrat v5 | C-21-12 | `NEGOCIATION-DE-CLE-V5.md` : 3040-3040 | « hors de portée : un client qui désactiverait le sien conserve la détection, » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le « keep-alive persistant » du §17.3 est celui de l'entrée du pair côté gateway, que le §12.1 dit être posé par la gateway elle-même (« la gateway pose donc elle-même le keep-alive ») ; le §21 précise que la détection vient des handshakes que la gateway observe grâce à ses propres keep-alives. Les trois énoncés se concilient si « le sien » désigne celui du client. Les non-revendications (§17.3, §21) qualifient le tableau 17.1.

**Options d'arbitrage (non arbitrées).**

- **A.** Le keep-alive visé est celui que la gateway pose sur le pair (garanti par l'admission) ; la récupération à 300 s est sous cette condition, que le modèle porte comme hypothèse. Conséquences : obligations VIE-06, VIE-05 ; questions Q-06 ; lots TLA-10, TIM-05.
- **B.** Modéliser les deux keep-alive (gateway et client) séparément et rapporter la récupération sous chaque combinaison. Conséquences : obligations VIE-06 ; questions Q-06 ; lots TLA-10, TIM-05, EXP-09.

### CT-48 · Keep-alive de 25 s « des deux côtés, posé par la gateway » face au keep-alive du profil Orion

**Type** : population · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-11-15 §4 pt 22 (déjà signalée)

**Justification du statut.** Le §4.5 écrit que le keep-alive persistant de 25 s des deux côtés est posé par la gateway ; le §12.1 écrit que la gateway ne peut pas inspecter la configuration d'un client et ne contrôle que la sienne, le côté Orion étant celui de son profil.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-04.5-22 | `NEGOCIATION-DE-CLE-V5.md` : 758-758 | « \| keep-alive persistant WireGuard, des deux côtés \| 25 secondes, posé par la gateway \| » |
| contrat v5 | C-12.1-17 | `NEGOCIATION-DE-CLE-V5.md` : 1784-1784 | « \| profil Orion → gateway, 25 s \| traversée de NAT, inchangé depuis la v4 \| » |
| contrat v5 | C-12.1-18 | `NEGOCIATION-DE-CLE-V5.md` : 1787-1788 | « espérée : la gateway ne peut pas inspecter la configuration d'un client, mais » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §12.1 précise la pose : la gateway garantit son côté (« garantit les handshakes que la gateway observe ») et le côté Orion reste celui de son profil, « inchangé depuis la v4 ». « Posé par la gateway » du tableau 4.5 s'applique à la gateway ; la valeur de 25 s est commune aux deux.

**Options d'arbitrage (non arbitrées).**

- **A.** Deux paramètres : intervalle de la gateway (posé par elle) et intervalle du profil Orion (valeur du profil, 25 s par défaut), le tableau 4.5 étant un résumé. Conséquences : obligations VIE-06, VIE-02 ; questions Q-06 ; lots TLA-10, TIM-05.
- **B.** Un seul paramètre global de 25 s dans le modèle (simplification) en notant la divergence de pose. Conséquences : obligations VIE-06 ; questions Q-06 ; lots TIM-05.

### CT-49 · « Tout le protocole passe en catégorie 5 » face au maintien de ML-DSA-65 pour les artefacts éditeur

**Type** : population · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 63 (déjà signalée)

**Justification du statut.** La ligne 19 du §0 annonce que tout le protocole passe en catégorie 5 ; le §4.4 conserve ML-DSA-65 (catégorie 3) pour les signatures d'artefacts éditeur.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-00-26 | `NEGOCIATION-DE-CLE-V5.md` : 274-274 | « **ML-DSA-87** : tout le protocole passe en catégorie 5 » |
| contrat v5 | C-04.4-04 | `NEGOCIATION-DE-CLE-V5.md` : 720-721 | « Ce changement ne concerne **que** la PKI de négociation de clé. Les signatures » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le §4.4 délimite lui-même le périmètre (« que la PKI de négociation de clé ») et la ligne 19 du §0 renvoie au §4.4 comme traitement ; AGENTS.md dit que les domaines ML-DSA-65 et ML-DSA-87 sont séparés.

**Options d'arbitrage (non arbitrées).**

- **A.** « Protocole » = protocole de négociation ; ML-DSA-65 relève d'un autre domaine (ADR-002) et reste hors des propriétés AUT/IDE. Conséquences : obligations AUT-01, IDE-04 ; questions aucune ; lots TAM-00, RUST-01.
- **B.** Distinguer explicitement deux domaines de signature dans le modèle cryptographique (TAM-00). Conséquences : obligations AUT-01, IDE-04, FIL-02 ; questions aucune ; lots TAM-00, RUST-01.

### CT-50 · « Aucun calendrier de sécurité dépendant de l'horloge » face aux contrôles d'horloge du corps

**Type** : contradiction logique · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 29 (déjà signalée)

**Justification du statut.** Le §19 dit que la v5 n'embarque aucun calendrier de sécurité dépendant de l'horloge ; le corps contient une dérive de ±30 s, une fenêtre d'invitation de 24 h et une validité de certificat.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-19-01 | `NEGOCIATION-DE-CLE-V5.md` : 2781-2781 | « La v5 n'embarque aucun calendrier de sécurité dépendant de l'horloge. Sa bascule » |
| contrat v5 | C-04.5-01 | `NEGOCIATION-DE-CLE-V5.md` : 737-737 | « \| dérive maximale de l'horloge \| ±30 secondes \| » |
| contrat v5 | C-15.2-23 | `NEGOCIATION-DE-CLE-V5.md` : 2441-2441 | « \| `not_before_unix`, `not_after_unix` \| fenêtre positive de 24 heures au plus \| » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le contexte immédiat (§19) est la fin des chemins hérités, « déjà coupante » : maintenir temporairement des chemins hérités derrière une date « n'apporterait aucune continuité » ; « calendrier de sécurité » désigne une date de coupure du chemin hérité ; le reste du paragraphe ne parle que de chemins hérités et non des gardes de fraîcheur. Ambiguïté de vocabulaire renvoyée à AUD-05.

**Options d'arbitrage (non arbitrées).**

- **A.** « Calendrier » = échéancier de migration (date de coupure des chemins hérités) ; les contrôles d'horloge sont des gardes d'exécution. Conséquences : obligations FRA-04, IDE-04 ; questions Q-06 ; lots TIM-01, TIM-09.
- **B.** Prendre la phrase à la lettre pour la migration seulement et ne rien en déduire des gardes d'horloge. Conséquences : obligations FRA-04 ; questions Q-06 ; lots TIM-01.

### CT-51 · Rollback sur ACK non livré : sémantique du corps v4 de l'ADR et point de non-retour du contrat

**Type** : conflit entre sources · **Statut** : apparente · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : moyenne · **Origine** : AUD-02 V-07 et V-09 (déjà signalée)

**Justification du statut.** Le corps v4 de l'ADR restaure le slot précédent si la réponse ou l'ACK ne peut pas être livré ; le contrat dit qu'il n'existe aucun rollback après l'émission du commit signé et qualifie ce modèle de v4.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-V4-68 | `ADR-005-NEGOCIATION-DE-CLE.md` : 365-365 | « confirmation est invalide, ou si la réponse ou l'ACK ne peut pas être livré, » |
| contrat v5 | C-11-02 | `NEGOCIATION-DE-CLE-V5.md` : 1516-1516 | « **Le commit signé est le point de non-retour.** Il n'existe aucun rollback » |
| contrat v5 | C-11-01 | `NEGOCIATION-DE-CLE-V5.md` : 1511-1512 | « La v4 tenait deux sémantiques à la fois : elle produisait un commit signé, puis » |

**Préséance.** AUD-02 R3 : disposition du corps v4 non reprise (`unclear`), le contrat est la seule source de valeur filaire ; AUD-02 §4.3 (V-07) : non divergence ADR en vigueur contre contrat.

**Lecture qui dissout la tension.** L'ADR dit que le corps est historique (« décrit le protocole v4 ») et l'amendement du 6 août abandonne explicitement le modèle : l'ancienne sémantique n'est pas en vigueur ; le contrat nomme lui-même ce modèle « v4 » (l. 1511-1514). Règle R3 d'AUD-02.

**Options d'arbitrage (non arbitrées).**

- **A.** Appliquer R3 : seul le point de non-retour du contrat est modélisé ; l'ACK de la v4 est écarté. Conséquences : obligations ETAT-06, ETAT-05 ; questions aucune ; lots TLA-04, TLA-05.
- **B.** Garder la sémantique v4 comme variante rejetée par un résultat négatif de modèle (mutation de référence « autoriser un rollback après signature »). Conséquences : obligations ETAT-06 ; questions aucune ; lots TLA-04, TLA-05.

### CT-52 · Horodatage « avant toute cryptographie » face aux contrôles d'entrée FIPS du rang 1

**Type** : ordre · **Statut** : incertaine · **Thème** : ordre des opérations (pose, commit, rollback) · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 22 ; AUD-03 K-18 (FRA-04) (déjà signalée)

**Justification du statut.** Le §17.2 et l'ADR disent que l'horodatage écarte une requête retardée avant toute vérification cryptographique ; l'Étape 4 place les contrôles d'entrée FIPS 203 et FIPS 204 au rang 1, avant la fraîcheur de l'horodatage (rang 2).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-13-34 | `NEGOCIATION-DE-CLE-V5.md` : 2251-2252 | « 1. version, représentations canoniques, formes, matériaux de mode, exclusivité » |
| contrat v5 | C-13-35 | `NEGOCIATION-DE-CLE-V5.md` : 2253-2254 | « 2. fraîcheur de l'horodatage avec `abs_diff` ou calcul vérifié, avant toute » |
| contrat v5 | C-17.2-06 | `NEGOCIATION-DE-CLE-V5.md` : 2701-2701 | « - écarter une requête retardée avant toute vérification cryptographique, par » |
| ADR-005 | A-AM1-16 | `ADR-005-NEGOCIATION-DE-CLE.md` : 830-830 | « secondaire : il écarte les requêtes retardées avant toute cryptographie et » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** Le rang 1 vérifie des formes et des représentations canoniques (la validation d'entrée de FIPS 203/204 est un contrôle de forme sur des octets reçus, avant tout calcul de vérification) ; le « avant toute cryptographie » du rang 2 vise les opérations de vérification (signature, certificat, HKDF). Le §4.2 dit que « la longueur n'est jamais le seul contrôle d'une entrée cryptographique », donc ces contrôles appartiennent aux entrées et non aux opérations.

**Ce qui permettrait de trancher.** Le contrat ou le coordinateur disant si les contrôles d'entrée FIPS 203/204 sont des « vérifications cryptographiques » au sens du §17.2 et de l'ADR (la lecture « contrôle de forme » proposée ici est elle-même la question) ; renvoi AUD-05 pour le vocabulaire.

**Options d'arbitrage (non arbitrées).**

- **A.** Les contrôles d'entrée FIPS sont des contrôles de forme, non des opérations cryptographiques : l'horodatage précède toute vérification de signature, de certificat ou de MAC. Conséquences : obligations FRA-04, FIL-01 ; questions Q-06 ; lots TIM-01, TIM-09, RUST-02.
- **B.** Compter les contrôles FIPS comme cryptographiques : l'ordre du rang 1 puis rang 2 contredit l'ADR et le §17.2, et FRA-04 est rapportée avec cette réserve. Conséquences : obligations FRA-04, FIL-01 ; questions Q-06 ; lots TIM-01, RUST-02.

### CT-53 · Essai V1 : « seul essai bloquant » précédant l'écriture (ADR 6 août) ou levé (ADR 9 octobre, contrat) ; « tous obligatoires »

**Type** : conflit entre sources · **Statut** : apparente · **Thème** : délais et seuils · **Poids pour la modélisation** : faible · **Origine** : AUD-01 README-16-22 §4 pt 34 ; AUD-02 V-04 (déjà signalée)

**Justification du statut.** L'amendement du 6 août de l'ADR dit que V1 est le seul essai bloquant et qu'il précède l'écriture du chemin de renouvellement ; l'amendement du 9 octobre et le §20.0 disent que le verrou est levé. Le §20 dit que la v5 ne peut pas être déclarée implémentée sans les essais et que tous restent obligatoires.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| ADR-005 | A-AM1-61a | `ADR-005-NEGOCIATION-DE-CLE.md` : 980-981 | « **à établir** : c'est le seul essai bloquant de la v5 (§20.0), il précède » |
| ADR-005 | A-AM3-07 | `ADR-005-NEGOCIATION-DE-CLE.md` : 1108-1108 | « atomique. La mesure de la micro-coupure (V1) reste à faire sur cible ; le repli » |
| contrat v5 | C-20.0-05 | `NEGOCIATION-DE-CLE-V5.md` : 2828-2829 | « **Essai bloquant levé par décision du 2026-10-09 ; la mesure V1 se fait sur le » |
| contrat v5 | C-20.0-11 | `NEGOCIATION-DE-CLE-V5.md` : 2836-2837 | « Aucun autre essai n'est bloquant en ce sens. Tous restent obligatoires avant de » |
| contrat v5 | C-20-02 | `NEGOCIATION-DE-CLE-V5.md` : 2816-2816 | « ne peut pas être déclarée implémentée sans les essais suivants. » |

**Préséance.** ADR l. 12-13 : le plus récent fait foi entre amendements (règle R1 d'AUD-02) ; l'amendement du 9 octobre l'emporte et le contrat l'aligne (l. 2828).

**Lecture qui dissout la tension.** Règle de récence R1 de l'ADR (amendement du 9 octobre postérieur à celui du 6 août) ; « Tous restent obligatoires avant de déclarer la v5 implémentée » (§20.0 l. 2836-2837) porte sur la déclaration d'implémentation, non sur l'ordre d'écriture du code que le verrou levé conditionnait.

**Options d'arbitrage (non arbitrées).**

- **A.** Appliquer R1 : V1 n'est plus un préalable ; il reste un essai obligatoire avant de déclarer la v5 implémentée, non validé tant qu'il n'a pas de verdict PASS (§20.0, l. 2832-2834). Conséquences : obligations VIE-09, VIE-03 ; questions Q-06, Q-09 ; lots EXP-03, EXP-12, TLA-09.
- **B.** Conserver la lecture bloquante de l'amendement du 6 août comme variante du statut du renouvellement (aucune propriété de sûreté n'en dépend). Conséquences : obligations VIE-09 ; questions Q-09 ; lots EXP-03.

### CT-54 · « Challenge, gateway et identités dans toutes les signatures » face au `release`, à la confirmation et au commit

**Type** : population · **Statut** : apparente · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README-16-22 §4 pt 62 ; README §4 pt 18 ; AUD-03 K-09 (AUT-02) (déjà signalée)

**Justification du statut.** La ligne 9 du §0 annonce que challenge, gateway et identités entrent dans toutes les signatures ; le `release` ne porte ni challenge ni horodatage et la confirmation et le commit ne signent que la version, le challenge et l'identifiant de transaction.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-00-12 | `NEGOCIATION-DE-CLE-V5.md` : 264-264 | « Challenge, gateway et identités dans toutes les signatures et dans le HKDF » |
| contrat v5 | C-07.5-20 | `NEGOCIATION-DE-CLE-V5.md` : 1114-1114 | « Il n'y a ni `server_challenge`, ni horodatage. WireGuard rejette les paquets » |
| contrat v5 | C-08.4-03 | `NEGOCIATION-DE-CLE-V5.md` : 1332-1333 | « Le commit est signé sur la même forme, avec le domaine » |

**Préséance.** Sans objet.

**Lecture qui dissout la tension.** La ligne 9 du §0 décrit le traitement des « liaisons cryptographiques incomplètes » de la v4 (colonne « Traitement v5 ») et renvoie aux §8 et §10 pour la forme exacte ; le `release` signe les deux clés WireGuard et l'empreinte du certificat (§8.4), la confirmation et le commit sont liés à la transaction par `transaction_id` et `server_challenge`, eux-mêmes liés dans la requête et la réponse à la gateway et aux identités. La liaison est transitive, non universelle champ à champ.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire la ligne du §0 comme un résumé : la liaison de la confirmation et du commit à la gateway et aux identités passe par le `transaction_id` et le challenge signés dans la requête et la réponse ; le `release` lie les deux clés WireGuard. Conséquences : obligations AUT-01, AUT-02, FRA-03 ; questions aucune ; lots TAM-04, RUST-01.
- **B.** Modéliser exactement les champs de chaque message signé (§8) et ne rien déduire de la ligne du §0. Conséquences : obligations AUT-01, AUT-02, FRA-03, FIL-02 ; questions aucune ; lots TAM-04, RUST-01.

### CT-55 · Ordre de la révocation d'un pair : état `revoked` puis retrait (§11.1) ou retrait du plan de données puis découverte par le slot (préambule)

**Type** : ordre · **Statut** : incertaine · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : AUD-06 §8 (renvoi vers AUD-04) ; AUD-08 D-17 (ordre non démontrable, cité par AUD-06) (déjà signalée)

**Justification du statut.** La priorité 1 du §11.1 écrit que `peer remove` incrémente la génération, passe en `revoked`, détruit candidat et précédent, puis retire le pair. L'amendement du 2026-10-19 écrit que le retrait arrive comme un nouveau `network.toml` : l'orchestrateur retire d'abord le pair du plan de données et refuse toute pose de PSK, puis le slot l'apprend sous son verrou à la prochaine section qui agit sur lui ou au balayage de 10 s. Les deux ordres entre retrait du plan de données et passage en `revoked` diffèrent. Elles peuvent se concilier si la priorité 1 décrit la séquence interne du slot une fois qu'il a connaissance du retrait, et si « retire le pair » désigne la suppression de l'entrée du pair après coup ; le texte ne le dit pas, et ETAT-07 demande de vérifier le retrait effectif du plan de données.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-11.1-34 | `NEGOCIATION-DE-CLE-V5.md` : 1563-1564 | « 1. `peer remove` incrémente la génération, passe en `revoked`, détruit candidat » |
| contrat v5 | C-11.1-34 | `NEGOCIATION-DE-CLE-V5.md` : 1564-1564 | « et précédent, puis retire le pair. Aucun rollback antérieur ne peut le » |
| contrat v5 | C-P-100 | `NEGOCIATION-DE-CLE-V5.md` : 162-162 | « > nouveau `network.toml` : l'orchestrateur retire le pair du plan de données et » |
| contrat v5 | C-P-101 | `NEGOCIATION-DE-CLE-V5.md` : 163-163 | « > refuse dès lors toute pose de PSK pour lui. Le slot l'apprend sous le verrou » |
| catalogue | ETAT-07 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 286-286 | « Vérifier le retrait effectif du plan de données lorsque la révocation aboutit. » |

**Préséance.** Aucune règle écrite entre le préambule et le corps du contrat.

**Ce qui permettrait de trancher.** Une phrase du contrat disant quel composant exécute la priorité 1 et à quel moment le plan de données est vidé, ou la lecture de l'orchestrateur et du sérialiseur (AUD-08, D-17).

**Options d'arbitrage (non arbitrées).**

- **A.** Deux niveaux : le retrait du plan de données par l'orchestrateur précède, le passage en `revoked` du slot suit à la prochaine transition ; la séquence de la priorité 1 est interne au slot. Le modèle porte un intervalle où le pair est retiré du plan de données et le slot pas encore `revoked`. Conséquences : obligations ETAT-07, ETAT-01, VIE-04 ; questions Q-07, Q-08 ; lots TLA-08, TLA-01, RUST-03.
- **B.** Un seul événement atomique de révocation pour le slot et le plan de données dans l'ordre de la priorité 1 (état puis retrait) : l'intervalle du préambule est un état d'implémentation (AUD-08 D-17). Conséquences : obligations ETAT-07, ETAT-01 ; questions Q-07 ; lots TLA-08, RUST-03, TAM-09.
- **C.** Ordre non contraint dans le modèle : seule la propriété finale (aucun retour du pair, aucun PSK orphelin) est vérifiée, avec l'ordre laissé en exploration. Conséquences : obligations ETAT-07 ; questions Q-07 ; lots TLA-08.

### CT-56 · Code public d'un refus après installation du slot : `rejected` (§20.1), `internal` (§5.3) ou aucun code nommé

**Type** : valeur divergente · **Statut** : incertaine · **Thème** : comportement sur erreur et codes de rejet · **Poids pour la modélisation** : moyenne · **Origine** : AUD-01 README §4 pt 5 ; AUD-05 REN-04 ; revue B09 P1-1 (déjà signalée)

**Justification du statut.** Le §5.3 donne `rejected` pour « tout refus avant installation du slot » et `internal` pour un échec « à l'installation du slot ou après ». Le §11.3 liste des causes de refus qui surviennent après la pose du candidat (étape 6) : transaction ou challenge invalide, signature de confirmation, absence de nouveau handshake. Le §20.1 exige que « chaque cause de refus » produise exactement `rejected`. Pour un refus de la confirmation après installation, le §5.3 dit `internal` ou ne dit rien (le refus n'est pas une « erreur de pose ») et le §20.1 dit `rejected`. Les dépassements de limite du §4.5 n'ont aucun code nommé. Le conflit disparaît si « refus » du §20.1 vise les refus de la requête avant installation ; le texte ne le dit pas. Entrée ajoutée après la revue (le point B03-05 était rattaché à tort à CT-36).

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-05.3-04 | `NEGOCIATION-DE-CLE-V5.md` : 857-857 | « \| `rejected` \| demande refusée \| tout refus **avant** installation du slot \| » |
| contrat v5 | C-05.3-05 | `NEGOCIATION-DE-CLE-V5.md` : 858-858 | « \| `internal` \| échec après authentification \| à l'installation du slot ou après \| » |
| contrat v5 | C-11.3-07 | `NEGOCIATION-DE-CLE-V5.md` : 1642-1642 | « - la transaction ou le challenge est invalide ; » |
| contrat v5 | C-13-67 | `NEGOCIATION-DE-CLE-V5.md` : 2295-2296 | « Une erreur de pose refuse la négociation avec `internal` et ne produit aucune » |
| contrat v5 | C-20.1-39 | `NEGOCIATION-DE-CLE-V5.md` : 2892-2893 | « - uniformité des codes d'erreur : chaque cause de refus produit exactement » |

**Préséance.** Aucune règle écrite.

**Ce qui permettrait de trancher.** Une phrase du contrat donnant le code d'un refus de la confirmation après installation, ou la définition de « refus » en §20.1 ; la liste des codes des dépassements de limite relève d'AUD-06 (RN-19).

**Options d'arbitrage (non arbitrées).**

- **A.** `rejected` couvre tout refus d'un message authentifié, quel que soit le moment, et `internal` seulement l'erreur de pose ou d'écriture du plan de données ; la colonne « quand » du §5.3 est lue comme une indication non exclusive. Conséquences : obligations OBS-01, OBS-02, ETAT-05 ; questions Q-04 ; lots TAM-11, RUST-10, TLA-05.
- **B.** `internal` pour tout refus postérieur à l'installation, le test du §20.1 ne visant que les refus avant installation ; `internal` devient alors observable par un pair admis qui échoue sa confirmation, donc par un client à confirmation fausse (OBS-01 à reformuler pour ce cas). Conséquences : obligations OBS-01, ETAT-05, FIL-01 ; questions Q-04 ; lots TAM-11, TAM-07, EXP-10.
- **C.** Laisser la frontière ouverte : les observables de refus après installation sont l'ensemble {rejected, internal, fermeture sans code} et OBS-01 est rapportée conditionnelle à ce choix. Conséquences : obligations OBS-01, OBS-02 ; questions Q-04 ; lots TAM-11, EXP-10.

### CT-57 · Leaf gateway auto-signée : « la v5 refuse » (§3.4) face à l'auto-signature admise jusqu'à la bascule (ROTATION)

**Type** : conflit entre sources · **Statut** : apparente · **Thème** : admission et révocation · **Poids pour la modélisation** : moyenne · **Origine** : nouvelle (relevée par la revue B09, contradiction manquante M-2) (nouvelle)

**Justification du statut.** Le contrat §3.4 écrit sans condition que la v5 refuse une leaf gateway auto-signée. ROTATION §0.2 écrit que l'auto-signature actuelle n'est admise que jusqu'à la bascule de §13, et §13.1 que le lecteur historique exige encore une leaf auto-signée sans registre. Le §15.4 du contrat place le refus à la création du registre d'époque 1.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-03.4-18 | `NEGOCIATION-DE-CLE-V5.md` : 511-512 | « signée ; elle ne reçoit jamais la clé privée de CA. La v5 refuse une leaf » |
| contrat v5 | C-15.4-11 | `NEGOCIATION-DE-CLE-V5.md` : 2611-2612 | « auto-signée avant de créer le registre d'époque 1. Aucune clé privée ne revient » |
| ROTATION | n/a | `ROTATION-CERTIFICATS.md` : 54-54 | « \| certificat PQ gateway \| émis par `CA-PQ` dans l'état cible ; l'auto-signature actuelle n'est admise que jusqu'à la bascule de §13 \| » |
| ROTATION | n/a | `ROTATION-CERTIFICATS.md` : 4017-4017 | « lecteur historique exige encore une leaf auto-signée ; une leaf `CA-PQ` » |
| catalogue | ENR-08 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 244-244 | « L'initialisation du domaine vérifie la leaf sous l'ancre et refuse une leaf auto-signée. » |

**Préséance.** Aucune règle écrite entre le contrat et ROTATION ; ROTATION se déclare spécification du cycle de vie auquel le contrat renvoie (§3.4).

**Lecture qui dissout la tension.** La phrase du §3.4 décrit l'état cible de la v5 (leaf émise par `CA-PQ`) ; le contrat place lui-même le refus au moment de créer le registre d'époque 1 (§15.4) et ROTATION §0.2 qualifie l'auto-signature d'état « actuel » admis seulement jusqu'à la bascule de §13. Les deux textes concordent sur l'état cible et sur la transition.

**Options d'arbitrage (non arbitrées).**

- **A.** Lire §3.4 comme l'état cible et ROTATION §13 comme la transition : le modèle ne porte que la création d'un domaine neuf, où la leaf auto-signée est refusée (ENR-08 établie sur ce périmètre). Conséquences : obligations ENR-08, IDE-01, IDE-04 ; questions Q-07 ; lots TAM-01, TAM-02, TLA-06.
- **B.** Modéliser aussi la migration d'un parc existant où une leaf auto-signée reste admise avant la bascule ; ENR-08 est alors conditionnelle à l'état « registre créé ». Conséquences : obligations ENR-08, IDE-04 ; questions Q-07 ; lots TAM-01, TAM-02, RUST-09.

### CT-58 · « Chaque pair porte un plancher » (§14) face à « un pair WireGuard ordinaire n'a aucun plancher » (amendement du 18 octobre)

**Type** : population · **Statut** : apparente · **Thème** : modes ml_kem / static_psk · **Poids pour la modélisation** : faible · **Origine** : nouvelle (relevée par la revue B09, contradiction manquante M-3) (nouvelle)

**Justification du statut.** Le §14 et l'ADR attribuent un plancher à chaque pair (Helios) ; l'amendement du 18 octobre dit qu'un pair WireGuard ordinaire n'a aucun plancher et qu'un pair qui négocie doit en avoir un.

| Source | Clause ou réf. | Fichier : lignes (SHA fced071d) | Citation |
| --- | --- | --- | --- |
| contrat v5 | C-14-03 | `NEGOCIATION-DE-CLE-V5.md` : 2352-2352 | « Chaque pair porte `minimum_key_negotiation_mode`. La gateway refuse une requête » |
| contrat v5 | C-P-111 | `NEGOCIATION-DE-CLE-V5.md` : 182-182 | « > plancher (`minimum_key_negotiation_mode` absent de `network.toml`) et ne » |
| ADR-005 | A-V4-83 | `ADR-005-NEGOCIATION-DE-CLE.md` : 466-467 | « Helios et chaque profil Orion portent un `minimum_key_negotiation_mode`. » |
| catalogue | ETAT-09 | `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` : 288-288 | « Les deux côtés refusent la baisse réseau du mode. » |

**Préséance.** Sans objet : la lecture ci-dessous suffit ; l'ADR écrit « chaque pair Helios ».

**Lecture qui dissout la tension.** L'ADR l. 466-467 dit « chaque pair Helios » et le §14 est la section « Plancher anti-downgrade » du protocole de négociation ; l'amendement du 18 octobre précise que le pair qui négocie doit avoir un plancher (l. 183) : la population de « chaque pair » est celle des pairs qui négocient.

**Options d'arbitrage (non arbitrées).**

- **A.** « Chaque pair » = chaque pair qui négocie (pair Helios) ; un pair sans plancher n'entre dans aucun modèle de négociation (hors ETAT-09). Conséquences : obligations ETAT-09, ETAT-04 ; questions aucune ; lots TLA-06, TAM-02.
- **B.** Modéliser un pair sans plancher (absent) comme population distincte exclue de la négociation, et vérifier qu'aucune négociation ne s'y adresse. Conséquences : obligations ETAT-09, FIL-01 ; questions Q-08 ; lots TLA-06, TAM-02.

## 4. Renvois vers AUD-05 et AUD-06

Éléments rencontrés qui relèvent d'une ambiguïté (AUD-05) ou d'une exigence implicite (AUD-06), non traités ici. Chaque renvoi cite la clause d'index la plus proche ; le §5 renvoie en outre, point par point, ceux des 138 points qui n'ont pas de ligne ici.

| Id | Cible | Clause | Élément |
| --- | --- | --- | --- |
| RN-01 | AUD-05 | C-12.2-19 | Ordre démontage de l'adaptateur et zéroïsation locale non établi par un « puis » univoque (voir CT-16). |
| RN-02 | AUD-05 | C-11-03 | « Après son émission » : signature, envoi ou fin d'écriture du flux ? Une seule phrase, plusieurs lectures (README-11-15 §4 pt 37 ; AUD-05 AMB-25). |
| RN-03 | AUD-05 | C-12.2-44 | « Valide » (deux PSK valides) non défini (voir CT-17). |
| RN-04 | AUD-05 | C-11.5-11 | « Épuise le délai » et « quelques secondes » : le délai attendu n'est pas nommé (README-11-15 §4 pt 3). |
| RN-05 | AUD-05 | C-11.2-15 | « Séquence monotone » : valeur brute mémorisée contre séquence strictement supérieure ; « nouvelle valeur » = différente ou supérieure (README-11-15 §4 pt 7 ; AUD-03 K-05, L-03 ; AUD-05 AMB-01). |
| RN-06 | AUD-05 | C-12.3-33 | « Tunnel censé être monté » et « chemin sain » non définis (AUD-05 AMB-09). |
| RN-07 | AUD-05 | C-05.3-03 | Portée de « avant toute authentification » (mTLS ou authentification applicative) : voir CT-36, dont la tension survit aux deux lectures. |
| RN-08 | AUD-05 | C-03.4-20 | « Leaf gateway » (TLS, PQ ou paire) et « génération » (quatre sens) : AUD-07 E-03, E-08, E-09. |
| RN-09 | AUD-05 | C-04.5-05 | Fenêtre de 60 s glissante ou fixe ; clé de comptage IPv6 /64 (README §4 pt 11). |
| RN-10 | AUD-05 | C-07.5-15 | « VIP /32 » (§7.5) et « /32 IPv4 ou /128 IPv6 » (§7.6, C-07.6-07) : même population ou non (README §4 pt 20). |
| RN-11 | AUD-05 | C-04.5-17 | « Gio » non défini (10^9 ou 2^30 octets), qui change de plusieurs secondes la périodicité annoncée de C-12.3-73. |
| RN-12 | AUD-05 | C-19-01 | « Calendrier de sécurité » (voir CT-50). |
| RN-13 | AUD-05 | C-21-64 | « Le §12.5 » désigne ROTATION-CERTIFICATS.md et non le §12.5 de ce contrat (README-16-22 §4 pt 50). |
| RN-14 | AUD-05 | C-07.5-05 | Port `:8080` du `release` et adresse issue de `heliosd_url` ; référence de l'horloge de la dérive de ±30 s (README §4 pt 31, 32). |
| RN-15 | AUD-06 | C-09.1-03 | Comportement d'un PSK statique mal formé à la relecture à chaud : non dit (README §4 pt 15 ; AUD-06 IMP-21, retenu). |
| RN-16 | AUD-06 | C-12.5-24 | Comptage de la tentative refusée dans le repos et effet sur le budget : non dits (voir CT-01 ; AUD-06 IMP-25, retenu). |
| RN-17 | AUD-06 | C-15.4-03 | Comportement sans TPM de `init-key-negotiation` : non dit (README-11-15 §4 pt 32 ; AUD-06 IMP-27, retenu). |
| RN-18 | AUD-06 | C-12.1-19 | Keep-alive posé par la gateway : aucune obligation ne le porte (AUD-03 §6, lacune 1 ; AUD-06 IMP-06, fusionné). |
| RN-19 | AUD-06 | C-04.5-05 | Code public d'un dépassement de limite du §4.5 (budget par adresse, par identité, plafond global) : non nommé (README §4 pt 5 ; ajouté après la revue B09). |

## 5. Triage des 138 points des README d'AUD-01

Clé : `B03-nn` = `README.md` §4 (32 points) ; `B04a-nn` = `README-11-15.md` §4 (38 points) ; `B04b-nn` = `README-16-22.md` §4 (68 points). « Contradiction » signifie que le point alimente une entrée `CT-nn` ; l'entrée peut être `apparente`.

| Point | Disposition | Références | Motif ou note |
| --- | --- | --- | --- |
| B03-01 | contradiction | CT-06 | - |
| B03-02 | renvoi AUD-05 | - | Canonicité des tableaux d'entiers JSON non énoncée : lacune de précision, pas deux énoncés opposés. |
| B03-03 | contradiction | CT-36 | - |
| B03-04 | contradiction | CT-36 | Code d'un second flux ou d'un second `challenge_request` : AUD-06 le juge non nécessaire (DIS-01). |
| B03-05 | contradiction | CT-56, RN-19 | Périmètre de `rejected` face à `internal` (CT-56) ; code des dépassements de limite : RN-19. |
| B03-06 | renvoi AUD-05 | - | Portée de « indistinguable par le code ou la forme » non définie (le contrat nie lui-même le temps constant). |
| B03-07 | contradiction | CT-37, CT-38 | - |
| B03-08 | contradiction | CT-10, CT-11 | - |
| B03-09 | renvoi AUD-05 | - | Somme des délais de phase (75 s) et durée absolue de 90 s : relation non énoncée ; « Retry » non défini. |
| B03-10 | renvoi AUD-06 | - | Marge entre l'idle timeout de 50 s et le délai de confirmation de 45 s non discutée : aucun énoncé opposé. |
| B03-11 | renvoi AUD-05 | RN-09 | Fenêtre de 60 s glissante ou fixe ; clé de comptage IPv6. |
| B03-12 | renvoi AUD-05 | - | Taille de trame : en-tête de 4 octets inclus ou non selon l'endroit ; les chiffres (65536, 196620 = 3 x (4 + 65536)) concordent si « trame » = charge utile. |
| B03-13 | contradiction | CT-31 | - |
| B03-14 | renvoi AUD-05 | - | PSK statiques multiples (« pour chacun ») : pluriel de §9.1 contre singulier ailleurs, sans énoncé opposé. |
| B03-15 | renvoi AUD-06 | RN-15 | Relecture à chaud d'un PSK statique mal formé : non dite. |
| B03-16 | renvoi AUD-05 | - | Unité de `not_before_unix`/`not_after_unix` et dérive appliquée à la validité du certificat : non dites. |
| B03-17 | renvoi AUD-05 | - | Valeurs de `role:u8` et `mode:u8` non reliées explicitement. |
| B03-18 | contradiction | CT-54 | Faits relevés par l'index sur les liaisons des signatures ; ils fondent CT-54 ; AUD-05 les retient (AMB-81). |
| B03-19 | renvoi AUD-05 | - | « Clé WireGuard valide » non défini en §7.1. |
| B03-20 | renvoi AUD-05 | RN-10 | « VIP /32 » (§7.5) et « /32 IPv4 ou /128 IPv6 » (§7.6) : même population ou non. |
| B03-21 | contradiction | CT-02 | - |
| B03-22 | écartée | - | Seuils 150, 300, 180, 120 s cohérents entre eux (voir README-11-15 §4 pt 34) ; les valeurs 120 et 180 s sont celles de WireGuard. |
| B03-23 | écartée | - | Valeur de deux secondes répétée sans écart ; AUD-06 écarte (DIS-05, écrit au §7.5 et au §12.2). |
| B03-24 | contradiction | CT-07 | « Gio » non défini : voir RN-11 ; 24 h répété sans écart. |
| B03-25 | écartée | - | Écrit : le §4.3 (l. 698) refuse tout identifiant, nonce ou challenge entièrement nul à la réception ; la prémisse de la première version (écrit pour `transaction_id` seulement) était inexacte ; AUD-06 DIS-02. |
| B03-26 | écartée | - | Règles du challenge cohérentes entre §4.5, §5.3 et §6.1 (relevé de l'index lui-même). |
| B03-27 | écartée | - | Couvert par FIL-01 (rejet des modes incompatibles avant mutation) ; le code relève de CT-36 et d'AUD-05 ; AUD-06 écarte (DIS-06). |
| B03-28 | écartée | - | Résolu par README-11-15 §4 pt 30 : les `ctx` d'enrôlement sont ceux de §8. |
| B03-29 | contradiction | CT-26 | Renvoi à ROTATION-CERTIFICATS.md, lu pour CT-26. |
| B03-30 | renvoi AUD-05 | - | Portée de « élimination du rejeu authentifié » non définie (§2.1 contre §6.2) ; aucun énoncé n'en nie un autre. |
| B03-31 | renvoi AUD-05 | RN-14 | Port `:8080` du `release` face à `heliosd_url`. |
| B03-32 | renvoi AUD-05 | RN-14 | Référence de l'horloge de la dérive de ±30 s. |
| B04a-01 | contradiction | CT-01 | - |
| B04a-02 | contradiction | CT-02, CT-03 | - |
| B04a-03 | contradiction | CT-09, CT-05 | « Quelques secondes » et délai non nommé : RN-04. |
| B04a-04 | écartée | - | Valeurs numériques vérifiées exactes par l'index (80 % de 24 h, 20 Gio, 9 tentatives) ; seul « huit fois plus longue » est approximatif. |
| B04a-05 | contradiction | CT-32, CT-33 | Seuils de vivacité cohérents ; « tunnel censé être monté » : RN-06. |
| B04a-06 | contradiction | CT-08 | - |
| B04a-07 | renvoi AUD-05 | RN-05 | Séquence monotone, valeur brute mémorisée contre séquence stricte (AUD-03 K-05). |
| B04a-08 | contradiction | CT-12, CT-15 | - |
| B04a-09 | renvoi AUD-05 | - | L'acteur de l'étape 8 du §11.2 n'est pas nommé (l. 1599) alors que le §12.1 nomme Orion (l. 1745) ; AUD-05 la retient (AMB-35). |
| B04a-10 | contradiction | CT-39 | - |
| B04a-11 | contradiction | CT-14 | - |
| B04a-12 | contradiction | CT-18 | - |
| B04a-13 | renvoi AUD-05 | - | « Priorité » non défini (rang d'arbitrage ou numérotation) ; « seule la garde de rollback peut restaurer » est borné au `release`. |
| B04a-14 | renvoi AUD-05 | - | Sérialiseur et redémarrage : « toutes les opérations » inclut une opération qui vide l'état. |
| B04a-15 | renvoi AUD-05 | - | Trois numérotations d'étapes (§1, §13, §11.2) ; le contrat ne fixe pas l'ordre commun (README §0 règle 6). |
| B04a-16 | contradiction | CT-13 | - |
| B04a-17 | contradiction | CT-36 | - |
| B04a-18 | renvoi AUD-05 | RN-05 | Même exigence côté Orion et côté gateway avec la nuance du point 7. |
| B04a-19 | contradiction | CT-42, CT-43 | - |
| B04a-20 | contradiction | CT-30 | - |
| B04a-21 | renvoi AUD-05 | - | « Sur l'API interne » et « dans le tunnel » désignent le même chemin ; « sans commit et sans tunnel » ambigu. |
| B04a-22 | contradiction | CT-48 | - |
| B04a-23 | contradiction | CT-35 | - |
| B04a-24 | renvoi AUD-05 | - | « Kill-switch » non défini ; « jamais détruit quelque chose qui fonctionnait » dépend du keep-alive. |
| B04a-25 | renvoi AUD-06 | - | Critère d'acceptation jamais mesuré ; politique « rouverte » sans acteur nommé. |
| B04a-26 | contradiction | CT-32, CT-02 | - |
| B04a-27 | renvoi AUD-05 | - | Formats : `format_version`, `minimum_mode:u8`, `allow_readmission:u8`, fenêtre sans unité. |
| B04a-28 | renvoi AUD-05 | - | Registre des invitations : « synchronise », « chaque fiche » non définis. |
| B04a-29 | contradiction | CT-23 | Acteur du refus d'un secret X25519 nul : AUD-05. |
| B04a-30 | contradiction | CT-25 | - |
| B04a-31 | contradiction | CT-22, CT-26 | - |
| B04a-32 | renvoi AUD-06 | RN-17 | Comportement sans TPM de `init-key-negotiation` non dit. |
| B04a-33 | contradiction | CT-19 | - |
| B04a-34 | écartée | - | Reprise de points de B03, résolus aux points renvoyés. |
| B04a-35 | renvoi AUD-06 | - | L'enrôlement génère des clés sans énoncer d'exigence d'aléa : exigence non écrite. |
| B04a-36 | contradiction | CT-16 | - |
| B04a-37 | renvoi AUD-05 | RN-02 | « Après son émission » : signature, envoi ou fin d'écriture. |
| B04a-38 | contradiction | CT-17 | - |
| B04b-01 | renvoi AUD-05 | - | Mêmes secrets en deux lignes de §16 : processus non nommé. |
| B04b-02 | renvoi AUD-05 | - | Moments d'effacement du PSK côté Orion : liste de §16 plus courte que les effets de §12.2 ; aucun énoncé exclusif. |
| B04b-03 | renvoi AUD-05 | - | « Vidé » ou « écrasé » contre « zéroïsé » côté gateway : équivalence non établie. |
| B04b-04 | renvoi AUD-05 | - | « Détruit » (§11.1) et « effacé » (§16) non dits identiques. |
| B04b-05 | renvoi AUD-06 | - | Liste de secrets de §16 fermée mais incomplète (Orion, clé d'invitation, secret Z). |
| B04b-06 | renvoi AUD-05 | - | « Matériel de mode » non défini ; engagement ou matériel de mode est-il un secret. |
| B04b-07 | contradiction | CT-37, CT-38 | - |
| B04b-08 | contradiction | CT-06 | - |
| B04b-09 | écartée | - | Condition de génération du PSK statique portée par HYP-19 ; le contrat dit que l'exigence est portée par l'outillage (§9.1) ; AUD-06 écarte (DIS-07). |
| B04b-10 | écartée | - | Seule la corrélation est revendiquée ; la compromission du secret est dite ailleurs (C-09.1-14) sans énoncé opposé. |
| B04b-11 | contradiction | CT-20 | - |
| B04b-12 | renvoi AUD-05 | - | Portée du « rejeu authentifié » (redémarrage, autre gateway) non définie. |
| B04b-13 | renvoi AUD-05 | RN-02 | « Après son émission » (voir B04a-37) ; la ligne 17.1-20 vise l'état de la gateway. |
| B04b-14 | renvoi AUD-05 | - | Ligne 17.1-21 sans la condition « non validé » de §20.0 : lacune de condition, voir CT-47 pour le motif général. |
| B04b-15 | contradiction | CT-47 | - |
| B04b-16 | renvoi AUD-05 | CT-09 | Ligne 17.1-23 sans la condition du reçu `ml_kem` ; « moins de trois minutes » : CT-09. |
| B04b-17 | renvoi AUD-05 | - | Ligne 17.1-26 sans la distinction avant ou après la pose locale. |
| B04b-18 | renvoi AUD-05 | CT-14 | Ligne 17.1-27 : « persistants » nuancé par C-14-12 et C-14-11 ; voir CT-14. |
| B04b-19 | renvoi AUD-06 | - | DPAPI non décrit comme mécanisme v5 dans §1 à §15. |
| B04b-20 | renvoi AUD-05 | - | 17.1-30 : « atomique » sans le mot dans le corps. |
| B04b-21 | écartée | - | Limite de lecture (la v4 n'est pas dans le périmètre) ; sans lecture alternative modélisable ; AUD-05 écarte (IDX-C-21). |
| B04b-22 | contradiction | CT-52 | - |
| B04b-23 | renvoi AUD-05 | RN-14 | Message interne qui nomme l'horloge : horloge du poste ou de la gateway. |
| B04b-24 | écartée | - | « Cinq minutes » approximatif pour 300 s plus une période d'observation ; aucun énoncé opposé. |
| B04b-25 | écartée | - | Le préambule cite `peer remove` « API ou fichier » comme chemins d'arrivée ; aucune tension avec §17.3. |
| B04b-26 | contradiction | CT-26 | - |
| B04b-27 | écartée | - | La durée d'indisponibilité de la migration n'est un observable d'aucun modèle ; AUD-05 écarte (IDX-C-27). |
| B04b-28 | écartée | - | Procédure d'exploitation relevant de la spécification de rotation ; AUD-05 et AUD-06 écartent (DIS-08). |
| B04b-29 | contradiction | CT-50 | « Calendrier » : RN-12. |
| B04b-30 | renvoi AUD-05 | - | Même valeur `0` dans deux conteneurs (message filaire refusé, `mode_id` de coffre lu comme `ml_kem`) ; AUD-05 AMB-62. |
| B04b-31 | renvoi AUD-06 | - | Historique d'un profil « porte ou a porté » : lieu, moment et code d'erreur non dits. |
| B04b-32 | renvoi AUD-05 | - | « Empreintes v2 » non défini ; `helios peer list` face au registre de l'opérateur. |
| B04b-33 | contradiction | CT-19 | - |
| B04b-34 | contradiction | CT-53 | - |
| B04b-35 | contradiction | CT-20 | - |
| B04b-36 | contradiction | CT-36 | - |
| B04b-37 | contradiction | CT-10 | « Ni dérivé ni semé en pleine entropie » : l'absence d'un seul des deux suffit-elle au refus : AUD-05. |
| B04b-38 | renvoi AUD-05 | - | « Échouer » une relecture à chaud non défini. |
| B04b-39 | contradiction | CT-02 | - |
| B04b-40 | contradiction | CT-16 | - |
| B04b-41 | renvoi AUD-05 | - | Refuseur d'un secret X25519 nul non nommé. |
| B04b-42 | contradiction | CT-04 | - |
| B04b-43 | contradiction | CT-03 | - |
| B04b-44 | renvoi AUD-05 | - | « Sur les deux backends » dit pour certains critères seulement. |
| B04b-45 | écartée | - | Journal de la récupération écrit au §12.4 ; exigence d'exploitation ; AUD-06 écarte (DIS-09). |
| B04b-46 | écartée | - | 4032 est l'ancienne taille de clé privée ; seule 4896 est normative ; AUD-05 et AUD-06 écartent (DIS-10). |
| B04b-47 | contradiction | CT-41 | - |
| B04b-48 | contradiction | CT-05 | - |
| B04b-49 | contradiction | CT-47 | - |
| B04b-50 | contradiction | CT-29 | « Le §12.5 » désigne ROTATION : RN-13. |
| B04b-51 | contradiction | CT-17, CT-09 | - |
| B04b-52 | contradiction | CT-24 | - |
| B04b-53 | renvoi AUD-05 | - | Datation de l'amendement du 27 octobre citant un retrait du 15 novembre : les dates sont l'argument de préséance de CT-04, CT-07 et CT-22, et le contrat n'a pas de règle de récence. AUD-05 écarte ce point (IDX-C-53) ; classement incompatible signalé à AUD-GATE. |
| B04b-54 | contradiction | CT-10 | - |
| B04b-55 | contradiction | CT-11 | - |
| B04b-56 | renvoi AUD-05 | - | Date de la note (2026-08-09) face à des événements postérieurs : même motif que B04b-53 (préséance). AUD-05 écarte ce point (IDX-C-56) ; classement incompatible signalé à AUD-GATE. |
| B04b-57 | contradiction | CT-21 | - |
| B04b-58 | contradiction | CT-22 | - |
| B04b-59 | renvoi AUD-05 | - | Même valeur `0` dans deux conteneurs ; voir B04b-30 ; AUD-05 AMB-62. |
| B04b-60 | contradiction | CT-29 | - |
| B04b-61 | renvoi AUD-05 | - | « Les noms ... sont ceux qu'attend le code Rust » : rend le code partie du contrat ; portée non dite. |
| B04b-62 | contradiction | CT-54 | - |
| B04b-63 | contradiction | CT-49 | - |
| B04b-64 | renvoi AUD-05 | - | Trois formulations du pipeline d'aléa (TRNG, source plateforme, DRBG) ; « événements » non défini. |
| B04b-65 | contradiction | CT-38 | - |
| B04b-66 | écartée | - | L'ordre de la phrase de §0 omet la comparaison de la clé gateway et ne contredit pas l'ordre de §7.5. |
| B04b-67 | contradiction | CT-05 | - |
| B04b-68 | écartée | - | Annule une partie du §5 de README B03 (équivalents trouvés) ; sans objet pour AUD-04. |

## 6. Statistiques

Décomptes vérifiés par `check_conflicts.py` (une ligne `clé: valeur` par décompte) :

```text
entries: 58
réelle: 6
apparente: 38
incertaine: 14
new: 4
referrals: 19
statements: 208
triage points: 138
```

| Statut | Entrées |
| --- | ---: |
| réelle | 6 |
| apparente | 38 |
| incertaine | 14 |

| Type | Entrées |
| --- | ---: |
| contradiction logique | 13 |
| population | 11 |
| valeur divergente | 10 |
| conflit entre sources | 10 |
| condition | 9 |
| ordre | 5 |

| Thème | Entrées |
| --- | ---: |
| délais et seuils | 14 |
| comportement sur erreur et codes de rejet | 12 |
| modes ml_kem / static_psk | 12 |
| admission et révocation | 11 |
| ordre des opérations (pose, commit, rollback) | 8 |
| plancher et persistance | 1 |

| Poids pour la modélisation | Entrées |
| --- | ---: |
| haute | 8 |
| moyenne | 26 |
| faible | 24 |

Énoncés cités par source : contrat v5 166, ADR-005 17, catalogue 14, ROTATION 11. Entrées qui opposent des sources différentes : 27 (contrat seul : 31).

Entrées par statut et origine : réelles nouvelles 0, apparentes nouvelles 3, incertaines nouvelles 1.

## 7. Auto-contrôle

- **Remise initiale (`cc603eae`)** : les dix entrées d'abord classées `réelle` ont été rouvertes aux lignes citées, contexte lu. CT-12 (causes de rollback) a été rétrogradée à `incertaine` après relecture, car la liste du §11.3 peut couvrir par famille tous les échecs de §11.2 et la phrase sur `sync_peers` ne dit pas qu'elle déclenche le rollback du slot ; il restait donc neuf `réelle`, ramenées à six après revue (§10).
- **Échantillon tiré avec la graine 20261205** (`random.seed(20261205)`, tirage sur la liste triée par identifiant) : 12 entrées « apparente » sur 36 (CT-03, CT-06, CT-08, CT-10, CT-24, CT-28, CT-29, CT-30, CT-43, CT-45, CT-48, CT-52) et 3 points écartés sur 16 (B03-26, B04b-30, B04b-66). Chacun a été revérifié sur le texte source et la lecture qui dissout la tension a été confrontée au contexte. Résultat sur la remise initiale : aucun reclassement dans l'échantillon ; le relecteur a tiré d'autres échantillons (graines 20261206 à 20261208) et trouvé les défauts du §10. CT-52 de cet échantillon a été reclassée `incertaine` après revue.
- **Précision sur les dossiers antérieurs** : AUD-02 range V-02 (DNS), V-07 (rollback sur ACK) et V-09 (terminologie « ACK ») parmi les écarts apparents ou les dispositions v4 non confirmées ; ils sont repris ici (CT-46, CT-51) comme apparentes avec la règle R3, sans changer leur lecture. V-08 (nom d'identité dans le profil) n'est pas reprise : l'ADR abandonne le modèle (l. 868) et aucun énoncé en vigueur ne s'oppose au contrat.
- **Contrôles ajoutés après revue** : cohérence entre `is_new` et `origin` (l'origine commence par « nouvelle » exactement quand `is_new` est vrai), existence des points de triage cités par les renvois, et recoupement de chaque point du triage « contradiction » avec les clauses de l'entrée qui le reçoit (trois exemptions écrites dans le script, relues à la main : B03-18, B03-29, B04a-31). Le contrôle ne garantit toujours pas que la citation soutient ce qu'on lui fait dire.
- **Test négatif** : sur une copie altérée de `conflicts.yaml` (identifiant dupliqué, citation modifiée, énumération invalide, clause inexistante), le script a signalé 9 erreurs ; la copie a été restaurée avant le contrôle final.
- **Contrôle mécanique** : voir §10. Il garantit que chaque citation est une sous-chaîne d'une ligne des bornes données à la baseline, que chaque clause citée existe dans l'index et recouvre les lignes citées, que chaque décision, ancre et obligation citée existe, que les obligations, questions et lots des options existent, que les 138 points sont triés une fois chacun, et que les décomptes du §6 sont ceux du YAML. Il ne garantit ni la justesse des statuts ni l'exhaustivité de la recherche.

## 8. Ce qui permettrait de trancher chaque entrée incertaine

| Id | Objet | Ce qui permettrait de trancher |
| --- | --- | --- |
| CT-02 | Politique de reprise : trois tentatives, ou calendrier 1-2-4-8-15 minutes | Une phrase du contrat ou de l'ADR attribuant le §11.4 à la première connexion et le §12.3 aux renouvellements (ou l'inverse), ou la réponse de la décision Q-02 ; le code Rust (AUD-08) peut éclairer l'intention sans trancher le texte. |
| CT-12 | Causes de rollback : « si, et seulement si » face à « tout échec avant l'étape 5 » | Une phrase du contrat disant si l'échec de l'interrogation du backend (étape 3) et l'échec de `sync_peers` sont des causes du §11.3, ou la lecture des chemins d'erreur du Rust (AUD-08). |
| CT-18 | Réadmission après épuisement de la génération : « nouvelle génération » ou compteur non réutilisable | Une phrase du contrat disant ce que devient une réadmission au compteur maximal (refus, blocage jusqu'au redémarrage, ou remise à zéro), ou la lecture du chemin d'exécution du Rust (AUD-08) à ce point ; l'arbitrage est du coordinateur. |
| CT-19 | `static_psk` : mode v5 « explicite » face à un plancher `ml_kem` sans exception | Une décision du coordinateur sur l'atteignabilité de `static_psk` (déploiement existant, abaissement local), accompagnée du chemin d'abaissement du plancher côté Orion, et une lecture de `ClientConfig::upsert` (AUD-08) pour savoir si un plancher d'Orion peut être posé à `static_psk` à l'import. |
| CT-22 | Transition de rotation entre invitation et document : acceptée sans confirmation, ou refusée | Le statut normatif d'un amendement d'implémentation du préambule face au corps (norme plus stricte permise ou conflit), dit par le contrat ou par le coordinateur ; le Rust (AUD-08) dit seulement ce que fait la branche. |
| CT-26 | Ancres de confiance : « la gateway n'en épingle qu'une » face à deux ancres en chevauchement | Une phrase du contrat ou de ROTATION-CERTIFICATS.md nommant, pour la gateway, le nombre de CA acceptées aux étapes 5 à 7 du §18 ; ou la lecture du chargement de la configuration du listener (AUD-08). |
| CT-27 | Redémarrage de `heliosd` après une bascule : Astra le planifie ou l'ordonne, ou rien ne le déclenche | L'arbitrage de la marque (état d'implémentation contre norme) pour ROTATION §12.3/§12.5, ou une phrase de ROTATION tranchant « planifie » et « ordonne » ; l'opérateur humain peut aussi le dire au jalon AUD-GATE. |
| CT-33 | Chemin de la renégociation à 150 s : tunnel (classement §7.6) ou port public | Une phrase du contrat nommant le chemin du déclencheur à 150 s (socket liée à la VIP ou socket hors tunnel), ou la lecture du code d'Orion (`orion-core::backend`, AUD-08) à cet endroit ; la décision du coordinateur sur la qualification « reconnexion » ou « renouvellement ». |
| CT-37 | Statuts HTTP du `release` : « ne révèlent jamais l'état du slot » face à `204` et `500` | Une liste des échecs qui produisent `500` (au contrat ou dans le Rust, AUD-08), et une définition de ce qu'est « l'état du slot » pour un appelant déjà authentifié comme propriétaire. |
| CT-40 | Nombre de décisions de l'ADR renversées : « trois » (contrat) ou quatre (ADR) | Savoir si le « trois » du contrat compte les renversements de l'ADR ou les lignes de son propre tableau qui se disent renversantes ; sans effet sur une obligation. |
| CT-44 | Engagement du PSK statique : « retrouvé par comparaison d'empreinte » (ADR) ou engagement HMAC lié à la transaction (contrat) | Le coordinateur au jalon AUD-GATE sur la portée de l'ADR l. 953-954 (sujet ou mécanisme) ; AUD-02 ne le fait pas. |
| CT-52 | Horodatage « avant toute cryptographie » face aux contrôles d'entrée FIPS du rang 1 | Le contrat ou le coordinateur disant si les contrôles d'entrée FIPS 203/204 sont des « vérifications cryptographiques » au sens du §17.2 et de l'ADR (la lecture « contrôle de forme » proposée ici est elle-même la question) ; renvoi AUD-05 pour le vocabulaire. |
| CT-55 | Ordre de la révocation d'un pair : état `revoked` puis retrait (§11.1) ou retrait du plan de données puis découverte par le slot (préambule) | Une phrase du contrat disant quel composant exécute la priorité 1 et à quel moment le plan de données est vidé, ou la lecture de l'orchestrateur et du sérialiseur (AUD-08, D-17). |
| CT-56 | Code public d'un refus après installation du slot : `rejected` (§20.1), `internal` (§5.3) ou aucun code nommé | Une phrase du contrat donnant le code d'un refus de la confirmation après installation, ou la définition de « refus » en §20.1 ; la liste des codes des dépassements de limite relève d'AUD-06 (RN-19). |

## 9. Limites : ce qui n'a pas été lu ou vérifié

- **Contrat v5** : lu presque en entier (préambule, §0, §1, §2, §4 à §15, §17.2, §17.3, §18 à §22). Non lus directement : §3.2 à §3.3 (l. 468-494, connus par l'index), et le tableau §17.1 (l. 2655-2688, connu par l'index et AUD-03). Les §16 et §20 ont été lus.
- **ADR-005** : lu aux amendements (l. 748-1111) et en extraits du corps (l. 1-30, 205-225, 330-332, 350-366, 624-625) ; le reste du corps v4 (l. 31-747) est connu par AUD-02, non relu.
- **ROTATION-CERTIFICATS.md** : 4440 lignes, lues en extraits (l. 1-125, 1078-1083, 1538-1546, 2725-2726, 2764-2776, 2876-2900, 2940-3012, 3118-3122, 3750-3770, 3944-3952, 4343-4352) plus recherches ciblées ; AUD-07 (anchors, §5, §7) a servi pour le reste. Une contradiction interne à la rotation ou entre la rotation et le contrat peut m'avoir échappé dans les sections non lues (§2 à §9 en particulier).
- **Catalogue** : lu en entier (376 lignes) ; les `MEN` et `HYP` n'ont pas été rapprochés clause par clause du contrat, seulement relus pour repérer des écarts de valeur ou de condition.
- **Non lus** : ADR-001, ADR-002, ADR-004, ADR-008, `TESTING.md`, `docs/security/OPERATOR-TOOLING.md`, le Rust, les modèles et résultats formels, `REVIEW-B03.md`, `REVIEW-B04a.md`, `REVIEW-B04b.md`, `ARBITRAGE-B01.md` (la règle N7 est citée d'après AUD-03 §7). Les revues d'AUD-02 et d'AUD-03 n'ont été lues que par recherche de mots-clés et par leurs avis finaux.
- **Index AUD-01** : consulté par recherche de clauses aux lignes citées (script) ; les résumés ne servent pas de preuve. Environ 20 % des entrées de l'index n'ont subi que des contrôles mécaniques (README §0 règle 7) : une clause mal ancrée a pu fausser l'identifiant cité, jamais la citation.
- **Recherche active** : bornée à la lecture ; aucun outil de recherche de contradictions n'a été employé. L'absence d'une contradiction dans un thème ne prouve pas son absence dans les sections non lues.
- **Statuts** : les `apparente` et `incertaine` sont des jugements du producteur ; les `réelle` sont celles pour lesquelles aucune lecture raisonnable n'a été trouvée. Le relecteur peut les contester, et le coordinateur seul arbitre.
- **Poids pour la modélisation** : estimation du producteur, sans modèle exécuté.
- **Dates** : les amendements du préambule portent des dates parfois postérieures à la date de la note (2026-08-09) ; aucune hypothèse sur la chronologie réelle n'a été faite au-delà de celle que les textes écrivent.

## 10. Corrections après revue

Une ligne par constat de `REVIEW-B09-AUD-04.md`. « Corrigé » : le texte source a été rouvert et le registre modifié ; « contesté en partie » : la preuve textuelle est donnée et le relecteur tranchera.

| Constat | Suite donnée |
| --- | --- |
| P1-1 (B03-05, `rejected` contre `internal`) | Corrigé après relecture de §5.3 l. 857-858, §11.3 l. 1642-1646, l. 2295 et §20.1 l. 2892-2893 : nouvelle entrée CT-56 (`incertaine`) ; B03-05 y est rattaché ; le code des dépassements de limite est renvoyé à AUD-06 (RN-19). |
| P1-2 (décompte des entrées nouvelles) | Corrigé : CT-26, CT-27 et CT-28 passent `is_new: false` (leurs origines citent AUD-01, AUD-07, AUD-03). Nouvelles : CT-33, CT-34, CT-57, CT-58, soit 4 (2 de recherche active, 2 de la revue). La qualification de CT-27 par AUD-07 (« contradiction ») est dite dans son origine (limite d'état d'implémentation, marque L ; « par décision », §12.5). Le script contrôle désormais `is_new` contre `origin`. |
| P2-1 (CT-44 et CT-45) | Contesté en partie, preuve au texte : l'amendement ADR l. 953-954 reprend l'intitulé du §1 du corps (l. 131), sous lequel se trouve la cellule `static_psk` (l. 136) ; l. 955-956 vise la sous-section « Choix des paramètres » (l. 224), qui ne contient pas la formule d'`info` (section 3, l. 200-222). Statuts conservés ; le raisonnement est écrit dans les deux entrées. Le relecteur tranchera. |
| P2-2 CT-05 | Corrigé : `apparente` (le §12.3 l. 2004-2006 dit que ses chiffres sont conditionnels et « pas une mesure »), lecture écrite et dite contestable. |
| P2-2 CT-22 | Corrigé : `incertaine` (l'amendement se dit « choix d'implémentation », l. 131 ; « est appliquée » n'est pas « doit être appliquée »). |
| P2-2 CT-40 | Corrigé : `incertaine` (prédicats « renversent » et « renversent ou restreignent »), mais l. 868 de l'ADR (« abandonné ») laisse un écart d'une unité sous la lecture du contrat. |
| P2-2 CT-21 | Contesté : lecture par branche examinée et consignée dans la justification ; elle ne dissout pas la tension car le corps §15.2 (l. 2512-2513) reprend le vocabulaire de l'amendement du 27 octobre tout en gardant la ligne `heliosd peer add` imprimée. `réelle` conservée. |
| P2-3 (six points du triage) | Corrigé : B04a-09, B04b-30, B04b-53, B04b-56, B04b-59 passent en renvoi AUD-05 ; B03-18 en contradiction rattachée à CT-54. Pour B04b-53 et B04b-56, AUD-05 écarte ces points : classement incompatible signalé (§11). |
| P2-4 (incohérences de `AUD-04.md`) | Corrigé : §7 reformulé (dix réelles avant la rétrogradation de CT-12, puis neuf) ; libellé de thème unique ; renvois renumérotés RN-01 à RN-19 sans trou ; chaque renvoi porte son origine et ses points de triage, vérifiés par le script. |
| P2-5 (options sans conséquences distinctes) | Corrigé pour CT-10, CT-27, CT-37 ; pour CT-40 et CT-46 l'absence d'effet sur les obligations, questions et lots est écrite dans l'option. |
| P3-1 (CT-36) | Corrigé : contradiction restreinte à la version et aux formes de la requête ; l. 842-843 (`release` historique, `protocol` après mTLS) citée ; la dépendance de RN-07 est expliquée (la tension survit aux deux lectures). |
| P3-2 (CT-52) | Corrigé : `incertaine` (la lecture « contrôle de forme » est elle-même la question). |
| P3-3 (CT-28) | Corrigé : ROTATION l. 473 (`POST /api/peers/revoke`) citée ; le canal est le point de comparaison, écrit dans la lecture. |
| P3-4 (CT-01) | Corrigé : mention que le §11.4 n'a pas été aligné et que « cette section » du §12.5 se désigne elle-même. |
| M-1 | Voir P1-1 : CT-56. |
| M-2 (leaf auto-signée) | Corrigé après relecture de §3.4 l. 511-512, §15.4 l. 2611-2612, ROTATION l. 54 et l. 4015-4017 : CT-57, `apparente` (état cible contre transition). |
| M-3 (plancher par pair) | Corrigé après relecture de §14 l. 2352, du préambule l. 181-183 et de l'ADR l. 466-467 : CT-58, `apparente` (« chaque pair Helios »). |

Décomptes avant et après : entrées 54 vers 58 ; réelles 9 vers 6 ; apparentes 36 vers 38 ; incertaines 9 vers 14 ; nouvelles 5 vers 4 ; renvois 22 vers 19 ; énoncés 187 vers 208 ; triage : contradiction 63 vers 64, renvoi AUD-05 44 vers 47, renvoi AUD-06 15 vers 8, écartée 16 vers 19.

## 11. Traitement des renvois d'AUD-05 et d'AUD-06

**AUD-05** (`AUD-05.md` à 9636899a, §6, 19 renvois `REN-nn` vers AUD-04, et table de traçabilité, 9 points de l'index « renvoyée-AUD-04 »).

| Renvoi | Disposition | Entrée |
| --- | --- | --- |
| REN-01 | couvert | CT-01 |
| REN-02 | couvert | CT-12 |
| REN-03 | couvert | CT-14 |
| REN-04 | couvert | CT-36 et CT-56 (ajouté pour le couple `rejected` / `internal`) |
| REN-05 | couvert | CT-37 |
| REN-06 | couvert | CT-19 |
| REN-07 | couvert | CT-42 et CT-43 |
| REN-08 | couvert | CT-04 |
| REN-09 | couvert | CT-25 |
| REN-10 | couvert | CT-22 |
| REN-11 | couvert | CT-10 et CT-11 |
| REN-12 | couvert | CT-05 |
| REN-13 | couvert | CT-29 |
| REN-14 | couvert | CT-24 |
| REN-15 | couvert | CT-21 |
| REN-16 | couvert | CT-48 |
| REN-17 | couvert | CT-45 (info) et CT-44 (empreinte) |
| REN-18 | couvert | CT-27 |
| REN-19 | écarté comme entrée propre | oppose un texte normatif de ROTATION à un état d'implémentation (marque I d'AUD-07, E-14), non deux textes normatifs ; rattaché par mention à CT-26 et CT-27 |

Points de l'index : IDX-A-08 (B03-08) vers CT-10 et CT-11 ; IDX-C-42 vers CT-04 ; IDX-C-48 vers CT-05 ; IDX-C-52 vers CT-24 ; IDX-C-54 vers CT-10 ; IDX-C-55 vers CT-11 ; IDX-C-57 vers CT-21 ; IDX-C-58 vers CT-22 ; IDX-C-60 vers CT-29. Les neuf sont couverts.

**Classements incompatibles ou non traités.** Rapprochement mécanique des 138 points des deux triages : aucun point n'est laissé sans classement par l'un des deux lots. Incompatibilités signalées : (1) B04b-53 et B04b-56 (incohérences de datation) : AUD-05 les écarte (IDX-C-53, IDX-C-56), AUD-04 les renvoie à AUD-05 parce que les dates sont l'argument de préséance de CT-04, CT-07 et CT-22 ; à arbitrer au jalon `AUD-GATE`. (2) B04b-21, B04b-27, B04b-28 et B04b-46 : AUD-05 écartait, AUD-04 renvoyait à AUD-05 ou AUD-06 ; AUD-04 s'aligne (écartées avec motif). Divergences compatibles : B04b-47 et B04b-67 (contradictions d'AUD-04, que AUD-05 écarte faute de lecture alternative) ; B03-22, B03-26, B04b-10, B04b-24, B04b-25, B04b-66 (écartées comme contradictions par AUD-04, retenues comme ambiguïtés par AUD-05 : le lot ne se contredit pas, il porte une autre question).

**AUD-06** (`AUD-06.md` à 876aab33, §5 et §8).

- **Ordre de la révocation** (§11.1 l. 1563-1565 contre le préambule l. 161-163) : retenu, nouvelle entrée CT-55 (`incertaine`) après relecture des deux textes. Les deux autres renvois du §8 d'AUD-06 (idle timeout, deux et onze secondes) sont déjà CT-39 et CT-01.
- **Prémisse de RN-22** : exacte. Le §4.3 l. 698 écrit « Un identifiant, nonce ou challenge entièrement nul est refusé à la réception » ; la première version déduisait de §7.1 que l'exigence n'était écrite que pour `transaction_id`. RN-22 est retiré, B03-25 est écarté (écrit), le §4 est corrigé.
- **RN-20, RN-24, RN-25, B03-23, B03-27, B04b-09, B04b-28, B04b-45, B04b-46** : AUD-06 les écarte avec motif (DIS-01 à DIS-10) ; motifs relus, acceptés ; RN-20, RN-24, RN-25 retirés des renvois (RN-25 reste couvert par CT-19, RN-24 par CT-18) et les points reclassés « écartée ».
- **RN-21, RN-23, RN-26, RN-27** : retenus ou fusionnés par AUD-06 (IMP-21, IMP-25, IMP-27, IMP-06) ; conservés (RN-15 à RN-18). RN-19 (code des dépassements de limite) est ajouté ; il n'est pas traité par AUD-06 à ma connaissance (non cherché dans toutes ses entrées).

## 12. Sortie de `check_conflicts.py` (telle quelle)

```text
entries: 58 ; statements: 208 ; referrals: 19
status counts: {'apparente': 38, 'incertaine': 14, 'réelle': 6}
type counts: {'condition': 9, 'conflit entre sources': 10, 'contradiction logique': 13, 'ordre': 5, 'population': 11, 'valeur divergente': 10}
new w.r.t. earlier deliverables: 4
triage of the AUD-01 points: 138 {'contradiction': 64, 'renvoi AUD-05': 47, 'renvoi AUD-06': 8, 'écartée': 19}
errors: 0
```
