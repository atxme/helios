---
task: SPEC-HYPOTHESES
batch: B12
repo_sha: fc68cdd8
inputs:
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f   # lu en entier (376 lignes)
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # §2, §3, §4.3, §4.4, §9.1-9.2, §13 étape 8, §14, §15.1, §16, §17, §19 (l.2800-2812), §21 ; le reste par l'index AUD-01
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2   # lignes citées par les 19 dispositions de l'échantillon AMB-89 (l.49-50, 93-129, 133-144, 218-222, 325-337, 350-366, 377-393, 436-437, 471-479, 565-566, 577-581, 590-625, 633-634, 709-713, 723-725)
  - path: formal/specification/audit/aud-gate/gate.yaml
    git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d   # lu en entier
  - path: formal/specification/audit/aud-gate/AUD-GATE.md
    git_blob_or_sha256: 27fd9d9307f05194824e1e93d22bbf149233acd6   # §5 et tableau des exigences implicites ; le reste non relu
  - path: formal/specification/audit/aud-05/ambiguities.yaml
    git_blob_or_sha256: 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c   # AMB-89 et AMB-99 en entier ; liste des entrées adressées à SPEC-ADVERSARY ou SPEC-HYPOTHESES
  - path: formal/specification/audit/aud-06/implicit.yaml
    git_blob_or_sha256: 704ce0077821fe532441c4fab07bf5e19853b3b1   # IMP-01 à IMP-04, IMP-06, IMP-09, IMP-10, IMP-20, IMP-23, IMP-24, IMP-26, IMP-30, IMP-33
  - path: formal/specification/audit/aud-07/AUD-07.md
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d   # l.30-286 (§5 garanties G-A et non-garanties N-A, §6 non-déterminisme ND)
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2   # §9 seulement
  - path: formal/specification/audit/aud-08/AUD-08-orion.md
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871   # §6 et §10 seulement
  - path: formal/specification/audit/aud-02/AUD-02.md
    git_blob_or_sha256: 96b05e8a51a131ae4f8fecc8ea9203f24f202dde   # corps en entier (l.40-233)
  - path: formal/specification/audit/aud-02/decisions.yaml
    git_blob_or_sha256: 695dfac491bba7841b555e289d8819ad06ec2b3e   # les 79 dispositions `unclear` (liste, relations) ; 19 relues avec leurs lignes ADR et contrepartie du contrat
  - path: formal/models/composition/cmp-01/NOTIONS.md
    git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e   # §2 (maillons M0 à M8, trous G1 à G13) et §3 (grille) ; §1 en extraits
  - path: formal/models/composition/cmp-01/CORPUS.md
    git_blob_or_sha256: 8088b0acdda3a4ca27365bb3b537145a9c6517c6   # fiches S01 à S47 : niveaux, « établi » et « non établi » des fiches citées ; les documents sources eux-mêmes non relus
  - path: formal/models/composition/cmp-01/sources.yaml
    git_blob_or_sha256: e1a66f5e560af9932069b8ba3fa92d8062cf7f1b   # identifiants et niveaux, par script
  - path: formal/specification/audit/aud-03/coverage.yaml
    git_blob_or_sha256: 9aab4769691ed24a6a741287a25324453431cc41   # liste des 51 obligations
  - path: formal/specification/audit/aud-04/conflicts.yaml
    git_blob_or_sha256: 94054e002a946748de42767f1285fec05076e031   # CT-19 lu ; identifiants par script
  - path: formal/governance/DECISIONS.md
    git_blob_or_sha256: 9ef72f65a93bc85a645e7c8192b85f4cef907136   # DEC-11 à DEC-16
  - path: formal/governance/gov-review/ARBITRAGE-B01.md
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01   # lignes N2, N3, N6, N7 seulement
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: caafd2d5f45e514384c805cd91214f2996c5b162   # tableau Q-01 à Q-19
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf   # en entier
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5   # en entier
  - path: formal/TASK-REGISTRY.yaml
    git_blob_or_sha256: a738434f9c5e6359500949a702261b58042bff63   # entrées SPEC-ADVERSARY, SPEC-HYPOTHESES, titres et obligations de tous les lots, par script
  - path: formal/specification/reference/spec-adversary/adversary.yaml
    git_blob_or_sha256: d66fd3a3b7fba8085aaaaa558c5728fdf0b56c18   # livrable du même batch (commit SPEC-ADVERSARY) ; identifiants de capacités
tool:
  name: "n/a pour l'analyse (lecture documentaire) ; contrôle : python3 + PyYAML"
  version: "python 3.12.3, PyYAML 6.0.1"
command: >-
  python3 formal/specification/reference/spec-hypotheses/check_hypotheses.py   # depuis la racine du dépôt ; lit les sources par git show fced071d8946c6a9c04ce050b06a9d36b11aafc3:<fichier>
bounds: "n/a : aucun modèle exécuté. Baseline normative fced071d8946c6a9c04ce050b06a9d36b11aafc3."
verdict: ouverte
limits: >-
  Aucun verdict sur une obligation. Aucune source primaire cryptographique n'a été relue : les facettes « preuve importée » relaient les fiches de CMP-01 (niveau consultée, repères de CMP-01) ; les autres sont « source à lire » (renvoi CMP-02). Aucune cible disponible : toute facette « mesure sur cible requise » reste ouverte, les quatre fiches H-ETAT03 ne sont jamais déchargées. Les arguments de circularité et de non-équivalence portent sur les énoncés ; aucun modèle ne les a mis à l'épreuve. Les listes « obligations qui dépendent de l'hypothèse » et « lots importateurs » sont des lectures du producteur. L'échantillon AMB-89 compte 19 dispositions sur 79, choisies et non tirées au hasard. ADR-005 lu aux seules lignes de l'échantillon ; ROTATION-CERTIFICATS.md non lu par ce livrable ; code Rust jamais ouvert (écarts D-nn d'AUD-08 cités comme constats de lecture).
reviewer: "à désigner : relecteur distinct du producteur (Claude Sonnet 5.5, producteur) ; il approuve ou refuse aussi la lecture L1 d'AMB-89 (DEC-13, DEC-16)"
artifacts: "n/a : aucun artefact hors Git"
---

# SPEC-HYPOTHESES : hypothèses communes, preuves importées, dépendances

Lot B12. Ce document justifie, ou dit qu'il ne justifie pas, les 20 hypothèses `HYP-01` à `HYP-20` du [catalogue canonique](../../../../docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md) (inchangées, DEC-01), propose des hypothèses candidates `HC-nn` à part, écrit les quatre fiches `H-ETAT03-<backend>-<mode>`, instruit le statut du corps v4 de l'ADR-005 (`AMB-89`) et fixe les dépendances. Il ne rend aucun verdict. Données : `hypotheses.yaml`, contrôlées par `check_hypotheses.py`.

Lignes citées : celles de la baseline `fced071d8946c6a9c04ce050b06a9d36b11aafc3`.

## 1. Méthode et vocabulaire

**États de justification** (par facette) : `preuve importée` (une source primaire de niveau `consultée` dans CMP-01, avec repère, établit la facette dans un modèle nommé ; la source est relayée par CMP-01 et n'a pas été relue ici), `mesure sur cible requise` (aucune cible disponible : reste ouverte), `décision d'exploitation`, `non justifiée` (si une source est au niveau résumé ou introuvable, elle est « à lire », renvoi CMP-02).

**Règle.** L'état d'une hypothèse est celui de sa facette la moins justifiée. Une hypothèse n'est donc jamais mieux justifiée que sa partie la plus faible. L'ordre, du plus faible au plus fort : `non justifiée`, `mesure sur cible requise`, `décision d'exploitation`, `preuve importée`.

**Test de circularité** (obligatoire, écrit pour chaque entrée) : l'hypothèse est-elle équivalente à une obligation ou l'implique-t-elle trivialement ? Verdicts : `non_circulaire` ; `partielle_a_borner` (implique trivialement une part d'une obligation : admise seulement avec la borne écrite) ; `circulaire_refusee` (refusée comme hypothèse, renvoyée comme propriété à prouver) ; `non_hypothese_renvoyee` (définition de scénario ou choix de profil, renvoyée à SPEC-ADVERSARY).

Rappel des décisions : `IMP-13` reste une propriété (en faire une hypothèse imposerait ETAT-09) ; `IMP-09` est importée avec sa réserve et ne décharge pas CLE-02 (HC-03) ; `H-ETAT03-<backend>-<mode>` a pour contenu candidat IMP-01, IMP-02 et HYP-09, n'est pas équivalente à ETAT-03, n'est jamais déchargée sans mesure sur cible, et son retrait dans une copie du modèle doit donner un contre-exemple (DEC-12).

**Chiffres.** 20 hypothèses du catalogue, 21 candidates, 4 fiches H-ETAT03. États des 20 HYP : 13 non justifiée, 6 mesure sur cible requise, 1 décision d'exploitation. Circularité (HYP et HC) : 27 non_circulaire, 8 partielle_a_borner, 3 non_hypothese_renvoyee, 3 circulaire_refusee. Hors HYP-07 et HYP-17 (définitions de scénario renvoyées au modèle d'adversaire, dont les 51 obligations sont une portée et non une dépendance), les états sont : 11 non justifiée, 6 mesure sur cible requise, 1 décision d'exploitation. Aucune des 20 n'est `preuve importée` au total : trois d'entre elles ont des facettes `preuve importée` (HYP-08, HYP-09, HYP-13) mais aussi des facettes plus faibles.

## 2. Les 20 hypothèses du catalogue

| ID | Énoncé exact (catalogue) | Nature | Portée (acteurs ; modes ; backends) | État | Circularité |
| --- | --- | --- | --- | --- | --- |
| HYP-01 | Un canal QUIC/mTLS honnête lie la livraison authentifiée à sa connexion et à l'identité TLS vérifiée tant que ses conditions de sécurité tiennent. | tiers | Orion, Helios ; ml_kem, static_psk ; n/a | non justifiée | non_circulaire |
| HYP-02 | Une signature ML-DSA honnête ne se forge pas sans la capacité de signature correspondante, dans le modèle et la fenêtre retenus. | cryptographique | Orion, Helios, CA-PQ ; ml_kem, static_psk ; n/a | non justifiée | non_circulaire |
| HYP-03 | ML-KEM protège le secret partagé sous les conditions retenues de génération, d'encapsulation, de décapsulation et de divulgation. | cryptographique | Orion, Helios ; ml_kem ; n/a | non justifiée | non_circulaire |
| HYP-04 | Les valeurs fraîches honnêtes sont symboliquement distinctes pour les portées déclarées. | cryptographique | Orion, Helios ; ml_kem, static_psk ; n/a | non justifiée | partielle_a_borner |
| HYP-05 | Une écriture durable, reconnue comme telle par le contrat de persistance, survit à un redémarrage ordinaire. | stockage | Orion, Helios ; ml_kem, static_psk ; linux, wgnt | mesure sur cible requise | non_circulaire |
| HYP-06 | Une opération de nettoyage qui reste exécutable finit par être planifiée sous les conditions d'ordonnancement retenues. | exploitation | Orion, Helios ; ml_kem, static_psk ; linux, wgnt | non justifiée | partielle_a_borner |
| HYP-07 | Le profil adversaire exerce les capacités réseau et les droits définis pour le scénario. | réseau | adversaire ; ml_kem, static_psk ; n/a | non justifiée | non_hypothese_renvoyee |
| HYP-08 | Sous les conditions de sécurité WireGuard retenues, le tunnel authentifie son pair et protège l'intégrité et le rejeu de ses données. | tiers | Orion, Helios ; ml_kem, static_psk ; linux, wgnt | mesure sur cible requise | non_circulaire |
| HYP-09 | Un handshake WireGuard réussi utilise les clés et le PSK effectivement sélectionnés par WireGuard pour ce handshake. | tiers | Helios, Orion ; ml_kem, static_psk ; linux, wgnt | mesure sur cible requise | non_circulaire |
| HYP-10 | La confirmation hors bande honnête identifie l'ancre opérateur attendue indépendamment du canal de fichiers. | exploitation | opérateur, Orion ; ml_kem, static_psk ; n/a | décision d'exploitation | non_circulaire |
| HYP-11 | Les limites de contrôle local et de lecture ou modification de l'état protégé suivent le scénario retenu. | plateforme | Orion, Helios ; ml_kem, static_psk ; linux, wgnt | mesure sur cible requise | partielle_a_borner |
| HYP-12 | Les propriétés de résistance aux collisions des empreintes sont celles du modèle retenu. | cryptographique | Orion, Helios ; ml_kem, static_psk ; n/a | non justifiée | non_circulaire |
| HYP-13 | HMAC possède la propriété retenue pour l'engagement statique ou la preuve de possession, pour une clé de distribution et de confidentialité déclarées. | cryptographique | Orion, Helios ; static_psk, ml_kem ; n/a | non justifiée | non_circulaire |
| HYP-14 | HKDF possède la propriété d'extraction et de séparation retenue avec un secret d'entrée satisfaisant les conditions déclarées. | cryptographique | Orion, Helios ; ml_kem ; n/a | non justifiée | non_circulaire |
| HYP-15 | Les horloges et compteurs satisfont les bornes d'erreur, de suspension et de réinitialisation déclarées par le modèle. | horloge | Orion, Helios, backend ; ml_kem, static_psk ; linux, wgnt | mesure sur cible requise | partielle_a_borner |
| HYP-16 | Le réseau et le backend redeviennent disponibles selon les conditions de progression déclarées. | réseau | Orion, Helios ; ml_kem, static_psk ; linux, wgnt | non justifiée | partielle_a_borner |
| HYP-17 | Dans le scénario de déchiffrement tardif, l'adversaire obtient les captures et les capacités classiques déclarées aux instants spécifiés. | réseau | adversaire quantique ; ml_kem, static_psk ; linux, wgnt | non justifiée | non_hypothese_renvoyee |
| HYP-18 | Le backend expose les observations, les acquittements et les échecs selon le contrat d'interface retenu. | tiers | Helios, Orion ; ml_kem, static_psk ; linux, wgnt | mesure sur cible requise | non_circulaire |
| HYP-19 | Les secrets tirés honnêtement, notamment le PSK statique, satisfont la distribution et l'entropie prévues dans l'argument cryptographique. | exploitation | opérateur, Orion, Helios ; static_psk, ml_kem ; n/a | non justifiée | partielle_a_borner |
| HYP-20 | Le secret X25519 d'une preuve d'enrôlement honnête reste inconnu sous les conditions cryptographiques et de divulgation déclarées. | cryptographique | Orion, opérateur ; ml_kem, static_psk ; n/a | non justifiée | non_circulaire |

### 2.1 Ce que chaque hypothèse exclut, et ce qui la retire

| ID | Exclut | Obligations qui en dépendent | MEN | Retirée par (capacités) |
| --- | --- | --- | --- | --- |
| HYP-01 | Ne dit rien de l'ALPN, de la reprise de session, du 0-RTT, de l'épinglage du nom (IDE-01), de la résolution de l'empreinte vers un pair (IDE-02) ni de la liaison TLS/PQ (IDE-03). Tombe avec la clé TLS d'un bout, avec une CA-TLS compromise ou avec un adversaire quantique différé sur l'échange TLS. | IDE-01, IDE-02, IDE-03, AUT-01, FRA-02, FRA-03, OBS-01, OBS-03, VIE-01 | MEN-06, MEN-08, MEN-09 | CAP-DISC-01, CAP-DISC-09, CAP-DISC-13, CAP-PQ-01 |
| HYP-02 | La liaison exacte des octets au message (FIL-02, AUT-01) n'est pas couverte. Tombe pour la clé ML-DSA divulguée de l'acteur concerné (client, gateway, CA-PQ, émetteur délégué). | AUT-01, AUT-02, AUT-03, IDE-03, IDE-04, ENR-03, ENR-06, ENR-08, FRA-02, FRA-03, VIE-04 | MEN-02, MEN-08, MEN-09, MEN-11 | CAP-DISC-02, CAP-DISC-10, CAP-DISC-12, CAP-DISC-14 |
| HYP-03 | La composition avec HKDF (CLE-01, CLE-02, HC-12). Ne dit rien du mode static_psk. Tombe avec la clé ML-KEM éphémère ou le secret partagé divulgués (transaction touchée). | CLE-01, CLE-02, CLE-05 | MEN-12, MEN-13 | CAP-DISC-07, CAP-DISC-08 |
| HYP-04 | Les collisions concrètes et le fournisseur d'aléa (CLE-04, CLE-06). Tombe avec l'état du DRBG divulgué ou dupliqué, ou l'aléa indisponible non fermé. | FRA-01, FRA-02, FRA-03, CLE-02, CLE-04, ENR-03 | MEN-09, MEN-12, MEN-23 | CAP-DISC-17, CAP-FLT-04 |
| HYP-05 | La restauration d'un instantané et l'altération hors contrat (MEN-26, CAP-STO-01, CAP-STO-02). Ne dit pas que l'ordre « durable avant signature » est respecté (ETAT-04). | ENR-04, ENR-05, ETAT-04, ETAT-07, ETAT-08, ETAT-09, VIE-07 | MEN-03, MEN-18, MEN-26 | CAP-STO-01, CAP-STO-02 |
| HYP-06 | L'existence d'un nettoyage exécutable (ETAT-05) et la convergence (VIE-08). Tombe avec l'arrêt du processus (relevant de CAP-FLT-01). | ETAT-05, VIE-08, VIE-05 | MEN-16, MEN-18 | CAP-FLT-01, CAP-HOST-01 |
| HYP-07 | Ne contient aucune capacité : elle renvoie au profil. Voir SPEC-ADVERSARY. | toutes (51) | tous (30) | - |
| HYP-08 | L'identification d'un pair à partir d'une VIP ou d'une interface (propriété de la frontière déployée, MEN-27) ; un PSK renouvelé ou dérivé (HC-03). | IDE-02, AUT-03, ETAT-03, VIE-01, VIE-04, VIE-09, OBS-05 | MEN-20, MEN-21, MEN-27 | CAP-DISC-03, CAP-DISC-11, CAP-DISC-05, CAP-DISC-04 |
| HYP-09 | Ne rattache aucun handshake observé par Helios à un candidat (catalogue l.182 et l.195-200). Contenu candidat de H-ETAT03-<backend>-<mode> avec IMP-01 et IMP-02. | ETAT-03, AUT-03, VIE-06, VIE-02, CLE-02 | MEN-13, MEN-15, MEN-30 | CAP-FLT-03, CAP-HOST-01 |
| HYP-10 | Le moment où le protocole l'exige et l'autorisation de l'invitation (ENR-01, ENR-02). Tombe avec CAP-OOB-01. | ENR-01, ENR-02, ENR-06 | MEN-01 | CAP-OOB-01, CAP-HOST-04 |
| HYP-11 | Ne dit pas quel scénario s'applique : le scénario est un profil (ADV-STORE-READ, ADV-STORE-WRITE, ADV-HOST-*). Tombe avec CAP-HOST-01, CAP-HOST-02, CAP-STO-02. | ENR-04, ENR-07, ETAT-04, ETAT-07, ETAT-08, ETAT-09, CLE-05, OBS-05 | MEN-24, MEN-26 | CAP-HOST-01, CAP-HOST-02, CAP-STO-02, CAP-DISC-18, CAP-DISC-20 |
| HYP-12 | Le découpage et la canonisation des octets (FIL-02) et l'unicité des empreintes au chargement (IDE-02, HC-11). | IDE-02, IDE-03, IDE-04, ENR-02, ENR-06, FIL-02 | MEN-04, MEN-06, MEN-10 | - |
| HYP-13 | La séparation des usages de la clé (HC-15). Tombe avec le PSK statique divulgué (CAP-DISC-04). | CLE-03, ENR-03, OBS-01 | MEN-02, MEN-14 | CAP-DISC-04 |
| HYP-14 | L'accord sur les entrées, le domaine et la portée par session (CLE-01, CLE-02). Ne dit rien de HKDF face à un adversaire quantique (HC-18) ni de l'enchaînement KEM puis extracteur (HC-12). | CLE-01, CLE-02, CLE-05 | MEN-12, MEN-13 | CAP-DISC-08 |
| HYP-15 | Les comparaisons et garanties de délai elles-mêmes (FRA-04, VIE-03). Tombe avec CAP-TIME-02 et CAP-TIME-03 (hôte compromis) ; CAP-TIME-04 reste dans l'hypothèse. | FRA-04, FRA-01, ENR-02, IDE-03, IDE-04, VIE-03, VIE-06, VIE-07, OBS-03, FIL-03 | MEN-07, MEN-19 | CAP-TIME-02, CAP-TIME-03, CAP-TIME-04 |
| HYP-16 | Que le client se reconnecte ou que le tunnel soit sain. Une sûreté sans disponibilité est un résultat distinct. Tombe avec CAP-NET-01 (partition permanente), CAP-FLT-01, CAP-RES-05. | VIE-05, VIE-07, VIE-08, ETAT-05, ETAT-06 | MEN-16, MEN-19, MEN-25, MEN-30 | CAP-NET-01, CAP-FLT-01, CAP-RES-05 |
| HYP-17 | Renvoie au profil ADV-HNDL (SPEC-ADVERSARY, CAP-PQ-01) ; ne fixe ni horizon ni portée. | CLE-02, CLE-05 | MEN-13, MEN-28 | - |
| HYP-18 | Qu'une observation précise atteste l'usage du candidat de la transaction courante : c'est le résultat recherché (catalogue l.195-200). | ETAT-02, ETAT-03, ETAT-05, ETAT-08, AUT-03, VIE-04, VIE-06, VIE-09 | MEN-15, MEN-16, MEN-30 | CAP-FLT-03 |
| HYP-19 | La fermeture en cas d'échec d'aléa (CLE-04, CLE-06). Ne dit pas que la distribution est uniforme pour une clé que l'opérateur tire lui-même hors pipeline. | CLE-03, CLE-04, CLE-06 | MEN-12, MEN-14 | CAP-DISC-04, CAP-DISC-17 |
| HYP-20 | La validation des entrées et la liaison de la preuve à la demande (ENR-03, FIL-01). Hors protection post-quantique : X25519 est classique. | ENR-03 | MEN-02, MEN-04 | CAP-DISC-15 |

Les listes d'obligations et de MEN sont une lecture du producteur, fondée sur la colonne « portée » du catalogue et la nature des obligations ; les lots PROP les confirment ou les corrigent.

### 2.2 Facettes de justification

| HYP | Facette | État | Source (CMP-01) | Ce qui est établi | Écart de portée |
| --- | --- | --- | --- | --- | --- |
| HYP-01 | Authentification mutuelle et liaison de la livraison à la connexion (TLS 1.3) | non justifiée | S39 (résumé seulement) : source à lire (renvoi CMP-02) | Aucune source lue : l'analyse du handshake TLS 1.3 est listée par CMP-01 au niveau résumé seulement (S39). | Pas de source primaire lue ; la norme de TLS 1.3 n'est pas dans le corpus CMP-01. |
| HYP-01 | Paramètres effectifs de la pile (ALPN, reprise, 0-RTT, version) | non justifiée | - | Aucun : relève de la clause d'interface IMP-35 (SPEC-INTERFACES) et de l'audit du Rust (RUST-10). | Aucune lecture du code ni de la configuration de la pile. |
| HYP-02 | Infalsifiabilité de ML-DSA-87 (SUF-CMA) ; en symbolique, signature parfaite | non justifiée | S02 (consultée) : relayée par CMP-01, non relue par ce lot | La norme affiche l'intention SUF-CMA (« designed to be ») ; aucune réduction lue (NOTIONS G12). | Norme, pas preuve ; réduction de sécurité non lue. |
| HYP-03 | Confidentialité du secret partagé (IND-CCA2) de ML-KEM-1024 | non justifiée | S01 (consultée, §3.2, §3.3, Tables 2-3) : relayée par CMP-01, non relue par ce lot; S24 (résumé seulement) : source à lire (renvoi CMP-02); S26 (résumé seulement) : source à lire (renvoi CMP-02); S28 (résumé seulement) : source à lire (renvoi CMP-02); S29 (résumé seulement) : source à lire (renvoi CMP-02) | FIPS 203 §3.2 : « ML-KEM is believed to satisfy IND-CCA2 » ; §3.3 : « is an IND-CCA2-secure KEM » ; ML-KEM-1024 catégorie 5. Preuves de la transformation FO : résumés seulement (S24 à S29). Écart entre les preuves de Kyber et le ML-KEM normalisé (G10). | Norme, pas preuve : croyance affichée ; preuves FO non lues ; ML-KEM normalisé différent de Kyber 2018. |
| HYP-04 | Distinction symbolique des valeurs fraîches (convention de modélisation) | non justifiée | - | Convention de modélisation des outils (valeur fraîche) ; aucune justification n'est offerte au niveau du modèle. | Le passage au concret (probabilité de collision, DRBG) est l'objet de CLE-04, CLE-06, HC-08 et HC-10. |
| HYP-04 | Entropie et unicité réelles du fournisseur d'aléa | non justifiée | - | Aucun audit lu (RUST-07, CLE-06) ; le contrat exige 256 bits de force et l'échec ferme (§4.3). | Aucune lecture du Rust. |
| HYP-05 | Une écriture suivie de sa synchronisation survit à un redémarrage ordinaire (fsync, répertoire, FS réel) | mesure sur cible requise | - | AUD-08 lit la synchronisation fichier et répertoire dans le code (écart D-07 retiré) : c'est une lecture du code, pas une garantie du système de fichiers. Aucun essai (EXP-06). | Aucune cible disponible ; garanties du FS, de l'OS et du TPM non mesurées. |
| HYP-06 | Équité faible sur les opérations de nettoyage exécutables | non justifiée | - | Condition d'équité du modèle ; aucune justification physique. | L'ordonnanceur réel n'est pas lu. |
| HYP-07 | Le profil adversaire exerce les capacités réseau et droits définis pour le scénario | non justifiée | - | Définition du modèle d'adversaire, non une propriété du monde. Portée par adversary.yaml (profils, capacités, instants). | Rien à justifier au sens d'une preuve importée ; l'état « non justifiée » signale qu'aucune justification n'est offerte. |
| HYP-08 | Authentification du pair et secret des clés de session de Noise IKpsk2 avec Q secret frais fixé par paire (symbolique) | preuve importée | S16 (consultée (partielle), §3.1.5, §3.2.6, Lemmes 1 à 7) : relayée par CMP-01, non relue par ce lot | S16 §3.1.5 et §3.2.6 : si Q n'est pas compromis, accord de clé et secret des clés de session même si Si, Sr, Ei, Er sont compromis ; Lemmes 1 à 7 (accord, secret, unicité). Modèle symbolique Tamarin, chiffrement et hachage parfaits. | Q fixe par paire, tiré frais : pas de PSK dérivé ni renouvelé (HC-03). Confidentialité du trafic non couverte (Lemme 4 : clés). |
| HYP-08 | Sécurité computationnelle classique de WireGuard avec PSK uniforme tiré une fois | preuve importée | S18 (consultée (partielle), chap. 1 et 4) : relayée par CMP-01, non relue par ce lot | S18 chap. 4 « Session Cleanness » : si le PSK est utilisé et non compromis, le protocole est sûr ; sinon Gap-DH ; ROM pour HMAC-BLAKE2s ; sécurité de type ACCE. | Adversaire quantique, PSK non uniforme ou renouvelé non couverts. |
| HYP-08 | Fidélité des backends réels (noyau Linux, WireGuard-NT) au protocole analysé | mesure sur cible requise | - | Aucun : les analyses portent sur le protocole, pas sur ces implémentations. | Aucune cible disponible. |
| HYP-09 | Mélange du PSK dans le handshake Noise IKpsk2 (protocole) | preuve importée | S16 (consultée (partielle), §3.1.5, §3.2.6) : relayée par CMP-01, non relue par ce lot; S14 (consultée (partielle), §9.2, §9.4) : relayée par CMP-01, non relue par ce lot | S16 §3.1.5 : jeton psk en fin de message 2, MixKeyAndHash ; S14 §9.2, §9.4 (cadre Noise) ; WireGuard IKpsk2 (S15 §5.4, relayé). | Protocole seulement. |
| HYP-09 | Le backend utilise le PSK effectivement posé pour un handshake donné (rekeys, session en cours, instant d'effet de la pose) | mesure sur cible requise | - | Aucun : AUD-08 D-03 relève que le backend porte l'ancien PSK pendant l'intervalle entre la lecture de référence et la pose ; l'effet de configure_interface n'est pas lu (D-34). | Aucune cible ; EXP-01 à EXP-04 (protocoles, verdict ouvert). |
| HYP-10 | L'opérateur lit et confirme l'empreinte attendue, indépendamment du canal de fichiers | décision d'exploitation | - | Le contrat : « La confiance initiale exige encore un humain » ; la valeur dépend d'un opérateur qui lit réellement l'empreinte (§21, ligne citée dans CAP-OOB-01). | Décision d'exploitation et non preuve ; aucun contrôle technique. |
| HYP-11 | Protection de l'état local par l'OS (comptes, droits, TPM, DPAPI) | mesure sur cible requise | - | Aucun : le contrat renvoie aux garanties de l'OS, du TPM et des bibliothèques (OBS-05, EXP-08). | Aucune cible disponible ; DPAPI non exercé en WSL2 (contrat §21). |
| HYP-11 | Frontière du scénario d'accès (copie, processus, droits, écriture arbitraire, pannes ordinaires) | décision d'exploitation | - | Définie par le profil adverse du scénario (SPEC-ADVERSARY). | - |
| HYP-12 | Résistance aux collisions de SHA-256 sur les empreintes | non justifiée | - | Aucune source dans CMP-01 : source à lire (CMP-02). | Aucune source primaire lue ni listée. |
| HYP-13 | HMAC comme MAC infalsifiable (preuve de possession X25519/HMAC, ENR-03) | preuve importée | S08 (consultée (partielle : résumé et théorème 4.1), Théorème 4.1) : relayée par CMP-01, non relue par ce lot; S07 (consultée) : relayée par CMP-01, non relue par ce lot | S08 Théorème 4.1 : NMAC est un MAC sûr si la compression à clé est un MAC et si le hachage itéré à clé est faiblement résistant aux collisions ; HMAC présenté comme variante à clé unique (repère de section non vérifié par CMP-01). S07 (RFC 2104) pour la construction. | MAC, pas PRF ; hypothèse de collision faible que S09 supprime ; HMAC-SHA-256 concret non traité. |
| HYP-13 | HMAC comme PRF (corrélation des engagements statiques, CLE-03) | non justifiée | S09 (résumé seulement) : source à lire (renvoi CMP-02); S10 (résumé seulement) : source à lire (renvoi CMP-02); S12 (résumé seulement) : source à lire (renvoi CMP-02) | PRF de HMAC : S09, S10, S12 au niveau résumé seulement. | Pas de source lue ; clé en position de message (swap-PRF) non traitée. |
| HYP-13 | HMAC comme engagement lié à la transaction (hiding, binding) | non justifiée | S47 (introuvable) : source à lire (renvoi CMP-02) | Aucune définition ni résultat trouvés ; S47 introuvable (NOTIONS G5). | Aucune source primaire. |
| HYP-14 | Extraction (indistinguabilité de l'uniforme pour un IKM de min-entropie suffisante) | non justifiée | S06 (résumé seulement) : source à lire (renvoi CMP-02); S05 (consultée, §2.2, §3.1, §3.4) : relayée par CMP-01, non relue par ce lot | Krawczyk (S06) : définition des KDF fondée sur les extracteurs ; résumé seulement. RFC 5869 : informatif, aucun théorème. | Sel contenant des nonces fournis par un pair éventuellement malveillant : exigence d'authentification des nonces (S05 §3.4), rien sur ce pair. |
| HYP-14 | Séparation de domaines par info | non justifiée | S05 (consultée, §3.2) : relayée par CMP-01, non relue par ce lot; S04 (consultée (partielle), §5.1) : relayée par CMP-01, non relue par ce lot | Usage normatif (S05 §3.2, S04 §5.1) ; aucun théorème lu (G9). | HKDF-SHA-512 différent de HMAC-BLAKE2s des modèles WireGuard. |
| HYP-14 | HKDF et HMAC-SHA-512 face à un adversaire quantique | non justifiée | S13 (résumé seulement) : source à lire (renvoi CMP-02) | S13 : HMAC et NMAC en QROM, résumé seulement ; rien sur l'extraction (G8). | Aucun résultat sur HKDF quantique. |
| HYP-15 | Bornes d'erreur, de suspension et de remise à zéro déclarées par le modèle | décision d'exploitation | - | Paramètres du modèle (dérive ±30 s du contrat, seuils) fixés par le résultat. | - |
| HYP-15 | Comportement réel des horloges, de la suspension et des compteurs d'octets sur cible | mesure sur cible requise | - | Aucun : sémantique de suspension de l'horloge monotone du Rust non déterminable par lecture (AUD-08 D-14) ; horodatage du dernier handshake du backend à observer (D-33). | Aucune cible disponible. |
| HYP-16 | Le réseau et le backend redeviennent disponibles selon des conditions de progression déclarées | non justifiée | - | Condition de progression du modèle, aucune justification. | Aucune. |
| HYP-17 | L'adversaire obtient les captures et les capacités classiques déclarées aux instants spécifiés | non justifiée | - | Définition du scénario ; portée par CAP-PQ-01, CAP-NET-03, CAP-NET-05. | Rien à justifier. |
| HYP-18 | Le backend expose observations, acquittements et échecs selon le contrat d'interface retenu (IFC-04) | mesure sur cible requise | - | Aucun : le contrat d'interface IFC-04 est à écrire (SPEC-INTERFACES) ; le Rust lit deux valeurs optionnelles de type SystemTime (AUD-08 D-01, D-33). | Aucune cible disponible ; Q-01 ouverte. |
| HYP-19 | Le PSK statique est tiré hors bande avec l'entropie prévue (32 octets, pipeline §4.3) | décision d'exploitation | - | Le contrat : les interdictions ne sont pas toutes vérifiables par le code ; « le reste est une exigence de génération, portée par l'outillage » (§9.1). | Aucun contrôle technique au-delà de la longueur. |
| HYP-19 | Conformité du pipeline DRBG du fournisseur (instanciation, reseed, force 256 bits) | non justifiée | S01 (consultée, §3.3, Table 2) : relayée par CMP-01, non relue par ce lot | FIPS 203 §3.3 exige un aléa approuvé de force 256 bits (norme, pas preuve) ; aucune lecture du fournisseur. | Audit RUST-07 non fait. |
| HYP-20 | Difficulté de X25519 (Gap-DH) pour la clé éphémère de l'invitation | non justifiée | S18 (consultée (partielle), chap. 4) : relayée par CMP-01, non relue par ce lot | S18 emploie Gap-DH sur Curve25519 comme hypothèse du modèle, non comme résultat ; aucun résultat contre un adversaire quantique. | Hypothèse d'un modèle, non une preuve. |
| HYP-20 | Entropie de la clé éphémère d'invitation | non justifiée | - | Règle de reseed qui n'énumère pas X25519 (IMP-26, HC-08). | Audit RUST-09 non fait. |

### 2.3 Ambiguïtés de formulation de chaque hypothèse

- **HYP-01** : « tant que ses conditions de sécurité tiennent » ne dit pas lesquelles : les conditions sont les ancres et capacités TLS supposées intactes, à fixer par résultat. « canal honnête » : le canal est honnête pour ses deux bouts honnêtes seulement.
- **HYP-02** : « dans le modèle et la fenêtre retenus » : la fenêtre n'est pas définie (nombre de signatures, durée de vie de la clé). À préciser par résultat. « honnête » qualifie la signature, pas le signataire.
- **HYP-03** : « sous les conditions retenues » : génération (aléa de force 256 bits, §4.3), encapsulation, décapsulation, divulgation ne sont pas énumérées. « requêtes adverses admises » : décapsulation de chiffrés choisis (CCA) ou passive (CPA) non tranchée.
- **HYP-04** : « pour les portées déclarées » : portée (connexion, gateway, redémarrage) non écrite ; HC-10 l'étend aux duplications d'état. « symboliquement distinctes » : distinct deux à deux, ou distinct de toute valeur de l'adversaire ?
- **HYP-05** : « reconnue comme telle par le contrat de persistance » : ce contrat est la clause IFC-05 (SPEC-INTERFACES), non encore acceptée ; AMB-30 distingue l'appel de synchronisation (événement) de la durabilité réelle (cette hypothèse). « redémarrage ordinaire » : arrêt du processus, coupure de courant ? AMB-30 en sépare trois classes.
- **HYP-06** : « sous les conditions d'ordonnancement retenues » : l'équité (faible ou forte) n'est pas nommée. « reste exécutable » : sans définition d'une action activée.
- **HYP-07** : HYP-07 est une définition : tout résultat cite un identifiant de profil (ADV-xx) plutôt que HYP-07. Proposition au relecteur : HYP-07 est portée par SPEC-ADVERSARY. « la perte, le retard et les répétitions restent représentables » : CAP-NET-01, CAP-TIME-01.
- **HYP-08** : « sous les conditions de sécurité WireGuard retenues » : lesquelles (Q non compromis, clés statiques non divulguées) n'est pas écrit. « protège l'intégrité et le rejeu » : fenêtre de rejeu de WireGuard non nommée.
- **HYP-09** : « les clés et le PSK effectivement sélectionnés par WireGuard pour ce handshake » : la sélection dépend du moment de la reconfiguration du pair (ancien PSK jusqu'à la prise d'effet) : non dit. « réussi » : handshake complet côté Helios, ou côté pair seulement ?
- **HYP-10** : « honnête » : l'opérateur n'est ni trompé ni malveillant ; ce n'est pas tout à fait CAP-HOST-04 (malveillant) ni CAP-OOB-01 (trompé). « indépendamment du canal de fichiers » : un second canal est supposé, sans le nommer.
- **HYP-11** : « suivent le scénario retenu » : cette hypothèse est mi-hypothèse (protection de l'OS) mi-définition (le scénario) : à séparer. « lecture ou modification » : la lecture et la modification d'un état protégé ont des conséquences différentes.
- **HYP-12** : « propriétés de résistance aux collisions » : résistance aux collisions, aux secondes préimages ou aux préimages ? Une empreinte épinglée emploie la seconde préimage ; une empreinte comparée à une table, la résistance aux collisions. « du modèle retenu » : modèle non nommé (ROM, standard, symbolique).
- **HYP-13** : « la propriété retenue » : MAC, PRF ou engagement : le catalogue demande de préciser ; trois facettes distinctes ici. « clé de distribution et de confidentialité déclarées » : le PSK statique sert aussi de PSK WireGuard (réutilisation de clé, HC-15).
- **HYP-14** : « la propriété d'extraction et de séparation retenue » : deux propriétés distinctes plus la variante quantique : trois facettes ici. « un secret d'entrée satisfaisant les conditions déclarées » : renvoi à HYP-03 et HC-12.
- **HYP-15** : « quelle horloge par acteur » : le catalogue demande de l'indiquer ; les comparaisons de validité de certificat n'ont aucune borne de synchronisation écrite (AUD-07 N-A06). « bornes déclarées par le modèle » : la borne est un paramètre, pas une constante du contrat.
- **HYP-16** : « éventuellement » : sans borne sauf pour un résultat temporel ; deux usages (vivacité, temps) mélangés. « les opérations qui aboutissent » : liste à fournir par résultat.
- **HYP-17** : « capacités classiques déclarées » : DEV-09 de SPEC-ADVERSARY (lecture de « classique »). « aux instants spécifiés » : horizon H non fixé (OUV-03 de SPEC-ADVERSARY).
- **HYP-18** : « selon le contrat d'interface retenu » : trois lectures nommées (AMB-01 L1/L5 permissif, L2 strict, L3 implémentation). « remises à zéro possibles » : réinitialisation de l'observation à la recréation du pair non dite (AMB-01 L4, L5, L6).
- **HYP-19** : « notamment le PSK statique » : la liste des secrets tirés est portée par IMP-26 et HC-08 (une hypothèse par clé). « la distribution et l'entropie prévues dans l'argument » : l'argument cryptographique n'existe pas encore (CMP-02).
- **HYP-20** : « les conditions cryptographiques et de divulgation déclarées » : conditions non listées ; CAP-DISC-15 et ADV-INV-KEY donnent la divulgation. « reste inconnu » : jusqu'à la consommation de l'invitation, ou toujours ?

### 2.4 Dépendances entre hypothèses, lots importateurs

| HYP | Dépend de | Lots importateurs (modèles et propriétés) | Lots de mesure |
| --- | --- | --- | --- |
| HYP-01 | HYP-12 | PROP-FRA, PROP-IDE, PROP-OBS, PROP-VIE, TAM-02, TAM-03, TAM-04, TAM-05, TAM-07, TAM-09, TAM-10, TAM-11, TAM-FRA-02, TIM-10, TLA-02, TLA-08, TLA-09, TLA-11 | - |
| HYP-02 | - | PROP-ENR, PROP-FRA, PROP-IDE, PROP-VIE, TAM-01, TAM-02, TAM-03, TAM-04, TAM-05, TAM-07, TAM-09, TAM-10, TAM-FRA-02, TLA-02, TLA-04, TLA-06, TLA-08, TLA-10 | - |
| HYP-03 | - | CMP-02, CMP-03, PROP-CLE, TAM-03, TAM-06, TAM-07, TAM-12 | - |
| HYP-04 | - | CMP-02, CMP-03, PROP-CLE, PROP-ENR, PROP-FRA, TAM-01, TAM-05, TAM-06, TAM-07, TAM-09, TAM-12, TAM-FRA-02, TIM-01, TLA-02 | - |
| HYP-05 | HYP-11 | PROP-ENR, PROP-ETAT, PROP-VIE, TAM-01, TAM-09, TIM-08, TLA-04, TLA-06, TLA-07, TLA-08, TLA-12 | EXP-06 |
| HYP-06 | HYP-16 | PROP-ETAT, PROP-VIE, TIM-08, TLA-05, TLA-10, TLA-12 | - |
| HYP-07 | - | CMP-02, CMP-03, CMP-05, PROP-CLE, PROP-ENR, PROP-ETAT, PROP-FRA, PROP-IDE, PROP-OBS, PROP-VIE, TAM-01, TAM-02, TAM-03, TAM-04, TAM-05, TAM-06, TAM-07, TAM-08, TAM-09, TAM-10, TAM-11, TAM-12, TAM-FRA-02, TIM-01, TIM-02, TIM-03, TIM-04, TIM-05, TIM-06, TIM-07, TIM-08, TIM-09, TIM-10, TLA-01, TLA-02, TLA-03, TLA-04, TLA-05, TLA-06, TLA-07, TLA-08, TLA-09, TLA-10, TLA-11, TLA-12 | - |
| HYP-08 | - | CMP-05, PROP-ETAT, PROP-IDE, PROP-OBS, PROP-VIE, TAM-02, TAM-07, TAM-10, TIM-06, TLA-03, TLA-04, TLA-08, TLA-09, TLA-10 | EXP-01, EXP-02, EXP-03, EXP-04, EXP-08, EXP-09 |
| HYP-09 | HYP-08 | CMP-02, CMP-03, CMP-05, PROP-CLE, PROP-ETAT, PROP-IDE, PROP-VIE, TAM-06, TAM-07, TAM-10, TAM-12, TIM-05, TIM-06, TLA-03, TLA-04, TLA-09, TLA-10 | EXP-01, EXP-02, EXP-03, EXP-04 |
| HYP-10 | - | PROP-ENR, TAM-01, TLA-06 | - |
| HYP-11 | - | PROP-CLE, PROP-ENR, PROP-ETAT, PROP-OBS, TAM-01, TAM-06, TAM-09, TLA-04, TLA-06, TLA-07, TLA-08 | EXP-06, EXP-08 |
| HYP-12 | - | PROP-ENR, PROP-IDE, TAM-01, TAM-02, TAM-07, TAM-09, TLA-06, TLA-08 | - |
| HYP-13 | HYP-19 | CMP-02, PROP-CLE, PROP-ENR, PROP-OBS, TAM-01, TAM-08, TAM-11 | - |
| HYP-14 | HYP-03 | CMP-02, CMP-03, PROP-CLE, TAM-03, TAM-06, TAM-07, TAM-12 | - |
| HYP-15 | - | PROP-ENR, PROP-FRA, PROP-IDE, PROP-OBS, PROP-VIE, TAM-01, TAM-02, TAM-05, TAM-07, TAM-09, TIM-01, TIM-02, TIM-03, TIM-04, TIM-05, TIM-06, TIM-07, TIM-08, TIM-09, TIM-10, TLA-02, TLA-04, TLA-06, TLA-07, TLA-08, TLA-09, TLA-10, TLA-11, TLA-12 | EXP-04, EXP-11, EXP-12 |
| HYP-16 | - | PROP-ETAT, PROP-VIE, TAM-04, TIM-08, TLA-04, TLA-05, TLA-07, TLA-10, TLA-12 | - |
| HYP-17 | - | CMP-02, CMP-03, PROP-CLE, TAM-06, TAM-07, TAM-12 | - |
| HYP-18 | HYP-09 | CMP-05, PROP-ETAT, PROP-IDE, PROP-VIE, TAM-10, TIM-05, TIM-06, TLA-03, TLA-04, TLA-05, TLA-07, TLA-09, TLA-10 | EXP-01, EXP-02, EXP-03, EXP-04, EXP-05, EXP-06, EXP-09 |
| HYP-19 | - | CMP-02, PROP-CLE, TAM-08, TAM-11 | - |
| HYP-20 | HYP-19 | PROP-ENR, TAM-01 | - |

Lots importateurs : tout lot TAM, TLA, TIM, CMP ou PROP du registre dont une obligation figure dans « obligations qui en dépendent » (lecture du producteur, identifiants contrôlés contre `TASK-REGISTRY.yaml`). Lots de mesure : lots EXP du même critère, pour les hypothèses à facette « mesure sur cible requise ». Seul TAM-FRA-02 déclare déjà ses hypothèses dans le registre (HYP-01, HYP-02, HYP-04, HYP-07, HYP-15).

## 3. Hypothèses candidates (propositions `HC-nn`, jamais ajoutées au catalogue)

Issues de `gate.yaml` (IMP-03, 06, 09, 10, 20, 23, 24, 26, 30, 33), des écarts D-44 et D-49, et des 13 trous de `NOTIONS.md` (G1 à G13). Chacune porte : énoncé, raison, ce qui la justifierait, ce qu'on obtient sans elle, test de circularité.

| ID | Nature | Origine | État proposé | Circularité | Énoncé |
| --- | --- | --- | --- | --- | --- |
| HC-01 (hypothese) | plateforme | IMP-03 | mesure sur cible requise | non_circulaire | Résolution et latence de publication de l'observation du backend |
| HC-02 (hypothese) | plateforme | IMP-06, NOTIONS G13 | mesure sur cible requise | non_circulaire | Cadence des handshakes d'un pair négocié sous keep-alive de 25 s |
| HC-03 (hypothese) | cryptographique | IMP-09, NOTIONS G1, NOTIONS G4 | non justifiée | non_circulaire | Le PSK qui change sur une même paire WireGuard est couvert par l'analyse de sécurité de WireGuard |
| HC-04 (hypothese) | cryptographique | IMP-10, NOTIONS G11 | non justifiée | non_circulaire | ML-KEM lie le chiffré au secret partagé |
| HC-05 (hypothese) | stockage | IMP-20 | mesure sur cible requise | partielle_a_borner | Durabilité du magasin de profils d'Orion |
| HC-06 (hypothese) | plateforme | IMP-23 | mesure sur cible requise | non_circulaire | La somme du temps de pose d'Orion et du délai de confirmation tient sous l'idle timeout QUIC |
| HC-07 (limite) | exploitation | IMP-24 | décision d'exploitation | non_circulaire | Les clients légitimes ne partagent pas une adresse source au-delà du budget de 8 négociations par minute |
| HC-08 (hypothese) | cryptographique | IMP-26 | non justifiée | non_circulaire | Reseed avant la génération des clés X25519 d'invitation et de la clé WireGuard cliente |
| HC-09 (hypothese) | exploitation | IMP-30 | décision d'exploitation | partielle_a_borner | Une seule instance de heliosd pilote le plan de données, sans écrivain concurrent non sérialisé |
| HC-10 (hypothese) | plateforme | IMP-33 | non justifiée | non_circulaire | L'état du DRBG n'est pas dupliqué par restauration d'instantané, clone ou reprise après suspension |
| HC-11 (hypothese) | exploitation | AUD-08 D-44, AUD-08 D-49, AUD-GATE rust_divergences | non justifiée | circulaire_refusee | Les empreintes TLS et PQ chargées sont toutes distinctes |
| HC-12 (hypothese) | cryptographique | NOTIONS G1b, NOTIONS M2 | non justifiée | non_circulaire | Le secret partagé ML-KEM satisfait les conditions d'entrée de HKDF-Extract |
| HC-13 (hypothese) | cryptographique | NOTIONS G2, NOTIONS G7, AMB-41 L2 | non justifiée | circulaire_refusee | L'adversaire quantique ne déchiffre pas le trafic WireGuard capturé tant que le PSK ml_kem reste secret |
| HC-14 (hypothese) | réseau | NOTIONS G3, AUD-07 ND-14 | non justifiée | non_hypothese_renvoyee | Ordre des divulgations successives |
| HC-15 (hypothese) | cryptographique | NOTIONS G5, HYP-13 | non justifiée | non_circulaire | Le PSK statique employé comme clé HMAC de l'engagement reste pseudo-aléatoire malgré son second usage comme PSK WireGuard |
| HC-16 (hypothese) | cryptographique | NOTIONS G6 | non justifiée | circulaire_refusee | La composition entre l'échange de clé et le handshake WireGuard est sûre |
| HC-17 (hypothese) | cryptographique | NOTIONS G7, DEV-09 | non justifiée | non_circulaire | ChaCha20-Poly1305 conserve la confidentialité face à un adversaire quantique |
| HC-18 (hypothese) | cryptographique | NOTIONS G8 | non justifiée | non_circulaire | HKDF-SHA-512 et HMAC-SHA-512 résistent à l'adversaire quantique |
| HC-19 (hypothese) | cryptographique | NOTIONS G9 | non justifiée | non_circulaire | Les sorties de HKDF-Expand sous des info distincts sont indépendantes |
| HC-20 (hypothese) | cryptographique | NOTIONS G10 | non justifiée | non_circulaire | ML-KEM normalisé (FIPS 203) hérite des preuves de Kyber et de la transformation FO |
| HC-21 (hypothese) | cryptographique | NOTIONS G12 | non justifiée | non_circulaire | ML-DSA-87 est fortement infalsifiable (SUF-CMA) dans le modèle retenu |

### HC-01 — Résolution et latence de publication de l'observation du backend

- **Énoncé.** (a) La résolution de l'observation du backend distingue deux handshakes consécutifs du même pair : un handshake postérieur à la référence produit une valeur strictement supérieure, même dans la même unité de temps ; (b) un handshake abouti est publié dans un délai borné, inférieur à la marge du délai de confirmation de 45 s.
- **Pourquoi nécessaire.** Condition de non-vacuité de l'antécédent d'ETAT-03 : le commit exige une séquence strictement supérieure. Si deux handshakes rapprochés portent la même valeur brute, ou si la publication tarde, le commit échoue (faux négatif, sûr) et le chemin nominal et le renouvellement deviennent inatteignables pour ces traces. Le retard de publication touche aussi la sûreté par la fraîcheur (AMB-03).
- **Ce qui la justifierait.** Mesure sur cible, par backend : résolution de last_handshake, délai de publication, deux handshakes à moins d'une unité (EXP-01, EXP-02, EXP-04).
- **Sans elle.** Sans elle : l'exécution nominale d'ETAT-03 peut être inatteignable (vide) ; avec un contrat permissif (retard non borné), le contre-exemple de fraîcheur est attendu et rapporté « contredite dans le modèle » (DEC-11).
- **Circularité (non_circulaire).** Condition sur la granularité de l'observable : elle ne dit rien de l'appartenance du handshake au candidat ni du commit. Ne contient pas ETAT-03.

### HC-02 — Cadence des handshakes d'un pair négocié sous keep-alive de 25 s

- **Énoncé.** Pour un pair négocié dont la gateway pose un keep-alive de 25 s, tant que le pair répond, l'intervalle maximal entre deux handshakes aboutis, augmenté de la période d'observation (10 s) et de la latence de lecture du backend, reste inférieur à 150 s (seuil d'Orion) et à 300 s (seuil de la gateway), sur le noyau Linux et sur WireGuard-NT.
- **Pourquoi nécessaire.** Les deux seuils de vivacité lisent l'âge du dernier handshake. Si un tunnel sain peut rester plus de 150 s sans handshake, Orion renégocie un tunnel sain ; au-dessus de 300 s la gateway détruit un PSK vivant. Marge côté Orion peut-être nulle (réserve de revue, calcul à partir des valeurs écrites).
- **Ce qui la justifierait.** Mesure sur cible : cadence réelle des rekeys et handshakes des deux backends, section de temporisation de WireGuard (S15, non lue, G13).
- **Sans elle.** Sans elle : VIE-06 et VIE-07 sont instruites avec des seuils déclenchables par un tunnel sain ; les résultats portent la marge effective.
- **Circularité (non_circulaire).** Hypothèse sur la cadence d'un composant tiers. VIE-06 (retrait à 300 s, récupération) en dépend sans la contenir et reste fausse si la récupération est mal bornée. Si la marge est nulle l'hypothèse peut être fausse : le résultat affiche la marge.

### HC-03 — Le PSK qui change sur une même paire WireGuard est couvert par l'analyse de sécurité de WireGuard

- **Énoncé.** Les résultats de sécurité invoqués pour WireGuard avec PSK s'appliquent à une paire dont le PSK est renouvelé (rekey de session, renouvellement à 80 % de 24 h, rollback vers l'ancien PSK) et dérivé d'une KDF au lieu d'être tiré uniformément une fois par paire.
- **Pourquoi nécessaire.** La protection du premier handshake et l'isolation entre transactions reposent sur des modèles de WireGuard où le PSK est un secret frais fixé par paire (S16, S18, S20). Le protocole change ce secret à chaque transaction sur une paire qui garde ses clés statiques.
- **Ce qui la justifierait.** Une réduction ou un argument de composition lu et relu (CMP-03, CMP-04) ; aucune source lue ne la fait (S15 §5.2 évoque la rotation sans preuve, S22 la pratique).
- **Sans elle.** Sans elle : CLE-02 ne peut pas s'appuyer sur les résultats WireGuard ; elle reste ouverte. IMP-09 est importée avec sa réserve et ne décharge pas CLE-02 (AUD-GATE) ; elle reste ouverte sans revue spécialisée (DEC-13), la revue de CMP-04, CMP-05 et REV-COMP n'étant pas disponible.
- **Circularité (non_circulaire).** Hypothèse de composition sur un composant tiers. CLE-02 (confidentialité et isolation du protocole) reste à établir sous cette hypothèse avec HYP-03 et HYP-14 : elle ne l'implique pas seule. Importée avec sa réserve.

### HC-04 — ML-KEM lie le chiffré au secret partagé

- **Énoncé.** ML-KEM-1024, pour des clés honnêtes, lie le secret partagé au chiffré (liaison K-CT) : un chiffré différent de celui que la gateway a produit ne conduit pas au même secret chez Orion.
- **Pourquoi nécessaire.** Le contrat justifie l'exclusion du chiffré de `info` par sa liaison au secret ML-KEM et à la signature de la réponse. La deuxième justification suffit si ML-DSA est sûr ; la première est un présupposé que HYP-03 ne nomme pas. CMP-01 relève que ML-KEM est LEAK-BIND-K-CT mais non MAL-BIND (S31, résumé).
- **Ce qui la justifierait.** Source primaire sur la liaison de ML-KEM (S30, S31 : résumés seulement) ; CMP-02.
- **Sans elle.** Sans elle : l'accord CLE-01 repose sur la seule signature de la réponse (AUT-01) ; ce n'est pas faux, c'est moins redondant.
- **Circularité (non_circulaire).** Propriété de la primitive ; AUT-01 est l'accord injectif sur les messages signés, qui n'en est pas la reformulation.

### HC-05 — Durabilité du magasin de profils d'Orion

- **Énoncé.** Partie retenue comme hypothèse : le stockage du profil Orion (plancher le plus fort connu et historique « a porté une ancre ») survit à un redémarrage ordinaire du processus et de la machine. Partie refusée (renvoyée à ETAT-09) : « la suppression du bloc de négociation, la réutilisation de l'identifiant ne l'effacent pas ».
- **Pourquoi nécessaire.** Le refus de convertir un profil Helios en classic suppose qu'Orion sache qu'un identifiant a été Helios. Le contrat ne dit pas où cet historique est conservé ni sa durabilité. AUD-08 orion §6 : le plancher est élevé après le commit, de façon asynchrone, échec journalisé seulement.
- **Ce qui la justifierait.** Mesure sur cible de la persistance du magasin Orion (EXP-06 pour le principe) ; audit RUST-xx de la sauvegarde asynchrone.
- **Sans elle.** Sans elle : ETAT-09 côté Orion est instruite sans le stockage ; la part « survit à la suppression » reste une propriété à prouver avec les écrivains représentés.
- **Circularité (partielle_a_borner).** La part « la suppression du bloc ou la réutilisation de l'identifiant ne l'effacent pas » est l'énoncé même d'ETAT-09 côté Orion (refus du downgrade par suppression) : la supposer rendrait ETAT-09 vraie par hypothèse..

### HC-06 — La somme du temps de pose d'Orion et du délai de confirmation tient sous l'idle timeout QUIC

- **Énoncé.** En l'absence de keep-alive QUIC, le temps écoulé entre la réception de la réponse de préparation par Orion et l'envoi de sa confirmation (vérification, dérivation, pose locale, attente du handshake) reste inférieur à 50 s ; au-delà, la connexion expire et la gateway restaure le slot.
- **Pourquoi nécessaire.** Le délai de confirmation maximal est de 45 s mais l'attente démarre après la pose locale, tandis que l'idle timeout de 50 s court depuis le dernier paquet. Une confirmation valide mais tardive est atteignable par le contrat sans être livrable.
- **Ce qui la justifierait.** Contrainte de paramètres vérifiable par TIM-02 ; mesure sur cible du temps de pose (EXP-12).
- **Sans elle.** Sans elle : le chemin nominal complet n'existe pas pour les confirmations tardives (non-vacuité) ; les traces d'expiration sont rapportées séparément.
- **Circularité (non_circulaire).** Contrainte de ressource temporelle sur QUIC ; ETAT-05 et VIE-08 en dépendent sans la reformuler. Elle ne vaut que pour l'exécution nominale : les traces d'expiration restent explorées.

### HC-07 — Les clients légitimes ne partagent pas une adresse source au-delà du budget de 8 négociations par minute

- **Énoncé.** Le nombre de négociations légitimes par IPv4 (ou préfixe IPv6 /64) et par minute reste sous 8, y compris derrière un NAT ou un CGNAT partagé ; sinon des clients légitimes sont refusés par le budget par adresse.
- **Pourquoi nécessaire.** Le budget par adresse borne l'abus par une source réelle (C-17.1-15) ; il suppose que le trafic honnête ne le sature pas. La récupération de VIE-07 et les renouvellements consomment ce budget. AUD-GATE oriente IMP-24 vers SPEC-HYPOTHESES comme limite d'exploitation documentée (disposition `limite`).
- **Ce qui la justifierait.** Décision d'exploitation (population de clients par adresse) ; aucune preuve ne la justifie.
- **Sans elle.** Sans elle : aucune propriété de sûreté n'est touchée ; la disponibilité d'un client derrière un NAT chargé n'est pas revendiquée. Proposition : la porter comme limite d'exploitation, non comme hypothèse importée par une preuve.
- **Circularité (non_circulaire).** Hypothèse d'exploitation sur la population ; OBS-03 porte les bornes d'admission elles-mêmes. Proposée comme limite : aucun résultat ne l'importe pour une sûreté.

### HC-08 — Reseed avant la génération des clés X25519 d'invitation et de la clé WireGuard cliente

- **Énoncé.** La règle de reseed « avant toute génération de clé privée ML-DSA-87, ML-KEM ou TLS » s'applique aussi aux clés privées X25519 (clé éphémère d'invitation) et à la clé WireGuard cliente générée à l'enrôlement ; la résistance à la prédiction (« pour une clé privée ») est générique et couvre déjà ces clés.
- **Pourquoi nécessaire.** La clause universelle du §4.3 couvre le tirage et la clause de prédiction vise « une clé privée » sans énumération ; seule la règle de reseed énumère les clés et omet X25519 et WireGuard. La preuve de possession HMAC sous Z = X25519(...) n'a de valeur que si le secret X25519 est imprévisible. Précise HYP-19 par clé.
- **Ce qui la justifierait.** Audit du code d'enrôlement (RUST-09, RUST-06) ; l'appel n'est pas cartographié par AUD-08.
- **Sans elle.** Sans elle : HYP-20 et ENR-03 n'ont pas de base sur l'entropie de la clé d'invitation ; les clés listées par le §4.3 en ont une.
- **Circularité (non_circulaire).** Exigence sur la provenance des clés ; ENR-03 énonce l'accord sur la possession et les contrôles de forme, non l'entropie.

### HC-09 — Une seule instance de heliosd pilote le plan de données, sans écrivain concurrent non sérialisé

- **Énoncé.** Pendant l'exécution de heliosd, une seule instance de heliosd pilote une interface donnée, et aucun autre processus (wg set, wg-quick, second démon, outil d'administration) ne modifie les pairs ou les PSK du plan de données de cette interface sans passer par le sérialiseur de heliosd. Restent dans le modèle, hors de l'hypothèse : l'édition de network.toml suivie d'un rechargement (hot-reload) ou d'un redémarrage, y compris l'abaissement local explicite du plancher (CAP-STO-03, NV-01, contrat §14).
- **Pourquoi nécessaire.** Le sérialiseur et le compare-and-swap du §11.1 sont internes au processus (« un acteur ou un verrou ») : ils ne protègent pas contre un second écrivain, alors que ETAT-01 exige une propriété unique du slot. Le texte d'IMP-30 écrit aussi « ne modifie ni les pairs, ni les PSK, ni network.toml » : la revue B12 (P1-4) a relevé que l'interdiction de modifier network.toml écarterait le rechargement et l'abaissement local du plancher, que ETAT-07, ETAT-09 et NV-01 doivent couvrir. L'hypothèse est donc restreinte à ce qu'IMP-30 justifie : l'unicité de l'instance et l'absence d'écrivain concurrent non sérialisé sur le plan de données.
- **Ce qui la justifierait.** Décision d'exploitation et audit des outils d'administration ; TLA-02 instruit avec et sans (AUD-GATE).
- **Sans elle.** Sans elle : ETAT-01 est instruite avec un écrivain externe libre ; un contre-exemple est attendu (aucun mécanisme du contrat ne l'interdit).
- **Circularité (partielle_a_borner).** ETAT-01 porte la propriété du slot sous les écrivains que le modèle représente (négociation, peer remove, hot-reload, échéance, release) ; l'hypothèse n'exclut aucun d'eux. Elle écarte seulement les écrivains concurrents non sérialisés sur le plan de données. Elle n'est pas équivalente à ETAT-01, mais elle en supprime un contre-exemple (écrivain externe).

### HC-10 — L'état du DRBG n'est pas dupliqué par restauration d'instantané, clone ou reprise après suspension

- **Énoncé.** L'état du DRBG du fournisseur n'est pas dupliqué par une restauration d'instantané de machine virtuelle, un clone de conteneur ou une reprise après suspension : deux exécutions issues du même instantané n'émettent pas les mêmes transaction_id, challenges, nonces ou clés.
- **Pourquoi nécessaire.** Le contrat traite le fork ; il ne dit rien des duplications d'état hors fork, qui rejoueraient les valeurs fraîches dont dépendent l'unicité du challenge et l'isolation des PSK. Étend HYP-04.
- **Ce qui la justifierait.** Audit du fournisseur d'aléa (RUST-07) et des garanties de la plateforme (EXP-08 pour le principe).
- **Sans elle.** Sans elle : HYP-04 vaut jusqu'au fork seulement ; MEN-12 et ADV-DRBG instruisent le cas de la duplication, sans garantie.
- **Circularité (non_circulaire).** Condition d'environnement sur l'état du fournisseur ; CLE-06 porte l'instanciation, le reseed et le fork, FRA-02 l'unicité du challenge.

### HC-11 — Les empreintes TLS et PQ chargées sont toutes distinctes

- **Énoncé.** L'admission, le chargement initial et le rechargement ne laissent jamais deux pairs partager une empreinte TLS ou PQ (génération active et suivante comprises).
- **Pourquoi nécessaire.** Écarts D-44 et D-49 : aucune comparaison d'empreinte à l'admission ni au chargement dans le code lu ; le contrat l'exige (§3.3).
- **Ce qui la justifierait.** —
- **Sans elle.** Refusée : IDE-02 contient cette unicité (« l'unicité des empreintes tient également au chargement et au rechargement », catalogue l.251) et AUD-GATE écrit que IDE-02 ne peut pas la supposer. Renvoyée comme propriété à prouver (PROP-IDE) et comme constat à confirmer (RUST-09).
- **Circularité (circulaire_refusee).** Équivalente à une part d'IDE-02 : la supposer rendrait vraie par hypothèse la part « unicité » de l'obligation qu'elle doit servir. Refusée comme hypothèse. Un résultat peut, à titre d'étude de sensibilité nommée, restreindre le modèle à des tables sans doublon, mais ne peut pas conclure sur IDE-02 ainsi.

### HC-12 — Le secret partagé ML-KEM satisfait les conditions d'entrée de HKDF-Extract

- **Énoncé.** La sortie de l'encapsulation ML-KEM-1024 (secret de 32 octets, indistinguable de l'uniforme sous IND-CCA2) est une entrée admissible de HKDF-Extract dont le sel de 80 octets (C, T, N_O, N_H) est public et partiellement choisi par les parties.
- **Pourquoi nécessaire.** L'enchaînement KEM puis extracteur n'est lu dans aucune source : la sortie de N1 est une indistinguabilité de l'uniforme, l'entrée de N5 est une min-entropie ; sel contenant le nonce d'Orion, pair éventuellement malveillant (S05 §3.4, tension T2).
- **Ce qui la justifierait.** Théorème ou argument de composition KEM puis extracteur avec sel adverse partiel (CMP-02).
- **Sans elle.** Sans elle : CLE-02 repose sur deux hypothèses (HYP-03, HYP-14) sans leur jonction ; l'argument de composition reste ouvert.
- **Circularité (non_circulaire).** Jonction entre deux primitives. N'équivaut pas à CLE-02, qui demande l'isolation, l'effacement et la composition avec WireGuard.

### HC-13 — L'adversaire quantique ne déchiffre pas le trafic WireGuard capturé tant que le PSK ml_kem reste secret

- **Énoncé.** Après l'horizon H, un adversaire qui a capturé le handshake et le trafic d'une session honnête et casse l'échange Curve25519 de WireGuard et l'échange TLS ne retrouve ni les clés de transport ni le trafic tant qu'il ignore le PSK ml_kem de la transaction.
- **Pourquoi nécessaire.** Aucun résultat computationnel pour WireGuard à X25519 avec PSK secret face à un quantique (G2) ; pas de théorème sur l'AEAD face à un quantique (G7).
- **Ce qui la justifierait.** —
- **Sans elle.** Refusée : elle est la revendication sur le trafic WireGuard capturé elle-même (catalogue l.112-113, AMB-41 lecture L2). Renvoyée comme propriété à prouver (CMP-03, CMP-04) ; case ouverte de la grille post-quantique.
- **Circularité (circulaire_refusee).** Équivalente à la part « trafic capturé » de CLE-02 : l'imposer comme hypothèse imposerait le résultat recherché. Refusée. Voir HC-17 pour la part AEAD seule, qui n'est pas équivalente.

### HC-14 — Ordre des divulgations successives

- **Énoncé.** Les secrets sont divulgués dans l'ordre déclaré par le scénario (avant, pendant, après, différé), et pas dans un ordre libre.
- **Pourquoi nécessaire.** Aucune source lue ne traite l'ordre « DH cassé par un quantique puis PSK divulgué » (G3) ; aucune clause de spécification n'ordonne les divulgations (AUD-07 ND-14).
- **Ce qui la justifierait.** —
- **Sans elle.** Refusée : fixer l'ordre des divulgations est un choix de profil adverse, pas une hypothèse sur le monde ; la fixer en hypothèse affaiblirait l'adversaire. L'ordre reste libre dans ADV-SUCC-* et ADV-HNDL-SUCC.
- **Circularité (non_hypothese_renvoyee).** Non équivalente à une obligation ; c'est un paramètre du modèle d'adversaire. Renvoyée à SPEC-ADVERSARY (ADV-SUCC-CLI, ADV-SUCC-GW, ADV-HNDL-SUCC) où l'ordre est libre.

### HC-15 — Le PSK statique employé comme clé HMAC de l'engagement reste pseudo-aléatoire malgré son second usage comme PSK WireGuard

- **Énoncé.** Une même valeur de 32 octets sert de clé HMAC-SHA-256 pour l'engagement de la transaction et de PSK dans Noise IKpsk2 ; HMAC reste une PRF pour cette clé malgré ce second usage.
- **Pourquoi nécessaire.** Aucune source primaire pour HMAC comme engagement (S47 introuvable) ; la réutilisation d'une clé entre deux protocoles n'est traitée par aucune source lue. CLE-03 demande d'évaluer la corrélation.
- **Ce qui la justifierait.** Argument de séparation des usages (CMP-02) ou séparation de clé par dérivation (changement du contrat, hors périmètre).
- **Sans elle.** Sans elle : l'équivalence de CLE-03 n'a pas de base sur la PRF ; elle reste ouverte.
- **Circularité (non_circulaire).** Condition sur l'usage d'une primitive. CLE-03 est l'équivalence observationnelle : l'hypothèse n'en est qu'un ingrédient.

### HC-16 — La composition entre l'échange de clé et le handshake WireGuard est sûre

- **Énoncé.** Le PSK issu de la négociation, utilisé à l'intérieur du handshake Noise IKpsk2 de WireGuard (donc consommé par un protocole qui s'en sert pour sa propre négociation de clé), compose sans perte avec l'échange authentifié qui l'a produit.
- **Pourquoi nécessaire.** S35 suppose un consommateur dont la clé est consommée après l'échange ; le PSK entre dans le handshake lui-même (S17, S36 : résumés). La preuve de S17 ajoute un message, celle de S16 est symbolique.
- **Ce qui la justifierait.** —
- **Sans elle.** Refusée : c'est le contenu de CMP-03 (composer avec WireGuard) et de la revendication CLE-02 ; l'imposer imposerait le résultat. Renvoyée comme propriété à prouver (argument de composition, CMP-03, CMP-04).
- **Circularité (circulaire_refusee).** Équivalente à la composition que CLE-02 et CMP-03 doivent établir. Refusée comme hypothèse.

### HC-17 — ChaCha20-Poly1305 conserve la confidentialité face à un adversaire quantique

- **Énoncé.** Les primitives symétriques de WireGuard (ChaCha20-Poly1305, BLAKE2s) ne sont pas cassées par l'adversaire quantique de CAP-PQ-01 : seule une accélération générique est admise (clés de 256 bits).
- **Pourquoi nécessaire.** Pas de théorème sur la confidentialité du trafic AEAD face à un quantique (G7) ; le raisonnement de S14 §15.1 est un dimensionnement, pas un théorème.
- **Ce qui la justifierait.** Résultat sur l'AEAD en modèle quantique, non lu (source à lire).
- **Sans elle.** Sans elle : la grille post-quantique « trafic capturé » n'a pas de base ; elle reste ouverte.
- **Circularité (non_circulaire).** Propriété d'une primitive symétrique ; non équivalente à CLE-02, qui demande aussi le secret du PSK, l'isolation et la composition. Dépend de la lecture de CAP-PQ-01 (DEV-09 de SPEC-ADVERSARY).

### HC-18 — HKDF-SHA-512 et HMAC-SHA-512 résistent à l'adversaire quantique

- **Énoncé.** HKDF-Extract et HKDF-Expand instanciés avec SHA-512 gardent leurs propriétés d'extraction et de pseudo-aléa face à l'adversaire de CAP-PQ-01 (accès quantique différé aux seuls mécanismes classiques de TLS et WireGuard).
- **Pourquoi nécessaire.** HMAC et NMAC en QROM : S13 (résumé) ; rien sur l'extraction. Précise HYP-14 pour le scénario HNDL.
- **Ce qui la justifierait.** Résultat sur l'extraction en modèle quantique, non lu (source à lire, CMP-02).
- **Sans elle.** Sans elle : HYP-14 n'est invoquée que dans le modèle classique.
- **Circularité (non_circulaire).** Propriété de la KDF face à un adversaire quantique ; non équivalente à CLE-02, qui demande aussi l'isolation entre transactions, le secret du PSK et la composition avec WireGuard.

### HC-19 — Les sorties de HKDF-Expand sous des info distincts sont indépendantes

- **Énoncé.** Pour un PRK pseudo-aléatoire, deux appels à HKDF-Expand avec des info différents (encodés sans ambiguïté, §10.2) donnent des sorties indépendantes ; le contexte de transaction sépare les PSK.
- **Pourquoi nécessaire.** Séparation de domaines par info : usage normatif (S05 §3.2, S04 §5.1), aucun théorème lu ; HKDF-SHA-512 n'est pas HMAC-BLAKE2s des modèles WireGuard.
- **Ce qui la justifierait.** Théorème de séparation de domaines pour HKDF-Expand (source à lire).
- **Sans elle.** Sans elle : l'isolation entre transactions repose sur l'usage normatif seulement.
- **Circularité (non_circulaire).** Propriété cryptographique de la KDF ; l'encodage injectif de info est une obligation distincte (FIL-02) et l'isolation entre transactions (CLE-02) demande la fraîcheur du contexte en plus.

### HC-20 — ML-KEM normalisé (FIPS 203) hérite des preuves de Kyber et de la transformation FO

- **Énoncé.** Les résultats de sécurité de la transformation de Fujisaki-Okamoto et de Kyber (2018) s'appliquent à ML-KEM-1024 tel que normalisé, malgré les différences de la norme (annexe C de FIPS 203).
- **Pourquoi nécessaire.** FIPS 203 annexe C liste les différences avec la soumission Kyber ; preuve mécanisée en ROM seulement (S29, résumé).
- **Ce qui la justifierait.** Source primaire sur ML-KEM normalisé (source à lire).
- **Sans elle.** Sans elle : HYP-03 reste une croyance de la norme (« believed IND-CCA2 »).
- **Circularité (non_circulaire).** Précise HYP-03 pour le ML-KEM normalisé ; non équivalente à CLE-02, qui demande aussi l'isolation, l'effacement et la composition avec la KDF et WireGuard.

### HC-21 — ML-DSA-87 est fortement infalsifiable (SUF-CMA) dans le modèle retenu

- **Énoncé.** ML-DSA-87 satisfait SUF-CMA, et pas seulement EUF-CMA, pour les usages du protocole (requête, réponse, confirmation, commit, release, certificats).
- **Pourquoi nécessaire.** FIPS 204 : « designed to be » SUF-CMA, « believed » fortement infalsifiable ; aucune réduction lue. L'accord injectif de AUT-01 exige que deux signatures distinctes d'un même message ne donnent pas deux transactions.
- **Ce qui la justifierait.** Réduction de sécurité de ML-DSA (source à lire).
- **Sans elle.** Sans elle : HYP-02 reste une croyance de la norme.
- **Circularité (non_circulaire).** Précise HYP-02 (SUF-CMA au lieu de EUF-CMA) ; non équivalente à AUT-01, qui est un accord injectif sur des champs engagés et exige aussi la liaison des octets signés.

**Refusées pour circularité** : HC-11, HC-13, HC-16. **Renvoyées au modèle d'adversaire** (non hypothèses) : HYP-07, HYP-17, HC-14. **Admises avec borne** : HYP-04, HYP-06, HYP-11, HYP-15, HYP-16, HYP-19, HC-05, HC-09.

## 4. Fiches `H-ETAT03-<backend>-<mode>`

Quatre fiches : `linux` (noyau Linux) et `wgnt` (WireGuard-NT), chacune en `ml_kem` et en `static_psk`. Aucune n'est déchargée. Aucune cible n'est disponible : la mesure requise reste à faire (EXP-01 à EXP-04, verdict ouvert).

**Contenu exact** (ml_kem). Conjonction de IMP-01, IMP-02 et HYP-09 :

- `IMP-01` : Entre l'instant où la gateway mémorise l'observation de référence du pair et l'instant où le PSK candidat est effectif dans le backend, aucun handshake mélangeant l'ancien PSK ne peut aboutir et être publié ; la lecture de référence est à jour : tout handshake abouti avant cette lecture est déjà publié par le backend.
- `IMP-02` : Toute valeur non nulle que le backend publie pour un pair après la lecture de référence correspond à un handshake abouti de ce pair, postérieur à la dernière remise à zéro de l'observation ; ni la reconfiguration du pair, ni sa recréation, ni un saut de l'horloge système, ni une erreur de lecture suivie d'une lecture réussie ne produisent une valeur « nouvelle non nulle ».
- `HYP-09` : Un handshake WireGuard réussi utilise les clés et le PSK effectivement sélectionnés par WireGuard pour ce handshake.

**Contenu exact** (static_psk). IMP-01 est vide (le candidat égale le PSK déjà posé) ; reste IMP-02 et HYP-09 :

- `IMP-02` : Toute valeur non nulle que le backend publie pour un pair après la lecture de référence correspond à un handshake abouti de ce pair, postérieur à la dernière remise à zéro de l'observation ; ni la reconfiguration du pair, ni sa recréation, ni un saut de l'horloge système, ni une erreur de lecture suivie d'une lecture réussie ne produisent une valeur « nouvelle non nulle ».
- `HYP-09` : Un handshake WireGuard réussi utilise les clés et le PSK effectivement sélectionnés par WireGuard pour ce handshake. En static_psk le candidat égale le PSK déjà posé : HYP-09 n'attribue aucun handshake au candidat.

| Fiche | Backend | Ce qu'elle énonce | Déchargée | Héritée par |
| --- | --- | --- | --- | --- |
| `H-ETAT03-linux-ml_kem` | noyau Linux (backend WireGuard noyau, via la bibliothèque de configuration du dépôt, à lire : AUD-08 D-01) | Toute valeur publiée postérieure à la référence provient d'un handshake postérieur à la prise d'effet de la pose, donc fait avec le PSK candidat (frais, distinct de l'ancien PSK). | non | TLA-04, TIM-06, CMP-05 |
| `H-ETAT03-linux-static_psk` | noyau Linux (backend WireGuard noyau, via la bibliothèque de configuration du dépôt, à lire : AUD-08 D-01) | Toute valeur publiée postérieure à la référence correspond à un handshake réel postérieur à la dernière remise à zéro (fraîcheur de l'observation). IMP-01 est vide en static_psk (le candidat égale l'ancien PSK) : l'appartenance au PSK candidat n'est pas revendiquée par l'égalité du PSK (DEC-12, ARBITRAGE-B01 N3). | non | TLA-04, TIM-06, CMP-05 |
| `H-ETAT03-wgnt-ml_kem` | WireGuard-NT (backend Windows) | Toute valeur publiée postérieure à la référence provient d'un handshake postérieur à la prise d'effet de la pose, donc fait avec le PSK candidat (frais, distinct de l'ancien PSK). | non | TLA-04, TIM-06, CMP-05 |
| `H-ETAT03-wgnt-static_psk` | WireGuard-NT (backend Windows) | Toute valeur publiée postérieure à la référence correspond à un handshake réel postérieur à la dernière remise à zéro (fraîcheur de l'observation). IMP-01 est vide en static_psk (le candidat égale l'ancien PSK) : l'appartenance au PSK candidat n'est pas revendiquée par l'égalité du PSK (DEC-12, ARBITRAGE-B01 N3). | non | TLA-04, TIM-06, CMP-05 |

**Ce qui la distingue d'ETAT-03.** H-ETAT03 est un énoncé sur le backend et WireGuard : « une valeur publiée après la référence provient d'un handshake réel (ml_kem : avec le candidat) ». ETAT-03 est un énoncé sur le protocole : « un commit signé implique une confirmation valide et une observation établissant un handshake du pair avec le candidat de la transaction courante ».

- H-ETAT03 ne mentionne ni commit, ni signature, ni confirmation, ni transaction, ni génération du slot : elle n'implique aucune conclusion sur ce que la gateway signe.
- H-ETAT03 peut être vraie et ETAT-03 fausse : une gateway qui signe le commit sans consulter l'observation, ou sans confirmation valide, ou avec l'observation d'un autre pair, ou avec une référence prise après la pose, viole ETAT-03 quel que soit le backend. Le modèle de la gateway doit donc contenir le contrôle « l'observation a progressé » et lier l'observation au pair et à la transaction : ce sont les parts d'ETAT-03 non fournies par H-ETAT03.
- ETAT-03 peut être vraie sans H-ETAT03 : si le backend ne publie jamais, aucun commit n'est signé et ETAT-03 est vraie à vide ; ETAT-03 ne dit rien de ce que fait WireGuard.
- Conséquence : aucune implication dans les deux sens ; l'hypothèse n'est ni l'obligation ni une conséquence triviale de l'obligation.

**Statut de l'argument.** Argument au niveau des énoncés. Il se vérifie dans le modèle par les deux mutations : (1) retrait de H-ETAT03 donne un contre-exemple à ETAT-03 ; (2) retrait du contrôle de la gateway avec H-ETAT03 présente donne aussi un contre-exemple. Ni l'une ni l'autre n'est exécutée ici : l'équivalence et son absence ne sont pas établies par un modèle. Ce que je ne peux pas établir : que H-ETAT03 et ETAT-03 restent non équivalentes dans le modèle final. L'argument porte sur les énoncés tels que le catalogue et AUD-06 les écrivent ; le modèle de TLA-04, de TIM-06 et de CMP-05 devra le vérifier par les deux mutations.

**Test de retrait attendu** (attente, non résultat).

- `ml_kem` : Dans une copie du modèle, autoriser le backend à publier une valeur nouvelle non nulle issue d'un handshake à l'ancien PSK (IMP-01 retirée) ou d'un événement qui n'est pas un handshake (IMP-02 retirée) : une trace attendue fait signer un commit sans handshake du candidat, ce qui contredit ETAT-03 (appartenance).
- `static_psk` : Dans une copie du modèle, autoriser une valeur nouvelle non nulle sans handshake réel après la pose (IMP-02 retirée, par exemple saut d'horloge ou recréation du pair) : une trace attendue fait signer un commit sans handshake postérieur à la pose, ce qui contredit la fraîcheur (ETAT-03, énoncé élémentaire de fraîcheur). En static_psk, le retrait de HYP-09 ne change rien à l'appartenance, qui n'est pas énoncée.

Attente, non résultat : à obtenir et à faire reproduire par TLA-04, TIM-06 et CMP-05 ; si la propriété tient encore sans l'hypothèse, le mécanisme redondant est à expliquer (critère de sensibilité d'ACCEPTANCE-CRITERIA).

**Mesure requise** (identique pour les deux modes, par backend).

- Résolution de l'horodatage du dernier handshake : deux handshakes consécutifs du même pair produisent-ils deux valeurs distinctes (HC-01 a) ?
- Délai entre la fin d'un handshake et la publication de sa valeur par le backend (HC-01 b).
- Effet de la reconfiguration, de la suppression et de la recréation du pair, et d'un changement de PSK sur la valeur observée et sur une session en cours (IMP-02, AMB-01 L4 à L6, EXP-03).
- Un handshake déjà en cours ou abouti à l'ancien PSK peut-il être publié après la prise d'effet de la pose (IMP-01, AUD-08 D-03) ?
- Effet d'un saut de l'horloge système sur la valeur publiée (IMP-02, EXP-04).
- Instant d'effet réel de la pose par rapport au retour de l'appel backend (AMB-02, EXP-01, EXP-02, EXP-03).

Protocoles : `EXP-01` (Linux) ou `EXP-02` (WireGuard-NT), `EXP-03`, `EXP-04`. Aucune cible disponible : reste ouverte. Jamais déchargée sans mesure sur cible (DEC-12).

## 5. Test de circularité : récapitulatif

| Entrée | Verdict | Argument (début) |
| --- | --- | --- |
| HYP-01 | non_circulaire | HYP-01 énonce l'authenticité de la livraison par le transport. Aucune obligation n'est équivalente : IDE-01 demande des propriétés de session (ALPN, reprise, nom) que HYP-01 ne contient p... |
| HYP-02 | non_circulaire | L'infalsifiabilité est une propriété de la primitive. AUT-01 est un accord injectif sur des champs engagés : il exige de plus que les octets signés lient les bonnes valeurs (obligation d'... |
| HYP-03 | non_circulaire | HYP-03 porte sur le secret de la primitive. CLE-02 demande en plus l'isolation entre transactions, la composition avec la KDF, l'effacement et la protection du premier handshake : aucune ... |
| HYP-04 | partielle_a_borner | Pour FRA-01 (« le challenge est frais, spécifique à la connexion, unique pour elle et détruit… ») HYP-04 donne trivialement la part « valeur fraîche et distincte ». Elle ne donne ni la sp... |
| HYP-05 | non_circulaire | HYP-05 énonce la survie d'une écriture synchronisée. ETAT-04 énonce un ordre (plancher durable avant la signature du commit) et ENR-04 une consommation durable avant émission : le protoco... |
| HYP-06 | partielle_a_borner | VIE-08 (« une négociation annulée finit par quitter preparing si le backend répond et que le nettoyage progresse ») est presque HYP-06 conjointe à HYP-16 : si le modèle suppose l'équité s... |
| HYP-07 | non_hypothese_renvoyee | Un énoncé de ce que l'adversaire peut faire n'est pas une hypothèse imposant un résultat : c'est le profil. Pas d'équivalence à une obligation. Refusée comme hypothèse du registre, renvoy... |
| HYP-08 | non_circulaire | HYP-08 est une propriété du tunnel. VIE-01 et VIE-04 portent sur la frontière VIP vers pair et sur les identités du renouvellement et du release, que HYP-08 exclut explicitement. Aucune o... |
| HYP-09 | non_circulaire | HYP-09 dit ce que fait WireGuard dans un handshake. ETAT-03 dit qu'un commit signé implique une observation établissant un handshake avec le candidat de la transaction courante. Le catalo... |
| HYP-10 | non_circulaire | ENR-01 exige que le protocole tire l'ancre de la confirmation hors bande et qu'un document reçu ne crée pas sa propre ancre : c'est un comportement du protocole. HYP-10 dit que la confirm... |
| HYP-11 | partielle_a_borner | La part « suivent le scénario retenu » est portée par le profil (ADV-STORE-*, ADV-HOST-*) : elle n'est pas une hypothèse. La part « protection de l'OS » n'est équivalente à aucune obligat... |
| HYP-12 | non_circulaire | Propriété de la fonction de hachage ; IDE-02 (unicité à l'admission et au rechargement) est une propriété de la table, non impliquée. Voir HC-11 (refusée). |
| HYP-13 | non_circulaire | Propriété de la primitive. CLE-03 est une équivalence entre deux systèmes ne différant que par le PSK, avec métadonnées visibles : la PRF n'en est qu'un ingrédient. Voir toutefois HYP-19 ... |
| HYP-14 | non_circulaire | Propriété de la KDF. CLE-01 (accord et octets de l'entrée) et CLE-02 (isolation, composition) ne sont ni équivalentes ni impliquées sans l'apport du protocole (encodage, contexte, fraîche... |
| HYP-15 | partielle_a_borner | FRA-04 et VIE-03 demandent de vérifier suspension, recul d'horloge et remise à zéro : si HYP-15 excluait ces événements, ces obligations deviendraient vides.. |
| HYP-16 | partielle_a_borner | VIE-07 et VIE-08 sont des propriétés de vivacité conditionnées à HYP-16 : trivialement vraies si HYP-16 suppose que le client se reconnecte ou que le nettoyage s'exécute.. |
| HYP-17 | non_hypothese_renvoyee | Définition d'un scénario d'adversaire, pas une hypothèse sur le monde ; elle est le profil ADV-HNDL. Aucune équivalence à CLE-02. Renvoyée à SPEC-ADVERSARY. |
| HYP-18 | non_circulaire | HYP-18 énonce ce que le backend restitue. ETAT-03 énonce ce que le commit implique. Le catalogue le dit (l.195-200). Aucune équivalence. Voir H-ETAT03 pour ce qui est requis en plus. |
| HYP-19 | partielle_a_borner | CLE-03 demande d'évaluer la résistance à la recherche hors ligne : cette part est une conséquence directe de HYP-19 (entropie) et de HYP-13 (PRF).. |
| HYP-20 | non_circulaire | Secret d'un échange Diffie-Hellman ; ENR-03 est un accord sur la possession des trois clés, avec contrôle de résultat nul. Aucune équivalence. |
| HC-01 | non_circulaire | Condition sur la granularité de l'observable : elle ne dit rien de l'appartenance du handshake au candidat ni du commit. Ne contient pas ETAT-03. |
| HC-02 | non_circulaire | Hypothèse sur la cadence d'un composant tiers. VIE-06 (retrait à 300 s, récupération) en dépend sans la contenir et reste fausse si la récupération est mal bornée. Si la marge est nulle l... |
| HC-03 | non_circulaire | Hypothèse de composition sur un composant tiers. CLE-02 (confidentialité et isolation du protocole) reste à établir sous cette hypothèse avec HYP-03 et HYP-14 : elle ne l'implique pas seu... |
| HC-04 | non_circulaire | Propriété de la primitive ; AUT-01 est l'accord injectif sur les messages signés, qui n'en est pas la reformulation. |
| HC-05 | partielle_a_borner | La part « la suppression du bloc ou la réutilisation de l'identifiant ne l'effacent pas » est l'énoncé même d'ETAT-09 côté Orion (refus du downgrade par suppression) : la supposer rendrai... |
| HC-06 | non_circulaire | Contrainte de ressource temporelle sur QUIC ; ETAT-05 et VIE-08 en dépendent sans la reformuler. Elle ne vaut que pour l'exécution nominale : les traces d'expiration restent explorées. |
| HC-07 | non_circulaire | Hypothèse d'exploitation sur la population ; OBS-03 porte les bornes d'admission elles-mêmes. Proposée comme limite : aucun résultat ne l'importe pour une sûreté. |
| HC-08 | non_circulaire | Exigence sur la provenance des clés ; ENR-03 énonce l'accord sur la possession et les contrôles de forme, non l'entropie. |
| HC-09 | partielle_a_borner | ETAT-01 porte la propriété du slot sous les écrivains que le modèle représente (négociation, peer remove, hot-reload, échéance, release) ; l'hypothèse n'exclut aucun d'eux. Elle écarte se... |
| HC-10 | non_circulaire | Condition d'environnement sur l'état du fournisseur ; CLE-06 porte l'instanciation, le reseed et le fork, FRA-02 l'unicité du challenge. |
| HC-11 | circulaire_refusee | Équivalente à une part d'IDE-02 : la supposer rendrait vraie par hypothèse la part « unicité » de l'obligation qu'elle doit servir. Refusée comme hypothèse. Un résultat peut, à titre d'ét... |
| HC-12 | non_circulaire | Jonction entre deux primitives. N'équivaut pas à CLE-02, qui demande l'isolation, l'effacement et la composition avec WireGuard. |
| HC-13 | circulaire_refusee | Équivalente à la part « trafic capturé » de CLE-02 : l'imposer comme hypothèse imposerait le résultat recherché. Refusée. Voir HC-17 pour la part AEAD seule, qui n'est pas équivalente. |
| HC-14 | non_hypothese_renvoyee | Non équivalente à une obligation ; c'est un paramètre du modèle d'adversaire. Renvoyée à SPEC-ADVERSARY (ADV-SUCC-CLI, ADV-SUCC-GW, ADV-HNDL-SUCC) où l'ordre est libre. |
| HC-15 | non_circulaire | Condition sur l'usage d'une primitive. CLE-03 est l'équivalence observationnelle : l'hypothèse n'en est qu'un ingrédient. |
| HC-16 | circulaire_refusee | Équivalente à la composition que CLE-02 et CMP-03 doivent établir. Refusée comme hypothèse. |
| HC-17 | non_circulaire | Propriété d'une primitive symétrique ; non équivalente à CLE-02, qui demande aussi le secret du PSK, l'isolation et la composition. Dépend de la lecture de CAP-PQ-01 (DEV-09 de SPEC-ADVER... |
| HC-18 | non_circulaire | Propriété de la KDF face à un adversaire quantique ; non équivalente à CLE-02, qui demande aussi l'isolation entre transactions, le secret du PSK et la composition avec WireGuard. |
| HC-19 | non_circulaire | Propriété cryptographique de la KDF ; l'encodage injectif de info est une obligation distincte (FIL-02) et l'isolation entre transactions (CLE-02) demande la fraîcheur du contexte en plus. |
| HC-20 | non_circulaire | Précise HYP-03 pour le ML-KEM normalisé ; non équivalente à CLE-02, qui demande aussi l'isolation, l'effacement et la composition avec la KDF et WireGuard. |
| HC-21 | non_circulaire | Précise HYP-02 (SUF-CMA au lieu de EUF-CMA) ; non équivalente à AUT-01, qui est un accord injectif sur des champs engagés et exige aussi la liaison des octets signés. |

L'argument complet de chaque entrée est dans `hypotheses.yaml`, champ `circularity.argument`. Les fiches H-ETAT03 portent leur argument de non-équivalence (§4).

## 6. Statut du corps v4 de l'ADR-005 (`AMB-89`)

AUD-GATE propose la lecture **L1** (les 79 dispositions `unclear` d'AUD-02 ne fondent aucune exigence), la moins protectrice des trois, sous réserve de l'approbation du relecteur de ce lot. Ce qui suit instruit la question ; le relecteur a approuvé L1 sous les conditions L1-1 à L1-7 (section « Approbations du relecteur (DEC-13) »).

**Population.** 79 dispositions `unclear` d'AUD-02 : 78 dans le corps v4, 1 dans l'amendement du 6 août (A-AM1-49). L1 porte sur les 78 du corps ; A-AM1-49 sort du champ (condition L1-5). Relations : 10 `absent`, 11 `diverges`, 30 `same`, 28 `refined` (décompte par script sur decisions.yaml).

**Échantillon.** Échantillon de 19 dispositions, non aléatoire : 7 des 10 `absent`, 4 des 11 `diverges`, 8 `same` ou `refined`, choisies pour couvrir les thèmes (transport, modes, plancher, persistance, menace, limites). Biais déclaré : les trois autres `absent` (A-V4-104, -133, -134) et la divergence A-AM1-49 ne sont pas instruites ici ; la fidélité des 58 `same` ou `refined` n'est pas revérifiée hors échantillon. Le relecteur a tiré 8 dispositions de plus (graine 20261205, hors échantillon du producteur) : voir `reviewer_sample`.

| Disposition | Relation (AUD-02) | Porterait | Contenu | Contrepartie du contrat | Effet sous L1 |
| --- | --- | --- | --- | --- | --- |
| A-V4-17 (ADR l.102) | absent | exigence | Borne de 5 s sur la livraison du commit signé de la gateway vers Orion. | aucune trouvée | Aucune exigence reprise : le délai de livraison reste libre (paramètre). |
| A-V4-20 (ADR l.115) | absent | exigence | Un champ key_negotiation_port absent côté gateway : aucun listener et aucune erreur de démarrage. | aucune trouvée | Aucune exigence reprise ; le modèle suppose un listener. |
| A-V4-22 (ADR l.118) | absent | exigence | Démarrage fail-closed si l'identité scellée est absente, illisible ou indescellable ; hors --dev aucune identité en clair ne remplace le TPM. | aucune trouvée | Aucune exigence reprise : le contrat n'exclut pas un repli silencieux sur une identité en clair. |
| A-V4-25 (ADR l.127) | absent | exigence | Le port de négociation ne se déplace pas au hot-reload : le changer exige un redémarrage. | aucune trouvée | Aucune exigence reprise ; le modèle laisse le port fixe. |
| A-V4-77 (ADR l.436) | absent | aucune | Après un release, le prochain connect repasse par la négociation imposée par le profil et le plancher. | aucune trouvée | Rien de perdu : ETAT-09 et §14 (C-14-15, C-01-19) interdisent déjà tout repli implicite vers classic. |
| A-V4-123 (ADR l.617) | absent | aucune | Non-revendication : la compromission de la CA opérateur n'est pas arrêtée ; réémission imposée. | aucune trouvée | Rien de perdu : la non-revendication est reprise par ROTATION-CERTIFICATS.md §9.3 et §15 (lus) et par la ligne l.101 du catalogue (profils ADV-CA-PQ, ADV-CA-TLS). |
| A-V4-125 (ADR l.622) | absent | aucune | Non-revendication : l'analyse de trafic n'est pas arrêtée ; le port est visible. | aucune trouvée | Rien de perdu : le catalogue (l.45-47) traite les adresses, tailles, temps et fermetures comme observations distinctes (CAP-NET-04). |
| A-V4-27b (ADR l.136) | diverges | exigence contraire | En static_psk l'empreinte stable du PSK circule et sert à le retrouver. | C-09.1-09 | L1 écarte une exigence contraire au contrat : l'engagement HMAC lié à la transaction s'applique seul (CT-44). L2 réintroduirait un identifiant stable corrélable (CLE-03). |
| A-V4-48b (ADR l.220) | diverges | exigence contraire | Les deux clés WireGuard sont préfixées de leur longueur dans info. | C-10.2-03 | L1 écarte une disposition qui changerait les octets du HKDF ; le contrat ne préfixe que les champs de longueur variable. |
| A-V4-65 (ADR l.350) | diverges | exigence contraire | Le commit est un ACK signé tant que la transaction reste restaurable, avec rollback possible si l'ACK n'est pas livré. | C-11-02, C-11.2-07 | L1 écarte la sémantique v4 ; le commit signé est le point de non-retour (ETAT-06). L2 réintroduirait un rollback après signature. |
| A-V4-126 (ADR l.624) | diverges | aucune | Le DNS du client est hors tunnel (levé ailleurs). | C-02.2-07 | Rien de perdu : non-revendication du contrat (l.441, l.2724), objet de l'ADR-001, hors périmètre. |
| A-V4-04 (ADR l.49) | refined | aucune | Sans second port, un profil qui réclame une négociation échoue ; aucun repli vers un premier handshake nu. | C-14-15, C-01-19 | Rien de perdu : le contrat porte l'interdiction du repli (§14, §1). |
| A-V4-71 (ADR l.390) | same | aucune | Après trois échecs, l'adaptateur reste monté avec son dernier slot : invariant anti-fuite d'Orion. | C-11.4-03, C-11.4-05 | Rien de perdu : repris par le contrat §11.4 et §17.1. |
| A-V4-89 (ADR l.476) | refined | aucune | Le plancher monte et ne descend jamais, y compris après redémarrage ; seule une édition locale explicite l'abaisse. | C-14-11, C-14-12 | Rien de perdu : repris par §14. Intéresse CT-19 : l'abaissement local est le seul chemin vers static_psk. |
| A-V4-100 (ADR l.565) | refined | information absente du contrat | static_psk n'est pas proposé par l'enrôlement et reste utilisable par configuration explicite. | C-15.2-24 | L1 ne retient aucune exigence ; la phrase « reste utilisable par configuration explicite » est pourtant le seul indice textuel de l'atteignabilité de static_psk (NV-01, NV-02, CT-19). Le contrat dit seulement que le mode reste « explicite » (l.2805-2807). |
| A-V4-105 (ADR l.578) | same | aucune | Empreintes et plancher dans network.toml, relus à chaud sans abaisser le plancher runtime. | C-14-09, C-03.3-07 | Rien de perdu : §14 et §3.3. |
| A-V4-108 (ADR l.581) | refined | aucune | Transaction, ancien slot et PSK ML-KEM en mémoire seulement. | C-10.2-14, C-12.5-01, C-13-62 | Rien de perdu : repris par §10, §12.5, §13 (CLE-05). |
| A-V4-110 (ADR l.590) | same | aucune | La récolte passive est arrêtée par le PSK ML-KEM-1024 posé dès le premier handshake. | C-02.1-01 | Rien de perdu : même revendication que §2.1 et §17.1 ; l'ambiguïté d'horizon et de données protégées est celle d'AMB-41, non levée par l'ADR. |
| A-V4-142 (ADR l.723) | refined | aucune | Un profil sans bloc key_negotiation emprunte l'ancien provisioning, dont le premier handshake n'est pas protégé. | C-19-08 | Rien de perdu : reclassé classic par le contrat (§19, l.2792) ; surface POST /api/provision relevée par AUD-08 D-48 et D-54. |

Bilan de l'échantillon : 4 exigences absentes du contrat (A-V4-17, -20, -22, -25), 3 exigences contraires au contrat (A-V4-27b, -48b, -65), 1 information absente (A-V4-100), 11 sans apport nouveau.

**Lectures.**

- **L1.** Seules les dispositions v4 que l'amendement du 6 août nomme ou qu'un amendement reprend sont en vigueur ; les 79 ne fondent aucune exigence ; la valeur filaire vient du contrat.
- **L2.** Le corps v4 reste en vigueur sauf renversement ; les 79 valent comme exigences d'architecture et chacune est à rapprocher du contrat.
- **L3.** L'ADR fixe l'intention, le contrat le comportement ; la disposition la plus protectrice s'applique jusqu'à arbitrage.

**Avis : L1, approuvée sous conditions L1-1 à L1-7.**

- **L1.** Acceptable comme règle de population des exigences : sur 19 dispositions, 11 n'apportent rien que le contrat ne porte déjà (ou qu'une non-revendication reprise ailleurs), 3 portent une exigence contraire au contrat (A-V4-27b, -48b, -65 : écarts V-01, V-11, V-07). L1 est la moins protectrice des trois lectures : elle ne retient pas A-V4-22 (fail-closed) et l'indice A-V4-100. L1 est défendable (ADR : « conservé comme historique », contrat l.231-243) sans être dictée : l'ADR dit lui-même que les amendements « renversent plusieurs décisions du corps » (l.9-13), pas toutes.
- **L2.** À ne pas retenir : elle importerait trois exigences contraires au contrat (empreinte stable du PSK statique, donc corrélation ; préfixes de longueur, donc autres octets HKDF ; ACK avec rollback, donc contre ETAT-06) et obligerait à rapprocher 79 dispositions sans règle de préséance.
- **L3.** À ne pas retenir en général : « la plus protectrice » n'est pas définie. Utile seulement comme lecture provisoire pour les rares dispositions de sécurité absentes du contrat (conditions L1-1 et L1-6).

**Ce que L1 fait perdre.**

- Quatre exigences absentes du contrat : A-V4-17 (borne de 5 s sur le commit, obsolète d'après le relecteur : le 5 s du contrat est celui du challenge_request, l.746), A-V4-20, A-V4-22 (démarrage fail-closed sur identité absente, la seule de sécurité) et A-V4-25.
- Une information : « par configuration explicite » (A-V4-100). Le contrat dit déjà que static_psk « reste un mode v5 explicite pour les déploiements qui possèdent déjà ce secret hors bande » (l.2805-2807) ; A-V4-100 n'ajoute que « par configuration explicite ».
- Trois dispositions contraires au contrat (A-V4-27b, -48b, -65), écartées à bon droit comme exigences mais conservées comme écarts entre sources.
- Le détail A-V4-88 (hot-reload ne copie pas un plancher inférieur depuis la vue expurgée), seul texte lié à IMP-13.
- Pour les 60 dispositions non lues, rien n'est établi : L1 est une règle de population, pas une preuve de non-perte (L1-7).

**Dispositions tirées par le relecteur** (graine 20261205, hors échantillon du producteur).

| Disposition | Relation | Ce que L1 fait perdre |
| --- | --- | --- |
| A-V4-03b | same | rien : contrat l.345-346 identique |
| A-V4-42 | same | rien d'utile : v4 ; le contrat porte les liaisons ML-DSA (l.2658-2659) |
| A-V4-44 | refined | rien : contrat §18 l.2731-2737 |
| A-V4-59 | diverges | rien comme exigence ; la divergence reste un écart entre sources (V-01) |
| A-V4-69 | refined | rien de nouveau ; la tension 2 s / 11 s reste Q-02 |
| A-V4-88 | same | la formulation « vue expurgée » n'est pas reprise par le contrat ; §14 (l.2359-2362) porte l'effet ; perte faible, seul texte lié à IMP-13 |
| A-V4-145 | refined | rien : contrat l.1926, l.2035 |
| A-AM1-49 | diverges | disposition de l'amendement du 6 août, pas du corps v4 : L1 la balaie par erreur ; sortie du champ de L1 (L1-5) |

Conditions de L1 (L1-1 à L1-4 du producteur, L1-1 et L1-2 corrigées, L1-5 à L1-7 du relecteur) :

- **L1-1** (producteur, corrigée par le relecteur). A-V4-17, A-V4-20, A-V4-22, A-V4-25, A-V4-104, A-V4-133 et A-V4-134 sont rapportés comme limites ou écarts entre sources, avec leur ligne ADR, et non comme exigences. A-AM1-49 n'est pas dans cette liste (L1-5).
- **L1-2** (producteur, formulation corrigée). A-V4-100 est citée comme indice (non comme exigence) pour l'atteignabilité de static_psk (NV-01, NV-02, CT-19) : ce qu'elle ajoute au contrat (l.2805-2807) est « par configuration explicite » seulement.
- **L1-3** (producteur). Une disposition `diverges` n'est jamais écartée en la déclarant fausse : elle est rapportée comme écart entre sources.
- **L1-4** (producteur). Le périmètre de l'approbation est la population des exigences seulement, sans valeur d'interprétation authentique (R-G1).
- **L1-5** (relecteur). A-AM1-49 sort du champ de L1 : c'est un texte d'amendement, que la hiérarchie propre de l'ADR (l.9-13) place au-dessus du corps. Elle reste un écart entre sources (V-03).
- **L1-6** (relecteur). Pour les 11 dispositions `diverges` portées par un conflit enregistré (V-01, V-07, V-11), la règle de DEC-16 s'applique : la lecture la plus défavorable au protocole est instruite d'abord ; L1 ne les écarte pas.
- **L1-7** (relecteur). L1 est une règle de population, pas une preuve de non-perte pour les 60 dispositions non lues. Tout lot qui trouve dans une disposition `unclear` une exigence de sécurité absente du contrat la rapporte comme limite avec sa ligne ADR et rouvre L1 pour cette disposition.

approuvée par le relecteur sous conditions (DEC-13) ; la décision d'approuver appartient au relecteur, non au producteur.

**AMB-99** (préséance entre le préambule daté du contrat et son corps). Aucune préséance générale n'est retenue entre le préambule daté du contrat et son corps (AUD-GATE). Ce lot n'emploie aucune règle de récence : les énoncés des hypothèses viennent du catalogue ; les préconditions de non-vacuité citent le corps du contrat ; aucune hypothèse ne dépend d'une déclaration d'état datée du préambule.

## 7. Dépendances et garanties importées

**Graphe hypothèse vers hypothèse** (sans cycle, contrôlé par script) :

- `H-ETAT03-linux-ml_kem` dépend de `HYP-09`, `HYP-18`
- `H-ETAT03-linux-static_psk` dépend de `HYP-09`, `HYP-18`
- `H-ETAT03-wgnt-ml_kem` dépend de `HYP-09`, `HYP-18`
- `H-ETAT03-wgnt-static_psk` dépend de `HYP-09`, `HYP-18`
- `HC-01` dépend de `HYP-18`
- `HC-02` dépend de `HYP-15`, `HYP-09`
- `HC-03` dépend de `HYP-08`, `HYP-09`, `HYP-14`
- `HC-04` dépend de `HYP-03`, `HYP-02`
- `HC-05` dépend de `HYP-05`
- `HC-06` dépend de `HYP-15`
- `HC-08` dépend de `HYP-19`, `HYP-04`
- `HC-10` dépend de `HYP-04`
- `HC-11` dépend de `HYP-12`
- `HC-12` dépend de `HYP-03`, `HYP-14`
- `HC-13` dépend de `HYP-17`
- `HC-15` dépend de `HYP-13`, `HYP-19`
- `HC-16` dépend de `HYP-08`
- `HC-17` dépend de `HYP-17`
- `HC-18` dépend de `HYP-14`
- `HC-19` dépend de `HYP-14`, `HYP-04`
- `HC-20` dépend de `HYP-03`
- `HC-21` dépend de `HYP-02`
- `HYP-01` dépend de `HYP-12`
- `HYP-05` dépend de `HYP-11`
- `HYP-06` dépend de `HYP-16`
- `HYP-09` dépend de `HYP-08`
- `HYP-13` dépend de `HYP-19`
- `HYP-14` dépend de `HYP-03`
- `HYP-18` dépend de `HYP-09`
- `HYP-20` dépend de `HYP-19`

Les arêtes hypothèse vers obligation sont les 154 couples du §2.1 (HYP-07 compte pour 51). Les candidates dépendent des hypothèses ; l'inverse n'existe jamais : HC-08 et HC-10 étendent HYP-04, HC-01 s'appuie sur HYP-18.

**Garanties importées (arbitrage B01 N6).** Champs : `producer`, `revision`, `verdict`, `transitive_hypotheses`, `backend`, `mode`. Règle : Tout import d'un résultat sous hypothèse hérite de l'hypothèse ; aucune hypothèse n'est déchargée par un import croisé ; une hypothèse H-ETAT03 n'est jamais déchargée sans mesure sur cible.

- `producer` : identifiant de lot ou de résultat qui a produit la garantie
- `revision` : révision (repo_sha) de la garantie importée
- `verdict` : verdict du résultat importé, parmi les trois valeurs d'ACCEPTANCE-CRITERIA ; ouverte pour tout import dont le verdict n'est pas acquis
- `transitive_hypotheses` : toutes les hypothèses (HYP, HC, H-ETAT03) dont dépend le résultat importé, y compris celles de ses propres imports
- `backend` : linux, wgnt ou n/a
- `mode` : ml_kem, static_psk ou both

**Ce qu'un modèle qui part d'un état non initial doit déclarer.**

- L'état initial du modèle : états de slot (empty, configured_static, committed, preparing, revoked), génération runtime par pair (remise à zéro au redémarrage), plancher persisté et plancher runtime comme deux variables (AMB-30 L3), PSK courant ou absent (IMP-12 : deux cas).
- L'état d'admission : génération TLS/PQ admise par pair, empreintes (leur unicité est une propriété à prouver, HC-11 refusée), clés retirées (lieu non décidé : Q-19).
- L'état de confiance visible : ancres CA-PQ (une ou deux), CA-TLS (deux au plus), leaf gateway active et suivante, générations clientes, compteurs de révocation : garanties de la couche Astra importables (AUD-07 §5, G-A01 à G-A17) avec leurs HYP.
- L'instant relatif des horloges des deux bouts et du backend (HYP-15) ; l'état de l'observation du backend (référence mémorisée, valeur publiée) et sa lecture parmi trois contrats nommés (AMB-01 L1/L5, L2, L3).
- Le profil adverse (adversary.yaml) et ses instants de divulgation : tout modèle qui part d'un état non initial déclare quels secrets sont déjà divulgués et quand.

Garanties de la couche Astra que `IFC-02` peut importer d'après AUD-07 §5 (G-A01 à G-A17) : chacune avec son producteur (AUD-07), sa révision (83a0221e, sources normatives inchangées depuis la baseline), son verdict (ouverte : audit documentaire) et ses hypothèses transitives (HYP-02, 05, 10, 11, 12, 15, 16). Détail dans `hypotheses.yaml`, `imported_guarantees.candidate_imports`. Exemple d'import pour ETAT-03 : producteur `TLA-04`, hypothèses transitives `H-ETAT03-<backend>-<mode>`, `HYP-09`, `HYP-18`, `HC-01`.

## 8. Non-vacuité : conditions de configuration par mode

Pour qu'une exécution nominale existe dans chaque mode, ces conditions doivent tenir. Elles ne sont pas des hypothèses du catalogue ; ce sont des préconditions nommées.

| ID | Mode | Côté | Condition | État |
| --- | --- | --- | --- | --- |
| NV-01 | static_psk | gateway | Le plancher du pair est abaissé à static_psk côté gateway par édition locale explicite de network.toml suivie d'un redémarrage de heliosd (§14 : « Une baisse exige une édition locale explicite de network.toml puis un redémarrage de heliosd »). | non établie |
| NV-02 | static_psk | Orion | Orion détient un profil Helios dont le mode et le plancher valent static_psk. | non établie, probablement inatteignable par import |
| NV-03 | static_psk | les deux | Le même PSK statique de 32 octets est configuré des deux côtés, hors bande, par le pipeline du §4.3 (HYP-19) ; une gateway dont un pair porte un PSK mal formé ne démarre pas (§9.1). | décision d'exploitation |
| NV-04 | ml_kem | gateway | Le pair est admis avec certificat PQ et plancher ml_kem (toute nouvelle admission reçoit ml_kem, sans exception). | contrat |
| NV-05 | both | les deux | Le backend WireGuard est joignable, applique la pose et publie l'observation avec une résolution et une latence compatibles avec le délai de confirmation (HC-01, HC-06, HYP-16, HYP-18). | mesure sur cible requise |
| NV-06 | both | les deux | Les horloges respectent la dérive de ±30 s pour l'horodatage de la requête ; le stockage durable est disponible (HYP-15, HYP-05). | décision d'exploitation |
| NV-07 | ml_kem | les deux | Le fournisseur d'aléa est instancié, a fait son reseed avec succès, et l'échange ML-KEM est disponible (HYP-03, HYP-04, HC-08). | non justifiée |

**Point ouvert signalé.** En `static_psk`, **le mode est probablement inatteignable côté Orion par import de profil** : le seul import qui crée un profil Helios est le document signé v5, qui refuse tout mode ou plancher autre que `ml_kem` (AUD-08 orion §6 ; l'écart D-46, qui prétendait le contraire, est retiré). Côté gateway, il n'est atteignable que par l'abaissement local du plancher (édition de `network.toml` puis redémarrage) : c'est la lecture A de CT-19, hors protocole. La précondition nommée **NV-01 n'est pas établie** et **NV-02 non plus** ; la part admission du mode reste ouverte (Q-12, Q-08, Q-03). Aucun résultat en `static_psk` ne peut se dire de bout en bout tant que ces deux préconditions ne sont pas tranchées ; AUD-GATE (CT-19) demande aux lots B15 et B16 de porter la non-vacuité par mode. L'indice de l'ADR (A-V4-100, « utilisable par configuration explicite ») va dans le sens de la lecture A sans l'établir.

## 9. Désaccords et points ouverts

**Désaccords avec les sources auditées.**

- **D1. AMB-89.** AUD-GATE retient L1 ; le relecteur l'approuve sous conditions L1-1 à L1-7 ; elle écarte des dispositions de sécurité absentes du contrat (A-V4-22) et un indice sur la voie de configuration de `static_psk` (A-V4-100).
- **D2. Routage d'IMP-20.** AUD-GATE l'oriente vers SPEC-HYPOTHESES. La part « la suppression du bloc ou la réutilisation de l'identifiant ne l'effacent pas » est l'énoncé d'ETAT-09 côté Orion : elle est refusée comme hypothèse (HC-05, `partielle_a_borner`). Seule la survie du stockage est retenue.
- **D3. Routage de D-44 et D-49.** `gate.yaml` les confie à SPEC-HYPOTHESES. L'unicité des empreintes est une part d'IDE-02 : HC-11 est refusée pour circularité et l'unicité reste une propriété à prouver (PROP-IDE) et un écart à confirmer (RUST-09).
- **D4. IMP-24.** Disposition `limite` dans gate.yaml mais routée ici : HC-07 est proposée comme limite d'exploitation, sans valeur d'hypothèse importée par une preuve.
- **D5. HYP-07 et HYP-17.** Ce sont des définitions de scénario, non des hypothèses sur le monde : proposées comme portées par SPEC-ADVERSARY (profils), `non justifiée` dans le registre faute d'une valeur plus juste parmi les quatre états.

**Points ouverts.**

- **OUV-H1** Atteignabilité de `static_psk` : NV-01 et NV-02 non établies (§8).
- **OUV-H2** Aucune cible disponible : les facettes « mesure sur cible requise » (HYP-05, 08, 09, 11, 15, 18 et HC-01, HC-02, HC-05, HC-06) et les quatre fiches H-ETAT03 restent ouvertes.
- **OUV-H3** Le contrat d'interface IFC-04 (observation du handshake) n'est pas écrit : HYP-18 et H-ETAT03 en dépendent ; trois lectures nommées d'AMB-01 (L1/L5, L2, L3).
- **OUV-H4** Aucune source primaire relue : CMP-02 doit lire les sources « à lire » (S39, S24 à S29, S06, S09, S10, S12, S13, S47 introuvable) avant qu'une facette devienne `preuve importée`.
- **OUV-H5** HC-02 : marge côté Orion peut-être nulle (calcul sur valeurs écrites, non observé) : l'hypothèse peut être fausse.
- **OUV-H6** Les listes « obligations qui dépendent de l'hypothèse » et « lots importateurs » sont une lecture du producteur.
- **OUV-H7** Les dispositions `absent` A-V4-17, -20, -22, -25 (instruites) et A-V4-104, -133, -134 (non instruites) : à rapporter comme limites ou écarts entre sources (condition L1-1). A-AM1-49 est `diverges`, d'un amendement : hors du champ de L1 (L1-5), écart entre sources V-03.

## 10. Propositions soumises à l'approbation du relecteur

Le relecteur a approuvé AMB-89 et les quatre fiches H-ETAT03 sous conditions (section « Approbations du relecteur (DEC-13) »). Les autres propositions restent soumises à son approbation ; il n'en a refusé aucune.

1. **AMB-89 : lecture L1 sous les conditions L1-1 à L1-7** (§6) : approuvée par le relecteur.
2. **Verdicts de circularité** : refuser HC-11, HC-13, HC-16 comme hypothèses ; renvoyer HC-14, HYP-07 et HYP-17 à SPEC-ADVERSARY ; admettre HYP-04, HYP-06, HYP-11, HYP-15, HYP-16, HYP-19 et HC-05 avec leur borne (§3, §5).
3. **Les 21 candidates HC-nn** comme propositions hors catalogue, HC-07 comme limite d'exploitation (§3).
4. **Les quatre fiches H-ETAT03** : contenu, argument de non-équivalence, test de retrait attendu, mesure requise (§4) : approuvées sous condition par le relecteur.
5. **La règle « état = facette la moins justifiée »** et l'ordre des quatre états (§1).
6. **NV-01 et NV-02** comme préconditions nommées non établies du mode `static_psk` (§8).
7. **Les listes d'obligations, de MEN et de lots** par hypothèse (§2.1, §2.4), lecture du producteur.

## 11. Limites et ce qui n'a pas été fait

- Aucun verdict, aucun modèle, aucun outil de preuve ; aucune cible.
- Aucune source primaire relue ; les facettes `preuve importée` (HYP-08, HYP-09, HYP-13) relaient CMP-01 et ses repères. Je n'ai pas relu les théorèmes.
- ADR-005 lu aux 19 dispositions de l'échantillon seulement ; ROTATION-CERTIFICATS.md non lu par ce livrable ; AUD-GATE.md §5 et le tableau des IMP seulement ; AUD-09 et AUD-05.md non lus.
- Code Rust jamais ouvert ; D-nn cités d'après AUD-08.
- L'échantillon AMB-89 n'est pas aléatoire (19 sur 79, biais déclaré §6) ; les 58 dispositions `same` ou `refined` ne sont pas revérifiées hors échantillon.
- Les arguments de circularité portent sur les énoncés ; ils ne remplacent pas le test de sensibilité des modèles (ACCEPTANCE-CRITERIA).

## Approbations du relecteur (DEC-13)

Inscrites telles que rendues (`REVIEW-B12.md` §3). Aucune n'est un verdict d'obligation.

| Objet | Décision | Conditions et application dans ce lot |
| --- | --- | --- |
| AMB-89, lecture L1 | approuvée sous condition | L1-1 : A-V4-17, A-V4-20, A-V4-22, A-V4-25, A-V4-104, A-V4-133 et A-V4-134 sont rapportés comme limites ou écarts entre sources, avec leur ligne ADR, et non comme exigences. A-AM1-49 n'est pas dans cette liste (L1-5). ; L1-2 : A-V4-100 est citée comme indice (non comme exigence) pour l'atteignabilité de static_psk (NV-01, NV-02, CT-19) : ce qu'elle ajoute au contrat (l.2805-2807) est « par configuration explicite » seulement. ; L1-3 : Une disposition `diverges` n'est jamais écartée en la déclarant fausse : elle est rapportée comme écart entre sources. ; L1-4 : Le périmètre de l'approbation est la population des exigences seulement, sans valeur d'interprétation authentique (R-G1). ; L1-5 : A-AM1-49 sort du champ de L1 : c'est un texte d'amendement, que la hiérarchie propre de l'ADR (l.9-13) place au-dessus du corps. Elle reste un écart entre sources (V-03). ; L1-6 : Pour les 11 dispositions `diverges` portées par un conflit enregistré (V-01, V-07, V-11), la règle de DEC-16 s'applique : la lecture la plus défavorable au protocole est instruite d'abord ; L1 ne les écarte pas. ; L1-7 : L1 est une règle de population, pas une preuve de non-perte pour les 60 dispositions non lues. Tout lot qui trouve dans une disposition `unclear` une exigence de sécurité absente du contrat la rapporte comme limite avec sa ligne ADR et rouvre L1 pour cette disposition. |
| `H-ETAT03-linux-ml_kem` | approuvé sous condition | (1) « énonce » au lieu d'« établit » : une hypothèse non déchargée n'établit rien ; (2) IMP-01 est une propriété de course que la mesure peut réfuter mais pas établir ; elle se ferme par IFC-04 ou l'atomicité de la pose ; (3) contenu identique pour linux et wgnt faute de source propre à WireGuard-NT ; la mesure instancie par backend ; (4) les deux mutations (retrait de la fiche, retrait du contrôle de la gateway) sont une attente à faire reproduire par TLA-04, TIM-06, CMP-05 ; (5) ETAT-03 reste ouverte (DEC-11) : elle ne peut être qu'établie sous H-ETAT03, tant que la composante Cible n'a pas de trace sur cible Appliqué : colonne « Ce qu'elle énonce », `imp01_nature`, `identical_content_note`, `reviewer_approval`. |
| `H-ETAT03-linux-static_psk` | approuvé sous condition | (1) « énonce » au lieu d'« établit » : une hypothèse non déchargée n'établit rien ; (2) IMP-01 est une propriété de course que la mesure peut réfuter mais pas établir ; elle se ferme par IFC-04 ou l'atomicité de la pose ; (3) contenu identique pour linux et wgnt faute de source propre à WireGuard-NT ; la mesure instancie par backend ; (4) les deux mutations (retrait de la fiche, retrait du contrôle de la gateway) sont une attente à faire reproduire par TLA-04, TIM-06, CMP-05 ; (5) ETAT-03 reste ouverte (DEC-11) : elle ne peut être qu'établie sous H-ETAT03, tant que la composante Cible n'a pas de trace sur cible Appliqué : colonne « Ce qu'elle énonce », `imp01_nature`, `identical_content_note`, `reviewer_approval`. |
| `H-ETAT03-wgnt-ml_kem` | approuvé sous condition | (1) « énonce » au lieu d'« établit » : une hypothèse non déchargée n'établit rien ; (2) IMP-01 est une propriété de course que la mesure peut réfuter mais pas établir ; elle se ferme par IFC-04 ou l'atomicité de la pose ; (3) contenu identique pour linux et wgnt faute de source propre à WireGuard-NT ; la mesure instancie par backend ; (4) les deux mutations (retrait de la fiche, retrait du contrôle de la gateway) sont une attente à faire reproduire par TLA-04, TIM-06, CMP-05 ; (5) ETAT-03 reste ouverte (DEC-11) : elle ne peut être qu'établie sous H-ETAT03, tant que la composante Cible n'a pas de trace sur cible Appliqué : colonne « Ce qu'elle énonce », `imp01_nature`, `identical_content_note`, `reviewer_approval`. |
| `H-ETAT03-wgnt-static_psk` | approuvé sous condition | (1) « énonce » au lieu d'« établit » : une hypothèse non déchargée n'établit rien ; (2) IMP-01 est une propriété de course que la mesure peut réfuter mais pas établir ; elle se ferme par IFC-04 ou l'atomicité de la pose ; (3) contenu identique pour linux et wgnt faute de source propre à WireGuard-NT ; la mesure instancie par backend ; (4) les deux mutations (retrait de la fiche, retrait du contrôle de la gateway) sont une attente à faire reproduire par TLA-04, TIM-06, CMP-05 ; (5) ETAT-03 reste ouverte (DEC-11) : elle ne peut être qu'établie sous H-ETAT03, tant que la composante Cible n'a pas de trace sur cible Appliqué : colonne « Ce qu'elle énonce », `imp01_nature`, `identical_content_note`, `reviewer_approval`. |

Approbations de SPEC-ADVERSARY reprises pour mémoire (ADV-IMP-04, REN-27, DEV-01 à DEV-12) : voir `SPEC-ADVERSARY.md`. ADV-IMP-04 admis sous condition donne à NV-01 et NV-02 la place de préconditions citées par tout résultat `static_psk` (§8).

## Corrections après revue B12

Chaque constat a été vérifié aux lignes citées du catalogue (`IMP-30` dans `implicit.yaml`, ETAT-03 l.282, l.195-200) avant correction.

| Constat | Suite | Action ou motif |
| --- | --- | --- |
| P1-4 HC-09 exclut l'édition de network.toml | appliqué | HC-09 est restreinte à l'unicité de l'instance et à l'absence d'écrivain concurrent non sérialisé sur le plan de données ; le rechargement et l'abaissement local du plancher (CAP-STO-03, NV-01) restent dans le modèle ; circularité refaite : `partielle_a_borner`, borne écrite ; TLA-02 « avec et sans » conservé. La formulation s'écarte de celle d'IMP-30, qui nommait aussi network.toml : écart consigné dans la fiche. |
| P2-7 fiches H-ETAT03 | appliqué | « Ce qu'elle énonce » ; IMP-01 dite propriété de course que la mesure peut réfuter mais pas établir (fermée par IFC-04 ou l'atomicité de la pose) ; contenu identique linux et wgnt, dit ; mutations en attente de TLA-04, TIM-06, CMP-05 ; ETAT-03 reste ouverte. |
| P2-8 incohérences de L1 | appliqué | A-AM1-49 sort de L1 (L1-5) ; OUV-H7 corrigé ; L1-1 corrigée (A-V4-104, -133, -134 incluses, A-AM1-49 exclue) ; L1-2 reformulée (le contrat dit déjà « mode v5 explicite », A-V4-100 ajoute « par configuration explicite ») ; L1-5 à L1-7 ajoutées ; ce que L1 fait perdre est dit (A-V4-88 incluse) ; les 8 dispositions du relecteur sont portées. |
| P3-4 HYP-07 et HYP-17 comptées « non justifiée » | appliqué | Champ `dependency_kind` (définition de scénario : la liste d'obligations est une portée, non une dépendance) ; décomptes d'états donnés aussi hors HYP-07 et HYP-17. |
| Remarque : IMP-09 sans DEC-13 | appliqué | HC-03 dit qu'elle reste ouverte sans revue spécialisée (DEC-13). |
| Mutations H5c, H9, H9b (circularité lexicale) | appliqué | Le test lexical est remplacé : l'argument doit nommer une obligation de l'entrée ; une entrée `partielle_a_borner` porte un champ `bound` exploitable ; une entrée refusée porte un bloc `refusal` (obligation équivalente, part, source de la ligne du catalogue) et ne peut être reclassée sans `reclassification_motif`. |
| Mutations H6c, H13 (fiches H-ETAT03) | appliqué | Test de retrait non vide et lié à ETAT-03 ; énoncé de non-équivalence distinct de l'énoncé catalogue d'ETAT-03 ; arguments nommant ETAT-03 et H-ETAT03 ; contenus linux et wgnt identiques ; `states_what` requis. |
| Cohérence HC et NV (§6 du rapport) | appliqué | Contrôle de HC-09 contre CAP-STO-03 et NV-01 dans le script. |

**Contestations.** Aucune contestation sur les constats de ce livrable. Les contestations de SPEC-ADVERSARY.md (P2-3 pour ADV-PEER et ADV-HOST-GW, P3-2 pour DISC-15) ne touchent pas les hypothèses.

**Décomptes avant et après.**

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Hypothèses du catalogue | 20 | 20 |
| Candidates HC | 21 | 21 |
| Fiches H-ETAT03 | 4 | 4 |
| Circularité non_circulaire / partielle / renvoyée / refusée | 28 / 7 / 3 / 3 | 27 / 8 / 3 / 3 |
| États des 20 HYP (non justifiée / mesure / exploitation) | 13 / 6 / 1 | 13 / 6 / 1 |
| Conditions de L1 | 4 | 7 |
| Dispositions examinées pour AMB-89 | 19 | 27 (19 + 8 du relecteur) |
| Sources citées | 84 | 87 |

## 12. Sortie du script

```text
hypothèses: 20  candidates: 21  fiches H-ETAT03: 4  sources: 87
états des 20 HYP: {'non justifiée': 13, 'mesure sur cible requise': 6, "décision d'exploitation": 1}
circularité (HYP + HC): {'non_circulaire': 27, 'partielle_a_borner': 8, 'non_hypothese_renvoyee': 3, 'circulaire_refusee': 3}
états des HYP hors renvoyées (HYP-07, HYP-17): {'non justifiée': 11, 'mesure sur cible requise': 6, "décision d'exploitation": 1}
arêtes hypothèse vers hypothèse: 42  échantillon AMB-89: 19
IMP orientées vers SPEC-HYPOTHESES: ['IMP-03', 'IMP-06', 'IMP-09', 'IMP-10', 'IMP-20', 'IMP-23', 'IMP-24', 'IMP-26', 'IMP-30', 'IMP-33']
ambiguïtés adressées à SPEC-HYPOTHESES: ['AMB-89', 'AMB-99'] ; traitées: ['AMB-89', 'AMB-99']
errors: 0
exit=0
```
