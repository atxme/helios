---
task: SPEC-INTERFACES
batch: B13
repo_sha: ce3315e2   # git rev-parse --short HEAD au départ ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: formal/AGENTS.md   # entier
    git_blob_or_sha256: 987a4eec724226bb032a4fc11082f476d1fcf3c3
  - path: formal/ACCEPTANCE-CRITERIA.md   # entier
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md   # entier
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/DECISIONS.md   # DEC-02 à DEC-05, DEC-11 à DEC-17
    git_blob_or_sha256: 0fd5543ccf26b265a15486b1562a8c10b6971892
  - path: formal/governance/gov-review/ARBITRAGE-B01.md   # N2, N3, N6 et ligne B13 des conditions par batch
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01
  - path: formal/governance/checkpoints/B11.md   # section « Réserves et conditions transmises »
    git_blob_or_sha256: d73238daffcb99ccb0584801037568475eb891f0
  - path: formal/governance/checkpoints/B12.md   # section « Réserves et conditions transmises »
    git_blob_or_sha256: acc770889c7c1f8c4e587c522a0da8e53d7e74b0
  - path: formal/specification/INTERFACE-CONTRACTS.md   # entier
    git_blob_or_sha256: 320259a1fe6679b8e6ffb963a326a6bb0b85825b
  - path: formal/specification/MODEL-SEMANTICS.md   # entier
    git_blob_or_sha256: d53dff04f1fab3b69117b25482bd1478a459de1b
  - path: formal/specification/reference/spec-events/events.yaml   # chargé par script (identifiants, groupes, points LIN)
    git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2
  - path: formal/specification/reference/spec-state/state.yaml   # chargé par script (variables, transitions, conditions PRJ)
    git_blob_or_sha256: c44c4718ead899e3e7e22f7e77c50fbe8e9d8651
  - path: formal/specification/reference/spec-hypotheses/hypotheses.yaml   # chargé par script (HYP, HC, fiches H-ETAT03, NV, registre des imports)
    git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955
  - path: formal/specification/reference/spec-adversary/adversary.yaml   # non rouvert ; seulement via SPEC-HYPOTHESES
    git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27
  - path: formal/specification/reference/REVIEW-B11.md   # section « Seconde passe »
    git_blob_or_sha256: dca424bb93a9e1bde2121a0367f9835ccff4b239
  - path: formal/specification/reference/REVIEW-B12.md   # non relu en entier ; réserves via B12.md
    git_blob_or_sha256: dc451e796138ba04c1ecb3f18e3e4d2eca8e017c
  - path: formal/specification/audit/aud-gate/AUD-GATE.md   # §1, §2, §3, §6, §7
    git_blob_or_sha256: 27fd9d9307f05194824e1e93d22bbf149233acd6
  - path: formal/specification/audit/aud-gate/gate.yaml   # chargé par script
    git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d
  - path: formal/specification/audit/aud-06/implicit.yaml   # entrées IMP-01, 02, 05, 08, 11, 14, 15, 16, 17, 27, 28, 31, 32, 34, 35 lues
    git_blob_or_sha256: 704ce0077821fe532441c4fab07bf5e19853b3b1
  - path: formal/specification/audit/aud-05/ambiguities.yaml   # AMB-01, 02, 03, 30, 41 lues
    git_blob_or_sha256: 5b04d5c2cf1d707c4ddf4f2e7849c88b3484fd9c
  - path: formal/specification/audit/aud-08/AUD-08-gateway.md   # §5, §9
    git_blob_or_sha256: 750b4a7c1be2d4e98abb8926a8c57afc7e8d75b2
  - path: formal/specification/audit/aud-08/AUD-08-orion.md   # §3, §10
    git_blob_or_sha256: 15abcbc778a3c9b54a13a9a812e8706ee9b97871
  - path: formal/specification/audit/aud-07/AUD-07.md   # §4, §5, §6
    git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d
  - path: formal/models/composition/cmp-01/NOTIONS.md   # §1, §2, §3 (lecture bibliographique)
    git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml   # chargé par script (index)
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml   # chargé par script (index)
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml   # chargé par script (index)
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744
  - path: formal/specification/audit/aud-01/clauses-00.yaml   # chargé par script (index)
    git_blob_or_sha256: 73b26661bf8297c678d7857e30501ccb662ad108
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lignes citées par les clauses (voir interfaces.yaml) ; le reste par l'index AUD-01
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: .devcontainer/formal-v5/README.md   # section Particularités, Kani, Limites
    git_blob_or_sha256: ca312d78f4ebd47f21a29c7a5217ef937877c0a8
  - path: formal/governance/tools-pin/TOOLS-PIN.md   # tableau des versions
    git_blob_or_sha256: 91854ffeef705de6b6a128421ff473f4811edd79
  - path: formal/TASK-REGISTRY.yaml   # identifiants des lots
    git_blob_or_sha256: 50df2ed09725805dd28ff1fc65db4b8057b8e724
  - path: formal/specification/reference/REVIEW-B13.md   # P1-1 à P1-4, P2-1 à P2-6, P2-13, P3-1 à P3-5, P3-11
    git_blob_or_sha256: 2c36dbacfa92a849e5e886d9021bec6432ab6d3a
  - path: formal/specification/reference/spec-state/state.yaml   # corrigé en B13 ; variables et transitions citées
    git_blob_or_sha256: c44c4718ead899e3e7e22f7e77c50fbe8e9d8651
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/reference/spec-interfaces/check_interfaces.py
bounds: n/a (lecture, définition et contrôle mécanique ; aucun outil de preuve, aucun build, aucun accès réseau)
verdict: ouverte
limits: >-
  LIMITE PRINCIPALE POUR LES LOTS AVAL : sur 121 clauses, 81 ne sont ni lues dans une source normative ni mesurées (39 « non justifiée », 42 « relayée d'un audit ») ; 4 seulement sont « écrite dans le texte ». Un résultat qui importe une de ces 81 clauses l'importe comme supposition, avec le verdict « ouverte » pour la part qui en dépend. Les tests de circularité ne sont contrôlés que par relecture, pas par script.
  Contrats produits par lecture ; aucun modèle, aucun verdict, aucune mesure sur cible (aucune cible disponible).
  Les citations du contrat sont contrôlées mécaniquement à la baseline fced071d ; les citations des fichiers d'audit le sont à la révision de campagne ; ni l'adéquation d'une citation à une clause, ni le contenu libre des tests de circularité ne le sont.
  Le Rust n'est connu que par AUD-08 ; les bibliothèques tierces (defguard_wireguard_rs, piles QUIC et TLS), ROTATION-CERTIFICATS.md, les sources cryptographiques primaires et le comportement du noyau Linux et de WireGuard-NT n'ont pas été lus.
  Les 17 garanties G-A et les 20 non-garanties N-A d'IFC-02 sont relayées d'AUD-07. Les clauses « non justifiée » sont des suppositions à instruire, non des garanties.
  Seuls les passages listés dans inputs ont été lus dans le contrat ; les autres clauses viennent de l'index AUD-01.
reviewer: "relecteur Sonnet indépendant de B13, deux passes, accepté avec réserves (REVIEW-B13.md)"
artifacts: n/a (aucun artefact hors Git)
---

# SPEC-INTERFACES : contrats d'interface entre modèles et dépendances

Ce lot fixe, pour chaque dépendance qu'un modèle ne modélise pas, ce que le modèle en importe : producteur, consommateurs, événements et variables de la frontière, et une liste de clauses numérotées. Il ne modélise rien et ne rend aucun verdict. `interfaces.yaml` fait foi ; ce document le résume. Le contrôle est `check_interfaces.py`.

**Chiffres.** 11 contrats, 121 clauses (42 relayée d'un audit, 39 non justifiée, 17 mesure sur cible requise, 11 lecture du code, 8 source tierce à lire, 4 écrite dans le texte), 19 clauses refusées pour circularité (18 énoncés distincts), 3 contrats nommés pour IFC-04, 15 exigences implicites orientées vers ce lot, toutes portées.

## 1. Règles de lecture

| Règle | Application |
| --- | --- |
| Producteur | La dépendance non modélisée. Le modèle consommateur importe la clause ; il ne la démontre pas. |
| Clause | Un énoncé de ce que la dépendance garantit (`guarantee`) ou ne garantit pas (`non_guarantee`), ou une condition de transfert (`transfer_condition`, IFC-08 seulement). Identifiant `IFC-nn.cX` (`gX` et `nX` pour les garanties et non-garanties importées d'AUD-07). |
| Source | Clause du contrat (lignes, SHA, citation sur une ligne physique), fichier d'audit cité à la révision de campagne, référence (IMP, AMB, D, CT), ou « aucune source : supposition à instruire ». |
| Justification | `écrite dans le texte` (citation du contrat à la baseline, contrôlée), `relayée d'un audit` (identifiant AUD-07 ou autre livrable et marque G, L, I, NS ; une marque L ou I n'est jamais une garantie), `lecture du code` (jamais une exécution), `mesure sur cible requise` (ouverte : aucune cible), `source tierce à lire`, `non justifiée`. Aucune clause n'est marquée satisfaite. |
| Circularité | Chaque clause porte son test : elle ne reprend pas l'obligation qu'elle sert. Les énoncés qui le seraient sont listés au §8 et ne sont pas des clauses. |
| Retrait | Chaque clause dit le comportement attendu, à vérifier, d'une copie de modèle où elle est retirée. Ce n'est jamais un résultat. |
| Variantes | Pour IFC-02, IFC-04, IFC-06 et IFC-11 : le contrat permissif d'abord (R-G2, DEC-16), puis les contrats restreints, puis la variante « implémentation » (ce que le Rust lu fait). Une clause de variante `all` vaut pour toutes. |
| Modes | Fraîcheur et appartenance restent séparées par mode (DEC-12). En `static_psk`, l'appartenance n'est pas énoncée. |

## 2. Contrats

| Contrat | Titre | Producteur | Consommateurs | Variantes | Clauses |
| --- | --- | --- | --- | --- | --- |
| `IFC-01` | QUIC/mTLS vers le protocole | pile QUIC et TLS 1.3 (tierce, non modélisée) | TAM-00, TAM-02, TLA-11, PROP-IDE, PROP-OBS, RUST-10, EXP-07 | - | 8 |
| `IFC-02` | Astra et opérateur vers le protocole : états de confiance visibles et instants de lecture | couche Astra, opérateur, coffre et profils de confiance (non modélisés ; AUD-07) | TAM-09, TLA-08, TIM-07, PROP-IDE, PROP-ETAT | `IFC-02-permissive`, `IFC-02-implementation` | 41 |
| `IFC-03` | Cryptographie vers Tamarin, l'état et la composition | primitives ML-DSA-87, ML-KEM-1024, HKDF-SHA-512, HMAC-SHA-512, SHA-256, X25519 (modèle symbolique du lot Tamarin) | TAM-00, TAM-03, TAM-06, TAM-08, TAM-12, CMP-02, CMP-03, CMP-04, CMP-05 | - | 8 |
| `IFC-04` | WireGuard et backend vers le protocole : pose, handshake, publication, lecture | backends WireGuard noyau Linux et WireGuard-NT, bibliothèque de configuration (tierces, non modélisées) | TLA-03, TLA-04, TIM-06, TIM-09, CMP-05, PROP-ETAT, RUST-04, RUST-08, EXP-01, EXP-02, EXP-03, EXP-04 | `IFC-04-permissive`, `IFC-04-strict`, `IFC-04-implementation` | 21 |
| `IFC-05` | Stockage vers l'état et la reprise | système de fichiers, appel de synchronisation, support de stockage (tiers, non modélisés) | TLA-06, TLA-07, PROP-ETAT, PROP-ENR, EXP-06 | - | 8 |
| `IFC-06` | Horloges, compteurs et ordonnanceur vers l'état et le temps | horloges système, monotones et compteurs ; ordonnanceur ; suspension (plateforme, non modélisés) | TIM-00, TIM-03, TIM-07, TIM-09, TLA-12, EXP-12, EXP-10 | `IFC-06-permissive`, `IFC-06-implementation` | 4 |
| `IFC-07` | Tunnel, pare-feu et routage vers le retrait et le renouvellement | WireGuard (routage par clé), pare-feu, routes, pile réseau du système (tiers, non modélisés) | TLA-09, TAM-10, PROP-VIE, EXP-07, EXP-09 | - | 5 |
| `IFC-08` | Modèles vers la validation du Rust : conditions de transfert par type de propriété | résultats de modèles (Tamarin, TLC, Apalache, TChecker ou temps discret) | PROP-SCHEMA, RUST-01, RUST-03, RUST-04, RUST-08, RUST-RESULTS, REV-RUST, TLA-13, TAM-RESULTS | - | 7 |
| `IFC-09` | Opérateur et enrôlement vers l'admission | opérateur, enrôlement et canal de fichiers (humain et hors protocole) | TAM-01, PROP-ENR, TLA-06, RUST-09 | - | 7 |
| `IFC-10` | Plateforme : TPM et stockage protégé de l'OS | TPM de la gateway, DPAPI ou équivalent côté client (composants de la plateforme) | RUST-06, RUST-09, EXP-08, PROP-OBS | - | 3 |
| `IFC-11` | Livraison des écritures backend : ordre, atomicité, démarrage | contrôleur du plan de données et backends (noyau, WireGuard-NT, bibliothèque de configuration) | TLA-03, TLA-05, TLA-07, TLA-02, RUST-04, EXP-03, EXP-05, EXP-06 | `IFC-11-permissive`, `IFC-11-strict`, `IFC-11-implementation` | 9 |

## 3. Clauses par contrat

Colonnes : nature, variante, état de justification, hypothèses. Énoncé résumé ; le texte complet, les sources, les tests de circularité et les effets du retrait sont dans `interfaces.yaml`.

### `IFC-01` QUIC/mTLS vers le protocole

IFC-01 de INTERFACE-CONTRACTS.md ; IMP-34 et IMP-35 (gate.yaml, disposition ifc).

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-01.c1` | guarantee | all | source tierce à lire | HYP-01, HYP-07 | Une connexion que la pile déclare mutuellement authentifiée (TLS 1.3 dans QUIC) porte l'identité TLS vérifiée de chaque bout : chaîne, période de validité et nom du certificat présenté sont … |
| `IFC-01.c2` | guarantee | all | source tierce à lire | HYP-01 | La pile n'accepte ni reprise de session TLS ni données 0-RTT : chaque connexion refait le mTLS et présente le certificat courant ; |
| `IFC-01.c3` | guarantee | all | source tierce à lire | HYP-07, HC-07 | La pile valide l'adresse source par Retry avant tout travail protégé : une adresse source falsifiée n'atteint pas TLS. |
| `IFC-01.c4` | guarantee | all | source tierce à lire | HYP-15, HC-06 | La pile borne la durée absolue d'une connexion après Retry à 90 secondes, sans la prolonger par progrès partiel, nouveau challenge ou nouvelle trame ; |
| `IFC-01.c5` | guarantee | all | source tierce à lire | HYP-07 | La pile impose un seul flux bidirectionnel initié par Orion, aucun flux unidirectionnel, des fenêtres de réception bornées (196620 octets) ; |
| `IFC-01.c6` | non_guarantee | all | écrite dans le texte | HYP-16, HYP-07 | La perte du commit est un comportement attendu du protocole : Orion, ne recevant rien, épuise le délai de confirmation et renégocie ; |
| `IFC-01.c7` | non_guarantee | all | relayée d'un audit | HYP-01, HYP-12 | La pile ne garantit pas que la paire (empreinte TLS, empreinte PQ) présentée appartient à la même génération admise, ni que l'empreinte TLS résout vers un pair admis : la résolution vers … |
| `IFC-01.c8` | non_guarantee | all | non justifiée | HYP-16, HYP-07 | La pile ne garantit pas la livraison d'un datagramme ni d'un message applicatif : l'adversaire réseau peut refuser, retarder ou rejouer des datagrammes (NetworkDeliveryFault, … |

### `IFC-02` Astra et opérateur vers le protocole : états de confiance visibles et instants de lecture

IFC-02 de INTERFACE-CONTRACTS.md ; AUD-07 §4 à §6 ; IMP-16 et IMP-17 (variantes, Q-07 ouverte).

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-02.c1` | non_guarantee | permissive | non justifiée | HYP-15, HYP-05 | Variante permissive. La lecture de l'état de confiance visible par la négociation (GatewayTrustStateRead, OrionTrustStateRead) peut avoir lieu à n'importe quelle étape (ouverture, requête, … |
| `IFC-02.c2` | non_guarantee | permissive | relayée d'un audit | HYP-15, HYP-16 | Variante permissive. Orion et la gateway peuvent détenir des états de confiance différents ; |
| `IFC-02.c3` | guarantee | implementation | lecture du code | HYP-15 | Variante implémentation. Le Rust lit un instantané : après `verify_against`, aucune relecture du registre ni des épingles n'a lieu avant la pose ni jusqu'au commit ; |
| `IFC-02.c4` | guarantee | all | relayée d'un audit | HYP-11 | Le producteur expose la décision, la diffusion, la réception, la persistance, l'activation et le retrait de l'état de confiance comme des étapes distinctes, avec au moins quatre sens d'« … |
| `IFC-02.g01` | guarantee | all | relayée d'un audit | HYP-05, HYP-11 | Les transitions **ordinaires** sont strictement séquentielles (`current + 1` ; égal = rejeu idempotent si octets identiques, inférieur = rollback, supérieur = saut refusé) ; l'état et le compteur sont écrits atomiquement et synchronisés **avant** qu'une leaf soit acceptée ou servie ; une erreur d'écriture laisse l'état précédent Conditions (AUD-07 §5) : Stockage conforme ; pas de restauration d'instantané (N-A12) ; le texte ne dit pas ici la règle des transitions non ordinaires (`emergency_replacement`, `key_recovery` : [R-TRANS-ACTIVE]) |
| `IFC-02.g02` | guarantee | all | relayée d'un audit | HYP-05 | Une époque de décision annulée est consommée et jamais réutilisée ; le champ filaire nomme l'époque candidate Conditions (AUD-07 §5) : Idem G-A01 |
| `IFC-02.g03` | guarantee | all | relayée d'un audit | HYP-11 | État gateway du profil borné **par famille** : au plus deux leafs TLS et deux leafs PQ (actif + suivant), jamais davantage ; `next_*` cohérents avec un seul objet de transition Conditions (AUD-07 §5) : Profil intact ; « leaf gateway » ambigu en V (E-03) |
| `IFC-02.g04` | guarantee | all | relayée d'un audit | HYP-12, HYP-11 | État client borné : `active` ; `pending` et `next` jamais renseignés ensemble (le texte n'exige pas que l'un soit présent) ; `next` = `next_committed` ; une génération associe exactement une empreinte TLS et une PQ ; empreintes uniques dans toute la table Conditions (AUD-07 §5) : Admission intacte ; HYP-12 pour l'unicité d'empreinte |
| `IFC-02.g05` | guarantee | all | relayée d'un audit | HYP-15 | Fenêtre des transitions **ordinaires** : `not_before < activation_at < not_after`, chevauchement ≤ 2_592_000 s ; ancien valide jusqu'à `activation_at`, nouveau au-delà de `not_after` ; aucune prolongation de validité Conditions (AUD-07 §5) : Objet installé ; une lecture d'horloge par validation, horloge invalide = échec. **Exception** : `emergency_replacement` est « servi immédiatement », sans recouvrement ([R-EMERG], état d'implémentation [R-EMERG-I]) ; la récupération expirée fixe `activation_at` à l'instant de la cérémonie [R-REC-ACTIVATE] |
| `IFC-02.g06` | guarantee | all | relayée d'un audit | HYP-05, HYP-15 | Après promotion, l'ancienne empreinte n'est pas réactivée par un recul d'horloge ; l'ancienne leaf et sa clé ne sont pas réintroduites ; une restauration qui les ramènerait « échoue avant toute écriture » Conditions (AUD-07 §5) : Compteur persistant intact ; hors instantané complet restauré |
| `IFC-02.g07` | guarantee | all | relayée d'un audit | HYP-05, HYP-11 | Transition gateway **ordinaire** : `published` est persisté avant le premier octet distribué ; pas d'avortement après `published` ; selon le chapitre §11, projection opérationnelle des §§6 à 10 [R-ORD-INTRO], la gateway ne sert jamais une leaf dont la transition n'est pas publiée et Orion ne supprime pas l'ancien pin avant la fin du chevauchement Conditions (AUD-07 §5) : Astra et hôte non compromis (N-A02) ; HYP-05. **Exception** : `emergency_replacement`, servi immédiatement sans identité sortante [R-EMERG] |
| `IFC-02.g08` | guarantee | all | relayée d'un audit | HYP-11 | L'identité gateway servie est constante entre deux démarrages ; au démarrage le slot suivant n'est choisi qu'après `activation_at` et si `published` est durable (transition ordinaire) Conditions (AUD-07 §5) : Processus non redémarré ; instant du redémarrage non garanti (N-A05) ; cas `emergency_replacement` : servi sans recouvrement [R-EMERG] |
| `IFC-02.g09` | guarantee | all | relayée d'un audit | HYP-05, HYP-15 | Client : `next` n'existe qu'après le commit Helios (deux signatures, `now < stage_expires_at`, une lecture d'horloge, synchronisation) ; lease ≤ 24 h ; purge atomique ; `revoked` domine commit et purge Conditions (AUD-07 §5) : Canal du commit : renouvellement **ordinaire** = WireGuard, source exacte du pair exigée [R-COMMIT-SRC] ; récupération **expirée** = relais par Astra sur le veth, avec autorisation de récupération signée en plus [R-COMMIT-REC] ; horloge Helios |
| `IFC-02.g10` | guarantee | all | relayée d'un audit | HYP-02, HYP-12 | Révocation : à `effective_at` l'empreinte nommée est retirée même en `staged`, `overlap` ou rollback de service ; compteur indépendant des générations, persisté avec les empreintes ; empreinte mémorisée jusqu'à la fin de sa validité signée ; `revoked` terminal, seule une réadmission explicite le lève ; refus sans éviction si tombstones pleins Conditions (AUD-07 §5) : `effective_at` immédiat uniquement (N-A03) ; décision parvenue au détenteur (N-A01) ; ancre intacte |
| `IFC-02.g11` | guarantee | all | relayée d'un audit | HYP-05 | Révocation gateway par génération : atteint l'active, identité entière `revoked` ; atteint la suivante seule, candidat retiré avec tombstone ; les deux, l'active gagne ; effets atomiques avec `revocation_epoch` Conditions (AUD-07 §5) : Idem G-A10 |
| `IFC-02.g12` | guarantee | all | relayée d'un audit | HYP-16 | Client compromis : `peer remove` domine tout état `next` ; le retrait d'admission n'attend ni Astra, ni le coffre, ni la signature Conditions (AUD-07 §5) : Canal Orion → gateway disponible (HYP-16) ; `POST /api/peers/revoke` (Orion) et `helios peer remove` ne sont pas dits identiques [V-PSK-PEERREMOVE] |
| `IFC-02.g13` | guarantee | all | relayée d'un audit | HYP-15 | Un statut Astra ne rend jamais acceptable une leaf hors de sa période ; la validation historique de la récupération n'est jamais le validateur du chemin de négociation Conditions (AUD-07 §5) : Horloge locale |
| `IFC-02.g14` | guarantee | all | relayée d'un audit | HYP-02 | Récupération : refusée si pair absent ou `revoked`, ou génération plus récente ; la nouvelle génération n'est utilisable qu'après le commit Helios ; `activation_at` = instant de la cérémonie Conditions (AUD-07 §5) : Ancienne clé privée + YubiKey (N-A16) |
| `IFC-02.g15` | guarantee | all | relayée d'un audit | HYP-02, HYP-10 | Ancres : une mise à jour ne peut apporter à la fois une CA inconnue et la signature qui la rend fiable (sauf `CaTransition`, double signature, générations consécutives) ; au plus deux ancres en chevauchement Conditions (AUD-07 §5) : `CA-PQ` non compromise (N-A14) ; confirmation hors bande honnête |
| `IFC-02.g16` | guarantee | all | relayée d'un audit | HYP-11 | Identité gateway stable : clé WireGuard, `server_name`, `trust_domain_id` ; un objet divergent est refusé avant toute écriture Conditions (AUD-07 §5) : Profil intact |
| `IFC-02.g17` | guarantee | all | relayée d'un audit | HYP-11 | La gateway reste l'autorité d'admission ; Astra ne décide rien de l'admission Conditions (AUD-07 §5) : Co-implantation honnête (N-A02) |
| `IFC-02.n01` | non_guarantee | all | relayée d'un audit | - | Aucune révocation instantanée pour un client isolé ; |
| `IFC-02.n02` | non_guarantee | all | relayée d'un audit | - | Astra co-implantée n'est pas un canal de fraîcheur indépendant ; |
| `IFC-02.n03` | non_guarantee | all | relayée d'un audit | - | Révocation à effet futur : l'objet l'autorise (`effective_at` « futur explicite ») mais Astra la refuse et le gestionnaire du canal privé l'appliquerait immédiatement |
| `IFC-02.n04` | non_guarantee | all | relayée d'un audit | - | Aucun statut Astra, CRL ni OCSP dans la négociation ; |
| `IFC-02.n05` | non_guarantee | all | relayée d'un audit | - | L'instant de bascule de l'identité gateway n'est pas garanti : le texte dit à la fois qu'« Astra planifie ce redémarrage » et « peut ordonner et observer » [R-SM-ASTRA-PLANS][R-LIM-ORDER] … |
| `IFC-02.n06` | non_guarantee | all | non justifiée | - | Pas de synchronisation d'horloge entre Orion et gateway pour les bornes de certificat (le texte lu donne ±30 s pour l'horodatage de requête [V-TIMESTAMP] ; |
| `IFC-02.n07` | non_guarantee | all | non justifiée | - | Intention du PSK commité survivant à sa génération : lecture littérale = il survit à expiration, remplacement et promotion (liste fermée [V-PSK-LIST]) ; |
| `IFC-02.n08` | non_guarantee | all | non justifiée | - | Sort d'une transaction en vol à chaque transition : seuls le redémarrage et `peer remove` sont traités |
| `IFC-02.n09` | non_guarantee | all | non justifiée | - | Relecture de la confiance à la confirmation et au commit (les deux bouts) ; |
| `IFC-02.n10` | non_guarantee | all | non justifiée | - | Appariement des leafs TLS et PQ de la gateway : déterminé pour une transition mono-famille (empreintes actives des deux familles et `next_*` facultatifs [R-TRANS-FIELDS]) ; |
| `IFC-02.n11` | non_guarantee | all | non justifiée | - | Effet d'une `EmergencyCertificateRevocation` cliente sur un slot PSK commité ; |
| `IFC-02.n12` | non_guarantee | all | relayée d'un audit | - | Restauration d'un instantané antérieur : état et compteur sont écrits ensemble, aucun témoin extérieur n'est nommé ; |
| `IFC-02.n13` | non_guarantee | all | relayée d'un audit | - | Perte de réponse au commit : le rejeu est en mémoire, borné par l'échéance de l'opération, perdu au redémarrage d'Orion ou d'Astra |
| `IFC-02.n14` | non_guarantee | all | relayée d'un audit | - | `CA-PQ` compromise : pas de continuité automatique, réinitialisation hors bande, ré-enrôlement possible ; |
| `IFC-02.n15` | non_guarantee | all | relayée d'un audit | - | Un client hors ligne peut promouvoir seul à `not_after` ; |
| `IFC-02.n16` | non_guarantee | all | relayée d'un audit | - | Récupération : exige l'ancienne clé privée et une YubiKey ; |
| `IFC-02.n17` | non_guarantee | all | relayée d'un audit | - | Ancres du listener : ajout ou retrait automatique d'une racine exige un redémarrage du listener |
| `IFC-02.n18` | non_guarantee | all | non justifiée | - | Autorisation d'une leaf gateway suivante par Orion avant `activation_at` |
| `IFC-02.n19` | non_guarantee | all | relayée d'un audit | - | Révocation signée sous la clé `CA-PQ` sortante impossible à moins de 3600 s de `not_after` ; |
| `IFC-02.n20` | non_guarantee | all | relayée d'un audit | - | De `not_after` à la re-délégation, l'émission en ligne d'Astra est refusée |

### `IFC-03` Cryptographie vers Tamarin, l'état et la composition

IFC-03 de INTERFACE-CONTRACTS.md ; NOTIONS.md de CMP-01 (trous G1 à G13) ; HC-xx de SPEC-HYPOTHESES.

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-03.c1` | guarantee | all | non justifiée | HYP-02, HC-21 | Modèle symbolique (Tamarin). Une signature ML-DSA-87 honnête n'est produite que par le détenteur de la clé de signature ou d'une capacité de signature explicitement accordée … |
| `IFC-03.c2` | guarantee | all | non justifiée | HYP-03, HC-20, HC-04, HC-12 | Modèle symbolique. Le secret partagé ML-KEM encapsulé n'est pas dérivable par l'adversaire sans la clé de décapsulation éphémère d'Orion ; |
| `IFC-03.c3` | guarantee | all | non justifiée | HYP-14, HC-12, HC-19, HC-18 | Modèle symbolique. HKDF-SHA-512 avec contexte est une fonction à sens unique du secret d'entrée et du contexte : deux contextes distincts (identité, transaction, nonces, mode) donnent des … |
| `IFC-03.c4` | guarantee | all | non justifiée | HYP-04, HYP-12, HC-08, HC-10 | Modèle symbolique. Les valeurs fraîches honnêtes (challenge, nonces, identifiants de transaction, clés éphémères) sont distinctes pour la portée déclarée ; |
| `IFC-03.c5` | guarantee | all | non justifiée | HYP-13, HYP-19, HYP-20, HC-15 | Mode `static_psk`. HMAC est un engagement et une preuve de possession infalsifiable pour une clé de distribution et de confidentialité suffisantes ; |
| `IFC-03.n1` | non_guarantee | all | relayée d'un audit | HYP-02, HYP-03, HYP-14 | Le modèle symbolique ne dit rien du computationnel : parfaite cryptographie, adversaire de Dolev-Yao sans calcul quantique. |
| `IFC-03.n2` | non_guarantee | all | relayée d'un audit | HYP-08, HYP-09, HYP-17, HC-03, HC-14, HC-17 | Le secret du PSK (non-dérivabilité symbolique, `ml_kem`) est distinct de la confidentialité des clés de transport WireGuard et du trafic capturé : aucune garantie d'interface ne couvre le … |
| `IFC-03.n3` | non_guarantee | all | relayée d'un audit | HC-13, HC-16, HYP-17 | En `static_psk` aucune revendication post-quantique n'est portée par la négociation ; |

### `IFC-04` WireGuard et backend vers le protocole : pose, handshake, publication, lecture

IFC-04 de INTERFACE-CONTRACTS.md ; arbitrage B01 (N2, N3) et AUD-GATE §3 : trois contrats nommés, le plus permissif d'abord ; IMP-01 et IMP-02.

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-04.c1` | non_guarantee | all | lecture du code | HYP-18, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | L'observation exposée par le backend est une valeur indexée par le pair (clé publique) : l'horodatage du dernier handshake (gateway) ou l'âge de ce handshake (Orion). |
| `IFC-04.c2` | non_guarantee | permissive | non justifiée | HYP-18, HC-01, HYP-15 | Contrat permissif. Toute publication par le backend d'une valeur brute non nulle différente de la précédente fait progresser l'observation, y compris une valeur plus ancienne que la … |
| `IFC-04.c3` | guarantee | strict | mesure sur cible requise | HYP-18, HC-01, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Contrat strict. L'observation ne progresse que si la valeur brute publiée est strictement supérieure à la dernière valeur brute vue ; |
| `IFC-04.c4` | guarantee | implementation | lecture du code | HYP-18, HC-01, HYP-15, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Contrat implémentation. Le Rust ne détient aucun watcher : la gateway compare deux `Option<SystemTime>` lues à la demande (valeur mémorisée avant la pose, valeur lue ensuite) ; |
| `IFC-04.c5` | non_guarantee | permissive | non justifiée | HYP-18, HC-01, HYP-09 | Contrat permissif. Le retard de publication n'est pas borné : un handshake achevé avant la pose peut n'être publié qu'après elle, et passer le test de progression ; |
| `IFC-04.c6` | guarantee | strict | mesure sur cible requise | HYP-18, HYP-09, HC-01, H-ETAT03-linux-ml_kem, H-ETAT03-wgnt-ml_kem | Contrat strict, mode `ml_kem` seulement (IMP-01 est sans objet en `static_psk` : le candidat égale l'ancien PSK). |
| `IFC-04.c7` | guarantee | implementation | lecture du code | HYP-18, HYP-09, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Contrat implémentation. La gateway lit la valeur de référence avant la dérivation du PSK, la signature de la réponse, l'attente du verrou global et la file de commande, puis pose le … |
| `IFC-04.c8` | non_guarantee | permissive | non justifiée | HYP-18, HC-01 | Contrat permissif. Le retrait puis la réinscription du pair (renouvellement : réinitialisation de session, ou recréation du pair) peuvent faire publier par le backend une valeur non nulle … |
| `IFC-04.c9` | guarantee | strict | mesure sur cible requise | HYP-18, HC-01, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Contrat strict. La remise à zéro ou à `None` de la valeur brute par retrait puis réinscription n'attribue aucune séquence ; |
| `IFC-04.c10` | non_guarantee | permissive | non justifiée | HYP-18, HYP-06 | Contrat permissif. L'effet réel de la pose du PSK candidat dans le plan de données a lieu à un instant libre entre l'émission de l'appel et son acquittement, y compris après l'échec ou … |
| `IFC-04.c11` | guarantee | strict | mesure sur cible requise | HYP-18, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Contrat strict. La pose est l'effet réel sur le plan de données (configuration en mémoire, pair du backend, slot noyau) ; |
| `IFC-04.c12` | guarantee | implementation | lecture du code | HYP-18, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Contrat implémentation. La pose gateway est l'appel `install_peer_psk` : le PSK du pair est mis à jour en mémoire, la configuration projette tous les pairs avec leur PSK puis `sync_peers` ; |
| `IFC-04.c13` | non_guarantee | all | relayée d'un audit | HYP-09, H-ETAT03-linux-ml_kem, H-ETAT03-wgnt-ml_kem | Aucune garantie d'interface ne dit qu'un handshake abouti avec l'ancien PSK avant la pose n'est pas publié après la référence, ni qu'une valeur publiée après la référence provient d'un … |
| `IFC-04.c14` | guarantee | all | mesure sur cible requise | HYP-09, HYP-08, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Un handshake WireGuard réussi mélange dans ses clés le PSK effectivement sélectionné par WireGuard pour ce handshake. |
| `IFC-04.c15` | non_guarantee | all | mesure sur cible requise | HC-01, HC-02, HYP-15, HYP-18, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Résolution et cadence : deux handshakes distincts d'un même pair peuvent produire la même valeur publiée (égalité) ; |
| `IFC-04.c16` | non_guarantee | all | lecture du code | HYP-18, HYP-19, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-static_psk | Mode `static_psk` : le candidat est égal au PSK déjà configuré ; |
| `IFC-04.c17` | non_guarantee | all | source tierce à lire | HYP-18, HYP-09, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk | Backend noyau Linux (`defguard_wireguard_rs` sur WireGuard noyau). |
| `IFC-04.c18` | non_guarantee | all | non justifiée | HYP-18, HYP-09, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Backend WireGuard-NT. Sans source propre : aucun fichier lu ne décrit son horloge, sa résolution, ni son comportement face à la réinitialisation du pair ; |
| `IFC-04.c19` | non_guarantee | implementation | lecture du code | HYP-18, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk | Le backend de simulation (dry-run) de production ne rapporte jamais de handshake (`(_, None) => false`) ; |
| `IFC-04.c20` | non_guarantee | permissive | non justifiée | HYP-18, HYP-15, HC-01 | Contrat permissif, côté Orion. L'observation d'Orion est un âge calculé par le backend à partir de l'horloge murale locale et comparé à une durée monotone : un recul ou un saut de l'horloge … |
| `IFC-04.c21` | non_guarantee | permissive | non justifiée | HYP-18, HYP-16 | Contrat permissif, disponibilité de la lecture. |

### `IFC-05` Stockage vers l'état et la reprise

IFC-05 de INTERFACE-CONTRACTS.md ; IMP-31 ; AMB-30 ; trois classes de panne.

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-05.c1` | guarantee | all | relayée d'un audit | HYP-05 | L'événement exposé au protocole par le stockage est le retour de l'appel de synchronisation (FloorSyncCallReturned pour le plancher, InvitationConsumeSyncReturned pour le registre des … |
| `IFC-05.c2` | guarantee | all | mesure sur cible requise | HYP-05, HC-09 | Arrêt du processus. Après un arrêt du processus (ProcessStopped), toute écriture dont l'appel de synchronisation est revenu en succès est relue au redémarrage ; |
| `IFC-05.c3` | guarantee | all | mesure sur cible requise | HYP-05, HYP-11 | Le remplacement du fichier qui porte le plancher est atomique vis-à-vis d'une panne (après panne : l'ancien ou le nouveau contenu, jamais un fichier tronqué ni privé du plancher d'un autre … |
| `IFC-05.c4` | non_guarantee | all | mesure sur cible requise | HYP-05 | Coupure de courant. Après PowerLost, un appel de synchronisation revenu en succès ne garantit pas la durabilité réelle : seules les écritures dont la durabilité réelle est effective sont … |
| `IFC-05.c5` | non_guarantee | all | relayée d'un audit | HYP-05, HYP-11 | Restauration d'un instantané antérieur (SnapshotRestored). |
| `IFC-05.c6` | guarantee | all | écrite dans le texte | HYP-05 | Une erreur d'écriture laisse l'état précédent : l'état et son compteur sont écrits atomiquement et synchronisés avant qu'une valeur soit acceptée ou servie. |
| `IFC-05.c7` | non_guarantee | all | non justifiée | HC-05, HC-09, HYP-05 | Hypothèse d'exploitation : un seul écrivain pilote le plan de données et le fichier, sans écrivain concurrent non sérialisé ; |
| `IFC-05.c9` | guarantee | all | lecture du code | HYP-05 | Lecture du code gateway : écriture du plancher par fichier temporaire, `sync_all` avant `rename`, `fsync` du répertoire sous Unix ; |

### `IFC-06` Horloges, compteurs et ordonnanceur vers l'état et le temps

IFC-06 de INTERFACE-CONTRACTS.md ; HYP-06, HYP-15, HYP-16.

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-06.c1` | guarantee | all | mesure sur cible requise | HYP-15 | La plateforme fournit une source de temps écoulé monotone qui inclut la suspension du système ; |
| `IFC-06.c2` | non_guarantee | permissive | non justifiée | HYP-15 | Contrat permissif. L'horloge murale peut sauter dans les deux sens à un instant libre (WallClockStepped) ; |
| `IFC-06.c3` | guarantee | implementation | lecture du code | HYP-15 | Contrat implémentation. La gateway crée `installed_at` (`Instant::now()`) au commit et non à la pose du candidat (D-14) ; |
| `IFC-06.c4` | non_guarantee | all | non justifiée | HYP-06, HYP-16, HC-02 | Ordonnancement et équité : le texte ne garantit pas qu'une opération de nettoyage exécutable soit planifiée ; |

### `IFC-07` Tunnel, pare-feu et routage vers le retrait et le renouvellement

IFC-07 de INTERFACE-CONTRACTS.md ; IMP-08, IMP-11 (et renvoi REN-26).

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-07.c1` | guarantee | all | mesure sur cible requise | HYP-08, HYP-11 | Sans session valide (PSK différent des deux bouts, ou montée de l'interface en échec partiel), WireGuard n'émet rien en clair vers l'interface physique : l'adaptateur et les routes qu'il … |
| `IFC-07.c2` | guarantee | all | mesure sur cible requise | HYP-11, HYP-08 | Le socket UDP de négociation, ouvert avant la montée de l'interface WireGuard et épinglé à l'interface de négociation, ne migre pas vers une route capturée par le tunnel pendant la … |
| `IFC-07.c3` | guarantee | all | source tierce à lire | HYP-08 | Origine WireGuard : l'adresse source d'un paquet arrivé par le tunnel est celle de la VIP du pair authentifié par WireGuard (routage par clé de cryptographie). |
| `IFC-07.c4` | guarantee | all | mesure sur cible requise | HYP-08, HYP-11 | Le port de négociation est ouvert en entrée (et la sortie correspondante) sur chaque interface WAN et sur l'interface WireGuard, nulle part ailleurs ; |
| `IFC-07.c5` | non_guarantee | all | non justifiée | HYP-08 | Familles d'adresses : l'applicabilité des clauses c1 à c4 aux familles IPv4 et IPv6 par plateforme n'est pas établie ; |

### `IFC-08` Modèles vers la validation du Rust : conditions de transfert par type de propriété

IFC-08 de INTERFACE-CONTRACTS.md ; arbitrage B01 (condition B13 : conditions de transfert par type de propriété).

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-08.c1` | transfer_condition | all | non justifiée | - | Invariant d'état. Un invariant établi dans un modèle dit quelque chose du Rust seulement si : (a) chaque variable du modèle a une correspondance versionnée à un état Rust lu, et ce que le … |
| `IFC-08.c2` | transfer_condition | all | non justifiée | - | Invariant d'état, ce que le transfert n'établit pas. |
| `IFC-08.c3` | transfer_condition | all | non justifiée | HYP-06, HYP-16, HC-02, HYP-15 | Propriété temporelle ou de vivacité. En plus de c1 : (a) chaque hypothèse d'équité du modèle (HYP-06, HYP-16, HC-02) correspond à un mécanisme du Rust nommé (tâches, minuteries, boucles de … |
| `IFC-08.c4` | transfer_condition | all | non justifiée | HYP-15, HYP-16 | Propriété temporelle, ce que le transfert n'établit pas. |
| `IFC-08.c5` | transfer_condition | all | non justifiée | HYP-07, HYP-15 | Équivalence observationnelle. En plus de c1 : (a) les observables du modèle (code public, forme, fermeture de connexion, instant ou durée) sont ceux du Rust, avec la même affectation des … |
| `IFC-08.c6` | transfer_condition | all | non justifiée | HYP-07 | Équivalence observationnelle, ce que le transfert n'établit pas. |
| `IFC-08.c7` | non_guarantee | all | non justifiée | - | Une correspondance de trace n'établit pas à elle seule la conformité du Rust : elle montre qu'une exécution donnée se projette dans une exécution du modèle, non que toute exécution du Rust … |

### `IFC-09` Opérateur et enrôlement vers l'admission

IFC-09 de INTERFACE-CONTRACTS.md ; HYP-10, HYP-20, ENR-01 à ENR-08.

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-09.c1` | guarantee | all | non justifiée | HYP-10 | L'opérateur lit et confirme hors bande l'empreinte de la clé CA-PQ avant toute demande, indépendamment du canal de fichiers ; |
| `IFC-09.c2` | non_guarantee | all | écrite dans le texte | HYP-07, HYP-10 | Le transport des fichiers d'enrôlement (invitation, demande, document) peut être observé, retenu, rejoué ou modifié selon le scénario : aucun canal authentique n'est supposé ; |
| `IFC-09.c3` | guarantee | all | non justifiée | HYP-13, HYP-20, HYP-11 | Les preuves de possession (HMAC, X25519, signature) sont produites par le détenteur de la clé correspondante ; |
| `IFC-09.c4` | guarantee | all | relayée d'un audit | HYP-05 | L'événement que l'opérateur expose est le retour de l'appel de synchronisation du registre des invitations (InvitationConsumeSyncReturned), en succès ou en erreur ; |
| `IFC-09.c5` | non_guarantee | all | écrite dans le texte | HYP-11, HYP-10 | Toute nouvelle admission reçoit `ml_kem` comme plancher, sans exception. |
| `IFC-09.c6` | non_guarantee | all | relayée d'un audit | HYP-19, HYP-10 | Mode `static_psk` : le contrat ne dit ni comment un pair `static_psk` est admis, ni comment son plancher est abaissé ; |
| `IFC-09.c7` | non_guarantee | all | non justifiée | HYP-11, HYP-10 | La gateway apprend l'admission au rechargement de `network.toml` (NetworkConfigReloaded) ; |

### `IFC-10` Plateforme : TPM et stockage protégé de l'OS

Contrat nouveau, numéroté à la suite : IMP-27 et IMP-28 (gate.yaml, disposition ifc).

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-10.c1` | guarantee | all | mesure sur cible requise | HYP-11 | Le composant TPM descelle effectivement les clés privées de négociation de la gateway, ou échoue explicitement. |
| `IFC-10.c2` | guarantee | all | mesure sur cible requise | HYP-11 | Sous Windows, le stockage protégé des trois clés privées clientes (DPAPI ou équivalent) les lie au compte de l'utilisateur avec une entropie applicative : un processus d'un autre compte, ou … |
| `IFC-10.c3` | non_guarantee | all | relayée d'un audit | HYP-11 | Les dispositions du corps v4 de l'ADR-005 non reprises par un amendement ne fondent aucune exigence : le comportement sans TPM, et le comportement de DPAPI hors compte, ne sont pas garantis … |

### `IFC-11` Livraison des écritures backend : ordre, atomicité, démarrage

Contrat nouveau, numéroté à la suite : IMP-05, IMP-14, IMP-15, IMP-32 (gate.yaml, disposition ifc), D-26 et D-27.

| Clause | Nature | Variante | Justification | Hypothèses | Énoncé résumé |
| --- | --- | --- | --- | --- | --- |
| `IFC-11.c1` | guarantee | all | source tierce à lire | HYP-18, HC-09 | L'écriture backend qui installe ou restaure le PSK d'un pair ne modifie ni le PSK, ni la session, ni l'état d'un autre pair du même plan de données. |
| `IFC-11.c2` | non_guarantee | permissive | non justifiée | HYP-18, HYP-06 | Contrat permissif. Pour un pair, aucun ordre n'est garanti entre l'émission et l'effet de deux écritures backend : une restauration (rollback) ou un retrait émis après une pose en vol peut … |
| `IFC-11.c3` | guarantee | strict | non justifiée | HYP-18 | Contrat restreint (FIFO par pair). Aucune opération backend compensatrice (restauration du rollback, retrait) n'est émise tant qu'une opération précédente du même pair est en vol ; |
| `IFC-11.c4` | guarantee | implementation | lecture du code | HYP-18 | Contrat implémentation. Les écritures backend passent par un canal `mpsc` consommé par l'orchestrateur (ordre FIFO du processus) ; |
| `IFC-11.c5` | non_guarantee | permissive | non justifiée | HYP-18, HYP-16 | Contrat permissif. La synchronisation du backend n'est pas garantie tout-ou-rien pour le pair visé ; |
| `IFC-11.c6` | guarantee | strict | mesure sur cible requise | HYP-18 | Contrat restreint. L'opération de synchronisation est tout-ou-rien du point de vue du pair visé, et l'échec de la restauration exécutée par le backend est rendu observable par le contrôleur … |
| `IFC-11.c7` | guarantee | implementation | lecture du code | HYP-18, HYP-06 | Contrat implémentation. Si la restauration backend échoue, le slot reste `preparing` et le pair réservé ; |
| `IFC-11.c8` | non_guarantee | permissive | non justifiée | HYP-18, HYP-05 | Démarrage de `heliosd`. Contrat permissif : la resynchronisation du démarrage peut ne pas écraser le PSK d'un pair déjà configuré dans une interface qui a survécu au processus ; |
| `IFC-11.c9` | guarantee | strict | mesure sur cible requise | HYP-18 | Contrat restreint. La resynchronisation du démarrage remplace le PSK de tout pair déjà configuré dans l'interface WireGuard (noyau ou WireGuard-NT) qui a survécu au processus, au lieu de … |

## 4. IFC-04 : trois contrats nommés

Exigé par l'arbitrage B01 (N2, N3) et AUD-GATE §3. Le plus permissif est instruit d'abord ; un contre-exemple obtenu sous lui se rapporte « contredite dans le modèle » avec sa portée (DEC-11).

| Contrat | Rang | Lectures de gate.yaml | Clauses | Ce qui est garanti | Ce qui ne l'est pas |
| --- | --- | --- | --- | --- | --- |
| `IFC-04-permissive` | 1 (premier) | AMB-01:L1, AMB-01:L5, AMB-02:L1, AMB-02:L5, AMB-03:L3 | `IFC-04.c1`, `IFC-04.c2`, `IFC-04.c5`, `IFC-04.c8`, `IFC-04.c10`, `IFC-04.c13`, `IFC-04.c14`, `IFC-04.c15`, `IFC-04.c16`, `IFC-04.c17`, `IFC-04.c18`, `IFC-04.c20`, `IFC-04.c21` | rien sur la provenance : l'observation est une valeur par pair (c1) ; un handshake réussi mélange le PSK sélectionné par WireGuard (c14, HYP-09) | progression sans handshake réel, retard de publication non borné, valeur à la réinscription, effet de la pose à un instant libre, handshake à l'ancien PSK publié après la référence (c2, c5, c8, c10, c13) ; côté Orion : âge sur horloge murale, référence sans valeur, erreur de lecture valant absence (c20, c21) |
| `IFC-04-strict` | 2 | AMB-01:L2, AMB-01:L4, AMB-02:L2, AMB-03:L2 | `IFC-04.c1`, `IFC-04.c3`, `IFC-04.c6`, `IFC-04.c9`, `IFC-04.c11`, `IFC-04.c13`, `IFC-04.c14`, `IFC-04.c15`, `IFC-04.c16`, `IFC-04.c17`, `IFC-04.c18` | monotonie stricte, handshake daté par son début, remise à zéro sans effet, effet réel avant l'acquittement, aucun handshake à l'ancien PSK entre la référence et l'effet (c3, c6, c9, c11) : contenu de la fiche H-ETAT03 | le lien du commit au candidat, la liaison au pair et à la transaction (r1 à r4) ; mesure sur cible requise pour chaque clause |
| `IFC-04-implementation` | 3 | AMB-01:L3, AMB-02:L1, AMB-03:L3 | `IFC-04.c1`, `IFC-04.c4`, `IFC-04.c7`, `IFC-04.c12`, `IFC-04.c13`, `IFC-04.c14`, `IFC-04.c15`, `IFC-04.c16`, `IFC-04.c17`, `IFC-04.c18`, `IFC-04.c19` | comparaison de deux valeurs lues à la demande, lecture de référence avant la dérivation, une lecture côté gateway, boucle de 250 ms côté Orion (c4, c7, c12 ; D-01, D-03, D-21, D-33, D-34) | aucune séquence ni provenance ; fenêtre de D-03 ; erreur de lecture confondue avec `None` côté Orion |

**Contre-exemple à ETAT-03 par contrat.** Énoncés comme attendus à vérifier, jamais comme résultats.

| Contrat | Attendu à vérifier | Lien avec les fiches `H-ETAT03-<backend>-<mode>` |
| --- | --- | --- |
| `IFC-04-permissive` | Attendu à vérifier, jamais un résultat : sous ce contrat le modèle admet par construction des exécutions où une valeur publiée après la référence ne provient pas d'un handshake avec le candidat (retard de publication, réinscription, effet de la pose après l'échec de l'appel). Un contre-exemple à ETAT-03 y est attendu ; s'il est obtenu, il se rapporte « contredite dans le modèle » avec sa portée (DEC-11). | La fiche H-ETAT03-<backend>-<mode> n'est pas importée : son retrait est ce contrat. Les contre-exemples attendus sont ceux que la fiche, une fois posée, devrait exclure (IMP-01, IMP-02, HYP-09). |
| `IFC-04-strict` | Sous IFC-04-strict, ETAT-03 se réduit à la garde de la gateway et à la liaison pair et transaction ; un résultat établi sous ce contrat n'établit ETAT-03 que sous la fiche H-ETAT03, non déchargée. Attendu à vérifier : le contrat exclut les contre-exemples par retard de publication, par valeur ancienne et par réinscription du contrat permissif ; il ne dit pas qu'aucun contre-exemple ne subsiste, car le contrôle « l'observation a progressé » et sa liaison au pair et à la transaction restent à la charge du modèle de la gateway (non-équivalence, SPEC-HYPOTHESES). | Importer ce contrat revient à poser la fiche H-ETAT03-<backend>-<mode> : c3 et c9 sont IMP-02, c6 et c11 sont IMP-01 (ml_kem seulement), c14 est HYP-09. Par conjonction c3 + c6 + c11 + c14, le contrat strict contient en `ml_kem` l'énoncé refusé r1 (« une valeur publiée après la référence provient d'un handshake avec le candidat »), ce que la fiche approuvée pose telle quelle (`exact_claim`). Le résultat hérite de la fiche, jamais déchargée sans mesure sur cible ; son retrait dans une copie doit redonner le contre-exemple du contrat permissif. |
| `IFC-04-implementation` | Attendu à vérifier : D-03 laisse une fenêtre entre la lecture de référence et l'effet de la pose pendant laquelle un handshake à l'ancien PSK donne after > before. Ce contrat admet donc par construction le contre-exemple du contrat permissif sur ce point ; si le modèle le trouve, il se rapporte comme variante « implémentation », sans trancher la lecture normative (DEC-16). | La fiche est non importée pour le Rust lu : AUD-08 la contredit (D-03). Son statut reste « non déchargée ». |

**Chaque clause d'IFC-04 porte un `aspect` (`freshness`, `membership`, `other`) et un `mode` (`ml_kem`, `static_psk`, `both`).** Aucune clause d'appartenance ne vaut en `static_psk` (DEC-12, DEC-17) ; IMP-01 (c6) est limitée à `ml_kem` ; en `static_psk` l'énoncé de HYP-09 (c14) n'attribue aucun handshake au candidat ; c16 aligne le mode sur les fiches `H-ETAT03-<backend>-static_psk`. Le contrat permissif n'importe pas la fiche : ses clauses ne la citent pas.

**Sous `IFC-04-strict`, ETAT-03 se réduit à la garde de la gateway et à la liaison pair et transaction ; un résultat établi sous ce contrat n'établit ETAT-03 que sous la fiche H-ETAT03, non déchargée.** Par conjonction c3 + c6 + c11 + c14 (mode `ml_kem`), le contrat strict contient l'énoncé refusé `IFC-04.r1`, que la fiche approuvée pose telle quelle ; `r1` n'est refusée que comme clause isolée.

**Inclusion du permissif.** Tout comportement admis par IFC-04-strict ou par IFC-04-implementation est admis par IFC-04-permissive. Strict : chaque clause stricte restreint une clause permissive (c3 de c2, c6 de c5 et c10 et c14, c9 de c8, c11 de c10) ; une restriction n'ajoute aucun comportement. Implémentation : la comparaison de deux valeurs lues (c4) est un cas de c2 côté gateway et de c20 et c21 côté Orion (âge sur horloge murale, erreur valant absence, D-33, D-53) ; la référence prise avant la dérivation et la lecture unique (c7, D-03, D-21, D-34) relèvent de c5, c10 et c20 ; la pose par `sync_peers` suivie d'un acquittement (c12) est un cas de c10. Aucun comportement de l'observation sort du permissif. Hors de l'observation, le verrou global et la file de commande relèvent d'IFC-11, non d'IFC-04. Limite : l'argument est écrit, non vérifié par un modèle.

**Fiches.** `H-ETAT03-linux-ml_kem`, `H-ETAT03-linux-static_psk`, `H-ETAT03-wgnt-ml_kem`, `H-ETAT03-wgnt-static_psk` : contenu candidat IMP-01, IMP-02 et HYP-09 (SPEC-HYPOTHESES). Elles ne sont jamais déchargées sans mesure sur cible ; leur retrait dans une copie du modèle doit redonner le contre-exemple du contrat permissif. Fraîcheur de l'observation et appartenance au PSK candidat sont deux énoncés par mode ; en `static_psk` l'appartenance n'est pas énoncée (`IFC-04.c16`).

**Restrictions par backend, contrats nommés `IFC-04-linux` et `IFC-04-wgnt`.** Linux noyau : `IFC-04.c17`, fondée sur une lecture du code seulement ; la bibliothèque `defguard_wireguard_rs` n'est pas lue. WireGuard-NT : `IFC-04.c18`, sans source propre (le contrat dit lui-même que le comportement face à la réinitialisation du pair n'est pas mesuré, C-07.6-20). Aucune restriction par backend n'est fondée par une source tierce lue.

**Contenu des variantes par aspect.**

| Aspect | Permissif | Strict | Implémentation |
| --- | --- | --- | --- |
| Progression de l'observation | c2 : toute valeur non nulle différente | c3 : strictement supérieure | c4 : deux valeurs lues à la demande |
| Date du handshake et retard | c5 : date de publication, retard non borné | c6 : date de début, effet réel | c7 : référence avant dérivation, une lecture (D-03, D-21) |
| Réinscription du pair | c8 : valeur non nulle sans handshake | c9 : remise à zéro sans effet | c4 et c7 : effet non visible dans les fichiers lus |
| Effet de la pose | c10 : instant libre entre appel et acquittement | c11 : l'acquittement ne précède pas l'effet | c12 : `sync_peers` puis acquittement |

## 5. IFC-08 : conditions de transfert par type de propriété

Exigé par l'arbitrage B01. Une condition porte sur la correspondance entre modèle et Rust ; aucune ne dit que le Rust est conforme.

| Type | Pour qu'un résultat de modèle dise quelque chose du Rust | Ce qu'une correspondance de trace n'établit pas |
| --- | --- | --- |
| Invariant d'état | `IFC-08.c1` : variables en correspondance versionnée, écrivains concrets listés (annulations comprises), écarts D-xx en variantes, bornes couvrantes | `IFC-08.c2` : états non cartographiés, panics, comportements indéfinis, exécutions hors bornes |
| Propriété temporelle ou de vivacité | `IFC-08.c3` : équité justifiée par un mécanisme du Rust, pas abstraits qui terminent ou s'annulent, temps du modèle enveloppant les délais, suspension et redémarrages comme événements | `IFC-08.c4` : exécutions infinies, équité, délais réels sur cible |
| Équivalence observationnelle | `IFC-08.c5` : mêmes observables et mêmes affectations de codes (CT-36, CT-37, CT-56), toute sortie d'erreur classée, différences non représentées nommées hors portée | `IFC-08.c6` : canaux auxiliaires, temps de rejet, observateur plus fort |

Règle générale : `IFC-08.c7`. Une correspondance de trace n'établit pas à elle seule la conformité du Rust (formal/AGENTS.md) ; le Rust ne tranche jamais une lecture normative (DEC-16).

## 6. Notes par contrat

**IFC-02 (Astra).** Le contrat permissif d'abord : lecture de l'état de confiance à n'importe quelle étape (`IFC-02.c1`, ND-07, ND-16), états divergents entre bouts (`IFC-02.c2`). Variante implémentation : instantané (`IFC-02.c3`, D-12, D-42). Importe G-A01 à G-A17 (`IFC-02.g01` à `g17`) avec leurs conditions et hypothèses ; liste N-A01 à N-A20 comme non-garanties (`IFC-02.n01` à `n20`). Les énoncés C-01 à C-04 d'AUD-07 §5 sont refusés pour circularité (§8) : IFC-02 fournit les paires admises et le compteur, il ne garantit pas que la négociation les respecte. Les points de réévaluation « non spécifié » (neuf sur 24) restent libres dans le contrat permissif. La décision Q-07 reste ouverte.

**IFC-05 (stockage).** L'appel de synchronisation est l'événement ; la durabilité réelle est une hypothèse de stockage (HYP-05). Trois classes de panne : arrêt du processus (`IFC-05.c2`), coupure de courant (`IFC-05.c4`), restauration d'un instantané (`IFC-05.c5`). IMP-31 : `IFC-05.c3` (remplacement atomique et synchronisation du répertoire ; lecture du code, mesure sur cible requise).

**IFC-03 (cryptographie).** Tamarin suppose des primitives parfaites (`IFC-03.c1` à `c5`). Le modèle symbolique ne dit rien du computationnel ni de l'adversaire quantique (`IFC-03.n1`). Le secret du PSK est distinct de la confidentialité des clés de transport et du trafic capturé (`IFC-03.n2`). Les trous G1 à G13 de CMP-01 sont listés. HC-13 et HC-16 sont refusées. Pour la modélisation Tamarin, la modélisation du KEM par équations est un choix du lot TAM-00 : connaissance générale, à vérifier par le lot.

**IFC-10 et IFC-11 (nouveaux).** IFC-10 porte IMP-27 et IMP-28 (TPM, stockage protégé). IFC-11 porte la livraison des écritures backend (IMP-05, IMP-14, IMP-15, IMP-32 ; D-26, D-27), avec trois variantes.

**Autres contrats.** IFC-01 porte IMP-34 et IMP-35 ; IFC-06 la source de temps et l'équité (HYP-06, HYP-15, HYP-16) ; IFC-07 IMP-08 et IMP-11 ; IFC-09 l'ancre hors bande, la synchronisation du registre et les préconditions `static_psk` (NV-01, NV-02).

## 7. Registre des garanties importées (proposition à PROP-SCHEMA)

Format de la fiche qu'un résultat remplit quand il importe une clause (arbitrage B01, N6). Il reprend le schéma de SPEC-HYPOTHESES et l'étend.

| Champ | Type | Sens |
| --- | --- | --- |
| `import_id` | identifiant unique | Identifiant de la fiche dans le résultat importateur. |
| `clause` | IFC-nn.xx | Clause importée ; une fiche par clause. |
| `contract_variant` | IFC-04-permissive | -strict | -implementation, ou équivalent du contrat | Variante nommée ; obligatoire pour IFC-02, IFC-04, IFC-06, IFC-11. |
| `producer` | lot ou résultat | Identifiant de ce qui a produit ou justifié la clause : lot de mesure, audit, ou « aucun » pour une clause non justifiée. |
| `producer_revision` | repo_sha | Révision de campagne de la source de la clause (en-tête du livrable producteur). |
| `verdict` | établie sous hypothèses | contredite dans le modèle | ouverte | Verdict du résultat producteur ; ouverte pour toute clause « mesure sur cible requise » ou « non justifiée ». |
| `transitive_hypotheses` | liste de HYP, HC, H-ETAT03-<backend>-<mode> | Toutes les hypothèses dont dépend la clause, y compris celles de ses propres imports. |
| `backend` | linux | wgnt | n/a | Backend visé ; wgnt sans source propre est dit. |
| `mode` | ml_kem | static_psk | both | Mode visé ; en static_psk, l'appartenance au PSK n'est pas énoncée. |
| `gate_readings` | liste de CT-xx, AMB-xx:Ln | Lectures de gate.yaml sous lesquelles la clause est lue. |
| `event_mapping` | référence à la table événement par outil de SPEC-SEMANTICS | Correspondance des événements entre producteur et consommateur. |
| `circularity_test` | texte | Test de circularité de la clause, recopié ; le relecteur le rejoue. |
| `removal_check` | référence à la mutation | Copie de modèle où la clause est retirée et comportement observé, ou « non rejouée ». |
| `importing_result` | identifiant de résultat | Résultat qui importe la clause. |
| `tool` | outil et version | Outil et version exacte du résultat producteur (TOOLS-PIN). |
| `bounds` | bornes | Bornes d'exploration, profondeur, fils, durée, graine du résultat producteur. |
| `configuration` | référence | Configuration et modèle du résultat producteur. |
| `hypotheses_status` | liste de (hypothèse, état de justification) | État de chaque hypothèse transitive, copié de SPEC-HYPOTHESES ; une hypothèse « mesure sur cible requise » rend l'import ouvert. |

Règles :

- Tout import d'un résultat sous hypothèse hérite de l'hypothèse (DEC-12) ; aucune hypothèse n'est déchargée par un import croisé.
- Une clause dont l'état de justification est « mesure sur cible requise » est importée avec le verdict ouverte tant qu'aucune mesure sur cible n'existe ; le résultat qui l'importe est ouvert (DEC-11).
- Une clause refusée pour circularité (refused_clauses) ne peut pas être importée ; la fiche H-ETAT03 est la seule voie pour son contenu.
- Un résultat qui importe IFC-04 nomme la variante ; sous IFC-04-permissive un contre-exemple à ETAT-03 se rapporte « contredite dans le modèle » avec sa portée.
- Fraîcheur de l'observation et appartenance au PSK candidat sont deux fiches séparées par mode ; en static_psk l'appartenance n'est pas énoncée (DEC-12, DEC-17).
- REV-COMP contrôle l'absence de décharge croisée (arbitrage B01, N6).

## 8. Clauses refusées pour circularité

| Identifiant | Contrat | Énoncé refusé | Équivalent à | Motif |
| --- | --- | --- | --- | --- |
| `IFC-01.r1` | `IFC-01` | Refus des couples mixtes (TLS N, PQ N+1) par la gateway. | IDE-03 | Énoncé C-02 de AUD-07 §5, écarté : c'est IDE-03 côté gateway. |
| `IFC-01.r2` | `IFC-01` | Les empreintes TLS et PQ chargées sont toutes distinctes. | IDE-02 | HC-11 refusée par SPEC-HYPOTHESES : équivalente à la part « unicité » d'IDE-02. |
| `IFC-02.r1` | `IFC-02` | Helios accepte la requête seulement si l'empreinte est autorisée à l'instant courant et égale à la leaf servie. | IDE-03 | C-01 de AUD-07 §5 : c'est IDE-03 côté Orion et gateway. |
| `IFC-02.r2` | `IFC-02` | Refus des couples mixtes TLS N / PQ N+1. | IDE-03 | C-02 de AUD-07 §5. |
| `IFC-02.r3` | `IFC-02` | Sérialisation, compare-and-swap, priorité de `peer remove`, effacement atomique du cache PSK. | ETAT-07 | C-03 de AUD-07 §5. |
| `IFC-02.r4` | `IFC-02` | La leaf expirée ne franchit aucune étape de négociation. | IDE-01 | C-04 de AUD-07 §5 : refus par la négociation (IDE-01 et IDE-04). |
| `IFC-03.r1` | `IFC-03` | L'adversaire quantique ne déchiffre pas le trafic WireGuard capturé tant que le PSK `ml_kem` reste secret. | CLE-02 | HC-13 refusée par SPEC-HYPOTHESES : part « trafic capturé » de CLE-02. |
| `IFC-03.r2` | `IFC-03` | La composition entre l'échange de clé et le handshake WireGuard est sûre. | CLE-02 | HC-16 refusée : composition que CLE-02 et CMP-03 doivent établir. |
| `IFC-04.r1` | `IFC-04` | Une observation postérieure à la référence provient d'un handshake fait avec le PSK candidat. | ETAT-03 | C'est ETAT-03 elle-même (conclusion « un handshake observé après la pose a utilisé le candidat »). Refusée comme clause isolée ; sous IFC-04-strict elle résulte par conjonction de c3, c6, c11 et c14 (mode ml_kem), ce que le contrat dit en toutes lettres. |
| `IFC-04.r2` | `IFC-04` | Un commit signé implique un handshake avec le candidat de la transaction courante. | ETAT-03 | Énoncé de l'obligation. |
| `IFC-04.r3` | `IFC-04` | Un handshake apparu après la pose a nécessairement utilisé le candidat (phrase entière de C-11.2-18). | ETAT-03 | Seule sa raison (WireGuard mélange le PSK sélectionné) est retenue, c14 ; la phrase entière est l'obligation. |
| `IFC-04.r4` | `IFC-04` | La confirmation valide établit que l'observation est celle du pair et de la transaction courants. | ETAT-03 | Part de l'obligation non fournie par la fiche H-ETAT03 (liaison au pair et à la transaction). |
| `IFC-05.r1` | `IFC-05` | Le plancher est persisté avant la signature du commit, et aucun commit n'est signé sans plancher. | ETAT-04 | Énoncé de l'obligation. |
| `IFC-05.r2` | `IFC-05` | La consommation durable de l'invitation précède l'admission. | ENR-04 | Énoncé de l'obligation (CT-21). |
| `IFC-07.r1` | `IFC-07` | Une connexion de tunnel n'est acceptée que si le pair de cette VIP est celui que mTLS a résolu depuis l'état de confiance. | IDE-02 | Comportement de la gateway (C-07.6-08), non de WireGuard ni du pare-feu : c'est du protocole. |
| `IFC-09.r1` | `IFC-09` | La consommation durable de l'invitation précède l'admission. | ENR-04 | Énoncé de l'obligation (voir aussi IFC-05.r2). |
| `IFC-09.r2` | `IFC-09` | Un échec ultérieur à la consommation ne rouvre jamais l'invitation consommée. | ENR-04 | Seconde moitié d'ENR-04 (catalogue l. 240) ; ne pas la prendre pour ce que le stockage ou l'opérateur fournit. |
| `IFC-11.r1` | `IFC-11` | Un rollback restaure le slot précédent et ne laisse pas le candidat dans le backend. | ETAT-05 | Énoncé de l'obligation (IMP-14 non-circularité). |
| `IFC-11.r2` | `IFC-11` | Une opération devenue obsolète ne touche plus le backend. | ETAT-07 | Devoir du contrôleur (compare-and-swap, C-11.1-32), pas garantie du backend. |

Une clause d'interface ne reprend pas l'obligation qu'elle sert. Le cas central : « une observation postérieure à la référence provient d'un handshake au PSK candidat » serait ETAT-03 ; elle est refusée (`IFC-04.r1`). `check_interfaces.py` refuse tout énoncé de clause qui reprend la conclusion d'ETAT-03, sauf une non-garantie qui la cite comme refusée.

## 9. Exigences implicites orientées vers ce lot

| IMP | Disposition (gate.yaml) | Clauses |
| --- | --- | --- |
| IMP-01 | ifc | `IFC-04.c5`, `IFC-04.c6`, `IFC-04.c7`, `IFC-04.c10`, `IFC-04.c11`, `IFC-04.c12`, `IFC-04.c13`, `IFC-04.c14`, `IFC-04.c16` |
| IMP-02 | ifc | `IFC-04.c1`, `IFC-04.c2`, `IFC-04.c3`, `IFC-04.c4`, `IFC-04.c8`, `IFC-04.c9`, `IFC-04.c15`, `IFC-04.c17`, `IFC-04.c18`, `IFC-04.c20`, `IFC-04.c21` |
| IMP-05 | propriete | `IFC-11.c1` |
| IMP-08 | ifc | `IFC-07.c1`, `IFC-07.c5` |
| IMP-11 | ifc | `IFC-07.c2`, `IFC-07.c4`, `IFC-07.c5` |
| IMP-14 | ifc | `IFC-11.c2`, `IFC-11.c3`, `IFC-11.c4` |
| IMP-15 | ifc | `IFC-11.c5`, `IFC-11.c6`, `IFC-11.c7` |
| IMP-16 | variante | `IFC-02.c1`, `IFC-02.c3` |
| IMP-17 | variante | `IFC-02.c2`, `IFC-02.c3` |
| IMP-27 | ifc | `IFC-10.c1`, `IFC-10.c3` |
| IMP-28 | ifc | `IFC-10.c2`, `IFC-10.c3` |
| IMP-31 | ifc | `IFC-05.c1`, `IFC-05.c2`, `IFC-05.c3`, `IFC-05.c4`, `IFC-05.c6`, `IFC-05.c9` |
| IMP-32 | ifc | `IFC-11.c8`, `IFC-11.c9` |
| IMP-34 | ifc | `IFC-01.c3`, `IFC-01.c4`, `IFC-01.c5` |
| IMP-35 | ifc | `IFC-01.c1`, `IFC-01.c2` |

## 10. Écarts du code portés en variante « implémentation »

| Écart | Clauses |
| --- | --- |
| D-01 | `IFC-04.c1`, `IFC-04.c4` |
| D-03 | `IFC-04.c6`, `IFC-04.c7`, `IFC-04.c12` |
| D-12 | `IFC-02.c3` |
| D-14 | `IFC-06.c3` |
| D-15 | `IFC-06.c3` |
| D-21 | `IFC-04.c7` |
| D-26 | `IFC-11.c7` |
| D-27 | `IFC-11.c4` |
| D-33 | `IFC-04.c1`, `IFC-04.c4`, `IFC-06.c3`, `IFC-04.c20` |
| D-34 | `IFC-04.c7`, `IFC-04.c12`, `IFC-04.c20` |
| D-35 | `IFC-06.c3` |
| D-42 | `IFC-02.c3` |
| D-53 | `IFC-04.c21` |

Le Rust ne tranche jamais une lecture normative (DEC-16) : chaque écart est une variante, jamais la définition du contrat. D-01, D-03, D-21, D-33, D-34 (observation) : `IFC-04.c4`, `c7`, `c12`. D-26, D-27 (restauration, génération) : `IFC-11.c4`, `c7`. D-42 (feuille gateway) : `IFC-02.c3`.

## 11. Désaccords et points ouverts

| Point | Nature |
| --- | --- |
| Q-01 (observation du handshake) | Ouverte. Les trois lectures sont instruites ; aucune n'est arbitrée ici. |
| Q-07 (instant de lecture de la confiance) | Ouverte. IFC-02 laisse l'instant libre (permissif) et décrit l'instantané du code. |
| Q-08 (durabilité) | Ouverte pour la coupure de courant et la restauration d'un instantané. |
| IMP-05, IMP-16, IMP-17 | `gate.yaml` les oriente vers SPEC-INTERFACES avec les dispositions `propriete` et `variante`, non `ifc`. Lecture retenue : IMP-05 est portée comme clause d'interface (part backend), la propriété reste à PROP-ETAT ; IMP-16 et IMP-17 sont les variantes d'IFC-02. |
| C-11.2-17 contre IFC-04-permissive | Le contrat écrit qu'une correction d'horloge ne peut pas fabriquer une preuve ; la lecture permissive (AMB-01 L1) suppose le contraire parce qu'elle est la plus défavorable au protocole (R-G2). Ce n'est pas une contestation du texte. |
| G-A et N-A | Classés `relayée d'un audit` (AUD-07, marque G, L, I ou NS) : ROTATION-CERTIFICATS.md n'a pas été ouvert aux ancres d'`aud-07/anchors.yaml`. Choix du producteur : relayer plutôt que citer, faute de temps pour ouvrir le texte. |
| IMP-27 et IMP-28 | Les dispositions du corps v4 de l'ADR-005 qui les fondaient sont `unclear` ; la lecture L1 d'AMB-89 (DEC-17) ne les retient pas. Les clauses d'IFC-10 reposent sur le contrat (C-15.4-03, C-17.1-28) et restent à mesurer. |
| IFC-10 et IFC-11 | Numérotés à la suite d'IFC-09 comme le demandait la consigne ; la reprise de IMP-14, IMP-15, IMP-32 dans IFC-11 plutôt qu'IFC-04 est un choix de ce lot. |
| Sources d'audit | Citées à la révision de campagne, pas à la baseline : les fichiers `formal/` n'existent pas à `fced071d`. |

## 12. Propositions pour INTERFACE-CONTRACTS.md et MODEL-SEMANTICS.md

Ces fichiers ne sont pas modifiés par ce lot.

| Fichier | Proposition |
| --- | --- |
| INTERFACE-CONTRACTS.md | Remplacer le tableau IFC-01 à IFC-09 par la liste de interfaces.yaml : identifiants conservés, ajout de IFC-10 (plateforme : TPM, stockage protégé de l'OS) et IFC-11 (livraison des écritures backend). |
| INTERFACE-CONTRACTS.md | Ajouter la règle : toute clause a une source ou la mention « aucune source : supposition à instruire », un état de justification, un test de circularité et l'effet de son retrait. |
| INTERFACE-CONTRACTS.md | Écrire IFC-04 en trois contrats nommés, le permissif d'abord, avec les lectures de gate.yaml, et le lien aux fiches H-ETAT03-<backend>-<mode>. |
| INTERFACE-CONTRACTS.md | Compléter « Frontière de ETAT-03 » : l'énoncé « cette observation prouve un handshake avec le candidat » est refusé comme clause d'interface (IFC-04.r1 à r4). |
| INTERFACE-CONTRACTS.md | Remplacer la règle de composition par la fiche du registre des garanties importées (import_register). |
| MODEL-SEMANTICS.md | Renvoyer à SPEC-SEMANTICS pour les correspondances par outil ; la table des événements du catalogue initial est remplacée par events.yaml (156 événements). |
| MODEL-SEMANTICS.md | Retirer la phrase « Une transition d'un outil peut produire plusieurs événements si son atomicité normative est justifiée » au profit des points de linéarisation LIN-xx « à vérifier » : aucune atomicité n'est affirmée sans LIN-xx. |
| INTERFACE-CONTRACTS.md | Ajouter des lignes pour IFC-02, IFC-06 et IFC-11 (variantes permissive, restreinte, implémentation) et pour IFC-08 (conditions de transfert par type de propriété). |
| INTERFACE-CONTRACTS.md | Nommer les contrats restreints par backend : IFC-04-linux et IFC-04-wgnt. |

## 13. Ce qui n'a pas été fait

- Aucune clause n'est justifiée par une exécution ; aucun modèle, aucun outil de preuve, aucune mesure sur cible.
- Le Rust, les bibliothèques tierces, ROTATION-CERTIFICATS.md et les sources cryptographiques primaires ne sont pas lus.
- Les clauses `non justifiée` ne sont pas instruites ; leur instruction relève des lots consommateurs.
- Les mutations de retrait sont décrites, non rejouées.
- Aucune restriction par backend n'est fondée par une source propre au noyau ou à WireGuard-NT.

**Mutations du script, rejouées sur des copies** (toutes détectées) : contrat permissif d'IFC-04 non premier ; deux contrats de rang 1 ; clause « mesure sur cible requise » marquée satisfaite ; ligne de citation décalée ; énoncé d'une garantie qui reprend la conclusion d'ETAT-03 ; IMP orientée vers ce lot retirée de ses clauses ; test de circularité vide.

## 14. Corrections après revue B13

Revue : `REVIEW-B13.md`. Décomptes (avant, après) : clauses 116 -> 121 ; par état de justification : écrite dans le texte 50 -> 4, relayée d'un audit 0 -> 42, non justifiée 31 -> 39, mesure sur cible requise 16 -> 17, lecture du code 11 -> 11, source tierce à lire 8 -> 8 ; clauses refusées 17 listées (16 distincts) -> 19 listées (18 distincts) ; clauses d'IFC-04 19 -> 21 ; contrats nommés par backend 0 -> 2 (`IFC-04-linux`, `IFC-04-wgnt`).

| Constat | Verdict | Action |
| --- | --- | --- |
| P1-1 | appliqué | Nouvel état `relayée d'un audit` (champs `audit_ref` et `audit_mark`) : les 17 G-A, les 20 N-A et les clauses d'IFC-02 fondées sur AUD-07 (c2, c4), IFC-03.n1 à n3, IFC-05.c1 et c5, IFC-10.c3, IFC-04.c13, IFC-01.c7, IFC-09.c4 et c6 (les N-A à marque L ou I sont des non-garanties, jamais des garanties). `écrite dans le texte` exige une citation du contrat à la baseline, contrôlée ; il en reste 4. IFC-08.c2, c4, c6, c7 passent à `non justifiée` (conséquences proposées par ce lot). ROTATION-CERTIFICATS.md n'a pas été ouvert aux ancres d'`aud-07/anchors.yaml` : choix assumé de relayer. |
| P1-2 | appliqué | IFC-09.c4 réduite à la définition de l'événement (retour de synchronisation, durabilité réelle distincte) ; l'ordre et la non-réouverture sont refusés (`IFC-09.r1`, `IFC-09.r2`) ; test de circularité refait ; le contrôle refuse un énoncé de garantie qui reprend ces deux formules. |
| P1-3 | appliqué | Champs `aspect` et `mode` sur chaque clause d'IFC-04 ; c6 (IMP-01) limitée à `ml_kem` ; c14 précisée pour `static_psk` ; fiches citées par mode ; le permissif ne cite plus la fiche (P3-2). Contrôles : appartenance seulement en `ml_kem`, fiche du bon mode, mode cohérent avec `modes`. |
| P1-4 | appliqué | `IFC-04.c20` (âge sur horloge murale, référence sans valeur, D-33 et D-34) et `IFC-04.c21` (erreur de lecture valant absence, D-53) dans le permissif ; champ `permissive_counterpart` sur chaque clause stricte ou d'implémentation ; argument d'inclusion écrit au §4 ; aucun comportement de l'observation ne sort du permissif (l'argument n'est pas vérifié par un modèle). |
| P2-1 | appliqué | Dit en toutes lettres au §4 et dans `etat03_expected` et `conjunction_note` de `IFC-04-strict` ; motif de `IFC-04.r1` reformulé ; règle de portée SR-10 ajoutée à SPEC-SEMANTICS ; contrôle sur la phrase. |
| P2-2 | appliqué | `IFC-04.c13`, `IFC-01.c7`, `IFC-05.c1`, `IFC-09.c6` : relayées d'un audit. `IFC-01.c6` réduite à la perte du commit (C-11.5-11) ; la non-garantie de livraison de la pile devient `IFC-01.c8` (non justifiée). `IFC-09.c5` réduite au plancher `ml_kem` (C-14-23) ; le silence sur l'atteinte du plan de données devient `IFC-09.c7` (non justifiée). |
| P2-3 | appliqué | `IFC-07.c3` réduite à l'origine par clé WireGuard ; la règle de la gateway (C-07.6-08) est refusée (`IFC-07.r1`). |
| P2-4 | appliqué | `nd_map` : ND-01 à ND-17 vers une clause, un refus ou « porté ailleurs » ; contrôle de présence. |
| P2-5 | appliqué | Les conditions d'AUD-07 §5 sont recopiées dans l'énoncé de chaque G-A ; le tableau du §3 n'abrège plus ces énoncés. |
| P2-6 | appliqué | Condition (e) « résultat Rust nommé » ajoutée à `IFC-08.c1`, `c3`, `c5` ; TR-4 de SPEC-SEMANTICS cite c1, c3 et c5 ; fiche d'import : champs `tool`, `bounds`, `configuration`, `hypotheses_status` ajoutés. |
| P2-13 | appliqué | `IFC-10.c1` réduite au descellement effectif ou à l'échec explicite ; le comportement sans TPM est dans `IFC-10.c3`. |
| P3-1 | appliqué | `IFC-04-linux` et `IFC-04-wgnt` nommés ; restent fondés sur une lecture du code et sur aucune source propre. |
| P3-2 | appliqué | Voir P1-3. |
| P3-3 | appliqué | `readings_not_carried` (AMB-01 L6, AMB-02 L3) dans le permissif ; AMB-03 L1 n'est plus citée par c5. |
| P3-4 | appliqué | Le script affiche listées et distinctes (19 et 18) ; `IFC-05.r2` et `IFC-09.r1` restent deux entrées au même énoncé. |
| P3-5 | appliqué | `IFC-05.c3` (propriété du système de fichiers, mesure sur cible requise) et `IFC-05.c9` (séquence d'appels lue, lecture du code). |
| P3-11 | appliqué | `IFC-11.c4` : l'inférence sur le compare-and-swap est étiquetée comme inférence de IMP-14. |
| P3-12 | contesté | Les tests de circularité et d'effet du retrait ont tous plus de 30 et 20 caractères et ont été réécrits pour les clauses modifiées ; un test creux reste indétectable par script et est un travail de relecture : non appliqué comme contrôle. |
| Mutations non détectées | appliqué | Détectées maintenant : appartenance en `static_psk` (aspect et mode), énoncé ENR-04 dans une garantie, fiche du mauvais mode, clause stricte sans contrepartie permissive, `écrite dans le texte` sans citation du contrat. |

## 15. Sortie exacte du script

```text
$ python3 formal/specification/reference/spec-interfaces/check_interfaces.py
contracts: 11 {'IFC-01': 8, 'IFC-02': 41, 'IFC-03': 8, 'IFC-04': 21, 'IFC-05': 8, 'IFC-06': 4, 'IFC-07': 5, 'IFC-08': 7, 'IFC-09': 7, 'IFC-10': 3, 'IFC-11': 9}
clauses: 121 by justification {'lecture du code': 11, 'mesure sur cible requise': 17, 'non justifiée': 39, "relayée d'un audit": 42, 'source tierce à lire': 8, 'écrite dans le texte': 4}
clauses by kind: {'guarantee': 59, 'non_guarantee': 56, 'transfer_condition': 6}
refused for circularity: 19 listed, 18 distinct statements
IFC-04 variants: ['IFC-04-permissive', 'IFC-04-strict', 'IFC-04-implementation']
IMP directed to SPEC-INTERFACES: 15, carried by a clause: 15
citations: 251
errors: 0
```
