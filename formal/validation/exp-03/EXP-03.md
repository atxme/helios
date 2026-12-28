---
task: EXP-03
batch: B47
repo_sha: 8b55c431acbc8e702c95da3c6c570b643f4efd6b
inputs:
- path: formal/TASK-REGISTRY.yaml
  git_blob_or_sha256: 6e15c497051b5a759cfa01214708c366d19632aa
- path: formal/BATCHES.yaml
  git_blob_or_sha256: 1921a16e5d68e3534fc8f9c897b28a323c1ab5da
- path: formal/governance/CORRECTIONS.md
  git_blob_or_sha256: 437a3c40b875955a511bc3486cd635912ed2f1fe
- path: formal/governance/gov-approval/APPROVAL.md
  git_blob_or_sha256: 479ff2f48f8a96947388de4b5f28189df9dc8172
- path: formal/governance/tools-pin/TOOLS-PIN.md
  git_blob_or_sha256: 0d9963cb6dd5bdc056f2a9b58403a8ad8f71fa02
- path: formal/properties/prop-schema/PROP-SCHEMA.md
  git_blob_or_sha256: bd4f6d101201d9f8dcd77f0f571c0cca10bfede1
- path: formal/specification/reference/spec-interfaces/interfaces.yaml
  git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade
- path: formal/specification/reference/spec-hypotheses/hypotheses.yaml
  git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955
- path: formal/specification/reference/spec-events/events.yaml
  git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2
- path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
  git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
- path: docs/testing/TESTING.md
  git_blob_or_sha256: 6ca81984e093cfcafb963035323810746d4f3652
- path: formal/validation/exp-plan/EXP-PLAN.md
  git_blob_or_sha256: 5dfbe39882572ece064a3c59ea66c4b3222e55f6
- path: formal/validation/exp-plan/exp-plan.yaml
  git_blob_or_sha256: 28c4620bfef85e31d4b131b3e840d26d13ccedcf
- path: Cargo.lock
  git_blob_or_sha256: a969dbb8797fb231cb6505443b5e60523999fef4
- path: formal/governance/corrections/fixes.yaml
  git_blob_or_sha256: 9b40706912f40196998b57a06f55aafbebbb9cc9
- path: formal/governance/checkpoints/B61.md
  git_blob_or_sha256: bd83d020398d6f8a089afeb5c553ac65f434c7eb
- path: docs/specification/NEGOCIATION-DE-CLE-V5.md
  git_blob_or_sha256: a73f01eb491ff58d6fb36f3b7211c1059c224515
- path: formal/validation/exp-01/EXP-01.md
  git_blob_or_sha256: d566881470d71c25efdce29a3f25ac68cbbeae41
- path: formal/validation/exp-01/exp-01.yaml
  git_blob_or_sha256: 34357516299192b8a7207c84ac9ddf340b20bb43
- path: formal/validation/exp-02/EXP-02.md
  git_blob_or_sha256: e3afe76854a20cff4489ea7f6665f764aad7da9b
- path: formal/validation/exp-02/exp-02.yaml
  git_blob_or_sha256: d6fcff672d444c3267a46143b34726fd2c746b81
- path: crates/helios-wireguard/src/kernel.rs
  git_blob_or_sha256: 790577213e098b46ec2922f66a0db1f1f975e69d
- path: crates/heliosd/src/key_negotiation/transaction.rs
  git_blob_or_sha256: e9f25d1f884584f0204a59eb3d20485653c0b9f8
- path: crates/heliosd/src/orchestrator/data_plane.rs
  git_blob_or_sha256: 8636b9f36a4470f854a5e32df18e5c0cae8915e7
- path: crates/heliosd/src/orchestrator/observation.rs
  git_blob_or_sha256: 708f1d041ee0c64996fe29a05854a4dd60621355
- path: crates/orion-core/src/backend/mod.rs
  git_blob_or_sha256: 88ea4e071134bd4248cf6b0db63b1ed5b3f310f3
- path: crates/orion-core/src/backend/negotiation.rs
  git_blob_or_sha256: 72c22266126dacab87347336705cdfc57b79888e
- path: crates/orion-core/src/backend/slot_renewal.rs
  git_blob_or_sha256: 7c8e41d6ee40f885bb2a44ee734c5814b349f622
- path: crates/orion-core/src/backend/wireguard.rs
  git_blob_or_sha256: 5f3e9f7139c0386ce3fb82009bfdc13a48cf1889
tool:
  name: python3 + PyYAML
  version: 3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)
command: python3 -I formal/validation/exp-03/check_exp_0304.py ; python3 -I formal/properties/prop-schema/check_prop_schema.py
bounds: n/a (protocole de mesure ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau,
  aucune cible)
verdict: ouverte
limits: 'Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE.
  Module noyau WireGuard (TP-04), pilote WireGuardNT et wireguard.dll (TP-05) et wireguard-tools (TP-06) non lu : tout énoncé
  sur leur comportement est « à vérifier ». Les crates defguard_wireguard_rs 0.12.6, wireguard-nt 0.5.0 et netlink-packet-wireguard
  0.5.1 sont lus aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo sont hors dépôt, donc hors inputs.
  Le classement « périmé » d''IND-01 pour l''écart d''outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l''hôte, 3.12.3
  et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l''importeur IND-01 ; TOOLS-PIN n''est pas modifié (DEC-20).
  Les ancres du code sont celles de 8b55c431 (Helios 6.7.16, Orion 7.7.12) ; le code sous crates/ est identique à 66eac551
  : rien n''est repris des cartes d''AUD-08.'
reviewer: à désigner
artifacts: []
producer: Claude Sonnet 5.5 (B47, tâche 2)
label: protocole
---

# EXP-03 — Effet d'un changement de PSK sur la session de transport

Ce protocole dit comment mesurer, sur WireGuard Linux et WireGuard-NT, ce que devient la session de transport quand le PSK d'un pair change : écriture sur place côté gateway, retrait puis réinscription côté Orion Linux, remplacement des pairs côté Orion Windows ; la valeur du handshake publiée avant et après ; l'interruption applicative ; et ce qu'une observation permet ou non de conclure sur des clés de transport qu'on ne lit pas. Il ne contient aucune mesure : aucune cible réelle n'est autorisée (APPROVAL.md), les traces d'exemple sont synthétiques.

## 1. Base et périmètre

Obligations : ETAT-03 (un commit signé implique un handshake avec le candidat ; distinguer l'instant du handshake, de la pose et de l'observation) et VIE-09 (un échec de négociation côté Orion conserve la protection de routage annoncée ; la durée et l'effet de la coupure au renouvellement relèvent d'un essai sur WireGuard Linux et WireGuard-NT). Le lot dépend d'EXP-01 (instrument et horloges Linux) et d'EXP-02 (WireGuard-NT) : leur contrat d'observation et leurs contre-épreuves CE-04 sont repris, pas modifiés. Le contrat (NEGOCIATION-DE-CLE-V5.md §12.3) fixe les seuils : handshake après la réinitialisation en moins de 5 s, interruption applicative en moins de 1 s, aucune session TCP rompue (un seul iperf3), 20 renouvellements consécutifs sur 20 ; la gateway pose le PSK avant Orion, d'où une fenêtre de désaccord de quelques dizaines de millisecondes, et Orion force le handshake en retirant puis réinscrivant le pair. Le code de la gateway affirme qu'un PSK posé sur place ne sert qu'au prochain handshake (CP-04) : c'est une affirmation à mesurer, non un fait.

- Lot : EXP-03, batch B47, label protocole, verdict ouverte ; dépend de EXP-01, EXP-02.
- Ligne d'EXP-PLAN : contrats IFC-04, IFC-11 ; variantes IFC-04-permissive, IFC-04-strict, IFC-04-implementation ; clauses IFC-04.c9, IFC-04.c14, IFC-11.c1, IFC-11.c6.
- Hypothèses : HYP-08, HYP-09, HYP-18, HC-01, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk.
- Plateformes : PLT-LINUX, PLT-WGNT (la gateway est Linux dans les deux cas).
- Base de code : 8b55c431acbc8e702c95da3c6c570b643f4efd6b ; Tête de formal-v5/B47 à l'ouverture de la tâche 2 (8b55c431, Helios 6.7.16, Orion 7.7.12), après le réexamen d'EXP-01 et d'EXP-02 par la tâche 1 de B47. Le code sous crates/ est identique à celui de 66eac551 (git diff vide) : corrections de B61 comprises (D-56, D-08, D-12, D-16, D-17). Les cartes du code d'AUD-08 (fced071d) ne sont pas reprises : chaque point du chemin du code est relu ici au fichier et à la ligne. EXP-PLAN, EXP-01 et EXP-02 sont lus, jamais modifiés.
 Lignes du chemin du code tenues à jour par suivi du diff, en dernier sur `e53942de` (Helios 6.11.34). Réexamen de B63 (2026-12-28) à cette révision : réécrits CP-12, CP-21 et CP-24 (pose d'Orion), CP-01 et CP-25 (clé de retenue des pairs ml_kem sans PSK) ; les renvois « l. N » vers les fichiers du dépôt sont remplacés par le point CP ou la fonction. Le reste du texte vaut à la base ci-dessus. Relectures : formal/governance/gov-review/reancrage-2026-12-27.md et formal/governance/gov-review/exp-reex-2026-12-28.md.

## 2. Contrat d'observation

### 2.1 Grandeurs

| Grandeur | Plateforme | Genre | Événement | Horloge | Instrument | Observabilité | Origine |
|---|---|---|---|---|---|---|---|
| Q-02 | PLT-LINUX | pose_effect | InstallEffectApplied | CK-OBS | INS-03 | bracket | plan |
| Q-07 | PLT-LINUX | publication | HandshakePublished | CK-DRV-LINUX | INS-02 | direct | plan |
| Q-12 | PLT-WGNT | publication | HandshakePublished | CK-DRV-NT | INS-09 | direct | plan |
| Q-14 | PLT-WGNT | pose_effect | OrionProfileInstalled | CK-OBS | INS-09 | bracket | plan |
| Q-01 | PLT-LINUX | pose_call | InstallCallIssued | CK-GW-WALL | INS-04 | direct | empruntée (G-02) |
| Q-03 | PLT-LINUX | pose_ack | InstallAcknowledged | CK-GW-WALL | INS-04 | direct | empruntée (G-02) |
| Q-05 | PLT-LINUX | handshake_start | HandshakeStarted | CK-CAP | INS-06 | wire | empruntée (G-02) |
| Q-06 | PLT-LINUX | handshake_complete | HandshakeCompleted | CK-CAP | INS-06 | wire | empruntée (G-02) |
| LQ-03-01 | PLT-LINUX | session_reset | OrionPeerSessionReset | CK-OR-WALL | INS-05 | bracket | locale |
| LQ-03-02 | PLT-WGNT | session_reset | OrionPeerSessionReset | CK-OR-WALL | INS-05 | bracket | locale |
| LQ-03-03 | PLT-LINUX | orion_rollback | OrionRollbackTriggered | CK-OR-WALL | INS-05 | bracket | locale |
| LQ-03-04 | PLT-WGNT | orion_rollback | OrionRollbackTriggered | CK-OR-WALL | INS-05 | bracket | locale |
| LQ-03-05 | PLT-LINUX | orion_restored | OrionPreviousPskReinscribed | CK-OR-WALL | INS-05 | bracket | locale |
| LQ-03-06 | PLT-WGNT | orion_restored | OrionPreviousPskReinscribed | CK-OR-WALL | INS-05 | bracket | locale |

### 2.2 Ce que chaque mesure permet et interdit

| Grandeur | Instrument | Résolution | Permet | Interdit |
|---|---|---|---|---|
| Q-01 | INS-04 | horodatage du journal de heliosd ; format et résolution à relever (non lus) | borne basse de l'écriture sur place du PSK (début de configure_peer, reconstitué : data_plane.rs, CP-02) | dire que le noyau a appliqué le PSK ; l'appel n'a pas de message dédié (EXP-PLAN, note de Q-01) |
| Q-03 | INS-04 | horodatage du journal ; message « peer PSK slot installed » (data_plane.rs, CP-03) | ordre : le retour de configure_peer précède la lecture de référence et la réponse à Orion ; borne basse de la fenêtre de désaccord (LINT-03-01) | conclure que le noyau applique déjà le PSK ou que la session de transport est restée intacte |
| Q-02 | INS-03 | période de la boucle de lecture de l'empreinte ; l'empreinte est tronquée à 12 caractères, jamais le PSK | borne haute de l'effet d'une écriture : première lecture montrant l'empreinte du nouveau PSK dans le noyau, sur l'interface de la gateway ou sur celle d'Orion Linux | dater l'effet ; dire que la session de transport a changé ; la lecture d'un secret de test exige un privilège (données d'essai seulement) |
| Q-14 | INS-09 | période de la boucle de lecture ; le PSK lu par get_config est toujours renseigné (une clé nulle vaut absence) : seule l'empreinte sort | borne haute de l'effet de la réinscription sous WireGuard-NT : première lecture montrant l'empreinte du nouveau PSK ou une session réinitialisée (set_config remplace les pairs) | dater l'effet ; dire que le pilote a abandonné la session (TP-05 non lu) |
| Q-05 | INS-06 | horodatage du point de capture ; non lu | dater l'initiation (message type 1) vue au point de capture de la gateway, donc situer un handshake par rapport à LQ-03-01 ou LQ-03-02 | dire quel PSK l'a produit ; la capture ne voit pas le contenu chiffré ; un handshake de routine ressemble à un handshake de remplacement (MH-07) |
| Q-06 | INS-06 | horodatage du point de capture ; non lu | dater la réponse (message type 2), borne de l'achèvement du handshake ; extrémité de LINT-03-02 et de LINT-03-03 (seuil de 5 s du contrat) | dater l'achèvement côté répondeur : la gateway l'enregistre à l'arrivée du premier paquet de données (commentaire de protocol.rs, sous la lecture de preuve) |
| Q-07 | INS-02 | la nanoseconde dans le message ; période d'échantillonnage à fixer plus fine que l'objet (MH-03) ; chaque lecture consigne aussi les octets du pair (counters_raw, MH-04) | série brute sur l'interface de la gateway ou d'Orion Linux, sans filtre (IR-01) : valeur avant l'écriture ou la réinscription, absente ou remise à zéro après, première valeur nouvelle ; octets continus ou remis à zéro (IN-01, IN-02) | dire quand le handshake a eu lieu : domaine temporel inconnu (CK-DRV-LINUX, EXP-04) ; établir que les clés de transport ont changé (IN-02) |
| Q-12 | INS-09 | 100 ns dans le champ ; résolution effective du pilote non lue ; chaque lecture consigne aussi les octets du pair (counters_raw) | série brute sur l'interface d'Orion Windows, sans filtre : valeur avant le remplacement du pair, absente (0) ou nouvelle après, avec la conversion CV-02 reportée dans la trace | dire quand le handshake a eu lieu : domaine temporel du pilote non lu (CK-DRV-NT) ; établir que le pilote a détruit les clés de transport (IN-02) |
| LQ-03-01 | INS-05 | horodatage du journal d'Orion (format à relever) ; borne haute seulement | borne haute de la réinscription d'Orion Linux ; ordre avec Q-03 (au pont d'horloge près) et avec Q-02 | dater le retrait ni la réinscription séparément : aucun message ne les marque ; dater la destruction de la session |
| LQ-03-02 | INS-05 | horodatage du journal d'Orion Windows (format à relever) ; borne haute seulement | borne haute du remplacement du pair d'Orion Windows ; ordre avec Q-03 (au pont d'horloge près) | dater l'effet de set_config : le pilote n'est pas lu (TP-05) |
| LQ-03-03 | INS-05 | horodatage du journal d'Orion ; borne seulement | ordre : le rollback d'Orion suit l'échec de la preuve et précède la réinscription de l'ancien PSK | dater le déclenchement de la garde : la garde est un Drop sans message ; dire que la gateway a restauré son slot au même moment |
| LQ-03-04 | INS-05 | horodatage du journal d'Orion Windows ; borne seulement | même ordre que LQ-03-03 sous WireGuard-NT | mêmes limites que LQ-03-03 ; effet de la restauration non lu (TP-05) |
| LQ-03-05 | INS-05 | horodatage du journal d'Orion ; borne haute seulement | borne haute de la réinscription de l'ancien PSK par Orion Linux ; ordre avec Q-02 (empreinte de l'ancien PSK relue) | dater l'effet ; dire que le tunnel s'est rétabli : seul un handshake suivant le dit (Q-05, Q-06) |
| LQ-03-06 | INS-05 | horodatage du journal d'Orion Windows ; borne haute seulement | borne haute de la réinscription de l'ancien PSK par Orion Windows ; ordre avec Q-14 | dater l'effet ; dire que le tunnel s'est rétabli |

### 2.3 Intervalles locaux, ponts d'horloge et conversions

| Intervalle | De | À | Pont | Note |
|---|---|---|---|---|
| LINT-03-01 | Q-03 | LQ-03-01 | MH-01 | fenêtre de désaccord des PSK entre la pose de la gateway et la réinitialisation d'Orion : §12.3 du contrat : la gateway pose à l'étape 6, Orion à l'étape 7 ; Q-03 sur CK-GW-WALL et LQ-03-01 sur CK-OR-WALL : deux hôtes si la gateway est distante, écart d'horloge mesuré avant et après (MH-01). Le contrat parle de quelques dizaines de millisecondes : à mesurer, non lu |
| LINT-03-02 | LQ-03-01 | Q-06 | MH-01 | délai entre la réinitialisation d'Orion Linux et le message de réponse du handshake : pose puis handshake : deux familles ; LQ-03-01 sur CK-OR-WALL, Q-06 sur CK-CAP (capture au point de la gateway) ; seuil de 5 s du contrat §12.3 pour le handshake observé après la réinitialisation |
| LINT-03-03 | LQ-03-02 | Q-06 | MH-01 | délai entre le remplacement du pair par Orion Windows et le message de réponse du handshake : même intervalle que LINT-03-02 sous WireGuard-NT ; la capture reste au point de la gateway Linux (EXP-02 G-03) : deux hôtes, écart d'horloge mesuré |

| Conversion | De | Vers | Facteur (ns par unité) | Décalage (100 ns) | Zéro signifie |
|---|---|---|---|---|---|
| CV-01 | secondes (i64) et nanosecondes (i64) du message netlink | nanosecondes depuis 1970-01-01 UTC | 1000000000 | 0 | pair sans handshake : l'époque Unix, filtrée par la gateway (kernel.rs l. 297) et par Orion (wireguard.rs, last_handshake) |
| CV-02 | intervalles de 100 ns depuis 1601-01-01 UTC (champ LastHandshake de WIREGUARD_PEER) | nanosecondes depuis 1970-01-01 UTC | 100 | 116444736000000000 | aucun handshake (valeur 0, adapter.rs l. 585 de wireguard-nt 0.5.0) |

### 2.4 Ordres

| Ordre | Genre | Chaîne | Conclut | Ne conclut pas |
|---|---|---|---|---|
| OR-01 | exact | Q-01 < Q-03 | l'appel d'écriture sur place précède son acquittement (même hôte, même horloge CK-GW-WALL) | que le noyau applique le PSK entre les deux, ni que la session est intacte (IN-01) |
| OR-02 | bracket | Q-03 < LQ-03-01 | côté Linux, la gateway a acquitté sa pose avant la réinscription d'Orion, ou ne l'a pas fait (fenêtre de désaccord, à lire) | l'ordre entre hôtes sans le pont d'horloge MH-01 ; que les deux PSK ont réellement été en désaccord pendant l'intervalle |
| OR-03 | bracket | LQ-03-01 < Q-02 < Q-05 < Q-06 | côté Linux : réinscription d'Orion, première lecture de l'empreinte du nouveau PSK, initiation puis réponse du handshake vues à la capture de la gateway | que le handshake est celui du nouveau PSK (MH-07) ; la distance entre l'effet réel de la réinscription et le premier message 1 |
| OR-04 | bracket | Q-03 < LQ-03-01 < Q-05 < Q-06 < Q-07 | chaîne attendue côté Linux : pose gateway acquittée, réinscription d'Orion, handshake vu à la capture, valeur publiée après la réinitialisation | que la valeur publiée vient d'un handshake avec le nouveau PSK ; l'ordre entre hôtes sans MH-01 ; le domaine temporel de la valeur (CK-DRV-LINUX) |
| OR-05 | bracket | LQ-03-02 < Q-14 < Q-05 < Q-06 < Q-12 | côté Windows : remplacement du pair, première lecture du nouveau PSK ou de la session réinitialisée, handshake vu à la capture de la gateway, valeur publiée par le pilote | que le pilote a abandonné la session ; le domaine temporel du pilote (CK-DRV-NT) ; l'ordre entre le poste Windows et la gateway sans MH-01 |
| OR-06 | exact | LQ-03-03 < LQ-03-05 | côté Linux, le rollback d'Orion précède la réinscription de l'ancien PSK (même processus, même horloge CK-OR-WALL) | que la gateway a restauré son slot ; l'ordre avec le journal de la gateway |
| OR-07 | exact | LQ-03-04 < LQ-03-06 | côté Windows, le rollback d'Orion précède la réinscription de l'ancien PSK (même processus, même horloge CK-OR-WALL) | l'effet de la restauration dans le pilote (TP-05 non lu) |

### 2.5 Symétrie Linux et Windows

| Linux | Windows |
|---|---|
| Q-02 | Q-14 |
| Q-07 | Q-12 |
| LQ-03-01 | LQ-03-02 |
| LQ-03-03 | LQ-03-04 |
| LQ-03-05 | LQ-03-06 |

| Identifiant | Plateforme unique | Raison |
|---|---|---|
| Q-01 | PLT-LINUX | pose de la gateway : la gateway est Linux dans tous les essais, y compris ceux d'Orion Windows (EXP-PLAN, PLT-WGNT : aucun rôle gateway) |
| Q-03 | PLT-LINUX | acquittement de la pose de la gateway Linux |
| Q-05 | PLT-LINUX | capture au point de la gateway Linux pour les deux plateformes d'Orion (EXP-02 G-03) ; un point de capture côté Windows reste à choisir |
| Q-06 | PLT-LINUX | capture au point de la gateway Linux pour les deux plateformes d'Orion (EXP-02 G-03) |
| MD-01 | PLT-LINUX | écriture sur place : defguard 0.12.6 et wireguard-nt 0.5.0 n'offrent, sous Windows, aucune écriture de pair sans REPLACE_PEERS ; la gateway n'existe que sous Linux |
| MD-05 | PLT-LINUX | retrait puis réadmission par publication de configuration : gateway Linux seulement |

### 2.6 Manques d'EXP-PLAN

- **G-01** : La ligne EXP-03 d'EXP-PLAN cite les événements OrionPeerSessionReset, OrionRollbackTriggered et OrionPreviousPskReinscribed sans qu'aucune grandeur du plan ne les porte : le genre d'instant session_reset existe, aucune grandeur ne l'emploie, et les deux autres événements n'ont pas de genre. Pour la réinitialisation de la session, définie ici par les grandeurs locales LQ-03-01 et LQ-03-02 (une par plateforme) ; le déclenchement du rollback et la réinscription de l'ancien PSK (LQ-03-03 à LQ-03-06 et leurs genres locaux) le sont en G-05 : voir G-05.
- **G-02** : La ligne EXP-03 n'inscrit que Q-02, Q-07, Q-12 et Q-14. Pour situer la réinitialisation par rapport à la pose de la gateway et au handshake qui la suit, ce lot emprunte Q-01, Q-03 (pose gateway, EXP-01) et Q-05, Q-06 (capture du handshake, au point de la gateway pour les deux plateformes, EXP-02 G-03) : empruntées telles quelles, déclarées ici, la ligne du plan n'est pas modifiée.
- **G-03** : Ni EXP-PLAN ni events.yaml ne portent la continuité applicative : INS-07 y a quantities vide et le référentiel n'a aucun événement d'interruption du trafic. L'interruption est lue en série annexe (side_series SS-01), jointe aux instants de la trace par le pont d'horloge MH-01 ; elle n'est ni une grandeur ni un champ de la trace brute, et la durée d'interruption se calcule à l'analyse.
- **G-04** : EXP-PLAN n'a aucun instrument d'écriture d'essai : les contre-épreuves CE-01 à CE-03 posent un PSK en place, retirent et réinscrivent un pair par un outil d'essai (wg set de wireguard-tools, non lu, ou petit programme bâti sur defguard 0.12.6 et wireguard-nt 0.5.0, à écrire). Ce sont des mutations de configuration, jamais des instruments de lecture ; l'équivalence entre le message netlink de wg set et celui de configure_peer (drapeaux) n'est pas établie : à vérifier.
- **G-05** : EXP-PLAN ne connaît pas la famille d'instants « restauration » (déclenchement du rollback d'Orion, réinscription de l'ancien PSK) ; définie ici, et seulement ici (voir G-01 pour les autres événements), par les genres locaux orion_rollback et orion_restored et par les grandeurs LQ-03-03, LQ-03-04, LQ-03-05 et LQ-03-06.
- **G-06** : La lecture d'INS-02 et d'INS-09 restitue aussi les octets reçus et émis du pair (read_interface_data, defguard 0.12.6) ; EXP-PLAN ne les consigne pas. Ils sont portés par la colonne counters_raw de la trace (même lecture que la valeur du handshake : MH-04), sans grandeur propre.
- **G-07** : Q-10 et Q-13 d'EXP-PLAN (valeur de référence d'Orion avant la pose) et la ligne « Côté Orion » du tableau des écarts sont périmées depuis B61 (D-56, voir G-05 d'EXP-01 et G-07 d'EXP-02). Ce lot ne s'y appuie pas : il lit la série INS-02 ou INS-09 après la réinitialisation, jamais une référence d'avant la pose.
- **G-08** : EXP-PLAN place Q-14 sur WireGuard-NT seulement et n'a pas d'homologue Linux pour l'effet de la réinscription d'Orion : Q-02 (empreinte du PSK lue dans le noyau, INS-03) tient ce rôle sur l'interface d'Orion Linux. Appariement déclaré dans platform_symmetry.
- **G-09** : L'atomicité de la réinscription d'Orion Linux en cas d'échec de la seconde écriture (IFC-11.c6, contrat §12.3 : garde de rollback côté Orion) n'est portée par aucun lot de B47 : non couvert par B47 : EXP-03 n'injecte pas l'échec de la seconde écriture, EXP-05 est borné à la gateway. Reste ouvert, à reprendre par la reprise d'EXP-PLAN ou par un lot ultérieur.

### 2.7 Modes de changement de PSK

| Mode | Genre | Plateformes | Acteur | Code | Lectures tierces | Énoncé | Statut |
|---|---|---|---|---|---|---|---|
| MD-01 | in_place | PLT-LINUX | gateway | CP-01, CP-02, CP-05, CP-06, CP-25 | TPR-01, TPR-02 | la gateway écrit le PSK du seul pair par configure_peer (SetDevice sans ReplacePeers) ; le commentaire du code (CP-04) et le contrat (§12.3 : « changer la configuration d'un pair ne réinitialise pas sa session ») disent que la session de transport en cours survit et que le nouveau PSK ne sert qu'au prochain handshake | à vérifier : effet de SetDevice sur la session, module noyau non lu (TP-04) |
| MD-02 | remove_readd | PLT-LINUX | orion | CP-11, CP-12, CP-15, CP-22 | TPR-03, TPR-01 | rekey_peer retire le pair (delete_peer) puis le réinscrit avec le nouveau PSK : le pair est neuf, sa session est abandonnée, le keep-alive provoque un handshake ; le contrat (§12.3) parle de destruction des clés de transport en cours et d'une micro-coupure inférieure à une seconde | à vérifier : suppression des clés de session par le retrait du pair, module noyau non lu (TP-04) ; deux écritures, donc une fenêtre pendant laquelle le pair est absent |
| MD-03 | replace_peers | PLT-WGNT | orion | CP-11, CP-13, CP-14, CP-15 | TPR-06, TPR-07, TPR-08 | sous WireGuard-NT, configure_peer et remove_peer de defguard sont vides : rekey_peer passe par replace_peer_on_adapter, un seul set_config qui remplace toujours les pairs (REPLACE_PEERS) ; la session du pair remplacé est abandonnée selon le commentaire d'Orion | à vérifier : effet de REPLACE_PEERS sur la session, pilote WireGuardNT non lu (TP-05) ; le crate wireguard-nt 0.5.0 n'offre aucune écriture sans REPLACE_PEERS : il n'y a pas de mode sur place sous Windows par ce crate |
| MD-04 | replace_peers | PLT-LINUX, PLT-WGNT | orion | CP-21, CP-24 | TPR-04, TPR-05 | up (pose d'une première négociation, d'une reprise, ou d'une négociation static_psk) recrée le pair, par l'un des cas de CP-21 (remove_peer puis configure_peer, ou ReplacePeers puis set_peer sous Linux ; set_config sous Windows) : le pair est neuf même quand la valeur du PSK ne change pas ; en static_psk chaque connexion passe d'abord par la clé de retenue (hold_traffic, CP-21), le PSK écrit change donc à chacune des deux poses | à vérifier : prémisse « un pair recréé n'a aucun handshake » du noyau et du pilote, éprouvée sur le chemin de up par CE-04 d'EXP-01 et d'EXP-02, reprise ici sur le chemin du renouvellement par CE-04 |
| MD-05 | remove_readd | PLT-LINUX | gateway | CP-07, CP-25 | TPR-01, TPR-03 | la publication d'une configuration sans le pair le retire du plan de données (sync_peers : remove_peer), la suivante le réadmet (configure_peer) : le pair est neuf côté gateway ; le PSK de l'ancienne admission ne doit pas rester posé (D-17, D-57 corrigée : course entre une préparation en cours et la publication, non exercée par ce lot) | à vérifier : suppression de la session par le retrait, module noyau non lu (TP-04) ; D-57 est fusionne : le protocole joue le retrait puis la réadmission en séquence, jamais la course |

Asymétrie à retenir : sous WireGuard-NT, la configuration d'un pair par defguard est vide et wireguard-nt 0.5.0 remplace toujours les pairs (TPR-06, TPR-08) : le mode sur place MD-01 n'existe que pour la gateway Linux, et les contre-épreuves sur place sont sans objet sous Windows.

### 2.8 Ce que l'observation permet de dire des clés de transport

Les clés de transport ne sont pas lues : elles restent dans le noyau et dans le pilote. Chaque inférence dit ce que l'observation permet et ce qu'elle interdit.

| Inférence | Observation | Permet | Interdit |
|---|---|---|---|
| IN-01 | valeur publiée inchangée, octets du pair continus et trafic continu après une écriture sur place | compatible avec une session de transport qui a survécu à l'écriture du PSK | établir que les clés de transport sont les mêmes (aucune clé n'est lue) ni que le nouveau PSK n'a pas été utilisé : un handshake à l'ancien PSK en vol ou un handshake non vu par l'instrument reste possible |
| IN-02 | valeur publiée absente ou remise à zéro et octets du pair remis à zéro après la réinscription d'Orion | compatible avec un pair recréé, donc sans session héritée ; seul état que le noyau expose du pair (EXP-01 §3, lecture par GET_DEVICE) | établir que les clés de transport ont été détruites (la structure du pair est recréée, aucune clé n'est lue) ; attribuer la réinitialisation au changement de PSK plutôt qu'au retrait et à la réinscription eux-mêmes (CE-02 le sépare) |
| IN-03 | trafic applicatif interrompu moins d'une seconde puis repris après la réinscription | compatible avec un handshake de remplacement réussi après la réinitialisation | dire avec quel PSK ce handshake a été fait (HYP-09, IFC-04.c14 : la capture ne voit pas le contenu chiffré ; MH-07) ni que les anciennes clés de transport n'ont plus servi après LQ-03-01 |
| IN-04 | valeur publiée supérieure à la précédente après la réinitialisation, message 1 capturé après LQ-03-01 | un handshake postérieur à la réinscription a été publié | attribuer ce handshake au PSK candidat : un handshake de routine ou en vol ressemble à celui d'épreuve (MH-07) ; seule la contre-épreuve CE-04 (aucun handshake possible) met à l'épreuve la prémisse du pilote ou du noyau |

### 2.9 Série annexe de continuité applicative

| Série | Instrument | Contenu | Jointure | Dérivé | Interdit |
|---|---|---|---|---|---|
| SS-01 | INS-07 | ping horodaté à 10 ms depuis la gateway vers l'adresse du client (TESTING.md, renouvellement du PSK à chaud, étape 2) et une seule connexion iperf3 (étape 3) ; un fichier par essai, archivé hors dépôt avec son SHA-256 | LQ-03-01 par MH-01 | plus long trou de réponses du ping autour de LQ-03-01 ou LQ-03-02, calculé à l'analyse ; état de la connexion iperf3 (rompue ou non) | tirer de la durée du trou la durée de la coupure de la session de transport : le ping dépend aussi du chemin, de la file et du keep-alive ; INS-07 ajoute du trafic et donc des rekeys (EXP-PLAN, MH-07) |


## 3. Chemin dans le code

Chaque point est relu au fichier et à la ligne de la base de code ; le validateur vérifie que le symbole figure à la ligne (à trois lignes près).

| Point | Côté | Fichier | Ligne | Symbole | Rôle |
|---|---|---|---|---|---|
| CP-01 | gateway | crates/heliosd/src/orchestrator/data_plane.rs | 301 | pub(super) async fn install_peer_psk | écriture du PSK d'un pair sur place : met à jour la configuration en mémoire, puis écrit ce seul pair ; sert la pose du candidat, la restauration du slot précédent et l'effacement (psk absent) ; un pair ml_kem sans PSK en mémoire est écrit au backend sous une clé de retenue aléatoire (peer_config, withholding_key), pas sans PSK |
| CP-02 | gateway | crates/heliosd/src/orchestrator/data_plane.rs | 412 | wg.configure_peer(&peer) | l'appel backend unique : configure_peer (jamais sync_peers depuis 320e328e, jamais ReplacePeers) ; un refus remet le PSK précédent en mémoire, sauf pour une restauration |
| CP-03 | gateway | crates/heliosd/src/orchestrator/data_plane.rs | 430 | peer PSK slot {action} | journal info de l'acquittement (Q-03), émis après le retour de configure_peer |
| CP-04 | gateway | crates/heliosd/src/orchestrator/observation.rs | 40 | On the absence of disruption | le commentaire que EXP-PLAN dit à mesurer : « Changing a live peer's PSK does not break the current session: the session keys are already derived, the new PSK will only be used on the next handshake (≤ 2 min) ». C'est la documentation d'install_peer_psk, placée dans observation.rs au-dessus de observe_peer_handshake avec deux autres blocs : écart de forme, hors périmètre, signalé au coordinateur |
| CP-05 | gateway | crates/helios-wireguard/src/kernel.rs | 274 | async fn configure_peer | KernelBackend::configure_peer : valide la clé avant le verrou, puis defguard configure_peer, donc set_peer (SetDevice sans ReplacePeers) |
| CP-06 | gateway | crates/helios-wireguard/src/kernel.rs | 144 | peer.preshared_key = Some(psk) | l'attribut PSK est toujours écrit ; une clé nulle (NO_PRESHARED_KEY, l. 30 et 142) efface le PSK ; sans cela le noyau gardait l'ancien PSK (commentaire l. 124 à 129, effet du noyau non lu) |
| CP-07 | gateway | crates/helios-wireguard/src/kernel.rs | 249 | async fn sync_peers | publication de configuration : remove_peer des pairs hors de l'ensemble (l. 261) puis configure_peer de chaque pair : retrait puis réadmission côté gateway (MD-05) |
| CP-08 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 177 | The gateway never re-registers a peer for a new PSK | affirmation du code : les compteurs du pair courent d'un PSK à l'autre côté gateway ; octets reçus et émis lus au commit (D-15) |
| CP-09 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 402 | pub(super) fn charge_transfer | un compteur inférieur à la base vaut « pair recréé » : la gateway repart de la valeur courante ; hypothèse du code sur le noyau (non lue) |
| CP-10 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1333 | let handshake_at_pose | lecture de référence après l'écriture sur place ; le commentaire précédent dit que tout handshake rapporté dès lors a été fait avec le candidat (prémisse sur le noyau) |
| CP-11 | orion | crates/orion-core/src/backend/wireguard.rs | 2053 | async fn rekey_peer | réinscription du pair avec le PSK renouvelé : jamais de démontage de l'adaptateur ; le commentaire dit que mettre le PSK à jour sur place garderait la session |
| CP-12 | orion | crates/orion-core/src/backend/wireguard.rs | 1688 | api.remove_peer(&peer.public_key) | sous Linux : remove_peer (netlink delete_peer) puis configure_peer : deux écritures, le pair est absent entre elles ; aide commune replace_peer, empruntée par rekey_peer et par up quand l'interface est déjà portée |
| CP-13 | orion | crates/orion-core/src/backend/wireguard.rs | 1684 | replace_peer_on_adapter(&self.ifname, peer) | sous Windows : un seul set_config (replace_peer_on_adapter), car configure_peer et remove_peer de defguard sont vides |
| CP-14 | orion | crates/orion-core/src/backend/wireguard.rs | 699 | fn replace_peer_on_adapter | set_config sans clé privée ni port : le pilote garde les siens ; REPLACE_PEERS toujours posé par le crate (adapter.rs l. 231) |
| CP-15 | orion | crates/orion-core/src/backend/wireguard.rs | 2090 | *self.pose_reference() = Some(HandshakeReading::Never) | rekey_peer enregistre « aucun handshake » (un pair neuf n'en a aucun) : référence prise une fois par l'appelant ; toute valeur non nulle lue ensuite vaut preuve, d'où la prémisse du noyau et du pilote (CE-04) |
| CP-16 | orion | crates/orion-core/src/backend/slot_renewal.rs | 332 | pub(super) async fn rekey_and_await_proof | renouvellement : rekey_peer, prise de la référence, instant de pose, attente du handshake ; le commentaire dit que réinscrire le pair abandonne sa session, de sorte qu'aucun handshake de l'ancien PSK ne tient lieu de preuve |
| CP-17 | orion | crates/orion-core/src/backend/slot_renewal.rs | 173 | impl Drop for RestorePrevious | garde de rollback d'Orion : survit à l'annulation de la tâche ; réinscrit l'ancien PSK par rekey_peer si le renouvellement n'a pas abouti avant la preuve ; un ancien PSK arrivé à échéance n'est pas remis en place (D-110, contrat §12.2) |
| CP-18 | orion | crates/orion-core/src/backend/slot_renewal.rs | 239 | backend.rekey_peer(&previous, &sink) | restauration de l'ancien PSK : une seconde réinscription du pair, donc une seconde réinitialisation de session |
| CP-19 | orion | crates/orion-core/src/backend/slot_renewal.rs | 310 | restore.disarm() | la garde est désarmée dès la preuve observée, avant la confirmation : aucune restauration d'Orion après la preuve (contrat §12.3, « Confirmation en échec après la preuve ») |
| CP-20 | orion | crates/orion-core/src/backend/negotiation.rs | 878 | pub(super) async fn wait_for_new_handshake | attente, toutes les 250 ms et jusqu'au délai de confirmation, d'une lecture Some : preuve si la référence est Never (toute valeur non nulle) ou At(précédente) et la valeur strictement supérieure ; une référence Unknown échoue aussitôt |
| CP-21 | orion | crates/orion-core/src/backend/wireguard.rs | 1843 | api.configure_interface(&config) | up configure l'interface et remplace ses pairs (ReplacePeers sous Linux, set_config sous Windows) ; seulement quand l'interface est à configurer, en général la pose de hold_traffic qui précède la négociation. Cas de up : interface déjà portée telle que le profil la veut : replace_peer seul ; sinon, sous Linux, replace_peer_only si le noyau montre que seul le pair change ; sinon configure_interface, sous routes de garde (ECA-59, D-190). Le pair est recréé dans tous les cas, en static_psk aussi (le PSK écrit passe de la clé de retenue à celui du profil, MD-04) |
| CP-22 | orion | crates/orion-core/src/backend/mod.rs | 192 | async fn rekey_peer | contrat du trait VpnBackend : « changing a peer's configuration does not reset its session ... Removing then re-adding the peer does. Costs one handshake of interruption » |
| CP-23 | gateway | crates/helios-wireguard/src/kernel.rs | 297 | last_handshake: p.last_handshake.filter | lecture de la gateway : filtre contre l'époque Unix ; le pair absent de l'interface est absent de la liste |
| CP-24 | orion | crates/orion-core/src/backend/wireguard.rs | 1877 | *self.pose_reference() = Some(HandshakeReading::Never) | up enregistre « aucun handshake » une fois le pair recréé, sans lecture (D-56) ; même prémisse que CP-15 sur le chemin de up, quel que soit le cas de CP-21 |
| CP-25 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1436 | pub(super) async fn clear_slot | effacement d'un slot (release, récupération, échéance) : écriture sur place par la même demande d'installation (write_then_record) ; aucun retrait du pair ; le PSK est absent de la mémoire, mais un pair ml_kem reste écrit au noyau sous une clé de retenue aléatoire (CP-01) |

### 3.1 Sources tierces lues localement

| Lecture | Source | Fichier | Ligne | Symbole | Version | SHA-256 | Lu |
|---|---|---|---|---|---|---|---|
| TPR-01 | TP-01 | netlink.rs | 408 | pub(crate) fn set_peer | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | SetDevice sur un pair, sans ReplacePeers : l'écriture sur place du PSK de la gateway et le configure_peer de la réinscription ; l'effet sur la session est dans le noyau, non lu |
| TPR-02 | TP-01 | peer.rs | 174 | pub(crate) fn as_nlas_peer | 0.12.6 | e8393298950434a749d30b39b9424e3e8ca0618fcbdf0f469a004c4d62d0debf | le message d'écriture d'un pair : clé publique, keep-alive et point d'extrémité s'ils sont connus, PSK seulement s'il est Some (l. 187), puis le drapeau ReplaceAllowedIps (l. 192) : jamais RemoveMe ni UpdateOnly |
| TPR-03 | TP-01 | netlink.rs | 418 | pub(crate) fn delete_peer | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | SetDevice de retrait d'un pair (remove_peer de wgapi_linux.rs l. 150) : le retrait de rekey_peer et de sync_peers ; l'effet sur la session est dans le noyau, non lu |
| TPR-04 | TP-01 | netlink.rs | 393 | pub(crate) fn set_host | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | SetDevice de l'interface puis set_peer pour chaque pair (indicateur ReplacePeers de host.rs l. 240) : le cas de la pose d'Orion où l'interface est à configurer (CP-21) |
| TPR-05 | TP-01 | host.rs | 240 | WireguardDeviceFlags::ReplacePeers | 0.12.6 | 79c05e6906702d07e79971372aca1f49cd521da5a7736b8b83bb3741636e4067 | le message d'interface de set_host porte toujours ReplacePeers ; les pairs ne sont pas dans ce message, ils sont ajoutés un par un (commentaire l. 243) (hors plan : additional) |
| TPR-06 | TP-01 | wgapi_windows.rs | 808 | fn configure_peer | 0.12.6 | 8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f | configure_peer (l. 808) et remove_peer (l. 813) ne font rien sous Windows : un renouvellement qui s'y fierait ne poserait rien, d'où replace_peer_on_adapter |
| TPR-07 | TP-01 | wgapi_windows.rs | 652 | adapter.set_config(&interface) | 0.12.6 | 8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f | configure_interface pose clé privée, port et pairs d'un seul set_config |
| TPR-08 | TP-03 | adapter.rs | 231 | let mut flags = InterfaceFlags::REPLACE_PEERS | 0.5.0 | b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15 | set_config pose toujours REPLACE_PEERS ; aucune autre voie d'écriture n'est exposée par ce crate (l. 194, drapeau défini) : sous Windows, il n'y a pas d'écriture de PSK sur place par ce crate ; effet de l'indicateur sur la session : pilote non lu |
| TPR-09 | TP-03 | adapter.rs | 585 | let last_handshake = if peer.LastHandshake == 0 | 0.5.0 | b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15 | 0 vaut None ; sinon soustraction saturante de 116444736000000000 puis facteur 100 en nanosecondes depuis l'époque Unix ; les octets reçus et émis sont recopiés du pilote (l. 601 et 602) |
| TPR-10 | TP-01 | peer.rs | 136 | WireguardPeerAttribute::LastHandshake | 0.12.6 | e8393298950434a749d30b39b9424e3e8ca0618fcbdf0f469a004c4d62d0debf | secondes (i64 converti en u64) et nanosecondes ajoutées à l'époque Unix ; octets reçus et émis recopiés tels quels (l. 141 et 142) : les compteurs du pair sont ceux du noyau |
| TPR-11 | TP-02 | peer.rs | 88 | pub struct WireguardTimeSpec | 0.5.1 | 3d44d3c71d6ddaddb272a6e085d72a2c87e210496786aeef874939606b319777 | deux i64 : secondes et nanosecondes (attribut WGPEER_A_LAST_HANDSHAKE_TIME) |
| TPR-12 | TP-03 | wireguard_nt_raw.rs | 1057 | Time of the last handshake, in 100ns intervals since 1601-01-01 UTC | 0.5.0 | 04bfdb2cc28e4e114fc55ca0ba07210c405fd3011a0f9c517ea153321a12dbb9 | unité et origine du champ LastHandshake de WIREGUARD_PEER (documentation de l'en-tête, non vérifiée contre le pilote) |
| TPR-13 | TP-01 | host.rs | 196 | existing_peer.last_handshake = | 0.12.6 | 79c05e6906702d07e79971372aca1f49cd521da5a7736b8b83bb3741636e4067 | si l'entrée d'un pair est coupée en plusieurs messages, le dernier handshake retenu est le maximum et les compteurs s'additionnent (EXP-01 G-04) (hors plan : additional) |

### 3.2 Sources non lues

- **TP-04** : module noyau WireGuard : effet de SetDevice sur la session (sur place, retrait, ReplacePeers), conservation ou remise à zéro des compteurs, domaine temporel et résolution de la valeur publiée — non lu : à vérifier sur la cible.
- **TP-05** : pilote WireGuardNT 1.1 et wireguard.dll : effet de REPLACE_PEERS sur la session, sur les compteurs et sur la valeur publiée ; wireguard.h du crate présent localement et non lu par ce lot — non lu : à vérifier sur la cible.
- **TP-06** : wireguard-tools (wg set, wg show) : drapeaux du message de wg set, format de latest-handshakes déduit de scripts/target_campaign.py — non lu : à vérifier.

## 4. Protocole

Une gateway heliosd sur Linux et un client Orion, d'abord Linux (build de test headless, jamais livré), puis Windows (moteur élevé), sur une cible autorisée (AC-01 à AC-08). La gateway est Linux dans les deux cas. Modes ml_kem (renouvellement forcé par l'action manuelle d'Orion, TESTING.md, V1) et static_psk (négociation statique répétée). Rien ne peut être joué tant qu'APPROVAL.md ne reconnaît aucune cible réelle : le banc netns (BANC-NETNS) peut éprouver un instrument (IR-05), jamais rendre un verdict.

Ordre des phases : instrument, pose, handshake, observation.

### 4.1 Préconditions

- **PC-01** : Décision écrite du responsable reconnaissant la cible (AC-01) ; données d'essai seulement (AC-04, IR-04).
- **PC-02** : Versions relevées et consignées avant le premier essai : noyau, module WireGuard, wireguard-tools, pilote WireGuardNT et empreintes des DLL extraites, version de Windows, defguard 0.12.6, wireguard-nt 0.5.0, netlink-packet-wireguard 0.5.1, révision Helios et Orion, empreinte des binaires (VC-02, MH-08).
- **PC-03** : Critères de réussite et d'échec, population des essais et règles de décision commités avant la première exécution ; la trace cite ce commit (VC-01).
- **PC-04** : Gateway, lecteurs (INS-02, INS-03, INS-09) et capture (INS-06) sur le même hôte quand c'est possible, sinon écart d'horloge mesuré avant et après chaque essai entre la gateway, le client et le point de capture (MH-01).
- **PC-05** : Un lecteur de série (INS-02 sur la gateway et sur Orion Linux, INS-09 sur Orion Windows) écrit avant la première exécution (il n'existe pas dans le dépôt) ; période d'échantillonnage fixée plus fine que la durée de la réinitialisation cherchée (MH-03).
- **PC-06** : Survie de l'accès de gestion et restauration prévues : kill-switch engagé, allow_ssh_from, retrait des règles d'essai (AC-05, AC-06).
- **PC-07** : Configuration du réseau figée pendant chaque essai : aucune publication qui retire ou réadmet le pair, hors l'étape S-07 qui la joue en séquence. D-57, D-125 et D-126 sont corrigées ; un essai pendant lequel une publication non prévue a eu lieu est écarté de la population nominale et consigné.
- **PC-08** : Outil d'écriture d'essai choisi et éprouvé pour les contre-épreuves CE-01 à CE-03 (G-04) ; une trace ne cite que l'outil et sa version, jamais une valeur de PSK.

### 4.2 Population

Par mode et par plateforme : 20 essais nominaux ; par contre-épreuve : 10. Choix de protocole : 20 renouvellements consécutifs par plateforme, comme le critère du contrat §12.3 et l'essai V1 de TESTING.md ; 20 négociations static_psk ; 10 par contre-épreuve. Il n'est pas dérivé d'un calcul de puissance. Une exécution réfute une hypothèse, elle n'établit pas une propriété de course (VC-08, IMP-01).

### 4.3 Étapes

Chaque attendu est écrit avant l'exécution.

| Étape | Phase | Plateformes | Action | Instruments | Grandeurs | Attendu |
|---|---|---|---|---|---|---|
| S-01 | instrument | PLT-LINUX, PLT-WGNT | Éprouver les instruments (IR-05) : provoquer un handshake et une réinitialisation de session connus par l'outil d'essai (PC-08), et vérifier que INS-02 (Linux) ou INS-09 (Windows), INS-03 et INS-06 les voient ; n'en provoquer aucun et vérifier qu'ils en voient zéro ; vérifier que INS-07 voit une coupure provoquée à un instant connu. | INS-02, INS-03, INS-06, INS-09, INS-07 | Q-05, Q-06, Q-07, Q-12 | Chaque instrument voit l'événement provoqué dans une fenêtre inférieure à la période d'échantillonnage ; aucune réinitialisation ni nouveau handshake sans provocation, hors keep-alive connu (MH-07) ; la lecture seule ne modifie ni la valeur ni les octets du pair (MH-02). |
| S-02 | instrument | PLT-LINUX, PLT-WGNT | Relever la ligne de base : versions (PC-02), écart d'horloge entre hôtes, série Q-07 ou Q-12 avec octets pendant au moins deux périodes de keep-alive sans négociation, handshakes de routine identifiés par capture (MH-07), continuité de SS-01 sans négociation. | INS-02, INS-09, INS-06, INS-07 | Q-07, Q-12, Q-05, Q-06 | Une série brute par pair, croissante hors remise à zéro ; octets croissants ; chaque nouvelle valeur correspond à un message 1 capturé ; aucun trou de réponses du ping supérieur au seuil de SS-01. |
| S-03 | pose | PLT-LINUX, PLT-WGNT | Mode ml_kem, tunnel monté, trafic actif (SS-01) : déclencher 20 renouvellements consécutifs par l'action manuelle d'Orion. Côté gateway, relever l'appel d'écriture sur place, son acquittement, la première lecture de l'empreinte du nouveau PSK et la série Q-07 de l'interface de la gateway avec les octets du pair (MD-01). La gateway est Linux pour les deux plateformes d'Orion. | INS-04, INS-03, INS-02 | Q-01, Q-03, Q-02, Q-07 | Attendu du code et du contrat, écrit avant exécution : Q-01 précède Q-03 ; la série de la gateway ne montre ni remise à zéro ni valeur absente à l'écriture sur place, et ses octets continuent (CP-08), jusqu'au handshake qui suit la réinscription d'Orion ; le trafic applicatif n'est pas interrompu par l'écriture de la gateway seule, ce qui n'établit rien sur les clés de transport (IN-01). L'écriture sur place est un SetDevice sans retrait : un recul des octets ou une valeur absente à ce moment contredit le commentaire du code (CP-04). |
| S-04 | pose | PLT-LINUX, PLT-WGNT | Même renouvellement, côté Orion : relever l'instant de la réinscription (LQ-03-01 sous Linux, LQ-03-02 sous Windows), la première lecture montrant le nouveau PSK (Q-02 sur l'interface d'Orion Linux, Q-14 sous Windows) et la série Q-07 ou Q-12 de l'interface d'Orion avec les octets. Sous Linux, relever aussi si le pair est absent de la lecture entre le retrait et la réinscription (deux écritures). | INS-05, INS-03, INS-02, INS-09 | LQ-03-01, LQ-03-02, Q-02, Q-14, Q-07, Q-12 | Attendu du code et du contrat, écrit avant exécution : après la réinscription, la série d'Orion n'a plus la valeur antérieure (absente ou remise à zéro) et ses octets repartent de zéro, parce que le pair est neuf (MD-02, MD-03) ; la fenêtre d'absence du pair, si elle est vue, est propre à Linux (deux écritures) et absente sous Windows (un seul set_config). Une valeur antérieure conservée après LQ-03-01 contredit la prémisse du code (CP-15, CP-16) : consignée telle quelle (IR-01) et qualifiée, voir CE-04. |
| S-05 | handshake | PLT-LINUX, PLT-WGNT | Capturer les messages 1 et 2 pendant toute la fenêtre qui suit la réinscription et relire la série d'Orion jusqu'à la première valeur non nulle. | INS-06, INS-02, INS-09 | Q-05, Q-06, Q-07, Q-12 | Au moins un message 1 suivi d'un message 2 après LQ-03-01 ou LQ-03-02 ; le message 2 vient moins de 5 s après la réinscription (seuil du contrat §12.3, DD-02) ; une valeur non nulle apparaît dans la série d'Orion après ce message 2, avec un délai de publication à consigner sans borne a priori (HC-01 b, EXP-04). |
| S-06 | observation | PLT-LINUX, PLT-WGNT | Relever, pour chacun des 20 renouvellements, le plus long trou de réponses du ping autour de la réinscription et l'état de l'unique connexion iperf3 (SS-01). | INS-07 | Q-07, Q-12 | Plus long trou inférieur à 1 s ; aucune connexion TCP rompue ; 20 renouvellements sur 20 réussis. Le trou n'est pas la durée de la coupure de la session de transport (IN-03). |
| S-07 | observation | PLT-LINUX, PLT-WGNT | Mode static_psk : répéter 20 négociations statiques (le PSK posé est celui déjà configuré, MH-06) et relever la série d'Orion avant la connexion, entre la retenue et up, puis après up (up n'émet pas la ligne de réinscription de LQ-03-01 et LQ-03-02, que seul rekey_peer journalise) ; sous Linux seulement, jouer en séquence un retrait puis une réadmission du pair par deux publications de configuration (MD-05) et lire l'empreinte du PSK du pair réadmis (INS-03). | INS-05, INS-02, INS-09, INS-03, INS-04 | Q-02, Q-14, Q-07, Q-12 | Attendu écrit avant exécution : une connexion static_psk pose d'abord le pair sous une clé de retenue, puis up le recrée avec le PSK du profil (MD-04) : après chacune des deux poses la série d'Orion n'a plus la valeur antérieure. Le PSK écrit change à chaque pose : l'étape n'isole pas l'effet du remplacement de celui du PSK, seule CE-02 les sépare (IN-02). Après la réadmission séquentielle, trois issues se distinguent par la comparaison de l'empreinte lue (INS-03) avec l'état déclaré du pair avant l'essai : (a) empreinte égale à celle du PSK déclaré pour le pair, issue attendue de la réadmission de D-17 ; (b) PSK absent, ou pour un pair de plancher ml_kem l'empreinte inconnue d'une clé de retenue (CP-01) : conforme seulement si le pair est déclaré sans PSK dans la configuration publiée, sinon le PSK déclaré n'a pas été appliqué à la réadmission, régression à consigner ; (c) toute empreinte d'une ancienne admission : résidu du plan de données que D-57 décrit, échec consigné. Ceci ne mesure pas D-57 (course) : la réadmission est jouée en séquence. |

### 4.4 Critères

Réussite :

- **CR-01** : Dans chaque renouvellement nominal, le message 2 du handshake qui suit la réinscription est capturé moins de 5 s après LQ-03-01 ou LQ-03-02 (DD-02, DD-03), au pont d'horloge près (seuil du contrat §12.3, TESTING.md V1).
- **CR-02** : Dans chaque renouvellement nominal, le plus long trou de réponses du ping autour de la réinscription est inférieur à 1 s (SS-01, seuil du contrat §12.3).
- **CR-03** : Pendant les 20 renouvellements consécutifs, la connexion iperf3 unique n'est ni rompue ni relancée (seuil du contrat §12.3).
- **CR-04** : 20 renouvellements consécutifs sur 20 réussissent, par plateforme (seuil du contrat §12.3).
- **CR-05** : Dans chaque renouvellement nominal, la série de la gateway et ses octets ne reculent pas entre Q-01 et la réinscription d'Orion, et la série d'Orion n'a plus sa valeur antérieure après LQ-03-01 ou LQ-03-02 : attendu du code et du contrat, consigné tel quel s'il est contredit (IR-01).

Échec :

- **CR-06** : Un seul renouvellement hors seuil (CR-01 à CR-04) sur le chemin sain rouvre la politique de renouvellement du contrat §12.3 : le repli est la renégociation complète sur le port public, jamais la suppression de la preuve par handshake. Un échec n'est pas corrigé en silence.
- **CR-07** : Une valeur antérieure à la réinscription conservée dans la série d'Orion après LQ-03-01 ou LQ-03-02, ou des octets d'Orion qui ne repartent pas de zéro, contredit la prémisse « un pair recréé n'a aucun handshake » (CP-15) sur le chemin du renouvellement : consigné, qualifié (VC-04), signalé (CE-04). Orion n'est pas défaillant pour autant : la garde de la logique de preuve est celle de D-56.
- **CR-08** : Un recul des octets du pair ou une valeur absente dans la série de la gateway à l'écriture sur place (S-03) contredit le commentaire de la gateway (CP-04) et l'affirmation du code que ses compteurs courent d'un PSK à l'autre (CP-08) : consigné, qualifié.

Qualification : Chaque écart est qualifié conforme au contrat permissif, strict, implémentation, ou aucun (VC-04) ; un résultat favorable ne décharge pas H-ETAT03 sans mesure sur cible (DEC-12) ; les seuils de 5 s, 1 s, zéro rupture et 20 sur 20 sont ceux du contrat §12.3, pas des seuils choisis par ce lot.

### 4.5 Contre-épreuves

Une contre-épreuve ne détecte que ce que son instrument peut voir : la colonne « Ne peut pas détecter » est aussi importante que la colonne « Détecte ».

| Contre-épreuve | Plateformes | Cible | Mutation | Attendu (écrit avant exécution) | Détecte | Ne peut pas détecter |
|---|---|---|---|---|---|---|
| CE-01 | PLT-LINUX ; sans objet : PLT-WGNT (aucune écriture de PSK sur place sous Windows par wireguard-nt 0.5.0 (TPR-08) : set_config remplace toujours les pairs ; une écriture directe par l'API brute du pilote n'est pas lue (TP-05)) | noyau | Écriture sur place d'un autre PSK de test dans le noyau de la gateway par l'outil d'essai (PC-08), le client gardant l'ancien : les deux PSK divergent sans réinscription d'Orion, en static_psk, tunnel monté et trafic actif. | Attendu écrit avant exécution : tant que la session de transport en cours dure, la série, les octets et le trafic ne changent pas à l'écriture ; l'empreinte lue (Q-02) change ; au handshake suivant (rekey après 120 s d'usage ou keep-alive, valeurs du contrat §12.3, non lues dans le noyau) le message 1 de l'initiateur reste sans réponse acceptée ou le message 2 n'est pas authentifié : aucune nouvelle valeur n'est publiée, puis le trafic s'arrête quand la session expire. Si le trafic s'arrête ou si la série recule à l'écriture même, le noyau réinitialise la session sur place et le commentaire de la gateway (CP-04) est faux sur cette cible. | que l'écriture sur place d'un PSK, par le même type de message netlink, réinitialise ou non la session dans le noyau ; que l'instrument voit une divergence de PSK | une régression de install_peer_psk ou de configure_peer : l'outil d'essai ne passe pas par le code de Helios ; que le message de wg set égale celui de configure_peer (drapeaux, G-04) ; la logique de preuve d'Orion, gardée par les tests unitaires de D-56 (a_prior_handshake_on_an_up_interface_does_not_prove_the_pose, an_unknown_reference_fails_the_proof, the_wait_refuses_an_unknown_reference_whatever_the_handshake) |
| CE-02 | PLT-LINUX, PLT-WGNT | instrument | Réinitialisation connue sans changement de PSK : retrait puis réinscription du même pair avec le même PSK de test par l'outil d'essai (Linux : retrait puis ajout ; Windows : set_config avec le même contenu), tunnel monté et trafic actif. | Attendu écrit avant exécution, contre-épreuve de l'instrument (IR-05, VC-05) : l'instrument doit voir la réinitialisation provoquée, même PSK : valeur antérieure absente ou remise à zéro, octets remis à zéro, trou de SS-01, nouveau handshake capturé, empreinte inchangée. Si l'instrument ne voit rien, la mesure de S-04 est irrecevable. Si la signature est la même que celle d'un renouvellement nominal, la réinitialisation vient du retrait et de la réinscription, non du changement de PSK (IN-02). | que l'instrument voit une réinitialisation de session ; que la signature d'une réinitialisation ne dépend pas du changement de PSK | que le renouvellement d'Orion produit la même réinitialisation par le code de Helios : l'outil d'essai ne passe pas par rekey_peer ; que les clés de transport sont détruites (IN-02) |
| CE-03 | PLT-LINUX ; sans objet : PLT-WGNT (aucune écriture sur place sous Windows (TPR-08) ; la réécriture d'un PSK identique est jouée par CE-02 (set_config avec le même contenu)) | noyau | Écriture sur place du même PSK de test dans le noyau de la gateway par l'outil d'essai, puis d'un PSK différent (CE-01), tunnel monté et trafic actif : comparer les deux séries. | Attendu écrit avant exécution : les deux écritures laissent la même signature observable jusqu'au handshake suivant (valeur, octets et trafic inchangés) ; seule l'empreinte lue après l'écriture d'un PSK différent change. Une différence avant le handshake suivant montre que l'appel lui-même, et non le contenu du PSK, agit sur la session. | que l'effet éventuel d'une écriture sur place tient à l'appel et non à la valeur du PSK | ce que la session fait au handshake suivant (CE-01) ; une régression du code de Helios ; la destruction éventuelle de clés de transport (IN-01) |
| CE-04 | PLT-LINUX, PLT-WGNT | noyau | Renouvellement sans handshake possible : perte volontaire des messages WireGuard du pair (règle de pare-feu d'essai sur la gateway, retirée ensuite : AC-06) dès avant le renouvellement et pendant plus que le délai de confirmation, en conservant le trafic de négociation. | Attendu écrit avant exécution, tiré du code et du contrat ; rien n'est observé. Orion réinscrit le pair avec le nouveau PSK, aucune valeur ne revient, aucun message 2 n'est vu ; Orion échoue après le délai de confirmation (« no WireGuard handshake with the renewed PSK within N s »), sans confirmation envoyée ; sa garde réinscrit l'ancien PSK s'il n'est pas échu (un PSK échu n'est pas remis, D-110) (LQ-03-03 puis LQ-03-05 ou LQ-03-04 puis LQ-03-06), seconde réinitialisation de session ; la gateway ne commit pas et restaure son slot ; le tunnel se rétablit sur l'ancien PSK quand la règle d'essai est retirée. Une valeur non nulle apparue dans la série d'Orion pendant la perte, sans message 1 capturé, montre qu'une session antérieure a survécu à la réinscription : la référence Never accepterait alors cette valeur comme preuve (CP-15, CP-20), la prémisse du noyau ou du pilote est fausse sur cette cible et l'essai échoue cette contre-épreuve, fait à qualifier. | la prémisse du noyau (TP-04, non lu) ou du pilote (TP-05, non lu) selon laquelle un pair réinscrit n'a aucun handshake, sur le chemin du renouvellement (rekey_peer), l'effet et la durée de la coupure au rollback (VIE-09), l'ordre rollback puis réinscription de l'ancien PSK | la logique de preuve d'Orion : une régression (référence Unknown acceptée, référence lue avant la pose) ne change aucune sortie observable ici, ses gardes sont les tests unitaires de D-56 (a_re_registration_records_a_never_reference, a_re_registered_peer_proves_only_a_handshake_after_the_rekey) ; la protection de routage annoncée (VIE-09) au-delà de ce que montrent INS-08 et le journal d'Orion : aucune capture de fuite hors du tunnel n'est définie par EXP-PLAN |

Les gardes de la logique de preuve d'Orion sont les tests unitaires de D-56, pas ces contre-épreuves.

### 4.6 Reproduction

Un tiers rejoue avec : la liste des versions de PC-02, le commit des critères (PC-03), les commandes de capture, de lecture et d'écriture d'essai, le nombre d'essais de population, la période d'échantillonnage, la graine éventuelle des délais. Traces, journaux, séries de SS-01 et captures archivés hors dépôt avec leur SHA-256 (VC-07, AC-08). Artefacts requis : versions, commit-des-criteres, commandes, population, periode, sha256-des-traces.

## 5. Trace attendue

Format : une ligne JSON par événement, UTF-8, un fichier par essai. Horloge de référence : chaque ligne porte l'horloge de sa grandeur (champ clock) ; aucun instant n'est converti vers une autre horloge dans la trace brute ; le pont d'horloge MH-01 est consigné à part ; l'horloge de référence de la lecture d'une série est CK-OBS ; une durée se calcule à l'analyse, jamais dans la trace.

| Champ | Type | Note |
|---|---|---|
| run_id | texte | identifiant de l'exécution |
| trial | entier | numéro d'essai dans la population |
| origin | mesuré ou synthétique | « measured » seulement pour une trace issue d'une exécution ; « synthetic » pour tout exemple |
| platform | texte | PLT-LINUX ou PLT-WGNT |
| peer | texte | clé publique abrégée (8 caractères) |
| txid | texte | identifiant de transaction abrégé quand le journal le donne |
| event | texte | identifiant d'événement du référentiel |
| quantity | texte | Q-xx ou LQ-03-xx ; une ligne ne porte qu'une grandeur |
| family | texte | une famille : pose, handshake, publication ou restauration ; celle de la grandeur |
| clock | texte | CK-xx de la grandeur |
| t | texte | instant sur l'horloge déclarée (ISO 8601 UTC avec nanosecondes pour une horloge murale, nanosecondes depuis le début de l'essai pour une horloge monotone) |
| unit | texte | unité de value_raw |
| value_raw | texte | valeur brute telle que lue (secondes et nanosecondes, ou intervalles de 100 ns, sans filtre ; « absent » si le pair manque à la lecture) ; vide pour un événement sans valeur |
| psk_fingerprint | texte | 12 caractères de SHA-256 ; jamais le PSK (IR-04) |
| instrument | texte | INS-xx |
| source_ref | texte | ligne de journal ou numéro de trame |
| side | texte | gateway ou orion : interface lue ou journal émetteur |
| change_mode | texte | MD-xx du mode de changement de PSK en cours, vide hors changement |
| counters_raw | texte | octets reçus puis émis du pair lus avec la valeur (rx;tx), sans filtre ; vide pour un événement sans lecture de série (G-06) |

| Grandeur | Événement | Famille | Horloge |
|---|---|---|---|
| Q-01 | InstallCallIssued | pose | CK-GW-WALL |
| Q-02 | InstallEffectApplied | pose | CK-OBS |
| Q-03 | InstallAcknowledged | pose | CK-GW-WALL |
| Q-05 | HandshakeStarted | handshake | CK-CAP |
| Q-06 | HandshakeCompleted | handshake | CK-CAP |
| Q-07 | HandshakePublished | publication | CK-DRV-LINUX |
| Q-12 | HandshakePublished | publication | CK-DRV-NT |
| Q-14 | OrionProfileInstalled | pose | CK-OBS |
| LQ-03-01 | OrionPeerSessionReset | pose | CK-OR-WALL |
| LQ-03-02 | OrionPeerSessionReset | pose | CK-OR-WALL |
| LQ-03-03 | OrionRollbackTriggered | restauration | CK-OR-WALL |
| LQ-03-04 | OrionRollbackTriggered | restauration | CK-OR-WALL |
| LQ-03-05 | OrionPreviousPskReinscribed | restauration | CK-OR-WALL |
| LQ-03-06 | OrionPreviousPskReinscribed | restauration | CK-OR-WALL |

Durées calculées à l'analyse, jamais écrites dans la trace :

| Durée | Intervalle | De | À | Note |
|---|---|---|---|---|
| DD-01 | LINT-03-01 | Q-03 | LQ-03-01 | fenêtre de désaccord des PSK ; calculée à l'analyse, jamais écrite dans la trace brute ; exige le pont d'horloge |
| DD-02 | LINT-03-02 | LQ-03-01 | Q-06 | délai jusqu'au message 2 après la réinscription sous Linux, à comparer au seuil de 5 s du contrat |
| DD-03 | LINT-03-03 | LQ-03-02 | Q-06 | même délai sous WireGuard-NT, capture au point de la gateway |

### 5.1 Exemple synthétique

**EXEMPLE SYNTHÉTIQUE : valeurs inventées pour illustrer le schéma ; aucune ligne n'est une mesure, aucune exécution n'a eu lieu.**

```json
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallCallIssued", "quantity": "Q-01", "family": "pose", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.000000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:1", "side": "gateway", "change_mode": "MD-01", "counters_raw": ""}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallAcknowledged", "quantity": "Q-03", "family": "pose", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.004000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:2", "side": "gateway", "change_mode": "MD-01", "counters_raw": ""}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-07", "family": "publication", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:00.005000000Z", "unit": "secondes et nanosecondes", "value_raw": "100,000000001", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:3", "side": "gateway", "change_mode": "MD-01", "counters_raw": "5000;4000"}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "OrionPeerSessionReset", "quantity": "LQ-03-01", "family": "pose", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:00.030000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:4", "side": "orion", "change_mode": "MD-02", "counters_raw": ""}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-07", "family": "publication", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:00.040000000Z", "unit": "secondes et nanosecondes", "value_raw": "absent", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:5", "side": "orion", "change_mode": "MD-02", "counters_raw": "0;0"}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeStarted", "quantity": "Q-05", "family": "handshake", "clock": "CK-CAP", "t": "2000-01-01T00:00:00.300000000Z", "unit": "horodatage de capture", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-06", "source_ref": "synthetique:6", "side": "gateway", "change_mode": "MD-02", "counters_raw": ""}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeCompleted", "quantity": "Q-06", "family": "handshake", "clock": "CK-CAP", "t": "2000-01-01T00:00:00.310000000Z", "unit": "horodatage de capture", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-06", "source_ref": "synthetique:7", "side": "gateway", "change_mode": "MD-02", "counters_raw": ""}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-07", "family": "publication", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:00.330000000Z", "unit": "secondes et nanosecondes", "value_raw": "200,000000002", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:8", "side": "orion", "change_mode": "MD-02", "counters_raw": "148;92"}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "AAAAAAAA", "txid": "t0000001", "event": "OrionPeerSessionReset", "quantity": "LQ-03-02", "family": "pose", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:01.030000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:9", "side": "orion", "change_mode": "MD-03", "counters_raw": ""}
{"run_id": "SYNTH-03", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-12", "family": "publication", "clock": "CK-DRV-NT", "t": "2000-01-01T00:00:01.340000000Z", "unit": "intervalles de 100 ns depuis 1601", "value_raw": "125911584000000000", "psk_fingerprint": "000000000000", "instrument": "INS-09", "source_ref": "synthetique:10", "side": "orion", "change_mode": "MD-03", "counters_raw": "148;92"}
{"run_id": "SYNTH-03", "trial": 2, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000002", "event": "OrionRollbackTriggered", "quantity": "LQ-03-03", "family": "restauration", "clock": "CK-OR-WALL", "t": "2000-01-01T00:01:00.000000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:11", "side": "orion", "change_mode": "MD-02", "counters_raw": ""}
```

## 6. Ce qui reste ouvert

Aucune trace. À mesurer : l'effet réel d'une écriture de PSK sur place sur la session dans le noyau (MD-01, IN-01) ; l'effet d'un retrait puis d'une réinscription, et celui de REPLACE_PEERS, sur la session, la valeur publiée et les octets du pair (MD-02 à MD-04, IN-02) ; la prémisse « un pair réinscrit n'a aucun handshake » sur le chemin du renouvellement, qui est celle de D-56 et que CE-04 met à l'épreuve ; la durée de la coupure applicative et le handshake de remplacement par rapport aux seuils du contrat §12.3 ; l'effet et la durée du rollback d'Orion (VIE-09). Reste non mesuré : D-57 (corrigée ; course entre une préparation et une publication, PSK d'une ancienne admission), la protection de routage annoncée pendant un échec (VIE-09, aucune capture de fuite définie), l'atomicité de la réinscription en cas d'échec de la seconde écriture sous Linux (IFC-11.c6 : non couvert par B47, voir G-09) et l'effet d'une écriture de pair sur un autre pair (IFC-11.c1 : un seul pair est écrit, aucun essai à deux pairs n'est prévu ici). Module noyau WireGuard et pilote WireGuardNT non lus. Instruments INS-02, INS-09 et outil d'écriture d'essai à écrire. Aucune cible réelle autorisée.

Le commentaire de la gateway sur l'absence de coupure (CP-04) est placé dans observation.rs au-dessus de observe_peer_handshake, avec deux autres blocs de documentation (mise en service, install_peer_psk) fusionnés : écart de forme hors périmètre, signalé au coordinateur.

## 7. Limites

Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE. Module noyau WireGuard (TP-04), pilote WireGuardNT et wireguard.dll (TP-05) et wireguard-tools (TP-06) non lu : tout énoncé sur leur comportement est « à vérifier ». Les crates defguard_wireguard_rs 0.12.6, wireguard-nt 0.5.0 et netlink-packet-wireguard 0.5.1 sont lus aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo sont hors dépôt, donc hors inputs. Le classement « périmé » d'IND-01 pour l'écart d'outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l'hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l'importeur IND-01 ; TOOLS-PIN n'est pas modifié (DEC-20). Les ancres du code sont celles de 8b55c431 (Helios 6.7.16, Orion 7.7.12) ; le code sous crates/ est identique à 66eac551 : rien n'est repris des cartes d'AUD-08.

Aucune exécution n'a eu lieu : aucune valeur de ce document n'est un résultat, la vérification porte sur la cohérence du protocole avec le plan, le référentiel et le code relu, pas sur le comportement du noyau ou du pilote.
