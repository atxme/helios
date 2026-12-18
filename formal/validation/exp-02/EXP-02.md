---
task: EXP-02
batch: B46
repo_sha: 2e6ebf2e911cb02c13198b58d7a60903491ce747
inputs:
- path: formal/TASK-REGISTRY.yaml
  git_blob_or_sha256: b2d08d252436154ec1b730ecf9cc82b9d8f99dd6
- path: formal/BATCHES.yaml
  git_blob_or_sha256: 4bea483c9da34cf2f48a3fc985f62a6c7bb1f5ed
- path: formal/governance/CORRECTIONS.md
  git_blob_or_sha256: 23b0859f6efc27d8cc06d36d7806b5d4becb338b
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
  git_blob_or_sha256: d082cd071462859b4dffd56a66d8537d19573d9b
- path: crates/heliosd/src/key_negotiation/protocol.rs
  git_blob_or_sha256: a37f4b769a159f58172ac79c3a470fb2ad662adb
- path: crates/heliosd/src/key_negotiation/transaction.rs
  git_blob_or_sha256: 33019aba7c8558fb7f0dc612943a6d4e069e3689
- path: crates/heliosd/src/orchestrator/data_plane.rs
  git_blob_or_sha256: 8636b9f36a4470f854a5e32df18e5c0cae8915e7
- path: crates/orion-core/src/backend/negotiation.rs
  git_blob_or_sha256: d6231b97af273657cdc1e06bb055a7268ae86fa9
- path: crates/orion-core/src/backend/wireguard.rs
  git_blob_or_sha256: e1c894bfda8ffdf627859064989fbe03ff107527
tool:
  name: python3 + PyYAML
  version: 3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)
command: python3 -I formal/validation/exp-01/check_exp_0102.py ; python3 -I formal/properties/prop-schema/check_prop_schema.py
bounds: n/a (protocole de mesure ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau,
  aucune cible)
verdict: ouverte
limits: 'Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE.
  Domaine temporel, résolution et instant de publication de LastHandshake dans le pilote WireGuardNT 1.1 inconnus ; pilote
  et wireguard.dll (TP-05) non lus, module noyau de la gateway (TP-04) non lu. Les crates defguard_wireguard_rs 0.12.6 (wgapi_windows.rs,
  wgapi_linux.rs) et wireguard-nt 0.5.0 (adapter.rs, wireguard_nt_raw.rs) sont lus aux fichiers cités, leurs SHA-256 sont
  dans le .md : les sources Cargo sont hors dépôt, donc hors inputs. Aucune source Windows côté gateway : le dépôt n''a pas
  de gateway Windows. Le suivi (importeur IND-01) signale l''écart d''outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur
  l''hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) tant que TOOLS-PIN §11 n''épingle pas les versions de
  l''hôte ; hors du périmètre de cette tâche. Revue indépendante à venir.'
reviewer: à désigner
artifacts: []
label: protocole
---
# EXP-02 : handshake WireGuard-NT, protocole d'observation de l'ordre pose, handshake, confirmation

Livrable de `EXP-02` (phase 09, batch B46) : **protocole** de mesure de l'ordre *pose, handshake, confirmation* côté Orion
sous Windows, avec WireGuard-NT. Le dépôt n'a **pas de gateway Windows** (`heliosd` est Linux) : la gateway d'un essai est la
même que pour `EXP-01` (`PLT-LINUX`) ; ce lot mesure donc la lecture et la pose d'**Orion** sous WireGuard-NT, et réutilise
côté gateway les grandeurs Linux d'EXP-PLAN. Aucune cible réelle n'existe, aucune mesure n'a été faite : verdict **ouverte**,
étiquette **protocole**. Cadre commun : [EXP-PLAN](../exp-plan/EXP-PLAN.md). Source machine : [exp-02.yaml](exp-02.yaml) ;
contrôle commun aux deux lots : [check_exp_0102.py](../exp-01/check_exp_0102.py) ; résultat : [result-EXP-02.yaml](result-EXP-02.yaml).

Trois lectures à ne pas confondre : ce qui est **lu** (code du dépôt à `2e6ebf2e`, sources Cargo locales aux fichiers cités) ; ce qui est **à mesurer** (tout ce que le noyau ou le pilote font réellement) ; ce qui est **non lu** (module noyau WireGuard, pilote WireGuardNT 1.1 et `wireguard.dll`, `wireguard-tools` : dits « non lu » ou « à vérifier » partout où ils interviendraient).

## 1. Base lue

Contrat visé : `IFC-04` (variantes `IFC-04-permissive`, `IFC-04-strict`, `IFC-04-implementation`, restriction `IFC-04-wgnt`,
clause `IFC-04.c18` « sans source propre ») ; obligations `AUT-03` et `ETAT-03`. Le rôle visé par `c18` et par les fiches
`H-ETAT03-wgnt-*` (client Orion ou gateway) n'est pas dit par le référentiel ; ce lot ne mesure que le client (écart signalé au
coordinateur). Les trois instants restent trois colonnes distinctes (`pose`, `handshake`, `observation`), plus la famille locale
`confirmation` (G-02).

**Ordre attendu dans le code** (lu, non mesuré). Gateway Linux : comme `EXP-01` (`data_plane.rs` l. 364, `transaction.rs`
l. 837, `protocol.rs` l. 594 et 737). Orion Windows : lit sa référence (`negotiation.rs` l. 579 ; `None` tant que le pair n'est pas fixé en mémoire du processus), appelle
`up` (l. 586) qui monte l'adaptateur s'il est absent et pose clé, port et pair par un `set_config`, attend une valeur strictement
supérieure toutes les 250 ms jusqu'à 45 s (l. 656), journalise « handshake WireGuard obtenu en N s », envoie la confirmation
(l. 620), vérifie le commit puis déclare l'état `Up` (l. 364).

## 2. Contrat d'observation

### 2.1 Grandeurs relevées, instrument, résolution, portée

Pour chaque grandeur : ce que la mesure **permet** de conclure sur l'ordre pose, handshake, confirmation, et ce qu'elle **ne permet pas**. Les grandeurs `Q-xx` sont celles d'EXP-PLAN, les `LQ-02-xx` sont locales (2.3).

| Grandeur | Événement | Horloge | Instrument | Résolution | Permet | Ne permet pas |
| --- | --- | --- | --- | --- | --- | --- |
| `Q-12` | HandshakePublished | CK-DRV-NT | INS-09 | 100 ns dans le champ ; résolution effective du pilote non lue (HC-01 a, IFC-04.c15) | série brute des valeurs lues dans WIREGUARD_PEER.LastHandshake, sans filtre (IR-01) | dire quand le handshake a eu lieu : domaine temporel du pilote non lu (CK-DRV-NT) ; dire que le pilote publie à l'achèvement |
| `Q-13` | OrionPoseReferenceTaken | CK-OR-WALL | INS-09 | 100 ns dans le champ ; valeur reconstituée comme la dernière avant le début de up | valeur de référence d'Orion sous Windows ; référence None tant que le pair n'est pas fixé en mémoire du processus (interface absente ou déjà montée) | affirmer que le code a lu cette valeur : le code ne la journalise pas (negotiation.rs l. 579) |
| `Q-14` | OrionProfileInstalled | CK-OBS | INS-09 | période de la boucle de lecture | borne haute de l'effet de la réinscription : première lecture montrant l'empreinte du nouveau PSK ou une session réinitialisée (set_config remplace les pairs) | dater l'effet ; l'empreinte du PSK lue par get_config est toujours renseignée (une clé nulle vaut absence) : seule l'empreinte sort |
| `Q-03` | InstallAcknowledged | CK-GW-WALL | INS-04 | horodatage du journal de heliosd ; gateway Linux | ordre : la pose gateway est acquittée avant la lecture de référence et la réponse à Orion | tirer de cette gateway une conclusion sur WireGuard-NT |
| `Q-05` | HandshakeStarted | CK-CAP | INS-06 | horodatage du point de capture sur la gateway ; non lu | dater l'initiation du handshake d'Orion Windows vue au point de capture de la gateway | dire quel PSK l'a produit ; une capture côté gateway ne dit rien de ce que le pilote Windows a émis avant la perte éventuelle de paquets |
| `Q-06` | HandshakeCompleted | CK-CAP | INS-06 | horodatage du point de capture sur la gateway | dater la réponse (type 2) émise par la gateway | dater l'achèvement côté pilote Windows |
| `Q-07` | HandshakePublished | CK-DRV-LINUX | INS-02 | la nanoseconde dans le message ; gateway Linux | série brute de la valeur que la gateway publie pour ce pair : même définition qu'EXP-01 | tout ce qui relève du noyau Linux seul (traité par EXP-01) |
| `Q-09` | HandshakeReadByGateway | CK-GW-MONO | INS-04 | durée depuis la pose et nombre de lectures ; niveau debug | ordre : la gateway lit après l'arrivée de la confirmation d'Orion Windows | connaître la valeur lue |
| `LQ-02-01` | OrionInstallCallIssued | CK-OR-WALL | INS-05 | horodatage du journal d'Orion Windows (format à relever) | borne de l'appel de pose d'Orion par le journal de négociation | dater l'effet du set_config : le pilote n'est pas lu |
| `LQ-02-02` | OrionInstallReturned | CK-OR-WALL | INS-05 | horodatage du journal d'Orion ; borne haute seulement | borne haute du retour de up | dater le retour de up |
| `LQ-02-03` | HandshakePublished | CK-DRV-NT | INS-09 | 100 ns ; entier u64 en nanosecondes, aucune information plus fine que le champ | comparer la valeur à la référence comme le fait Orion (strictement supérieure) ; vérifier la conversion de CV-01 sur chaque lecture | poser un instant de handshake : la valeur est celle du pilote, convertie ; le domaine réel (réel ou depuis le démarrage) n'est pas lu |
| `LQ-02-04` | HandshakeReadByOrion | CK-OR-MONO | INS-05 | la seconde dans le journal ; relecture toutes les 250 ms | borne de l'instant où Orion juge la preuve acquise | dater la preuve à mieux que la seconde |
| `LQ-02-05` | ConfirmationSent | CK-OR-WALL | INS-05 | horodatage du journal d'Orion ; borne basse seulement | ordre : la confirmation part après la preuve d'Orion | dater l'envoi |
| `LQ-02-06` | OrionDeclaredUp | CK-OR-WALL | INS-05 | horodatage du journal d'Orion | ordre : Orion déclare la fin après le retour de confirm() | dire que la gateway a validé avant ce message sans lire LQ-02-07 |
| `LQ-02-07` | SlotCommittedLogically | CK-GW-WALL | INS-04 | horodatage du journal de heliosd | ordre : le commit gateway suit Q-09 et précède la déclaration d'Orion | dire que la signature est partie |

### 2.2 Ordres que la trace peut ou ne peut pas établir

Les instants de pose, de handshake et d'observation restent distincts (`ETAT-03`) : un ordre qui les croise est un encadrement (`bracket`), jamais une égalité, et nomme l'intervalle déclaré quand il en faut un (`IR-03`).

| Ordre | Genre | Chaîne | Conclut | Ne conclut pas | Intervalle |
| --- | --- | --- | --- | --- | --- |
| `OR-01` | bracket | Q-13 → LQ-02-01 → LQ-02-02 → LQ-02-03 | côté Orion Windows : référence, appel de pose, retour de up, première valeur nouvelle lue ; encadrements successifs | que la valeur nouvelle vient d'un handshake avec le candidat ; ni le domaine temporel du pilote | LINT-02-01 |
| `OR-02` | bracket | Q-03 → Q-05 → Q-06 | l'acquittement de la pose gateway précède l'initiation d'Orion vue à la capture de la gateway, ou ne la précède pas (à lire) | qu'un message 1 postérieur à Q-03 est celui du handshake de preuve plutôt qu'un keep-alive (MH-07) | - |
| `OR-03` | bracket | LQ-02-04 → LQ-02-05 → Q-09 → LQ-02-07 → LQ-02-06 | la confirmation part après la preuve d'Orion, est lue par la gateway, validée, puis Orion déclare la fin | que la gateway a vu le handshake avant la confirmation ; la lecture gateway est un test de progression | LINT-02-02 |
| `OR-04` | bracket | Q-13 → Q-14 → LQ-02-03 | la réinscription du pair se voit par Q-14 avant la première valeur nouvelle, ou ne se voit pas : à lire sur la série | l'instant d'effet du set_config ; si la session est réinitialisée, ce que le pilote publie pour la valeur | - |
| `OR-05` | bracket | LQ-02-05 → Q-09 → LQ-02-07 | la gateway valide après l'envoi de la confirmation, au pont d'horloge Windows et Linux près | l'ordre sans mesure de l'écart d'horloge entre les deux hôtes (MH-01) | LINT-02-03 |
| `OR-06` | bracket | Q-03 → Q-05 → LQ-02-04 → LQ-02-05 → LQ-02-06 | chaîne attendue sous Windows : pose acquittée à la gateway, handshake vu à la capture, preuve lue par Orion, confirmation envoyée, fin déclarée | que le handshake de la chaîne a été fait avec le candidat ; l'ordre entre le poste Windows et la gateway sans le pont d'horloge MH-01 ; le domaine temporel du pilote | LINT-02-02 |

### 2.3 Ce qu'EXP-PLAN ne définit pas et que ce lot définit localement

Manques d'EXP-PLAN, à signaler au coordinateur (le plan n'est pas modifié) :

- `G-01` : EXP-PLAN ne définit, sous WireGuard-NT, que la série brute Q-12, la référence Q-13 et l'instant de réinscription Q-14. Il manque : la valeur convertie en époque Unix telle que l'expose wireguard-nt 0.5.0 (LQ-02-03, conversion CV-01), la lecture de la preuve par Orion sous Windows (LQ-02-04, Q-11 est sur PLT-LINUX seulement) et les instants de confirmation. Définis ici localement.
- `G-02` : EXP-PLAN ne connaît pas la famille d'instants « confirmation » (même manque qu'EXP-01, G-01) : genres locaux orion_confirm_sent, gw_commit, orion_declared, définis à l'identique dans les deux lots, avec les grandeurs locales LQ-02-05, LQ-02-06 et LQ-02-07.
- `G-03` : Aucun instrument de capture ni de saut d'horloge n'existe pour Windows dans EXP-PLAN (INS-06 est PLT-LINUX). Les messages 1 et 2 du handshake d'Orion Windows se capturent au point de la gateway Linux ; un point de capture côté Windows reste à choisir.
- `G-04` : Aucun intervalle d'EXP-PLAN ne relie pose, handshake et confirmation sous Windows : trois intervalles locaux LINT-02-01 à LINT-02-03.
- `G-05` : Le crate wireguard-nt 0.5.0 (adapter.rs, wireguard_nt_raw.rs) est lu ; le pilote WireGuardNT 1.1 et wireguard.dll (TP-05) ne le sont pas. Le commentaire du crate parle de 1-1-1600 pour le décalage 116444736000000000, qui vaut les 100 ns entre 1601 et 1970 : le validateur recalcule la constante.
- `G-06` : MH-01 d'EXP-PLAN ne couvre que l'écart d'horloge entre hôtes ; aucune hypothèse de mesure d'EXP-PLAN ne relie l'horloge monotone d'Orion (CK-OR-MONO) à son horloge murale (CK-OR-WALL) sur un même hôte. Pont local LMH-02-01 défini ici ; à signaler au coordinateur.

Délégation, qui n'est pas un manque : `DL-01` (`exp-plan.yaml` l. 279) : EXP-PLAN délègue explicitement à EXP-01 et EXP-02 la définition des événements d'Orion OrionInstallCallIssued (mode none, « à définir par EXP-01 et EXP-02 », journal d'Orion à relire). Définis ici par `LQ-02-01` et `LQ-02-02`, encadrés par le journal d'Orion.

Pont d'horloge local : `LMH-02-01` : dans un même processus Orion, une paire de lectures rapprochées (Instant::now puis SystemTime::now) relevée au début de l'essai et à sa fin, journalisée ; l'écart entre les deux lectures de la paire borne l'erreur de rapprochement, et la dérive entre les deux paires est consignée. Il ne vaut que sur un seul hôte ; MH-01 ne couvre que les écarts entre hôtes.

Genres d'instant locaux : `orion_confirm_sent` (famille `confirmation`, événement ConfirmationSent), `gw_commit` (famille `confirmation`, événement SlotCommittedLogically), `orion_declared` (famille `confirmation`, événement OrionDeclaredUp).

Grandeurs locales :

| Grandeur | Nom | Genre | Horloge | Instrument | Plateforme | Observabilité | Note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `LQ-02-01` | instant de l'appel de pose côté Orion sous Windows (up puis set_config) | pose_call | CK-OR-WALL | INS-05 | PLT-WGNT | bracket | borne basse : journal de négociation (negotiation.rs l. 287) ; aucune trace propre de l'appel de set_config |
| `LQ-02-02` | instant du retour de up côté Orion sous Windows | pose_ack | CK-OR-WALL | INS-05 | PLT-WGNT | bracket | borne haute : journal « handshake WireGuard obtenu » ; aucun message ne marque le retour |
| `LQ-02-03` | valeur du dernier handshake convertie en nanosecondes depuis l'époque Unix par wireguard-nt | publication | CK-DRV-NT | INS-09 | PLT-WGNT | direct | ns = (brut - 116444736000000000) * 100 avec soustraction saturante ; brut = 0 vaut « aucun handshake » ; la valeur brute Q-12 reste la grandeur de référence de la trace (IR-01), cette valeur n'en est que la lecture d'Orion |
| `LQ-02-04` | lecture du test de preuve par Orion sous Windows | proof_read | CK-OR-MONO | INS-05 | PLT-WGNT | bracket | relecture toutes les 250 ms (negotiation.rs l. 16) ; journal « handshake WireGuard obtenu en N s », granularité de 1 s ; même code que Q-11 sur Linux |
| `LQ-02-05` | instant de l'envoi de la confirmation par Orion sous Windows | orion_confirm_sent | CK-OR-WALL | INS-05 | PLT-WGNT | bracket | borne basse : journal avant l'envoi (negotiation.rs l. 606 à 620) ; borne haute par Q-09 sur la gateway |
| `LQ-02-06` | instant où Orion sous Windows déclare la négociation terminée | orion_declared | CK-OR-WALL | INS-05 | PLT-WGNT | direct | journal « négociation confirmée … tunnel établi » puis état Up (negotiation.rs l. 355 à 364) |
| `LQ-02-07` | instant de la validation du commit par la gateway Linux | gw_commit | CK-GW-WALL | INS-04 | PLT-LINUX | direct | journal info « key negotiation committed » (protocol.rs l. 737) ; commun avec LQ-01-05 |

Intervalles locaux :

| Intervalle | Nom | De | À | Pont | Note |
| --- | --- | --- | --- | --- | --- |
| `LINT-02-01` | délai entre la fin de la pose d'Orion et la première valeur nouvelle lue sous WireGuard-NT | LQ-02-02 | LQ-02-03 | MH-01 | pose puis publication, même hôte Windows pour l'horloge murale d'Orion et le lecteur INS-09 ; CK-DRV-NT est le domaine de la valeur, non lu |
| `LINT-02-02` | délai entre la lecture de la preuve par Orion et l'envoi de la confirmation | LQ-02-04 | LQ-02-05 | LMH-02-01 | observation puis confirmation ; durée monotone contre instant mural, même processus |
| `LINT-02-03` | délai entre l'envoi de la confirmation par Orion Windows et le commit de la gateway Linux | LQ-02-05 | LQ-02-07 | MH-01 | deux hôtes : écart d'horloge entre le poste Windows et la gateway mesuré avant et après chaque essai |

Conversions d'unité :

| Conversion | De | Vers | Facteur (ns par unité) | Décalage (100 ns) | Zéro | Note |
| --- | --- | --- | --- | --- | --- | --- |
| `CV-01` | intervalles de 100 ns depuis 1601-01-01 UTC (champ LastHandshake de WIREGUARD_PEER) | nanosecondes depuis 1970-01-01 UTC | 100 | 116444736000000000 | aucun handshake (valeur 0, adapter.rs l. 585) | adapter.rs l. 585 à 593 : soustraction saturante du décalage puis facteur 100 ; une valeur non nulle inférieure au décalage donne l'époque Unix, que le filtre d'Orion traite comme jamais (wireguard.rs l. 1247 à 1261) ; le produit tient dans u64 jusqu'à l'an 2554 environ (calcul, non lu) |

## 3. Chemin dans le code

Lu au SHA de baseline `2e6ebf2e911cb02c13198b58d7a60903491ce747` ; chaque ligne est revérifiée par le validateur (fichier, ligne, symbole à ±3 lignes).

| Point | Côté | Fichier et ligne | Symbole | Rôle |
| --- | --- | --- | --- | --- |
| `CP-01` | gateway | `crates/heliosd/src/orchestrator/data_plane.rs` l. 364 | `wg.configure_peer(peer)` | pose gateway par configure_peer (même chemin qu'EXP-01) ; la gateway est Linux |
| `CP-02` | gateway | `crates/heliosd/src/key_negotiation/transaction.rs` l. 837 | `let handshake_at_pose` | lecture de référence gateway juste après la pose |
| `CP-03` | gateway | `crates/heliosd/src/key_negotiation/protocol.rs` l. 594 | `let proven = match` | test de progression de la gateway, relecture jusqu'à 45 s |
| `CP-04` | gateway | `crates/heliosd/src/key_negotiation/protocol.rs` l. 737 | `key negotiation committed` | journal du commit (LQ-02-07) |
| `CP-05` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 579 | `let reference =` | référence d'Orion (Q-13) avant up ; None tant que le pair n'est pas fixé en mémoire du processus (wireguard.rs l. 1248 à 1250) |
| `CP-06` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 586 | `.up(negotiated_profile` | pose d'Orion : up, pas rekey_peer |
| `CP-07` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 656 | `pub(super) async fn wait_for_new_handshake` | attente d'une valeur strictement supérieure, toutes les 250 ms, jusqu'à 45 s |
| `CP-08` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 620 | `negotiated.confirm()` | envoi de la confirmation |
| `CP-09` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 364 | `TunnelState::Up` | déclaration d'Orion après vérification du commit |
| `CP-10` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 1046 | `api.configure_interface(&config)` | sous Windows, configure_interface de defguard : set_config avec remplacement des pairs |
| `CP-11` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 314 | `fn replace_peer_on_adapter` | chemin du renouvellement (rekey_peer) : set_config direct, car configure_peer et remove_peer de defguard sont vides sous Windows ; hors du chemin de négociation, relevé pour EXP-03 |
| `CP-12` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 1247 | `async fn last_handshake` | lecture d'Orion : read_interface_data, pair absent ou époque Unix valent « jamais » |

**Ce que l'API du backend expose de l'état du pair (lu).** `read_interface_data` de `defguard_wireguard_rs` 0.12.6
(`wgapi_windows.rs` l. 821) appelle `adapter.get_config()` de `wireguard-nt` 0.5.0 (`adapter.rs` l. 514) : une lecture complète de
la configuration du pilote. Pour chaque pair, le champ `LastHandshake` de `WIREGUARD_PEER` est en **intervalles de 100 ns depuis
1601-01-01 UTC** (`wireguard_nt_raw.rs` l. 1057) ; `adapter.rs` l. 585 à 593 le convertit : 0 vaut « aucun handshake » (`None`) ;
sinon soustraction **saturante** de 116444736000000000 (les 100 ns entre 1601 et 1970, constante recalculée par le validateur ; le
commentaire du crate dit « 1-1-1600 », la valeur est celle de 1601) puis facteur 100 en nanosecondes depuis l'époque Unix.
`defguard` recopie la valeur telle quelle (`wgapi_windows.rs` l. 246) et renseigne toujours le PSK (`Some`, une clé nulle valant
absence). La résolution du champ est donc de 100 ns, mais la résolution **effective** du pilote et le domaine temporel (réel ou
depuis le démarrage) ne sont pas lus (TP-05). Deux pièges de lecture, lus : `get_config` panique sur une famille d'adresse
inconnue (`adapter.rs` l. 582), donc un lecteur doit s'en protéger, et la lecture de preuve d'Orion (`last_handshake` puis `read_interface_data`) emprunte le même `get_config` ; une valeur non nulle inférieure au décalage de 1970 donne
l'époque Unix, que le filtre d'Orion traite comme « jamais ». La **pose** : `configure_peer` et `remove_peer` de `defguard` sont
**vides** sous Windows (`wgapi_windows.rs` l. 808 et 813) ; la première pose et la reprise passent par `up`, donc par
`configure_interface` et un seul `set_config` (l. 652) qui remplace les pairs (`adapter.rs` l. 231) ; le renouvellement à chaud
(`replace_peer_on_adapter`, `wireguard.rs` l. 314) passe directement par `set_config`. Ce que le pilote fait de la session
d'un pair remplacé n'est pas lu.

### 3.1 Sources tierces lues

| Lecture | Source | Version | Fichier et ligne | sha256 du fichier | Ce qui est lu |
| --- | --- | --- | --- | --- | --- |
| `TPR-01` | TP-01 | 0.12.6 | `wgapi_windows.rs` l. 821 | `8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f` | adapter.get_config() converti en Host : une lecture complète de la configuration, sans filtre |
| `TPR-02` | TP-01 | 0.12.6 | `wgapi_windows.rs` l. 246 | `8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f` | defguard recopie le SystemTime de wireguard-nt tel quel ; le PSK est toujours Some, une clé nulle valant absence |
| `TPR-03` | TP-01 | 0.12.6 | `wgapi_windows.rs` l. 652 | `8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f` | configure_interface (l. 599) pose clé privée, port et pairs d'un seul set_config |
| `TPR-04` | TP-01 | 0.12.6 | `wgapi_windows.rs` l. 808 | `8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f` | configure_peer et remove_peer (l. 813) sont vides sous Windows : un renouvellement qui s'y fierait ne poserait rien |
| `TPR-05` | TP-03 | 0.5.0 | `adapter.rs` l. 585 | `b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15` | 0 vaut None ; sinon soustraction saturante de 116444736000000000 puis facteur 100 en nanosecondes depuis l'époque Unix |
| `TPR-06` | TP-03 | 0.5.0 | `adapter.rs` l. 231 | `b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15` | set_config remplace toujours les pairs : le pair est recréé, sa session abandonnée selon le commentaire d'Orion (wireguard.rs l. 310), effet du pilote non lu |
| `TPR-07` | TP-03 | 0.5.0 | `adapter.rs` l. 582 | `b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15` | get_config panique sur une famille d'adresse inconnue : un lecteur INS-09 doit se protéger, et l'essai consigner toute panique comme anomalie d'instrument ; la lecture de preuve d'Orion (last_handshake puis read_interface_data) passe par le même get_config : une panique y touche aussi la preuve d'Orion, effet exact à vérifier |
| `TPR-08` | TP-03 | 0.5.0 | `wireguard_nt_raw.rs` l. 1057 | `04bfdb2cc28e4e114fc55ca0ba07210c405fd3011a0f9c517ea153321a12dbb9` | unité et origine du champ LastHandshake de WIREGUARD_PEER (doc de l'en-tête) |
| `TPR-09` | TP-01 | 0.12.6 | `wgapi_linux.rs` l. 163 | `0a4c052ab0546ded3166f637993f4d7652add7f30782701b8aef8ca10189f98f` | lecture côté gateway Linux, commune avec EXP-01 |

Sources **non lues** : TP-05 (pilote WireGuardNT 1.1 et wireguard.dll : domaine temporel de LastHandshake, résolution, instant de publication, effet de set_config sur la session, comportement à REPLACE_PEERS) : non lu : à vérifier sur la cible ; wireguard.h du crate présent localement et non lu par ce lot. TP-04 (module noyau WireGuard de la gateway Linux) : non lu : à vérifier sur la cible.

### 3.2 Écarts relevés en lisant le code

- `IFC-04.c18` et les fiches `H-ETAT03-wgnt-*` ne disent pas de quel rôle WireGuard-NT elles parlent ; le dépôt n'a pas de gateway Windows (déjà signalé par EXP-PLAN, §10).
- `IFC-04.c12` et `IFC-04-implementation` décrivent encore une pose gateway par `sync_peers` ; le code pose par `configure_peer` (commit `320e328e`). Hors périmètre.
- `defguard` 0.12.6 : `configure_peer` et `remove_peer` sont vides sous Windows ; le code d'Orion l'a contourné pour le renouvellement (`replace_peer_on_adapter`), pas pour la négociation, qui passe par `up`.
- La référence d'Orion vaut `None` tant que le pair n'est pas fixé en mémoire du processus (`wireguard.rs` l. 1248 à 1250, fixé par `up` l. 991 ; un seul `wireguard.rs` sert Linux et Windows), que l'adaptateur soit monté ou non ; `wait_for_new_handshake` accepte alors toute valeur non nulle (`negotiation.rs` l. 664). Sur un adaptateur déjà monté avec un handshake antérieur (variante (c) de S-03), l'ordre exigé par ETAT-03 n'est pas tenu si la session survit à `up` : écart attendu du code actuel, constaté par CE-04, non corrigé ici. Le `set_config` de `up` remplace les pairs (`adapter.rs` l. 231) et réinitialise probablement la session : risque peut-être théorique, hypothèse à vérifier (pilote non lu). À signaler au coordinateur comme constat de code et de contrat.
- Le commentaire de `adapter.rs` l. 589 nomme 1600 pour un décalage qui vaut 1601 ; la valeur numérique est exacte (calcul du validateur).

## 4. Protocole

Un poste Windows avec le moteur d'Orion élevé (UAC) et WireGuard-NT 1.1, face à une gateway heliosd Linux sur une cible autorisée (AC-01 à AC-08). Les deux modes ml_kem et static_psk. Rien ne peut être joué tant qu'APPROVAL.md ne reconnaît aucune cible réelle ; aucune source Windows ne figure dans BANC-NETNS (Linux seulement).

### 4.1 Préconditions

- `PC-01` : Décision écrite du responsable reconnaissant le poste Windows et la gateway (AC-01, AC-02) ; données d'essai seulement (AC-04, IR-04).
- `PC-02` : Versions relevées avant le premier essai : build de Windows, pilote WireGuardNT 1.1 et SHA-256 des DLL extraites, archive wireguard-nt-1.1.zip (dceb30a9…), crates defguard 0.12.6 et wireguard-nt 0.5.0, révision Helios et Orion (VC-02, MH-08).
- `PC-03` : Critères, population et règles de décision commités avant la première exécution (VC-01).
- `PC-04` : Écart d'horloge entre le poste Windows et la gateway mesuré avant et après chaque essai (MH-01) ; sinon aucune durée entre les deux hôtes n'est interprétée.
- `PC-05` : Lecteur INS-09 écrit et éprouvé (IR-05), protégé contre la panique de get_config (adapter.rs l. 582), qui atteint aussi la lecture de preuve d'Orion, période d'échantillonnage plus fine que la résolution (MH-03).
- `PC-06` : Élévation UAC et survie de l'accès de gestion prévues ; restauration de l'adaptateur et des routes (AC-03, AC-05, AC-06).
- `PC-07` : Journal d'Orion Windows relevé : format et résolution de l'horodatage (non lus).

Population : 20 essais nominaux par mode (`ml_kem`, `static_psk`) et 10 par contre-épreuve. Choix de protocole, calqué sur EXP-01 pour garder la symétrie ; non dérivé d'un calcul de puissance. Une exécution réfute une hypothèse, elle n'établit pas une propriété de course (VC-08, IMP-01).

### 4.2 Étapes et attendu écrit avant l'exécution

Le champ « Attendu » est écrit ici, avant toute exécution (`VC-01`) ; il est commité avec ce fichier et la trace devra citer ce commit.

| Étape | Phase | Action | Instruments | Grandeurs | Attendu |
| --- | --- | --- | --- | --- | --- |
| `S-01` | instrument | Éprouver INS-09 (IR-05) : provoquer un handshake à un instant connu et vérifier que le lecteur le voit ; n'en provoquer aucun et vérifier qu'il en voit zéro ; vérifier la conversion CV-01 sur la valeur lue. | INS-09, INS-06 | Q-12, LQ-02-03, Q-05, Q-06 | Le lecteur voit le handshake provoqué ; aucune valeur nouvelle sans provocation, hors keep-alive connu (MH-07) ; la valeur convertie vaut (brut - 116444736000000000) * 100 à l'unité près. |
| `S-02` | instrument | Relever la ligne de base : versions (PC-02), écart d'horloge, série Q-12 sans négociation pendant au moins deux périodes de keep-alive. | INS-09, INS-06 | Q-12, Q-05, Q-06 | Une série brute par pair, croissante hors remise à zéro ; chaque valeur nouvelle correspond à un message 1 capturé à la gateway. |
| `S-03` | pose | Déclencher une négociation depuis Orion Windows (mode ml_kem, puis static_psk). Relever la référence d'Orion, l'appel de pose et son retour ; côté gateway, l'acquittement de la pose. Variantes : (a) première pose, interface absente ; (b) reprise dans le même processus Orion ; (c) processus Orion neuf sur un adaptateur déjà monté qui porte un handshake antérieur (référence Orion None alors que le pilote publie une valeur non nulle). | INS-09, INS-05, INS-04 | Q-13, LQ-02-01, LQ-02-02, Q-14, Q-03 | Q-13 précède LQ-02-01 ; Q-14 ne précède pas LQ-02-01 ; Q-03 précède la réponse à Orion ; sur interface montée, une première lecture montre l'empreinte du nouveau PSK ou une session réinitialisée. Pour (c), attendu d'ETAT-03 : un handshake antérieur à la pose n'est jamais une preuve ; voir CE-04. |
| `S-04` | handshake | Capturer les messages 1 et 2 à la gateway et lire la série brute Q-12 pendant toute la fenêtre de 45 s qui suit la pose. | INS-06, INS-09, INS-02 | Q-05, Q-06, Q-12, LQ-02-03, Q-07 | Au moins un message 1 suivi d'un message 2 après la pose d'Orion ; une valeur brute strictement supérieure à Q-13 est lue après ; le délai est consigné sans borne a priori (HC-01 b). |
| `S-05` | observation | Relever les lectures de preuve : lecture d'Orion (« handshake WireGuard obtenu en N s ») et lectures de la gateway (reads, waited_ms). | INS-05, INS-04 | LQ-02-04, Q-09 | Orion juge la preuve acquise avant la fin du délai de 45 s ; la gateway la juge acquise à sa première lecture ou après relectures bornées par la cadence de 10 ms doublant jusqu'à 200 ms. |
| `S-06` | confirmation | Relever l'envoi de la confirmation par Orion, le commit de la gateway et la déclaration de fin d'Orion ; comparer les empreintes des PSK des deux slots. | INS-05, INS-04, INS-09 | LQ-02-05, LQ-02-07, LQ-02-06, Q-14 | LQ-02-05 suit LQ-02-04 ; LQ-02-07 suit Q-09 ; LQ-02-06 suit LQ-02-07 ; les empreintes sont égales. |

### 4.3 Critères de réussite et d'échec

- Réussite `CR-01` : Dans chaque essai nominal, une valeur brute de la série Q-12 strictement supérieure à Q-13 est lue avant l'envoi de la confirmation (LQ-02-05).
- Réussite `CR-02` : Dans chaque essai nominal, LQ-02-05 suit LQ-02-04, LQ-02-07 suit LQ-02-05 et LQ-02-06 suit LQ-02-07, au pont d'horloge près (OR-03, OR-05).
- Réussite `CR-03` : La conversion CV-01 est vérifiée sur chaque valeur lue : l'écart à la formule est nul à l'unité de 100 ns près.
- Échec `CR-04` : Une confirmation d'Orion sans valeur nouvelle lue au-dessus de Q-13 est un échec de l'ordre exigé par AUT-03.
- Échec `CR-05` : Un commit de la gateway sans valeur gateway strictement supérieure à sa référence est un échec de la garde (ETAT-03) ; la lecture gateway est celle d'EXP-01.
- Échec `CR-06` : Une valeur lue plus ancienne que la précédente, une remise à zéro à la réinscription, ou une valeur nulle après handshake est consignée telle quelle (IR-01) et qualifiée selon VC-04 ; elle écarte IFC-04.c3 ou IFC-04.c9 pour la cible.

Chaque écart est qualifié conforme au contrat permissif, strict, implémentation, ou aucun (VC-04) ; un résultat favorable ne décharge pas H-ETAT03-wgnt-* sans mesure sur cible (DEC-12).

### 4.4 Contre-épreuves

Chaque contre-épreuve est un essai où la propriété doit échouer ; l'instrument doit le voir (`IR-05`, `VC-05`), sinon la mesure n'est pas recevable.

| Contre-épreuve | Mutation | Instruments | Échec attendu |
| --- | --- | --- | --- |
| `CE-01` | Mode static_psk avec un PSK de profil différent de celui du pair déclaré sur la gateway (données d'essai, configuration seule, aucune modification du code). | INS-06, INS-09, INS-04, INS-05 | Sous Noise IKpsk2 le PSK n'est mélangé qu'à la fin du message 2 : le répondeur ne peut pas détecter la divergence en recevant le message 1 et peut donc émettre un message 2 ; l'apparition d'un message 2 ne rend pas l'essai irrecevable. Attendu : l'initiateur (Orion) ne peut pas authentifier ce message 2 et le rejette ; aucune donnée de transport n'est échangée ; aucune confirmation n'est envoyée (la gateway n'a donc rien à refuser) et aucun commit n'a lieu ; Orion échoue après 45 s. Hypothèse à vérifier, non un fait : le répondeur n'enregistre un handshake qu'à la réception de données de transport, de sorte qu'aucune valeur nouvelle n'est lue par INS-09 ; la valeur de dernier handshake de chaque côté est à vérifier et à consigner telle que lue (IR-01), sans trancher d'avance. L'essai est irrecevable seulement si l'instrument ne voit pas le message 1 (IR-05). |
| `CE-02` | Branche 1, qui éprouve la logique de preuve d'Orion : réinscrire le pair par un chemin qui ne remet pas la session à zéro (un set_config qui conserverait la session) si le pilote le permet : à vérifier ; la logique est aussi éprouvée par CE-04. Branche 2, de repli, qui éprouve l'instrument et non la logique de preuve d'Orion : rejouer un essai sans pose (aucune négociation) et vérifier que le lecteur INS-09 ne voit aucune valeur nouvelle ; elle ne dit rien d'Orion. | INS-09, INS-06 | Sans pose, aucune valeur nouvelle au-delà du keep-alive connu ; avec une session conservée, aucune valeur nouvelle ni message 1 : Orion n'obtiendrait pas la preuve et échouerait après 45 s (le code attend une valeur strictement supérieure). |
| `CE-03` | Rejouer un essai nominal sans lecteur INS-09 (captures et journaux seulement), puis comparer les séries (MH-02). | INS-06, INS-05 | Les messages 1 et 2 capturés et les secondes du journal d'Orion sont les mêmes à la période près ; une différence invalide la mesure avec lecteur. |
| `CE-04` | Processus Orion neuf sur une adaptateur déjà monté qui porte un handshake antérieur à la pose : arrêter le processus Orion sans démonter l'interface, laisser le handshake antérieur en place, relancer Orion et négocier en static_psk avec un PSK de profil différent de celui du pair, de sorte qu'aucun handshake neuf ne puisse aboutir. | INS-06, INS-09, INS-05, INS-04 | Attendu exigé par ETAT-03 : une valeur de handshake antérieure à la pose n'est jamais une preuve ; Orion échoue après 45 s, sans confirmation ni commit. Écart attendu du code actuel, à constater et non à corriger ici : last_handshake() renvoie Ok(None) tant que le pair n'est pas fixé en mémoire (wireguard.rs l. 1248 à 1250, fixé seulement par up, l. 991), donc la référence d'Orion est None ; wait_for_new_handshake accepte alors toute valeur non nulle (negotiation.rs l. 664, reference.is_none_or) : si le handshake antérieur survit à up, Orion le prendrait pour la preuve et le code actuel est attendu en échec de cette contre-épreuve. Hypothèse à vérifier (TP-04 non lu) : sous Windows, le set_config de up remplace les pairs (adapter.rs l. 231) et réinitialise probablement la session (Q-14), auquel cas le risque est théorique ; le même code Orion s'applique (un seul wireguard.rs pour les deux plateformes). Le motif côté gateway (protocol.rs l. 596) est hors de la lecture de ce lot. Constat de code et de contrat, signalé au coordinateur. |

### 4.5 Reproduction par un tiers

Un tiers rejoue avec : la liste des versions de PC-02, le commit des critères (PC-03), le code du lecteur INS-09 et son empreinte, les commandes de capture, le nombre d'essais, la période d'échantillonnage. Traces, journaux et captures archivés hors dépôt avec leur SHA-256 (VC-07, AC-08). Artefacts requis : versions, commit-des-criteres, code-du-lecteur, commandes, population, periode, sha256-des-traces.

## 5. Trace attendue

Format : une ligne JSON par événement, UTF-8, un fichier par essai. Horloge de référence : chaque ligne porte l'horloge de sa grandeur (champ clock) ; aucun instant n'est converti vers une autre horloge dans la trace brute ; la valeur brute Q-12 est conservée en intervalles de 100 ns depuis 1601 et sa conversion LQ-02-03 est une ligne distincte ; le pont d'horloge MH-01 Windows et Linux est consigné à part (champ bridge_ns).

| Champ | Type | Note |
| --- | --- | --- |
| `run_id` | texte | identifiant de l'exécution |
| `trial` | entier | numéro d'essai dans la population |
| `origin` | mesuré ou synthétique | « measured » seulement pour une trace issue d'une exécution ; « synthetic » pour tout exemple |
| `platform` | texte | PLT-WGNT ou PLT-LINUX (gateway) |
| `peer` | texte | clé publique abrégée (8 caractères) |
| `txid` | texte | identifiant de transaction abrégé quand le journal le donne |
| `event` | texte | identifiant d'événement du référentiel |
| `quantity` | texte | Q-xx ou LQ-02-xx ; une ligne ne porte qu'une grandeur |
| `family` | texte | une famille : pose, handshake, publication, observation ou confirmation ; celle de la grandeur |
| `clock` | texte | CK-xx de la grandeur |
| `t` | texte | instant sur l'horloge déclarée |
| `unit` | texte | unité de value_raw |
| `value_raw` | texte | valeur brute telle que lue, sans filtre ; vide pour un événement sans valeur |
| `psk_fingerprint` | texte | 12 caractères de SHA-256 ; jamais le PSK (IR-04) |
| `instrument` | texte | INS-xx |
| `source_ref` | texte | ligne de journal ou numéro de trame |

Types d'événement (une grandeur, une famille, une horloge) :

| Grandeur | Événement | Famille | Horloge |
| --- | --- | --- | --- |
| `Q-12` | HandshakePublished | publication | CK-DRV-NT |
| `Q-13` | OrionPoseReferenceTaken | observation | CK-OR-WALL |
| `Q-14` | OrionProfileInstalled | pose | CK-OBS |
| `Q-03` | InstallAcknowledged | pose | CK-GW-WALL |
| `Q-05` | HandshakeStarted | handshake | CK-CAP |
| `Q-06` | HandshakeCompleted | handshake | CK-CAP |
| `Q-07` | HandshakePublished | publication | CK-DRV-LINUX |
| `Q-09` | HandshakeReadByGateway | observation | CK-GW-MONO |
| `LQ-02-01` | OrionInstallCallIssued | pose | CK-OR-WALL |
| `LQ-02-02` | OrionInstallReturned | pose | CK-OR-WALL |
| `LQ-02-03` | HandshakePublished | publication | CK-DRV-NT |
| `LQ-02-04` | HandshakeReadByOrion | observation | CK-OR-MONO |
| `LQ-02-05` | ConfirmationSent | confirmation | CK-OR-WALL |
| `LQ-02-06` | OrionDeclaredUp | confirmation | CK-OR-WALL |
| `LQ-02-07` | SlotCommittedLogically | confirmation | CK-GW-WALL |

Durées dérivées, calculées à l'analyse et jamais écrites dans la trace brute :

| Durée | Intervalle | De | À | Note |
| --- | --- | --- | --- | --- |
| `DD-01` | LINT-02-01 | LQ-02-02 | LQ-02-03 | calculée à l'analyse, jamais écrite dans la trace brute |
| `DD-02` | LINT-02-02 | LQ-02-04 | LQ-02-05 | preuve puis confirmation côté Orion |
| `DD-03` | LINT-02-03 | LQ-02-05 | LQ-02-07 | confirmation d'Orion Windows puis commit de la gateway Linux ; exige le pont d'horloge entre hôtes |

### 5.1 Exemple synthétique

**EXEMPLE SYNTHÉTIQUE : valeurs inventées pour illustrer le schéma ; aucune ligne n'est une mesure, aucune exécution n'a eu lieu.** Les horodatages datent de l'an 2000, les clés sont des pseudonymes de huit caractères identiques, les empreintes sont nulles : rien de ceci n'a été observé.

```json
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "BBBBBBBB", "txid": "t0000002", "event": "OrionPoseReferenceTaken", "quantity": "Q-13", "family": "observation", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:00.000000000Z", "unit": "intervalles de 100 ns depuis 1601", "value_raw": "0", "psk_fingerprint": "000000000000", "instrument": "INS-09", "source_ref": "synthetique:1"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "BBBBBBBB", "txid": "t0000002", "event": "OrionInstallCallIssued", "quantity": "LQ-02-01", "family": "pose", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:00.010000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:2"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "BBBBBBBB", "txid": "t0000002", "event": "OrionInstallReturned", "quantity": "LQ-02-02", "family": "pose", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:00.050000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:3"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "BBBBBBBB", "txid": "t0000002", "event": "HandshakeStarted", "quantity": "Q-05", "family": "handshake", "clock": "CK-CAP", "t": "2000-01-01T00:00:00.120000000Z", "unit": "horodatage de capture", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-06", "source_ref": "synthetique:4"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "BBBBBBBB", "txid": "t0000002", "event": "HandshakePublished", "quantity": "Q-12", "family": "publication", "clock": "CK-DRV-NT", "t": "2000-01-01T00:00:00.200000000Z", "unit": "intervalles de 100 ns depuis 1601", "value_raw": "125911584000000000", "psk_fingerprint": "000000000000", "instrument": "INS-09", "source_ref": "synthetique:5"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "BBBBBBBB", "txid": "t0000002", "event": "HandshakeReadByOrion", "quantity": "LQ-02-04", "family": "observation", "clock": "CK-OR-MONO", "t": "250000000", "unit": "durée depuis la pose", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:6"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "BBBBBBBB", "txid": "t0000002", "event": "ConfirmationSent", "quantity": "LQ-02-05", "family": "confirmation", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:00.260000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:7"}
{"run_id": "SYNTH-02", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "BBBBBBBB", "txid": "t0000002", "event": "SlotCommittedLogically", "quantity": "LQ-02-07", "family": "confirmation", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.280000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:8"}
```

## 6. Ce qui reste ouvert

Aucune trace. À mesurer : le domaine temporel, la résolution et l'instant de publication de LastHandshake dans le pilote WireGuardNT 1.1 (HC-01 a et b), l'effet de la réinscription du pair par set_config sur la session et sur la valeur publiée (IFC-04.c18, IMP-02), la variante (c) de S-03 : adaptateur déjà monté avec un handshake antérieur et référence None (CE-04), le comportement de la conversion saturante. Le rôle visé par IFC-04.c18 et les fiches H-ETAT03-wgnt-* reste à trancher par le coordinateur (le dépôt n'a pas de gateway Windows) ; ce lot ne mesure que le client Orion Windows. Pilote non lu.

## 7. Contrôles et mutations

`check_exp_0102.py` est **un seul validateur pour les deux lots** : les deux lots partagent un même schéma, et la symétrie Linux et Windows (`E-17`) ne se contrôle qu'en lisant les deux ensemble. Il charge `formal/validation/exp-plan/` en lecture seule (aucun octet n'y est écrit) et contrôle, par lot : le rattachement à la ligne du lot dans EXP-PLAN (`E-01`, `E-02`) ; l'existence de tout identifiant cité, y compris `Q-xx`, `INS-xx`, `MH-xx`, `INT-xx`, `HYP`, `H-ETAT03`, `IFC`, obligations (`E-03`) ; les grandeurs locales (`E-04`) ; le contrat d'observation (`E-05`) ; l'absence de mélange des trois instants et le pont d'horloge des durées (`E-06`) ; les ordres (`E-07`) ; la relecture du chemin du code et des sha256 tiers (`E-08`) ; le protocole écrit avant exécution avec contre-épreuve (`E-09`) ; la trace attendue (`E-10`) et son exemple marqué synthétique, jamais mesuré (`E-11`) ; l'absence de secret (`E-12`) ; les conversions recalculées (`E-13`) ; le résultat `PROP-SCHEMA`, des entrées existantes aux empreintes bien formées (hexadécimal minuscule, 40 ou 64 caractères) ; une entrée modifiée depuis la production est une note de péremption suivie par IND-01, jamais une erreur (`E-14`) ; ce `.md` (`E-15`) ; l'hygiène (`E-16`) ; la symétrie (`E-17`) ; les manques d'EXP-PLAN (`E-18`) ; au moins un cas invalide par règle (`E-19`).

Les 204 fichiers de [invalid/](invalid/) de ce lot et les 200 de [../exp-01/invalid/](../exp-01/invalid/) sont refusés chacun pour la règle qu'ils nomment ; un auto-contrôle vérifie que le banc signale un cas neutre, inapplicable ou mal écrit.

Mutations du validateur, jouées sur une copie hors dépôt (`~/.cache/helios-formal/b46/mut-t2/`, mutations par arbre syntaxique : inversion de comparaisons, de `and` et `or`, de `not`, de booléens, suppression de constat ou de `continue`) : 549 mutants, 531 tués, soit 96,7 %. 519 tués sur le dépôt tel quel ; sept copies volontairement fautives (.md absent, résultat absent ou non mapping, fichier machine absent, .md sans en-tête, cas invalide neutre, règle sans cas) en tuent 12 de plus. Les 18 survivants sont : le drapeau d'écriture du bytecode, huit `continue` dont le constat suivant porte déjà la même règle, quatre chemins qui ne s'exercent que si les sources Cargo sont présentes sur la machine (E-08, non portables donc sans cas), deux contrôles redondants (`or` d'un statut de source non lue, seuil de quatre préconditions), le constat d'un fichier d'entrée illisible malgré sa présence (atteignable seulement par un défaut de droits), et deux chemins du banc (un auto-contrôle, un relais de constat de lot). Le score mesure le validateur, pas la justesse des protocoles.

Ce que le validateur ne fait pas : il ne juge ni la physique d'un instrument, ni la pertinence d'un protocole, ni la justesse d'une clause du référentiel ; il ne vérifie pas que les sources Cargo existent sur la machine du relecteur (il vérifie leur sha256 quand elles sont là).

## 8. Limites

- Aucune mesure : ni résolution, ni délai de publication, ni domaine temporel de la valeur publiée n'est connu ; l'exemple de trace est synthétique.
- Sources non lues : pilote WireGuardNT 1.1 et `wireguard.dll` (TP-05), module noyau de la gateway (TP-04).
- Les cartes du code d'`AUD-08` sont à `fced071d` ; ce lot relit chaque point du chemin au SHA de baseline, mais ne relit pas le reste du code.
- Une série de mesures ne couvre pas les entrelacements : elle peut réfuter une hypothèse, non établir une propriété de course (`IMP-01`, `VC-08`). Une absence de contre-exemple sur la population ne décharge pas `H-ETAT03` (`DEC-12`).
- Les instruments `INS-02` et `INS-09` n'existent pas dans le dépôt : ils restent à écrire, et à éprouver (`IR-05`) avant toute mesure.
- Outil : `python3` 3.14.4 et PyYAML 6.0.3 relevés sur l'hôte ; `TOOLS-PIN` §1.2 consigne 3.12.3 et 6.0.1 pour le conteneur et §11 n'épingle pas l'hôte. Le suivi classe donc ce résultat « périmé » tant que l'épinglage manque ; `TOOLS-PIN` n'est pas modifié ici (DEC-20).
- Les crates sous `~/.cargo` ne sont pas des entrées du résultat (hors dépôt) : leurs versions et sha256 sont cités au paragraphe 3.1.
- La revue indépendante n'a pas eu lieu (`reviewer: à désigner`).

