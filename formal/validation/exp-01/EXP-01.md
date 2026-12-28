---
task: EXP-01
batch: B46
repo_sha: 66eac551d6ee4f4933dc7bbb74f1e8fdbccaa7d3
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
- path: crates/helios-wireguard/src/kernel.rs
  git_blob_or_sha256: 790577213e098b46ec2922f66a0db1f1f975e69d
- path: crates/heliosd/src/key_negotiation/protocol.rs
  git_blob_or_sha256: 52d761de1f4517feb5782ec987221b03c96cff6a
- path: crates/heliosd/src/key_negotiation/transaction.rs
  git_blob_or_sha256: e9f25d1f884584f0204a59eb3d20485653c0b9f8
- path: crates/heliosd/src/orchestrator/data_plane.rs
  git_blob_or_sha256: 8636b9f36a4470f854a5e32df18e5c0cae8915e7
- path: crates/heliosd/src/orchestrator/observation.rs
  git_blob_or_sha256: 708f1d041ee0c64996fe29a05854a4dd60621355
- path: crates/orion-core/src/backend/negotiation.rs
  git_blob_or_sha256: 72c22266126dacab87347336705cdfc57b79888e
- path: crates/orion-core/src/backend/wireguard.rs
  git_blob_or_sha256: 5f3e9f7139c0386ce3fb82009bfdc13a48cf1889
- path: formal/governance/corrections/fixes.yaml
  git_blob_or_sha256: 9b40706912f40196998b57a06f55aafbebbb9cc9
- path: formal/governance/checkpoints/B61.md
  git_blob_or_sha256: bd83d020398d6f8a089afeb5c553ac65f434c7eb
- path: docs/specification/NEGOCIATION-DE-CLE-V5.md
  git_blob_or_sha256: a73f01eb491ff58d6fb36f3b7211c1059c224515
- path: crates/orion-core/src/backend/mod.rs
  git_blob_or_sha256: 88ea4e071134bd4248cf6b0db63b1ed5b3f310f3
- path: crates/orion-core/src/backend/slot_renewal.rs
  git_blob_or_sha256: 7c8e41d6ee40f885bb2a44ee734c5814b349f622
tool:
  name: python3 + PyYAML
  version: 3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)
command: python3 -I formal/validation/exp-01/check_exp_0102.py ; python3 -I formal/properties/prop-schema/check_prop_schema.py
bounds: n/a (protocole de mesure ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau,
  aucune cible)
verdict: ouverte
limits: 'Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE.
  Résolution, délai de publication et domaine temporel de la valeur du noyau Linux inconnus ; module noyau WireGuard (TP-04)
  et wireguard-tools (TP-06) non lu. Les crates defguard_wireguard_rs 0.12.6 (wgapi_linux.rs, netlink.rs, peer.rs, host.rs)
  et netlink-packet-wireguard 0.5.1 (peer.rs) sont lus aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo
  sont hors dépôt, donc hors inputs. Le suivi (importeur IND-01) signale l''écart d''outil python3 et PyYAML (3.14.4 et 6.0.3
  relevés sur l''hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) tant que TOOLS-PIN §11 n''épingle pas les
  versions de l''hôte ; hors du périmètre de cette tâche. Réexamen de B47 (tâche 1) après B61 : chemin du code et contre-épreuve CE-04 repris à 66eac551, toujours sans mesure ; les corrections de B61 ne sont validées sur aucune cible (module noyau non lu). Revue indépendante à venir.'
reviewer: à désigner
artifacts: []
label: protocole
---
# EXP-01 : handshake WireGuard Linux, protocole d'observation de l'ordre pose, handshake, confirmation

Livrable de `EXP-01` (phase 09, batch B46, réexaminé par B47) : **protocole** de mesure de l'ordre *pose, handshake, confirmation* côté
Orion et côté gateway, sur le noyau Linux. Aucune cible réelle n'existe (`APPROVAL.md`, « Cibles de validation »), aucune mesure
n'a été faite : le verdict est **ouverte** et l'étiquette **protocole**. Le cadre commun (plateformes, grandeurs `Q-xx`,
instruments `INS-xx`, hypothèses `MH-xx`, conditions `VC-xx`) est celui d'[EXP-PLAN](../exp-plan/EXP-PLAN.md), repris tel quel ;
ce que ce lot y ajoute est dit au paragraphe 2.3. Source machine : [exp-01.yaml](exp-01.yaml) ; contrôle commun aux deux lots :
[check_exp_0102.py](../exp-01/check_exp_0102.py) ; résultat au format `PROP-SCHEMA` : [result-EXP-01.yaml](result-EXP-01.yaml).

**Réexamen de B47 (tâche 1, `DEC-18` (4)).** Livré par B46 à `2e6ebf2e`, ce protocole citait un code et un contrat que B61 (fusion `42ab5f0e`) a corrigés. Il est relu à `66eac551` : chemin du code recalé et complété (prise de la référence à la pose, échec fermé sur référence inconnue, relecture de confiance au commit), `CE-04` réécrite pour dire ce que le code corrigé doit produire (attendu écrit avant exécution, rien d'observé), manques et limites mis à jour. Aucune mesure n'a été faite : verdict et étiquette inchangés. Le `batch` du résultat reste `B46` (livrable d'origine) ; le réexamen se lit dans `repo_sha`, les entrées et ce paragraphe.

Trois lectures à ne pas confondre : ce qui est **lu** (code du dépôt à `66eac551`, sources Cargo locales aux fichiers cités) ; ce qui est **à mesurer** (tout ce que le noyau ou le pilote font réellement) ; ce qui est **non lu** (module noyau WireGuard, pilote WireGuardNT 1.1 et `wireguard.dll`, `wireguard-tools` : dits « non lu » ou « à vérifier » partout où ils interviendraient).

## 1. Base lue

Contrat visé : `IFC-04` (variantes `IFC-04-permissive`, `IFC-04-strict`, `IFC-04-implementation`, restriction `IFC-04-linux`) ;
obligations `AUT-03` (Orion installe le candidat et obtient le handshake attendu *avant* d'envoyer la confirmation, puis déclare la
fin après vérification du commit) et `ETAT-03` (un commit signé suppose une observation d'un handshake avec le candidat ; distinguer
moment du handshake, instant de pose et instant d'observation). Les trois instants restent trois colonnes distinctes de la trace
(famille `pose`, `handshake`, `observation`) ; la famille `confirmation` est ajoutée localement (G-01).

**Ordre attendu dans le code** (lu à `e53942de`, non mesuré). Gateway : `install_peer_psk` met le PSK à jour en mémoire, appelle
`configure_peer` pour ce seul pair (`CP-02`, commit `320e328e`), journalise l'acquittement (`CP-03`) ; `install_candidate`
vérifie que le slot appartient encore à la transaction (génération réservée, D-08), pose (`CP-04`), puis lit la
référence (`CP-05`), la garde dans l'enregistrement de transaction (sans la journaliser) et seulement alors la réponse part à Orion ;
une lecture en échec refuse la négociation et la pose est défaite. Orion : sauf si un reçu `ml_kem` montre que
l'adaptateur capture déjà les préfixes du profil, `hold_traffic` monte d'abord l'adaptateur avec le pair sous une clé que personne ne partage, **avant** la
négociation (D-111). Ensuite `pose_and_await_proof` (`CP-18`) lève `candidate_going_up`, appelle `up` (`CP-11`), qui recrée le
pair du profil et **enregistre « aucun handshake » à la pose** (`CP-19`, D-56) ; Orion prend cette référence une fois (`CP-10`)
sans rien lire sur le noyau, prend l'instant de pose, puis attend toutes les 250 ms jusqu'à 45 s une valeur non nulle (`CP-12`) ;
une référence inconnue échoue aussitôt. Il journalise « handshake WireGuard obtenu en N s », envoie la confirmation
(`CP-13`). La gateway relit jusqu'à l'échéance (cadence de 10 ms doublant jusqu'à 200 ms), valide la progression
(`CP-08`), relit la confiance du client (`CP-17`, D-12), commit et journalise (`CP-09`) ; Orion vérifie le commit puis
déclare l'état `Up` (`CP-14`).

## 2. Contrat d'observation

### 2.1 Grandeurs relevées, instrument, résolution, portée

Pour chaque grandeur : ce que la mesure **permet** de conclure sur l'ordre pose, handshake, confirmation, et ce qu'elle **ne permet pas**. Les grandeurs `Q-xx` sont celles d'EXP-PLAN, les `LQ-01-xx` sont locales (2.3).

| Grandeur | Événement | Horloge | Instrument | Résolution | Permet | Ne permet pas |
| --- | --- | --- | --- | --- | --- | --- |
| `Q-01` | InstallCallIssued | CK-GW-WALL | INS-04 | horodatage du journal de heliosd ; format et résolution à relever (non lus) | borne basse de l'effet de la pose (début de l'appel configure_peer, reconstitué : data_plane.rs, CP-02) | dire que le noyau a appliqué le PSK ; l'appel n'a pas de message dédié (EXP-PLAN, note de Q-01) |
| `Q-02` | InstallEffectApplied | CK-OBS | INS-03 | période de la boucle de lecture de l'empreinte ; l'empreinte est tronquée à 12 caractères, jamais le PSK | borne haute de l'effet de la pose : première lecture montrant l'empreinte du candidat dans le noyau | dater l'effet : il est seulement encadré entre Q-01 et cette lecture ; ne dit rien d'un handshake |
| `Q-03` | InstallAcknowledged | CK-GW-WALL | INS-04 | horodatage du journal ; message « peer PSK slot installed » (data_plane.rs, CP-03) | ordre : le retour de configure_peer précède la lecture de référence (Q-04) et la réponse à Orion | conclure que le noyau applique déjà le PSK ou qu'aucun handshake à l'ancien PSK n'est encore en vol (D-03) |
| `Q-04` | ReferenceObservationRead | CK-DRV-LINUX | INS-02 | la nanoseconde dans le message netlink ; résolution effective du noyau inconnue (HC-01 a) | reconstituer la valeur brute de référence de la gateway comme la dernière lecture de la série avant la preuve | affirmer que la lecture du lecteur est celle du code : le code ne journalise pas la valeur (transaction.rs, CP-05) |
| `Q-05` | HandshakeStarted | CK-CAP | INS-06 | horodatage du point de capture ; non lu | dater l'initiation (message type 1) vue au point de capture, donc situer un handshake par rapport à Q-01 et à Q-03 | dire quel PSK l'a produit ; la capture ne voit pas le contenu chiffré ; un handshake de routine ressemble à un handshake de preuve (MH-07) |
| `Q-06` | HandshakeCompleted | CK-CAP | INS-06 | horodatage du point de capture ; non lu | dater la réponse (message type 2), borne basse de l'achèvement du handshake | dater l'achèvement côté répondeur : la gateway l'enregistre à l'arrivée du premier paquet de données (commentaire de protocol.rs, sous CP-08) |
| `Q-07` | HandshakePublished | CK-DRV-LINUX | INS-02 | la nanoseconde dans le message ; période d'échantillonnage à fixer plus fine que l'objet (MH-03) | série brute des valeurs publiées, sans filtre (IR-01) : progression stricte, égalité, retour en arrière, remise à zéro | dire quand le handshake a eu lieu : la valeur est celle publiée par le noyau, domaine temporel inconnu (CK-DRV-LINUX) |
| `Q-08` | HandshakePublished | CK-OBS | INS-02 | période d'échantillonnage de l'instrument | borne haute de l'instant de publication d'une valeur nouvelle (INT-02, INT-03) | tirer un délai de publication sans le pont d'horloge MH-01 entre capture et lecteur |
| `Q-09` | HandshakeReadByGateway | CK-GW-MONO | INS-04 | durée depuis la pose et nombre de lectures (reads, waited_ms) ; cadence de relecture de 10 ms doublant jusqu'à 200 ms | ordre : la gateway lit après l'arrivée de la confirmation, et décide sur deux valeurs (avant, après) | connaître la valeur lue (non journalisée) ; niveau debug requis |
| `Q-10` | OrionPoseReferenceTaken | CK-OR-WALL | INS-02 | la nanoseconde dans le message ; valeur reconstituée comme la dernière avant la première pose de la connexion (la retenue, hold_traffic, quand elle a lieu, sinon up) | valeur brute de la série avant la première pose d'Orion : l'ancienne valeur que la référence du code ne doit pas laisser passer pour preuve. Depuis B61 (D-56) ce n'est plus la référence du code : up enregistre « aucun handshake » (Never) une fois le pair recréé, sans lecture, et l'appelant la prend une fois (CP-10). Depuis D-111, hold_traffic a pu recréer le pair avant la négociation : la valeur antérieure se lit alors avant cette première pose, pas entre les deux ; une référence inconnue fait échouer la preuve | affirmer que la valeur est la référence du code : la référence du code (Never ou Unknown) n'est ni lue sur le noyau ni journalisée ; dire que le noyau a abandonné la session antérieure : seule la série INS-02 après la pose (CE-04) le montre |
| `Q-11` | HandshakeReadByOrion | CK-OR-MONO | INS-05 | la seconde dans le journal (« handshake WireGuard obtenu en N s ») ; relecture toutes les 250 ms | borne de l'instant où Orion juge la preuve acquise ; ordre avec l'envoi de la confirmation ; la première lecture de la boucle suit la prise de la référence sans attente | dater la preuve à mieux que la seconde ; la valeur lue par Orion n'est pas journalisée |
| `LQ-01-01` | OrionInstallCallIssued | CK-OR-WALL | INS-05 | horodatage du journal d'Orion (format à relever) | borne de l'appel de pose d'Orion par le journal de négociation | dater l'effet réel de la pose côté Orion : l'effet du netlink n'est pas lu |
| `LQ-01-02` | OrionInstallReturned | CK-OR-WALL | INS-05 | horodatage du journal d'Orion ; borne haute seulement | borne haute du retour de up | dater le retour de up : aucun message ne le marque |
| `LQ-01-03` | ConfirmationSent | CK-OR-WALL | INS-05 | horodatage du journal d'Orion ; borne basse seulement, borne haute par Q-09 | ordre : la confirmation part après la preuve du handshake côté Orion | dater l'envoi ; le journal précède l'envoi |
| `LQ-01-04` | OrionDeclaredUp | CK-OR-WALL | INS-05 | horodatage du journal d'Orion | ordre : Orion déclare la fin après le retour de confirm(), qui vérifie le commit signé | dire que la gateway a validé avant ce message sans lire LQ-01-05 |
| `LQ-01-05` | SlotCommittedLogically | CK-GW-WALL | INS-04 | horodatage du journal de heliosd | ordre : le commit gateway suit la preuve (Q-09) et la relecture de confiance du client (D-12), et précède la déclaration d'Orion | dire que la signature est partie : le message précède l'envoi de la signature |

### 2.2 Ordres que la trace peut ou ne peut pas établir

Les instants de pose, de handshake et d'observation restent distincts (`ETAT-03`) : un ordre qui les croise est un encadrement (`bracket`), jamais une égalité, et nomme l'intervalle déclaré quand il en faut un (`IR-03`).

| Ordre | Genre | Chaîne | Conclut | Ne conclut pas | Intervalle |
| --- | --- | --- | --- | --- | --- |
| `OR-01` | exact | Q-01 → Q-03 | l'appel de pose gateway précède son acquittement (même hôte, même horloge CK-GW-WALL) | que le noyau applique le PSK entre les deux (IFC-04.c11 non établie par le journal) | - |
| `OR-02` | bracket | Q-01 → Q-02 → Q-03 | l'effet de la pose est encadré par l'appel (Q-01) et la première lecture du candidat dans le noyau (Q-02) | l'instant exact de l'effet ; si Q-02 précède Q-03, l'effet précède l'acquittement (cas IFC-04.c10 de la lecture permissive) | - |
| `OR-03` | bracket | Q-03 → Q-04 → Q-05 → Q-06 | la référence gateway est lue après l'acquittement de la pose ; l'initiation d'un handshake de preuve la suit ou non (à lire sur Q-05) | qu'un message 1 antérieur à LQ-01-01 est celui du candidat (le pair de retenue peut en émettre, CP-11) ; qu'un handshake publié après Q-04 est fait avec le candidat : la trace ne voit pas le PSK utilisé ; seule la contre-épreuve CE-01 (PSK différents) le met à l'épreuve | LINT-01-01 |
| `OR-04` | bracket | Q-10 → LQ-01-01 → LQ-01-02 → Q-05 → Q-06 → Q-11 | côté Orion : valeur de la série avant la pose (Q-10), appel de pose, retour de up, handshake sur le fil, preuve lue ; chaque borne est un encadrement ; la référence du code (Never) est établie pendant up, entre LQ-01-01 et LQ-01-02, sans trace | la distance entre le retour de up et l'effet réel du netlink ; le délai entre l'achèvement du handshake et sa publication sans INT-02 ; la valeur de la référence du code, ni lue ni journalisée | - |
| `OR-05` | bracket | Q-11 → LQ-01-03 → Q-09 → LQ-01-05 → LQ-01-04 | la confirmation part après la preuve d'Orion, est lue par la gateway, validée, puis Orion déclare la fin | que la gateway a vu le handshake avant la confirmation ; la lecture gateway est un test de progression (Q-04 contre Q-07) et non une horloge | LINT-01-02 |
| `OR-06` | bracket | Q-06 → Q-08 → Q-09 | la valeur publiée est lue avant le test de preuve de la gateway, ou ne l'est pas (délai de publication borné) | le délai de publication sans pont d'horloge (MH-01) | INT-02 |
| `OR-07` | bracket | Q-03 → Q-05 → Q-11 → LQ-01-03 → LQ-01-04 | chaîne attendue côté Orion : pose acquittée à la gateway, handshake vu sur le fil, preuve lue par Orion, confirmation envoyée, fin déclarée | que le handshake de la chaîne a été fait avec le candidat ; ni la distance entre l'effet réel de la pose et le premier message 1 ; l'ordre entre hôtes sans le pont d'horloge MH-01 | LINT-01-01 |

### 2.3 Ce qu'EXP-PLAN ne définit pas et que ce lot définit localement

Manques d'EXP-PLAN, à signaler au coordinateur (le plan n'est pas modifié) :

- `G-01` : EXP-PLAN ne connaît pas la famille d'instants « confirmation » (envoi de la confirmation par Orion, validation par la gateway, déclaration de fin par Orion) : la brique exigée par AUT-03 et par l'ordre pose, handshake, confirmation. Définie ici par les genres locaux orion_confirm_sent, gw_commit et orion_declared et par les grandeurs locales LQ-01-03, LQ-01-04 et LQ-01-05.
- `G-02` : MH-01 d'EXP-PLAN ne couvre que l'écart d'horloge entre hôtes ; aucune hypothèse de mesure d'EXP-PLAN ne relie l'horloge monotone d'Orion (CK-OR-MONO) à son horloge murale (CK-OR-WALL) sur un même hôte. Pont local LMH-01-01 défini ici ; à signaler au coordinateur.
- `G-03` : Aucun intervalle d'EXP-PLAN ne relie pose, handshake et confirmation (INT-01 à INT-03 sont gateway : pose, publication). Trois intervalles locaux (LINT-01-01 à LINT-01-03) portent les durées de ce lot.
- `G-04` : host.rs de defguard_wireguard_rs 0.12.6 (fusion de l'entrée d'un même pair en plusieurs messages, valeur maximale du dernier handshake) n'est pas dans la portée de TP-01 ; il est lu ici (sha256 consigné dans third_party_reads).
- `G-05` : EXP-PLAN définit Q-10 comme la valeur de référence prise par Orion avant la pose (relevée juste avant backend.up) et en tire la ligne « Côté Orion » de son tableau des écarts : depuis B61 (D-56, fusion 42ab5f0e) le code n'a plus cette lecture. La référence d'Orion est établie à la pose (up enregistre « aucun handshake », Never) et prise une fois par take_pose_reference. Q-10 est gardée (série INS-02), mais prise avant la première pose de la connexion, retenue comprise (D-111 : juste avant up elle vaudrait zéro), et son rôle change : elle donne l'ancienne valeur que le code ne doit pas laisser passer pour preuve, non la référence du code, qui n'est ni lue ni journalisée. La note de Q-10 et de Q-13 dans exp-plan.yaml et la ligne « Côté Orion » d'EXP-PLAN.md sont à réviser par leur propriétaire ; EXP-PLAN n'est pas modifié ici. L'événement OrionPoseReferenceTaken, hérité d'EXP-PLAN et de events.yaml, ne se lit plus « référence prise avant up » : ici il date seulement la valeur de série d'avant la pose ; il n'est pas renommé (EXP-PLAN hors périmètre).

Délégation, qui n'est pas un manque : `DL-01` (`exp-plan.yaml` l. 279) : EXP-PLAN délègue explicitement à EXP-01 et EXP-02 la définition des événements d'Orion OrionInstallCallIssued (mode none, « à définir par EXP-01 et EXP-02 », journal d'Orion à relire). Définis ici par `LQ-01-01` et `LQ-01-02`, encadrés par le journal d'Orion.

Pont d'horloge local : `LMH-01-01` : dans un même processus Orion, une paire de lectures rapprochées (Instant::now puis SystemTime::now) relevée au début de l'essai et à sa fin, journalisée ; l'écart entre les deux lectures de la paire borne l'erreur de rapprochement, et la dérive entre les deux paires est consignée. Il ne vaut que sur un seul hôte ; MH-01 ne couvre que les écarts entre hôtes.

Genres d'instant locaux : `orion_confirm_sent` (famille `confirmation`, événement ConfirmationSent), `gw_commit` (famille `confirmation`, événement SlotCommittedLogically), `orion_declared` (famille `confirmation`, événement OrionDeclaredUp).

Grandeurs locales :

| Grandeur | Nom | Genre | Horloge | Instrument | Plateforme | Observabilité | Note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `LQ-01-01` | instant de l'appel de pose côté Orion (installation du PSK négocié par up) | pose_call | CK-OR-WALL | INS-05 | PLT-LINUX | bracket | aucun message ne marque l'appel : borne basse = journal « négociation n/3 : PSK négocié … installation puis attente » (negotiation.rs, negotiate_and_mount), borne haute = premier message de up qui suit cette ligne (« interface … déjà montée » ou « montée », wireguard.rs) ; hold_traffic a pu émettre les siens avant ; format du journal à relever |
| `LQ-01-02` | instant du retour de up côté Orion | pose_ack | CK-OR-WALL | INS-05 | PLT-LINUX | bracket | aucun message ne marque le retour de up ; borne haute = le journal « handshake WireGuard obtenu en N s » (negotiation.rs) ; la pose d'Orion (Pose::now, pris après le retour de up et la prise de la référence) n'est pas journalisée |
| `LQ-01-03` | instant de l'envoi de la confirmation par Orion | orion_confirm_sent | CK-OR-WALL | INS-05 | PLT-LINUX | bracket | le journal « handshake WireGuard obtenu en N s — envoi de la confirmation » est émis avant l'envoi (negotiation.rs) : borne basse ; borne haute = arrivée à la gateway (Q-09) |
| `LQ-01-04` | instant où Orion déclare la négociation terminée | orion_declared | CK-OR-WALL | INS-05 | PLT-LINUX | direct | journal « négociation confirmée … tunnel établi » puis événement d'état Up (negotiation.rs), après le retour de confirm() qui vérifie le commit |
| `LQ-01-05` | instant de la validation du commit par la gateway | gw_commit | CK-GW-WALL | INS-04 | PLT-LINUX | direct | journal info « key negotiation committed: the floor is persisted and the slot is final » (protocol.rs, CP-09), après la relecture de confiance (D-12), le plancher durable et avant la signature renvoyée |

Intervalles locaux :

| Intervalle | Nom | De | À | Pont | Note |
| --- | --- | --- | --- | --- | --- |
| `LINT-01-01` | délai entre l'acquittement de la pose gateway et l'initiation du handshake | Q-03 | Q-05 | MH-01 | pose puis handshake : deux familles, donc intervalle déclaré ; Q-03 sur CK-GW-WALL, Q-05 sur CK-CAP : même hôte exigé, sinon pont mesuré ; Q-05 est le premier message 1 postérieur à LQ-01-01, le pair de retenue pouvant en émettre avant (CP-11) |
| `LINT-01-02` | délai entre la lecture de la preuve par Orion et l'envoi de la confirmation | Q-11 | LQ-01-03 | LMH-01-01 | observation puis confirmation ; Q-11 est sur CK-OR-MONO et LQ-01-03 sur CK-OR-WALL : durée monotone contre instant mural, rapprochement par le pont de l'instrument |
| `LINT-01-03` | délai entre l'envoi de la confirmation par Orion et la validation du commit par la gateway | LQ-01-03 | LQ-01-05 | MH-01 | deux hôtes si la gateway est distante : écart d'horloge mesuré avant et après (MH-01) |

Conversions d'unité :

| Conversion | De | Vers | Facteur (ns par unité) | Décalage (100 ns) | Zéro | Note |
| --- | --- | --- | --- | --- | --- | --- |
| `CV-01` | secondes (i64) et nanosecondes (i64) du message netlink | nanosecondes depuis 1970-01-01 UTC | 1000000000 | 0 | pair sans handshake : l'époque Unix, filtrée par la gateway (kernel.rs l. 297) et par Orion (wireguard.rs, CP-15) | peer.rs l. 136 : secondes converties en u64 sans contrôle de signe, nanosecondes additionnées avec saturation ; un i64 négatif devient une très grande durée (lu, non mesuré) |

## 3. Chemin dans le code

Lu au SHA de baseline `66eac551d6ee4f4933dc7bbb74f1e8fdbccaa7d3` (réexamen de B47 ; livré par B46 à `2e6ebf2e`) ; chaque ligne est revérifiée par le validateur (fichier, ligne, symbole à ±3 lignes).

**Réexamen de B63 (2026-12-28).** Lignes du chemin du code tenues à jour par suivi du diff, en dernier sur `e53942de` (Helios 6.11.34). Réexamen de B63 (2026-12-28) à cette révision : réécrits CP-08 (départ du client, D-204), CP-11, CP-16 et CP-19 (pose d'Orion : hold_traffic, puis trois cas de up ; D-111, ECA-59, D-190) ; les renvois « l. N » vers les fichiers du dépôt sont remplacés par le point CP ou la fonction. Le reste du texte vaut à la base ci-dessus. Relectures : formal/governance/gov-review/reancrage-2026-12-27.md et formal/governance/gov-review/exp-reex-2026-12-28.md.

| Point | Côté | Fichier et ligne | Symbole | Rôle |
| --- | --- | --- | --- | --- |
| `CP-01` | gateway | `crates/heliosd/src/orchestrator/data_plane.rs` l. 301 | `pub(super) async fn install_peer_psk` | pose : met le PSK du pair à jour en mémoire puis écrit ce seul pair |
| `CP-02` | gateway | `crates/heliosd/src/orchestrator/data_plane.rs` l. 412 | `wg.configure_peer(&peer)` | l'appel backend de pose ; plus de sync_peers depuis 320e328e (la clause IFC-04.c12 le dit encore : écart de référentiel, hors périmètre) |
| `CP-03` | gateway | `crates/heliosd/src/orchestrator/data_plane.rs` l. 430 | `peer PSK slot` | journal info de l'acquittement (Q-03), émis après le retour de configure_peer |
| `CP-04` | gateway | `crates/heliosd/src/key_negotiation/transaction.rs` l. 1322 | `self.install(` | install_candidate : après la garde de propriété du slot (génération réservée et transaction propriétaire, D-08), pose sous le verrou de l'état, avant la réponse au client |
| `CP-05` | gateway | `crates/heliosd/src/key_negotiation/transaction.rs` l. 1333 | `let handshake_at_pose` | lecture de référence (Q-04) par observe_handshake juste après la pose ; Ok(None) vaut « aucun handshake enregistré » ; la valeur est gardée dans l'enregistrement de transaction, sans journal ; une lecture en échec refuse la négociation (journal « could not be read after posing ») et l'appelant défait la pose par abandon sous la génération réservée |
| `CP-06` | gateway | `crates/heliosd/src/orchestrator/observation.rs` l. 58 | `wg.peers().await` | réponse à une demande d'observation : une lecture complète de l'interface, valeur brute du dernier handshake |
| `CP-07` | gateway | `crates/helios-wireguard/src/kernel.rs` l. 297 | `last_handshake: p.last_handshake.filter` | filtre contre l'époque Unix ; read_interface_data de defguard (netlink get_host) |
| `CP-08` | gateway | `crates/heliosd/src/key_negotiation/protocol.rs` l. 658 | `let proven = match` | test de progression : (_, None) faux, (None, Some) vrai (aucun handshake enregistré à la pose), (Some a, Some b) vrai si b > a ; relecture jusqu'à l'échéance de 45 s ; inchangé côté gateway par D-56 ; depuis D-204 le départ du client arrête aussi l'attente, après une dernière lecture |
| `CP-09` | gateway | `crates/heliosd/src/key_negotiation/protocol.rs` l. 902 | `key negotiation committed` | journal info du commit (LQ-01-05), après la relecture de confiance (CP-17) et le plancher durable |
| `CP-10` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 825 | `let reference = backend.take_pose_reference()` | référence d'Orion : prise une seule fois, juste après le retour de up, de ce que la pose a enregistré (HandshakeReading : Unknown, Never ou At) ; aucune lecture du noyau entre up et cette prise ; Q-10 n'est plus la référence du code (G-05) |
| `CP-11` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 815 | `.up(negotiated_profile` | pose d'Orion : up, pas rekey_peer ; candidate_going_up est levé avant l'appel. Une connexion appelle d'abord hold_traffic, une fois, avant la première tentative, sauf si l'adaptateur est monté et qu'un reçu ml_kem du même profil et des mêmes allowed_ips est tenu ; en static_psk il n'y a jamais de reçu, la retenue est donc rejouée à chaque connexion. L'adaptateur est alors monté avec le pair du profil sous une clé que personne ne partage (ADR-001 §3 bis, D-111) ; up trouve donc en général une interface déjà portée. Trois cas : interface déjà portée telle que le profil la veut : replace_peer seul ; sinon, sous Linux, replace_peer_only si le noyau montre que seul le pair change ; sinon configure_interface, sous routes de garde (ECA-59, D-190). Puis enregistrement de la référence « aucun handshake » et configure_peer_routing |
| `CP-12` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 878 | `pub(super) async fn wait_for_new_handshake` | attente toutes les 250 ms, jusqu'à l'échéance de 45 s, d'une lecture Some : preuve si la référence est Never (toute valeur non nulle) ou At(précédente) et la valeur strictement supérieure ; une référence Unknown échoue aussitôt, sans lecture ; une lecture en échec ou Ok(None) ne prouve rien |
| `CP-13` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 747 | `negotiated.confirm()` | envoi de la confirmation, après le journal « handshake WireGuard obtenu » |
| `CP-14` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 425 | `TunnelState::Up` | déclaration d'Orion (LQ-01-04) après vérification du commit |
| `CP-15` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 2172 | `async fn last_handshake` | lecture d'Orion : read_interface_data ; Ok(None) tant que le pair n'est pas fixé en mémoire, pour un pair absent de l'interface et pour l'époque Unix ; la boucle d'attente ne prend jamais Ok(None) pour une preuve |
| `CP-16` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 1843 | `api.configure_interface(&config)` | sous Linux, remplace les pairs de l'interface par le pair du profil (netlink SetDevice avec ReplacePeers, puis set_peer) ; ce n'est plus que le troisième cas de CP-11, l'interface étant à configurer. Dans les deux autres, le pair est retiré (remove_peer) puis réécrit (configure_peer) : dans les trois, un pair neuf fonde la référence « aucun handshake » |
| `CP-17` | gateway | `crates/heliosd/src/key_negotiation/protocol.rs` l. 775 | `.client_trust_holds(&certificate_sha256` | relecture de la confiance du client au commit (D-12), après la preuve (CP-08) et avant le plancher durable : un certificat expiré, révoqué ou plus admis refuse la confirmation même prouvée ; aucun effet durable, l'appelant défait le candidat |
| `CP-18` | orion | `crates/orion-core/src/backend/negotiation.rs` l. 799 | `pub(super) async fn pose_and_await_proof` | pose puis attente de la preuve : candidate_going_up, up, prise de la référence, Pose::now (instant de pose pris après le retour de up), attente ; le message d'échec dit « within 45 s » même pour un échec immédiat sur référence inconnue |
| `CP-19` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 1877 | `*self.pose_reference() = Some(HandshakeReading::Never)` | up enregistre « aucun handshake » une fois le pair recréé (les trois cas de CP-11) et avant configure_peer_routing, sans lecture : la référence est établie à la pose par construction ; la prémisse qu'un pair recréé n'a aucun handshake relève du noyau (TP-04 non lu), prémisse éprouvée par CE-04 |
| `CP-20` | orion | `crates/orion-core/src/backend/wireguard.rs` l. 2204 | `fn take_pose_reference` | prise unique (take) de la référence enregistrée ; rien d'enregistré vaut Unknown ; down l'oublie |
| `CP-21` | orion | `crates/orion-core/src/backend/mod.rs` l. 220 | `fn take_pose_reference` | défaut du trait VpnBackend : Unknown, donc échec fermé pour un backend qui n'enregistre rien (le dry-run enregistre Never) |
| `CP-22` | orion | `crates/orion-core/src/backend/slot_renewal.rs` l. 332 | `pub(super) async fn rekey_and_await_proof` | renouvellement de slot : rekey_peer (Linux : replace_peer, soit remove_peer puis configure_peer, qui enregistre Never), même prise unique et même attente ; hors du chemin de négociation mesuré par ce lot, relevé pour EXP-03 |

**Ce que l'API du backend expose de l'état du pair (lu).** `defguard_wireguard_rs` 0.12.6, `read_interface_data` (`wgapi_linux.rs`
l. 163) lit toute l'interface par un `GET_DEVICE` netlink en dump (`netlink.rs` l. 368) ; pour chaque pair il restitue la clé
publique, le PSK, le point d'extrémité, le keep-alive, les IP autorisées, les octets reçus et émis et **un seul** horodatage de
handshake : un couple secondes et nanosecondes (deux `i64`, `netlink-packet-wireguard` 0.5.1, `peer.rs` l. 88), converti en
`SystemTime` par `peer.rs` l. 136 (secondes prises comme `u64` sans contrôle de signe, nanosecondes ajoutées). Quand l'entrée d'un
pair est répartie sur plusieurs messages, `host.rs` l. 196 retient le **maximum** du dernier handshake et additionne les compteurs.
L'API n'expose ni provenance du handshake, ni PSK utilisé, ni début de handshake, ni séquence : la gateway ne voit qu'une valeur
brute par pair (`IFC-04.c1`). Côté gateway, `kernel.rs` l. 297 ramène l'époque Unix à « jamais » ; Orion fait de même
(`wireguard.rs` l. 2172). La gateway compare deux lectures (`protocol.rs` l. 658) : progression stricte, ou présence d'une valeur
là où la référence était absente. La **pose** n'est pas lue en retour : `configure_peer` (`netlink.rs` l. 408) envoie un
`SetDevice` sans `ReplacePeers` ; l'effet réel sur la session est dans le module noyau (non lu, TP-04). La pose d'Orion passe
par `up`, qui recrée le pair de trois façons (`CP-11`) : `remove_peer` puis `configure_peer` quand l'interface porte déjà le
reste, ce qui est le cas général après `hold_traffic`, ou `configure_interface`, dont `set_host` (`netlink.rs` l. 393) envoie
`ReplacePeers` puis réécrit chaque pair. Les trois diffèrent de la pose de la gateway. Depuis B61 (D-56), c'est ce pair recréé qui fonde la référence d'Orion : `up` enregistre « aucun handshake » (`CP-19`) sans lire l'interface ; que le noyau supprime alors la session du pair remplacé n'est pas lu (TP-04) et reste l'hypothèse que `CE-04` éprouve. Le renouvellement retire puis réécrit le pair (`delete_peer`, `netlink.rs` l. 418, `TPR-09`) et enregistre la même référence ; `create_interface` (`netlink.rs` l. 223, `TPR-08`) tolère une interface déjà montée, donc la variante (c) de `S-03` est atteignable. Point à ne pas perdre : `last_handshake` est `None` si le noyau n'envoie pas l'attribut, et
l'époque Unix s'il envoie zéro ; la gateway et Orion traitent les deux comme « jamais » (`kernel.rs`, `wireguard.rs`).

### 3.1 Sources tierces lues

| Lecture | Source | Version | Fichier et ligne | sha256 du fichier | Ce qui est lu |
| --- | --- | --- | --- | --- | --- |
| `TPR-01` | TP-01 | 0.12.6 | `wgapi_linux.rs` l. 163 | `0a4c052ab0546ded3166f637993f4d7652add7f30782701b8aef8ca10189f98f` | appelle netlink::get_host : un seul message GET_DEVICE en dump, aucune lecture de la session |
| `TPR-02` | TP-01 | 0.12.6 | `netlink.rs` l. 368 | `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60` | dump de l'interface : plusieurs messages possibles, concaténés par append_nlas |
| `TPR-03` | TP-01 | 0.12.6 | `netlink.rs` l. 393 | `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60` | SetDevice avec l'indicateur ReplacePeers (host.rs l. 239), puis set_peer pour chaque pair : l'un des trois cas de la pose d'Orion (CP-11), celui où l'interface est à configurer |
| `TPR-04` | TP-01 | 0.12.6 | `netlink.rs` l. 408 | `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60` | SetDevice sur un pair, sans ReplacePeers : la pose gateway met le pair à jour ; l'effet sur la session est dans le noyau, non lu |
| `TPR-05` | TP-01 | 0.12.6 | `peer.rs` l. 136 | `e8393298950434a749d30b39b9424e3e8ca0618fcbdf0f469a004c4d62d0debf` | secondes (i64 converti en u64) et nanosecondes ajoutées à l'époque Unix : une valeur négative devient une durée énorme, saturée |
| `TPR-06` | TP-02 | 0.5.1 | `peer.rs` l. 88 | `3d44d3c71d6ddaddb272a6e085d72a2c87e210496786aeef874939606b319777` | deux i64 : secondes et nanosecondes (16 octets, attribut WGPEER_A_LAST_HANDSHAKE_TIME, l. 133) |
| `TPR-07` | TP-01 | 0.12.6 | `host.rs` l. 196 | `79c05e6906702d07e79971372aca1f49cd521da5a7736b8b83bb3741636e4067` | si l'entrée d'un pair est coupée en plusieurs messages, le dernier handshake retenu est le maximum et les compteurs s'additionnent (G-04) |
| `TPR-08` | TP-01 | 0.12.6 | `netlink.rs` l. 223 | `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60` | NLM_F_EXCL ; FileAlreadyExists est rendu Ok : un processus Orion neuf peut rappeler up sur une interface déjà montée, donc la variante (c) de S-03 est atteignable, si l'interface a survécu au moteur (CE-04) ; create_interface elle-même ne touche ni l'interface ni ses pairs |
| `TPR-09` | TP-01 | 0.12.6 | `netlink.rs` l. 418 | `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60` | SetDevice de retrait d'un pair (remove_peer de wgapi_linux.rs l. 150) : le renouvellement d'Orion retire puis réécrit le pair, qui est donc neuf ; l'effet sur la session est dans le noyau, non lu |

Sources **non lues** : TP-04 (module noyau WireGuard : horloge de l'horodatage, résolution, domaine temporel, effet de configure_peer sur la session, publication d'un handshake déjà achevé) : non lu : à vérifier sur la cible. TP-06 (wireguard-tools (wg show latest-handshakes) : format déduit de scripts/target_campaign.py, non lu) : non lu : à vérifier.

### 3.2 Écarts relevés en lisant le code

- `IFC-04.c7`, `IFC-04.c12` et `IFC-04-implementation` décrivent encore une pose par `sync_peers` (`IFC-04.c7` dit en outre que la gateway lit sa référence avant la dérivation du PSK et qu'Orion prend la sienne avant `backend.up`, ce que ni le code ni le contrat ne disent plus) ; le code pose le seul pair par `configure_peer` (commit `320e328e`) et lit la référence après la pose. Écart de référentiel signalé par B46, noté par B61 (`B61.md` §6) et non corrigé : hors périmètre.
- Levé : `NEGOCIATION-DE-CLE-V5.md` §11.2 ne parle plus d'un *watcher* (reste de `D-01`, fiche fusionnée en `42ab5f0e`, commit `2731f505`) ; le code compare deux valeurs brutes, ce que le contrat dit.
- Levé par B61 (`D-56`, commits : code d'Orion `19c7dca0`, `b12dcbca`, `22808aa7` ; contrat `9b3593e0`, `208e772b`, `27e6b594`, `1d6371b0`, `fcd55d2f` ; fusion `42ab5f0e`) : la référence d'Orion valait `None` tant que le pair n'était pas fixé en mémoire du processus et `wait_for_new_handshake` acceptait alors toute valeur non nulle (`reference.is_none_or`) ; un handshake antérieur sur une interface déjà montée pouvait passer pour la preuve (constat de B46, `CE-04`). Le code distingue désormais `Unknown`, `Never` et `At` ; la référence est établie à la pose, une référence inconnue fait échouer la preuve, et le contrat énonce la règle (§11.2, « Règle de l'état initial », de `NEGOCIATION-DE-CLE-V5.md`). Ce qui reste : la règle suppose qu'un pair recréé n'a aucun handshake, fait du noyau (TP-04 non lu) que `CE-04` met à l'épreuve ; D-56 n'est pas validée sur cible (`B61.md` §6).
- Côté gateway rien n'a changé : `(None, Some(_)) => true` (`protocol.rs`, `CP-08`) lit « aucun handshake enregistré » après la pose ; le contrat le dit (même règle, §11.2).
- Nouveau chemin à observer : après la preuve et avant tout effet durable, la gateway relit la confiance du client (`D-12`, `CP-17`) ; une confirmation prouvée peut donc être refusée (certificat expiré, révoqué ou plus admis). Les protocoles d'essai nominal ne le provoquent pas ; un refus est consigné et écarte l'essai (`4.3`).
- Le message d'échec d'Orion dit « within 45 s » même quand l'échec est immédiat (référence inconnue) : un échec en moins d'une seconde ne se lit pas comme l'attente de 45 s (`CP-18`, `CE-04`).
- `D-57`, `D-125` et `D-126`, corrigées, touchaient l'observation du slot gateway : voir la précondition `PC-08`.

## 4. Protocole

Une gateway heliosd sur Linux et un client Orion headless sur Linux (build de test, jamais livré), sur une cible autorisée (AC-01 à AC-08). Les deux modes ml_kem et static_psk. Rien ne peut être joué tant qu'APPROVAL.md ne reconnaît aucune cible réelle : le banc netns (BANC-NETNS) peut éprouver un instrument (IR-05), jamais rendre un verdict.

### 4.1 Préconditions

- `PC-01` : Décision écrite du responsable reconnaissant la cible (AC-01) ; données d'essai seulement (AC-04, IR-04).
- `PC-02` : Versions relevées et consignées avant le premier essai : noyau, module WireGuard, wireguard-tools, defguard 0.12.6, netlink-packet-wireguard 0.5.1, révision Helios et Orion, empreinte des binaires (VC-02, MH-08).
- `PC-03` : Critères de réussite et d'échec, population des essais et règles de décision commités avant la première exécution ; la trace cite ce commit (VC-01).
- `PC-04` : Gateway et lecteur (INS-02, INS-03, INS-06) sur le même hôte, ou écart d'horloge mesuré avant et après chaque essai (MH-01).
- `PC-05` : Journal de heliosd au niveau debug pour Q-09 ; au moins un essai à niveau info pour en mesurer l'effet (INS-04).
- `PC-06` : Outil de capture choisi et période d'échantillonnage du lecteur fixée plus fine que la résolution cherchée (MH-03) ; INS-02 écrit (il n'existe pas dans le dépôt). La période du lecteur est plus courte que l'échange de négociation, sinon la retenue et up ne se séparent pas dans la série (S-03, CE-04).
- `PC-07` : Survie de l'accès de gestion et restauration prévues (AC-05, AC-06).
- `PC-08` : Configuration du réseau figée pendant chaque essai : aucune publication qui retire ou réadmet le pair. D-57, D-125 et D-126 sont corrigées ; une publication qui retire puis réadmet le pair pendant l'essai changerait pourtant son slot, et la comparaison des empreintes de S-06 et le slot lu par INS-03 ne seraient plus interprétables. Un essai pendant lequel une telle publication a eu lieu est écarté de la population nominale et consigné.

Population : 20 essais nominaux par mode (`ml_kem`, `static_psk`) et 10 par contre-épreuve. Choix de protocole, calqué sur les 20 renouvellements consécutifs de TESTING.md ; il n'est pas dérivé d'un calcul de puissance. Une exécution réfute une hypothèse, elle n'établit pas une propriété de course (VC-08, IMP-01).

### 4.2 Étapes et attendu écrit avant l'exécution

Le champ « Attendu » est écrit ici, avant toute exécution (`VC-01`) ; il est commité avec ce fichier et la trace devra citer ce commit.

| Étape | Phase | Action | Instruments | Grandeurs | Attendu |
| --- | --- | --- | --- | --- | --- |
| `S-01` | instrument | Éprouver les instruments (IR-05) : provoquer un handshake à un instant connu et vérifier que INS-02, INS-03 et INS-06 le voient ; n'en provoquer aucun et vérifier qu'ils en voient zéro. | INS-02, INS-03, INS-06 | Q-05, Q-06, Q-07 | Les trois instruments voient le handshake provoqué, dans une fenêtre inférieure à la période d'échantillonnage ; aucun nouveau handshake sans provocation, hors keep-alive connu (MH-07). |
| `S-02` | instrument | Relever la ligne de base : versions (PC-02), écart d'horloge, série Q-07 sans négociation pendant au moins deux périodes de keep-alive, handshakes de routine identifiés par capture (MH-07). | INS-02, INS-06 | Q-07, Q-05, Q-06 | Une série brute par pair, croissante hors remise à zéro ; chaque nouvelle valeur correspond à un message 1 capturé. |
| `S-03` | pose | Déclencher une négociation depuis Orion (mode ml_kem, puis static_psk). Relever, côté gateway, l'appel de pose, son acquittement, la première lecture du candidat dans le noyau et la valeur de référence ; côté Orion, la valeur de la série avant la pose (Q-10), l'appel de pose et son retour. La référence du code d'Orion n'est pas relevée : up l'enregistre sans la lire. | INS-04, INS-03, INS-02, INS-05 | Q-01, Q-02, Q-03, Q-04, Q-10, LQ-01-01, LQ-01-02 | Q-01 précède Q-03 ; Q-02 est dans [Q-01, première lecture après Q-03] ; la référence gateway Q-04 est lue après Q-03 et avant la réponse ; Q-10 précède LQ-01-01. Trois variantes sont jouées : (a) première pose, interface absente ; (b) reprise dans le même processus Orion (up recrée le pair) ; (c) processus Orion neuf sur une interface déjà montée qui porte un handshake antérieur (le noyau publie une valeur non nulle avant la pose), sous l'arrangement de CE-04 : sans lui le gardien retire l'interface à la mort du moteur. La série est relevée avant la connexion, entre la retenue et up, puis après up ; Q-10 est la valeur d'avant la première pose, retenue comprise. Attendu du code corrigé par B61 (D-56), écrit avant exécution : dans les trois variantes la référence d'Orion est « aucun handshake » (Never), enregistrée par up une fois le pair recréé, dans les trois cas de CP-11 ; Orion ne lit rien entre up et la prise de la référence. Pour (b) et (c), la série INS-02 doit montrer dès la première pose, celle de la retenue quand elle a lieu, donc avant LQ-01-01, une remise à zéro ou l'absence de valeur (CR-06 la consigne telle quelle), puis une valeur non nulle seulement après un message 1 capturé après LQ-01-01 ; une valeur antérieure conservée après la pose contredit la prémisse du code (voir CE-04). Attendu d'ETAT-03 pour (c) : un handshake antérieur à la pose n'est jamais une preuve. |
| `S-04` | handshake | Capturer les messages 1 et 2 et lire la série brute pendant toute la fenêtre de 45 s qui suit la pose. | INS-06, INS-02 | Q-05, Q-06, Q-07, Q-08 | Au moins un message 1 suivi d'un message 2 après LQ-01-01. Avant LQ-01-01, le pair de retenue (CP-11), sous une clé non partagée, peut émettre ses propres messages 1 ; un message 1 capturé entre les deux bornes de LQ-01-01 n'est pas attribuable et est compté à part. De plus une valeur brute strictement supérieure à la référence est lue après Q-06 dans un délai à consigner (INT-02), sans borne a priori : la borne est le résultat cherché (HC-01 b). |
| `S-05` | observation | Relever les lectures de preuve : lectures de la gateway (reads, waited_ms) et lecture d'Orion (« handshake WireGuard obtenu en N s »). | INS-04, INS-05 | Q-09, Q-11 | Orion juge la preuve acquise avant la fin du délai de 45 s ; la gateway la juge acquise à sa première lecture ou après relectures bornées par la cadence de 10 ms doublant jusqu'à 200 ms. |
| `S-06` | confirmation | Relever l'envoi de la confirmation par Orion, le commit de la gateway et la déclaration de fin d'Orion ; comparer les empreintes des PSK des deux slots (INS-03). | INS-05, INS-04, INS-03 | LQ-01-03, LQ-01-05, LQ-01-04, Q-02 | LQ-01-03 suit la lecture de preuve d'Orion (Q-11) ; LQ-01-05 suit Q-09 ; LQ-01-04 suit LQ-01-05 ; les deux empreintes sont égales. La gateway relit la confiance du client après la preuve et avant le commit (D-12, CP-17) : un refus à cette étape ne produit pas LQ-01-05 et se lit au journal « the client's trust no longer holds at the commit ». |

### 4.3 Critères de réussite et d'échec

- Réussite `CR-01` : Dans chaque essai nominal, l'ordre Q-01, Q-03, Q-04 est respecté sur l'horloge de la gateway, et une valeur de la série Q-07 strictement supérieure à la valeur de Q-04 est lue avant Q-09.
- Réussite `CR-02` : Dans chaque essai nominal, le premier message 1 capturé après LQ-01-01 précède la publication de cette valeur (Q-08), au pont d'horloge près ; les messages 1 antérieurs peuvent venir du pair de retenue (CP-11).
- Réussite `CR-03` : Dans chaque essai nominal, LQ-01-03 suit Q-11, LQ-01-05 suit LQ-01-03 et LQ-01-04 suit LQ-01-05 (ordres OR-05), au pont d'horloge près.
- Échec `CR-04` : Une confirmation d'Orion (LQ-01-03) sans message 1 capturé après le début de la pose (LQ-01-01) est un échec de l'ordre exigé par AUT-03. Si Orion confirme sur une valeur lue avant tout message 1 postérieur à LQ-01-01 (session antérieure conservée par la pose), le fait est consigné tel quel (IR-01) et qualifié (VC-04) : la référence « aucun handshake » du code suppose que la pose supprime la session.
- Échec `CR-05` : Un commit de la gateway (LQ-01-05) sans valeur de la série Q-07 strictement supérieure à Q-04 est un échec de la garde (ETAT-03).
- Échec `CR-06` : Une valeur lue plus ancienne que la précédente, ou une remise à zéro, est consignée telle quelle (IR-01) et qualifiée selon VC-04 ; elle n'est pas un échec du protocole mais elle écarte IFC-04.c3 pour la cible.

Chaque écart est qualifié conforme au contrat permissif, strict, implémentation, ou aucun (VC-04) ; un résultat favorable ne décharge pas H-ETAT03 sans mesure sur cible (DEC-12). Un refus du commit par la gateway pour confiance du client non tenue (D-12) est consigné tel quel et écarte l'essai de la population nominale : il ne dit rien du handshake.

### 4.4 Contre-épreuves

Chaque contre-épreuve est un essai où la propriété doit échouer ; l'instrument doit le voir (`IR-05`, `VC-05`), sinon la mesure n'est pas recevable.

| Contre-épreuve | Mutation | Instruments | Échec attendu |
| --- | --- | --- | --- |
| `CE-01` | Mode static_psk avec un PSK de profil différent de celui du pair déclaré sur la gateway (données d'essai, configuration seule, aucune modification du code). | INS-06, INS-02, INS-04, INS-05 | Sous Noise IKpsk2 le PSK n'est mélangé qu'à la fin du message 2 : le répondeur ne peut pas détecter la divergence en recevant le message 1 et peut donc émettre un message 2 ; l'apparition d'un message 2 ne rend pas l'essai irrecevable. Attendu : l'initiateur (Orion) ne peut pas authentifier ce message 2 et le rejette ; aucune donnée de transport n'est échangée ; aucune confirmation n'est envoyée (la gateway n'a donc rien à refuser) et aucun commit n'a lieu ; Orion échoue après 45 s. Hypothèse à vérifier, non un fait : le répondeur n'enregistre un handshake qu'à la réception de données de transport, de sorte qu'aucune valeur nouvelle n'est publiée ; la valeur de dernier handshake de chaque côté est à vérifier et à consigner telle que lue (IR-01), sans trancher d'avance. L'essai est irrecevable seulement si l'instrument ne voit pas le message 1 (IR-05). Le mode ml_kem n'a pas de mutation équivalente sans modifier le code : ce manque est dit. |
| `CE-02` | Provoquer un handshake avec l'ancien PSK juste avant l'appel de pose gateway (trafic de données et attente d'un keep-alive), par une voie sans retenue : un renouvellement de slot, ou une reconnexion ml_kem du même profil sur un adaptateur gardé avec son reçu (CP-11). Une connexion avec retenue a déjà retiré l'ancien PSK d'Orion et ne peut pas produire ce handshake. But : éprouver la correction de D-03 (fenêtre de l'ancien PSK, corrigée hors campagne sur main). | INS-06, INS-02, INS-04 | Si le noyau publie après Q-04 la valeur d'un handshake commencé avant l'effet de la pose, la série montre une valeur supérieure à Q-04 sans message 1 postérieur à Q-02 : le contrat IFC-04-implementation est alors atteint en fait. Le résultat est qualifié (VC-04) ; l'absence d'occurrence sur la population ne l'exclut pas (VC-08). |
| `CE-03` | Rejouer un essai nominal sans lecteur INS-02 (INS-01 et la capture seulement), puis comparer les séries (MH-02). | INS-01, INS-06 | Les messages 1 et 2 capturés et les secondes de latest-handshakes sont les mêmes à la période près ; une différence invalide la mesure avec lecteur. |
| `CE-04` | Processus Orion neuf sur une interface déjà montée qui porte un handshake antérieur à la pose : tuer de force (SIGKILL) le gardien d'Orion d'abord, puis le moteur : le gardien, qui a son propre groupe de processus, retire sinon l'interface à la mort du moteur (contrat, « Si Orion meurt ») ; vérifier que l'interface et le handshake antérieur sont restés, faute de quoi l'essai est écarté, relancer Orion et négocier en static_psk avec un PSK de profil différent de celui du pair, de sorte qu'aucun handshake neuf ne puisse aboutir. | INS-06, INS-02, INS-05, INS-04 | Attendu du code corrigé par B61 (D-56), écrit avant exécution ; rien n'est observé. Le code enregistre « aucun handshake » (Never) à la pose : la pose recrée le pair (hold_traffic d'abord, puis up ; les trois cas de CP-11) et la référence n'est plus lue, donc plus ignorée. Exigé par ETAT-03 : une valeur de handshake antérieure à la pose n'est jamais une preuve. Attendu : (1) la série INS-02 (Q-07) ne montre plus, après l'appel de pose, la valeur antérieure : remise à zéro ou absence de valeur, parce que le pair neuf n'a aucun handshake ; (2) le PSK du profil diffère de celui de la gateway, aucun message 2 ne peut être authentifié, aucune valeur non nulle ne revient ; (3) Orion échoue après 45 s (« no WireGuard handshake succeeded … within 45 s »), sans confirmation (LQ-01-03 absent) ni commit (LQ-01-05 absent). L'attribution demande trois relevés de la série : avant la connexion, entre la retenue (hold_traffic) et up, puis après up. C'est la retenue qui retire la première la valeur antérieure ; si elle survit à la retenue et disparaît après up, les deux poses n'ont pas le même effet, à consigner. La connexion joue jusqu'à trois tentatives de 45 s, séparées de onze secondes, puis retire l'adaptateur. Deux issues non nominales se distinguent. Un échec en moins d'une seconde, sans attente, est une référence inconnue (échec fermé, wait_for_new_handshake, CP-12), donc une pose qui n'a rien enregistré : non attendu ici, bien que le message dise « within 45 s ». Une confirmation envoyée sur la valeur antérieure montre que la session antérieure a survécu à la pose : la prémisse « un pair recréé n'a aucun handshake » est alors fausse sur cette cible (module noyau non lu, TP-04 : à vérifier), le code corrigé échoue cette contre-épreuve, et le fait est à qualifier (VC-04) et à signaler ; l'essai reste recevable si INS-02 voit la valeur antérieure (IR-05). Constat de B46 levé : la référence d'Orion n'est plus None (D-56, fiche fusionnée en 42ab5f0e). Côté gateway rien n'a changé : (None, Some(_)) => true (protocol.rs, CP-08) lit « aucun handshake enregistré » après la pose, observable par Q-04 et Q-07 ; le handshake en vol relève de CE-02. Portée de CE-04 : elle éprouve la prémisse du noyau (ou du pilote) selon laquelle un pair recréé n'a aucun handshake, non la logique de preuve d'Orion ; une régression du code (référence Unknown acceptée, référence lue avant la pose) ne change aucune sortie observable ici. Les gardes de D-56 contre ces régressions sont les tests unitaires de la fiche (a_prior_handshake_on_an_up_interface_does_not_prove_the_pose, an_unknown_reference_fails_the_proof, the_wait_refuses_an_unknown_reference_whatever_the_handshake, a_re_registration_records_a_never_reference, a_re_registered_peer_proves_only_a_handshake_after_the_rekey), non ce protocole. |

### 4.5 Reproduction par un tiers

Un tiers rejoue avec : la liste des versions de PC-02, le commit des critères (PC-03), les commandes de capture et de lecture, le nombre d'essais de population, la période d'échantillonnage, la graine éventuelle des délais. Traces, journaux et captures archivés hors dépôt avec leur SHA-256 (VC-07, AC-08). Artefacts requis : versions, commit-des-criteres, commandes, population, periode, sha256-des-traces.

## 5. Trace attendue

Format : une ligne JSON par événement, UTF-8, un fichier par essai. Horloge de référence : chaque ligne porte l'horloge de sa grandeur (champ clock) ; aucun instant n'est converti vers une autre horloge dans la trace brute ; le pont d'horloge MH-01 est consigné à part (champ bridge_ns) ; l'horloge de référence de la lecture d'une série est CK-OBS.

| Champ | Type | Note |
| --- | --- | --- |
| `run_id` | texte | identifiant de l'exécution |
| `trial` | entier | numéro d'essai dans la population |
| `origin` | mesuré ou synthétique | « measured » seulement pour une trace issue d'une exécution ; « synthetic » pour tout exemple |
| `platform` | texte | PLT-LINUX |
| `peer` | texte | clé publique abrégée (8 caractères) |
| `txid` | texte | identifiant de transaction abrégé quand le journal le donne |
| `event` | texte | identifiant d'événement du référentiel |
| `quantity` | texte | Q-xx ou LQ-01-xx ; une ligne ne porte qu'une grandeur |
| `family` | texte | une famille : pose, handshake, publication, observation ou confirmation ; celle de la grandeur |
| `clock` | texte | CK-xx de la grandeur |
| `t` | texte | instant sur l'horloge déclarée (ISO 8601 UTC avec nanosecondes pour une horloge murale, nanosecondes depuis le début de l'essai pour une horloge monotone) |
| `unit` | texte | unité de value_raw |
| `value_raw` | texte | valeur brute telle que lue (secondes et nanosecondes, sans filtre) ; vide pour un événement sans valeur |
| `psk_fingerprint` | texte | 12 caractères de SHA-256 ; jamais le PSK (IR-04) |
| `instrument` | texte | INS-xx |
| `source_ref` | texte | ligne de journal ou numéro de trame |

Types d'événement (une grandeur, une famille, une horloge) :

| Grandeur | Événement | Famille | Horloge |
| --- | --- | --- | --- |
| `Q-01` | InstallCallIssued | pose | CK-GW-WALL |
| `Q-02` | InstallEffectApplied | pose | CK-OBS |
| `Q-03` | InstallAcknowledged | pose | CK-GW-WALL |
| `Q-04` | ReferenceObservationRead | observation | CK-DRV-LINUX |
| `Q-05` | HandshakeStarted | handshake | CK-CAP |
| `Q-06` | HandshakeCompleted | handshake | CK-CAP |
| `Q-07` | HandshakePublished | publication | CK-DRV-LINUX |
| `Q-08` | HandshakePublished | publication | CK-OBS |
| `Q-09` | HandshakeReadByGateway | observation | CK-GW-MONO |
| `Q-10` | OrionPoseReferenceTaken | observation | CK-OR-WALL |
| `Q-11` | HandshakeReadByOrion | observation | CK-OR-MONO |
| `LQ-01-01` | OrionInstallCallIssued | pose | CK-OR-WALL |
| `LQ-01-02` | OrionInstallReturned | pose | CK-OR-WALL |
| `LQ-01-03` | ConfirmationSent | confirmation | CK-OR-WALL |
| `LQ-01-04` | OrionDeclaredUp | confirmation | CK-OR-WALL |
| `LQ-01-05` | SlotCommittedLogically | confirmation | CK-GW-WALL |

Durées dérivées, calculées à l'analyse et jamais écrites dans la trace brute :

| Durée | Intervalle | De | À | Note |
| --- | --- | --- | --- | --- |
| `DD-01` | LINT-01-01 | Q-03 | Q-05 | calculée à l'analyse, jamais écrite dans la trace brute ; exige le pont d'horloge ; Q-05 pris après LQ-01-01 |
| `DD-02` | INT-02 | Q-06 | Q-08 | délai de publication (HC-01 b) |
| `DD-03` | LINT-01-03 | LQ-01-03 | LQ-01-05 | confirmation, commit gateway |

### 5.1 Exemple synthétique

**EXEMPLE SYNTHÉTIQUE : valeurs inventées pour illustrer le schéma ; aucune ligne n'est une mesure, aucune exécution n'a eu lieu.** Les horodatages datent de l'an 2000, les clés sont des pseudonymes de huit caractères identiques, les empreintes sont nulles : rien de ceci n'a été observé.

```json
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallCallIssued", "quantity": "Q-01", "family": "pose", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.000000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:1"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallAcknowledged", "quantity": "Q-03", "family": "pose", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.004000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:2"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "ReferenceObservationRead", "quantity": "Q-04", "family": "observation", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:00.005000000Z", "unit": "secondes et nanosecondes", "value_raw": "100,000000001", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:3"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeStarted", "quantity": "Q-05", "family": "handshake", "clock": "CK-CAP", "t": "2000-01-01T00:00:00.300000000Z", "unit": "horodatage de capture", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-06", "source_ref": "synthetique:4"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-07", "family": "publication", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:00.320000000Z", "unit": "secondes et nanosecondes", "value_raw": "200,000000002", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:5"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeReadByOrion", "quantity": "Q-11", "family": "observation", "clock": "CK-OR-MONO", "t": "310000000", "unit": "durée depuis la pose", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:6"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "ConfirmationSent", "quantity": "LQ-01-03", "family": "confirmation", "clock": "CK-OR-WALL", "t": "2000-01-01T00:00:00.330000000Z", "unit": "horodatage de journal d'Orion", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-05", "source_ref": "synthetique:7"}
{"run_id": "SYNTH-01", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "SlotCommittedLogically", "quantity": "LQ-01-05", "family": "confirmation", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.340000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:8"}
```

## 6. Ce qui reste ouvert

Aucune trace. À mesurer : la résolution et le domaine temporel de la valeur du noyau (HC-01 a), le délai de publication d'un handshake (HC-01 b), l'effet réel de la pose par rapport au retour de l'appel (IFC-04.c11, c10), la publication tardive d'un handshake à l'ancien PSK (D-03, corrigée hors campagne sur main), le comportement d'une pose par configure_peer sur une session en cours (EXP-03) et, depuis B61, la prémisse de D-56 : que le pair recréé par la pose (ReplacePeers, ou remove_peer puis configure_peer) perd sa session, de sorte qu'il n'ait aucun handshake (variante (c) de S-03, CE-04). Levé par B61 (D-56, commits : code d'Orion 19c7dca0, b12dcbca, 22808aa7 ; contrat 9b3593e0, 208e772b, 27e6b594, 1d6371b0, fcd55d2f ; fusion 42ab5f0e) : une référence d'Orion absente prise pour preuve (constat de B46, CE-04). Reste non mesuré : D-57 (corrigée ; PSK d'une ancienne admission sur un pair réadmis, hors de l'ordre pose, handshake, confirmation mesuré ici ; PC-08), le retour en arrière de la gateway après un échec d'Orion (D-08, D-16 : aucune grandeur ne le relève), la relecture de confiance au commit (D-12, sans essai de refus) et l'écart de référentiel IFC-04.c7 et c12 (sync_peers). Module noyau WireGuard non lu. Instruments INS-02 à écrire. Aucune cible réelle autorisée.

## 7. Contrôles et mutations

`check_exp_0102.py` est **un seul validateur pour les deux lots** : les deux lots partagent un même schéma, et la symétrie Linux et Windows (`E-17`) ne se contrôle qu'en lisant les deux ensemble. Il charge `formal/validation/exp-plan/` en lecture seule (aucun octet n'y est écrit) et contrôle, par lot : le rattachement à la ligne du lot dans EXP-PLAN (`E-01`, `E-02`) ; l'existence de tout identifiant cité, y compris `Q-xx`, `INS-xx`, `MH-xx`, `INT-xx`, `HYP`, `H-ETAT03`, `IFC`, obligations (`E-03`) ; les grandeurs locales (`E-04`) ; le contrat d'observation (`E-05`) ; l'absence de mélange des trois instants et le pont d'horloge des durées (`E-06`) ; les ordres (`E-07`) ; la relecture du chemin du code et des sha256 tiers (`E-08`) ; le protocole écrit avant exécution avec contre-épreuve (`E-09`) ; la trace attendue (`E-10`) et son exemple marqué synthétique, jamais mesuré (`E-11`) ; l'absence de secret (`E-12`) ; les conversions recalculées (`E-13`) ; le résultat `PROP-SCHEMA`, des entrées existantes aux empreintes bien formées (hexadécimal minuscule, 40 ou 64 caractères) ; une entrée modifiée depuis la production est une note de péremption suivie par IND-01, jamais une erreur (`E-14`) ; ce `.md` (`E-15`) ; l'hygiène (`E-16`) ; la symétrie (`E-17`) ; les manques d'EXP-PLAN (`E-18`) ; au moins un cas invalide par règle (`E-19`).

Les 200 fichiers de [invalid/](invalid/) de ce lot et les 204 de [../exp-02/invalid/](../exp-02/invalid/) sont refusés chacun pour la règle qu'ils nomment ; un auto-contrôle vérifie que le banc signale un cas neutre, inapplicable ou mal écrit.

Mutations du validateur, jouées sur une copie hors dépôt (`~/.cache/helios-formal/b46/mut-t2/`, mutations par arbre syntaxique : inversion de comparaisons, de `and` et `or`, de `not`, de booléens, suppression de constat ou de `continue`) : 549 mutants, 531 tués, soit 96,7 %. 519 tués sur le dépôt tel quel ; sept copies volontairement fautives (.md absent, résultat absent ou non mapping, fichier machine absent, .md sans en-tête, cas invalide neutre, règle sans cas) en tuent 12 de plus. Les 18 survivants sont : le drapeau d'écriture du bytecode, huit `continue` dont le constat suivant porte déjà la même règle, quatre chemins qui ne s'exercent que si les sources Cargo sont présentes sur la machine (E-08, non portables donc sans cas), deux contrôles redondants (`or` d'un statut de source non lue, seuil de quatre préconditions), le constat d'un fichier d'entrée illisible malgré sa présence (atteignable seulement par un défaut de droits), et deux chemins du banc (un auto-contrôle, un relais de constat de lot). Le score mesure le validateur, pas la justesse des protocoles.

**Réexamen de B47** : aucune règle du validateur n'a changé ; seuls les cas invalides `INV-127` (ce lot) et `INV-131` (EXP-02) ont reçu les identifiants de chemin du code ajoutés (CP-18 à CP-22 ici), pour que « le chemin ne couvre plus Orion » reste vrai. Aucune mutation du validateur n'a donc été rejouée : le score ci-dessus est celui de B46 et il décrit la même règle. L'auto-contrôle des 404 cas invalides passe.

Ce que le validateur ne fait pas : il ne juge ni la physique d'un instrument, ni la pertinence d'un protocole, ni la justesse d'une clause du référentiel ; il ne vérifie pas que les sources Cargo existent sur la machine du relecteur (il vérifie leur sha256 quand elles sont là).

## 8. Limites

- Aucune mesure : ni résolution, ni délai de publication, ni domaine temporel de la valeur publiée n'est connu ; l'exemple de trace est synthétique.
- Sources non lues : module noyau WireGuard (TP-04) et `wireguard-tools` (TP-06).
- Les cartes du code d'`AUD-08` sont à `fced071d` ; ce lot relit chaque point du chemin au SHA de baseline (`66eac551`), mais ne relit pas le reste du code.
- Les corrections de B61 (`D-56`, `D-12`, `D-08`, `D-16`, `D-17`) sont lues dans le code et le contrat, jamais exécutées sur cible. Le retour en arrière de la gateway après un échec d'Orion (garde de génération `D-08`, expiration appliquée après rollback `D-16`) n'a aucune grandeur ici : ce protocole ne le mesure pas. `D-57` est corrigée et n'est pas jouée ici (précondition `PC-08`).
- EXP-PLAN, relu sans modification, garde pour `Q-10` et `Q-13` et pour la ligne « Côté Orion » de son tableau des écarts la lecture d'Orion avant la pose (manque `G-05`) ; il garde aussi des numéros de ligne de `transaction.rs` et `protocol.rs` d'avant B61.
- Une série de mesures ne couvre pas les entrelacements : elle peut réfuter une hypothèse, non établir une propriété de course (`IMP-01`, `VC-08`). Une absence de contre-exemple sur la population ne décharge pas `H-ETAT03` (`DEC-12`).
- Les instruments `INS-02` et `INS-09` n'existent pas dans le dépôt : ils restent à écrire, et à éprouver (`IR-05`) avant toute mesure.
- Outil : `python3` 3.14.4 et PyYAML 6.0.3 relevés sur l'hôte ; `TOOLS-PIN` §1.2 consigne 3.12.3 et 6.0.1 pour le conteneur et §11 n'épingle pas l'hôte. Le suivi classe donc ce résultat « périmé » tant que l'épinglage manque ; `TOOLS-PIN` n'est pas modifié ici (DEC-20).
- Les crates sous `~/.cargo` ne sont pas des entrées du résultat (hors dépôt) : leurs versions et sha256 sont cités au paragraphe 3.1.
- La revue indépendante n'a pas eu lieu (`reviewer: à désigner`).

