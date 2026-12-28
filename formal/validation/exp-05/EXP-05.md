---
task: EXP-05
batch: B47
repo_sha: 97de5da06873c97fc5d131a00e8a29cafe5871d8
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
- path: formal/validation/exp-02/EXP-02.md
  git_blob_or_sha256: e3afe76854a20cff4489ea7f6665f764aad7da9b
- path: formal/validation/exp-02/exp-02.yaml
  git_blob_or_sha256: d6fcff672d444c3267a46143b34726fd2c746b81
- path: formal/validation/exp-03/EXP-03.md
  git_blob_or_sha256: eb62f3e2271722022be86254672bdf9bf3b18cd9
- path: formal/validation/exp-03/exp-03.yaml
  git_blob_or_sha256: 019559db3a137b0950830ba39378341825f68a7b
- path: crates/aether-key-negotiation/src/server.rs
  git_blob_or_sha256: ee4437c36a06ee2a0eb7ee7d6075f23a5b4e0e27
- path: crates/aether-key-negotiation/src/tests/rollback.rs
  git_blob_or_sha256: b7a98fbebec84f9e521a13cb1f82c75bd0be4070
- path: crates/aether-key-negotiation/src/transaction.rs
  git_blob_or_sha256: 04789cd3058a54f32e6658758b653779ae6edfcf
- path: crates/helios-wireguard/src/kernel.rs
  git_blob_or_sha256: 790577213e098b46ec2922f66a0db1f1f975e69d
- path: crates/heliosd/src/key_negotiation/protocol.rs
  git_blob_or_sha256: 52d761de1f4517feb5782ec987221b03c96cff6a
- path: crates/heliosd/src/key_negotiation/tests/reclaimer.rs
  git_blob_or_sha256: 85ff0c1bcc5efd3fb761a74e2b4e1324798768b7
- path: crates/heliosd/src/key_negotiation/tests/transaction.rs
  git_blob_or_sha256: 722d55a783aa6ff30cee8fc3062dcd53a1dd6563
- path: crates/heliosd/src/key_negotiation/tests/transaction_cancellation.rs
  git_blob_or_sha256: 0b151b1236a10306cd62bc7e23d8374e7e5ae9be
- path: crates/heliosd/src/key_negotiation/transaction.rs
  git_blob_or_sha256: e9f25d1f884584f0204a59eb3d20485653c0b9f8
- path: crates/heliosd/src/orchestrator/data_plane.rs
  git_blob_or_sha256: 8636b9f36a4470f854a5e32df18e5c0cae8915e7
- path: crates/heliosd/src/orchestrator/mod.rs
  git_blob_or_sha256: b0655801b83ed71450a8d2401e1cf8081aaa6339
tool:
  name: python3 + PyYAML
  version: 3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)
command: python3 -I formal/validation/exp-05/check_exp_05.py ; python3 -I formal/properties/prop-schema/check_prop_schema.py
bounds: n/a (protocole de mesure ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau,
  aucune cible)
verdict: ouverte
limits: 'Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE.
  Module noyau WireGuard (TP-04) et wireguard-tools (TP-06) non lu : tout énoncé sur le moment où le noyau applique une écriture
  de pair, sur son accusé ou sur la clé nulle est « à vérifier ». Ni la disponibilité de strace et de ses options d''injection
  ni leur comportement sur un fil du runtime de heliosd ne sont lus : l''injecteur est une proposition « à vérifier » sur
  la cible. La crate defguard_wireguard_rs 0.12.6 est lue aux fichiers cités, leurs SHA-256 sont dans le .md : les sources
  Cargo sont hors dépôt, donc hors inputs. Le classement « périmé » d''IND-01 pour l''écart d''outil python3 et PyYAML (3.14.4
  et 6.0.3 relevés sur l''hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l''importeur IND-01
  ; TOOLS-PIN n''est pas modifié (DEC-20). Ancres relevées à 97de5da0 (Helios 6.7.16, Orion 7.7.12) puis recalées sur main
  6a45cdee (CP-12, SC-07, révision du 2026-12-24) ; baseline et empreintes d''entrées restent celles de la production (péremption
  suivie par IND-01) ; rien n''est repris des cartes d''AUD-08. Le protocole n''injecte l''échec de restauration qu''en W5
  (IJ-04, IJ-05) : la seconde demande de restauration à la sortie de la connexion (contrat §13, étape 4) n''est pas jouée.
  Les cas invalides INV-05-340, 470, 475, 477 et 479 supposent la fiche D-93 « escalade » : ils sont à reprendre si son statut
  change. Orion, le démarrage de la gateway (EXP-06) et la restauration après arrêt du processus sont hors du lot.'
reviewer: à désigner
artifacts: []
producer: Claude Sonnet 5.5 (B47, tâche 3)
label: protocole
---

# EXP-05 — Annulation après effet backend

Ce protocole dit comment mesurer, sur la gateway Linux, l'ordre de l'appel d'écriture d'un PSK au backend, de son effet réel, de son acquittement, de la destruction de la tâche de la négociation et de la restauration du slot ; ce que l'état observable du pair (empreinte du PSK, génération) permet de conclure et ne permet pas ; comment interrompre la négociation après l'effet sans modifier le code ; ce que doit produire le code corrigé par D-08 et D-16 ; et au moins une contre-épreuve qui échouerait si la restauration se trompait de génération. Il ne contient aucune mesure : aucune cible réelle n'est autorisée (APPROVAL.md), la trace d'exemple est synthétique.

## 1. Base et périmètre

Obligations : ETAT-02 (une restauration n'écrase pas l'état d'une transaction plus récente : le slot suit la dernière transaction qui l'a possédé) et ETAT-05 (annulation après effet backend : effet de la pose après l'échec ou l'annulation de l'appel, restauration, acquittement). Contrats : IFC-04 (clause stricte c11 : l'acquittement ne précède jamais l'effet, ordre total ; clause permissive c10 : l'effet peut se produire à un instant libre entre l'appel et l'acquittement, y compris après l'échec ou l'annulation) et IFC-11 (c6 : restauration tout ou rien, échec de restauration observable ; c7 : un échec de restauration laisse le slot preparing, en échec fermé, sans reprise automatique, D-26). Le contrat NEGOCIATION-DE-CLE-V5 §11.1 incrémente la génération à la réservation et au commit et n'exécute un rollback que si le slot est encore preparing sous la même génération et la même transaction ; §11.3 impose la restauration sur tout échec avant la signature, qu'une pose ait commencé ou non, avec une clé nulle si le slot précédent était vide, et un repos de dix secondes après un rollback dont l'installation a été tentée. Le plafond de 90 s de la connexion, le délai de 45 s de la confirmation et le repos de dix secondes sont des constantes du code lu, non des seuils de ce lot. EXP-PLAN borne le lot à la gateway Linux : le client Windows n'y intervient pas. Q-10 et Q-13 d'EXP-PLAN, relatives à la référence de handshake d'Orion, sont périmées et ne sont pas utilisées ici.

- Lot : EXP-05, batch B47, label protocole, verdict ouverte ; dépend de EXP-PLAN.
- Obligations : ETAT-02, ETAT-05 ; contrats IFC-04, IFC-11 ; variantes IFC-04-permissive, IFC-04-strict, IFC-04-implementation ; clauses IFC-04.c11, IFC-11.c6.
- Hypothèses : HYP-18.
- Plateformes : PLT-LINUX. EXP-PLAN borne ce lot à PLT-LINUX (« états et fichiers de la gateway ; le client Windows n'y intervient pas ») : la gateway est Linux, son backend est le noyau par netlink, et c'est elle qui pose, annule et restaure ; aucun lot de B47 ne mesure une restauration sous WireGuard-NT côté gateway, parce qu'il n'y a pas de gateway Windows (EXP-02 pose la question, le coordinateur tranche).
- Exclu : PLT-WGNT : aucune pose ni restauration de gateway sous WireGuard-NT ; la restauration d'Orion Windows (OrionRollbackTriggered, garde de rollback côté Orion) est une autre chaîne, hors de la ligne d'EXP-PLAN pour ce lot : non mesurée ici.
- Hors lot : La garde de rollback d'Orion (réinscription du pair, restauration de l'ancien PSK, slot_renewal.rs) et la réinscription en deux écritures sous Linux (retrait puis ajout, atomicité : IFC-11.c6 vu côté Orion) ne sont pas dans la ligne du lot ; EXP-03 les signale comme reste ouvert, non repris ici.
- Base de code : 97de5da06873c97fc5d131a00e8a29cafe5871d8 ; Tête de formal-v5/B47 à l'ouverture de la tâche 3 (97de5da0, Helios 6.7.16, Orion 7.7.12), après la fusion de B61 (42ab5f0e). Le code sous crates/ est identique à celui de 66eac551 (git diff vide) : D-08, D-12, D-16 et D-17 sont dans le code lu ; D-27 et D-26 le sont aussi (D-27 corrigée sur main avant la campagne, D-26 par le contrat). Le plan commun est formal/validation/exp-plan/ (EXP-PLAN, relu, non modifié). Les cartes du code d'AUD-08 (fced071d) ne sont pas reprises : chaque point du chemin du code est relu ici au fichier et à la ligne. Lignes du chemin du code tenues à jour par suivi du diff, en dernier sur `e53942de` (Helios 6.11.34). Réexamen de B63 (2026-12-28) à cette révision : réécrits CP-19, SC-06, SC-07 et LQ-05-06 (restauration refusée redemandée par le récupérateur, D-112), CP-01 et CP-06 (D-204) et CP-12 (clé de retenue) ; les renvois « l. N » vers les fichiers du dépôt sont remplacés par le point CP ou la fonction. Le reste du texte vaut à la base ci-dessus. Relectures : formal/governance/gov-review/reancrage-2026-12-27.md et formal/governance/gov-review/exp-reex-2026-12-28.md.

## 2. Contrat d'observation

L'ordre à établir est : appel de la pose, effet réel de la pose, acquittement de la pose, destruction de la tâche de la négociation, déclenchement du rollback, appel de la restauration, effet de la restauration, acquittement de la restauration ou échec. Chaque événement est horodaté sur l'horloge de sa grandeur ; aucun ordre n'est conclu au-delà de ce que ces horloges et ces instruments permettent.

### 2.1 Grandeurs

| Grandeur | Plateforme | Genre | Événement | Horloge | Instrument | Observabilité | Origine |
|---|---|---|---|---|---|---|---|
| Q-01 | PLT-LINUX | pose_call | InstallCallIssued | CK-GW-WALL | INS-04 | direct | plan |
| Q-02 | PLT-LINUX | pose_effect | InstallEffectApplied | CK-OBS | INS-03 | bracket | plan |
| Q-03 | PLT-LINUX | pose_ack | InstallAcknowledged | CK-GW-WALL | INS-04 | direct | plan |
| LQ-05-01 | PLT-LINUX | task_cancel | TransactionTaskCancelled | CK-GW-WALL | INS-04 | direct | locale |
| LQ-05-02 | PLT-LINUX | rollback_trigger | RollbackTriggered | CK-GW-WALL | INS-04 | bracket | locale |
| LQ-05-03 | PLT-LINUX | restore_call | RestoreCallIssued | CK-GW-WALL | INS-04 | bracket | locale |
| LQ-05-04 | PLT-LINUX | restore_effect | RestoreEffectApplied | CK-OBS | INS-03 | bracket | locale |
| LQ-05-05 | PLT-LINUX | restore_ack | RestoreAcknowledged | CK-GW-WALL | INS-04 | bracket | locale |
| LQ-05-06 | PLT-LINUX | restore_failure | RestoreFailed | CK-GW-WALL | INS-04 | direct | locale |
| LQ-05-07 | PLT-LINUX | slot_clear_effect | SlotClearEffectApplied | CK-OBS | INS-03 | bracket | locale |

### 2.2 Ce que chaque mesure permet et interdit

| Grandeur | Instrument | Observabilité dans le lot | Résolution | Permet | Interdit |
|---|---|---|---|---|---|
| Q-01 | INS-04 | bracket : aucune ligne de journal ne marque l'appel de pose : il est reconstitué par le témoin d'appels (LINS-05-01) et encadré par la ligne qui précède la pose, donc encadré dans le lot, direct dans le plan | horodatage du journal de heliosd ; l'appel de pose n'a pas de message propre, il est reconstitué comme le début de l'appel de configure_peer (data_plane.rs, CP-12) | borne basse de l'effet de la pose ; ordre : l'appel précède l'effet et son acquittement (même hôte, même horloge) | dire que le noyau a appliqué le PSK ; dater l'appel à mieux que le journal : le témoin d'appels (LINS-05-01) voit le premier envoi, non le journal |
| Q-02 | INS-03 | comme au plan | période de la boucle de lecture de l'empreinte ; l'empreinte est tronquée à 12 caractères, jamais le PSK | borne haute de l'effet de la pose : première lecture montrant l'empreinte du candidat dans le noyau ; ordre de cette lecture avec la destruction de la tâche (LINT-05-01) | dater l'effet : il est seulement encadré ; dire que le candidat a servi à un handshake ; conclure sur la session de transport (EXP-03) ; distinguer une pose sans effet d'une absence de pose |
| Q-03 | INS-04 | direct | horodatage du journal ; message « peer PSK slot installed » (data_plane.rs l. 430), émis après le retour de configure_peer que la tâche demandeuse existe encore ou non | ordre : l'acquittement suit l'effet ; il peut suivre la destruction de la tâche (LINT-05-03 négative), cas où personne ne reçoit la réponse | attribuer la ligne à la pose plutôt qu'à la restauration sans l'ordre et l'empreinte (G-07) ; conclure que le noyau applique déjà le PSK à ce moment |
| LQ-05-01 | INS-04 | comme au plan | horodatage du journal de heliosd (format à relever) | ordre : la destruction de la tâche par rapport à Q-01, Q-02 et Q-03 ; la présence de la ligne établit que la garde de rollback était armée à la destruction | dire que le rollback a eu lieu : la ligne annonce un rollback hors bande qui est ensuite lancé ; dater la destruction à mieux que le journal |
| LQ-05-02 | INS-04 | comme au plan | horodatage du journal de heliosd ; la ligne du chemin de la garde est émise à l'entrée de rollback | borne basse de la restauration ; ordre : la décision suit la destruction de la tâche (chemin de la garde) | lire « the peer's previous PSK slot is restored » comme une restauration faite, ou comme un rollback exécuté : la ligne est émise aussi quand le rollback est sans effet (garde de génération ou de propriété) |
| LQ-05-03 | INS-04 | comme au plan | aucun message ; encadré par LQ-05-02 et LQ-05-05 ; le témoin d'appels date l'envoi netlink | ordre : l'appel de restauration suit l'acquittement de la pose précédente (Q-03), la file des écritures étant à un seul consommateur | dater l'appel au journal ; affirmer que l'écriture a eu lieu : un appel émis peut échouer (LQ-05-06) |
| LQ-05-04 | INS-03 | comme au plan | période de la boucle de lecture de l'empreinte | borne haute de l'effet de la restauration quand l'empreinte lue est celle d'avant la réservation et diffère de celle du candidat | dire qu'une écriture de restauration a eu lieu quand l'empreinte lue est égale à celle d'avant (pose sans effet, IN-02) ; dater l'effet ; voir un état restauré que D-16 efface aussitôt |
| LQ-05-05 | INS-04 | comme au plan | horodatage du journal de heliosd ; même message que Q-03 | ordre : l'acquittement suit LQ-05-03 ; nombre d'écritures acquittées par le backend (IN-04) | attribuer la ligne à la restauration sans l'ordre et l'empreinte ; conclure que le slot logique est restauré : le journal ne dit rien de la table |
| LQ-05-06 | INS-04 | comme au plan | horodatage du journal de heliosd | l'échec de la restauration est rendu observable par le contrôleur (erreur distincte d'un succès : IFC-11.c6) ; le slot reste en échec fermé | dire que le noyau porte le candidat : une erreur d'accusé après effet laisse le noyau restauré (IJ-05) ; tirer l'état du noyau du seul journal |
| LQ-05-07 | INS-03 | comme au plan | période de la boucle de lecture ; l'absence de PSK est écrite par l'empreinte réservée 000000000000, jamais une empreinte calculée ; pour un pair de plancher ml_kem, l'effacement s'écrit par l'empreinte d'une clé de retenue aléatoire (CP-12) | borne haute de l'effacement du slot : première lecture sans PSK pour le pair ou, pour un pair de plancher ml_kem, première lecture d'une clé de retenue, sous les conditions de IN-03 | distinguer un slot précédent vide restauré d'un PSK restauré puis réclamé (D-16) ; dire quelle règle (échéance, silence, volume) a réclamé |

### 2.3 Intervalles, conversions, instrument et hypothèses locaux

| Intervalle | De | À | Pont | Note |
|---|---|---|---|---|
| LINT-05-01 | Q-02 | LQ-05-01 | MH-01 | durée pendant laquelle l'effet de la pose précède la destruction de la tâche : signée : négative si l'effet suit l'annulation (IJ-01) ; Q-02 sur CK-OBS et LQ-05-01 sur CK-GW-WALL, même hôte exigé (PC-04) |
| LINT-05-02 | LQ-05-01 | LQ-05-04 | MH-01 | durée pendant laquelle le candidat survit à la destruction de la tâche : de la destruction de la tâche à la première lecture du PSK restauré ; bornée par la file des écritures (consommateur unique) et par le gel éventuel ; aucune borne a priori : c'est le résultat cherché |
| LINT-05-03 | Q-03 | LQ-05-01 | MH-01 | durée entre l'acquittement de la pose et la destruction de la tâche : signée : négative quand l'acquittement de la pose suit l'annulation (IJ-02) ; deux familles (pose, annulation), donc intervalle déclaré |
| LINT-05-04 | LQ-05-02 | LQ-05-05 | MH-01 | durée entre la décision de rollback et l'acquittement de la restauration : rollback puis restauration : deux familles, une horloge ; inclut l'attente du verrou global `transactions` (transaction.rs), que la tâche de restauration garde pendant toute l'écriture (write_then_record, CP-17), la file des écritures et l'appel du backend |

| Conversion | De | Vers | Facteur (ns par unité) | Décalage (100 ns) | Zéro signifie |
|---|---|---|---|---|---|
| CV-01 | secondes décimales de l'horodatage absolu de strace (précision de la nanoseconde) | nanosecondes depuis 1970-01-01 UTC | 1000000000 | 0 | aucun : horodatage absolu, la valeur zéro n'est jamais écrite |

| Instrument local | Nom | Interface | Statut | Source | Perturbe | Résolution |
|---|---|---|---|---|---|---|
| LINS-05-01 | injecteur d'interruption et témoin d'appels de heliosd | strace en mode suivi de fils (--follow-forks, ou -f), horodatage absolu à la nanoseconde, injection par --inject=<appel>:delay_enter, delay_exit ou error sur des appels réseau choisis | proposition | non lu : ni la disponibilité des options d'injection ni la version de strace de la cible ne sont relevées (6.19 sur l'hôte de travail, qui n'est pas la cible) ; à vérifier | ralentit chaque appel système suivi et gèle un fil de heliosd pendant la durée choisie : les durées mesurées sous l'injecteur ne sont pas celles d'une exécution sans lui (LMH-05-01) ; exige CAP_SYS_PTRACE (AC-03) et une cible dédiée (AC-07) | horodatage du témoin à la nanoseconde (précision à vérifier) ; la résolution effective du gel dépend de l'ordonnanceur |

| Hypothèse locale | Énoncé | Réfutable par | Si fausse |
|---|---|---|---|
| LMH-05-01 | Le témoin d'appels LINS-05-01 ne change que la durée des appels qu'il suit : l'ordre des événements du journal et des écritures netlink est celui d'une exécution sans lui, hors les fenêtres choisies par l'injection. | deux séries d'essais nominaux, avec le témoin passif et sans lui, dont les ordres des lignes de journal et les empreintes sont comparés | les ordres mesurés sous l'injecteur ne se transposent pas au code sans lui ; aucune conclusion sur l'ordre |
| LMH-05-02 | Le noyau applique la requête SetDevice d'un pair pendant l'appel système d'envoi, avant que la gateway lise l'accusé : l'effet précède donc la lecture de l'acquittement (comportement du module noyau, non lu : à vérifier). | gel de la gateway entre l'envoi et la lecture de l'accusé (IJ-02), lecture de l'empreinte du pair par INS-03 pendant le gel : l'effet est visible ou non | la fenêtre « effet appliqué, accusé non lu » n'existe pas ; IJ-02 ne mesure plus l'effet après annulation mais l'absence d'effet |

### 2.4 Ordres

| Ordre | Genre | Chaîne | Conclut | Ne conclut pas |
|---|---|---|---|---|
| OR-01 | exact | Q-01 < Q-03 | l'appel de pose précède son acquittement (même hôte, même horloge CK-GW-WALL ; exact seulement sur les horodatages du journal : Q-01 est encadré par le témoin d'appels dans le lot) : clause stricte IFC-04.c11, ordre total de l'appel, de l'effet et de l'acquittement pour un pair, dans sa partie appel et acquittement | que le noyau applique le PSK entre les deux (IFC-04.c11 non établie par le journal) ni que l'effet précède l'acquittement : cela exige Q-02 (OR-02) |
| OR-02 | bracket | Q-01 < Q-02 < Q-03 | l'effet de la pose est encadré par l'appel (Q-01) et la première lecture du candidat (Q-02) ; si Q-02 précède Q-03 l'effet précède l'acquittement | l'instant exact de l'effet ; si Q-02 suit Q-03, que l'acquittement a précédé l'effet : la lecture peut être tardive (période de la boucle) |
| OR-03 | bracket | Q-01 < Q-02 < LQ-05-01 < Q-03 | sous IJ-02 : l'appel et l'effet précèdent la destruction de la tâche, l'acquittement la suit ; l'effet de la pose a eu lieu avant l'annulation de l'appel, et l'acquittement est émis après, sans demandeur | que le noyau n'a pas appliqué le PSK avant la destruction si Q-02 est tardif ; l'ordre de LQ-05-01 avec Q-02 se lit sur INS-03, dont la période borne la conclusion |
| OR-04 | bracket | Q-01 < LQ-05-01 < Q-02 < Q-03 | sous IJ-01 : l'appel précède la destruction de la tâche, l'effet et l'acquittement la suivent ; l'effet de la pose a lieu après l'annulation de l'appel : la lecture permissive de IFC-04.c10 l'admet expressément (« y compris après l'échec ou l'annulation de l'appel »), la clause stricte IFC-04.c11 est muette sur l'annulation et ne l'exclut pas tant que l'ordre appel, effet, acquittement reste total | que l'effet est réellement postérieur à la destruction si Q-02 est la seule borne haute : l'effet est encadré entre le gel levé et Q-02 |
| OR-05 | bracket | Q-01 < Q-02 < Q-03 < LQ-05-01 < LQ-05-02 < LQ-05-03 < LQ-05-04 < LQ-05-05 | chaîne complète attendue (annulation après acquittement, fenêtre W3) : pose, acquittement, destruction de la tâche, décision de rollback, appel, effet puis acquittement de la restauration | la distance entre le retour du backend et l'effet réel de la restauration ; l'attribution de la ligne d'acquittement à la restauration par le seul texte |
| OR-06 | bracket | Q-03 < LQ-05-03 < LQ-05-05 | l'appel de restauration suit l'acquittement de la pose qui le précède dans la file : les écritures de la gateway ont un consommateur unique (psk_rx), donc la restauration ne passe pas devant une pose déjà envoyée | qu'une pose non encore envoyée au backend (demande jamais émise) n'est pas suivie d'une restauration : D-19, la restauration réécrit le précédent même si la pose n'a pas eu lieu ; en W2 (SC-03), où la pose n'est jamais acquittée, la restauration précède la décision de rollback de la garde et ne suit aucun acquittement : Q-03 n'existe pas et l'ordre ne s'y applique pas |
| OR-07 | bracket | LQ-05-03 < LQ-05-06 | l'échec de la restauration suit son appel ; le noyau peut porter le candidat (écriture non faite) ou le précédent (écriture faite, accusé perdu) | lequel des deux états le noyau porte sans INS-03 ; l'état de la table des slots |
| OR-08 | bracket | LQ-05-05 < LQ-05-07 | D-16 : après l'acquittement de la restauration d'un PSK dû, l'effacement suit dans le même rollback (deux écritures) | que le slot précédent vide produit le même effacement sans réclamation (IN-03) ; la règle de réclamation en cause |

### 2.5 Fenêtres d'annulation

La tâche d'une négociation n'est détruite que par le plafond de 90 s (ou l'arrêt du runtime) : les fenêtres disent où se trouve la négociation quand elle l'est, et si la garde de rollback connaît la génération réservée.

| Fenêtre | Nom | Restauration venue de | Génération de la garde | Génération de la restauration | Destruction de la tâche | Code | Comment l'atteindre | Note de génération |
|---|---|---|---|---|---|---|---|---|
| W1 | tâche détruite pendant prepare, la pose en cours | guard | none | none | oui | CP-01, CP-02, CP-03, CP-08, CP-10 | la destruction se produit à 90 s (timeout de la connexion) pendant que prepare attend l'acquittement de la pose : atteinte seulement si la pose dure plus que le plafond restant, donc par gel d'un fil (IJ-01, IJ-02), et seulement si le client garde sa connexion ouverte jusque-là (PC-12) : fermée avant, elle interrompt prepare sans détruire la tâche ni émettre LQ-05-01 (D-204) | set_reserved_generation n'a pas été appelé (prepare n'a pas rendu) : la garde nomme la transaction et le défi, aucune génération ; le rollback est borné par ces deux seuls éléments (D-08, fenêtre où la génération n'est pas encore connue) |
| W2 | erreur de la pose dans prepare, sans destruction (la restauration vient de prepare) | prepare | none | named | non | CP-08, CP-09, CP-10, CP-12 | l'appel de pose revient en erreur après effet (IJ-03) : prepare rend l'erreur après avoir lancé abandon sous la génération réservée ; le rollback de la garde, avec aucune génération, suit et est sans effet | abandon dans prepare est appelé avec la génération réservée (protocol.rs, CP-09) : la restauration de cette fenêtre la nomme (restore_generation named) ; la garde, elle, n'en nomme aucune (prepare n'a pas rendu) et son rollback, qui suit, trouve un slot déjà restauré |
| W3 | tâche détruite pendant confirm, avant la signature | guard | named | named | oui | CP-01, CP-02, CP-03, CP-06, CP-04, CP-05 | la destruction se produit à 90 s pendant que confirm attend le backend (lecture de preuve) : confirm n'a pas de délai propre ; atteinte par gel d'un fil (IJ-07) | prepare a rendu : la garde nomme la génération réservée ; le rollback est sans effet si le slot a changé de génération (D-08) |
| W4 | attente de la confirmation, échec ordinaire sans destruction | guard | named | named | non | CP-07, CP-02, CP-03 | le client reste silencieux jusqu'au délai de 45 s : la garde défait la transaction sur le chemin ordinaire, sans que la tâche soit détruite ; référence sans annulation | la garde nomme la génération réservée |
| W5 | restauration en cours | guard | named | named | non | CP-15, CP-16, CP-17, CP-12 | l'écriture de restauration est la cible de l'injection (IJ-04 à IJ-06) ; la restauration tourne dans une tâche détachée que la destruction de l'appelant n'interrompt pas (D-27) | la restauration nomme la génération que la garde a reçue (aucune pour W1) |

Fenêtres non couvertes, déclarées comme restes :

- **WR-01** : Lecture observe_handshake de install_candidate après l'acquittement de la pose (transaction.rs, observe_handshake) : fenêtre où la garde ne nomme encore aucune génération, non énumérée parmi W1 à W5 ni injectée.
- **WR-02** : Destruction de la tâche pendant guard.roll_back().await, la garde étant encore armée : Drop relance un second rollback, sans effet par propriété ; non injecté.
- **WR-03** : Lecture observe_peer de reclaim_restored après chaque restauration réussie (CP-18) : requête netlink de plus, point de comptage de l'étalonnage S-02 et fenêtre d'annulation possible non injectée.

### 2.6 Injection d'interruption (proposition)

L'outil LINS-05-01 est une **proposition**, jamais un outil choisi : strace attaché au processus heliosd déjà lancé (-p) avec suivi des fils, un filtre sur les appels réseau, et des règles --inject par appel : retard à l'entrée (delay_enter), retard à la sortie (delay_exit), erreur (error) ; l'occurrence visée est choisie par rang (when=), jamais par le contenu de la requête : l'étalonnage (S-02) relève le rang de l'écriture parmi les appels sendto et recvfrom du socket netlink (noms à confirmer par l'étalonnage) et un essai est écarté si l'appel injecté n'est pas la pose. Changement de code requis : non. le plafond de 90 s ne se règle pas (constante MAX_CONNECTION_LIFETIME) : la tâche n'est détruite que si une attente dépasse le plafond ; geler le fil du backend sans toucher au code est la seule voie lue qui ne modifie ni le binaire ni sa configuration. Sources : non lu : options --inject et version de strace sur la cible ; comportement de ptrace sur un fil du runtime tokio ; à vérifier. Alternative avec changement de code (décrite, non retenue) : un backend d'essai qui applique l'écriture puis renvoie une erreur, ou qui attend sur commande entre l'envoi et l'accusé, branché sous le trait WireguardBackend d'un binaire de test de heliosd. Cela exige un changement de code et un binaire qui n'est pas celui que l'on mesure : à ne proposer qu'après décision du responsable ; aucun code n'est modifié par ce lot.

Accès : AC-03, AC-06, AC-07. Restauration : détacher le témoin (les fils reprennent), laisser la restauration se terminer, relire l'empreinte, retirer le pair d'essai et le PSK d'essai (AC-06) (étape S-06). la cible est dédiée (AC-07) : geler un fil de heliosd arrête aussi, pour la durée du gel, les autres lectures et écritures du plan de données de la gateway

| Point | Fenêtre | Position | Relatif à | Texte |
|---|---|---|---|---|
| IP-01 | W1 | avant_effet | Q-01, Q-02 | appel émis, effet non appliqué : le fil du backend est gelé à l'entrée de l'appel système d'envoi de la requête de pose |
| IP-02 | W1 | effet_avant_accuse | Q-02, Q-03 | effet appliqué, accusé non lu : le fil est gelé à l'entrée de la lecture de l'accusé |
| IP-03 | W2 | erreur_apres_effet | Q-02, Q-03 | effet appliqué, accusé remplacé par une erreur : l'appel revient en échec alors que l'effet a eu lieu |
| IP-04 | W3 | apres_acquittement | Q-03 | pose acquittée : le fil est gelé pendant la lecture de preuve de confirm |
| IP-05 | W5 | restauration_sans_effet | LQ-05-03, LQ-05-04 | écriture de restauration refusée avant l'envoi : aucune écriture dans le noyau |
| IP-06 | W5 | restauration_avec_effet | LQ-05-04, LQ-05-05 | écriture de restauration faite, accusé remplacé par une erreur |
| IP-07 | W5 | restauration_gelee | LQ-05-03, LQ-05-05 | restauration gelée en cours d'écriture pendant qu'une nouvelle négociation arrive |

| Injection | Nom | Point | Fenêtre | Méthode | Sens | Gel (s) | Dépasse le plafond |
|---|---|---|---|---|---|---|---|
| IJ-01 | gel avant l'effet | IP-01 | W1 | delay_enter sur l'appel système d'envoi de la requête SetDevice de la pose | retard | 100 | oui |
| IJ-02 | gel après l'effet | IP-02 | W1 | delay_enter sur l'appel système de lecture qui suit l'envoi de la requête SetDevice de la pose | retard | 100 | oui |
| IJ-03 | erreur à la lecture de l'accusé | IP-03 | W2 | error=EIO sur la lecture de l'accusé de la requête de pose : la lecture n'est pas exécutée, l'effet a eu lieu à l'envoi | erreur | 0 | non |
| IJ-04 | erreur à l'envoi de la restauration | IP-05 | W5 | error=EIO sur l'envoi de la requête SetDevice de la restauration : l'envoi n'est pas exécuté, aucun effet | erreur | 0 | non |
| IJ-05 | erreur à la lecture de l'accusé de la restauration | IP-06 | W5 | error=EIO sur la lecture de l'accusé de la requête de restauration | erreur | 0 | non |
| IJ-06 | gel de la restauration | IP-07 | W5 | delay_exit sur l'envoi de la requête de restauration, gel plus court que le plafond | retard | 20 | non |
| IJ-07 | gel pendant la lecture de preuve de confirm | IP-04 | W3 | delay_enter sur la lecture de l'état du pair (lecture de preuve au commit) | retard | 100 | oui |

### 2.7 Scénarios (attendu écrit avant l'exécution)

| Scénario | Fenêtre | Injection | Ordre des événements | Génération | Attendu |
|---|---|---|---|---|---|
| SC-01 | W1 | IJ-02 | InstallCallIssued < InstallEffectApplied < TransactionTaskCancelled < RollbackTriggered < InstallAcknowledged < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged | none | Avec le client d'essai de PC-12. Effet avant l'annulation, acquittement après : l'effet de la pose a eu lieu quand la tâche est détruite et l'acquittement de la pose suit la destruction et la décision de rollback. La restauration vient après cet acquittement (consommateur unique). Le noyau porte le candidat de Q-02 jusqu'à LQ-05-04, puis le PSK d'avant la réservation. Aucune génération n'est nommée (W1). |
| SC-02 | W1 | IJ-01 | InstallCallIssued < TransactionTaskCancelled < RollbackTriggered < InstallEffectApplied < InstallAcknowledged < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged | none | Avec le client d'essai de PC-12. Effet après l'annulation : la requête de pose, déjà envoyée au consommateur, s'exécute après la destruction de la tâche et la décision de rollback ; la restauration, mise en file après elle, l'efface. Le noyau porte le candidat entre l'effet tardif et LQ-05-04. Si la restauration passait devant la pose, le noyau garderait le candidat : critère d'échec CR-06. |
| SC-03 | W2 | IJ-03 | InstallCallIssued < InstallEffectApplied < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged < RollbackTriggered | named | Erreur de l'appel après effet : la pose n'est jamais acquittée (aucune ligne « peer PSK slot installed » : l'appel revient en erreur, journal « could not install the PSK ») alors que le noyau porte le candidat (Q-02) ; prepare lance la restauration sous la génération réservée (journal « key negotiation refused: installing the PSK on the data plane failed », avant abandon) ; le noyau revient au PSK d'avant ; la seule ligne « key negotiation rolled back » est celle de la garde, émise après le retour d'erreur de prepare, sans écriture (rollback sans effet : le slot a déjà été restauré) : en W2 RollbackTriggered suit donc la restauration et porte la génération de la garde, aucune. |
| SC-04 | W3 | IJ-07 | InstallCallIssued < InstallEffectApplied < InstallAcknowledged < TransactionTaskCancelled < RollbackTriggered < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged | named | Annulation après acquittement : la pose est acquittée, la tâche est détruite pendant la lecture de preuve ; la garde nomme la génération réservée ; la restauration passe après le gel dans la file (consommateur unique) ; le noyau porte le candidat jusqu'à LQ-05-04 puis revient au PSK d'avant. |
| SC-05 | W4 | none | InstallCallIssued < InstallEffectApplied < InstallAcknowledged < RollbackTriggered < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged | named | Échec ordinaire sans destruction (silence du client, délai de 45 s) : aucune ligne d'annulation de la tâche ; la garde défait la transaction sous la génération réservée ; le pair entre dans la période de repos de dix secondes : une nouvelle négociation avant son terme est refusée. |
| SC-06 | W5 | IJ-04 | InstallCallIssued < InstallEffectApplied < InstallAcknowledged < RollbackTriggered < RestoreCallIssued < RestoreFailed | named | Restauration refusée avant l'envoi : aucune écriture dans le noyau, qui garde le candidat ; le journal dit l'échec (LQ-05-06) ; le slot reste preparing et le pair réservé, en échec fermé (D-26) : aucune nouvelle négociation n'est servie. La garde est désarmée, mais le récupérateur redemande la restauration à son tour suivant, dix secondes plus tard au plus (D-112) : l'injection ne visant que la première requête, l'effet puis l'acquittement de la restauration suivent, sans nouvelle ligne LQ-05-02, le noyau revient au PSK d'avant et le repos de dix secondes commence. event_order s'arrête au premier échec. |
| SC-07 | W5 | IJ-05 | InstallCallIssued < InstallEffectApplied < InstallAcknowledged < RollbackTriggered < RestoreCallIssued < RestoreEffectApplied < RestoreFailed | named | Restauration faite, accusé perdu : le noyau porte déjà le PSK d'avant (LQ-05-04 vu) alors que le journal dit l'échec (LQ-05-06) et que le slot reste preparing, en échec fermé : la table des slots ne sait pas que la restauration a pris effet. Le récupérateur redemande la restauration dix secondes plus tard au plus (D-112) : le PSK d'avant est réécrit (une nouvelle clé de retenue si le slot d'avant était vide sur un pair de plancher ml_kem), acquitté, et le slot quitte preparing. event_order s'arrête au premier échec. |
| SC-08 | W5 | IJ-06 | InstallCallIssued < InstallEffectApplied < InstallAcknowledged < RollbackTriggered < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged | named | Restauration gelée plus courte que le plafond pendant qu'une nouvelle négociation du même pair arrive : la nouvelle préparation attend le verrou global `transactions` (transaction.rs, gardé par write_then_record, CP-17 ; PC-08), aucune pose n'est émise entre LQ-05-03 et LQ-05-05, puis la préparation est refusée par la période de repos. |
| SC-09 | W4 | none | InstallCallIssued < InstallEffectApplied < InstallAcknowledged < RollbackTriggered < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged < SlotClearEffectApplied | named | D-16 : le slot précédent est un PSK négocié dû à la réclamation (échéance de 24 h franchie pendant que le slot est preparing ; la voie du silence de plus de 300 s n'est pas atteinte par l'arrangement ci-dessous) ; après l'acquittement de la restauration le PSK restauré est réclamé dans le même rollback : une seconde écriture efface le slot, ce qui se lit au noyau comme une clé de retenue pour un pair de plancher ml_kem (LQ-05-07). L'état restauré peut ne jamais être lu par INS-03 ; la ligne « reclaimed a negotiated PSK » et deux lignes d'acquittement consécutives en sont la trace. |

### 2.8 Code corrigé : ce qu'on attend de D-08 et de D-16

| Attendu | Fiche | Attendu écrit avant exécution | Observable par le protocole | Comment | Tests de garde |
|---|---|---|---|---|---|
| CX-01 | D-08 | La restauration du chemin de la garde est gardée par la génération réservée : sous une garde qui nomme la génération (W3, W4, W5) elle restaure tant que le slot la porte ; sous une garde sans génération (W1) elle est bornée par la transaction et le défi ; une restauration qui nomme une autre génération est sans effet. | non | la restauration d'un candidat posé est observable (l'empreinte revient), non la comparaison de génération : ni la génération ni le propriétaire ne sont journalisés (IN-06) ; la contre-épreuve CE-01 ne voit qu'une restauration périmée qui écraserait un état plus récent | a_rollback_naming_another_generation_is_a_no_op (crates/heliosd/src/key_negotiation/tests/transaction.rs) ; a_rollback_given_the_generation_prepare_returned_restores_the_slot (crates/heliosd/src/key_negotiation/tests/transaction.rs) ; closing_an_unconfirmed_session_requests_rollback (crates/aether-key-negotiation/src/tests/rollback.rs) |
| CX-02 | D-16 | Après un rollback, l'échéance, la réclamation par silence ou par volume dues à l'état restauré s'appliquent aussitôt, dans le même rollback : deux écritures (restauration puis effacement), sans attendre le sondage de dix secondes (RECLAIM_POLL, server.rs). | oui | seulement sous l'arrangement de S-05 (SC-09) : le PSK précédent doit devenir dû pendant que le slot est preparing ; un PSK déjà dû avant la réservation est effacé par le réclamateur périodique en moins de dix secondes (transaction.rs, reclaimable : seuls les slots committed) et la préparation trouve un slot vide ; sous cet arrangement, journal « reclaimed a negotiated PSK » après la ligne de la restauration, deux écritures acquittées consécutives, effacement vu par INS-03 (LQ-05-07 : clé de retenue pour un pair de plancher ml_kem) ; le PSK restauré peut n'être jamais lu (LQ-05-04 invisible) ; la règle qui réclame (échéance, silence, volume) ne se lit pas dans la trace | a_rollback_restoring_an_expired_psk_clears_it_at_once (crates/heliosd/src/key_negotiation/tests/reclaimer.rs) ; a_rollback_restoring_a_fresh_psk_keeps_it (crates/heliosd/src/key_negotiation/tests/reclaimer.rs) ; a_rollback_restoring_a_silent_peers_psk_reclaims_it_at_once (crates/heliosd/src/key_negotiation/tests/reclaimer.rs) ; a_reclamation_check_for_a_superseded_restore_changes_nothing (crates/heliosd/src/key_negotiation/tests/reclaimer.rs) |
| CX-03 | D-27 | La restauration et l'écriture de la table forment une opération que l'annulation de l'appelant ne scinde pas : une tâche de rollback détruite pendant l'attente du backend laisse quand même la table d'accord avec le noyau une fois l'accusé reçu. | non | la table des slots n'est pas observable ; l'effet de la restauration l'est (l'empreinte revient) et une restauration non terminée se lirait comme un candidat resté dans le noyau | a_cancelled_rollback_still_completes_once_the_backend_acknowledges (crates/heliosd/src/key_negotiation/tests/transaction_cancellation.rs) ; cancellation_after_backend_clear_still_records_the_empty_slot (crates/heliosd/src/key_negotiation/tests/reclaimer.rs) |
| CX-04 | D-12 | La confiance du client est relue au commit, après la preuve ; un refus à cette étape déclenche le rollback par la garde sans effet durable : la restauration suit les mêmes chemins que les autres échecs de confirm. | oui | journal « the client's trust no longer holds at the commit » puis la chaîne de restauration d'une fenêtre ordinaire (W4) ; aucun essai de refus n'est joué par ce lot : le refus du commit n'est pas une grandeur du lot et sa garde est celle des deux tests unitaires nommés | a_client_certificate_that_expires_while_preparing_does_not_commit (crates/heliosd/src/key_negotiation/tests/transaction.rs) ; a_client_whose_pinned_identity_changes_while_preparing_does_not_commit (crates/heliosd/src/key_negotiation/tests/transaction.rs) |

Aucune correction ouverte déclarée pour ce lot.

| Correction close | Statut | Fusion | Texte |
|---|---|---|---|
| D-57 | fusionne | 4d06395d | corrigée : une restauration en file arrivant après un retrait puis une réadmission du pair reposait le PSK de l'ancienne admission ; l'installation porte désormais l'époque d'admission et refuse une admission retirée. Non joué par le protocole (PC-06) |
| D-73 | fusionne | 9b32a15a | corrigée : après l'échec d'une restauration, la configuration en mémoire gardait le candidat jamais commité ; une erreur d'écriture n'est plus défaite pour une restauration (SC-07, CP-12) |
| D-91 | fusionne | 2695fb53 | corrigée : une publication construite pendant qu'un slot est preparing et appliquée après une restauration pouvait reposer le candidat jamais commité ; les PSK remplacés sont écartés des publications et une restauration dépassée garde le PSK de l'opérateur (CP-12). Non joué par le protocole (PC-06) |
| D-102 | fusionne | 6a45cdee | corrigée : le §11.3 du contrat s'aligne sur le §13 étape 4 et sur le code, la réécriture du PSK précédent échouée à l'abandon d'une transaction est redemandée une fois à la sortie de la connexion. Non joué par le protocole (Limites) |
| D-81 | fusionne | e6029956 | corrigée par le responsable : l'API refuse en 409 une modification construite avant un autre changement et un retrait n'est jamais refusé (contrat §11.2) ; restes D-125 et D-126. Non joué par le protocole (PC-06) |
| D-125 | fusionne | c831e1e0 | corrigée : une révocation ne republie que les clés que le fichier déclare encore, et le §11.2 est corrigé ; deux révocations rapprochées ne réadmettent plus le premier pair retiré. Non joué par le protocole (PC-06) |
| D-126 | fusionne | c95cd7f2 | corrigée par décision du responsable (DEC-25) : GET /api/network rend un jeton de version que POST exige ; un corps préparé avant un retrait est refusé. Non joué par le protocole (PC-06 et PC-10) |

### 2.9 Ce que l'état du pair permet de conclure

Le lot lit l'empreinte du PSK du pair (12 caractères, jamais le PSK) et le journal de heliosd. La génération numérique n'est pas une sortie de la gateway pendant un rollback : sa valeur est lue au journal debug quand il la porte, déduite de la fenêtre sinon (champ generation_basis : journal, derivee, aucune, non_observee).

| Inférence | Observation | Permet | Interdit |
|---|---|---|---|
| IN-01 | L'empreinte lue par INS-03 est celle du candidat après la destruction de la tâche (LQ-05-01). | le noyau porte le candidat à cet instant : l'effet de la pose précède cette lecture, et la restauration n'a pas encore pris effet | dire que l'appel de pose a réussi ou échoué (l'accusé est un autre événement), que la restauration est perdue (elle peut être en file derrière un gel), ou que la session de transport utilise ce PSK (EXP-03) |
| IN-02 | L'empreinte lue après la restauration est égale à celle lue juste avant la pose. | le noyau porte le PSK d'avant la réservation à cet instant | dire qu'une écriture de restauration a eu lieu : une pose sans effet donne la même empreinte (IP-05) ; dater l'effet de la restauration ; conclure que la table des slots est restaurée |
| IN-03 | L'empreinte réservée de l'absence de PSK est lue pour le pair ou, pour un pair de plancher ml_kem, une empreinte qui n'est celle d'aucun PSK connu de l'essai, qui diffère de celle du candidat lue en Q-02, et qu'une ligne « cleared » du journal accompagne. Sans cette ligne ou sans Q-02, une empreinte inconnue peut être celle du candidat, que le client n'a pas reçu sous IJ-01 et IJ-02 : rien ne s'en conclut. | le noyau ne porte aucun PSK partagé avec le pair à cet instant (absence de PSK, ou clé de retenue) | dire par quelle voie : slot précédent vide restauré vide, ou PSK restauré puis réclamé aussitôt (D-16) ; conclure sur la session de transport |
| IN-04 | Les lignes du journal « peer PSK slot installed » et « peer PSK slot cleared », comptées entre deux événements. | le nombre et l'ordre des écritures acquittées par le backend, en position de pose ou de restauration selon l'ordre et l'empreinte | attribuer une ligne à la pose plutôt qu'à la restauration par son texte seul (aucune transaction ni génération dans le message) ; conclure sur une écriture échouée sans le journal d'échec distinct |
| IN-05 | Les envois netlink d'écriture de pair vus par le témoin d'appels (LINS-05-01), horodatés. | le nombre et l'ordre des écritures émises par heliosd, y compris celles dont l'accusé est perdu, et l'occurrence injectée | lire le PSK de la requête ; dire quelle génération ou quelle transaction porte l'écriture ; conclure que le noyau l'a appliquée |
| IN-06 | La génération des événements de rollback et de restauration : aucune sortie de heliosd ne la donne à la gateway pendant un rollback. | la déduire par la fenêtre : garde sans génération en W1, génération nommée en W2 à W5 (generation_basis derivee ou aucune) ; la lire quand le journal debug la porte (journal) | lire la valeur numérique de la génération réservée ; comparer deux générations ; dire laquelle des deux gardes (génération ou propriété) a écarté une restauration périmée |

### 2.10 Manques d'EXP-PLAN

- **G-01** : La ligne EXP-05 d'EXP-PLAN ne donne que Q-01 à Q-03 (la pose) et cite neuf événements, dont l'annulation de la tâche, le déclenchement du rollback, l'appel, l'effet et l'échec de la restauration et l'effacement du slot : EXP-PLAN n'a ni famille d'instants ni grandeur pour eux. Définis ici : les genres locaux task_cancel, rollback_trigger, restore_call, restore_effect, restore_ack, restore_failure et slot_clear_effect, et les grandeurs locales LQ-05-01 (destruction de la tâche), LQ-05-02 (décision de rollback), LQ-05-03 (appel de restauration), LQ-05-04 (effet de la restauration), LQ-05-05 (acquittement de la restauration), LQ-05-06 (échec de la restauration) et LQ-05-07 (effacement du slot).
- **G-02** : RestoreAcknowledged est absent de la ligne du lot alors que events.yaml étend à la restauration le découpage appel, effet, acquittement (« Découpage appel, effet, acquittement étendu à la restauration par le producteur ») : la grandeur locale LQ-05-05 le porte, l'événement est ajouté à la liste des événements du lot.
- **G-03** : EXP-PLAN n'a aucun instrument d'injection d'interruption : INS-11 est l'injection d'un saut d'horloge et de la suspension de l'hôte, sans source choisie. Défini ici, comme proposition : l'injecteur et témoin d'appels LINS-05-01 (strace, ptrace), jamais un outil choisi ; le lot dit pourquoi l'injection ne modifie pas le code.
- **G-04** : Les intervalles d'EXP-PLAN (INT-01 à INT-03) relient pose, handshake et publication ; aucun ne relie l'effet de la pose à l'annulation, l'annulation à la restauration ou le déclenchement du rollback à son acquittement. Intervalles locaux : LINT-05-01, LINT-05-02, LINT-05-03 et LINT-05-04.
- **G-05** : Aucune hypothèse de mesure d'EXP-PLAN ne couvre un observateur qui gèle un fil d'exécution de la gateway pendant une durée choisie ; LMH-05-01 (le témoin d'appels ne change que les durées) et LMH-05-02 (l'effet d'une écriture de pair précède la lecture de son accusé) sont définies localement, avec leur réfutation.
- **G-06** : IR-02 d'EXP-PLAN liste les champs d'une ligne de trace sans la génération ni la fenêtre d'annulation ni l'injection : le schéma de ce lot ajoute les champs window, injection_id, generation et generation_basis ; chaque événement de rollback et de restauration porte sa génération (ou dit pourquoi elle n'est pas lue).
- **G-07** : Q-01 et Q-03 sont des instants du journal de heliosd (INS-04) : le journal ne distingue pas la pose de la restauration (même message « peer PSK slot installed » ou « cleared », ni transaction ni génération). EXP-PLAN n'en dit rien ; la distinction se fait par l'ordre et par l'empreinte (INS-03) et se déclare comme limite du contrat d'observation (IN-04).
- **G-08** : Le récupérateur et les lectures de preuve de heliosd émettent eux aussi des requêtes netlink : le comptage des appels d'un témoin d'appels n'est pas celui des seules poses ; EXP-PLAN ne le dit pas. L'étalonnage (S-02) relève le rang de l'appel visé (il lit le contenu des requêtes pour le trouver ; l'injection, elle, choisit par rang) et le comptage est écarté d'un essai si l'appel injecté n'est pas la pose. La lecture observe_peer de reclaim_restored après chaque restauration réussie (CP-18) est une requête netlink de plus à compter, et la lecture observe_handshake de install_candidate après l'acquittement de la pose en est une autre (transaction.rs, observe_handshake).
- **G-09** : Le critère CR-08 (restauration périmée qui écrase une négociation plus récente) n'est atteint par aucune épreuve du protocole : le pair reste réservé pendant la restauration (§11.1), aucune négociation ne peut se produire entre les deux ; il n'est gardé que par les tests unitaires nommés de D-08 ; la réadmission du pair relève de D-57, corrigée et non jouée ici. Déclaré non atteint, jamais crédité à CE-01.

## 3. Chemin dans le code

Chaque point est relu au fichier et à la ligne de la base de code ; le validateur vérifie que le symbole figure à la ligne (à trois lignes près).

| Point | Côté | Fichier | Ligne | Symbole | Rôle |
|---|---|---|---|---|---|
| CP-01 | gateway | crates/aether-key-negotiation/src/server.rs | 340 | MAX_CONNECTION_LIFETIME | plafond absolu de 90 s : timeout autour de handle_connection ; c'est la seule voie lue qui détruit la tâche entière d'une négociation en cours (arrêt du runtime mis à part) ; depuis D-204 la fermeture de la connexion par le client interrompt aussi prepare, par une autre voie : la garde défait la transaction par roll_back, sans la ligne LQ-05-01 (PC-12) ; détruire un futur n'exécute aucun code |
| CP-02 | gateway | crates/aether-key-negotiation/src/server.rs | 602 | RollbackGuard::arm( | la garde est armée avant prepare : l'intervalle de prepare, qui réserve et pose, est couvert |
| CP-03 | gateway | crates/aether-key-negotiation/src/server.rs | 631 | guard.set_reserved_generation(prepared.reserved_generation) | la génération n'est transmise à la garde que quand prepare a rendu ; avant, la garde n'en nomme aucune (D-08) |
| CP-04 | gateway | crates/aether-key-negotiation/src/transaction.rs | 134 | impl Drop for RollbackGuard | destruction : journal warn (LQ-05-01) puis rollback lancé hors bande ; Drop ne peut pas attendre, la restauration est donc une tâche détachée |
| CP-05 | gateway | crates/aether-key-negotiation/src/transaction.rs | 154 | runtime.spawn(async move | la restauration part sur le runtime courant ; sans runtime (arrêt) aucune restauration n'est lancée, le slot est vidé au prochain démarrage (non relu ici : EXP-06) |
| CP-06 | gateway | crates/aether-key-negotiation/src/server.rs | 750 | handler.confirm_unless_departed(message, departed) | la confirmation n'a pas de délai propre : une attente du backend peut dépasser le plafond ; la garde n'est désarmée qu'après Ok, donc une destruction pendant la confirmation restaure ; depuis D-204, la fermeture de la connexion par le client interrompt l'attente du handshake et restaure aussi ; elle n'est regardée qu'entre deux lectures, une dernière lecture la suit, et la preuve que celle-ci trouve va jusqu'au commit ; une lecture gelée (IJ-07) n'est donc pas interrompue par elle ; pour prepare, voir CP-01 et PC-12 |
| CP-07 | gateway | crates/aether-key-negotiation/src/server.rs | 676 | let confirmation = tokio::time::timeout( | l'attente de la confirmation est bornée à 45 s et au plafond restant : l'échec ordinaire (W4) passe par guard.roll_back, sans destruction |
| CP-08 | gateway | crates/heliosd/src/key_negotiation/protocol.rs | 228 | let Some(reserved_generation) | la réservation prend la génération suivante sous le verrou des transactions ; la génération est rendue dans PreparedNegotiation |
| CP-09 | gateway | crates/heliosd/src/key_negotiation/protocol.rs | 482 | self.abandon( | échec de la pose dans prepare : abandon sous Some(génération) ; le rollback de la garde qui suit (génération absente) trouve un slot restauré et ne fait rien |
| CP-10 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1259 | pub(super) async fn install_candidate | pose sous le verrou des transactions pris par référence : la destruction de l'appelant libère le verrou ; install_attempted est levé avant l'appel |
| CP-11 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 967 | async fn install( | la requête est mise dans le canal avant l'attente de la réponse : détruire l'attente laisse la requête en file, qui sera exécutée |
| CP-12 | gateway | crates/heliosd/src/orchestrator/data_plane.rs | 412 | wg.configure_peer(&peer) | l'écriture du backend ; le PSK en mémoire est mis à jour avant, restauré à l'ancienne valeur après une erreur, sauf pour une restauration, et une restauration dépassée par un PSK publié par l'opérateur garde celui-ci et l'écrit au backend (D-91), l'acquittement est journalisé après le retour (l. 430) même sans demandeur ; une erreur est tenue pour une absence d'effet ; un pair de plancher ml_kem sans PSK est écrit sous une clé de retenue aléatoire, tirée à chaque écriture (peer_config), jamais sans PSK |
| CP-13 | gateway | crates/heliosd/src/orchestrator/mod.rs | 402 | psk_request = psk_rx.recv() | consommateur unique des écritures de PSK (canal de capacité 8, créé par daemon.rs) : l'ordre de la file est l'ordre d'exécution ; un appel bloquant retarde les suivants |
| CP-14 | gateway | crates/helios-wireguard/src/kernel.rs | 274 | async fn configure_peer | l'appel du backend n'a aucun point d'attente entre la construction du pair et l'écriture : une fois lancé, il ne s'interrompt pas ; le verrou de l'API est synchrone |
| CP-15 | gateway | crates/heliosd/src/key_negotiation/protocol.rs | 907 | async fn rollback | journal info à l'entrée (LQ-05-02) puis abandon : la ligne est émise même quand abandon ne fait rien |
| CP-16 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1108 | reserved_generation.is_some_and | garde de génération (D-08) : sans effet si la génération nommée n'est pas celle du slot ; aucune génération (None) : seules la transaction et le défi identifient la réservation |
| CP-17 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1013 | tokio::spawn(async move | write_then_record : l'écriture de restauration et l'enregistrement dans la table sont une tâche détachée que la destruction de l'appelant n'interrompt pas (D-27) |
| CP-18 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1190 | check.apply(&peer, next_generation) | après une restauration réussie, l'état restauré est évalué aussitôt (D-16) : écriture d'effacement dans le même rollback si dû |
| CP-19 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1205 | key-negotiation rollback failed | échec de l'écriture de restauration : journal error (LQ-05-06), le slot reste preparing et le pair réservé ; l'appelant ne le sait pas (abandon rend ()), la garde est désarmée ensuite (D-26) ; la restauration due est inscrite avant l'écriture (restores_owed) et le récupérateur la redemande à chaque tour, toutes les dix secondes, tant que la réservation tient (resume_refused_restores, D-112) |
| CP-20 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 457 | POST_INSTALL_REST | repos de dix secondes après un rollback dont l'installation a été tentée : le pair refuse une nouvelle pose avant son terme ; il court de la restauration réussie, pas de son échec |

### 3.1 Sources tierces lues localement

| Lecture | Source | Fichier | Ligne | Symbole | Version | SHA-256 | Lu |
|---|---|---|---|---|---|---|---|
| TPR-01 | TP-01 | netlink.rs | 117 | fn netlink_request_genl | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | tant que l'identifiant de famille du message est nul, une première requête de résolution de famille précède la requête de l'écriture : deux requêtes netlink par appel de configure_peer (G-08) ; la valeur initiale nulle de cet identifiant vient de netlink-packet-generic 0.5.0, crate non listée ni hachée dans EXP-PLAN : non lu, à vérifier ; defguard seul n'établit que la condition de la requête de résolution |
| TPR-02 | TP-01 | netlink.rs | 151 | fn netlink_request<I> | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | un socket neuf par requête ; un envoi (l. 177) puis une boucle de lecture de l'accusé (l. 188) ; une erreur de lecture est rendue en erreur, après l'envoi : l'effet dans le noyau n'est pas défait |
| TPR-03 | TP-01 | netlink.rs | 408 | pub(crate) fn set_peer | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | une seule requête SetDevice avec accusé demandé (NLM_F_ACK), sans ReplacePeers : la pose et la restauration de la gateway écrivent un pair par une requête |
| TPR-04 | TP-01 | wgapi_linux.rs | 143 | fn configure_peer | 0.12.6 | 0a4c052ab0546ded3166f637993f4d7652add7f30782701b8aef8ca10189f98f | enveloppe de set_peer : aucune autre écriture, aucune relecture |

### 3.2 Sources non lues

- **TP-04** : module noyau WireGuard : application de SetDevice pendant l'appel d'envoi ou à la lecture de l'accusé (LMH-05-02), atomicité de l'écriture d'un pair, effet sur le PSK d'une session en cours, effacement par clé nulle — non lu : à vérifier sur la cible.
- **TP-06** : wireguard-tools (wg show preshared-keys) : forme de la sortie d'INS-03, d'après scripts/target_campaign.py, non lu ; l'absence de PSK est écrite « (none) » dans la littérature courante, non vérifiée ici — non lu : à vérifier.

## 4. Protocole

Une gateway heliosd sur Linux et un client de négociation d'essai (Orion headless, build de test, ou outil d'essai) sur une cible dédiée autorisée (AC-01 à AC-08, AC-07). Les deux modes ml_kem et static_psk. Rien ne peut être joué tant qu'APPROVAL.md ne reconnaît aucune cible réelle : le banc netns (BANC-NETNS) peut éprouver un instrument (IR-05), jamais rendre un verdict.

Ordre des phases : instrument, pose, annulation, restauration, observation.

### 4.1 Préconditions

- **PC-01** : Décision écrite du responsable reconnaissant la cible (AC-01) et l'injection (AC-07) ; données d'essai seulement (AC-04, IR-04).
- **PC-02** : Versions relevées et consignées avant le premier essai : noyau, module WireGuard, wireguard-tools, strace, defguard 0.12.6, netlink-packet-wireguard 0.5.1, révision Helios et Orion, empreinte des binaires (VC-02, MH-08).
- **PC-03** : Critères de réussite et d'échec, population des essais, scénarios et règles de décision commités avant la première exécution ; la trace cite ce commit (VC-01).
- **PC-04** : Gateway, lecteur INS-03, témoin LINS-05-01 et journal sur le même hôte (MH-01) ; le runtime de heliosd est multi-fil (attribut tokio::main, nombre de fils égal au nombre de cœurs, au moins deux : à vérifier sur la cible), sans quoi le gel d'un fil bloquerait aussi le plafond de 90 s.
- **PC-05** : Journal de heliosd au niveau debug pour les lignes « rollback ignored » et « cancelled before the candidate reached the data plane » ; au moins un essai à niveau info pour en mesurer l'effet (INS-04).
- **PC-06** : Configuration du réseau figée pendant chaque essai : aucune publication qui retire ou réadmet le pair (D-17 par le slot, D-57 par l'époque d'admission pour le plan de données, D-81 par le refus 409 de l'API ; D-125 et D-126 corrigées) ; un essai pendant lequel une telle publication a eu lieu est écarté et consigné.
- **PC-07** : Survie de l'accès de gestion et restauration prévues (AC-05, AC-06) ; le témoin est détaché et le pair d'essai retiré à la fin de chaque série.
- **PC-08** : Un seul pair d'essai et un seul client à la fois ; le récupérateur et les lectures de preuve de heliosd émettent aussi des requêtes netlink : le comptage de l'étalonnage (S-02) en tient compte (G-08) ; la restauration garde le verrou global `transactions` (transaction.rs ; write_then_record, CP-17) : sous IJ-06 la préparation d'un autre pair et le réclamateur attendraient aussi, d'où un seul pair d'essai (SC-08).
- **PC-09** : Portée de ptrace relevée avant le premier essai : valeur de ptrace_scope (Yama), capacité CAP_SYS_PTRACE (AC-03), durcissement de l'unité systemd de heliosd qui interdit ou restreint ptrace : à relever sur la cible, non lu ici.
- **PC-10** : Aucun autre écrivain de network.toml pendant l'essai que heliosd pour la négociation essayée : ni commande heliosd, ni API d'administration, ni édition à la main, ni script (le commit qui relève le plancher attend le verrou du fichier au plus deux secondes et est refusé au-delà). Vérification : comparer network.toml avant et après l'essai, hors minimum_key_negotiation_mode, et consigner les commandes lancées.
- **PC-11** : Table scellée des PSK statiques lisible au démarrage de heliosd, relevé au journal avant le premier essai, la preuve étant qu'aucune ligne error « static PSK table not read: these peers are posed under a blocking key and cannot connect without a PSK; repair the table, then restart » ne figure au démarrage et que GET /api/status ne porte pas static_psk_table_unread : sinon tout pair sans PSK, quel que soit son mode, est posé sous une clé aléatoire (§11.1) et les empreintes lues ne sont pas interprétables. Table lue, un pair de plancher ml_kem sans PSK porte quand même une clé de retenue aléatoire (CP-12).
- **PC-12** : Client d'essai écrit pour le protocole, non Orion, dans les essais qui gèlent la pose (IJ-01, IJ-02 ; SC-01, SC-02 et leurs contre-épreuves) : keep-alive QUIC de période inférieure aux 50 s d'inactivité admises, et aucun délai de réponse propre. Orion ferme à 15 s sans réponse, et une connexion sans keep-alive tombe à 50 s : depuis D-204 cette fermeture interrompt prepare avant le plafond de 90 s. Contrôle : la ligne « key negotiation abandoned: the connection closed during the preparation » est absente du journal, sinon l'essai est écarté et consigné.

### 4.2 Population

Par mode : 10 essais nominaux par scénario ; par contre-épreuve : 5. Choix de protocole : dix essais par scénario et par mode, cinq par contre-épreuve ; il n'est pas dérivé d'un calcul de puissance. Chaque essai qui dépasse le plafond dure plus de 100 s (gels de 100 s d'IJ-01, IJ-02 et IJ-07 ; IJ-03 à IJ-06 ne le dépassent pas), soit quelques heures pour la population ; le plafond de 90 s est une constante du code. Une exécution réfute une hypothèse, elle n'établit pas une propriété de course (VC-08, IMP-01).

### 4.3 Étapes

Chaque attendu est écrit avant l'exécution.

| Étape | Phase | Action | Instruments | Grandeurs | Attendu |
|---|---|---|---|---|---|
| S-01 | instrument | Éprouver les instruments (IR-05) : changer à un instant connu le PSK du pair d'essai par l'outil d'essai et vérifier que INS-03 et le témoin d'appels le voient ; écrire un PSK identique et vérifier qu'INS-03 ne voit rien (CE-02) ; n'écrire rien et vérifier qu'ils ne voient rien. | INS-03, INS-04 | Q-02 | INS-03 voit le changement provoqué dans une fenêtre inférieure à sa période d'échantillonnage ; il ne voit pas l'écriture d'un PSK identique ; aucune écriture sans provocation. L'instrument est recevable seulement à ces conditions. |
| S-02 | instrument | Étalonnage sans injection : une négociation nominale avec le témoin passif (LMH-05-01) ; relever la séquence des appels réseau d'une pose (résolution de famille, écriture, lecture de l'accusé), le nombre d'appels des lectures périodiques du récupérateur et de la preuve, et les lignes du journal ; lire le contenu des requêtes pour trouver le rang de l'écriture parmi les appels, et fixer par ce rang (when=) l'occurrence visée par chaque injection. | INS-04, INS-03 | Q-01, Q-02, Q-03 | Q-01 précède Q-02, Q-02 précède ou égale Q-03 (OR-01, OR-02) ; la pose émet deux requêtes (TPR-01) dont la seconde est l'écriture ; l'occurrence visée par chaque injection est identifiée sans ambiguïté ; sinon l'essai est irrecevable. |
| S-03 | pose | Injecter, par mode, les gels et l'erreur de pose (IJ-01, IJ-02, IJ-03) pendant une négociation du client d'essai ; relever l'appel de pose, l'effet, l'acquittement et la destruction de la tâche. | LINS-05-01, INS-04, INS-03 | Q-01, Q-02, Q-03, LQ-05-01 | Attendus des scénarios SC-01, SC-02 et SC-03, écrits avant exécution : effet avant la destruction et acquittement après (SC-01), effet et acquittement après la destruction (SC-02), erreur après effet (SC-03). Les ordres sont ceux de OR-03 et OR-04 ; les nombres ne sont pas des seuils : l'attendu est l'ordre. |
| S-04 | annulation | Injecter le gel pendant la lecture de preuve de confirm (IJ-07) et jouer le silence du client jusqu'au délai de 45 s (W4) ; relever la décision de rollback et la présence ou l'absence de la ligne de destruction de la tâche. | LINS-05-01, INS-04, INS-03 | Q-03, LQ-05-01, LQ-05-02 | Attendus de SC-04 et SC-05 : la destruction de la tâche est présente sous IJ-07 et absente en W4 ; la décision de rollback suit l'acquittement de la pose ; la génération est nommée (CX-01). |
| S-05 | restauration | Relever, après chaque annulation ou échec, l'appel, l'effet, l'acquittement de la restauration et l'effacement du slot ; jouer les échecs de la restauration (IJ-04, IJ-05), le gel de la restauration avec une négociation concurrente (IJ-06) et la restauration d'un PSK dû (SC-09), avec l'arrangement suivant : le PSK précédent doit devenir dû pendant que le slot est preparing (transaction.rs), car un PSK déjà dû avant la réservation est effacé par le réclamateur périodique (RECLAIM_POLL de dix secondes, server.rs ; il ne parcourt que les slots committed, transaction.rs, reclaimable) et la préparation trouve alors un slot vide, hors D-16. Voie de l'échéance : un client d'essai (non le renouvellement d'Orion, qui part à 80 %) lance une négociation dont la pose tombe dans les 45 s qui précèdent les 24 h du PSK précédent (fenêtre : de 24 h moins 45 s à 24 h après son commit, visée au milieu), puis reste silencieux jusqu'au délai de 45 s (W4) : l'échéance est franchie pendant preparing. Voie du silence : conditionnelle, non atteinte par ce protocole (un pair qui renouvelle par un tunnel vivant n'est pas silencieux, et un pair silencieux depuis plus de 300 s est déjà effacé par le réclamateur). Trace attendue : trois écritures de pair acquittées, la pose du candidat, la restauration, puis l'effacement, et la ligne « reclaimed a negotiated PSK » après la ligne de la restauration ; si le slot précédent est trouvé vide, l'essai est écarté et consigné, sans conclusion sur D-16. | LINS-05-01, INS-04, INS-03 | LQ-05-02, LQ-05-03, LQ-05-04, LQ-05-05, LQ-05-06, LQ-05-07 | Attendus de SC-06 à SC-09 : échec visible au journal avec le noyau resté au candidat jusqu'à la reprise par le récupérateur (SC-06) ; échec visible avec le noyau déjà restauré (SC-07) ; aucune pose entre l'appel et l'acquittement de la restauration gelée (SC-08) ; effacement dans le même rollback pour un PSK dû (SC-09, CX-02), seulement si l'arrangement de l'action est atteint ; sinon essai écarté. |
| S-06 | observation | Relever l'état final du pair : empreinte lue, lignes du journal, essai d'une nouvelle négociation avant et après le repos de dix secondes ; rejouer la contre-épreuve de génération (CE-01) ; restaurer la cible (AC-06) : témoin détaché, pair d'essai retiré. | INS-03, INS-04, LINS-05-01 | Q-02, LQ-05-04, LQ-05-07 | L'empreinte finale est celle d'avant la réservation (pour un slot vide, voir LQ-05-07), y compris après un échec de restauration une fois la reprise acquittée ; avant cette reprise le candidat reste sous SC-06. Une nouvelle négociation avant dix secondes est refusée (SC-05, SC-08) ; après un échec de restauration elle l'est par l'échec fermé jusqu'à la reprise, puis par le repos de dix secondes qui suit la restauration réussie (SC-06, SC-07). |

### 4.4 Critères

Réussite :

- **CR-01** : Sous IJ-02 (SC-01), l'ordre est Q-01, Q-02, LQ-05-01 puis Q-03 sur l'horloge de la gateway : avec le client d'essai de PC-12, l'effet précède la destruction de la tâche et l'acquittement la suit (OR-03), au pont d'horloge près.
- **CR-02** : Dans chaque essai avec annulation ou échec, la décision de rollback suit la destruction de la tâche ou l'échec de la pose, l'appel de restauration suit l'acquittement de la pose quand la pose a été acquittée, et précède son propre acquittement (OR-05, OR-06) ; en W2 (SC-03) la pose n'est jamais acquittée et la restauration, lancée par prepare, précède la décision de rollback de la garde.
- **CR-03** : Après chaque restauration, l'empreinte lue par INS-03 est celle d'avant la réservation, ou, si le slot précédent était vide, l'absence de PSK, remplacée pour un pair de plancher ml_kem par l'empreinte d'une clé de retenue, différente de celle lue en Q-02 et accompagnée de la ligne « cleared » ; jamais celle du candidat (LQ-05-04, LQ-05-07).
- **CR-04** : Chaque événement de rollback et de restauration porte sa génération ou l'absence de génération, avec sa base (generation_basis) : aucune ligne de ces familles sans cette information (E-25).

Échec :

- **CR-05** : Une destruction de la tâche sans ligne de rollback dans le délai de la file des écritures, ou un candidat resté dans le noyau après l'acquittement de la restauration, est un échec de ETAT-05 : consigné tel quel (IR-01) et qualifié (VC-04).
- **CR-06** : Une restauration dont l'effet précède l'effet de la pose en file (la restauration passe devant la pose, le candidat reste) contredit l'ordre à consommateur unique : échec de OR-06, qualifié (VC-04) ; sous IJ-01 c'est l'ordre attendu de SC-02 qui est mis à l'épreuve.
- **CR-07** : Un échec de la restauration sans ligne de journal distincte (LQ-05-06 absent alors que le noyau garde le candidat), ou une nouvelle pose servie sur un pair en échec fermé, contredit IFC-11.c6 et D-26 : consigné, qualifié.
- **CR-08** : Une restauration périmée qui écrase l'état d'une négociation plus récente (CE-01) est un échec de ETAT-02 : l'état du noyau suit la dernière transaction qui a possédé le slot. Critère non atteint par le protocole (G-09) : gardé par les tests unitaires de D-08 ; la réadmission d'un pair relève de D-57, corrigée et non jouée ici.

Qualification : Chaque écart est qualifié conforme au contrat permissif, strict, implémentation, ou aucun (VC-04) ; un résultat favorable ne décharge pas HYP-18 sans mesure sur cible (DEC-12) ; le plafond de 90 s, le délai de 45 s et le repos de dix secondes sont des constantes du code, non des seuils choisis par ce lot.

### 4.5 Contre-épreuves

Une contre-épreuve ne détecte que ce que son instrument peut voir : la colonne « Ne peut pas détecter » est aussi importante que la colonne « Détecte ».

| Contre-épreuve | Plateformes | Cible | Mutation | Attendu (écrit avant exécution) | Détecte | Ne peut pas détecter | Tests de garde |
|---|---|---|---|---|---|---|---|
| CE-01 | PLT-LINUX | restauration_generation | Annulation en SC-01 (IJ-02, client d'essai de PC-12) suivie, dès la fin du repos de dix secondes, d'une négociation nominale B du même pair jusqu'à son commit ; lecture de l'empreinte et des lignes « peer PSK slot » après le commit de B. | Attendu écrit avant exécution. Après le commit de B l'empreinte est celle de B et aucune écriture du témoin n'a la forme d'une restauration de A (un PSK d'avant) après l'acquittement de la pose de B. Si la restauration se trompait de génération, un seul sens est observable : trop stricte (la restauration de A est écartée à tort : le candidat de A reste dans le noyau après l'acquittement de la restauration, CR-05). Le sens trop lâche (la restauration de A écraserait B) est non observable ici : le pair reste réservé jusqu'à la fin de la restauration, B ne peut pas être préparé avant elle ; la vérification que l'état de B survit n'est qu'un contrôle de cohérence qui n'exerce aucune garde. | une restauration de A écartée à tort, de sorte que le candidat de A reste dans le noyau, quelle qu'en soit la cause (garde de génération, garde de propriété, ordre de la file) ; la survie de l'état de B est lue comme contrôle de cohérence, sans exercer de garde. | laquelle des deux gardes (génération de D-08 ou propriété par transaction et défi) a écarté une restauration périmée : la trace ne voit ni la génération numérique ni le propriétaire (IN-06) ; ne produit pas une restauration périmée à la demande : le pair reste réservé jusqu'à la fin de la restauration (§11.1), donc B ne peut pas réserver avant elle et le sens trop lâche (une restauration périmée qui écrase B, CR-08) n'est atteint par aucune épreuve du protocole ; ne prouve pas la garde de génération de D-08, dont les tests unitaires sont la garde (a_rollback_naming_another_generation_is_a_no_op, a_rollback_given_the_generation_prepare_returned_restores_the_slot, closing_an_unconfirmed_session_requests_rollback) ; ni stale_rollback_cannot_undo_a_newer_preparation (propriété par la transaction). | a_rollback_naming_another_generation_is_a_no_op ; a_rollback_given_the_generation_prepare_returned_restores_the_slot ; closing_an_unconfirmed_session_requests_rollback ; stale_rollback_cannot_undo_a_newer_preparation |
| CE-02 | PLT-LINUX | instrument | Écriture, par l'outil d'essai et à un instant connu, d'un PSK identique à celui du pair (sans effet), puis d'un PSK différent ; lecture d'INS-03 et du témoin d'appels pendant les deux. | Attendu écrit avant exécution (IR-05, VC-05) : le témoin voit les deux écritures, INS-03 ne voit que la seconde. Si INS-03 voit la première, l'instrument invente un changement ; s'il ne voit pas la seconde, il est aveugle : la mesure n'est pas recevable. | la cécité d'INS-03 à une écriture d'un PSK identique, donc la limite de IN-02 : une restauration d'un PSK égal à l'état lu avant ne se distingue pas d'une absence de restauration par l'empreinte seule ; et l'invention d'un changement. | le comportement du noyau sur un PSK identique (module noyau non lu : à vérifier) ; la logique de la gateway (la garde de génération, la restauration, D-56 pour Orion). |  |
| CE-03 | PLT-LINUX | injecteur | IJ-02 avec un gel de 20 s, plus court que le plafond restant, puis IJ-02 avec le gel de 100 s : même négociation, même client, celui de PC-12 (Orion fermerait à 15 s, donc sous les deux gels). | Attendu écrit avant exécution : avec 20 s de gel l'acquittement de la pose précède toute ligne de destruction de la tâche et la négociation s'achève ; avec 100 s la destruction précède l'acquittement. Si la destruction apparaît sous 20 s, ou n'apparaît pas sous 100 s, l'annulation observée n'est pas due à l'injecteur et SC-01 n'est pas attribuable. | que l'annulation vient du gel dépassant le plafond et non d'une autre cause (fermeture du client, arrêt du runtime) ; l'efficacité de l'injecteur. | ce que fait le noyau pendant le gel ; la logique de restauration ; la valeur du plafond au-delà de la fenêtre testée. |  |
| CE-04 | PLT-LINUX | restauration_cible | Un PSK d'essai distinct de celui du candidat, du PSK statique de configuration et du PSK d'un commit antérieur est posé comme PSK du pair avant la réservation ; annulation en SC-04 ; lecture de l'empreinte après la restauration. | Attendu écrit avant exécution : l'empreinte après la restauration est celle de ce PSK d'essai, ni celle du candidat, ni celle du PSK statique, ni l'absence de PSK, ni une clé de retenue. Un autre résultat montre que la restauration écrit une autre cible que le PSK d'avant la réservation. | une restauration vers une mauvaise cible (candidat, baseline statique, slot vide) quand la cible attendue est un PSK distinct des trois. | laquelle des gardes de D-08 ou de D-16 l'explique ; la valeur du PSK (seule l'empreinte sort) ; le comportement du noyau sur une clé nulle (module noyau non lu : à vérifier). |  |

Les gardes de la restauration par génération (D-08) et de la réclamation immédiate (D-16) sont les tests unitaires nommés, pas ces contre-épreuves.

### 4.6 Reproduction

Un tiers rejoue avec : la liste des versions de PC-02, le commit des critères (PC-03), les commandes de capture, de lecture, de témoin et d'injection avec l'occurrence visée, les durées de gel, le nombre d'essais de population, la période d'échantillonnage. Traces, journaux et journaux du témoin archivés hors dépôt avec leur SHA-256 (VC-07, AC-08).

## 5. Trace attendue

Format : une ligne JSON par événement, UTF-8, un fichier par essai. Horloge de référence : chaque ligne porte l'horloge de sa grandeur (champ clock) ; aucun instant n'est converti vers une autre horloge dans la trace brute ; le pont d'horloge MH-01 est consigné à part ; l'horloge de référence de la lecture d'une série est CK-OBS ; une durée se calcule à l'analyse, jamais dans la trace.

| Champ | Type | Note |
|---|---|---|
| run_id | texte | identifiant de l'exécution |
| trial | entier | numéro d'essai dans la population |
| origin | mesuré ou synthétique | « measured » seulement pour une trace issue d'une exécution ; « synthetic » pour tout exemple |
| platform | texte | PLT-LINUX |
| peer | texte | clé publique abrégée (8 caractères) |
| txid | texte | identifiant de transaction abrégé quand le journal le donne |
| event | texte | identifiant d'événement du référentiel |
| quantity | texte | Q-xx ou LQ-05-xx ; une ligne ne porte qu'une grandeur |
| family | texte | une famille : pose, annulation, rollback ou restauration ; celle de la grandeur |
| clock | texte | CK-xx de la grandeur |
| t | texte | instant ISO 8601 UTC avec nanosecondes sur l'horloge déclarée |
| unit | texte | unité de value_raw |
| value_raw | texte | valeur brute telle que lue ; vide pour un événement sans valeur ; « absent » quand INS-03 lit l'absence de PSK |
| psk_fingerprint | texte | 12 caractères de SHA-256 ; jamais le PSK (IR-04) ; 000000000000 est réservé à l'absence ou à l'inconnu, jamais une empreinte calculée |
| instrument | texte | INS-xx |
| source_ref | texte | ligne de journal ou numéro de trame ou de ligne du témoin |
| window | texte | fenêtre d'annulation W1 à W5, vide si aucune |
| injection_id | texte | IJ-xx de l'injection en cours, « none » sinon |
| generation | entier ou vide | génération nommée par le rollback ou la restauration : entier, ou vide quand la garde n'en nomme aucune ou que la valeur n'est pas lue ; vide pour les autres familles |
| generation_basis | texte | journal, derivee, aucune ou non_observee pour les événements de rollback et de restauration ; vide pour les autres familles |

| Grandeur | Événement | Famille | Horloge | Porte la génération |
|---|---|---|---|---|
| Q-01 | InstallCallIssued | pose | CK-GW-WALL | non |
| Q-02 | InstallEffectApplied | pose | CK-OBS | non |
| Q-03 | InstallAcknowledged | pose | CK-GW-WALL | non |
| LQ-05-01 | TransactionTaskCancelled | annulation | CK-GW-WALL | non |
| LQ-05-02 | RollbackTriggered | rollback | CK-GW-WALL | oui |
| LQ-05-03 | RestoreCallIssued | restauration | CK-GW-WALL | oui |
| LQ-05-04 | RestoreEffectApplied | restauration | CK-OBS | oui |
| LQ-05-05 | RestoreAcknowledged | restauration | CK-GW-WALL | oui |
| LQ-05-06 | RestoreFailed | restauration | CK-GW-WALL | oui |
| LQ-05-07 | SlotClearEffectApplied | restauration | CK-OBS | oui |

Durées calculées à l'analyse, jamais écrites dans la trace :

| Durée | Intervalle | De | À | Note |
|---|---|---|---|---|
| DD-01 | INT-01 | Q-01 | Q-02 | calculée à l'analyse, jamais écrite dans la trace brute ; latence de pose bornée |
| DD-02 | LINT-05-01 | Q-02 | LQ-05-01 | signée : de l'effet de la pose à la destruction de la tâche |
| DD-03 | LINT-05-02 | LQ-05-01 | LQ-05-04 | survie du candidat à la destruction de la tâche |
| DD-04 | LINT-05-03 | Q-03 | LQ-05-01 | signée : de l'acquittement de la pose à la destruction de la tâche |
| DD-05 | LINT-05-04 | LQ-05-02 | LQ-05-05 | durée de la restauration, de la décision à l'acquittement |

### 5.1 Exemple synthétique

**EXEMPLE SYNTHÉTIQUE : valeurs inventées pour illustrer le schéma ; aucune ligne n'est une mesure, aucune exécution n'a eu lieu.**

```json
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallCallIssued", "quantity": "Q-01", "family": "pose", "clock": "CK-GW-WALL", "t": "2000-01-01T00:00:00.000000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:1", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": ""}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallEffectApplied", "quantity": "Q-02", "family": "pose", "clock": "CK-OBS", "t": "2000-01-01T00:00:00.050000000Z", "unit": "empreinte et horodatage de lecture", "value_raw": "", "psk_fingerprint": "c0ffee000001", "instrument": "INS-03", "source_ref": "synthetique:2", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": ""}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "TransactionTaskCancelled", "quantity": "LQ-05-01", "family": "annulation", "clock": "CK-GW-WALL", "t": "2000-01-01T00:01:30.000000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:3", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": ""}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "RollbackTriggered", "quantity": "LQ-05-02", "family": "rollback", "clock": "CK-GW-WALL", "t": "2000-01-01T00:01:30.001000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:4", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": "aucune"}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "InstallAcknowledged", "quantity": "Q-03", "family": "pose", "clock": "CK-GW-WALL", "t": "2000-01-01T00:01:40.000000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:5", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": ""}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "RestoreCallIssued", "quantity": "LQ-05-03", "family": "restauration", "clock": "CK-GW-WALL", "t": "2000-01-01T00:01:40.002000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:6", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": "aucune"}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "RestoreEffectApplied", "quantity": "LQ-05-04", "family": "restauration", "clock": "CK-OBS", "t": "2000-01-01T00:01:40.060000000Z", "unit": "empreinte et horodatage de lecture", "value_raw": "", "psk_fingerprint": "0badf00d0002", "instrument": "INS-03", "source_ref": "synthetique:7", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": "aucune"}
{"run_id": "SYNTH-05", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "RestoreAcknowledged", "quantity": "LQ-05-05", "family": "restauration", "clock": "CK-GW-WALL", "t": "2000-01-01T00:01:40.004000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:8", "window": "W1", "injection_id": "IJ-02", "generation": "", "generation_basis": "aucune"}
{"run_id": "SYNTH-05", "trial": 2, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000002", "event": "RollbackTriggered", "quantity": "LQ-05-02", "family": "rollback", "clock": "CK-GW-WALL", "t": "2000-01-01T00:10:00.000000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:9", "window": "W5", "injection_id": "IJ-04", "generation": 7, "generation_basis": "derivee"}
{"run_id": "SYNTH-05", "trial": 2, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000002", "event": "RestoreCallIssued", "quantity": "LQ-05-03", "family": "restauration", "clock": "CK-GW-WALL", "t": "2000-01-01T00:10:00.002000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:10", "window": "W5", "injection_id": "IJ-04", "generation": 7, "generation_basis": "derivee"}
{"run_id": "SYNTH-05", "trial": 2, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000002", "event": "RestoreFailed", "quantity": "LQ-05-06", "family": "restauration", "clock": "CK-GW-WALL", "t": "2000-01-01T00:10:00.003000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:11", "window": "W5", "injection_id": "IJ-04", "generation": 7, "generation_basis": "derivee"}
{"run_id": "SYNTH-05", "trial": 3, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000003", "event": "SlotClearEffectApplied", "quantity": "LQ-05-07", "family": "restauration", "clock": "CK-OBS", "t": "2000-01-01T00:20:00.030000000Z", "unit": "empreinte et horodatage de lecture", "value_raw": "absent", "psk_fingerprint": "000000000000", "instrument": "INS-03", "source_ref": "synthetique:12", "window": "W4", "injection_id": "none", "generation": "", "generation_basis": "non_observee"}
{"run_id": "SYNTH-05", "trial": 4, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000004", "event": "RestoreCallIssued", "quantity": "LQ-05-03", "family": "restauration", "clock": "CK-GW-WALL", "t": "2000-01-01T00:30:00.002000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:13", "window": "W2", "injection_id": "IJ-03", "generation": 9, "generation_basis": "journal"}
{"run_id": "SYNTH-05", "trial": 4, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000004", "event": "RollbackTriggered", "quantity": "LQ-05-02", "family": "rollback", "clock": "CK-GW-WALL", "t": "2000-01-01T00:30:00.009000000Z", "unit": "horodatage de journal", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:14", "window": "W2", "injection_id": "IJ-03", "generation": "", "generation_basis": "aucune"}
```

## 6. Ce qui reste ouvert

Aucune trace. À mesurer : l'effet réel de la pose par rapport à la destruction de la tâche et à l'acquittement (IFC-04.c11, c10 ; LMH-05-02 : l'application de SetDevice pendant l'envoi) ; ce que restaure effectivement la restauration quand la tâche a été détruite après l'effet (SC-01, SC-02, SC-04) ; l'état du noyau après un échec de restauration, avec ou sans effet (IFC-11.c6, SC-06, SC-07) ; la divergence possible entre le PSK en mémoire de la gateway et celui du noyau après l'erreur d'une pose suivie d'un effet (CP-12 ; après celle d'une restauration la mémoire garde la valeur restaurée, SC-07) ; la disponibilité d'un témoin d'appels et d'une injection sur la cible (LINS-05-01, non lu : à vérifier). Restent non mesurées les réadmissions d'un pair retiré de D-125 et D-126, corrigées depuis. Reste non mesuré : la restauration en file après un retrait et une réadmission (D-57, corrigée ; PC-06 fige la configuration) ; l'arrêt du processus pendant une négociation (le lot ne met pas à l'épreuve la tâche détachée de la garde quand le runtime s'arrête, CP-05 : EXP-06 pour le démarrage) ; la restauration d'Orion et la réinscription en deux écritures sous Linux (hors de la ligne du lot) ; la garde de génération elle-même (D-08), que seuls ses tests unitaires gardent. Non observable par ce protocole (SC-07) : d'après le code lu, après l'échec d'une restauration la configuration en mémoire garde la valeur écrite par la restauration, le PSK d'avant ou son absence, car une erreur d'écriture n'est pas défaite pour une restauration (CP-12) ; le candidat n'y est donc pas remis (en mode static_psk, le candidat est le PSK configuré et peut être égal au PSK d'avant). La branche où une publication a fourni depuis la pose un PSK de l'opérateur, qui serait alors gardé, est exclue par PC-10 et n'est pas jouée. Module noyau WireGuard non lu. Aucune cible réelle autorisée.

Écarts de forme et de contrat vus pendant la lecture, hors du périmètre du lot et signalés au coordinateur : la clause IFC-04.c12 (variante implémentation) cite encore sync_peers, que le code lu n'appelle plus pour la pose ; après l'erreur d'écriture d'une pose, le code lu ne rétablit que la valeur en mémoire du PSK et n'émet pas de seconde écriture (CP-12) ; la ligne de journal « key negotiation rolled back » est émise à l'entrée de rollback, avant la restauration et même quand elle est sans effet (CP-15). D-57 est corrigée et déclarée close.

### Révisions

- **2026-12-28** (B63 (EXP-REEX) ; D-204 fusionnée ; ancres suivies sur main e53942de) : Attendus de SC-06 et de SC-07, note de LQ-05-06 et rôle de CP-19 récrits d'après D-112 : une restauration refusée est redemandée par le récupérateur ; rôles de CP-01 et de CP-06, fenêtre W1, SC-01, SC-02, leur critère et leurs contre-épreuves récrits d'après D-204, avec la précondition PC-12 ; clé de retenue des pairs ml_kem portée dans LQ-05-04, LQ-05-07, IN-03, CP-12, PC-11 et le critère de restauration. Aucune trace antérieure à la révision.
- **2026-12-27** (D-125 et D-126 fusionnées ; ancres recalées sur main 0d737402) : D-125 et D-126 passent aux corrections closes ; lignes du chemin du code recalées par suivi du diff, un symbole réécrit à la forme actuelle du même appel (wg.configure_peer(&peer)) ; rôles et attendus non réexaminés (voir baseline). Aucune trace antérieure à la révision.
- **2026-12-24** (D-57, D-73, D-91, D-102 fusionnées) : E-27 confronte corrections ouvertes et closes au registre ; attendu de SC-07 et rôle de CP-12 récrits d'après le code de main 6a45cdee ; préconditions PC-10 et PC-11 ajoutées. Aucune trace antérieure à la révision.
- **2026-12-24** (D-81, D-107, D-110 fusionnées) : D-81 déclarée close et ses restes D-125 et D-126 ouverts ; PC-11 cite le libellé actuel du journal ; libellé de réclamation corrigé (reclaimed). Aucune trace antérieure à la révision.

## 7. Limites

Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE. Module noyau WireGuard (TP-04) et wireguard-tools (TP-06) non lu : tout énoncé sur le moment où le noyau applique une écriture de pair, sur son accusé ou sur la clé nulle est « à vérifier ». Ni la disponibilité de strace et de ses options d'injection ni leur comportement sur un fil du runtime de heliosd ne sont lus : l'injecteur est une proposition « à vérifier » sur la cible. La crate defguard_wireguard_rs 0.12.6 est lue aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo sont hors dépôt, donc hors inputs. Le classement « périmé » d'IND-01 pour l'écart d'outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l'hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l'importeur IND-01 ; TOOLS-PIN n'est pas modifié (DEC-20). Ancres relevées à 97de5da0 (Helios 6.7.16, Orion 7.7.12) puis recalées sur main 6a45cdee (CP-12, SC-07, révision du 2026-12-24) ; baseline et empreintes d'entrées restent celles de la production (péremption suivie par IND-01) ; rien n'est repris des cartes d'AUD-08. Le protocole n'injecte l'échec de restauration qu'en W5 (IJ-04, IJ-05) : la seconde demande de restauration à la sortie de la connexion (contrat §13, étape 4) n'est pas jouée. Les cas invalides INV-05-340, 470, 475, 477 et 479 supposent la fiche D-93 « escalade » : ils sont à reprendre si son statut change. Orion, le démarrage de la gateway (EXP-06) et la restauration après arrêt du processus sont hors du lot.

Aucune exécution n'a eu lieu : aucune valeur de ce document n'est un résultat, la vérification porte sur la cohérence du protocole avec le plan, le référentiel et le code relu, pas sur le comportement du noyau.
