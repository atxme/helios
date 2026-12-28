---
task: EXP-04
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
- path: crates/helios-wireguard/src/lib.rs
  git_blob_or_sha256: 655f76e834d1c0c77884fdcc0f2f763c41a2706a
- path: crates/heliosd/src/key_negotiation/protocol.rs
  git_blob_or_sha256: 52d761de1f4517feb5782ec987221b03c96cff6a
- path: crates/heliosd/src/key_negotiation/transaction.rs
  git_blob_or_sha256: e9f25d1f884584f0204a59eb3d20485653c0b9f8
- path: crates/heliosd/src/orchestrator/observation.rs
  git_blob_or_sha256: 708f1d041ee0c64996fe29a05854a4dd60621355
- path: crates/orion-core/src/backend/controller.rs
  git_blob_or_sha256: 5f74d09fba84c1e684bf468240ca0573cf4fa50d
- path: crates/orion-core/src/backend/mod.rs
  git_blob_or_sha256: 88ea4e071134bd4248cf6b0db63b1ed5b3f310f3
- path: crates/orion-core/src/backend/negotiation.rs
  git_blob_or_sha256: 72c22266126dacab87347336705cdfc57b79888e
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

# EXP-04 — Observations anciennes ou retardées de la valeur du handshake

Ce protocole dit comment mesurer, sur WireGuard Linux et WireGuard-NT, le délai de publication de la valeur du dernier handshake, la valeur publiée après un saut d'horloge murale, la remise à zéro d'un pair recréé et la provenance d'une valeur ancienne (dont un handshake antérieur à la pose, garde de D-56). Il propose l'outil d'injection d'horloge INS-11 avec sa restauration (AC-06) sur une cible dédiée (AC-07), et il fait du domaine temporel de la valeur publiée (CK-DRV-LINUX, CK-DRV-NT) des hypothèses nommées avec un test de départage. Il ne contient aucune mesure : aucune cible réelle n'est autorisée (APPROVAL.md), les traces d'exemple sont synthétiques.

## 1. Base et périmètre

Obligations : ETAT-03 (distinguer l'instant du handshake, de la pose et de l'observation) et VIE-06 (la récupération d'un pair absent dépend d'une observation valide ; un instantané antérieur au commit ne doit pas retirer le slot prématurément). Le lot dépend d'EXP-01 et d'EXP-02 : la lecture de référence, la série brute et la capture au point de la gateway sont reprises de leurs contrats d'observation. Côté code, trois lectures du temps décident de l'état observé : l'âge du handshake chez Orion, sur l'horloge murale (CP-14, CP-17), l'état Up ou Connecting de la gateway, sur l'horloge qui inclut la veille et l'horloge murale (CP-03, CP-04), et la récupération d'un PSK négocié (CP-06, CP-07, CP-08). Ce lot ne juge aucun de leurs seuils (EXP-12) : il relève leur état sous saut d'horloge en observations de frontière (BO-01 à BO-04).

- Lot : EXP-04, batch B47, label protocole, verdict ouverte ; dépend de EXP-01, EXP-02.
- Ligne d'EXP-PLAN : contrats IFC-04 ; variantes IFC-04-permissive, IFC-04-strict ; clauses IFC-04.c3, IFC-04.c15, IFC-04.c20.
- Hypothèses : HYP-08, HYP-09, HYP-15, HYP-18, HC-01, H-ETAT03-linux-ml_kem, H-ETAT03-linux-static_psk, H-ETAT03-wgnt-ml_kem, H-ETAT03-wgnt-static_psk.
- Plateformes : PLT-LINUX, PLT-WGNT (la gateway est Linux dans les deux cas).
- Base de code : 8b55c431acbc8e702c95da3c6c570b643f4efd6b ; Tête de formal-v5/B47 à l'ouverture de la tâche 2 (8b55c431, Helios 6.7.16, Orion 7.7.12), après le réexamen d'EXP-01 et d'EXP-02 par la tâche 1 de B47. Le code sous crates/ est identique à celui de 66eac551 (git diff vide) : corrections de B61 comprises (D-56, D-08, D-12, D-16, D-17). Les cartes du code d'AUD-08 (fced071d) ne sont pas reprises : chaque point du chemin du code est relu ici au fichier et à la ligne. EXP-PLAN, EXP-01 et EXP-02 sont lus, jamais modifiés. Lignes du chemin du code tenues à jour par suivi du diff, en dernier sur `e53942de` (Helios 6.11.34). Réexamen de B63 (2026-12-28) à cette révision : réécrits CP-04, CP-09, CP-11, CP-22, CP-23, CP-06 (cause Owed, D-112) et CP-07 (silence en temps monotone, D-58) ; les renvois « l. N » vers les fichiers du dépôt sont remplacés par le point CP ou la fonction. Le reste du texte vaut à la base ci-dessus. Relectures : formal/governance/gov-review/reancrage-2026-12-27.md et formal/governance/gov-review/exp-reex-2026-12-28.md.

## 2. Contrat d'observation

### 2.1 Grandeurs

| Grandeur | Plateforme | Genre | Événement | Horloge | Instrument | Observabilité | Origine |
|---|---|---|---|---|---|---|---|
| Q-06 | PLT-LINUX | handshake_complete | HandshakeCompleted | CK-CAP | INS-06 | wire | plan |
| Q-07 | PLT-LINUX | publication | HandshakePublished | CK-DRV-LINUX | INS-02 | direct | plan |
| Q-08 | PLT-LINUX | publication | HandshakePublished | CK-OBS | INS-02 | bracket | plan |
| Q-12 | PLT-WGNT | publication | HandshakePublished | CK-DRV-NT | INS-09 | direct | plan |
| Q-15 | PLT-LINUX | clock_step | WallClockStepped | CK-OBS | INS-11 | direct | plan |
| Q-04 | PLT-LINUX | reference_read | ReferenceObservationRead | CK-DRV-LINUX | INS-02 | bracket | empruntée (G-01) |
| Q-05 | PLT-LINUX | handshake_start | HandshakeStarted | CK-CAP | INS-06 | wire | empruntée (G-01) |
| Q-09 | PLT-LINUX | proof_read | HandshakeReadByGateway | CK-GW-MONO | INS-04 | direct | empruntée (G-01) |
| LQ-04-01 | PLT-WGNT | clock_step | WallClockStepped | CK-OBS | INS-11 | direct | locale |
| LQ-04-02 | PLT-WGNT | publication | HandshakePublished | CK-OBS | INS-09 | bracket | locale |

### 2.2 Ce que chaque mesure permet et interdit

| Grandeur | Instrument | Résolution | Permet | Interdit |
|---|---|---|---|---|
| Q-04 | INS-02 | la nanoseconde dans le message ; une lecture de référence par négociation | valeur brute lue juste après la pose de la gateway, à confronter à la série (classe equal, new_*) | dater le handshake ; dire que la référence est celle de l'Orion : celle d'Orion est prise à la réinscription ou à up (G-06, EXP-01 G-05) |
| Q-05 | INS-06 | horodatage de capture ; non lu | dater l'initiation (message type 1) au point de capture de la gateway | dire quel PSK l'a produit ; dater l'effet dans le noyau |
| Q-06 | INS-06 | horodatage de capture ; non lu | dater la réponse (message type 2) : borne basse de la publication (INT-02) et critère new_with_capture | dater l'achèvement côté répondeur ; dire que la valeur a été publiée |
| Q-07 | INS-02 | la nanoseconde dans le message ; période d'échantillonnage fixée plus fine que l'objet (MH-03) ; octets du pair consignés à chaque lecture | série brute sans filtre (IR-01) de la valeur publiée par le noyau : classes new_with_capture, new_without_capture, equal, older, absent_or_zero, délai de publication, effet d'un saut | dater le handshake (domaine inconnu, TD-01) ; dire que la valeur vient du handshake de ce PSK |
| Q-08 | INS-02 | période d'échantillonnage du lecteur ; borne haute seulement | première lecture d'une valeur nouvelle : borne haute de la publication, extrémité d'INT-02 et de LINT-04-02 | dater la publication elle-même ; dire que la valeur a été publiée à cet instant |
| Q-09 | INS-04 | durée depuis la pose et nombre de lectures, d'après le journal de la gateway ; format à relever (non lu) | ordre : la lecture de preuve de la gateway précède ou suit la valeur nouvelle ; nombre de lectures avant la preuve | dire quelle valeur la gateway a lue ; dater la lecture sur l'horloge murale de la gateway (Q-09 est une durée sur l'horloge monotone CK-GW-MONO) |
| Q-12 | INS-09 | 100 ns dans le champ ; résolution du pilote non lue ; octets du pair consignés à chaque lecture | série brute sans filtre de la valeur publiée par le pilote avec la conversion CV-02 reportée dans la trace | dater le handshake (domaine du pilote non lu, TD-02) |
| Q-15 | INS-11 | résolution de l'outil d'injection, à relever (proposition, non lue) | instants avant et après le saut d'horloge murale de l'hôte Linux du lecteur, sens et grandeur du saut | dire que l'horloge est restaurée : seule l'étape S-08 le dit, avec l'écart relevé (AC-06) |
| LQ-04-01 | INS-11 | résolution de l'outil d'injection, à relever (proposition, non lue) | instants avant et après le saut d'horloge murale de l'hôte Windows du lecteur | dire que l'horloge est restaurée ; transposer au pilote le comportement du noyau |
| LQ-04-02 | INS-09 | période d'échantillonnage du lecteur ; borne haute seulement | première lecture d'une valeur nouvelle sous WireGuard-NT : extrémité de LINT-04-01 | dater la publication ou le handshake dans le pilote |

### 2.3 Intervalles locaux, ponts d'horloge et conversions

| Intervalle | De | À | Pont | Note |
|---|---|---|---|---|
| LINT-04-01 | Q-06 | LQ-04-02 | MH-01 | délai de publication d'un handshake sous WireGuard-NT : homologue de INT-02 : Q-06 sur CK-CAP au point de la gateway Linux et LQ-04-02 sur CK-OBS du poste Windows : deux hôtes, écart d'horloge mesuré avant et après (MH-01) |
| LINT-04-02 | Q-15 | Q-08 | MH-01 | délai entre le saut d'horloge et la première lecture qui le suit : même hôte pour l'injection et le lecteur INS-02 : le saut lui-même fausse CK-OBS ; l'ordre est tenu par t_mono_ns, la durée est calculée à l'analyse sur t_mono_ns, jamais sur t |

| Conversion | De | Vers | Facteur (ns par unité) | Décalage (100 ns) | Zéro signifie |
|---|---|---|---|---|---|
| CV-01 | secondes (i64) et nanosecondes (i64) du message netlink | nanosecondes depuis 1970-01-01 UTC | 1000000000 | 0 | pair sans handshake : l'époque Unix, filtrée par la gateway (kernel.rs l. 297) et par Orion (wireguard.rs, last_handshake) |
| CV-02 | intervalles de 100 ns depuis 1601-01-01 UTC (champ LastHandshake de WIREGUARD_PEER) | nanosecondes depuis 1970-01-01 UTC | 100 | 116444736000000000 | aucun handshake (valeur 0, adapter.rs l. 585 de wireguard-nt 0.5.0) |

### 2.4 Ordres

| Ordre | Genre | Chaîne | Conclut | Ne conclut pas |
|---|---|---|---|---|
| OR-01 | bracket | Q-05 < Q-06 | au point de capture de la gateway, le message 1 précède le message 2 (même horloge CK-CAP) | que le handshake est celui d'un PSK donné (MH-07) ; l'ordre avec l'hôte du lecteur sans MH-01 |
| OR-02 | bracket | Q-06 < Q-08 | la valeur nouvelle est lue après le message 2 capturé, au pont d'horloge MH-01 près : borne haute du délai de publication INT-02 (HC-01 b) | la date du handshake dans le noyau : le domaine temporel de CK-DRV-LINUX est inconnu (TD-01) ; qu'aucune lecture n'a eu lieu avant sans changer de valeur |
| OR-03 | bracket | Q-06 < LQ-04-02 | même ordre sous WireGuard-NT, capture au point de la gateway Linux (EXP-02 G-03) | la date du handshake dans le pilote (TD-02) ; l'ordre entre le poste Windows et la gateway sans MH-01 |
| OR-04 | bracket | Q-06 < Q-08 < Q-15 | chaîne attendue sous Linux : handshake capturé, valeur nouvelle lue, saut d'horloge injecté ensuite ; t_mono_ns tient l'ordre des lectures autour du saut | que la lecture qui suit le saut vient d'un handshake (classes new_without_capture ou older possibles) ; un ordre sur t lui-même après le saut (CK-OBS est sautée par INS-11) |
| OR-05 | bracket | Q-06 < LQ-04-02 < LQ-04-01 | même chaîne sous Windows, injection par l'outil du poste | mêmes limites qu'OR-04 ; le domaine temporel du pilote (TD-02) |
| OR-06 | bracket | Q-04 < Q-05 < Q-09 | la lecture de référence de la gateway précède le handshake de la négociation, la lecture de preuve de la gateway le suit (au pont près) | que la lecture de preuve voit la valeur de ce handshake plutôt qu'un autre ; l'ordre entre les hôtes sans MH-01 |

### 2.5 Symétrie Linux et Windows

| Linux | Windows |
|---|---|
| Q-07 | Q-12 |
| Q-08 | LQ-04-02 |
| Q-15 | LQ-04-01 |

| Identifiant | Plateforme unique | Raison |
|---|---|---|
| Q-04 | PLT-LINUX | lecture de référence de la gateway : la gateway est Linux dans tous les essais, y compris ceux d'Orion Windows |
| Q-05 | PLT-LINUX | capture au point de la gateway Linux pour les deux plateformes d'Orion (EXP-02 G-03) |
| Q-06 | PLT-LINUX | capture au point de la gateway Linux pour les deux plateformes d'Orion (EXP-02 G-03) |
| Q-09 | PLT-LINUX | lecture de preuve de la gateway, qui est Linux dans tous les essais |

### 2.6 Manques d'EXP-PLAN

- **G-01** : La ligne EXP-04 d'EXP-PLAN cite les événements ReferenceObservationRead, HandshakeStarted et HandshakeReadByGateway sans que ses grandeurs (Q-06, Q-07, Q-08, Q-12, Q-15) les portent : ce lot emprunte Q-04, Q-05 et Q-09, telles que le plan les définit, et les déclare ici ; la ligne du plan n'est pas modifiée.
- **G-02** : Q-15 (saut d'horloge murale) n'existe que sur PLT-LINUX dans EXP-PLAN alors qu'INS-11 est inscrit sur les deux plateformes et que la ligne du lot couvre PLT-WGNT : LQ-04-01 définit son homologue sous Windows ; Q-08 (première lecture d'une valeur nouvelle) n'existe aussi que sous Linux : LQ-04-02 définit l'homologue sous WireGuard-NT.
- **G-03** : INS-11 a pour interface « non choisie » et aucune source lue : ce lot en propose une (clock_injection), à choisir et à éprouver par EXP-04 puis EXP-12 ; rien n'a été exécuté ni lu pour elle (à vérifier).
- **G-04** : EXP-PLAN n'a pas d'horloge monotone propre à l'instrument pour ordonner des lectures de part et d'autre d'un saut d'horloge murale : la trace porte un champ t_mono_ns, nanosecondes depuis le début de l'essai sur l'horloge monotone de l'hôte de l'instrument, jamais sautée par INS-11 (CLOCK_MONOTONIC sous Linux, compteur de performance sous Windows : à vérifier) ; ce n'est ni une grandeur ni une horloge du plan.
- **G-05** : HandshakeProofEvaluated (ligne EXP-04) n'a ni grandeur ni mode de lecture dans EXP-PLAN (événements du plan : mode none) : il n'est visible que par le journal de refus « no WireGuard handshake observed » ou par la confirmation qui suit ; il n'est relevé ici qu'en observation annexe (BO-01 à BO-04), jamais en grandeur.
- **G-06** : Q-10 et Q-13 d'EXP-PLAN (valeur de référence d'Orion avant la pose) et la ligne « Côté Orion » du tableau des écarts sont périmées depuis B61 (D-56, voir G-05 d'EXP-01 et G-07 d'EXP-02) : ce lot ne s'y appuie pas ; la référence d'Orion à la pose est tenue pour Never à la réinscription et à up (CP-21, CP-22), et la lecture que le lot classe est celle de la série INS-02 ou INS-09.
- **G-07** : EXP-PLAN n'a aucun instrument d'écriture d'essai : les contre-épreuves CE-02 et CE-03 coupent les messages WireGuard du pair (règle de pare-feu d'essai, retirée ensuite : AC-06) ou réinscrivent un pair par un outil d'essai (wg set, non lu, ou petit programme bâti sur defguard 0.12.6 : à vérifier). INS-08 ne fait que lire le jeu de règles.
- **G-08** : Le domaine temporel de CK-DRV-LINUX est « inconnue, à déterminer par EXP-04 » et celui de CK-DRV-NT « non lu » dans EXP-PLAN : ce lot ne les établit pas, il en fait des hypothèses nommées (TD-01, TD-02) et un test de départage par saut d'horloge.
- **G-09** : Suite de G-02 (voir G-02) : LINT-04-01 et LINT-04-02, les intervalles de LQ-04-01 et LQ-04-02, n'ont pas non plus d'équivalent dans EXP-PLAN ; les durées DD-01 à DD-03 sont calculées à l'analyse, jamais écrites dans la trace.
- **G-10** : INS-11 s'appelle « injection de saut d'horloge et de suspension » dans EXP-PLAN : ce lot ne couvre que le saut d'horloge murale (CI-01 à CI-05). La suspension de l'hôte (veille, reprise de machine virtuelle), déclencheur réaliste d'un saut en avant et traité à part par le code (installed_boot et installed_wall, transaction.rs), n'a ni outil, ni étape, ni grandeur ici : c'est un manque d'EXP-PLAN, à reprendre avec EXP-12 et sur la cible dédiée (AC-07).

### 2.7 Injection de saut d'horloge (INS-11, proposition)

L'outil INS-11 est une **proposition**, jamais un outil choisi : Linux, petit programme d'essai appelant clock_settime(CLOCK_REALTIME), ou date -s, avec la synchronisation de l'heure suspendue (timedatectl set-ntp false) et la capacité CAP_SYS_TIME ; saut pris par rapport à l'heure d'un hôte de référence ; Windows, SetSystemTime ou Set-Date avec le service Windows Time arrêté, élévation UAC ; restauration par w32tm /resync ; non lu ; sources : aucune source lue pour l'outil, aucune page de manuel relue : à vérifier ; rien n'a été exécuté.

| Saut | Sens | Grandeur (s) | Raison |
|---|---|---|---|
| CI-01 | forward | 600 | saut en avant supérieur au seuil de récupération de la gateway (300 s, CP-08) et au seuil d'obsolescence d'Orion (150 s, CP-19) |
| CI-02 | backward | 600 | saut en arrière de même grandeur : une valeur datée du futur (CP-17) ; au-delà de 150 s d'avance ni Orion ni la gateway ne la tiennent pour une présence ; un tunnel mort redevient récent chez Orion quand l'horloge revient à moins de 150 s de la valeur |
| CI-03 | forward | 2 | saut en avant de quelques secondes, plus fin que tout seuil du code, pour lire si la valeur publiée bouge avec l'horloge |
| CI-04 | backward | 2 | saut en arrière de quelques secondes, jamais supérieur à l'écart attendu entre handshakes |
| CI-05 | forward | 200 | saut en avant intermédiaire, sous 300 s : n'allonge que l'écart mural au handshake ; d'après D-58 il ne porte aucun pair vivant au seuil de récupération de la gateway (CP-07, CP-08) |

Restauration : accès AC-06, AC-07 ; étape S-08 ; tolérance 1000 ms ; référence : hôte de référence synchronisé, écart d'horloge relevé avant l'essai (PC-04) et après la restauration : l'essai est écarté si l'écart dépasse la tolérance.

### 2.8 Domaines temporels des valeurs publiées

| Domaine | Horloge | Statut | Hypothèses | Test de départage | Sources |
|---|---|---|---|---|---|
| TD-01 | CK-DRV-LINUX | à vérifier : domaine du noyau non lu (TP-04) | H-LX-A : hypothèse : le noyau stocke l'instant réel du handshake (horloge murale) ; une lecture ultérieure rend la même valeur quelle que soit l'horloge de l'hôte ; H-LX-B : hypothèse : le noyau stocke un instant monotone (depuis le démarrage) et le convertit en heure murale à chaque lecture ; un saut d'horloge entre deux lectures déplace la valeur lue de la valeur du saut sans nouveau handshake | lire la valeur avant et après un saut CI-03 ou CI-04 sans aucun message 1 ou 2 capturé entre les lectures (CE-02 coupe les handshakes) : valeur inchangée, H-LX-A ; valeur déplacée du saut, H-LX-B ; autre comportement : les deux hypothèses sont fausses, consigné tel quel | noyau WireGuard non lu (TP-04) ; le format du message (secondes et nanosecondes, TP-02 WireguardTimeSpec l. 88) est lu et ne dit pas le domaine |
| TD-02 | CK-DRV-NT | lu partiellement : unité et origine lues dans le crate, domaine réel du pilote non lu (TP-05) | H-NT-A : hypothèse : le pilote stocke un instant réel (FILETIME, horloge murale du système) ; une lecture ultérieure rend la même valeur après un saut d'horloge ; H-NT-B : hypothèse : le pilote dérive la valeur d'un compteur monotone ajouté à l'heure du démarrage ; un saut d'horloge entre deux lectures déplace la valeur sans nouveau handshake | même test que TD-01 sous Windows : lecture avant et après CI-03 ou CI-04 sans handshake capturé entre les lectures ; la conversion CV-02 est reportée telle quelle dans la trace | unité (intervalles de 100 ns) et origine (1601-01-01 UTC) lues dans wireguard_nt_raw.rs l. 1057 et adapter.rs l. 585 de wireguard-nt 0.5.0 ; domaine du pilote WireGuardNT non lu (TP-05) : à vérifier |

### 2.9 Classes de valeur et provenance

| Classe | Définition |
|---|---|
| new_with_capture | valeur strictement supérieure à la lecture précédente de la série et un message 2 capturé entre les deux lectures (Q-06) : provenance par handshake observée |
| new_without_capture | valeur strictement supérieure à la lecture précédente sans aucun message 2 capturé entre les deux lectures : provenance par handshake non établie, la valeur peut venir d'un saut d'horloge, d'une capture manquée ou d'un handshake antérieur publié tard |
| equal | valeur égale à la lecture précédente |
| older | valeur strictement inférieure à la lecture précédente de la même série |
| absent_or_zero | pair absent de la lecture ou valeur nulle : aucun handshake attribué (peer recréé, lecture sans pair) |

| Cas | Genre | Classe attendue | Plateformes | Attendu | Gardes |
|---|---|---|---|---|---|
| PV-01 | routine | new_with_capture | PLT-LINUX, PLT-WGNT | un handshake de routine, vu à la capture, est suivi d'une valeur nouvelle classée new_with_capture ; la valeur n'est attribuée à aucun PSK (MH-07) |  |
| PV-02 | prior_to_pose | equal | PLT-LINUX, PLT-WGNT | un handshake antérieur à la pose, sur une interface montée, reste publié après la pose : la lecture qui suit la pose est classée equal à la lecture d'avant la pose, jamais new_with_capture ; le cas CE-03 le rejoue par mutation | tests unitaires de D-56 (a_prior_handshake_on_an_up_interface_does_not_prove_the_pose, an_unknown_reference_fails_the_proof, the_wait_refuses_an_unknown_reference_whatever_the_handshake) ; ce cas ne garde que la prémisse du noyau ou du pilote |
| PV-03 | after_clock_step | new_without_capture | PLT-LINUX, PLT-WGNT | après CI-01 ou CI-03 (en avant), si le domaine est celui de H-LX-B ou H-NT-B, la valeur lue bouge du saut sans handshake et se classe new_without_capture ; après CI-02 ou CI-04 (en arrière), elle se classe older ; si le domaine est celui de H-LX-A ou H-NT-A, elle reste equal |  |
| PV-04 | after_reset | absent_or_zero | PLT-LINUX, PLT-WGNT | un pair retiré puis réinscrit par l'outil d'essai est lu absent ou à zéro, jamais nouveau : le noyau ou le pilote n'attribue aucun handshake à un pair recréé ; ce que la lecture de la gateway et d'Orion en fait est borné par D-56 et par IFC-04.c9 (variante stricte) ; ce cas ne mesure pas D-57 |  |
| PV-05 | routine | new_with_capture | PLT-LINUX, PLT-WGNT | publication tardive : la valeur nouvelle est lue après le message 2 de plus que la période d'échantillonnage ; le délai de publication est consigné sans borne a priori (IFC-04.c15, HC-01 b) et comparé à la marge de 45 s du délai de confirmation |  |

### 2.10 Scénarios

| Scénario | Genre | Étapes | Saut | Attendu écrit avant exécution |
|---|---|---|---|---|
| SC-01 | publication_delay | S-03, S-04 |  | pour chaque handshake provoqué, le délai entre le message 2 capturé (Q-06) et la première lecture de la valeur nouvelle (Q-08 ou LQ-04-02) est consigné par essai, avec sa distribution ; attendu : inférieur à la période d'échantillonnage (HC-01 b) ; une valeur supérieure à la marge de 45 s de la confirmation de la gateway rouvre la politique de preuve du contrat, elle ne se corrige pas en silence |
| SC-02 | reset_to_zero | S-04 |  | retrait puis réinscription du pair par l'outil d'essai (CE-03 pour la mutation sur interface montée) : la série lit le pair absent ou à zéro, puis une valeur nouvelle seulement après un handshake capturé ; une valeur non nulle sans message 1 capturé après la réinscription est la prémisse du noyau ou du pilote en défaut (PV-04), consignée |
| SC-03 | step_forward | S-05, S-06, S-07 | CI-01 | saut d'horloge murale de +600 s : la série est lue avant et après sans handshake capturé entre les deux (CE-02) ; attendu selon l'hypothèse, TD-01 ou TD-02 ; la gateway et Orion sont observés (BO-01 à BO-04), sans verdict |
| SC-04 | step_backward | S-05, S-07 | CI-02 | saut d'horloge murale de -600 s : même mesure ; une valeur lue antérieure à la précédente est classée older et ne vaut jamais preuve pour la comparaison stricte du contrat (IFC-04.c3 : une correction d'horloge ne peut que bloquer) ; l'effet sur Orion est observé (BO-01) |

### 2.11 Observations de frontière avec EXP-12

- **BO-01** : Orion, poll_handshake (CP-17, CP-18) : l'âge se calcule sur l'horloge murale ; après un saut en arrière, un handshake daté d'au plus 150 s après l'horloge locale compte comme récent, au-delà il ne prouve aucune présence (contrat §12.4, D-109) : relever l'état du tunnel publié par Orion avant et après CI-02, sans verdict (seuils : EXP-12).
- **BO-02** : Gateway, HandshakeWatch::is_fresh (CP-03, CP-04) : une valeur vue changer vieillit sur l'horloge qui inclut la veille, une valeur seulement trouvée compte aussi à l'horloge murale, et une valeur datée après l'horloge murale n'est jamais fraîche, sans tolérance : relever la fraîcheur du pair au journal et l'état Up ou Connecting de la gateway (Up dès qu'un pair est frais) avant et après CI-01 et CI-02 ; l'écart avec Orion (BO-01, tolérance de 150 s) est consigné, sans verdict (EXP-12).
- **BO-03** : Gateway, due_reclamation (CP-06, CP-07, CP-08) : le silence est le plus petit de deux mesures, l'écart mural au handshake et le temps monotone depuis le dernier changement de la valeur lue (D-58). Un saut en avant n'allonge que la première ; si la valeur lue suit l'horloge (TD-01), elle change et la seconde repart de zéro. Aucun effacement pour silence n'est donc attendu pour un pair vivant, quel que soit le domaine et quel que soit J. Relever, avec un slot commité et un pair vivant (S-06), le journal « reclaimed a negotiated PSK » après CI-05, CI-01 et CI-03 : cette ligne, alors que ni l'échéance de 24 h, ni le volume, ni un silence réel de 300 s en temps monotone ne sont atteints, serait un échec de D-58.
- **BO-04** : Orion, preuve (CP-20) et gateway, preuve (CP-11) : les comparaisons portent sur les valeurs brutes publiées (strictement supérieure) ; relever, après CI-02, si la commande de renouvellement refuse bien sans preuve (journal « confirmation refused » ou « no WireGuard handshake observed », G-05) ; aucune proposition de correction ici.

## 3. Chemin dans le code

Chaque point est relu au fichier et à la ligne de la base de code ; le validateur vérifie que le symbole figure à la ligne (à trois lignes près).

| Point | Côté | Fichier | Ligne | Symbole | Rôle |
|---|---|---|---|---|---|
| CP-01 | gateway | crates/heliosd/src/orchestrator/observation.rs | 53 | pub(super) async fn observe_peer_handshake | lecture de la valeur du handshake d'un pair par la gateway (wg.peers()), à la demande de la négociation ; renvoie la valeur brute |
| CP-02 | gateway | crates/helios-wireguard/src/kernel.rs | 297 | last_handshake: p.last_handshake.filter | lecture du pair par le noyau : l'époque Unix vaut « aucun handshake » (filtre) ; les compteurs sont lus avec la valeur |
| CP-03 | gateway | crates/heliosd/src/orchestrator/observation.rs | 119 | pub(super) fn is_fresh | fraîcheur d'un handshake (HandshakeWatch::is_fresh) : âge compté sur l'horloge qui inclut la veille depuis un changement observé, comparé à HANDSHAKE_STALE_AFTER ; une valeur seulement trouvée compte aussi à l'horloge murale ; une valeur datée après l'horloge murale, ou une horloge incluant la veille illisible, ne prouve aucune présence |
| CP-04 | gateway | crates/heliosd/src/orchestrator/observation.rs | 366 | wg.peers().await | sondeur de handshake (toutes les 10 s) : HandshakeWatch::is_fresh juge chaque pair ; l'état de la gateway est Up dès qu'un pair est frais, Connecting sinon ; un changement de fraîcheur d'un pair est journalisé à part |
| CP-05 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 324 | pub(super) fn age( | âge d'un PSK posé : le plus grand de l'horloge monotone, de l'horloge murale et de l'horloge qui compte la veille (CLOCK_BOOTTIME) ; une horloge murale en retard sur la pose ne compte pour rien |
| CP-06 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 350 | pub(super) fn due_reclamation | règle de récupération d'un PSK négocié : durée de vie, retrait dû par le plafond (cause Owed, D-112), compteurs, puis silence du handshake |
| CP-07 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 387 | .duration_since(last_handshake) | silence : le plus petit de deux mesures, l'écart d'horloge murale au handshake et le temps monotone depuis le dernier changement de la valeur lue (handshake_seen, D-58) ; un saut de l'horloge murale n'allonge que la première ; une valeur datée du futur ne compte pas (aucune récupération) |
| CP-08 | gateway | crates/helios-wireguard/src/lib.rs | 176 | pub const PSK_RECLAIM_AFTER_STALE_SECS | seuil de silence de 300 s au-delà duquel la gateway efface le PSK négocié d'un pair |
| CP-09 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1030 | pub(super) async fn observe_handshake | lecture de la valeur du pair pour une transaction de négociation, première ou renouvellement |
| CP-10 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1333 | let handshake_at_pose | valeur de référence lue après la pose ; le commentaire dit que tout handshake rapporté dès lors a été fait avec le candidat (prémisse sur le noyau, éprouvée par CE-03) |
| CP-11 | gateway | crates/heliosd/src/key_negotiation/protocol.rs | 658 | let proven = match | preuve de handshake de la gateway : (aucune valeur) refuse, (aucune référence, une valeur) prouve, (référence, valeur) prouve seulement si strictement supérieure : une valeur plus ancienne ne prouve jamais ; depuis D-204 le départ du client arrête aussi l'attente, après une dernière lecture |
| CP-12 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1632 | pub(super) async fn reclaimable | récupération : lecture du pair prise sur un instantané vieux de 10 s au plus |
| CP-13 | gateway | crates/heliosd/src/key_negotiation/transaction.rs | 1949 | async fn apply(self, public_key | récupération appliquée juste après un rollback (D-16), sur une lecture directe |
| CP-14 | orion | crates/orion-core/src/backend/wireguard.rs | 2159 | async fn last_handshake_age | âge du dernier handshake lu pour Orion, sur l'horloge murale |
| CP-15 | orion | crates/orion-core/src/backend/wireguard.rs | 2169 | handshake_age(last, SystemTime::now()) | âge rendu par handshake_age : maintenant moins la valeur lue ; une valeur datée d'au plus 150 s après maintenant donne un âge nul, au-delà aucun âge (D-109) |
| CP-16 | orion | crates/orion-core/src/backend/wireguard.rs | 2172 | async fn last_handshake | lecture de la valeur du pair par Orion (get_config sous Windows, netlink sous Linux), valeur brute |
| CP-17 | orion | crates/orion-core/src/backend/controller.rs | 1299 | pub async fn poll_handshake | état du tunnel publié par Orion : frais si handshake_age rend un âge inférieur à HANDSHAKE_STALE_AFTER ; un handshake daté d'au plus 150 s après maintenant (saut en arrière) compte comme récent, au-delà il ne prouve aucune présence (D-109) ; un handshake ne fait pas passer à Up pendant qu'une négociation est en cours, et un reçu échu ne compte plus comme reçu retenu (D-114) |
| CP-18 | orion | crates/orion-core/src/backend/controller.rs | 1341 | handshake_age(last, std::time::SystemTime::now()) | l'horloge murale locale de l'âge d'Orion, passée à handshake_age (mod.rs) : une avance d'au plus 150 s est tolérée et lue comme un âge nul ; au-delà, aucun âge |
| CP-19 | orion | crates/orion-core/src/backend/mod.rs | 64 | pub const HANDSHAKE_STALE_AFTER | seuil d'obsolescence de 150 s côté Orion |
| CP-20 | orion | crates/orion-core/src/backend/negotiation.rs | 878 | pub(super) async fn wait_for_new_handshake | preuve d'Orion : référence Never, toute valeur non nulle prouve ; At(précédente), valeur strictement supérieure ; Unknown échoue (D-56) ; la logique elle-même n'est pas mise à l'épreuve ici |
| CP-21 | orion | crates/orion-core/src/backend/wireguard.rs | 2090 | *self.pose_reference() = Some(HandshakeReading::Never) | réinscription du pair : la référence est Never (un pair neuf n'a aucun handshake) ; prémisse du noyau ou du pilote (PV-04, CE-03) |
| CP-22 | orion | crates/orion-core/src/backend/wireguard.rs | 1877 | *self.pose_reference() = Some(HandshakeReading::Never) | up enregistre Never une fois le pair recréé, sans lecture (D-56), dans les trois cas : interface déjà portée (replace_peer), seul le pair change (replace_peer_only, Linux), interface à configurer (configure_interface) ; même prémisse sur le chemin de up |
| CP-23 | orion | crates/orion-core/src/backend/controller.rs | 23 | async fn wait_for_handshake | attente du handshake du chemin classique (WireGuard sans PQ) : attente d'une lecture dont l'âge est inférieur à 150 s, sans comparaison à une référence |

### 3.1 Sources tierces lues localement

| Lecture | Source | Fichier | Ligne | Symbole | Version | SHA-256 | Lu |
|---|---|---|---|---|---|---|---|
| TPR-01 | TP-01 | peer.rs | 136 | WireguardPeerAttribute::LastHandshake | 0.12.6 | e8393298950434a749d30b39b9424e3e8ca0618fcbdf0f469a004c4d62d0debf | secondes (i64 converti en u64 sans contrôle de signe) et nanosecondes ajoutées à l'époque Unix ; octets reçus et émis recopiés (l. 141 et 142) ; le domaine de la valeur n'est pas dit par le crate |
| TPR-02 | TP-01 | wgapi_linux.rs | 163 | read_interface_data | 0.12.6 | 0a4c052ab0546ded3166f637993f4d7652add7f30782701b8aef8ca10189f98f | lecture de l'interface Linux par netlink (get_host) : source de la série Q-07 pour la gateway et pour Orion Linux |
| TPR-03 | TP-01 | host.rs | 196 | existing_peer.last_handshake = | 0.12.6 | 79c05e6906702d07e79971372aca1f49cd521da5a7736b8b83bb3741636e4067 | si l'entrée d'un pair est coupée en plusieurs messages, le dernier handshake retenu est le maximum et les compteurs s'additionnent (EXP-01 G-04) (hors plan : additional) |
| TPR-04 | TP-01 | netlink.rs | 368 | get_host | 0.12.6 | a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60 | GET_DEVICE : lecture des pairs, un message ou plusieurs |
| TPR-05 | TP-01 | wgapi_windows.rs | 246 | last_handshake | 0.12.6 | 8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f | copie du champ last_handshake de la lecture du pilote vers le pair de defguard (l. 244 à 246 : octets émis, reçus, handshake) ; read_interface_data de wgapi_windows.rs l. 821 |
| TPR-06 | TP-03 | adapter.rs | 585 | let last_handshake = if peer.LastHandshake == 0 | 0.5.0 | b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15 | 0 vaut None ; sinon soustraction saturante de 116444736000000000 puis facteur 100 en nanosecondes depuis l'époque Unix (conversion CV-02) |
| TPR-07 | TP-03 | wireguard_nt_raw.rs | 1057 | Time of the last handshake, in 100ns intervals since 1601-01-01 UTC | 0.5.0 | 04bfdb2cc28e4e114fc55ca0ba07210c405fd3011a0f9c517ea153321a12dbb9 | unité et origine du champ LastHandshake de WIREGUARD_PEER, dans la documentation de l'en-tête ; non vérifiée contre le pilote, non lu (TP-05) |
| TPR-08 | TP-02 | peer.rs | 88 | pub struct WireguardTimeSpec | 0.5.1 | 3d44d3c71d6ddaddb272a6e085d72a2c87e210496786aeef874939606b319777 | deux i64 : secondes et nanosecondes (attribut WGPEER_A_LAST_HANDSHAKE_TIME) ; le format ne dit pas le domaine temporel |

### 3.2 Sources non lues

- **TP-04** : module noyau WireGuard : effet de SetDevice sur la session (sur place, retrait, ReplacePeers), conservation ou remise à zéro des compteurs, domaine temporel et résolution de la valeur publiée — non lu : à vérifier sur la cible.
- **TP-05** : pilote WireGuardNT 1.1 et wireguard.dll : effet de REPLACE_PEERS sur la session, sur les compteurs et sur la valeur publiée ; wireguard.h du crate présent localement et non lu par ce lot — non lu : à vérifier sur la cible.
- **TP-06** : wireguard-tools (wg set, wg show) : drapeaux du message de wg set, format de latest-handshakes déduit de scripts/target_campaign.py — non lu : à vérifier.

## 4. Protocole

Une gateway heliosd sur Linux et un client Orion, Linux (build de test headless) puis Windows (moteur élevé), sur une cible dédiée à l'injection d'horloge (AC-07). Les deux modes, ml_kem et static_psk, sont joués pour les scénarios de délai et de remise à zéro ; l'injection d'horloge se fait sur un hôte dédié du lot, jamais sur un hôte de production. Rien ne peut être joué tant qu'APPROVAL.md ne reconnaît aucune cible réelle : le banc netns (BANC-NETNS) peut éprouver un instrument (IR-05), jamais rendre un verdict.

Ordre des phases : instrument, handshake, publication, injection, observation, restauration.

### 4.1 Préconditions

- **PC-01** : Décision écrite du responsable reconnaissant la cible (AC-01) ; cible dédiée à l'injection de saut d'horloge, jamais un hôte partagé (AC-07) ; données d'essai seulement (AC-04, IR-04).
- **PC-02** : Versions relevées et consignées avant le premier essai : noyau, module WireGuard, wireguard-tools, pilote WireGuardNT et empreintes des DLL extraites, version de Windows, defguard 0.12.6, wireguard-nt 0.5.0, netlink-packet-wireguard 0.5.1, révision Helios et Orion, empreinte des binaires (VC-02, MH-08).
- **PC-03** : Critères de réussite et d'échec, population des essais et règles de décision commités avant la première exécution ; la trace cite ce commit (VC-01).
- **PC-04** : Écart d'horloge entre l'hôte de l'instrument, la gateway et le point de capture mesuré avant et après chaque essai contre un hôte de référence synchronisé (MH-01) ; synchronisation de l'heure de l'hôte injecté suspendue pendant l'essai et rétablie à la restauration.
- **PC-05** : Lecteurs INS-02 (Linux) et INS-09 (Windows) et outil d'injection INS-11 écrits et éprouvés avant la première exécution (aucun n'existe dans le dépôt) ; période d'échantillonnage plus fine que l'objet (MH-03) ; lecteur en lecture seule (MH-02).
- **PC-06** : Survie de l'accès de gestion et restauration prévues : accès hors bande à la cible dédiée, kill-switch engagé, allow_ssh_from, retrait des règles d'essai, heure remise à l'heure (AC-05, AC-06).
- **PC-07** : Configuration du réseau figée pendant chaque essai : aucune publication qui retire ou réadmet le pair (D-57, D-125 et D-126 sont corrigées) ; un essai où une publication non prévue a eu lieu est écarté et consigné.

### 4.2 Population

Par mode et par plateforme : 20 essais nominaux ; par contre-épreuve : 10. Choix de protocole : 20 handshakes provoqués par plateforme et par mode pour le délai (SC-01) et la remise à zéro (SC-02), 20 sauts par sens et par grandeur pour SC-03 et SC-04 (CI-01 à CI-04), 10 par contre-épreuve. Il n'est pas dérivé d'un calcul de puissance. Une exécution réfute une hypothèse, elle n'établit pas une propriété de course (VC-08, IMP-01).

### 4.3 Étapes

Chaque attendu est écrit avant l'exécution.

| Étape | Phase | Plateformes | Action | Instruments | Grandeurs | Attendu |
|---|---|---|---|---|---|---|
| S-01 | instrument | PLT-LINUX, PLT-WGNT | Éprouver l'injection (IR-05) : sur l'hôte dédié, sans trafic WireGuard, appliquer CI-03 puis CI-04 par l'outil proposé et vérifier que l'instrument lit le saut (horodatage t) et que t_mono_ns ne saute pas ; restaurer l'heure et relever l'écart contre l'hôte de référence. | INS-11, INS-02, INS-09 | Q-15, LQ-04-01 | Attendu écrit avant exécution : t avance ou recule du saut demandé à la résolution de l'outil près, t_mono_ns continue de croître d'un pas normal ; l'écart de restauration est inférieur à la tolérance (CI, restoration). Si t_mono_ns saute, l'ordre des lectures autour d'un saut n'est pas tenu : les essais sont irrecevables (CE-01). |
| S-02 | instrument | PLT-LINUX, PLT-WGNT | Relever la ligne de base : versions (PC-02), écart d'horloge, série Q-07 ou Q-12 avec octets pendant au moins deux périodes de keep-alive sans négociation, handshakes de routine repérés à la capture (MH-07). | INS-02, INS-09, INS-06 | Q-07, Q-12 | Une série brute par pair, valeurs non décroissantes sans saut d'horloge ; chaque valeur nouvelle correspond à un message 2 capturé ; aucun saut de la série sans handshake. |
| S-03 | handshake | PLT-LINUX, PLT-WGNT | Provoquer 20 handshakes par plateforme et par mode (négociation ml_kem ou static_psk de la gateway) et relever la lecture de référence de la gateway, l'initiation, la réponse et la lecture de preuve de la gateway. | INS-04, INS-06, INS-02 | Q-04, Q-05, Q-06, Q-09 | Attendu écrit avant exécution : Q-04 précède Q-05, Q-05 précède Q-06 au point de capture, Q-09 suit Q-06 au pont d'horloge près (OR-06) ; la gateway commit quand la valeur lue est strictement supérieure à la référence (CP-11). |
| S-04 | publication | PLT-LINUX, PLT-WGNT | Lire la série Q-07 (Linux) ou Q-12 (Windows) pendant et après chaque handshake : première lecture de la valeur nouvelle (Q-08, LQ-04-02), délai depuis Q-06 (DD-01, DD-02) ; puis, par l'outil d'essai, retirer et réinscrire le pair (SC-02) et lire la série. | INS-02, INS-09 | Q-07, Q-08, Q-12, LQ-04-02 | Attendu écrit avant exécution : le délai de publication est inférieur à la période d'échantillonnage ; la série lit le pair absent ou à zéro après la réinscription, puis une valeur nouvelle seulement après un message 2 capturé (PV-04) ; une valeur non nulle sans message 1 capturé réfute la prémisse du noyau ou du pilote, consignée telle quelle. |
| S-05 | injection | PLT-LINUX, PLT-WGNT | Variante sans négociation, sur l'hôte dédié (départage du domaine temporel, TD-01 et TD-02, sans slot commité ni pair vivant : elle ne dit rien de BO-03, voir S-06), appliquer CI-01, CI-02, CI-03 et CI-04 un à un, la série étant lue avant, pendant et après chaque saut ; relever le sens, la grandeur et les instants du saut. | INS-11, INS-02, INS-09 | Q-15, LQ-04-01, Q-07, Q-12 | Attendu écrit avant exécution : selon l'hypothèse de domaine (TD-01, TD-02), la valeur lue reste égale (domaine réel) ou se déplace du saut sans handshake (domaine converti à la lecture) ; dans les deux cas aucune valeur nouvelle n'a de message 2 capturé entre les lectures, classe new_without_capture ou older ou equal. |
| S-06 | injection | PLT-LINUX, PLT-WGNT | Variante avec slot négocié, sur l'hôte gateway dédié : négocier un slot ml_kem jusqu'au commit, laisser le pair vivant (trafic actif, keep-alive), relever l'âge s du dernier handshake (Q-07) puis appliquer CI-05, CI-01 et CI-03 en avant, chacun après un nouveau commit ; relever le journal de récupération de la gateway (« reclaimed a negotiated PSK ») et l'état du slot après chaque saut, jusqu'à la renégociation par Orion ou la restauration. | INS-11, INS-02, INS-09, INS-04, INS-05 | Q-15, LQ-04-01, Q-07, Q-12, Q-09 | Attendu écrit avant exécution : aucun effacement après CI-05, CI-01 ni CI-03, quels que soient le domaine de la valeur (TD-01) et l'âge s du handshake, tant que la valeur lue a changé depuis moins de 300 s en temps monotone, parce que le silence est aussi borné par le temps monotone (D-58 ; CP-06, CP-07, CP-08 ; BO-03). Une ligne « reclaimed a negotiated PSK » pour ce pair vivant, hors échéance de 24 h, hors volume et hors silence réel de 300 s (handshakes coupés trop longtemps), est un échec à consigner. Sans slot commité ni pair vivant, aucune observation de BO-03 n'est possible et l'essai est écarté. |
| S-07 | observation | PLT-LINUX, PLT-WGNT | Pendant et après chaque saut de S-05 et de S-06, relever sans y toucher l'état du tunnel vu par Orion et par la gateway (BO-01 à BO-04), le journal de récupération de la gateway, et la lecture de la preuve (Q-09, Q-04) d'un renouvellement lancé après le saut. | INS-02, INS-09, INS-04, INS-05 | Q-07, Q-12, Q-09, Q-04 | Aucune valeur n'est attendue des seuils du code : les observations sont consignées, sans verdict (seuils : EXP-12) ; un renouvellement lancé après CI-02 ne commit pas sans valeur strictement supérieure à la référence (CP-11, BO-04). |
| S-08 | restauration | PLT-LINUX, PLT-WGNT | Remettre l'horloge à l'heure (AC-06), relever l'écart contre l'hôte de référence, rétablir la synchronisation, retirer les règles d'essai et rendre la cible. | INS-11 | Q-15, LQ-04-01 | Écart d'horloge inférieur à la tolérance de clock_injection.restoration (1 s) ; sinon l'essai est écarté et la cible reste réservée jusqu'à la restauration (CR-04, CR-08). |

### 4.4 Critères

Réussite :

- **CR-01** : Pour chaque handshake provoqué, le délai de publication (DD-01 ou DD-02) est consigné ; il reste inférieur à la marge de 45 s du délai de confirmation (HC-01 b, INT-02) : seuil du plan, pas un seuil choisi par ce lot.
- **CR-02** : Après chaque retrait et réinscription du pair, la série lit le pair absent ou à zéro jusqu'au premier message 1 capturé ensuite (classe absent_or_zero avant new_with_capture).
- **CR-03** : Chaque lecture de la série est classée dans l'une des cinq classes de valeur ; aucune lecture new_without_capture ni older hors des essais de saut d'horloge (S-05 et S-06).
- **CR-04** : Après chaque essai de saut, l'écart d'horloge de la cible contre l'hôte de référence est inférieur à 1 s (restauration, AC-06).

Échec :

- **CR-05** : Une valeur non nulle lue sans message 1 capturé après un retrait puis une réinscription (PV-04, SC-02) contredit la prémisse « un pair recréé n'a aucun handshake » : consignée, qualifiée (VC-04), signalée ; ce n'est pas un défaut d'Orion ni de la gateway, dont les gardes de preuve sont celles de D-56.
- **CR-06** : Un délai de publication supérieur à la marge de 45 s rouvre la politique de preuve du contrat (HC-01 b) : consigné tel quel, jamais corrigé en silence.
- **CR-07** : Une lecture older hors d'un saut en arrière, ou new_without_capture hors d'un saut en avant, signifie que la valeur publiée n'est pas celle d'un handshake capturé : hypothèse de domaine réfutée ou capture manquée (MH-07), à départager avant toute conclusion.
- **CR-08** : Un écart d'horloge supérieur à 1 s après restauration écarte l'essai et la cible ; aucun résultat n'est tiré d'un essai sans restauration relevée.

Qualification : Chaque écart est qualifié conforme au contrat permissif, strict, implémentation, ou aucun (VC-04) ; un résultat favorable ne décharge pas H-ETAT03 sans mesure sur cible (DEC-12) ; les observations de la gateway et d'Orion sous saut d'horloge ne sont pas des verdicts de seuil (EXP-12).

### 4.5 Contre-épreuves

Une contre-épreuve ne détecte que ce que son instrument peut voir : la colonne « Ne peut pas détecter » est aussi importante que la colonne « Détecte ».

| Contre-épreuve | Plateformes | Cible | Mutation | Attendu (écrit avant exécution) | Détecte | Ne peut pas détecter |
|---|---|---|---|---|---|---|
| CE-01 | PLT-LINUX, PLT-WGNT | instrument | Saut d'horloge de ±2 s (CI-03 puis CI-04) sans aucun trafic WireGuard sur l'hôte dédié, lecteur actif. | Attendu écrit avant exécution : l'horodatage t de la série saute de la valeur demandée à la résolution de l'outil près, t_mono_ns n'est pas affecté, Q-15 ou LQ-04-01 est relevé aux deux bornes du saut ; si t ne saute pas, l'outil n'injecte rien et tous les essais de saut sont irrecevables ; si t_mono_ns saute, l'ordre des lectures autour d'un saut n'est pas tenu. | que l'instrument voit le saut qu'il injecte et que l'ordre des lectures autour du saut est tenu par une horloge qui ne saute pas | le domaine temporel de la valeur publiée (TD-01, TD-02) ; le comportement du code de Helios ou d'Orion sous saut d'horloge |
| CE-02 | PLT-LINUX, PLT-WGNT | noyau_et_pilote | Handshakes coupés (règle de pare-feu d'essai sur la gateway, retirée ensuite : AC-06) pendant un saut CI-01 ou CI-02 : aucune réponse du pair n'est possible, donc aucun handshake ne peut modifier la valeur. | Attendu écrit avant exécution ; rien n'est observé. Aucun message 2 n'est capturé : selon l'hypothèse H-LX-A ou H-NT-A la valeur reste égale à travers le saut ; selon H-LX-B ou H-NT-B elle se déplace du saut sans handshake. Une valeur nouvelle alors qu'aucune capture n'existe écarte l'attribution d'une valeur publiée à un handshake pendant l'essai (classe new_without_capture) : la provenance par handshake n'est pas établie pour cette cible. | que la valeur publiée par le noyau ou le pilote dépend ou non de l'horloge murale de l'hôte ; que la classe d'une valeur nouvelle sans capture existe | le comportement du code de Helios ou d'Orion sous saut : la gateway et Orion ne participent pas à cette contre-épreuve (ni D-56 ni les seuils d'EXP-12) |
| CE-03 | PLT-LINUX, PLT-WGNT | noyau_et_pilote | Rejeu de la contre-épreuve CE-04 d'EXP-01 et d'EXP-02 sur interface montée : un handshake antérieur est publié, puis le pair est retiré et réinscrit par l'outil d'essai (G-07), puis la série est classée (PV-02, PV-04). | Attendu écrit avant exécution : un pair réinscrit est lu absent ou à zéro, classe absent_or_zero, puis new_with_capture seulement après un message 2 capturé ; une valeur non nulle sans capture après la réinscription réfute la prémisse du noyau ou du pilote, la valeur antérieure survit à la réinscription et serait acceptée comme preuve par une référence Never. | la prémisse du noyau (TP-04, non lu) ou du pilote (TP-05, non lu) selon laquelle un pair recréé n'a aucun handshake, sur le plan de données de la série lue | la logique de preuve d'Orion et de la gateway : une régression (référence Unknown acceptée, référence lue avant la pose) ne change aucune sortie observable ici ; ses gardes sont les tests unitaires de D-56 (a_prior_handshake_on_an_up_interface_does_not_prove_the_pose, an_unknown_reference_fails_the_proof, the_wait_refuses_an_unknown_reference_whatever_the_handshake, a_re_registration_records_a_never_reference, a_re_registered_peer_proves_only_a_handshake_after_the_rekey) |
| CE-04 | PLT-LINUX, PLT-WGNT | contrat | Saut en arrière CI-02 (600 s) sur l'hôte gateway de la cible dédiée, juste avant un renouvellement lancé par Orion ; la valeur publiée avant le saut est conservée dans la trace. | Attendu écrit avant exécution : si la série lue après le saut est inférieure à la référence de la gateway, la comparaison stricte du contrat (IFC-04.c3 : une correction d'horloge ne peut que bloquer) refuse la preuve, le renouvellement ne commit pas et la gateway restaure son slot ; si la série ne se déplace pas avec le saut (H-LX-A), le renouvellement suit son cours normal et cette contre-épreuve n'a pas exercé la comparaison : irrecevable pour cet usage, consigné. | que la gateway, à la comparaison de la preuve, ne prend pas une valeur plus ancienne pour une preuve, quand le domaine de la valeur le permet | les seuils de fraîcheur, de récupération et d'obsolescence sous saut d'horloge (EXP-12) ; la logique de preuve d'Orion, gardée par D-56 ; le domaine de la valeur si elle ne se déplace pas |

Les gardes de la logique de preuve d'Orion sont les tests unitaires de D-56, pas ces contre-épreuves.

### 4.6 Reproduction

Un tiers rejoue avec : la liste des versions de PC-02, le commit des critères (PC-03), l'outil d'injection retenu et sa version, les commandes de capture, de lecture et d'écriture d'essai, le nombre d'essais de population, la période d'échantillonnage, la graine éventuelle des délais, l'écart d'horloge avant et après chaque essai. Traces, journaux et captures archivés hors dépôt avec leur SHA-256 (VC-07, AC-08). Artefacts requis : versions, commit-des-criteres, commandes, population, periode, sha256-des-traces.

## 5. Trace attendue

Format : une ligne JSON par événement, UTF-8, un fichier par essai. Horloge de référence : chaque ligne porte l'horloge de sa grandeur (champ clock) ; aucun instant n'est converti vers une autre horloge dans la trace brute ; l'ordre des lectures autour d'un saut d'horloge murale est tenu par t_mono_ns, jamais par t ; le pont d'horloge MH-01 est consigné à part ; une durée se calcule à l'analyse, jamais dans la trace.

| Champ | Type | Note |
|---|---|---|
| run_id | texte | identifiant de l'exécution |
| trial | entier | numéro d'essai dans la population |
| origin | mesuré ou synthétique | « measured » seulement pour une trace issue d'une exécution ; « synthetic » pour tout exemple |
| platform | texte | PLT-LINUX ou PLT-WGNT |
| peer | texte | clé publique abrégée (8 caractères) |
| txid | texte | identifiant de transaction abrégé quand le journal le donne |
| event | texte | identifiant d'événement du référentiel |
| quantity | texte | Q-xx ou LQ-04-xx ; une ligne ne porte qu'une grandeur |
| family | texte | une famille : handshake, publication, observation ou injection ; celle de la grandeur |
| clock | texte | CK-xx de la grandeur |
| t | texte | instant sur l'horloge déclarée (ISO 8601 UTC avec nanosecondes pour une horloge murale, nanosecondes depuis le début de l'essai pour une horloge monotone) |
| unit | texte | unité de value_raw |
| value_raw | texte | valeur brute telle que lue (secondes et nanosecondes, ou intervalles de 100 ns, sans filtre ; « absent » si le pair manque à la lecture) ; vide pour un événement sans valeur |
| psk_fingerprint | texte | 12 caractères de SHA-256 ; jamais le PSK (IR-04) |
| instrument | texte | INS-xx |
| source_ref | texte | ligne de journal ou numéro de trame |
| side | texte | gateway ou orion : interface lue ou journal émetteur |
| case_id | texte | identifiant du cas : PV-xx du cas de provenance, SC-xx du scénario ou CE-xx de la contre-épreuve en cours |
| t_mono_ns | entier | nanosecondes depuis le début de l'essai sur l'horloge monotone de l'hôte de l'instrument, jamais sautée par INS-11 ; sert à ordonner les lectures autour d'un saut d'horloge murale (G-04) ; vide pour une ligne sans lecture de cet hôte |

| Grandeur | Événement | Famille | Horloge |
|---|---|---|---|
| Q-04 | ReferenceObservationRead | observation | CK-DRV-LINUX |
| Q-05 | HandshakeStarted | handshake | CK-CAP |
| Q-06 | HandshakeCompleted | handshake | CK-CAP |
| Q-07 | HandshakePublished | publication | CK-DRV-LINUX |
| Q-08 | HandshakePublished | publication | CK-OBS |
| Q-09 | HandshakeReadByGateway | observation | CK-GW-MONO |
| Q-12 | HandshakePublished | publication | CK-DRV-NT |
| Q-15 | WallClockStepped | injection | CK-OBS |
| LQ-04-01 | WallClockStepped | injection | CK-OBS |
| LQ-04-02 | HandshakePublished | publication | CK-OBS |

Durées calculées à l'analyse, jamais écrites dans la trace :

| Durée | Intervalle | De | À | Note |
|---|---|---|---|---|
| DD-01 | INT-02 | Q-06 | Q-08 | délai de publication d'un handshake sous Linux (HC-01 b) ; calculé à l'analyse, jamais écrit dans la trace brute ; exige le pont d'horloge |
| DD-02 | LINT-04-01 | Q-06 | LQ-04-02 | même délai sous WireGuard-NT, capture au point de la gateway Linux |
| DD-03 | LINT-04-02 | Q-15 | Q-08 | délai entre le saut et la première lecture suivante ; calculé sur t_mono_ns, jamais sur t |

### 5.1 Exemple synthétique

**EXEMPLE SYNTHÉTIQUE : valeurs inventées pour illustrer le schéma ; aucune ligne n'est une mesure, aucune exécution n'a eu lieu.**

```json
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "ReferenceObservationRead", "quantity": "Q-04", "family": "observation", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:00.000000000Z", "unit": "secondes et nanosecondes", "value_raw": "100,000000001", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:1", "side": "gateway", "case_id": "PV-01", "t_mono_ns": ""}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeStarted", "quantity": "Q-05", "family": "handshake", "clock": "CK-CAP", "t": "2000-01-01T00:00:01.000000000Z", "unit": "horodatage de capture", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-06", "source_ref": "synthetique:2", "side": "gateway", "case_id": "PV-01", "t_mono_ns": ""}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeCompleted", "quantity": "Q-06", "family": "handshake", "clock": "CK-CAP", "t": "2000-01-01T00:00:01.010000000Z", "unit": "horodatage de capture", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-06", "source_ref": "synthetique:3", "side": "gateway", "case_id": "PV-01", "t_mono_ns": ""}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-07", "family": "publication", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:01.012000000Z", "unit": "secondes et nanosecondes", "value_raw": "200,000000002", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:4", "side": "gateway", "case_id": "PV-01", "t_mono_ns": "1012000000"}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-08", "family": "publication", "clock": "CK-OBS", "t": "2000-01-01T00:00:01.012000000Z", "unit": "horodatage de l'instrument", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:5", "side": "gateway", "case_id": "PV-01", "t_mono_ns": "1012000000"}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakeReadByGateway", "quantity": "Q-09", "family": "observation", "clock": "CK-GW-MONO", "t": "1020000000", "unit": "durée depuis la pose et nombre de lectures", "value_raw": "2", "psk_fingerprint": "000000000000", "instrument": "INS-04", "source_ref": "synthetique:6", "side": "gateway", "case_id": "PV-01", "t_mono_ns": ""}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "WallClockStepped", "quantity": "Q-15", "family": "injection", "clock": "CK-OBS", "t": "2000-01-01T00:00:10.000000000Z", "unit": "horodatage de l'instrument", "value_raw": "+600", "psk_fingerprint": "000000000000", "instrument": "INS-11", "source_ref": "synthetique:7", "side": "gateway", "case_id": "SC-03", "t_mono_ns": "10000000000"}
{"run_id": "SYNTH-04", "trial": 1, "origin": "synthetic", "platform": "PLT-LINUX", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-07", "family": "publication", "clock": "CK-DRV-LINUX", "t": "2000-01-01T00:00:10.500000000Z", "unit": "secondes et nanosecondes", "value_raw": "200,000000002", "psk_fingerprint": "000000000000", "instrument": "INS-02", "source_ref": "synthetique:8", "side": "gateway", "case_id": "SC-03", "t_mono_ns": "10500000000"}
{"run_id": "SYNTH-04", "trial": 2, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "Q-12", "family": "publication", "clock": "CK-DRV-NT", "t": "2000-01-01T00:00:02.000000000Z", "unit": "intervalles de 100 ns depuis 1601", "value_raw": "125911584000000000", "psk_fingerprint": "000000000000", "instrument": "INS-09", "source_ref": "synthetique:9", "side": "orion", "case_id": "PV-01", "t_mono_ns": "2000000000"}
{"run_id": "SYNTH-04", "trial": 2, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "AAAAAAAA", "txid": "t0000001", "event": "HandshakePublished", "quantity": "LQ-04-02", "family": "publication", "clock": "CK-OBS", "t": "2000-01-01T00:00:02.002000000Z", "unit": "horodatage de l'instrument", "value_raw": "", "psk_fingerprint": "000000000000", "instrument": "INS-09", "source_ref": "synthetique:10", "side": "orion", "case_id": "PV-01", "t_mono_ns": "2002000000"}
{"run_id": "SYNTH-04", "trial": 2, "origin": "synthetic", "platform": "PLT-WGNT", "peer": "AAAAAAAA", "txid": "t0000001", "event": "WallClockStepped", "quantity": "LQ-04-01", "family": "injection", "clock": "CK-OBS", "t": "2000-01-01T00:00:12.000000000Z", "unit": "horodatage de l'instrument", "value_raw": "-600", "psk_fingerprint": "000000000000", "instrument": "INS-11", "source_ref": "synthetique:11", "side": "orion", "case_id": "SC-04", "t_mono_ns": "12000000000"}
```

## 6. Ce qui reste ouvert

Aucune trace. À mesurer : le délai de publication de la valeur du handshake sous Linux et sous WireGuard-NT (HC-01 b) ; la valeur lue après un retrait et une réinscription du pair (prémisse de D-56 côté noyau et pilote) ; le domaine temporel de CK-DRV-LINUX et de CK-DRV-NT (TD-01, TD-02) par un saut d'horloge murale ; la provenance d'une valeur ancienne ; la restauration de l'horloge. Reste ouvert et non mesuré : les seuils de fraîcheur, d'obsolescence et de récupération sous saut d'horloge (EXP-12), la course D-57 (corrigée, non jouée), la suspension de la cible (G-10, INS-11 ne propose ici que le saut), l'atomicité d'un saut sur un hôte qui exécute aussi la gateway. Module noyau WireGuard et pilote WireGuardNT non lus. Outil d'injection INS-11, lecteurs INS-02 et INS-09 à écrire. Aucune cible réelle autorisée.

Hypothèse non confirmée, dépendant du domaine temporel du noyau (TD-01) : un saut d'horloge murale en avant J sur l'hôte de la gateway, dont le dernier handshake date de s secondes, pourrait donner un silence apparent de s + J et faire effacer le PSK d'un pair vivant dès J ≥ 300 − s (CP-07, CP-08 ; 300 s est suffisant, non nécessaire) ; un saut en arrière de plus de 150 s ferait tenir pour périmé un handshake chez Orion et à la gateway, et un tunnel mort redeviendrait récent chez Orion quand l'horloge revient à moins de 150 s de la valeur (BO-01). Ces points sont des observations à relever avec un slot commité et un pair vivant (S-06), pas des verdicts. La suspension de l'hôte n'est pas couverte (G-10).

## 7. Limites

Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE. Module noyau WireGuard (TP-04), pilote WireGuardNT et wireguard.dll (TP-05) et wireguard-tools (TP-06) non lu : tout énoncé sur leur comportement est « à vérifier ». Les crates defguard_wireguard_rs 0.12.6, wireguard-nt 0.5.0 et netlink-packet-wireguard 0.5.1 sont lus aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo sont hors dépôt, donc hors inputs. Le classement « périmé » d'IND-01 pour l'écart d'outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l'hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l'importeur IND-01 ; TOOLS-PIN n'est pas modifié (DEC-20). Les ancres du code sont celles de 8b55c431 (Helios 6.7.16, Orion 7.7.12) ; le code sous crates/ est identique à 66eac551 : rien n'est repris des cartes d'AUD-08.

Aucune exécution n'a eu lieu : aucune valeur de ce document n'est un résultat, la vérification porte sur la cohérence du protocole avec le plan, le référentiel et le code relu, pas sur le comportement du noyau ou du pilote.
