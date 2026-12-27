---
task: EXP-PLAN
batch: B46
repo_sha: c35dc041142b639b4e16a60e16d916d7c4b93a25
inputs:
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: b2d08d252436154ec1b730ecf9cc82b9d8f99dd6}
  - {path: formal/governance/CORRECTIONS.md, git_blob_or_sha256: 23b0859f6efc27d8cc06d36d7806b5d4becb338b}
  - {path: formal/governance/checkpoints/ETAT.md, git_blob_or_sha256: 6370e44c2dd93e3109cf8c6d10b1d8023aa71a87}
  - {path: formal/governance/gov-approval/APPROVAL.md, git_blob_or_sha256: 479ff2f48f8a96947388de4b5f28189df9dc8172}
  - {path: formal/governance/tools-pin/TOOLS-PIN.md, git_blob_or_sha256: 0d9963cb6dd5bdc056f2a9b58403a8ad8f71fa02}
  - {path: formal/properties/prop-schema/PROP-SCHEMA.md, git_blob_or_sha256: bd4f6d101201d9f8dcd77f0f571c0cca10bfede1}
  - {path: formal/specification/reference/spec-interfaces/interfaces.yaml, git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 4a281cb7721775e47bda83a25ae65e52468b897b}
  - {path: docs/testing/TESTING.md, git_blob_or_sha256: 6ca81984e093cfcafb963035323810746d4f3652}
  - {path: crates/heliosd/src/key_negotiation/transaction.rs, git_blob_or_sha256: 33019aba7c8558fb7f0dc612943a6d4e069e3689}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: a37f4b769a159f58172ac79c3a470fb2ad662adb}
  - {path: crates/heliosd/src/orchestrator/data_plane.rs, git_blob_or_sha256: 8636b9f36a4470f854a5e32df18e5c0cae8915e7}
  - {path: crates/helios-wireguard/src/kernel.rs, git_blob_or_sha256: 790577213e098b46ec2922f66a0db1f1f975e69d}
  - {path: crates/orion-core/src/backend/negotiation.rs, git_blob_or_sha256: d6231b97af273657cdc1e06bb055a7268ae86fa9}
  - {path: crates/orion-core/src/backend/wireguard.rs, git_blob_or_sha256: e1c894bfda8ffdf627859064989fbe03ff107527}
  - {path: tools/xtask/src/orion_deps.rs, git_blob_or_sha256: 139460370aee5a96b8d251609002b3ffaa4a2af2}
  - {path: scripts/target_campaign.py, git_blob_or_sha256: 6b0d50649f3054538c2fdedde9dc9dceb16385a4}
  - {path: scripts/netns-bench.sh, git_blob_or_sha256: 46acfe25eef73f92b5f89d0a60af30c7bc2a8cb9}
  - {path: Cargo.lock, git_blob_or_sha256: d082cd071462859b4dffd56a66d8537d19573d9b}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)"
command: >-
  python3 -I formal/validation/exp-plan/check_exp_plan.py ;
  python3 -I formal/properties/prop-schema/check_prop_schema.py
bounds: n/a (plan de protocoles ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau, aucune cible)
verdict: ouverte
limits: >-
  Protocole, étiquette « protocole », aucune cible réelle (APPROVAL.md). Aucune trace, aucune mesure exécutée : toute
  valeur de résolution, de délai ou de domaine temporel citée est une question à mesurer, non un résultat. Le module noyau
  WireGuard, le pilote WireGuardNT 1.1, wireguard.dll, wireguard-tools et la pile QUIC sont des sources tierces non lues
  (TP-04, TP-05, TP-06). Les crates defguard_wireguard_rs 0.12.6, netlink-packet-wireguard 0.5.1 et wireguard-nt 0.5.0 sont
  lus localement, aux fichiers cités seulement. Le validateur contrôle la forme et les liens entre registres, pas la
  justesse physique d'un instrument. Revue indépendante à venir. Le suivi (importeur IND-01) signale l'écart d'outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l'hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) tant que TOOLS-PIN §11 n'épingle pas les versions de l'hôte ; hors du périmètre de cette tâche.
reviewer: à désigner
artifacts: []
label: protocole
---

# EXP-PLAN : protocoles de mesure sur cible, cadre commun

Livrable de `EXP-PLAN` (phase 09, batch B46). Il définit **les plateformes, l'instrumentation, les hypothèses, l'accès et
les conditions de validation** que les lots `EXP-01` à `EXP-12` et `EXP-RESULTS` reprennent. C'est un **protocole** :
aucune cible réelle n'existe (`APPROVAL.md`, « Cibles de validation » ; `defaults.target` du registre), aucune mesure n'a
été faite, le verdict est **ouverte** et porte la mesure requise. Source machine : [exp-plan.yaml](exp-plan.yaml) ;
contrôle : [check_exp_plan.py](check_exp_plan.py) ; résultat au format `PROP-SCHEMA` :
[result-EXP-PLAN.yaml](result-EXP-PLAN.yaml).

Trois lectures à ne pas confondre :

- ce qui est **lu** dans le dépôt (code, contrat, registres, sources Cargo locales) est cité avec son fichier ;
- ce qui est **déduit** (par exemple la résolution d'une sortie de `wg show`) est dit déduit ;
- ce qui est **à mesurer** ou **non lu** (module noyau, pilote WireGuardNT, `wireguard.dll`, `wireguard-tools`) est nommé tel quel.

## 1. Base lue : le contrat et le code actuels

Les audits (`AUD-08`) décrivent `fced071d`. Le plan part de la révision `c35dc041` (Helios 6.7.15, Orion 7.7.11), après les
corrections de [CORRECTIONS.md](../../governance/CORRECTIONS.md) §2. Ce qui change pour la mesure :

| Point | Code et contrat actuels | Conséquence pour la mesure |
| --- | --- | --- |
| Référence côté gateway | `handshake_at_pose` est lue **après** la prise d'effet de la pose, sous le verrou du slot, avant la réponse (`transaction.rs` l. 837-857) ; une lecture impossible défait la pose | la référence se situe après l'acquittement de la pose : les instants de pose et de référence sont deux événements distincts (`InstallAcknowledged`, `ReferenceObservationRead`) |
| Relecture | la preuve est relue jusqu'à la fin du délai de 45 s (`DEFAULT_CONFIRMATION_TIMEOUT`), pause de 10 ms doublée jusqu'à 200 ms (`key_negotiation/mod.rs`, `protocol.rs` l. 570-610) | la lecture d'un handshake « dans le délai » est une série de lectures, pas une seule |
| Comparaison | deux valeurs brutes `Option<SystemTime>`, `after > before` ; `(None, Some)` prouve ; aucun *watcher* n'attribue de séquence | le §11.2 parle encore d'un *watcher* ; le code compare deux lectures : la grandeur observée est la valeur brute |
| Côté Orion | la référence est lue juste avant `backend.up` (`negotiation.rs` l. 579) ; attente d'une valeur strictement postérieure, relecture toutes les 250 ms ; une lecture en échec ne prouve rien | la référence Orion précède sa pose, celle de la gateway la suit |
| Pose gateway | `install_peer_psk` écrit **ce seul pair** par `configure_peer` (commit `320e328e`, depuis `fced071d`) | la clause `IFC-04.c12` et la carte du code d'`AUD-08` disent `sync_peers` : à réviser (voir §10) |
| Renouvellement Orion | Linux : `remove_peer` puis `configure_peer` ; Windows : `replace_peer_on_adapter` (`wireguard_nt::Adapter::set_config`), car `configure_peer` et `remove_peer` de `defguard_wireguard_rs` 0.12.6 sont vides sous Windows (`wgapi_windows.rs` l. 808-819) | les deux plateformes ne réinitialisent pas la session par la même primitive |
| Rôle gateway | `heliosd` n'a aucun code Windows ; le README le dit passerelle Linux | une gateway WireGuard-NT n'existe pas (voir §10) |

La relation de l'observation au candidat, que `ETAT-03` demande d'instruire, reste **le résultat recherché** (frontière
d'`ETAT-03` du catalogue) : le backend n'expose qu'un horodatage par pair, sans provenance (`IFC-04.c1`). Ce plan ne la
tient pour acquise nulle part. Il prévoit de quoi la **réfuter** : une valeur publiée après la référence qui ne vient pas
d'un handshake avec le candidat, un handshake à l'ancien PSK publié tardivement, un événement qui n'est pas un handshake
(`H-ETAT03`, `IFC-04-permissive`).

## 2. Plateformes

Deux plateformes, au sens de `backend` de `PROP-SCHEMA` (`linux`, `wgnt`). Les lots qui ont besoin d'un client Windows
l'associent à une gateway Linux : `PLT-WGNT` ne désigne jamais une gateway.

### 2.1 `PLT-LINUX` : Linux, module noyau WireGuard

Rôles : gateway `heliosd` ; client Orion Linux headless (build de test, jamais livrée). Plan de données : module noyau,
piloté par netlink via `defguard_wireguard_rs` 0.12.6 (`WGApi<Kernel>`). La valeur observée suit la chaîne
`read_interface_data` → `netlink::get_host` → `WireguardPeerAttribute::LastHandshake(WireguardTimeSpec)` (secondes et
nanosecondes, `i64` chacune, `netlink-packet-wireguard` 0.5.1) → `SystemTime`, puis filtre contre l'époque Unix
(`kernel.rs` l. 275 ; `wireguard.rs` l. 1247). La **résolution effective** et le **domaine temporel** de cette valeur
côté noyau ne sont pas lisibles : le module est une source tierce non lue (`TP-04`).

| Élément | Valeur | État | Source |
| --- | --- | --- | --- |
| noyau Linux de la cible (uname -r) | à relever sur la cible | `to_pin` | aucun pin de TOOLS-PIN |
| module WireGuard (version, intégré ou module chargé) | à relever sur la cible | `to_pin` | aucun pin de TOOLS-PIN ; source du module non lue |
| distribution et noyau de l'hôte de campagne WSL2 (hors cible) | 6.18.58.1-microsoft-standard-WSL2 | `observed_host` | uname -r sur l'hôte ; TOOLS-PIN §1 consigne 6.6.87.2 pour le conteneur, TOOLS-PIN §11 ne consigne pas le noyau de l'hôte |
| defguard_wireguard_rs | 0.12.6 | `pinned_in_repo` | Cargo.lock |
| netlink-packet-wireguard | 0.5.1 | `pinned_in_repo` | Cargo.lock |
| netlink-packet-generic | 0.5.0 | `pinned_in_repo` | Cargo.lock (source non lue) |
| netlink-sys | 0.9.0 | `pinned_in_repo` | Cargo.lock (source non lue) |
| wireguard-tools (wg) | v1.0.20250521 sur l'hôte de campagne | `observed_host` | wg --version sur l'hôte ; version de la cible à relever |
| iproute2 | 6.19.0 sur l'hôte de campagne | `observed_host` | ip -V sur l'hôte |
| capture de paquets (tcpdump ou équivalent) | absent de l'hôte de campagne | `to_pin` | which tcpdump sur l'hôte : aucune réponse |
| iperf3 | présent sur l'hôte, version non relevée | `to_pin` | which iperf3 sur l'hôte |
| Helios et Orion (révision et version) | 6.7.15 / 7.7.11 à c35dc041 | `pinned_in_repo` | Cargo.toml de heliosd, package.json d'Orion |
| rustc stable | 1.100.0 | `pinned_in_tools_pin` | TOOLS-PIN §1.2 et §11.1 |
| Orion headless (client Linux de test) | feature `headless` de orion-core et orion-engine, jointe à `wireguard`, build debug ; Linux seulement | `pinned_in_repo` | crates/orion-core/Cargo.toml ; TESTING.md, Orion headless : le scénario compile `orion --features headless,wireguard` en debug |
| droit de capacité sur le binaire d'essai (setcap cap_net_admin+ep) et règle sudo locale | à poser sur la cible de test ; une recompilation retire la capacité | `to_pin` | TESTING.md, Orion headless, « Règle sudo locale » ; non couvert par TOOLS-PIN |

Manque à `TOOLS-PIN` pour cette plateforme :

- noyau et module WireGuard de la cible
- build de test d'Orion headless (features, binaire, capacité setcap) et outils de la campagne Orion (scripts/orion_headless.py)
- wireguard-tools, iproute2, iperf3, outil de capture
- version de Python et de PyYAML de l'hôte (TOOLS-PIN §1.2 : 3.12.3 et 6.0.1 dans le conteneur ; relevé local : 3.14.4 et 6.0.3)
- outil de saut d'horloge et de suspension (EXP-04, EXP-12)

### 2.2 `PLT-WGNT` : Windows, WireGuard-NT

Rôle : client Orion Windows seulement. La valeur observée suit `read_interface_data` → `adapter.get_config()` (crate
`wireguard-nt` 0.5.0) → champ `LastHandshake` de `WIREGUARD_PEER`, en **intervalles de 100 ns depuis 1601-01-01 UTC**,
converti en nanosecondes depuis l'époque Unix, 0 valant « aucun handshake » (`adapter.rs` l. 585-593). La résolution
effective et le domaine temporel dans le pilote ne sont pas lisibles (`TP-05`).

| Élément | Valeur | État | Source |
| --- | --- | --- | --- |
| version de Windows (build) | à relever sur la cible | `to_pin` | aucun pin de TOOLS-PIN |
| pilote WireGuardNT | 1.1 | `pinned_in_repo` | tools/xtask/src/orion_deps.rs, WIREGUARD_NT_VERSION |
| archive wireguard-nt-1.1.zip (SHA-256) | dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace | `pinned_in_repo` | tools/xtask/src/orion_deps.rs, WIREGUARD_NT_SHA256 |
| wireguard-amd64.dll et wireguard-arm64.dll extraites (SHA-256) | à relever sur la cible | `to_pin` | le dépôt épingle l'archive, pas les DLL extraites |
| wireguard-nt (crate) | 0.5.0 | `pinned_in_repo` | Cargo.lock ; le README du crate parle encore de 0.4 |
| defguard_wireguard_rs | 0.12.6 | `pinned_in_repo` | Cargo.lock |
| Helios et Orion (révision et version) | 6.7.15 / 7.7.11 à c35dc041 | `pinned_in_repo` | Cargo.toml de heliosd, package.json d'Orion |
| outil de capture réseau et de saut d'horloge Windows | non choisi | `to_pin` | aucune source lue pour Windows |

Manque à `TOOLS-PIN` pour cette plateforme :

- version de Windows de la cible
- SHA-256 des DLL extraites
- outils de capture et de saut d'horloge Windows
- toute chaîne de build Windows (rustc cible, MSVC) : TOOLS-PIN ne couvre que l'hôte Linux

### 2.3 Sources tierces

| Id | Source | Version | État | Portée de la lecture |
| --- | --- | --- | --- | --- |
| `TP-01` | defguard_wireguard_rs | 0.12.6 | lu localement | wgapi_linux.rs (read_interface_data), netlink.rs (get_host, set_peer, delete_peer), peer.rs (from_nlas), wgapi_windows.rs (read_interface_data, configure_peer, remove_peer, conversion de Peer) |
| `TP-02` | netlink-packet-wireguard | 0.5.1 | lu localement | peer.rs : WireguardTimeSpec (secondes et nanosecondes), WGPEER_A_LAST_HANDSHAKE_TIME |
| `TP-03` | wireguard-nt | 0.5.0 | lu localement | adapter.rs (conversion de LastHandshake), wireguard_nt_raw.rs (unité du champ) |
| `TP-04` | module noyau WireGuard (Linux) | à relever | non lu | aucune source disponible : horloge, résolution, domaine temporel du horodatage, effet de configure_peer sur la session |
| `TP-05` | pilote WireGuardNT 1.1 et wireguard.dll | 1.1 | non lu | le pilote n'est pas disponible ; l'en-tête wireguard.h du crate wireguard-nt est présent localement et n'a pas été lu par ce lot |
| `TP-06` | wireguard-tools (wg) | v1.0.20250521 (hôte) | non lu | source non lue ; le format de latest-handshakes est déduit du script scripts/target_campaign.py (clé, tabulation, entier epoch) |
| `TP-07` | pile QUIC et TLS (quinn et rustls ou équivalent) | non relevée | non lu | EXP-07 : reprise de session, 0-RTT, Retry, fenêtres ; IFC-01.c2 à c5 sont des sources tierces à lire |

Empreintes des sources Cargo locales lues (registre `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`, SHA-256 ; hors dépôt, donc hors `inputs` du résultat, qui n'admet que des chemins du dépôt) :

| Source | Fichier | SHA-256 |
| --- | --- | --- |
| `TP-01` defguard_wireguard_rs-0.12.6 | `src/wgapi_linux.rs` | `0a4c052ab0546ded3166f637993f4d7652add7f30782701b8aef8ca10189f98f` |
| `TP-01` defguard_wireguard_rs-0.12.6 | `src/netlink.rs` | `a3f145940ccaafc089233ac87b8fb4f04f556d517d95d5255d1c163743286f60` |
| `TP-01` defguard_wireguard_rs-0.12.6 | `src/peer.rs` | `e8393298950434a749d30b39b9424e3e8ca0618fcbdf0f469a004c4d62d0debf` |
| `TP-01` defguard_wireguard_rs-0.12.6 | `src/wgapi_windows.rs` | `8b73eba92399b8191f51d2ba4e7316f8d6c0a8220d41889c19646654d9d29a1f` |
| `TP-02` netlink-packet-wireguard-0.5.1 | `src/peer.rs` | `3d44d3c71d6ddaddb272a6e085d72a2c87e210496786aeef874939606b319777` |
| `TP-03` wireguard-nt-0.5.0 | `src/adapter.rs` | `b91aa5a2eabcd240a9a69664ec9f1d410406811acecdf224b77361495f7c6a15` |
| `TP-03` wireguard-nt-0.5.0 | `src/wireguard_nt_raw.rs` | `04bfdb2cc28e4e114fc55ca0ba07210c405fd3011a0f9c517ea153321a12dbb9` |

### 2.4 Plateforme exigée par lot

| Lot | Plateformes | Pourquoi |
| --- | --- | --- |
| `EXP-01` | `PLT-LINUX` | handshake Linux : gateway et client Linux |
| `EXP-02` | `PLT-WGNT`, `PLT-LINUX` | client Windows contre gateway Linux ; la lecture gateway reste celle du noyau |
| `EXP-03`, `EXP-04`, `EXP-12` | `PLT-LINUX`, `PLT-WGNT` | effet du PSK, observations tardives, seuils : comportement par plateforme |
| `EXP-05`, `EXP-06`, `EXP-10`, `EXP-11` | `PLT-LINUX` | états et fichiers de la gateway ; le client Windows n'y intervient pas |
| `EXP-07`, `EXP-08`, `EXP-09` | `PLT-LINUX`, `PLT-WGNT` | pile de transport, secrets, pare-feu et routage existent des deux côtés |

## 3. Instrumentation

### 3.1 Grandeurs et familles d'instants

`ETAT-03` exige de distinguer le moment du handshake, l'instant de pose et l'instant d'observation ; `HYP-18` ajoute la
publication et la lecture. Chaque **grandeur atomique** porte donc **un seul genre d'instant**, un seul événement de
`events.yaml`, une horloge et un instrument. Genres : `pose_call`, `pose_effect`, `pose_ack`, `session_reset`
(famille pose) ; `handshake_start`, `handshake_complete` (famille handshake) ; `publication` ; `reference_read`,
`proof_read` (famille observation) ; `clock_step` (injection). Un lien entre deux familles passe par un **intervalle
déclaré** (`INT-xx`) dont les horloges sont identiques ou reliées par un pont d'horloge (`MH-01`).

| Grandeur | Définition | Genre | Événement | Horloge | Instrument | Plateforme | Accès |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Q-01` | instant de l'appel de pose gateway | `pose_call` | `InstallCallIssued` | `CK-GW-WALL` | `INS-04` | LINUX | direct |
| `Q-02` | première lecture montrant le PSK candidat dans le noyau (borne haute de l'effet de la pose) | `pose_effect` | `InstallEffectApplied` | `CK-OBS` | `INS-03` | LINUX | bracket |
| `Q-03` | instant de l'acquittement de la pose gateway | `pose_ack` | `InstallAcknowledged` | `CK-GW-WALL` | `INS-04` | LINUX | direct |
| `Q-04` | valeur brute de référence lue après la pose (gateway) | `reference_read` | `ReferenceObservationRead` | `CK-DRV-LINUX` | `INS-02` | LINUX | bracket |
| `Q-05` | instant du message d'initiation du handshake | `handshake_start` | `HandshakeStarted` | `CK-CAP` | `INS-06` | LINUX | wire |
| `Q-06` | instant du message de réponse du handshake | `handshake_complete` | `HandshakeCompleted` | `CK-CAP` | `INS-06` | LINUX | wire |
| `Q-07` | série des valeurs brutes publiées pour le pair | `publication` | `HandshakePublished` | `CK-DRV-LINUX` | `INS-02` | LINUX | direct |
| `Q-08` | instant de première lecture d'une valeur nouvelle | `publication` | `HandshakePublished` | `CK-OBS` | `INS-02` | LINUX | bracket |
| `Q-09` | lecture du test de preuve par la gateway | `proof_read` | `HandshakeReadByGateway` | `CK-GW-MONO` | `INS-04` | LINUX | direct |
| `Q-10` | valeur brute de référence prise par Orion avant la pose | `reference_read` | `OrionPoseReferenceTaken` | `CK-OR-WALL` | `INS-02` | LINUX | bracket |
| `Q-11` | lecture du test de preuve par Orion | `proof_read` | `HandshakeReadByOrion` | `CK-OR-MONO` | `INS-05` | LINUX | bracket |
| `Q-12` | série des valeurs brutes publiées pour le pair sous WireGuard-NT | `publication` | `HandshakePublished` | `CK-DRV-NT` | `INS-09` | WGNT | direct |
| `Q-13` | valeur brute de référence prise par Orion avant la pose sous WireGuard-NT | `reference_read` | `OrionPoseReferenceTaken` | `CK-OR-WALL` | `INS-09` | WGNT | bracket |
| `Q-14` | instant d'effet de la réinscription du pair côté Orion sous WireGuard-NT | `pose_effect` | `OrionProfileInstalled` | `CK-OBS` | `INS-09` | WGNT | bracket |
| `Q-15` | instant d'un saut d'horloge murale injecté | `clock_step` | `WallClockStepped` | `CK-OBS` | `INS-11` | LINUX | direct |

« Accès » : `direct` (lu dans un journal ou une valeur), `bracket` (encadré entre deux lectures), `wire` (vu sur le fil).

Intervalles déclarés :

| Id | Intervalle | Bornes | Pont d'horloge | Note |
| --- | --- | --- | --- | --- |
| `INT-01` | latence de pose bornée | `Q-01` à `Q-02` | MH-01 | Q-01 sur CK-GW-WALL et Q-02 sur CK-OBS : même hôte exigé, sinon pont MH-01 |
| `INT-02` | délai de publication d'un handshake | `Q-06` à `Q-08` | MH-01 | HC-01 (b) : borne à comparer à la marge du délai de confirmation de 45 s ; capture et lecteur sur le même hôte ou pont mesuré |
| `INT-03` | délai entre l'acquittement de la pose et la première lecture d'une valeur nouvelle | `Q-03` à `Q-08` | MH-01 | borne le temps pendant lequel une valeur publiée peut précéder ou suivre l'acquittement ; deux familles distinctes (pose, publication), donc intervalle déclaré |

Horloges :

| Id | Propriétaire | Nature | Note |
| --- | --- | --- | --- |
| `CK-GW-WALL` | gateway | murale | horodatage des journaux de heliosd ; résolution et format du journal à relever (non lus) |
| `CK-GW-MONO` | gateway | monotone | Instant de tokio : échéance de 45 s depuis la pose (protocol.rs) ; non journalisée telle quelle |
| `CK-OR-WALL` | orion | murale | horloge murale locale d'Orion ; l'âge d'un handshake est calculé dessus (IFC-04.c20) |
| `CK-OR-MONO` | orion | monotone | Instant de tokio : échéance et cadence de 250 ms (negotiation.rs) |
| `CK-CAP` | instrument | murale | horloge de l'hôte qui capture les paquets |
| `CK-OBS` | instrument | murale | horloge de l'hôte qui exécute le lecteur de valeurs |
| `CK-DRV-LINUX` | noyau | inconnue | domaine temporel de la valeur publiée par le noyau (réel ou depuis le démarrage) : non lu, à déterminer par EXP-04 |
| `CK-DRV-NT` | pilote | FILETIME | intervalles de 100 ns depuis 1601-01-01 UTC (commentaire de wireguard_nt_raw.rs) ; domaine réel du pilote non lu |

### 3.2 Événements du handshake et ce que la cible en laisse voir

| Événement | Mode | Grandeurs | Note |
| --- | --- | --- | --- |
| `InstallCallIssued` | direct | `Q-01` | journal de heliosd |
| `InstallEffectApplied` | bracket | `Q-02` | encadré entre l'appel et la première lecture du PSK dans le noyau |
| `InstallAcknowledged` | direct | `Q-03` | journal de heliosd |
| `ReferenceObservationRead` | bracket | `Q-04` | valeur non journalisée par le code ; reconstituée par INS-02 |
| `OrionPoseReferenceTaken` | bracket | `Q-10`, `Q-13` | valeur non journalisée par le code ; reconstituée par INS-02 ou INS-09 |
| `OrionInstallCallIssued` | none | aucun | aucun instrument propre ; à définir par EXP-01 et EXP-02 (journal d'Orion à relire) |
| `OrionProfileInstalled` | bracket | `Q-14` | sous WireGuard-NT ; sous Linux, journal d'Orion à relire |
| `HandshakeStarted` | wire | `Q-05` | capture du message 1 |
| `HandshakeCompleted` | wire | `Q-06` | message 2 ; achèvement répondeur encadré |
| `HandshakePublished` | direct | `Q-07`, `Q-08`, `Q-12` | série brute par INS-02 ou INS-09 |
| `HandshakeReadByGateway` | direct | `Q-09` | journal debug, sans la valeur |
| `HandshakeReadByOrion` | bracket | `Q-11` | granularité de 1 s dans le journal |
| `HandshakeProofEvaluated` | none | aucun | décision interne : visible par le refus journalisé ou le commit, pas par une mesure propre |
| `OrionHandshakeProofEvaluated` | none | aucun | décision interne |

L'effet réel de la pose (`InstallEffectApplied`) n'est jamais lu par le Rust (`IFC-04.c12`) : il est **encadré** entre
l'appel et la première lecture du PSK dans le noyau, et la largeur de l'encadrement est une limite de la mesure. La
référence de la gateway et celle d'Orion ne sont pas journalisées par le code ; elles sont reconstituées par la série de
lectures de l'instrument. **Journaliser ces valeurs exigerait de modifier le code**, ce que ce lot ne fait pas ; la
modification éventuelle est une décision du responsable.

### 3.3 Instruments

| Id | Instrument | Plateformes | Résolution | Ce qu'il perturbe | Existe |
| --- | --- | --- | --- | --- | --- |
| `INS-01` | wg show <iface> latest-handshakes | `PLT-LINUX` | la seconde (entier), déduite du format lu dans le script ; wireguard-tools non lu | lecture ; exige les droits de CAP_NET_ADMIN ou sudo ; le script compare avec >= depuis, la gateway avec > strict (écart de sens à la seconde) | oui |
| `INS-02` | lecteur netlink en lecture seule, en série temporelle | `PLT-LINUX` | la nanoseconde dans le message (WireguardTimeSpec) ; résolution effective du noyau à mesurer (HC-01 a, IFC-04.c15) ; période d'échantillonnage à fixer plus fine que l'objet (MH-03) | ajoute des lectures concurrentes du plan de données ; l'absence d'effet sur la valeur publiée et sur la session est une hypothèse (MH-02), à réfuter par une exécution sans lecteur | à écrire ou à choisir |
| `INS-03` | lecture de l'empreinte du PSK du pair dans le noyau | `PLT-LINUX` | période de la boucle de lecture | lecture d'un secret de test avec privilège ; seule l'empreinte sort de la machine ; données d'essai uniquement (APPROVAL.md) | oui |
| `INS-04` | journal de heliosd | `PLT-LINUX` | horodatage du journal, format à relever ; le niveau debug alourdit légèrement le chemin de commit | le niveau debug change le débit du journal, pas la logique ; à mesurer par une exécution à niveau info | oui |
| `INS-05` | journal et événements d'Orion | `PLT-LINUX`, `PLT-WGNT` | la seconde pour « handshake WireGuard obtenu en N s » ; autres horodatages à relever | aucune connue ; build de test headless sur Linux, moteur élevé sur Windows | oui |
| `INS-06` | capture des messages d'initiation et de réponse WireGuard | `PLT-LINUX` | horodatage du point de capture ; non lu | passif ; l'outil est absent de l'hôte de campagne ; une capture sur le chemin de la gateway n'est pas sur celui du client | à écrire ou à choisir |
| `INS-07` | continuité applicative (ping horodaté, iperf3 unique) | `PLT-LINUX`, `PLT-WGNT` | 10 ms (intervalle de ping) | ajoute du trafic de données, donc des rekeys et des handshakes de routine : à journaliser (MH-07) | oui |
| `INS-08` | jeu de règles du pare-feu | `PLT-LINUX` | instantané | lecture | oui |
| `INS-09` | lecteur de configuration WireGuard-NT en série temporelle | `PLT-WGNT` | 100 ns dans le champ ; résolution effective du pilote non lue | ouverture de l'adaptateur existant ; privilèges élevés ; effet sur la session non lu (MH-02) | à écrire ou à choisir |
| `INS-10` | orchestrateur de campagne existant | `PLT-LINUX`, `PLT-WGNT` | la seconde (poignee_depuis), empreintes de 12 caractères | pose sudo et setcap sur des cibles accessibles par SSH ; instrument possible, pas cible autorisée | oui |
| `INS-11` | injection de saut d'horloge et de suspension | `PLT-LINUX`, `PLT-WGNT` | à définir | modifie l'horloge de la cible ; restauration obligatoire ; aucune source lue pour l'outil | à écrire ou à choisir |

Ce qui existe dans le dépôt est un **instrument possible**, pas une cible autorisée (§5). `INS-02` et `INS-09` sont à
écrire ; `INS-06` et `INS-11` sont à choisir (aucune source lue pour les outils de capture et de saut d'horloge sous
Windows, ni pour le saut d'horloge sous Linux). Le filtre de capture de `TESTING.md` nomme un `<port>` sans le définir
davantage : à confirmer avec le port d'écoute WireGuard. L'écart de sens entre la campagne (`>= depuis`, à la seconde)
et la gateway (`>` strict, valeurs brutes) est à garder en tête : la sortie de `wg show` ne suffit pas à rejouer la
décision de la gateway.

Règles d'instrumentation :

- `IR-01` : Toute valeur lue est consignée telle quelle, avec l'instant de lecture sur l'horloge de l'instrument ; aucun filtre, dédoublonnage, tri ni hypothèse de monotonie (IFC-04.c2 admet une valeur plus ancienne).
- `IR-02` : Chaque ligne de trace porte la plateforme, le pair (clé publique abrégée), l'identifiant de transaction abrégé quand le journal le donne, la famille d'instant et l'horloge.
- `IR-03` : Un instant de pose, un instant de handshake et un instant de lecture ne sont jamais fusionnés dans une même colonne ou une même durée sans l'intervalle déclaré (INT-xx) et son pont d'horloge.
- `IR-04` : Aucun PSK, aucune clé privée ni donnée de production dans les traces : empreintes de 12 caractères, données d'essai (APPROVAL.md).
- `IR-05` : L'instrument est lui-même éprouvé avant la mesure : il doit voir un handshake provoqué à un instant connu et en voir zéro quand aucun n'a lieu.

## 4. Hypothèses

Les hypothèses du référentiel qu'une mesure suppose ou confirme sont celles que `hypotheses.yaml` confie à chaque lot
(`measure_lots`, `measure_required`) : `HYP-05`, `HYP-08`, `HYP-09`, `HYP-11`, `HYP-15`, `HYP-18`, `HC-01`, `HC-02` et les
fiches `H-ETAT03-<backend>-<mode>` (non déchargées, `DEC-12`). Le contrôle `R-09` vérifie qu'une ligne cite toutes celles
qui lui sont confiées. **Aucune** n'est tenue pour vraie par le plan : une mesure peut les réfuter, pas établir une
propriété de course (`IMP-01`).

Le plan ajoute des **hypothèses de mesure** locales (`MH-xx`), qui portent sur l'instrument et non sur l'objet. Elles ne
sont pas versées au référentiel (hors périmètre d'écriture). Chacune se rattache à des identifiants existants, dit ce qui
la réfute et ce que devient la mesure si elle est fausse ; aucune n'énonce le résultat cherché.

| Id | Énoncé | Rattachée à | Réfutable par | Si fausse |
| --- | --- | --- | --- | --- |
| `MH-01` | Les horloges de l'instrument, de la capture et de la cible sont sur le même hôte, ou leur écart est mesuré et borné par moins que la résolution cherchée. | `HYP-15`, `IFC-04.c15` | mesure de l'écart d'horloge avant et après l'essai, sur la même trace | les durées INT-02 et INT-03 ne sont pas interprétables ; aucune conclusion sur le délai de publication |
| `MH-02` | La lecture seule de la valeur du handshake (netlink, lecteur WireGuard-NT, wg show) ne modifie ni la valeur publiée ni la session du pair. | `HYP-18`, `IFC-04.c17`, `IFC-04.c18` | deux exécutions identiques, avec et sans lecteur, dont les séries de valeurs sont comparées | l'instrument perturbe l'objet : la trace n'est pas recevable pour HC-01 ni pour H-ETAT03 |
| `MH-03` | La période d'échantillonnage de l'instrument est plus fine que la résolution et que le délai cherchés. | `HC-01`, `IFC-04.c15` | réduction de la période : le résultat ne change pas en deçà d'un seuil | deux handshakes proches se confondent par l'instrument et non par le backend |
| `MH-04` | Une lecture rend un instantané cohérent pour le pair : la valeur du handshake et les compteurs viennent du même état. | `HYP-18`, `IFC-04.c1` | lectures répétées à très courte période pendant un handshake provoqué | les corrélations entre compteurs et horodatage ne sont pas interprétables |
| `MH-05` | La jointure entre une transaction (journal de heliosd) et un pair (clé publique) est celle de l'instrument : l'interface du backend n'expose aucune provenance (IFC-04.c1). | `IFC-04.c1`, `HYP-09` | essais avec deux pairs et deux transactions concurrentes, jointure vérifiée à la main | une valeur lue ne peut pas être attribuée à une transaction ; ETAT-03 reste non instruite par la trace |
| `MH-06` | En mode static_psk, le candidat égale le PSK déjà configuré : aucune mesure ne distingue la pose d'une absence de pose ; seule la fraîcheur est mesurable. | `IFC-04.c16`, `HYP-19` | il suffit d'observer une différence entre un essai avec pose et un essai sans pose en static_psk | le protocole static_psk peut viser davantage que la fraîcheur |
| `MH-07` | Le trafic de fond du pair (keep-alive de 25 s, rekey environ 120 s sous charge) est connu et journalisé : un handshake de routine est identifiable comme tel. | `HC-02`, `IFC-04.c15` | capture des messages 1 et 2 sur la fenêtre complète de l'essai | un handshake de routine passe pour la preuve du candidat dans la trace, et inversement |
| `MH-08` | Les versions épinglées (noyau, module, pilote, DLL, crates, révision Helios et Orion) ne changent pas entre la mesure et sa reproduction. | `HYP-18`, `HYP-09` | relevé des versions au début et à la fin de chaque exécution | la reproduction par un tiers n'est pas une reproduction |

Hypothèses du référentiel selon la mesure (rattachement, pas décharge) : l'horloge et la résolution relèvent de `HYP-15`
et de `IFC-04.c15` ; l'ordre de publication et la remise à zéro de `IFC-04.c2`, `c3`, `c8`, `c9` ; le mélange du PSK par
WireGuard de `HYP-09` et `IFC-04.c14` ; la disponibilité de la lecture de `HYP-16` et `IFC-04.c21` ; la fidélité du
backend de `HYP-18`. Le mode `static_psk` n'est mesurable que pour la fraîcheur (`IFC-04.c16`, `MH-06`).

## 5. Accès

Aujourd'hui : **aucune cible réelle** (`APPROVAL.md`). Pour qu'un lot `EXP-*` passe un jour d'un protocole à une mesure, une
cible autorisée exige :

| Id | Exigence |
| --- | --- |
| `AC-01` | Décision écrite du responsable humain modifiant APPROVAL.md : toute modification de ce document passe par lui. |
| `AC-02` | Identification de la cible : machine, propriétaire, système, rôle (gateway Linux, client Linux, client Windows), accès SSH ou console. |
| `AC-03` | Droits : CAP_NET_ADMIN ou sudo limité sur Linux (règles de TESTING.md, --bootstrap) ; élévation UAC sur Windows. |
| `AC-04` | Données d'essai seulement : pair, PSK et identité de test, jamais de secret de production (APPROVAL.md). |
| `AC-05` | Survie de l'accès de gestion : kill-switch engagé, allow_ssh_from, connexion SSH multiplexée (TESTING.md, « Survie de la session SSH »). |
| `AC-06` | Restauration : retrait de l'interface, du jeu de règles et des règles d'essai ; horloge remise à l'heure après un saut. |
| `AC-07` | Autorisation d'injection : saut d'horloge, suspension, coupure d'alimentation ou arrêt brutal ne se font que sur une cible dédiée. |
| `AC-08` | Archivage hors Git des traces, versions et empreintes (artifacts du résultat). |

Bancs et campagnes existants, et pourquoi ce ne sont pas des cibles :

| Id | Instrument | Ce qu'il couvre | Ce qu'il ne couvre pas | Pourquoi pas une cible |
| --- | --- | --- | --- | --- |
| `BANC-NETNS` | scripts/netns-bench.sh | noyau WireGuard réel sous WSL2 (6.18, module), pair déclaré dans network.toml, handshake sur IPv4 et IPv6, passage en Up sur preuve de handshake, pare-feu en politique drop | admission et négociation ml_kem (pair déclaré, pas admis, TPM désactivé) ; WireGuard-NT ; Orion ; matériel ; le client est un wg nu | APPROVAL.md ne reconnaît aucune cible réelle et exclut les conclusions sur le noyau ou le matériel depuis WSL2 ; le banc peut servir à éprouver un instrument (IR-05), jamais à rendre un verdict de mesure sur cible |
| `CAMPAGNE-MATERIELLE` | scripts/target_campaign.py (tunnel, orion, orion-windows) | un tunnel réel, le PSK posé sur les deux slots, un renouvellement, une poignée de main après renouvellement (à la seconde) | valeurs brutes, résolution, délai de publication, ancien PSK, saut d'horloge ; TESTING.md dit que rien n'a encore été joué contre la gateway réelle pour Orion headless | exige une cible accessible par SSH et des règles sudo : ce sont des machines du responsable, non autorisées au titre d'APPROVAL.md |
| `ORION-HEADLESS` | orion --headless et scripts/orion_headless.py | piloter Orion sans fenêtre (canal du moteur sur stdin et stdout) ; hors `--dry-run`, build avec la feature `wireguard`, setcap, interface `orion0` : lire les événements `protection` et `renewal`, l'empreinte SHA-256 du PSK du slot client (`wg show orion0 preshared-keys`) et celle du slot gateway, comparées ; journal `orion.log` du coffre d'essai | plan de données en mode `--dry-run` (backend simulé) ; valeurs brutes de l'horodatage de handshake (le scénario compare des empreintes de PSK, il ne consigne pas la série du handshake) ; Linux seulement ; TESTING.md : aucune validation sur cible, rien joué contre la gateway réelle ; DNS à confirmer | outil de test non livré (ADR-006, amendement du 1er décembre 2026, d'après TESTING.md) ; une session dry-run ne prouve rien du plan de données ; hors dry-run il exige une gateway déployée avec un pair d'essai dédié, des règles sudo locales et une identité de test : moyens du responsable, non autorisés au titre d'APPROVAL.md |
| `ORION-WINDOWS` | scripts/orion_windows.py et catégorie orion-windows | moteur Orion Windows réel contre une gateway déployée, avec UAC | valeurs brutes de handshake ; rien joué à ce jour dans la campagne formelle | poste Windows et gateway déployée du responsable : non autorisés |

**Question ouverte, réservée au responsable.** `APPROVAL.md` dit que `TESTING.md` exclut toute conclusion sur le noyau,
WireGuard-NT ou le matériel depuis WSL2. `TESTING.md` (« Banc netns ») constate pourtant, depuis le 18 octobre 2026, que le
noyau de WSL2 fait tourner un vrai module WireGuard dans un espace de noms utilisateur. Reconnaître ou non ce banc comme
cible Linux limitée relève de `AC-01` ; le plan ne le décide pas. Même reconnu, il ne couvrirait ni la négociation
`ml_kem` (pair déclaré, TPM désactivé), ni WireGuard-NT.

## 6. Conditions de validation

Un lot `EXP-*` ne peut passer d'un protocole à une mesure que si sa trace remplit les conditions suivantes. Les critères
sont **écrits avant l'exécution** (`VC-01`) et commités ; ensuite seulement la trace est produite. Elles reprennent les
critères de validité d'une « établie » de `PROP-SCHEMA` §8 (`N-01` non-vacuité, `N-02` sensibilité, `N-04` reproduction) et
la règle Cible `T-01` (une composante Cible sans trace exécutée sur cible réelle est ouverte), avec `P-01` (étiquette
protocole).

| Id | Condition | Contenu |
| --- | --- | --- |
| `VC-01` | critères écrits avant l'exécution | Le seuil, la règle de décision, l'attendu et la population des essais sont consignés et commités avant la première exécution ; la trace cite le commit des critères. |
| `VC-02` | identité de la cible | La trace porte la plateforme, les versions épinglées de la section platforms, le SHA du dépôt et l'empreinte des binaires Helios et Orion. |
| `VC-03` | contenu de la trace | Événements bruts horodatés selon IR-01 à IR-03 : valeurs brutes, instants de pose, de handshake, de publication et de lecture dans des colonnes distinctes, horloges déclarées. |
| `VC-04` | attendu | Pour chaque critère : attendu écrit en VC-01, observé issu de la trace, écart, et qualification (conforme au contrat permissif, strict, implémentation, ou aucun). |
| `VC-05` | mutation ou contre-épreuve | Un essai où la propriété doit échouer : handshake provoqué avec l'ancien PSK avant la pose, pose supprimée, saut d'horloge. L'instrument doit le voir (IR-05) ; sinon la mesure n'est pas recevable. |
| `VC-06` | non-vacuité | L'antécédent est atteint : un handshake a eu lieu après la pose dans l'essai nominal, et un handshake de routine a été identifié comme tel dans la contre-épreuve. |
| `VC-07` | reproduction par un tiers | Commandes, versions, graines et nombre d'essais permettent à une autre personne de rejouer ; traces et journaux archivés hors Git avec SHA-256. |
| `VC-08` | portée d'une mesure | Une mesure peut réfuter une hypothèse, elle n'établit pas une propriété de course (IMP-01) ; le texte du résultat le dit, avec le nombre d'essais et l'absence de couverture des entrelacements. |
| `VC-09` | verdict | Sans cible réelle autorisée et trace exécutée, le verdict reste ouverte et l'étiquette protocole (T-01, P-01). Une composante Cible ne passe à un autre verdict qu'avec target_real vrai et une trace datée. |
| `VC-10` | hygiène des données | AC-04 et IR-04 : aucune donnée de production, aucun secret dans les traces. |

Contenu minimal d'une trace recevable : identité de la cible et des versions (`VC-02`), événements bruts horodatés avec
leurs horloges (`VC-03`), attendu, observé et écart (`VC-04`), contre-épreuve où l'instrument doit voir l'échec
(`VC-05`), preuve que l'antécédent a été atteint (`VC-06`), commandes et empreintes pour un tiers (`VC-07`). Une piste de
contre-épreuve pour `EXP-01` et `EXP-02`, à concevoir par ces lots : un client qui ne tient que l'ancien PSK, dont le
handshake ne doit pas aboutir après la pose, contre un client qui tient le candidat. Un lot qui ne remplit pas ces
conditions reste `ouverte` ; un lot qui les remplit sans cible autorisée reste un protocole (`VC-09`).

## 7. Table par lot

Une ligne par lot ; les protocoles détaillés appartiennent à chaque lot. Les clauses citées sont celles du contrat que la
mesure doit confirmer ou réfuter (« mesure sur cible requise » ou « source tierce à lire » dans `interfaces.yaml` ; font exception `IFC-04.c18` et `IFC-04.c20`, de justification « non justifiée » dans `interfaces.yaml`, dont la note dit que le comportement du noyau ou de WireGuard-NT est inconnu ; le plan les rattache à `EXP-02` et `EXP-04`, choix du plan et non du registre) ; pour
les lots hors `IFC-04`, le lot choisit ses clauses dans les contrats nommés. Tous les lots sont `protocole`, `ouverte`.

| Lot | Titre | Obligations | Contrat et clauses | Grandeur mesurée | Plateformes | Hypothèses | Reste ouvert |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `EXP-01` | Handshake WireGuard Linux | `AUT-03`, `ETAT-03` | `IFC-04` ; `IFC-04.c3`, `IFC-04.c6`, `IFC-04.c9`, `IFC-04.c11`, `IFC-04.c14`, `IFC-04.c15`, `IFC-04.c17` | ordre pose, handshake, publication, lecture côté gateway ; ordre référence, pose, handshake, confirmation côté Orion ; résolution et délai de publication de la valeur du noyau | `PLT-LINUX` | `HYP-08`, `HYP-09`, `HYP-18`, `HC-01`, `H-ETAT03-linux-ml_kem`, `H-ETAT03-linux-static_psk` | Aucune trace. À mesurer : HC-01 (a) et (b), effet réel de la pose par rapport au retour de l'appel, publication tardive d'un handshake à l'ancien PSK (D-03), domaine temporel de la valeur du noyau. Module noyau non lu. |
| `EXP-02` | Handshake WireGuard-NT | `AUT-03`, `ETAT-03` | `IFC-04` ; `IFC-04.c3`, `IFC-04.c6`, `IFC-04.c9`, `IFC-04.c11`, `IFC-04.c14`, `IFC-04.c15`, `IFC-04.c18` | lecture d'Orion sous WireGuard-NT (unité de 100 ns depuis 1601, réinscription par set_config) ; la lecture de la gateway reste celle du noyau Linux, donc commune avec EXP-01 | `PLT-WGNT`, `PLT-LINUX` | `HYP-08`, `HYP-09`, `HYP-18`, `HC-01`, `H-ETAT03-wgnt-ml_kem`, `H-ETAT03-wgnt-static_psk` | Aucune trace. La fiche H-ETAT03 wgnt et la clause IFC-04.c18 parlent d'un backend WireGuard-NT sans en dire le rôle ; le dépôt n'a pas de gateway Windows (README : passerelle Linux) : à trancher par le coordinateur ; en attendant, ce lot ne mesure que la lecture d'Orion. Pilote non lu. |
| `EXP-03` | Effet du changement de PSK | `ETAT-03`, `VIE-09` | `IFC-04`, `IFC-11` ; `IFC-04.c9`, `IFC-04.c14`, `IFC-11.c1`, `IFC-11.c6` | survie de la session de transport au changement de PSK sur place ou par retrait et réinscription, valeur publiée avant et après, interruption applicative | `PLT-LINUX`, `PLT-WGNT` | `HYP-08`, `HYP-09`, `HYP-18`, `HC-01`, `H-ETAT03-linux-ml_kem`, `H-ETAT03-linux-static_psk`, `H-ETAT03-wgnt-ml_kem`, `H-ETAT03-wgnt-static_psk` | Aucune trace. Dépend des protocoles EXP-01 et EXP-02 (instrument et horloges) ; le commentaire du code gateway affirme que le nouveau PSK ne sert qu'au prochain handshake, à mesurer. |
| `EXP-04` | Observations anciennes ou retardées | `ETAT-03`, `VIE-06` | `IFC-04` ; `IFC-04.c3`, `IFC-04.c15`, `IFC-04.c20` | délai de publication, valeur publiée après un saut d'horloge murale, remise à zéro, provenance d'une valeur ancienne | `PLT-LINUX`, `PLT-WGNT` | `HYP-08`, `HYP-09`, `HYP-15`, `HYP-18`, `HC-01`, `H-ETAT03-linux-ml_kem`, `H-ETAT03-linux-static_psk`, `H-ETAT03-wgnt-ml_kem`, `H-ETAT03-wgnt-static_psk` | Aucune trace. Outil de saut d'horloge à choisir (INS-11) ; restauration de l'horloge exigée (AC-06). |
| `EXP-05` | Annulation après effet backend | `ETAT-02`, `ETAT-05` | `IFC-04`, `IFC-11` ; `IFC-04.c11`, `IFC-11.c6` | ordre appel, effet réel, acquittement, annulation de la tâche, restauration ; effet de la pose après l'échec ou l'annulation de l'appel | `PLT-LINUX` | `HYP-18` | Aucune trace. Injection d'interruption à concevoir par le lot ; Q-01 à Q-03 fournissent le jeu d'instants de pose. |
| `EXP-06` | Persistance après crash | `ENR-04`, `ETAT-04`, `ETAT-08` | `IFC-05`, `IFC-11` ; `IFC-05.c2`, `IFC-05.c3`, `IFC-05.c4`, `IFC-11.c9` | contenu des fichiers du plancher et de l'invitation après arrêt du processus et coupure d'alimentation ; resynchronisation du démarrage sur une interface qui a survécu | `PLT-LINUX` | `HYP-05`, `HYP-11`, `HYP-18` | Aucune trace. Une coupure d'alimentation exige une cible dédiée (AC-07) ; la restauration d'instantané est une autre injection (IFC-05.c5). |
| `EXP-07` | Limites QUIC et mTLS | `IDE-01`, `OBS-04` | `IFC-01`, `IFC-07` ; `IFC-01.c2`, `IFC-01.c3`, `IFC-01.c4`, `IFC-01.c5` | reprise de session, 0-RTT, validation d'adresse, durée absolue de 90 s, flux et fenêtres du transport | `PLT-LINUX`, `PLT-WGNT` | aucun | Aucune trace. La pile QUIC est une source tierce à lire (IFC-01.c2 à c5) ; aucune hypothèse du référentiel ne nomme ce lot en mesure. |
| `EXP-08` | Protection des secrets en mémoire | `CLE-05`, `OBS-05` | `IFC-10` ; `IFC-10.c1`, `IFC-10.c2` | copies résiduelles des secrets en mémoire et sur disque, comportement du TPM et de DPAPI | `PLT-LINUX`, `PLT-WGNT` | `HYP-08`, `HYP-11` | Aucune trace. TPM réel (gateway) et stockage protégé Windows (client) requis ; l'inspection mémoire est un instrument à choisir par le lot. |
| `EXP-09` | Pare-feu et routage IPv4/IPv6 | `VIE-01`, `VIE-04`, `VIE-09`, `OBS-05` | `IFC-07` ; `IFC-07.c1`, `IFC-07.c2`, `IFC-07.c3`, `IFC-07.c4` | provenance des paquets, règles du pare-feu sur les interfaces autorisées, routage IPv4 et IPv6, durée et effet de la coupure au renouvellement | `PLT-LINUX`, `PLT-WGNT` | `HYP-08`, `HYP-18` | Aucune trace. Le banc netns couvre une partie du plan de données Linux sans être une cible ; Windows (routes, NRPT) non couvert. |
| `EXP-10` | Temps de rejet | `OBS-01` | `IFC-06` | durée entre requête et réponse ou fermeture, comparée par paires d'exécutions fixées par PROP-OBS ; observables CT-36, CT-37, CT-56 | `PLT-LINUX` | aucun | Aucune trace. Dépend de PROP-OBS pour les paires ; la seule mesure du temps du référentiel (semantics.yaml, outil target). |
| `EXP-11` | Ressources sous charge | `OBS-03`, `OBS-04` | aucun | budgets par source et par identité, plafond global, libération du permis à l'échéance absolue, ressources consommées | `PLT-LINUX` | `HYP-15` | Aucune trace. Aucun contrat IFC du référentiel ne nomme ce lot ; les cibles de validation autorisées restent à désigner. |
| `EXP-12` | Seuils de durée et de volume sur cible | `VIE-03` | `IFC-06` ; `IFC-06.c1` | suspension, recul d'horloge, remise à zéro des compteurs, latence de la boucle d'observation | `PLT-LINUX`, `PLT-WGNT` | `HYP-15` | Aucune trace. Dépend de PROP-VIE ; la suspension de l'hôte et son effet sur l'horloge monotone du Rust ne sont pas déterminables par lecture (HYP-15). |

`EXP-RESULTS` intègre ensuite les validations externes : il dépend de `EXP-03` à `EXP-12` et reprend ce cadre.

## 8. Contrôles et mutations

`check_exp_plan.py` contrôle : une ligne par lot du registre (`R-01`) ; obligations et dépendances égales au registre
(`R-02`, `R-15`) ; étiquette `protocole` et verdict `ouverte` partout (`R-03`) ; existence de tout identifiant cité,
hypothèses, clauses, variantes, événements, écarts, observables, obligations (`R-04`), sans clause refusée d'IFC (`R-05`) ;
un seul genre d'instant par grandeur et pont d'horloge entre horloges différentes (`R-06`, `R-07`) ; cohérence des
plateformes, instruments et grandeurs (`R-08`) ; hypothèses, contrats et événements que le référentiel confie au lot
(`R-09`, `R-10`, `R-16`) ; hypothèses de mesure réfutables et sans résultat imposé (`R-11`) ; conditions de validation, accès,
règles d'instrumentation (`R-12`, `R-18`, `R-19`) ; épingles et sources tierces (`R-13`) ; hygiène (`R-14`) ; en-tête de ce
fichier et mention de chaque élément (`R-17`) ; résultat valide pour `PROP-SCHEMA` (`R-20`) ; familles d'instants requises
par ligne (`R-21`). Les 100 fichiers de [invalid/](invalid/) sont refusés chacun pour la règle qu'ils nomment (le validateur vérifie que cette règle est bien levée, que le cas s'applique, et qu'un cas neutre, mal écrit ou inapplicable serait signalé : auto-contrôle).

Mutations du validateur, jouées sur une copie hors dépôt (`~/.cache/helios-formal/b46/mut/`, mutations par arbre syntaxique :
inversion de comparaisons, de `and`/`or`, de `not`, de booléens, suppression de constat ou de `continue`) : 244 mutants, 233 tués
sur le dépôt tel quel. Les 11 vivants sont des chemins de rapport d'erreur que seul un dépôt déjà fautif exerce ; rejoués sur sept
copies volontairement fautives (lot renommé, `EXP-PLAN.md` absent ou amputé, résultat absent ou mal étiqueté, cas invalide neutre,
règle sans cas), 8 de plus sont tués. Score : 241 sur 244 (98,8 %). Les trois survivants sont des équivalents sur les données
actuelles : `or []` devant `imp_directed` (les identifiants `IMP-xx` sont aussi relevés dans le texte de la sémantique), `or []` d'un
message de constat, et l'inversion du filtre `to_pin` (le contrôle reste déclenché par les épingles non `to_pin`). Le score mesure
le validateur, pas la justesse du plan.

Ce que le validateur ne fait pas : il ne juge ni la physique d'un instrument ni la pertinence d'un protocole ; il ne vérifie
pas que les sources Cargo locales existent sur la machine du relecteur.

## 9. Limites

- Aucune mesure : ni résolution, ni délai de publication, ni domaine temporel des valeurs du noyau ou de WireGuardNT n'est connu.
- Sources non lues : module noyau WireGuard, pilote WireGuardNT 1.1 et `wireguard.dll`, `wireguard-tools`, pile QUIC. Les trois crates lus le sont aux fichiers cités.
- `TOOLS-PIN` n'épingle ni noyau cible, ni pilote, ni DLL, ni outils réseau, ni chaîne Windows ; l'hôte WSL2 a changé de noyau depuis le conteneur (6.18.58.1 contre 6.6.87.2) et `TOOLS-PIN` §11 ne le consigne pas.
- Les cartes du code d'`AUD-08` sont à `fced071d` ; seuls les points d'observation ont été recoupés avec le code actuel. Le reste du code n'a pas été relu ici.
- Un jeu de mesures ne couvre pas les entrelacements : il ne peut réfuter qu'une hypothèse, non établir une propriété de course (`IMP-01`).
- Les hypothèses de mesure `MH-xx` sont locales à ce livrable ; leur versement au référentiel est une décision du coordinateur.
- La revue indépendante n'a pas eu lieu (`reviewer: à désigner`).

## 10. Points signalés hors du périmètre d'écriture

Ces écarts ont été relevés en lisant les sources ; aucun fichier hors de `formal/validation/exp-plan/` n'a été modifié.

1. `interfaces.yaml`, `IFC-04.c7` (« puis pose le candidat (`sync_peers`) »), `IFC-04.c12` et `IFC-04-implementation` (et la carte du code `code-map-gateway.yaml`) décrivent une pose par `sync_peers` ; le code actuel pose le seul pair par `configure_peer` (commit `320e328e`). La clause « implémentation » est à réexaminer ; `CORRECTIONS.md` §4 ne la liste pas.
2. `IFC-04.c18` (« Backend WireGuard-NT », sans source propre) et les fiches `H-ETAT03-wgnt-*` parlent d'un backend WireGuard-NT sans dire de quel rôle ; le dépôt n'a pas de gateway Windows (README : passerelle Linux), donc seul le client Orion Windows l'emploie. À trancher par le coordinateur : la fiche vise-t-elle la lecture d'Orion seule ?
3. Le contrat §11.2 parle encore d'un *watcher* qui attribue une séquence monotone ; le code compare deux valeurs brutes (reste de `D-01`, déjà noté dans `CORRECTIONS.md`).
4. `APPROVAL.md` et `TESTING.md` ne disent pas la même chose du noyau de WSL2 (§5).
5. `TOOLS-PIN` §1.2 consigne Python 3.12.3 et PyYAML 6.0.1 ; l'hôte exécute 3.14.4 et 6.0.3 (valeurs aussi dans l'en-tête de `PROP-SCHEMA.md`).
