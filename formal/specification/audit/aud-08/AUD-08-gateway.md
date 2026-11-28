---
task: AUD-08
batch: B07   # partie gateway
repo_sha: 871f92417092e2ff595f2f1f27a0c3da6d01cdb9   # tête de campagne ; le code produit est identique à la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3 (git diff fced071d..HEAD -- crates : vide), toutes les ancres s'y réfèrent
inputs:   # blobs Git ; code et contrat à fced071d, documents de campagne à la tête (HEAD)
  - {path: crates/heliosd/src/key_negotiation/mod.rs, git_blob_or_sha256: 98d51a2cfe194970bcfc2483faaa71aa40d36983}
  - {path: crates/heliosd/src/key_negotiation/server.rs, git_blob_or_sha256: 971f2f5097a4cd303fe34b696e1355ae95827d1a}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 9cd923a272fc86aa7ee38895071befef2e451ad8}
  - {path: crates/heliosd/src/key_negotiation/transaction.rs, git_blob_or_sha256: ab2fd13388450b9dab1570c5742824669edb7e01}
  - {path: crates/heliosd/src/key_negotiation/candidate.rs, git_blob_or_sha256: de6242efc09c435141e5f5f026a6356f0c7830d2}
  - {path: crates/heliosd/src/key_negotiation/identity.rs, git_blob_or_sha256: 16d0b398b47e6820f1a87df4f3911759ec61091a}
  - {path: crates/heliosd/src/key_negotiation/origin.rs, git_blob_or_sha256: e45a4ddec1720fed4027955edcee2c543451e5f5}
  - {path: crates/aether-key-negotiation/src/lib.rs, git_blob_or_sha256: ad1ff0ff3261f52790bcf6ae48e504fb70defdca}
  - {path: crates/aether-key-negotiation/src/server.rs, git_blob_or_sha256: bf2ccb28e0d9941489607b6471a85144ddc94d16}
  - {path: crates/aether-key-negotiation/src/endpoint.rs, git_blob_or_sha256: 295bb927e8df949f14f8ddabc3530e71482c2e6e}
  - {path: crates/aether-key-negotiation/src/transaction.rs, git_blob_or_sha256: d965d7ae84ebc64b2f7753757268106c02cd8614}
  - {path: crates/aether-key-negotiation/src/client.rs, git_blob_or_sha256: d54f4753480871a3e2d91e292e4a5252ba79f8ba}
  - {path: crates/aether-key-negotiation/src/framing.rs, git_blob_or_sha256: e530a791f9d8bab7d67778daed138f7306f2e634}
  - {path: crates/aether-key-negotiation/src/identity.rs, git_blob_or_sha256: 4050f520a021bbed73390c5958a2ba44a92c7479}
  - {path: crates/aether-key-negotiation/src/rate_limit.rs, git_blob_or_sha256: e18242fcae7485dc7ed4f437f33b3e5f5dee9733}
  - {path: crates/aether-key-negotiation/src/error.rs, git_blob_or_sha256: 7934d4b64f1d9677bc520aaec01320bc2572c40b}
  - {path: crates/heliosd/src/orchestrator/observation.rs, git_blob_or_sha256: a95c5415b85920dfdcfb71971dafeb8210239124, note: lecture partielle (suivi borné ETAT-03)}
  - {path: crates/heliosd/src/orchestrator/data_plane.rs, git_blob_or_sha256: e2fb10c37200e43efb4619cfa5e2ca774e93b158, note: lecture partielle (suivi borné ETAT-03)}
  - {path: crates/helios-wireguard/src/lib.rs, git_blob_or_sha256: 8fa07bb099113fbd7155a39d669e3a98b978f335, note: lecture partielle (suivi borné ETAT-03)}
  - {path: crates/helios-wireguard/src/kernel.rs, git_blob_or_sha256: 24ddd82258ae6e0c5a332b66facce23c296e5647, note: lecture partielle (suivi borné ETAT-03)}
  - {path: crates/helios-wireguard/src/dryrun.rs, git_blob_or_sha256: bba1ce415ac0728f8528bb622e63fbd6383e5e91, note: lecture partielle (suivi borné ETAT-03)}
  - {path: crates/heliosd/src/orchestrator/mod.rs, git_blob_or_sha256: 368d675135cab5067165bac72d7f8cf8f1e87b7b, note: lecture partielle (suivi borné ETAT-03)}
  - {path: crates/heliosd/src/daemon.rs, git_blob_or_sha256: 268c8d7f4d39c3dd3705159309d6617019404540, note: lecture partielle (suivi borné ETAT-03)}
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed, note: lignes 1509-2385 et 2177-2338 lues directement}
  - {path: formal/specification/audit/aud-01/clauses-01-10.yaml, git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87}
  - {path: formal/specification/audit/aud-01/README.md, git_blob_or_sha256: b69d5b85556468f60831c3da136d22ec8d517e23}
  - {path: formal/governance/tools-pin/RESULT-HEADER.md, git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5}
  - {path: formal/governance/OPEN-QUESTIONS.md, git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf}
  - {path: formal/governance/gov-review/ARBITRAGE-B01.md, git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01}
  - {path: formal/specification/audit/aud-07/AUD-07.md, git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d}
  - {path: AGENTS.md, git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328}
  - {path: formal/specification/audit/aud-08/code-map-gateway.yaml, note: "meta.test_files : blobs des 18 fichiers de tests lus par noms et assertions principales"}
tool: {name: python3 + PyYAML, version: "3.12.3 / 6.0.1"}
command: python3 formal/specification/audit/aud-08/check_code_map.py
bounds: n/a (audit par lecture ; aucun build, aucun test, aucun outil de preuve exécuté ; contrôle mécanique des ancres seulement)
verdict: ouverte
limits: >-
  Cartographie par lecture : exactitude mécanique des ancres, pas des résumés ni de l'exhaustivité. Tests relevés par noms et assertions principales, non exécutés. Non lus : crates/aether
  (key_negotiation, save_*), defguard_wireguard_rs, reste de helios-wireguard et de l'orchestrateur, helios_api::require_peer, ACCEPTANCE-CRITERIA.md. §1-§10 du contrat via l'index revu.
  Les ids de clause du §11-§14 ne sont pas encore rattachés (cités en §x.y:lignes). Aucune conformité du Rust n'est établie. Reprise : relecture indépendante de la carte contre le code.
reviewer: relecteur indépendant distinct du producteur (à désigner) ; contrôle de la carte contre le code
artifacts: n/a (aucun artefact hors Git)
---

# AUD-08 / B07 (gateway) : carte du code de négociation de clé, écarts code ↔ contrat

Fichiers : `code-map-gateway.yaml` (la carte, source de vérité), `check_code_map.py` (contrôle), ce rapport.
Tout est **constat de lecture** daté du 2026-11-28 à la révision `fced071d` : aucun build, aucun test, aucun outil de
preuve n'a été exécuté ; « par lecture » vaut pour chaque phrase. Une correspondance de trace n'établit pas la conformité
du Rust. Préfixes d'ancres : `H/` = `crates/heliosd/src/key_negotiation/`, `A/` = `crates/aether-key-negotiation/src/`,
`W/` = `crates/helios-wireguard/src/`, `O/` = `crates/heliosd/src/orchestrator/`. `§x.y:n-m` = contrat, lignes `n-m`.

## 1. Vue d'ensemble

- **Modules heliosd** : `H/server.rs` démarre le service (`start`, 13-160 : lit le port, charge l'identité **une fois**, construit
  le `GatewayHandler`, lance le récupérateur 154 et `serve` 155) ; `H/protocol.rs` implémente `NegotiationHandler`
  (`prepare` 43-465, `confirm` 482-655, `rollback` 657-667) et le `release` dans le tunnel (684-785) ; `H/transaction.rs` porte
  `SlotState`, `PeerSlot`, `TransactionState` et les actions sur le slot (`abandon`, `install_candidate`, `clear_slot`,
  `release_owned_slot`, `reclaimable`, `raise_security_floor`) ; `H/origin.rs` classe public / tunnel ; `H/candidate.rs` et
  `H/identity.rs` relèvent du cycle de vie des certificats de la gateway, pas du slot PSK ; `H/mod.rs` : constantes et utilitaires.
- **Module aether-key-negotiation** : `A/server.rs` (accept `serve` 214-291, `handle_connection` 314-618, `consume_challenge` 650-668),
  `A/transaction.rs` (`Deadline`, `RollbackGuard` 55-123), `A/endpoint.rs` (QUIC/TLS), `A/framing.rs`, `A/rate_limit.rs`,
  `A/client.rs` (côté Orion, non gateway), `A/lib.rs` (constantes), `A/error.rs` (`PublicError` : `Protocol`, `Rejected`, `Internal`).
- **Flux d'une transaction** (nominal) : `serve` valide l'adresse (Retry 235-241), applique le budget par source (244-255) puis le
  sémaphore de 128 (257-263), et lance une tâche détachée sous `timeout` de 90 s (271-276). `handle_connection` lit l'empreinte
  mTLS, résout le pair (`resolve_admitted_peer` 331-344), applique le budget par identité (347-362), accepte l'unique flux
  (372-375), émet le challenge (431-446), **consomme** le challenge à la réception de la requête (449-457), valide la requête et
  la lie au pair mTLS (474-505), arme `RollbackGuard` (513-517), appelle `prepare` (518). `prepare` valide, **réserve** le slot
  (génération +1, `Preparing`, `H/protocol.rs:297-326`), lit l'observation de référence (358-359), dérive le matériau et signe la
  réponse (374-424), pose le candidat (`install_candidate` 431-440) ; la réponse part (531-537) ; la confirmation est lue sous
  `timeout` de 45 s (548-552) ; `confirm` vérifie, lit la seconde observation (531), contrôle le slot (554-583), persiste le
  plancher (585), signe (586), bascule le slot (602-646) ; la garde est désarmée (594), le commit écrit (596), la connexion drainée
  et fermée (615). Toute autre issue passe par `guard.roll_back()` (521, 539, 563, 583) ou par le `Drop` de la garde (T-31).
- **Backend et sérialiseur** : les écritures de PSK et les lectures de handshake sont envoyées par `mpsc` (capacité 8, `daemon.rs:247,250`) à
  **une seule tâche** d'orchestration qui les traite dans un `select!` (`O/mod.rs:279-294`) : `install_peer_psk`
  (`O/data_plane.rs:276-381`) puis `wg.sync_peers`, et `observe_peer_handshake` (`O/observation.rs:52-65`) puis `wg.peers()`.
  Un seul `tokio::sync::Mutex<TransactionState>` sert **tous** les pairs (`H/transaction.rs:302`), tenu pendant les écritures backend (`install_candidate`, `abandon`, `release_owned_slot`, `clear_slot`).

## 2. États et transitions

États Rust : `SlotState` = `Empty | ConfiguredStatic | Committed(InstalledPsk) | Preparing{transaction_id, previous, address,
previous_psk, install_attempted} | Revoked` (`H/transaction.rs:35-90`) dans `PeerSlot{generation:u64, state, resting_until}` (174-185).
Les phases de connexion (`handle_connection`) n'ont pas d'énumération : elles sont portées par le flot de contrôle (YAML `states`).

| Contrat §11.1 | Rust | Remarque (par lecture) |
| --- | --- | --- |
| `empty` (1544) | `Empty` | aussi l'état d'un pair jamais touché (`T-00`, 211-213) |
| `configured_static` (1545) | `ConfiguredStatic` | atteint seulement par commit `static_psk` (`H/protocol.rs:635`), voir D-20 |
| `committed` (1546) | `Committed(InstalledPsk)` | `installed_at` posé au commit (`H/protocol.rs:640`), voir D-14 |
| `preparing` (1547) | `Preparing{...}` + `Transaction` dans `active` + `peers` | entre dès la **réservation** (319), avant la pose ; `install_attempted` distingue réservé / pose commencée ; pas de champ « délai » ni « événement différé » (D-16, D-19) |
| `revoked` (1548) | `Revoked` | entré paresseusement par `settle_admission` (D-17) |
| (absent du tableau) | `resting_until` | repos de 10 s après rollback ayant commencé la pose (`H/transaction.rs:184,198,585-587`) |

Transitions effectives (détail, gardes dans l'ordre du code et effets ordonnés : YAML `transitions`). `L` = verrou `transactions`.

| id | De → vers | Déclencheur | Fonction : lignes | Verrou |
| --- | --- | --- | --- | --- |
| T-00 | (aucun) → `Empty`, g=0 | premier accès au pair | `slot` 211-213 | appelant |
| T-01 | `Empty/ConfiguredStatic/Committed` → `Preparing{install_attempted:false}`, g→g+1 | `prepare` validé | `H/protocol.rs:187-327` | L (188-327, sans await entre 297 et 326) |
| T-02 | `Preparing{false}` → `Preparing{true}` | `install_candidate` | `H/transaction.rs:599-635` | L |
| T-03 | `Preparing` (pas de record) → `Preparing` (record dans `active`) | pose acquittée par le backend | `H/transaction.rs:640-649` | L, tenu pendant l'attente backend |
| T-04 | `Preparing` → `Committed` ou `ConfiguredStatic`, g→g+1 | `confirm` : preuves OK | `H/protocol.rs:602-646` | L (2e section) |
| T-05 | `Preparing` → état précédent, g→g+1, repos si pose commencée | rollback (garde, erreurs de `prepare`) | `abandon` 521-588 | L, tenu pendant la restauration backend |
| T-06 | autre propriétaire / autre état → idem | rollback périmé (retire le seul record) | `abandon` 553-556 | L |
| T-07 | `Preparing` → idem (fail-closed) | restauration refusée ou génération épuisée | `abandon` 558-576 | L |
| T-08 | `Committed(tx)` → `Empty`, g→g+1 | `release` signé nommant `tx` | `release_owned_slot` 674-700 | L, tenu pendant l'écriture backend |
| T-09 | `Committed` → `Empty`, g→g+1 | récupérateur (24 h, 100 Gio, handshake ≥ 300 s) | `clear_slot` 722-766 | L, idem |
| T-10 | tout non révoqué → `Revoked` (g+1 sauf débordement) | pair absent de `network.peers` | `settle_admission` 230-268 / 412-453 | L + `static_psks.write` |
| T-11 | `Revoked` → `Empty`, g→g+1 | pair réadmis | `settle_admission` 258-264 | L + `static_psks.write` |
| T-12 | `Committed` → `Committed` (baseline d'octets) | instantané du récupérateur | `charge_transfer` 148-164 | L |
| T-13 / T-14 | plancher f → max(f, mode), persisté / restauré si échec | `confirm` après preuve et 1er contrôle | `raise_security_floor` 878-904 | verrou `network` (pas L) |
| T-20…T-29 | phases de connexion : challenge émis, consommé, requête liée, garde armée, réponse écrite, confirmation lue, confirm, garde désarmée, commit écrit, fermeture | cf. YAML | `A/server.rs:399-617` | aucun (variables de la tâche) |
| T-30 | future `handle_connection` détruite | timeout 90 s, abort, arrêt du runtime | `A/server.rs:266-289` | aucun |
| T-31 | garde armée détruite → rollback détaché | `Drop` de la garde | `A/transaction.rs:103-123` | aucun (le rollback pris prend L) |

**Appel, acquittement, effet supposé** (toute opération backend, T-03/T-05/T-08/T-09). *Appel* : `install()` envoie un
`InstallPskRequest` sur `psk_tx` (`H/transaction.rs:461-470`). *Acquittement* : la réponse `oneshot` (471-474), émise par
`O/data_plane.rs:358` après le retour `Ok` de `wg.sync_peers` (345) ; l'orchestrateur met d'abord à jour `peer.preshared_key` en
mémoire (333-334) et le restaure si `sync_peers` échoue (360-371). *Effet supposé* : le noyau porte le PSK après
`W/kernel.rs:227` (`configure_peer`) ; la gateway ne le relit pas. Une requête déjà envoyée est exécutée même si le demandeur est
détruit (l'orchestrateur attend `install_peer_psk` en ligne, le résultat de `reply.send` est ignoré, `O/data_plane.rs:358`).

## 3. Points d'annulation entre réservation et commit/rollback

**Total : 69 points** dans le YAML `await_points` (sur 110 lignes `.await`/`select!` du code hors tests des fichiers lus ; 41 écartés,
voir §13). Par fenêtre : `reserving` 4 (verrous avant que le slot passe `Preparing`), **`reserved` 44** (slot `Preparing`, de
`H/protocol.rs:319` au commit 634 ou à la restauration `H/transaction.rs:580`), `post-rollback` 3, `post-commit` 3, `other-slot-writer` 15
(release, clear, balayage, récupérateur : sans `Preparing`). Totaux par fonction (fenêtres `reserving`+`reserved`) :

| Fonction | Nb | Lignes `.await` | État du slot / ce qui est posé |
| --- | --- | --- | --- |
| `H/protocol.rs` `prepare` | 11 | 188, 193, 271, 277 (avant réservation) ; 359, 369, 378, 398, 411, 440, 451 | `Preparing{false}` avant 440, rien sur le backend ; `before` en variable locale seulement |
| `H/protocol.rs` `confirm` | 7 | 490, 531, 555, 558, 585, 603, 606 | `Preparing{true}`, candidat posé ; plancher persisté dès le retour de 585 ; signature produite avant 603 |
| `H/protocol.rs` `rollback` | 1 | 666 | rollback en cours |
| `H/transaction.rs` `install_candidate` | 4 | 608, 609, 641, 645 | `Preparing{false→true}` ; 641 : requête peut être partie, état backend inconnu ; 645 : candidat acquitté, pas encore de record |
| `install` / `observe_handshake` | 2 / 2 | 469, 472 / 492, 495 | requête envoyée puis exécutée par l'orchestrateur quoi qu'il arrive au demandeur |
| `settle_admission` / `abandon` / `raise_security_floor` | 2 / 3 / 1 | 420, 432 / 522, 525, 568 / 883 | 568 : restauration envoyée, slot encore `Preparing` jusqu'au retour (577-587 après) |
| `A/server.rs` `handle_connection` | 13 | 518, 521, 537, 539, 552, 563, 580, 583 (`reserved`) ; 522, 527, 590 (`post-rollback`) ; 596, 615 (`post-commit`) | 552 : attente de 45 s, seul intervalle où rien ne se passe |
| `serve` / `drain_then_close` | 1 / 1 | 275 (timeout 90 s) / 628 | 275 détruit `handle_connection` à son await courant |
| `A/transaction.rs` `roll_back` / `Drop` | 1 / 1 | 93 / 121 (spawn) | 93 : garde encore armée |
| `A/framing.rs` `write_frame` / `read_frame` | 2 / 2 | 59, 62 / 86, 94 | écriture partielle possible |

**Mécanismes de rollback (par lecture).** (a) `RollbackGuard` est armée **avant** `prepare` (`A/server.rs:513-517`), donc couvre la
fenêtre de réservation ; sur destruction de la future, son `Drop` (`A/transaction.rs:103-123`) lance `handler.rollback` dans une
tâche détachée (121, `JoinHandle` non gardé) → `abandon` (`H/transaction.rs:521-588`), qui retrouve le propriétaire dans le **slot**
et non dans `active` (commentaire 60-65), donc fonctionne même sans record. (b) `roll_back` n'efface `armed` qu'**après** le retour
du rollback (87-95) : une destruction pendant le rollback relance le rollback (commentaire 76-86). (c) La garde est désarmée après
le `Ok` de `confirm` (`A/server.rs:594`), sans `await` entre les deux. (d) Si la restauration backend échoue, le slot reste
`Preparing` et le pair réservé (fail-closed, `H/transaction.rs:566-576`). **Réserves (par lecture)** : le `spawn` n'a lieu que si un
runtime courant existe (`A/transaction.rs:120`) ; le rollback détaché n'est lui-même gardé par rien ; le rollback restaure
`previous_psk` même si la pose n'a pas commencé (`H/transaction.rs:566-568`, D-19) ; aucun rollback n'est protégé contre un
rejeu d'un même `transaction_id` par une autre connexion (D-09). `timeout` de 45 s (`A/server.rs:548-552`) et de 90 s (271-276) :
ces échéances aboutissent à `roll_back` (563) ou à la destruction (T-30 → T-31).

## 4. Ordre au commit : code ↔ §11.2 (`§11.2:1584-1599`)

| # | Code (séquence réelle) | Ancre | Étape du contrat |
| --- | --- | --- | --- |
| 0a | lecture de l'observation de référence (avant la pose) | `H/protocol.rs:358-359` | 3 (référence, 1590-1592) |
| 0b | pose du candidat : appel puis acquittement | `H/transaction.rs:640-641` | étape 6 du nominal (§13:2286-2296) |
| 1 | contrôles QUIC : version, `transaction_id`, challenge égaux | `A/server.rs:554-558` | 2 (partiel) |
| 2 | `active[tx]` (aucune lecture du slot, aucune génération) | `H/protocol.rs:487-503` | 1 (1588) |
| 3 | challenge égal ; signature de la confirmation | `H/protocol.rs:504-514` | 2 (1589) |
| 4 | seconde observation `after` | `H/protocol.rs:531` | 3 (1590-1592) |
| 5 | comparaison `(before, after)` ; refus → rollback par l'appelant | `H/protocol.rs:532-546` | 3 |
| 6 | verrou 1 : `settle_admission`, génération + propriétaire `Preparing` | `H/protocol.rs:554-583` | 1 (génération) |
| 7 | plancher : élévation mémoire puis `save_redacted`/`save_for_development` (synchrone) | `H/protocol.rs:585`, `H/transaction.rs:878-904` | 4 (1593-1594) |
| 8 | signature du commit | `H/protocol.rs:586-591` | 5 (1595) |
| 9 | verrou 2 : `settle_admission`, `active`, génération (échec possible après la signature) | `H/protocol.rs:603-621` | hors liste (1614-1620) |
| 10 | destruction des données de restauration, slot `Committed`/`ConfiguredStatic`, **génération +1** | `H/protocol.rs:622-646` | 6 (1596-1597) |
| 11 | `Ok(commit)` puis désarmement | `H/protocol.rs:654`, `A/server.rs:594` | 5-6 |
| 12 | émission du commit (échec : journal, pas de rollback) | `A/server.rs:596-604` | 7 (1598) |
| 13 | `finish`, attente `stopped` (5 s), `close`, permis relâché | `A/server.rs:615-617,624-637` | 8 (1599) |

Écarts d'ordre : D-04 à D-07.

## 5. Chaîne d'observation du handshake (`ETAT-03`) et rapprochement avec la « séquence monotone » (Q-01, condition B01 B07)

Type exact : `Option<std::time::SystemTime>` (`H/transaction.rs:26,485` ; `W/lib.rs:161`). Chaîne, dans l'ordre :
1. **Référence** : `H/protocol.rs:358-359` → `observe_handshake` (`H/transaction.rs:482-498`) → `handshake_tx` (mpsc 8) →
   `O/mod.rs:290-293` → `observe_peer_handshake` (`O/observation.rs:52-65`) → `wg.peers()` (`W/lib.rs:190`) ; la valeur renvoyée est
   `peers.find(clé).and_then(|p| p.last_handshake)` ; pair absent → `Ok(None)` ; lecture impossible → `Err` (jamais `Ok(None)`).
2. **Origine de la valeur** : backend noyau `W/kernel.rs:234-254` : `read_interface_data()` de `defguard_wireguard_rs` (crate externe,
   non lue), `last_handshake: p.last_handshake.filter(|t| *t != UNIX_EPOCH)` (248). Quelle horloge ou quel compteur le noyau /
   WireGuard-NT fournit : **non visible dans les fichiers lus**. Simulation : `W/dryrun.rs:234-250` renvoie `None` sauf
   `simulate_handshakes` ; le constructeur de production du dry-run est `DryRunBackend::new()` (`O/data_plane.rs:12-14`), donc
   toujours `None` (`with_handshakes` n'est appelé que par des tests de l'orchestrateur, recherche par grep).
3. **Pose du candidat** : `H/transaction.rs:640` → `psk_tx` → `O/mod.rs:279-284` → `install_peer_psk` : `peer.preshared_key` mis à jour
   en mémoire (`O/data_plane.rs:333-334`), `wg_config` projette **tous** les pairs avec leur PSK (36-65), `wg.sync_peers` (345) →
   `W/kernel.rs:211-232` (`configure_peer` pour chaque pair voulu, 227) ; acquittement 358.
4. **Observation suivante** : `H/protocol.rs:531`. **Comparaison, verbatim** (`H/protocol.rs:532-536`) :
   `let handshake_proven = match (before, after) { (_, None) => false, (None, Some(_)) => true, (Some(before), Some(after)) => after > before, };`
5. **Rattachement** : l'observation est l'horodatage du dernier handshake du pair, indexé par clé publique. Ni la lecture, ni la valeur,
   ni la comparaison ne portent le PSK en vigueur, la génération ou la transaction. Le seul lien est temporel (`before` lu en 359,
   `after` en 531). Entre 359 et l'écriture backend (`O/data_plane.rs:345`) s'exécutent dérivation ML-KEM, signature (`H/protocol.rs:374-424`,
   synchrones) et des attentes (`H/transaction.rs:608,609,469`) : un handshake fait avec l'ancien PSK dans cet intervalle donne `after > before` (D-03).
   `(None, Some(_)) => true` : un pair sans handshake préalable est prouvé par toute valeur ultérieure. Égalité → faux.

**Rapprochement écrit.** Le §11.2 (1601-1607) décrit un contrôleur qui mémorise la valeur brute et un *watcher* qui attribue une
séquence monotone à chaque nouvelle valeur non nulle ; le commit exige une séquence strictement supérieure, et une correction
d'horloge ne peut donner qu'un faux négatif. Le Rust (a) compare **deux valeurs d'horloge** lues à la demande, sans historique ni
numéro ; (b) n'a aucun composant attribuant une séquence : `PeerStatus` (`W/lib.rs:155-166`) n'a pas de champ de séquence, et
aucun *watcher* n'a été trouvé dans les fichiers lus (le sondeur `O/observation.rs:171-215`, lu, n'en attribue pas) ; (c) accepte
`None → Some` ; (d) refuse l'égalité et le recul comme le ferait une séquence qui n'a pas progressé. Que la comparaison
`SystemTime` soit une réalisation correcte de la séquence sous Linux et WireGuard-NT n'est pas déterminable par lecture :
elle exige la lecture de `defguard_wireguard_rs` et une exécution (Q-01 reste ouverte). Voir D-01, D-02, D-03, D-21.

## 6. `consume_challenge` par rapport à la validation et à `prepare` (Q-05)

Ordre réel : (1) le challenge vit dans un `Option` local de la tâche (`A/server.rs:384`) ; (2) à la réception de `Request`,
`consume_challenge` (650-668) fait `issued.take()` (655) puis refuse `Rejected` si absent, expiré (échéance fixée à 45 s, 386) ou
différent ; (3) seulement ensuite : `request.validate()` (474), comparaison de clé avec le pair mTLS (490), puis dans `prepare` :
`validate`, `assert_addressed_to`, plancher, certificat PQ, signature (`H/protocol.rs:56-182`), puis le verrou et la réservation (188-326).
La consommation n'est donc ni sous le sérialiseur du pair ni liée à la décision d'acceptation ; elle précède tous les refus
d'heliosd. Le contrat (§13:2255 point 3 « présent, non expiré, non consommé » ; 2265 point 12 « consommation atomique ... sous le même
sérialiseur que la décision » ; C-06.1-12, C-06.1-13) place la consommation en dernier. Aucun point de trace `ChallengeConsumed` /
`RequestAccepted` n'est émis dans les fichiers lus (journaux `warn` seulement, `A/server.rs:656,660,664`). Un refus de `consume_challenge`
écrit l'erreur puis `return Ok(())` (454-455) sans `drain_then_close` (D-10, D-11).

## 7. Lectures de confiance par instant AUD-07 (Q-07)

Ce que le code lit de l'état de confiance/admission (détail et ancres : YAML `trust_reads`) :
- **Registre de certificats** (`registry`, lu avec `now = unix_time_now()`) : résolution empreinte → pair (`H/protocol.rs:87`, `798-816`, via
  `H/transaction.rs:341-354`), émetteurs (`H/protocol.rs:169`), empreintes PQ du `release` (722). **`network.peers`** (épingles, plancher, VIP) :
  `H/protocol.rs:89-145,162,277-292`, `settle_admission` (`H/transaction.rs:417-423`). Ancres TLS : fixées au démarrage (`H/server.rs:72-89`).
- P01, P04-P07, P09, P12, P14, P17, P18, P20-P22, P24 : lectures trouvées (voir YAML) ; P02 : configuration statique (`A/endpoint.rs:321-322`) ; **P08, P13 : aucune lecture trouvée** ; **P15 : aucune lecture du registre ni des épingles** (la confirmation est
  vérifiée contre la clé PQ mémorisée au `prepare`, `H/protocol.rs:487-514`) ; P03, P10, P16, P19, P23 : côté client, hors gateway.
- À la confirmation et au commit, seules l'appartenance à `network.peers` et la génération sont relues (`H/protocol.rs:555-583,603-613`) ;
  le registre n'est pas relu entre `verify_against` (171-182) et la pose (`H/transaction.rs:640`), ni jusqu'au commit (D-12).

## 8. Persistance du plancher et redémarrage (Q-08)

`confirm` élève le plancher en mémoire puis appelle `save_redacted` ou, en dry-run, `save_for_development` (`H/transaction.rs:888-892`),
appel synchrone sous le verrou d'écriture de `network` ; un échec restaure le plancher mémoire et renvoie `Internal` (893-901). Une fois
persisté, aucun échec ultérieur ne le redescend (cohérent avec §11.2:1622-1632). Que ces fonctions synchronisent le disque n'est pas visible
dans les fichiers lus (D-07). Slots, générations, transactions, cache anti-rejeu et `installed_at` ne sont qu'en mémoire
(`TransactionState::default()`, `H/server.rs:139` ; `Instant`) ; le cache `static_psks` est reconstruit depuis `network` au démarrage
(`H/server.rs:42-50`). `elevate_security_floor` (`H/transaction.rs:305-326`) ne sait qu'élever. Aucun code des fichiers lus ne détecte la restauration
d'un ancien instantané de `network.toml` ni n'abaisse le plancher ; l'adoption au rechargement à chaud (`adopt_runtime_secrets_from`, §11.1:1574-1576)
n'est pas dans les fichiers lus : non trouvé.

## 9. Écarts code ↔ contrat (constats de lecture, 2026-11-28, révision `fced071d`)

Nature : `écart` (le code fait autre chose que le texte), `absence` (exigé, non trouvé dans les fichiers lus), `surplus`, `ambigu`.
Aucun n'est présenté comme une vulnérabilité ni accompagné d'un correctif.

- **D-01 écart** · §11.2:1601-1607, §13:2325-2332 · `H/protocol.rs:532-536` : le Rust compare deux `Option<SystemTime>` lues du backend ; le contrat décrit une séquence monotone attribuée par un *watcher*. Confirmer : lire `defguard_wireguard_rs`, exécuter sur backend noyau et WireGuard-NT (Q-01, EXP-01..04).
- **D-02 absence** · §11.2:1601-1604 (le contrat annonce aussi le changement dans `helios-wireguard`, `NEGOCIATION-DE-CLE-V5.md:3135`) · `W/lib.rs:155-166` : aucun champ ni composant de séquence trouvé. Confirmer : lire le reste de `helios-wireguard` et de l'orchestrateur.
- **D-03 écart** · §11.2:1590-1592 « immédiatement avant la pose », 1608-1612 · `H/protocol.rs:358-359` vs `H/transaction.rs:640` : la référence est lue avant dérivation, signature et attentes de verrou ; un handshake avec l'ancien PSK dans l'intervalle suffit à `after > before`. Confirmer : exécution avec un plan de données qui handshake entre lecture et pose.
- **D-04 écart** · §11.2:1588 · `H/protocol.rs:487-503` vs `554-583` : l'étape 1 (retrouver la transaction, vérifier la génération) ne lit que `active` ; génération et propriétaire du slot ne sont comparés qu'après vérification de signature et observation.
- **D-05 écart** · §11.2:1596-1597 « sans changer la génération » · `H/protocol.rs:614-644` : génération +1 au commit (le test `undelivered_commit_restores_the_previous_slot`, `H/tests/transaction.rs:36`, affirme génération 2).
- **D-06 écart** · §11.2:1614-1620 · `H/protocol.rs:586-621` et `A/server.rs:580-593` : un échec du second verrou (`settle_admission`, `active`, génération, 606-621) survient après la signature (586) et mène à `guard.roll_back()`, donc à la restauration du slot ; le commit signé n'est pas émis.
- **D-07 absence** · §11.2:1593-1594 « attendre la synchronisation disque » · `H/transaction.rs:888-892` : appel de `save_redacted`/`save_for_development`, aucune synchronisation visible. Confirmer : lire ces fonctions dans `crates/aether`.
- **D-08 écart** · §11.1:1577-1578 « même génération et même transaction » · `H/transaction.rs:534-557`, `A/server.rs:191` : `rollback(tx, clé)` ne porte pas de génération ; `abandon` compare l'identifiant seul.
- **D-09 ambigu** · §6.2 (C-06.2-01), §11.1:1577 · `H/protocol.rs:202-209`, `A/server.rs:521` : une seconde connexion authentifiée rejouant le `transaction_id` d'un candidat en vol est refusée par `replay_set`, puis sa garde appelle `rollback(tx)` qui, par lecture, retrouve le slot `Preparing{tx}` de la première connexion (T-05). Le contrat ne dit pas l'effet d'un refus sur une transaction en vol de même identifiant. Confirmer : exécution à deux connexions.
- **D-10 écart** · §13:2255,2265, C-06.1-12, C-06.1-13 · `A/server.rs:449-457,650-668` : consommation par `Option::take` avant validation et avant le sérialiseur du pair (Q-05, §6).
- **D-11 ambigu** · C-05.3-12 (« ferme la connexion après tout `rejected` ») · `A/server.rs:454-455` : après l'erreur de challenge, `return Ok(())` sans `drain_then_close` ni `close` (les autres refus appellent `drain_then_close`, 486, 503, 527). Confirmer : comportement de quinn à la perte du dernier handle.
- **D-12 ambigu** (texte muet : AUD-07 P13, P15, P18) · `H/protocol.rs:171-182`→`H/transaction.rs:640`, `H/protocol.rs:487-514,555-583` : aucune relecture du registre ni des épingles de certificat après `verify_against` ; seules l'appartenance à `network.peers` et la génération sont relues. Voir aussi (P01, P24) `H/server.rs:72-89` : ancres TLS figées au démarrage, identités relues à chaque requête (D-13 fusionné ici).
- **D-14 écart / ambigu** · §12.3:1901-1904 « depuis la pose du candidat », monotone avec suspension · `H/protocol.rs:640` : `installed_at = Instant::now()` au commit ; la sémantique de suspension de `std::time::Instant` n'est pas déterminable ici.
- **D-15 écart** · §12.3:1893 « enregistre au commit » · `H/protocol.rs:641` (`bytes_baseline: None`), `H/transaction.rs:148-155,846-850` : posé au premier instantané du récupérateur.
- **D-16 absence** · §11.1:1547,1571-1575 · `H/transaction.rs:66-81,750,825` : pas de champ « événement différé » ; `clear_slot` et `reclaimable` ignorent `Preparing`, la ré-évaluation se fait au sondage suivant (10 s).
- **D-17 ambigu** · §11.1:1563-1565 · `H/transaction.rs:225-229,230-268,774-802` : `peer remove` est appris paresseusement (section suivante ou balayage ≤ 10 s) ; l'ordre « incrémente, `revoked`, puis retire le pair » est inversé par lecture, le retrait du plan de données est dans un chemin non lu.
- **D-18 ambigu** · §11.1:1554-1559, §13:2268 · `H/transaction.rs:302` : un verrou global pour tous les pairs, tenu pendant les écritures backend ; le contrat demande un sérialiseur par clé.
- **D-19 surplus** · §11.1:1544-1552 · `H/transaction.rs:66-81,635,566-568` : `Preparing` dès la réservation avec sous-état `install_attempted` ; restauration backend écrite même si la pose n'a pas commencé.
- **D-20 ambigu** · §11.1:1545 · `H/transaction.rs:188-194`, `H/server.rs:42-50` : un pair à PSK statique configuré est `Empty` dans la table jusqu'au premier commit statique.
- **D-21 ambigu** · §13:2328-2332 « dans le même délai » · `H/protocol.rs:531` : une seule lecture après la confirmation, ni attente ni nouvelle tentative.
- **D-22 ambigu** (contrat muet sur le dry-run) · `O/data_plane.rs:12-14`, `W/dryrun.rs:236` : le backend de simulation de production ne rapporte jamais de handshake, donc tout `confirm` y est refusé (`(_, None) => false`).

## 10. Invariants de `AGENTS.md` (« Key negotiation ») : où le code les porte

| Invariant | Ancres (par lecture) |
| --- | --- |
| v5 servi ; `classic` non négociable | ALPN `A/lib.rs:33`, version `A/server.rs:419-430` ; deux modes seulement `A/server.rs:83-124`, plancher `H/protocol.rs:148-160` |
| Un QUIC = une transaction, fermé après commit | un challenge `A/server.rs:406-417` ; un flux `A/endpoint.rs:328` ; fermeture 615 |
| Vivacité = handshake WireGuard | `H/server.rs:190-217`, `H/transaction.rs:856-860` ; timeout QUIC de 50 s limité à la transaction (`A/endpoint.rs:109`) |
| Commit exige un handshake après la pose | `H/protocol.rs:531-546` (réserves D-01, D-03, D-21) |
| Générations = jetons de propriété | `H/transaction.rs:611-618,730-738`, `H/protocol.rs:560-564` ; rollback par identifiant seul (D-08) |
| Réserver génération + `preparing` avant la pose | `H/protocol.rs:297-326` (aucun `await`) ; pose 599-650 |
| Rollback survit à l'annulation | `A/server.rs:513-517,594`, `A/transaction.rs:87-123` |
| `release` dans le tunnel | `H/protocol.rs:684-785` ; aucun message `release` dans `ClientMessage` (`A/framing.rs:19-31`) |
| Erreurs publiques sans état d'admission | `A/error.rs:19-34` ; refus `Rejected` uniformes `H/protocol.rs:70-182` ; motifs en journal seulement |

## 11. Couverture de tests par transition

143 tests nommés dans le YAML `tests` (nom, ligne, assertion, exercé) ; **aucun n'a été exécuté**, assertions relevées par nom et assertions
principales (« d'après le nom » si le corps n'a pas été lu). Un nom peut contredire l'assertion (`undelivered_commit_restores_the_previous_slot`, `H/tests/transaction.rs:36`). **Transitions sans test cité** : T-00 (création implicite),
T-14 (restauration du plancher après échec de persistance), T-20 (émission du challenge), T-22, T-23, T-24 (validation de requête,
armement de la garde, écriture de la réponse). Un seul test pour T-13, T-21, T-25, T-26, T-29. Fonctions sans test cité : 60 sur 125 (liste : YAML `functions[].tests`), dont, au centre du flux : `announced_identity`, `certificate_peer`,
`random_nonce`, `random_challenge`, `registered_pq_fingerprints`, `client_leaf_issuers`, `install`, `RollbackGuard::arm` (exercées seulement indirectement).

## 12. Ce qui n'a pas été lu, limites

Lecture intégrale des 16 fichiers de production des deux dossiers ; tests lus par noms et assertions principales (18 fichiers, 143 tests) ; contrat
§11-§14 (lignes 1509-2385) et lignes 2177-2338 relues ; §1-§10 via l'index revu, avec ses réserves (`clauses-01-10.yaml`). Non lus : `crates/aether`
(`key_negotiation`, `NetworkConfig::save_*`, `random`, `net`), `defguard_wireguard_rs`, reste de `helios-wireguard`, reste de l'orchestrateur
(`reload`, `commands`), `helios_api::require_peer`, `ACCEPTANCE-CRITERIA.md` (critères de revue), noyau et WireGuard-NT. Aucun comportement d'exécution n'est
affirmé ; le script contrôle les ancres, pas les résumés.

## 13. Sortie du script (`python3 formal/specification/audit/aud-08/check_code_map.py`, depuis la racine)

```text
file read                                                                await lines referenced discarded
aether-key-negotiation/src/client.rs                                               9          0         9
aether-key-negotiation/src/framing.rs                                              4          4         0
aether-key-negotiation/src/server.rs                                              29         15        14
aether-key-negotiation/src/transaction.rs                                          2          2         0
heliosd/src/key_negotiation/protocol.rs                                           31         19        12
heliosd/src/key_negotiation/server.rs                                              8          5         3
heliosd/src/key_negotiation/transaction.rs                                        27         24         3
(files read with no await line in non-test code: 9)
TOTAL                                                                            110         69        41
await points by function/window: {('F-af-read_frame', 'reserved'): 2, ('F-af-write_frame', 'reserved'): 2, ('F-as-drain_then_close', 'post-commit'): 1, ('F-as-handle_connection', 'post-commit'): 2, ('F-as-handle_connection', 'post-rollback'): 3, ('F-as-handle_connection', 'reserved'): 8, ('F-as-serve', 'reserved'): 1, ('F-at-drop', 'reserved'): 1, ('F-at-roll_back', 'reserved'): 1, ('F-hp-confirm', 'reserved'): 7, ('F-hp-prepare', 'reserved'): 7, ('F-hp-prepare', 'reserving'): 4, ('F-hp-rollback', 'reserved'): 1, ('F-hs-spawn_psk_reclaimer', 'other-slot-writer'): 5, ('F-ht-abandon', 'reserved'): 3, ('F-ht-clear_slot', 'other-slot-writer'): 3, ('F-ht-install', 'reserved'): 2, ('F-ht-install_candidate', 'reserved'): 4, ('F-ht-observe_handshake', 'reserved'): 2, ('F-ht-raise_security_floor', 'reserved'): 1, ('F-ht-reclaimable', 'other-slot-writer'): 1, ('F-ht-release_owned_slot', 'other-slot-writer'): 3, ('F-ht-revoke_unadmitted', 'other-slot-writer'): 3, ('F-ht-settle_admission', 'reserved'): 2}
functions=125 states=5 transitions=27 await_points=69 tests=143 anchors_checked=424
ERRORS: 0
```
