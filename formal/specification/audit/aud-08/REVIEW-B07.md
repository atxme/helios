---
task: AUD-08
batch: B07   # partie gateway, relecture indépendante
reviewed_commit: 9bf0b1d2   # tête de la branche formal-v5/aud-08-b07-review ; code identique à la baseline fced071d
artifact: formal/specification/audit/aud-08/{code-map-gateway.yaml, AUD-08-gateway.md, check_code_map.py}
method: lecture seule (aucun cargo, build, test, outil de preuve ; aucun comportement d'exécution affirmé)
verdict: accepté sous corrections listées   # 4 corrections bloquantes (B-1 à B-4) conditionnent l'usage de la carte pour §11.2/§11.3
---

# REVIEW-B07 : relecture de la carte du code gateway et de ses écarts (AUD-08)

Préfixes : `H/` = `crates/heliosd/src/key_negotiation/`, `A/` = `crates/aether-key-negotiation/src/`, `O/` = `crates/heliosd/src/orchestrator/`,
`W/` = `crates/helios-wireguard/src/`, `C/` = `crates/aether/src/`. `§x:n-m` = `docs/specification/NEGOCIATION-DE-CLE-V5.md`, lignes `n-m`.
Tout est constat de lecture ; une correspondance de trace n'établit pas la conformité du Rust.

## 1. Méthode et graines

- Code relu : `H/protocol.rs` (prepare 43-465, confirm 482-655, rollback 657-667), `H/transaction.rs` (1-905), `A/server.rs` (149-676), `A/transaction.rs` (1-124),
  `A/framing.rs` (40-102), `O/data_plane.rs:270-381`, `O/observation.rs:40-70`, `O/mod.rs:270-300`, `daemon.rs:244-252`, `W/kernel.rs:200-260`,
  `W/dryrun.rs:225-255`, `W/lib.rs:150-170`, `C/config.rs:840-885`, `C/private_file.rs:66-195`. Contrat : §6.1, §11 en entier, §12.2, §12.4, §12.5, §13:2250-2335.
- Échantillons : Python `random.seed(20261201)` avant chaque tirage, `random.sample` sur `tests` (20) puis sur `functions` (30).
- Recomptage des `.await` par `grep -nE '\.await|select!'` sur les fichiers de production, comparé aux 69 `await_points`. Les 41 écartés ne sont ni listés ni justifiés dans la carte (le script n'imprime que des comptes) : je les ai identifiés un par un (section 5).
- Altérations du script sur copie (script copié avec `D` redirigé vers le répertoire jetable) : 3 essais (section 2).

## 2. Script `check_code_map.py`

Sortie reproduite à l'identique : `functions=125 states=5 transitions=27 await_points=69 tests=143 anchors_checked=424`, `ERRORS: 0`, TOTAL 110 `await` / 69 référencés / 41 écartés.

**Prouve (par lecture du script)** : lignes des fonctions, transitions et ancres `crates/...:n-m` dans les bornes du fichier à la baseline (`git show`) ; `signature` présente (espaces normalisés) dans les lignes de la fonction ;
chaque `await_points.line` contient `.await`, `select!` ou `timeout(` ; ids uniques, `calls` en `F-…` et `exercises` existants ; chaque test est à `fn <nom>` à la ligne citée ; ancres du md préfixées `H/ A/ W/ O/` dans les bornes.

**Ne prouve pas** : (a) aucun contenu : `role`, `locks`, `state_read/written`, effets, gardes et leur ordre, fenêtre (`reserved/reserving`), `if_future_dropped_here`, `asserts` ne sont pas contrôlés ; (b) les ancres du contrat (`§11.2:1584-1599`, etc.) ne sont jamais vérifiées ;
(c) l'exhaustivité des `await` n'est qu'un compte imprimé, jamais une erreur, limité à `.await|select!` des fichiers de `meta.files_read` (hors `O/`, `W/`, hors `spawn`, `?`, `return`) ; (d) l'exhaustivité des transitions et des tests ; (e) les ancres abrégées `ht:566-576`, `hp L277` ne sont pas résolues ; (f) l'exactitude de la fenêtre d'un `await` valide.

**Altérations** : (1) effet de T-06 réécrit en « NOTHING is removed » : `ERRORS: 0` ; (2) AP-31 déplacé de la ligne 603 à 606 (autre `.await` valide) : `ERRORS: 0` ; (3) signature de `abandon` falsifiée : `ERRORS: 1` (`signature not in lines 521-588`).
Jugement : contrôle d'ancrage correct, qui n'atteste aucune affirmation sémantique ; `ERRORS: 0` ne vaut pas revue.

## 3. Écarts D-01 à D-22

Légende : C = confirmé par lecture ; E = exagéré ; M-code = mal lu côté code ; NV = non vérifiable par lecture seule.

| Écart | Verdict | Lu (code ; contrat) | Citation courte | Correction attendue du texte |
| --- | --- | --- | --- | --- |
| D-01 | C | `H/protocol.rs:520-536` ; §11.2:1601-1606, §13:2325-2332 | `(Some(before), Some(after)) => after > before` ; « lui attribue une séquence monotone » | Préciser que la valeur brute est bien mémorisée (conforme à 1602) ; seule l'attribution de séquence manque. Fusionner avec D-02 (même fait). |
| D-02 | C | `W/lib.rs:155-166`, `W/kernel.rs:234-254`, `O/observation.rs:52-65` ; §3135 | `PeerStatus` sans champ de séquence | Nature `absence` correcte pour les fichiers lus (grep `monoton\|sequence\|watcher` : aucune occurrence liée au handshake dans `W/`, `O/observation.rs`, `O/data_plane.rs`). Fusion avec D-01. |
| D-03 | C | `H/protocol.rs:358-359` puis `374-424`, `H/transaction.rs:608-609,640-641` ; §11.2:1590-1592, 1608-1612 | « mémorisée immédiatement avant la pose » | Voir 3.1 : aucun mécanisme n'exclut le cas ; remplacer la phrase par la chaîne de lignes. |
| D-04 | E | `H/protocol.rs:487-503` vs `555-583` ; §11.2:1588 | « retrouver la transaction `preparing` et vérifier sa génération » | Dire que la présence dans `active` est déjà un proxy de propriété (retraits : `abandon` 577, `settle_admission` 245-246, commit 623) ; seule la comparaison de génération (560) est tardive ; la lecture 531 n'écrit rien. |
| D-05 | C | `H/protocol.rs:612-644` (`next_generation`, 644) ; §11.2:1596-1597 ; test `H/tests/transaction.rs:34-80` (génération 2) | « sans changer la génération » | Ajouter la tension interne du contrat : §11.1:1521 « incrémentée avant toute mutation logique de son slot ». Nature : écart de texte §11.2 + ambigu §11.1. |
| D-06 | E (effet faux) | `H/protocol.rs:586-621`, `A/server.rs:580-593`, `H/transaction.rs:553-556` ; §11.2:1614-1620 | « ne retombe jamais sur le slot » | Voir 3.2 : l'appel `guard.roll_back()` existe mais ne restaure pas le slot dans les cas d'échec du 2e verrou ; supprimer « donc à la restauration du slot » (aussi `order_at_commit` n=10, note de AP-31, T-26). |
| D-07 | M-code | `H/transaction.rs:888-892` puis `C/config.rs:844-846,868-885` puis `C/private_file.rs:72-115,176-186` ; §11.2:1593-1594 | `file.sync_all()` (99-100) ; `fs::File::open(parent)?.sync_all()` (185) | Retirer l'écart ou le requalifier « conforme par lecture » : écriture 0600 atomique, `sync_all` du fichier avant `rename`, `sync_parent` après (Unix), `MOVEFILE_WRITE_THROUGH` sous Windows (124-141). Réserve : `sync_parent` est un no-op hors Unix (190-193). |
| D-08 | E | `H/transaction.rs:521-557`, `A/server.rs:191` ; §11.1:1577-1578 | « même génération et la même transaction » | Littéral confirmé (aucune génération comparée). Ajouter que l'id est lié à une seule réservation par `replay_set` (`H/protocol.rs:202-209`, 4096 entrées, `H/mod.rs:83`) ; fissures : D-09 et éviction FIFO au-delà de 4096. |
| D-09 | C | `H/protocol.rs:202-217`, `A/server.rs:490,513-527`, `H/transaction.rs:534-557` ; §6.2 (C-06.2-01), §11.1:1577 | `Rejected` puis `guard.roll_back()` | Le registre (`replay_set` 202, `peers` 209) empêche la seconde réservation, pas l'appel `rollback(tx, clé)` du refus. Prérequis : une requête entièrement authentifiée pour le même pair (clé = `admitted_peer`, 490 ; `verify_against` 169-182, signature liée au challenge de sa connexion). Un refus avec un id neuf est sans effet (branche `_`). C-06.2-01 est une définition, pas une exigence. |
| D-10 | E | `A/server.rs:449-457,474,650-668` ; §6.1:917-921 (règles 5 et 7), §13:2255, 2265 | `issued.take()` ; « consommation et décision d'acceptation sont la même opération » | Ordre confirmé au regard de §13 (étape 12 en dernier). Atomicité : l'`Option` est locale à la tâche, aucun second consommateur possible ; règle 7 (« un refus ferme la connexion et détruit le challenge ») tenue dans l'effet (toute sortie de boucle termine la connexion). Retirer « hors verrou par pair » comme manque. |
| D-11 | C (effet NV) | `A/server.rs:450-455` ; §5.3:874-875 (C-05.3-12) | « ferme la connexion après tout `rejected` » | Correct. Préciser que la fermeture implicite par abandon du dernier handle `quinn` n'est pas lisible dans le dépôt. |
| D-12 | C | `H/protocol.rs:169-182,487-514,555-583`, `H/server.rs:72-89` ; `AUD-07.md:136,138,141` | contrat muet | Correct ; l'id D-13 est absent (« fusionné ») : le dire en tête ou renuméroter. |
| D-14 | C | `H/protocol.rs:634-641` ; §12.3:1901-1904 | « depuis la pose du candidat » | Correct (commit au lieu de pose). Sémantique de `Instant` face à la suspension : NV (std, plateforme). |
| D-15 | C | `H/protocol.rs:641` (`bytes_baseline: None`), `H/transaction.rs:148-164` ; §12.3:1893 | « enregistre au commit » | Correct (baseline posée au premier instantané, cadence 10 s). |
| D-16 | C | `H/transaction.rs:66-81,750,825` ; §11.1:1547, 1571-1575 | « sont mémorisées » | Correct ; cadence `H/server.rs:166,195-198`. |
| D-17 | C (inversion NV) | `H/transaction.rs:225-268,774-802`, `O/commands.rs:281-288` ; §11.1:1563-1565 | « puis retire le pair » | Apprentissage paresseux lu (section suivante ou balayage ≤ 10 s) ; aucun `revoke` ni `settle` dans `O/reload.rs`, `commands.rs`, `mod.rs` (grep). L'ordre exact « incrémente, revoked, retire » n'est pas démontrable (retrait par `sync_peers`, chemin partiellement lu). |
| D-18 | E | `H/transaction.rs:302` ; §11.1:1554-1559, §13:2268-2269 | « le même sérialiseur par clé » | Un verrou global est un sérialiseur plus grossier (le contrat admet « un acteur ou un verrou », 1556) ; §13:2269 vise l'origine de la clé, non la granularité. Requalifier en surplus de sérialisation (blocage inter-pairs pendant l'écriture backend), pas en écart d'ordre. |
| D-19 | C | `H/protocol.rs:297-326`, `H/transaction.rs:566-568,635` ; §11.1:1550 | « Dès l'installation » | Correct (surplus). |
| D-20 | C | `H/transaction.rs:188-194`, `H/server.rs:42-50` ; §11.1:1545 | `configured_static` | Correct (ambigu). |
| D-21 | C | `H/protocol.rs:531` ; §13:2328-2332, §11.3:1644 | « dans le même délai » | Correct ; ajouter §11.3:1644 (« dans le délai »). |
| D-22 | C | `O/data_plane.rs:12-14`, `W/dryrun.rs:235-243`, `O/tests.rs:597` | `DryRunBackend::new()` | Correct ; seul appelant de `with_handshakes` hors `W/dryrun.rs` : `O/tests.rs:597` (grep `crates`). |

### 3.1 D-03 : ordre reconstitué (par lecture)

1. Réservation sous verrou : `H/protocol.rs:188-326` (slot `Preparing{install_attempted:false}`, `previous_psk` copié depuis `network.peers[]`, 277-292).
2. Référence : `H/protocol.rs:358-359`, `H/transaction.rs:482-498`, `O/mod.rs:290-293`, `O/observation.rs:52-65`, `W/kernel.rs:234-254`. Le backend porte alors **l'ancien PSK** (celui de `previous_psk` : `ml_kem` précédent, statique, ou aucun).
3. Intervalle : `random_nonce` (375), `prepare_key_material` (382), `authenticate_response` (403), construction de `Transaction` (417-424), synchrones ; puis `install_candidate` : `transactions.lock()` (`H/transaction.rs:608`, mutex global, peut attendre l'écriture backend d'un autre pair), `settle_admission` (609 ; verrous 420, 432), envoi sur `psk_tx` (469, file de 8), attente de la réponse (472).
4. Pose : `O/data_plane.rs:333-334` (config en mémoire) puis `wg.sync_peers` (345), `W/kernel.rs:211-232` (`configure_peer`) ; acquittement 358. Lecture de handshake et pose partagent le `select!` de `O/mod.rs:279-294` (sérialisées entre elles), mais rien ne relie 359 à 345.
5. Lecture suivante : `H/protocol.rs:531` ; comparaison 532-536.

Mécanisme excluant le cas : aucun trouvé. Pas de retrait préalable de l'ancien PSK (il reste jusqu'à 345), pas de remise à zéro (`configure_peer` conserve le pair ; `remove_revoked_peers`, `W/kernel.rs:31-45`, ne retire que les pairs non voulus), la valeur ne porte ni PSK, ni génération, ni transaction (`W/lib.rs:155-166`), et `Transaction.generation` n'entre pas dans la comparaison. L'écart est exact par lecture ; l'occurrence réelle d'un handshake dans l'intervalle n'est pas démontrable sans exécution.

### 3.2 D-06 : conditions d'atteinte par lecture

Fenêtre : entre la libération du verrou 1 (`H/protocol.rs:583`) et la prise du verrou 2 (603) s'exécutent `raise_security_floor` (585 : attente du verrou `network` en écriture, écriture synchrone) et `authenticate_commit` (586). Un échec du second bloc (`settle_admission?` 606, `!active.contains_key` 607, `generation != generation` 611, `checked_add` 614) exige que le slot ait bougé dans cette fenêtre : retrait du pair (`settle_admission` donne `Revoked` et `active.retain`, `H/transaction.rs:245-246`, ou balayage `revoke_unadmitted`), `abandon` d'une autre connexion portant le même id (D-09), ou épuisement de génération. Dans tous ces cas la propriété est déjà perdue : `A/server.rs:583` appelle `guard.roll_back()`, mais `abandon` tombe en branche `_` (`H/transaction.rs:553-556`) et ne retire que l'enregistrement `active` ; aucune restauration du slot n'est lisible. Le seul chemin où une signature produite précède une vraie restauration est l'annulation de la future (R-02). Le plancher reste élevé (585 est déjà revenu).

## 4. Écarts manqués (contrat d'abord)

| Id | Nature | Code (lu) | Contrat (lu) | Exigence sans porteur ou comportement sans clause |
| --- | --- | --- | --- | --- |
| R-01 | ambigu (liste fermée) | `H/protocol.rs:359-372` (lecture de référence en échec), `374-452` (RNG, matériau, signature de réponse, pose), `531` (lecture `after` en échec), `558` (slot déplacé) ; `A/server.rs:266-289`, `A/transaction.rs:103-123` | §11.3:1636-1646 « si, et seulement si » | Le code déclenche le rollback pour des causes absentes de la liste fermée : échec de lecture du plan de données (avant ou après), échec RNG, ML-KEM ou signature de réponse, échec de pose, slot déplacé, annulation de future (90 s, abort). Toutes précèdent la signature, donc compatibles avec « avant », mais la carte n'a pas de table cause à cause §11.3 et code. À ajouter. |
| R-02 | écart (annulation) | `H/protocol.rs:585-604`, `A/transaction.rs:103-123` ; carte AP-31 et AP-32 (note `code-map-gateway.yaml:3610`) | §11.2:1617 | Annulation de la future entre la signature (586) et la fin du bloc 603-646 : le `Drop` lance `rollback`, le slot précédent est restauré (slot encore possédé) alors qu'une signature valide a été produite (non émise). La carte le décrit (AP-31, AP-32) sans le rattacher au contrat ni en faire un écart ; la note de AP-31 écrit « A drop or failure … restores the previous slot », faux pour la défaillance (3.2). |
| R-03 | surplus / ambigu | `H/transaction.rs:566-576`, `A/transaction.rs:87-95`, `H/server.rs:195-212`, `H/transaction.rs:750`, `H/protocol.rs:209` | §11.3:1648-1649 (silence sur l'échec de restauration backend) | Échec de `install` de restauration : slot `Preparing` et pair réservé sans chemin de sortie : `roll_back` désarme la garde après le retour de `rollback` même quand `abandon` n'a rien fait (94), le récupérateur ignore `Preparing`, `prepare` refuse en 209. Seuls retrait du pair ou redémarrage libèrent. La carte écrit « fail-closed » (T-07, md §3 d) sans signaler l'absence de reprise ni de clause. |
| R-04 | ambigu | `H/transaction.rs:567-581` (abandon), `695-698` (release), `761-764` (clear) | §11.1:1521-1522 « incrémentée avant toute mutation logique » ; 1558-1559 « compare-and-swap sur la génération réservée » | Dans abandon, release et clear la génération est incrémentée après l'écriture backend (seul `checked_add` est précalculé). Sous verrou, sans écart observable ; en cas d'annulation pendant l'`await`, la table reste à l'ancien état alors que la requête envoyée est exécutée (caveat de AP-55 à AP-60, déjà noté). À consigner comme écart de lecture §11.1:1521. |
| R-05 | exigence sans porteur dans la carte | `O/data_plane.rs:296-307` (`peer unknown to the configuration` donne `Err`), `wg_config` (36-65) | §11.1:1563-1565 « Aucun rollback antérieur ne peut le recréer » | Le porteur de « pas de recréation du pair par une écriture backend tardive » est l'orchestrateur (refus d'écrire un PSK pour un pair absent de la configuration) ; il n'est ni dans `functions` ni dans `transitions` (T-10 : « NO backend call »). |
| R-06 | comportement sans clause | `A/server.rs:563-564` | §11.3:1640-1642 | Confirmation absente, expirée ou non concordante : `roll_back` puis `return Ok(())` sans trame d'erreur ni fermeture explicite (même famille que D-11, sans `rejected`). |
| R-07 | comportement sans clause | `H/transaction.rs:585-587`, `635` | §11.3:1649-1651 « survenu après installation du candidat » | Le repos de 10 s est dû dès `install_attempted=true` (posé avant l'appel), y compris si la pose a échoué sans atteindre le plan de données ; D-19 couvre la restauration, pas le repos. |

Exigences §11.1, §11.2, §11.3, §12.2, §12.4, §12.5 relues avec porteur identifié : générations (T-01, T-04, T-05), `release` sans effet en `preparing` et `configured_static` (`H/transaction.rs:681-686`), réadmission sans baseline (`settle_admission` 426-434), rollback conditionné à la propriété (534-557), huit étapes (hors D-03, D-04, D-05, R-02), causes de retrait §12.2 (T-08 release, T-04 remplacement, T-10 révocation, T-09 vieillissement, échéance et plafond, redémarrage `H/server.rs:139`), silence compté depuis le commit (`reclaimable`, `.min(age)`), vidage au redémarrage (`TransactionState::default`).

## 5. Points d'annulation (recomptage)

- `prepare` : `.await` en 87, 89, 162, 169 (avant réservation, garde déjà armée en `A/server.rs:513`), 188, 193, 271, 277 (`reserving`), 359, 369, 378, 398, 411, 440, 451. Aucun `select!`, aucun `timeout`. Après la réservation, les 5 sorties d'erreur passent chacune par `abandon` (368, 377, 397, 410, 449) puis `return Err` ; aucune autre sortie. Conforme à la carte.
- `install_candidate` : 608, 609 (et 420, 432 dans `settle_admission`), 641, 645 ; `abandon` : 522, 525, 568 ; `rollback` : 666 ; `confirm` : 490, 531, 555, 558, 585, 603, 606, sorties `?` ou `return Err` en 490, 513, 531, 558, 565-577, 585, 590, 606-621. Conforme (AP-25 à AP-32).
- `handle_connection` : 13 `.await` dans la fenêtre armée (518, 521, 522, 527, 537, 539, 552, 563, 580, 583, 590, 596, 615), `timeout` 548 ; recompte identique à la carte (8 + 3 + 2) ; `serve` 275, `drain_then_close` 628.
- Écartés, contrôlés un par un. `A/server.rs` (14) : 228, 323, 333, 374, 396, 413, 426, 446, 454, 466, 481, 486, 497, 503, tous avant l'armement (513) : aucun candidat possible pour cette connexion. `H/protocol.rs` (12) : 24, 25, 803, 809 (résolution du pair, avant armement) ; 87, 89, 162, 169 (dans `prepare`, garde armée, slot non réservé : un `Drop` y lance un `rollback` sans objet, `settle_admission` pouvant toutefois révoquer) ; 724, 726, 738, 758 (voie `release`). Aucun dans la fenêtre où un candidat peut être posé. À corriger : la carte nomme `reserving` (188-277) mais pas la fenêtre « garde armée, slot non réservé » (87-169).
- Garde `Drop` (`A/transaction.rs:55-123`) : armée en `A/server.rs:513-517` avant `prepare`, donc aucune fenêtre entre pose du candidat et armement ; désarmée en 594 (synchrone, juste après le retour de `confirm`) ; dans `confirm` le bloc 603-646 n'a aucun `await` après `settle_admission` (606) : le slot passe `Committed` sans point d'annulation. `roll_back` efface `armed` après le retour du rollback (87-94 : correct pour l'annulation, mais ne distingue pas un rollback sans effet : R-03). `Drop` ne bloque pas (spawn si `Handle::try_current()` est Ok, 120-121) ; un verrou tenu par la future détruite est libéré à la destruction et la tâche détachée l'attend ensuite. La tâche détachée n'est gardée par rien ; sa survie à l'arrêt du runtime n'est pas lisible dans le dépôt (NV). Entre désarmement et écriture du commit : aucun rollback possible (conforme §11.2:1617).

## 6. Transitions, états, observation, tests, fonctions

- **Transitions (27)** : toutes les écritures de `slot.state`, `slot.generation`, `resting_until`, `peers`, `active` (grep sur `heliosd/src`, hors tests) sont couvertes : `H/transaction.rs:239-263` (T-10, T-11), 554 (T-06), 577-587 (T-05), 648 (T-03), 697 (T-08), 763 (T-09), 825 (T-12) ; `H/protocol.rs:297-319` (T-01), 626-644 (T-04). Gardes de T-01 et T-04 dans l'ordre du code. Appel, acquittement et effet supposé distingués pour T-03, T-05, T-08, T-09 ; absent pour la lecture `observe_handshake` (appel `H/transaction.rs:492`, réponse 495).
- **Chaîne d'observation (D-22)** : type `Option<SystemTime>` (`H/transaction.rs:26,485`) ; origine noyau `W/kernel.rs:246-248` (filtre `UNIX_EPOCH`) ; dry-run `W/dryrun.rs:235-243` ; conforme au md. Horloge sous-jacente (defguard) : NV.
- **Tests (20)** : tous existent à la ligne citée ; `asserts` exact pour 20/20 (dont les 3 marqués « d'après le nom », corps relus) ; `exercises` faux pour 2/20 : `the_quic_vocabulary_holds_no_recovery_message` (`A/tests/protocol.rs:11`) appelle `serde_json::from_str::<ClientMessage>`, non `read_frame` ; `the_same_static_psk_commits_differently_each_transaction` (`A/tests/material.rs:95`) appelle `static_psk_commitment` (`fixtures.rs:73`), non `prepare_key_material`.
- **Transitions « sans test »** : T-14 vraiment sans test (aucun test d'échec de persistance, grep `persist|save_redacted` sur `H/tests`). T-00, T-20, T-22, T-23, T-24 n'ont pas de test dédié mais sont traversées par tout test QUIC de bout en bout (`A/tests/connection_lifecycle.rs:79-96`, `H/tests/interop.rs`) : reformuler « sans test dédié ».
- **Fonctions (30)** : `role` 0/30 erroné ; `locks` 0/30 ; `state_read/state_written` 0/30 ; `calls` incomplets pour 7/30, tous sur des assistants : `F-hc-seal_candidate_identity` (omet `F-hm-next_private_keystore_path`, `F-hm-next_certificate_path`), `F-hc-sign_certificate_request` (omet `F-hm-next_private_keystore_path`), `F-hi-load_candidate_private_identity` (`[]` alors qu'il appelle `next_private_keystore_path` et `candidate_identity_context`), `F-hc-sign_certificate_request_at` (omet `F-hc-candidate_identity_context`), `F-ae-dual_stack_server_endpoint` (omet `F-ae-log_server_ready`), `F-as-serve` (omet `F-as-canonical_remote`).

## 7. Constats sur la carte

**Bloquants**
- B-1 : D-06 affirme une restauration du slot non lisible (`order_at_commit` n=10, note AP-31, T-26) ; corriger comme en 3.2.
- B-2 : D-07 déclare une absence de synchronisation disque que le code effectue (`C/private_file.rs:99-100,114,176-186`) ; retirer l'écart.
- B-3 : R-02 (annulation après signature) non relevé comme écart §11.2:1617, alors que AP-31 et AP-32 le décrivent.
- B-4 : R-01 (causes de rollback du code hors de la liste fermée §11.3) manque ; ajouter la table cause à cause §11.3 et code.

**À corriger**
- C-1 : D-04, D-08, D-10, D-18 surévalués (tableau 3) ; fusionner D-01 et D-02 ; D-09 : préciser le prérequis (même identité authentifiée).
- C-2 : fenêtre « garde armée, slot non réservé » (87-169) absente ; les 41 `await` écartés à lister avec leur raison (le script ne le fait pas).
- C-3 : ajouter R-03 et R-05 (absence de sortie après échec de restauration ; porteur de la non-recréation du pair).
- C-4 : textes `await_points` de AP-55 à AP-60 copiés à l'identique pour des attentes de verrou (679, 680, 727, 728) et des écritures backend (695, 761) : distinguer.
- C-5 : « sans test » de T-00, T-20, T-22 à T-24 à reformuler ; deux `exercises` faux.

**Mineurs** : id D-13 absent ; ancres abrégées `ht:` et `hp L` non résolues par le script ; `calls` incomplets sur des assistants ; D-09 cite C-06.2-01, une définition ; R-04, R-06, R-07 à consigner.

## 8. Taux d'erreur par section échantillonnée

| Section | Échantillon | Erreurs | Taux |
| --- | --- | --- | --- |
| `tests` : existence et ligne | 20 | 0 | 0 % |
| `tests` : `asserts` | 20 | 0 | 0 % |
| `tests` : `exercises` | 20 | 2 | 10 % |
| `functions` : `role`, `locks`, `state_*` | 30 | 0 | 0 % |
| `functions` : `calls` | 30 | 7 | 23 % |
| Écarts D (21 présents sur 22 ids) | 21 | 1 faux (D-07), 1 à effet faux (D-06), 4 exagérés (D-04, D-08, D-10, D-18) | 29 % à corriger |
| `await_points` (recompte complet) | 69 | 0 manquant ; 6 textes à distinguer (C-4) | 0 % |

## 9. Avis

**Accepté sous corrections listées.** Le noyau de la carte (états, 27 transitions, 69 points d'annulation, mécanisme de garde, chaîne d'observation) est exact par lecture ; les erreurs portent sur l'interprétation de D-06 et D-07 et sur deux écarts manqués (R-01, R-02) dans la zone §11.2 et §11.3. Les corrections B-1 à B-4 doivent être faites avant que la carte remplace la lecture du Rust pour les modèles formels.

## 10. Périmètre NON couvert

`H/candidate.rs` et `H/identity.rs` (non relus : cycle de vie des certificats), `H/origin.rs` (seulement `tunnel_renewal_allowed`), `H/server.rs` hors 40-52, 136-142, 180-217 ; `A/endpoint.rs`, `A/client.rs`, `A/rate_limit.rs`, `A/lib.rs` (constantes seules) ; `release` (`H/protocol.rs:684-817`, survolé) ; `defguard_wireguard_rs`, `helios_api::require_peer`, noyau et WireGuard-NT ; `O/reload.rs`, `O/commands.rs` (grep et 281-288 seulement) ; `C/config.rs` hors `save_*` ; contrat §14 et §1-§10 (index `clauses-01-10.yaml` non rouvert, sauf C-05.3-12, C-06.1-12, C-06.1-13, C-06.2-01) ; `formal/ACCEPTANCE-CRITERIA.md` non rouvert ; 123 des 143 tests et 95 des 125 fonctions non relus ; aucune exécution.

## Contre-revue des corrections (commit 2148ebe8)

Méthode : fast-forward vers `2148ebe8`, relecture du diff `86a4a11f..2148ebe8`, code et contrat rouverts aux lignes citées (pas le récit du producteur). Script relancé : `functions=128 transitions=27 await_points=73 discarded=37 anchors_checked=644`, `ERRORS: 0`. Tout est par lecture ; rien n'a été exécuté.

**Script, deux nouveaux contrôles, altérations sur copie** : (1) couverture des `.await` : `line: 228` des `discarded_awaits` changé en 229 donne 2 erreurs (« await neither in await_points nor in discarded_awaits: A/server.rs:228 » et « entry is not an await line: 229 ») ; AP-70 déplacé de 87 à 88 donne 2 erreurs ; (2) ancres contrat : `§11.2:1584-9999` donne 1 erreur (« outside NEGOCIATION-DE-CLE-V5.md »). Limites inchangées : bornes seulement, aucune sémantique de `role`, `locks`, fenêtres, gardes ; une ancre contrat dans les bornes mais fausse passe.

### État de mes constats
- B-1 (D-06) : corrigé. D-06 réécrit, `order_at_commit` n=10, T-26, AP-32 disent « aucune restauration du slot lisible » ; relu : `H/transaction.rs:553-556`, `H/protocol.rs:603-621`, `A/server.rs:580-583` concordent.
- B-2 (D-07) : corrigé. Écart retiré, §8 et `order_at_commit` n=8 citent `C/private_file.rs:99-100,176-186` ; **mais** la transition T-13 (`code-map-gateway.yaml:3146`) garde « whether it syncs to disk is not visible in the files read » : contradiction interne (voir N-1).
- B-3 (R-02) : corrigé (D-25 ; AP-31 : « DROP … slot still Preparing{tx} … restored » ; AP-32 distingue DROP et `Err`).
- B-4 (R-01) : corrigé. Table §3 relue dans les deux sens, 9 causes du contrat (1639-1646, 1649) toutes portées aux lignes citées (`A/server.rs:537-541,548-566,554-558`, `H/protocol.rs:489-514,531-546,585-591`, `H/transaction.rs:893-901`, `O/data_plane.rs:360-371`) ; sens inverse : RNG, ML-KEM, réponse, pose, lecture `after`, slot déplacé, 2e verrou, destruction (y compris après signature), refus avant réservation : complet à ma lecture.
- C-1 : corrigé (D-01 fusionne D-02 ; D-04, D-08, D-18 resserrés ; D-09 prérequis ajouté). D-10 : voir ci-dessous.
- C-2 : corrigé. AP-70 à AP-73 (`H/protocol.rs:87,89,162,169`, garde armée avant 513, slot non réservé) exacts ; 37 `discarded_awaits` relus ligne à ligne (9 `client.rs`, 14 `A/server.rs`, 8 `H/protocol.rs`, 3 `H/server.rs`, 3 `H/transaction.rs`) : raisons exactes (par ex. 413 second `challenge_request`, 426 version, 758 appel `release_owned_slot`, 351/397 verrous du registre emboîtés dans AP-70/AP-73).
- C-3 : corrigé (D-26, D-28 ; `F-o-install_peer_psk` 276-381, `F-o-observe_peer_handshake` 52-65 ; aussi `F-af-short_type_name`).
- C-4 : corrigé (AP-55 à AP-60 distinguent attente de verrou et écriture backend ; AP-57 et AP-60 citent l'écriture en vol).
- C-5 : partiel. « sans test dédié » corrigé ; deux `exercises` faux vidés (`[]`) au lieu d'être remplacés par la fonction réellement appelée (`ClientMessage` serde, `static_psk_commitment`) : honnête mais la couverture de ces tests n'est plus tracée (mineur). `calls` : 25 fonctions tirées (graine 20261203), chaque appel ajouté retrouvé dans le corps, aucun appel mappé manquant ; 44 champs `calls` et 16 `tests` modifiés, `transitions` seulement T-10 et T-26 (effets).

### Verdict par écart (relu code et contrat)
- D-01 : confirmé par lecture (`H/protocol.rs:532-536`, §11.2:1601-1606 ; 1602 « valeur brute » conforme).
- D-03 : confirmé ; chaîne §5 exacte (359, 374-424, `H/transaction.rs:608,609,469,472`, `O/data_plane.rs:345,358`, 531) ; liste « à observer sur cible » pertinente (rekey ≈120 s, résolution de `last_handshake`, témoin négatif, `configure_peer`).
- D-04 : confirmé, resserré correctement (`active` proxy, comparaison 560 tardive).
- D-05 : confirmé (644 ; §11.2:1596 contre §11.1:1521).
- D-06 : confirmé (ambigu, effet corrigé).
- D-08 : confirmé, resserré (`replay_set` 202-209, éviction 300-304 vérifiée).
- D-09 : confirmé (prérequis authentification complète, `A/server.rs:490,521`).
- D-10 : confirmé par lecture, et **je rétracte mon « exagéré »**. C-06.1-13 (`clauses-01-10.yaml:2976-2983`, §6.1:918-919) : « la consommation et la décision d'acceptation sont la même opération, sous le même verrou » ; §13:2265 place la consommation en dernier avec la réservation. Le code consomme en `A/server.rs:455` (`take`, 655) avant `validate` (474) et avant `prepare` : ce n'est pas « la même opération ». Mon argument (aucun second consommateur, règle 7 tenue) porte sur l'effet, pas sur la lettre de la clause ; le producteur a raison de garder l'écart, en précisant que l'effet est borné.
- D-18 : confirmé (surplus ; §11.1:1556).
- D-21 : confirmé (`H/protocol.rs:531`, §11.3:1644, §13:2328-2332).
- D-24 : confirmé (table dans les deux sens).
- D-25 : confirmé (586 puis 603/606, `A/transaction.rs:103-123`, §11.2:1617).
- D-26 : confirmé (`H/transaction.rs:566-576`, `A/transaction.rs:94`) ; renvoi `H/protocol.rs:210-218` à ±1 ligne de 209-217.
- D-27 : confirmé (567-581, 695-698, 761-764).
- D-28 : confirmé (`O/data_plane.rs:293-304`) ; nature « ambigu » discutable (porteur trouvé, plutôt traçabilité) : à resserrer en « porteur identifié ».
- D-29 : confirmé (`A/server.rs:562-565`).
- D-30 : confirmé (`H/transaction.rs:585-587,635`).

### Nouveaux constats
- Bloquant : aucun.
- À corriger N-1 : `code-map-gateway.yaml:3146` (T-13) : « whether it syncs to disk is not visible in the files read (definition in crates/aether not read) » contredit §8, `order_at_commit` n=8 et le retrait de D-07 ; un modèle qui lit T-13 hérite de l'ancien doute.
- À corriger N-2 : D-28 classé `ambigu` sans ambiguïté exposée ; D-12 garde « D-13 retiré » dans le corps, acceptable, mais la table §13 devrait nommer D-28 comme porteur, non comme écart.
- Mineur : T-26 emploie « lisible » pour « lisible par lecture » (formulation) ; `exercises: []` pour deux tests (C-5) ; ancres abrégées `ht:`/`hp L` toujours non résolues par le script ; les `discarded_awaits` ne sont validés que comme lignes `await` (la raison n'est pas contrôlable).

### Périmètre encore non couvert
Inchangé : `H/candidate.rs`, `H/identity.rs`, `A/endpoint.rs`, `A/rate_limit.rs`, `defguard_wireguard_rs`, noyau et WireGuard-NT, `O/reload.rs`, `O/commands.rs` (sauf 281-288), contrat §14 et §1-§10 (hors quatre clauses), 14 `exercises` corrigés non tous relus (2 vérifiés), fonctions non échantillonnées non relues, tout comportement d'exécution.

### Réserves pour l'aval (modèles TLA+ B29 à B31, RUST-03, RUST-04, RUST-08, CMP-05)
- Ne pas modéliser la preuve de handshake comme séquence monotone : D-01, D-03 ; le modèle doit représenter `Option<SystemTime>` et l'intervalle 359 → 345 avec l'ancien PSK actif, et traiter l'issue comme à observer sur cible.
- Génération : deux incréments par transaction (D-05) et incrément après écriture backend (D-27).
- Rollback : cause fermée §11.3 contre causes du code (D-24) ; destruction de future après signature qui restaure (D-25) ; échec de restauration sans reprise (D-26) ; un `Err` du 2e verrou ne restaure pas (D-06).
- Consommation du challenge hors décision (D-10) et rejeu d'identifiant qui déclenche le rollback d'une autre connexion (D-09).
- Dry-run : tout `confirm` refusé (D-22). Disque : synchronisation lue (`private_file.rs`), garanties du système de fichiers hors lecture.
- Ne pas déduire une conformité du Rust de ces correspondances.

### AVIS FINAL : accepté avec réserves listées
Les quatre bloquants B-1 à B-4 et les constats « à corriger » sont corrigés ; reste à traiter N-1 (T-13 périmé) et N-2 avant consommation par l'aval, sans impact sur le reste de la carte.
