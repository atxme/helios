# B47 T3 : relecture indépendante d'EXP-05 (commit 2866edd3)

Relecteur : Sonnet 5.5, indépendant du producteur. Lecture seule sur le dépôt. Les mutations et sondes sont sous
`~/.cache/helios-formal/b47/review-mut/t3/` (copie complète du worktree sous `root/`).

Incident à déclarer : pour vérifier le générateur j'ai lancé `python3 -I formal/validation/exp-05/gen_md_05.py --help`.
Le script n'a pas de gestion d'arguments : il a donc réécrit `EXP-05.md` et `result-EXP-05.yaml` dans le worktree. `git status`
reste vide après coup (sortie octet pour octet identique), ce qui confirme au passage que le générateur commité reproduit les deux
fichiers. Aucun autre effet. Les `__pycache__` créés par les contrôles `-I` des autres validateurs ont été supprimés.

## Verdicts

- Conformité à la consigne : ✅ (toutes les exigences sont tenues ; trois constats Importants portent sur l'exactitude et la portée, pas sur la forme).
- Qualité : **approuvé avec réserves**.
- Constats : Critique 0, Important 3, Mineur 6.

## 1. Conformité point par point

| Exigence | État | Preuve |
|---|---|---|
| `write_scope` : seulement `formal/validation/exp-05/` | ✅ | `git show --stat HEAD` : 391 fichiers, tous sous exp-05/ ; `git diff 97de5da0 HEAD` hors exp-05 ne montre que exp-04 (commits T2 intercalés) |
| `label: protocole`, `verdict: ouverte`, `reviewer: à désigner` | ✅ | EXP-05.md l. 68, 79, 82 ; result-EXP-05.yaml |
| Aucune cible réelle, aucune trace mesurée, exemple marqué synthétique | ✅ | EXP-05.md l. 87, 421-422, 448 ; `origin: synthetic` ; run_id `SYNTH-05` |
| Attendus écrits avant exécution | ✅ | SC-01..09, CX-01..04, CE-01..04, étapes S-01..S-06 portent « attendu écrit avant exécution » ; E-23/E-24/E-27 le contrôlent |
| Identifiants EXP-PLAN repris ; manques déclarés | ✅ | Q-01..03, IFC-04/11, c11/c6, HYP-18, ETAT-02/05 repris ; G-01..G-08 (l. 250-257), dont RestoreAcknowledged absent de la ligne du lot |
| PLT-LINUX seule, raison dite | ✅ | l. 96-97 (pas de gateway Windows) ; E-17 |
| Contre-épreuve non créditée de plus que sa portée | ⚠ | voir I-2 (CE-01 : la direction « trop lâche » est annoncée détectable, elle ne l'est pas) |
| `inputs` : chemins du dépôt seulement ; sources de crates avec version et sha256 | ✅ | 28 `inputs`, tous en `git hash-object` identiques au worktree (0 écart) ; defguard 0.12.6 : sha256 recalculés `a3f14594…6f60` (netlink.rs) et `0a4c052a…f98f` (wgapi_linux.rs), identiques ; Cargo.lock confirme 0.12.6 et netlink-packet-wireguard 0.5.1. Réserve m-3 |
| Sources non lues jamais citées comme lues | ✅ | TP-04 et TP-06 « non lu : à vérifier » partout ; E-22 |
| Validateur rc 0, dernière ligne `errors: 0`, au moins aussi exigeant que `check_exp_0102.py` | ✅ | `lots=1 grandeurs=10 regles=34 cas_invalides=386` / `errors: 0` ; E-00..E-19 reprises, E-20..E-33 propres au lot |
| Chaque règle a un cas invalide ; E-31 régénère le .md et échoue sur toute différence | ✅ | 386 cas, 34 règles couvertes (E-19 bouclée par le banc lui-même) ; E-31 rejoue `gen_md_05.render` (check_exp_05.py l. 1281-1302), 3 cas (INV-05-365/366/367) |
| Français, aucun `TODO`, aucun chemin personnel | ✅ | grep vide sur exp-05/ (les marqueurs sont reconstruits par concaténation dans le validateur) |
| Python et PyYAML relevés, écart TOOLS-PIN dit sans toucher TOOLS-PIN | ✅ | 3.14.4 / 6.0.3 relevés (mon `python3 -I -V` donne les mêmes) contre 3.12.3 / 6.0.1 ; `limits` l. 74-76 |

## 2. Exactitude

### 2.1 Chemin du code (20 ancres CP-01..CP-20)

Contrôle mécanique de toutes les ancres : symbole présent à la ligne indiquée, 20 sur 20. Relecture de rôle sur 14 d'entre elles
(au-delà des 12 demandées) :

- CP-01 `server.rs` 297 : `timeout(MAX_CONNECTION_LIFETIME, handle_connection(..))`, 90 s (lib.rs 114). Exact : le futur est détruit, aucune restauration inline.
- CP-02/03 `server.rs` 548/556 : garde armée avant `prepare`, génération transmise seulement au retour de `prepare`. Exact.
- CP-06 `server.rs` 633/647 : `confirm` sans délai propre, `guard.disarm()` seulement après `Ok`. Exact.
- CP-07 `server.rs` 587 : attente de confirmation bornée par `deadline.clamp(DEFAULT_CONFIRMATION_TIMEOUT = 45 s)`. Exact.
- CP-04/05 `aether-key-negotiation/src/transaction.rs` 134/154 : `Drop` journalise un warn puis `Handle::try_current()` + `spawn`. Exact (sans runtime, aucune restauration, dit en CP-05).
- CP-08/09 `protocol.rs` 249/461 : réservation sous verrou ; `abandon(.., Some(generation), ..)` sur échec de pose. Exact.
- CP-10/11 `transaction.rs` 926/670 : verrou des transactions tenu pendant `install`, requête mise dans le canal avant l'attente. Exact.
- CP-12 `data_plane.rs` 364 (et 341, 378, 395) : mémoire mise à jour avant l'écriture, restaurée à `previous` sur erreur, acquittement journalisé après retour et `let _ = reply.send`. Exact.
- CP-13 `orchestrator/mod.rs` 343 : `psk_rx.recv()` dans un `select!` ; canal de capacité 8 (`daemon.rs` 251). Exact.
- CP-14 `kernel.rs` 252 : une seule écriture, aucun point d'attente. Exact.
- CP-15 `protocol.rs` 782 : info « rolled back » à l'entrée. Exact (voir 4b).
- CP-16 `transaction.rs` 824 : `reserved_generation.is_some_and(..)`. Exact.
- CP-17 `transaction.rs` 711 : `write_then_record` dans `tokio::spawn`. Exact (D-27).
- CP-18/19/20 : `reclaim_restored` (900), journal d'échec (904), `POST_INSTALL_REST` 10 s (330). Exact.

Fiches D-08, D-12, D-16, D-17, D-57 contre `fixes.yaml` et le code : D-08, D-12, D-16, D-17 sont `fusionne` ; D-57 est `a_classer`
(texte du doc fidèle à la fiche) ; les 12 noms de tests cités existent chacun comme `fn` (tests/transaction.rs,
tests/transaction_cancellation.rs, tests/reclaimer.rs, aether-key-negotiation/src/tests/rollback.rs) et figurent dans la liste `tests`
de leur fiche.

### 2.2 Sources tierces

- `netlink.rs` 0.12.6 : `netlink_request_genl` (l. 117) fait précéder la requête d'une résolution de famille quand `family_id() == 0` ; `netlink_request` (l. 151) ouvre un socket par requête, `send` l. 177, boucle de `recv` l. 188, erreur de lecture rendue après l'envoi ; `set_peer` (l. 408) : une requête SetDevice avec `NLM_F_ACK`. Exact.
- `peer.rs::as_nlas_peer` : pas de `ReplacePeers` (seulement `ReplaceAllowedIps` sur le pair), l'attribut PSK est omis pour `None`. Le doc dit « sans ReplacePeers » : exact. Et `kernel.rs::build_peer` (l. 114-131) compense en écrivant toujours la clé nulle : cohérent avec le contrat §11.3 (« slot vidé écrit une clé nulle »).
- `wgapi_linux.rs::configure_peer` (l. 143) : enveloppe de `set_peer`. Exact.
- Le fait « deux requêtes par appel » repose en réalité sur `netlink-packet-generic` 0.5.0 (`GenlMessage::from_payload` donne `resolved_family_id = 0`, `family_id()` retombe dessus) : source non listée (m-3).
- `netlink-packet-wireguard` 0.5.1 : aucune affirmation du doc ne dépend d'une lecture de cette crate ; elle n'apparaît que dans PC-02 (versions à relever). Pas d'erreur.

### 2.3 Identifiants échantillonnés (23)

Q-01, INS-03, INS-04, CK-OBS, CK-GW-WALL, MH-01, AC-03, AC-06, AC-07, IR-05, INT-01, VC-04, VC-08, IMP-01, DEC-12, DEC-20, PLT-LINUX, TP-04, TP-06,
BANC-NETNS, ETAT-02, ETAT-05, IFC-11.c7 : tous retrouvés dans EXP-PLAN, le référentiel ou les registres de gouvernance. D-19, D-26, D-27 : fiches `fusionne`.

## 3. Protocoles

- **Attendu avant exécution** : présent partout (voir §1). Les scénarios disent l'ordre, la génération et le résultat noyau ; les critères CR-01..CR-08 sont écrits avant toute mesure.
- **Atteignabilité des fenêtres par l'injecteur** : W1 par IJ-01/IJ-02 (gel strace > 90 s sur l'envoi ou la lecture de l'accusé du SetDevice de pose ; la tâche est détruite par le plafond, la garde n'a aucune génération) ; W2 par IJ-03 (erreur sur la lecture de l'accusé : l'effet a eu lieu à l'envoi, car le traitement netlink du noyau est synchrone dans le contexte de l'émetteur, ce que le doc pose en LMH-05-02 « à vérifier ») ; W3 par IJ-07 (gel de la lecture de preuve de `confirm`, qui passe par `handshake_rx` dans la même boucle `select!`, donc le gel du fil bloque aussi la boucle, ce que le doc dit) ; W4 par le silence du client ; W5 par IJ-04..06. Plausible et cohérent avec le code ; reste « à vérifier sur cible » : disponibilité et version de strace, comportement de ptrace sur un fil tokio, application du SetDevice par le noyau pendant `sendto`. Le doc le dit (§2.6, limites).
- **Plafond de 90 s / HYP-18** : le plafond est présenté comme constante du code, seule voie qui détruit la tâche ; E-20 impose un gel > 90 s et un gel <= 90 s ; CE-03 oppose 20 s et 100 s (l'annulation observée est bien due au gel). HYP-18 est reprise, et « un résultat favorable ne décharge pas HYP-18 sans mesure sur cible (DEC-12) ». Correct. Seul manque : aucun cas invalide ni scénario à 90 s pile (m-validateur, voir I-3).
- **Reproduction par un tiers** : §4.6 liste versions, commit des critères, commandes, durées de gel, occurrence visée, population, période d'échantillonnage, SHA-256 des traces. Suffisant pour un protocole.
- **Contre-épreuves capables d'échouer** : CE-02 (instrument aveugle ou inventif), CE-03 (injecteur), CE-04 (restauration vers la bonne cible) sont capables d'échouer et leur portée est dite. CE-01 : voir I-2.

## 4. Constats signalés par le producteur

### 4a. « Le backend restaure son état » contre la mémoire seule : tient, gravité modérée, surtout de formulation

- Code : sur `Err` de `configure_peer`, `data_plane.rs` 388-396 remet `peer.preshared_key = previous` en mémoire et répond `Err` ; aucune seconde écriture (`kernel.rs::configure_peer`, une seule écriture). Exact.
- Clause : `NEGOCIATION-DE-CLE-V5.md` §11.3 l. 1781-1782 (« Le backend restaure aussi son état en cas d'échec de cette écriture ») et `IFC-11.c6` (interfaces.yaml l. 6042, « la restauration exécutée par le backend »). Le contrat ne dit pas si « état » inclut le noyau.
- Écart exact : si l'erreur survient après effet (IJ-03, lecture d'accusé perdue), le noyau porte le candidat et la mémoire revient à l'ancienne valeur ; le noyau n'est restauré que par la restauration demandée par l'appelant (`abandon` dans `prepare`, ou rollback de la garde), qui est une écriture ordinaire, pas une action « du backend ». Dans le cas SC-07 (accusé de la restauration perdu), c'est l'inverse : la mémoire revient au candidat (`previous` = candidat) pendant que le noyau porte le précédent.
- Gravité : le code est fail-closed (D-26) et §11.3 porte déjà une « Limite connue » pour l'échec de l'écriture de restauration. Si « état » veut dire « configuration en mémoire », le code est conforme et le contrat est seulement ambigu. À traiter comme écart de formulation du contrat (déjà classé IMP-15 dans interfaces.yaml l. 6033), pas comme défaut de code. Le producteur l'a bien placé hors du périmètre et le décrit correctement en §6 et SC-07.

### 4b. Journal « rolled back: restored » émis avant la restauration et même sans effet : tient

- `protocol.rs` 782-790 : `tracing::info!("key negotiation rolled back: the peer's previous PSK slot is restored")` à l'entrée, puis `abandon`. `abandon` peut ensuite : sortir sans écrire (échec de règlement d'admission l. 797 ; génération différente, `debug` « rollback ignored » ; slot non possédé ; génération épuisée) ou échouer (`error` « rollback failed »). La ligne est donc émise dans tous ces cas.
- Conséquence pour l'observation : LQ-05-02 n'est qu'une borne basse de la décision, jamais la preuve d'une restauration. Le doc le dit déjà (l. 128, « Interdit : lire … comme une restauration faite »). La conséquence manquante est l'ordre en W2 (voir I-1) : la seule ligne « rolled back » vient de la garde, après la restauration faite par `prepare`.

### 4c. IFC-04.c12 périmée (sync_peers) : confirmé, déjà suivi

- `data_plane.rs` 351-364 : commentaire et code « Only this peer is written … A full `sync_peers` here read the whole interface » ; commit 320e328e (ancêtre de HEAD) « write only the concerned peer ». `interfaces.yaml` l. 4039 (c12) et l. 619, 3745 décrivent encore « projette tous les pairs … puis `sync_peers` ».
- `IFC-04.c12` figure déjà dans les listes « à réexaminer » de `CORRECTIONS.md` (l. 88 pour D-01/D-03, l. 126 pour D-25/D-06), donc ce n'est pas une découverte nouvelle ; le producteur aurait dû le dire. Aucune conséquence sur EXP-05 (le lot lit bien `configure_peer`).

## 5. Validateur

Lu en entier pour les règles propres (E-20..E-33), le banc (`judge_case`, `verdict_case`, `run_cases`) et E-31.

- Les règles annoncées sont appliquées (34 règles, `RULES` l. 69-100). Le banc exige pour chaque cas la règle nommée, les messages attendus et, ici pour les 386 cas, un `expect_count` : très strict. 4 cas d'auto-contrôle (AUTO-1..4) prouvent qu'un cas mal écrit est signalé.
- Répartition des 386 cas : 346 sur le lot, 20 sur le .md, 20 sur le résultat ; chaque règle E-00..E-33 hors E-19 a au moins 3 cas (E-31 en a 3, E-22 en a 3).
- **Cas invalides vérifiés** : le banc rejoue les 386 sans erreur ; en plus j'ai relu 12 cas échantillonnés (INV-05-015, 128, 131, 184, 239, 272, 319, 333, 334, 354, 379, 380) : chacun est refusé pour la raison annoncée (règle et message). Les cas « lot » déclenchent aussi E-31 par effet de bord (le .md n'est plus le rendu) : accepté car le verdict ne demande que la présence de la règle nommée (m-6).
- **E-31** : régénère par le module `gen_md_05` commité, compare le texte entier, et échoue sur toute différence (3 cas : phrase, cellule, espace final). Confirmé aussi par mon exécution accidentelle du générateur (sortie identique).
- Dépendance : le validateur charge `exp-plan/check_exp_plan.py` seulement (pas exp-03/04), donc il n'hérite pas du statut « en relecture » des lots voisins.

### Mutations nouvelles (copie sous `review-mut/t3/`, jamais dans le dépôt)

Chaque mutant remplace exactement une occurrence du texte du validateur et s'exécute avec `EXP_05_ROOT` sur le worktree.

| Mutation | Effet | Résultat |
|---|---|---|
| M1 : retirer `("InstallAcknowledged","RestoreCallIssued")` de `ORDER_PAIRS` | plus d'ordre pose acquittée avant restauration | **tuée** : INV-05-335 (E-30 attendu, seul E-31 obtenu) |
| M2 : `len(gens) > 1` devient `> 2` (E-26, générations d'un même rollback) | tolère deux générations différentes | **tuée** : INV-05-324 |
| M3 : désactiver la vérification `fn_exists` dans E-28 | un test de garde inexistant passe | **tuée** : INV-05-355 |
| M4 : retirer la règle E-21 « garde nommée implique restauration nommée » | | **tuée** : INV-05-245 |
| M5 : E-30 ignore la paire `InstallAcknowledged` | | **tuée** : INV-05-335 |
| M6 : E-20 `hs > LIFETIME_S` devient `hs >= LIFETIME_S` (gel d'exactement 90 s) | frontière du plafond | **survit** (rc 0, `errors: 0`) ; tuée dès qu'on ajoute le cas sonde INV-05-903 (gel IJ-06 à 90 s déclaré « dépasse ») : le cas est accepté par le validateur d'origine, donc la lacune est un cas invalide manquant |

5 tuées sur 6 ; la survivante est tuable par un cas invalide.

### Classement des 71 survivants du producteur (`mut-t3/run1.txt`, 994 mutants, 923 tués, 92,9 %)

Le producteur écrit « surtout des messages tombés sur des branches déjà couvertes, branches défensives, `continue` morts ». J'ai relu
une trentaine de survivants. Le classement est trop indulgent :

- **Non tuables par un cas invalide (équivalents ou rapport)** : #0 (`sys.dont_write_bytecode`), #399/#401/#406/#835 (chargement défensif de `fixes.yaml`), et les lignes de rapport de `run_cases` et `main` : #975, #977, #981, #983, #985-#992 (elles n'agissent que si un cas ou un fichier échoue déjà ; seul un méta-test sur un arbre cassé les tuerait). Une vingtaine au total.
- **Tuables par un cas invalide manquant (donc une branche de règle sans cas)** : #37/#38 (E-02 famille requise absente : j'ai écrit la sonde INV-05-901, refusée par le validateur d'origine avec E-02), #46 (E-02 manque non déclaré), #92/#93 (E-13 conversion non déclarée), #113 (E-06 plusieurs types d'événement), #142-#144 et #149-#151 (E-06 pont d'horloge), #228/#229 (E-08 sha256 tiers mal formé : sonde INV-05-902 refusée), #253 (E-09 moins de 4 préconditions), #278 et #297 (E-09), #326 (E-11), #374-#377 (E-18), #440 (E-20 alternative), #494/#498 (E-20, plafond), #707 (E-27), #756-#761 (E-28 : les trois conditions de `cannot_detect` ne sont pas testées séparément), #779 et #813 (E-29, E-33 « non lu » ou « à vérifier » isolément), #849/#852 et #898/#901 (task et batch du .md et du résultat : sonde INV-05-904 refusée), #862/#871/#873 (E-15), #881-#884 (E-11 dans le .md), #940-#942 (E-14), #954/#956 (E-16, E-12 dans le résultat). Soit une cinquantaine sur 71.

Les sondes 901-904 sont dans la copie (`review-mut/t3/root/formal/validation/exp-05/invalid/INV-05-90*.yaml`) ; avec elles le validateur d'origine
reste à `errors: 0` (donc ce sont de vrais cas invalides valides) et M6 est tuée.

## 6. Contrôles du point 6

Depuis la racine du worktree (`python3 -I`, dernières lignes) :

```
formal/results/ind-01/check_ind01.py: errors: 2          (attendu)
formal/governance/corrections/check_corrections.py: fiches=61 audited=53 a_classer=1 classe=0 clos=8 corrige=0 escalade=0 fusionne=52 errors=0
formal/properties/prop-schema/check_prop_schema.py: errors: 0
formal/validation/exp-05/check_exp_05.py: errors: 0
formal/validation/exp-plan/check_exp_plan.py: errors: 0
formal/validation/exp-01/check_exp_0102.py: errors: 0
formal/validation/exp-03/check_exp_0304.py: errors: 0
formal/specification/audit/aud-03/check_coverage.py: errors: 0
formal/specification/audit/aud-07/check_anchors.py: anchors=260 cited=260 files_from_HEAD_fallback=3 failures=0
formal/specification/audit/aud-01/check_index.py: errors: 0
formal/specification/audit/aud-05/check_ambiguities.py: errors: 0
formal/specification/audit/aud-02/check_decisions.py: beyond-ADR items: 28; baseline fced071d; errors: 0
formal/specification/audit/aud-gate/check_gate.py: errors: 0
formal/specification/audit/aud-04/check_conflicts.py: errors: 0
formal/specification/audit/aud-06/check_implicit.py: errors: 0
formal/specification/audit/aud-08/check_code_map.py: ERRORS: 0
formal/specification/reference/spec-state/check_state.py: errors: 0
formal/specification/reference/spec-interfaces/check_interfaces.py: errors: 0
formal/specification/reference/spec-gate/check_spec_gate.py: errors: 0
formal/specification/reference/spec-adversary/check_adversary.py: errors: 0
formal/specification/reference/spec-hypotheses/check_hypotheses.py: errors: 0
formal/specification/reference/spec-events/check_events.py: errors: 0
formal/specification/reference/spec-semantics/check_semantics.py: errors: 0
formal/governance/tools-pin/validate_registry.py: next eligible batch: B47
```

Tous à zéro sauf `check_ind01` à `errors: 2`, comme attendu. `check_exp_05.py` : `lots=1 grandeurs=10 regles=34 cas_invalides=386`, `errors: 0`, rc 0.
`__pycache__` supprimés après chaque série de contrôles ; `git status` vide à la fin.

## 7. Constats

### Critique

Aucun.

### Important

**I-1. L'ordre attendu de SC-03 (fenêtre W2) est faux d'après le code et contredit la prose du scénario.**
`EXP-05.md` l. 214 et `exp-05.yaml` (scénario SC-03) écrivent `InstallEffectApplied < RollbackTriggered < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged`, alors que la même case dit « la ligne "key negotiation rolled back" de la garde suit ensuite sans écriture » et que le tableau des fenêtres (l. 177) dit que la restauration « vient de prepare » (`protocol.rs` 461 : `abandon(.., Some(generation), ..)` ; `abandon` ne journalise aucune ligne « rolled back » : seule la garde, via `handler.rollback` l. 782, l'émet, après le retour d'erreur de `prepare`). Dans le code, la restauration précède donc la ligne qui définit LQ-05-02 en W2. Le validateur impose l'ordre faux à tous les scénarios : `ORDER_PAIRS` contient `("RollbackTriggered","RestoreCallIssued")` (check_exp_05.py, bloc `ORDER_PAIRS`), et E-30 le relit sur l'exemple. Conséquence : un essai nominal de W2 apparaîtrait comme une violation de l'attendu écrit. Par ricochet, E-26 fait porter à RollbackTriggered la génération de restauration (« named ») alors que la garde de W2 n'en nomme aucune (colonne « Génération de la garde » du tableau l. 177).
Correction : donner à SC-03 l'ordre `InstallCallIssued < InstallEffectApplied < RestoreCallIssued < RestoreEffectApplied < RestoreAcknowledged < RollbackTriggered` ; rendre la paire `("RollbackTriggered","RestoreCallIssued")` conditionnelle à une fenêtre où la restauration vient de la garde (W1, W3, W4, W5) ; dire que RollbackTriggered en W2 porte la génération de la garde (aucune) ; ajouter un cas invalide pour chacun.

**I-2. CE-01 revendique plus que ce que sa planification peut observer (E-28).**
`EXP-05.md` l. 358 : « L'attendu échoue dans deux sens … trop lâche (la restauration de A écrase B …) ». Or la même ligne reconnaît que la contre-épreuve « ne produit pas une restauration périmée à la demande : le pair reste réservé jusqu'à la fin de la restauration, donc B ne peut pas réserver avant elle ». Le sens « trop lâche » ne peut donc pas se manifester dans ce déroulé : un code qui ignorerait la génération se comporterait de façon identique. Seul le sens « trop stricte » (le candidat de A reste dans le noyau, CR-05) est observable. La colonne « Détecte » (« une restauration de A appliquée sur l'état de B … quelle qu'en soit la cause ») crédite donc CE-01 d'un pouvoir qu'elle n'a pas, contre l'exigence « une contre-épreuve n'est pas créditée de plus que ce qu'elle peut observer ». Le CR-08 (« restauration périmée qui écrase l'état d'une négociation plus récente », échec d'ETAT-02) n'a, de même, aucune épreuve du protocole qui puisse l'atteindre.
Correction : réécrire « Détecte » et « Attendu » pour ne retenir que le sens « trop stricte » (plus la vérification que l'état de B survit, comme contrôle de cohérence qui n'exerce pas la garde), écrire en toutes lettres que CR-08 n'est gardé que par les tests unitaires nommés et par D-57 (ouverte) pour le cas de la réadmission, et durcir E-28 (le message d'échec attendu ne doit pas contenir « trop lâche » comme détecté).

**I-3. Le classement des 71 survivants de mutation est trop indulgent et laisse des branches de règle sans cas invalide.**
Le rapport du producteur range les survivants parmi des branches « défensives » ou déjà couvertes ; environ 50 sur 71 sont en fait tuables (liste au §5), dont des gardes qui comptent pour le lot : frontière du plafond de 90 s dans E-20 (M6 de ce relecteur survit), conditions isolées de `cannot_detect` dans E-28, famille requise, pont d'horloge, sha256 tiers, task et batch du .md et du résultat. La règle « chaque règle a au moins un cas invalide » est satisfaite à la lettre mais pas branche par branche, et le score (92,9 %) est sensiblement sous celui de T2 (96,7 %), sans tour de correction.
Correction : ajouter un cas invalide par branche tuable (sondes 901-904 en point de départ), classer explicitement les ~20 survivants non tuables (équivalents, lignes de rapport), et reconsigner le score.

### Mineur

- **m-1.** Q-01 est « direct » (INS-04, journal) alors que le doc admet qu'aucune ligne de journal ne marque l'appel et qu'il est « reconstitué » (EXP-05.md l. 109 et 124). Passer l'observabilité à `bracket` ou dire quelle ligne le donne.
- **m-2.** Fenêtres non énumérées ; à déclarer au moins comme restes : (a) la lecture `observe_handshake` dans `install_candidate` après l'acquittement de la pose (`transaction.rs` 974), encore avec une garde sans génération ; (b) une destruction pendant `guard.roll_back().await` (la garde étant encore armée, `Drop` relance un second rollback, sans effet par propriété) ; (c) la lecture `observe_peer` de `reclaim_restored` après chaque restauration réussie, qui est une requête netlink de plus (G-08 ne la cite pas) et donc un point de comptage pour l'étalonnage S-02.
- **m-3.** `TPR-01` (« deux requêtes par appel ») repose sur `netlink-packet-generic` 0.5.0, source ni listée ni hachée dans `third_party_reads` ; `netlink-packet-wireguard` 0.5.1 n'est citée que dans PC-02. Ajouter les deux, version et sha256, ou dire que le fait est tiré de defguard seul (ce que le code de defguard permet de lire, mais pas la valeur initiale 0).
- **m-4.** Détails de l'injecteur à poser dans PC-02 ou §2.6 : `strace --inject` ne choisit l'occurrence que par rang (`when=`), pas par contenu de requête (le doc dit « identifier par le contenu » : c'est l'étalonnage qui le fait, et l'essai est écarté si l'appel visé n'est pas la pose, ce qui est écrit mais devrait être explicite) ; `send` et `recv` du socket netlink sont des appels `sendto` et `recvfrom` à nommer ; la portée de ptrace (Yama `ptrace_scope`, durcissement de l'unité systemd) n'est pas relevée.
- **m-5.** E-31 ne recouvre que le .md ; `result-EXP-05.yaml` est aussi produit par `gen_md_05.py` mais seulement contrôlé par E-14 (cohérence), pas par régénération. Mon exécution du générateur le reproduit à l'octet : ajouter la comparaison, ou dire que le résultat n'est pas régénéré.
- **m-6.** `verdict_case` accepte qu'un cas déclenche des règles supplémentaires tant que la règle nommée et ses messages sont là (tous les cas « lot » déclenchent E-31 en plus, INV-05-245 déclenche aussi E-24). Acceptable, mais un cas qui ne tient que grâce à une règle voisine ne serait pas détecté ; un `expect_only` optionnel suffirait pour les cas critiques (E-24, E-26, E-30).

## 8. Avis sur 4a, 4b, 4c

- 4a : tient pour le code ; écart de contrat (formulation §11.3 l. 1782 / IFC-11.c6), gravité modérée à faible (fail-closed D-26, limite connue déjà écrite) ; à traiter comme précision du contrat, pas comme défaut du code.
- 4b : tient ; la ligne est émise avant `abandon` et dans tous les cas où il ne fait rien ou échoue ; LQ-05-02 est bien traitée comme borne basse ; il manque la conséquence sur l'ordre en W2 (I-1).
- 4c : confirmé (commit 320e328e) ; c12 est déjà dans les listes « à réexaminer » de CORRECTIONS.md (l. 88, l. 126), donc suivi existant.
