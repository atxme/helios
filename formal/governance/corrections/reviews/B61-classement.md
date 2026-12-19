# B61 — Revue du classement (24 fiches : 20 classées, 4 nouvelles)

- Relecteur : Claude Sonnet 5.5 (distinct de l'auteur du classement)
- Date : 2026-12-18
- Base : `bdb4778e` (`docs/verification-formelle-v5`, worktree `~/helios-wt/fix-formal-lot5`, lecture seule) ; classement relu dans `~/.cache/helios-formal/b61/classification.diff` (diff non commité de `formal/governance/corrections/fixes.yaml`). `check_corrections.py` passe sur cet état (60 fiches, 20 `classe`, 3 `escalade`, 8 `clos`, 0 erreur).
- Fiches relues : D-01, D-05, D-08, D-10, D-12, D-16, D-17, D-18, D-19, D-20, D-22, D-24, D-26, D-30, D-31, D-40, D-43, D-51, D-32-contrat, D-39-contrat (classées) ; D-55-contrat, D-42-contrat, D-42-contrat-ancres, D-56 (nouvelles).
- Références : METHODE.md (« Règle de classement », « Escalade obligatoire », « Règle dure »), NEGOCIATION-DE-CLE-V5.md (V5), ROTATION-CERTIFICATS.md (ROT), ADR-005, AGENTS.md (« Key negotiation », « Identity, trust and crypto », ordre de précédence ADR > code > spécifications), AUD-08-gateway.md, AUD-08-orion.md, CORRECTIONS.md, `facts-gateway.md` et `facts-orion.md` (relevés revérifiés, non pris pour acquis).

Les numéros de ligne du contrat et du code sont ceux de `bdb4778e`. `H` = `crates/heliosd/src/key_negotiation/`, `A` = `crates/aether-key-negotiation/src/`, `O` = `crates/orion-core/src/`. Les lignes de contrat citées dans les fiches ont toutes été relues ; une seule étiquette de section est fausse (D-16) et une est non standard (D-01, `crates:3173`).

Lecture d'ensemble. Le classement est dans l'ensemble sérieux : aucune fiche `contrat` n'affaiblit une propriété, la règle dure est respectée par le validateur, et les faits de code cités sont exacts sur les points relus. Trois points demandent une décision ou une correction de la fiche : D-17 (la condition de la fiche est remplie, il faut `code+contrat`), D-08 (la correction décrite ne peut pas être écrite telle quelle, la garde est armée avant la réservation), D-39-contrat (le renvoi au §11.5 ne couvre qu'une partie du cas). Un risque transverse : D-01 et D-56 sont liés ; D-01 ne doit pas être rédigé avant que D-56 soit tranché, ou alors seulement sur le périmètre qui n'en dépend pas.

Sur les déclencheurs d'escalade : plusieurs fiches `contrat` ou `code` touchent un invariant d'`AGENTS.md` (« Key negotiation ») en l'appliquant au texte (D-01, D-05, D-08, D-19, D-24, D-26). J'ai lu « touche un invariant » comme « modifie l'invariant ou le relâche », non comme « s'y réfère ». Sous cette lecture, aucune de ces fiches n'est une escalade manquée. Si le responsable retient la lecture littérale, presque tout le lot serait à escalader : c'est une décision de méthode à lui signaler, pas un défaut de fiche.

---

## D-01 — Preuve de handshake : séquence monotone du *watcher* (résiduel)

**Verdict : classement validé avec réserves**

### Constats

1. **`contrat` est l'exemple même de la méthode.** Le *watcher* de V5 l. 1626-1630 n'existe pas : `PeerStatus.last_handshake` est un `Option<SystemTime>` (`crates/helios-wireguard/src/lib.rs:179`), aucune séquence ni *watcher* dans `helios-wireguard`, l'orchestrateur ou `H`. La comparaison réelle porte sur la valeur brute (`H/protocol.rs:594-598`, `after > before`). La séquence est répétée en V5 l. 2362-2367 et en l. 3173 : les clauses de la fiche sont complètes.
2. **Lignes de contrat exactes** : l. 1606-1608 (étape 3), 1617-1630, 2321-2322 (« Immédiatement avant la mutation », périmé depuis ETAT-03 : la référence est lue après la pose, `H/transaction.rs` `install_candidate` puis `observe_handshake`, relu), 2362-2367. ADR-005 l. 892-897 confirmé (preuve bilatérale, aucune séquence).
3. **`weakens_guarantee: false` est juste** pour la sécurité : rien ne fabrique une valeur postérieure sans handshake. La perte est une vivacité (recul d'horloge : faux négatif, rollback sûr), déjà admise par l. 1629-1630. Aucun déclencheur d'escalade ne s'applique au remplacement de la séquence par la valeur brute.
4. **La clause « `crates:3173` » est mal étiquetée.** La l. 3173 est dans le §22 (« Correspondance avec le code »). Écrire `§22:3173`.

### Réserves (changements requis dans la correction)

- **La rédaction décrite est propre à la gateway.** « Valeur brute strictement postérieure à une référence lue après l'acquittement de la pose, sous le verrou du slot, avant de répondre » décrit `install_candidate`. Mais V5 l. 2360-2363 (§13 étape 8, côté Orion) est dans la même clause : Orion lit sa référence **avant** `up` (`O/backend/negotiation.rs:579-584`, `candidate_going_up` puis `up`), parce que la gateway a déjà posé le candidat avant de répondre. Écrire « référence lue après la pose » pour Orion serait faux. La correction doit rédiger les deux côtés séparément.
- **Dépendance à D-56.** La fiche dit à raison de ne pas écrire qu'une valeur non nulle quelconque prouve. Elle doit en plus dire dans le texte corrigé que le cas « référence absente » reste régi par la décision de D-56, pour que la correction de D-01 ne passe pas pour une règle de l'état initial. Ordre recommandé : D-56 tranché, puis D-01 rédigé ; sinon D-01 se limite à retirer la séquence et à corriger l. 2321-2322.
- Observation (non requise) : côté gateway, le cas « référence absente » est probablement sain par l'argument d'ETAT-03 lui-même (référence lue **après** la pose, `H/protocol.rs:596`, lecture en direct par `observe_peer_handshake`, `crates/heliosd/src/orchestrator/observation.rs`, qui n'est pas un instantané du sondage de 10 s). Voir D-56.

---

## D-05 — Génération incrémentée au commit

**Verdict : classement validé**

### Constats

1. **Contradiction réelle.** V5 l. 1537-1538 (« incrémentée avant toute mutation logique de son slot ») contre l. 1612-1613 (« sans changer la génération »). Le passage `preparing` vers `committed` est une mutation du slot.
2. **Le code et l'invariant suivent l. 1537.** Réservation : `H/protocol.rs:250-262` (génération + 1, avec refus si la transition terminale ne tient pas) ; commit : `slot.generation = next_generation` (`H/protocol.rs:726`, précédé du contrôle `slot.generation != generation` l. 685). AGENTS.md (jetons de propriété) et ADR-005 l. 899-904 appuient l'incrément. Retirer l'incrément au commit affaiblirait le jeton de propriété ; `contrat` est donc la seule direction admissible.
3. `weakens_guarantee: false` juste ; rien sur le fil. Clauses exactes (l. 1537-1538, 1612-1613, 1604, 1593-1594).

### Changements requis

Aucun. À la rédaction, ne pas toucher la phrase de la priorité 5 (l. 1593-1594) : elle garde son sens (le rollback ne s'exécute qu'avant le commit, donc à génération réservée).

---

## D-08 — Rollback « même génération et même transaction »

**Verdict : classement validé avec réserves** (la disposition `code` tient ; la correction décrite n'est pas réalisable telle quelle)

### Constats

1. **`code` est défendable et évite le biais.** Le texte (V5 l. 1593-1594) est clair et cohérent avec ADR-005 l. 901-904 et AGENTS.md (« stale generations must not mutate newer state »). Le code compare transaction et challenge (`H/transaction.rs:679-727`, filtre `*owner == transaction_id && *reserved_by == server_challenge`) et aucune génération. L'équivalence « par construction » est une lecture, sans test. Réécrire le contrat en identité aurait été le biais que la méthode écarte ; la fiche l'écarte.
2. **La correction décrite (« le garde de rollback porte la génération réservée et `abandon` la compare ») ne peut pas être écrite telle quelle.** La garde est armée **avant** `prepare` (`A/server.rs:538-544`, commentaire « Armed before `prepare`, not after it ») ; la génération n'est réservée que dans `prepare` (`H/protocol.rs:250-262`) et n'en sort pas (`PreparedNegotiation` n'a que `response` et `confirmation_timeout`, `A/server.rs:132-135`). À l'armement, la génération est inconnue. Pour que la garde la porte il faut : un champ dans `PreparedNegotiation` ou une cellule partagée remplie par `prepare`, un paramètre de plus au trait public `NegotiationHandler::rollback` (`A/server.rs:~184`), et mettre à jour ses trois implémentations (`H/protocol.rs:7`, `O/key_negotiation/tests/targeting.rs:108`, `A/tests/fixtures.rs:278`). La fenêtre « future détruite pendant `prepare`, après la réservation et avant le retour » n'a toujours pas de génération connue de la garde : il faut dire ce que `abandon` y fait (comparer seulement quand la génération est connue, sinon identité par challenge, justifier).
3. Les appels internes d'`abandon` dans `prepare` (`H/protocol.rs` échecs RNG, matériau, signature, pose) connaissent la génération locale : ils peuvent la passer sans difficulté.
4. Pas de fil, pas de compatibilité entre versions (crates internes du même espace de travail) : aucun déclencheur d'escalade. `weakens_guarantee: false` juste.
5. **Test.** « Une génération différente rend le rollback no-op » n'est pas atteignable par le chemin nominal (l'identité implique la génération). Il faut un test unitaire d'`abandon` qui construit l'état (même transaction, même challenge, génération différente).

### Changements requis

- Réécrire la correction : génération obtenue au retour de `prepare` (champ ou cellule), traitement explicite de la fenêtre avant retour, liste des fichiers touchés (`A/server.rs`, `A/transaction.rs`, `H/protocol.rs`, `H/transaction.rs`, les deux jeux de tests).
- Noter que c'est du durcissement par comparaison explicite d'un invariant aujourd'hui tenu par construction ; le test doit exercer `abandon` directement.

---

## D-10 — Consommation du challenge avant la décision d'acceptation

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts.** Le challenge est une `Option` locale de la tâche de connexion, consommée par `issued.take()` dans `consume_challenge` (`A/server.rs:~690-708`) dès la lecture de la première `Request` (`A/server.rs:469-481`), avant `request.validate()`, avant le contrôle clé-admise et avant `prepare`. Tout refus ultérieur ferme la connexion ; le challenge est donc détruit même sur refus (règle 7 tenue, V5 l. 930-931). Aucun second porteur. Usage unique et atomicité tenus (V5 l. 923-926 : « deux requêtes concurrentes… ne peuvent pas être acceptées toutes les deux » reste vrai).
2. **`contrat` est défendable** : la règle 5 (consommé « au moment où la gateway accepte », l. 923-926) et la règle 7 (tout refus détruit le challenge) se lisent en tension ; le code est plus strict que la règle 5. `weakens_guarantee: false` est juste pour l'anti-rejeu (§17.1 l. 2698).
3. **Réserve sur l'ADR.** ADR-005 l. 816-819 dit « consommés atomiquement **à l'acceptation** ». Réécrire le contrat en « à la lecture de la première requête » s'écarte de la lettre de l'ADR. La fiche dit que l'ADR est « satisfait a fortiori », ce qui est un raisonnement correct, mais AGENTS.md exige de ne pas trancher en silence entre le code et un ADR accepté. À l'inverse de D-31, la fiche ne signale pas l'écart de libellé au responsable. Je ne classe pas cela en escalade (anti-rejeu non affaibli, rien sur le fil), mais l'écart doit être **signalé** et non passer inaperçu.
4. **Le point 12 de §13 (l. 2298-2299) dit « sous le même sérialiseur que la décision ».** La consommation du challenge n'est pas sous le sérialiseur par pair : elle est locale à la connexion. La réécriture ne doit pas laisser croire que la consommation est sérialisée avec la réservation ; elle doit dire que la réservation de génération reste sous le sérialiseur et que le challenge, propre à la connexion, n'a qu'un seul porteur.
5. **Ordre des contrôles de §13 étape 4.** Le challenge devient le premier contrôle effectif (avant la forme du point 1). Cela change l'ordre normatif des douze points et le code d'erreur public d'une requête cumulant deux défauts (`rejected` au lieu de `protocol`). La fiche l'a vu (« seul effet visible ») ; la correction doit réordonner la liste, pas seulement les points 5 et 12.

### Changements requis

- Ajouter à la fiche une phrase d'écart d'ADR (libellé « à l'acceptation » ; intention d'usage unique préservée) et la signaler au responsable.
- La rédaction doit réordonner les points de l'étape 4 et ne pas attribuer le sérialiseur par pair à la consommation du challenge.

---

## D-12 — Relecture de la confiance après l'authentification de la requête

**Verdict : classement validé**

### Constats

1. **Contrat muet, relevé exact.** Aucune clause de V5 §3.3 (l. 470-486), §3.4 (l. 497-545), §11.1 (l. 1570-1581) ni §11.2 ne dit à quel instant la confiance est relue. Code : requête évaluée une fois (`H/protocol.rs:87`, 169-172), signature de confirmation vérifiée contre la clé PQ mémorisée dans la transaction, deux `settle_admission` au commit (`H/protocol.rs:633, 680`) qui ne relisent que l'appartenance à `network.peers`. Un certificat client expiré ou révoqué pendant les 45 s peut donc committer.
2. **L'escalade est fondée** : deux lectures plausibles (fenêtre acceptée, ou relecture au commit) avec un impact sur la sécurité (section « Identity, trust and crypto »), aucune clause ni ADR pour trancher. `weakens_guarantee: true` est cohérent (écrire la fenêtre relâcherait ce que le lecteur suppose) et satisfait la règle dure du validateur. Escalade non abusive.
3. Le silence n'est pas une des quatre conditions de `contrat` ; la fiche ne l'a pas forcé en `contrat`. Bien.

### Changements requis

Aucun.

---

## D-16 — État `preparing` sans champ « délai » ni « événement différé »

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts.** `SlotState::Preparing` ne porte ni échéance ni récupération mémorisées (`H/transaction.rs:82-97`). `clear_slot` ignore `Preparing` (l. 962) et `reclaimable` ne retient que `Committed` (`H/transaction.rs:1048-1051`) ; sondage toutes les 10 s (`H/server.rs` `RECLAIM_POLL`). Après un rollback, l'état restauré n'est donc ré-évalué qu'au sondage suivant (au plus 10 s) : l'écart avec « s'appliquent immédiatement » (V5 l. 1587-1589) est réel.
2. **`code+contrat` est bien raisonné.** Écrire un délai de 10 s au contrat relâcherait « immédiatement » (règle dure) ; la fiche l'écarte. Les deux parties sont réalisables : (code) à la fin d'`abandon`, évaluer l'âge et le volume du slot restauré et clore par `clear_slot` si dus ; (contrat) ramener la colonne « données minimales » (l. 1563) à l'observable.
3. **« Nouvel instant de pose » (l. 1588) est bien l'instant de pose du candidat** : `installed_at: transaction.posed_at` (`H/protocol.rs:~714-720`) et V5 l. 1927 « depuis la pose du candidat ».
4. **Erreur d'étiquette de section.** La fiche cite `§12.2:1927-1928`. Les l. 1927-1928 sont dans le **§12.3** (« Politique de renouvellement », l. 1895-2079), non dans le §12.2 (l. 1836-1894). Corriger `clauses`.

### Changements requis

- Corriger `§12.2:1927-1928` en `§12.3:1927-1928`.
- Pour la partie code, préciser que la ré-évaluation immédiate couvre aussi le cas où l'état restauré est `Committed` dont la durée de 24 h ou le volume sont dépassés, et prévoir le test correspondant.

---

## D-17 — `peer remove` appris paresseusement

**Verdict : classement refusé en l'état** (la condition de la fiche est remplie : reclasser en `code+contrat`)

### Constats

1. **L'ordre prescrit est inobservable, comme la fiche le dit** : la commande retire le pair du plan de données (`sync_peers`, `crates/heliosd/src/orchestrator/commands.rs:~286-296`) avant de publier la configuration (`*shared_network.write().await = *new_cfg`, l. 341), dans la même boucle que les écritures de PSK ; le slot ne l'apprend que par `settle_admission`. Cette partie relève bien du contrat.
2. **La fenêtre de réadmission existe (vérifié au code).** `settle_admission` n'est appelé que (a) en tête de chaque section qui agit sur un slot (`H/protocol.rs:192, 633, 680` ; `H/transaction.rs:688, 800, 889, 940`) et (b) par le balayage `revoke_unadmitted` toutes les 10 s (`H/transaction.rs:988`, `H/server.rs:201`). Rien ne notifie le slot lorsque la configuration est publiée (`commands.rs:341` n'appelle rien de la négociation). Scénario : un pair est retiré puis réadmis par deux `LoadNetworkConfig` successifs en moins d'un cycle de balayage, sans négociation concernant ce pair entre les deux. Le slot n'est jamais passé par `Revoked`. À la réadmission, `settle_admission(admitted = true)` sur un slot non révoqué ne fait rien (`H/transaction.rs:~345-355`, branche `(true, true)` seulement si le slot est `Revoked`). Le slot garde donc son ancien état (`Committed` de l'ancienne admission, son `installed_at`, sa `bytes_baseline`) et le cache `static_psks` garde l'ancienne baseline (effacé seulement dans `settle_admission`, `H/transaction.rs:533-535`). C'est exactement ce que V5 l. 1553-1554 interdit : « Une réadmission ne réutilise jamais la baseline de l'ancienne admission ». Conséquences plausibles : une négociation statique de la réadmission reçoit l'ancienne baseline PSK statique ; un `release` ou un récupérateur appliqué à l'ancien propriétaire `Committed` sur un pair recréé. Aucun test ne couvre ce chemin.
3. **Le contrat est clair sur ce point** (l. 1553-1554) et cohérent avec l'ADR-005 l. 901-904 : le code s'en écarte, ce qui est la définition de `code`. La partie « ordre » reste `contrat` : d'où `code+contrat`.
4. Pas d'escalade : la correction (rendre la révocation visible du slot à la publication de la configuration, ou détecter un changement d'admission à la réservation) applique une clause existante, ne l'affaiblit pas, n'a pas d'effet sur le fil. `weakens_guarantee: false` reste juste.

### Changements requis

- Reclasser en `disposition: code+contrat`. Réécrire la rationale : le fait « fenêtre existe » est établi par lecture (aucun appel de révocation à la publication de configuration ; `settle_admission` n'est atteint qu'au début d'une section ou au balayage), non par test.
- Correction de code à décrire : au minimum, appliquer `settle_admission` pour les pairs retirés au moment où la configuration est publiée, ou faire échouer la réadmission d'un slot non révoqué ; test : retrait puis réadmission sans passage intermédiaire par le balayage, vérifier slot vidé et baseline statique effacée.
- Contrat : écrire l'ordre réel (retrait du plan de données, puis révocation du slot à la première section ou au balayage) **et** l'invariant que la réadmission ne réutilise pas l'ancienne baseline, qui devient vérifiable.

---

## D-18 — Verrou global au lieu d'un sérialiseur par clé

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts** : un seul `Arc<Mutex<TransactionState>>` pour tous les pairs (`H/transaction.rs:393`), tenu pendant l'écriture backend (`install_candidate`, `write_then_record`). La clé de sérialisation vient du pair authentifié par mTLS (`A/server.rs:346-349, 515-527`, `H/protocol.rs:87`).
2. **`contrat` tient** : V5 l. 1573-1574 admet « un acteur ou un verrou » ; seule la lettre « par clé » (l. 1570, 2301-2302) est plus étroite ; l'ADR (l. 899-901) dit « le même sérialiseur ». Le verrou global est une exclusion plus forte, pas un affaiblissement. Passer à un verrou par pair aurait touché « preserve existing serialization » (AGENTS.md) : écarté à bon droit.
3. **Réserve sur la rédaction.** L. 2301-2302 porte le contenu de sécurité : « jamais par une valeur choisie avant authentification ». « Un sérialiseur couvrant au moins la clé du pair » ne doit pas faire disparaître cette contrainte d'origine de la clé ; la rédaction doit garder les deux. Le blocage inter-pairs pendant les écritures backend est un effet de disponibilité qu'il est honnête de noter, sans l'ériger en exigence.

### Changements requis

Garder la phrase d'origine de la clé (pair authentifié par TLS) dans la nouvelle formulation de §13 l. 2301-2302.

---

## D-19 — `preparing` dès la réservation

**Verdict : classement validé**

### Constats

1. **Contradiction réelle.** V5 l. 1566-1568 et la colonne « Slot » de l. 1563 (« candidat posé ») contre l. 1553-1556 (« À la réservation d'une préparation »), l. 205-209 (« machine d'état générationnelle… état `preparing`, réservation de la génération sous le verrou ») et AGENTS.md (« Reserve generation + `preparing` atomically before candidate installation »).
2. **Faits de code exacts** : réservation et passage à `Preparing { install_attempted: false }` sous le même verrou (`H/protocol.rs:297-326`) ; `install_attempted = true` posé avant l'écriture (`H/transaction.rs:826`) ; `abandon` écrit toujours `previous_psk` (`H/transaction.rs:731-762`).
3. L'invariant d'AGENTS.md impose le comportement du code ; `contrat` est la seule direction. `weakens_guarantee: false` juste.
4. Remarque (non requise) : « écriture idempotente » est vraie tant que `previous_psk` (lu dans la configuration à la réservation) n'a pas changé ; la rédaction peut dire « réécrit le PSK précédent » sans le qualifier d'idempotent.

### Changements requis

Aucun.

---

## D-20 — Pair à PSK statique : état initial

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts.** `PeerSlot::default` est `Empty` (`H/transaction.rs:269-277`) ; `ConfiguredStatic` n'est posé qu'au commit statique (`H/protocol.rs:716`) ; le PSK statique de configuration est dans le cache `static_psks` construit au démarrage (`H/server.rs:42-57`). Le contrat suppose l'état initial (l. 1561, 1586, 1613, 1842-1843 « revient ensuite à `configured_static` », 1873-1875) sans dire comment il est posé : `contrat` est admissible (état initial non décrit, texte périmé par omission, pas d'écart de sécurité : `release`, `clear_slot` et le récupérateur traitent `Empty` et `ConfiguredStatic` de la même façon, `H/transaction.rs:~955`).
2. **Réserve.** La définition de `configured_static` (l. 1561 : « PSK statique de configuration, sans propriétaire transactionnel ») est claire ; le code l'applique à « a commit statique » seulement, et la console affiche `Empty` pour un pair qui a pourtant un PSK statique configuré (`H/telemetry.rs:100-103`). La fiche écarte une correction de code pour ne pas changer la projection de la console : c'est un argument de coût, non de contrat. Écrire « tout slot naît vide » ne doit pas faire dire à la ligne `empty` (« vide », l. 1560) qu'aucun PSK n'est en place : un pair à PSK statique dans un slot `empty` a bien un PSK au plan de données. Les l. 1842-1843 (« revient ») doivent être reformulées aussi, pas seulement l. 1873-1875.
3. Aucun déclencheur d'escalade ; `weakens_guarantee: false` juste.

### Changements requis

Reformuler aussi l. 1842-1843 ; ne pas écrire que `empty` implique l'absence de PSK ; dire dans la rationale que la projection console `Empty` pour un pair statique non encore négocié est un fait connu et assumé.

---

## D-22 — Mode de simulation (dry-run) sans handshake

**Verdict : classement validé**

### Constats

1. Le contrat ne traite pas le dry-run (aucune mention) ; AGENTS.md (l. 113, « Never fall back silently to simulation/dry-run » ; l. 200 sur la non-validation matérielle) et `docs/testing/TESTING.md` (« Le dry-run ne prouve rien du plan de données ») cantonnent ce mode au développement.
2. **Fait exact** : `DryRunBackend::new()` ne rapporte jamais de handshake (`crates/helios-wireguard/src/dryrun.rs`, `last_handshake: now` avec `now = simulate_handshakes.then(...)`) ; `with_handshakes()` n'est appelé qu'en test (`crates/heliosd/src/orchestrator/tests.rs:620`). `(_, None) => false` (`H/protocol.rs:595`) : aucune confirmation ne commit en dry-run. La garantie « jamais de commit sans preuve » est renforcée.
3. `pas_un_ecart` / `clos` est conforme à `check_corrections.py` (`clos` réservé à `sans_objet`, `pas_un_ecart`, `retire`) et au précédent de D-45 (B60). Aucune correction n'est écrite dans le contrat pour un mode de développement : pas de biais.

### Changements requis

Aucun.

---

## D-24 — Liste fermée des causes de rollback

**Verdict : classement validé**

### Constats

1. **Contradiction réelle** : V5 l. 1638-1644 (« tout échec avant que l'étape 5 ait produit une signature valide… déclenche le rollback ») contre l. 1660-1670 (« si, et seulement si » et huit causes).
2. **Faits de code exacts** : l'échec RNG, de matériau, de signature de réponse et de pose appellent `abandon` avant de rendre l'erreur (`H/protocol.rs:~340-452`) ; côté confirmation, tout `Err` avant la signature passe par `guard.roll_back()` (`A/server.rs:595, 623`) ; la garde détruit aussi sur abandon de future (`A/transaction.rs:~114-139`) ; après la signature, aucun rollback (D-25 corrigé). Restreindre le code à la liste fermée laisserait un candidat posé sans rollback, contraire à AGENTS.md (« Rollback must survive… »).
3. `contrat` : on élargit §11.3 à « tout échec avant la signature, liste indicative ». C'est un renforcement de ce que garantit le texte, pas un affaiblissement. Remarque de détail : « slot déplacé » est dans la liste de la rationale, mais dans ce cas le rollback est un no-op (V5 l. 1593-1594) ; la rédaction ne doit pas dire que le slot est restauré dans ce cas.

### Changements requis

Aucun (la remarque ci-dessus est à respecter à la rédaction).

---

## D-26 — Échec de la restauration backend : pair réservé sans reprise

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts.** Si l'écriture de restauration échoue, `abandon` laisse le slot `Preparing`, le pair dans `peers` et l'enregistrement `active` (`H/transaction.rs:~679-790`, journal « peer remains fail-closed… ») ; la garde désarme quand même (`A/transaction.rs:~98-106`, `roll_back` rend `()`) ; `prepare` refuse tant que `peers` contient le pair (`H/protocol.rs:~210-218`) ; `clear_slot` (l. 962) et `reclaimable` ignorent `Preparing` ; sorties : retrait du pair (qui passe par `Revoked`), puis réadmission, ou redémarrage.
2. **Le silence n'est pas une des quatre conditions de `contrat`.** Le contrat est muet (§11.3 l. 1672-1677 parle du backend, pas d'un rollback qui échoue) ; aucun ADR ne tranche. Le classement tient sur l'antécédent de `CORRECTIONS.md` l. 131 (« D-26 reste un choix prudent à écrire au contrat ») : c'est une décision déjà prise, à citer comme telle dans la fiche plutôt que de laisser croire que la règle de classement suffit. Pas un déclencheur d'escalade net : l'impact est une indisponibilité d'un pair (échec fermé), non une garantie de sécurité relâchée.
3. **La rationale dit « aucun PSK incertain n'est utilisé » : c'est inexact.** Le plan de données peut porter le candidat ou l'ancien PSK, état inconnu ; le code le dit lui-même (« safe because that is exactly what the data plane carries »). Ce qui est vrai : le slot ne décide plus rien (aucune pose, aucun commit, aucune récupération) tant que le pair n'est pas libéré. C'est cela qu'il faut écrire.
4. Le texte ne doit pas présenter comme normatif qu'un pair reste bloqué : il consigne une limite connue (pas de reprise automatique) et les sorties réelles.

### Changements requis

- Citer `CORRECTIONS.md` l. 131 comme fondement ; corriger la phrase « aucun PSK incertain n'est utilisé ».
- Rédiger le §11.3 comme limite connue, avec les sorties (retrait puis réadmission, redémarrage) ; ne pas promettre la reprise.

---

## D-30 — Repos de 10 s dû dès `install_attempted`

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts.** `install_attempted = true` est posé avant l'écriture (`H/transaction.rs:826`, doc l. 86-97) ; `abandon` arme `resting_until = now + 10 s` si `install_attempted` (l. 747-757) ; `prepare` refuse pendant le repos (`H/protocol.rs:~219-228`). Test : `a_rolled_back_candidate_rests_the_peer`.
2. **Deux lectures de « après installation »** (V5 l. 1675-1677, 757, 793-796). La lecture du code est la plus protectrice et celle qui sert la raison écrite (l. 793-796 : empêcher l'oscillation par une identité volée). La lecture inverse affaiblirait le §4.5 : écartée à bon droit. `weakens_guarantee: false` juste ; aucune escalade.
3. **Réserve de forme.** L'ADR est muet (`adr: []`) : la fiche ne peut donc pas relever de « l'ADR tranche dans le sens du code ». Le fondement est le texte lui-même (la raison de l. 793-796) et le principe de la règle dure (retenir la lecture la plus forte quand deux lectures coexistent). Le dire explicitement.
4. Nuance : `install_attempted` devient vrai aussi quand l'installation échoue très tôt avec un état connu ; le repos est alors dû sans nécessité, mais c'est une pénalité conservatrice, non un affaiblissement.

### Changements requis

Fonder la rationale sur l. 793-796 et la règle dure, non sur l'ADR ; noter la nuance du point 4.

---

## D-31 — « deux secondes » (§11.4) contre « onze secondes » (§12.5)

**Verdict : classement validé**

### Constats

1. **Contradiction réelle** entre V5 l. 1686-1687 et l. 2191-2196, le second amendant explicitement le premier ; le §4.5 (l. 757) et le §11.3 (l. 1676-1678) arment dix secondes de repos : une reprise plus tôt est refusée par construction.
2. **Code** : `KEY_NEGOTIATION_RETRY_DELAY = 11 s` (`O/backend/negotiation.rs:42`), `KEY_NEGOTIATION_ATTEMPTS = 3` (l. 33). Passer à deux secondes ferait échouer les tentatives suivantes.
3. **ADR-005 l. 377-378** porte le chiffre périmé et la fiche le signale sans le modifier : conforme à AGENTS.md (écart signalé, pas tranché en silence). Un ADR ne se réécrit pas dans un lot de contrat.

### Changements requis

Aucun. Le signalement de l'ADR doit figurer dans le rapport de lot pour le responsable.

---

## D-40 — Ordre release, démontage, zéroïsation

**Verdict : classement validé**

### Constats

1. **Trois formulations, deux ordres** relues : §7.5 l. 1134-1135 (« zéroïse sa copie et démonte »), §12.2 l. 1857-1860 (« avant le démontage… puis la zéroïsation locale », ambigu), §17 l. 2981-2982 (« démontage et zéroïsation »). ADR-005 l. 1061-1063 (« puis zéroïse et démonte ») tranche dans le sens du code : `contrat` conforme à la règle.
2. **Code revérifié** : `disconnect` (`O/backend/controller.rs:703-718`) passe le reçu `InstalledNegotiation` par valeur à `release_installed_psk`, qui le consomme dans `release_receipt` (l. 253-290) ; le `ClientProfile` de `data_plane` (PSK en place) est détruit à la sortie de la fonction, donc avant `self.backend.down(...)` (l. 718). Ordre effectif : release, destruction de la copie du reçu, démontage.
3. Aligner sur « zéroïse puis démonte » n'affaiblit pas §16 (effacement plus tôt). L'effacement des copies tenues par la bibliothèque WireGuard n'est pas en cause et la fiche le dit. `weakens_guarantee: false` juste.

### Changements requis

Aucun. Lors de la rédaction, ne parler que de « sa copie » (celle d'Orion), comme le §7.5.

---

## D-43 — Promotion d'identité avant un renouvellement dans le tunnel

**Verdict : classement validé**

### Constats

1. **Faits de code exacts.** `prepare_for_profile_via` appelle `identities.prepare_for_profile(profile)` (promotion échue) avant de lire l'état de confiance à un seul instant ; la fonction sert la négociation hors tunnel et le renouvellement dans le tunnel (`O/key_negotiation.rs:~1178-1198`).
2. **Justification solide.** ROT l. 3842-3849 limite la règle à « avant chaque négociation pré-WireGuard » ; V5 §12.3 l. 1938-1941 exige un renouvellement à `activation_at` qui présente la nouvelle identité (l. 1955-1957 : « le renouvellement automatique se négocie dans le tunnel »). Sans la promotion, ce renouvellement présenterait encore l'ancienne feuille : la règle étendue est une condition de ce que le contrat exige déjà, non une réécriture pour coller au code. `contrat` (précision) est acceptable ; `pas_un_ecart` l'aurait été aussi mais laissait le trou dans ROT.
3. Rien d'affaibli : la promotion est locale (horloge et état), sans changement de racine de confiance. ROT l. 3061-3062 cité exactement.

### Changements requis

Aucun.

---

## D-51 — Tunnel mort et `release` (§7.5)

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts.** `release_for_profile` enveloppe toute la tentative dans `RELEASE_TIMEOUT = 2 s` (`O/key_negotiation.rs:~1289-1321`) ; l'adresse hors `AllowedIPs` ou absente est refusée avant toute signature ; aucun repli vers le port public ; l'échec est journalisé puis `disconnect` continue (`controller.rs:703-718`). Aucun contrôle de fraîcheur du handshake avant le `release`.
2. **`contrat` tient, mais la justification est surestimée.** La fiche écrit que l'ADR (ADR-005 l. 1064-1066) « tranche pour la seconde » lecture. Le texte de l'ADR dit qu'un tunnel déjà mort retombe sur la récupération à 300 s sans bloquer la déconnexion ni réactiver le `release` public ; il est compatible avec les deux lectures (détecter d'avance ou tenter et échouer). Le vrai motif de classement est que la lecture A (détection préalable) exige un seuil de fraîcheur que le contrat ne donne pas : l'exigence est inobservable en l'état (condition `contrat` « exige une chose inobservable »). L'ADR conforte, il ne tranche pas.
3. Sécurité : un `release` envoyé dans un tunnel mort ne fuit rien (adresse routée, pas de repli, échec borné à 2 s). Aucune escalade ; `weakens_guarantee: false` juste.

### Changements requis

Corriger la rationale : motif principal = absence de seuil donc exigence inobservable ; ADR cité comme compatible. Ne pas écrire que l'ADR tranche.

---

## D-32-contrat — Annonce de `Up` et fermeture QUIC (§13 étape 9)

**Verdict : classement validé**

### Constats

1. **Seul le §13 est en décalage.** V5 l. 2375-2376 (« déclare `TunnelState::Up`, puis ferme la connexion ») et le diagramme l. 2238-2239 placent `Up` avant la fermeture ; §7.4 l. 1070-1071, §12.1 l. 1771-1772 et ADR-005 l. 763 ferment juste après la vérification.
2. **Code** : `ClientSession::confirm` envoie la confirmation, lit et vérifie le commit, ferme (`b"negotiation committed"`), puis rend le commit (`A/client.rs:40-85`) ; `TunnelState::Up` est annoncé ensuite (`O/backend/negotiation.rs:364`). Ordre effectif : vérifier, fermer, `Up`. `Up` reste conditionné à la vérification du commit ; la fermeture n'a aucun effet sur le slot.
3. Aucune garantie touchée ; la correction du diagramme est dans les clauses.

### Changements requis

Aucun.

---

## D-39-contrat — Confirmation en échec pendant un renouvellement (§12.3)

**Verdict : classement validé avec réserves**

### Constats

1. **Lacune réelle** : le §12.3 (l. 2019-2030) ne dit que le cas sans handshake. Le code suit la restauration désarmée à la preuve (`O/backend/slot_renewal.rs:106, 207`, `restore.disarm()` avant `pending.confirm()`), puis `Renewed::Unconfirmed` et `settle_renewal` (l. 219, 263).
2. **Le renvoi au §11.5 est trop court.** La fiche et la proposition disent que ce cas est « couvert par le §11.5 : le nouveau PSK reste et Orion renégocie ». Or le §11.5 traite la **perte du commit** : la gateway a commité, « les deux PSK sont identiques » (l. 1692-1716). `Renewed::Unconfirmed` couvre aussi l'échec de la confirmation elle-même (perte avant la gateway) : la gateway restaure alors son PSK précédent (§11.3) alors qu'Orion garde le nouveau. Le code le dit dans ses propres commentaires (`slot_renewal.rs:~224-235`, « the gateway may hold either PSK » ; `settle_renewal` : « si la gateway l'a annulée, le handshake vieillira et une renégociation reprendra », `slot_renewal.rs` l. 55-57 : « If the gateway rolled back instead, the handshake ages and §12.5 renegotiates »). Écrire « suit le §11.5 (le nouveau PSK reste) » ferait dire au contrat que les deux bouts sont en phase, ce qui est faux dans le second cas.
3. Pas d'affaiblissement : l'ancien PSK n'est restauré qu'avant la preuve ; l'état de désaccord est consigné au lieu d'être nié. Aucune escalade.

### Changements requis

Rédiger la phrase du §12.3 pour couvrir les deux issues : la gateway a commité (§11.5, PSK identiques) ou a restauré (désaccord jusqu'au vieillissement du handshake, puis renégociation du §12.5) ; dans les deux cas Orion garde le nouveau PSK, planifie un nouveau renouvellement, la restauration de l'ancien PSK ne valant qu'avant la preuve.

---

## D-55-contrat — §3.3 : profil sans état de confiance (nouvelle fiche, B60b P1)

**Verdict : classement validé**

### Constats

1. **Fait de code exact.** `read_gateway_trust` rend `Ok(None)` **seulement** si `settings.trust.is_none()` (`O/certificate_renewal/promotion.rs:253-262`) ; `resolve_gateway_pins` utilise alors les réglages d'enrôlement (`gateway_ca_der`, `gateway_pq_certificate`) comme seule racine (`O/key_negotiation.rs:~385-428`) ; un magasin ou un état illisible est une erreur, non un repli. `config.rs:78-84` : un profil antérieur au §19 « connects exactly as before while being unable to rotate ».
2. **L'escalade est fondée.** V5 l. 473-480 écrit « Orion ne retombe jamais sur le certificat d'enrôlement ». Écrire l'exception pour ces profils relâche un « jamais » de la section « Identity, trust and crypto » ; les refuser change la compatibilité. Deux issues avec impact sur la sécurité ou la compatibilité : décision du responsable. `weakens_guarantee: true` cohérent avec la règle dure ; `status: escalade` et `disposition: escalade` vont ensemble (validateur).
3. Le texte actuel est donc faux au sens littéral pour ces profils, ce qui n'est pas un défaut de la fiche mais la raison de l'escalade.

### Changements requis

Aucun.

---

## D-42-contrat — Paire visée quand aucune n'a été acceptée (nouvelle fiche, B60b P2)

**Verdict : classement validé**

### Constats

1. **Fait de code exact.** `targets_for` met la paire dont l'empreinte PQ est « la dernière acceptée » en tête si elle est connue, sinon `targets.reverse()` : la paire suivante d'abord (`O/key_negotiation.rs:309-346`) ; la mémoire (`ACCEPTED_PQ_BY_PROFILE`) est propre au processus. Le contrat (V5 l. 2338-2342) ne dit rien du cas « aucune acceptée » : lacune, ni contradiction ni double lecture.
2. **Aucun affaiblissement.** C'est un ordre d'essai ; chaque cible reste vérifiée (feuille TLS de la connexion, paire autorisée, ancre en vigueur) ; on ne l'élargit pas. Le coût est une requête refusée de plus au pire (deux cibles, trois tentatives, soit six négociations contre huit par fenêtre de 60 s, V5 l. 745-746 : la marge existe). La fiche l'établit correctement.
3. Le classement est une précision de clause incomplète (clarification admise par la règle dure), non l'alignement d'un texte clair sur le code.

### Changements requis

Aucun.

---

## D-42-contrat-ancres — « sous la `CA-PQ` épinglée » au singulier (nouvelle fiche, B60b P3)

**Verdict : classement validé avec réserves**

### Constats

1. **Fait de code exact.** `ca_pq_anchors` = `acceptable_anchors(now)`, de une à deux ancres (`O/key_negotiation.rs:141-146`) ; la réponse est vérifiée contre l'ensemble (`~807-823`). ROT §9.2 (l. 2730-2743) : « `current_ca` et `next_ca` sont les deux seules ancres admises » pendant le chevauchement. Le singulier de V5 l. 2334 et de §3.4 l. 518-519 est périmé par omission.
2. **Réserve sur « épinglée ».** Le §3.4 dit « Le profil épingle la CA déjà confirmée hors bande » : l'ancre **suivante** n'a pas été confirmée hors bande, elle arrive par une transition signée par l'ancre sortante (ROT §9.2). La nouvelle formulation « une ancre `CA-PQ` en vigueur à l'instant (courante ou suivante) » supprime le mot « épinglée » sans dire d'où vient la suivante. Pour ne pas relâcher en silence ce que le mot garantissait, la rédaction doit renvoyer à ROT §9.2 (transition signée, deux ancres au plus, pas d'ancre au-delà).
3. Aucune ancre nouvelle, garantie inchangée : `weakens_guarantee: false` juste.

### Changements requis

Dans §13 étape 7 et §3.4, garder l'idée d'ancre épinglée ou authentifiée par transition signée (renvoi à ROT §9.2), pas seulement « en vigueur ».

---

## D-56 — Référence de handshake absente (nouvelle fiche, constat B46)

**Verdict : classement validé avec réserves**

### Constats

1. **Faits de code exacts, côté Orion.** `last_handshake` rend `Ok(None)` tant que `peer_key` n'est pas fixé (`O/backend/wireguard.rs:1247-1250`, `peer_key` posé par `up`, l. 991, remis à `None` l. 1123) ; la référence est lue **avant** `up` (`O/backend/negotiation.rs:579-585`) ; la preuve accepte alors toute valeur non nulle (`reference.is_none_or(...)`, l. 664). Scénario de B46 : processus Orion neuf sur une interface déjà montée portant un handshake antérieur.
2. **Faits côté gateway** : `(None, Some(_)) => true` (`H/protocol.rs:596`). Mais ici la référence est lue **après** la pose (`install_candidate` puis `observe_handshake`, lecture en direct par `observe_peer_handshake`). Le raisonnement d'ETAT-03 (V5 l. 1620-1625) vaut : une référence `None` lue après la pose signifie qu'aucun handshake non nul n'existait à cet instant, donc tout handshake non nul ultérieur est postérieur à la pose (le filtre `UNIX_EPOCH` est dans `crates/helios-wireguard/src/kernel.rs:~275`). Le cas gateway paraît sain par construction ; l'exposition réelle est côté Orion (référence lue avant la pose, pair non encore fixé). La fiche les traite ensemble. À vérifier sur cible : que la pose d'un PSK n'efface pas l'horodatage du noyau (non vérifiable ici, module noyau non lu).
3. **L'escalade est fondée** : corriger demande de choisir comment traiter une référence absente sans casser le chemin nominal (une première connexion a légitimement une référence `None`, les tests de chemin heureux reposent dessus, `H/tests/fixtures.rs` handshake initial `None`) : échec fermé, ou référence relue après avoir fixé le pair, ou règle écrite de l'état initial. C'est une décision de protocole qui touche l'invariant « Commit requires proof of a WireGuard handshake observed after candidate installation » (AGENTS.md). `weakens_guarantee: false` est cohérent : la fiche ne propose pas d'affaiblir ; le validateur n'exige pas l'inverse.
4. Clauses `§13:2362-2363`, `§11.2:1606-1630` exactes.

### Réserves

- Scinder, ou à tout le moins distinguer dans la rationale, la gateway (probablement sain, à confirmer par le responsable) et Orion (exposition réelle, `peer_key` vide avant `up`). Sinon la décision demandée au responsable mélange deux cas dont un est peut-être déjà couvert par ETAT-03.
- Dire que D-01 attend cette décision pour la partie « référence absente ».

---

## Récapitulatif

| Fiche | Disposition proposée | Verdict | Point principal |
| --- | --- | --- | --- |
| D-01 | `contrat` | validé avec réserves | rédiger gateway et Orion séparément (la référence d'Orion est lue avant la pose) ; `§22:3173` ; attendre D-56 pour la référence absente |
| D-05 | `contrat` | validé | contradiction l. 1537 / 1612, code et invariant suivent l. 1537 |
| D-08 | `code` | validé avec réserves | la garde est armée avant `prepare` : la génération n'est pas connue à l'armement ; réécrire la correction (champ ou cellule, trait public, trois implémentations, fenêtre avant retour) |
| D-10 | `contrat` | validé avec réserves | signaler l'écart avec la lettre de l'ADR (« à l'acceptation ») ; réordonner §13 étape 4 ; ne pas attribuer le sérialiseur au challenge |
| D-12 | `escalade` | validé | contrat muet, deux lectures, impact sécurité |
| D-16 | `code+contrat` | validé avec réserves | `§12.2:1927-1928` est du §12.3 ; test du cas `Committed` échu |
| D-17 | `contrat` | **refusé** | la fenêtre retrait-réadmission existe (aucune notification du slot à la publication de la configuration) : reclasser `code+contrat` |
| D-18 | `contrat` | validé avec réserves | garder la contrainte d'origine de la clé (pair authentifié par TLS) |
| D-19 | `contrat` | validé | contradiction avec l. 1553-1556 et AGENTS.md |
| D-20 | `contrat` | validé avec réserves | reformuler aussi l. 1842-1843 ; `empty` n'implique pas l'absence de PSK ; projection console assumée |
| D-22 | `pas_un_ecart` | validé | mode de développement hors contrat, garantie renforcée |
| D-24 | `contrat` | validé | contradiction l. 1638 / 1660, garantie renforcée |
| D-26 | `contrat` | validé avec réserves | contrat muet : fonder sur `CORRECTIONS.md` l. 131 ; corriger « aucun PSK incertain » ; limite connue, non promesse |
| D-30 | `contrat` | validé avec réserves | l'ADR est muet : fonder sur l. 793-796 et la règle dure |
| D-31 | `contrat` | validé | contradiction §11.4 / §12.5 ; ADR l. 377-378 signalé |
| D-40 | `contrat` | validé | ADR l. 1061-1063 tranche ; ordre du code relu |
| D-43 | `contrat` | validé | condition du renouvellement exigé par §12.3 |
| D-51 | `contrat` | validé avec réserves | motif principal = absence de seuil (inobservable) ; l'ADR est compatible, il ne tranche pas |
| D-32-contrat | `contrat` | validé | seul le §13 place `Up` avant la fermeture |
| D-39-contrat | `contrat` | validé avec réserves | le §11.5 ne couvre pas le cas où la gateway restaure : écrire les deux issues |
| D-55-contrat | `escalade` | validé | « jamais » relâché ou compatibilité changée : décision du responsable |
| D-42-contrat | `contrat` | validé | lacune, ordre d'essai seulement |
| D-42-contrat-ancres | `contrat` | validé avec réserves | garder la provenance de l'ancre suivante (ROT §9.2), pas seulement « en vigueur » |
| D-56 | `escalade` | validé avec réserves | distinguer gateway (probablement sain, ETAT-03) et Orion (exposition réelle) |

Décompte : 11 validées (D-05, D-12, D-19, D-22, D-24, D-31, D-40, D-43, D-32-contrat, D-55-contrat, D-42-contrat), 12 validées avec réserves (D-01, D-08, D-10, D-16, D-18, D-20, D-26, D-30, D-51, D-39-contrat, D-42-contrat-ancres, D-56), 1 refusée (D-17). Total 24.

Points à signaler au responsable avec le lot : ADR-005 l. 377-378 (« deux secondes », D-31) ; ADR-005 l. 816-819 (« à l'acceptation », D-10) ; ordre D-56 puis D-01 ; lecture de « touche un invariant » (voir lecture d'ensemble).
