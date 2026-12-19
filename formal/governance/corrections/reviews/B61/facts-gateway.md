# B61 : faits gateway (14 écarts), avant classement

Relevé en lecture seule sur `~/helios-wt/fix-formal-lot5` (tête `bdb4778e`). Les lignes sont celles de cette tête ; les lignes d'`AUD-08` (base `fced071d`) sont décalées dans le contrat (par exemple §11.1:1521 devient 1537, §11.2:1596 devient 1612, §11.3:1636 devient 1660). Abréviations : C = `docs/specification/NEGOCIATION-DE-CLE-V5.md` ; H = `crates/heliosd/src/key_negotiation/` ; A = `crates/aether-key-negotiation/src/` ; AUD = `formal/specification/audit/aud-08/AUD-08-gateway.md` (§9 « Écarts »). Ce que je n'ai pas pu vérifier est marqué « à vérifier ».

## Faits communs

- Le contrat a changé depuis l'audit sur ces points : étape 3 du §11.2 (C:1606-1608) et paragraphe d'observation (C:1617-1630) réécrits par ETAT-03 (fiche D-01/D-03, commits `dc997386`, `2e005336`, `d083b544`) ; §11.3 reformulé pour `configure_peer` (C:1672-1677). Le reste de §11.1 à §11.3 est inchangé hors décalage de lignes (`git diff fced071d HEAD -- C`).
- L'ADR-005 : un seul amendement touche ces zones, celui du 6 août 2026, §5 « Corrections de la revue amont » (ADR:887-904, preuve bilatérale l. 892-897, machine d'état générationnelle l. 899-904) et §2 anti-rejeu (ADR:808-832, « consommés atomiquement à l'acceptation » l. 817-818). Les amendements du 8 août, 9 octobre et 6 décembre n'ajoutent rien sur ces écarts. L'ADR ne dit rien du repos de 10 s, de la liste des causes de rollback, de dry-run, ni du verrou global.
- `AGENTS.md` « Key negotiation » (l. 120-131) porte les invariants proches : « Commit requires proof of a WireGuard handshake observed after candidate installation » (l. 126) ; « Per-peer generations are ownership tokens: stale generations must not mutate newer state » (l. 127) ; « Reserve generation + `preparing` atomically before candidate installation; preserve existing serialization of ownership/install/state transitions » (l. 128) ; « Rollback must survive task/future cancellation » (l. 129).
- Fiches : toutes `a_classer`, batch B61 ; seules D-01 (commits ETAT-03) et D-22 (piste) portent une piste précise, les autres un texte générique « contrat mal formulé, à corriger ; classement à faire » qui ne contient aucun fait à confronter.

---

## D-01 : preuve de handshake, séquence monotone du watcher (résiduel après ETAT-03)

**1. Audit** (AUD:285) : `écart`. « la valeur brute est bien mémorisée (conforme à 1602), mais le Rust compare deux `Option<SystemTime>` lues à la demande ; l'attribution d'une séquence monotone par un *watcher* n'existe pas » ; `PeerStatus` sans champ de séquence. Q-01 (comportement noyau et WireGuard-NT) reste ouverte (AUD:247).

**2. Contrat actuel.** Le §11.2 dit deux choses compatibles avec le code, puis une inobservable :
- étape 3 (C:1606-1608) : « exiger une observation de handshake WireGuard postérieure à la référence relevée dès la prise d'effet de la pose du candidat » ;
- C:1617-1619 : « Le contrôleur mémorise la valeur brute du dernier handshake une fois la pose acquittée par le plan de données, sous le verrou du slot et avant de répondre au client » ;
- C:1626-1630 : « Le watcher lui attribue une séquence monotone chaque fois que le backend publie une nouvelle valeur non nulle. Le commit exige une séquence strictement supérieure. Une correction d'horloge peut provoquer un faux négatif et donc un rollback sûr ; elle ne peut pas fabriquer une preuve. »
Aucun *watcher* n'existe : `PeerStatus.last_handshake` est un `Option<SystemTime>` (`crates/helios-wireguard/src/lib.rs:179`), `grep` « watcher » / « sequence » sur `crates/helios-wireguard`, `crates/heliosd/src/orchestrator`, H : aucun résultat pertinent. La même séquence est annoncée à trois autres endroits :
- C:2362-2367 (§13 étape 8, côté Orion et gateway : « séquence d'observation WireGuard a progressé », « la séquence mémorisée à l'étape 6 a progressé ») ;
- C:3173 (tableau des crates : « `helios-wireguard` : … séquence monotone d'observation du handshake ») ;
- **reste périmé** après ETAT-03 : C:2321-2322 (§13 étape 6) « Immédiatement avant la mutation, Helios mémorise l'observation de handshake du backend dans l'état `preparing` », qui contredit C:1617-1619 et le code (référence lue après la pose). C'est le résidu de D-03 côté texte.

La méthode donne D-01 comme exemple de `contrat` (« exige une chose inobservable par l'implémentation (exemple : la séquence de *watcher* de D-01) », METHODE, règle de classement).

**3. ADR.** ADR:892-897 : « Helios ne commit qu'après avoir observé la même progression sur le sien » ; rien sur une séquence ni un *watcher*.

**4. Code actuel.** Référence lue après la pose, sous le verrou, avant de répondre : `H/transaction.rs:831-857` (`install_candidate`, `observe_handshake` 837 ; lecture impossible, `Err`, l'appelant défait la pose, `H/protocol.rs:431-452`). Commit : `H/protocol.rs:591-604`, boucle de relecture toutes les 10 ms doublées jusqu'à 200 ms (`H/mod.rs:51-53`) jusqu'à la fin du délai compté depuis la pose (D-21) ; test de preuve : `(_, None) => false`, `(None, Some(_)) => true`, `(Some(b), Some(a)) => a > b` (`H/protocol.rs:594-598`). Aucune séquence. Filtre `UNIX_EPOCH` côté noyau : `crates/helios-wireguard/src/kernel.rs:275`. La correction ETAT-03 est fusionnée (CORRECTIONS.md §2, ligne D-01/D-03) ; tests `a_handshake_with_the_previous_psk_before_the_pose_is_not_proof` (`H/tests/transaction.rs:309`), `an_unreadable_data_plane_after_the_pose_rolls_the_candidate_back`.

**B46 : référence `None` (`protocol.rs:596`, fait seul).**
- Code : `(None, Some(_)) => true` (`H/protocol.rs:596`) : si la référence lue après la pose est `None`, toute valeur non nulle lue ensuite prouve. `None` vient du backend gateway quand il ne rapporte aucun handshake non nul pour le pair : noyau, `UNIX_EPOCH` filtré (`kernel.rs:275`) ; ou pair absent du backend (`H/../orchestrator/observation.rs:53-70`, `unwrap_or_default()` donne `Ok(None)`, pas une erreur). Une lecture en échec est une erreur distincte (`H/transaction.rs:620-632`, doc « never `Ok(None)` »).
- Les tests de chemin heureux reposent sur cette arme : le plan de données de test part de `handshake = None` (`H/tests/fixtures.rs:312`), puis `handshake_happens()` (`fixtures.rs:444`) donne `Some` ; par exemple `undelivered_commit_restores_the_previous_slot` (`H/tests/transaction.rs:36-60`).
- Contrat : aucune clause ne dit ce qu'est une référence absente. §11.2 étape 3 (C:1606-1608) parle d'une observation « postérieure à la référence » sans prévoir le cas où la référence est vide. Le raisonnement d'ETAT-03 (C:1620-1625 : « Relevée après la pose, la référence ne peut plus être dépassée que par un handshake fait avec le candidat ») ne distingue pas non plus ce cas. Dans le modèle « séquence » du texte (C:1626-1628), une séquence initiale à 0 puis une première valeur non nulle à 1 acceptent aussi le premier handshake : le contrat, pris à la lettre, **n'interdit pas** le cas ; il ne l'autorise pas explicitement non plus (silence). §17.1 : ligne C:2712 « confirmation sans clé WireGuard | progression du handshake vérifiée sur le backend gateway ».
- Qu'un handshake non nul déjà présent soit lu `None` à la référence (ce qui ferait accepter un handshake ancien) dépend de ce que le backend rapporte : sur noyau, uniquement l'époque zéro est filtrée ; pose de PSK n'efface pas l'horodatage (à vérifier sur cible). Le cas qui motive B46 côté Orion (`peer_key` vide, `reference.is_none_or`) est hors périmètre gateway (voir `facts-orion.md`).

**5. Faits pour le classement.**
- Pour `contrat` : la séquence du *watcher* est inobservable et absente du code ; C:1626-1630, 2362-2367, 3173 doivent être réécrits en « valeur brute strictement postérieure » ; C:2321-2322 est périmé. C'est l'exemple de la méthode.
- Pour `code` : aucun fait ; le code applique déjà la comparaison de valeurs brutes après la pose.
- Force : comparaison brute équivaut à la séquence quant à la sécurité (rien ne fabrique une valeur postérieure sans handshake ; faux négatif possible si l'horloge recule, accepté par C:1629-1630), plus faible seulement en vivacité si l'horloge murale recule ; non comparable à la séquence sur l'égalité d'horodatages (résolution du noyau : à vérifier).
- **Déclencheur d'escalade : possible, à trancher par l'hôte.** La réécriture touche la propriété §17 C:2712 et l'invariant `AGENTS.md:126`. Elle ne les affaiblit pas si elle exige « strictement postérieure à une référence lue après la pose » ; elle les affaiblirait si elle écrivait, pour la référence absente, « toute valeur non nulle prouve » sans l'argument du §ETAT-03 (le contrat ne le dit pas aujourd'hui). Une correction « qui colle au code » écrirait précisément ce cas : à écrire avec la condition « lecture réussie après la pose, aucun handshake non nul avant ».

**6. Proposition de l'hôte** : « partie code faite par ETAT-03 ; reste à remplacer au §11.2 la séquence monotone attribuée par un watcher par la comparaison de valeurs brutes lues après la pose, au moins aussi forte ». **En partie.** Exacte sur le fond. Incomplète : (a) la séquence figure aussi en C:2362-2367 et C:3173 ; (b) C:2321-2322 (§13 étape 6, « immédiatement avant la mutation ») reste périmé après ETAT-03 ; (c) « au moins aussi forte » est vrai pour la sécurité, pas pour la vivacité sous recul d'horloge (acceptée par C:1629) ; (d) la référence absente doit être dite.

**7. À citer** : `clauses: ['§11.2:1606-1608', '§11.2:1617-1630', '§13:2321-2322', '§13:2362-2367', '§19/crates:3173']` ; ADR : `ADR-005 §5 (l. 892-897)` ; code : `H/protocol.rs:591-604`, `H/transaction.rs:831-857`, `crates/helios-wireguard/src/kernel.rs:275`, `orchestrator/observation.rs:53-70`.

---

## D-05 : génération incrémentée au commit

**1. Audit** (AUD:289) : `écart + ambigu`. « génération +1 au commit (le test `undelivered_commit_restores_the_previous_slot` … affirme génération 2) ; le contrat est lui-même en tension entre 1521 [§11.1] et 1596 [§11.2 étape 6]. »

**2. Contrat.** Tension réelle, deux textes :
- C:1537-1538 : « Chaque pair possède une génération runtime `u64`, incrémentée avant toute mutation logique de son slot. » Le passage `preparing` → `committed` est une mutation du slot.
- C:1612-1613 (§11.2 étape 6) : « détruire les données de restauration et, **sans changer la génération**, passer en `committed` … ». Contradiction directe avec C:1537 si le commit compte comme mutation.
- C:1604 étape 1 : « vérifier sa génération » (génération de la transaction) ; C:1593-1594 (priorité 5) : rollback « avec la même génération et la même transaction ».
Aucune autre clause ne fixe le nombre d'incréments par transaction.

**3. ADR.** ADR:899-904 : « `peer remove` domine ; un callback portant une génération obsolète est un no-op » ; rien sur le nombre d'incréments.

**4. Code.** Réservation : génération +1 sous le verrou (`H/protocol.rs:249-262, 297-326`) ; commentaire explicite : « `prepare` reserves one generation and its eventual commit or rollback consumes another » (`H/protocol.rs:246-248`) et refus si les deux transitions ne tiennent pas (259-266). Commit : `slot.generation = next_generation` (`H/protocol.rs:688-693, 726`). Rollback : +1 (`H/transaction.rs:731-745`) ; `release`, `clear_slot` : +1 (896-908, 966-977). Test épinglé : génération 2 après réservation puis commit (`H/tests/transaction.rs:59-66`, message « The reservation counts … »). Aucune correction fusionnée n'a changé cela.

**5. Faits.** Pour `contrat` : le code suit C:1537 (§11.1) et l'invariant `AGENTS.md:127` ; la phrase fautive est C:1612 ; supprimer l'incrément au commit affaiblirait le jeton de propriété (un porteur de la génération réservée pourrait toucher le slot `committed`). Pour `code` : seulement si on suit C:1612 à la lettre : aucun fait en faveur. Correction de contrat : réécrire C:1612 en « en incrémentant la génération » est au moins aussi fort que le code ; elle n'affaiblit rien. **Déclencheur d'escalade** : l'écart se joue sur le nombre d'incréments de la génération, jeton de propriété cité par `AGENTS.md:127` et l'ADR (l. 899-904) ; l'hôte dira si « aligner le texte sur un invariant, sans le changer » compte comme toucher l'invariant. Pas de changement sur le fil.

**6. Proposition** : « le commit incrémente la génération ; aligner le §11.2 étape 6 (tension l. 1521 / l. 1596) ». **Oui**, sous réserve de numéros de lignes périmés (maintenant C:1537 et C:1612-1613).

**7. À citer** : `clauses: ['§11.1:1537-1538', '§11.2:1612-1613', '§11.2:1604', '§11.1:1593-1594']` ; ADR : `ADR-005 §5 (l. 899-904)` ; code : `H/protocol.rs:246-266, 688-693, 726`, `H/transaction.rs:731-745`, test `H/tests/transaction.rs:36-66`.

---

## D-08 : rollback « même génération et même transaction »

**1. Audit** (AUD:292) : `écart (resserré)`. « littéralement, aucune génération n'est comparée ; l'identifiant est lié à une seule réservation par `replay_set` (4096 entrées, éviction FIFO) ; fissures : D-09 et l'éviction au-delà de 4096 ».

**2. Contrat.** C:1593-1594 : « Un rollback n'est exécuté que si l'état est encore `preparing` avec la même génération et la même transaction. Sinon il est un no-op. » Le texte est clair, sans contradiction ni amendement.

**3. ADR.** ADR:901-904 : « un callback portant une génération obsolète est un no-op ». `AGENTS.md:127` (jetons de propriété).

**4. Code.** `RollbackGuard` ne porte pas de génération : `rollback(transaction_id, server_challenge, public_key)` (`A/transaction.rs:98-106`, `H/protocol.rs:742-757`). `abandon` exige l'état `Preparing` avec `transaction_id` égal **et** `server_challenge` égal (condition ajoutée par D-09, commits `b99ad5cc`, `328ebb95`, `H/transaction.rs:697-727`) ; aucune génération comparée. Équivalence par construction (lecture) : la génération ne change pas tant que le slot reste `Preparing` pour la même transaction (autres chemins : `settle_admission` mène à `Revoked`, `release`/`clear_slot`/récupérateur ignorent `Preparing`, `H/transaction.rs:949-952`, 1029-1046 ; commit mène à `Committed`) ; unicité de l'identifiant garantie par `replay_set` (4096, FIFO, `H/protocol.rs:297-304`) et, depuis D-09, par le challenge de connexion.

**5. Faits.** Pour `contrat` : le texte exprime un jeton d'ordre de réservation ; le code obtient le même résultat par l'identité (transaction + challenge) dans le slot ; réécrire en « le slot est encore `preparing` pour cette transaction, réservée par cette connexion » énonce ce qui est vérifiable et ne perd pas de garantie, sous la condition de l'équivalence ci-dessus (lecture, non démontrée par test dédié). Pour `code` : faire porter la génération réservée au garde (comparaison explicite) serait possible (changement interne, pas de format) et alignerait avec `AGENTS.md:127`. **Déclencheur d'escalade : possible** (ADR:899-904 et `AGENTS.md:127` : « stale generations must not mutate newer state » ; l'hôte jugera si l'équivalence suffit). Pas de changement sur le fil.

**6. Proposition** : « contrat mal formulé, à corriger ». **En partie.** Défendable (équivalence), mais le texte n'est pas « mal formulé » : il est plus précis que le code et c'est l'invariant AGENTS/ADR qui parle de génération ; l'alternative `code` (ajouter la comparaison) est ouverte et sans conséquence sur le fil.

**7. À citer** : `clauses: ['§11.1:1593-1594']` ; ADR : `ADR-005 §5 (l. 899-904)` ; code : `H/transaction.rs:679-760`, `A/transaction.rs:98-106`, `H/protocol.rs:297-304`.

---

## D-10 : consommation du challenge avant la décision d'acceptation

**1. Audit** (AUD:294) : `écart (resserré)`. « la consommation (`Option::take`) précède validation et décision d'acceptation alors que le contrat la place en dernier et la veut « la même opération » que la décision ; l'atomicité elle-même est tenue par construction ». La règle 7 est tenue.

**2. Contrat.**
- C:923-926 (règle 5 de §6.1) : « Il est **consommé atomiquement** au moment où la gateway accepte la requête qui le porte : la consommation et la décision d'acceptation sont la même opération, sous le même verrou. »
- C:930-931 (règle 7) : « La première requête applicative portant ce challenge termine sa phase : un succès le consomme, un refus ferme la connexion et détruit le challenge. »
- C:2298-2299 (§13 étape 4, point 12) : « **consommation atomique du challenge** et réservation de la génération, sous le même sérialiseur que la décision » ; point 3 (C:2288) : « challenge présent …, non expiré, non consommé ».
- Tension interne : les règles 5 et 7 se lisent différemment (règle 7 : tout refus détruit le challenge ; règle 5 : consommé à l'acceptation). Le §13 place la consommation après onze contrôles ; le ordre de l'étape 4 place la forme (point 1) avant le challenge (point 3).
- C:2698 (§17.1) : « rejeu d'une requête authentifiée | challenge gateway à usage unique, consommé atomiquement ».

**3. ADR.** ADR:816-819 : « à usage unique, consommés atomiquement à l'acceptation ».

**4. Code.** Le challenge est une `Option` locale à la tâche de connexion (`A/server.rs:392-399`), consommée par `Option::take` dans `consume_challenge` (`A/server.rs:690-708`) dès la lecture de la première `Request` (`A/server.rs:470-481`), avant `request.validate()` (499), le contrôle de la clé admise (514-527) et `prepare` (544) ; tout refus ultérieur ferme la connexion (`drain_then_close`, `roll_back`, 547-550, 499-510). Le refus de challenge écrit l'erreur puis ferme (D-11, commit `41f68272`). Aucun second consommateur possible (tâche unique). La réservation de génération a lieu dans `prepare` sous le verrou du pair (`H/protocol.rs:188-326`), séparée de la consommation. Effet observable : un `request` à la fois mal formé et au mauvais challenge reçoit `rejected` (challenge) plutôt que `protocol` (forme) ; aucune autre différence visible (ordre de contrôle de §13 étape 4, point 1 puis 3).

**5. Faits.** Pour `contrat` : atomicité et usage unique tenus ; règle 7 tenue ; la consommation précoce est plus stricte (le challenge est détruit même sur refus), sans conséquence sur le fil (même erreur publique, fermeture), sauf l'ordre des codes `protocol`/`rejected` sur une requête cumulant deux défauts ; réécrire la règle 5 et le point 12 en « consommé à la lecture de la première requête, avant tout contrôle » est au moins aussi fort. Pour `code` : déplacer la consommation après les contrôles exigerait de passer le challenge à `prepare` (change l'interface `NegotiationHandler`) et ne gagne rien en sécurité. **Déclencheur d'escalade : possible** (propriété §17 C:2698 et ADR:816-819 « à l'acceptation » : un changement de contrat qui dit « à la lecture » s'écarte de l'ADR ; l'ADR mérite alors une mention). À trancher par l'hôte.

**6. Proposition** : « contrat mal formulé, à corriger ». **En partie.** Plausible, mais le contrat a deux textes qui se lisent en conflit (règles 5 et 7), l'ADR dit « à l'acceptation », et le code est plus strict : le choix entre aligner le texte ou le code touche une propriété anti-rejeu.

**7. À citer** : `clauses: ['§6.1:923-931', '§13:2288', '§13:2298-2299', '§17.1:2698']` ; ADR : `ADR-005 §2 (l. 816-819)` ; code : `A/server.rs:392-399, 470-481, 499-510, 690-708`, `H/protocol.rs:188-326`.

---

## D-12 : relecture de la confiance après l'authentification de la requête

**1. Audit** (AUD:296) : `ambigu` (« texte muet : AUD-07 P13, P15, P18 »). « aucune relecture du registre ni des épingles après `verify_against` ; seules l'appartenance à `network.peers` et la génération sont relues ; ancres TLS figées au démarrage, identités relues à chaque requête. » AUD-07 : P13, P15, P18 « non spécifié » (`formal/specification/audit/aud-07/AUD-07.md:136-141`, N-A09 l. 189, ND-07 l. 212).

**2. Contrat.** Aucune clause sur l'instant de relecture : §3.3 (C:470-486) et §3.4 (C:497-545) disent « la période de validité courante » sans instant ; §11.1:1570-1575 inclut « hot-reload et révocation » dans le sérialiseur ; C:1579-1581 (peer remove). Rien sur l'expiration, la révocation de certificat ou la promotion de génération **pendant** une transaction `preparing` (45 s). `ROTATION-CERTIFICATS.md` : je n'ai pas trouvé de clause gateway sur ce point (recherche par mots, à vérifier).

**3. ADR.** Rien (ADR:893-897 : la confirmation est signée, la preuve de handshake est locale).

**4. Code.** Requête : empreinte TLS résolue vers le pair à `H/protocol.rs:87`, émetteurs et signature PQ à l'instant `now` (`H/protocol.rs:169-172`). Pose : `settle_admission` (appartenance à `network.peers`) puis `install_candidate` (`H/transaction.rs:797-857`). Confirmation : la signature est vérifiée contre `client_pq_public_key` mémorisée dans `Transaction` au `prepare` (`H/protocol.rs:490-540`, usage 540-543) ; deux `settle_admission` au commit (`H/protocol.rs:633, 680`). Aucune relecture du registre ni des épingles ni de la validité du certificat entre 172 et le commit (lecture). Ancres TLS clientes fixées au démarrage (`H/server.rs:81-90`, commentaire « read **once** »). Aucune correction fusionnée sur ce point.

**5. Faits.** Pour `contrat` : texte muet ; la fenêtre est bornée à la durée de la transaction (au plus 45 s de confirmation plus l'attente de preuve) ; écrire « la confiance est évaluée une fois, à la requête ; seule l'admission du pair est relue au commit » décrit le code. Pour `code` : relire le registre/la validité au commit (étape 1 ou 2 du §11.2). Aucun fait ne départage. **Déclencheur d'escalade : oui** (« deux lectures plausibles avec un impact sur la sécurité » : un certificat client révoqué ou expiré en cours de transaction peut encore committer ; et section « Identity, trust and crypto » de `AGENTS.md:133-143`). À noter : « révocation » d'un pair (`peer remove`) est déjà couverte (C:1579-1581).

**6. Proposition** : « contrat mal formulé, à corriger ». **Non** telle quelle : le contrat est muet, pas mal formulé ; combler le silence est un choix de politique de sécurité (relecture au commit ou fenêtre acceptée) qui relève du responsable.

**7. À citer** : `clauses: ['§3.3:470-486', '§3.4:497-545', '§11.1:1570-1581', '§11.2:1604-1608']` ; ADR : néant ; code : `H/protocol.rs:87, 169-172, 490-543, 633, 680`, `H/server.rs:81-97`.

---

## D-16 : état `preparing` sans champ « délai » ni « événement différé »

**1. Audit** (AUD:300) : `absence`. « pas de champ « événement différé » ; `clear_slot` et `reclaimable` ignorent `Preparing`, ré-évaluation au sondage suivant. »

**2. Contrat.** Tableau d'états C:1563 : `preparing` porte « `generation`, transaction candidate, état précédent, observation WireGuard initiale, délai, événement différé éventuel ». C:1587-1589 (priorité 3) : « Échéance et récupération constatées pendant `preparing` sont mémorisées. Après commit, elles sont annulées par la preuve et le nouvel instant de pose ; après rollback, elles s'appliquent immédiatement à l'état restauré. » C:1923 (§12.3) : les limites 100 % « ne visent jamais un candidat `preparing` » ; §12.2:1927-1928 : 24 h depuis la pose.

**3. ADR.** Rien.

**4. Code.** `SlotState::Preparing` porte `transaction_id`, `server_challenge`, `previous`, `address`, `previous_psk`, `install_attempted` (`H/transaction.rs:82-97`) ; l'observation initiale vit dans `Transaction.handshake_at_pose` (`H/transaction.rs:5-44`), le délai est la constante `DEFAULT_CONFIRMATION_TIMEOUT` (45 s, `H/mod.rs:21`). Aucun champ « échéance/récupération mémorisée ». `clear_slot` ignore `Preparing` (`H/transaction.rs:949-952`) ; `reclaimable` ne retient que `Committed` (`H/transaction.rs:1048-1051`) ; sondage toutes les 10 s (`H/server.rs:165-215`, `RECLAIM_POLL`). Conséquence (lecture) : un slot arrivé à échéance pendant `preparing` est ré-évalué à partir de l'état et de l'instant de pose au prochain sondage après commit ou rollback (≤ 10 s), sans mémoire de l'événement ; l'instant de pose du commit est celui de la pose (D-14, `H/protocol.rs:718-721`), non un « nouvel instant ».

**5. Faits.** Pour `contrat` : l'effet obtenu (aucun retrait pendant `preparing`, ré-évaluation après) est équivalent en sécurité à « mémorisé puis appliqué » ; seul le délai d'application (≤ 10 s) et l'absence de champs diffèrent ; le contrat décrit une structure de données (§11.1 colonne « Données minimales ») qu'on ne peut pas observer. Pour `code` : ajouter un champ « événement différé » : aucun gain de sécurité identifié. Aucun déclencheur d'escalade trouvé (aucune garantie affaiblie : la récupération et l'échéance ne visent jamais un candidat, C:1923). Pas de changement sur le fil. À vérifier : « après commit, annulées par la preuve et le nouvel instant de pose » vs `installed_at = posed_at` (le §12.3:1927 dit « depuis la pose du candidat » : cohérent avec le code, incohérent avec « nouvel instant de pose »).

**6. Proposition** : générique « contrat mal formulé ». **Oui** en substance (tableau C:1563 à ramener aux données réelles, priorité 3 à reformuler en ré-évaluation), à condition de corriger aussi « nouvel instant de pose » en « instant de pose du candidat ».

**7. À citer** : `clauses: ['§11.1:1563', '§11.1:1587-1589', '§12.2:1927-1928', '§12.3:1923']` ; code : `H/transaction.rs:5-44, 82-97, 949-952, 1029-1060`, `H/server.rs:165-215`, `H/protocol.rs:718-721`.

---

## D-17 : `peer remove` appris paresseusement

**1. Audit** (AUD:301) : `ambigu`. « `peer remove` est appris paresseusement (section suivante ou balayage ≤ 10 s) ; l'ordre « incrémente, `revoked`, puis retire » n'est pas démontrable (retrait par `sync_peers`, chemin partiellement lu). » D-28 (AUD:311) : porteur identifié pour « aucun rollback antérieur ne peut le recréer ».

**2. Contrat.** C:1579-1581 (priorité 1) : « `peer remove` incrémente la génération, passe en `revoked`, détruit candidat et précédent, puis retire le pair. Aucun rollback antérieur ne peut le recréer. » C:1543-1549 (épuisement), C:1551-1553 : « La transition de révocation et l'effacement du cache PSK runtime sont une seule étape sans point d'annulation intermédiaire ». Aucun texte ne dit quand la gateway « apprend » la commande.

**3. ADR.** ADR:901 : « `peer remove` domine ».

**4. Code.** Ordre réel : la commande `LoadNetworkConfig` retire le pair du plan de données (`sync_peers`, `orchestrator/commands.rs:286-296`) puis publie la config (`commands.rs:~338`), dans la même boucle `select!` que les écritures de PSK (`orchestrator/mod.rs:306, 340-353`), donc sans entrelacement avec une pose ; ensuite le slot apprend le retrait par `settle_admission` (`H/transaction.rs:513-550`, `319-355` : génération +1, `Revoked`, `active.retain`, retrait de `peers`, effacement du cache statique) en tête de chaque section qui agit sur un slot, ou au balayage `revoke_unadmitted` toutes les 10 s (`H/transaction.rs:988-1010`, `H/server.rs:201`). Un PSK ne peut pas être écrit pour un pair absent de la config : `install_peer_psk` refuse (`orchestrator/data_plane.rs:283-304`, 355-372). Donc l'ordre du contrat est inversé pour la dernière étape (retrait du plan de données avant la révocation du slot) sans effet sur le plan de données. Non vérifié : remove puis réadmission dans la même fenêtre de ≤ 10 s sans passage par `settle_admission` (le slot aurait gardé l'ancien état ; `static_psks` aussi) ; à vérifier (« Une réadmission ne réutilise jamais la baseline de l'ancienne admission », C:1553-1554).

**5. Faits.** Pour `contrat` : le texte ne dit pas quand ; prescrire « retirer le pair avant ou après » est inobservable depuis l'extérieur ; l'invariant (aucun rollback ne recrée le pair) est tenu par le refus d'`install_peer_psk` et `Revoked` (D-28). Pour `code` : un signal de retrait poussé vers le slot (réservé à une correction coûteuse). **Déclencheur d'escalade : à signaler seulement si la fenêtre remove/réadmission ≤ 10 s est réelle** (affaiblit C:1553-1554, propriété de réadmission) ; sinon aucun.

**6. Proposition** : générique. **En partie** : l'écart est surtout un ordre non démontrable ; le point à vérifier est la fenêtre de réadmission.

**7. À citer** : `clauses: ['§11.1:1543-1554', '§11.1:1579-1581']` ; ADR : `ADR-005 §5 (l. 901-904)` ; code : `H/transaction.rs:319-355, 513-550, 988-1010`, `orchestrator/commands.rs:286-296`, `orchestrator/data_plane.rs:283-304`, `H/server.rs:193-215`.

---

## D-18 : verrou global au lieu d'un sérialiseur par clé

**1. Audit** (AUD:302) : `surplus (requalifié)`. « un verrou global est un sérialiseur plus grossier, admis par « un acteur ou un verrou » ; effet : blocage inter-pairs pendant les écritures backend ; §13:2269 vise l'origine de la clé, non la granularité. »

**2. Contrat.** C:1570-1575 : « le même sérialiseur par clé WireGuard … Une implémentation peut employer un acteur ou un verrou, mais toute écriture backend est validée par un compare-and-swap sur la génération réservée. » C:2301-2302 : « Le sérialiseur est indexé par la clé publique WireGuard du pair authentifié par TLS, jamais par une valeur choisie avant authentification. » C:2710 (§17.1) : « concurrence par pair | génération et sérialiseur commun à toutes les mutations ». Lecture 1 : « par clé » exige une granularité par clé ; lecture 2 : une exclusion plus large satisfait la sérialisation par clé et seule l'origine de la clé est visée en C:2301.

**3. ADR.** ADR:899-901 : « une machine d'état générationnelle … passent par le même sérialiseur ».

**4. Code.** Un seul `Arc<Mutex<TransactionState>>` pour tous les pairs (`H/transaction.rs:393`), tenu pendant l'écriture backend : `install_candidate` (verrou pris 797, écriture 831, lecture de référence 837) ; `abandon`/`clear_slot`/`release_owned_slot` confient verrou et écriture à une tâche détachée (`write_then_record`, `H/transaction.rs:588-618`, D-27). La clé de sérialisation (empreinte TLS → pair admis) est celle du pair authentifié : `A/server.rs:346-349, 515-527`, `H/protocol.rs:87`. Effet : une écriture backend lente d'un pair retarde les autres pairs (blocage inter-pairs, non mesuré). Lecture 2 est celle de la fiche d'audit.

**5. Faits.** Pour `contrat` : « un acteur ou un verrou » (C:1573-1574) admet le verrou ; seule la lettre « par clé » (C:1570, 2301) est plus étroite ; reformuler « sérialiseur couvrant au moins la clé du pair » est au moins aussi fort. Pour `code` : passer à un verrou par pair améliorerait la disponibilité mais toucherait « preserve existing serialization of ownership/install/state transitions » (`AGENTS.md:128`). **Déclencheur d'escalade : oui si l'on propose de changer le code (AGENTS:128)** ; non pour une clarification du contrat qui garde le verrou global. Aucun affaiblissement de §17 (exclusion plus forte). Aucun effet sur le fil.

**6. Proposition** : générique. **En partie** : le contrat admet déjà le verrou ; la correction éventuelle est de clarifier C:1570 et C:2301-2302, pas de corriger un défaut.

**7. À citer** : `clauses: ['§11.1:1570-1575', '§13:2301-2302', '§17.1:2710']` ; ADR : `ADR-005 §5 (l. 899-901)` ; code : `H/transaction.rs:393, 588-618, 797-857`.

---

## D-19 : `preparing` dès la réservation, restauration même si la pose n'a pas commencé

**1. Audit** (AUD:303) : `surplus`. « `Preparing` dès la réservation avec `install_attempted` ; restauration backend écrite même si la pose n'a pas commencé. »

**2. Contrat.** Deux textes en tension : C:1566-1568 « Dès l'installation, le candidat est le propriétaire logique du slot ; … » et colonne « Slot » C:1563 « candidat posé » ; mais C:1553-1556 (« À la réservation d'une préparation, … ») et C:1203 (« La transaction, la réservation de génération, le slot `preparing` ») et C:205-209 (état `preparing`, « réservation de la génération sous le verrou de la réservation du pair ») placent `preparing` à la réservation. §13 C:2321-2322 : mémoriser l'observation « dans l'état `preparing` » avant la pose. C:1672 : « La restauration réinstalle le PSK précédent ou vide le slot » (sans condition sur la pose).

**3. ADR.** Rien directement ; `AGENTS.md:128` : « Reserve generation + `preparing` atomically before candidate installation » (donc `preparing` précède la pose).

**4. Code.** Réservation et passage à `Preparing { install_attempted: false }` sous le même verrou (`H/protocol.rs:297-326`) ; `install_attempted = true` posé **avant** l'appel d'écriture (`H/transaction.rs:826, 831`) ; `abandon` écrit toujours `previous_psk` vers le backend, que la pose ait commencé ou non (`H/transaction.rs:731-762`, `write_then_record`). Test : `failed_restore_keeps_preparing_ownership_and_can_be_retried` (`H/tests/transaction_cancellation.rs:277`). Commentaire de conception : `H/transaction.rs:82-97`.

**5. Faits.** Pour `contrat` : `AGENTS.md:128` impose le comportement du code ; C:1566 est la phrase imprécise ; l'écriture de restauration sans pose préalable est une écriture idempotente de la valeur actuelle (lecture : le PSK précédent est déjà dans le slot si la pose n'a pas eu lieu) : sans conséquence de sécurité identifiée. Pour `code` : éviter l'écriture quand `install_attempted == false` (optimisation, aucune propriété). **Déclencheur d'escalade : non** (le code applique l'invariant AGENTS ; le contrat est aligné dessus). Pas de changement sur le fil.

**6. Proposition** : générique. **Oui** (contrat mal formulé : C:1566 et la colonne « Slot » de C:1563 contredisent C:1553-1556 et `AGENTS.md:128`).

**7. À citer** : `clauses: ['§11.1:1553-1556', '§11.1:1563', '§11.1:1566-1568', '§11.3:1672-1677', '§13:2321-2322']` ; code : `H/protocol.rs:297-326`, `H/transaction.rs:82-97, 731-762, 826-831`.

---

## D-20 : pair à PSK statique configuré `Empty` jusqu'au premier commit statique

**1. Audit** (AUD:304) : `ambigu`. « un pair à PSK statique configuré est `Empty` dans la table jusqu'au premier commit statique. »

**2. Contrat.** C:1561 : `configured_static` = « PSK statique de configuration, sans propriétaire transactionnel ». C:1613 : commit `static_psk` → `configured_static`. C:1874 : « En `static_psk`, la fermeture rollbacke vers `configured_static` ». C:1586 : tout `release` en `configured_static` est un no-op. Le texte suppose qu'un pair à PSK statique est dans cet état avant la première transaction ; il ne dit pas comment l'état initial est posé.

**3. ADR.** Rien (ADR:922-923 : « Le PSK statique reste une donnée de configuration »).

**4. Code.** Les slots naissent `Empty` (`PeerSlot::default`, `H/transaction.rs:269-277`) ; `ConfiguredStatic` n'est posé qu'au commit statique (`H/protocol.rs:716`). Le PSK statique configuré est tenu à part dans le cache `static_psks` construit au démarrage (`H/server.rs:42-57`, `H/transaction.rs:~387`). Un rollback d'une première négociation statique restaure l'état précédent, donc `Empty` (pas `configured_static`, C:1874), `previous_psk` redonnant le PSK au plan de données (`H/transaction.rs:731-762`). Effets observables : projection de la console (`H/telemetry.rs:100-103` : `Empty` → `PskSlotKind::Empty`, `ConfiguredStatic` → `Static`) ; `release`, `clear_slot`, récupérateur et renouvellement dans le tunnel traitent `Empty` et `ConfiguredStatic` de la même façon (`H/transaction.rs:949-955`, `H/origin.rs:113-136`).

**5. Faits.** Pour `contrat` : aucune différence de sécurité ; décrire l'état initial réel (« tout slot naît vide ; le PSK statique de configuration est porté par le cache de baseline ; `configured_static` est l'état d'un pair dont une négociation statique a commit ») simplement ; Pour `code` : initialiser les slots des pairs avec PSK statique en `ConfiguredStatic` au démarrage (changement de la projection console `Static` visible via l'API ; pas de format sur le fil mais une vue d'API : à examiner). Aucun déclencheur d'escalade trouvé (garanties inchangées ; pas d'invariant AGENTS touché).

**6. Proposition** : générique. **En partie** : le contrat est contredit (C:1874 suppose l'état) mais la correction peut aussi bien se faire dans le code ; rien ne tranche dans les faits relevés.

**7. À citer** : `clauses: ['§11.1:1561', '§11.1:1586', '§11.2:1613', '§12.2:1842-1843', '§12.2:1873-1875']` ; code : `H/transaction.rs:269-277, 731-762, 949-955`, `H/protocol.rs:716`, `H/server.rs:42-57`, `H/telemetry.rs:100-103`.

---

## D-22 : backend de simulation (dry-run) sans handshake

**1. Audit** (AUD:306) : `ambigu`. « le backend de simulation de production ne rapporte jamais de handshake (`(_, None) => false`) ; seul appelant de `with_handshakes` hors `W/dryrun.rs` : `O/tests.rs:597`. » REVIEW-B07 l. 197 : « Dry-run : tout `confirm` refusé ».

**2. Contrat.** Aucune mention de dry-run, de simulation ou de mode `--dev` dans C (`grep -i 'dry-run\|dry_run\|simulation\|--dev'` : aucun résultat). Le contrat décrit le comportement de production (preuve de handshake, C:1606-1608).

**3. ADR.** Rien sur dry-run dans ADR-005. `AGENTS.md:113` : hors développement explicite, un backend noyau/WireGuard indisponible est une erreur de démarrage, « never fall back silently to simulation/dry-run » ; `AGENTS.md:200`.

**4. Code.** Production dry-run = `DryRunBackend::new()` (`orchestrator/data_plane.rs:12-14`) : `peers()` rend `last_handshake: None` sauf `simulate_handshakes` (`crates/helios-wireguard/src/dryrun.rs:61-70, 235-261`) ; `with_handshakes()` (dryrun.rs:68) n'est appelé que dans `orchestrator/tests.rs:620` (le numéro 597 d'AUD est périmé). Donc en dry-run, `observed.last_handshake == None`, `(_, None) => false` (`H/protocol.rs:595`) : toute confirmation est rejetée après l'attente de 45 s ; aucun commit possible. Les tests de `heliosd` utilisent un faux plan de données avec `dry_run: true` (`H/tests/fixtures.rs:523`), pas `DryRunBackend::new()` ; la branche `save_for_development` (`H/transaction.rs:1104`) n'est donc atteinte que par ces tests (lecture). `docs/testing/TESTING.md:997` : « Le dry-run ne prouve rien du plan de données ».

**5. Faits.** Pour `pas_un_ecart` / `sans_objet` : le contrat ne couvre pas un mode de développement ; `AGENTS.md:113, 200` cantonnent le dry-run au développement ; l'écart « ambigu » vient d'un silence sur un mode hors périmètre normatif. Pour `contrat` : ajouter une phrase au contrat (hors §11) est faisable mais écrit du comportement de développement dans une spécification de production. Pour `code` : aucun fait. Aucun déclencheur d'escalade : la valeur de sécurité (jamais de commit sans preuve) est même renforcée.

**6. Proposition** : « écrire que le mode dry-run ne rapporte jamais de handshake et ne commit donc jamais ». **En partie.** Exacte pour `DryRunBackend::new()` (constructeur de production) ; inexacte pour `with_handshakes()` (constructeur de test) et pour le fait de l'écrire dans le contrat (qui n'a aucune section sur les modes de développement) ; alternative `pas_un_ecart` à considérer.

**7. À citer** : `clauses: []` (aucune clause à modifier, ou `§11.2:1606-1608` si une phrase est ajoutée) ; `AGENTS.md:113, 200` ; code : `orchestrator/data_plane.rs:12-14`, `crates/helios-wireguard/src/dryrun.rs:61-70, 235-261`, `H/protocol.rs:594-598`, `docs/testing/TESTING.md:997`.

---

## D-24 : liste fermée des causes de rollback (§11.3)

**1. Audit** (AUD:307) : `ambigu` (R-01). « le code déclenche le rollback pour des causes hors de la liste fermée (table §3) ; toutes avant la signature sauf D-25. » AUD:172-190 : déclencheurs hors liste : lecture de référence en échec, échec RNG, échec ML-KEM/matériau, échec de signature de la réponse, échec de pose, refus de `prepare` avant réservation, lecture `after` en échec, slot déplacé ou génération épuisée, destruction de la future (90 s, abort, arrêt).

**2. Contrat.** Contradiction interne :
- C:1638-1644 (§11.2) : « **Tout échec avant que l'étape 5 ait produit une signature valide** — y compris l'échec de signature lui-même — déclenche le rollback conditionnel » (liste ouverte) ;
- C:1660-1670 (§11.3) : « Helios restaure le slot précédent **si, et seulement si**, l'un de ces événements survient avant la signature du commit » (liste fermée de huit causes).
Les deux se contredisent pour tout échec avant la signature absent de la liste (RNG, ML-KEM, signature de réponse, pose, lecture backend en échec, slot déplacé). C:1641-1642 : après la signature, jamais de rollback. §11.1 priorité 5 (C:1593-1594) ajoute un no-op si le slot a bougé.

**3. ADR.** Rien.

**4. Code.** Tout échec avant la signature passe par `abandon` : `H/protocol.rs:360-452` (RNG, matériau, signature de réponse, pose : `abandon` puis `Err`), 489-657 (confirm : `Err`, puis `guard.roll_back()` côté `A/server.rs:595-623`) ; la garde `RollbackGuard` détruit aussi sur abandon de future (`A/transaction.rs:114-139`). Après la signature : plus de rollback (D-25 corrigé, commit `9b34e6eb`, `H/protocol.rs:670-740` ; CORRECTIONS.md §2 ligne D-25/D-06).

**5. Faits.** Pour `contrat` : contradiction réelle entre C:1638 et C:1660 (cas de la règle de classement « le texte se contredit ») ; restreindre le code à la liste fermée laisserait un candidat posé sans rollback sur échec RNG/matériau, ce qui est inadmissible (`AGENTS.md:129`) ; élargir §11.3 à « tout échec avant la signature (liste indicative) » aligne contrat et code et n'affaiblit rien. Pour `code` : aucun fait. **Déclencheur d'escalade : non** (garantie renforcée, pas d'invariant affaibli ; `AGENTS.md:129` appuie le code).

**6. Proposition** : générique. **Oui** (contrat mal formulé : liste « si, et seulement si » contredite par C:1638).

**7. À citer** : `clauses: ['§11.2:1638-1644', '§11.3:1660-1670', '§11.1:1593-1594']` ; code : `H/protocol.rs:360-452, 489-657`, `A/server.rs:544-623`, `A/transaction.rs:114-139`.

---

## D-26 : échec de la restauration backend, pair réservé sans reprise

**1. Audit** (AUD:309) : `surplus / ambigu` (R-03). « si la restauration backend échoue, le slot reste `Preparing` et le pair réservé ; `roll_back` désarme quand même la garde (94), le récupérateur ignore `Preparing`, `prepare` refuse ; seuls retrait du pair ou redémarrage libèrent ; la carte disait « fail-closed » sans signaler l'absence de reprise. »

**2. Contrat.** Silence : C:1672-1677 (§11.3, derniers alinéas) : « Le backend restaure aussi son état en cas d'échec de cette écriture » (c'est le backend, côté `configure_peer`, pas le rollback de la gateway) ; rien sur un rollback dont l'écriture de restauration échoue (état du slot, retry, sortie). C:1923 : les limites ne visent jamais un candidat.

**3. ADR.** Rien.

**4. Code.** `abandon` : si l'écriture échoue, `slot.state` reste `Preparing`, le pair reste dans `peers` et l'enregistrement `active` reste (`H/transaction.rs:679-790`, journal « peer remains fail-closed until its owner confirms or rolls back, or an operator acts », 761-768 ; `write_then_record`, 588-618, `record` non exécuté). `RollbackGuard::roll_back` désarme après le retour de `rollback`, qui rend `()` quel que soit le résultat (`A/transaction.rs:98-106`) : aucune reprise automatique. La connexion de l'`owner` est fermée, donc seul un nouveau `rollback` du même identifiant ou un `confirm` ultérieur (impossible : plus de connexion) peut conclure ; `prepare` est refusé tant que `peers` contient le pair (`H/protocol.rs:210-218`) ; `reclaimable` et `clear_slot` ignorent `Preparing` (`H/transaction.rs:949-952, 1048-1051`) ; sortie : `peer remove`/réadmission (`settle_admission`) ou redémarrage (`H/transaction.rs:319-355`). Tests : `failed_restore_keeps_preparing_ownership_and_can_be_retried` (`H/tests/transaction_cancellation.rs:277`, reprise à la main par un second `rollback`), `a_fail_closed_peer_is_committed_by_its_owners_proven_confirm` (`H/tests/transaction.rs:95`). D-27 (écriture en tâche détachée, `d4bb5b74`) ne change pas ce point ; CORRECTIONS.md l. 131 : « D-26 reste un choix prudent à écrire au contrat ».

**5. Faits.** Pour `contrat` : documenter l'état « fail-closed » (pair réservé, slot `preparing`, sortie par retrait/redémarrage) comme choix prudent, comme le dit CORRECTIONS.md. Pour `code` : une reprise (nouvel essai borné, ou récupérateur qui retente la restauration d'un `Preparing` dont l'écriture a échoué) aligne la gateway sur `AGENTS.md:129` (« Rollback must survive … ») ; changement de comportement non anodin (écritures répétées, boucle sur un backend défaillant). **Déclencheur d'escalade : possible** (`AGENTS.md:129` ; disponibilité d'un pair réservé sans issue ; deux lectures plausibles). Pas de format sur le fil.

**6. Proposition** : générique. **En partie** : le contrat est muet (non « mal formulé ») ; décider entre documenter la limite (contrat) et ajouter une reprise (code) engage un invariant.

**7. À citer** : `clauses: ['§11.3:1672-1677', '§12.3:1923']` ; `AGENTS.md:129` ; code : `H/transaction.rs:588-618, 679-790, 949-952, 1048-1051`, `A/transaction.rs:98-106`, `H/protocol.rs:210-218`, tests `transaction_cancellation.rs:277`, `transaction.rs:95`.

---

## D-30 : repos de 10 s dû dès `install_attempted`

**1. Audit** (AUD:313) : `ambigu` (R-07). « le repos de 10 s est dû dès `install_attempted = true` (posé avant l'appel), y compris si la pose a échoué sans atteindre le plan de données. »

**2. Contrat.** C:1675-1677 : « Après un rollback survenu après installation du candidat, le pair entre dans la période de repos de dix secondes de §4.5 avant d'accepter une nouvelle pose. » C:757 (tableau §4.5) : « repos après rollback post-installation | 10 secondes par pair ». C:793-796 : « Un rollback survenu après la pose d'un candidat arme en outre dix secondes de repos pour ce pair : une identité de négociation volée mais privée de la clé WireGuard ne peut pas maintenir le slot en oscillation continue. » Deux lectures de « après installation / après la pose » : (a) après le début de l'appel d'installation ; (b) après l'acquittement du plan de données.

**3. ADR.** Rien.

**4. Code.** `install_attempted = true` est posé avant l'écriture (`H/transaction.rs:821-831`, doc 86-97 : « Set before the call, not after it, so that it is true even when the call is cancelled or fails: at that point the gateway does not know what the data plane holds, and §11.3's rest period is owed either way ») ; `abandon` arme `resting_until = now + 10 s` si `install_attempted` (`H/transaction.rs:747-757`) ; `prepare` refuse pendant le repos (`H/protocol.rs:219-228`) ; effacé à la réservation suivante (`H/protocol.rs:317`). Test : `a_rolled_back_candidate_rests_the_peer` (`H/tests/transaction.rs:961`).

**5. Faits.** Pour `contrat` : la raison du repos (C:793-796) vaut aussi quand la pose a échoué à mi-chemin : état du plan de données inconnu, écriture de restauration émise ; la lecture (a) est la plus protectrice ; l'écrire (« dès que l'installation est tentée, y compris échouée ») lève l'ambiguïté sans affaiblir. Pour `code` : lire (b) (repos seulement si la pose a abouti) affaiblirait la défense anti-oscillation pour un identifiant volé qui provoquerait des échecs de pose (possibilité non établie). **Déclencheur d'escalade : non** si le contrat se range sur le code ; oui si on choisit (b) (affaiblit une garantie, §4.5, mais pas §17 ni AGENTS). Pas de format sur le fil.

**6. Proposition** : générique. **Oui** (contrat à préciser sur la lecture (a), qui est celle du code et la plus sûre).

**7. À citer** : `clauses: ['§11.3:1675-1677', '§4.5:757', '§4.5:793-796']` ; code : `H/transaction.rs:82-97, 747-757, 821-831`, `H/protocol.rs:219-228, 317`, test `H/tests/transaction.rs:961`.

---

## Tableau récapitulatif

| Écart | Faits dominants | Escalade | Proposition de l'hôte exacte |
| --- | --- | --- | --- |
| D-01 | séquence du watcher inobservable (C:1626-1630, 2362-2367, 3173) ; C:2321-2322 périmé ; référence `None` non traitée par le contrat (`protocol.rs:596`) | possible (§17 C:2712, `AGENTS.md:126`) si la référence absente est écrite | en partie |
| D-05 | C:1537 contre C:1612 ; code + test (génération 2) suivent C:1537 | possible (jeton de propriété, `AGENTS.md:127`) | oui (lignes périmées : 1537, 1612) |
| D-08 | texte exige génération ; code = identité transaction + challenge, équivalent par construction (lecture) | possible (`AGENTS.md:127`, ADR:901-904) | en partie |
| D-10 | consommation précoce (plus stricte), atomicité et règle 7 tenues ; C:923-931 en tension interne ; ADR « à l'acceptation » | possible (§17 C:2698, ADR:816-819) | en partie |
| D-12 | contrat muet ; confiance relue à la requête seulement, admission relue au commit | oui (deux lectures, impact sécurité ; `AGENTS.md:133-143`) | non |
| D-16 | données d'état C:1563 et priorité 3 non reflétées ; effet équivalent | non | oui (+ corriger « nouvel instant de pose ») |
| D-17 | retrait plan de données avant révocation du slot ; invariant tenu par D-28 ; fenêtre remove/réadmission à vérifier | non (sauf fenêtre de réadmission avérée) | en partie |
| D-18 | verrou global plus fort que « par clé » ; C:1573 admet le verrou | oui si changement de code (`AGENTS.md:128`) ; non en contrat | en partie |
| D-19 | C:1566 contredit C:1553-1556 et `AGENTS.md:128` ; code conforme à AGENTS | non | oui |
| D-20 | C:1874 suppose `configured_static` initial ; code `Empty` + cache ; sans effet de sécurité | non | en partie |
| D-22 | contrat sans section dry-run ; `new()` jamais de handshake, `with_handshakes()` test ; `AGENTS.md:113` | non | en partie |
| D-24 | C:1638 (tout échec) contredit C:1660 (liste fermée) ; code = tout échec | non | oui |
| D-26 | contrat muet ; fail-closed sans reprise (`A/transaction.rs:98-106`) | possible (`AGENTS.md:129`) | en partie |
| D-30 | deux lectures « après installation » ; code = lecture la plus protectrice | non (oui si lecture (b)) | oui |

Escalade présente ou possible : D-12 (oui) ; D-01, D-05, D-08, D-10, D-26 (possible, à trancher par l'hôte) ; D-18 (oui seulement pour un changement de code). Propositions fausses : D-12 (non). Propositions partielles : D-01, D-08, D-10, D-17, D-18, D-20, D-22, D-26.
