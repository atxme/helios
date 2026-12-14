# B60 — Revue du classement (D-45, D-47, D-52)

- Relecteur : Claude Sonnet 5.5 (distinct de l'auteur du classement)
- Date : 2026-12-14
- Base : `main` 03897935 (code lu dans `~/helios-wt/fix-formal-lot3`, même commit, lecture seule)
- Fiches relues : D-45, D-47, D-52 (`formal/governance/corrections/fixes.yaml`)
- Références : METHODE.md (« Règle de classement », « Escalade obligatoire », « Règle dure »), AUD-08-orion.md, `~/.cache/helios-formal/b60/state.md`, NEGOCIATION-DE-CLE-V5.md §4.5, §7.4, §7.5, §12.2, §15.2, AGENTS.md (« Key negotiation », « Identity, trust and crypto »).

Les numéros de ligne du code sont ceux de ce commit ; ils diffèrent de quelques lignes de `state.md`.

---

## D-45 — Feuille cliente d'enrôlement : borne de fin de `assert_client_leaf`

**Verdict : classement refusé** (la disposition `code` n'est pas démontrée, la clause citée ne dit pas ce que la fiche lui fait dire, et la correction décrite casserait toute émission).

### Constats

1. **La clause §15.2 est mal lue.** La fiche affirme : « Le §15.2 fixe la fenêtre de validité (positive, 24 heures au plus) que la feuille émise doit porter ; le texte est clair ». Or la ligne 2464 de NEGOCIATION-DE-CLE-V5.md (`not_before_unix`, `not_after_unix` | fenêtre positive de 24 heures au plus) est dans le tableau des champs de l'`EnrollmentInvitation`. C'est la fenêtre de l'invitation, pas celle des feuilles. Le §15.2 ne contient aucune clause sur la validité des feuilles TLS/PQ émises. Les seules bornes de contrat sur une feuille PQ sont celles de la vérification (l. 528-529 : `not_before <= not_after`, 825 jours au plus, période courante). L'audit d'origine disait d'ailleurs « §15.2 (aucune clause) » et « sans conséquence lisible » (AUD-08-orion.md:198). La fiche a donc durci l'audit en « texte clair » sans clause à l'appui. Règle `code` non satisfaite (« le contrat est clair … et le code s'en écarte »).
2. **Le contrôle actuel est réel mais interne au code.** `assert_client_leaf` documente `[from_unix, until_unix]` (`crates/aether/src/certificates/x509.rs:237-243`). `accept_request` l'appelle avec `leaf_validity.0, leaf_validity.0` (`crates/astra-operator/src/signing/enrollment.rs:243-247`). L'émetteur fixe lui-même `not_before/not_after = leaf_validity` (`signing/mod.rs:231-232`, `enrollment.rs:224-225`) et refuse l'intervalle vide (`enrollment.rs:178`). Le défaut est un auto-contrôle a posteriori affaibli, sans exigence de contrat qu'une preuve puisse citer.
3. **La correction décrite (« passer `leaf_validity.1` comme borne de fin ») est fausse.** `assert_covers` refuse si `facts.not_after <= until_unix` (`x509.rs:192`), c'est-à-dire borne de fin exclusive. La feuille TLS émise porte exactement `not_after = leaf_validity.1`. Avec `until = leaf_validity.1`, chaque feuille correctement émise serait rejetée (« expires inside its window »). Les autres appelants passent bien une borne strictement inférieure à l'expiration (`client/grant.rs:501-505` et `client/stage.rs:291-295` avec `window.not_after`, les tests de `x509.rs:681-689` avec `not_after - 1`). La bonne borne est `leaf_validity.1 - 1` (l'intervalle étant non vide, pas de dépassement), ou une API qui dit « exclusive ». Pas de problème d'horloge : le contrôle compare des constantes de l'émission, pas `now`.
4. **« les deux appels, TLS comme PQ » n'est pas ce que le code fait.** Le contrôle PQ n'est pas un `assert_client_leaf` : c'est `PqCertificate::verify(..., leaf_validity.0)` (`enrollment.rs:249-256`), qui vérifie un instant, avec une borne de fin **inclusive** (`messages.rs:86`, `now_unix > not_after_unix`). Vérifier la fin de la feuille PQ demande donc un second appel `verify` à `leaf_validity.1` (inclusif, valide) ou une comparaison directe, pas « passer `.1` ». La fiche ne le décrit pas. Même motif ailleurs dans `signing/gateway.rs:61-67` (hors périmètre, à noter).
5. Escalade : aucun déclencheur (pas de garantie §17, pas d'invariant ADR-005, ni format ni compatibilité). `weakens_guarantee: false` est correct. Le défaut est le classement et la description de la correction, pas la sécurité.

### Changements requis

- Reclasser. Deux issues défendables : (a) `code+contrat`, avec une phrase ajoutée au §15.2 disant que les feuilles émises couvrent la fenêtre choisie par l'opérateur et sont vérifiées sur toute cette fenêtre avant écriture (exigence nouvelle, forcément plus forte, à faire valider comme telle) ; ou (b) `pas_un_ecart` / durcissement hors campagne, puisqu'aucune clause n'est violée. Dans les deux cas, retirer l'affirmation « §15.2 fixe la fenêtre de validité (24 heures) » de la rationale et corriger `clauses`.
- Remplacer la correction par : TLS `assert_client_leaf(.., leaf_validity.0, leaf_validity.1 - 1)` ; PQ, vérification supplémentaire à `leaf_validity.1` (inclusif) ou égalité explicite `not_after_unix == leaf_validity.1`. Ajouter un test d'émission nominale (la feuille émise est acceptée) en plus du test de rejet.
- Ne pas réécrire le §15.2 pour « coller » : si le contrat est complété, la phrase doit imposer la couverture complète, pas la décrire par ce que fait le code.

---

## D-47 — Deux attentes de 5 s autour du commit

**Verdict : classement validé avec réserves**

### Constats

1. **Les deux 5 s ont des sens distincts, comme la fiche le dit.**
   - Orion : attente de la trame de commit après envoi de la confirmation, littéral `Duration::from_secs(5)` (`crates/aether-key-negotiation/src/client.rs:62-67`, erreur `CommitTimeout`). C'est une borne sur la latence de commit de la gateway, observable par le pair.
   - Gateway : `COMMIT_DELIVERY_TIMEOUT` (`endpoint.rs:137-138`), utilisée seulement par `drain_then_close` (`server.rs:668-673`) pour laisser le pair prendre la dernière trame avant `connection.close`. Échec journalisé et avalé, aucun effet sur la transaction déjà commitée.
2. **Le contrat est bien incomplet, pas contradictoire.** Le tableau §4.5 (l. 735-761) liste « délai de réponse au `challenge_request` 5 s », « délai de réponse de préparation 15 s », « délai de confirmation WireGuard 45 s », et aucune attente de commit. Le §7.4 ne donne ni délai ni sort d'un commit absent (l. 1053-1066). Aucune ligne du contrat ni de l'ADR-005 ne fixe une autre valeur : `disposition: code+contrat` est cohérente avec le classement (D-37) et aucun déclencheur d'escalade ne s'applique (valeurs inchangées, ni format ni compatibilité, aucune garantie touchée). `weakens_guarantee: false` est correct.
3. **Ajouter des lignes est une clarification seulement sous conditions** (réserves) :
   - La ligne « attente du commit par Orion, 5 secondes » documente une contrainte que la gateway subit déjà (elle doit commiter en moins de 5 s après la confirmation, sinon Orion échoue en `CommitTimeout`). C'est acceptable comme constat de la valeur en vigueur ; elle ne doit pas être rédigée comme une nouvelle exigence de conformité de la gateway.
   - La ligne « laisser le pair prendre la dernière trame, 5 secondes » est une attente locale de la gateway, sans effet protocolaire : elle doit être formulée comme informative (attente de drainage avant fermeture, échec sans effet) pour ne pas devenir une obligation testable erronée.
4. **Incohérence de la fiche.** La rationale veut deux sens distincts (« les deux sens restent distincts »), mais le champ `proposition` parle d'« une constante partagée pour les 5 s ». Partager `COMMIT_DELIVERY_TIMEOUT` couplerait deux sémantiques, et un réglage futur d'une borne changerait silencieusement l'autre. La correction doit nommer une constante propre au client (par exemple `COMMIT_WAIT_TIMEOUT`, dans `endpoint.rs` à côté de `CHALLENGE_TIMEOUT` et `RESPONSE_TIMEOUT`, déjà importées par `client.rs:14`).
5. Hors périmètre mais à noter dans le contrat : le §7.4 ne dit pas ce que fait Orion si le commit n'arrive pas dans le délai alors que la gateway l'a peut-être posé (le §12.2 couvre le cas « reçu n'atteint pas l'état d'Orion »). Ne pas l'ajouter dans cette correction ; le consigner comme observation.

### Changements requis

- Corriger `proposition` / rationale : constante nommée propre au client, `COMMIT_DELIVERY_TIMEOUT` non réutilisée.
- Rédiger les deux lignes §4.5 comme constat de valeurs en vigueur, la seconde marquée comme attente locale sans effet normatif sur le pair ; ne pas modifier le §7.4 au-delà d'un renvoi au tableau.
- Test : la constante client vaut 5 s ; aucune autre valeur changée.

---

## D-52 — Borne de deux secondes du `release`

**Verdict : classement validé avec réserves**

### Constats

1. **Le contrat est clair sur la portée.** §12.2 (l. 1853-1855) : « Une déconnexion VPN explicite en mode `ml_kem` déclenche un `release` … **avant** le démontage … La tentative est bornée à deux secondes et son échec ne retarde jamais davantage la déconnexion. » Le sujet est « la tentative » entière, pas la requête HTTP. Le §7.5 (l. 1122-1126) ajoute « Orion … attend au plus deux secondes » pour la réponse. La fiche ne cite que §12.2 ; il faut ajouter §7.5 aux `clauses` (la bonne lecture est cohérente avec les deux : la tentative entière est bornée à 2 s, dont l'attente de réponse).
2. **Le code ne borne que la requête HTTP.** `RELEASE_TIMEOUT` (2 s) est appliqué au seul `reqwest::Client::builder().timeout(..)` (`crates/orion-core/src/key_negotiation.rs:687`, `:762`). Avant, `release_for_profile` (`:702`) fait `tunnel_routed_address` (analyse d'URL, sans DNS, immédiat), `identities.load(..).await` (`:723`, trait asynchrone d'un magasin protégé, pouvant bloquer sur DPAPI/TPM ou un verrou), puis `authenticate_release` (signature ML-DSA-65, synchrone, courte). `release_installed_psk` (`crates/orion-core/src/backend/controller.rs:580-611`) n'ajoute aucun `tokio::time::timeout`. Seul appelant de production : `disconnect` (`controller.rs:627`), donc aussi la suppression de profil.
3. **Le chemin de déconnexion ne tient pas la promesse.** `disconnect` attend `release_installed_psk(...).await` (`controller.rs:627`) avant `backend.down` (`:629`). Les erreurs sont avalées (`:597-609`), mais le temps ne l'est pas : un `identities.load` lent ou bloqué retarde la déconnexion sans borne, ce que « ne retarde jamais davantage » interdit. L'écart est donc réel.
4. **Ce qui doit rester dans les 2 s** : toute la tentative, de l'entrée de `release_for_profile` jusqu'à la lecture du statut, soit chargement de l'identité, décodage du certificat, signature, requête et réponse. L'enveloppe `tokio::time::timeout(Duration::from_secs(2), …)` doit entourer l'appel complet, de préférence dans `release_for_profile` ou `release_installed_psk` (un seul endroit, couvert par un test avec `IdentityProvider` bloquant). Conséquences :
   - La borne est un budget partagé, pas 2 s + 2 s : il faut soit supprimer `.timeout(RELEASE_TIMEOUT)` du client HTTP, soit le garder comme ceinture mais sans qu'il puisse repousser la borne globale. Ne pas empiler.
   - `tokio::time::timeout` n'interrompt pas du code synchrone : la signature ML-DSA et un éventuel `load` bloquant sans point d'attente ne sont pas préemptés. Si `ProtectedIdentityStore::load` fait des appels bloquants (DPAPI) dans le même fil sans `spawn_blocking`, l'enveloppe ne suffit pas ; le vérifier avant de déclarer la correction complète.
   - Au dépassement, journaliser comme l'échec actuel (`warn`, « sans confirmation ») et poursuivre vers `down()` ; ne pas zéroïser avant, et ne pas faire échouer `disconnect`.
5. Escalade : aucun déclencheur. La correction resserre vers le contrat (garantie de non-blocage de la déconnexion), sans toucher au format, à la compatibilité, ni aux invariants « Post-commit `release` belongs inside the WireGuard tunnel » (conservés : pas de repli sur le port public). `weakens_guarantee: false` est correct. Aucun affaiblissement de la propriété « le PSK est zéroïsé côté Orion dans tous les cas » : la zéroïsation locale suit.

### Changements requis

- Ajouter `§7.5` aux `clauses`.
- Préciser dans la rationale : une seule enveloppe de 2 s sur `release_for_profile` (identité comprise) ; pas de cumul avec le délai HTTP ; vérifier que `identities.load` est réellement annulable (sinon `spawn_blocking` ou équivalent, sans changer la sémantique de zéroïsation).
- Test : fournisseur d'identité qui ne répond jamais, `disconnect` rendu en un peu plus de 2 s au plus et `down()` appelé ; test existant `NeverReadIdentity` (`key_negotiation/tests.rs:496-503`) à conserver.

---

## Synthèse

- D-45 : classement refusé — §15.2 décrit la fenêtre de l'invitation et non celle des feuilles, donc `code` non démontré ; la correction `leaf_validity.1` rejetterait toute feuille émise (borne exclusive, `x509.rs:192`) et ne couvre pas le contrôle PQ (`verify` à instant unique, inclusif).
- D-47 : classement validé avec réserves — `code+contrat` correct, les deux 5 s sont distincts ; constante propre au client (pas de constante partagée) et lignes §4.5 rédigées comme constat de valeurs en vigueur, la seconde informative.
- D-52 : classement validé avec réserves — `code` correct, la borne de 2 s doit couvrir toute la tentative (identité, signature, requête) en une seule enveloppe, avec §7.5 ajouté aux clauses et vérification que `identities.load` est annulable.

---

## Seconde passe

Relecture limitée aux fiches mises à jour (fixes.yaml, 2026-12-14).

### D-45 — `pas_un_ecart`, statut `clos`, durcissement hors contrat

**Verdict : classement validé avec réserves**

- Acceptable au regard de METHODE.md : la table de classement admet `pas_un_ecart` pour un écart « requalifié ». C'est ici le cas, puisqu'aucune clause ne porte sur la validité des feuilles émises (§15.2 l.2464 vise l'invitation). C'est aussi le choix le plus conforme à la méthode : on ne crée pas d'exigence de contrat pour l'aligner sur un contrôle interne. `code+contrat` aurait ajouté une exigence nouvelle sans besoin du contrat ; `escalade` n'a pas de déclencheur. `clauses: []` et `weakens_guarantee: false` sont corrects.
- La correction annoncée est désormais la bonne : TLS sur `[leaf_validity.0, leaf_validity.1 - 1]` (borne exclusive d'`assert_covers`, `x509.rs:192` ; l'intervalle étant non vide par `enrollment.rs:178`, pas de dépassement) et PQ par un second `verify` à `leaf_validity.1` (borne inclusive, `messages.rs:86`).
- Réserves : (1) le statut est `clos` alors qu'un changement de code reste prévu : la branche du lot doit le porter et la revue de correction doit le relire, avec un test d'émission nominale (feuille acceptée) et un test de rejet ; sinon le durcissement se perd sans trace. (2) Le champ `proposition` garde l'ancien énoncé ; sans conséquence tant que la rationale prévaut, mais à ne pas citer comme contrat. (3) Le durcissement ne doit pas être invoqué plus tard comme preuve d'une exigence du §15.2.

### D-47 — `code+contrat`

**Verdict : classement validé** (réserves levées, une remarque résiduelle)

- Constante propre au client, pas de constante partagée : levé. Deux lignes §4.5 en constat, l'une normative (attente du commit par Orion), l'autre informative (remise gateway) : levé.
- Remarque résiduelle : le champ `proposition` parle toujours d'« une constante partagée ». Il contredit la rationale ; l'implémenteur doit suivre la rationale. À corriger si le champ est repris dans un rapport.

### D-52 — `code`

**Verdict : classement validé** (réserves levées)

- `§7.5` ajouté aux clauses. Enveloppe unique de 2 s autour de la tentative entière, sans cumul avec le délai HTTP, poursuite de la déconnexion à l'expiration : levé.
- Pour « ne retarde jamais davantage la déconnexion », un `tokio::time::timeout` qui rend la main à l'expiration suffit tant que l'attente est un point `.await` annulable. La seule limite est un blocage synchrone dans `identities.load` ou la signature, sans point d'attente, que l'enveloppe ne préempte pas ; l'implémenteur a déjà ce contrôle à sa charge. Test attendu : fournisseur d'identité qui ne répond jamais, `down()` appelé après environ 2 s.

### Synthèse seconde passe

- D-45 : validé avec réserves (pas_un_ecart acceptable ; le durcissement doit être porté et relu sur la branche du lot).
- D-47 : validé (la `proposition` obsolète est à ignorer).
- D-52 : validé (test de blocage de `identities.load` à fournir).
