# B61 — relecture finale de branche (fix/formal-lot5)

Périmètre : code e7ba85a8..fcd55d2f (D-08, D-17, D-16, D-12, D-56) et contrat
bdb4778e..fcd55d2f (NEGOCIATION-DE-CLE-V5.md, ROTATION-CERTIFICATS.md), relus
d'un bloc, avec le code environnant de la tête du worktree (26ed00d1, fusion de
main sans effet sur ces fichiers). Lecture seule, sans cargo. Les mineurs
différés de progress.md (D-08 M-2/M-4, D-17 M-3, D-16 M1/M2/M3 restant, D-12
M3/M4, lacune du test de révocation, deux mineurs de contrat) ne sont pas
rouverts.

## Verdict

**À corriger** : un Important (I-1), aucune régression. I-1 est un résidu
antérieur à B61, mais le texte de D-17 amendé par cette branche et un invariant
d'AGENTS.md le contredisent. Hors I-1, la branche est prête : les cinq
corrections se composent sans ordre de verrous circulaire, sans mutation à une
génération périmée, sans révocation perdue et sans effet durable avant un
refus. Deux sorties possibles pour I-1 : une passe de code (voie 1 ci-dessous),
ou une décision de l'hôte qui l'ouvre en fiche nouvelle et ne clôt pas D-17 en
`corrige` sur sa partie plan de données.

Décompte : Critique 0, Important 1, Mineur 3.

## Ce qui a été vérifié et tient

- **Ordre des verrous.** `retired` est un `std::sync::Mutex` feuille, jamais
  tenu sur un `await` (`is_retired`, `clear_retirement`, `retire_removed`,
  `extend` du balayage). L'orchestrateur l'écrit sans attendre `transactions`,
  donc pas d'interblocage avec une écriture `write_then_record` qui tient
  `transactions` en attendant l'acquittement PSK de cette même boucle.
  `client_trust_holds` (D-12) prend le registre puis `network.read()` hors du
  verrou `transactions` ; `reclaim_restored` (D-16) lit le backend hors verrou,
  puis prend `transactions` seul. L'ordre `transactions → network.read →
  static_psks` est le même partout.
- **abandon → reclaim_restored → settle/marques → refus D-12.** Le refus D-12
  (`protocol.rs:686-698`) vient après les deux règlements d'admission et avant
  `raise_security_floor` : aucun effet durable avant le refus. La garde
  rollbacke avec `Some(generation)`. `abandon` règle d'abord l'admission : un
  pair retiré puis réadmis est révoqué, la génération bouge, et le contrôle D-08
  (`transaction.rs:823-831`) fait du rollback un no-op. Sinon la restauration
  incrémente la génération, et `reclaim_restored(…, next_generation)` ne touche
  au slot qu'à cette génération exacte. `reclaim` passe par `clear_slot`, qui
  règle l'admission et revérifie la génération. Aucune combinaison ne mute un
  slot à une génération périmée.
- **Annulation.** Le marquage de retrait est consommé seulement après
  `settle_slot(false)`. Une annulation pendant l'attente de `static_psks` laisse
  la marque, et une annulation entre révocation et réadmission laisse un slot
  `Revoked`, réadmis au règlement suivant : aucune révocation perdue. Une
  annulation pendant `reclaim_restored` laisse la restauration acquise (tâche
  `write_then_record`) ; le rollback relancé par le `Drop` de la garde trouve
  une génération déplacée et ne fait rien ; le sondage applique l'échéance
  (voir M-2). La garde reste armée jusqu'au retour du rollback, et
  `reserved_generation` est copié dans le rollback lancé depuis `Drop`.
- **Orion (D-56 avec D-33/D-39/lecture illisible).** `up` et `rekey_peer`
  enregistrent `Never` à la pose, après `configure_interface` ou le
  remplacement du pair, et `take_pose_reference` est le seul consommateur,
  appelé juste après une pose réussie : une référence restée d'une pose
  antérieure (connexion simple, restauration `RestorePrevious`) est toujours
  écrasée avant d'être prise. Vérifié dans les sources verrouillées :
  `defguard_wireguard_rs` 0.12.6 `host.rs:240` (`ReplacePeers`) et
  `wireguard-nt` 0.5.0 `adapter.rs:231` (`REPLACE_PEERS` posé par tout
  `set_config`), donc le pair est neuf sur les deux plateformes. Les valeurs
  brutes restent comparées entre elles (D-33). Une lecture en échec ne prouve
  rien et l'attente continue (inchangé). La garde de renouvellement est
  toujours désarmée après la preuve et avant la confirmation (D-39). La
  surveillance (`last_handshake_age`) n'utilise pas la référence de pose.
  En dry-run, `up` vide puis refait le handshake simulé, ce qui garde la
  surveillance cohérente.
- **Contrat ↔ code.** §11.2 étapes 3 à 6 (référence lue après l'acquittement
  sous le verrou, relecture de confiance puis plancher, génération incrémentée
  au commit), §11.3 (rollback conditionnel sur génération et transaction),
  §11.1 priorité 3 (rien sur `preparing`, évaluation après restauration), règle
  de l'état initial côté Orion et gateway, §13 étape 8 : conformes.
- **Restes.** Aucun TODO/FIXME, aucun `dbg!`/`println!` ajouté. Commentaires
  ajoutés en anglais (les seules mentions françaises sont des renvois au titre
  « §13 étape 8 »). Le code de test reste dans `tests/` ou sous `#[cfg(test)]`.
  Aucun secret dans les journaux ajoutés : PSK jamais formatés, certificat
  client public.

## Important

### I-1 — Un PSK de l'ancienne admission peut atteindre le plan de données d'un pair retiré puis réadmis, avec un slot `empty` qui ne le suit plus

Fichiers : `crates/heliosd/src/key_negotiation/transaction.rs:968`
(`install_candidate` écrit sous le verrou `transactions`),
`:895-900` (`abandon` → `write_then_record`),
`crates/heliosd/src/orchestrator/mod.rs:343-349` (`tokio::select!` non biaisé),
`crates/heliosd/src/orchestrator/commands.rs:356-359`,
`crates/heliosd/src/orchestrator/data_plane.rs:283-364` (`install_peer_psk`),
`crates/heliosd/src/key_negotiation/transaction.rs:1100` (la révocation suppose
le plan de données déjà nettoyé).

**Voie 1 (dans le périmètre de D-17).** Une préparation (ou une restauration de
rollback) de X tient `transactions` et attend l'acquittement de son
`InstallPskRequest`. L'orchestrateur traite d'abord la publication B, qui retire
X du plan de données et pose la marque, puis la publication C, qui réadmet X :
`select!` tire au hasard entre `cmd_rx` et `psk_rx` quand les deux sont prêts.
La requête PSK arrive ensuite. `install_peer_psk` trouve X dans la configuration
courante (C), remplace `peer.preshared_key` (l. 341) et écrit le pair (l. 364).
Le gestionnaire enregistre sa transition, puis le règlement suivant consomme la
marque : révocation, génération +1, cache statique effacé, réadmission `empty`.
Résultat : le plan de données et `network.peers[X].preshared_key` portent le
candidat ou le PSK restauré de l'ancienne admission, alors que le slot est
`empty` et que rien ne le suit plus :

- le récupérateur ne traite que `committed` : pas de 24 h ni de plafond pour un
  PSK `ml_kem` resté là ;
- aucun `release` ne le vise ;
- la prochaine préparation le relit comme `previous_psk`. En `static_psk`,
  l'engagement du client est alors vérifié contre l'ancien PSK
  (`protocol.rs:292`, `:333-349`), alors que §11.1 l. 1584-1590 dit qu'« une
  réadmission ne réutilise jamais la baseline de l'ancienne admission ».

Invariants contredits : AGENTS.md « Removal clears the data plane before
forgetting state; do not leave orphaned PSKs » et « stale generations must not
mutate newer state » (l'écriture a été décidée à la génération de l'ancienne
admission et modifie la nouvelle). Contrat amendé contredit : priorité 1
l. 1625-1631, qui promet une révocation avant toute réadmission effective.

Avant B61, le même entrelacement réutilisait tout l'ancien état (slot compris).
D-17 l'a réduit à ce résidu sans le fermer, et D-08 n'y change rien : le
rollback était déjà un no-op sur un slot non `preparing`. Ce n'est pas une
régression. Les revues par tâche ne pouvaient pas le voir, parce qu'il naît de
l'ordre de la file de l'orchestrateur.

**Voie 2 (antérieure, hors diff, même garantie).** `network_set`
(`crates/helios-api/src/routes/network.rs:195-197`) et le watcher
(`crates/heliosd/src/orchestrator/reload.rs:81`) appliquent
`adopt_runtime_secrets_from` contre la configuration courante au moment de
l'envoi. Si C est construite pendant que B attend encore dans la file, X est
toujours dans la configuration courante : C adopte le PSK runtime de l'ancienne
admission, que `sync_peers` réinstalle à la réadmission. Le slot, lui, est
révoqué puis remis à `empty` par D-17.

**Correction proposée.**
- Voie 1 : estampiller `InstallPskRequest` d'une époque d'admission. Par
  exemple, un compteur de publication que l'orchestrateur passe à
  `retire_removed` ; le gestionnaire le copie sous `transactions` au moment de
  sa décision ; `install_peer_psk` répond `Err` si la clé a été retirée par une
  publication plus récente que l'époque de la requête. Le chemin d'erreur
  existant suit alors : pose refusée, slot `preparing` en échec fermé, puis
  révocation au règlement suivant. Test : mettre en file B, puis C, puis la
  requête PSK devant un orchestrateur de test (ou un `psk_rx` simulé), puis
  vérifier que X réadmis ne porte aucun PSK de l'ancienne admission.
- Voie 2 : faire l'adoption des secrets runtime au point de sérialisation, dans
  `handle_external_cmd` avant `sync_peers`, contre la configuration courante à
  ce moment. Les émetteurs gardent leur adoption locale seulement pour leurs
  comparaisons et refus. À défaut, fiche nouvelle (code) dans la campagne.

## Mineur

### M-1 — `reclaim` compte une expiration quand `clear_slot` n'a rien effacé

`crates/heliosd/src/key_negotiation/transaction.rs:1216-1236` avec `:1071-1117`.
`clear_slot` renvoie `Ok(())` sans rien écrire si la génération a bougé, ou si
le slot est `Empty`, `ConfiguredStatic`, `Preparing` ou `Revoked`. `reclaim`
enregistre pourtant `RotationEvent::Expired`, alors que son commentaire dit
« Recorded only once the clear took effect ». Ce défaut existait dans le
sondage. D-16 ajoute un second appelant, et le règlement des marques D-17 dans
`clear_slot` ajoute une nouvelle source de no-op (pair retiré entre la décision
et l'effacement). Effet : seulement le décompte de la console. Correction :
`clear_slot` renvoie `Result<bool, _>` (effacé ou non) et l'expiration n'est
enregistrée que sur `true`.

### M-2 — « immédiatement » après rollback (D-16) n'énonce pas le repli sur le sondage

`docs/specification/NEGOCIATION-DE-CLE-V5.md:1642-1645` contre
`transaction.rs:1247-1254`. Quand la lecture du backend échoue, seule la durée
de vie est évaluée après la restauration. Le volume et le silence attendent le
sondage (au plus 10 s). C'est aussi le cas pour toutes les règles quand la
tâche est détruite entre la restauration et le contrôle. Le texte dit « l'âge
et le volume … sont évalués dès la fin de la restauration, sans attendre un
sondage », sans ce repli. Aucun effet de sécurité, car le sondage suivant
applique la même règle. Correction : une phrase de contrat (« à défaut de
lecture du plan de données, ou si le rollback est interrompu après la
restauration, au plus tard au balayage suivant »), à la prochaine retouche du
contrat.

### M-3 — Le commentaire d'`abandon` et la limite connue D-26 ne décrivent pas les mêmes sorties

`crates/heliosd/src/key_negotiation/transaction.rs:778-792` contre
`docs/specification/NEGOCIATION-DE-CLE-V5.md:1787-1794`. Le contrat dit « Il
n'y a pas de reprise automatique » et « le slot ne décide plus rien — ni pose,
ni commit ». Le commentaire du code liste comme sorties le rollback relancé par
le propriétaire et un commit prouvé du propriétaire. En production, la seule
reprise atteignable est la seconde tentative immédiate de la garde de la même
connexion : `prepare` échoue, son `abandon(Some(g))` ne restaure pas, puis la
garde appelle `rollback(None)`, qui retente la restauration. Le commit par le
propriétaire n'est atteignable qu'en test, car la connexion est close après
tout rollback. Correction : préciser le contrat (« hors la seconde tentative de
la garde de la même connexion ») ou restreindre le commentaire à ce qui est
atteignable.
