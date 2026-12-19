# Revue B61 D-17 : réadmission sans réutilisation de l'ancienne baseline

Commit relu : 17d91b10 (base 7bd34cb9). Relecture statique, sans cargo.

## Verdicts

- Conformité à la spec : OUI (✅) sous réserve de l'Important 1 (annulation). Le mécanisme
  garantit qu'aucune requête d'un pair réadmis n'est servie depuis l'ancien slot ni depuis
  l'ancienne baseline `static_psks`, sauf le trou d'annulation décrit ci-dessous.
- Qualité : correct, à corriger avant fusion (1 Important, 4 Mineurs, 0 Critique).

## Réponses aux points demandés

### 1. Couverture de settle_admission

Toutes les sections qui servent ou mutent un slot appellent `settle_admission` avant de lire
le slot ou `static_psks` :

- prepare : protocol.rs:192, avant la lecture de `static_psks` (protocol.rs:269) et de l'état.
- confirm : protocol.rs:638 et 685. Le premier bloc (protocol.rs:514-545) lit le slot sans
  régler, mais il ne fait qu'un contrôle de propriété, répété après règlement.
- rollback (`abandon`) : transaction.rs:734.
- install_candidate : transaction.rs:860.
- release : `release_owned_slot`, transaction.rs:949.
- renouvellement : il passe par prepare puis confirm.
- reclaim : `clear_slot`, transaction.rs:1000. `reclaimable` (transaction.rs:1089) lit les
  slots sans règlement, mais il ne fait que décider. L'action règle puis compare la
  génération, que la révocation a fait avancer, donc elle devient un no-op.
- balayage : `revoke_unadmitted`, transaction.rs:1065. Le balayage ne parcourt que les clés
  non admises, il ne consomme donc pas la marque d'un pair réadmis (voir Mineur 1).

Les lectures de `static_psks` sont protocol.rs:269 (après règlement), transaction.rs:916
(écriture après règlement) et l'effacement dans `settle_slot`. Aucune lecture avant
règlement.

Courses :
- Le Mutex std `retired` n'est jamais tenu à travers un await, et jamais pris avec le verrou
  de transaction dans l'ordre inverse. `settle_admission` le prend sous le verrou de
  transaction, `retire_removed` seul, sans attente : aucun interblocage possible.
- Ordre dans l'orchestrateur : écriture de `shared_network`, puis marque. Entre les deux,
  une section voit « non admis » et révoque quand même. La marque restante déclenche une
  seconde révocation inoffensive (slot Revoked puis Empty, génération +1) à la
  réadmission.
- Section en cours à la publication : une transaction `Preparing` ancienne qui confirme
  après retrait puis réadmission est désormais refusée (la marque force la révocation, la
  génération bouge). Avant, ce cas passait, donc le correctif ferme aussi cette fenêtre.
- Un écrit PSK de backend en vol pour le pair retiré est refusé par `data_plane.rs:299`
  (pair absent), cohérent.
- Seul `LoadNetworkConfig` (commands.rs:254) retire des pairs de `shared_network` ; les
  autres écrivains ajoutent ou modifient (data_plane, origine, trust, provision). Les
  retraits par fichier passent par reload.rs vers la même commande. Chemin unique couvert.

### 2. Interblocage et révocation paresseuse

L'argument est exact. `handle_external_cmd` est attendu dans la boucle de l'orchestrateur
(orchestrator/mod.rs:331, 415) ; la même boucle sert `psk_rx` (mod.rs:343). Une écriture
backend (`write_then_record`) tient le verrou de transaction en attendant l'acquittement de
cette boucle. Attendre le verrou dans la boucle interbloquerait. La marque synchrone est donc
la bonne conception.

La sémantique est logiquement équivalente à une révocation à la publication : aucune
lecture de baseline ne passe sans règlement (point 1). Mais la lettre du contrat ne
l'est pas : « révoqué, et son cache PSK effacé, au plus tard à la publication »
(NEGOCIATION-DE-CLE-V5.md l. 1584-1588 et la priorité 1, commit 5eb23560) est plus forte
que ce que fait le code (effacement différé jusqu'au prochain règlement, à ce jour au plus
tard au balayage de 10 s pour un pair non réadmis, sans borne pour un pair réadmis sans
trafic). Ce n'est pas un défaut du code : suivi contrat à ouvrir. Formulation proposée :
« le retrait est enregistré à la publication de la configuration ; le slot est révoqué et
son cache PSK effacé avant que toute requête de ce pair soit servie, donc avant toute
réadmission effective ». La mention « et son cache PSK effacé, au plus tard à la
publication » est la phrase à remplacer. Les projections de console du slot restent
transitoirement anciennes ; à signaler dans la même note.

### 3. Test

Il échoue bien sur l'ancien code (sortie du rapport, assertion du slot). `static_psks` est
amorcé par la fixture (fixtures.rs:524), donc la seconde assertion est valide, mais elle
n'a pas été observée en échec sur l'ancien code (la première assertion s'arrête avant).
Il détecte une régression de `settle_admission`. Le câblage commands.rs -> `retire_removed`
n'est pas couvert (voir Mineur 2 pour le plus petit test).

### 4. Signatures

Minimales. `Option<&GatewayHandler>` dans `handle_external_cmd`, `Option<Arc<_>>` dans
`orchestrator::run` (déréférencé par `as_deref`), un clone d'Arc conservé par daemon.rs.
Pas de problème de durée de vie : l'Arc est possédé par la boucle et survit aux emprunts.
Pas d'impact sur l'arrêt : l'Arc supplémentaire n'est tenu que par la boucle de
l'orchestrateur, qui finit avant ou avec le daemon ; le handler ne tient aucune tâche de
fond via cette référence. (Point non vérifiable sans exécution : que le drop du handler à
l'arrêt n'attende pas ce clone ; aucun usage de `Arc::try_unwrap` trouvé.)

### 5. Hors-sujet, langue, TODO

Rien d'étranger au sujet ; commentaires en anglais ; aucun TODO. Les tests d'orchestrateur
ne changent que par l'ajout de `None`.

## Constats

### Critique

Aucun.

### Important

1. Marque consommée avant que la révocation soit faite : perte du correctif sur annulation.
   transaction.rs:553-559 (`settle_admission`). Le `remove(public_key)` de la marque précède
   `settle_slot(...).await`, qui attend le verrou d'écriture de `static_psks`. Les futures de
   requêtes sont annulables (le code le dit lui-même : « Cancellation while waiting
   therefore leaves the old state intact »). Si le futur est abandonné pendant cette
   attente, la marque est perdue et le slot garde `Committed` ; la section suivante voit
   « admis » sans marque et réutilise l'ancienne baseline, ce que D-17 interdit. Même
   défaut dans la branche `retired && !admitted`. Correctif : lire la marque avec
   `contains`, n'appeler `remove` qu'après le retour de `settle_slot(false)` (et même en cas
   d'`Err` de génération épuisée, le slot est alors terminal). Ajouter un test qui annule
   le règlement pendant l'attente de `static_psks.write()` (garder le verrou en écriture
   dans le test, `tokio::time::timeout` court sur `prepare`, relâcher, puis nouveau `prepare`
   doit partir d'un slot `Empty`).

### Mineur

1. transaction.rs:1048-1075 (`revoke_unadmitted`). Le balayage ne considère que les clés
   non admises : la marque d'un pair réadmis, ou d'un pair sans slot, reste dans `retired`
   jusqu'à la prochaine section de ce pair, et son slot ancien (visible dans la console)
   reste `Committed` sans borne. Correctif : inclure dans `removed` les clés présentes dans
   `retired` (et vider la marque d'un pair sans slot), ce qui borne aussi la croissance de
   l'ensemble et aligne la fenêtre sur « 10 s au plus ».
2. Test de câblage manquant (commands.rs:345-357). Le plus petit test faisable : extraire le
   calcul des clés retirées en fonction pure (`dropped_peers(running, new)`) et la tester
   directement (retrait seul, retrait + réadmission dans une autre publication, config
   identique). Un test bout en bout de `handle_external_cmd` demande un `GatewayHandler`
   dont les fixtures sont `pub(super)` dans key_negotiation, et un backend WireGuard :
   disproportionné.
3. Course étroite sur `admitted` lu avant la marque (transaction.rs:546-559). Une
   publication qui retire le pair entre la lecture de `admitted` (vrai, ancienne config) et
   le `remove` de la marque donne retired=vrai, admitted=vrai (périmé) : le slot repasse
   `Empty` au lieu de `Revoked` pour un pair retiré. Sans conséquence de sécurité (le
   prochain règlement le révoque, les écrits PSK sont refusés par le plan de données), de
   même nature que la fenêtre déjà existante. Relire la marque avant `admitted` supprimerait
   la divergence.
4. Commit : la ligne `Co-Authored-By` indique Haiku 5.5, conforme à la consigne d'attribution
   en vigueur ; le rapport le signale correctement. Rien à faire.
