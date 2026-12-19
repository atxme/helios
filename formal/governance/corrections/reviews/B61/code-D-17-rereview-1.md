# D-17 (B61) : seconde revue, ronde de correction 1

Base 5e921481, tête 8ec8657f. Portée : le diff du correctif seulement. Aucun cargo lancé ; lecture du paquet de diff et du worktree en lecture seule.

## Verdicts

### I-1 : ADDRESSED
- `settle_admission` ne retire plus la marque avant la révocation. Il lit `is_retired`, exécute `settle_slot(false)`, puis `clear_retirement`. Une annulation pendant l'attente du verrou `static_psks` (premier await de `settle_slot`, pris avant toute modification du slot) laisse donc la marque et le slot intacts. La requête suivante reprend la révocation.
- En cas d'`Err` (génération épuisée), la marque est retirée puis l'erreur propagée : le slot est terminal (Revoked), donc sans conséquence.
- Annulation entre les deux étapes (révocation faite, marque retirée, attente du verrou pour la réadmission) : le slot est Revoked, le règlement suivant le passe à Empty. Sûr, et un slot Revoked refuse tout.
- Test `a_cancelled_revocation_keeps_its_retirement` : le verrou du cache est tenu, `prepare` est annulé par `timeout`, on vérifie `cancelled.is_err()`, puis une nouvelle réservation doit avoir `previous == Empty`, une génération supérieure et aucun cache. Sur l'ancien code la marque disparaît, le slot reste Committed, et la seconde réservation échoue. Cet échec vient du repos post-installation (`resting_until`, protocol.rs:219), que seule la révocation remet à `None` (transaction.rs:331). Il a donc bien pour cause le défaut visé (slot Committed survivant), mais indirectement : les assertions sur le slot ne sont pas atteintes sur l'ancien code. Elles se déclencheraient si le repos était absent. Acceptable, voir Mineur 1.

### M-1 : ADDRESSED
`revoke_unadmitted` règle l'union des slots non admis et des marques. Pair réadmis : révocation puis remise à Empty, la marque est consommée (test `the_sweep_settles_the_retirement_of_a_readmitted_peer` : marque vide, génération supérieure, slot Empty, cache vide). Pair sans slot : `slot()` en crée un, qui est révoqué (génération +1), puis la marque est consommée. Sans effet fâcheux. Le nombre de slots créés est borné par le nombre de marques. Le garde du mutex std sur `retired` est un temporaire de l'instruction `extend`, libéré avant tout await.

### M-2 : ADDRESSED
`commands::dropped_peers(running, published)` est une fonction pure. Le câblage se réduit à `dropped_peers(&*shared_network.read().await, &new_cfg)`. Le garde de lecture est un temporaire libéré avant `*shared_network.write().await = *new_cfg` (même ordre qu'avant, aucun interblocage nouveau). Le test couvre retrait, réadmission par une publication ultérieure, et configuration inchangée. Le câblage vers `retire_removed` n'est pas couvert de bout en bout, ce qui est conforme à la demande ("minimal").

### M-3 : non rouvert (différé).

## Courses demandées

- Deux règlements concurrents du même pair retiré : impossible. Toute section, et le balayage, appellent `settle_admission` avec le verrou `transactions` tenu (`&mut TransactionState`). Ils sont donc sérialisés. Le second voit soit la marque déjà retirée, soit, après une annulation du premier, la marque encore présente et un slot encore intact. Dans tous les cas la génération n'est incrémentée qu'une fois : `settle_admission` de l'état est idempotent sur un slot déjà Revoked (cas `(false, true)` sans effet).
- Le balayage consomme une marque pendant qu'une section règle le même pair : même verrou, donc même sérialisation. Le balayage est lui-même une section de la file.
- `retire_removed` (synchrone, hors verrou `transactions`) pendant l'attente du cache : si la marque est déjà présente, l'insertion est sans effet, et la révocation qui suit couvre cette nouvelle suppression (le slot est révoqué après elle, sans await entre la fin de `settle_slot` et `clear_retirement`). Si la nouvelle suppression survient pendant la seconde étape (réadmission avec `admitted` lu avant), la marque est neuve et subsiste : le règlement suivant révoque. La lecture périmée de `admitted` préexiste au correctif. Aucune marque perdue, aucune course nouvelle.

## Nouveaux problèmes (diff du correctif)

### Important 1 : un test existant supprimé sans rapport avec la correction
Le diff supprime `a_rollback_given_the_generation_prepare_returned_restores_the_slot` (tests/transaction.rs, présent à la base, ligne 1492). Il vérifie qu'un rollback avec la génération renvoyée par `prepare` restaure le PSK précédent, et qu'avec une autre génération il n'écrit rien. Le diff le remplace textuellement par le nouveau test : ressemble à un écrasement involontaire. `a_rollback_naming_another_generation_is_a_no_op` couvre seulement la moitié "autre génération". La moitié "restauration avec la bonne génération" n'a plus de test identifié dans ce diff. À rétablir, sauf si l'implémenteur démontre une couverture équivalente ailleurs.

### Mineur 1 : le test d'annulation échoue par effet latéral sur l'ancien code
Voir I-1 : l'échec sur l'ancien code vient du repos post-installation, pas des assertions de slot. Durcissement possible : remettre `resting_until` à `None` ou attendre l'expiration avant la seconde réservation, pour que ce soient les assertions de slot qui échouent. Non bloquant.

### Mineur 2 : commentaire de doc de `retired` périmé
Le champ `retired` (transaction.rs) dit « Read and cleared under the lock by settle_admission, before the readmission ». Le balayage lit aussi les marques, et la marque n'est plus retirée avant mais après la révocation. Mise à jour de commentaire seulement.

## Décompte
Critical 0, Important 1, Minor 2.
