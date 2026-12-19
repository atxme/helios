# Re-revue 2 de la correction D-17 (lot B61, ronde de correction 2)

Base 5a524dce, tête 6ab5518f. Périmètre : le diff de correction seulement. Aucun cargo lancé (une autre construction est en cours dans le worktree).

## Important : test D-08 à restaurer — ADDRESSED

Le bloc du test `a_rollback_given_the_generation_prepare_returned_restores_the_slot` (doc comprise) a été extrait de 5e921481 et de 6ab5518f, puis comparé par `diff` : identique, aucune différence. Dans le diff, le test est réinséré après `a_rollback_naming_another_generation_is_a_no_op` et avant `drop_and_keep_peer`. Aucun helper adapté. Le diff n'affiche que des ajouts pour ce test, sans autre suppression non voulue.

## Mineur 1 : test d'annulation — ADDRESSED

Le test appelle `revoke_unadmitted()` après l'annulation, puis contrôle, avant toute nouvelle réservation : génération supérieure à `committed`, slot non `Committed`, cache PSK vidé. Si la marque est perdue avant la révocation (défaut I-1), le pair est admis et absent de `retired` : le balayage ne règle rien, le slot reste `Committed` à la génération `committed`. Les trois assertions échouent donc sur le slot et la baseline eux-mêmes. Le code corrigé garde la marque : le balayage la prend dans `settle`, révoque (génération +1, cache effacé), puis remet à vide. L'annulation ne touche rien d'autre : `prepare` est coupé en attente du verrou du cache, avant toute réservation. Le défaut est donc bien épinglé. La réservation finale n'est plus qu'un contrôle de santé. Le rapport dit avoir vérifié l'échec en réintroduisant le défaut (échec sur « must advance the generation ») ; je n'ai pas pu le rejouer, mais l'analyse statique concorde.

## Mineur 2 : doc de `retired` — ADDRESSED

La doc dit que la marque est lue sous le verrou par `settle_admission` et par le balayage, et qu'elle n'est retirée qu'une fois la révocation terminée, de sorte qu'un règlement annulé la laisse au suivant. C'est conforme au code : `revoke_unadmitted` étend `settle` avec `retired`, et `settle_admission` retire la marque après la révocation (rapport de la ronde 1).

## Nouveaux problèmes dans le diff de correction

Aucun.

Critical 0, Important 0, Minor 0.
