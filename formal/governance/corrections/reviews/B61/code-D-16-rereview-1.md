# D-16, re-revue de la ronde de correction 1 (6ab5518f..ae1ad8ff)

Verdict : tous les points demandés sont traités. Aucun nouveau problème.

## I1 : ADDRESSED

- `abandon` passe `next_generation` (la génération posée par la restauration, transaction.rs l. 861-875 et 895) à `reclaim_restored(public_key, restored_generation)`.
- Sous le verrou, la fonction sort si `slot.generation != restored_generation`, avant tout accès à l'état. Elle sort aussi si le slot n'est plus `Committed`. Elle appelle ensuite `reclaim` avec `restored_generation`, donc ni `charge_transfer` ni `clear_slot` ne voient une génération plus récente que celle de la restauration.
- Le test `a_reclamation_check_for_a_superseded_restore_changes_nothing` épingle bien le défaut. Il appelle directement `reclaim_restored` avec la génération précédente (G-1), pendant que le backend rapporte 0 octet sous un `bytes_baseline` de 40 GiB. Il vérifie qu'aucune écriture n'est faite et que `bytes_baseline` vaut toujours 40 GiB. Sans la garde, c'est `charge_transfer` qui fait reculer la base (branche « compteur en arrière »), et le test échoue. Le rapport indique `left: Some(0)` contre `right: Some(42949672960)`, avec une mutation vérifiée.
- Le basculement vers un test fondé sur la base est justifié. `clear_slot` refusait déjà une génération périmée pour le cas de la durée de vie, et ce cas ne détectait pas le défaut.
- Limite acceptable : la course réelle (un commit entre la lecture du backend et la reprise du verrou) est simulée par un appel direct avec une génération périmée. Le comportement testé est exactement celui de la garde.

## M3 partiel : ADDRESSED

- `a_rollback_restoring_a_silent_peers_psk_reclaims_it_at_once` : le pair a eu son dernier handshake il y a 600 s, soit au-dessus du seuil de 300 s (`PSK_RECLAIM_AFTER_STALE_SECS`). Le PSK restauré a un âge de 600 s, très en dessous des 24 h, donc seul le silence est dû, pas la durée de vie. Le test vérifie la dernière écriture (`None`) et un slot `Empty` juste après `abandon`, sans sondage.
- Le test ne dépend pas d'un temps réel. `installed_at` et `installed_wall` sont reculés de 600 s, et le handshake est posé par `report_last_handshake`.
- M1, M2 et les autres tests M3 : non rouverts, comme décidé.

## Nouveaux problèmes dans le diff

Aucun Critique, aucun Important, aucun Mineur.

- Fixture `report_last_handshake` : un simple setter, sans effet sur les autres tests, et `handshake_happens` n'est pas touchée.
- `reclaim_restored` passe en `pub(super)` pour être appelable depuis les tests, ce qui reste confiné au module.
- Le message de commit est fidèle au contenu du diff.

Non vérifié : aucune exécution de cargo, comme demandé. Je m'appuie sur le rapport de l'implémenteur pour les résultats des tests.
