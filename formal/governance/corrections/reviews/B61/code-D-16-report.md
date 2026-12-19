# D-16 : expiry and reclamation applied at once after a rollback

Statut : DONE_WITH_CONCERNS

## Fiche
D-16 (fixes.yaml, disposition code+contrat). Contrat : commit 9cdf766b
(NEGOTIATION-DE-CLE-V5 §11.1 priorité 3, l. 1587-1589, observable slot data).

## Commit
- 5a524dce fix(heliosd): apply due expiry and reclamation as soon as a rollback restores a slot (D-16)

## Tests
- Nouveau : `a_rollback_restoring_an_expired_psk_clears_it_at_once` (tests/reclaimer.rs).
  Un PSK restauré avec un instant d'installation reculé de 24 h doit être effacé par le rollback lui-même, sans sondage.
- Nouveau (contrôle) : `a_rollback_restoring_a_fresh_psk_keeps_it`.

Sortie de l'échec avant correctif :
```
test key_negotiation::tests::reclaimer::a_rollback_restoring_an_expired_psk_clears_it_at_once ... FAILED
assertion `left == right` failed: the rollback restores the displaced PSK, then clears it as expired: [Some("wV0r..."), Some("BwcH...")]
  left: 2
 right: 3
```
Après correctif, heliosd (crate complet) : tous les tests passent (une sortie unique `test result: ok`, aucune ligne FAILED).

## Correctif
- `InstalledPsk::due_reclamation` : règle de §12.3 unique (durée de vie, volume, silence), utilisée par `reclaimable` (sondage) et par le rollback. Comportement inchangé pour le sondage.
- `GatewayHandler::reclaim` : application d'une récupération et journal, partagée par le sondage (`server.rs`, boucle simplifiée) et le rollback.
- `reclaim_restored`, appelée par `abandon` après l'écriture réussie : lit le pair en direct, n'agit que sur un slot `Committed`, génération lue sous le verrou ; `clear_slot` garde la vérification de génération (D-08). Le retrait D-17 et `settle_admission` ne sont pas modifiés.

## Modification hors périmètre à signaler
`tests/fixtures.rs` (`handshake_happens`) : le faux data plane publiait les handshakes à l'époque 1970. Une lecture directe après rollback voyait donc un pair silencieux depuis des décennies et déclenchait la récupération « silence ». Le harnais de séquences (`tests/sequences.rs`, `random_sequences_keep_the_slot_invariants`) échouait à cause de cela (seed 9, step 18). Le mock publie désormais un handshake récent (maintenant - 1 s + tick ns), cohérent avec l'instantané de sondage du harnais. Les autres usages du mock ne comparent que l'ordre des valeurs.

## fmt / clippy
- `scripts/wsl-cargo fmt --all -- --check` : OK (après `fmt --all` ; diff limité aux lignes modifiées).
- `clippy --workspace --all-targets -- -D warnings` : OK.
- `clippy --workspace --all-targets --all-features -- -D warnings` : OK (web/dist copié puis supprimé, non commité).

## Concerns
- Trailer de commit : la brief demande `Co-Authored-By: Claude <noreply@anthropic.com>`, c'est la ligne utilisée.
- La lecture directe après rollback peut déclencher la récupération « silence » (et non seulement l'expiration) ; c'est la règle que le sondage appliquerait au même état. Mérite une relecture de Fable.
- Le temps de clippy (4 s) est court : vérifier qu'il a bien relint heliosd si le résultat sert de preuve formelle.

## Ronde de correction 1

Commit : ae1ad8ff (au-dessus de 6ab5518f, D-17 test). Base de la revue : 5a524dce.

- I1 corrigé : `reclaim_restored(public_key, restored_generation)` ne fait rien si la génération du slot, lue sous le verrou, diffère de celle que la restauration a posée. Le relevé est lu avant le verrou ; une négociation commitée entre-temps ne reçoit plus ce relevé.
  - Test `a_reclamation_check_for_a_superseded_restore_changes_nothing` : relevé à 0 octet sous une base de 40 GiB, génération précédente ; attendu : rien écrit, base inchangée.
  - Avant garde (test appelé sans la garde, mutation vérifiée) : échec, `left: Some(0)`, `right: Some(42949672960)`. Avec garde : passe. La forme initiale du test, fondée sur la durée de vie, ne détectait pas le défaut (`clear_slot` refusait déjà la génération) ; elle a été remplacée.
- M3 partiel : `a_rollback_restoring_a_silent_peers_psk_reclaims_it_at_once` (récupération par silence juste après un rollback). Ajout du helper de fixture `report_last_handshake`. Passe.
- Non traités, selon la consigne : M1 (lecture bornée), M2 (horloge de la fixture), autres tests M3.

Vérifications sur ae1ad8ff :
- `cargo test -p heliosd` : aucune ligne en échec.
- `fmt --all -- --check` : OK.
- `clippy --workspace --all-targets -- -D warnings` : OK.
- `clippy --workspace --all-targets --all-features -- -D warnings` : OK (web/dist copié puis retiré, non commité).

Concern : la restauration par mutation a d'abord utilisé un fichier de sauvegarde inexistant ; le fichier a été rétabli depuis une copie vérifiée (cmp identique) avant la suite de tests. Aucun effet sur le commit.
