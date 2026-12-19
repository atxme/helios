# Revue D-16 (commit 5a524dce sur 8ec8657f) — relecteur Sonnet distinct

Verdict spécification : ✅ (comportement conforme à §11.1 priorité 3 ; une réserve sur la garde de génération, voir I1)
Verdict qualité : à corriger avant fusion (1 Important, 3 Mineurs, 0 Critique)

## Réponses aux points demandés

1. Règle unique et application immédiate : OK.
   - `InstalledPsk::due_reclamation` (transaction.rs, après `PeerReading`) est la seule règle (durée de vie, volume, silence). `reclaimable` (sondage) et `reclaim_restored` (rollback) l'appellent toutes deux ; aucune copie. Comportement du sondage inchangé : un pair absent du snapshot donne toujours `None` après la vérification de durée de vie, et le plafond d'âge min() du silence est conservé.
   - Jamais sur un slot `preparing` : `abandon` n'appelle `reclaim_restored` que sur `Ok(())` de `write_then_record` ; `reclaim_restored` sort si le slot n'est pas `Committed` ; `clear_slot` ignore `Preparing`. Un restore échoué laisse le slot `preparing` et ne déclenche rien.
   - `clear_slot` garde la vérification de génération (D-08) et `settle_admission`/`revoke_unadmitted` (D-17) ne sont pas modifiés. Mais voir I1 : la génération passée à `clear_slot` est lue après la lecture du backend, pas à la restauration.
2. Lecture du backend pendant le rollback.
   - Le contrat dit « l'âge et le volume de l'état restauré sont évalués dès la fin de la restauration … échéance de 24 heures, plafond d'octets ou récupération » : la récupération (silence) est donc bien demandée, au même titre que le sondage. Un handshake en direct est le seul moyen de juger silence et volume ; la lecture est légitime.
   - Verrous : `write_then_record` rend le verrou de transaction avant que `reclaim_restored` ne lise ; `observe_peer` est donc faite sans verrou, puis le verrou est repris brièvement. Pas d'attente circulaire avec l'orchestrateur : `abandon` n'est pas appelé depuis la boucle de l'orchestrateur, et la lecture est servie par la même boucle qui sert déjà `confirm` (avec le verrou tenu, transaction.rs ~968). Pas de risque de blocage supplémentaire.
   - Annulation : le rollback lui-même (écriture + enregistrement) reste dans la tâche spawnée ; seule la suite facultative `reclaim_restored` peut être abandonnée par une annulation, et le sondage la reprend alors. Échec de lecture : repli sur la seule durée de vie, le reste attend le sondage. Acceptable (M1 pour la latence).
3. Fixture `handshake_happens` : justifiée. Les valeurs restent strictement croissantes (tick en ns), donc la preuve de commit (handshake plus récent que celui de la pose) est préservée ; un handshake 1970 était lu comme un silence de plusieurs décennies par une lecture directe. Ne masque rien dans le harnais : le harnais n'a pas d'opération de transfert, donc ni volume ni durée de vie ne sont déclenchés ; seul le silence l'était. Réserve M2 sur la dépendance à l'horloge murale.
4. Nouveau test : `a_rollback_restoring_an_expired_psk_clears_it_at_once` échoue sur l'ancien code (rapport : 2 écritures au lieu de 3) et épingle bien le défaut (aucun sondage lancé, effacement par le rollback seul). Le test de contrôle `..._fresh_psk_keeps_it` borne le comportement. Lacunes en M3.
5. Pas de changement hors sujet (4 fichiers, tous liés ; la fixture est signalée). Commentaires en anglais, aucun TODO/FIXME. Factorisation de `reclaim` (journal + `RotationEvent::Expired`) fidèle à l'ancien code du sondage.

## Findings

### Critique
Aucun.

### Important

I1. Garde de génération prise trop tard dans `reclaim_restored` (transaction.rs, fonction `reclaim_restored`, bloc `let due = { ... let generation = slot.generation; ... }`).
La génération est lue à la reprise du verrou, après `observe_peer` et après la libération du verrou par `write_then_record`. Entre les deux, une nouvelle négociation peut réserver, poser et commiter : le slot est alors un autre `Committed` avec une autre génération, et la lecture (antérieure) lui est appliquée avec cette génération fraîche, donc `clear_slot` passe. Conséquences concrètes : (a) `charge_transfer` avec un total antérieur au nouveau baseline fait reculer `bytes_baseline` (branche « compteur en arrière ») et fausse le décompte du nouveau PSK ; (b) un silence/volume décidé sur l'ancien état peut viser le nouveau. C'est exactement le « décideur périmé qui mute un état plus récent » que D-08 et AGENTS.md (« stale generations must not mutate newer state ») interdisent ; le sondage, lui, capture la génération au moment de la décision.
Correctif : `abandon` connaît déjà `next_generation` (génération posée par la restauration). La passer à `reclaim_restored(public_key, next_generation)` et, sous le verrou, sortir si `slot.generation != next_generation` avant d'évaluer `due_reclamation`, puis appeler `reclaim(public_key, next_generation, reason)`. Ajouter un test : générer un commit concurrent entre la restauration et la lecture (ou appeler `reclaim_restored` avec une génération périmée) et vérifier que le slot et `bytes_baseline` du nouveau PSK sont intacts.

### Mineur

M1. `abandon` attend maintenant une lecture du backend sans délai borné avant de rendre la main (transaction.rs, `reclaim_restored`, `observe_peer`). `abandon` est awaité sur les chemins d'erreur de protocole (protocol.rs l. 359, 384, 402, 457, 762) avant la réponse au client : une boucle d'orchestrateur lente retarde ces réponses. Proposition : borner la lecture par un `tokio::time::timeout` court (repli sur la durée de vie seule, comme pour l'erreur), ou lancer `reclaim_restored` dans une tâche détachée.

M2. `handshake_happens` (tests/fixtures.rs) dépend de `SystemTime::now()` : un recul d'horloge (NTP, WSL) entre deux appels pourrait rendre deux valeurs non strictement croissantes et rendre un commit de test instable. Proposition : mémoriser la dernière valeur et émettre `max(now - 1 s, dernière) + 1 ns`.

M3. Couverture : aucun test pour (a) la récupération par silence ou par volume après rollback (seule la durée de vie est testée), (b) la lecture en échec (`fail_observations`) qui doit retomber sur la durée de vie seule, (c) un restore en échec qui laisse le slot `preparing` sans effacement, (d) la garde de génération de I1. (a) et (b) sont réalisables avec `report_transfer` et `fail_observations` déjà présents dans la fixture.
