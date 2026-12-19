# Re-revue D-56 (B61), ronde de correction 2 (22808aa7 sur 27e6b594)

Lecture seule, sans cargo. Portée : le diff de correction (dryrun.rs, wireguard.rs, negotiation/tests.rs) et le code de l'arbre de travail à 22808aa7 pour les points de contrôle.

## Verdicts

### Important (N-1, `up` enregistre `Never` partout) : TRAITÉ
- `wireguard.rs` : `up` pose `*self.pose_reference() = Some(HandshakeReading::Never)` (l. 1069) après `configure_interface` et l'écriture du MTU, sans lecture, sur toutes les plateformes. `reference_at_pose` et sa branche `cfg(linux)` sont supprimées.
- Aucun code mort laissé : plus aucune occurrence de `reference_at_pose` ; `Key` (l. 118, 170, 209, 250, 262) et `UNIX_EPOCH` (l. 1262, 1282) restent utilisés ailleurs, l'import n'est donc pas orphelin ; `read_interface_data` reste appelé par `observe_capture` et les lectures vivantes.
- Aucun chemin n'enregistre `Never` pour un pair non recréé. Les seuls enregistrements hors tests sont : WireGuard `up` (l. 1069, `ReplacePeers` sur Linux via `set_host`, `REPLACE_PEERS` Windows, `replace_peers=true` userspace/BSD, sources déjà vérifiées en ronde 1 et identiques en 0.12.6), WireGuard `rekey_peer` (l. 1188, `remove_peer` puis `configure_peer`, ou `replace_peer_on_adapter` sous Windows), dry-run `up` (l. 316) et dry-run `rekey_peer` (l. 393), qui effacent tous deux le créneau simulé.
- Commentaires corrigés : le commentaire de `up` cite `ReplacePeers` (host.rs l. 239-241, 0.12.6) ; celui de `rekey_peer` ne renvoie plus à la fonction supprimée et cite wireguard-nt `adapter.rs` l. 231. Le rapport est corrigé (le « reste ouvert » sur le noyau tombe).

### Mineur 1 (dry-run `up`) : TRAITÉ
- `dryrun.rs` : `*self.handshake_slot() = None;` avant `record_pose_reference(Never)` puis `handshake_now()`. Le verrou est un temporaire libéré en fin d'instruction, donc pas d'interblocage avec `handshake_now`, qui reprend le verrou. Même traitement que `rekey_peer`.
- La négociation en dry-run confirme toujours : référence `Never`, `handshake_now()` pose ensuite un handshake, la lecture vivante le voit, `Never => true`. En mode `hold_handshakes` (test), le créneau reste vide : pas de handshake, la preuve échoue comme attendu. Le test `a_dry_run_negotiation_confirms_its_pose` de la ronde 1 couvre le cas nominal.

### Mineur 2 (tests de renouvellement) : TRAITÉ
- `a_re_registration_records_a_never_reference` : après `rekey_peer` sur un fixture portant un handshake antérieur (now - 30 s), `take_pose_reference()` doit valoir exactement `Never`. Distingue `Never` de `At(previous)` par égalité directe.
- `a_re_registered_peer_proves_with_a_handshake_older_than_the_previous_one` : `previous = now - 30 s`, `older = previous - 10 s`, candidat servi à la première lecture. Avec `Never`, la preuve passe ; avec `At(previous)`, `observed > previous` serait faux et la preuve échouerait. Le cas est donc discriminant, et il ne dépend pas d'un artefact d'horloge : les deux instants sont des décalages fixes par rapport à une même lecture de `SystemTime::now()`, `start_paused` n'agit que sur l'horloge Tokio, et la comparaison porte sur des valeurs brutes, jamais sur un âge. La mutation rapportée (fixture enregistrant `At(previous)`) fait échouer les deux tests, ce qui est cohérent avec ma lecture.
- Réserve non bloquante : un handshake réel plus ancien que le précédent n'existe pas en pratique, le test sert uniquement de discriminant de la valeur de référence.

## Nouveaux problèmes (diff de correction seulement)

Aucun. Le trailer `Claude Haiku 5.5` est celui demandé par le coordinateur. Non vérifié ici : exécution sous Windows et userspace (lecture de sources seulement, comme le rapport le dit).

## Décompte : 0 Critique, 0 Important, 0 Mineur
