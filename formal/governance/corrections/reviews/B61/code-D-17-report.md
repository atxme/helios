# B61 : D-17 (revocation du slot d'un pair retiré avant réadmission)

Statut : DONE_WITH_CONCERNS

## Fiche

D-17 (`formal/governance/corrections/fixes.yaml`), classée `code+contrat` dans
`B61-classement.md`. Exigence au contrat : commit `5eb23560` (§11.1 priorité 1,
« une réadmission ne réutilise jamais la baseline de l'ancienne admission », révocation
au plus tard à la publication de la configuration qui retire le pair).

## Commit

- `17d91b10` fix(heliosd): revoke a removed peer's slot before it can be readmitted (D-17)
  (branche `fix/formal-lot5`, non poussée)

## Test ajouté

`key_negotiation::tests::transaction::a_readmission_after_a_published_removal_reuses_no_baseline`
(`crates/heliosd/src/key_negotiation/tests/transaction.rs`).

Vérifie : un pair committé, retiré par une publication puis réadmis sans section ni balayage
entre les deux, ne réutilise ni son slot `Committed` ni son ancienne baseline : la
réservation suivante part d'un slot `Empty` (génération nouvelle), et le cache
`static_psks` ne contient plus le pair.

## Échec avant correctif (sortie)

```
test key_negotiation::tests::transaction::a_readmission_after_a_published_removal_reuses_no_baseline ... FAILED
panicked at crates/heliosd/src/key_negotiation/tests/transaction.rs:1471:13:
the readmitted slot must not keep the old committed admission
```

## Après correctif

- `scripts/wsl-cargo test -p heliosd` : 525 passed (unitaires), 14 (cli), 2 (daemon), 0 échec.
  Le nouveau test passe.
- `scripts/wsl-cargo fmt --all -- --check` : propre.
- `clippy --workspace --all-targets -- -D warnings` : OK (avertissements de manifeste
  `Cargo.toml` préexistants, non liés).
- `clippy --workspace --all-targets --all-features -- -D warnings` : OK (web/dist copié
  temporairement depuis ~/helios/web/dist, supprimé ensuite, non commité).

## Mécanisme

- `GatewayHandler.retired` (std Mutex) : ensemble des pairs retirés par une publication.
- `orchestrator/commands.rs` (`LoadNetworkConfig`) : calcule les pairs retirés avant
  l'écriture de la configuration, puis appelle `retire_removed` juste après la publication.
- `GatewayHandler::settle_admission` : consomme la marque du pair ; si le pair est retiré
  puis réadmis, il est d'abord révoqué (`settle_slot(false)`, génération +1, cache effacé),
  puis traité comme admis (slot vide, génération +1).
- Câblage : `orchestrator::run` et `handle_external_cmd` reçoivent un
  `Option<&GatewayHandler>` (daemon.rs conserve un clone du handler retourné par
  `key_negotiation::start`). Tests d'orchestrateur : `None` ajouté aux appels.

## Préoccupations

1. Révocation paresseuse, pas au mot près « à la publication » : le slot n'est physiquement
   révoqué qu'à la prochaine settlement de ce pair (sous le verrou de transaction). Appeler
   la révocation directement dans la boucle de l'orchestrateur serait un interblocage : une
   écriture backend garde ce verrou pendant qu'elle attend l'acquittement PSK que la même
   boucle doit servir. La marque synchrone est posée à la publication, et aucun accès à la
   baseline (réservation, commit, `release`) ne passe sans settlement. Pendant l'intervalle,
   une projection console du slot peut encore montrer l'ancien état. À trancher par le
   relecteur contrat : « au plus tard à la publication » est-il satisfait par cette
   sémantique logique ?
2. Le test simule la publication par `retire_removed` (même appel que `commands.rs`) : le
   chemin `handle_external_cmd` n'est pas accessible depuis les tests de `key_negotiation`
   (`pub(super)`). Le câblage publication -> marque n'est donc pas couvert par un test direct.
3. Changement d'interface interne : `handle_external_cmd` et `orchestrator::run` gagnent un
   paramètre (nécessaire pour que la publication atteigne le handler). Pas d'interface publique.
4. Attribution du commit : la ligne `Co-Authored-By` est `Claude Haiku 5.5
   <noreply@anthropic.com>` (consigne d'attribution en vigueur), et non
   `Claude <noreply@anthropic.com>` comme indiqué dans la mission.
5. Non fait : pas de push, pas de merge, contrat/formal/ADR non touchés.

## Ronde de correction 1

Revue : ~/.cache/helios-formal/b61/code-D-17-review.md (base 5e921481, D-08 au-dessus du commit D-17).

Commit : `8ec8657f` fix(heliosd): keep a retirement until its revocation completes, sweep it too (D-17).

- I-1 (Important) : corrigé. La marque n'est plus retirée avant la révocation. `settle_admission` lit la marque avec `contains`, lance la révocation, puis la retire seulement une fois la révocation terminée (y compris en cas d'`Err`, le slot étant alors terminal). Une annulation pendant l'attente du verrou du cache laisse la marque en place.
  Test : `a_cancelled_revocation_keeps_its_retirement` (tests/transaction.rs). Le verrou du cache est tenu par le test, la réservation est annulée par `tokio::time::timeout`, puis une nouvelle réservation doit partir d'un slot `Empty` et sans baseline. Échoue sur l'ancien code (commit 17d91b10) : la seconde réservation échoue (`expect` à la ligne 1531), l'ancien slot `Committed` ayant survécu à l'annulation.
- M-1 (Mineur) : corrigé. `revoke_unadmitted` règle aussi les marques restantes : pair réadmis (révocation puis remise à vide) ou pair sans slot (un slot révoqué est créé, sans effet fâcheux). Test : `the_sweep_settles_the_retirement_of_a_readmitted_peer`. Échoue sur l'ancien code (marque non consommée).
- M-2 (Mineur) : corrigé. Le calcul des pairs retirés est une fonction pure `commands::dropped_peers(running, published)`, testée par `a_publication_retires_only_the_peers_it_drops` (retrait, réadmission dans une publication ultérieure, configuration inchangée). Le câblage vers `retire_removed` reste minimal, non couvert bout en bout.
- M-3 : non traité (décision du coordinateur).

Tests après correctif : `cargo test -p heliosd` : 528 unitaires, 14 cli, 2 daemon, 0 échec. Les 4 tests D-17 passent.
fmt : propre. clippy `-D warnings` : OK en configuration par défaut et avec `--all-features` (web/dist copié puis supprimé, non commité).

Note : un premier passage de clippy a échoué parce que la fonction pure avait été insérée entre l'attribut `#[expect(clippy::too_many_arguments)]` et `handle_external_cmd` ; corrigé avant le commit.

## Ronde de correction 2

Revue : ~/.cache/helios-formal/b61/code-D-17-rereview-1.md (tête 8ec8657f). Tête de branche à la reprise : 5a524dce (D-16 au-dessus).

Commit : test(heliosd): restore the D-08 rollback test and harden the cancellation test (D-17).

- Important : le test D-08 `a_rollback_given_the_generation_prepare_returned_restores_the_slot` avait été supprimé par erreur au commit 8ec8657f (réécriture de la fin du fichier de test). Restauré à l'identique depuis 5e921481, avec sa doc. Aucun helper qu'il utilise n'a changé dans D-16.
- Mineur 1 : `a_cancelled_revocation_keeps_its_retirement` vérifie maintenant l'état après l'annulation via le balayage (la règle suivante), avant toute nouvelle réservation : génération avancée, slot non `Committed`, cache PSK effacé. Le contrôle intermédiaire de la marque a été retiré pour que ce soient les assertions de slot qui échouent. Vérifié : avec la marque retirée avant la révocation (défaut I-1 réintroduit temporairement), le test échoue sur « the revocation after a cancellation must advance the generation » ; sur le code corrigé, il passe.
- Mineur 2 : doc du champ `retired` mise à jour (lecture par le règlement et par le balayage, marque retirée seulement une fois la révocation terminée).

Tests : `cargo test -p heliosd` sans échec (4 tests D-17 et D-08 ciblés passent). fmt propre. clippy `-D warnings` OK en configuration par défaut et avec `--all-features` (web/dist copié puis supprimé).
