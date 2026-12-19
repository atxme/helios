# D-56 : Orion doit échouer la preuve de handshake sur une référence inconnue

Statut : DONE_WITH_CONCERNS

## Fiche

D-56 (`formal/governance/corrections/fixes.yaml`), décision du responsable du 2026-12-18 : corriger Orion.
Contrat : commit `208e772b` (§11.2 règle de l'état initial, §13 étape 8).

## Commits (branche `fix/formal-lot5`, worktree `~/helios-wt/fix-formal-lot5`)

- `19c7dca0` fix(orion-core): fail the proof on an unknown handshake reference (D-56)
  Test et correctif dans le même commit.

## Changements

- `backend/mod.rs` : enum `HandshakeReading { Unknown, Never, At(SystemTime) }` et méthode
  `VpnBackend::handshake_reference()`. Son défaut s'appuie sur `last_handshake()` (`None` = `Never`),
  ce qui garde `heliosd/src/key_negotiation/tests/interop.rs` (implémentation de test de la gateway,
  hors périmètre) et les backends de test existants compilables sans les modifier.
- `backend/wireguard.rs` : seule implémentation réelle modifiée. `peer_key` non fixée -> `Unknown`
  (au lieu de `None`, qui signifiait aussi « aucun handshake »). `last_handshake()` délègue.
- `backend/negotiation.rs` : `pose_and_await_proof` extrait de `commit_negotiated_slot` (même
  messages d'erreur). Ordre : `up` (pose), puis lecture de la référence, puis attente. Référence
  `Unknown` -> la preuve échoue (même chemin d'erreur qu'une preuve absente). `Never` -> tout handshake
  non nul prouve. `At(t)` -> strictement postérieur. Le commentaire de l'ancienne lecture est remplacé.
- `backend/slot_renewal.rs` : suit le nouveau type (ordre inchangé, voir préoccupations).
- Tests : `backend/negotiation/tests.rs` (backend `PinnedPeerBackend`, qui n'épingle le pair qu'à `up`),
  `backend/tests.rs` (références typées).

## Tests

Test ajouté en premier : `backend::negotiation::tests::a_prior_handshake_on_an_up_interface_does_not_prove_the_pose`
(a). Il vérifie qu'un handshake antérieur sur une interface déjà montée ne prouve pas la pose quand le
pair n'était pas épinglé à la lecture.

Sortie avant correctif (extrait) :
```
---- backend::negotiation::tests::a_prior_handshake_on_an_up_interface_does_not_prove_the_pose stdout ----
panicked at crates/orion-core/src/backend/negotiation/tests.rs:289:5:
the handshake from before the pose proved the candidate
test result: FAILED. 0 passed; 1 failed
```

Autres cas ajoutés après le changement de type (ils ne sont pas exprimables avec `Option` ; je ne les ai
donc pas vus échouer avant correctif) :
- (b) `an_unknown_reference_fails_the_proof` : pair non épinglé après `up`, un handshake est
  ensuite signalé, la preuve échoue.
- (c) `a_first_connection_commits_on_the_candidate_handshake` : aucun handshake avant, celui du candidat prouve.
- (d) `a_renewal_commits_on_a_handshake_later_than_the_previous_one` : handshake antérieur T, nouveau > T, commit.

Après correctif :
- `scripts/wsl-cargo test -p orion-core` : 672 passed, 0 failed (les quatre tests D-56 et les tests de
  `only_a_handshake_later_than_the_reference_confirms_negotiation` et `a_recent_handshake_from_before_the_pose_does_not_confirm`
  passent). Sortie : `~/.cache/helios-formal/b61/d56-test-after.txt`.
- `scripts/wsl-cargo fmt --all -- --check` : OK (après `fmt --all` : seuls les six fichiers ci-dessus modifiés).
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy --workspace --all-targets -- -D warnings` : OK
  (avertissements de manifeste préexistants, sans effet ; sortie `d56-clippy-default.txt`).
- Même commande avec `--all-features` (copie temporaire de `~/helios/web/dist`, supprimée ensuite) : OK
  (sortie `d56-clippy-allfeatures.txt`). Rien de `web/dist` n'est commité.
- Lignes cfg(windows) : aucune dans le code modifié (`wireguard.rs` n'est gardé que par la feature
  `wireguard`). Vérifié seulement sous Linux.

## Préoccupations

1. Fenêtre entre `up` et la lecture : un handshake du candidat terminé avant la lecture devient la
   référence, et seul un handshake strictement postérieur prouve. Lecture locale de quelques microsecondes
   après `up` alors qu'un handshake exige un aller-retour avec la gateway : observable seulement sous
   ordonnancement très défavorable. Si elle survient, WireGuard ne renégocie qu'avec du trafic (~120 s),
   donc la négociation échoue jusqu'à `confirmation_timeout` (échec fermé, relance par la boucle de
   négociation). Non traité.
2. Simulation `DryRunBackend` (build sans feature `wireguard`) : son `up` enregistre le handshake
   simulé avant de rendre la main ; la lecture après `up` le voit donc comme référence, et aucun
   handshake strictement postérieur n'arrive. Une négociation complète en dry-run échouerait maintenant
   à la preuve. Aucun test existant ne couvre ce chemin (tous passent). Non corrigé : le correctif demande
   une décision de conception sur la simulation (handshake différé après la pose). À trancher.
3. Renouvellement (`slot_renewal.rs`) : la référence est toujours lue AVANT la re-inscription du pair
   (hors périmètre de D-56). Un handshake fait avec l'ancien PSK entre cette lecture et la
   re-inscription serait postérieur à la référence et passerait pour la preuve. Même classe de problème,
   non traitée ici ; à signaler au responsable (D-01 et D-56 touchent cette zone). Un pair non épinglé
   donne désormais `Unknown` et échoue fermé dans ce chemin aussi.
4. Pas de test de bout en bout de `commit_negotiated_slot` : construire un `NegotiatedKey` exige une
   session QUIC. Le test porte sur `pose_and_await_proof`, extrait pour cela.
5. `heliosd` non modifié. Son implémentation de test de `VpnBackend` (`interop.rs`) compile grâce au
   défaut de `handshake_reference()`.

## Ronde de correction 1

Commit : `b12dcbca` fix(orion-core): record the handshake reference at the pose (D-56), sur `19c7dca0` (la base indiquée, `7706a897`, a été gardée telle quelle).

### Design (décision du coordinateur)

La référence est établie AU POSE. `up` et `rekey_peer` l'enregistrent, et l'appelant la prend une seule fois (`take_pose_reference`), juste après la pose, puis n'attend que des lectures vivantes. Le trait a pour défaut `Unknown` (échec fermé). `handshake_reference()` est supprimé. Il n'y a plus de lecture entre la pose et la référence, donc la fenêtre `up`→lecture est supprimée (point a).

### Vérification par plateforme (le pose recrée-t-il le pair ?)

- **Linux (netlink)** : OUI (corrigé en ronde 2). defguard 0.12.6 `src/host.rs` l. 239-241 (`Host::as_nlas`) pousse `WireguardDeviceFlags::ReplacePeers` dans chaque `SetDevice` envoyé par `netlink::set_host`. Le pair est recréé. La lecture après `configure_interface` prévue en ronde 1 était inutile et ouvrait une fenêtre ; elle est supprimée. Voir « Ronde de correction 2 ».
- **Windows (wireguard-nt)** : OUI, recréé. `defguard wgapi_windows.rs:626` appelle `adapter.set_config`, et `wireguard-nt-0.5.0/src/adapter.rs:231` pose toujours `InterfaceFlags::REPLACE_PEERS`. `Never` est enregistré sans lecture (branche `cfg(not(target_os = "linux"))`, `wireguard.rs:217-221`). `rekey_peer` passe par `replace_peer_on_adapter` (`wireguard.rs:1208-1209`, `cfg(windows)`, même `set_config`).
- **Userspace / BSD** : OUI, recréé. `defguard host.rs:71` et `:307` (`replace_peers=true` dans l'UAPI, `write_host`), et `bsd/mod.rs:202` (`nv_append_bool replace-peers`). `Never` sans lecture.
- **Renouvellement (`rekey_peer`)** : `remove_peer` puis `configure_peer` sur Linux et userspace (`wireguard.rs:1211-1215`), `replace_peer_on_adapter` sous Windows. `Never` enregistré dans tous les cas (`wireguard.rs:1220`).

Lignes `cfg(windows)` ajoutées ou touchées : aucune ligne de la modification n'est `cfg(windows)`. La branche `cfg(not(target_os = "linux"))` couvre Windows, mais elle n'est pas gardée par `windows`. Le chemin `replace_peer_on_adapter` (`wireguard.rs:1208`) existait avant et n'a pas été modifié. Rien de ceci n'a été compilé ni exécuté sous Windows.

Conséquence sur Linux : `up` sur un pair existant lit `At(T)`, et la preuve exige un handshake strictement plus récent. Le noyau ne lance pas de nouveau handshake sans trafic ; ce point n'est pas vérifié ici (module noyau non lu). Le nouveau handshake attendu n'est donc peut-être jamais produit sur une interface déjà montée. Ce comportement est antérieur au correctif, mais il devient visible.

### Réponses aux points de la revue

- **Critique (dry-run)** : `DryRunBackend::up` et `rekey_peer` enregistrent `Never` avant leur handshake simulé (`dryrun.rs:314`, `:391`). `rekey_peer` efface aussi le handshake simulé, comme la réinscription réelle. Test `a_dry_run_negotiation_confirms_its_pose` (`negotiation/tests.rs`). Sur `7706a897`, la lecture suivant `up` voyait `At(now)` et rien ne le dépassait, donc ce test échoue (raisonnement sur le code, non exécuté sur l'ancienne base).
- **(a) fenêtre up→lecture** : supprimée par le design. `pose_and_await_proof` ne lit plus rien entre la pose et la référence (`negotiation.rs:625`). Le commentaire est réécrit. Restent les lectures de `wait`, qui sont vivantes, après la référence.
- **(b) garde Unknown** : test direct `the_wait_refuses_an_unknown_reference_whatever_the_handshake` (le backend sert `At(now)`, la référence est `Unknown`, l'attente doit échouer). Test de bout en bout `an_unknown_reference_fails_the_proof` conservé. **Mutation** (garde `if reference == Unknown { return false }` supprimée et `Unknown => false` changé en `Unknown => true`) : les DEUX tests échouent (`an_unknown_reference_fails_the_proof` et `the_wait_refuses_an_unknown_reference_whatever_the_handshake`). Fichier restauré ensuite (vérifié).
- **(c) renouvellement** : aligné. `slot_renewal.rs` ne lit plus avant `rekey_peer`. `rekey_and_await_proof` (`slot_renewal.rs:213-230`) prend la référence enregistrée par `rekey_peer`. Tests `a_re_registered_peer_proves_only_a_handshake_after_the_rekey` (échec de la preuve avec un handshake antérieur effacé par la réinscription) et `a_re_registered_peer_commits_on_its_own_handshake`.
- **Mineur (défaut)** : le défaut est désormais `Unknown` (`mod.rs:156`). Les implémentations qui en ont besoin le surchargent : `WireGuardBackend` (`wireguard.rs:1317`), `DryRunBackend` (`dryrun.rs:416`). Pour heliosd, l'implémentation de test `ClientDataPlane` (`crates/heliosd/src/key_negotiation/tests/interop.rs`) a reçu une surcharge qui renvoie `At(stale)`, la valeur que `last_handshake` servait avant le pose. C'est une modification de fichier de test heliosd, rendue nécessaire par le défaut fermé. Aucune autre partie de heliosd n'a été touchée.
- **heliosd** : `scripts/wsl-cargo test -p heliosd` passe (536 tests unitaires, 14 et 2 en intégration, interop compris).

### Tests

- `scripts/wsl-cargo test -p orion-core` : 676 passed, 0 failed (`d56-r1-orion-test.txt`).
- `scripts/wsl-cargo test -p heliosd` : tous passent (`d56-r1-heliosd-test.txt`).
- fmt : OK (après `fmt --all`, seuls les fichiers du commit sont modifiés).
- clippy `--workspace --all-targets -D warnings` : OK ; avec `--all-features` (web/dist copié puis supprimé) : OK. Les avertissements de manifeste sont préexistants.

### Ce qui reste ouvert

- Sur Linux, `up` sur une interface déjà montée lit un pair existant (`At(T)`). Il faut prouver que le noyau relance un handshake avec le nouveau PSK sans trafic. Non vérifié ici. Si ce n'est pas le cas, la négociation expire à `confirmation_timeout`. Une option serait de retirer le pair avant `configure_interface` sur Linux, comme `rekey_peer`, ce qui change le comportement du tunnel : à décider.
- Le renouvellement n'a pas été testé de bout en bout (le point d'entrée `renew_slot` dépend de nombreux objets). Les tests portent sur `rekey_and_await_proof`.
- La commande de commit garde le trailer `Claude Haiku 5.5`, comme demandé.

## Ronde de correction 2

Commit : `22808aa7` fix(orion-core): record a Never reference at every pose (D-56), sur `27e6b594`.

### Corrections demandées par la re-revue

- **N-1 (Important), Linux `up`** : la lecture vivante après `configure_interface` est supprimée, avec la fonction `reference_at_pose` (plus de code mort). `up` enregistre `Never` sur toutes les plateformes (`crates/orion-core/src/backend/wireguard.rs`, après `configure_interface` et l'écriture du MTU). Le commentaire explique pourquoi : `set_host` porte `ReplacePeers` (defguard 0.12.6, `host.rs` l. 239-241), donc le pair est recréé. Le pair neuf n'a pas de handshake, `Never` vaut par construction. La fenêtre résiduelle (un handshake entre `set_peer` et le dump) disparaît aussi. Le point « reste ouvert » de la ronde 1 sur le noyau et le pair existant tombe.
- **Plateformes, versions citées** : defguard 0.12.6 (verrou `Cargo.lock`, `defguard_wireguard_rs` 0.12.6). Les références de la ronde 1 pointaient vers 0.12.2 ; le code cité est identique entre les deux.
  - Linux `up` : `ReplacePeers`, defguard 0.12.6 `host.rs` l. 239-241 (recréation).
  - Windows `up` : `wgapi_windows.rs` appelle `adapter.set_config` (`wireguard-nt-0.5.0/src/adapter.rs` l. 231, `REPLACE_PEERS` toujours posé). Recréé.
  - Userspace/BSD `up` : `replace_peers=true` (defguard 0.12.6 `host.rs` l. 71 et l. 307, `bsd/mod.rs` l. 202). Recréé.
  - `rekey_peer` : Linux et userspace font `remove_peer` puis `configure_peer` (`wireguard.rs`, branche non Windows) ; Windows passe par `replace_peer_on_adapter`, même `set_config`. `Never` enregistré dans tous les cas.
  - Lignes `cfg(windows)` : aucune ligne modifiée ici n'est `cfg(windows)` ; `replace_peer_on_adapter` (`wireguard.rs`, cfg windows) est inchangé. Rien n'a été compilé ni exécuté sous Windows.
- **N-2 (Mineur), dry-run `up`** : `up` efface le handshake simulé (`*self.handshake_slot() = None`) avant d'enregistrer `Never`, comme `rekey_peer` (`crates/orion-core/src/backend/dryrun.rs`). Le commentaire est exact.
- **N-3 (Mineur), renouvellement** : deux tests ajoutés (`crates/orion-core/src/backend/negotiation/tests.rs`) :
  - `a_re_registration_records_a_never_reference` : après `rekey_peer`, `take_pose_reference()` vaut `Never` exactement, malgré un handshake antérieur.
  - `a_re_registered_peer_proves_with_a_handshake_older_than_the_previous_one` : un handshake plus ancien que celui d'avant la réinscription prouve, ce qu'`At(previous)` refuserait.
  - Mutation vérifiée : `rekey_peer` du backend de test enregistrant `At(previous)` au lieu de `Never` fait échouer les deux tests (2 failed). Fichier restauré (vérifié).
- **Trailer** : `Claude Haiku 5.5`, inchangé, comme demandé.

### Tests

- `scripts/wsl-cargo test -p orion-core` : 678 passed, 0 failed (`d56-r2-orion-test.txt`).
- `scripts/wsl-cargo test -p heliosd` : tous passent (`d56-r2-heliosd-test.txt`).
- fmt : OK. clippy `--workspace --all-targets -D warnings` : OK ; avec `--all-features` (web/dist copié puis supprimé) : OK.

### Ce qui reste ouvert

- Le renouvellement n'est testé qu'au niveau de `rekey_and_await_proof`, pas de bout en bout via `renew_slot`.
- Non vérifié : le comportement réel de defguard sur Windows et userspace n'a été lu que dans les sources (non exécuté ici).
