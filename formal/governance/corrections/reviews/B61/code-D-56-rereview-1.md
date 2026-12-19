# Re-revue D-56 (B61), ronde de correction 1 (b12dcbca sur 7706a897)

Lecture seule, sans cargo. Portée : le diff de correction et les sources defguard 0.12.6 (version verrouillée par Cargo.lock) et wireguard-nt 0.5.0 du registre.

## Verdicts

- Critique (dry-run) : TRAITÉ. `DryRunBackend::up` enregistre `Never` avant `handshake_now()` ; `take_pose_reference` le rend une fois ; la lecture vivante suivante voit un handshake, la preuve passe. `rekey_peer` efface le créneau puis enregistre `Never`. Test `a_dry_run_negotiation_confirms_its_pose` présent.
- Important (a) : PARTIELLEMENT TRAITÉ. La lecture entre la pose et la référence est supprimée, mais la justification Linux est fausse (voir N-1) et une fenêtre résiduelle subsiste sur Linux.
- Important (b) : TRAITÉ. Voir détail ci-dessous.
- Important (c) : TRAITÉ. `rekey_and_await_proof` (slot_renewal.rs) fait `rekey_peer`, prend la référence, puis attend ; il n'y a plus de lecture avant `rekey_peer`.
- Mineur (défaut fail-closed, surcharge heliosd) : TRAITÉ.

## (a) Vérification par plateforme

- Windows, `up` : `wgapi_windows.rs:652` appelle `adapter.set_config`, et `wireguard-nt adapter.rs:231` pose `REPLACE_PEERS` sans condition. Le pair est recréé, `Never` est vrai.
- Windows, `rekey_peer` : `replace_peer_on_adapter` appelle le même `set_config` (wireguard.rs:388). Vrai.
- Userspace/BSD : `host.rs:71` et `:307` (`replace_peers=true`), `bsd/mod.rs:202`. Vrai.
- Linux `rekey_peer` : `remove_peer` (netlink `delete_peer`) puis `configure_peer` (`set_peer`). Pair recréé, `Never` vrai. Aucune lecture, donc aucune fenêtre.
- Aucun chemin n'enregistre `Never` sur un pair non recréé : DryRun `up` est discutable (N-2, mineur), les autres sont corrects.
- Linux `up` : l'affirmation du rapport et du commentaire de `reference_at_pose` (« set_host ne remplace pas les pairs ») est FAUSSE. `host.rs:239-241` (`Host::as_nlas`, identique en 0.12.2 et 0.12.6) pousse `WireguardDeviceFlags::ReplacePeers` dans le message `SetDevice` envoyé par `netlink::set_host`. Le noyau retire donc tous les pairs, puis `set_peer` les rajoute. Sur Linux aussi le pair est recréé : `Never` est vrai par construction, et la prémisse « un pair existant donne `At(T)` » est inexacte.

### N-1 (Important) wireguard.rs `reference_at_pose`, branche `cfg(linux)` : lecture inutile qui rouvre une fenêtre
Le pair étant recréé, la lecture après `configure_interface` rend `Never` sauf si un handshake a abouti entre `set_peer` et le dump netlink de `read_interface_data`. Ce handshake deviendrait `At(T)`, et la preuve exigerait un handshake strictement postérieur, qui n'arrive pas sur une interface sans trafic (échec à 45 s, fermé). La fenêtre est bien plus petite que l'ancienne (pas de routage ni de DNS), mais elle n'est pas nulle : un `persistent_keepalive` posé déclenche une initiation immédiate, et sur un RTT sous la milliseconde (netns-bench, gateway du même site) l'aller-retour peut se terminer pendant le dump complet de l'interface. Le principe tranché (« Never à l'instant de la pose quand le pair est recréé ») s'applique à Linux ; la lecture vivante n'est prévue que pour un backend qui met à jour sur place, ce que defguard ne fait pas. Correctif : enregistrer `Never` sur toutes les plateformes dans `up`, supprimer la branche de lecture et corriger le commentaire. Le point « reste ouvert » du rapport (le noyau ne relance pas de handshake sur un pair existant) tombe aussi, car le pair n'est jamais existant. Le code n'est pas incorrect sur le chemin sans course, mais sa justification écrite l'est, et le risque résiduel est évitable.

## (b) Garde `Unknown`

- Test direct `the_wait_refuses_an_unknown_reference_whatever_the_handshake` : le dry-run sert un handshake (`set_handshake_age(Some(ZERO))`), référence `Unknown`, l'attente doit retourner `false`. Test de bout en bout `an_unknown_reference_fails_the_proof` conservé (refuse_pin enregistre `Unknown`).
- Mutation rapportée : garde supprimée ET bras `Unknown => false` changé en `true` : les deux tests échouent. Je confirme par lecture : avec le seul bras changé en `true`, la garde protège ; avec la seule garde supprimée, le bras `false` protège (comportement identique, attente jusqu'au délai). Les deux couches sont redondantes, donc retirer l'une seule ne casse aucun test, ce qui est correct puisque le comportement observable est inchangé. Pas de lacune.

## (c) Renouvellement

`slot_renewal.rs` : plus de lecture avant `rekey_peer` ; référence = `take_pose_reference()` juste après. Tests présents. Remarque (voir N-3) sur la force de l'un d'eux.

## Référence mémorisée périmée ?

Les seuls appelants de `take_pose_reference` sont `pose_and_await_proof` et `rekey_and_await_proof`, chacun immédiatement après un `up` / `rekey_peer` réussi, sans `await` entre le retour de la pose et la prise (sync) : pas d'annulation possible entre les deux. Tout `up` ou `rekey_peer` réussi du backend WireGuard et du dry-run écrasent la valeur (`Some(..)`) avant de rendre la main ; `down` l'efface. Une valeur laissée par une pose qui a échoué après l'enregistrement (routage, capture) ou annulée n'est jamais prise sans nouvelle pose réussie, qui l'écrase. Un backend qui ne l'enregistre pas rend `Unknown` (le `take()` vide, valeur par défaut `Unknown`). Pas de consommation périmée atteignable. Le test `PinnedPeerBackend` suit le même contrat.

## Nouveaux constats (diff de correction seulement)

### Important
- N-1 ci-dessus (wireguard.rs `reference_at_pose`, Linux).

### Mineur
- N-2 dryrun.rs `up` : enregistre `Never` en disant que la pose crée un pair neuf, mais n'efface pas le créneau (contrairement à `rekey_peer`). Un `up` sur un dry-run déjà monté avec un handshake ancien le ferait passer comme preuve. Simulation seulement ; effacer le créneau comme `rekey_peer` rendrait le commentaire exact.
- N-3 negotiation/tests.rs `a_re_registered_peer_proves_only_a_handshake_after_the_rekey` : échoue aussi avec une référence quelconque, puisque aucun handshake n'arrive ; il ne distingue pas `Never` de `At(previous)`. Faible mais non faux.
- N-4 Trailer de commit `Claude Haiku 5.5` (volontaire, demandé par le coordinateur). Le rapport cite defguard 0.12.2 alors que le verrou est 0.12.6 ; le code cité est identique.

## Décompte nouveaux problèmes : 0 Critique, 1 Important, 3 Mineurs
