# B62 : relecture du classement de D-159 à D-162
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `a0b3a6d9` (rien compilé ni exécuté :
« confirmé » veut dire confirmé par lecture). Chemins Orion sous `crates/orion-core/src/`.
Dépendances lues dans le conteneur `helios-formal` : `defguard_wireguard_rs` 0.12.6,
`defguard_boringtun` 0.7.2.

| Fiche | Verdict sur le constat | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-159 | confirmé | `code` | faible | non |
| D-160 | confirmé, et plus grave : fuite en clair non annoncée | `code` | moyenne | non |
| D-161 | confirmé | `clos` (macOS hors périmètre) | nulle en livraison | non |
| D-162 | confirmé, précisé : trafic perdu, pas de fuite | `clos` (idem) | nulle en livraison | non |

## D-159 (écart)
- **Linux.** `backend/wireguard.rs:1238` lit `dns_was_set` dans `dns_applied`, effacé même après un échec (1258) : au second `down`, un succès par netlink ne signale plus le DNS. Il ne reste en échec que si netlink refuse aussi.
- **Windows.** La bibliothèque retire DNS et protection avant d'échouer sur la NRPT ; `state.ts:160-166` affiche « Trafic bloqué » sans le dire.
- Conditions : mémoire distincte « DNS peut-être resté », levée seulement par un retrait ou une pose réussis, sans empêcher la repose (`dns_applied` reste effacé) ; à l'échec, le message dit que la protection DNS peut être retirée, sans affirmer ; aucune protection retirée ni adaptateur démonté en plus.
- **Sous Linux** : oui pour la mémoire et le message (`finish_removal`, fonction pure) ; Windows à la lecture.

## D-160 (écart)
- **Constat.** `wireguard.rs:1284-1294` marque démonté et n'émet qu'un journal ; `backend/controller.rs:1201-1208` affirme ensuite « reste monté et bloque les paquets ». L'interface partie, ses routes aussi : le trafic sort en clair. L'écran ne relit `adapter_is_up` que sur un événement d'état (`apps/orion/src/hooks/useClient.ts:91-93`) : il peut garder « Protégé ».
- Correction : événement d'état à la découverte, message selon `adapter_is_up()`, qui dit que le trafic n'est plus bloqué.
- Conditions : la reprise automatique (§12.5), qui remonte l'adaptateur, ne doit pas être perdue (un passage en `Failed` sans reçu à réparer l'arrêterait, `controller.rs:1198-1215`) ; jamais `up` ; les trois appelants de `rekey_peer` couverts (renouvellement, restauration, retrait).
- **Sous Linux** : oui, backend d'essai, et le vrai backend (essai d'interface disparue de D-155).

## D-161 (limite hors périmètre)
- **Constat.** `net_pin.rs:54` (`orion0`), passé tel quel à `DeviceHandle::new` ; `tun_darwin.rs:98-101` refuse tout nom sans préfixe `utun` : la création échoue, rien n'est monté. Aucun `cfg(target_os = "macos")` d'Orion ne change le nom.
- **Dépendances au nom.** Présence (`wireguard.rs:154-163`, socket au nom demandé) et contrôle `defguard` (`/var/run/wireguard/{nom}.sock`). Le pin réseau n'agit que sous Windows (`net_pin.rs:111-125`) ; Orion n'a pas de pare-feu nommant l'interface.
- « `utun` choisi par le noyau, lu ensuite » ne marche pas tel quel : la socket prend le nom réel, `defguard` chercherait `utun.sock`. Il faudrait choisir un `utunN` libre avant création.
- **Statut.** Le dépôt répond déjà : ADR-001 (l. 67-68) « macOS est hors périmètre d'Orion (décision du 18 octobre 2026) » ; ROADMAP l. 18 ; ADR-005 l. 703 ; ADR-006 l. 859. Donc `clos`, ni `escalade` ni `classe` : **retirer la question 25**. Aucune correction.
- **Sous Linux** : non.

## D-162 (limite hors périmètre)
- **Constat.** `remove_interface` userspace retire la socket (`wgapi_userspace.rs:257-300`) sans lâcher `device_handle` (posé l. 110, jamais remis à `None`). Les fils s'arrêtent en 3 s (`api.rs:122-134`) mais le descripteur reste : utun et routes subsistent, sans processus qui relaie. Les paquets sont perdus, l'écran dit « Exposé » : faux, mais fermé.
- La création suivante dans le même processus remplace la poignée et libère l'ancienne (par lecture).
- **Statut** : `clos`, même motif. Si macOS entrait un jour au périmètre : moyenne, à traiter avec D-161.
- **Sous Linux** : non.

## Ordre
D-160, puis D-159. D-161 et D-162 à clore.

## Non vérifié
Rien exécuté ni compilé pour Windows ou macOS. Effet réel du retrait de la protection DNS Windows sur les requêtes ; comportement de l'écran entre la disparition de l'interface et le premier événement d'état ; fermeture du descripteur utun sous macOS.
