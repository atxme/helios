# B62 : relecture du classement de D-190 à D-192
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `3abb2ed1` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-190 | établie par lecture ; non observée sur le vrai pilote | `code` | haute | non |
| D-191 | confirmé ; la ligne du plantage n'est pas un simple texte | `contrat` + essai ; I4 en `escalade` | faible (I4 : moyenne) | non, si I4 n'est pas réécrit |
| D-192 | à établir | `code`, essai d'abord | moyenne | non, sous condition |

## D-190 (écart)
- `defguard_wireguard_rs` 0.12.6, `wgapi_linux.rs:41-46` : `configure_interface` vide les adresses **sans condition ni comparaison** ; `netlink.rs:289-332` les supprime une à une ; elles sont reposées ensuite (l. 66), les routes seulement par `configure_peer_routing` (`orion-core/src/backend/wireguard.rs:1224` puis `:1238`).
- Noyau : la perte de la dernière adresse IPv4 retire les routes IPv4 de l'interface, toutes tables (reproduit par le relecteur de vague sur interfaces factices).
- Aucun filet : ni route `unreachable` ni pare-feu dans Orion. En tunnel complet, les règles restent (`not fwmark` vers la table, `main` avec `suppress_prefixlength 0`, `utils.rs:55-65` de la bibliothèque) ; table vide, la recherche tombe sur la route par défaut physique. En tunnel partagé, de même.
- **Aggravant non écrit** : si `set_host`, `assign_address` ou le routage échoue après le vidage, les routes ne reviennent pas ; la fuite dure jusqu'à la pose suivante. Le commentaire `wireguard.rs:1221-1223` (« leaks nothing ») est faux.
- Non touchés : le renouvellement par le tunnel (`rekey_peer`, retrait et repose du pair) ; IPv6 (non essayé).
- Correction, deux volets nécessaires : (a) adaptateur monté avec mêmes clé privée, port, adresses et MTU : ne pas appeler `configure_interface`, poser le pair (retirer l'ancien) ; (b) sinon, ou en cas d'échec, routes `unreachable` de dernier rang dans la **même table** que les routes du tunnel (table de marque en tunnel complet), posées avant le vidage.
- Le filet est retiré dès le routage refait, à la déconnexion et quand le trafic est rendu : permanent, il survivrait à un plantage et contredirait `ADR-001` (règle 4, `:213`). (a) seul ne couvre ni le changement de profil ni l'échec.
- Essai qui tranche, **sous Linux** avec noyau WireGuard et `CAP_NET_ADMIN` dans un espace de noms jetable : deux `up` du même profil en enregistrant `ip -4 monitor route` ; toute suppression de route du tunnel établit la fiche, sans course de temps. Puis le même avec échec provoqué après le vidage. Windows et macOS : non couverts.
- `DEC-25` : ne relâche rien, ne change aucun format, ne coupe aucun parc.

## D-191 (écart)
- Textes `V5:2262-2263` et `:2497` : à corriger **après** D-190, qui en rend une partie vraie ; rester exact sur la résolution du nom avant la retenue (`negotiation.rs:673-682`, choix écrit).
- Routes de l'ancien profil à la retenue : le dire, ou les garder par le filet de D-190 (préférable).
- Plantage sous Linux : `ADR-001:213` est une **exigence du responsable** (« le tunnel tombe [...] rien ne doit rester bloqué »). Réécrire le texte pour suivre le code la relâcherait : essayer d'abord, puis lui demander (nettoyage au redémarrage du moteur, ou risque accepté).
- `SDD.md` : au responsable, le lui signaler. Essai d'annulation pendant la retenue : `code`, sous Linux.

## D-192 (écart)
- Nom résolu dans le tunnel mort : disponibilité, pas fuite. Condition : réutiliser la dernière adresse résolue, jamais une requête DNS hors tunnel (sinon relâchement, à demander).
- Tunnel complet sans `/0` : aucune marque, donc les paquets WireGuard eux-mêmes risquent de boucler dans le tunnel ; établir d'abord si ce profil fonctionne.
- **Sous Linux** : oui, noyau requis.

## Lots et ordre
1. D-190 (urgent, seul). 2. D-192 (même fichiers). 3. D-191, textes après D-190.

## Non vérifié
Rien exécuté ; comportement du noyau tenu de l'essai factice et de sa sémantique connue ; disponibilité du module WireGuard dans le conteneur ; nettoyage par le moteur au redémarrage.
