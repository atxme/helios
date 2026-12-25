# B62 : relecture du classement de D-153 à D-155
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `c14a0e47` (rien compilé ni exécuté :
« confirmé » veut dire confirmé par lecture). Chemins sous `crates/`. V5 =
`docs/specification/NEGOCIATION-DE-CLE-V5.md`.

| Fiche | Verdict sur le constat | Disposition retenue | Gravité |
| --- | --- | --- | --- |
| D-153 | confirmé ; SRS-PSK-031 ne ferme pas le trafic | `code+contrat`, campagne | faible |
| D-154 | confirmé | `code` | faible |
| D-155 | précisé : surtout Windows ; le PSK du reçu n'est suivi par personne | `code+contrat` | faible |

## D-153
- **Atteinte.** La pose précède la réponse : un Orion qui l'a reçue peut établir un handshake et faire passer du trafic avant tout commit. SRS-PSK-031 et V5 §11.3 ne ferment que les autres préparations. `past_ceiling` ne juge que `in_service()` (`heliosd/src/key_negotiation/transaction.rs:1402`) : rien pour une première négociation.
- **Durée.** Tant que la restauration reprise est refusée, sans borne. Un commit prouvé du propriétaire en sort (le plafond s'applique alors). Un Orion honnête retire son candidat à sa propre échéance (D-132). Il faut une pose acceptée puis des refus pendant 25 h : aucun cas observé.
- **Correction.** Dater la pose dans `Preparing` ; candidat `ml_kem` posé, restauration due, aucun PSK en service : mêmes seuils (25 h, 120 Gio) et même coupure que §12.3. Pas de coupure au premier refus : ce serait un seuil nouveau, hors ECA-39.
- Conditions : jamais pour un candidat `static_psk` ni une pose non tentée ; volume compté depuis le premier relevé après le refus, à dire ; même règle de compteurs illisibles ; la coupure cesse à la restauration acceptée (ici le candidat quitte le pilote), au commit (qui reprend l'âge depuis la pose, sans la lever) ou au retrait du pair. Attention : §12.3 dit qu'un rollback « conserve » la coupure, ce qui vaut pour un PSK committé restauré seulement.
- Contrat : la limite « seul le PSK committé est jugé » disparaît (§12.3) ; SRS-PSK-058 relève du responsable pour `docs/engineering/`. Aucun format.
- **Essais** (horloge simulée) : première négociation, restauration toujours refusée : rien à 24 h 59, coupé à 25 h ; 120 Gio ; chaque sortie ; `static_psk` jamais ; renouvellement inchangé.

## D-154
- **Chemin.** `orion-core/src/backend/negotiation.rs:685-698` : drapeau levé avant `up`, emplacement orphelin remis sur `NothingPosed`, drapeau non. `receipt_proves_up` (`controller.rs:1185`) rend `Some(false)` : réparation inutile. Le renouvellement (`rekey_peer`) n'émet pas `NothingPosed`.
- **Sûreté.** Remettre la valeur lue avant la levée ne fabrique aucun `up` : `commit_verified` est inchangé, et « rien posé » signifie que le pilote porte ce qu'il portait (SRS-PSK-059, exception de l'ancien tunnel). Une réparation due reste due si la valeur précédente était levée.
- Conditions : lecture et remise sous le même verrou de `PskFate` ; `NothingPosed` seulement ; `replaced` et `expired` intacts ; aucune remise à `false` en dur.
- À part : le message final d'une connexion (`negotiation.rs:435-439`) affirme que le PSK du dernier essai reste posé, faux si rien n'a été posé.
- **Essais** : reçu sain, `up` sans pose : pas de réparation, `up` au handshake ; essai 1 partiel puis essai 2 sans pose : réparation toujours due ; reçu non vérifié : jamais `up` ; erreur ordinaire : inchangé.

## D-155
- **Chemin.** `orion-core/src/backend/wireguard.rs:1201-1208` : `adapter_up` faux et état effacé même en cas d'erreur. Linux : `finish_removal` n'échoue que si le lien existe et que netlink refuse. Windows : `defguard` 0.12.6 sort sur l'échec du nettoyage NRPT avant de lâcher l'adaptateur, DNS et protection déjà retirés (le cas le plus plausible). macOS : échec d'arrêt ou de suppression de la socket.
- **Ce qui reste.** `disconnect` rend le reçu (`release_pending`) avant `down`, puis échoue en `Failed` (`controller.rs:1006-1015`) : l'interface et son PSK restent, sans reçu ni suivi, jusqu'à une nouvelle déconnexion réussie, une reconfiguration ou le redémarrage. Si le `release` a abouti, la clé est morte côté gateway. Le drapeau faux ne fait perdre en plus que le candidat suivi (`controller.rs:408`).
- **Correction.** (a) Ne marquer démonté que si la suppression a réussi ou si l'absence est établie ; sinon garder `adapter_up` et `peer_key`, mais effacer `dns_applied` et `pose_reference` pour que DNS et protection soient reposés. (b) Sur échec de `down`, placer le PSK du reçu rendu dans l'emplacement orphelin, échu, pour le retirer sous clé aléatoire avec reprise (la boucle de sondage continue en `Failed`, `orion-engine/src/service/connection.rs:331`).
- **Contrat.** V5 §12.2 (2457) : « après une déconnexion, l'ancien pair n'est plus jamais réinscrit » : préciser qu'une déconnexion en échec n'en est pas une, et que seul un retrait sous clé aléatoire est permis. Aucun responsable.
- **Risque inverse.** Un adaptateur disparu mais cru présent bloque `up` (configuration sans création) jusqu'à une déconnexion, qui réussit sur une interface absente (Linux par `finish_removal`, Windows et macOS par lecture) : à tester, pas de blocage définitif attendu.
- Conditions : `down` reste rejouable ; aucune route ni adaptateur retiré hors déconnexion (ADR-001) ; un candidat suivi n'est pas écrasé par (b) sans que sa réinscription le retire aussi.
- **Essais** (backend d'essai à `down` refusant) : drapeau gardé, PSK retiré puis repris si refusé, seconde déconnexion réussie ; reconnexion après échec ; interface absente. Le backend réel reste à la lecture.

## Questions au responsable
Aucune nouvelle.

## Ordre de correction recommandé
D-154, D-155, D-153 (après la réponse à la question 24, qui peut changer le mécanisme de coupure).

## Non vérifié
Rien exécuté. Effet exact d'une restauration sans PSK précédent au plan de données ; `create_interface` sur une interface existante sous Linux ; suite de `remove_interface` sous macOS après l'échec.
