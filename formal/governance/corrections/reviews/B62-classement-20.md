# B62 : relecture du classement de D-187 à D-189
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `0caecfde` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-187 | confirmé, à préciser | `code` | faible | non |
| D-188 | confirmé ; correction plus simple côté Orion | `code` | moyenne | non |
| D-189 | confirmé (essai des relecteurs, code lu) | `escalade` (question 32) ; textes en `code` dès maintenant | haute | non |

## D-187 (écart)
- L'événement est bien émis en `Failed` (`orion-core/src/backend/controller.rs:493`) ; ce qui manque est le **remontage** : `adapter_lost` n'est posé que depuis `Up` (l. 487-490). Le poser aussi depuis `Failed` avec un reçu gardé, sous le budget et l'espacement du §12.5, jamais `Up` sans commit vérifié.
- Événement d'état après la création de l'interface : affichage seul ; il ne doit jamais dire « protégé » plus tôt.
- Moteur illisible : « exposé » est voulu et essayé (`apps/orion/src-tauri/src/tray.rs:636-649`), sens prudent. Ne rien changer.
- **Sous Linux** : oui, backend d'essai.

## D-188 (écart)
- La requête dit déjà si le poste a le remplaçant (époque de décision et feuille active) : Astra ne le sélectionne que tant qu'il manque. Le retard vient des tours (`astra/src/distribution.rs`, `take_turns`) joués à six heures d'écart.
- Correction côté **Orion** : tant que son magasin dit la gateway révoquée sans remplaçant, redemander toutes les 5 minutes (avec gigue). Sans format, sans toucher Astra, vaut avec tout Astra ; couvre la réponse perdue et la publication tardive.
- Bornes : cet état seul ; tunnel `up` seulement (donc 24 h au plus, fin du PSK) ; retour à la période dès le remplaçant ; redemandes immédiates inchangées. La limite de trois consultations par minute n'est pas atteinte.
- Essai joint : `heliosd` n'a pas `astra` en dépendance d'essai (à ajouter), et la boucle d'`orion-engine` est `pub(super)` : registre `heliosd`, Astra réel et client `orion-core` sont montables, la vraie boucle non sans l'exposer. Garder son essai à réponses scriptées.
- **Sous Linux** : oui.

## D-189 (question 32)
- Faire sans attendre, comportement inchangé : `heliosd/src/key_negotiation/identity.rs:349` et `certificates/service.rs:393` disent que ce processus **continue de négocier** sous l'identité retirée jusqu'au redémarrage, et que seuls les postes à jour refusent.
- L'alerte est fausse dans les deux états. Avant le remplaçant : « a restart would refuse [...] listener stays closed » (l. 335) ne dit pas qu'il négocie encore. Après : elle annonce les négociations refusées. Conditions : garder le préfixe `a restart would refuse`, lu par la console (`gatewayRows.ts:54`) ; essais sur les deux états.
- « Renouvellements de certificat client refusés » : **vrai** par lecture. La préparation passe encore et le reçu est signé par la feuille retirée, mais le commit exige `receipt_signer` (`aether/src/certificates/state/gateway_identity.rs:161-186`) : refus.
- **« Couper maintenant » = `systemctl restart heliosd`**, et ce n'est pas anodin : l'arrêt garde le coupe-circuit et démonte WireGuard (`orchestrator/mod.rs:528-543`). Remplaçant installé : tous les tunnels tombent une fois, les postes sans remplaçant sont à réenrôler. **Non installé** (port de négociation déclaré) : le démon ne démarre pas (`daemon.rs:381`, avant `orchestrator::run`), plus aucun pair, même classique, et systemd relance en boucle. L'écrire dans l'alerte et la procédure.
- Pas de refus immédiat sans réponse à la question 32.
- **Sous Linux** : textes oui ; redémarrage réel non essayé.

## Lots et ordre
1. `heliosd` : textes de D-189. 2. Orion : D-188 puis D-187. 3. Après la question 32 : comportement de D-189.

## Non vérifié
Rien exécuté. Règles du pare-feu laissées en place quand le démon ne redémarre pas (accès d'administration) ; cycle de dépendances si `astra` devient dépendance d'essai de `heliosd`.
