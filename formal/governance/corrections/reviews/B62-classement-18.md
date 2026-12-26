# B62 : relecture du classement de D-177 à D-181
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `78936e80` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-177 | **constat infirmé** : la gateway ne promeut pas le non publié ; reste un blocage | `contrat` + question remplacée | moyenne (reste) | non |
| D-178 | confirmé | `code` | faible | non |
| D-179 | confirmé et aggravé | `code` (Astra) | haute | non |
| D-180 | confirmé | `code` | moyenne | non |
| D-181 | confirmé | `code` + limite Windows | faible | non |

## D-177 (prémisse fausse)
- `aether` `promote_if_due` ne regarde pas `published`, mais la gateway ne l'appelle que par `promote_gateway_if_due`, qui refuse (`helios-provisioning/src/certificates/transitions.rs:126-132`), et la maintenance refuse avant (`heliosd/src/gateway_rotation.rs:610-613`). Refus présent depuis `42d6cf43`. Essais : `gateway_rotation/tests.rs:1047`, `certificates/tests/transitions.rs:469`. L'essai cité portait sur l'état `aether` seul.
- `published` vient du seul relais d'Astra par le canal privé (`publish_gateway_transition`, `transitions.rs:152-184`), qui nomme le document exact.
- **Retirer la question 29** : ce qu'elle demande existe.
- **Contrat à corriger** : §6.3 (l. 1619-1630) dit « à `not_after` elle promeut » : faux.
- **Reste réel** (déjà vu en D-169, second cas) : préparée, abandonnée dans Astra, non appliquée avant `activation_at` : la gateway garde l'ancienne identité mais un redémarrage refuse d'écouter, ni abandon ni publication possibles, aucune rotation nouvelle. À l'expiration des feuilles servies, plus de connexion. Sortie par lecture : révoquer l'identité en service avec remplaçant (voir D-179), possible sans limite à `not_after` puisque rien n'est promu.
- Faisable tout de suite : alerte avant `activation_at` « préparée, non publiée » (observation seule).
- **Question à poser à la place** : accepter sur la gateway l'abandon signé d'une transition jamais publiée après `activation_at` (modifie §6.3). Recommandation : oui.

## D-178 (écart)
- Fichier à côté, côté outil de l'opérateur : ajout local, aucun format existant ne change, rien sur le fil ; à mon avis pas de question (même nature que celui de D-164, que le responsable a accepté).
- Conditions : marque écrite avant le dépôt ; elle n'autorise que l'application sur la gateway du **même** abandon, dont l'horloge reste juge ; absente ou illisible : refus actuel ; jamais d'inversion de l'ordre. **Sous Linux** : oui.

## D-179 (écart)
- Révocation et remplaçant dans un même lot : Orion évalue la transition avant que la révocation soit appliquée (`apply_due` après la boucle, `orion-core/src/certificates.rs`), `emergency_replacement` est refusé (`aether/.../gateway_identity.rs:216`) et **le lot entier tombe, révocation comprise** : publier le remplaçant aujourd'hui peut empêcher les postes d'apprendre la révocation.
- La publication manuelle (`astra gateway-identity publish`) marque Astra avant le relais (`astra/src/door/mod.rs:897-913`) ; la gateway refuse le relais (rien de préparé après remplacement), d'où « non confirmé ».
- Second défaut : `activation_at` passée, Astra n'envoie **rien**, révocation comprise (`astra/src/distribution.rs`, `minimum_activation_at`).
- Document hors ligne §8.4 : `apply_document` n'a aucun appelant dans le moteur ni l'application ; ce n'est pas une voie.
- Correction : Astra sert la révocation seule puis le remplaçant au tour suivant (comme les abandons), ce qui vaut pour les Orion déployés ; un objet échu est écarté sans emporter le reste. Ne pas toucher l'atomicité ni la règle d'activation d'Orion. Procédure : `activation_at` assez loin.
- **Sous Linux** : oui. La voie dans le tunnel ne vaut que tant que le PSK tient : de bout en bout non prouvé.

## D-180 (écart)
- `controller.rs:1232-1246` : `adapter_lost` est baissé avant la renégociation ; après l'échec, `Failed` sans bras de reprise.
- Conditions : garder la perte jusqu'à `adapter_is_up()` ; budget et espacement du §12.5 (trois essais, `repair_is_due`), puis arrêt dit ; un « Déconnecter » ou une connexion demandée l'efface ; jamais `up` sans commit vérifié. À coordonner avec D-111 (même chemin, qui bloquerait les flux). **Sous Linux** : oui, backend d'essai.

## D-181 (écart)
- Zone de notification (`apps/orion/src-tauri/src/tray.rs:127-135`) : mention « exposé » quand l'adaptateur manque. Linux, compilation de l'application à vérifier.
- Lecture croisant un `down` : ne marquer disparu que si l'adaptateur était tenu pour monté et qu'aucun retrait n'est en cours. Sous Linux.
- Windows : découverte absente, `path_is_gone` sous Linux seul. Demande un poste Windows : limite, à rattacher aux essais Windows de D-111 (pas à D-119, routage Linux).

## Lots et ordre
1. Texte : D-177 (question 29 retirée). 2. Astra : D-179. 3. Orion : D-180 puis D-181. 4. Outil opérateur : D-178.

## Non vérifié
Rien exécuté. Démarrage complet de `heliosd` dans l'état bloqué (écouteur seul ou démon) ; maintien du tunnel après application d'une révocation gateway ; campagne d'urgence de bout en bout.
