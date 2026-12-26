# B62, vague 29 : relectures de D-159 et D-160

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2, approuvé), sur `fix/formal-D-160`, parti
de `main` `167316bf`. Ce fichier résume les verdicts et sert de source aux
fiches D-180 et D-181. Régression complète sur `main` `78936e80` : 32 étapes,
code de retour 0. Windows et macOS (hors périmètre) ne sont pas compilés ;
aucune interface WireGuard réelle n’a été supprimée sous un tunnel (le
conteneur n’en a pas les droits) ; l’interface graphique n’a pas été lancée.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-160` | D-160 | à corriger (un Important), puis approuvé |
| `fix/formal-D-160` | D-159 | à corriger (un Mineur), puis approuvé |

## D-160

- Interface trouvée disparue sous un tunnel `up`, par un rekey : l’état
  `Connecting` est émis, l’écran relit l’adaptateur et affiche « Exposé », le
  journal dit que le trafic n’est plus bloqué, puis le tunnel est remonté avec
  reçu. Jamais `Up` sans commit vérifié. Profil classique : pas de remontage
  (il n’en avait pas), « Exposé ».
- Important de la ronde 1, confirmé par essai sur le vrai backend, présent
  depuis `4c649dda` (correctif de D-53) : sans rekey, la disparition n’était
  jamais découverte (`poll_handshake` sortait sur l’erreur de lecture) :
  « Protégé » restait, trafic en clair, sans fin pour un profil classique.
  Corrigé sous Linux : la lecture en échec vaut absence seulement si le lien
  est introuvable (un lien présent et illisible ne change rien : D-53
  préservé) ; marquage commun avec le rekey.
- La tâche de restauration n’attend plus 15 s sans adaptateur.
- Mutations : 6 sur 6 en ronde 1, 4 sur 4 en ronde 2.

## D-159

- Mémoire distincte « un réglage DNS est peut-être resté » : elle n’empêche
  pas la repose, n’est effacée que par un retrait ou une pose réussis (Mineur
  de la ronde 1 : une pose refusée par le pilote l’effaçait), et le message
  dit « peut », sans affirmer. Windows : par lecture.

## Restes

- D-180 : remontage en échec avant toute pose (reçu échu) : `Failed`,
  adaptateur démonté, plus aucun essai (confirmé par essai, 20 sondages) ;
  l’exposition est annoncée. Piste : garder la perte en mémoire jusqu’au
  remontage et réessayer sous le budget du §12.5.
- D-181 : la zone de notification dit « Connexion… » sans dire que le poste
  est exposé ; sous Windows la disparition de l’interface n’est pas
  découverte ; la lecture de la tâche de restauration peut croiser un `down`
  et lever la disparition à tort (au pire un événement d’état en trop).
