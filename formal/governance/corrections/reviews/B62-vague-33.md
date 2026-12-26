# B62, vague 33 : relectures de D-180 et D-181

Date : 2026-12-27. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (approuvé, rien à corriger avant fusion), sur
`fix/formal-D-180`, parti de `main` `bd94c140`. Ce fichier résume les verdicts
et sert de source à la fiche D-187. Régression complète sur `main`
`34322811` : 32 étapes, code de retour 0. Le dernier commit, d’essai seul
(`d36fb678`, demandé par le relecteur), n’est pas relu. Le module Windows de
la zone de notification n’est pas compilé ; aucune interface WireGuard réelle
n’a été supprimée ; l’interface graphique n’a pas été lancée.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-180` | D-180 | approuvé |
| `fix/formal-D-180` | D-181 | approuvé |

## D-180

- La perte de l’adaptateur est gardée en mémoire jusqu’au remontage : un
  essai immédiat, un autre 60 s après le premier échec, un dernier 120 s
  après le deuxième, sous le budget partagé du §12.5 ; ensuite le message
  « Se reconnecter » dit que le trafic sort hors du tunnel. Jamais `Up` sans
  commit vérifié. La mémoire est effacée par une connexion ou une
  déconnexion demandées, ou par un adaptateur remonté. « Exposé » tant que
  l’adaptateur est démonté. Budget déjà épuisé : le message final est dit et
  rien n’est tenté.

## D-181

- La zone de notification dit « poste exposé » quand l’adaptateur est
  démonté, y compris avant le premier montage (exact : le trafic sort alors
  hors du tunnel). La lecture du handshake ne lève la disparition que si
  l’adaptateur était monté, sous le verrou : la course avec `down` est
  fermée, la découverte sans rekey reste couverte. Limite Windows écrite au
  §12.5.
- Mutations : 6 sur 7 ; la septième tuée par l’essai ajouté
  (`a_remounted_tunnel_no_longer_retries_the_loss`).

## Restes

- D-187 (faibles, par lecture) : une disparition découverte alors que l’état
  est déjà `Failed` n’est pas remontée ; aucun événement d’état entre la
  création de l’interface et `Up` : la zone et la fenêtre peuvent garder
  « exposé » alors que l’adaptateur monté bloque (sens prudent) ; moteur
  illisible : « Échec — poste exposé » affirmé sans le savoir.
