# B62, vague 20 : relectures de D-147 et D-148

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-147`, parti de `main`
`c14a0e47`. Régression complète sur `main` `4df0f0bf` : 32 étapes, code de
retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-147` | D-147 | approuvé avec réserve (un Important antérieur reproduit, une phrase du contrat), puis approuvé |
| `fix/formal-D-147` | D-148 | approuvé |

## D-147

- Reproduit : deux révocations concurrentes par l'API, verrou du fichier tenu
  ailleurs, remettaient le premier pair.
- Écart avec le classement, jugé juste : pas de `network.write()`, parce que
  `do_connect` garde la lecture de la configuration pendant `wg.up` et qu'une
  révocation l'aurait attendu ; verrou propre aux révocations. Aucune
  révocation refusée ni retardée au-delà des 2 s existantes ; pas
  d'interblocage.
- Au-delà de la fiche : la publication écarte les pairs que le fichier ne
  déclare plus, et, file pleine, est construite au moment de l'envoi. Aucun
  pair légitime écarté à tort (l'admission écrit avant de publier).
- Important antérieur reproduit par le relecteur, corrigé en ronde 2 : avec un
  fichier TOML non chargeable, deux retraits successifs remettaient le premier
  pair en mémoire et au plan de données ; une table des retraits en attente
  (clé, époque d'admission) les écarte jusqu'à leur application. Cas voisin
  trouvé par l'implémenteur : un fichier non TOML recevait de nouveau le pair
  retiré. La table est en mémoire ; sa perte au redémarrage est sans
  conséquence (le fichier fait foi, un fichier non chargeable arrête le
  démarrage).
- Effet écrit au §11.2 : avec un fichier non applicable à chaud, un pair ôté ou
  re-clé à la main est coupé dès la première révocation.
- Mutations : 5 sur 6 en ronde 1, 5 sur 6 en ronde 2 (survivante : une
  condition redondante avec l'époque). Essais concurrents 20 fois sur 20 ; un
  essai qui pouvait pendre est réordonné et borné.
- Pour mémoire, lu et non reproduit, très étroit : un retrait jamais appliqué
  puis une réadmission du même pair à la main : les retraits suivants
  l'écartent encore jusqu'au redémarrage (sens fermé).
- Restent exposés, dits au contrat : CLI, scripts et édition à la main.

## D-148

- Le message dit que le démarrage s'arrête, renvoie à la cause, et nomme
  `heliosd provision-tpm` puis `heliosd init-identity` quand aucune identité
  scellée n'existe. Arrêt, socket et kill-switch inchangés.

## À signaler au responsable

- `docs/engineering/RTM.md` lignes 299 et 310 à compléter avec les nouveaux
  essais ; SDD à aligner sur §11.2.
- Non vérifié : démon et noyau réels.
