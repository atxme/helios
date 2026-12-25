# B62, vague 21 : relectures de D-154 et D-155

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-154`, parti de `main`
`c14a0e47`. Ce fichier résume les verdicts et sert de source aux fiches D-159
à D-162. Régression complète sur `main` `b3cba032` : 32 étapes, code de
retour 0. Windows et macOS ne sont ni compilés ni essayés.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-154` | D-154 | approuvé |
| `fix/formal-D-154` | D-155 | approuvé avec réserves (un Important sous macOS, par lecture), puis approuvé |

## D-154

- `pose_attempted` retrouve sa valeur précédente, sous le même verrou, sur
  `NothingPosed` seul. Aucun `up` sans commit vérifié (garde prouvée par
  mutation) ; une réparation due et le budget de réparation sont préservés.
- Le message final dit « Aucun PSK de cette connexion n'a été posé » quand
  aucun `up` n'a atteint le pilote.

## D-155

- Reproduit : `down` marquait l'adaptateur démonté même quand la suppression
  échouait, et `disconnect` rendait le reçu avant `down` : le PSK restait dans
  l'interface sans suivi.
- `down` ne marque démonté que si le retrait réussit ou si l'absence de
  l'interface est établie (critère strict : nom introuvable seulement) ; le
  PSK du reçu est suivi avant `down` puis, sur échec, remplacé par une clé
  aléatoire, avec reprise toutes les 5 s par une tâche du contrôleur.
- Écart avec le classement, justifié : la boucle de sondage est arrêtée avant
  la déconnexion ; la reprise est une tâche à part.
- Aucun écrasement d'un tunnel neuf : la reprise est annulée et attendue, sous
  le verrou de cycle de vie, avant toute pose ; essai ajouté en ronde 2.
- Important sous macOS, par lecture, corrigé en ronde 2 : la suppression
  userspace retire la socket avant de rétablir le DNS ; un échec du DNS
  laissait l'adaptateur cru monté. Le retrait est tenu pour réussi quand la
  socket a disparu, avec un avertissement. Décision dans une fonction essayée
  sous Linux ; les deux blocs propres à macOS sont relus, non compilés.
- Ronde 2 aussi : la reprise s'arrête quand l'interface a disparu (Linux,
  macOS ; essayé sur le vrai backend Linux ; pas sous Windows, faute de
  lecture sûre de l'absence) ; un candidat laissé par une déconnexion en échec
  est retiré même après une reconnexion.
- Après une déconnexion en échec, l'état final reste `Failed` ; l'interface
  affiche « Trafic bloqué » et offre de démonter l'adaptateur ou de se
  reconnecter.
- Mutations : 10 sur 12 en ronde 1 ; 5 sur 6 en ronde 2, la sixième couverte
  par une assertion ajoutée par le coordinateur (`052dbf60`, non relue).

## Restes

- D-159 : DNS partiellement retiré après une déconnexion en échec (Windows :
  protection DNS et NRPT ; Linux : DNS resté sans avis).
- D-160 : interface disparue pendant un tunnel `up`, détectée par un rekey :
  aucun événement d'état, message faux ensuite.
- D-161 : sous macOS, le nom d'interface `orion0` serait refusé par la
  bibliothèque userspace, qui n'accepterait que `utunN` (par lecture).
- D-162 : sous macOS, la suppression ne lâche pas le périphérique ; l'utun et
  ses routes peuvent subsister.
