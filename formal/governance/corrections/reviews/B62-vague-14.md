# B62, vague 14 : relectures de D-134, D-133 et D-132

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-133`, parti de `main` `513f58f6`. Ce
fichier résume les verdicts et sert de source à la fiche D-145. Régression
complète sur `main` `2df9e664` : 32 étapes, code de retour 0 ; `main`
`5815a2ae` n'y ajoute qu'une phrase du contrat.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-133` | D-134 | approuvé avec réserves, puis approuvé |
| `fix/formal-D-133` | D-133 | approuvé |
| `fix/formal-D-133` | D-132 | approuvé avec réserves (partiel) ; ronde 3 approuvée en lecture seule, sans compilation |

## D-134

- Reproduit avant correction : réparation survivant à une déconnexion, deux
  négociations après un changement de profil, sondage relançant par-dessus
  une connexion.
- Le mutex `task` devient le verrou de cycle de vie : `connect` et
  `disconnect` le tiennent, les sondages abandonnent leur tour s'il est pris,
  une tâche annulée est attendue. Ordre des verrous cohérent à la lecture ;
  une négociation est annulée aussitôt par un geste ; un geste peut attendre
  la fin d'un appel au backend en cours (attente bornée par cet appel).
- Essai temporaire multi-fil du relecteur (4 fils, plus de 280 000 sondages
  entrelacés avec des connexions, des déconnexions et des réparations) : aucun
  état interdit, aucun interblocage.

## D-133

- Essai de réparation 1 immédiat, 2 après 1 min, 3 après 2 min ; le dernier
  essai puis l'épuisement sont journalisés (« se reconnecter ») ; un message
  par pause. Budget et restitution inchangés, aucune recharge dans le temps.
  Ni §11.4 ni §12.5 ne fixaient d'écart entre ces essais.

## D-132

- Le candidat `ml_kem` sans reçu est suivi dans l'emplacement d'orphelin de
  D-121 et retiré à la durée de vie ou au plafond de volume d'un PSK négocié ;
  un commit vide l'emplacement ; `static_psk` non vieilli.
- Important, antérieur (D-110), confirmé par essai du relecteur : avec un
  certificat PQ épinglé expiré, le retrait d'un PSK échu était refusé par la
  validation du profil et retenté sans fin. Corrigé en ronde 2 : le retrait
  passe une copie du profil sans bloc de négociation, qui ne sert qu'à lui ;
  par lecture des trois backends, ni DNS, ni MTU, ni kill-switch ne sont
  touchés ; se connecter et renouveler exigent toujours un certificat valide.
- Reste trouvé par l'implémenteur, confirmé par essai du relecteur, corrigé en
  ronde 3 : ancien PSK échu pendant un renouvellement qui échoue avant sa
  confirmation ; le candidat restait sans échéance. Deux essais existants de
  D-110 changent d'attente (le candidat mort est retiré au lieu de rester) :
  conséquence voulue, pas un affaiblissement, selon le relecteur.
- Reste non traité, fiche D-145 : `up` de la connexion suivante échoue sans
  rien modifier ; le backend ne sait pas le dire.
- Mutations : 11 sur 13 en ronde 1 (un essai ajouté, une jugée équivalente) ;
  4 sur 5 en ronde 2 (essai ajouté en ronde 3).
- Non vérifié : backends réels Linux, Windows et macOS (lecture seule) ;
  veille réelle ; les essais de la ronde 3 n'ont tourné que chez
  l'implémenteur et dans la régression complète.
