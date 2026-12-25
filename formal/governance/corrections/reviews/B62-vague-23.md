# B62, vague 23 : relectures de D-158

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-158`, parti de `main`
`b3cba032`. Ce fichier résume les verdicts et sert de source à la fiche D-166.
Régression complète sur `main` `8fc557c5` (fusion sur `4f966079`, qui porte la
correction d’ECA-53 par le responsable) : 32 étapes, code de retour 0. Le
binaire de production n’a pas été construit ; rien n’a tourné avec un TPM.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-158` | D-158 | approuvé avec réserves (ronde 1), puis approuvé (ronde 2) |

## D-158

- Reproduit : après la promotion, l’alerte `gateway_restart_due` se taisait
  pour un démon lancé avant `activation_at`, qui signe avec la feuille
  retirée ; un démon lancé dans la fenêtre recevait une fausse alerte de retour
  arrière ; fausse alerte aussi quand la transition ne change aucune feuille
  servie.
- Le démon retient les empreintes TLS et PQ qu’il a chargées et les compare à
  celles qu’un démarrage servirait, par la même fonction de sélection
  (`certificates_of`). Aucun arrêt, rechargement, champ ni format nouveau.
- Ronde 1, réserves : le branchement n’était prouvé par aucun essai (retirer
  l’enregistrement des empreintes, le champ publié et le journal laissait la
  suite verte) ; « a restart would refuse » était faux entre `not_after` et la
  promotion, la passe calculant l’alerte avant de promouvoir (antérieur).
- Ronde 2 : essai en processus enfant qui traverse le vrai démarrage, la
  vraie passe et le journal ; la passe promeut, calcule l’alerte, puis remonte
  l’erreur de promotion ; les consoles web et Orion ne conseillent plus le
  redémarrage quand le motif commence par `a restart would refuse` (préfixe
  épinglé par un essai côté Rust).
- Mutations : 7 sur 7 sur la comparaison (ronde 1) ; 3 sur 6 en ronde 2.

## Restes

- D-166 : trois mutations survivantes (erreur de promotion avalée dans la
  passe ; vraie promotion remplacée par « rien à faire » ; certificats actifs
  chargés dans la branche candidate : ces deux dernières demandent des
  emplacements scellés) ; si une étape antérieure de la passe échoue, la vue
  peut annoncer le refus au-delà de 60 s.
