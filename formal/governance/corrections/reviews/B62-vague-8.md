# B62, vague 8 : relectures de D-110, D-114 et D-107

Date : 2026-12-24. Coordinateur : Fable. Lots écrits par des implémenteurs et
relus par des agents distincts, sur `fix/formal-D-110` et `fix/formal-D-107`,
partis de `main`. Ce fichier résume les verdicts et sert de source aux fiches
D-119 à D-122. Il est complété à la fusion de la vague.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-110` | D-110, D-114 | approuvé avec réserves ; ronde 2 en cours |
| `fix/formal-D-107` | D-107 | en cours d'écriture |

## Constats de la relecture de `fix/formal-D-110`

- Aucune course trouvée, par lecture et par essais, où l'échéance écrase un
  tunnel sain ou un PSK neuf : le tic d'échéance et les deux poses de candidat
  tiennent le même verrou.
- Important : une restauration dont la pose réussit puis le routage échoue
  laisse l'ancien PSK dans le pilote, marqué remplacé, donc jamais retiré à
  l'échéance. Par lecture ; correction demandée.
- Important : le §12.2 réécrit affirmait que §12.5 rétablit le tunnel après
  l'échéance. Faux sous Linux en tunnel complet (fiche D-119) ; limite à écrire.
- D-114 : la garde baisse le compteur sur retour, erreur et abandon ; aucun
  état bloqué trouvé ; un renouvellement dans le tunnel reste affiché `up` ;
  profils `static_psk` et WireGuard nu inchangés.
- Neuf mutations sur dix détectées ; la dixième (condition `!negotiating` du
  bras `Failed`) demande un essai de plus.
- Comportements antérieurs mis en fiche : D-120, D-121, D-122.

## Non vérifié

Aucun essai sur noyau, WireGuard-NT ni réseau réel ; code Windows lu, non
compilé ; la preuve « rouge avant correctif » de l'implémenteur n'a pas été
rejouée par le relecteur.
