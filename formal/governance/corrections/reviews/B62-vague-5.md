# B62, vague 5 : relectures de D-88, D-89, D-96, D-98, D-102 et D-103

Date : 2026-12-24. Coordinateur : Fable. Chaque lot est écrit par un
implémenteur et relu par un agent distinct, sur une branche
`fix/formal-<lot>` partie de `main`. Ce fichier résume les verdicts et sert de
source aux fiches D-104 à D-106 et tient lieu de relecture de classement pour
D-106. Fusion dans `main` à `6a45cdee` après une régression complète (32 étapes) ;
une première régression avait échoué sur `fuzz/Cargo.lock`, désynchronisé par
D-88 et resynchronisé.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-89` | D-89 | approuvé avec réserves, levées (ronde 2 non relue) |
| `fix/formal-D-88` | D-88 | approuvé avec réserves, levées (ronde 2 non relue) |
| `fix/formal-D-96` | D-96, D-98, D-103, D-102, D-106 | refusé, puis approuvé avec réserves sur deux passes, levées (ronde 4 non relue) |

## Constats qui ont changé une correction

- D-89 : quand la lecture du plan de données échoue, le verdict publié
  restait figé et un pair restait affiché connecté sans limite ; le verdict
  est maintenant retiré et les clients rejugent sur l'âge. Aucun effet hors
  affichage (état du tunnel, pare-feu et renouvellement comparés à `main`).
- D-88 : l'âge du PSK côté Orion est le maximum des horloges monotone, murale
  et incluant la veille (`CLOCK_BOOTTIME` sous Linux, `GetTickCount64` sous
  Windows, chacune établie par sa documentation) ; jamais moins strict
  qu'avant. Le code Windows n'est compilé que dans une crate jetable ; la
  crate entière ne l'est que par la CI (`orion-windows`).
- D-96 et D-98 : la première version laissait, au démarrage, des pairs
  statiques sans PSK quand un verrou était tenu pendant la migration
  (critique, reproduit), et faisait échouer `peer remove` tant que le verrou
  de `network.toml` était tenu (régression de D-92). Règle retenue : à
  l'échéance du verrou, la révocation retire quand même le pair, sans verrou,
  et sort en erreur.

## Classement relu ici

- **D-106** : `code`. Les deux points sont confirmés par lecture par le
  relecteur de D-96 (table illisible : pairs statiques posés avec une clé
  nulle, le démon continue ; PSK retiré du fichier par l'API sans être dans la
  table). Échec fermé exigé, au point où un pair est posé ; corrigée dans la
  branche de D-96, qui aggravait légèrement le second point.

## Non vérifié

Aucun essai sur cible réelle (veille, TPM, noyau, Windows). Les fiches D-104
et D-105 viennent de lectures du code.
