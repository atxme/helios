# B62, vague 7 : relectures de D-108

Date : 2026-12-24. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-108`, partie de `main`. Ce fichier
résume les verdicts et sert de source aux fiches D-117 et D-118. Il est complété
à la fusion de la vague.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-108` | D-108 | refusé, puis approuvé avec réserves |

## Constats de la première relecture

Constats tirés de la lecture du code, non reproduits par un essai.

- Critique : `validate()` refusait au chargement une `wg_private_key` non vide
  qui n'est pas une clé. Avec une identité scellée, cette valeur n'est pas lue
  au démarrage : une gateway qui démarre sur `main` ne démarrait plus.
  Correction demandée : contrôler cette forme dans l'API seulement.
- Important : après un démarrage refusé, un `wg_address` illisible supprimait
  toutes les sources `allow_ssh_from`, que `main` gardait. Correction demandée :
  revenir au comportement de `main`.
- Un fichier à clé de pair mal formée est désormais refusé au chargement, donc
  traité par la reprise après démarrage refusé, comme tout fichier refusé. Gardé,
  à dire dans la documentation.
- Jugé conforme : la règle de forme des clés suit `Key::try_from` de la
  bibliothèque du backend noyau ; au rechargement à chaud la configuration en
  cours est gardée et le démon ne sort plus ; le `500` des erreurs d'écriture est
  intact.

## Ronde 2 et fusion

- Les deux défauts sont levés ; les tests ajoutés échouent quand on remet
  l'ancien comportement. Huit mutations sur huit détectées.
- Ajout : un PSK statique que le plan de données refuse est refusé à la lecture
  (demande du responsable, ECA-30). La règle suit le noyau, hexadécimal compris,
  alors que V5 §9.1 ne nomme que la base64 : à aligner, question au responsable.
- Ronde 3 : un test (passé d'emblée) et deux phrases de `docs/ARCHITECTURE.md` ;
  non relue.
- Fusion : `main` `95f304a4`, Helios 6.8.24 / Orion 7.8.19 ; régression
  complète, 32 étapes, code de retour 0. Le fichier `fuzz/Cargo.lock` a été
  resynchronisé sur `fix/formal-D-108-lock`.

## Non vérifié

Contre-relecture : `orion-core`, `helios-provisioning` et `orion-engine` non
exécutés par le relecteur (rejoués par la régression). Première relecture : `helios`, `orion-core`, `helios-provisioning` et
`orion-engine` non exécutés ; clippy et `fmt --check` non lancés ; aucune
mutation faite. Aucun essai sur noyau ni sur TPM réels.
