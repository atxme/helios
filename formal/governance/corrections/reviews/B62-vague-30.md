# B62, vague 30 : relectures de D-172 et D-173

Date : 2026-12-26. Coordinateur : Fable. Lot d’essais seulement, écrit par un
implémenteur et relu par un agent distinct (approuvé, aucun constat
bloquant), sur `fix/formal-D-172`, parti de `main` `78936e80`. Régression
complète sur `main` `d0417bb2` : 32 étapes, code de retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-172` | D-172 | approuvé |
| `fix/formal-D-172` | D-173 | approuvé |

## D-172

- `load_served_identity_at` reçoit les deux chemins de coffre ; comportement
  livré inchangé (mêmes chemins par défaut, rien de public en plus, aucune
  variable nouvelle, `helios-tpm` intouché). L’essai
  `a_due_candidate_is_loaded_with_its_own_leaves_and_keys` rougit sous trois
  mutations (candidat lu dans le coffre actif, feuilles actives servies,
  branche candidate chargée depuis l’actif).
- Limite : avec la feature `tpm` et sans `swtpm`, l’essai sort tôt et
  s’affiche réussi ; il vérifie à l’étape « Tests heliosd, features par
  défaut » de la régression. C’est la convention de `isolated_boot`.

## D-173

- Les deux scripts des essais de `tools/xtask` sont écrits par un `/bin/sh`
  fils, attendu avant l’exécution : le processus d’essai ne tient plus de
  descripteur en écriture. Établi par lecture ; la course elle-même n’est pas
  reproduite (30 passes vertes en un seul fil).
