# B62, vague 25 : relectures de D-166 et D-171

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-166`, parti de `main` `9d92bcc0`. Ce
fichier résume les verdicts et sert de source aux fiches D-172 et D-173.
Régression complète sur `main` `91e01a86` (fusion sur `b827da69`, Helios
6.11.0, AWS-LC seul fournisseur cryptographique) : 32 étapes, code de
retour 0. Rien n’a tourné avec un TPM.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-166` | D-166 | approuvé |
| `fix/formal-D-166` | D-171 | approuvé |

## D-166

- La passe d’entretien tente ses trois étapes, rend la première erreur et
  journalise les autres ; aucune erreur avalée ; l’ordre promotion puis alerte
  de D-158 est conservé. Promouvoir après une purge en échec est sûr, par
  lecture : chaque écriture n’est adoptée qu’en cas de succès, et la clé
  sortante n’est détruite qu’après l’écriture du registre.
- Deux des trois mutations survivantes de D-158 sont tuées (erreur de
  promotion avalée ; vraie promotion neutralisée).

## D-171

- Instabilité reproduite : 17 échecs sur 200 passes avant, 0 après (implémenteur) ;
  4 sur 100 avant, 0 après (relecteur). Seul du code d’essai change : les
  scripts sont passés à `/bin/sh` au lieu d’être exécutés.

## Restes

- D-172 : mutation « certificats actifs chargés dans la branche candidate »
  (`identity.rs`) toujours verte : aucun double d’essai pour un secret scellé
  (`SecretKey` ne se construit pas hors de `helios-tpm`).
- D-173 : deux autres scripts écrits puis exécutés dans `tools/xtask`
  (`main.rs`, `verify.rs`) gardent le risque « Text file busy ».
