# B62, vague 15 : relecture de D-140 et D-141

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-140`, parti de `main` `01ce5f1f`. Ce
fichier résume les verdicts et sert de source aux fiches D-146 et D-147.
Régression complète sur `main` `803d82e2` : 32 étapes, code de retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-140` | D-140 | approuvé avec réserves ; ronde 2 (quatre essais et une ligne demandés par le relecteur) non relue |
| `fix/formal-D-140` | D-141 | approuvé avec réserves ; idem |

## D-140

- Reproduit avant correction : `POST /api/network` et `POST /api/peers`
  réécrivaient le fichier avec `wg_private_key = ""` ; la révocation gardait
  la clé tant que le fichier était lisible.
- Quand le coffre ne tient pas la clé (`gateway_key::vault_holds` : secret du
  démarrage présent, scellé relu, contexte à lui, mêmes octets que la clé en
  service ; évalué au démarrage et après une rotation), la valeur du fichier
  reste telle qu'écrite, relue avant l'écriture ; sinon l'expurgation reste.
  Une clé retirée à la main ne réapparaît pas ; rien n'est ajouté à un
  fichier sans clé.
- Exception prévue par `B62-classement-9.md` et acceptée par le relecteur :
  sur un fichier illisible, la révocation réécrit l'identité si le démarrage
  l'avait lue dans ce fichier (refuser bloquerait une révocation ; réécrire
  sans identité détruirait la seule copie). La consigne du coordinateur était
  plus stricte que le classement.
- Pas de fenêtre trouvée pendant une rotation (bascule après scellement
  réussi, sous le verrou de la table). Un parc scellé garde l'expurgation, y
  compris après la migration du premier démarrage.
- Limite déclarée : un coffre perdu après le démarrage laisse encore expurger
  jusqu'au redémarrage.
- Mutations : 7 sur 11 en ronde 1 ; les quatre survivantes (contexte du
  coffre, deux poses du démon, bascule après rotation) rougissent en ronde 2.
- Non vérifié : `daemon::run` (lu seulement), TPM réel, redémarrage d'un démon
  entier, perte des PCR.

## D-141

- `psk_blocked` (champ existant, même sens) est servi pour le pair bloqué par
  un PSK scellé hors forme, table lue ; il disparaît quand un autre PSK est
  posé ; le pair n'est plus servi `post_quantum`. Contrat §11.1 et
  `ARCHITECTURE.md` alignés.

## Restes

- D-146 : en mode réel, une première identité fournie par `POST /api/network`
  est acceptée mais ni écrite ni scellée (antérieur, par lecture).
- D-147 : une révocation passée sans le verrou du fichier ne garantit pas une
  lecture puis une écriture atomiques (antérieur, par lecture).
