# B62, vague 34 : relectures de D-183 et D-184

Date : 2026-12-27. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (code approuvé ; contrat et essais à corriger, faits en
ronde 2), sur `fix/formal-D-184`, parti de `main` `d5829591`. Ce fichier
résume les verdicts et sert de source à la fiche D-188. Régression complète
sur `main` `2cd9aee2` : 32 étapes, code de retour 0. La ronde 2 (`689d0c83`,
contrat et essais, aucun code de production) n’est pas relue par un tiers.
Aucun essai ne joint la boucle d’Orion, la gateway et l’Astra réel ; rien n’a
tourné avec `heliosd` et un tunnel réels, ni avec un Astra antérieur.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-184` | D-184 | code approuvé ; deux phrases du contrat et deux essais corrigés |
| `fix/formal-D-184` | D-183 | approuvé |

## D-184

- Reproduit dans la vraie boucle (`follow_gateway_trust`) : après un lot
  appliqué, Orion attendait six heures. Il redemande maintenant tout de suite
  tant que le lot appliqué portait des objets, quatre fois au plus par cycle,
  jamais après un échec, un refus ou un lot vide, seulement tunnel monté. Le
  remplaçant d’une identité de gateway révoquée est accepté à la deuxième
  demande.
- Établi en relecture avec l’Astra réel et le client Orion : une réponse
  perdue coûte cinq minutes si elle portait la révocation ; si elle portait
  le remplaçant, il n’arrive qu’à la troisième demande, environ douze heures
  plus tard. Un poste tenant déjà la révocation quand le remplaçant est
  publié le reçoit de même à la troisième demande. Écrit au §10.2.
- Par lecture : la gateway ne consulte Astra que trois fois par minute et par
  poste ; une quatrième demande rapprochée reçoit `up_to_date` ou `503`.
  Écrit au contrat ; non essayé avec `heliosd`.
- Mutations : 4 sur 6 détectées en ronde 1 ; les essais ajoutés en ronde 2
  détectent les deux autres sans boucler.

## D-183

- Le renvoi d’une session encore en mémoire est essayé dans `orion-core`
  (mêmes octets renvoyés) ; l’essai du moteur ne prouve que l’aiguillage vers
  la session en mémoire. Limites écrites au §7.3.

## Restes

- D-188 : remplaçant perdu ou publié après la révocation : environ douze
  heures révoqué ; aucun essai joint boucle d’Orion, gateway et Astra ; limite
  de trois consultations par minute contre les redemandes immédiates.
