# B62, vague 43 : relecture de D-193 et D-194

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (approuvé ; deux phrases de contrat retouchées ensuite,
`f8c8f452`, vérifiées contre le code par l’implémenteur, sans nouvelle
relecture), sur `fix/formal-D-193`, parti de `main` `bae8f009`, fusionné sur
`main` `df5e812d`. Régression complète sur `df5e812d` : 32 étapes, code de
retour 0. Ce fichier sert de source à la fiche D-196.

## Verdict

| Fiche | Verdict |
|---|---|
| D-193 | approuvé |
| D-194 | approuvé ; conséquence à signaler au responsable |

## Ce que les essais établissent

- D-193 (`astra-operator`) : `pending` et `pending_revocation` ne jettent plus
  une décision de gateway échue ; la reprise la jette et dit pourquoi. Une
  décision échue bloque certains gestes de gateway jusqu’à « Reprendre » ou
  « Jeter » ; l’opérateur a toujours une sortie. ROTATION §6.3 nomme les
  gestes bloqués et ceux qui ne le sont pas.
- D-194 (`heliosd`) : à la publication qui retire un pair, démon en marche, la
  fiche est marquée `pins_refused` quand la ligne retirée est contredite par
  elle (fiche révoquée, ou épingles d’avant un renouvellement promu). Essai par
  le vrai `daemon::run`. C’est le minimum pour tenir la réponse 27 (b) démon
  arrêté ; une ligne à jour n’est pas marquée ; `peer add` et un pair jamais
  renouvelé ne rencontrent aucun refus nouveau. Pas de marque sans service de
  négociation, ni quand la synchronisation WireGuard du retrait échoue.
- Rejeu d’un abandon après une coupure entre l’écriture du registre et la
  destruction du candidat : le rejeu nettoie candidat, document et demande,
  sauf demande d’une autre époque.
- Mutations : six rouges ; une survit (contrôle redondant, par lecture).

## À signaler au responsable

Toute gateway qui retire un pair renouvelé porte désormais une marque : une
version antérieure de `heliosd` n’y démarre pas sans la levée décrite au
§11.1. Le relecteur le tient pour couvert par `DEC-26` (27 b, c) et non pour
une coupure de parc au sens de `DEC-25`.

## Constat nouveau (D-196, question 35)

Une révocation de gateway reçue par Astra, non relayée, puis refaite passé la
campagne donne deux révocations au même compteur : `orion-core` refuse le lot
entier (`GenerationConflict`, par essai, rejoué par le relecteur) ; côté
Astra, acceptation de la seconde et service des deux, **par lecture**.

## Non vérifié

Ancien binaire ; TPM ; plan de données réel ; double dépôt de bout en bout
dans Astra ; lecture du document d’abandon exporté par la vraie commande de
`heliosd` ; retrait et remise d’un pair tous deux démon arrêté (limite écrite).
