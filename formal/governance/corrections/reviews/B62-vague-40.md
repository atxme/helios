# B62, vague 40 : relecture de D-125, D-127, D-131 et D-186

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-125`. Relu en trois rondes jusqu’à
`f105af33`, puis suspendu sur la question 27. Après les réponses du
responsable (`DEC-26` : oui à 27 a, b, c, format accepté), `main` `727defe8` a
été fusionné dans la branche et la marque persistée ajoutée ; relecture de ce
qui est nouveau (à corriger, contrat seul), puis des retouches (approuvé à
`9fa36cd8`). Fusionné sur `main` `c831e1e0`. Régression complète sur
`c831e1e0` : 32 étapes, code de retour 0.

## Verdict

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-125` | D-125, D-127, D-131, D-186 | à corriger (contrat), puis approuvé |

## Ce que les essais établissent

- D-131 (`helios-api`) : une demande construite avant un changement d’uplink
  est refusée.
- D-125 (`heliosd`, `helios-api`) : un retrait est appliqué même quand le
  pare-feu refuse la publication ; si le pare-feu échoue pendant la
  publication d’un changement d’identité, le pair concerné est coupé jusqu’à
  une réécriture ou un redémarrage (27 a, décision du responsable).
- D-127 : un pair ajouté sous des épingles que le registre contredit n’est pas
  admis ; un pair retiré puis remis avec son ancienne ligne est refusé, il faut
  `peer add` (27 b). Une marque `peers.<clé WireGuard>.pins_refused: true` de
  `certificates.json`, écrite seulement si vraie, maintient ce refus après un
  redémarrage (27 c) : essai par le vrai `daemon::run`, lu par
  `GET /api/network`. Sept mutations rouges sur la marque.
- La marque n’est levée que par des épingles que le registre accepte ou par un
  `peer add`. Aucun pair sain n’est marqué.

## Limites écrites au contrat (NEGOCIATION §11.1, §11.2 ; ROTATION §7.3)

- **Retour arrière** : une version antérieure de `heliosd` refuse tout champ
  inconnu ; devant un registre qui porte une marque elle ne démarre pas, pour
  toute la gateway. Établi par lecture de `0caecfde`, aucun ancien binaire
  lancé. `DEC-26` accepte le format sans nommer cette conséquence : signalée
  au responsable. Levée à la main essayée sur le format seulement.
- Un pair retiré puis remis **démon arrêté** est admis sans marque : 27 (b)
  n’est pas tenu dans ce cas (fiche D-194).
- Écriture de la marque qui échoue : journalisée, refus recalculé jusqu’au
  redémarrage, pair admis ensuite. Non essayé.
- D-186 : limite écrite.

## Non vérifié

Ancien binaire réellement lancé ; plan de données et pare-feu réels ; TPM.
À signaler au responsable, `docs/engineering/` non modifié : `ECARTS.md:53`,
`ICD.md:295`, `SDD.md:630`.
