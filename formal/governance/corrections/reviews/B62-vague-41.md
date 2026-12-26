# B62, vague 41 : relecture de D-182

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (à corriger, contrat seul ; code approuvé), sur
`fix/formal-D-182`, parti de `main` `727defe8`, fusionné sur `main`
`bae8f009`. Les retouches du contrat (`1ffc5149`), prescrites par le
relecteur, ont été vérifiées par Fable dans le diff, sans nouvelle relecture ;
une phrase de plus y a été corrigée par l’implémenteur (« même après
`activation_at` tant qu’elle n’a pas publié la transition »). Régression
complète sur `bae8f009` : 32 étapes, code de retour 0. Décision appliquée :
réponse 30 du responsable (`DEC-26`).

## Verdict

| Lot | Fiche | Verdict |
|---|---|---|
| `fix/formal-D-182` | D-182 | à corriger (contrat), puis approuvé |

## Ce que les essais établissent

- La gateway accepte à toute date l’abandon d’une transition d’identité que
  son registre dit non publiée ; signature, objet et époque vérifiés comme
  avant, époque consommée ; rejeu « déjà présent ». Essais par
  `helios-provisioning`, par la commande `heliosd abort-gateway-transition` et
  par deux démarrages réels, bloqués puis débloqués.
- Une transition publiée reste non abandonnable après `activation_at` (API,
  commande). Les postes et Astra gardent la borne.
- `published` seul pouvait mentir : mettre la transition en file pose
  maintenant `published` ; une transaction encore en file bloque l’abandon ;
  la dernière transition abandonnée n’est plus mise en file. Ni format, ni
  garantie relâchée, **par lecture** du relecteur.
- Sept mutations rouges.

## Limites (écrites à ROTATION §6.3)

- **Aucun outil ne signe ni ne dépose un abandon après `activation_at`** : la
  sortie ne sert que celui qui a déjà le document signé en fichier, ou dont le
  démon répond encore à la reprise. Fiche D-195, question 34 au responsable.
- Non couvert : transaction entièrement remise à un poste avant cette règle
  ou avant l’installation, marqueur perdu : ce poste promouvrait un candidat
  détruit et perdrait la gateway. Très étroit.
- Un abandon inconnu d’Astra laisse les postes sans tombstone : saut d’époque
  à la décision suivante.

## Non vérifié

Parcours réel Orion, Astra, gateway ; `apply_unheld_abort` pour un abandon
tardif ; registre restauré d’une copie ancienne. À signaler au responsable,
`docs/engineering/` non modifié : `ECARTS.md` l. 36 et 55 (ECA-55, à garder
ouvert), `FORMAL-MAPPING.md` l. 245 et 319, `SDD.md` l. 119.
