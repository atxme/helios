# B62, vague 26 : relectures de D-167 et D-165

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-167`, parti de `main`
`91e01a86`. Régression complète sur `main` `6ba2eff1` : 32 étapes, code de
retour 0, à la seconde passe (la première arrêtée à l’étape 30 par manque de
place sur le disque). Rien n’a tourné de bout en bout entre Orion, Astra et
une gateway réels.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-167` | D-167 | approuvé, un Mineur fermé en ronde 2, relue |
| `fix/formal-D-167` | D-165 | approuvé |

## D-167

- Reproduit : en récupération, quand la réponse de la gateway à Astra se perd,
  le relais suivant était refusé à jamais (entrée en attente vide après le
  commit). Il est confirmé quand `last_committed_stage` nomme l’étape et que
  le commit est exactement celui qui a été pris.
- Mineur de la ronde 1, fermé : sans entrée en attente, l’autorisation n’était
  plus prouvée (une autorisation inventée recevait le succès, sans écriture).
  La gateway exige maintenant le client égal au pair et la signature de la
  CA-PQ courante (`verify_authority_signature`, mêmes octets et même domaine
  que la vérification complète, un seul appelant). Une rotation de la CA-PQ
  entre-temps fait refuser : voulu, écrit au §7.5.

## D-165

- Un rejeu de la validation par le poste après la promotion reçoit un succès
  sans écriture au lieu d’un refus, si et seulement si : appelant égal au
  client du commit, pair connu et non révoqué, pas de `next`, même `stage_id`,
  même empreinte de commit signatures comprises, génération et empreintes
  actives égales à celles du commit. Vérifié sous le verrou avant de répondre.
- Mutations : chaque condition retirée rougit un essai ; les trois survivantes
  sont des contrôles redondants. Octets du registre inchangés sur ce chemin.

## Limites écrites au contrat

- La réconciliation d’Astra au démarrage aligne son registre mais ne rend rien
  au poste.
- Le registre ne garde pas si le commit pris était une récupération.
