# B62, vague 38 : relecture de D-178

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct en quatre rondes, sur `fix/formal-D-178`, parti de `main`
`0caecfde`, fusionné sur `main` `727defe8`. Régression complète sur
`727defe8` : 32 étapes, code de retour 0. La ronde 4 (une assertion et une
phrase, prescrites mot pour mot par le relecteur) a été vérifiée par Fable dans
le diff, sans nouvelle relecture. Rien n’a tourné avec un Astra réel joint au
tunnel de l’outil, ni par le relais de `heliosd`.

## Verdict

| Ronde | Verdict |
|---|---|
| 1 | à corriger : le lot était inopérant sur le vrai chemin, `Tunnel::fetch_campaign` refusait une opération déjà approuvée, et le faux `Remote` des essais répondait toujours |
| 2 | à corriger (deux textes) : la commande d’abandon exige le démon arrêté |
| 3 | à corriger (un essai, une phrase) |
| 4 | corrections appliquées, vérifiées dans le diff |

## Ce que les essais établissent

- Un abandon de transition d’identité de gateway déjà approuvé et envoyé est
  rejoué aux mêmes octets : `Tunnel::replay_token` lit l’opération, vérifie
  opération et empreinte de campagne, et ne renvoie que les octets
  enregistrés. Aucune route ni champ nouveaux dans Astra. Essais par le vrai
  `Tunnel` (bouchon HTTP) et par le vrai service Astra (mêmes octets repris,
  autres refusés) ; le faux refuse désormais la relecture comme le vrai.
- Étendu au renouvellement, au remplaçant et à la révocation de gateway
  (`origin::AlreadyApproved`, erreur typée tirée de l’état de l’opération).
  La promesse de rejeu de D-169, non tenue par le vrai tunnel, l’est
  maintenant.
- Campagne échue avec marque : la décision est gardée et sa reprise écrit le
  document d’abandon signé (`gateway-transition-abort.json`, 0600, aucun
  secret, format déjà lu par `heliosd abort-gateway-transition`).
- Le message et ROTATION §6.3 disent : arrêter `heliosd`, lancer la commande,
  redémarrer (les tunnels tombent).
- Mutations : toutes tuées après l’assertion de type de la ronde 4.

## Restes (fiche D-193)

- `pending` et `pending_revocation` jettent en silence une décision échue
  avant que l’opérateur voie le message qui dit qu’Astra a pu la recevoir.
- Révocation sans remplaçant reçue par Astra mais non relayée à la gateway :
  suite non établie.
- La lecture du fichier exporté par la vraie commande de `heliosd` n’est pas
  essayée (même type serde, par lecture).
- Révocation d’un client : commentaire corrigé seulement, sans effet pratique
  établi.
