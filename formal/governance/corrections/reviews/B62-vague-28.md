# B62, vague 28 : relectures de D-168 et D-169

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-169`, parti de `main`
`6ba2eff1`. Ce fichier résume les verdicts et sert de source aux fiches D-177
à D-179. Régression complète sur `main` `985f6c56` : 32 étapes, code de retour
0. Les deux commits de la ronde 3 (`dd2d93a4`, `461fab9a`) ne sont pas relus
par un tiers. Rien n’a tourné de bout en bout avec Orion, Astra et `heliosd`
réels.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-169` | D-168 | approuvé ; deux mutations survivantes tuées en ronde 2 |
| `fix/formal-D-169` | D-169 | à corriger (contrat), puis approuvé avec retouches (ronde 3) |

## D-168

- Les abandons dus à un poste sont servis à tour de rôle, la plus basse époque
  d’abord, jamais deux ensemble ; une révocation neuve part toujours avant ;
  l’abandon d’une époque déjà passée est resservi jusqu’à `activation_at`,
  pour qu’une réponse perdue ne laisse pas un poste avec N préparée. Pas de
  boucle : un lot par demande, mémoires bornées par pair. Un Orion antérieur
  refuse ces lots un tour sur deux, comme avant.

## D-169

- Premier cas (abandon déposé alors que la gateway n’a pas préparé N) : non
  reproduit ; `covers_gateway_abort` exige que la campagne ait gelé l’époque
  N. Un essai le fige, rouge sous mutation.
- Cas nominal trouvé en relecture : `carry_abort` dépose chez Astra avant
  d’appliquer sur la gateway. L’outil relit maintenant la gateway par la
  surface d’administration du tunnel avant le dépôt et refuse si elle est
  injoignable ou à `activation_at` moins 60 s ou au-delà (horloge de la
  gateway). Ne pas inverser l’ordre : un dépôt perdu après l’abandon sur la
  gateway laisserait N publiable.
- La sortie « révoquer les feuilles de N » ne marche pas (Astra refuse ce
  document). La révocation de l’identité en service avec remplaçant n’est une
  sortie qu’avant `not_after`, et Astra ne distribue pas ce remplaçant tant
  qu’il n’est pas publié ; après la promotion, les postes refusent le
  remplaçant. Écrit au contrat.

## Rectification du 2026-12-26

Le constat « la gateway promeut à `not_after` une transition jamais publiée »
est FAUX : `heliosd` refuse cette promotion (voir
`B62-classement-18.md`). L’essai `994cae55` ne porte que sur l’état `aether`.
La phrase du §6.3 écrite par `b5fbc1eb` est à corriger ; la question 29 est
retirée et remplacée par la question 30.

## Restes

- D-177 (question 29 au responsable) : la gateway promeut à `not_after` une
  transition préparée et jamais publiée ; aucun poste ne la reconnaît.
  Antérieur à D-136 / D-139.
- D-178 : dépôt reçu par Astra, réponse perdue, reprise dans la dernière
  minute : l’outil n’applique plus l’abandon sur la gateway. Le fermer demande
  une marque « dépôt tenté » hors de `SignedGatewayDecision`
  (`deny_unknown_fields`). Un abandon appliqué à la main sur la gateway n’est
  plus déposable chez Astra après `activation_at` ou l’expiration de la
  campagne.
- D-179 : Orion refuse en bloc un lot portant révocation et remplaçant, puis
  l’accepte si la révocation est passée seule ; le parcours de révocation ne
  publie pas le remplaçant.
