# B62, vague 24 : relectures de D-136 et D-139

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-136`, après la
décision du responsable sur les questions 21 et 22 (`DEC-25`). Ce fichier
résume les verdicts et sert de source aux fiches D-168 à D-171. Régression
complète sur `main` `9d92bcc0` (fusion sur `c95cd7f2`, Helios 6.10.1) :
32 étapes, code de retour 0, à la cinquième passe. Les quatre premières :
deux réussies sur un `main` que le responsable a fait avancer avant le push ;
une arrêtée par un essai instable de `xtask` (D-171) ; une par manque de place
sur le disque ; une par un champ `issuer_seal` ajouté par `main` et absent
d’une fixture du lot, corrigée par le coordinateur (`79ac4327`, non relue).
Rien n’a tourné avec une vraie gateway entre Astra et Orion, ni avec un ancien
binaire d’Orion.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-136` | D-136, D-139 | à corriger (un Critique reproduit, ronde 1), puis approuvé (ronde 2) |

## Ce que fait le lot

- Astra garde l’abandon d’une transition de gateway aussi longtemps que la
  transition, et garde indéfiniment l’abandon d’époque la plus haute, hors du
  quota de huit : l’époque d’un abandon n’est plus réutilisable. Format du
  registre inchangé.
- Astra sert l’abandon aux postes. Le reste du lot de confiance part d’abord ;
  l’abandon part seul, quand ce même lot a déjà été servi au poste ou qu’il
  n’y a rien d’autre (mémoire d’une empreinte par poste, perdue au
  redémarrage).
- Orion accepte un abandon signé sans détenir la transition annulée : signature
  de la CA-PQ, domaine, `ca_epoch`, clé, nom et époque sont vérifiés avant
  l’écriture ; seuls le compteur de décision et le tombstone sont écrits ; un
  poste révoqué le reste. Un abandon d’époque déjà atteinte est sans effet.

## Constats de la ronde 1, levés en ronde 2

- Critique, reproduit : un poste enrôlé après l’abandon recevait l’abandon à
  chaque tour et rejetait toute la transaction, révocations comprises.
- Important : un poste révoqué refusait l’abandon et ne pouvait plus avancer.
- Important : après le `not_after` de la transition annulée, Astra oubliait
  l’époque consommée.
- Relâchement : l’abandon partait avant le reste, une révocation neuve pouvait
  perdre une période.
- Mutations : 11 sur 15 en ronde 1 ; 13 sur 15 en ronde 2.

## Effets à connaître (au responsable)

1. Un Orion non mis à jour refuse l’abandon : tant qu’il est en attente, une
   requête de confiance sur deux échoue chez lui, tunnel et renouvellement
   intacts ; il ne suit pas la rotation suivante. Mettre les postes à jour
   avant d’abandonner une rotation.
2. L’abandon doit aussi être appliqué sur la gateway avant `activation_at` ;
   sinon elle exige l’époque qu’Astra refuse désormais pour toujours, et la
   rotation d’identité est bloquée (D-169).
3. Revenir à un Astra antérieur purge l’abandon gardé : retour aux défauts
   d’avant.
4. Un poste absent longtemps, après deux abandons ou une rotation de la
   CA-PQ, ne peut plus suivre.

## Restes

- D-168 : abandons de N puis de N+1 avant l’activation de N : le poste reçoit
  N en boucle et N+1 trop tard (reproduit, mineur) ; un détenteur de N jamais
  publiée garde N préparée et la promouvrait (existe aussi avant le lot) ;
  deux essais de bornes manquants.
- D-169 : abandon déposé dans Astra mais jamais appliqué sur la gateway.
- D-170 : Orion pourrait redemander aussitôt après une application, pour tout
  recevoir en un tour ; après une rotation de la CA-PQ l’abandon signé sous
  l’ancienne ancre n’est plus servi.
- D-171 : essai instable de `xtask`
  (`process_helpers_use_the_requested_directory_and_report_failures`,
  « Text file busy »), sans rapport avec le lot.
