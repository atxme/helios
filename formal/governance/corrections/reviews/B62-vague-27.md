# B62, vague 27 : relectures de D-163 et D-164

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-163`, parti de `main`
`9d92bcc0`, après la réponse du responsable à la question 26 (D-164). Ce
fichier résume les verdicts et sert de source aux fiches D-174 à D-176.
Régression complète sur `main` `167316bf` : 32 étapes, code de retour 0. Une
première régression avait échoué : quatre essais de `heliosd`
(`renewal_chain`) répondaient `200` au commit là où la vraie route répond
`204` ; le montage d’essai a été corrigé (`ab39accb`), le code livré non. Ne
sont pas relus par un tiers : la reprise après déverrouillage d’un profil
`nomade` (`be31bb72`), `16924177`, `ab39accb` et la résolution du conflit de
§7.3 avec D-165 (`da3c5d58`). Windows n’est pas compilé ; rien n’a tourné avec
Astra et une gateway réels.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-163` | D-163 | approuvé |
| `fix/formal-D-163` | D-164 | à corriger (un Important, ronde 1), puis approuvé (ronde 2) |

## D-163

- Une récupération en erreur est retirée sur `403` de l’opération ou à
  `request.expires_at` ; gardée sur échec de transport, `429`, `500` ou échec
  local. Côté Astra, un échec local d’écriture de la réconciliation sort
  maintenant en erreur interne et non en `403`.

## D-164

- Orion écrit la validation signée avant de l’envoyer, dans
  `trust-<domaine>-<sha256(clé WG cliente)>.commit.json`, à côté de
  `profiles.toml` (`%ProgramData%\helios\orion\<SID>\` sous Windows) :
  fichier temporaire, `fsync`, renommage, mode 0600. Contenu : version de
  format, échéance, opération de récupération, octets envoyés ; aucune clé
  privée ni jeton. Rien dans `TrustState`, rien d’affiché. Si l’écriture
  échoue, rien n’est envoyé.
- Le renouvellement ordinaire avait le même défaut que la récupération : les
  deux chemins sont couverts. Les octets renvoyés sont identiques.
- Le fichier n’est pas cru : il n’est renvoyé que s’il correspond au candidat
  gardé, et rien n’est adopté sans `204` ; corrompu, d’un autre candidat ou
  échu : effacé ; version de format inconnue : ignoré sans être effacé.
- Important de la ronde 1, levé : la récupération n’était rejouée que si
  l’utilisateur la relançait. Elle l’est maintenant à l’ouverture de la
  session, toutes les 10 s après une panne passagère, pendant 5 minutes au
  plus, et après le déverrouillage d’un profil `nomade`.
- Mutations : 8 sur 17 en ronde 1 ; les 9 survivantes tuées en ronde 2 ;
  15 sur 17 sur le code de la ronde 2.

## Limites écrites au contrat

- La reprise d’une récupération ne vaut que si Orion est rouvert dans les
  5 minutes suivant la demande.
- Renouvellement : le fichier est effacé à `not_after` de la fenêtre, instant
  où la gateway promeut ; après la promotion, un poste redémarré n’adopte pas
  (D-174).

## Restes

- D-174 : réponse perdue, redémarrage d’Orion après la promotion par la
  gateway : la génération n’est pas adoptée.
- D-175 : tant que le rejeu d’un renouvellement échoue sans refus (transport,
  `500`, `404`), aucune nouvelle demande ne s’ouvre, au pire jusqu’à
  l’échéance ; le rejeu n’est tenté qu’une fois par connexion ; dès qu’un
  fichier gardé existe, la reprise ouvre le magasin de tous les profils.
- D-176 : Astra, `RecoveryError::Registry` sort encore en `403` : une erreur
  locale de registre ferait abandonner la récupération par Orion.
