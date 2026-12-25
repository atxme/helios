# B62, vague 19 : relectures de D-150 et D-151

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-150`, parti de `main` `89185feb`. Ce
fichier résume les verdicts et sert de source aux fiches D-156, D-157 et
D-158. Régression complète sur `main` `45fda8a3` : 32 étapes, code de retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-150` | D-150 | approuvé avec réserves ; ronde 2 (essais seulement) non relue |
| `fix/formal-D-150` | D-151 | approuvé avec réserves ; idem |

## D-150

- Reproduit par un essai sur la chaîne (`renewal_chain.rs`) : une gateway
  redémarrée entre `activation_at` et `retire_active_at` signait avec la
  feuille candidate et nommait l'active ; Astra refusait, puis, signataire
  corrigé, Orion refusait encore.
- Le reçu nomme la feuille qui le signe ; le commit de la gateway et Orion
  (renouvellement et récupération) vérifient par
  `GatewayCertificateState::receipt_signer`, qui tire clé et empreinte d'un
  même certificat du magasin : le nom porté par le reçu ne fait que choisir
  entre l'active et la suivante de la transition signée. Jamais de couple
  mêlé ; rien après révocation ; suivante refusée avant `activation_at`.
- `crates/astra` inchangé ; format inchangé (champ existant). Ancien Orion et
  nouvelle gateway : identique hors rotation, refus comme avant pendant.
  Nouvel Orion et ancienne gateway : aucune régression.
- Deux durcissements conformes au contrat : reçu refusé si l'identité de la
  gateway est révoquée ; ancienne feuille refusée dès `not_after`, même avant
  promotion.
- `orion-core` en dépendance d'essai de `heliosd` avec la feature `headless` :
  aucune activation dans les binaires (`cargo tree -e features,no-dev`).
- Résidu lié à D-136 : une transition abandonnée puis publiée ferait admettre
  sa candidate, comme en négociation ; il faut encore un grant signé par
  l'autorité.
- Mutations : 12 sur 15 ; les trois survivantes ont reçu leur essai en ronde 2
  (dont la récupération avec la feuille suivante, jusqu'au dépôt du commit).

## D-151

- Session de renouvellement retirée sur `OperationFailed` ou demande expirée
  seulement, jamais sur transport ou `503` ni pendant le bail d'un commit
  envoyé. Les clés d'un certificat réellement commis ne sont pas perdues (par
  lecture). La nouvelle ouverture qu'elle permet n'aboutit pas dans le cas de
  D-156.

## Restes

- D-156 (antérieur, reproduit) : candidat en attente jamais purgé à la fin de
  son bail côté Orion.
- D-157 (antérieur, par lecture) : rejeu d'un commit après réponse perdue.
- D-158 (antérieur, par lecture) : `heliosd` non redémarré après `not_after`.
- Non vérifié : bout en bout sur démons réels, Windows.
