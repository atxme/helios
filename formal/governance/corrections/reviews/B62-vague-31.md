# B62, vague 31 : relectures de D-174, D-175, D-176 et D-177

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-175`, parti de `main`
`985f6c56`. Ce fichier résume les verdicts et sert de source aux fiches D-182
et D-183. Régression complète sur `main` `bd94c140` : 32 étapes, code de
retour 0. Le dernier commit, de texte seul (`8f2e3657`), reprend le texte du
relecteur et n’a pas été relu une seconde fois. Rien n’a tourné sur un tunnel
réel ni sous Windows.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-175` | D-174 | à corriger (une phrase), puis approuvé |
| `fix/formal-D-175` | D-175 | à corriger (un essai manquant), puis approuvé |
| `fix/formal-D-175` | D-176 | approuvé |
| `fix/formal-D-175` | D-177 | texte du §6.3 à corriger (ronde 2), corrigé en ronde 3 |

## D-174 (contrat §7.3)

- Essayé en processus : avec la MÊME clé WireGuard, la gateway accepte la
  réinscription et repart à la génération 1, mais Astra la refuse
  (`GenerationRegression`). Avec une clé neuve et deux certificats liés à
  cette clé, gateway et Astra admettent le pair. Le contrat écrit cette seule
  sortie.

## D-175 (Orion)

- Un commit de renouvellement resté sans réponse est renvoyé 30 s après avoir
  été vu, délai doublé à chaque envoi, plafond 1 h, tant que le tunnel est
  monté ; le renvoi cesse sur 204, 400, 403 ou échéance et n’ouvre jamais de
  demande. Le blocage d’une nouvelle demande est gardé (essai ajouté en
  ronde 2, rouge sous mutation). Seul le magasin du profil concerné est
  ouvert. Rien n’est adopté sans 204.
- Course corrigée en ronde 2 : `load` relit l’état du magasin après le
  fichier, avant de le juger.
- Mutations : 6 sur 7 en ronde 1, la septième tuée en ronde 2.

## D-176 (Astra)

- `RecoveryError::Registry` et l’aléa indisponible à l’ouverture sortent en
  erreur interne ; aucun vrai refus n’est devenu interne. 2 mutations tuées.

## D-177 (contrat §6.3)

- La phrase fausse de la vague 28 est remplacée. Vrai par essai : la gateway
  ne promeut jamais une transition non publiée. Vrai par lecture : abandon
  refusé après `activation_at`, identité inchangée, aucune nouvelle demande ni
  transition, redémarrage en échec (à partir de `activation_at` avec un port
  de négociation, de `not_after` dans tous les cas), expiration des feuilles.
  Le texte dit qu’aucune sortie de bout en bout n’est établie. L’essai
  `994cae55` est renommé ; il ne porte que sur l’état des certificats.
- Reste, question 30 au responsable : accepter l’abandon tardif d’une
  transition jamais publiée.

## Restes

- D-182 : après `peer remove`, l’ancienne fiche de certificats reste au
  registre de la gateway ; effet sur les campagnes de flotte non vérifié.
  Après un redémarrage raté de `heliosd` dans l’état bloqué de D-177, aucune
  révocation ne peut plus atteindre la gateway (pas de commande locale).
- D-183 : le renvoi périodique d’une session encore en mémoire n’est pas
  essayé (seul le fichier après redémarrage l’est) ; après un 403, la demande
  suivante attend la connexion suivante ; un tunnel qui tombe plus souvent que
  toutes les 30 s n’envoie jamais par cette boucle.
