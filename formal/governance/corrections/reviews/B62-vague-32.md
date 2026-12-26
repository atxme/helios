# B62, vague 32 : relecture de D-179

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-179`, parti de `main`
`78936e80`. Ce fichier résume le verdict et sert de source aux fiches D-184 et
D-185. Régression complète sur `main` `d5829591` : 32 étapes, code de retour
0. Le dernier commit, de texte seul (`bc43dabd`), reprend le texte du
relecteur et n’a pas été relu une seconde fois. Le relais et l’écouteur de
`heliosd`, la boucle d’`orion-engine` et le tunnel ne sont pas dans les
essais ; la commande `astra gateway-identity publish` n’a pas été exécutée.

## Verdict

| Lot | Fiche | Verdict |
|---|---|---|
| `fix/formal-D-179` | D-179 | à corriger (un Important, contrat, un essai), puis approuvé |

## Constats reproduits

Par le vrai chemin (`TrustUpdateSession` d’`orion-core`, registre et
distribution d’Astra) : un lot portant la révocation de l’identité de gateway
en service et son remplaçant est refusé en bloc par Orion, révocation
comprise ; une transition publiée dont `activation_at` est passée empêchait
tout envoi, révocation comprise.

## Correction

- Astra sert la révocation d’abord, le remplaçant seul au tour suivant ; les
  abandons dus s’intercalent à leur tour ; une transition de gateway échue est
  écartée sans emporter le reste. Révocations et abandons ne sont jamais
  écartés. Ni format ni règle d’Orion ne changent.
- Important de la ronde 1 : après une réponse perdue, le poste recevait le
  remplaçant, le refusait et attendait six heures : la révocation était
  retardée d’autant. Astra ressert maintenant la révocation une fois quand
  l’empreinte d’état de la requête (`base_state_fingerprint`) n’a pas bougé.
  Reste : deux réponses perdues de suite.
- Mutations : 3 sur 6 puis les survivantes utiles tuées ; 5 sur 5 en ronde 2.

## La sortie d’urgence n’est pas prouvée de bout en bout

Écrit au §10.2. Un poste révoqué refuse de négocier ; il ne redemande que sur
un tunnel établi, à sa période ordinaire de six heures ; le second tour est
perdu dès que le PSK doit se renégocier. Le parcours de révocation de
l’opérateur ne publie pas le remplaçant, dont la date est fixée à sept jours
par l’outil. Le document hors ligne du §8.4 n’a pas d’appelant.

## Restes

- D-184 : Orion ne redemande pas tout de suite après avoir appliqué un lot ;
  une redemande immédiate fermerait l’essentiel de l’intervalle entre
  révocation et remplaçant.
- D-185 : le parcours de révocation de l’opérateur ne publie pas le
  remplaçant ; `astra gateway-identity publish` le marque mais son relais vers
  la gateway échoue (« no staged transition matches ») ; la date du remplaçant
  n’est pas réglable ; aucune voie pour un poste sans tunnel ; aucun essai de
  bout en bout avec `heliosd` et un tunnel réels.
