# B62, vague 39 : relecture de D-190

Date : 2026-12-26. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (ronde 1 : approuvé avec réserves ; ronde 2 : approuvé),
sur `fix/formal-D-190`, parti de `main` `70d4574a`, fusionné sur `main`
`586892bf`. Régression complète sur `586892bf` : 32 étapes, code de retour 0.
Deux précisions de texte du relecteur (« hors réseaux locaux », « en `root` »)
ont été écrites par Fable (`1de33d8d`), sans nouvelle relecture.

## Verdict

| Lot | Fiche | Verdict |
|---|---|---|
| `fix/formal-D-190` | D-190 | approuvé avec réserves, puis approuvé |

## Ce que les essais établissent

- **Sur le vrai pilote WireGuard du noyau**, dans un espace de noms réseau
  jetable (`unshare -rn`), par l’implémenteur puis par le relecteur : avant la
  correction, pendant une pose sur l’adaptateur déjà monté, les préfixes du
  tunnel sortent par l’interface physique, pose identique comprise ; après, ils
  restent routés par le tunnel ou refusés. Tunnel complet et partagé, échec
  après configuration (simulé après elle, pas dans le pilote). Cet essai est
  `#[ignore]` : la suite ordinaire et la régression ne le lancent pas.
- Dans la suite ordinaire : un essai de séquence sur un pilote enregistreur
  rougit si la garde, la pose du seul pair, la levée, le balayage du retrait ou
  celui du démarrage disparaissent.
- Correction : adaptateur déjà monté avec mêmes clé (bridée), port, adresses,
  MTU et préfixes, seul le pair change ; sinon des routes `unreachable`
  (proto 171) sont posées avant le vidage des adresses et retirées après la
  remise des routes, au retrait, à la disparition constatée de l’interface et
  au démarrage du moteur.
- La couture ajoutée pour l’essai ne change pas le chemin de production, **par
  lecture**. Code nouveau sous `cfg(linux)` ; Windows non compilé.

## Conséquence soumise au responsable (question 33)

Si Orion meurt pendant une pose, ou après une pose échouée, les routes de garde
restent : les préfixes sont refusés et supprimer l’interface ne rend plus
l’accès. NEGOCIATION §11.4 le dit, avec les trois commandes de levée à la main
(essayées en espace de noms). `ADR-001` règle 4 demande que rien ne reste
bloqué : la campagne a choisi de ne pas fuir.

## Non vérifié

IPv6 pendant la pose ; mort réelle du processus ; échec du pilote pendant la
configuration ; Windows, macOS ; tout réseau réel. Restes : D-191 (textes,
changement de profil, résolution du nom avant la retenue), D-192.
