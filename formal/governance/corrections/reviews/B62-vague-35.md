# B62, vague 35 : relecture de D-185

Date : 2026-12-27. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2, approuvé), sur `fix/formal-D-185`, parti
de `main` `34322811`. Ce fichier résume le verdict et sert de source à la
fiche D-189. Régression complète sur `main` `0caecfde` : 32 étapes, code de
retour 0. Le lot ne fait que la part de D-185 qui ne dépend pas du
responsable (question 31) ; l’essai de bout en bout demandé par la fiche
n’existe pas : seul le côté gateway est essayé. Rien n’a tourné avec un
tunnel, une gateway et un Astra réels ; sans `swtpm`, les essais de secret
scellé ne vérifient qu’aux features par défaut.

## Verdict

| Lot | Fiche | Verdict |
|---|---|---|
| `fix/formal-D-185` | D-185 (part sans le responsable) | à corriger (contrat), puis approuvé |

## Ce que les essais établissent

- Sur le vrai registre de `heliosd` / `helios-provisioning` : préparer puis
  révoquer avec remplaçant ; la gateway révoquée ne sert pas son identité à un
  démarrage ; après installation et balayage, un démarrage sert les nouvelles
  feuilles avec les clés scellées (chargement d’identité, sans l’écouteur).
- La gateway refuse la publication du remplaçant avant la révocation, après
  elle et après l’installation : la non-confirmation de
  `astra gateway-identity publish` est toujours attendue. La commande,
  exécutée, garde son code de sortie 1 ; son message dit que la
  non-confirmation est attendue et qu’elle ne distingue pas un refus d’une
  gateway injoignable.
- L’outil de l’opérateur installe le remplaçant dans le même geste que la
  révocation : la procédure écrite au §10.2 dit de ne pas redémarrer avant
  que les postes aient reçu, sans moyen de le savoir (aucun suivi), et dit la
  contrepartie : l’attente prolonge la confiance des postes non à jour envers
  l’identité compromise.
- Mutations : 4 sur 4.

## Constat nouveau (D-189, question 32)

Par le vrai `start()`, l’écouteur QUIC et le client Orion jusqu’au commit :
identité de gateway révoquée au registre, sans redémarrage, la négociation
d’un poste qui n’a pas reçu la révocation est acceptée, même remplaçant
installé. Deux essais durables le fixent ; ils rougissent si `prepare`
refuse. Les journaux `identity.rs:349` (« negotiations are refused ») et
`certificates/service.rs:393` (« no client will negotiate with it again »)
sont faux côté serveur. Le comportement n’est pas changé par ce lot.
