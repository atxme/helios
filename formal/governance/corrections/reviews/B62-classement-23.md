# B62 : relecture du classement de D-196 et D-197
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `df5e812d` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-196 | confirmé ; une correction sûre existe sans le responsable | `code` + `contrat` ; reste en `escalade` (question 35) | haute | non |
| D-197 | DNS établi par lecture ; boucle plausible | `code` | moyenne (DNS), faible (boucle) | non |

## D-196 (écart)
- Acceptation : `astra/src/registry/transitions.rs:89-108`, seul un objet d'empreinte identique est reconnu ; aucun compteur de gateway, la seconde est stockée. Service : `astra/src/distribution.rs:469-488`, toutes les révocations encore valides sont offertes. Le poste refuse deux objets différents au même compteur (essai du lot).
- **Correction sûre, au service seulement** : parmi les révocations de gateway de même `ca_epoch`, clé, nom, compteur, feuilles, échéances **et** `replacement_transition_fingerprint`, ne servir que la première stockée. L'acceptation reste inchangée.
- Pourquoi elle tient : Astra relaie à la gateway les objets **du dépôt** (`astra/src/service.rs:1114-1146`), donc la seconde l'atteint et la révoque ; les postes n'ont que la première, de même effet. À la resignature, l'outil reprend le même remplaçant (`astra-operator/src/operations/gateway_revocation.rs`, `open_gateway_revocation`) : poste et gateway attendent le même document.
- Elle répare aussi un registre qui porte déjà les deux. Ni format, ni route, ni mise à jour des postes, ni relâchement ; Astra ne décide rien seul.
- Condition : essai Astra vers `orion-core` : poste neuf, poste ayant appliqué la première, avec et sans remplaçant, installation du remplaçant. **Sous Linux** : oui.
- **Écartées** : refuser la seconde seule (la gateway ne serait jamais révoquée) ; relais par l'outil (le D-193 ne jette plus à la lecture, mais aucune route ni commande n'applique un document hors du dépôt, et la campagne est close).
- Restent à la question 35 : la première jamais refaite (gateway jamais révoquée) ; une seconde d'effet **différent** (remplaçant autre ou absent : par exemple première sans remplaçant puis seconde avec), où aucun choix n'est sûr.
- La source citée (`B62-vague-43.md`) n'existe pas encore.

## D-197 (écart)
- La boucle : la marque n'est posée que pour `/0` ou les deux moitiés ; un partage qui couvre l'adresse de la gateway n'en a pas. Échec sans fuite, par lecture. Essai sur pilote du noyau d'abord.
- DNS, **établi par lecture** : `tunnel_capture` (`orion-core/src/profile_import/field_rules.rs:150-170`) ne compte que `/0` ; les deux moitiés donnent `Partial`, `dns.rs:93-99` laisse les résolveurs du système. Un résolveur du réseau local, plus précis que `/1`, est alors joint en clair ; l'alerte « IPv6 non capté » n'est pas levée non plus. Atteignable depuis que D-192 fait fonctionner ce profil. Correction : lire les deux moitiés comme `/0` à cet endroit unique ; ne relâche rien, sans format.
- **Sous Linux** : oui, noyau requis.

## Lots et ordre
1. D-196 (`astra`, contrat ROTATION §10.2), et préciser la question 35. 2. D-197, DNS d'abord ; boucle après essai.

## Non vérifié
Rien exécuté ; que le remplaçant installé après la seconde révocation est publié et appliqué de bout en bout ; résolveur local réellement joint hors tunnel.
