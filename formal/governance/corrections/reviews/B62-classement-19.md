# B62 : relecture du classement de D-182 à D-185
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `d5829591` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-182 (fiche après retrait) | confirmé, voulu | `contrat`, avec D-127 | faible | non |
| D-182 (gateway bloquée) | confirmé, plus large | dépend de la question 30 | moyenne | non |
| D-183 | confirmé | `code` (essai) + limites | faible | non |
| D-184 | confirmé | `code` (Orion) | moyenne (pas haute) | non |
| D-185 | confirmé | `contrat` + `code` + question | haute | non |

**Scinder D-182** : les deux sujets n'ont ni la même cause ni le même sort.

## D-182, fiche conservée
- `peer remove` n'écrit pas `certificates.json` (`heliosd/src/commands/peer.rs:149`). La branche `fix/formal-D-125` l'assume (« La fiche survit au retrait du pair ») et D-127 s'en sert pour refuser des épingles contredites : ne pas la supprimer.
- Effets lus : empreintes toujours prises (`staging.rs`, `assert_fingerprints_free`) ; le pair reste dans les campagnes de flotte, qui n'écartent que les `revoked` (`astra/src/door/resolve.rs:31-45`). Aucun accès : `network.toml` fait foi.
- Faire : limite au contrat après la fusion de D-125 / D-127. Ne pas marquer `revoked` au retrait (terminal, bloquerait la réadmission de la même clé).

## D-182, gateway bloquée
- Ce n'est pas que l'écouteur : `heliosd/src/daemon.rs:369` et `:381` sortent en erreur, le démon entier ne démarre pas. Plus aucun tunnel : pas d'accès indu, mais aucune sortie, la révocation d'identité n'arrivant que par un démon lancé (contrat §6.3).
- L'abandon tardif de la question 30 se fait par commande locale, démon arrêté : un « oui » règle aussi ce cas. N'ajouter aucune autre commande avant la réponse. **Sous Linux** : oui.

## D-183 (écart)
- Essayer le renvoi d'une session en mémoire (`code`). Attente après `403` : voulue (aucune demande ouverte seule). Tunnel qui tombe avant 30 s : l'envoi à la connexion reste ; limite. **Sous Linux** : oui.

## D-184 (écart)
- `orion-engine/src/service/certificates.rs` : première demande à chaque montage, puis six heures moins dix minutes au plus ; `Applied` rend `Next::Period`, seuls le transport, le `503` et un état déplacé font revenir à 5, 15, 60 minutes.
- Redemande immédiate tant que `objects > 0`. Conditions : au plus quatre d'affilée (un statut compte toujours comme appliqué), rien après une erreur ou `objects: 0`, tunnel `up`, période reprise ensuite. Astra antérieur : sans effet ou un refus, pas de boucle. La route de confiance d'Astra ne débite pas de budget (`distribution.rs`) ; limite côté gateway non vérifiée.
- Route joignable après révocation, par lecture : `trust_update.rs` ne regarde pas `gateway.revoked`, et le tunnel tient sur son PSK (24 h au plus).
- Ce qui reste : la révocation elle-même arrive jusqu'à six heures après ; le remplaçant doit être publié (D-185) ; le redémarrage de la gateway vide les PSK. **Sous Linux** : oui.

## D-185 (écart)
- `astra gateway-identity publish` marque Astra avant le relais (`door/mod.rs:897-913`) : la distribution marche, le relais refuse (rien de préparé). **Ne pas** répondre succès sur « rien de préparé » : avant une installation, ce serait confirmer à tort une transition qui resterait non publiée, donc jamais promue.
- Faisable sans le responsable : procédure écrite (révoquer, publier, laisser les postes recevoir les deux, **puis seulement** installer et redémarrer la gateway) ; message de l'outil disant que « non confirmé » est attendu ici ; essai de bout en bout `heliosd`, Astra, `orion-core`.
- Date à sept jours (`astra/src/commands/gateway_identity.rs:109`) : limite, un poste absent plus longtemps se réenrôle.
- §8.4 : `apply_document` n'a pas d'appelant et aucun outil ne produit le document ; il subirait aussi le refus en bloc de D-179 (deux documents).
- **Question au responsable** : « Après révocation de l'identité de la gateway, un poste qui n'a plus de tunnel avant d'avoir reçu le remplaçant doit être réenrôlé. (a) L'acceptez-vous comme procédure d'urgence, ou (b) voulez-vous un import hors ligne (§8.4 : export signé par Astra, import dans Orion) ? Et le parcours de révocation doit-il publier lui-même le remplaçant, geste irréversible ? » Recommandé : (a), et publication dans le parcours.
- **Sous Linux** : oui, sans tunnel réel.

## Lots et ordre
1. Orion : D-184, avec l'essai de D-183. 2. Astra et opérateur : D-185 (texte d'abord). 3. Gateway : D-182 après la question 30 ; la limite de fiche avec D-125 / D-127.

## Non vérifié
Rien exécuté. PSK conservé quand un renouvellement échoue sur une gateway révoquée ; suite de la campagne de flotte pour un pair retiré ; récupération §7.5 approuvée pour un pair retiré.
