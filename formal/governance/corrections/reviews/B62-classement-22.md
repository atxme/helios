# B62 : relecture du classement de D-193 à D-195
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `bae8f009` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-193 | confirmé | `code` | faible | non |
| D-194 | confirmé ; corrigeable en partie sans format | `code` + limite gardée | faible | non |
| D-195 | confirmé ; (a) a une condition | (a) `code` ; (b), (c) `escalade` (question 34) | moyenne | non |

## D-193 (écart)
- `astra-operator/src/operations/gateway_identity.rs`, `pending` : décision échue, non confirmée, sans marque (seul l'abandon en a une) : `clear` muet. `gateway_revocation.rs`, `pending_revocation` : de même pour un remplaçant échu non confirmé.
- Correction : ne plus jeter à la lecture ; laisser la reprise jeter avec son message (ou rendre un avis à l'écran). Un journal seul ne suffit pas. Coût : un geste de plus, aucune garantie touchée.
- Révocation sans remplaçant reçue par Astra, non relayée : essai d'abord ; si les postes refusent une gateway qui l'ignore, fiche à part, gravité à revoir.
- **Sous Linux** : oui.

## D-194 (écart)
- Retrait **et** remise démon arrêté : `network.toml` est identique à celui d'un pair renouvelé et sain. Aucune correction sans mémoire nouvelle : la limite écrite au §11.1 reste.
- Retrait démon **en marche**, remise démon arrêté : admis aussi, et corrigeable avec le champ existant : à la publication qui retire, marquer `pins_refused` la fiche que la ligne retirée contredit (`key_negotiation/transaction.rs:628-673`). Le démarrage refuse déjà ; la marque se lève comme aujourd'hui.
- Conditions : pair jamais renouvelé non marqué ; `peer add` inchangé ; contrat mis à jour. Plus de fiches marquées, donc la limite de retour arrière (un ancien `heliosd` ne démarre pas) touche plus de cas : le signaler au responsable.
- **Sous Linux** : oui.

## D-195 (écart)
- Confirmé : `open_abort` refuse passé `activation_at` ; `export_abort` n'est appelé que par `carry_abort`, campagne expirée et dépôt tenté. Le document signé est déjà dans l'enregistrement du coffre.
- (a) ne change aucun format (même JSON, 0600, aucun secret) et ne relâche aucune borne du code.
- **Risque** : un abandon appliqué à la main et **jamais reçu par Astra** fait prendre la rotation suivante pour un saut d'époque : les postes perdent la gateway (question 34, partie b). La décision, elle, est prise : la signature suit les approbations.
- Conditions de (a) : le fichier est retiré quand la décision est jetée sans envoi, remplacée ou installée par l'outil ; aucun texte n'invite à l'appliquer à la main tant qu'un dépôt reste possible ; le contrat dit la conséquence pour les postes. Sans ces conditions, ne pas faire (a).
- (a) seul ne débloque rien de sûr pour un abandon jamais envoyé : le dire dans la question 34.
- Reste confirmé : coupure après l'écriture du registre et avant la destruction du candidat, le rejeu rend `AlreadyPresent` sans nettoyer (`heliosd/src/gateway_rotation.rs:716-755`) ; `code`, faible. La gateway refusant une transition publiée, poser `published` à l'installation : non relu.

## Lots et ordre
1. D-195 (a) avec D-193 (mêmes fichiers d'`astra-operator`). 2. D-194 avec le reste `heliosd` de D-195. 3. (b), (c) après la question 34.

## Non vérifié
Rien exécuté ; chemin de publication qui retire un pair (ligne retirée disponible) ; comportement d'Astra et des postes sur la révocation non relayée et sur le saut d'époque.
