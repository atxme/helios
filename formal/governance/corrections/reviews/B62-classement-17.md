# B62 : relecture du classement de D-172 à D-176
Date : 2026-12-26. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `167316bf` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/` sauf `tools/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-172 | constat vrai, cause fausse : le secret d'essai existe | `code` (essai) | faible | non |
| D-173 | confirmé ; la correction de D-171 ne s'applique pas | `code` (essais) | faible | non |
| D-174 | confirmé ; §7.5 n'est pas une sortie | `contrat` (limite) + question | faible | non |
| D-175 | confirmé ; blocage sans effet propre sur l'expiration | `code` | faible | non |
| D-176 | classement faux en `403`, conséquence pour Orion infirmée | `code` | faible | non |

## D-172 (écart d'essai)
- **Aucun constructeur à ajouter.** `heliosd` obtient déjà un `SecretKey` par `isolated_boot` (TPM simulé, `heliosd/src/key_negotiation/tests/mod.rs:397-425`, employé par `candidate.rs`). Ne pas toucher `helios-tpm` : la question de la feature ne se pose pas.
- L'obstacle est le chemin de la clé active, constante sans redirection (`key_negotiation/mod.rs:82`, `identity.rs:558-563`) ; celui du candidat se redirige (`mod.rs:100`).
- Correction : passer les chemins en paramètre d'une variante interne de `load_served_identity`. Conditions : aucune nouvelle variable d'environnement sur la clé active, production aux mêmes chemins, mutation vue rouge. **Sous Linux** : oui, sans TPM.

## D-173 (essais seulement)
- Les deux sites sont dans des essais (`tools/xtask/src/main.rs:846` ; `verify.rs:762`, sous `cfg(test)` l. 419).
- Ces scripts (`npm`, `cargo`, `docker`) sont trouvés par le `PATH` par le code essayé : on ne peut pas les passer à `/bin/sh`.
- Correction : les écrire par un processus fils (`/bin/sh -c` qui écrit puis `chmod`), de sorte que le processus d'essai ne tienne jamais de descripteur en écriture. Sans reprise sur `ETXTBSY`. **Sous Linux** : oui.

## D-174 (limite)
- Fenêtre : `not_after = min(not_after de l'ancienne feuille, activation + 30 jours)` (`astra/src/renewal/approval.rs:45-65`). Le fichier échoit à cet instant ; la gateway promeut ; l'ancienne identité est refusée.
- **Le poste perd l'accès et §7.5 ne le rend pas** : la récupération exige `expired_generation` égale à la dernière génération enregistrée (`aether/src/certificates/client/recovery.rs:125-130`), soit N+1, et le poste tient N. Seule sortie : `peer remove` puis réadmission.
- Fréquence : réponse perdue **et** aucun rejeu réussi pendant tout le recouvrement. Disponibilité seulement.
- Faire : compléter la limite du §7.3 avec cette sortie. Garder le fichier plus longtemps seul ne sert à rien (plus de tunnel).
- **Question au responsable** (facultative) : permettre à Orion d'essayer de négocier avec l'identité candidate après `activation_at` ; l'acceptation par la gateway prouverait le commit. Sans format ni changement gateway, mais contraire au §7.3 (seul un `204` fait adopter). Recommandation : garder la limite tant qu'aucun cas n'est vu. Ne pas élargir §7.5.

## D-175 (écart)
- `orion-engine/src/service/certificates.rs` (`drive_renewal_in_map`) : l'erreur du rejeu sort avant `begin`.
- Un commit jamais arrivé reçoit `403` après le bail, le fichier part et une demande s'ouvre. Le blocage suppose la route en échec durable, où une nouvelle demande échouerait aussi ; si la feuille expire sans commit pris, §7.5 sert.
- **Garder le blocage** : une nouvelle demande écraserait les clés d'un candidat peut-être pris.
- Correction : rejeu périodique avec recul tant que le tunnel est monté, arrêt sur `204`, `400`, `403` ou échéance ; mêmes octets. Magasins des autres profils : limiter l'ouverture au profil concerné si le nom du fichier se calcule sans l'ouvrir, sinon limite. **Sous Linux** : oui.

## D-176 (écart)
- `astra/src/recovery.rs` (`refusal`) : seuls `Full`, `NoGatewayChannel`, `Gateway`, `Reconciliation` échappent au `403`.
- `Registry` n'est rendu explicitement qu'au dépôt du grant (l. 579, journal d'audit), appelé par le compagnon : ni la lecture ni le commit d'Orion. Orion n'abandonne donc pas pour cela. Le grant est alors déjà posé (l'opération est `Granted`) et un nouveau dépôt reçoit `WrongState`.
- Correction : `Registry` en erreur interne, avec essai. Les autres en `403` sont de vrais refus, à une nuance : `Certificate(RandomnessUnavailable)` est local, à l'ouverture seulement (sans session à perdre) ; même traitement si c'est gratuit. `Unknown` après redémarrage d'Astra est définitif : opérations en mémoire.
- **Sous Linux** : oui.

## Lots et ordre
1. Texte : D-174 (et question). 2. Orion : D-175. 3. Astra : D-176. 4. Essais, à tout moment : D-173 (outillage), D-172 (gateway).

## Non vérifié
Rien exécuté. Rejeu « une fois par connexion » non relu au point d'appel ; que `isolated_boot` suffise à sceller aussi l'emplacement actif de l'essai ; refus Astra d'une récupération après promotion, lu et non essayé.
