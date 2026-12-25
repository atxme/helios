# B62 : relecture du classement de D-167 à D-171
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `9d92bcc0` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-167 | confirmé | `code` | moyenne | non |
| D-168 | confirmé ; second point limité à l'import hors ligne | `code` (essais) | faible | non |
| D-169 | confirmé, avec un second cas plus grave | `code` + procédure | moyenne | non |
| D-170 | confirmé | `code` (premier point) ; limite (second) | faible | non |
| D-171 | confirmé, cause précisée | `code` (essai) | faible | non |

Aucune n'appelle le responsable si les conditions ci-dessous sont tenues.

## D-167 (écart)
- `heliosd/src/certificates/astra.rs` (`commit_recovery`) exige `pending`, vide après le commit. `5b618f6f` (D-123) ne touche que la révocation.
- **Réconciliation lue** (`astra/src/daemon.rs:270-300`, `recovery.rs:691-730`) : au démarrage elle aligne le registre d'Astra sur la gateway, sans rien rendre au poste ; les opérations sont en mémoire, donc après redémarrage d'Astra le poste ne peut plus conclure (limite à écrire).
- Correction : si `pending` est vide et que `last_committed_stage` nomme `authorization.stage_id`, laisser `registry.commit` juger le rejeu (empreinte exacte), avec la règle de D-165 après promotion.
- Conditions : émetteur et motif de récupération toujours vérifiés ; `commit.stage_id` égal à celui de l'autorisation ; aucune écriture ; tout autre cas refusé. **Sous Linux** : oui.

## D-168 (écart)
- Boucle : `astra/src/distribution.rs:290-320`. Après l'abandon de N le poste est à la décision N ; `abort_at(N)` reste prioritaire jusqu'à `activation_at` de N.
- Correction : alterner les deux abandons (mémoire par poste), pas seulement servir N+1 : un détenteur de N préparée a besoin de celui de N. Toujours un abandon seul par lot.
- **N promue** : Astra ne sert que le publié (`distribution.rs:423`) et un publié n'est pas abandonnable (`aether/src/certificates/gateway.rs:514`) ; reste l'import hors ligne. Le poste **perd l'accès** (il n'attend plus que N après `not_after`) ; il n'accepte pas une autre gateway, qui ne sert jamais un N non publié (`heliosd/src/key_negotiation/identity.rs:420`). Limite à écrire ; ne pas déduire côté Orion un abandon non reçu.
- Essais : `now == activation_at` ; dépôt à magasin plein. **Sous Linux** : oui.

## D-169 (écart)
- **Gateway sans préparation** : `install_transition` exige `décision + 1` (`aether/.../state/gateway_identity.rs:233`), Astra refuse N après abandon (`astra/src/registry/transitions.rs:156-176`).
- Correction : Astra refuse le **dépôt** d'un abandon tant que la gateway n'annonce pas `gateway_decision_epoch >= N` (lecture déjà au canal, `astra-channel/src/gateway_routes.rs:252-253` : aucun format). Sans abandon déposé, une autre transition N reste possible. Restriction seulement.
- Conditions : gateway injoignable = refus, approbation non dépensée ; rejeu d'un abandon déjà gardé accepté ; voie hors ligne couverte ; message qui dit de préparer d'abord.
- **Second cas, non couvert** : préparée puis non abandonnée à temps sur la gateway. Après `activation_at`, abandon refusé (`gateway.rs:538-542`) et un redémarrage refuse d'écouter (`identity.rs:420-423`). Sortie par lecture : révoquer les feuilles de N, ce qui retire la préparation (`gateway_identity.rs`, `staged_hit`). Procédure à écrire : appliquer sur la gateway **avant** `activation_at`.
- Écarté : accepter sur la gateway un abandon sans préparation (`apply_unheld_abort`) ou tardif : modifie le §6.3, donc responsable.
- **Sous Linux** : oui ; la sortie par révocation est à essayer avant de l'écrire.

## D-170 (écart)
- Premier point : après une application, redemander dans le même tour. Conditions : borné, arrêt si rien d'appliqué ou erreur, un refus n'annule pas l'acquis, budget d'Astra respecté.
- Second : `distribution.rs:300-303` filtre par `ca_epoch`, et le poste à la nouvelle ancre refuserait l'ancienne signature. Pas de code : limite et procédure (abandon appliqué partout avant de tourner la CA-PQ, sinon réenrôlement).
- **Sous Linux** : oui.

## D-171 (écart)
- `tools/xtask/src/main.rs:827-835` : `std::fs::write` a bien fermé ; un autre fil qui `fork` pendant l'écriture garde le descripteur jusqu'à son `exec`. « Fermer avant d'exécuter » ne change rien.
- Correction : ne pas exécuter le fichier écrit ; dans l'essai, `run(dir, "/bin/sh", &[script, "one", "two"])`, `output_of("/bin/sh", &[script])`, de même pour les deux échecs ; les cas « commande absente » restent. Assertions inchangées, aucune reprise.
- Le même risque vaut pour les autres scripts écrits puis lancés (`main.rs:846`, `verify.rs:762`) : non traités ici. **Sous Linux** : oui.

## Lots et ordre
1. Gateway : D-167 avec D-165. 2. Astra : D-169 puis D-168 (essais d'abandon communs). 3. Orion : D-170, avec D-163. 4. D-171 seul, à tout moment (il gêne les régressions).

## Non vérifié
Rien exécuté. Dépôt d'une seconde transition N non abandonnée (lu : seul l'abandon consomme) ; sortie par révocation de bout en bout. L'empreinte du commit couvre bien les deux signatures (`aether/src/certificates/client/commit.rs:82-86`).
