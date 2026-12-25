# B62 : relecture du classement de D-163 à D-166
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `8fc557c5` (rien compilé ni exécuté : « confirmé »
veut dire confirmé par lecture). Chemins sous `crates/`. Critère : `DEC-25`.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-163 | confirmé | `code` | moyenne | non |
| D-164 | confirmé ; le commit gardé est en mémoire seulement | `escalade` (format) | moyenne | non (option proposée) |
| D-165 | confirmé | `code+contrat` | faible | non |
| D-166 | confirmé, fenêtre à nuancer | `code` | faible | non |

## D-163 (écart)
- `orion-engine/src/service/certificates.rs:702-723` : retrait sur `Recovered` seul ; toute erreur sort par `?`. Astra répond `403` à une opération inconnue ou échue (`astra/src/recovery.rs:740-746`, `service.rs:118`).
- Conditions : retirer sur `403` de l'opération ou sur `request.expires_at` atteint (y compris avant de reprendre, comme `is_over(None)`) ; garder sur transport, `429`, `500`, échec du magasin ou de vérification du grant ; l'erreur reste affichée et la nouvelle ouverture attend l'appui suivant ; couvrir aussi `resume_certificate_recovery`.
- Retirer après un commit parti ne perd rien de plus : `resume` lit d'abord l'opération (`certificate_recovery.rs:331-339`), disparue avec elle.
- **Sous Linux** : oui (Astra d'essai).

## D-164 (écart)
- **Persistant** : le candidat (`pending`, `PendingCommit`, `stage_id`, bail, fenêtre) et ses clés. **Pas** le commit : `certificate_renewal/exchange.rs:590` (`sent_commit`, mémoire) ; `last_committed_stage` n'est écrit qu'après succès.
- Re-signer ne marche pas : signature ML-DSA tirée au hasard (`aether/src/ml_dsa.rs:216-219`), et la gateway exige la même empreinte (`helios-provisioning/src/certificates/staging.rs:281-290`).
- **Effet** : le tunnel tient sur l'ancienne génération jusqu'à `not_after`, puis la gateway promeut et le poste est coupé ; un renouvellement relancé est refusé tant qu'elle tient `next`. Sortie : `peer remove` puis réadmission (`allow_readmission`). Disponibilité seulement.
- Sans format : essayer de négocier avec le candidat après `activation_at`, un succès prouvant le commit. Écarté : §7.3 l'interdit avant commit, et l'empreinte du commit manquerait.
- **Proposition au responsable** : fichier à part à côté du magasin portant le corps exact envoyé, écrit et synchronisé **avant** l'envoi, supprimé après succès ou refus `400`/`403`. Un champ dans `TrustState` (`deny_unknown_fields`, `certificates.rs:61`) casserait le retour à une version antérieure ; le fichier à part non.
- Conditions : mêmes octets ; aucune adoption sans réponse de succès ; fichier illisible ou d'un autre `stage_id` ignoré sans détruire. Ne couvre pas la récupération (opération Astra à retrouver) : limite à écrire.
- **Sous Linux** : oui.

## D-165 (écart)
- `staging.rs:281` exige `next.is_some()` ; après promotion on tombe sur `UnknownStage`, donc `403`. `last_committed_stage` subsiste.
- **Oui, la gateway peut confirmer sans effet**, et cela ne relâche rien : pair non révoqué, `next` absent, même `stage_id`, **même empreinte de commit**, et actif égal à la génération et aux deux empreintes du commit. Aucune écriture. Tout autre cas reste `403`.
- Le texte §7.3 borne la confirmation à « tant que Helios n'a pas promu » : à changer, d'où `code+contrat`. Côté Orion, rien : `committed_at` puis `promote_due` suffisent.
- Limite : sert seulement tant que le tunnel porte encore le rejeu. Un message Orion seul ne rendrait pas le poste utilisable.
- **Sous Linux** : oui.

## D-166 (écart)
- `heliosd/src/certificates/service.rs:421-452` : un échec de `purge_expired` ou de `promote_due` sort avant la promotion gateway et l'alerte. Au-delà de 60 s la vue dit encore vrai (rien n'a été promu) ; c'est le journal qui se tait et la promotion qui attend.
- Correction : tenter les trois étapes et calculer l'alerte, puis remonter les erreurs ; essais pour l'erreur avalée et les deux mutations à emplacements scellés.
- Conditions : aucune erreur avalée ; un échec d'écriture laisse mémoire et disque d'accord ; la destruction de la clé sortante garde ses préconditions.
- **Sous Linux** : ordre et erreur oui ; emplacements scellés à vérifier (TPM non essayé).

## Hors fiches (à ouvrir)
Récupération, réponse de la gateway perdue vers Astra : Astra reste `Granted` et relaie de nouveau, mais `heliosd/src/certificates/astra.rs:305-321` exige `pending`, vide après le commit : refus à répétition, contraire à « un commit déjà pris est confirmé ». Lecture seule, non reproduit ; proposé `code`, moyenne, sans relâcher la liaison à l'autorisation de récupération.

## Ordre
D-163 ; le constat hors fiches avec D-165 (même reconnaissance du rejeu) ; D-164 après réponse du responsable ; D-166.

## Non vérifié
Rien exécuté. Refus Astra d'une nouvelle récupération quand la gateway a déjà promu ; réconciliation d'Astra au redémarrage comme issue du cas hors fiches ; maintien effectif du tunnel après promotion.
