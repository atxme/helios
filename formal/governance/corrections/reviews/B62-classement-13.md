# B62 : relecture du classement de D-156 à D-158
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `45fda8a3` (rien compilé ni exécuté :
« confirmé » veut dire confirmé par lecture). Chemins sous `crates/`. ROT =
`docs/specification/ROTATION-CERTIFICATS.md`.

| Fiche | Verdict sur le constat | Disposition retenue | Gravité |
| --- | --- | --- | --- |
| D-156 | confirmé, et plus large : la récupération est bloquée aussi | `code+contrat` | élevée |
| D-157 | confirmé | `code+contrat` | moyenne |
| D-158 | précisé : redémarrage exigé ; l'alerte disparaît à la promotion | `code` | moyenne |

## D-156
- **Constat.** `purge_expired` (`aether/src/certificates/state/client_identity.rs:416`) n'est appelé que par la gateway. `stage_from_grant` refuse tout autre `stage_id`, échu ou non (279-309). La récupération expirée passe par là (`orion-core/src/certificate_recovery.rs`, `install`) : elle échoue aussi, sans issue.
- **Aggravant.** Les clés candidates sont écrites avant le refus, sous le même nom (`certificate_renewal/exchange.rs:540-552`, `identity_store.rs:516`) : celles de l'ancien candidat sont écrasées.
- **Contrat.** ROT §7.3 : Orion purge `pending_commit` « dès qu'un état Helios signé confirme l'expiration ». Jamais sur sa seule horloge : **pas de purge dans `refresh_held`**, contre la proposition.
- **Comment Orion sait.** Il ne le sait pas (`commit_lease` est en mémoire) et n'a pas à le savoir : la gateway ne signe un reçu pour un nouveau stage que si elle n'a ni `pending` ni `next` (`client_identity.rs:228-245`, `staging.rs:66-135`). Si elle a commis, aucun nouveau grant n'existe. Un grant vérifié, nouveau `stage_id`, même génération active, est cet état signé.
- **Correction.** Dans `stage_from_grant` : remplacer le `pending` seulement si son bail est échu, et que le grant vérifié part de la même active et vise la même génération. Astra traite déjà un bail échu comme un débris (`astra/src/registry/peer_lifecycle.rs:175-180`).
- Conditions : l'emplacement est jugé acceptable **avant** d'écrire les clés (renouvellement et récupération) ; bail non échu, `next` présent, autre génération : refus inchangé ; aucune clé candidate détruite sans grant de remplacement ; aucun format. ROT §7.3 : nommer le grant comme confirmation.
- **Essais** : commit perdu puis bail échu : le grant suivant est posé (renouvellement, récupération, après redémarrage) ; chaque refus, avec les clés de l'ancien candidat intactes ; gateway ayant commis : aucun grant, `pending` et clés gardés ; horloge seule : rien n'est purgé.

## D-157
- **Constat.** Chaque reprise reconstruit et resigne (`exchange.rs:554-575`). L'empreinte couvre `committed_at` et les deux signatures (`client/commit.rs:82-88`) ; la gateway n'est idempotente que sur elle, avant tout examen du bail, tant que `next` existe (`staging.rs:281-296`). Sinon conflit : Orion ne promeut jamais, puis perd l'accès.
- **Correction.** Garder en mémoire le commit signé exact (comme `cached_recovery_commit`) et le redéposer tel quel. Figer seulement `committed_at` ne suffit pas.
- Conditions : la reprise après le bail ne repasse ni par `grant.verify` ni par le contrôle de bail local (`client_identity.rs:399`) : succès de la gateway jugé à `committed_at` ; le dépôt ne dépend pas d'une opération Astra encore lisible ; D-151 ne retire pas une session à commit envoyé sans réponse, sauf refus définitif de la gateway ; un refus ne promeut rien.
- **Disque.** Aucun en mémoire. La survie à un redémarrage d'Orion demanderait un champ du magasin (`deny_unknown_fields`, `certificates.rs:61`) : format, au responsable. L'écrire comme limite en ROT §7.3, comme pour la récupération (ROT 1897-1906).
- **Essais** : réponse perdue puis reprise dans le bail, après le bail, opération Astra disparue : `AlreadyPresent`, puis promotion ; commit jamais arrivé : refus après bail, puis D-156.

## D-158
- **Contrat.** Le redémarrage est exigé, sans bascule à chaud (ROT §6.3, l. 1574-1577 ; §12.3 ; l. 4123 et 4518). Bascule à chaud : clos ; la demander rouvrirait une décision écrite et l'endpoint QUIC sous transactions, donc question au responsable. Non proposée.
- **Défaut réel.** ROT promet que « le démon dit quand un redémarrage est dû ». `restart_reason` compare des emplacements (`heliosd/src/key_negotiation/identity.rs:253-275`) : après la promotion, un démon lancé avant `activation_at` donne `Active` contre `Active` : **l'alerte disparaît** alors qu'il signe avec la feuille retirée. Un démon lancé dans la fenêtre reçoit au contraire une fausse alerte « rollback » (`Candidate` contre `Active`).
- Conditions : comparer les empreintes des feuilles TLS et PQ servies à celles qu'un démarrage servirait ; rollback et refus de démarrage conservés ; l'alerte dit que les négociations et renouvellements sont refusés ; aucun arrêt ni rechargement nouveau.
- **Essais** : démarré avant `activation_at`, deux balayages après `retire_active_at` : alerte persistante ; démarré dans la fenêtre : aucune alerte après promotion ; rotation d'une seule moitié ; rollback.

## Regroupement et ordre
Un lot Orion D-157 puis D-156 (mêmes fonctions ; D-156 ne doit pas défaire le `pending` que la reprise de D-157 attend) ; D-158 à part, côté gateway, en parallèle.

## Questions au responsable
Aucune bloquante. Optionnelle : faut-il conserver le commit signé sur disque dans Orion (D-157) ?

## Non vérifié
Rien exécuté (l'essai de D-156 est celui du relecteur de D-150). Aléa des signatures ML-DSA du commit ; durée de vie de l'opération Astra après un commit perdu ; lot atomique de confiance portant un grant refusé.
