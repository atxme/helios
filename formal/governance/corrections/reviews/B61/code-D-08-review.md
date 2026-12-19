# B61 : relecture de la correction D-08 (commit 7bd34cb9)

Relecteur distinct (Sonnet). Lecture seule, aucun build, aucun test relancé.

## Verdicts

- Conformité au contrat (§11.1 priorité 5, AGENTS.md « Key negotiation ») : ✅ avec une réserve (fenêtre avant retour de `prepare`, voir I-1).
- Qualité : approuvé avec réserves.
- Comptes : Critique 0, Important 1, Mineur 4.

## 1. Chemins de rollback

| Chemin | Génération transmise | Verdict |
| --- | --- | --- |
| `prepare` : échec RNG, matériau, signature, pose (`protocol.rs` 362, 387, 405, 460) | `Some(generation)`, la valeur lue sur le slot juste après la réservation (`protocol.rs:316-327`) | compare ; correct |
| Échec de `prepare` vu par le serveur (`server.rs`, bras `Err`, `guard.roll_back()`) | `None` | sûr (le slot est déjà restauré par `abandon` interne, un second appel ne trouve plus la réservation) ; pourrait porter `Some` mais ce n'est pas une violation |
| Après `prepare` Ok (confirm refusé, délai, annulation de la tâche, destruction du futur) | `Some(reserved_generation)` posé par `set_reserved_generation` | compare ; correct |
| `prepare` détruit après la réservation, avant le retour | `None` | liaison transaction + challenge seulement (I-1) |

Aucun `await` entre le retour `Ok` de `prepare` et `set_reserved_generation` (`server.rs`, bras `Ok`) : il n'existe donc pas de fenêtre où `prepare` a fini et où la garde ignore la génération. Le `Drop` copie la génération (`transaction.rs` de aether, `Drop`) et la transmet : la survie à l'annulation est conservée, la garde tire toujours, la propagation de `Some`/`None` est correcte dans `roll_back` et dans `Drop`.

Pas de chemin où une génération périmée mute un état plus récent. J'ai vérifié que rien ne fait bouger la génération pendant que le slot est `Preparing` pour la même transaction (seuls `settle_admission` -> `Revoked`, le commit, la restauration et la libération la changent, tous hors `Preparing`). Une réservation connue de la garde garde donc une génération égale à celle du slot tant qu'elle est la sienne : le contrôle ne produit pas de faux no-op sur le chemin nominal. Le contrôle est placé après `settle_admission` et avant l'appariement du propriétaire : correct.

## 2. Test

`a_rollback_naming_another_generation_is_a_no_op` (`tests/transaction.rs`, fin de fichier) construit un slot `Preparing` (même transaction, même challenge), appelle `abandon` avec `reserved + 1`, vérifie slot inchangé, génération inchangée, pair réservé, aucune écriture sur le plan de données. Ce n'est pas une tautologie : sur l'ancien code (qui ignore la génération) `abandon` restaure et passe le slot à `Empty` ; l'échec constaté par l'implémenteur est cohérent. Il exerce bien l'écart « même transaction, génération différente », par l'unité (le chemin nominal ne peut pas l'atteindre, comme noté au classement). Limite : voir M-1.

## 3. Changement de trait

Minimal : un paramètre `Option<u64>` et un champ `reserved_generation: u64` dans `PreparedNegotiation`. Les 4 constructeurs de `PreparedNegotiation` (heliosd, fixtures aether, orion-core tests, tools/helios tests) et les 4 implémentations du trait (heliosd, fixtures, orion-core `FakeGateway`, `MockGateway`) sont mis à jour ; je n'en ai trouvé aucune autre. heliosd traite `None` (pas de contrôle) et `Some` (contrôle d'égalité) correctement. Les doubles de test renvoient `1` et ignorent l'argument : acceptable pour des doubles.

## 4. Hygiène

Pas de TODO, code et commentaires en anglais, commit conventionnel, périmètre cohérent (12 fichiers, tous conséquences de la signature ou du test). `abandon` n'enlève plus l'enregistrement `active` périmé quand la génération diffère (comportement voulu et commenté).

## Constats

### Important

- **I-1. Fenêtre « `prepare` détruit après réservation, avant retour » : pas de comparaison, justification insuffisante.** `crates/aether-key-negotiation/src/transaction.rs`, champ `reserved_generation` de `RollbackGuard` (commentaire : « bound by transaction and challenge alone »). Le contrat écrit « même génération » sans exception ; le classement acceptait `None` à condition de justifier. La justification (une transaction + challenge ne désigne qu'une réservation, une connexion ne réserve qu'une fois, le challenge est tiré par la gateway, la génération ne bouge pas tant que le slot est `Preparing`) n'est que dans le rapport, pas dans le code ni le contrat. Correction proposée, au choix : (a) ajouter au commentaire du champ et de `abandon` cet argument en deux phrases, et le citer dans la fiche ; (b) fermer la fenêtre en passant à `prepare` une cellule (`Arc<AtomicU64>`/`OnceLock`) remplie sous le verrou du slot au moment de la réservation, ce qui supprime le `None` du chemin d'annulation (changement un peu plus large, non requis si (a) est retenu et accepté par le classement).

### Mineur

- **M-1. Le chemin positif `Some` n'est pas testé de bout en bout.** Tous les sites d'appel de tests existants passent `None` ; aucun test ne vérifie qu'un `abandon(…, Some(génération courante), …)` restaure bien, ni que la garde transmet la génération de `PreparedNegotiation`. Une régression (génération mal copiée, `set_reserved_generation` oublié) donnerait un `None` silencieux, donc le comportement d'avant, sans test rouge. Proposition : un test heliosd qui appelle `rollback` avec `Some(slot.generation)` après `prepare` et attend la restauration ; côté aether, un test de fixture qui enregistre la génération reçue (les fixtures ignorent aujourd'hui l'argument, `tests/fixtures.rs`, `_reserved_generation`).
- **M-2. Les fixtures aether renvoient `reserved_generation: 1` en dur** (`tests/fixtures.rs`, `PreparedNegotiation`), sans lien avec ce qu'elles reçoivent ; à relier à M-1.
- **M-3. Le rapport signale l'attribution `Co-Authored-By: Claude <noreply@anthropic.com>`** (celle de la fiche de mission) alors que le rappel système en demande une autre ; à arbitrer par l'orchestrateur, sans effet sur le code.
- **M-4. Portée du commit.** Le changement principal est dans `aether-key-negotiation` (trait, garde) ; la portée `heliosd` est défendable (le comportement corrigé est dans `abandon`), pas bloquante.
