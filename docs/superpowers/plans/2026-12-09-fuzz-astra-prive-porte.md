# Fuzzing du listener privé et de la porte d'Astra — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** deux cibles `cargo-fuzz` : `astra_private`, qui joue le listener privé d'Astra en entier (`crates/astra/src/renewal/router.rs`, `router` : 3 routes de renouvellement, les 12 routes opérateur de `operator.rs`, la route de repli), et `astra_door`, qui joue le socket de la console (`crates/astra/src/door/local.rs`, une route `POST /door`).

**Architecture:** la fixture `astra::fuzzing` (feature `fuzzing`, déjà en place pour `astra_public`) gagne deux constructeurs, `private_router` et `door_router`, sur le même service de test (`build_service`). Service neuf par entrée. `astra_private` joue une **séquence** de 1 à 4 requêtes sur un même service, pour atteindre les routes à jeton (ouvrir une campagne, lire l'opération, utiliser ses jetons) ; `astra_door` joue 1 à 3 requêtes. Aucun canal gateway (`gateway: None`), comme pour `astra_public`.

**Tech Stack:** Rust, axum 0.8, tower, tokio (`helios_fuzz::block_on`), libfuzzer-sys 0.4.

**Spec:** décision du responsable (« avance sur le développement des fuzzers », 8 décembre 2026 ; « vasi continue », 9 décembre) ; après `astra_public`, les surfaces HTTP d'Astra encore sans cible sont le listener privé et la porte. Conception par le contrôleur (le « comment » est délégué). Oracle tiré du code (`operator.rs`, `renewal/router.rs`, `door/local.rs`, `door/mod.rs`) et de ses tests (`operator.rs` `mod tests`, `door/tests.rs`), jamais d'un statut observé.

## Global Constraints

- Worktree `~/helios-wt/fuzz-astra-private`, branche `feat/fuzz-astra-private`. Cargo du workspace uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Fuzz : depuis `fuzz/`, `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev <cible> -- -max_total_time=<s> -max_len=131072 -print_funcs=0 -rss_limit_mb=1024` ; avant le run, `cp -R seeds/<cible>/. corpus/<cible>/`. Une seule cible à la fois, 300 s au plus.
- `fuzz/Cargo.lock` synchronisé : `(cd fuzz && cargo +nightly update --workspace --offline)`, puis `(cd fuzz && cargo +nightly metadata --locked --offline --format-version 1 >/dev/null)`.
- Aucune nouvelle dépendance externe, ni dans `astra` ni dans `fuzz/`.
- Aucun changement de comportement produit. Seul changement admis hors `fuzzing.rs` : la visibilité de `fn router` dans `crates/astra/src/door/local.rs` passe à `pub(crate)`. Ne modifier aucun test existant. Un plantage produit trouvé : s'arrêter, garder l'artefact, NEEDS_CONTEXT avec l'entrée minimisée.
- Budget du cache Cargo : si le wrapper refuse, s'arrêter et le rapporter — jamais `HELIOS_WSL_BUILD_OVER_BUDGET`, jamais `clean-wsl-targets`.
- Code, commentaires, messages en anglais ; `fuzz/README.md` en français, typographie du fichier. Commits conventionnels en anglais, pas de `TODO`.
- Seeds sous `fuzz/seeds/<cible>/`, sans chemin personnel, sans nom en `*-key.bin`/`*-private.der`, sans clé réelle. Fichiers temporaires uniquement sous `/tmp/claude-1000/s/321711809750/scratchpad`. Audit `python3 -I scripts/check-public-repository.py --base c86e1de8230cdb286578dd2b9bd860048dd5c3da` : 0 constat.
- État du fixture : même répertoire que `astra_public` (`/dev/shm/helios-fuzz-astra-<cible>-<pid>`, garde anti-lien symbolique, repli `temp_dir()`), repris de `fuzz/fuzz_targets/astra_public.rs`.

## Review Focus

1. Un oracle qui n'atteint pas les handlers passe toujours : montrer, par seed et sur un run court, que chaque route atteint son handler, et que la séquence « ouvrir → lire l'opération → route à jeton » atteint `operator_signer_request`, `operator_encrypted_vault` et `operator_signer_result` avec un jeton valide.
2. Contournement d'authentification : un `200` sur `signer-requests`, `vaults` ou `signer-results` sans jeton émis par ce service pour cette opération est un constat (panic « authentication bypass »).
3. Refus grossier (§8.2) sur le tunnel : tout `403` des routes opérateur par identifiant a exactement le corps de `ServiceError::Refused`, que l'identifiant soit mal formé ou inconnu.
4. `500` : sur `astra_door`, jamais. Sur `astra_private`, seulement là où l'absence de canal gateway le produit par construction (table ci-dessous) ; ailleurs c'est un constat.
5. Politique de la porte : la console ne copie jamais le coffre (`vault_copy` → `422`), et le tunnel ne peut pas demander une action réservée à la console (`issuer_request`, `pin_ca_tls`, `issuer_install` → jamais `200`).

### Statuts admis, `astra_private` (tirés du code)

Hors handler, pour toute route : chemin inconnu → `404` (repli, quelle que soit la méthode) ; mauvaise méthode sur une route connue → `405` ; extracteur `Json` qui refuse → `400`, `413`, `415` ou `422`, sauf sur `open`, `vault_copy`, `gateway_publish`, qui répondent `400` (`ServiceError::Protocol`) à tout rejet, et `vault_copy` qui garde `413`.

| Route | Handler : statuts admis | `500` admis |
|---|---|---|
| `client-rotation/request`, `client-rotation/operations/{id}`, `trust-update/prepare` | `200`, `400`, `403`, `409`, `412`, `429`, `503` | non |
| `operator/pending`, `operator/status` | `200` | non |
| `operator/operations/{id}` | `200`, `403` | non |
| `operator/signer-requests/{id}`, `operator/vaults/{fp}`, `operator/signer-results/{id}` | `200` (jeton vivant seulement : non modifié, de la portée de la route, émis pour cet identifiant), `400`, `403` (`bearer`, `authenticate`, service.rs:670-785 ; pas de `409`, `412`, `429` produit) | non (`not_written`, service.rs:1011, est une constatation) |
| `operator/campaigns` (open) | `200`, `400`, `403`, `429` (`AlreadyOpen` est `Refused`, pas de `409` : `door/mod.rs:544-584`) | si l'action est `gateway_revocation`, `gateway_identity` ou `chain_open` |
| `operator/vault-copy` | `200`, `400`, `403`, `409`, `412`, `413` | non |
| `operator/gateway-identity/publish` | `200`, `400`, `403` | oui (`PublicationChannelUnavailable`, `door/mod.rs:895`) |
| `operator/chain/next`, `operator/chain/reopen` | `200`, `400`, `403`, `409`, `429` (`Store(Full)`) | oui (étape gateway, `door/chain.rs:269`) |
| `operator/chain/abandon` | `204`, `400` (extracteur), `403` | non |

Variantes de jeton, sur les trois routes à jeton : jeton d'une autre portée, jeton modifié d'un octet, jeton forgé, jeton vivant présenté sur un autre identifiant : aucune n'est vivante, et un `200` est un contournement d'authentification.

Tout corps de refus produit par un handler opérateur (hors `409` de plan des routes `chain/*`, qui portent un `OperatorChainRefusal`) est un `ServiceError` : `{"error": <ServiceError::X.to_string()>}` avec le `X` qui correspond au statut (table de `service.rs:114`). Les routes de renouvellement répondent un statut seul (`InternalRefusal`, corps vide).

L'implémenteur vérifie chaque ligne contre le code avant de l'écrire dans la cible ; une ligne fausse se signale (DONE_WITH_CONCERNS) avec la référence, elle ne s'élargit pas en silence.

---

### Task 1: fixture privée et porte

**Files:**
- Modify: `crates/astra/src/fuzzing.rs`, `crates/astra/src/door/local.rs` (visibilité de `fn router` seulement)

**Interfaces produites:**
- `pub fn private_router(state_dir: &Path) -> axum::Router` : `crate::renewal::router::router(service neuf)`.
- `pub fn door_router(state_dir: &Path) -> axum::Router` : `crate::door::local::router(service neuf)` avec `.layer(Extension(DoorConnector::Console { uid: 0 }))`, comme `serve` le fait par connexion.
- `public_router` inchangé ; les trois partagent un `fn fresh_service(state_dir: &Path) -> Arc<AstraService>` (vide et recrée le répertoire, puis `build_service`).
- `build_service` sert désormais un document d'identifiants d'approbation, comme un déploiement réel : `ApprovalCredentials::from_document(Box::new(CredentialRegistry { trust_domain_id, gateway_wg_public_key, ca_epoch: 1, credential_registry_epoch: 1, bindings: Vec::new() }))` (modèle : `crates/astra/src/daemon.rs:762-769`). Sans lui, `operator_signer_request` refuse toujours (`service.rs:858-862`) et aucune route à jeton n'est atteinte. Conséquence à vérifier : le rejeu des seeds d'`astra_public` reste vert (`cargo fuzz run --dev astra_public seeds/astra_public -- -runs=0` depuis `fuzz/`).

- [ ] **Step 1:** lire `fuzzing.rs` (fixture et tests existants, client HTTP brut sur 127.0.0.1), `renewal/router.rs:33-46`, `door/local.rs:60-155`, `operator.rs:63-100`, `door/tests.rs:175` (`text()`), et les types `astra_channel::{RelayedOperatorCampaign, RelayedOperatorOpen, OperatorIdentity}`, `aether::certificates::transport::{OperatorOpenRequest, OperatorOpened}`, la vue d'opération (`signing::SigningOperationView`, champs `signer_request_token`, `vault_token`, `signer_result_token`).
- [ ] **Step 2: tests** (dans `fuzzing.rs`, `#[cfg(all(test, feature = "fuzzing"))]`, servis comme les tests existants) :
  - `the_private_router_opens_a_campaign_and_mints_its_tokens` : `POST /internal/v1/operator/campaigns` avec un `RelayedOperatorOpen` dont la requête est l'ouverture `fleet_leafs` (texte : `reason`/`requested_by` non vides, fenêtre par défaut) → `200` et un `OperatorOpened` ; puis `POST /internal/v1/operator/operations/<operation_id>` avec un `RelayedOperatorCampaign` → `200` avec `signer_request_token` présent ; puis `POST /internal/v1/operator/signer-requests/<operation_id>` avec `Authorization: Bearer <ce jeton>` → `200`. Les corps sont sérialisés depuis les types, pas écrits à la main.
  - `the_door_router_answers_the_console` : `POST /door` avec `serde_json::to_vec(&DoorRequest::FleetLeafs { text })` → `200` ; avec `DoorRequest::VaultCopy { … }` → `422` (`NotAllowedHere` : la console ne copie pas le coffre).
  - `an_unknown_private_route_is_refused` : `POST /v1/status/challenge` sur `private_router` → `404`.
- [ ] **Step 3:** implémenter, puis `scripts/wsl-cargo test -p astra --features fuzzing fuzzing`, `scripts/wsl-cargo test -p astra`, clippy `-p astra --all-targets --all-features -- -D warnings`, `cargo fmt --all -- --check`.
- [ ] **Step 4: commit** `test(astra): expose private-listener and door fixtures behind the fuzzing feature`.

### Task 2: cible `astra_private`

**Files:**
- Create: `fuzz/fuzz_targets/astra_private.rs`, `fuzz/seeds/astra_private/*`, `fuzz/dictionaries/astra_private.dict`
- Modify: `fuzz/Cargo.toml` (`[[bin]]`), `fuzz/Cargo.lock`, `fuzz/README.md` (ligne « Astra privé » à côté de « Astra public »)

**Interfaces consommées:** `astra::fuzzing::private_router` (tâche 1) ; constantes de routes et types relayés d'`astra_channel` ; `astra::service::ServiceError` ; `MAX_PRIVATE_BODY_BYTES`, `MAX_OPERATOR_RELAY_BODY_BYTES`, `MAX_OPERATOR_VAULT_COPY_RELAY_BODY_BYTES`. Modèle : `fuzz/fuzz_targets/astra_public.rs` (répertoire d'état, construction de chemin, lecture du corps, style du commentaire de tête qui documente la disposition et l'oracle).

**Disposition de l'entrée** (à documenter en tête du fichier) :
- octet 0 : nombre de requêtes `1 + (b & 0x03)`.
- par requête, 4 octets d'en-tête (`h0`..`h3`), l'identifiant de chemin, puis le corps :
  - `h0` : route = `h0 & 0x0F`, dans cet ordre : 0 `client-rotation/request`, 1 `client-rotation/operations/{id}`, 2 `trust-update/prepare`, 3 `operator/pending`, 4 `operator/status`, 5 `operator/operations/{id}`, 6 `operator/signer-requests/{id}`, 7 `operator/vaults/{fp}`, 8 `operator/signer-results/{id}`, 9 `operator/campaigns`, 10 `operator/vault-copy`, 11 `operator/gateway-identity/publish`, 12 `operator/chain/next`, 13 `operator/chain/reopen`, 14 `operator/chain/abandon`, 15 chemin inconnu (`/v1/status/challenge`, une route publique que ce listener ne sert pas). `0x80` = mauvaise méthode (`GET`) ; `0x40` = identifiant vivant (l'`operation_id` du dernier `open` réussi de la séquence, ou pour `vaults` l'empreinte `Fingerprint::of(b"placeholder encrypted vault")` ; sans `open` réussi pour une route `{id}`, retomber sur l'identifiant de l'entrée) ; `0x20` = jeton vivant (le jeton de la dernière vue d'opération réussie qui correspond à la route : `signer_request_token`, `vault_token`, `signer_result_token` ; s'il n'y en a pas, pas d'en-tête) ; `0x10` = pas de `Content-Type`.
  - `h1` : bits `0x7F` = longueur de l'identifiant de chemin (pris dans les octets qui suivent, encodé comme dans `astra_public`), ignorée si `0x40` de `h0` a fourni un identifiant vivant ; bit `0x80` = jeton forgé : `Authorization: Bearer ` suivi de 16 octets de l'entrée en hex, quand `0x20` n'a pas fourni de jeton vivant.
  - `h2`, `h3` : longueur du corps, `u16` little-endian, bornée au reste de l'entrée ; la dernière requête prend tout le reste.

**Oracle** (par requête) :
1. Statut dans l'ensemble admis de la table de la Review Focus, selon que la requête est arrivée au handler ou non ; `500` seulement là où la table l'admet (pour `open`, l'action est lue en désérialisant le corps comme `RelayedOperatorOpen`).
2. `200` sur `signer-requests`, `vaults`, `signer-results` ⇒ le jeton envoyé est un jeton vivant (`0x20`) ; sinon panic `"authentication bypass"`. `200` sur `vaults` ⇒ corps = `b"placeholder encrypted vault"` et `Content-Type: application/octet-stream`.
3. Refus opérateur produit par un handler : corps exactement `{"error": ServiceError::X.to_string()}` (table construite à partir de `ServiceError::X.to_string()`, pas de chaîne recopiée) ; tout `403` d'une route opérateur par identifiant a le corps de `ServiceError::Refused`.
4. `open` dont le corps est un objet JSON valide mais dont l'action est `issuer_request`, `pin_ca_tls` ou `issuer_install` : jamais `200`.
5. Chemin inconnu : `404` quelle que soit la méthode.

**Seeds** (corps sérialisés depuis les types ou JSON valide vérifié par un test du Step 2) : au moins un par route ; les séquences `open(fleet_leafs) → operation (vivant) → signer-request (vivant + jeton)`, idem `vaults` et `signer-results` (résultat de forme valide, refusé par la vérification de signature) ; `open` pour chaque action d'ouverture du tunnel ; `vault-copy` valide ; `gateway-identity/publish` valide ; `chain/next`, `chain/reopen`, `chain/abandon` ; `trust-update/prepare` et `client-rotation/request` de forme valide ; un corps opérateur au-delà de sa borne.

- [ ] **Step 1:** lire le code cité dans la table et vérifier chaque ligne ; noter toute divergence.
- [ ] **Step 2:** écrire la cible. Pas de `#[test]` possible dans une cible `no_main` : le rejeu des seeds en tient lieu (`cargo fuzz run --dev astra_private seeds/astra_private -- -runs=0` exécute chaque seed une fois sous l'oracle).
- [ ] **Step 3:** seeds, dictionnaire (noms de champs et d'actions sérialisés, chemins), README, `fuzz/Cargo.toml`, lockfile.
- [ ] **Step 4:** preuve d'atteinte : pour chaque seed, le statut obtenu (journal du rejeu avec une sortie de diagnostic temporaire, retirée avant le commit, ou un test équivalent) ; le rapport donne la table seed → statut, et montre au moins un `200` sur `signer-requests` avec jeton vivant.
- [ ] **Step 5:** run de 300 s ; rapport : exec/s, couverture, aucun crash.
- [ ] **Step 6: commit** `test(fuzz): fuzz Astra's private listener as relayed sequences`.

### Task 3: cible `astra_door`

**Files:**
- Create: `fuzz/fuzz_targets/astra_door.rs`, `fuzz/seeds/astra_door/*`, `fuzz/dictionaries/astra_door.dict`
- Modify: `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `fuzz/README.md` (ligne « Porte d'Astra »)

**Interfaces consommées:** `astra::fuzzing::door_router` (tâche 1) ; `astra::door::{DoorRequest, local::{DOOR_ROUTE, MAX_DOOR_BODY_BYTES}}`.

**Disposition de l'entrée :** octet 0 : nombre de requêtes `1 + (b % 3)` ; par requête, 1 octet d'en-tête (`0x80` mauvaise méthode, `0x40` chemin inconnu, `0x20` pas de `Content-Type`) puis longueur `u16` LE du corps, bornée au reste ; la dernière requête prend le reste.

**Oracle** (par requête) :
1. Chemin inconnu → `404` ; mauvaise méthode sur `/door` → `405`.
2. `POST /door` : corps > `MAX_DOOR_BODY_BYTES` ⇒ `413` ; sinon `400` **si et seulement si** `serde_json::from_slice::<DoorRequest>` échoue ; sinon `200` ou `422`. Rien d'autre, et jamais `500`.
3. `413`, `400`, `422` : corps JSON d'un seul champ `refusal`, chaîne non vide. `200` : corps JSON valide.
4. Corps qui se lit comme `DoorRequest::VaultCopy { .. }` ⇒ `422` (la console ne copie pas le coffre).
5. L'absence de `Content-Type` ne change pas l'issue (le handler lit des octets) : rejouer la même requête avec et sans n'est pas demandé, mais aucune branche de l'oracle ne dépend de l'en-tête.

**Seeds :** une par action de `DoorRequest` (sérialisée depuis le type ; `issuer_install` avec une autorisation de forme valide qui sera refusée) ; une séquence `chain_open → chain_next` ; `fleet_leafs` deux fois (la seconde refusée : campagne déjà ouverte) ; un corps au-delà de 64 Kio ; un JSON avec champ inconnu.

- [ ] **Step 1:** lire `door/local.rs`, `door/mod.rs:120-330` et `540-830`.
- [ ] **Step 2:** cible, seeds, dictionnaire, README, Cargo, lockfile.
- [ ] **Step 3:** preuve d'atteinte (seed → statut, au moins un `200` et un `422` pour `vault_copy`).
- [ ] **Step 4:** run de 300 s ; rapport.
- [ ] **Step 5: commit** `test(fuzz): fuzz Astra's console door`.
