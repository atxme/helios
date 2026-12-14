# Fuzzing de ce que l'opérateur accepte d'Astra — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une cible `cargo-fuzz`, `operator_campaign`, qui joue des réponses d'Astra arbitraires contre la chaîne d'acceptation du compagnon opérateur (`astra-operator`) : décodage de la vue d'opération et de la demande de signature, `Origin::read_token`, `Origin::accept`, `handoff::verify_campaign_request`, puis `Origin::accept_vault`. C'est la dernière barrière avant qu'un opérateur touche sa clé ; l'origine publique et le tunnel (`Tunnel::fetch_campaign`) la partagent. En plus : les dictionnaires manquants de `enrollment_files` et `astra_channel`.

**Architecture:** une fixture `astra_operator::fuzzing` (nouvelle feature `fuzzing = ["test-fixtures"]`) construit une fois par processus un domaine fini (`operations::fixtures::domain()`), une campagne `TrustAuthorities` et sa demande signée par la clé de service du domaine, et expose `accept_campaign` et `accept_vault`, qui appellent les fonctions de production sans HTTP. La clé ML-DSA est tirée à chaque processus : aucune graine ne peut porter une signature valide, donc la cible injecte la demande signée authentique en mémoire (modes « greffe » et « mutation »).

**Tech Stack:** Rust, serde_json, libfuzzer-sys 0.4.

**Spec:** décision du responsable (« avance sur le développement des fuzzers », 8 décembre 2026 ; « vasi continue », 10 décembre). Après les trois surfaces HTTP d'Astra, le côté qui **consomme** leurs réponses n'a pas de cible. Conception par le contrôleur. Oracle tiré du code (`crates/astra-operator/src/origin.rs` `read_token`, `assert_view`, `accept`, `accept_vault`, `decode` ; `handoff.rs` `verify_campaign_request` ; `aether` `AstraSignerRequest::verify`, `AstraRotationCampaign::assert_unchanged`/`approval_bytes`), jamais d'un comportement observé.

## Global Constraints

- Worktree `~/helios-wt/fuzz-operator`, branche `feat/fuzz-operator`. Cargo du workspace uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Fuzz : depuis `fuzz/`, `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev <cible> -- -max_total_time=<s> -max_len=131072 -print_funcs=0 -rss_limit_mb=1024` ; avant le run, `mkdir -p corpus/<cible> && cp -R seeds/<cible>/. corpus/<cible>/`. Une seule cible à la fois, 300 s au plus.
- `fuzz/Cargo.lock` synchronisé : `(cd fuzz && cargo +nightly update --workspace --offline)`, puis `(cd fuzz && cargo +nightly metadata --locked --offline --format-version 1 >/dev/null)`. Si `--offline` échoue faute d'un paquet en cache, le rapporter (ne pas passer en ligne sans le dire).
- Aucune nouvelle dépendance externe, ni dans `astra-operator` ni dans `fuzz/` (`astra-operator` par chemin et `anyhow` déjà au lockfile du workspace sont admis dans `fuzz/Cargo.toml`).
- Aucun changement de comportement produit. Seuls changements admis hors `src/fuzzing.rs` : la feature `fuzzing` dans `crates/astra-operator/Cargo.toml` et la ligne `#[cfg(feature = "fuzzing")] pub mod fuzzing;` dans `src/lib.rs`. Aucune visibilité changée ailleurs, aucun test existant modifié. Un plantage produit trouvé : s'arrêter, garder l'artefact, NEEDS_CONTEXT avec l'entrée minimisée.
- Budget du cache Cargo : si le wrapper refuse, s'arrêter et le rapporter — jamais `HELIOS_WSL_BUILD_OVER_BUDGET`, jamais `clean-wsl-targets`.
- Code, commentaires, messages en anglais ; `fuzz/README.md` en français, typographie du fichier. Commits conventionnels en anglais, pas de `TODO`.
- Seeds sous `fuzz/seeds/<cible>/`, sans chemin personnel, sans nom en `*-key.bin`/`*-private.der`, sans clé réelle. Fichiers temporaires uniquement sous `/tmp/claude-1000/s/321711809750/scratchpad`. Audit `python3 -I scripts/check-public-repository.py --base 98767b9f` : 0 constat.

## Review Focus

1. Un oracle qui ne voit jamais d'acceptation passe toujours : le mode mutation sans mutation (`k = 0`) dans la fenêtre d'horloge **doit** être accepté (panic « genuine campaign refused » sinon), et le run court doit le montrer par graine.
2. Substitution : toute acceptation porte exactement la campagne authentique (`==`) et la demande signée authentique (égale champ à champ hors `astra_signature`) ; sinon panic « campaign substitution » / « signer request substitution ».
3. RP ID : une acceptation porte `webauthn_rp_id == vault.rp_id` ; le RP ID est comparé, jamais adopté.
4. Coffre : `accept_vault` réussit si et seulement si `Fingerprint::of(bytes)` égale `encrypted_vault_fingerprint` de la demande **signée**, et rend les octets reçus.
5. Borne : une vue ou une réponse de plus de `MAX_ANSWER_BYTES` est refusée avant décodage (test unitaire de la fixture, la cible restant sous `-max_len=131072`).

---

### Task 1: Fixture `astra_operator::fuzzing`

**Files:**
- Modify: `crates/astra-operator/Cargo.toml` (`[features]` : `fuzzing = ["test-fixtures"]`, avec un commentaire comme celui de `crates/astra/Cargo.toml`)
- Modify: `crates/astra-operator/src/lib.rs` (`#[cfg(feature = "fuzzing")] pub mod fuzzing;`)
- Create: `crates/astra-operator/src/fuzzing.rs` (fixture + `#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: `crate::operations::fixtures::{domain, Domain, NOW, EXPIRES, RP_ID, ORIGIN, operation}` (feature `test-fixtures`) ; `Domain::authority_campaign(EXPIRES)`, `Domain::request(campaign)`, `Domain::relay()`, `Domain::registry()` ; `crate::store::load(&domain.path)` pour le coffre ; `crate::origin::{Origin, SignerRequestAnswer, MAX_ANSWER_BYTES, CampaignRequest}` ; `crate::handoff::verify_campaign_request`.
- Produces (utilisé par la Task 2, signatures exactes) :

```rust
pub struct CampaignFixture {
    pub relay: crate::handoff::DomainHandoff,
    pub vault: crate::vault::AuthorityVault,
    /// `relay.astra_authority_url`, the value `verify_campaign_request` is given.
    pub authority_url: String,
    pub operation_id: Id16,
    pub signer_request: AstraSignerRequest,
    pub campaign: AstraRotationCampaign,
    /// The `SigningOperationView` an honest authority serves, as JSON.
    pub view: serde_json::Value,
    /// The `GET /v1/signer-requests/<id>` answer an honest authority serves, as JSON.
    pub answer: serde_json::Value,
    /// The bytes whose fingerprint the signed request names.
    pub vault_bytes: Vec<u8>,
    /// `fixtures::NOW`; the signed request expires at `fixtures::EXPIRES`.
    pub now: u64,
}

pub fn campaign_fixture() -> CampaignFixture;

/// Decodes and accepts what an authority served, in `Origin::fetch` order, then
/// verifies it as `operations::campaign` does. No HTTP.
pub fn accept_campaign(
    fixture: &CampaignFixture,
    view: &[u8],
    answer: &[u8],
    now: u64,
) -> anyhow::Result<crate::origin::CampaignRequest>;

pub fn accept_vault(
    request: &crate::origin::CampaignRequest,
    bytes: &[u8],
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>>;
```

- [ ] **Step 1: Write the failing tests** in `fuzzing.rs` `mod tests` (lancés avec `--features fuzzing`) :
  - `the_genuine_answers_are_accepted` : `accept_campaign(&f, &to_vec(&f.view), &to_vec(&f.answer), f.now)` est `Ok(r)` ; `*r.campaign == f.campaign`, `*r.signer_request == f.signer_request`, `r.webauthn_rp_id == f.vault.rp_id`, `r.vault_token.is_some()`.
  - `the_vault_named_by_the_signed_request_is_the_only_one_accepted` : `accept_vault(&r, &f.vault_bytes)` rend `f.vault_bytes` ; `accept_vault(&r, b"another vault")` est `Err`.
  - `an_expired_request_and_another_rp_id_are_refused` : `now = fixtures::EXPIRES` → `Err` ; `answer["webauthn_rp_id"] = "other.helios.test"` → `Err`.
  - `answers_beyond_the_ceiling_are_refused_before_decoding` : une vue authentique suivie d'espaces jusqu'à `MAX_ANSWER_BYTES + 1` octets → `Err` ; la même réponse authentique paddée à `MAX_ANSWER_BYTES + 1` → `Err` ; paddée à exactement `MAX_ANSWER_BYTES` → `Ok` (le `decode` de production refuse `len > MAX_ANSWER_BYTES`).
- [ ] **Step 2: Run** `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo test -p astra-operator --features fuzzing fuzzing::` — FAIL (module absent).
- [ ] **Step 3: Implement.** `campaign_fixture` : `let domain = fixtures::domain();` campagne `domain.authority_campaign(fixtures::EXPIRES)` (scope `TrustAuthorities`, donc un jeton de coffre), `let request = domain.request(campaign.clone())`, coffre `crate::store::load(&domain.path)`, `vault_bytes = b"vault".to_vec()` (ce que `Domain::request` signe comme `encrypted_vault_fingerprint`). La vue : `SigningOperationView { operation_id, state: AwaitingOperator, scope: campaign.scope, target_count: campaign.targets.len(), required_credentials: campaign.required_credentials, campaign_fingerprint: campaign.fingerprint(), created_at: NOW, expires_at: EXPIRES, signer_request_token: Some("read-token"), vault_token: Some("vault-token"), signer_result_token: Some("result-token") }` sérialisée en `Value`. La réponse : `json!({ "signer_request": request.signer_request, "campaign": campaign, "credential_registry": domain.registry(), "webauthn_rp_id": RP_ID, "webauthn_origin": ORIGIN })` (`SignerRequestAnswer` n'est que `Deserialize`). `Domain` (et son répertoire temporaire) est abandonné une fois tout chargé en mémoire. `accept_campaign` : refuser `view.len() > MAX_ANSWER_BYTES`, `serde_json::from_slice::<SigningOperationView>`, `Origin::read_token(&f.operation_id, &view)?`, refuser `answer.len() > MAX_ANSWER_BYTES`, `from_slice::<SignerRequestAnswer>`, `Origin::accept(&f.operation_id, view, answer)?`, `handoff::verify_campaign_request(&f.relay, &f.vault, &request, &f.authority_url, now)?`. `accept_vault` : `Origin::accept_vault(request, bytes.to_vec())`. Doc de module : ce que la chaîne vérifie et d'où vient chaque étape (fichier/fonction), et que rien de cela n'est compilé hors feature.
- [ ] **Step 4: Run** le même test — PASS ; puis `scripts/wsl-cargo clippy -p astra-operator --features fuzzing --all-targets -- -D warnings` et `scripts/wsl-cargo test -p astra-operator` (sans feature) — PASS.
- [ ] **Step 5: Commit** `test(fuzz): expose the operator's campaign acceptance to fuzzing`.

### Task 2: Cible `operator_campaign`

**Files:**
- Create: `fuzz/fuzz_targets/operator_campaign.rs`, `fuzz/dictionaries/operator_campaign.dict`, `fuzz/seeds/operator_campaign/*`
- Modify: `fuzz/Cargo.toml` (dépendance `astra-operator = { path = "../crates/astra-operator", features = ["fuzzing"] }`, `anyhow` si besoin, `[[bin]]` comme les autres), `fuzz/Cargo.lock`, `fuzz/README.md` (ligne « Opérateur et campagne » après « Porte d'Astra »)

**Interfaces:**
- Consumes: Task 1 (`campaign_fixture`, `accept_campaign`, `accept_vault`, `CampaignFixture`) ; fixture construite une fois : `static FIXTURE: LazyLock<CampaignFixture>`.

**Disposition de l'entrée** (doc de tête de la cible, comme `astra_door.rs`) :
- Octet 0 : mode `b0 & 3`. Octet 1 : horloge, `now = fixture.now + u64::from(b1) * 4` (couvre `NOW .. NOW + 1020`, la fenêtre se ferme à `EXPIRES = NOW + 300`). Le reste : `payload`.
- Mode 0, brut : `payload = [u16 LE n][vue: n octets][u16 LE m][réponse: m octets][coffre: le reste]` (longueurs bornées par ce qui reste). Une vue vide est remplacée par la vue authentique, une réponse vide par la réponse authentique.
- Mode 1, greffe : comme le mode 0, mais si la réponse se lit comme un objet JSON, son champ `signer_request` est remplacé par la demande signée authentique (la seule façon d'atteindre la vérification de signature avec une campagne, un RP ID ou un registre arbitraires).
- Mode 2, mutation : vue et réponse authentiques, une mutation `k = payload[0] % 13` (`payload[1]` comme matériau), coffre = `payload[2..]`. `k` : 0 aucune ; 1 `view.operation_id` autre ; 2 `view.state` autre que `awaiting_operator` ; 3 `view.signer_request_token = null` ; 4 `view.signer_result_token = null` ; 5 `view.campaign_fingerprint` autre ; 6 un champ texte ou entier de la campagne changé ; 7 cibles de la campagne retirées ou permutées ; 8 `signer_request.operation_id` autre ; 9 un champ signé de `signer_request` changé, signature gardée ; 10 `webauthn_rp_id` autre ; 11 `signer_request.astra_signature` remplacée ; 12 champ inconnu ajouté à la vue (`deny_unknown_fields`). Les valeurs de remplacement se tirent de `payload[1]` mais diffèrent toujours de l'authentique.
- Mode 3, coffre : vue et réponse authentiques, coffre = `payload`.

**Oracle** (doc de tête, chaque point avec sa référence de code) :
1. Jamais de panic du produit, quels que soient les octets.
2. Toute acceptation `r` : `r.operation_id == fixture.operation_id` ; `*r.campaign == fixture.campaign` (sinon panic « campaign substitution ») ; `r.signer_request` égale `fixture.signer_request` hors `astra_signature` (sinon panic « signer request substitution ») ; `r.webauthn_rp_id == fixture.vault.rp_id` ; `now < r.signer_request.expires_at` ; la vue lue avait l'état `AwaitingOperator` et les deux jetons, `r.result_token` est le `signer_result_token` lu et `r.vault_token` le `vault_token` lu.
3. Mode 2 : `k = 0` et `now < EXPIRES` ⇒ accepté (sinon panic « genuine campaign refused ») ; `k ≠ 0` ⇒ refusé, quelle que soit l'horloge ; `now >= EXPIRES` ⇒ refusé.
4. Après toute acceptation dont `vault_token` est présent : `accept_vault(&r, coffre)` réussit si et seulement si `Fingerprint::of(coffre)` égale `r.signer_request.encrypted_vault_fingerprint`, et rend alors exactement `coffre`.

- [ ] **Step 1:** écrire la cible, le dictionnaire (noms de champs JSON de `SigningOperationView`, de la réponse, de `AstraSignerRequest`, `AstraRotationCampaign`, `CampaignTarget`, valeurs d'états, de scopes et de `certificate_kind` en `snake_case` tels que sérialisés — vérifier dans `aether`), et des graines : mode 2 pour chaque `k` de 0 à 12 avec `b1 = 0` ; `k = 0` avec `b1 = 75` (après expiration) ; mode 3 avec coffre `vault` et un autre coffre ; mode 0 et mode 1 avec vue vide et une réponse JSON courte. Générer les graines par un script Python dans le scratchpad (pas versionné).
- [ ] **Step 2:** brancher `fuzz/Cargo.toml`, synchroniser le lockfile (commandes des Global Constraints), `cargo +nightly fuzz build --dev operator_campaign` via le wrapper.
- [ ] **Step 3:** rejouer chaque graine seule (`-runs=1`, binaire ou `fuzz run … <fichier>`) : aucune ne plante ; montrer, par une instrumentation temporaire non commitée ou par `eprintln!` retiré ensuite, que `k = 0` dans la fenêtre est accepté et que la graine coffre `vault` passe `accept_vault`.
- [ ] **Step 4:** run de 180 s ; rapporter exec/s, couverture, corpus final, aucun plantage.
- [ ] **Step 5:** ligne README (propriété exercée en français, au niveau de détail des lignes Astra), audit dépôt public, commit `test(fuzz): fuzz what the operator accepts from Astra`.

### Task 3: Dictionnaires `enrollment_files` et `astra_channel`

**Files:**
- Create: `fuzz/dictionaries/enrollment_files.dict`, `fuzz/dictionaries/astra_channel.dict`

- [ ] **Step 1:** lire `fuzz/fuzz_targets/enrollment_files.rs` et `astra_channel.rs` pour savoir quels octets sont du texte décodé (le reste est disposition du harnais, pas de tokens). `enrollment_files` : noms de champs JSON et valeurs d'énumération des formats d'invitation, de demande et d'export `heliosd` lus par la cible (dans `aether`/`helios-provisioning`, selon les types que la cible décode), plus les préfixes ou marqueurs textuels que le décodeur exige. `astra_channel` : noms de champs JSON des corps POST de chaque route du routeur privé du veth, valeurs d'énumération. En tête, un commentaire `#` comme `astra_door.dict`. Pas de chemin de route ni d'en-tête si le harnais les choisit lui-même.
- [ ] **Step 2:** vérifier chaque token par `grep` dans les types sources (pas d'invention) ; lancer chaque cible 60 s avec `-dict=dictionaries/<cible>.dict` (libFuzzer refuse un dictionnaire mal formé au démarrage) ; rapporter exec/s et couverture avant/après comparés à un run de 60 s sans dictionnaire sur le même corpus de graines.
- [ ] **Step 3:** commit `test(fuzz): add dictionaries for enrollment files and the Astra channel`.
