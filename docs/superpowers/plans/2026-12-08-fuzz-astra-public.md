# Fuzzing de l'API publique d'Astra — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une cible `cargo-fuzz` `astra_public` qui joue l'origine publique d'Astra (`crates/astra/src/service.rs`, `router`) — la surface la plus exposée sans fuzzer : la récupération d'une identité expirée y est joignable sans tunnel ni jeton (§7.5), et les lectures d'opérations doivent refuser grossièrement (§8.2).

**Architecture:** une feature `fuzzing` dans `astra` expose un module `astra::fuzzing` qui construit un `AstraService` de test (registre amorcé, deux pairs admis, clé de service, coffre fictif, sans canal gateway) dans un répertoire donné, avec des clés générées une seule fois par processus. La cible reconstruit un service neuf par entrée (déterminisme : aucun état reporté d'une entrée à l'autre) et appelle le routeur public par `tower::ServiceExt::oneshot`.

**Tech Stack:** Rust, axum 0.8, tower, tokio (`helios_fuzz::block_on`), libfuzzer-sys 0.4.

**Spec:** décision du responsable le 8 décembre 2026 (« avance sur le développement des fuzzers ») après l'état des lieux du 7 : priorité à Astra, coordinateur de la PKI, sans aucune cible. Conception choisie par le contrôleur (le responsable a délégué le « comment ») :
- feature `fuzzing` sur le modèle de `aether` (`crates/aether/src/fuzzing.rs`, feature `fuzzing`) ;
- service neuf par entrée, clés ML-DSA générées une fois (`LazyLock`) pour garder un débit utile ;
- oracle tiré du code et de ses tests (`crates/astra/src/service/tests.rs`), jamais d'un statut observé.

## Global Constraints

- Worktree `~/helios-wt/fuzz-astra-public`, branche `feat/fuzz-astra-public`. Cargo du workspace uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Fuzz : depuis `fuzz/`, `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev <cible> -- -max_total_time=<s> -max_len=131072 -print_funcs=0 -rss_limit_mb=1024` ; avant le run, `cp -R seeds/<cible>/. corpus/<cible>/`. Une seule cible à la fois, 300 s au plus. Une campagne de nuit peut tourner en parallèle.
- `fuzz/Cargo.lock` synchronisé : `(cd fuzz && cargo +nightly update --workspace --offline)` (sans `--offline` si une crate manque), puis `(cd fuzz && cargo +nightly metadata --locked --offline --format-version 1 >/dev/null)`.
- Aucune nouvelle dépendance externe. `astra` gagne une feature `fuzzing` sans dépendance nouvelle (ou seulement des crates déjà dépendances d'`astra`).
- Aucun changement de comportement produit : le module `fuzzing` est `#[cfg(feature = "fuzzing")]`, il ne touche aucun chemin existant. Ne pas modifier `door/tests.rs` ni les tests existants. Un plantage produit trouvé : s'arrêter, garder l'artefact, NEEDS_CONTEXT avec l'entrée minimisée.
- Budget du cache Cargo : si le wrapper refuse, s'arrêter et le rapporter — jamais `HELIOS_WSL_BUILD_OVER_BUDGET`, jamais `clean-wsl-targets`.
- Code, commentaires, messages en anglais ; `fuzz/README.md` en français, typographie du fichier. Commits conventionnels en anglais, pas de `TODO`.
- Seeds sous `fuzz/seeds/astra_public/`, sans chemin personnel, sans nom en `*-key.bin`/`*-private.der`, sans clé réelle. Fichiers temporaires uniquement sous `/tmp/claude-1000/s/321711809750/scratchpad`. Audit `python3 -I scripts/check-public-repository.py --base <SHA complet de la base>` : 0 constat.

## Review Focus

1. Un oracle qui n'atteint jamais les handlers passe toujours : montrer, par seed et sur un run court, que chaque route atteint son handler (et pas seulement l'extracteur `Json`), y compris `status/query` avec un défi vivant.
2. Refus grossier (§8.2) : sur un service neuf aucune opération, récupération ni coffre n'existe, donc toute lecture ou dépôt par identifiant doit répondre **exactement** (statut et corps) comme pour un identifiant de référence inconnu.
3. Aucun 500 sur un service neuf : un 500 est un constat (NEEDS_CONTEXT), sauf s'il est documenté par le code et un test existant comme légitime dans cette configuration — le rapporter avec la référence.
4. Déterminisme : rien ne survit d'une entrée à l'autre (service, répertoire d'état réinitialisé) ; l'horloge murale des handlers est le seul écart toléré.
5. Le lockfile de fuzz, le README et le découpage de la CI (`cargo fuzz list` trié, trois parties) prennent la nouvelle cible sans changement de `fuzz.yml`.

---

### Task 1: feature `fuzzing` d'`astra` et fixture publique

**Files:**
- Modify: `crates/astra/Cargo.toml` (`[features] fuzzing = []` ou ce qu'il faut), `crates/astra/src/lib.rs` (`#[cfg(feature = "fuzzing")] pub mod fuzzing;`)
- Create: `crates/astra/src/fuzzing.rs`

**Interfaces produites:**
- `pub fn public_router(state_dir: &std::path::Path) -> axum::Router` : construit un `AstraService` neuf dans `state_dir` (qu'il vide d'abord) et renvoie `service::router(Arc::new(service))`.
- `pub const ADMITTED_PEERS: [WireGuardKey; 2]` ou fonction équivalente si la cible en a besoin pour des seeds de `status/query`.

- [ ] **Step 1:** lire `crates/astra/src/door/tests.rs:60-175` (`build_service_with_ca`), la structure `AstraService` et `router` (`service.rs`), `AstraRegistry::new/record/admit`, et `crates/aether/src/fuzzing.rs` + la feature `fuzzing` d'`aether` pour le style.
- [ ] **Step 2:** écrire `fuzzing.rs` : même construction que `build_service_with_ca` (domaine `[1;16]`, `gateway.example`, `https://astra.example`, deux pairs admis), avec trois différences : clés CA-PQ et de service générées **une fois** (`std::sync::LazyLock`) ; dates relatives à l'horloge réelle (`SystemTime::now`) pour que les certificats des pairs soient valides au moment du run ; aucun `expect` qui dépende de l'entrée. Chaque champ privé est construit dans le module (il est dans la crate, il y a accès).
- [ ] **Step 3: test** `#[cfg(all(test, feature = "fuzzing"))]` dans `fuzzing.rs` : `public_router` sur un répertoire temporaire répond `200` à `POST /v1/status/challenge` (corps `{}` ou celui qu'attend la route — lire le handler) avec un `ConnectInfo` ; et deux appels successifs à `public_router` sur le même répertoire donnent deux services indépendants (un défi du premier n'est pas accepté par le second : `status/query` → le refus que le code produit).
- [ ] **Step 4:** `scripts/wsl-cargo test -p astra --features fuzzing fuzzing`, puis `scripts/wsl-cargo test -p astra` (sans feature : rien ne change), clippy `-p astra --all-targets --all-features -- -D warnings`, `cargo fmt --all -- --check`.
- [ ] **Step 5: commit** `test(astra): expose a public-origin fixture behind a fuzzing feature`.

### Task 2: cible `astra_public`

**Files:**
- Create: `fuzz/fuzz_targets/astra_public.rs`, `fuzz/seeds/astra_public/*`, `fuzz/dictionaries/astra_public.dict`
- Modify: `fuzz/Cargo.toml` (dépendance `astra = { path = "../crates/astra", features = ["fuzzing"] }`, `[[bin]]`), `fuzz/Cargo.lock`, `fuzz/README.md` (ligne « Astra public » dans la table, à côté de « Canal Astra–Helios »)

**Interfaces consommées:** `astra::fuzzing::public_router` (tâche 1) ; types de corps des handlers (`service.rs` : `StatusQuery`, `ExpiredCertificateRecoveryRequest`, `ExpiredRecoveryAuthorizationDeposit`, `ExpiredRecoveryGrantDeposit`, le corps de `commit` et de `signer_result`, `ChallengeResponse`) ; `MAX_REQUEST_BYTES`, `SOURCE_BUDGET`. Modèle de cible HTTP : `fuzz/fuzz_targets/astra_channel.rs`.

- [ ] **Step 1:** lire chaque handler de `service.rs:460-1300` et `service/tests.rs` (notamment `public_route_methods_and_unimplemented_campaign_are_explicit`, `public_body_limit_and_malformed_json_are_enforced_before_handlers`, `recovery_reads_refuse_unknown_and_malformed_handles_coarsely`, `private_companion_routes_do_not_disclose_unknown_or_ordinary_operations`, `an_oversized_path_identifier_is_refused_before_it_is_parsed`, `every_refusal_maps_to_one_bounded_status`). En déduire, pour chaque route, l'ensemble exact des statuts possibles sur un service neuf (refus de l'extracteur `Json` d'axum 0.8 compris : 400/415/422/413), et noter en commentaire de la cible la référence de code de chacun.
- [ ] **Step 2:** cible. Encodage : octet 0 = route (les 13 routes du routeur public (service.rs:460-504) + une inconnue) et bit « mauvaise méthode » ; octets 1-2 = source (IPv4 ou IPv6 selon un bit) ; octet 3 = longueur de l'identifiant de chemin pour les routes à `{operation}`/`{fingerprint}` (identifiant pris dans les octets suivants, encodé en pourcentage) ; bit « en-tête Authorization » (valeur tirée des octets) pour les routes qui lisent `headers` ; reste = corps (`Content-Type: application/json`, avec un bit qui l'omet). Service neuf par entrée (`public_router` sur un répertoire par processus sous `std::env::temp_dir()`, vidé par `public_router`). Propriétés :
  - aucun panic ; statut dans l'ensemble autorisé de la route (Step 1) ; route inconnue → 404, mauvaise méthode → 405 ;
  - jamais de 500 (Review Focus 3) ;
  - refus grossier : pour toute route à identifiant, la même requête rejouée sur un **second** service neuf avec l'identifiant remplacé par un identifiant de référence bien formé et inconnu (lire le format attendu dans le code) donne exactement le même statut et le même corps — sauf si l'identifiant fuzzé dépasse la borne que `an_oversized_path_identifier_is_refused_before_it_is_parsed` documente et que le code répond alors autrement : modéliser ce que le test documente ;
  - `/v1/campaigns` : toujours `501` quel que soit le corps, sauf refus de taille (413) si le code l'applique avant — vérifier l'ordre ;
  - `/v1/status/challenge` et `/v1/client-rotation/challenge` : `200` se relit en `ChallengeResponse` ;
  - mode « défi vivant » (un bit) : avant `status/query`, appeler `status/challenge` sur le même service et la même source, puis si le corps fuzzé est un objet JSON, y remplacer le champ du défi par la valeur reçue (lire le nom exact du champ dans `StatusQuery`) ; l'oracle reste l'ensemble des statuts autorisés, et `200` doit se relire en `AstraCertificateStatus`.
  - budget : un bit fait précéder la requête de `SOURCE_BUDGET` appels à `status/challenge` depuis la même source ; la requête doit alors recevoir `429` (lire dans le code si `charge` s'applique à cette route ; sinon ne pas l'affirmer pour elle).
- [ ] **Step 3:** seeds (préfixes d'octets + corps) : un par route, corps JSON de la bonne forme (sérialiser des valeurs construites dans un test temporaire non commité, ou écrire le JSON à la main d'après les `serde`), un identifiant inconnu bien formé, un identifiant surdimensionné, un corps non JSON, un corps de `MAX_REQUEST_BYTES + 1` octets, un `status/query` en mode défi vivant. Dictionnaire : chemins, noms de champs JSON des corps, valeurs `format`.
- [ ] **Step 4:** `fuzz/Cargo.toml`, lockfile, README ; preuve par route (compteur temporaire non commité sur un rejeu des seeds `-runs=0`, puis retiré) que le handler est atteint ; run de 180 s (Global Constraints) : dernière ligne `cov/ft/corp/lim/exec/s`, aucun crash ; vérifier que la cible apparaît dans `cargo +nightly fuzz list` et dire dans quelle partie de la CI elle tombe (`sort` puis tourniquet sur 3).
- [ ] **Step 5: commit** `test(fuzz): fuzz Astra's public origin`.
