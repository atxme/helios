# Fuzzing de la clé de sécurité, sans clé — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une cible `cargo-fuzz`, `security_key`, qui joue ce qu'une clé FIDO2 renverrait, sans clé matérielle : les données d'authentificateur d'un enrôlement (`MakeCredential`), lues par `aether_fido` (`attested_credential`, `cose_key_length`), et les assertions d'une approbation (`GetAssertion`), vérifiées par `aether::certificates::webauthn::verify_assertion`. Une clé logicielle (ES256 ou Ed25519, générée en mémoire) produit les réponses authentiques ; le fuzzer les remplace ou les mute.

**Architecture:** une feature `fuzzing = []` dans `aether-fido` expose un module `aether_fido::fuzzing` : un adaptateur public vers `attested_credential` (aujourd'hui `pub(crate)`) et une `SoftwareKey` qui fabrique des données d'authentificateur d'enrôlement et des assertions signées, au format CTAP2/WebAuthn exact. Le `clientDataJSON` est composé par la fonction de production `client_data` de `aether-fido/src/lib.rs`. Les clés sont tirées à chaque processus : aucune graine ne porte de signature valide, donc la cible signe en mémoire (modes « authentique » et « mutation »).

**Tech Stack:** Rust, aws-lc-rs (déjà dépendance de `aether-fido`), libfuzzer-sys 0.4.

**Spec:** décision du responsable (11 décembre 2026 : « si on fuzze ça, il faut que cela ne soit pas dépendant d'une clé hardware mais que cela reproduise le comportement »). Conception par le contrôleur. Oracle tiré du code : `crates/aether-fido/src/authenticator.rs` (`attested_credential`, `cose_key_length`, `ATTESTED_CREDENTIAL_OFFSET`, `FLAG_ATTESTED_CREDENTIAL_DATA`), `crates/aether/src/certificates/webauthn.rs` (`verify_assertion`, `WebAuthnAssertion::bounds`, `parse_cose_key`, `assert_supported_credential_key`, `validate_https_origin`), jamais d'un comportement observé.

## Global Constraints

- Worktree `~/helios-wt/fuzz-fido`, branche `feat/fuzz-fido`, base `43a53f71`. Cargo du workspace uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Fuzz : depuis `fuzz/`, `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev <cible> <corpus> seeds/<cible> -- -max_total_time=<s> -max_len=8192 -print_funcs=0 -rss_limit_mb=1024`, `<corpus>` un répertoire vide sous `/tmp/claude-1000/s/321711809750/scratchpad`. Une seule cible à la fois, 300 s au plus.
- `fuzz/Cargo.lock` synchronisé : `(cd fuzz && cargo +nightly update --workspace --offline)`, puis `(cd fuzz && cargo +nightly metadata --locked --offline --format-version 1 >/dev/null)`. Si `--offline` échoue faute d'un paquet en cache, le rapporter.
- Aucune nouvelle dépendance externe, ni dans `aether-fido` ni dans `fuzz/` (`aether-fido` par chemin est admis dans `fuzz/Cargo.toml`).
- Aucun changement de comportement produit. Seuls changements admis hors `crates/aether-fido/src/fuzzing.rs` : la feature `fuzzing` dans `crates/aether-fido/Cargo.toml` (commentaire en français comme les autres de ce fichier) et la ligne `#[cfg(feature = "fuzzing")] pub mod fuzzing;` dans `crates/aether-fido/src/lib.rs`. Aucune visibilité changée ailleurs, aucun test existant modifié. Un plantage produit trouvé : s'arrêter, garder l'artefact, NEEDS_CONTEXT avec l'entrée minimisée.
- Budget du cache Cargo : si le wrapper refuse, s'arrêter et le rapporter — jamais `HELIOS_WSL_BUILD_OVER_BUDGET`, jamais `clean-wsl-targets`.
- Code et commentaires de code en anglais ; `fuzz/README.md` en français, typographie du fichier. Commits conventionnels en anglais, terminés par `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, pas de `TODO`.
- Seeds sous `fuzz/seeds/security_key/`, sans clé réelle ni nom en `*-key.bin`/`*-private.der`. Audit `python3 -I scripts/check-public-repository.py --base 43a53f719608e3728fa0fd69a67c0e235b74ac55` : 0 constat.
- Valeurs fixes de l'attente : RP ID `astra.helios.test`, origine `https://astra.helios.test`, défi `Fingerprint::of(b"helios-fuzz-approval")`, AAGUID `[0x3B; 16]`, identifiant de credential de 32 octets tirés à la création de la `SoftwareKey`.

## Review Focus

1. Un oracle qui ne voit jamais d'acceptation passe toujours : l'assertion authentique, et les deux variantes qu'une plateforme honnête produit (membre inconnu dans `clientDataJSON`, sortie d'extension après le compteur), **doivent** être acceptées, sinon panic « genuine assertion refused ».
2. Les mutations structurelles (RP, UP, UV, type, origine, défi) sont **re-signées** par la clé logicielle : c'est la vérification structurelle qui doit refuser, pas la signature.
3. Enrôlement : une sortie d'extension arbitraire après la clé COSE n'est jamais absorbée dans la clé extraite (la clé extraite est exactement celle de la `SoftwareKey`).
4. Enrôlement brut : toute acceptation rend des champs lus aux positions exactes de CTAP2 (AAGUID à 37, longueur à 53, identifiant à 55), un identifiant dans `1..=MAX_CREDENTIAL_ID_BYTES` et une clé non vide d'au plus `MAX_CREDENTIAL_PUBLIC_KEY_BYTES`, préfixe des octets qui suivent l'identifiant.
5. Cohérence enrôlement/vérification : quand le lecteur d'enrôlement extrait une clé de `tête || K || T` et que le vérificateur accepte `K` (`assert_supported_credential_key`), la clé extraite est **exactement** `K`, jamais plus courte ni plus longue.

---

### Task 1: Clé logicielle `aether_fido::fuzzing`

**Files:**
- Modify: `crates/aether-fido/Cargo.toml` (`[features]` : `fuzzing = []`, commentaire : point d'entrée de la cible `security_key` du crate `fuzz/`, hors espace de travail ; aucune dépendance propre)
- Modify: `crates/aether-fido/src/lib.rs` (`#[cfg(feature = "fuzzing")] pub mod fuzzing;`)
- Create: `crates/aether-fido/src/fuzzing.rs` (module + `#[cfg(test)] mod tests`)

**Interfaces:**
- Produces (module `aether_fido::fuzzing`) :
  - `pub const RP_ID: &str = "astra.helios.test";`, `pub const ORIGIN: &str = "https://astra.helios.test";`, `pub const AAGUID: [u8; 16] = [0x3B; 16];`
  - `pub fn challenge() -> Fingerprint` (= `Fingerprint::of(b"helios-fuzz-approval")`)
  - `pub fn expectation(challenge: &Fingerprint) -> AssertionExpectation<'_>` — `RP_ID`, `ORIGIN` et ce défi.
  - `pub struct Attested { pub aaguid: [u8; 16], pub credential_id: Vec<u8>, pub credential_public_key: Vec<u8> }`
  - `pub fn attested_credential(authenticator_data: &[u8]) -> Result<Attested, AuthenticatorError>` — appelle `crate::authenticator::attested_credential` et recopie ses trois champs.
  - `pub fn client_data_json(challenge: &Fingerprint, origin: &str) -> Vec<u8>` — appelle la fonction de production `client_data` de `lib.rs` (aucune recomposition).
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Algorithm { Es256, Ed25519 }`
  - `pub struct SoftwareKey` avec :
    - `pub fn new(algorithm: Algorithm) -> Self` — paire de clés aws-lc-rs générée (`EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)`, `Ed25519KeyPair::generate()`), identifiant de credential de 32 octets aléatoires (`aws_lc_rs::rand`).
    - `pub fn algorithm(&self) -> Algorithm`, `pub fn credential_id(&self) -> &[u8]`
    - `pub fn cose_key(&self) -> Vec<u8>` — forme CTAP2 canonique : ES256 = carte de 5 entrées `{1: 2, 3: -7, -1: 1, -2: x(32), -3: y(32)}` (octets `a5 01 02 03 26 20 01 21 58 20 <x> 22 58 20 <y>`) ; Ed25519 = carte de 4 entrées `{1: 1, 3: -8, -1: 6, -2: x(32)}` (octets `a4 01 01 03 27 20 06 21 58 20 <x>`).
    - `pub fn make_credential_data(&self, extensions: &[u8]) -> Vec<u8>` — `SHA-256(RP_ID) || flags || signCount(0, BE u32) || AAGUID || len(BE u16) || credential_id || cose_key || extensions`, flags = `0x01 | 0x04 | 0x40`, plus `0x80` quand `extensions` n'est pas vide.
    - `pub fn authenticator_data(&self, flags: u8, sign_count: u32, extensions: &[u8]) -> Vec<u8>` — `SHA-256(RP_ID) || flags || signCount(BE) || extensions`.
    - `pub fn sign(&self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8>` — signature sur `authenticator_data || SHA-256(client_data_json)` (ES256 en DER ASN.1).
    - `pub fn assertion(&self, authenticator_data: Vec<u8>, client_data_json: Vec<u8>) -> WebAuthnAssertion` — signe et assemble.
    - `pub fn genuine_assertion(&self, challenge: &Fingerprint) -> WebAuthnAssertion` — flags `0x05`, compteur `1`, sans extension, `client_data_json(challenge, ORIGIN)`.

- [ ] **Step 1: Écrire les tests** (dans `fuzzing.rs`, `#[cfg(test)] mod tests`), pour chaque `Algorithm` :
  - `the_genuine_enrolment_yields_the_software_key` : `attested_credential(&key.make_credential_data(&[]))` donne `AAGUID`, `key.credential_id()`, `key.cose_key()` ; et `assert_supported_credential_key(&key.cose_key())` est `Ok`.
  - `extension_output_is_left_out_of_the_extracted_key` : avec `extensions = [0xa1, 0x6b, b"hmac-secret"..., 0xf5]`, la clé extraite reste `key.cose_key()`.
  - `the_genuine_assertion_verifies_under_the_enrolled_key` : la clé extraite de l'enrôlement vérifie `key.genuine_assertion(&challenge())` avec `verify_assertion(.., &expectation(&challenge()))`.
  - `an_assertion_without_user_verification_is_refused` : `key.assertion(key.authenticator_data(0x01, 1, &[]), client_data_json(&challenge(), ORIGIN))` est refusée.
  - `an_assertion_for_another_challenge_is_refused` : `genuine_assertion(&Fingerprint::of(b"other"))` est refusée sous `expectation(&challenge())`.
- [ ] **Step 2:** `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo test -p aether-fido --features fuzzing fuzzing::` — échec attendu (module absent).
- [ ] **Step 3:** implémenter le module, la feature et la ligne de `lib.rs`.
- [ ] **Step 4:** les tests passent ; `scripts/wsl-cargo test -p aether-fido` (sans feature) passe toujours ; `scripts/wsl-cargo clippy -p aether-fido --features fuzzing --all-targets -- -D warnings` propre.
- [ ] **Step 5: Commit** `test(fuzz): give aether-fido a software security key for fuzzing`.

### Task 2: Cible `security_key`

**Files:**
- Create: `fuzz/fuzz_targets/security_key.rs`
- Create: `fuzz/seeds/security_key/` (graines), `fuzz/dictionaries/security_key.dict`
- Modify: `fuzz/Cargo.toml` (`aether-fido = { path = "../crates/aether-fido", features = ["fuzzing"] }`, `[[bin]] security_key` sur le modèle des autres), `fuzz/Cargo.lock`, `fuzz/README.md` (ligne « Clé de sécurité » après « Opérateur et campagne »)

**Interfaces:**
- Consumes : tout `aether_fido::fuzzing` (Task 1) ; `aether::certificates::webauthn::{verify_assertion, assert_supported_credential_key, WebAuthnAssertion, MAX_CREDENTIAL_PUBLIC_KEY_BYTES}` ; `aether_fido::authenticator::MAX_CREDENTIAL_ID_BYTES`.

**Disposition des octets.** Octet 0 : mode `b0 & 3`, algorithme `Es256` si `b0 & 4 == 0`, sinon `Ed25519`. Le reste est la charge. Deux `SoftwareKey` (une par algorithme) construites une fois par processus (`LazyLock`).

- Mode 0, enrôlement brut : la charge entière est passée à `attested_credential`.
- Mode 1, enrôlement authentique : `key.make_credential_data(charge)` (la charge devient la sortie d'extension). Puis, cohérence : `tête || charge`, où `tête` est `make_credential_data(&[])` amputée de sa clé COSE (les octets jusqu'à l'identifiant inclus), est passée à `attested_credential`.
- Mode 2, assertion brute : `[u16 LE n][authenticator_data][u16 LE m][client_data_json][u16 LE s][signature][clé COSE : le reste]`, longueurs bornées par ce qui reste ; un champ vide est remplacé par celui de `key.genuine_assertion(&challenge())`, une clé vide par `key.cose_key()`.
- Mode 3, mutation : l'assertion authentique et `key.cose_key()`, mutation `k = charge[0] % 15`, matériau `charge[1]` (0 si absent). « Re-signé » = l'assertion reconstruite par `key.assertion(..)` après la mutation.
  - `0` aucune ; `1` un octet du hachage RP inversé (re-signé) ; `2` UP effacé (re-signé) ; `3` UV effacé (re-signé) ; `4` `type` = `"webauthn.create"` (re-signé) ; `5` origine `https://other-<matériau>.test` (re-signé) ; `6` origine `https://sub.astra.helios.test` (re-signé ; l'attente compare l'origine exacte) ; `7` défi d'un autre `Fingerprint` (re-signé) ; `8` défi authentique écrit en base64 avec remplissage `=` (re-signé) ; `9` un octet de la signature inversé (non re-signé) ; `10` compteur changé dans `authenticator_data` (non re-signé) ; `11` membre inconnu `"note":"<matériau>"` ajouté à `clientDataJSON` (re-signé) ; `12` hachage RP de `helios.test` (re-signé) ; `13` clé COSE de l'autre algorithme ; `14` sortie d'extension `[0xa1, 0x01, 0x02]` après le compteur, drapeau `0x80` (re-signé).
  - Pour `8` et `11`, le `clientDataJSON` est réécrit à partir de `client_data_json(&challenge(), ORIGIN)` analysé en `serde_json::Value`.

**Oracle.**
1. Jamais de panique produit ; tout refus est un `Err`.
2. Mode 0, toute acceptation `a` : `charge[32] & 0x40 != 0` ; `a.aaguid == charge[37..53]` ; `len = u16::from_be_bytes(charge[53..55])`, `1 <= len <= MAX_CREDENTIAL_ID_BYTES`, `a.credential_id == charge[55..55 + len]` ; `a.credential_public_key` non vide, d'au plus `MAX_CREDENTIAL_PUBLIC_KEY_BYTES`, préfixe de `charge[55 + len..]`.
3. Mode 1 : l'enrôlement authentique est toujours accepté, avec `AAGUID`, `key.credential_id()` et exactement `key.cose_key()` (panic « extension output folded into the key » sinon). Cohérence : soit `Kv` le premier préfixe de la charge, de longueur `1..=min(len, MAX_CREDENTIAL_PUBLIC_KEY_BYTES)`, que `assert_supported_credential_key` accepte (CBOR est sans préfixe : il y en a au plus un). Si `attested_credential(tête || charge)` réussit avec la clé `E` et que `Kv` existe, alors `E == Kv` (panic « enrolment and verifier disagree on where the key ends »). Un `Kv` que l'enrôlement refuse (arguments CBOR sur 64 bits, que seul le vérificateur lit) n'est pas un constat.
4. Mode 2, toute acceptation : `authenticator_data[..32] == SHA-256(RP_ID)`, drapeaux UP et UV présents, `clientDataJSON` lu en JSON avec `type == "webauthn.get"`, `origin == ORIGIN`, et un défi qui se décode (base64url sans remplissage) en `challenge()`.
5. Mode 3 : `k ∈ {0, 11, 14}` est accepté (panic « genuine assertion refused » sinon) ; tout autre `k` est refusé (panic « mutation <k> accepted »).

- [ ] **Step 1:** écrire la cible (en-tête de documentation : disposition et oracle, comme `operator_campaign.rs`), `fuzz/Cargo.toml`, lockfile.
- [ ] **Step 2: Graines** (`fuzz/seeds/security_key/`) : `mode0_ctap_es256` (données d'enrôlement au format des tests de `authenticator/tests.rs`, clé ES256 factice `es256_cose_key`), `mode0_short`, `mode0_no_at_flag`, `mode1_es256_empty`, `mode1_ed25519_hmac_secret` (extension `hmac-secret: true`), `mode2_genuine_es256` et `mode2_genuine_ed25519` (champs vides), une graine `mode3_kNN` par mutation et par algorithme (30 fichiers).
- [ ] **Step 3: Dictionnaire** `fuzz/dictionaries/security_key.dict` : en-têtes CBOR de la clé COSE (`"\xa5\x01\x02\x03\x26"`, `"\xa4\x01\x01\x03\x27"`, `"\x20\x01"`, `"\x20\x06"`, `"\x21\x58\x20"`, `"\x22\x58\x20"`), `"hmac-secret"`, `"webauthn.get"`, `"webauthn.create"`, `"type"`, `"challenge"`, `"origin"`, `"crossOrigin"`, `"https://astra.helios.test"`.
- [ ] **Step 4: Vérifier** : build sans avertissement ; toutes les graines rejouées sans panique (`-runs=0`) ; un run de 180 s sans crash, statistiques finales rapportées (cov, ft, corp, exec/s). Chaque mode 3 `k ∈ {0, 11, 14}` passe par l'acceptation (le run de graines le montre : aucun panic « genuine assertion refused »).
- [ ] **Step 5: README** : ligne « Clé de sécurité » | `security_key` | description fidèle à la disposition et à l'oracle ci-dessus, sans clé matérielle.
- [ ] **Step 6:** audit `check-public-repository.py` : 0 constat. **Commit** `test(fuzz): fuzz what a security key answers, with a software key`.
