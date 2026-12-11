# Fuzzing des approbations de campagne — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une cible `cargo-fuzz`, `campaign_approval`, qui joue ce qu'Astra reçoit du compagnon quand un opérateur approuve une campagne (`CampaignApproval::verify`, appelé par `SigningOperations::verify_result` sur `POST signer-results`) et ce que la gateway accepte comme preuve d'approbation d'une campagne de feuilles clientes (`AstraCampaignApprovalEvidence::verify`, appelé deux fois par `crates/helios-provisioning/src/certificates/staging.rs`). Sans clé matérielle : les clés de test de la fixture du compagnon signent de vraies assertions WebAuthn sous un registre de credentials signé par `CA-PQ`.

**Architecture:** la fixture `astra_operator::fuzzing` (feature `fuzzing`, déjà fusionnée) gagne `approval_fixture()` : un domaine fini (`operations::fixtures::domain()`, trois `TestKey` Ed25519 déterministes, registre signé par `CA-PQ`), une campagne d'autorités (`TrustAuthorities`, deux credentials exigés), une campagne de feuilles clientes (`FleetLeafs`, un credential), leurs approbations authentiques produites par la cérémonie de production `signing::approve_campaign`, et la preuve client authentique. Les clés ML-DSA (`CA-PQ`, service) sont tirées à chaque processus : les graines ne portent aucune empreinte valide, la cible greffe et mute en mémoire.

**Tech Stack:** Rust, serde_json, libfuzzer-sys 0.4.

**Spec:** décision du responsable (« vasi continue », 11 décembre 2026, après le choix de la cérémonie d'approbation sans clé matérielle). Le contrôleur a constaté que l'approbation par requête (`approve_renewal`, `AstraRenewalApproval`) est marquée héritée (`aether/src/certificates/approval/mod.rs` : « current scheduled staging refuses them ») et a reporté la cible sur les approbations de campagne, en usage. Oracle tiré du code : `aether/src/certificates/status/campaign_approval.rs` (`CampaignApproval::verify`), `status/campaign.rs` (`validate`, `assert_unchanged`, `covers_client`, `required_credentials`), `approval/campaign.rs` (`AstraCampaignApprovalEvidence::verify`), `approval/credentials.rs` (`CredentialRegistry::verify`, `AstraCredentialBinding::verify`), `webauthn.rs` (`verify_assertion`) ; `astra-operator/src/signing/campaign.rs` (`approve_campaign`).

## Global Constraints

- Worktree `~/helios-wt/fuzz-approval`, branche `feat/fuzz-approval`, base `f82e2125` (SHA complet `f82e21256efd4c0017cd87068ee21dc64b7c6fd2`). Cargo du workspace uniquement via `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo …` depuis la racine du worktree.
- Fuzz : depuis `fuzz/`, `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev campaign_approval <corpus> seeds/campaign_approval -- -max_total_time=<s> -max_len=65536 -print_funcs=0 -rss_limit_mb=1024 -dict=dictionaries/campaign_approval.dict`, `<corpus>` un répertoire vide sous `/tmp/claude-1000/s/321711809750/scratchpad`. Rejeu des graines : `-runs=0`. Une seule cible à la fois, 300 s au plus.
- `fuzz/Cargo.lock` synchronisé (`cargo +nightly update --workspace --offline` puis `metadata --locked --offline`) s'il change ; le rapporter si `--offline` échoue.
- Aucune nouvelle dépendance externe. Aucun changement de comportement produit : côté `crates/`, seuls changent `crates/astra-operator/src/fuzzing.rs` et la feature `fuzzing` de `crates/astra-operator/Cargo.toml`, qui devient `["test-fixtures", "aether-fido/fuzzing"]` (aucune visibilité changée ailleurs ; ce qui n'est pas atteignable depuis `crate::fuzzing` en `pub(crate)` se signale en NEEDS_CONTEXT, sans élargir une visibilité). Un plantage produit ou une violation d'oracle crue produit : s'arrêter, garder l'artefact, NEEDS_CONTEXT avec l'entrée minimisée, sans affaiblir l'oracle.
- Budget du cache Cargo : si le wrapper refuse, s'arrêter et le rapporter — jamais `HELIOS_WSL_BUILD_OVER_BUDGET`, jamais `clean-wsl-targets`.
- Code et commentaires en anglais ; `fuzz/README.md` en français, typographie du fichier (’, « »). Commits conventionnels en anglais terminés par `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, pas de `TODO`. Fichiers temporaires sous `/tmp/claude-1000/s/321711809750/scratchpad` seulement. Audit `python3 -I scripts/check-public-repository.py --base f82e21256efd4c0017cd87068ee21dc64b7c6fd2` : 0 constat.
- Valeurs fixes : client `WireGuardKey::from_bytes([0x44; 32])`, génération active `3`, empreintes actives `Fingerprint::of(b"client-tls")` et `Fingerprint::of(b"client-pq")`, cible `CertificateKind::ClientTls` d'époque `1` ; horloge `fixtures::NOW`, campagnes expirant à `fixtures::EXPIRES`.

## Review Focus

1. Un oracle qui ne voit jamais d'acceptation passe toujours : l'approbation authentique et ses variantes légitimes (ordre des approbations inversé, autre paire de credentials actifs, `approved_at` différent) **doivent** être acceptées dans la fenêtre (panic « genuine approval refused »).
2. Seuil : une acceptation Astra porte exactement `campaign.required_credentials` approbations, de credentials distincts, chacun une ligne `Active` du registre ; jamais une même clé comptée deux fois.
3. Liaison : chaque approbation acceptée porte l'empreinte de sa ligne et de son assertion, et une assertion dont le défi est l'empreinte de **cette** campagne, vérifiée sous la clé de **sa** ligne (une assertion de la clé 1 sous l'identifiant de la clé 3 est refusée).
4. Preuve client : une ligne de registre altérée sans signature `CA-PQ`, une origine étrangère, une campagne qui ne couvre pas ce client ou une approbation transplantée d'une autre campagne sont refusées.
5. Fenêtre : rien n'est accepté à `now >= expires_at` de la campagne.

---

### Task 1: Fixture `approval_fixture`

**Files:**
- Modify: `crates/astra-operator/src/fuzzing.rs` (ajouts + tests dans son `mod tests`)

**Interfaces:**
- Consumes : `operations::fixtures::{domain, Domain, TestKey, NOW, EXPIRES, RP_ID, ORIGIN, trust_domain, gateway_key}`, `Domain::{registry, relay, authority_campaign, campaign}`, `handoff::identity_of`, `signing::approve_campaign`.
- Produces (module `astra_operator::fuzzing`) :
  - `pub const FIXTURE_RP_ID: &str` et `pub const FIXTURE_ORIGIN: &str` (les valeurs de `fixtures::RP_ID`/`ORIGIN`).
  - `pub fn client_key() -> WireGuardKey`, `pub const CLIENT_GENERATION: u64 = 3`, `pub fn client_tls_fingerprint() -> Fingerprint`, `pub fn client_pq_fingerprint() -> Fingerprint`.
  - `pub struct ApprovalFixture { pub registry: CredentialRegistry, pub ca_pq: MlDsa87PublicKey, pub identity: DomainIdentity, pub authority_campaign: AstraRotationCampaign, pub authority_approval: CampaignApproval, pub client_campaign: AstraRotationCampaign, pub client_evidence: AstraCampaignApprovalEvidence, pub now: u64, domain: Domain }`
    - `authority_campaign` = `domain.authority_campaign(EXPIRES)` ; `authority_approval` = `approve_campaign(&[&keys[0], &keys[1]], …, now)`.
    - `client_campaign` = `domain.campaign(CampaignScope::FleetLeafs, vec![CampaignTarget { ClientTls, client_key(), epoch 1, generation 3, client_tls_fingerprint(), client_pq_fingerprint() }], EXPIRES)` ; son approbation = `approve_campaign(&[&keys[0]], …)` ; `client_evidence = AstraCampaignApprovalEvidence { campaign: client_campaign, approval, credential_registry: registry, webauthn_origin: ORIGIN }`.
  - `pub fn approval_fixture() -> ApprovalFixture`
  - `impl ApprovalFixture` :
    - `pub fn credential_id(&self, key: usize) -> Vec<u8>` (`key` ∈ 0..3).
    - `pub fn assertion(&self, key: usize, client_data_json: &[u8]) -> WebAuthnAssertion` — la `TestKey` signe via son `Authenticator::approve` (RP ID de la fixture, son propre identifiant offert).
    - `pub fn client_data_json(&self, challenge: &Fingerprint) -> Vec<u8>` — `aether_fido::fuzzing::client_data_json(challenge, ORIGIN)`, le composeur de production d'`aether-fido` (même format que `signing::client_data`, privé), sans recomposition à la main.
    - `pub fn credential_assertion(&self, key: usize, challenge: &Fingerprint) -> CredentialAssertion` — identifiant, empreinte de la ligne du registre, assertion signée sur ce défi, empreinte de l'assertion.
    - `pub fn verify_authority(&self, approval: &CampaignApproval, now: u64) -> Result<(), CertificateError>` — `approval.verify(&self.authority_campaign, &self.registry, RP_ID, ORIGIN, now)`, l'appel d'Astra.
    - `pub fn verify_client(&self, evidence: &AstraCampaignApprovalEvidence, now: u64) -> Result<(), CertificateError>` — `evidence.verify(&ca_pq, &trust_domain(), &gateway_key(), &client_key(), CLIENT_GENERATION, &client_tls_fingerprint(), &client_pq_fingerprint(), RP_ID, &authority_campaign.policy_fingerprint, identity.ca_epoch, registry.credential_registry_epoch, now)`, l'appel du consommateur.

- [ ] **Step 1: Tests** (`fuzzing.rs`, `mod tests`) :
  - `the_genuine_authority_approval_is_accepted` : `verify_authority(&authority_approval, now)` est `Ok` ; à `EXPIRES` il est `Err`.
  - `the_genuine_client_evidence_is_accepted` : `verify_client(&client_evidence, now)` est `Ok` ; à `EXPIRES` il est `Err`.
  - `another_pair_of_active_credentials_is_accepted` : une approbation dont les deux `CredentialAssertion` viennent de `credential_assertion(1, ..)` et `credential_assertion(2, ..)` sur `authority_campaign.fingerprint()` est acceptée.
  - `the_same_credential_twice_is_refused` : deux fois `credential_assertion(0, ..)` est refusé.
  - `a_tampered_registry_row_is_refused_by_the_consumer` : `client_evidence` dont la ligne `bindings[1].credential_epoch` est incrémentée sans resigner est refusée par `verify_client`.
- [ ] **Step 2:** `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo test -p astra-operator --features fuzzing fuzzing::` — échec attendu avant implémentation.
- [ ] **Step 3:** implémenter.
- [ ] **Step 4:** tests verts ; `scripts/wsl-cargo test -p astra-operator --lib` sans feature vert ; `scripts/wsl-cargo clippy -p astra-operator --features fuzzing --all-targets -- -D warnings` propre.
- [ ] **Step 5: Commit** `test(fuzz): build genuine campaign approvals for fuzzing`.

### Task 2: Cible `campaign_approval`

**Files:**
- Create: `fuzz/fuzz_targets/campaign_approval.rs`, `fuzz/seeds/campaign_approval/`, `fuzz/dictionaries/campaign_approval.dict`
- Modify: `fuzz/Cargo.toml` (`[[bin]] campaign_approval`), `fuzz/Cargo.lock` si nécessaire, `fuzz/README.md` (ligne « Approbation de campagne » après « Clé de sécurité »)

**Interfaces:** Consumes tout `approval_fixture` (Task 1), construit une fois par processus (`LazyLock`).

**Disposition des octets.** Octet 0 : mode `b0 & 3`. Octet 1 : horloge `now = fixture.now + b1 * 4` (la fenêtre se ferme à `EXPIRES`). Le reste est la charge.

- Mode 0, brut (Astra) : la charge est décodée en `CampaignApproval` (`serde_json`), puis `verify_authority`.
- Mode 1, greffe (Astra) : la charge est décodée en `CampaignApproval` ; `campaign_id` et `campaign_fingerprint` reçoivent ceux de la campagne d'autorités (tirée à chaque processus, aucune graine ne peut les nommer ; le mode 0 garde les valeurs arbitraires) ; chaque approbation dont `credential_id` est celui d'une clé de la fixture reçoit une assertion signée par cette clé sur **son propre** `client_data_json` (celui de la charge), où chaque occurrence de l'octet-chaîne `CHALLENGE` est d'abord remplacée par le défi authentique en base64url sans remplissage, et ses deux empreintes recalculées (ligne du registre, assertion). Puis `verify_authority`.
- Mode 2, mutation (Astra) : l'approbation d'autorité authentique, mutation `k = charge[0] % 14`, matériau `charge[1]` :
  `0` aucune ; `1` la deuxième approbation remplacée par la première ; `2` une approbation retirée ; `3` une troisième ajoutée (`credential_assertion(2, ..)`) ; `4` `required_credentials = 1` et une seule approbation ; `5` un octet de `campaign_id` inversé ; `6` `campaign_fingerprint = Fingerprint::of(&[matériau])` ; `7` `credential_fingerprint` de l'approbation `matériau % 2` remplacée ; `8` `assertion_fingerprint` de l'approbation `matériau % 2` remplacée ; `9` l'approbation 0 garde l'assertion de la clé 0 mais prend l'identifiant et l'empreinte de ligne de la clé 2 ; `10` l'approbation `matériau % 2` re-signée par sa clé sur le défi `Fingerprint::of(&[matériau, 1])`, empreintes recalculées ; `11` ordre des approbations inversé ; `12` `approved_at` changé ; `13` l'approbation `matériau % 2` remplacée par `credential_assertion(2, campagne)`.
- Mode 3, preuve client (consommateur) : la preuve authentique, mutation `k = charge[0] % 10`, matériau `charge[1]` :
  `0` aucune ; `1` la ligne du registre de la clé 0 a `credential_public_key` de la clé 1, sans resigner, empreinte de ligne de l'approbation recalculée ; `2` `webauthn_origin = "https://other-<matériau>.test"` ; `3` `webauthn_origin = "https://sub.astra.helios.test"` ; `4` `campaign` = la campagne d'autorités, `approval` = son approbation authentique ; `5` `policy_fingerprint` de la campagne changé ; `6` un octet de `trust_domain_id` de la campagne changé ; `7` `identity_key` de la cible = `[0x45; 32]` ; `8` `approval` = l'approbation d'autorité authentique (campagne client gardée) ; `9` la ligne de la clé 0 retirée du registre.

**Oracle.**
1. Jamais de panique produit ; tout refus est un `Err`.
2. Toute acceptation des modes 0 à 2 : `approvals.len() == authority_campaign.required_credentials` ; `campaign_id` et `campaign_fingerprint` ceux de la campagne ; identifiants distincts, chacun celui d'une ligne `Active` du registre, avec `credential_fingerprint == ligne.fingerprint()` et `assertion_fingerprint == assertion.fingerprint()` ; le `clientDataJSON` de chaque assertion lu en JSON (objet, ou tableau de trois champs lu par position comme le vérificateur) porte `type == "webauthn.get"`, l'origine de la fixture et un défi qui décode (base64url sans remplissage) en `authority_campaign.fingerprint()` ; `now < authority_campaign.expires_at`.
3. Mode 2 : `k ∈ {0, 11, 12, 13}` et `now < EXPIRES` est accepté (panic « genuine approval refused ») ; tout autre `k`, ou `now >= EXPIRES`, est refusé (panic « mutation <k> accepted »).
4. Mode 3 : `k = 0` et `now < EXPIRES` est accepté (panic « genuine evidence refused ») ; tout autre `k`, ou `now >= EXPIRES`, est refusé (panic « evidence mutation <k> accepted »).

- [ ] **Step 1:** écrire la cible (en-tête : disposition et oracle, comme `security_key.rs`), `fuzz/Cargo.toml`.
- [ ] **Step 2: Graines** : `mode0_empty_object`, `mode0_garbage` ; `mode1_one_approval_key0` et `mode1_two_approvals_key0_key1` (JSON `CampaignApproval`, `required_credentials` 2, dont les `credential_id` sont ceux des `TestKey` 1 et 2 — 64 octets `0x01`/`0x02` — et dont le `clientDataJSON` est `{"type":"webauthn.get","challenge":"CHALLENGE","origin":"https://astra.helios.test","crossOrigin":false}` ; empreintes et assertions quelconques, la greffe les remplace) ; `mode2_kNN` pour chaque `k` (horloge `0`, matériau `0x2a`) et `mode2_k00_expired` (horloge `0xff`) ; `mode3_kNN` pour chaque `k` et `mode3_k00_expired`.
- [ ] **Step 3: Dictionnaire** : noms de champs de `CampaignApproval`, `CredentialAssertion`, `WebAuthnAssertion` (`"campaign_id"`, `"campaign_fingerprint"`, `"required_credentials"`, `"approved_at"`, `"approvals"`, `"credential_id"`, `"credential_fingerprint"`, `"assertion"`, `"assertion_fingerprint"`, `"authenticator_data"`, `"client_data_json"`, `"signature"`), `"webauthn.get"`, `"https://astra.helios.test"`, `"CHALLENGE"`.
- [ ] **Step 4: Vérifier** : build sans avertissement ; toutes les graines rejouées sans panique ; run de 180 s sans crash, statistiques rapportées ; preuve (instrumentation temporaire retirée avant commit) que la graine `mode1_two_approvals_key0_key1` atteint une acceptation.
- [ ] **Step 5: README** : ligne fidèle à la disposition et à l'oracle.
- [ ] **Step 6:** audit 0 constat. **Commit** `test(fuzz): fuzz the campaign approvals Astra and the consumers accept`.
