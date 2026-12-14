# d42 facts: gateway PQ leaf served vs leaf targeted by Orion (key negotiation v5)

Repo: ~/helios-wt/fix-formal-lot4. Paths relative to it. Read-only investigation.
ROT = docs/specification/ROTATION-CERTIFICATS.md ; NEG = docs/specification/NEGOCIATION-DE-CLE-V5.md

## 1. Gateway side: how the served PQ leaf switches

### 1.1 Schedule (activation_at) is in the signed transition, decided by the operator/Astra
- ROT 4.1 (l.1221-1245): `not_before < activation_at < not_after`; "de `activation_at` à `not_after`, la nouvelle
  identité peut être servie et l'ancienne reste acceptée pour rollback opérationnel"; overlap <= 30 days (2_592_000 s).
- ROT 6.1 (l.1397-1420): `GatewayIdentityTransition` carries `not_before, activation_at, not_after`, signed by CA-PQ
  (ROT 6.2 l.1427-1445). Operator ceremony (YubiKey) in Astra companion, ROT 11.1 (l.3009-3037).
- ROT 6.3 state machine (l.1459-1480): active -> staged -> published -> overlap -> promoted (+aborted/revoked).
  l.1470: "`published` : ... l'ancienne seule reste servie avant `activation_at`".
  l.1472: "`overlap` : Orion accepte les deux identités ; la gateway sert normalement la nouvelle, mais peut redémarrer
  temporairement sur l'ancienne."
- ROT 6.3 l.1544-1556: "La gateway prépare et synchronise la clé privée suivante ... Elle continue de servir l'ancienne
  identité jusqu'à `activation_at`. Le passage à la clé suivante nécessite toujours un redémarrage de `heliosd`, puisque
  l'identité est chargée une fois ; Astra planifie ce redémarrage sans en changer l'ordre de sûreté. Au démarrage,
  `heliosd` ne sélectionne le slot suivant qu'après `activation_at` et si `published` est durable."
- BUT ROT l.3975-3977 (known limit) : "Le redémarrage après une bascule reste un geste opérateur, par décision (§12.3) :
  la feuille servie est descellée une seule fois, et le démon dit quand un redémarrage est dû plutôt que de le faire."
  Also ROT 3790-3792: "**Limite connue** : rien ne redémarre le démon à la place de l'opérateur". ROT l.4364-4367
  "Le redémarrage de `heliosd` reste nécessaire pour une leaf gateway ... Astra peut ordonner et observer le redémarrage".
  ROT 11.1 step 7 (l.3030): "À `activation_at`, redémarrer `heliosd` sur la nouvelle identité."
  => The switch instant is NOT activation_at itself: it is the first heliosd restart at/after activation_at. Between
  activation_at and that restart the gateway keeps serving the OLD leaf; after it, the NEW leaf. A service rollback
  (ROT 4.4 l.1335-1352) can force a restart back onto the old leaf during the overlap. The gateway can thus serve either
  leaf at any time in [activation_at, not_after).

### 1.2 Code: slot selection at process start only
- crates/heliosd/src/key_negotiation/identity.rs:289 `served_identity_slot(gateway, now_unix)` ->
  :307 `select_served_identity_slot(revoked, next_epoch, activation_at, retire_active_at, published, rolled_back, now)`:
  * revoked -> error "the negotiation listener stays closed"
  * no next -> `Active`
  * `now_unix >= retire_active_at` -> error "reached not_after without being promoted"
  * `now_unix < activation_at` (l.330) -> `Active`
  * `ensure!(published, ...)` ("reached activation_at before publication")
  * `rolled_back` (l.340) -> `Active`; else `ServedIdentitySlot::Candidate { epoch }`.
- identity.rs:378 `load_served_identity`: Candidate branch loads the candidate private identity and returns
  tls_certificate = `gateway.next_gateway_tls_certificate.unwrap_or(active_...)` and pq_certificate =
  `gateway.next_gateway_certificate.unwrap_or(active_...)` (each independently falls back to active when that half is not
  part of the transition). Active branch: `gateway.active_gateway_tls_certificate` / `active_gateway_certificate`.
- crates/heliosd/src/key_negotiation/server.rs:~54-60,131: identity loaded ONCE at startup;
  `served_certificate_fingerprint: identity.pq_certificate.fingerprint()`, `gateway_pq_certificate: identity.pq_certificate`;
  `SERVED_SLOT.set(slot)` (server.rs:116). Comment identity.rs ~l.415-425 (load_active_private_identity_with_secret):
  "The identity is read **once**, here, and served for the lifetime of the process ... The scheduled switch therefore
  remains a restart".
- identity.rs:244 `restart_due(...)`: compares the slot chosen at startup with what a fresh start would choose, and
  produces a reason string; surfaced in logs (heliosd/src/certificates/service.rs:~285-295 `maintain`, tracing::warn) and
  views (heliosd/src/certificates/views.rs:163 `gateway_restart_due`, helios-api views.rs:144). It never restarts the daemon.
- `published` is set by helios-provisioning/src/certificates/transitions.rs:151-177 `publish_gateway_transition` ->
  aether state `mark_published` (gateway_identity.rs:277) BEFORE the transition leaves the gateway (ROT 6.3 l.1526-1530).

### 1.3 Gateway check on the request
- crates/heliosd/src/key_negotiation/protocol.rs:~66-70 `request.assert_addressed_to(&self.gateway_public_key,
  &self.gateway_pq_certificate.subject, &self.served_certificate_fingerprint)`; on error logs "this request names another
  gateway" and returns `PublicError::Rejected`.
- crates/aether/src/key_negotiation/messages.rs:~493-506 `assert_addressed_to`: exact string equality with the single
  served fingerprint:
  `self.gateway_certificate_fingerprint != served_certificate_fingerprint` -> `GatewayIdentityMismatch`.
  No notion of "acceptable" set on the gateway: the gateway accepts ONLY the leaf it currently serves.
- NEG 13 step 4 (l.2272-2290): point 4 "`gateway_wg_public_key`, `server_name` et `gateway_certificate_fingerprint` égaux
  à l'identité effectivement servie". NEG 5.3 (l.847-870): `rejected` covers "gateway visée incorrecte"; the client cannot
  distinguish causes; connection closed after every `rejected`.

### 1.4 Visibility to Orion BEFORE it connects
- The transition (with next leaf, activation_at, not_after) reaches Orion only through the in-tunnel trust update
  (ROT 8.1.1 l.1971-2160: `POST http://<wg-gw-addr>:8080/api/key-negotiation/trust-update`; objects pre-signed by Astra /
  CA-PQ; manifest + chunks) or the offline `orion-trust-update` document (ROT 8.4 l.2478). No push; Orion polls.
- Orion code polls via crates/orion-core/src/trust_update.rs:362 `refresh(...)`, called from
  crates/orion-engine/src/service/certificates.rs:~51 `spawn_trust_refresh`, spawned from
  crates/orion-engine/src/service/connection.rs:~185-191 only once the tunnel is Up ("Once per connection" `trust_asked`
  flag, connection.rs:~113-130). So a trust update is applied AFTER a successful (first) connect, never before the
  negotiation that precedes tunnel. A client that has not connected during [published, activation_at) has no `next` slot
  when the gateway switches; and Orion's `install_transition` refuses after the fact:
  crates/aether/src/certificates/state/gateway_identity.rs:~205 `if now_unix >= transition.window.activation_at {
  Err(IllegalStateTransition("transition activates in the past")) }` (outside the revoked-replacement path).
  Note ROT 8.1.1 l.2155-2160: a transaction is refused "Si l'horloge a atteint l'instant d'activation minimal avant le commit".
- The active/next/activation_at on the gateway side is also in its registry (`GatewayCertificateState`,
  crates/aether/src/certificates/state/gateway_identity.rs:14-66), which includes `activation_at`, `retire_active_at`,
  `published`, `service_rollback`.

## 2. Orion side: trust state

### 2.1 Content (ROT 3.2, l.1048-1100; code crates/aether/src/certificates/state/gateway_identity.rs:14-66, the same struct
is used by Orion's TrustState.gateway, crates/orion-core/src/certificates.rs:61)
Fields: trust_domain_id, gateway_wg_public_key, server_name, ca_epoch, current_ca_public_key, next_ca_public_key,
next_ca_transition_fingerprint, ca_activation_at, ca_retire_active_at, active_gateway_identity_epoch,
gateway_decision_epoch, next_gateway_identity_epoch, next_transition_fingerprint, last_aborted_transition,
active_gateway_tls_certificate (DerCertificate), next_gateway_tls_certificate (Option), active_gateway_certificate
(PqCertificate), next_gateway_certificate (Option), activation_at (Option<u64>), retire_active_at (Option<u64>),
published (bool, Orion never sets it: seed false, install_transition sets false), revoked, revocation_epoch,
service_rollback, awaited_replacement. ROT 3.2 l.1085: `retire_active_at` == transition `not_after`.
Persistence: `TrustStore` file `trust-<domain>-<hash(client wg key)>.json` next to the config
(crates/orion-core/src/certificate_renewal/trust_store.rs:~38 `trust_store_path`, :70 `open_identity_store`, :128 `open_or_seed`).

### 2.2 Seeding (enrollment)
- trust_store.rs:~246-283 `seed`: `active_gateway_tls_certificate: gateway_tls` (= base64-decode of
  `settings.gateway_ca_der`, so the pinned TLS DER), `active_gateway_certificate: gateway_leaf`
  (= `settings.gateway_pq_certificate()`), `next_gateway_tls_certificate: None`, `next_gateway_certificate: None`,
  `activation_at: None`, `retire_active_at: None`, `active_gateway_identity_epoch: trust.active_gateway_identity_epoch`,
  `gateway_decision_epoch: trust.gateway_decision_epoch` (from the profile's TrustMaterial block).
  NEG 15.2 l.2473: "`gateway_certificate_fingerprint` initialise `active_gateway_certificate_fingerprint` avec
  `gateway_identity_epoch = 1`. Le slot suivant est absent."

### 2.3 Who writes `next_gateway_certificate` on Orion
- ONLY `GatewayCertificateState::install_transition` (crates/aether/src/certificates/state/gateway_identity.rs:145-218,
  lines ~210-213 assign next_gateway_tls/pq, ~214-215 `activation_at`, `retire_active_at`, `published=false`),
  called from crates/orion-core/src/certificates.rs:~426 inside `TrustStore::apply` for
  `TrustUpdateObject::GatewayIdentityTransition`; `apply` is reached by
  `verify_and_apply_transaction` (certificates.rs:274, chunked manifest from the in-tunnel trust update,
  trust_update.rs:~198 `store.verify_and_apply_transaction`) and by `apply_document` (certificates.rs:582, offline).
  It also stores `candidate.staged_gateway_transition = Some(transition)`.
  install_transition verifies: ledger not revoked, reason, CA signature (current CA), epoch = decision_epoch+1, active
  fingerprints match, and `now_unix < activation_at`.
- Abort (`GatewayTransitionAbort`) clears the slot; revocation clears it (gateway_identity.rs:289, :457).

### 2.4 Promotion next -> active on Orion
- `GatewayCertificateState::promote_if_due(now)` (gateway_identity.rs:415): only when `now >= retire_active_at`
  (= `not_after`): next TLS/PQ move to active, epoch moves, next/activation_at/retire_active_at cleared.
  It is NOT promoted at `activation_at`; between activation_at and not_after both are "held".
- Called from `TrustStore::refresh(now)` (orion-core/src/certificates.rs:600-603), which is called by
  `promote_due` (certificate_renewal/promotion.rs:45, lines ~63 and ~81) which is called by
  `prepare_identity_for_connection` (promotion.rs:126, from IdentityProvider::prepare_for_profile,
  orion-core/src/key_negotiation.rs:60-72) before every negotiation, and by trust_update::refresh (trust_update.rs:362).
- Orion's acceptance set is already implemented, but unused in production:
  gateway_identity.rs:122 `acceptable_pq_fingerprints(now_unix)`: empty if revoked; else [active] plus [next] only if
  `now_unix >= activation_at` (doc: "The next one only from `activation_at`: before that it is prepared, not served").
  `TrustStore::acceptable_gateway_fingerprints(now)` (orion-core/src/certificates.rs:~248) wraps it; the ONLY caller is
  a test (orion-core/src/certificates/tests.rs:653). grep: no production reader of it, nor of
  `gateway.next_gateway_certificate`/`next_gateway_tls_certificate` in Orion except the inventory (certificates.rs:~705,
  `status_targets` for revocation status), trust-update request fields (trust_update.rs:~140 uses ACTIVE fingerprints),
  and renewal/recovery which use `active_gateway_certificate.ml_dsa_87_public_key`
  (certificate_recovery.rs:456, certificate_renewal/exchange.rs:485).
- Also `in_overlap(now)` (gateway_identity.rs:~330) requires `published`, which Orion never sets, so it is a gateway-side helper.

### 2.5 Is `settings.gateway_pq_certificate` ever updated after enrollment?
- No production write. Grep for assignments: only tests/dryrun (orion-core/src/backend/dryrun.rs:518,
  certificate_inventory.rs 683-898 are inside `mod tests` starting l.410, vault tests, profile_import/validation.rs:217
  trims it only). `profile_import`, `enrollment_draft.rs`, `gateway_admin.rs` just copy it at import.
  `settings.gateway_ca_der` likewise never rewritten. The trust store's `active_gateway_*` is advanced on promotion but
  the profile `KeyNegotiationSettings.gateway_pq_certificate` / `gateway_ca_der` (config.rs:70-72) stay as at enrollment.
  Consequence (also with ROT l.2990-2995 "Orion ne supprime jamais l'ancien pin avant la fin du chevauchement" intent):
  after promotion at not_after, Orion would still pin the OLD leaf from settings => negotiation fails with
  `PqCertificateFingerprintMismatch` unless some code re-derives it from the store. Nothing does today.
  (ROT 16 table l.4433: "`orion-core::config` | ancres, pins actifs/suivants, compteurs persistants et anti-rollback".)

## 3. Does Orion learn the served leaf before signing its request?

NO. Message sequence (NEG 6.1 l.886-905, NEG 13 l.2261-2270):
  O -> H: {"type":"challenge_request","protocol_version":5}
  H -> O: {"type":"challenge","challenge":{protocol_version, server_challenge[32], gateway_wg_public_key, server_name,
           expires_in_secs:45}}
- aether struct crates/aether/src/key_negotiation/messages.rs:169-176:
  `pub struct KeyNegotiationChallenge { protocol_version: u16, server_challenge: [u8; SERVER_CHALLENGE_LEN],
   gateway_wg_public_key: String, server_name: String, expires_in_secs: u32 }` (deny_unknown_fields).
  `validate_against(expected_wg, expected_server_name)` (l.177-203) checks version, non-zero challenge, wg key, name;
  it contains NO fingerprint. Server fills it from `announced_identity()` (heliosd protocol.rs:8-16:
  wg_public_key + `gateway_pq_certificate.subject`; aether-key-negotiation/src/server.rs:458-466). NEG l.931-939: the
  challenge "n'est pas signé par la gateway" on purpose (DoS amplifier); ordering rationale.
  NEG 13 step 3 l.2269: "Orion vérifie que l'identité annoncée correspond à ce que son profil épingle."
- Request struct messages.rs:381-: KeyNegotiationRequest { protocol_version, server_challenge, transaction_id, mode,
  client_wg_public_key, gateway_wg_public_key, server_name, gateway_certificate_fingerprint: String, client_nonce,
  timestamp_unix, kem_public_key, static_psk_commitment } (NEG 7.1 table l.953-1002; l.974 "empreinte de la leaf PQ gateway
  exactement visée, active ou suivante autorisée"; l.982-984: "Helios les vérifie contre sa propre identité servie et Orion
  contre son état actif/suivant borné avant toute pose de slot").
  Orion fills it at crates/orion-core/src/key_negotiation.rs:395-398:
  `gateway_certificate_fingerprint: client.gateway_pq_certificate.fingerprint()` where
  `client.gateway_pq_certificate` comes from `settings.gateway_pq_certificate` (key_negotiation.rs:~586-592 in
  `prepare_for_profile_via`, l.581).
- Response struct messages.rs:528-: KeyNegotiationResponse {protocol_version, transaction_id, server_challenge,
  selected_mode, gateway_wg_public_key, client_wg_public_key, gateway_nonce, kem_ciphertext, confirmation_timeout_secs,
  psk_lifetime_secs}; AuthenticatedKeyNegotiationResponse {response, certificate: PqCertificate (the SERVED leaf),
  ml_dsa_87_signature} (messages.rs:316-322). The served leaf only appears here, AFTER the request.
- Response verification: messages.rs:341-374 `AuthenticatedKeyNegotiationResponse::verify(request, pinned_certificate,
  expected_subject, expected_gateway_wireguard_key, ca_pq_public_key, now)`: validate_for; chain under CA-PQ (or
  self-signed shape if issuer==subject); then
  `if self.certificate.fingerprint()? != pinned_certificate.fingerprint()? { return Err(PqCertificateFingerprintMismatch) }`
  (l.~366-368), then ML-DSA-87 signature over response||certificate. Orion call at key_negotiation.rs:447-456 passes
  `&client.gateway_pq_certificate` (the single pinned leaf), `client.gateway_ca_pq_public_key`.
  The same comparison exists in messages.rs:~279 (request.verify for the client cert) and ~789 (release/other).
- QUIC/TLS server certificate: does reveal which TLS leaf is served, but not the PQ leaf (see section 4). The PQ leaf is
  only inferable if the TLS leaf changes in the same transition.
- In a negotiation attempt, what Orion can observe about the served PQ leaf on failure: gateway answers a uniform
  `rejected` (NEG 5.3) and closes; no leaf is returned. Orion therefore cannot learn the served leaf from a rejection.

## 4. QUIC mTLS server certificate of the gateway

- Same slot as the PQ leaf at the gateway: identity.rs `load_served_identity` Candidate branch composes
  tls_certificate and pq_certificate from the SAME decision (next if present in the transition, else active); one load at
  process start; QUIC endpoint built from `identity.tls` (server.rs ~ `dual_stack_server_endpoint(port, &identity.tls,
  &client_cas)`, l.~121-125). So TLS and PQ switch together at the same restart; a transition may change TLS, PQ or both
  (ROT 6.1 l.1409-1411 "facultatif si TLS ne change pas"; ROT 0.2 l.55 "une transition peut remplacer TLS, PQ ou les deux
  atomiquement"). A restart/rollback flips both halves at once.
- TLS leaf is self-signed and pinned, not CA-chained (ROT 15 l.4381-4388 "La leaf TLS gateway reste auto-signée et
  épinglée ... l'ancien pin ne doit pas s'auto-autoriser"; NEG 3.3 l.470-476 "La gateway présente un certificat X.509
  auto-signé. Orion le vérifie avec le certificat public épinglé dans le profil et avec `server_name`").
- Orion pinning: `settings.gateway_ca_der` (config.rs:70-72 "DER gateway CA certificate encoded as base64"), decoded in
  `prepare_for_profile_via` (key_negotiation.rs:~590-593) -> `KeyNegotiationClient.gateway_ca`
  -> crates/aether-key-negotiation/src/endpoint.rs:~397-430 `client_config`: a rustls `RootCertStore::empty()` then
  `.add(CertificateDer::from(gateway_ca))`: exactly ONE root. No next TLS DER, no fallback list. The trust store's
  `next_gateway_tls_certificate` is never read to build the root store (grep: no use in orion-core prod code except inventory
  l.705 and seed l.281).
  => if a transition replaces the TLS leaf, once the gateway restarts on it, Orion's QUIC handshake fails at TLS
  (`invalid peer certificate`/`BadSignature`), before any challenge. orion-core/src/backend/negotiation.rs:51-67
  `is_terminal_negotiation_error` treats "invalid peer certificate", "BadSignature", "invalid certificate" as TERMINAL
  (no retry; comment l.43-50). If only PQ changes, TLS pin keeps working.
- The seed puts `gateway_ca_der` into trust store active_gateway_tls_certificate (trust_store.rs:~246-250), so
  `active_tls_fingerprint()` == fingerprint of that DER.
- Client-side TLS roots on the gateway side (client CAs) are a separate overlap (ROT 9.4 l.2824-2834: "l'ensemble des
  racines QUIC est lu au démarrage"), not relevant to server leaf.

## 5. Existing contract text for "gateway serves the next leaf while Orion targets the active one"

No normative rule found that says what Orion does on that mismatch (no retry / reject / fall back wording).
Relevant texts:
- NEG 7.1 l.974 and l.982-984 (field is "active ou suivante autorisée"; Orion checks "son état actif/suivant borné avant
  toute pose de slot") and NEG 13 step 7 l.2323-2328 ("l'autorisation de son empreinte dans l'état actif/suivant du
  profil"): define WHAT is acceptable on receipt, not how Orion picks which to target, nor what happens on mismatch.
- NEG 3.4 l.514-517: "Le profil épingle la CA déjà confirmée hors bande et conserve au plus une leaf gateway active et
  une suivante ... L'empreinte singulière d'une requête reste celle de la leaf exactement utilisée par cette transaction."
- NEG 5.3 l.847-870: gateway wrong target => `rejected`, uniform, connection closed; client cannot distinguish.
- ROT 4.1 l.1229-1233 (acceptance window), ROT 6.3 l.1472 ("overlap: Orion accepte les deux identités; la gateway sert
  normalement la nouvelle, mais peut redémarrer temporairement sur l'ancienne"), l.1539-1542 (`next_observed` only after a
  v5 commit signed by the new leaf + WG handshake; "n'autorise pas à supprimer l'ancienne avant `not_after`").
- ROT 11.1 end l.3035-3037: "la gateway ne sert jamais une leaf dont la transition n'est pas déjà publiée, et Orion ne
  supprime jamais l'ancien pin avant la fin du chevauchement."
- ROT 4.4 l.1335-1352 service rollback: gateway may present the old leaf in overlap; "Dans Orion, elle sélectionne
  localement une identité cliente" (client identity only, not gateway leaf).
- ROT 15 l.4364-4367: restart needed for gateway leaf.
- Searches for "chevauchement", "bascule", "suivant", "épinglage" in NEG: hits at l.246 (migration), l.514-517, l.974,
  l.983, l.2326-2327, l.2806 (no clock-based calendar: "La v5 n'embarque aucun calendrier de sécurité dépendant de
  l'horloge. Sa bascule ..."), l.2835; none specify retry-with-other-leaf. The only retry behavior in code:
  orion-core/src/backend/negotiation.rs:32 `KEY_NEGOTIATION_ATTEMPTS = 3`, loop at :202; each attempt re-runs
  `prepare_attempt` -> `prepare_for_profile` (so re-reads settings + trust store) and a `rejected`/other error is retried
  (after `KEY_NEGOTIATION_RETRY_DELAY`) unless `is_terminal_negotiation_error` (TLS/BadSignature/ActivationPending class).
  Note: a gateway `rejected` for wrong fingerprint currently surfaces as a generic error (retryable), a client-side
  `PqCertificateFingerprintMismatch` after the response arrives is "rendered" without "BadSignature" in its text, so
  also retryable (3 identical attempts) -- worth double-checking text of KeyNegotiationError::PqCertificateFingerprintMismatch.
- The ROTATION spec tolerance for client-side acceptance already exists in code as `acceptable_pq_fingerprints`
  (gateway_identity.rs:122) with the activation_at rule.

## 6. Handle on the trust store from the negotiation path today

- crates/orion-core/src/key_negotiation.rs:41-58 `trait IdentityProvider { async fn prepare_for_profile(&self,
  _profile: &ClientProfile) -> Result<()> /*default no-op*/; async fn load(&self, identity) -> Result<ClientIdentity> }`.
  Only the protected store impl overrides it (l.60-72): `crate::certificate_renewal::prepare_identity_for_connection(
  settings, self /*ProtectedIdentityStore*/, unix_time_now()?)`.
- `prepare_for_profile_via` (key_negotiation.rs:581): decodes `settings.gateway_ca_der`, `settings.gateway_pq_certificate`,
  `trust.ca_pq()` -> `gateway_ca_pq_public_key`; then l.623 `identities.prepare_for_profile(profile).await?` then
  `identities.load(&settings.identity)`; builds `KeyNegotiationClient{ gateway_ca, gateway_pq_certificate,
  gateway_ca_pq_public_key, ... }` (l.~633-650) and calls `prepare(...)`. The trust store is NOT passed; the negotiation
  `prepare` (l.~330-460) only sees `KeyNegotiationClient`. Entry points: `prepare_for_profile` (l.~540, OffTunnel) and
  `prepare_renewal_for_profile` (l.~560, InTunnel); called by orion-core/src/backend/negotiation.rs:525
  `prepare_attempt(profile, identities)`; also slot_renewal.rs:293 and controller.rs:254/333/454 hold
  `Arc<dyn IdentityProvider>`.
- The store handle pattern used by prepare_identity_for_connection (certificate_renewal/promotion.rs:126-161):
  `identities.load(identity)` -> `ClientIdentityBundle`, `crate::config::ClientConfig::path()` ->
  `open_identity_store(config.parent(), settings, &bundle)` (trust_store.rs:70) -> `TrustStore` with
  `.state()`, `.refresh(now)`, `.acceptable_gateway_fingerprints(now)` (certificates.rs:~248). `promote_local_identity_if_due`
  (promotion.rs:97) already opens the store, runs `promote_due`, i.e. `store.refresh(now)` (which promotes gateway
  next->active at not_after) before every negotiation. Another opener: trust_update.rs:362 `refresh` uses
  `ProtectedIdentityStore::for_current_user()`.
- orion-engine side: crates/orion-engine/src/service/connection.rs:40 `start_connection` clones `ClientProfile` from config
  (l.~60-75), captures `trust_settings = profile.key_negotiation.clone()` (l.113) and `trust_url` for the post-Up
  `spawn_trust_refresh` (connection.rs:17 import, l.185-197); the engine itself never touches TrustStore around
  negotiation; it hands `identities: Arc<dyn IdentityProvider>` to the controller (orion-core/backend/controller.rs:454).
  The `IdentityProvider` impl for the protected store is thus the existing hook where store access already occurs, but it
  returns `Result<()>` (no data). A design that needs the acceptable gateway fingerprints in `prepare_for_profile_via`
  would need either a new IdentityProvider method returning them (default for test/external providers), or opening the
  store directly there (as promotion.rs does), or enriching `ClientProfile`/`KeyNegotiationSettings` at prepare time.

## Key gaps in one list
1. Gateway serves exactly one leaf per process lifetime, switches only on heliosd restart (operator gesture) at/after
   activation_at; gateway matches request fingerprint by strict equality with the served leaf; mismatch => uniform `rejected`.
2. Orion receives no signal of the served leaf pre-request (challenge carries wg key + server_name only); the served PQ leaf is
   only in the response, after the request is signed with a fingerprint.
3. Orion trust store already holds active/next + activation_at/retire_active_at, with a ready `acceptable_pq_fingerprints(now)`
   (next only from activation_at), unused in prod. Next is installed only via trust update, which only runs after the tunnel is
   up (post first connect) and requires now < activation_at.
4. `settings.gateway_pq_certificate` and `gateway_ca_der` are never updated after enrollment; negotiation and QUIC roots use them
   only (one root). A TLS-leaf transition breaks QUIC handshake (terminal error) and post-promotion the PQ pin is stale.
5. During [activation_at, restart) gateway still serves old; after restart serves new; Orion cannot know which. Candidate
   strategies for Orion: target by TLS observation (only if TLS changes), try active then next (retry loop exists, 3
   attempts, but each failure is a uniform `rejected` and closes the connection, and a rate limit of 8 handshakes/IP/minute
   applies, NEG 13 step 2), or follow the contract's sentence (next only from activation_at).

## Addendum (verified)
- `KeyNegotiationError::PqCertificateFingerprintMismatch` text (crates/aether/src/key_negotiation/mod.rs:260-261):
  "PQ certificate does not match the admitted identity". It contains none of the strings in
  `is_terminal_negotiation_error` (backend/negotiation.rs:51-67), so a client-side leaf mismatch is retried 3 times
  (identically, same pinned leaf) before failing. A gateway-side `rejected` is likewise not terminal.
