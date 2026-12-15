# B60b T1 report (D-55 and the shared trust read of D-42)

Status: DONE_WITH_CONCERNS. Branch fix/formal-lot4 in ~/helios-wt/fix-formal-lot4.
Commits: c343dfa7 (feat, trust read + roots), 31b3bf19 (fix, clock window), 16dddec7 (docs, section 3.3 verbatim from design-v2 A.4).

## Final Rust shape (crates/orion-core/src/key_negotiation.rs)
- `IdentityProvider::gateway_trust(&self, profile: &ClientProfile, now_unix: u64) -> Result<Option<GatewayTrust>>`, default `Ok(None)`.
- `GatewayPair { tls_der: Vec<u8>, pq_certificate: PqCertificate }` (Debug, Clone, PartialEq, Eq).
- `GatewayTrust { pairs: Vec<GatewayPair>, ca_pq_public_key: Vec<u8>, transition_activation_at: Option<u64> }`.
  - `from_state(&GatewayCertificateState, now)`: revoked gives empty pairs; otherwise active pair, plus next pair `(next_tls.unwrap_or(active_tls), next_pq.unwrap_or(active_pq))` iff `state.next_is_acceptable(now)`. Errors if the state still holds an active whose `retire_active_at <= now` (read before promotion).
  - `tls_roots()` (deduplicated DER list), `clock_window_open(now)` (committed transition and `now < activation_at + GATEWAY_CLOCK_DRIFT_SECS` (30)).
- `GatewayTrustRevoked` (typed, terminal) and `GatewayRotationWindow { activation_at }` (typed marker added as anyhow context to a failed attempt inside the window).
- `resolve_gateway_pins(settings, trust, now)` (pub(crate)): `Some` gives roots = `tls_roots()`, pinned PQ = active pair PQ, CA-PQ = state's `current_ca_public_key`; settings are not even decoded. Empty pairs gives `GatewayTrustRevoked`. `None` gives today's settings pins.
- `KeyNegotiationClient.gateway_ca: Vec<u8>` became `gateway_tls_roots: Vec<Vec<u8>>` (tools/helios updated).
- aether: new `GatewayCertificateState::next_is_acceptable(now)` (not revoked, next epoch present, `now >= activation_at`); `acceptable_pq_fingerprints` now uses it (same behavior).
- aether-key-negotiation: `client_endpoint_on_socket(socket, identity, gateway_roots: Vec<Vec<u8>>)`; empty list gives `TransportError::InvalidCertificate`. `client_endpoint` (test helper) unchanged signature.

## Where it is read and threaded
- `prepare_for_profile_via`: `prepare_for_profile` (promotion), then `now = unix_time_now()`, `gateway_trust(profile, now)`, `resolve_gateway_pins`, then identity load, then `prepare(...)`; roots flow to `client_endpoint_on_socket`. Same path for off-tunnel and in-tunnel renewal. Any error from the trust read aborts the attempt (no settings fallback).
- `ProtectedIdentityStore::gateway_trust` -> `certificate_renewal::read_gateway_trust` (opens the identity-scoped store, `store.refresh(now)` = the gateway slot promotion and due revocations, then `GatewayTrust::from_state`). Returns `None` only when the profile has no trust block.
- `release_for_profile`/`attempt_release` do not call it (unchanged).
- Clock window: `is_terminal_negotiation_error` (backend/negotiation.rs): `GatewayTrustRevoked` anywhere in the chain is terminal; the three peer-certificate strings are not terminal when the error carries `GatewayRotationWindow`; every other terminal cause stays terminal. Marker is attached in `prepare_for_profile_via` after `prepare()` fails.

## Tests added (all passing)
- orion-core certificate_renewal/tests/gateway_trust.rs (9): active only; next pair from activation_at not before (activation_at-1/at); TLS-only pairing (next TLS + active PQ); PQ-only (shared TLS root deduplicated); not_after-1 / not_after / not_after+1 (retired leaves never returned after promotion); PQ-only promotion keeps TLS; revoked trusts nothing; read-before-promotion refused; clock window boundaries (+29 open, +30 closed).
- orion-core key_negotiation/tests/gateway_trust.rs (7), real QUIC loopback handshakes: provider None keeps the settings pin (right pin passes TLS, other pin refused); active pair alone authenticates while settings name another leaf; next TLS leaf refused before activation and accepted once listed; retired settings pin never unioned; revoked refuses before any identity load; unreadable state refuses before identity load; marker present only inside the window (4 cases); `resolve_gateway_pins` ignores garbage settings when a state exists.
- orion-core backend/negotiation/tests.rs (1): certificate refusal retried only with the marker; PKCS#8/TLS-config/no-cert stay terminal with it; revoked terminal; timeout retryable.
- orion-core key_negotiation/tests.rs: `ReleaseIdentity::gateway_trust` panics, so the existing release tests now prove release never reads trust.
- aether-key-negotiation tests/transport.rs (2): listed roots authenticate and an unlisted leaf is refused (real handshake); empty roots refused.
- Existing IdentityProvider fakes unchanged (default method).

## Failing-before evidence (mutation, then restored)
- activation check removed in `next_is_acceptable`: `the_next_pair_is_trusted_from_activation_at_and_not_before` fails.
- marker ignored in `is_terminal_negotiation_error`: `a_certificate_refusal_is_retried_only_inside_the_rotation_window` fails.
- settings pin unioned into roots: `the_settings_pin_is_never_unioned_with_the_state` and `the_pins_come_from_the_state_when_there_is_one` fail.
(The new API did not exist before, so the other tests could not compile pre-change.)

## Checks
- `fmt --all -- --check`: OK.
- clippy `-p orion-core -p aether-key-negotiation -p aether --all-targets -D warnings`, with and without `--all-features`: clean.
- `check --all-targets`: orion-engine, heliosd, helios (tools/helios): OK.
- tests: aether 394+5, orion-core --all-features 893, orion-engine 236, aether-key-negotiation 38, heliosd interop 5: all pass.
- Not run: full scripts/regression.sh, Windows build (CI only).

## Concerns / open points for T2
- T1 pins the targeted PQ to the ACTIVE pair's PQ (`pairs[0]`); PQ rotation (next PQ) is not targeted or verified yet: T2 (pair targeting, `verify` with targeted pair, `PendingChallenge` TLS accessor) must use `GatewayTrust.pairs` and `ca_pq_public_key`. Until T2, a gateway already serving the next PQ is refused at response verification.
- `ca_pq_public_key` now comes from the state (`current_ca_public_key`), not the profile trust block, when a state exists.
- `gateway_trust` re-opens the identity store (one extra bundle load/unseal) rather than sharing the opening of `prepare_for_profile` (the trait signature returns `()`): store.refresh is idempotent, same `now` semantics not shared (two `unix_time_now` calls differing by a second can only matter at an exact boundary, and the trust read does its own refresh at its own now).
- A revoked state is terminal; an unreadable state is retried like other preparation failures (3 attempts, 11 s apart) before refusing.
- Settings `gateway_ca_der`/`gateway_pq_certificate` stay stale after promotion (M-1, unchanged, record in the D-55 sheet).
- No version bumps, per instructions.
