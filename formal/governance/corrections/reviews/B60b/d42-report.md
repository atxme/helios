# B60b T2 report (D-42: target the gateway PQ leaf of the served pair, verify the pair)

Status: DONE_WITH_CONCERNS. Branch fix/formal-lot4 in ~/helios-wt/fix-formal-lot4.
Commits: 43d64369 (feat, accessor), 95c1a78e (fix, targeting + pair verification + CA-PQ anchors + M-4 tests), c8f553db (docs, section 13 step 7).
Not merged, not pushed, no version edits, no wire-format change.

## Final API shapes
- aether-key-negotiation: `PendingChallenge::gateway_tls_leaf(&self) -> Result<Vec<u8>, TransportError>` (DER of `connection.peer_identity()` leaf of ITS connection; `MissingPeerCertificate` otherwise). Also `pub use quinn::Endpoint` (orion-core needed to name the type across helper fns; no other new surface).
- aether:
  - `TargetedGatewayPair<'a> { tls_leaf_der: &[u8], pq_certificate: &PqCertificate, ca_pq_anchors: &[&[u8]] }` (Copy).
  - `AuthenticatedKeyNegotiationResponse::verify(&self, request, target: &TargetedGatewayPair, observed_tls_leaf_der: &[u8], expected_subject, expected_gateway_wireguard_key, now_unix)`. Order: `validate_for`; PQ chain (self-signed shape from `issuer == subject`, else under ANY anchor of `target.ca_pq_anchors`, first anchor's error stands, empty list = `MissingPqCertificateAnchor`); then (a) fingerprint(response leaf) == `request.gateway_certificate_fingerprint` AND (b) == fingerprint(target PQ leaf), else `PqCertificateFingerprintMismatch`; then (c) observed TLS leaf == target TLS leaf, else new `KeyNegotiationError::GatewayTlsLeafMismatch`; then the ML-DSA-87 signature.
  - The gateway side does not call `verify` (heliosd only builds responses with `authenticate_response`; only caller is orion-core). Unchanged.
- orion-core (crates/orion-core/src/key_negotiation.rs):
  - `GatewayTrust.ca_pq_public_key: Vec<u8>` became `ca_pq_anchors: Vec<Vec<u8>>` = `state.acceptable_anchors(now)` (current, plus next from `ca_activation_at`; fail closed as in T1, revoked still gives empty pairs).
  - `GatewayTargets` (pub): candidates (`Pairs(Vec<GatewayPair>)` from a trust state, or `EnrolmentPin(PqCertificate)`), anchors, preferred PQ fingerprint, memo key. Constructors `GatewayTargets::from_trust(&GatewayTrust, profile_name)` (empty pairs gives `GatewayTrustRevoked`) and `GatewayTargets::enrolment_pin(pq, Option<ca_pq>)`. Private `targets_for(observed_tls_leaf) -> Vec<Target>` returns the ordered pairs whose TLS leaf equals the observed one (error if none).
  - `KeyNegotiationClient`: `gateway_pq_certificate` and `gateway_ca_pq_public_key` replaced by `gateway_targets: GatewayTargets` (tools/helios adapted with `enrolment_pin`).
  - `resolve_gateway_pins(settings, trust, now, profile_name)`: `GatewayPins { tls_roots, targets, rotation_window }`.
  - `NegotiatedKey` carries the accepted PQ fingerprint and memo key; its commit is verified with the key of the pair that finally carried the request.

## Where targeting and switching live, and why
- Targeting: in `prepare`, after the race has produced the winning connection, from `pending.gateway_tls_leaf()` of that very `PendingChallenge` (the one `negotiate` consumes). One pair, or two sharing the TLS leaf (PQ-only rotation): memo PQ first, else the next pair, then the other.
- Immediate switch: INSIDE one attempt of `prepare` (loop: open connection + challenge, pick the first untried pair, send request; on typed `TransportError::Rejected(PublicError::Rejected)` with an untried pair left, open a NEW connection and challenge and target the other). Reasons: the gateway closes the connection after every `rejected`, so a new connection and challenge are needed anyway; the attempt loop (`negotiate_and_mount`) has no state between attempts and its 11 s sleep is generic, so switching there would need plumbing of a "refused" set through `prepare_for_profile` and a special case in the sleep. Nothing in `backend/negotiation.rs` changed.
- Budget: at most one request per pair per attempt, so an attempt costs at most 2 handshakes and the 3 attempts at most 6, under the gateway's 8 per identity per minute (attempts are 11 s apart). "Per sequence" is read as the switching sequence of one attempt; across attempts a pair that was refused is asked again, as every refusal is retried today. Open point if the owner wants a cross-attempt memory.
- Only the typed `rejected` switches. `Internal`, `Protocol`, timeouts, transport errors, and verification failures do not.
- Memo: `static ACCEPTED_PQ_BY_PROFILE` (process memory, keyed by `profile.name`), written only at the end of `NegotiatedKey::confirm()`, i.e. after `ClientSession::confirm` verified the commit signature. It only orders two candidates, never widens acceptance (a stale entry that matches no candidate is ignored).
- `None` trust: single settings pin, one candidate, no TLS matching (its TLS root is the pin, so the observed leaf is passed as the pair's), no memo write: today's behavior.

## Tests added
aether (tests.rs, 3 new + 4 adapted call sites):
- `a_response_leaf_other_than_the_targeted_one_is_refused`: served leaf vs request fingerprint; request names served but pair is another; pair served but request names another; matching passes.
- `a_tls_leaf_of_another_pair_is_refused`: mixed generation gives `GatewayTlsLeafMismatch`.
- `a_leaf_issued_by_the_next_ca_verifies_only_when_that_anchor_is_in_force`.
- Existing verify tests adapted (request now names the served leaf).
aether-key-negotiation (transport.rs): `a_pending_challenge_reports_the_tls_leaf_of_its_own_connection` (two gateways, each pending names its own leaf).
orion-core key_negotiation/tests/targeting.rs (11, real QUIC loopback gateway with real ML-DSA keys, honest rule "request must name the served leaf else rejected"):
- TLS-only rotation: active PQ named behind either TLS leaf; both rotated: only the served pair is named, one request; PQ-only: next first, immediate switch to active on `rejected` (elapsed asserted far below 11 s, 2 requests, commit verifies under the final pair key); PQ-only served on next: 1 request; memo: unconfirmed negotiations leave order unchanged, a verified commit makes the active leaf first; at most one request per pair when none is served; only `rejected` switches (`Internal`, `Protocol` do not); response with a leaf of another pair is refused with no switch; next CA-PQ anchor accepted only when listed; `None` trust keeps the single pin (one refused request, no switch); pure ordering/foreign-leaf unit test for `targets_for`.
orion-core certificate_renewal/tests/gateway_trust.rs (4 new): next CA-PQ anchor carried from `ca_activation_at` and not before (and promoted at its end); M-4: `read_gateway_trust` gives `None` for a profile without trust block, errors for empty/absent identity; `ProtectedIdentityStore::gateway_trust` gives `None` only without trust state, otherwise an error with context.
Release path: unchanged; `ReleaseIdentity::gateway_trust` still panics and the release tests still pass, proving release never reads the trust.
Not done: a paused-clock test of the 11 s (real QUIC under a paused clock would auto-advance the connect timeouts); the proof is structural (no sleep in `prepare`) plus the wall-clock bound. A test with two racing candidate addresses in `prepare` was not written; the accessor test plus the use of `pending` for both read and send cover it.

## Mutation evidence (each applied, test run, restored)
- aether: request-fingerprint check dropped: `a_response_leaf_other_than_the_targeted_one_is_refused` fails (first run of this mutation passed, which exposed a missing case; the third assertion was added, then it fails). TLS-leaf check dropped: `a_tls_leaf_of_another_pair_is_refused` fails. Pair-PQ check dropped: `a_response_leaf_other_than_...` fails. Only first anchor tried: `a_leaf_issued_by_the_next_ca_...` fails.
- orion-core: rejected never switches: 3 targeting tests fail; any error switches: `only_a_rejected_switches_the_target` fails; memo written before the commit: the memo test fails; observed TLS leaf ignored: 3 tests fail; memo ignored: 6 fail; refused pairs retried: 3 fail; anchors current only: `the_next_ca_pq_anchor_is_carried_...` fails; commit key not switched (`gateway_pq_public_key` empty): 3 fail.

## Checks (all in the worktree via scripts/wsl-cargo, CARGO_BUILD_JOBS=2)
- `fmt --all -- --check`: clean.
- clippy `-p orion-core -p aether-key-negotiation -p aether --all-targets -D warnings`, with and without `--all-features`: clean.
- `check --all-targets`: orion-engine, heliosd, helios: OK.
- tests: aether --all-features 645+5, aether 394+5, aether-key-negotiation 39, orion-core --all-features 908 (+1+2), orion-core default 658 (+2), orion-engine 236, heliosd interop 5: all pass.
- Not run: full scripts/regression.sh, Windows build (CI only), the fuzz workspace.

## Concerns / open points
- Contract wording: the sentence from design-v2 A.4 is inserted verbatim right after « l'autorisation de son empreinte dans l'état actif/suivant du profil », so the sentence now continues « sans attendre. et la signature ML-DSA-87 gateway. » (broken French: lowercase "et" after a period). Nothing else was changed as instructed; the owner should reflow it (e.g. move the clause after the signature phrase).
- Contract §13 step 7 still says « la `CA-PQ` épinglée » (singular), while the code accepts every anchor in force (current, next from `ca_activation_at`); not touched (not in the brief).
- "At most one try per pair per sequence" is implemented per attempt (see budget). Up to 6 handshakes over the 3 attempts when no authorised pair is served.
- The memo is per profile name and process-wide; a profile renamed or re-enrolled starts without it (harmless: it only orders candidates).
- Settings pins stay stale after promotion (T1 M-1/M-5), unchanged.
- T3 (D-37) not started. Interfaces for T3: none touched in poll_renewal/receipt; `GatewayTrust`/`GatewayTargets` are in key_negotiation.rs, and `NegotiatedKey::confirm` is the only memo writer.

## Fix round 1
- I-2: contract section 13 step 7 reflowed as in t2-review.md section 5 (original sentence restored, approved sentence after it). Commit docs(protocol): keep the response checks in one sentence.
- I-1: comment above the `prepare` loop now states the budget (2 handshakes per attempt, 6 per sequence, race losers charged, gateway enforces 8 per identity and source per minute, refusals deliberately not carried across attempts). Commit docs(orion-core): state the connection budget of the pair switch.
- Commands: `scripts/wsl-cargo fmt --all -- --check` clean; `scripts/wsl-cargo test -p orion-core --all-features key_negotiation`: 49 passed, 0 failed (+1 doc-adjacent test passed).
