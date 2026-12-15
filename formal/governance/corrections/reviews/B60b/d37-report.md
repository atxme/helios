# B60b T3 — D-37 report

Status: DONE_WITH_CONCERNS. Branch fix/formal-lot4, commits a278e5d5 (feat), 739ff020 (fix), e688a8b2 (docs). T1/T2 untouched.

## Where the fingerprint is recorded and compared
- `NegotiatedKey` (key_negotiation.rs) now carries `presented_client_pq_fingerprint`, computed in `prepare()` from the client PQ certificate it signs with (same bytes as `identity.pq_certificate` in `prepare_for_profile_via`; computing in `prepare` covers every caller).
- It reaches the receipt on every installation path: `commit_negotiated_slot` (initial/narrow negotiation) returns it, `ConfirmedAttempt` carries it for `repoint_to_candidate`, and `PendingRenewal::presented_client_pq_fingerprint` feeds `renew_slot`. `InstalledNegotiation.presented_client_pq: Option<String>` (None = unknown, never triggers).
- Compared in `VpnController::poll_renewal`: after the `receipt.expired` return and the `next_attempt` check, `due.or_else(identity_activation)`; the activation trigger is `RenewalTrigger::IdentityActivation`, same `renewal_path` / `start_renewal` / `renegotiate_on_narrow_link` as the others. No once flag.

## Cache
`presented_identity: std::sync::Mutex<PresentedIdentityCache>` in the controller (for_transaction, read_at as tokio Instant, fingerprint). `refresh_presented_identity()` runs before the receipt lock is taken for the decision; the lock is only held to read the profile when the cache is stale, never across the provider call. Fresh = read < 60 s ago AND made for the current receipt's transaction id (a renewal that replaced the receipt invalidates it, otherwise a reading older than the renewal would trigger a spurious second one). Provider None or Err -> fingerprint None -> trigger off (error only traced). No read when state != Up, receipt absent or expired.

## Provider method
`IdentityProvider::presented_client_pq_fingerprint(&self, profile, now_unix) -> Result<Option<String>>`, default Ok(None). `ProtectedIdentityStore`: `spawn_blocking` -> `certificate_renewal::presented_client_pq_fingerprint`: loads the served bundle; no trust block -> its fingerprint; else opens the trust store (same as `read_gateway_trust`) and applies `due_promotion` (predicate extracted from `promote_due`, now shared): due -> fingerprint of the sealed `<identity>-next` candidate (exactly what the promotion would make load return), otherwise the served one. Pure core `presented_after_due_promotion(state, served, now, candidate_loader)`. Never called by release.

## Tests (crates/orion-core/src/backend/tests/activation.rs, paused time, fake provider recording what each negotiation presents)
1 after-receipt commit: nothing when committed, one IdentityActivation renewal at activation presenting NEW; receipt built by `renew_slot` carries NEW; 3 further ticks, no trigger.
2 committed before: 5 minutes of nothing, one at activation.
3 failed renewal counted with future next_attempt; blocked inside back-off; retried (2nd start) once next_attempt passes.
4 expired (flag, and expiry discovered by the tick via byte limit): no trigger, no store read.
5 narrow link (MTU 1200): public port, no in-tunnel start, adapter stays mounted.
6 80 % due + activation: one start over three ticks.
7 Down at activation: no renewal, zero reads.
8 Failed -> Up: nothing while Failed, fires after recovery.
9 60 ticks of 5 s: 1..=5 reads; `disconnect` (release) adds none.
10 (certificate_renewal/tests/presented_identity.rs, needs --all-features): before/at/after activation_at, pending-only or half-committed next ignored, state unchanged, missing candidate = error; provider method None without settings, error on unreadable identity.
Also: `repoint_to_candidate` test asserts the receipt keeps the attempt's fingerprint.

## Mutation evidence (reverted)
- Trigger always None: tests 1, 2, 3, 5, 8 fail (5 failures).
- No retry after a failure (`failures > 0 -> None`): test 3 fails alone.
- Cache never fresh (read every tick): test 9 fails alone.

## Results
fmt --check ok. clippy -D warnings orion-core+orion-engine --all-targets, with and without --all-features: clean. check --all-targets heliosd and tools/helios: ok. Tests: orion-core 667 (default), 922 (--all-features), orion-engine 236: all pass.

## Contract / docs
V5 §12.3 list exactly as design-v2 B.6 (two items removed, rotation item replaced, paragraph added; punctuation fixed). Companion 2026-10-09 spec l.198-199 aligned (reconnexion, activation, 80 % MTU étroite).

## Open points
- `ProtectedIdentityStore` can only seal on Windows (DPAPI), so the real-store method could not be exercised on Linux: test 10 covers the logic through the pure function with a candidate loader, plus the provider's error/None paths. A Windows run is not done.
- Opening the trust store (`open_identity_store`) may seed on first open, as `read_gateway_trust` already does; "no write" holds for promotion and identities, not for that existing seeding.
- Note-in-sheet items of design-v2 B.6/B.7 (citation §12.4 -> §12.5, known limit of release without promotion) are not in this repo change; they belong to the formal sheet. Not done here.
- A reading up to 60 s old means the trigger can lag activation by up to a minute.
