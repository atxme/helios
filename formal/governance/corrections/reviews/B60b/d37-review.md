# B60b T3 (D-37) review

Reviewed: commits a278e5d5, 739ff020, e688a8b2 on fix/formal-lot4, via the review package and a read of the worktree. No suite re-run.

## Verdicts
- Spec compliance: ✅
- Quality: Approved (minor findings only)

Findings: Critical 0, Important 0, Minor 5.

## Checks against the brief
1. Receipt fingerprint: ✅. `NegotiatedKey.presented_client_pq_fingerprint` is computed in `prepare()` from the exact `client_pq_certificate` bytes it signs with, after `prepare_for_profile` and `load` (key_negotiation.rs `prepare_for_profile_via` ~1198-1221). It is not re-read later. The three `InstalledNegotiation::posed` call sites all set it: `negotiate_and_mount` (initial, narrow link and handshake-ageing recovery all go through `commit_negotiated_slot`), `renew_slot` (via `PendingRenewal`), and `repoint_to_candidate` (via `ConfirmedAttempt`). `None` (unknown) never triggers.
2. Provider method: ✅. Default `Ok(None)`. The store implementation uses `spawn_blocking`. `due_promotion` is the predicate extracted from `promote_due` and shared by both, so the rule cannot drift. It only calls `identities.load` and `open_identity_store`, with no promotion or write. A pending-only or half-committed next is ignored (`next && activation_at && retire_active_at` all required). The candidate loaded is `candidate_identity_of(identity)`, which is what `promote_due` loads. `release_for_profile` and `release_receipt` do not call it.
3. `poll_renewal`: ✅. The order is state Up, `expired` return, handshake-ageing return, `next_attempt` check, then `due.or_else(identity_activation)`. The path comes from `renewal_path(tunnel_mtu, profile)`. `start_renewal` and `renegotiate_on_narrow_link` keep the `renewing` guard. There is no once flag. After a success the new receipt carries the new fingerprint and a new transaction id, so the trigger stops. `Failed -> Up` works because the check is a controller tick. Down does nothing and does not read the store. A `None` provider (no provider, or `Ok(None)`) gives `fingerprint = None`, so the trigger is off.
4. Cache: ✅ with remarks.
   - The cache is `std::sync::Mutex` and is never held across an await. The provider call runs with no lock held. Lock order is `installed` then `cache`, the same in both functions, so no deadlock.
   - Staleness is keyed on the receipt's transaction id. A reading taken for the old receipt can never be compared with the new receipt's fingerprint. A reading in flight during a renewal is stored under the old id and is discarded on the next tick. I found no race where a stale cache causes a needless renewal right after a success. The trigger cannot flap: both sides are monotonic (store state against a recorded fingerprint).
   - After a renewal replaces the receipt, one immediate re-read happens (a different id), which can be less than 60 s after the previous read. The cost is negligible and bounded to one read per receipt change.
   - A trigger lag of at most 60 s plus one tick after `activation_at` is acceptable. The gateway admits the new pair from `activation_at` for the whole rotation window, and §12.3 gives no latency bound.
   - Reads are skipped when the state is not Up, the receipt is absent or expired, and with no provider.
5. Pure function vs store: ✅. `presented_client_pq_fingerprint` (store glue) calls `presented_after_due_promotion`, which is the only prediction code. It calls `due_promotion`, the same predicate as `promote_due`. There is no duplicate logic. The remaining untested glue is `load` + `open_identity_store` + the candidate loader closure (see "Cannot verify"). The leaf is fingerprinted in two places, `pq_leaf_fingerprint` (raw JSON bytes, negotiation side) and `fingerprint_of_bundle` (base64 bundle, prediction side). Both end in `PqCertificate::fingerprint()`. A drift would need a change to the base64/JSON decoding of the sealed bundle, which both sides already share through the store (Minor M3).
6. Contract: ✅. In §12.3 the two items are removed, the rotation item is replaced by the exact brief text, the paragraph with the `[§12.5](#125-redémarrage-de-la-gateway)` link is added, and the list punctuation is valid (`;` ... `;` ... `.`). Nothing else changed (hunk limited to the list). The companion spec l.198-199 is aligned and limited to that bullet.
7. Tests: see below.
8. Quality: English comments, no TODO or dead code, conventional commits, each with the Sonnet 5.5 trailer. T1/T2 files are not touched: the diff stat shows only controller, negotiation, renewal, slot_renewal, tests, certificate_renewal promotion, key_negotiation and the two docs.

## Tests
- 1: proves a single trigger at activation, the fake presents NEW on the renewal (`presented` recorded by `prepare_for_profile`), and no further trigger once the receipt carries NEW. The "new receipt carries it" half goes through `renew_slot` with a hand-built `FakePending(presented: NEW)` and a manual install. The controller-run renewal itself fails (the fake `load` bails), so the chain `NegotiatedKey -> PendingRenewal -> receipt` is not exercised end to end. See M1.
- 2 and 4: correct. 4 covers both a set flag and expiry found by the tick, and checks zero reads.
- 3: the failure is counted, the tick stays blocked inside the back-off, and a retry runs after `next_attempt`. Mutation evidence is credible.
- 5: public port (`port public` log line once, no in-tunnel start, state Connecting, adapter mounted).
- 6: a single start over three ticks. No mutation requested; the guard is `renewing` plus the back-off.
- 7 and 8: correct. 8 asserts nothing while Failed, then a trigger after Up.
- 9: 60 ticks of 5 s in virtual time, 1 to 5 reads. A "never fresh" mutation fails it. `disconnect` reaches `release_for_profile`, which calls the fake `load` (negative evidence valid because the profile has `heliosd_url` and negotiates), adding no new-method read.
- 10: covers before, at and after activation_at, pending-only, half-committed, state unchanged, and a missing candidate (an error, not a guess). It runs through the pure function (M2).
- Time: all the controller tests use `start_paused`. `next_attempt` is a `std::time::Instant` (unaffected by `tokio::time::advance`), which is why tests 3 and 6 set or depend on it explicitly; this is handled correctly.

## Findings
### Critical
None.
### Important
None.
### Minor
- M1 `crates/orion-core/src/backend/tests/activation.rs` (test 1, ~l.175-200): the receipt installed after the activation renewal is built by calling `renew_slot` with a hand-written `FakePending` instead of by the controller-run renewal. A regression in the `NegotiatedKey::presented_client_pq_fingerprint` plumbing would not be caught here. A one-line unit test on `NegotiatedKey` or on `prepare` would close it (not required).
- M2 `crates/orion-core/src/certificate_renewal/promotion.rs:~176-200` (`presented_client_pq_fingerprint`): the glue between `load`, `open_identity_store` and the closure is unexercised on Linux (DPAPI). Acknowledged by the implementer.
- M3 `key_negotiation.rs` `pq_leaf_fingerprint` and `promotion.rs` `fingerprint_of_bundle`: two small leaf-fingerprint helpers over different encodings. Acceptable; a comment pointing at each other would prevent drift.
- M4 `backend/tests/activation.rs` test 6: the "single renewal" check has no mutation evidence, and `{poll, poll}` relies on the spawned task having set `renewing`. It is deterministic here, but it would not catch a missing guard if the renewal task finished instantly. Optional.
- M5 `controller.rs` `refresh_presented_identity`: the `warn` on a read error is emitted at most once a minute for as long as the store is unreadable. Acceptable, and consistent with "not a tunnel fault".

## Required changes
None.

## ⚠️ Cannot verify from diff
- The real `ProtectedIdentityStore` method end to end (sealing exists on Windows only, no Windows run done).
- That clippy with and without `--all-features`, fmt, the `check --all-targets` for heliosd and tools/helios, and the test counts reported by the implementer are green (not re-run).
- The reported mutation results (trigger always None, no retry, cache never fresh) were not replayed; they are consistent with the test code.
- `open_identity_store` may seed on first open (existing behaviour of `read_gateway_trust`): "no write" holds for promotion and identities only, as the implementer notes.
- The formal-sheet items (B.6 note about §12.4 vs §12.5, B.7 known limit of release without promotion, I-10) are outside this repo change and not in the diff.
