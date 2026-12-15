# B60b final whole-branch review (T1 D-55, T2 D-42, T3 D-37)

Reviewer: Opus, final cross-task review. Scope: `728e3c9f..e688a8b2` on `fix/formal-lot4` (11 commits, 28 files, +3540/-209). I read the whole package diff, design-v2, design-review, the three task reviews and the re-review, and the ledger. I also read the worktree where the diff alone was not enough: `identity_store.rs`, `promotion.rs`, `certificates.rs::refresh`, `controller.rs`, `negotiation.rs`, the release path, ROTATION-CERTIFICATS §3.2/§4.1/§11, NEGOCIATION §4.5/§12.3/§13, ADR-005 and AGENTS.md. No code was edited and no cargo was run. The full regression is still running (`regression.log` stops after fmt and the web build).

## Verdict

**Ready with fixes.** There is one Important defect: T3's prediction ignores the client service rollback, which produces an unbounded renewal loop. It must be fixed before merge. There is nothing Critical. Each task does what it set out to do, and the cross-task composition is sound. There is no wire change, no widened acceptance, and the release path is untouched.

Counts: Critical 0, Important 1, Minor 7.

## Cross-task checks (focus list)

| Check | Result |
| --- | --- |
| One `now` and one trust snapshot across roots, targeting and verify | Roots, pairs, anchors and the clock window all come from one `now_unix` and one `GatewayTrust` (`key_negotiation.rs:1202-1208`). The snapshot is taken after `prepare_for_profile`. `verify` takes a later clock (`key_negotiation.rs:824`) for PQ validity only. This is bounded and conservative for expiry; see m-1. |
| Mixed generations (AGENTS.md "Identity, trust and crypto") | Holds. `targets_for` keeps only pairs whose TLS leaf equals the observed leaf (`key_negotiation.rs:309`), and `verify` requires the served PQ leaf to equal both the request fingerprint and the target's PQ leaf (`messages.rs:366-416`). The served (TLS, PQ) is always one state pair. Check (c) is vacuous in Orion's use (T2 m-1), and that is harmless. |
| Fail closed / no union with the settings | Holds. `Some(trust)` returns before the settings are decoded. A revoked state gives `GatewayTrustRevoked`, which is terminal and fires before `load`. A read error aborts before `load`. Only `Ok(None)` uses the enrolment pins. |
| T3 renewal through T1/T2 preparation during a gateway rotation | Composes. The in-tunnel renewal goes through `prepare_for_profile_via` (same pins as the public path), promotes the client identity first, then reads trust at one instant and targets the served pair. In a PQ-only overlap it switches on `rejected` inside the attempt. A failure only sets `next_attempt` (1/2/4/8/15 min, `RETRY_CEILING` = 15 min, as §12.3 now says). The narrow-link path goes through `negotiate_and_mount`, so the T1 clock window and terminal classification apply there too (`prepare_attempt` adds no context, so the top-level `downcast_ref` works). A revoked gateway makes the D-37 trigger retry on back-off without dialling, the same as the 80 % trigger. |
| Release path | Unchanged: `attempt_release` (`key_negotiation.rs:1324`) loads and signs only, inside the 2 s `RELEASE_TIMEOUT`, with no `gateway_trust` and no `presented_client_pq_fingerprint`. Tests prove it: `ReleaseIdentity::gateway_trust` panics, and T3 test 9 counts reads across `disconnect`. |
| Wire format | Unchanged. The request still names `gateway_certificate_fingerprint`, and the gateway side is untouched. Only library APIs changed (`verify`, `client_endpoint_on_socket`, `KeyNegotiationClient`). Their callers are adapted (`tools/helios`), and the fuzz targets and heliosd interop do not use the changed signatures. |
| Widened acceptance | None. The next TLS/PQ leaves are admitted only from `activation_at` (ROT §4.1, §3.2 "au plus deux leafs"). The next CA-PQ anchor is admitted only from `ca_activation_at`. The clock window only changes retry, never acceptance. Settings pins are never unioned. A revoked state is now refused where it used to fall back to the pins, which is a tightening. |
| Contract edits | §3.3, §13 step 7 and §12.3 agree with each other and with ROT §3.2, §4.1 and §11.1-11.2 (TLS roots = active, plus next from `activation_at`; response bound to the targeted pair; activation renewal). §4.5's ±30 s matches `GATEWAY_CLOCK_DRIFT_SECS`. ADR-005 does not enumerate triggers or TLS pins in a way that conflicts. Some precision gaps remain for the owner (m-3). |
| Tests | Real QUIC loopback for roots, the accessor and targeting. Paused time for all D-37 controller tests. Two wall-clock bounds have generous margins (m-5). Memo isolation by unique profile names is correct. |
| Leftovers | None of `/home/…`, TODO/FIXME/XXX, `dbg!`, `println!`/`eprintln!` in the diff. Conventional commits with trailers. |

## Findings

### Critical

None.

### Important

**I-1. The D-37 prediction ignores the client service rollback, which gives an unbounded renewal loop during the overlap.**
`crates/orion-core/src/certificate_renewal/promotion.rs:175-221` (`presented_client_pq_fingerprint`, `presented_after_due_promotion`), consumed at `crates/orion-core/src/backend/controller.rs:955` and `:979-997`.

How the code behaves:

- Between `activation_at` and `retire_active_at`, `state.certificates.next` stays in the trust state: `certificates.promote_if_due` acts only at `retire_at`. So `due_promotion` is `Some` for the whole overlap, and the prediction always answers with the `-next` candidate (NEW).
- `rollback_to_previous` is a user action reachable in production (`orion-engine/src/service/certificates.rs:387`, `CertificateAction::RollbackToPrevious`, ROT §4.4). It sets `serve_previous = true` in the sealed record and never touches the trust state.
- After that, every negotiation presents OLD:
  - `promote_due` → `record.promote` sees `current == candidate` and returns `Ok(false)` (`identity_store.rs` `promote`), so `serve_previous` stays set.
  - `load` → `served_at` returns the previous bundle.

The resulting loop: the receipt records OLD while the prediction says NEW. `identity_activation` fires, the renewal presents OLD and succeeds, and the new receipt resets `failures`/`next_attempt` while still recording OLD. A new transaction id makes the cache stale, so the next tick re-reads, gets NEW ≠ OLD, and fires again. This repeats at every poll tick (`HANDSHAKE_POLL_INTERVAL`), for up to the whole overlap (≤ 30 days) or until the user ends the rollback.

- Each iteration is a full ML-KEM/ML-DSA transaction charged to the gateway's 8 per identity per minute.
- On a narrow link, each iteration is a public-port renegotiation that sets the state to `Connecting` with a cut of a few seconds.

The same happens if the user rolls back and then reconnects. This is not a security issue: nothing extra is accepted. It is an availability and load defect, and it breaks design-v2 B.2, which defines the prediction as "l'identité qui serait présentée à `now`".

Fix required: the prediction must equal what `prepare_for_profile` followed by `load` would present, service selector included.

- Return the candidate only when the due promotion has **not yet been applied** to the sealed record.
- Once it has been applied (record `current` == candidate, or equivalently `snapshot_at` shows a previous slot for this window), return the served bundle of `snapshot_at(identity, now)`, which honours `serve_previous`.

Tests to add:

- (a) pure function: a rollback selected during the overlap predicts OLD, and after `available_until` it predicts NEW.
- (b) controller: after a rollback, a receipt recording OLD with a provider predicting OLD triggers nothing over several ticks.

After the fix, a rollback made while the receipt recorded NEW triggers exactly one renewal, which then presents OLD. That is acceptable; see m-4 for its label.

### Minor

- **m-1. One snapshot `now`, but a later `now` in `verify`.**
  - Where: `key_negotiation.rs:1202` (snapshot) and `:824` (`verify`).
  - Design-v2 A.1 and design-review I-6 asked for one `now` for the roots, the pin and the chain check. The T1 review asked T2 to reuse it, and T2 did not.
  - Effect: a pair retiring during an attempt stays targetable for at most that attempt (≤ 2 × the open + challenge + response timeouts). PQ validity is checked at the later, stricter instant.
  - Action: record it as a known limit in the D-55 fiche. No code change is required.
- **m-2. Design deviation with no ruling line: two store unseals per attempt, and a sync unseal in async code.**
  - Design-v2 A.1 said "même ouverture de magasin, un seul déchiffrement". T1 reads the store twice per attempt (`prepare_for_profile`, then `gateway_trust`); the T1 review accepted this, but the ledger has no "Ruling:" line for it.
  - `ProtectedIdentityStore::gateway_trust` (`key_negotiation.rs:450`) unseals synchronously inside an async fn, while T3's `presented_client_pq_fingerprint`, in the same impl, uses `spawn_blocking`.
  - Action: add a ruling line to the ledger. A known limit is acceptable.
- **m-3. Contract precision for the owner's next contract pass (all of it owner-approved text).**
  1. §3.3 (`NEGOCIATION-DE-CLE-V5.md:470-480`) no longer says what a profile **without** a trust block verifies against. The code keeps the enrolment pin there, as design A.1 allows. Yet "Orion ne retombe jamais sur le certificat d'enrôlement" can be read as forbidding that path.
  2. §13 step 7 (`:2331-2343`) says "d'abord la dernière acceptée". It does not give the default when nothing has been accepted yet (the code tries next first), and it does not say that the memory lives in the process only.
  3. "sous la `CA-PQ` épinglée" is still singular (T2 m-5).

  Batch all three into one owner pass and note them in the D-42 and D-55 fiches.
- **m-4. The `IdentityActivation` label is narrower than the trigger.** The trigger is "presented identity differs from the receipt". After the I-1 fix it also fires once after a service rollback, and the log then says "activation d'une identité cliente renouvelée" (`renewal.rs` `describe`). Either accept this and say so in the D-37 fiche, or generalise the wording.
- **m-5. Wall-clock margins in tests.**
  - `a_certificate_refusal_is_flagged_only_inside_the_clock_window` (`key_negotiation/tests/gateway_trust.rs`) uses `activation_at = now - 5`, which leaves a 25 s margin before the window closes.
  - The `< 5 s` bound in `a_pq_only_rotation_names_the_next_leaf_first_…` (`targeting.rs`) is also wall-clock.
  - Both margins are generous even under the 2-job regression. Acceptable; if either ever flakes, widen the first to `now - 1`.
- **m-6. Formal-side companions are not in this branch.** These belong to step 5 on the dedicated formal branch, not to this code branch:
  - SPEC-STATE TR-A07 / `state.yaml` (D-37, D-53)
  - AMB-24 (AUD-05), which becomes moot
  - a mention of the activation renegotiation in ROT §11.2 step 9
  - fiche notes: D-55 (T1 M-1, M-5, m-1 above); D-37 (the §12.4→§12.5 citation note, and the release-without-promotion limit, design-v2 B.7 / design-review I-10)
- **m-7. Leftover statement.** `targeting.rs:603` still has `let _ = current_private;` (T2 m-7). It is trivial and can go into the I-1 round.

## Triage of the ledger's deferred minors and rulings

| Item | Disposition |
| --- | --- |
| Ruling T1 I-1 (CA-PQ anchors → T2) | **Resolved in T2.** `from_state` carries `acceptable_anchors(now)`, `verify` tries each anchor, and both the unit tests and the QUIC tests cover it. |
| Ruling T1 M-4 (read_gateway_trust branches → T2) | **Resolved in T2** (certificate_renewal `gateway_trust.rs` tests). |
| T1 M-1 (unpromotable retired state) | Known limit. It cannot be reached under ROT §3.2 (`retire_active_at` exists only with the next slot), and the code fails closed. Put it in the D-55 fiche. |
| T1 M-2 (sync I/O) | Known limit; see m-2. |
| T1 M-3 (string classification) | Known limit. The window excuse is bounded to 3 attempts. |
| T1 M-5 (stale settings pins) | Known limit (D-55 fiche); never used while a state exists. |
| Ruling T2 I-1 (switch once per pair **per attempt**) | Agree. It matches the contract text ("puis l'autre, sur `rejected`, sans attendre"), and the budget is documented in code (`key_negotiation.rs` above `:721`) and in the commit. Keep the owner informed, as the ledger says. |
| T2 m-1 ((c) vacuous by construction) | Can stay; a doc note is optional. |
| T2 m-2 (`refused` keyed by PQ only) | Can stay. The failure is retryable and has no security effect. |
| T2 m-3 (wall-clock comment) | Effectively addressed by the in-test comment; can stay. |
| T2 m-4 (no race test) | Can stay; holds by construction (the same `pending` is read and sent). |
| T2 m-5 (CA-PQ singular) | Owner contract pass; see m-3. |
| T2 m-6 (commit granularity) | Can stay. |
| T2 m-7 (`let _`) | Can stay; fold into the I-1 round if convenient. |
| T3 M1 (receipt not end-to-end) | Can stay. The plumbing is type-checked through `NegotiatedKey`, `PendingRenewal` and `ConfirmedAttempt`. |
| T3 M2 (store glue on Linux) | Can stay; Windows CI only. The I-1 fix touches this glue, so its new pure-function test must cover the selector logic. |
| T3 M3 (two fingerprint helpers) | Can stay. I checked that both run the same pipeline (`base64 decode(trim)` → `serde_json` → `PqCertificate::fingerprint`). A drift would cause the same loop as I-1, so a cross-reference comment or a shared helper is recommended during the I-1 round. |
| T3 M4 (test 6 mutation) | Can stay. |
| T3 M5 (warn once a minute) | Can stay. |
| Ruling: Sonnet implementers | Process only; no merge impact. |

## Fixes required before merge

1. **I-1:** make `presented_client_pq_fingerprint` / `presented_after_due_promotion` follow the sealed record's service selection. Return the candidate only while the due promotion has not been applied; otherwise return `snapshot_at(…).served`. Add the two tests described under I-1 (pure function with a rollback selected during the overlap; controller showing no repeated trigger after a rollback).
2. Green full `scripts/regression.sh` on the final head: clippy with and without `--all-features`, plus the tests. Windows is measurable only by CI (DPAPI glue, T3 M2).

Everything else is a known limit or formal-side bookkeeping (m-2 ruling line, m-3 owner pass, m-6 fiches), which can follow the merge into the dedicated branch.
