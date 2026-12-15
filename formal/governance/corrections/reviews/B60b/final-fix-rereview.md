# B60b final fix wave: scoped re-review

Reviewer: Opus (scoped re-review). Scope: `e688a8b2..6e77fdbe` on `fix/formal-lot4` (1 commit, 5 files, +202/-23).
Inputs read: final-review.md (I-1, m-4, m-7, triage rows T3 M3 and T3 M2), final-fix-brief.md, final-fix-report.md, final-fix-package.diff.
Source read for context: `promotion.rs` (`due_promotion`, `promote_due`, `prepare_identity_for_connection`, `rollback_to_previous`, `rollback_window`), `identity_store.rs` (`ProtectedIdentityRecord::{previous_status, served_at, promote, select_previous, retire_previous}`, `snapshot_at`, `load`), `identity_store/tests.rs`, `aether/.../state/client_identity.rs` (`stage`, `promote_if_due`, `revoke`), `certificates.rs::refresh`, `key_negotiation.rs` (`load`, `pq_leaf_fingerprint`, the receipt at :866), and `controller.rs` :940-1040.
I did not run cargo. Gate results are taken from the implementer's report.

## Verdicts

| Finding | Verdict |
| --- | --- |
| I-1: prediction ignores the service rollback | **ADDRESSED** |
| T3 M3: two fingerprint helpers | **ADDRESSED** |
| T3 M2: the glue must have its selector logic covered by a pure test | **ADDRESSED** (see N-2 for one residual gap) |
| m-4: `IdentityActivation` label | **ADDRESSED** |
| m-7: `let _ = current_private;` | **ADDRESSED** |

## I-1: equivalence trace

What negotiation presents: `prepare_identity_for_connection` runs `promote_due`, which does `promote_with_previous(identity, candidate, activation_at, retire_at)`, then `store.refresh`, then `retire_previous`. After that, `load` returns `record.served_at(now)`.

`record.promote` returns `Ok(false)` without touching `serve_previous` exactly when `current == candidate` and the previous slot carries `(activation_at, retire_at)`. It bails when the previous window differs and still overlaps.

The prediction's `applied` test checks that `previous_status.window == (activation_at, retire_at)` (from the slot or from the tombstone). When it holds, the prediction returns `snapshot_at(now).served`, which is the same `served_at(now)`.

Two invariants make the window test equivalent to the record's `current == candidate` test in every reachable state:

- `stage`/`stage_from_grant` refuse while `next.is_some()` (client_identity.rs:243, :311). A second renewal therefore cannot be committed during an overlap.
- `activation_at` is in the future at install. Two generations can therefore never share a signed window.

| State | Negotiation presents | Prediction | Equal |
| --- | --- | --- | --- |
| Before `activation_at` | `promote_due` takes the not-due branch; `served_at(now)` | `due_promotion` is None; `served` | yes |
| Due, not applied (no previous slot, or an older-window slot or tombstone) | promotes, `serve_previous=false`; candidate | window differs; candidate | yes |
| Applied, no rollback | `promote` is `Ok(false)`; `current` = new | applied; `served` = new | yes |
| Applied, rolled back (`rollback_to_previous` always runs `promote_due` first, so the slot exists) | `promote` is `Ok(false)` and `serve_previous` is kept; old | applied; `served` = old | yes (the I-1 loop is closed) |
| Rollback then a replayed promotion (each reconnect) | idempotent; old (pinned by `replaying_promotion_preserves_an_explicit_service_rollback`) | old | yes |
| At or after `retire_at`, state not yet refreshed, slot still present | `Ok(false)`, refresh drops `next`, retire; `current` = new | applied; `served_at` ignores the selector once the phase is Expired; new | yes |
| At or after `retire_at`, never promoted (offline through the whole overlap) | promotes then retires; new | candidate = new | yes |
| Second renewal, after the first overlap | old window ≠ new window, so it promotes; gen3 | window differs; candidate gen3 | yes |
| Revoked (`next` = None) | not-due branch; `served_at` | `served` | yes |

There is one theoretical mismatch: a tombstone with the same window while the trust state still lists `next`. It cannot be reached, because retirement runs only after a successful `refresh` at `retire_at` or later, and that refresh drops `next`. Even if it were reached, negotiation would fail closed in `promote` and no renewal would succeed, so the loop cannot recur.

A transient skew is possible at the `retire_at` boundary: the prediction uses the controller's `now_unix`, while `load` takes its own `unix_now()`. That gives at most one extra renewal, not a loop.

Conclusion: prediction equals presented identity in every state listed in the brief. The loop described in I-1 cannot recur.

On coverage, the controller test `a_rollback_during_the_overlap_triggers_at_most_one_renewal` is the test the final review asked for in (b): it pins the controller side given a provider that predicts the selector. It is not a regression test for I-1, because its fake provider encodes the answer. The selector logic is pinned by `a_rollback_selected_during_the_overlap_predicts_the_outgoing_identity`, which the implementer showed red before the fix and green after. The record-level composition is pinned by the existing `identity_store/tests.rs` (`served_at` after `select_previous`, and the replay that keeps the rollback). Together this is sufficient. The controller test is not wrong, only under-documented (N-1).

## T3 M3

`fingerprint_of_bundle` (promotion.rs:237-245) now runs `STANDARD.decode(pq_certificate.trim())` and then `key_negotiation::pq_leaf_fingerprint`. That is byte for byte the receipt pipeline: `load` at key_negotiation.rs:504-506, then `pq_leaf_fingerprint(&client.client_pq_certificate)` at :866. Both call sites use the one helper. The agreement test is now partly tautological, but it remains a useful drift guard.

## m-4

"changement de l'identité cliente présentée" is correct French and true for both causes. It reads well in both log formats: "renouvellement … déclenché (changement de l'identité cliente présentée)" at slot_renewal.rs:318 and controller.rs:1117. The variant doc was updated, and the only assertion (activation.rs:154) was updated. The one remaining old wording is in a design spec under `docs/` (out of scope by rule; it is not a label).

## m-7

`(_, current_public)` at targeting.rs:601. The statement is gone, and so is the binding and its use. There is no parameter involved and no warning (clippy is reported green).

## New findings

Critical: none. Important: none.

- **N-1 (Minor).** The controller test cannot fail on I-1, and its doc does not say so.
  - Where: `crates/orion-core/src/backend/tests/activation.rs:212-216`.
  - What happens: the doc comment presents the test as proof that a rollback does not loop. That holds only because `ActivationProvider::would_present` encodes `!rolled_back`. A future change that breaks the real selector would leave it green.
  - Suggestion: add one sentence saying that the test pins the controller given a provider that follows the record, and that the selector itself is pinned by `presented_identity.rs::a_rollback_selected_during_the_overlap_predicts_the_outgoing_identity`. Renaming is not necessary.
- **N-2 (Minor, coverage).** The pure test builds `IdentitySnapshot` by hand.
  - Where: `crates/orion-core/src/certificate_renewal/tests/presented_identity.rs:92`, `applied_record`.
  - What happens: the helper restates the record's rules (phase, `selected`, served choice). No case covers a previous slot (or tombstone) from an *earlier* window, which is the second-renewal state and must yield the candidate.
  - The real logic handles that case: both bounds are compared. This gap is optional and does not block the merge.
  - Suggestion: add one assertion with a `previous` window of `(NOW - 7_200, NOW - 3_600)` at `ACTIVATION_AT + 60`, expecting the candidate.
- **N-3 (nit).** Some wording was not updated with the change.
  - Stale comments: `controller.rs:951` still says "a renewed client identity that became the one presented", and `promotion.rs:170-176` still describes only the activation case. Neither mentions the rollback the trigger now also covers.
  - Repeated message: `promotion.rs:243` uses the same context string, "decoding the client PQ certificate", for a base64 failure that `pq_leaf_fingerprint` (key_negotiation.rs:875) uses for a JSON failure. The inner error still tells the two apart.

## Merge

**Merge: yes.** All five items are addressed, and the fix introduces no Critical or Important defect. N-1 to N-3 are optional polish. The pre-merge condition from the final review still applies: a green full `scripts/regression.sh` on the final head, plus Windows CI for the DPAPI glue.

Counts: Critical 0, Important 0, Minor 2, nit 1.
