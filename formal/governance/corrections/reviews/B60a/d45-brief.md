# D-45 — check the issued enrollment leaves over their whole validity window

Repository worktree: ~/helios-wt/fix-formal-lot3 (branch fix/formal-lot3). Work only there.

## Why
This is a defense-in-depth hardening, not a contract fix (the record is closed as `pas_un_ecart`). In `crates/astra-operator/src/signing/enrollment.rs`, `accept_request` issues a client TLS leaf and a client PQ leaf whose validity it sets itself to `leaf_validity = (not_before, not_after)` (it already refuses `leaf_validity.1 <= leaf_validity.0`, line ~178). Right after issuing, it checks them — but only at the start instant:
- TLS: `assert_client_leaf(&leaves.tls_certificate, leaf_validity.0, leaf_validity.0)` (~line 243).
- PQ: `leaves.pq_certificate.verify(..., leaf_validity.0)` (~line 249), a single-instant check.

## Exact change
1. TLS: call `assert_client_leaf(&leaves.tls_certificate, leaf_validity.0, leaf_validity.1 - 1)`.
   Reason, to put in a short code comment: `assert_covers` (`crates/aether/src/certificates/x509.rs`, ~line 192) refuses when `not_after <= until_unix`, so its end bound is exclusive; the leaf carries exactly `not_after = leaf_validity.1`, so passing `leaf_validity.1` would reject every correctly issued leaf. `leaf_validity.1 - 1` cannot underflow because the empty interval was refused earlier.
2. PQ: keep the existing `verify(..., leaf_validity.0)` and add a second `verify` with the same arguments at `leaf_validity.1` (the PQ check's end bound is inclusive: `now_unix > not_after_unix` fails, in `crates/aether/src/key_negotiation/messages.rs` ~line 86). Map its error the same way (`GestureError::Anchors(format!("feuille PQ cliente : {error}"))` — this French string is user-facing operator text already used there; keep it identical).
3. Do not touch `crates/aether` or any other caller. `signing/gateway.rs` has the same single-instant pattern: do NOT change it; just mention it in your report.

## Tests (write first)
In `crates/astra-operator/tests/enrollment.rs` (or the in-file tests module if that is where `accept_request` is exercised with controllable leaves — look at the existing tests first and follow their style):
- A nominal test proving a normally issued enrollment is still accepted with the new end-of-window checks (the existing nominal tests may already prove this — if so, name them in the report and do not duplicate).
- A rejection test is only possible if a test can make the issuer produce a leaf whose `not_after` is shorter than `leaf_validity.1`. If the test harness cannot inject such a leaf without restructuring production code, do NOT restructure: say so in the report. In that case add a unit-level test in the test file showing that `assert_client_leaf(leaf, from, not_after - 1)` accepts and `assert_client_leaf(leaf, from, not_after)` refuses a leaf with that `not_after` — only if `crates/aether` tests don't already cover it (check `crates/aether/src/certificates/x509.rs` tests near lines 680-690 first; if covered, cite them instead of adding).

## Rules (root AGENTS.md)
- Code, comments, logs, commit messages in English (except the existing French operator string above). No `TODO`. Do not edit any version number. No CARGO_TARGET_DIR override.
- Build/test only through `scripts/wsl-cargo` from the worktree, e.g. `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p astra-operator`. Never run two cargo commands at once.
- Then `scripts/wsl-cargo fmt --all -- --check` and `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p astra-operator --all-targets -- -D warnings`.
- One commit: `fix(astra-operator): check issued enrollment leaves over their whole window`, body explaining the exclusive/inclusive bounds, ending with:
  `Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>`
- Do not dispatch subagents. Do not push. Do not merge.

## Report
Write it to ~/.cache/helios-formal/b60/d45-report.md: change, tests (new or cited), test run output summary, fmt/clippy, the gateway.rs note, commit SHA, concerns. Return only: status, commit SHA, one-line test summary.
