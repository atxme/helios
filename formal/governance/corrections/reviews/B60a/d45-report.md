# D-45 report: enrollment leaves checked over their whole window

Status: done. Commit 98c7508a on fix/formal-lot3 (not pushed, not merged).

## Change (crates/astra-operator/src/signing/enrollment.rs, only file touched)
- TLS: `assert_client_leaf(&leaves.tls_certificate, leaf_validity.0, leaf_validity.1.saturating_sub(1))`.
  The end bound is exclusive (`assert_covers` refuses when `not_after <= until_unix`), and the leaf
  carries `not_after = leaf_validity.1`. Passing `leaf_validity.1` would reject every correct leaf.
  `saturating_sub` is used because clippy `arithmetic_side_effects` rejects `- 1`; it is exact here
  because the empty interval was refused earlier, so `leaf_validity.1 >= 1`.
- PQ: `verify(..., instant)` now runs for `leaf_validity.0` and `leaf_validity.1`, same arguments,
  same error mapping (`feuille PQ cliente : {error}`, unchanged). The PQ end bound is inclusive
  (`now_unix > not_after_unix` fails).
- Comments explain both bounds. No changes to crates/aether or other callers. No version edits.

## Tests
- No new test. Reason: `issue_tls_leaf` and `issue_pq_certificate` take `leaf_validity` directly, so the
  harness cannot inject a leaf with a shorter `not_after`; a rejection test would need production restructuring,
  which the brief excludes.
- Nominal: existing `accepted_leaves_certify_the_request_keys` (tests/enrollment.rs) and every `Domain::accept`
  call use LEAF_VALIDITY = (NOW, NOW + 365d) through the new checks.
- Exclusive end bound: existing `a_client_leaf_must_carry_client_auth_and_cover_its_whole_window`
  (crates/aether/src/certificates/x509.rs ~lines 676-692) already asserts `not_after - 1` accepts and
  `not_after` refuses. Cited, not duplicated.

## Verification
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p astra-operator`: all green (lib 405 passed; tests/enrollment 10 passed; other suites 7, 11, 22, 26, 28, 34, 30 passed; 0 failed).
- `scripts/wsl-cargo fmt --all -- --check`: exit 0.
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p astra-operator --all-targets -- -D warnings`: exit 0 (first attempt failed on `arithmetic_side_effects` for `- 1`, fixed as above).

## Note on gateway.rs (not changed)
`signing/gateway.rs` has the same single-instant pattern and was left untouched as instructed.

## Concerns
- The new end-of-window checks are defense in depth only; no current input yields a short leaf, so no behavior change for valid enrollments is expected, and no test observes the new rejection path.
