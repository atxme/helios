# D-45 review (commit 98c7508a, fix/formal-lot3)

Spec compliance: ✅
Quality: Approved

## Findings
Critical: none.
Important: none.

Minor:
1. crates/astra-operator/tests/enrollment.rs:374-395 `accepted_leaves_certify_the_request_keys` still asserts the TLS leaf only over [NOW, NOW+86400] and the PQ leaf at NOW. It is not what covers the new bounds (see check 2); the end-to-end coverage comes from every `Domain::accept` call. No action needed, informational.
2. enrollment.rs:243-247 comment: "`leaf_validity.1 >= 1`" is correct (`.1 > .0 >= 0`, guarded at line 178) but could say "greater than leaf_validity.0" more directly. Cosmetic.
3. `saturating_sub` instead of `- 1` is forced by clippy `arithmetic_side_effects` (reported). It is exact here, so no behaviour impact; the comment says so.

## Checks
1. No correct leaf is rejected. TLS: `issue_tls_leaf` sets `not_before/not_after` from `validity.0/.1` through `to_offset_date_time` (signing/mod.rs:231-232, whole seconds, no rounding). `inspect` reads `not_after` back as the same integer, so `assert_covers` gets `not_after = .1 > .1 - 1`: accepted. `.0` is `not_before <= from`: accepted. PQ: `not_before_unix = .0`, `not_after_unix = .1` (enrollment.rs:227-228). `verify` fails only on `not_before > now` or `now > not_after`, so both `.0` and `.1` pass. The `not_after <= not_before` clause is already excluded by line 178. Underflow impossible: `.1 > .0 >= 0` gives `.1 >= 1`, and saturating_sub is used anyway.
2. The claim holds. `accept_request` is called by `Domain::accept` (tests/enrollment.rs, around lines 164/188) with `LEAF_VALIDITY = (NOW, NOW + 365d)` (line 48), and the result is unwrapped, so any wrong end bound (`.1` passed to TLS) would fail every accepting test, including `accepted_leaves_certify_the_request_keys`. The exclusive bound itself is covered at aether level by `a_client_leaf_must_carry_client_auth_and_cover_its_whole_window` (x509.rs:681 `not_after - 1` accepts, :689 `not_after` refuses). I checked those lines. PQ inclusive end is covered by the same nominal path (a wrongly exclusive end would fail).
3. No rejection test is acceptable. `issue_tls_leaf`/`issue_pq_certificate` are called inside `accept_request` with the same `leaf_validity` that is then checked, so a shorter leaf cannot be injected without restructuring production code, which the brief forbids. I found no cheap alternative the implementer missed. Citing the aether test for the bound is right.
4. Comments are accurate (exclusive TLS end, inclusive PQ end, non-empty interval), in English, no TODO. The French operator string is unchanged and now reused in the loop. Scope is respected: one file, no aether or gateway.rs change, no version edit.

## Cannot verify from diff
- ⚠️ Commit message (subject, body, Co-Authored-By trailer) not in the package beyond the subject line, which matches the brief.
- ⚠️ Test, fmt and clippy results taken from the report, not re-run.
- ⚠️ Windows or non-default feature clippy configuration (see clippy-strict note) not shown.
