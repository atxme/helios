# D-52 — bound the whole PSK release attempt to two seconds

Repository worktree: ~/helios-wt/fix-formal-lot3 (branch fix/formal-lot3, from main). Work only there.

## Requirement (contract §12.2, docs/specification/NEGOCIATION-DE-CLE-V5.md)
"La tentative est bornée à deux secondes et son échec ne retarde jamais davantage la déconnexion."

Today `crates/orion-core/src/key_negotiation.rs` bounds only the HTTP request (`RELEASE_TIMEOUT` = 2 s on the reqwest client in `post_release`). In `release_for_profile`, everything before it is unbounded: `tunnel_routed_address`, `identities.load(&settings.identity).await` (async, protected store), decoding, `authenticate_release` (ML-DSA signing). The caller `release_installed_psk` in `crates/orion-core/src/backend/controller.rs` adds no bound either.

## What to change
1. In `release_for_profile`, put the **whole attempt** (identity load, decoding, signing, address resolution, POST) inside **one** `tokio::time::timeout(RELEASE_TIMEOUT, ...)`. On expiry return an error (anyhow) whose message says the release attempt exceeded its two-second bound. The bound must not stack with the HTTP timeout: the outer envelope is the bound; keeping the reqwest `.timeout(RELEASE_TIMEOUT)` inside is fine since it cannot extend the outer one.
   - Simplest shape: rename the current body to a private `async fn attempt_release(...)` and make `release_for_profile` = `tokio::time::timeout(RELEASE_TIMEOUT, attempt_release(...)).await` mapped to an error on `Elapsed`.
2. Update the doc comments of `RELEASE_TIMEOUT`, `release_for_profile` and `release_installed_psk` so they say the two seconds cover the whole attempt (identity, signature, request), not only the request. Keep the existing explanation of why it is a courtesy.
3. Check whether `IdentityProvider::load` for `ProtectedIdentityStore` (`key_negotiation.rs` ~line 60) runs blocking work (e.g. `spawn_blocking`). If it does, dropping the future on timeout does not stop the blocking thread, but the timeout still returns on time — that is what the contract needs. Write one sentence about it in your report; do not restructure the store.

## Test first (must fail before the fix, pass after)
In `crates/orion-core/src/key_negotiation/tests.rs` (see existing release tests near lines 460-520 and the `NeverReadIdentity` fake), add a test with `#[tokio::test(start_paused = true)]`:
- an `IdentityProvider` fake whose `load` sleeps far longer than two seconds (e.g. `tokio::time::sleep(Duration::from_secs(60))`) before answering;
- a profile that passes the checks before the load (valid `heliosd_url` routed by `allowed_ips`, as the existing release tests build it);
- assert that `release_for_profile` returns an `Err` whose message mentions the two-second bound, and that the elapsed virtual time (`tokio::time::Instant`) is about 2 s (≤ 2 s + small margin), not 60 s.
Name it e.g. `a_release_whose_identity_load_hangs_gives_up_after_two_seconds`.

## Rules (root AGENTS.md)
- Code, comments, logs, commit messages in English. No `TODO`. Do not edit any version number. No CARGO_TARGET_DIR override.
- Build/test only through `scripts/wsl-cargo` from the worktree, e.g. `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --lib key_negotiation`. Never run two cargo commands at once.
- Then `scripts/wsl-cargo fmt --all -- --check` and `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p orion-core --all-targets -- -D warnings`.
- Commit order: one commit with the failing test is optional; at minimum one commit `fix(orion-core): bound the whole PSK release attempt to two seconds` containing test + fix, with a body explaining why (contract §12.2), ending with the line:
  `Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>`
- Do not dispatch subagents. Do not push. Do not merge.

## Report
Write your report to ~/.cache/helios-formal/b60/d52-report.md: what changed (files, functions), the test name, proof the test failed before the fix (command + failing output excerpt) and passes after, fmt/clippy results, the note on `load` cancellation, commit SHA(s), concerns. Return only: status (DONE / DONE_WITH_CONCERNS / BLOCKED), commit SHA(s), one-line test summary.
