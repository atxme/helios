# D-52 report: bound the whole PSK release attempt to two seconds

Status: DONE
Branch: fix/formal-lot3 (worktree ~/helios-wt/fix-formal-lot3)
Commit: 13161e98 fix(orion-core): bound the whole PSK release attempt to two seconds

## What changed
- crates/orion-core/src/key_negotiation.rs
  - `release_for_profile` now wraps the whole attempt in one `tokio::time::timeout(RELEASE_TIMEOUT, ...)`. On `Elapsed` it returns an anyhow error: "the PSK release attempt exceeded its two-second bound and was abandoned".
  - The former body moved unchanged into the private `async fn attempt_release(...)` (identity load, decoding, address resolution, signing, POST).
  - Doc comments updated on `RELEASE_TIMEOUT` (covers identity, signature and request; still a courtesy, the explanation is kept), on `release_for_profile` (the attempt is bounded as a whole). `post_release` is unchanged; its reqwest `.timeout(RELEASE_TIMEOUT)` stays inside and cannot extend the outer bound.
- crates/orion-core/src/backend/controller.rs
  - Doc comment of `release_installed_psk` says the two seconds cover the whole attempt and that timeouts are swallowed like other failures. No code change.
- crates/orion-core/src/key_negotiation/tests.rs
  - New fake `HangingIdentity` (its `load` sleeps 60 s, then errors) and new test `a_release_whose_identity_load_hangs_gives_up_after_two_seconds` (`#[tokio::test(start_paused = true)]`). The profile is built like the renewal profile, with a generated WireGuard key so `public_key()` succeeds.
  - The test asserts that the error mentions "two-second bound" and that the elapsed virtual time is at most 2.1 s.

## Test
Before the fix (`CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --lib key_negotiation`):
```
test key_negotiation::tests::a_release_whose_identity_load_hangs_gives_up_after_two_seconds ... FAILED
thread '...a_release_whose_identity_load_hangs_gives_up_after_two_seconds' panicked at crates/orion-core/src/key_negotiation/tests.rs:558:5:
unexpected error: loading key-negotiation identity orion-poste to release the PSK: the identity answered after the release had given up
test result: FAILED. 29 passed; 1 failed; ...
```
The old code waited the full 60 s of virtual time, then returned the identity error without the bound message.

After the fix (same command):
```
test result: ok. 1 passed; 0 failed; ...   (release_keeps_missing_profile_settings_and_identity_errors_local)
test result: ok. 30 passed; 0 failed; ...
```

## Checks
- `scripts/wsl-cargo fmt --all -- --check`: exit 0, after one `fmt --all` pass that only reflowed the two new blocks.
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p orion-core --all-targets -- -D warnings`: clean.
- Version numbers untouched. No TODO. No push, no merge, no subagent.

## Note on `IdentityProvider::load` cancellation
`ProtectedIdentityStore::load` (crates/orion-core/src/identity_store.rs:524) is a synchronous function. Nothing in the key-negotiation code uses `spawn_blocking` on this path; the `async` trait method only wraps it. So the timeout bounds the attempt only at await points. If the store's sync read itself blocks the executor thread, `tokio::time::timeout` cannot fire until that read returns. Making the bound hold against a blocking read would need `spawn_blocking` in the store, which the brief excludes, so I did not do it.

## Concerns
- The brief assumes dropping the future on timeout leaves the blocking work running in the background. That only holds if the load is actually offloaded. As written, a blocking protected-store read would still delay the disconnection. This is the gap to decide on, not fixed here.
- The release still goes through `release_installed_psk` in the controller; no other caller was changed.

## Fix round 1
Commit: 41c22e26 fix(orion-core): read the protected identity off the async thread during a release
- crates/orion-core/src/key_negotiation.rs: `impl IdentityProvider for ProtectedIdentityStore`, `async fn load` now clones the store and the identity name, runs `store.load` through `tokio::task::spawn_blocking`, and maps the JoinError with context before decoding as before.
- crates/orion-core/src/identity_store.rs: `#[derive(Clone)]` on `ProtectedIdentityStore` (it holds only a directory path).
- Why: the bound is cooperative. A synchronous read inside the async fn never yields, so `tokio::time::timeout` could not fire until it returned. On the blocking pool the outer timeout returns on time; the read keeps running there and its result is dropped.
- Not changed: `prepare_for_profile` (out of scope; it still runs its store work inline and is not covered by the release bound). The release signature stays inline (CPU-bound, milliseconds).
- Test: the existing `a_release_whose_identity_load_hangs_gives_up_after_two_seconds` uses its own fake provider, so it covers the outer timeout only, not the blocking-pool path. No new test added.
- Checks: fmt --check exit 0; clippy -p orion-core --all-targets -D warnings clean (only pre-existing workspace manifest warnings); key_negotiation 30 + 1 passed; identity_store 19 passed.

## Fix round 2
Commit: 3e8e04a8 test(orion-core): prove the release gives up at its two-second bound, not before
- Test `a_release_whose_identity_load_hangs_gives_up_after_two_seconds` now asserts elapsed >= 2 s as well as <= 2.1 s, so an early error fails it.
- Doc comments in key_negotiation.rs (`RELEASE_TIMEOUT`) and backend/controller.rs (`release_installed_psk`) now say: bounded to two seconds at its await points; the store read runs on the blocking pool; the address check, ML-DSA signing and client build are CPU-bound, milliseconds.
- Checks: fmt --check exit 0; clippy -p orion-core --all-targets -D warnings clean; key_negotiation 30 + 1 passed.
