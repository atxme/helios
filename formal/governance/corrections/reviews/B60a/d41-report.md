# D-41 report: release the previous profile's PSK before connecting another

Status: DONE. Commit 5ecc1af6 on fix/formal-lot3 (not pushed, not merged).

## Change
- crates/orion-core/src/backend/controller.rs
  - `connect`: when the installed receipt belongs to another profile, it is taken out of `installed` and kept (`to_release`). A same-profile receipt is kept as before (negotiating connect) or dropped without release (classic connect, unchanged). `connect` still returns right after emitting `Connecting`.
  - The spawned task releases `to_release` first, before the negotiation or `backend.up` of the new profile, via `release_receipt`. `backend.down()` is not called on the switch.
  - New private free async fn `release_receipt(identities: Option<&dyn IdentityProvider>, installed, sink)` holds the former body of `release_installed_psk`, with the same log strings and comments.
  - `release_installed_psk(&self, ...)` now delegates to it, so `disconnect` and `connect` share one implementation.
  - Doc comment of `connect` and the comment above `keep_previous_receipt` updated (§12.2, bounded, inside the old tunnel, before the new profile is mounted). A comment states that a cancellation by a second `connect` abandons the release (gateway reclamation is the backstop).
- crates/orion-core/src/backend/tests.rs
  - Replaced `connecting_another_profile_drops_an_unrelated_receipt` with `connecting_another_profile_releases_the_previous_receipt_first`.
  - New fake `RecordingIdentityProvider` records `load:<identity>` in a shared ordered log, then refuses. The test's sink pushes log messages into the same log.
  - Old receipt: negotiation profile with `heliosd_url` `https://10.0.0.1:51821`, `allowed_ips` `10.0.0.0/8`, identity `old`. New profile: negotiation profile named `other` (identity `test`).
  - `starting_a_same_profile_renegotiation_keeps_the_previous_receipt` is unchanged.

## How ordering is proven
The task handle is taken from `ctrl.task` and awaited, so there is no sleep. The log must start with `load:old`, the release outcome line ("PSK release requested ...") must come before `load:test`, and `installed` must be `None` afterwards.

## Test failed before the fix
Command: `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --lib backend::tests::connecting_another_profile`
Excerpt: `assertion \`left == right\` failed: the previous receipt is released before anything else, got ["log:négociation 1/3 : ouverture vers localhost:51821", "load:test", ...]  left: Some("log:négociation 1/3 ...")  right: Some("load:old")`

## Results
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --lib backend`: 101 passed, 0 failed (about 22 s, mostly the new profile's negotiation retry backoff).
- `scripts/wsl-cargo fmt --all -- --check`: clean after `fmt --all` reformatted one hunk of the new test (only the two intended files changed).
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p orion-core --all-targets -- -D warnings`: clean.
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo check -p orion-engine --all-targets`: clean.

## Concerns
- A same-profile classic reconnect (name equal, new profile not negotiating) still drops the old receipt without release, as before. The brief said to keep same-profile behavior unchanged, so this was left as is.
- The new test takes about 22 s because the new profile's identity failure is retried three times with backoff. Acceptable, but a paused-clock test would be faster if one is wanted.

## Fix round 1

Commit e44a18cc on fix/formal-lot3 (on top of 5ecc1af6).

1. Release whenever not kept: `connect` now takes every receipt it does not keep (`to_release = installed.take()` unless the same-name negotiating reconnect keeps it). The name filter is gone, so a same-name receipt whose profile is now classic goes through the same bounded release. Comment updated.
2. Speed: the switch test now runs with `#[tokio::test(start_paused = true)]` (test-util is already enabled and used elsewhere in the module). Its wall time went from about 22 s to 0.00 s (`finished in 0.00s`). The whole backend module runs in 1.66 s.
3. Backend calls in the ordered log: the test uses a new `OrderedBackend` fake that pushes `up`/`down` into the same shared log as the identity loads and the release log line. A shared helper `assert_released_first` asserts that `load:old` comes first and that no `up` or `down` appears before the release outcome.
4. New test `reconnecting_a_profile_turned_classic_releases_its_receipt_first`: same-name classic reconnect. It checks that the release comes before the classic `up`, and `installed` is empty afterwards. Checked that it fails on the previous controller code (stash of controller.rs only): `left: Some("log:endpoint WireGuard ...")`, `right: Some("load:old")`. It passes now.

Results: `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --lib backend`: 102 passed, 0 failed. `fmt --all -- --check`: clean (after `fmt --all`, which touched only the two intended files). `clippy -p orion-core --all-targets -- -D warnings`: clean. `check -p orion-engine --all-targets`: clean.
