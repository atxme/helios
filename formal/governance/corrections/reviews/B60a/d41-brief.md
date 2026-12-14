# D-41 — release the previous profile's PSK before connecting another profile

Repository worktree: ~/helios-wt/fix-formal-lot3 (branch fix/formal-lot3). Work only there. The branch already carries the D-52 commits: `release_for_profile` (crates/orion-core/src/key_negotiation.rs) is now bounded to two seconds as a whole.

## Decision to apply (owner's decision, not to be re-discussed)
"`Connect` d'un autre profil passe d'abord par le `release` borné de l'ancien reçu (§12.2), comme une déconnexion, avant de reconfigurer l'adaptateur."
Contract §12.2 (docs/specification/NEGOCIATION-DE-CLE-V5.md): an explicit disconnection in `ml_kem` mode triggers a `release` inside the tunnel, before the adapter is torn down, bounded to two seconds, whose failure never delays anything further. §7.5: sent inside the tunnel on the internal API, no fallback to the public port.

## Today
`VpnController::connect` (crates/orion-core/src/backend/controller.rs ~line 480): after `abort_task()`, if the installed receipt belongs to another profile it is simply dropped (`installed.take()`), with no release; then a task is spawned that negotiates/mounts the new profile. `disconnect` (~line 614) does: take the receipt, `release_installed_psk(receipt, &sink)` (~line 580, bounded release, failures logged and swallowed), then `backend.down()`.
Test `connecting_another_profile_drops_an_unrelated_receipt` (crates/orion-core/src/backend/tests.rs ~line 345) pins the old behavior.

## What to change
1. In `connect`, when the receipt belongs to another profile, take it out of `installed` as today but **keep it** and release it **inside the spawned task, before anything else** the task does (before the key negotiation and before `backend.up` for the new profile), using the same bounded release as `disconnect`. `connect` must stay non-blocking: it still returns right after emitting `Connecting` and spawning the task.
   - `release_installed_psk` is a `&self` method; the spawned task has no `self`. Extract its body into a private free async fn (e.g. `release_receipt(identities: Option<&dyn IdentityProvider> or the Arc, installed: InstalledNegotiation, sink: &EventSink)`) and make the method delegate to it, so `disconnect` and `connect` share one implementation. Keep the existing log messages and the existing comments' substance.
   - Do not call `backend.down()` on the switch: the old adapter must stay up so the release travels inside the old tunnel; the new profile's mount then reconfigures it as today.
   - A same-profile reconnect keeps its receipt exactly as today (do not release it).
   - Classic (non-negotiating) old receipts: `release_installed_psk` already returns early for them; keep that.
2. Update the doc comment of `connect` and the inline comment above the `keep_previous_receipt` logic to say that a different profile's receipt is released first (§12.2), bounded, inside the old tunnel, before the new profile is mounted.
3. If aborting the task (a second `connect` arriving during the release) cancels the release, that is acceptable (bounded courtesy, gateway reclamation is the backstop) — say so in one comment line.

## Test first (must fail before, pass after)
Replace `connecting_another_profile_drops_an_unrelated_receipt` by a test named like `connecting_another_profile_releases_the_previous_receipt_first` that proves, for an old receipt of a negotiating (Helios, ml_kem) profile and a new profile with another name:
- the release of the old receipt is attempted (e.g. an `IdentityProvider` fake installed with `with_key_negotiation_identities` records that `load` was called with the OLD profile's identity, or the release log line from `release_installed_psk` appears in a `logging_sink`), and
- it happens before the new profile is mounted or negotiated (use one shared, ordered event record between the fake identity provider / sink and the backend, or another reliable ordering signal you find in the existing test helpers — look at `DryRunBackend`, `FailingIdentityProvider` (~line 1270), `logging_sink`, and how the existing Helios-profile tests build a negotiating profile, e.g. `starting_a_same_profile_renegotiation_keeps_the_previous_receipt`),
- and `installed` no longer holds the old receipt afterwards.
Keep `starting_a_same_profile_renegotiation_keeps_the_previous_receipt` passing unchanged. Wait for the spawned task deterministically (the existing tests show how; avoid real sleeps if paused time or a join is available).

## Rules (root AGENTS.md)
- Code, comments, logs, commit messages in English. Existing user-facing log strings stay as they are. No `TODO`. Do not edit any version number. No CARGO_TARGET_DIR override.
- Build/test only through `scripts/wsl-cargo` from the worktree: `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p orion-core --lib backend`. Never run two cargo commands at once.
- Then `scripts/wsl-cargo fmt --all -- --check` and `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p orion-core --all-targets -- -D warnings`. Also build the dependents: `CARGO_BUILD_JOBS=2 scripts/wsl-cargo check -p orion-engine --all-targets`.
- One commit: `fix(orion-core): release the previous profile's PSK before connecting another`, body citing §12.2 and the formal record D-41, ending with:
  `Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>`
- Do not dispatch subagents. Do not push. Do not merge.

## Report
Write it to ~/.cache/helios-formal/b60/d41-report.md: change (functions), how ordering is proven in the test, proof the new test failed before the fix (command + excerpt), results of tests/fmt/clippy/check, commit SHA, concerns. Return only: status, commit SHA, one-line test summary.
