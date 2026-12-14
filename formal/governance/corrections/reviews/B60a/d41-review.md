# D-41 review (commit 5ecc1af6)

Spec compliance: ✅
Quality: Approved

## Checks
1. Ordering and non-blocking: `release_receipt` is the first statement of the spawned task (controller.rs ~l.578), before `connect_with_key_negotiation` and `backend.up`. `down()` is not called on the switch, so the old adapter and tunnel stay up. `connect` still returns after `Connecting` plus spawn, because the release is awaited only inside the task.
2. Same code path: `release_installed_psk` (used by `disconnect`) now delegates to the free fn `release_receipt`. The receipt carries the OLD profile (`installed.profile`), so identity and heliosd_url are the old ones. The test proves the identity (`load:old`). No duplication, and log strings are unchanged.
3. Same-profile reconnect: unchanged (receipt kept). Classic reconnect of the same name drops its receipt without release, as before. A classic profile never creates a receipt, so this only happens if a profile of the same name changed type between connections. That is an edge case. Not required by the decision, which speaks of "un autre profil". Minor, not blocking.
4. Concurrency: `abort_task` runs first in both `connect` and `disconnect`, and the receipt is taken from `installed` under its lock, so a double release or a race with `disconnect`'s release is impossible. A second `connect` or a `disconnect` during the release aborts the task and abandons that release (A->B->C, or A->B then disconnect). Before the fix, the A receipt was dropped silently in the same scenarios, so this is not a regression. It is a bounded courtesy with gateway reclamation as backstop, and the comment says so.
5. Test: no sleep; it awaits the task handle and asserts order through a single shared log (`load:old` first, release outcome before `load:test`, `installed` None). Report shows it failed before the fix (`load:test` came first). Determinism is fine.
6. Comments are accurate and in English, with no TODO. The commit is conventional and has a trailer.

## Findings
Critical: none.
Important: none.
Minor (3):
- controller.rs:550-552: a same-name receipt that is not kept (profile edited to classic) is neither released nor reported. Consider releasing whenever the receipt is not kept, since the old copy holds its own URL and identity. Optional.
- tests.rs (new test): about 22 s of real time because of the negotiation retry backoff. A paused clock or a faster-failing second profile would be better. Not flaky.
- tests.rs: the test does not assert that the backend was not `down()`ed or `up()`ed before the release, so "old adapter still up" rests on code reading. Optional.

## Cannot verify from diff
- That the old tunnel really carries the release to the old heliosd_url on Windows and Linux (DryRunBackend only). Nothing was run here.
- That `release_for_profile` bounds the whole attempt to 2 s (earlier commit, not re-read).

## Re-review round 1 (commit e44a18cc)

Spec compliance: ✅. Quality: Approved. No new findings.

- Minor 1 resolved: `to_release` is now every receipt not kept (controller.rs ~l.541-552). The name filter is gone. The same-name negotiating reconnect still keeps its receipt, and its existing test is unchanged.
- Minor 2 resolved: `start_paused = true` on both tests, no wall-clock wait, and ordering is still asserted (`load:old` first, release outcome before `load:test`).
- Minor 3 resolved: `OrderedBackend` logs `up` and `down` into the same log, and `assert_released_first` rejects either before the release outcome.
- New test `reconnecting_a_profile_turned_classic_releases_its_receipt_first` covers the edited-to-classic case. The report shows it failing on the previous controller code.
- The helper refactor is clean, comments are in English, there is no TODO, and the log strings are unchanged. The trailer is present.
- Not re-run (as instructed). Nothing new to flag.
