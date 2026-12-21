# T3 EXP-05, re-review round 1 (base 2866edd3, head d48b495e)

## Finding Verdicts

- I-1 (SC-03 / W2 order, E-30 ORDER_PAIRS, E-26): ADDRESSED.
  - exp-05.yaml: SC-03 event_order is now InstallCallIssued, InstallEffectApplied, RestoreCallIssued, RestoreEffectApplied, RestoreAcknowledged, RollbackTriggered. W2 carries restoration_from: prepare, the other windows guard.
  - check_exp_05.py 58-75: the unconditional pair (RollbackTriggered, RestoreCallIssued) is removed. pairs_for(w) restores it for guard windows and imposes the reverse for W2. It is used by E-24 (~1037) and E-30 (~1150).
  - E-21 (~977) ties restoration_from to guard/restore generations.
  - E-26 (~1110): RollbackTriggered takes the guard generation (none in W2), restore events the restore generation. Example trial 4 (W2) added.
  - Invalid cases for each exist (e.g. INV-05-387..395).
  - Code anchors re-checked: protocol.rs 459/461 (refusal line, abandon), 792 (guard line), heliosd transaction.rs 974 (observe_handshake). All exact.
- I-2 (CE-01 scope, CR-08): ADDRESSED.
  - CE-01 detects/expected_failure now keep only the too-strict direction. Too-loose is stated non observable. The state of B surviving is declared a consistency check that exercises no guard.
  - CR-08 text says "non atteint" and G-09 is added.
  - E-28 hardened: detects must not credit "trop lâche", cannot_detect must name "trop lâche" and CR-08, CR-08 must say "non atteint", and G-09 must be present. Cases INV-05-396..400 and 445..447 exist.
- I-3 (mutation survivors): ADDRESSED.
  - 81 invalid cases added (467 total).
  - I re-ran the M6 boundary against the head in a copy under review-mut/rr1, with EXP_05_ROOT pointing at the worktree. Three mutants of the E-20 ceiling: `hs > 90` to `>=` (errors: 2, killed); `hold_s > 90` to `>=` (errors: 1, killed); `<= 90` to `< 90` (errors: 1, killed). Cases INV-05-441 and 442 are the 90 s boundary cases.
  - The unmodified copy gives errors: 0.
  - The "dead" required_families survivors (#38/#39) are plausible. The EXP-05 row in exp-plan.yaml (line 469) has no required_families, so the loop at check_exp_05.py 318 is dead for this lot.
  - 28 survivors remain (97.4 %, up from 92.9 %), each classified with a reason. About 20 are said to need a positive case or a broken tree. I did not replay the suite, so the 1062/1034 figures are unverified. The classification is reasonable.
- m-1: ADDRESSED. observability_in_lot for Q-01 is bracket with a reason, Q-03 is direct. Rule E-05 and a new column in the .md.
- m-2: ADDRESSED. window_remainders WR-01..WR-03 declared covered:false (E-21). G-08 extended with the extra netlink reads.
- m-3: ADDRESSED. TPR-01 says netlink-packet-generic 0.5.0 is non lu, à vérifier. E-32 checks it. The crates are not hashed, which is acknowledged and acceptable.
- m-4: ADDRESSED. The mechanism now says when= (rank), sendto/recvfrom, and that a trial is discarded if the injected call is not the pose. PC-09 covers ptrace_scope, CAP_SYS_PTRACE and systemd hardening. E-29 checks both.
- m-5: ADDRESSED. result_drift (check_exp_05.py ~1356) is called from validate_result. It regenerates the result from the .md header inputs and compares. result-EXP-05.yaml is unchanged in the diff because the regeneration is identical.
- m-6: ADDRESSED (optional). The expect_only flag is implemented in verdict_case, with the E-31 side effect tolerated. 355 of the 467 cases carry it, counted by grep.

## Checks run
- `python3 -I check_exp_05.py` gives `lots=1 grandeurs=10 regles=34 cas_invalides=467`, errors: 0. Worktree clean afterwards.
- No `/home/<user>` path in the .md or .yaml files.
- The 4 non-invalid files changed are EXP-05.md, check_exp_05.py, exp-05.yaml and gen_md_05.py. EXP-05.md is consistent with the generator, since E-31 passes.

## New Breakage in the Fix Diff
None Critical or Important.
- Minor: the claim "no diff after gen_md_05" and the mutation counts rest on the implementer's report. I did not re-run the generator or the full mutation suite, by instruction.
- Minor: survivors #239, #385/#386 and #1026-#1060 are dismissed as needing a positive case or a broken tree. They are not killed.

## Out-of-Scope Observations
None.

## Verdict
All findings addressed, no new Critical/Important breakage
