# B47 final fix wave — brief

Worktree ~/helios-wt/formal-b47, branch formal-v5/B47, FIX_BASE d48b495e.
Findings source: ~/.cache/helios-formal/b47/final-review.md (read §Issues fully; the fix text there is your guide).
Deliverables French, code English. Home path never committed (write ~).

## Fix (all of these)
- I-1: EXP-03 — replace « (IFC-11.c6, EXP-05) » by an explicit local gap G-09 (« non couvert par B47 : EXP-03 n'injecte pas l'échec de la seconde écriture, EXP-05 est borné à la gateway »), add the G-09 entry (renumber nothing else). EXP-05 sentence stays.
- I-2: exp-04.yaml — `quantity` note « Q-xx ou LQ-04-xx », `family` note lists exactly EXP-04's event families (handshake, publication, observation, injection), Q-15 « Interdit » S-07 -> S-08. Optionally extend E-10 (lot LQ prefix / families equal to event_types) with an invalid case.
- m-4 (with I-2): delete formal/validation/exp-03/gen_exp04_yaml.py (git rm); exp-04.yaml becomes the hand-maintained source like exp-03.yaml/exp-05.yaml; fix its header comment and any doc/report reference to the generator.
- I-3: EXP-05 CR-02 and OR-06 « Ne conclut pas » scoped as in the review (W2: restore precedes the guard's rollback decision, pose never acknowledged). Check E-24/E-26/E-30 agree; add an invalid case if a rule should enforce it.
- I-4: EXP-05 SC-09 / S-05 / CX-02 — add the arrangement (PSK coming due while the slot is `preparing`: lifetime path via a test client starting a negotiation in the last ~45 s before 24 h and failing through W4; timing window; expected two-write trace), qualify the silence path as conditional/not reached, make CX-02 observable conditional on that arrangement. Verify code anchors you add (server.rs RECLAIM_POLL, transaction.rs 1177-1210, 1238-1243) on the exact line.
- m-1: result-EXP-05.yaml backend: linux (through exp-05.yaml/gen_md_05.py).
- m-2: limits of EXP-03/04/05 (md+results): « le classement « périmé » d'IND-01 pour l'écart d'outil … » (drop the "entrée modifiée" reason).
- m-3: gen_md_0304.py renders local intervals as `name : note` like gen_md_05.py:104.
- m-6: EXP-05 OR-01 says exact only on journal timestamps (Q-01 is bracket).
- m-7: identifier order (EXP-05 PC-08/PC-09; EXP-04 G-09/G-10, CI-04/CI-05) — reorder, do not renumber.
- m-8: merge duplicates EXP-03 G-01/G-05, EXP-04 G-02/G-09 (keep ids stable: the merged one says « voir G-0x » or is removed only if nothing references it; check references).
- m-9: EXP-05 SC-08/LINT-05-04 « le verrou global `transactions` » (transaction.rs:454, held by write_then_record 702-711), tie to PC-08.
- m-10: EXP-05.md:327 « chaque essai qui dépasse le plafond ».
- m-11: EXP-05 injection choice stated once: calibration reads content to find the rank; injection selects by rank (when=). Fix S-02 and G-08 wording.
- m-12: EXP-05 §2.2 blank « Observabilité dans le lot » cells render « comme au plan ».
- m-13: EXP-04 Q-09 « Interdit »: CK-GW-MONO is monotonic — fix wording.
- m-15: EXP-05 pins the EXP-02/EXP-03 files it cites in `inputs` (sha as the other inputs), EXP-03 CP-06 range l. 114–119.

Do NOT touch: EXP-01/02, formal/AGENTS.md, ADR, governance files (closure is done by the coordinator), any code outside formal/.

## Rules
- Edit the .yaml sources, regenerate md/results with the committed generators (gen_md_0304.py, gen_md_05.py); never hand-edit generated md.
- After edits: python3 -I formal/validation/exp-03/check_exp_0304.py and exp-05/check_exp_05.py at errors: 0; full loop
  for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
  (all 0 except check_ind01 = 2, expected). If you change a validator: add invalid cases, and replay mutations on the changed validator only (≤ 3 processes, copy outside the repo under ~/.cache/helios-formal/b47/mut-final/), no runner left alive. Remove __pycache__.
- Commit with explicit pathspec only: git commit -m '...' -- formal/validation/exp-03 formal/validation/exp-04 formal/validation/exp-05 (git rm for the deleted file). No add -A, commit -a, stash, reset. English message ending with "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>".
- No subagents.

## Report
Write ~/.cache/helios-formal/b47/final-fix-report.md: per finding how addressed (file:line), commands run with output, mutation result if any. Return only status, commit sha(s), one-line test summary, concerns.
