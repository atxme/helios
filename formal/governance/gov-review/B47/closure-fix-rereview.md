# Closure fix re-review (b70d3bda)

## Verdict on the defect: ADDRESSED
- Real worktree (closure edits present): check_exp_0304.py errors: 0; check_exp_05.py errors: 0.
- Scratch copy (cp -a, TASK-REGISTRY.yaml and BATCHES.yaml appended once more, blob became f4dd8dd26d): both validators errors: 0, and the N-14 notes still print with the new blob. Scratch copy deleted; no __pycache__ left; worktree status unchanged.
- Q1: check_exp_05.py:1640 filters only rules starting with "N-". E-rules are never filtered, so an E-14/E-16/E-12/E-31 hit still counts. The E-31 clause is unchanged. N-14 is already tolerated in the N-14 branch (:1626-1628) and the only N rule emitted is N-14 (:1543). Mutation evidence in the report (drop/invert filter, drop E-31 clause, always-true: all killed).
- Q2: INV-03-325, INV-04-344 and INV-05-180 now expect "... blob consigné <recorded 10 chars>", which still pins the file, the note wording and the recorded blob. Only the volatile "courant ..." part is dropped. Matching is by substring, so it passes whatever the current blob is. The md_replace old text names the blob recorded in the committed .md, not the current blob, so it does not drift.
- Q4: N-14 is still exercised by three cases (expect: N-14): INV-03-325, INV-04-344, INV-05-180. Each requires the note to be present, with no hard rule.

## New breakage: None

## Out-of-scope observations
- Report limit holds: if the .md is regenerated after a registry change, the three md_replace old strings must be updated.
- The N-14 note is exercised only while some input is stale. The cases force it by patching the recorded blob, so this does not depend on the tree.

## Verdict
ADDRESSED, no new breakage.
