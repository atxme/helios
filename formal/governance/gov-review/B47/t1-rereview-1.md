# B47 T1 re-review, fix round 1 (7669f0ac..8b55c431)

Verdicts
- I-1 ADDRESSED. "Portée de CE-04" added to CE-04 in EXP-01.md (md and yaml) and EXP-02.md/exp-02.yaml (one occurrence each, verified by grep). It says CE-04 tests the kernel/driver premise, not Orion's proof logic, that an accepted Unknown or a reference read before the pose changes no observable output, and it points to D-56's unit tests. All 5 test names exist in crates/orion-core/src/backend/negotiation/tests.rs (l. 298, 368, 393, 445, 483). CP-19/CP-15 now say "prémisse éprouvée par CE-04". The reasoning is sound: with a kernel that resets the session, both regressions still end in a 45 s failure.
- m-1 ADDRESSED. EXP-01.md section 3.2 cites D-01 "fiche fusionnée en 42ab5f0e, commit 2731f505". fixes.yaml D-01 lists 2731f505 and merged_in 42ab5f0e. The md-only change is right: the yaml never carried that sentence.
- m-2 ADDRESSED. All 8 D-56 commits from fixes.yaml (l. 1359 and following) are cited, split into code 19c7dca0, b12dcbca, 22808aa7 and contract 9b3593e0, 208e772b, 27e6b594, 1d6371b0, fcd55d2f, plus merge 42ab5f0e. Subjects checked in git. Applied in md and yaml, both EXPs.
- m-3 ADDRESSED. G-05 and G-07 now say OrionPoseReferenceTaken is inherited from EXP-PLAN/events.yaml, no longer reads "reference taken before up", only dates the series value before the pose, and is not renamed (EXP-PLAN out of scope). md and yaml are consistent in EXP-01 and EXP-02.
- m-4 ADDRESSED. EXP-02 CE-02 branch 1 now reads "c'est-à-dire qu'une ancienne valeur serait refusée comme référence ; avec Never elle est acceptée", matching the suggested wording. Applied in md and yaml.
- m-5 ADDRESSED. EXP-01 CE-02 mutation now reads "pour éprouver la correction de D-03 (... corrigée hors campagne sur main)" in md and yaml.

New problems from the fix diff: none Critical, Important or Minor. The diff touches 4 files (23+/23-), only text; md and yaml carry the same wording. The worktree is clean (no pycache created; validators not run).

Out-of-scope: none.
