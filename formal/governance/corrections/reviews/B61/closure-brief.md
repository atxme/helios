# B61 closure (FIX-02) — governance write-up on the dedicated branch

Worktree ~/helios-wt/formal-host, branch docs/verification-formelle-v5. French for all governance text; no
personal paths (write `~`, never the home directory). Never touch formal/AGENTS.md, the ADR, code, or the
contract. Read first: formal/governance/corrections/METHODE.md (« Déroulé d'un lot » step 7 and « Fiche »),
formal/governance/CORRECTIONS.md, formal/governance/checkpoints/B60b.md (closest checkpoint model),
formal/governance/checkpoints/ETAT.md, formal/governance/gov-review/RELECTURE-HEBDO.md, formal/BATCHES.yaml.

Facts (all in ~/.cache/helios-formal/b61/):
- progress.md: the full ledger with every ruling (quote rulings in the checkpoint, owner decisions dated).
- commit-map.txt and the mapping below; B61-classement.md is already at formal/governance/corrections/reviews/.
- Branch fix/formal-lot5 from bdb4778e; classification befa0f27; contract befa0f27..e7ba85a8; code and follow-up
  e7ba85a8..fcd55d2f; main merged in at 26ed00d1 (via the dedicated branch merge 3be02901 of main 59179d43, vite
  8.3.8). MERGE SHA into the dedicated branch: given in the dispatch message.
- Full regression on 26ed00d1: exit 0 (regression-complete.log); an earlier provisional run (npm audit skipped)
  at fcd55d2f also passed.
- Reviews: classification (B61-classement.md), contract (contract-review.md, contract-rereview-1.md), code per
  fiche (code-D-xx-review.md, code-D-xx-rereview-N.md), contract follow-up (contract-followup-review.md,
  contract-followup-rereview-1.md), whole-branch final review (final-review.md).

Tasks:
1. fixes.yaml: every B61 fiche with status `classe` → `fusionne`: branch fix/formal-lot5; commits from the map
   (fiche's own commits; e7ba85a8 is a shared rewrap: list it where the map lists it); tests = test names for
   code fiches (take them from the code reports/reviews) plus the contract sections for code+contrat, contract
   sections for contrat fiches; version « aucune (DEC-21) »; merged_in = MERGE SHA; reexamen = the entries from
   `python3 -I formal/governance/corrections/check_corrections.py --impacts D-xx` or « à désigner par Fable :
   entrées listées dans CORRECTIONS.md §4 » as earlier lots did. Keep D-22 `clos`. Do not change rationale texts
   except to append one sentence for D-17 and D-56 summarising the final design if the rationale contradicts it.
2. CORRECTIONS.md: §2 one row per fiche or group (same columns, Version « aucune (DEC-21, fusion <MERGE>) »,
   « B61. » prefix like B60a/B60b rows); §4 entries from --impacts for each fiche; §5 « Restant » updated (B61
   done; what remains: deferred minors list below, owner-flagged ADR-005 points).
3. checkpoints/B61.md modelled on B60b.md: batch, régime (DEC-20; session hôte Opus 5.5 coordination and
   classification; Sonnet 5.5 contract producer and all reviewers; Haiku 5.5 code implementers; Opus 5.5
   whole-branch review), same-session exception (asked by the owner), owner decisions of 2026-12-18 (D-12, D-55-contrat,
   D-56) and of 2026-12-19 (vite fix done by the host session on main then main merged into the dedicated branch,
   never the reverse; B47 waits for B61), revisions table, per-fiche outcome, rulings, deferred minors, known gaps
   (revocation path of D-12 untested — no signed registry in the harness; Windows/WireGuard-NT and kernel paths
   not run on target; CI Windows not run), environment.
4. ETAT.md: header date 2026-12-19 (clôture de B61); B61 row → clos with link; « Prochain batch » → B47 then B48
   (eligible, B47 waited for B61 by owner decision); a short « Pour Fable » paragraph if ETAT has the place for it,
   else in RELECTURE-HEBDO.
5. BATCHES.yaml: B61 status done (same field/values as other closed batches).
6. RELECTURE-HEBDO.md §4: one row for B61 (range, points to look at: the D-56 design ruling « référence établie à
   la pose », D-17 lazy revocation and the contract rewording, D-12 commit-time re-read and the untested
   revocation, deferred minors, host vite fix on main) and one row for « fusion de main 59179d43 (vite) dans la
   branche dédiée ».
7. Archive the B61 working files into formal/governance/corrections/reviews/B61/ (briefs, facts, reports,
   reviews, re-reviews, final review, ledger progress.md, closure brief), scrubbed: replace the home directory by
   `~`; do not copy the regression logs (cite them by result only), packages (*-package*.txt, final-review-*.txt)
   or scripts (classify*.py).
8. Validators: for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do
   python3 -I $f | tail -1; done ; then `python3 -I formal/results/ind-01/import_results.py` (regenerate IND-01
   tracking and SUIVI) — all must be errors 0 (staleness from TOOLS-PIN host pins is expected and not an error).
9. One commit `docs(formal): close B61 (FIX-02)` with trailer `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`;
   then regenerate IND-01 again and `git commit --amend --no-edit -a` if tracking changed; re-run the validators.

Deferred minors to list (from progress.md rulings): D-08 M-2, M-4; D-17 M-3; D-16 M1, M2, rest of M3; D-12 M3, M4;
contract follow-up: one 81-column line, « et pas plus tard » → « ni avant ni après ». Owner-flagged, not edited:
ADR-005 l. 377-378 « deux secondes » (D-31), l. 816-819 « à l'acceptation » (D-10); the campaign reading of
« touche un invariant » as « modifie ou relâche ».
Report: ~/.cache/helios-formal/b61/closure-report.md. Final reply short: status, commit SHA, validator summary.

## Additions after the whole-branch final review (see progress.md ruling)
10. New fiche D-57 in fixes.yaml: status `a_classer`, source `checkpoints/B61.md`, nature `écart`, batch null (Fable
    classifies and batches it), rationale/proposition from final-review.md I-1 (case 1: a PSK write awaiting its ack
    lands after a removal then readmission, leaving an old-admission PSK on the data plane of the readmitted peer;
    case 2, pre-existing: runtime secrets adopted at submission, routes/network.rs ~196, reload.rs ~81); proposition
    (non binding): admission epoch on InstallPskRequest refused after a removal of that key; secrets adopted at
    orchestrator apply time. Respect the fiche schema and check_corrections rules for `a_classer`.
11. D-17's fiche: append one sentence to its rationale: the slot part is merged; the data-plane residual found by
    the whole-branch review is D-57.
12. Checkpoint: a section « Revue d'ensemble » (verdict, I-1 → D-57 ruling, minors M-1..M-3 deferred).
    RELECTURE-HEBDO B61 row: add D-57 and the merge-with-open-Important ruling as points for Fable.
