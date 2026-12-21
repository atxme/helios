# B47 final whole-branch review (Opus)

Branch `formal-v5/B47`, base `66eac551`, head `d48b495e` (7 commits). Scope: T1 re-examination of EXP-01/EXP-02, T2 EXP-03 and EXP-04, T3 EXP-05. Reviewed against t1/t2/t3-brief.md, the B47 entry in `formal/BATCHES.yaml` and `formal/AGENTS.md`. Read-only: no file in the worktree, index or refs was changed. Running the validators created four git-ignored `__pycache__` folders. I deleted them at once and used `-B` for every later run. At the end `git status --short --ignored` is empty apart from `target/`.

## What I ran and checked

- All `check_*.py` under `formal/` and `validate_registry.py`. All give `errors: 0` except `check_ind01.py`, which gives `errors: 2` because `tracking.yaml` and `SUIVI.md` are not regenerated (expected: the coordinator regenerates them at closure). `check_exp_0102`: 20 rules, 404 cases. `check_exp_0304`: 32 rules, 669 cases. `check_exp_05`: 34 rules, 467 cases.
- `import_results.py` on a `git clone --shared` of the branch in the scratchpad, never in the worktree: `results=6 … 'périmé': 6`. All five RES-EXP-0x-01 results are périmé for the tool reason only (3.14.4 against 3.12.3). This matches the TOOLS-PIN ruling.
- The 108 structured code anchors (`code_path` of the five lots): the symbol is on the exact cited line in every case, not just within the ±3 window.
- The 43 third-party reads: the file was found in `~/.cargo/registry`, the symbol is on its line, and the SHA-256 is equal.
- File-qualified line references in prose (`data_plane.rs l. 364`, `protocol.rs l. 461`, `daemon.rs l. 251`, etc.): all resolve to the described code. The one off-by-one: EXP-03 CP-06 cites "commentaire l. 113 à 119", but the comment is at l. 114–119.
- The 17 unit-test names cited by the protocols all exist as `fn` in `crates/`.
- Every journal message and contract or register quotation cited by EXP-03/04/05 exists verbatim (`slot_renewal.rs:227`, `protocol.rs:459/625/694/792`, `transaction.rs:828/904/953/1220`, `aether…/transaction.rs:142`, `data_plane.rs:378/398`, contract l. 1782, 2107, 2121, 2188, `interfaces.yaml` IFC-04.c10, `events.yaml` l. 1641).
- Every `inputs` blob in the five `.md` headers and the five results equals `git rev-parse HEAD:<path>`. Every `crates/…` file cited by a lot is pinned in that lot's inputs.
- Per-commit write scope: each commit touches only its task's folders. No home path, `TODO` or `FIXME` in any committed file, fixtures included (Windows and macOS paths are built from the `@WINHOME@` and `@MACHOME@` placeholders).
- EXP-01/EXP-02 `.md` against `.yaml` (no E-31 there): `code_path` rows and counter-test `expected` texts agree.

## Strengths

- The common core is genuinely shared. The 16 base trace fields (`run_id` … `source_ref`) are identical across all five lots, and every lot adds its own fields on top without renaming any. The result header has the same field set in all five results (`label: protocole`, `verdict: ouverte`, `target_real: false`, `reviewer: à désigner`). The tool line is the same everywhere, and the TOOLS-PIN limit is stated in every lot.
- The rule numbering of the three validators is coherent. E-00…E-19 keep the same meaning in `check_exp_0102`, `check_exp_0304` and `check_exp_05`, with lot-specific wording only. E-31 means ".md is the exact rendering of the machine file" in both new validators. The invalid-case format (`expect`, `document`, `patch`/`replace`, `expect_messages`, `expect_count`) is the same, as are the four AUTO self-checks and the `PERSONAL` pattern.
- Code anchors are exact and the code claims I re-read hold. Examples: the 90 s ceiling is the only path that destroys a negotiation task (`server.rs:291-301`). The guard's `Drop` spawns the rollback out of band (`transaction.rs:134-171`). Abandon is generation-guarded and owner-guarded (`transaction.rs:824-861`). The restore and the table record run in one detached task under the global transaction lock (`transaction.rs:702-730`). The in-memory PSK is restored on a `configure_peer` error, with no second write (`data_plane.rs:384-396`). Gateway freshness and reclamation use the wall clock (`observation.rs:72-76`, `transaction.rs:240-272`). Orion counts a future-dated handshake as fresh (`controller.rs:785-792`).
- Cross-lot citations are correct: EXP-02 G-03 (capture point), EXP-01 G-04 (multi-message peer), EXP-01 G-05 / EXP-02 G-07 (stale Q-10/Q-13), CE-04 of EXP-01/02. D-57 is handled the same way in all five lots (network configuration frozen, the trial discarded otherwise).
- Honesty markers are consistent. Unread sources (TP-04/05/06) always carry « non lu » / « à vérifier ». Injectors (INS-11, LINS-05-01) are proposals. Every counter-test has a « Ne peut pas détecter » column, and the guards of D-56 and D-08 are named as unit tests, not credited to the counter-tests.

## Issues

### Critical

None.

### Important

**I-1. EXP-03 hands IFC-11.c6 on the Orion two-write path to EXP-05, and EXP-05 declines it.**
- Where: `formal/validation/exp-03/EXP-03.md:421` and `exp-03/exp-03.yaml:547` say « l'atomicité de la réinscription en cas d'échec de la seconde écriture sous Linux (IFC-11.c6, EXP-05) ». `formal/validation/exp-05/EXP-05.md:98` and `exp-05/exp-05.yaml:42` say the two-write re-registration under Linux (« atomicité : IFC-11.c6 vu côté Orion ») is outside its row, « EXP-03 les signale comme reste ouvert, non repris ici ».
- Why it matters: IFC-11.c6 is a clause of both rows. On the Orion side (contract §12.3, « Garde de rollback côté Orion … Si la restauration échoue aussi … ») no lot of B47 owns it, yet each protocol points the reader to the other. Whoever plans the measurements would believe EXP-05 covers it. This is the only contradictory statement between protocols that I found, and the T3 producer flagged it as a concern. It was never resolved.
- Fix: in `exp-03.yaml`, replace « (IFC-11.c6, EXP-05) » with an explicit local gap, for example « G-09 : non couvert par B47 : EXP-03 n'injecte pas l'échec de la seconde écriture, EXP-05 est borné à la gateway », and add the G-09 entry. Regenerate the md with `gen_md_0304.py` (E-31) and rerun the validator. Record in B47.md where it is routed (EXP-PLAN reprise or a later EXP lot). EXP-05's sentence can stay.

**I-2. EXP-04's normative trace schema still carries EXP-03 text, and one step reference went stale in the S-06 renumbering.**
- Where:
  - `formal/validation/exp-04/EXP-04.md:371` (`exp-04.yaml:1055`): `quantity` « Q-xx ou LQ-03-xx ». EXP-04's local quantities are LQ-04-xx.
  - `EXP-04.md:372` (`exp-04.yaml:1058`): `family` « pose, handshake, publication ou restauration ». EXP-04's event types and synthetic example use `handshake`, `publication`, `observation` and `injection`, and its `required_families` is exactly those four. `pose` and `restauration` are not EXP-04 families.
  - `EXP-04.md:129` (`exp-04.yaml:470`): the Q-15 « Interdit » says « seule l'étape S-07 le dit » for clock restoration. Since 7c801eed inserted the new S-06, restoration is S-08 (S-07 is observation, and `clock_injection.restoration.step` is already S-08).
- Why it matters: the field table is what the person writing the trace follows. As written, it contradicts the event-type table two rows below it, so a conforming trace would use a family the lot does not define. The cause is `formal/validation/exp-03/gen_exp04_yaml.py:229`, which copies `e3['trace_schema']['fields'][:16]` verbatim. E-10 and E-31 cannot see it, because the md faithfully renders a wrong yaml.
- Fix: correct the two field notes and the S-07 reference in `exp-04.yaml`, then remove or fix `gen_exp04_yaml.py` (see m-4). Regenerate the md and rerun the validator. Optionally, extend E-10 so that the `quantity` note names the lot's own LQ prefix and the `family` note lists exactly the families of `event_types`.

**I-3. In EXP-05, success criterion CR-02 contradicts the corrected W2 scenario SC-03.**
- Where: `formal/validation/exp-05/EXP-05.md:347` (`exp-05.yaml:537`): « Dans chaque essai avec annulation ou échec, … l'appel de restauration suit l'acquittement de la pose … (OR-05, OR-06) ». `EXP-05.md:220` (SC-03, W2) says « la pose n'est jamais acquittée (aucune ligne « peer PSK slot installed ») » and orders the restore before RollbackTriggered. OR-06 (`EXP-05.md:166`) also requires Q-03.
- Why it matters: W2 is an « échec » trial, so as written every correct SC-03 trial fails CR-02. The fix round for I-1 corrected SC-03, E-24, E-26 and E-30, but not the criterion. An operator would record false failures, or would quietly ignore a criterion.
- Fix: scope CR-02 to the guard windows, or reword it, for example « … l'appel de restauration suit l'acquittement ou le retour en erreur de la pose … ; en W2 la restauration précède la décision de rollback de la garde (SC-03) ». Say the same in OR-06's « Ne conclut pas ». Regenerate the md.

**I-4. EXP-05 SC-09 / CX-02 (D-16) cannot be set up as written.**
- Where: `EXP-05.md:226` (SC-09: « le slot précédent est un PSK négocié dû à la réclamation (pair silencieux depuis plus de 300 s, ou échéance de 24 h) »), `EXP-05.md:233` (CX-02 « Observable par le protocole : oui ») and `EXP-05.md:339` (S-05 « jouer … la restauration d'un PSK dû (SC-09) »).
- Why it matters: a PSK that is already due before the reservation is cleared by the periodic reclaimer within 10 s (`server.rs:170`, `RECLAIM_POLL`; `transaction.rs:1177-1210` scans only `Committed` slots). The preparation then finds an empty previous slot, and the D-16 path is never reached. D-16 is reached only when the PSK becomes due while the slot is `preparing`, as the comment on `reclaim_restored` says (`transaction.rs:1238-1243`). No step tells the operator how to arrange that:
  - The lifetime path needs a test client, not Orion's 80 % renewal, to start a negotiation in the last ~45 s before 24 h and let it fail through W4.
  - The silence path is hardly reachable by a peer that renews through a live tunnel.

  As written, "observable: oui" rests on a scenario the operator cannot set up.
- Fix: add the arrangement to S-05 (or to a new precondition), with the timing window and the two-write trace it expects. Qualify the silence path as conditional or not reached. Make CX-02's « observable » conditional on that arrangement. Regenerate the md.

### Minor

- **m-1. Header fields differ between lots.** EXP-01/EXP-02 `.md` headers have no `producer` (their results do; EXP-03..05 have it in both). `result-EXP-05.yaml` has `backend: n/a`, although the lot is PLT-LINUX only and EXP-01 uses `linux` for the same case (`schema.yaml:34`: `linux, wgnt, n/a`). Fix: `backend: linux` for EXP-05; `producer` in the EXP-01/02 headers whenever they are next touched.
- **m-2. The limits of EXP-03/04/05 name a périmé reason that does not apply.** The limits (`EXP-03.md:427`, `EXP-04.md:431`, `EXP-05.md:456` and the results) say « Le classement « périmé » d'IND-01 (entrée modifiée depuis la production) et l'écart d'outil … ». The IND-01 import gives the tool mismatch as the only reason. Reword to « le classement « périmé » d'IND-01 pour l'écart d'outil … ».
- **m-3. `gen_md_0304.py` renders interval notes badly.** It renders a local interval as `note + ' ' + name` (`exp-03/gen_md_0304.py:77`), which produces run-on cells (« … à mesurer, non lu fenêtre de désaccord des PSK … », `EXP-03.md:143-145`, `EXP-04.md:137-138`). `gen_md_05.py:104` renders `name : note`. Align the first on the second.
- **m-4. `exp-03/gen_exp04_yaml.py` is a second, unenforced source of truth for `exp-04.yaml`.** No rule loads it. It has no `__main__` guard and writes the file on import. Its docstring tells the next editor to « Relancer, puis gen_md_0304.py », which would silently revert any hand edit made to `exp-04.yaml` (header: « engendré puis relu à la main »). E-31 would then pass. It is also the cause of I-2. Fix: delete it and make `exp-04.yaml` the source, as `exp-03.yaml` and `exp-05.yaml` are. Otherwise, enforce it with a rule like E-31.
- **m-5. Trace vocabulary for rollback differs between lots.** EXP-03 classes `orion_rollback` in family `restauration`, so OR-06 is « exact ». EXP-05 creates a separate `rollback` family, so LINT-05-04 is « deux familles ». The reserved fingerprint `000000000000` is defined only in EXP-05 (`EXP-05.md:396`), where it also covers « inconnu », although EXP-01..04 use it as a placeholder. Route to the EXP-PLAN reprise, so that B49 (EXP-RESULTS) does not join traces under two taxonomies.
- **m-6. Q-01 observability differs.** After its m-1 fix, EXP-05 declares Q-01 `bracket` in the lot (`EXP-05.md:124`) but keeps OR-01 « exact » on Q-01 < Q-03 (`EXP-05.md:161`). EXP-01/03 keep Q-01 `direct` with the same "no dedicated message" caveat. Either OR-01 says it is exact only on the journal timestamps, or it becomes bracket. Route the plan-level question (EXP-PLAN Q-01 `direct` « à vérifier ») to the EXP-PLAN reprise.
- **m-7. Identifier order.** In EXP-05, PC-09 comes before PC-08 (`EXP-05.md:322-323`). In EXP-04, G-10 comes before G-09 (`EXP-04.md:181-182`) and CI-05 before CI-04 (`EXP-04.md:193-194`).
- **m-8. Duplicate statements inside a lot.** EXP-03 G-01 and G-05 both define `orion_rollback`, `orion_restored` and LQ-03-03..06 (`EXP-03.md:185, 189`). EXP-04 G-02 and G-09 overlap (`EXP-04.md:174, 182`). Merge.
- **m-9. Wrong lock named in EXP-05.** SC-08 and LINT-05-04 say « le verrou du slot » (`EXP-05.md:142, 225`). The lock is the global `transactions` mutex (`transaction.rs:454`), owned by the `write_then_record` task for the whole restore (`transaction.rs:702-711`). Under IJ-06, every peer's preparation and the reclaimer wait, not just this slot's. Reword, and tie it to PC-08 (one test peer).
- **m-10. Wrong trial duration.** `EXP-05.md:327` says « Chaque essai injecté dure plus de 100 s ». That is false for IJ-03, IJ-04 and IJ-05 (0 s hold) and for IJ-06 (20 s). Say « chaque essai qui dépasse le plafond ».
- **m-11. EXP-05 contradicts itself on how the injected call is chosen.** §2.6 says the target call is chosen « par rang (when=), jamais par le contenu de la requête » (`EXP-05.md:190`). S-02 says « choisir l'occurrence visée … d'après le contenu de la requête » (`EXP-05.md:336`), and G-08 says « identifie l'appel visé par le contenu » (`EXP-05.md:263`). The intent is reconcilable (the calibration reads the content to find the rank; the injection uses the rank), but the wording contradicts itself. State it once.
- **m-12. Blank cells in EXP-05.** The « Observabilité dans le lot » column of §2.2 is blank for 8 of 10 rows (`EXP-05.md:125-133`). Render « comme au plan » instead of an empty cell.
- **m-13. Wrong clock description in EXP-04.** The Q-09 « Interdit » says « dater la lecture sur l'horloge murale (CK-GW-MONO) » (`EXP-04.md:127`). CK-GW-MONO is the monotonic clock.
- **m-14. The three validators judge invalid cases with different strictness.** `expect_only` exists only in `check_exp_05.py:1640`. Result regeneration (`result_drift`) exists only in `check_exp_05`. EXP-01/02 have no md/yaml rendering rule (no E-31): their md and yaml are hand-maintained. My spot check found them in agreement. Not blocking. Record it, so the next validator change converges them.
- **m-15. EXP-05 cites other lots without pinning them.** It cites EXP-02 and EXP-03 statements (`EXP-05.md:96-98`) without pinning those files in `inputs`. The EXP-03 CP-06 comment range should be l. 114–119, not 113–119.

## Ledger triage

Deferred minors:

- **RESULT-HEADER `batch` semantics for re-examined deliverables (T1).** Can wait. No validator or importer depends on it: IND-01 classifies the five results from inputs and tool, not from `batch`. Condition: B47.md must state that RES-EXP-01-01 and RES-EXP-02-01 keep `batch: B46` while `repo_sha` is 66eac551 and `producer` reads « réexamen B47 ». Otherwise a reader of B46.md would attribute the post-B61 content to B46. The weekly pass settles RESULT-HEADER.
- **`check_exp_0102` E-08 window mutant (±3 → +40).** Can wait. All 108 anchors are on their exact line, so the window has no live false negative today. The same window code is copied in `check_exp_0304.py:515` and `check_exp_05.py:545`, and none of the three validators has a case that shifts an anchor by 4 or more lines. In EXP-05, INV-05-091 happens to kill a +40 mutant only because the symbol also appears in an import. Fix in the next batch that touches the validators: one INV per validator with the anchor shifted by 4.
- **T3 survivors #239, #385/#386, #1026–#1060.** Can wait.
  - #239 (additional-read SHA branch) is equivalent on the current data, because EXP-05 has no `additional` third-party read.
  - #385/#386 is a delegation condition whose flips are equivalent under the other conjuncts.
  - #1026–#1060 are harness reporting lines (`run_cases`, `main`, missing-file messages) and the `expect_only`/`expect_count` judges, which only a failing tree or a deliberately wrong fixture exercises. None weakens a rule over the committed tree.
  - Later improvement: add AUTO-5/AUTO-6 self-checks (an `expect_only` case that trips two rules, and an `expect_count` mismatch) in all three validators.

Rulings:

- **Fable's weekly pass not run; the host proceeds (DEC-20).** Can wait. At closure, add the RELECTURE-HEBDO line in the same commit as B47.md (AGENTS.md *Relecture hebdomadaire*).
- **Re-examination of EXP-01/02 as T1 (DEC-18 (4)).** Sound; nothing to fix. Re-pinned anchors verified exact.
- **TOOLS-PIN §11 not pinned here.** Can wait; known and deliberate. Verified: the five results are périmé for the tool reason only. See m-2 for the wording that names a second reason.
- **Three producers, Sonnet; distinct Sonnet reviewers; Opus final.** Nothing to fix. B47.md must record the real assignment (AGENTS.md *Agents*), including the d48b495e trailer.
- **T1 out-of-scope routing.**
  - (a) EXP-PLAN Q-10/Q-13 and « Côté Orion » are stale. Can wait (weekly pass or EXP-PLAN reprise). All five lots consistently decline to use them.
  - (b) IFC-04.c7/c12 are stale. Must be done in the closure commit (CORRECTIONS §4), which precedes the merge. EXP-05 §6 repeats the c12 point.
  - (c) The Orion « within 45 s » message on an Unknown reference (`negotiation.rs:629`). Can wait; a cosmetic code item for a FIX batch.
- **T2 not started while T1 was under review.** Process only; nothing to fix.
- **I-1 accepted (CE-04 scope, T1).** Done and verified. The CE-04 scope text and the D-56 test names are present in EXP-01/02 md and yaml, and the tests exist.
- **T1 minors folded into round 1.** Done.
- **D-58 at closure (gateway wall-clock jump).** Must be in the closure commit, before the merge. EXP-04 BO-03, S-06 and §6 already describe the observation as « hypothèse non confirmée ». The fiche should point to EXP-04 BO-03 / S-06 as its test case, alongside EXP-12.
- **Doc misplacement in `observation.rs` l. 5-52: checkpoint only, no fiche.** Can wait. EXP-03 CP-04 and §6 state it.
- **T3 run in parallel with T2 under the pathspec rule.** Verified: no commit crosses folders. Nothing to fix.
- **T2 I-1 (md/yaml agreement through a committed generator).** Done for the md (E-31 fires). Residual: `gen_exp04_yaml.py` stays an unenforced generator of `exp-04.yaml` (m-4) and caused I-2. Fix together with I-2, before the merge.
- **T2 I-2 (BO-03 precondition).** Done (S-06). Residual: the S-07 → S-08 reference in Q-15 (part of I-2). Fix before the merge.
- **T2 minors folded.** Done.
- **T3 concerns 4a/4b sent to the reviewer before any fiche.** Done.
- **D-59 at closure (contract §11.3 / IFC-11.c6 « état »).** Must be in the closure commit, before the merge. EXP-05 SC-07 and §6 describe the in-memory-only restore, which is the observable side.
- **4b (« rolled back » logged before the abandon): checkpoint minor, no fiche.** Can wait. EXP-05 CP-15 and LQ-05-02 treat the line as a lower bound and forbid reading it as a done restore.
- **4c: no action.** Agreed.
- **T3 minors m-1..m-6 folded.** Done. m-1 introduced the Q-01 bracket/exact tension (m-6 here), which can wait.
- **Trailer of d48b495e left as is.** Agreed, can wait. Rewriting history is not worth it; record the real producer in B47.md.

## Declined to judge

- Whether strace `--inject` and `when=` behave as assumed on tokio worker threads (per-thread versus per-process counting, ptrace on a multi-thread runtime): the protocol marks it « non lu : à vérifier » and it needs the target.
- Kernel module, WireGuardNT driver, `wireguard.dll` and `wireguard-tools` behaviour (TP-04/05/06): unread by design; the claims are correctly hedged.
- Soundness of the D-58 reasoning and the classification of D-59 (contract or code): Fable classifies at closure and a FIX batch decides.
- `batch: B46` against `B47` for EXP-01/02 on the merits: a governance choice, triaged as can wait.
- Population sizes (20/10, 10/5): declared protocol choices, not derived from a power calculation.
- The producers' mutation scores (823/850, 1034/1062): not replayed. I was told not to run the generators, and I ran no mutation.
- Exact regeneration of the EXP-03..05 md and results beyond what E-31 (and `result_drift` for EXP-05) proves: generators not run by instruction.
- The content of the 1,363 invalid fixtures beyond the four I sampled (INV-127, INV-03-317, INV-03-321, INV-05-441) and the E-08 case listing.
- French grammar and style (for example « … et wireguard-tools (TP-06) non lu »): cosmetic, outside the requirements.
- EXP-PLAN staleness (Q-10/Q-13, Orion line): outside every B47 write scope; already routed.
- The Orion « within 45 s » message: already routed as a code minor.
- The TOOLS-PIN mismatch: a deliberate ruling.
- Non-reuse of the AUD-08 code maps: campaign policy (DEC-16), applied consistently.
- Whether D-58/D-59 should be cited inside the protocols after closure: the fiches do not exist yet and are expected in the closure commit, not in this diff.

## Assessment

**Ready to merge into `docs/verification-formelle-v5`: With fixes.**

I-1 to I-4 are text and machine-file corrections inside `exp-03/`, `exp-04/` and `exp-05/`. Each needs a regeneration of its md (E-31) and a validator run, then a short scoped re-review. Delete or fix `gen_exp04_yaml.py` (m-4) with I-2. The closure commit must carry D-58, D-59, the CORRECTIONS §4 entries (IFC-04.c7/c12), B47.md (real assignment, the `batch: B46` note for EXP-01/02, I-1 routing), the RELECTURE-HEBDO line and the IND-01 regeneration. The minors and the deferred ledger items can wait. No push, no merge to `main` (DEC-21).

Counts: Critical 0, Important 4, Minor 15.
