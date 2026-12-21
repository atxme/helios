# B47 final re-review (fix e6f6110a over d48b495e)

Validators re-run: check_exp_0304 errors 0 (669 cases), check_exp_05 errors 0 (467 cases); __pycache__ removed; worktree clean. No /home path in formal/validation/exp-03..05. gen_exp04_yaml.py has no remaining reference in the tree.

## Finding Verdicts

- I-1 ADDRESSED. exp-03.yaml:53 adds G-09 (verbatim wording, routed to EXP-PLAN reprise or a later lot); exp-03.yaml:548 now reads "IFC-11.c6 : non couvert par B47, voir G-09". EXP-05 sentence untouched, as ruled. Nothing renumbered. (B47.md routing record is a closure item for the coordinator.)
- I-2 ADDRESSED. exp-04.yaml:1054 (quantity Q-xx ou LQ-04-xx), :1057 (family: handshake, publication, observation ou injection), :469 (Q-15 forbids: S-08; S-08 is id at :891, matches clock_injection step :212). Optional E-10 extension not done (allowed).
- I-3 ADDRESSED. exp-05.yaml:537 (CR-02 scoped: restore follows the ack when the pose was acknowledged; W2 restore precedes the guard's rollback decision) and :190 (OR-06 cannot_conclude). Consistent with SC-03 and the E-24/E-26/E-30 rules (validator passes).
- I-4 ADDRESSED. Arrangement in exp-05.yaml:522 (S-05) and EXP-05.md:347: PSK must come due while the slot is preparing; lifetime path via a test client starting a negotiation in the 45 s before 24 h and staying silent through W4; silence path declared conditional/not reached; expected trace (three acked writes, restore, clear, "reclaiming" line) matches SC-09 event_order (EXP-05.md:234); discard rule if the previous slot is empty. CX-02 observable_how (exp-05.yaml:376) is conditional on that arrangement. Anchors checked on the exact line: server.rs:170 `const RECLAIM_POLL` (10 s); transaction.rs:1177 `reclaimable`, scan ends 1210 (`.collect()`), `let SlotState::Committed(..) else return None` confirms committed-only; transaction.rs:1242 "may have come due while the slot was `preparing`" (1241-1243 comment); lifetime rule transaction.rs:247 `age >= MAX_PSK_LIFETIME`; 45 s = DEFAULT_CONFIRMATION_TIMEOUT (protocol.rs:588-589). Arrangement is consistent with the code.
- m-1 ADDRESSED. result-EXP-05.yaml:107 `backend: linux` (gen_md_05.py).
- m-2 ADDRESSED. Both generators' LIMITS reworded; zero occurrences of "entrée modifiée depuis" in md/results of EXP-03..05 (the remaining hits are validator rule text, unaffected).
- m-3 ADDRESSED. gen_md_0304.py:77 renders `name : note`.
- m-4 ADDRESSED. gen_exp04_yaml.py deleted; exp-04.yaml:2 header says hand-maintained source.
- m-6 ADDRESSED. exp-05.yaml:161 OR-01 exact only on journal timestamps, Q-01 bracketed by the call witness.
- m-7 ADDRESSED. EXP-05.md:330-331 PC-08 before PC-09; EXP-04.md:181-182 G-09 before G-10; EXP-04.md:193-194 CI-04 before CI-05. Ids unchanged.
- m-8 ADDRESSED. EXP-03 G-01 defers to G-05 (owner of LQ-03-03..06, needed for E-18); EXP-04 G-09 reduced to "Suite de G-02" (exp-04.yaml:110), carrying only LINT/DD. Not a full merge, but duplicates removed and ids kept, as the brief allowed.
- m-9 ADDRESSED. exp-05.yaml LINT-05-04 note, SC-08 expected, PC-08 name the global `transactions` lock (transaction.rs:454; write_then_record 702-711, spawn at 711), tied to PC-08. No "verrou du slot" left. Anchors exact.
- m-10 ADDRESSED. Protocol note: "chaque essai qui dépasse le plafond" with IJ-01/02/07 named, IJ-03..06 excluded.
- m-11 ADDRESSED. S-02 (exp-05.yaml:501) and G-08 (:55) now say: calibration reads content to find the rank; injection selects by rank (when=). Agrees with §2.6 (EXP-05.md:198).
- m-12 ADDRESSED. gen_md_05.py:103 renders "comme au plan"; EXP-05.md:133,135 confirm.
- m-13 ADDRESSED. exp-04.yaml:459 Q-09 forbids now says monotonic clock CK-GW-MONO, duration.
- m-15 ADDRESSED. gen_md_05.py BASE_INPUTS adds EXP-02 and EXP-03 md+yaml; EXP-03 CP-06 range now l. 114-119 (exp-03.yaml:302). Fixtures INV-03-317..319 and INV-05-365..367 updated for shifted lines; validators pass.

## New Breakage in the Fix Diff

None blocking. Nits:
- Minor: CX-02 md "Observable par le protocole" cell stays "oui" (exp-05.yaml:375 `observable_by_protocol: true`); the condition lives only in observable_how. Acceptable, not an error.
- Minor: EXP-03 G-01 text is slightly telegraphic ("Pour la réinitialisation de la session, définie ici par ...").

## Out-of-Scope Observations

- B47.md routing of G-09 (I-1) and the closure items (D-58, D-59, CORRECTIONS §4, RELECTURE-HEBDO, IND-01 regeneration) remain for the coordinator's closure commit.
- m-5 and m-14 deferred by ruling.

## Verdict

APPROVED. All 17 findings ADDRESSED, 0 NOT ADDRESSED, 0 new breakage above Minor.
