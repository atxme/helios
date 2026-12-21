# B47 final fix report
Commit: see git log of formal-v5/B47 (one commit after d48b495e).
- I-1: exp-03.yaml open text -> "non couvert par B47, voir G-09"; G-09 added (verbatim wording). EXP-05 sentence untouched.
- I-2: exp-04.yaml quantity note LQ-04-xx, family note (handshake, publication, observation, injection), Q-15 forbids S-08. E-10 not extended (optional; no validator change, so no mutation replay).
- m-4: git rm gen_exp04_yaml.py; exp-04.yaml header says hand-maintained. No other reference found.
- I-3: exp-05.yaml CR-02 and OR-06 cannot_conclude scoped for W2. E-24/E-26/E-30 already agree (SC-03 event_order has RollbackTriggered last); no new rule.
- I-4: S-05 arrangement, SC-09 expected, S-05 expected, CX-02 expected/observable_how. Anchors checked: server.rs:170 RECLAIM_POLL, transaction.rs:1177 reclaimable (scan to 1210), transaction.rs:1242 comment "may have come due while the slot was preparing", mod.rs:41 MAX_PSK_LIFETIME. Cited in prose, not as new CP entries.
- m-1/m-2/m-3/m-12/m-15: generators (gen_md_05.py backend linux, "comme au plan", inputs exp-02/exp-03 md+yaml; both generators LIMITS wording; gen_md_0304.py name : note). EXP-03 CP-06 l. 114-119.
- m-6, m-7, m-8, m-9, m-10, m-11, m-13: yaml edits (G-05 EXP-03 kept as owner of LQ-03-03..06, G-01 points to it, because E-18 requires each LQ id to be covered by a gap; EXP-04 G-09 now "Suite de G-02").
- Fixture updates: INV-03-317/318/319 and INV-05-365/366/367 (md line numbers shifted).
- Order dependency: EXP-05 pins EXP-03 files, so regenerate EXP-05 after the last EXP-03 change.
Checks: check_exp_0304 errors 0 (669 cases), check_exp_05 errors 0 (467 cases), full loop all 0 except check_ind01 = 2. No __pycache__ left.
