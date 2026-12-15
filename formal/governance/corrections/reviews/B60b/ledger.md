# B60b ledger — FIX-01 (D-37, D-42), DEC-20/DEC-21
Formal worktree: ~/helios-wt/formal-host (docs/verification-formelle-v5, 728e3c9f)
Fix branch: fix/formal-lot4 from the dedicated branch (DEC-21), merged back into it, never main.
State of both on main 03897935: formal/governance/corrections/reviews/B60a/etat-sur-main.md
## Steps
- [ ] 1. Design D-42 (accept active or next gateway leaf) — escalate if wire format/compat changes
- [ ] 2. Design D-37 (renegotiate at activation_at; drop network change + operator incident from §12.3)
- [ ] 3. Sonnet design review
- [ ] 4. Implement + review each
- [ ] 5. Regression, merge into dedicated branch, fiches fusionne, CORRECTIONS, checkpoint B60b, queue
- D-42 facts: d42-facts.md. Gateway serves one leaf (switch at operator restart after activation_at); challenge carries no fingerprint; Orion pins one PQ leaf (settings) and one QUIC TLS DER (gateway_ca_der), never updated; trust store acceptable_pq_fingerprints(now) exists (active+next from activation_at) but unused. NEW finding: QUIC TLS pin ignores next TLS leaf -> rotation breaks handshake (candidate fiche D-55).
- D-37 facts: d37-facts.md. Design written: design.md (D-42 set-based verify + target by served TLS slot, D-55 new: QUIC TLS pin next leaf, D-37 trigger in poll_renewal via receipt activation_at; §12.3 edit cites §12.5). Asking owner (touches Identity/trust section).
- Owner: D-42 target via served TLS slot; D-55 in B60b (fiche added, classe code, decided_by responsable).
- 3 design review dispatched (Sonnet) -> design-review.md. Ruling pending: implementers Sonnet (not Haiku) for B60b tasks — multi-crate trust/crypto integration — cost: higher token use.
- Owner validated design v2 (formal e1bf6b7f). Ruling: Sonnet implementers for T1-T3 (multi-crate trust/crypto). T1 dispatched, base 728e3c9f.
- T1 impl: c343dfa7, 31b3bf19, 16dddec7 (DONE_WITH_CONCERNS: extra store unseal per attempt; CA-PQ anchor from trust state; next PQ refused until T2). Review dispatched -> t1-review.md.
- T1 review: spec OK, quality Approved, 0 Critical, 1 Important, 5 Minor (t1-review.md).
- Ruling: T1 Important I-1 (state CA-PQ anchor = current only, not acceptable_anchors(now)) carried into T2, which reworks pair verification. Why: not a regression (profile anchor was static), and T2 owns the verify path. Cost if wrong: CA-PQ overlap refused until fixed.
- Ruling: T1 Minor M-4 (no direct test of read_gateway_trust None/empty-identity branches) carried into T2. Minor M-1 (unpromotable retired state) noted for the D-55 fiche. M-2, M-3, M-5 accepted as known limits.
- Task T1: complete (commits 728e3c9f..16dddec7, review clean, 1 Important carried to T2)
- T2 dispatched, base 16dddec7.
- T2 impl: 43d64369, 95c1a78e, c8f553db (DONE_WITH_CONCERNS: §13 sentence breaks French — my brief's insertion point; switch per attempt (≤2 handshakes/attempt); 11 s absence proven structurally). Review dispatched -> t2-review.md.
- T2 review: spec ❌, Changes requested; 0 Critical, 2 Important (I-1 connection budget, I-2 contract reflow), 7 Minor (t2-review.md).
- Ruling (T2 I-1 vs design "une visée par paire et par séquence"): accept "once per pair per attempt" and document the budget (≤2 handshakes per attempt, ≤6 per sequence + race losers, attempts 11 s apart) — why: the strict reading would carry refusals across attempts and lose recovery when the gateway restarts on another slot between attempts; the owner-approved contract sentence says only "puis l'autre, sur rejected, sans attendre", which per-attempt satisfies; the gateway's 8/identity/min limit stays enforced server-side, so worst case is a rate-limited attempt, not a security change — cost if wrong: one more rate-limited sequence during a PQ-only overlap; reported to the owner.
- Task T2: minor (deferred): m-1 doc that (c) holds by construction; m-2 key `refused` by (TLS leaf, PQ fp); m-3 comment why wall clock in no-11s test; m-4 no race test of winning connection; m-5 contract « CA-PQ épinglée » singular vs anchors in force (owner, later contract pass); m-6 commit granularity; m-7 `_current_private`.
- T2 fix round 1 dispatched (resume implementer): I-2 contract reflow verbatim from t2-review §5; I-1 budget comment. Base c8f553db.
- T2 fix round 1 done: bce93a2b, 13967cd1 (key_negotiation tests 49 ok, fmt ok). Scoped re-review dispatched -> t2-rereview-1.md.
- T2 fix round 1/5 (2 addressed, 0 open; commits c8f553db..13967cd1).
- Task T2: complete (commits 16dddec7..13967cd1, review clean after 1 round, 7 minors deferred)
- T3 dispatched, base 13967cd1.
- T3 impl: a278e5d5, 739ff020, e688a8b2 (DONE_WITH_CONCERNS: store method tested via pure fn (DPAPI sealing Windows-only); cache ≤60 s delay; fiche notes already in fixes.yaml D-37 proposition). Review dispatched -> t3-review.md.
- T3 review: spec OK, Approved, 0 Critical, 0 Important, 5 Minor.
- Task T3: minor (deferred): receipt not end-to-end in test 1; store glue not exercised on Linux (DPAPI); two fingerprint helpers over different encodings; no mutation for test 6; once-a-minute warn on persistent read error.
- Task T3: complete (commits 13967cd1..e688a8b2, review clean)
- Final review (Opus) dispatched -> final-review.md; full regression running in background -> regression.log (web/dist built).

## Final stage (2026-12-14)
- Full regression on e688a8b2: EXIT 0 (regression.log).
- Final review (Opus): Ready with fixes — Critical 0, Important 1, Minor 7 (final-review.md).
  - I-1 MUST FIX: D-37 activation renewal loops after RollbackToPrevious during overlap (promotion.rs:175-221 -> controller.rs:955/979). Fix: return candidate only while due promotion not applied to sealed record; else bundle served per snapshot_at. Tests: pure fn + controller rollback-during-overlap. Add shared fingerprint helper / cross-ref (T3 M3).
  - Fold into same wave: m-4 (log label on rollback renewal), m-7 (targeting.rs:603 `let _ = current_private;`).
  - m-2 needs ledger line: Ruling: accept two store unseals per attempt (design said one) — accepted in T1 review, no security impact — cost if wrong: extra DPAPI unseal latency per attempt.
  - m-1, m-3, m-5, m-6 -> fiche notes / formal-side step 5 (SPEC-STATE TR-A07, AMB-24, ROT §11.2 step 9).
- NEXT: dispatch ONE Sonnet fix subagent in ~/helios-wt/fix-formal-lot4 (base e688a8b2) with I-1 + m-4 + m-7 + T3 M3, then scoped re-review, regression, then merge --no-ff into docs/verification-formelle-v5 (NOT main).
- Ruling: accept two store unseals per attempt (design said one) — accepted in T1 review, no security impact, keeps trust read and identity read independent — cost if wrong: one extra DPAPI unseal per attempt (latency only).
- Final fix wave dispatched (Sonnet, base e688a8b2, brief final-fix-brief.md -> final-fix-report.md): I-1 + T3 M3 + m-4 + m-7.
- Final fix wave DONE: 6e77fdbe (I-1 + M3 shared helper + m-4 label + m-7). Implementer concern: controller test passes without fix (fake provider encodes prediction); "applied" = previous slot carries signed window.
- Ruling: scoped re-review on Opus instead of a cheaper tier — the I-1 fix is a state-equivalence argument over promotion/rollback, the subtlest change of the batch — cost if wrong: extra tokens only.
- Scoped re-review dispatched -> final-fix-rereview.md.
- Scoped re-review: Merge yes. I-1/M3/m-4/m-7 ADDRESSED. Minor deferred: N-1 controller test comment (activation.rs:212), N-2 earlier-window case in pure test (presented_identity.rs:92), N-3 comments controller.rs:951/promotion.rs:170 + shared error message.
- Ruling: N-1..N-3 deferred as fiche notes (one fix wave rule) — comments/test-strength only, logic verified in all states — cost if wrong: weaker regression guard on the controller path.
- Ruling: Windows CI for the identity-store glue not run — branch not pushed (DEC-21) and CI triggers need owner approval — cost if wrong: a Windows-only compile/behaviour issue surfaces when the formal branch eventually reaches main.
- Full regression on 6e77fdbe running -> regression-final.log.
- Final regression on 6e77fdbe: 90 suites ok, 0 failed; EXIT 1 only from cargo audit/deny on RUSTSEC-2026-0682 (fips204 0.4.6, published 2026-12-13, fix >=0.5.1), present on main too; branch touches no Cargo.lock/manifest.
- Ruling: merge B60b into the dedicated branch despite the red audit — the advisory is external, pre-existing on main and unrelated to the branch; all tests green — cost if wrong: the formal branch carries the same advisory as main until fips204 is upgraded (owner decision, on main).
- Merged fix/formal-lot4 into docs/verification-formelle-v5: 23da95b2.
