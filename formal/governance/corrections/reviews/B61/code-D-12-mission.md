# Mission D-12 (B61) — re-read the client trust at commit

Owner decision (2026-12-18): « Relire au commit ». The gateway re-reads the client's trust at commit time.

Contract (already written on the branch, commits 2d65138f and 71dccb0d; read `git show 71dccb0d`):
docs/specification/NEGOCIATION-DE-CLE-V5.md §11.2 step 4 now opens with: re-read the client trust
(certificate validity at that instant, revocation, pins and anchors in force), then raise the floor if
the mode is stronger, then persist the floor and wait for disk sync. Step 2 keeps signature, challenge
and transaction checks. A failed re-read refuses the commit with the conditional rollback (§11.1
priority 5; the D-08 generation check stays). §3.4 points to step 4. The re-read does not depend on the
peer's admission, which is checked against the slot separately (settle_admission, D-17 logic).

Current code (crates/heliosd/src/key_negotiation/):
- Request: TLS fingerprint resolved to the peer at protocol.rs ~87; issuers and PQ signature checked
  at `now` at protocol.rs ~169-172 (find the function that does this evaluation).
- Confirmation: signature verified against `client_pq_public_key` stored in `Transaction` at prepare
  (protocol.rs ~490-543); two settle_admission calls at commit (protocol.rs ~633, ~680).
- Client TLS anchors are read once at startup (server.rs ~81-97): "anchors in force" = those loaded;
  do not add an anchor hot-reload.
- Nothing re-evaluates certificate validity, revocation or pins between the request and the commit.

Required:
1. Right after the proof wait and before raising/persisting the floor (step 4), re-run the same trust
   evaluation the request used (reuse the existing function — no duplicated rule) for the transaction's
   client, at the current instant: certificate validity, revocation, pins/identity as currently read.
   Keep in the Transaction what is needed to do so (e.g. the client certificate/chain or its identity),
   nothing more.
2. On failure: refuse the commit, apply the conditional rollback (same path as other commit failures,
   D-08 generation passed), no floor change, no persistence, no durable effect; log at the existing
   level/format.
3. Test first: a transaction prepared with a valid client, whose certificate becomes revoked (or
   expired) while `preparing` — the commit must be refused and the slot restored; must fail on the
   current code. If revocation is hard to simulate, use expiry via the clock the code already uses.
   Plus a test that a still-valid client commits as before.
Commit: `fix(heliosd): re-read the client trust at commit (D-12)`.
Report: ~/.cache/helios-formal/b61/code-D-12-report.md.
