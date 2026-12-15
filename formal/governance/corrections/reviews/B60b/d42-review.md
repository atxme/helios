# B60b T2 review (D-42): target the PQ leaf of the served pair, verify the pair

Reviewer: distinct reviewer. Scope: commits 43d64369, 95c1a78e, c8f553db on fix/formal-lot4. Read: brief, design-v2 (A.3, A.4, C), design-review (C-1, I-3, I-4), T1 report/review, T2 report, the full review package, and the worktree code where a doubt existed. No code edited, no suite re-run.

## Verdicts

- **Spec compliance: ❌** (two items to fix, neither is a security defect: the contract insertion breaks the original sentence; the "once per pair per sequence" rule is weakened to "per attempt" and the worst case is not documented). Everything else in the brief is met.
- **Quality: Changes requested** (the contract reflow is required; the rest is Minor).

Counts: Critical 0, Important 2, Minor 7.

## Answers to the review questions

### 1. Pair verification (C-1): sound

`AuthenticatedKeyNegotiationResponse::verify` (crates/aether/src/key_negotiation/messages.rs, the new `verify`) takes a `TargetedGatewayPair` (one TLS leaf, one PQ leaf, anchors) and the observed TLS leaf.
- (a) `served == request.gateway_certificate_fingerprint` and (b) `served == target.pq_certificate.fingerprint()` are one `||` test, after the PQ chain has been checked under any anchor. A free set never reaches `verify`. The trust set stays in orion-core (`GatewayTargets`, private `Candidates`, `targets_for`).
- (c) is `observed_tls_leaf_der != target.tls_leaf_der` -> `GatewayTlsLeafMismatch`.
- Mixed generations: the target is chosen only among pairs whose `tls_der == observed leaf` (`targets_for`). A MITM holding a still-valid TLS leaf (the active one during the overlap) is therefore aimed at the active PQ leaf and cannot answer with the next PQ leaf (fingerprint mismatch) nor forge the active one (no PQ key). Where two pairs share the TLS leaf, either is authorised by construction (PQ-only rotation), so accepting either is not an extension. A PQ leaf outside the state cannot pass: it must equal a state pair's PQ leaf.
- The self-signed branch (issuer == subject) stays safe even when anchors exist: such a leaf only passes if its fingerprint equals the targeted pair's leaf, which is in the state.
- Empty anchors with a CA-issued leaf gives `MissingPqCertificateAnchor` (fail closed); the first anchor's error stands.
- Caveat (Minor m-1): in production condition (c) is vacuous. `Target.tls_leaf` is copied from `pair.tls_der`, which was selected by equality with the observed leaf, and for the enrolment pin `tls_leaf` is set to the observed leaf itself. The effective binding is `targets_for`. The check is still worth keeping as defence in depth, but the claim "(c) verified in aether" should not be read as an independent control. The unit test for (c) is correct on its own terms.
- Gateway side unchanged: no non-test caller of `verify` outside orion-core (grep over crates/tools); heliosd only builds responses (`authenticate_response`) and rejects a request naming another fingerprint through `assert_addressed_to` with `PublicError::Rejected` before any slot moves (protocol.rs ~62-80). That is exactly the "uniform rejected" the client switches on.

### 2. TLS leaf accessor (I-3): correct
`PendingChallenge::gateway_tls_leaf` reads `self.connection.peer_identity()`. In `prepare`, `open_challenge` returns the race winner `(endpoint, pending)`; the leaf is read from that same `pending`, which is then moved into `send_request` -> `negotiate`. The same variable is read and sent, so the guarantee is by construction. The accessor test uses two gateways and two separate pendings; no test races two candidates inside `prepare` (the report says so). Acceptable, see m-4.

### 3. Switching (I-4)
- Immediate: the switch is inside `prepare` (a loop over `open_challenge` + `send_request`), no sleep; `negotiation.rs` untouched. Choice justified (a new connection and challenge are needed anyway; the attempt loop is stateless). I agree.
- Only typed: `is_gateway_refusal` downcasts `TransportError::Rejected(PublicError::Rejected)` along the anyhow chain. `Internal`/`Protocol` do not switch (tested). Rate-limit and non-admitted peer close the connection with `TransportError::Protocol`, not `Rejected` (server.rs ~355-376), so a rate-limited identity does not amplify load by switching. Good.
- Memo: written only in `NegotiatedKey::confirm()` after the commit signature verified; keyed by `profile.name`; it only orders candidates (a stale entry matching no candidate is ignored); poisoned mutex handled. Good.
- **Budget (Important I-1)**. The gateway charges the per-identity budget per connection after mTLS (server.rs ~360: `per_identity.admit` once per accepted connection), and the per-address budget per handshake (8 per 60 s each, `lib.rs` 96-120). Every switch is a new connection. Per attempt: at most 2 connections; over the 3 attempts of `negotiate_and_mount`: at most 6, spread over at least 22 s (2 x 11 s). 6 <= 8 holds, but only if nothing else shares the 60 s window and the RFC 8305 race never lets a loser complete mTLS (each loser that reaches mTLS is charged too). With a dual-stack race where both candidates complete, 6 becomes up to 12 > 8. A second connect sequence started within the window (user retry, renewal over the tunnel) also exhausts the budget earlier than before (today 3 per sequence, now 6 in the PQ-only overlap). This occurs only in the shared-TLS overlap (single candidate otherwise: unchanged 3), and only in the failure path where no authorised pair is served, so it is not a security issue, but it is a real weakening of the margin the design-review explicitly asked to keep ("au plus une visée par feuille candidate par séquence ... plafonnées par la limite de 8").
  - Deviation from the design: "per sequence" became "per attempt". The report discloses it. It matters only for the margin above. Not retrying a refused pair in attempts 2 and 3 would also be wrong when the operator restarts the gateway between attempts (11 s apart), so a hard once-per-sequence is not obviously better. Hence the requirement below is to make the cost explicit and bounded, not necessarily to change the policy.

### 4. CA-PQ anchors (T1 I-1): correct
`GatewayTrust::from_state` carries `state.acceptable_anchors(now)` (gateway_identity.rs 601-610: current, plus next only when `now >= ca_activation_at`). Revoked: empty pairs -> `GatewayTrustRevoked`. Unreadable state: error, no fallback (T1 unchanged). `None` trust: single anchor from the profile, as before (`enrolment_pin`). Tests cover before/at/after activation and promotion at the end of the overlap (certificate_renewal tests) and aether `verify` with one vs two anchors.

### 5. Contract §13 step 7: broken, exact reflow required
Currently (docs/specification/NEGOCIATION-DE-CLE-V5.md 2331-2340) the text reads « ...dans l'état actif/suivant du profil — la feuille PQ ... sur `rejected`, sans attendre. et la signature ML-DSA-87 gateway. Il exige ensuite ... ». The original sentence is cut by a period and continues with a lowercase « et ». The approved wording must be kept, so move it after the original sentence and drop only the leading dash (capitalising « La »):

```
Orion vérifie la version, la transaction, le challenge, le mode, la clé
WireGuard gateway, la chaîne du certificat PQ gateway sous la `CA-PQ` épinglée,
l'autorisation de son empreinte dans l'état actif/suivant du profil et la
signature ML-DSA-87 gateway. La feuille PQ de la réponse doit être celle que la
requête a visée, et appartenir, avec la feuille TLS présentée par la connexion,
à une même paire autorisée. Orion vise la paire dont il a observé la feuille
TLS ; si les deux paires partagent cette feuille, il vise d'abord la dernière
acceptée puis l'autre, sur `rejected`, sans attendre. Il exige ensuite
`confirmation_timeout_secs` dans `[1, 45]` et `psk_lifetime_secs = 86400` en
`ml_kem` ou `0` en `static_psk` ; une valeur hors borne est refusée, jamais
corrigée.
```

The owner approved the sentence with an insertion point; moving it one clause later and dropping the dash is a layout fix, but it should be reported to the owner as such. Out of scope, noted: « sous la `CA-PQ` épinglée » stays singular while the code accepts every anchor in force (m-5).

### 6. Tests
- Real QUIC targeting tests (11, loopback `FakeGateway` with real ML-DSA keys and the real "request names a leaf I do not serve -> rejected" rule): they exercise `prepare_for_profile` end to end and prove what they claim: TLS-only, both rotated, PQ-only next-first with immediate switch (2 requests, commit verified under the final pair), memo set only after a verified commit (two unconfirmed negotiations leave the order unchanged), at most one request per pair, only `rejected` switches (`Internal`, `Protocol`), foreign-leaf response refused, next anchor, `None` trust. Honest and realistic.
- aether `verify` tests: the first mutation of the fingerprint check passed and exposed a gap which was then closed (good practice). The three-way assertion in `a_response_leaf_other_than_the_targeted_one_is_refused` covers (a)/(b) separately.
- M-4 tests (`read_gateway_trust` None for no trust block, error for empty/absent identity; `gateway_trust` None only without trust state): correct and direct.
- "No 11 s": the proof is wall clock `< 5 s` plus structure (no sleep in `prepare`). A paused clock is not usable with real UDP/QUIC (auto-advance would fire connect timeouts), so I consider the wall-clock bound adequate for this layer. It does not exercise `negotiate_and_mount`, which is where an 11 s delay could creep in; no test asserts that the loop does not sleep for the first-attempt switch, but since the switch is inside `prepare` that cannot happen without changing `prepare`'s contract. Accepted (m-3).
- The report claims 13 mutations; its list gives 4 (aether) + 8 (orion-core) = 12. Cannot verify from the diff which is the 13th (⚠️ below).

### 7. Quality
- One commit (95c1a78e) mixes aether `verify`, orion-core targeting and the M-4 tests. The `verify` signature change breaks its only caller, so the two cannot be split into compiling commits without a transitional shim. Acceptable. The M-4 tests (independent of the API change, read-only coverage) and the `tools/helios` adaptation could have been separate commits; Minor m-6. Commit messages and Co-Authored-By per brief; the diff has no version edits, no TODO, no wire change, no D-37 work.
- Naming and structure fine (`GatewayTargets`, `TargetedGatewayPair`, `Exchange`/`Sent`). `send_request` has `#[expect(clippy::too_many_arguments)]` with a reason: acceptable but a small `Request` context struct would avoid it.
- English comments throughout; contract in French. No dead code seen; `let _ = current_private;` in `a_leaf_issued_by_the_next_ca_...` (targeting.rs) is a leftover that should just be `_current_private`.

## Findings

### Critical
None.

### Important
- **I-1. Handshake/identity budget in the shared-TLS overlap (crates/orion-core/src/key_negotiation.rs, `prepare` loop; budget in crates/aether-key-negotiation/src/lib.rs 96-120, server.rs ~360).** Up to 2 connections per attempt, 6 per sequence, charged to the same identity and source address (8 per 60 s each); race losers that complete mTLS are charged too (up to 12), and a second sequence within the window is rate-limited sooner than before. Required change: (1) state the worst case honestly in the code comment above the loop and in the T2 report/commit body (6 connections per sequence, margin 2, plus race losers), and (2) pick one: either keep a refused pair out of the later attempts of the same sequence only when it was refused and then a lone attempt cannot succeed (not recommended, see above), or accept the per-attempt policy explicitly. I recommend (2) with the documentation, and the owner's confirmation that "per sequence" means "per attempt". If the owner wants the strict reading, carry the refused fingerprints across attempts through `prepare_for_profile` state and expect to lose the restart-between-attempts recovery.
- **I-2. Contract text (docs/specification/NEGOCIATION-DE-CLE-V5.md ~2331-2340).** Sentence broken (« sans attendre. et la signature ... »). Apply the reflow in section 5 above.

### Minor
- m-1. crates/orion-core/src/key_negotiation.rs `Target.tls_leaf` / `targets_for`: condition (c) of `verify` is satisfied by construction in production (leaf copied from the pair selected by equality with the observed leaf; enrolment pin copies the observed leaf). Say so in the doc comment of `TargetedGatewayPair` (or in the report) so nobody reads (c) as an independent check; the effective control is the `tls_der == observed` filter, whose negative case is covered by `targets_for` unit test and the mixed-generation mutation.
- m-2. `refused: Vec<String>` is keyed by PQ fingerprint only (key_negotiation.rs `prepare` loop). If the second connection reaches another TLS leaf (e.g. the race lands on another candidate address) that holds a pair with the same PQ fingerprint, that pair is wrongly considered refused and the attempt fails with "the gateway refused every pair its TLS leaf can be paired with". Key it by (TLS leaf, PQ fingerprint). Low probability.
- m-3. The "no 11 s" test is wall-clock (`< 5 s`, targeting.rs `a_pq_only_rotation_names_the_next_leaf_first_...`). Acceptable (a paused clock does not work with real QUIC), but add a one-line comment saying why no paused clock is used and that the proof is structural.
- m-4. No test races two candidate addresses in `prepare` to show the leaf read comes from the winning connection (brief asked for it; it holds by construction since `pending` is read and sent). Optional: one test with two loopback gateways serving different TLS leaves, the first delayed, asserting the request names the pair of the winner.
- m-5. Contract still says « sous la `CA-PQ` épinglée » (singular) while the code accepts the current and next anchors; not in the T2 brief, flag to the owner for a later contract pass.
- m-6. Commit granularity: M-4 tests and the `tools/helios` adaptation could be separate; not blocking.
- m-7. `let _ = current_private;` (targeting.rs `a_leaf_issued_by_the_next_ca_is_accepted_only_with_that_anchor`): use `_current_private`.

## Required changes (to approve)
1. Reflow the contract sentence exactly as in section 5.
2. Document the connection budget of the per-attempt switch (6 per sequence, margin 2 against 8, race losers charged) in the comment above the `prepare` loop and in the report, and get the owner's acceptance of "once per pair per attempt" (or implement the strict reading).
3. (Recommended, small) m-2 key `refused` by (TLS leaf, PQ fingerprint); m-7.

## ⚠️ Cannot verify from the diff
- The 13th mutation (the report enumerates 12) and that each mutation actually failed before restoration: only the report is available.
- Windows build and the full `scripts/regression.sh` (not run per the report; I ran nothing).
- Whether RFC 8305 race losers in a dual-stack deployment complete mTLS in practice (affects the I-1 worst case; depends on network timing, not on the code).
- That no consumer outside the workspace (fuzz workspace, other worktrees) still builds the old `verify` / `KeyNegotiationClient` shape: grep over the worktree found none, the fuzz workspace was not checked by the implementer.
