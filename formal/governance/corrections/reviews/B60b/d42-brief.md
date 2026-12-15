# B60b T2 — target the gateway PQ leaf of the served pair and verify the pair (D-42)

Worktree: ~/helios-wt/fix-formal-lot4 (branch fix/formal-lot4). Work only there. Never merge anywhere, never push.

## Read first
- Approved design (French): ~/.cache/helios-formal/b60b/design-v2.md — section A.3 (targeting, pair verification, memo), A.4 (§13 step 7 sentence, verbatim) and C (tests). Part B (D-37) is T3: do not start it.
- Review that shaped the design: ~/.cache/helios-formal/b60b/design-review.md — C-1 (pair verification, not a free set), I-3 (TLS leaf of the winning connection), I-4 (fallback policy).
- T1 report (what exists now): ~/.cache/helios-formal/b60b/t1-report.md, and the T1 review: ~/.cache/helios-formal/b60b/t1-review.md (Important I-1 and Minor M-4 are yours, see below).
- Facts on the code: ~/.cache/helios-formal/b60b/d42-facts.md.

## Interfaces from T1 (in crates/orion-core/src/key_negotiation.rs)
- `GatewayTrust { pairs: Vec<GatewayPair>, ca_pq_public_key: Vec<u8>, transition_activation_at: Option<u64> }`, `GatewayPair { tls_der, pq_certificate }`; `pairs[0]` is the active pair; next pair present only from `activation_at`; identical next pair dropped.
- `resolve_gateway_pins(settings, trust, now)`: today returns roots = `tls_roots()`, pinned PQ = `pairs[0]` (active only — this is what you replace), CA-PQ = `current_ca_public_key`. `None` trust → settings pins (unchanged behavior, keep it).
- `prepare_for_profile_via` reads trust once per attempt with one `now`; `GatewayRotationWindow` / `GatewayTrustRevoked` typed markers; `is_terminal_negotiation_error` in backend/negotiation.rs.

## What to build
1. Accessor on `PendingChallenge` (crates/aether-key-negotiation/src/client.rs) returning the gateway TLS leaf DER of ITS connection (`connection.peer_identity()`), i.e. the connection that will carry the request — not another candidate of the race (`request_challenge` races candidates).
2. Targeting in orion-core: candidate pairs = pairs of `GatewayTrust` whose `tls_der` equals the observed leaf. One candidate → target its PQ. Two (shared TLS leaf: PQ-only rotation) → target first the PQ last accepted for this profile (in-process memo keyed by profile, set only after a verified commit), else the next pair; on a uniform `rejected` from the gateway, switch IMMEDIATELY to the other candidate, without `KEY_NEGOTIATION_RETRY_DELAY` (11 s), at most one try per candidate pair per sequence, within `KEY_NEGOTIATION_ATTEMPTS`. Only a `rejected` switches the target (typed marker, not string matching); network errors/timeouts don't. With `None` trust, today's single settings pin is the only candidate.
   Decide the cleanest place for the immediate switch (inside one attempt re-requesting a challenge on the same or a new connection, or in the attempt loop with the delay skipped for this marker) and explain it; the gateway's 8 attempts per identity per minute must not be exceeded.
3. Pair verification in aether (`crates/aether/src/key_negotiation/` response `verify`, single production caller `key_negotiation.rs` ~448): replace the single pinned leaf by the targeted pair and require (a) fingerprint(response.certificate) == request.gateway_certificate_fingerprint, (b) that leaf is the targeted pair's PQ leaf, chained under an accepted CA-PQ anchor, (c) the observed TLS leaf is the targeted pair's TLS leaf. The trust set never leaves orion-core. Adapt test call sites (`crates/aether/src/key_negotiation/tests.rs` ~829, 892, 921). The gateway side does not call this verify — confirm and keep it unchanged.
4. CA-PQ overlap (T1 review I-1): carry the accepted CA-PQ anchors at `now` (`acceptable_anchors(now)` or equivalent from the gateway certificate state: current, plus next from `ca_activation_at`) instead of only `current_ca_public_key`, and verify the PQ chain under any of them. Fail closed exactly as T1 does. `None` trust: profile anchor as today.
5. Test gap from T1 review M-4: add direct tests of `certificate_renewal::read_gateway_trust` / `ProtectedIdentityStore::gateway_trust` (profile without trust block → `None`; the empty-identity/error branch → error, no fallback).
6. Contract, docs/specification/NEGOCIATION-DE-CLE-V5.md §13 step 7: insert the sentence given in design-v2.md §A.4 for §13 step 7, verbatim (French), right after « l'autorisation de son empreinte dans l'état actif/suivant du profil ». Change nothing else in the contract.

## Tests (design §C, T2 part; virtual time, no wall-clock sleeps)
At least: TLS-only rotation targets the active PQ with the next TLS; PQ-only rotation (shared TLS) targets the memo / next first and switches immediately to the other on `rejected` (assert no 11 s delay, assert at most one try per pair); both rotated → next pair only; the TLS leaf read is the one of the connection that sends the request; `verify` refuses a PQ outside the targeted pair, a TLS leaf of another pair, and a response leaf ≠ request fingerprint; memo set only after a verified commit; network error does not switch the target; next CA-PQ anchor accepted from `ca_activation_at`, refused before; `None` trust keeps today's behavior; the release path still never calls `gateway_trust`. Show failing-before evidence by mutation for the key ones.

## Rules (root AGENTS.md)
- English code/comments/logs/commits; contract in French. No `TODO`. No version edits. No CARGO_TARGET_DIR override. No wire-format change (request/response/challenge structures unchanged).
- Build/test only via `scripts/wsl-cargo` from the worktree, CARGO_BUILD_JOBS=2; never two cargo commands at once. Relevant: `-p aether`, `-p aether-key-negotiation`, `-p orion-core` (with and without `--all-features`), `-p orion-engine`; finish with `scripts/wsl-cargo fmt --all -- --check`, clippy `-p orion-core -p aether-key-negotiation -p aether --all-targets -- -D warnings` with and without `--all-features`, `check --all-targets` for orion-engine, heliosd, helios (tools/helios).
- Conventional, coherent commits citing D-42 (e.g. `feat(aether-key-negotiation): expose the gateway TLS leaf of a pending challenge`, `fix(orion-core): target the PQ leaf paired with the served TLS leaf`, `fix(aether): verify the gateway response against the targeted pair`, `docs(protocol): state which gateway leaf a request targets`). Each ends with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Do not dispatch subagents. If a point is impossible or ambiguous in the code, stop and report NEEDS_CONTEXT with the precise question.

## Report
Write it to ~/.cache/helios-formal/b60b/t2-report.md: final API shapes, where targeting/switching lives and why, tests added and what each proves, mutation evidence, fmt/clippy/check/test results, commits, open points for T3. Return only: status, commit SHAs, one-line test summary, concerns in one line.
