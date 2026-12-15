# B60b T1 — gateway trust state for Orion, and QUIC TLS roots from it (D-55)

Worktree: ~/helios-wt/fix-formal-lot4 (branch fix/formal-lot4, from the formal campaign branch). Work only there. Never merge anywhere, never push.

## Read first
- Approved design (French): ~/.cache/helios-formal/b60b/design-v2.md — sections A.1, A.2, A.4 (§3.3 text) and C (tests). This task implements A.1, A.2 and the §3.3 contract change ONLY. A.3 (request targeting, pair verification in aether, memo) is task T2 — do not start it. Part B (D-37) is T3.
- Facts on the current code (file:line): ~/.cache/helios-formal/b60b/d42-facts.md
- Review that shaped the design: ~/.cache/helios-formal/b60b/design-review.md (findings I-1, I-2, I-5, I-6, M-3, M-4 apply to this task).

## What to build
1. In `crates/orion-core/src/key_negotiation.rs`, add to the `IdentityProvider` trait:
   `async fn gateway_trust(&self, profile: &ClientProfile, now_unix: u64) -> Result<Option<GatewayTrust>>` with default `Ok(None)`.
   Define `GatewayTrust` and `GatewayPair` (TLS leaf DER + PQ certificate per pair; the pair list; whatever the CA-PQ anchor is today for chain verification). Active pair always; next pair only when a transition is committed and `now >= activation_at`, built as `(next_tls.unwrap_or(active_tls), next_pq.unwrap_or(active_pq))`. Design it so T2 can use it for pair verification.
2. Implement it for `ProtectedIdentityStore`: read the gateway trust state AFTER the due promotion (same store opening / one unseal as `prepare_for_profile` if possible; at minimum after `promote_due` with the same `now`). Reuse `GatewayCertificateState` helpers (crates/aether/src/certificates/state/gateway_identity.rs, e.g. `acceptable_pq_fingerprints`) rather than re-deriving rules; check how the active leaf is retired at `retire_active_at` / `not_after` and make sure a promoted state never yields the retired leaf.
3. Fail closed: if `gateway_trust` returns `Some` with no usable pair (revoked), or returns `Err`, the connection is refused — never fall back to `settings.gateway_ca_der` / `settings.gateway_pq_certificate`, never union with them. Only `Ok(None)` keeps today's behavior (settings pins).
4. QUIC roots: where the client endpoint installs `gateway_ca_der` as the only rustls root (crates/aether-key-negotiation/src/endpoint.rs ~427 and its caller chain from orion-core), install instead the TLS leaves of all `GatewayTrust` pairs (deduplicated) when trust is `Some`. Thread the value through the existing preparation path (`prepare_for_profile_via` and what calls the transport) without opening the store twice per attempt if avoidable.
5. Clock window (I-5): a TLS handshake failure for an unknown/invalid peer certificate is today terminal (`is_terminal_negotiation_error`, crates/orion-core/src/backend/negotiation.rs ~51-67). Make it non-terminal (retried like a network error) only while a transition is committed and `now < activation_at + 30` (30 s = the contract's maximum clock drift, §4.5). Prefer a typed marker over string matching if you touch that classification; otherwise keep the change minimal and explain.
6. Never call `gateway_trust` on the release path (`release_for_profile` / `attempt_release`), to keep its two-second bound.
7. Contract, docs/specification/NEGOCIATION-DE-CLE-V5.md §3.3: replace exactly the two-line paragraph
   "La gateway présente un certificat X.509 auto-signé. Orion le vérifie avec le certificat public épinglé dans le profil et avec `server_name`."
   by the text given in design-v2.md §A.4 for §3.3 (verbatim, French).

## Tests (write them first where practical; temps virtuel/no wall-clock sleeps)
At least: active pair only (today's behavior through the trust path); next TLS root accepted from `activation_at` (TLS-only rotation, PQ-only rotation, both); revoked state → refused, no fallback; trust read error → refused, no fallback; `not_after - 1`, `not_after`, `not_after + 1` (read after promotion, retired leaf never returned); provider `None` → settings pins (unchanged); TLS failure inside the `activation_at + 30 s` window non-terminal, outside terminal; `release` never calls `gateway_trust` (a fake that panics if called during release). Existing `IdentityProvider` test fakes keep compiling thanks to the default method.

## Rules (root AGENTS.md)
- English code/comments/logs/commits; the contract in French. No `TODO`. No version edits. No CARGO_TARGET_DIR override.
- Build/test only via `scripts/wsl-cargo` from the worktree, CARGO_BUILD_JOBS=2. Never two cargo commands at once. Relevant: `-p aether`, `-p aether-key-negotiation`, `-p orion-core`, `-p orion-engine`; finish with `scripts/wsl-cargo fmt --all -- --check` and `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p orion-core -p aether-key-negotiation -p aether --all-targets -- -D warnings`, plus `check -p orion-engine --all-targets` and `check -p heliosd --all-targets` (heliosd has an `IdentityProvider` impl in interop tests).
- Commits: conventional, small and coherent (e.g. `feat(orion-core): read the gateway trust state for a negotiation`, `fix(orion-core): accept the next gateway TLS leaf from its activation`, `docs(protocol): pin the gateway TLS leaves from the trust state`). Body cites the formal records D-55 (and D-42 for the shared trust read). Each ends with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Do not dispatch subagents. If a design point is impossible or ambiguous in the code, stop and report NEEDS_CONTEXT with the precise question.

## Report
Write it to ~/.cache/helios-formal/b60b/t1-report.md: design of `GatewayTrust` (final Rust shape), where the trust is read and threaded, tests added (names) and what each proves, proof that key new tests failed before (where meaningful), fmt/clippy/check results, commits, open points for T2. Return only: status, commit SHAs, one-line test summary, concerns in one line.
