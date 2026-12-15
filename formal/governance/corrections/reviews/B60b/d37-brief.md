# B60b T3 — renegotiate the PSK when a renewed client identity activates (D-37)

Worktree: ~/helios-wt/fix-formal-lot4 (branch fix/formal-lot4; T1 and T2 already committed there). Work only there. Never merge, never push.

## Read first
- Approved design (French): ~/.cache/helios-formal/b60b/design-v2.md — Part B (all 7 points) and C (D-37 tests). Parts A are done (T1, T2): do not touch gateway trust, targeting or verify.
- Design review: ~/.cache/helios-formal/b60b/design-review.md — I-8 (compare the presented identity, not a recorded date), I-9 (interactions: expired PSK, 80 % timer, narrow link, clock skew, disconnected, only committed `next`), I-10 (release without promotion: known limit), "Tests à exiger (D-37)" (10 tests), "Contrat §12.3".
- Facts on the code (file:line): ~/.cache/helios-formal/b60b/d37-facts.md.

## What to build
1. When a PSK receipt is installed, record the fingerprint of the client PQ leaf actually presented in that negotiation (available as `identity.pq_certificate` in `prepare_for_profile_via`). Find how the receipt/negotiation result reaches the controller (crates/orion-core/src/backend/controller.rs, renewal.rs) and carry it there.
2. New `IdentityProvider` method (crates/orion-core/src/key_negotiation.rs), default `Ok(None)`: the fingerprint of the client PQ leaf that would be presented at `now`, applying the promotion rule (a COMMITTED `next` whose `activation_at <= now`; never a pending request), without promoting or writing. Implement it for `ProtectedIdentityStore` (reuse the existing promotion rule helpers; synchronous store I/O off the async runtime like `load`, via `spawn_blocking`). Never called on the release path.
3. `RenewalTrigger::IdentityActivation` (crates/orion-core/src/backend/renewal.rs) with its `describe()` text. In `VpnController::poll_renewal` (controller.rs ~859): AFTER the `receipt.expired` early return and respecting `next_attempt` (the 1/2/4/8/15 min deferral), if the cached "would be presented" fingerprint differs from the receipt's, start a renewal with that trigger through the same path as the others (`start_renewal`, `renewal_path(tunnel_mtu, profile)`: in-tunnel QUIC, or public port on a narrow link). No "once" flag: the condition stays true until a renewal succeeds (the new receipt carries the new fingerprint). If the 80 % deadline is due at the same time, only one renewal runs (existing `renewing` guard; either label is fine).
4. Cost: do not open the protected store on every tick. Keep an in-memory cache in the controller of the "would be presented" fingerprint, refreshed at most every 60 s, outside the receipt lock (like `transfer_bytes`). A provider returning `None` disables the trigger.
5. Contract, docs/specification/NEGOCIATION-DE-CLE-V5.md §12.3 (~l.1931-1943), list « Orion renégocie également sur événement » — apply design-v2 B.6 exactly:
   - remove the items « changement de réseau détecté par le poste ; » and « incident déclaré par l'opérateur. » (fix the punctuation of the list so it stays valid French: last item ends with « . », others with « ; »);
   - replace « rotation de l'identité cliente ; » by « activation (`activation_at`) d'une identité cliente renouvelée ; en cas d'échec, le renouvellement suit le calendrier des autres (1, 2, 4, 8 puis 15 minutes) et le même chemin (port public sur lien étroit, §7.6) ; »;
   - after the list, add the paragraph: « Un changement de réseau ou un incident côté gateway se manifeste par le vieillissement du handshake ci-dessous ([§12.5](#125-redémarrage-de-la-gateway)). »
   Change nothing else in the contract.
6. Companion doc: docs/superpowers/specs/2026-10-09-renouvellement-psk-design.md ~l.198-199 lists the same triggers; align it (French) with the new §12.3 list, nothing else.

## Tests (design-review "Tests à exiger (D-37)", virtual/paused time, controller test harness + fake provider)
1. Receipt installed BEFORE the next identity is committed; once it becomes due, a renewal starts with `IdentityActivation`, presents the new fingerprint; the new receipt carries it; no further trigger.
2. Receipt installed after the next is committed, before `activation_at`: nothing before, one renewal at `activation_at`.
3. Failed activation renewal is retried per `next_attempt` (not abandoned).
4. `receipt.expired`: no activation trigger.
5. Narrow link: public-port path (as `poll_renewal` does for 80 %).
6. 80 % deadline and activation simultaneous: a single renewal.
7. Disconnected at `activation_at`: no renewal.
8. `Failed → Up` between install and `activation_at`: trigger still fires (poll survives).
9. Store not read on every tick (call counter on the fake provider; ≤ 1 per 60 s); `release` never calls the new method.
10. `ProtectedIdentityStore` method: committed next before/at `activation_at`, pending-only next ignored.
Show failing-before evidence by mutation for 1, 3 and 9.

Note the backend test stub's `prepare_for_profile` is a no-op (d37-facts §6): the fake provider must make the presented fingerprint observable.

## Rules (root AGENTS.md)
- English code/comments/logs/commits; contract and companion spec in French. No `TODO`. No version edits. No CARGO_TARGET_DIR override. No wire-format change.
- Build/test only via `scripts/wsl-cargo` from the worktree, CARGO_BUILD_JOBS=2; never two cargo commands at once. Relevant: `-p orion-core` (with and without `--all-features`), `-p orion-engine`; finish with `scripts/wsl-cargo fmt --all -- --check`, clippy `-p orion-core -p orion-engine --all-targets -- -D warnings` with and without `--all-features`, `check --all-targets` for heliosd and helios (tools/helios).
- Conventional commits citing D-37, e.g. `feat(orion-core): tell which client identity would be presented now`, `fix(orion-core): renegotiate when a renewed client identity activates`, `docs(protocol): list the renegotiation triggers Orion observes`. Each ends with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Do not dispatch subagents. If a point is impossible or ambiguous in the code, stop and report NEEDS_CONTEXT with the precise question.

## Report
Write it to ~/.cache/helios-formal/b60b/t3-report.md: where the fingerprint is recorded and compared, cache design, the provider method, tests and what each proves, mutation evidence, fmt/clippy/check/test results, commits, open points. Return only: status, commit SHAs, one-line test summary, concerns in one line.
