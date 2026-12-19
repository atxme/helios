# Mission D-56 (B61) — Orion: an unknown handshake reference fails the proof

Owner decision (2026-12-18): « Corriger Orion ». The gateway is NOT changed (its reference is read after
the pose; a None there means "no non-null handshake existed at that instant", which is sound — V5 §11.2
initial state rule). Only Orion (crates/orion-core) changes.

Contract (already on the branch, commit 208e772b, `git show 208e772b`): docs/specification/NEGOCIATION-DE-CLE-V5.md
§11.2 (around l. 1695-1705) and §13 step 8: Orion reads its reference on the backend once the peer is pinned
**with the candidate PSK posed**, before waiting for the proof handshake. A peer already pinned with the old
PSK (renewal) is not enough. Until then the reference is unknown, and an unknown reference fails the proof:
Orion never takes an arbitrary non-null value as proof, since it could come from an earlier handshake on an
already-up interface or one made with the old PSK. AGENTS.md « Key negotiation »: commit requires proof of a
WireGuard handshake observed after candidate installation.

Current code (B46 finding, EXP-01/EXP-02, counter-test CE-04):
- crates/orion-core/src/backend/negotiation.rs `commit_negotiated_slot` (~l. 567-600): the reference is read
  by `backend.last_handshake()` BEFORE `backend.up(negotiated_profile, …)` (the pose).
- crates/orion-core/src/backend/wireguard.rs `last_handshake` (~l. 1247-1261): returns `Ok(None)` when
  `peer_key` is not set (unknown) AND when the peer has no handshake (epoch) — two meanings, one value.
- negotiation.rs `wait_for_new_handshake` (~l. 650-670): `reference.is_none_or(|r| observed > r)` accepts
  any non-null handshake when the reference is None.
- Scenario: a fresh Orion process on an already-up interface carrying a prior handshake: peer_key unset →
  reference None → the prior handshake passes as proof.

Required:
1. Distinguish "unknown" from "no handshake yet" in the backend's handshake reference (smallest typed change,
   e.g. an enum or a distinct result — your choice; update every VpnBackend implementation: wireguard.rs,
   dryrun.rs, the test backends in backend/tests.rs and any other).
2. In commit_negotiated_slot, read the reference after `up` has posed the candidate (peer pinned with the
   candidate), before waiting for the proof. Unknown → fail the proof (fail closed, same error path as a
   missing proof). "No handshake yet" → any later non-null handshake proves. Known instant → strictly later.
   Update the comment above the read (its current reasoning justified the old order).
3. Tests first (orion-core): (a) an already-up interface whose peer carries a prior handshake, process with
   no pinned peer key at the reference read → on current code the prior handshake is accepted; after the fix
   it must not be; (b) unknown reference → proof fails; (c) nominal first connection (no handshake yet, then a
   new one) still commits; (d) renewal: prior handshake with the old PSK at T, new handshake > T commits.
   Use the existing test backends.
4. Concern to report, not to solve unless trivial: reading after `up` opens a small window where the candidate
   handshake completes before the read and becomes the reference (then a strictly later one is needed). Say
   whether the code/backends make this observable and how long the wait could then be.
Checks: `scripts/wsl-cargo test -p orion-core`; fmt; clippy --workspace --all-targets -D warnings with and
without --all-features. Windows-only code cannot be checked locally: say which lines are cfg(windows).
Commit: `fix(orion-core): fail the proof on an unknown handshake reference (D-56)`.
Report: ~/.cache/helios-formal/b61/code-D-56-report.md.
