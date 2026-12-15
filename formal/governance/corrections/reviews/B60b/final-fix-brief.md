# B60b final fix wave (one round)

Worktree: ~/helios-wt/fix-formal-lot4, branch fix/formal-lot4, base e688a8b2.
Source of findings: ~/.cache/helios-formal/b60b/final-review.md (read sections "I-1", "m-4", "m-7", and the T3 M3 / T3 M2 rows of the triage table).
Context: T3 brief ~/.cache/helios-formal/b60b/t3-brief.md, design ~/.cache/helios-formal/b60b/design-v2.md (part B, D-37).

## Fix exactly these
1. I-1 (required): `presented_client_pq_fingerprint` / `presented_after_due_promotion`
   (crates/orion-core/src/certificate_renewal/promotion.rs ~175-221) must follow the
   sealed record's service selection. Return the `-next` candidate only while the due
   promotion has NOT yet been applied to the sealed record; once applied, or when the
   user rolled back (RollbackToPrevious, orion-engine/src/service/certificates.rs ~387),
   return the identity the record actually serves (`snapshot_at(...).served` or the
   equivalent the code already exposes). Tests:
   a. pure-function test: rollback selected during the overlap -> prediction = served (old) identity;
      due promotion not applied -> candidate; applied -> new.
   b. controller test: after a rollback during overlap, at most ONE renewal fires,
      then no repeated `IdentityActivation` trigger on following polls.
   Write the failing tests first, see them fail, then fix.
2. T3 M3: the two client-fingerprint helpers must not drift. Prefer one shared helper
   used by both call sites; if that crosses a crate boundary awkwardly, add a
   cross-reference comment on both plus a test asserting they agree on the same input.
3. m-4: the trigger now also fires once after a rollback. Generalise the user-facing
   label of `RenewalTrigger::IdentityActivation` (`describe` in renewal.rs) so it is
   true for both cases (e.g. "changement de l'identité cliente présentée"). Keep the
   variant name unless renaming is trivial. Update any test asserting the old text.
4. m-7: remove `let _ = current_private;` at crates/orion-core/src/.../targeting.rs ~603
   (and the now-unused binding/parameter if that is the only use; keep signatures
   stable if callers rely on them).

## Rules
- Build only via `scripts/wsl-cargo` with CARGO_BUILD_JOBS=2; never two cargo commands at once; no CARGO_TARGET_DIR override.
- Code, comments, commits in English; no TODO; no version edits; do not touch formal/ or docs/ contract text.
- Gates before commit: `scripts/wsl-cargo fmt --all -- --check`; clippy for orion-core and orion-engine with and without --all-features (-D warnings, as the repo's clippy config does); tests orion-core (default and --all-features) and orion-engine.
- Small focused commits (conventional style, e.g. `fix(orion-core): ...`).
- Do NOT dispatch subagents. Do NOT merge or push.

## Report
Write the full report to ~/.cache/helios-formal/b60b/final-fix-report.md (what changed per item, test names, red-then-green evidence, gate results, commits). Return only: status, commits, one-line test summary, concerns.
