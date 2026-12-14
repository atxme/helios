# D-47 — name Orion's commit wait and list both commit delays in §4.5

Status: done. Branch fix/formal-lot3, worktree ~/helios-wt/fix-formal-lot3. Not pushed, not merged.

## Commits
- 3473b931 refactor(key-negotiation): name the client's commit wait
- bde7cfbf docs(protocol): list the commit delays in the timing table

## Code (commit 3473b931)
- crates/aether-key-negotiation/src/endpoint.rs: added `pub(crate) const COMMIT_TIMEOUT: Duration = Duration::from_secs(5);` after COMMIT_DELIVERY_TIMEOUT, with an English doc comment (client-side wait, CommitTimeout on expiry, value from §4.5, distinct from COMMIT_DELIVERY_TIMEOUT). Added one line to COMMIT_DELIVERY_TIMEOUT's doc saying it is the gateway's side and §4.5 lists it.
- crates/aether-key-negotiation/src/client.rs: imports COMMIT_TIMEOUT with the endpoint delays; `confirm()` uses it instead of `Duration::from_secs(5)`. `Duration` removed from the `std::time` import (now unused there).
- crates/aether-key-negotiation/src/tests/limits.rs: new test `commit_delays_match_the_specification_table` asserting COMMIT_TIMEOUT and COMMIT_DELIVERY_TIMEOUT == 5 s, with a comment citing §4.5. No existing test pinned the endpoint delays, so this is the one added test.
- No value changed.

## CommitTimeout handling in Orion (step 3)
- Raised at crates/aether-key-negotiation/src/client.rs (timeout map_err) and returned through `ClientSession::confirm`.
- crates/orion-core/src/key_negotiation.rs:239-250: `NegotiatedKey::confirm` wraps the error with context and propagates it (the negotiation attempt fails).
- crates/orion-core/src/backend/negotiation.rs:601: the error is marked `ConfirmationSent`, so the attempt is reported as "gateway may have committed or rolled back, Orion cannot know" (see gateway_slot_after, negotiation.rs ~623).
- crates/orion-core/src/backend/slot_renewal.rs:200-203: on renewal the error becomes `Renewed::Unconfirmed`.
- So the contract clause "au-delà, la négociation échoue" is accurate. Nothing stronger or weaker was added.

## Contract (commit bde7cfbf)
docs/specification/NEGOCIATION-DE-CLE-V5.md §4.5: inserted the two rows verbatim after the "délai de confirmation WireGuard" row. The first value cell carries the clause `5 secondes ; au-delà, la négociation échoue`, as the brief's example allowed. No other row or section touched.

## Verification
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p aether-key-negotiation`: 36 passed, 0 failed (plus 0 doctests). Includes commit_delays_match_the_specification_table.
- `scripts/wsl-cargo fmt --all -- --check`: exit 0 (after rustfmt reflowed the new `tokio::time::timeout` call in client.rs; whitespace only).
- `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p aether-key-negotiation --all-targets -- -D warnings`: exit 0.

## Concerns
- None blocking. The §4.5 clause only says the negotiation fails; the ConfirmationSent handling (outcome of the gateway slot unknown) is not in the table, as the brief asked.

## Fix round 1
- Commit eea921f8 docs(protocol): refer the commit wait to the lost-commit section.
- §4.5 first new row now reads: "attente du commit par Orion, après l'envoi de sa confirmation | 5 secondes, traité en [§11.5](#115-perte-du-commit--divergence-tolérée)". Second row unchanged. §11.5 not edited.
- endpoint.rs COMMIT_TIMEOUT doc: "On expiry this attempt ends with `TransportError::CommitTimeout`, while the PSK already posed stays in place and the divergence is handled as §11.5 of the specification describes." Rest kept.
- Checks: fmt --check exit 0; clippy -p aether-key-negotiation --all-targets -D warnings exit 0; test -p aether-key-negotiation 36 passed.
- Earlier commit 3473b931 unchanged; bde7cfbf is superseded in content by eea921f8 for the §4.5 row.
