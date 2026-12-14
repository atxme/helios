# D-47 — name Orion's commit wait and list both commit delays in §4.5

Repository worktree: ~/helios-wt/fix-formal-lot3 (branch fix/formal-lot3). Work only there.

## Facts
- Orion side, `crates/aether-key-negotiation/src/client.rs` (~line 62): after sending its confirmation, the client waits for the gateway's commit with a literal: `tokio::time::timeout(Duration::from_secs(5), read_frame::<ServerMessage>(&mut self.recv))`, mapped to `TransportError::CommitTimeout`.
- Gateway side, `crates/aether-key-negotiation/src/endpoint.rs` (~line 138): `pub(crate) const COMMIT_DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);` "Time allowed for a peer to take the last frame before the connection goes", used in `server.rs` (~line 668).
- These are two different waits (client waits to receive the commit; gateway waits for the client to take it). They must stay two separate constants. No value changes.
- The contract's timing table, §4.5 "Délais et limites" of `docs/specification/NEGOCIATION-DE-CLE-V5.md`, lists neither.

## Code change
1. In `endpoint.rs`, next to the other transport delays, add:
   `pub(crate) const COMMIT_TIMEOUT: Duration = Duration::from_secs(5);`
   with an English doc comment: the time the client waits for the gateway's commit after sending its confirmation; on expiry the negotiation fails with `TransportError::CommitTimeout`; the value is the one §4.5 states. Distinct from `COMMIT_DELIVERY_TIMEOUT`, which is the gateway's side.
   Also extend the doc of `COMMIT_DELIVERY_TIMEOUT` with one line saying it is the gateway's side and §4.5 lists it.
2. In `client.rs`, import `COMMIT_TIMEOUT` with the other endpoint delays and use it instead of `Duration::from_secs(5)`. If `Duration` becomes unused there, remove the import.
3. Before writing, find out what Orion does on `CommitTimeout` (follow the error up through `crates/orion-core`), so the contract row below is accurate. Report it in one or two sentences with file:line.
4. Test: check whether a test already pins endpoint delays to their §4.5 values (search the crate for `TRANSACTION_IDLE_TIMEOUT` or `RESPONSE_TIMEOUT` in tests). If such a test exists, add both commit constants to it. If none exists, add one small unit test in the crate asserting `COMMIT_TIMEOUT == Duration::from_secs(5)` and `COMMIT_DELIVERY_TIMEOUT == Duration::from_secs(5)`, named like `commit_delays_match_the_specification_table`, with a comment citing §4.5.

## Contract change (French, `docs/specification/NEGOCIATION-DE-CLE-V5.md`, §4.5 table)
Insert two rows right after the row `| délai de confirmation WireGuard | 45 secondes, refusé hors borne par Orion |`:

```
| attente du commit par Orion, après l'envoi de sa confirmation | 5 secondes |
| délai laissé au client pour lire le commit, côté gateway | 5 secondes, informatif |
```

If step 3 shows Orion does something specific on expiry that a reader needs (for example, it fails the negotiation and applies the same handling as another failure), you may append a short clause to the first value cell, e.g. `5 secondes ; au-delà, la négociation échoue` — but only what the code actually does, nothing stronger, nothing weaker. Do not touch any other row or section.

## Rules (root AGENTS.md)
- Code, comments, logs, commit messages in English; the contract text in French. No `TODO`. Do not edit any version number. No CARGO_TARGET_DIR override.
- Build/test only through `scripts/wsl-cargo` from the worktree: `CARGO_BUILD_JOBS=2 scripts/wsl-cargo test -p aether-key-negotiation`. Never run two cargo commands at once.
- Then `scripts/wsl-cargo fmt --all -- --check` and `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy -p aether-key-negotiation --all-targets -- -D warnings`.
- Two commits:
  1. `refactor(key-negotiation): name the client's commit wait` (code + test).
  2. `docs(protocol): list the commit delays in the timing table` (contract only; body: both values were in force and missing from §4.5, formal-campaign record D-47).
  Each ends with: `Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>`
- Do not dispatch subagents. Do not push. Do not merge.

## Report
Write it to ~/.cache/helios-formal/b60/d47-report.md: changes, CommitTimeout handling found (file:line), test, results, fmt/clippy, commit SHAs, concerns. Return only: status, commit SHAs, one-line test summary.
