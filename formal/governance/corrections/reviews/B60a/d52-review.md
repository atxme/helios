# D-52 review (commits 13161e98, 41c22e26)

## Verdicts
- Spec compliance: ✅
- Quality: Approved

## Spec compliance findings
1. Single envelope: `release_for_profile` wraps `attempt_release` in one `tokio::time::timeout(RELEASE_TIMEOUT, ..)` (key_negotiation.rs ~716-730). Address resolution, WG key derivation, identity load, decoding, ML-DSA signing and the POST are all inside. The reqwest `.timeout` inside `post_release` cannot extend the outer bound. On expiry an anyhow error is returned, and `release_installed_psk` logs it as a warning and returns.
2. Nothing else in `disconnect` (controller.rs 616-630) can stall on the release. `abort_task` only aborts handles, and `installed.lock()` runs before the attempt. `release_installed_psk` is awaited exactly once and `release_for_profile` has no other caller. `down()` runs after it, with no release work after that.
3. §7.5 is unchanged: still the internal API, in the tunnel, no fallback.
4. `spawn_blocking` keeps the behavior. `store.load(..)` returns the same bundle and the same error type, through the same `?` conversion. The only new error is a JoinError (panic or cancellation), which carries context. Within the release path, the other `identities.load` call (`prepare`/negotiation, key_negotiation.rs ~624) goes through the same trait method and now also runs on the blocking pool. This is harmless: it runs under tokio and no `block_on` or foreign executor was found in orion-* non-test code. Every other `ProtectedIdentityStore` call site (enrollment, profiles, promotion, engine) uses the inherent sync `load` and is untouched.
5. `#[derive(Clone)]` is safe: the struct holds only a `PathBuf`, with no secrets, no handles and no Drop-based invariant.
6. Test: paused time, asserts the "two-second bound" message and elapsed <= 2.1 s. Before the fix it waits 60 s virtual and returns the other error, so it fails (the report shows the failure excerpt).

## Findings
### Critical
None.
### Important
None.
### Minor
1. crates/orion-core/src/key_negotiation/tests.rs (new test, `elapsed` assert): only an upper bound is checked. Adding `elapsed >= 2 s` would prove the bound is the 2 s envelope and not an early failure. The message assert already makes this unlikely.
2. crates/orion-core/src/backend/controller.rs:~579 doc ("the disconnection is never delayed by it") and key_negotiation.rs `RELEASE_TIMEOUT` doc ("cannot delay the disconnection"): slightly stronger than the code. The bound is cooperative, and the synchronous parts (tunnel_routed_address, ML-DSA signing, client build) are not interruptible. They are CPU-bound and take milliseconds, as the report notes. Consider "bounded to two seconds at its await points" or leave as is.
3. No test exercises the `spawn_blocking` path of `ProtectedIdentityStore` (the report admits it). A leftover hung blocking read keeps its pool thread, and a runtime shutdown waits for it; the thread is not leaked in practice because reads end.
4. `HangingIdentity::load` errors after 60 s, which is never reached; harmless.

## ⚠️ Cannot verify from diff
- Real-world duration of a protected-store read on Windows (DPAPI) and whether the blocking pool is enough; not measurable here.
- I did not re-run tests, and relied on the report's evidence for the pre-fix failure.
