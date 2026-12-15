# B60b T1 review (D-55, shared trust read of D-42)

Reviewed: commits c343dfa7, 31b3bf19, 16dddec7 in ~/helios-wt/fix-formal-lot4, from the package diff plus targeted reads of the worktree. No suite re-run.

**Spec compliance: ✅**
**Quality: Approved**

Findings: Critical 0, Important 1 (non-blocking, hand to T2), Minor 5.

## Checklist

1. Fail closed (I-1): OK. `resolve_gateway_pins` (key_negotiation.rs, `if let Some(trust)`) returns before the settings are decoded. TLS roots come from `trust.tls_roots()`, the PQ pin is `pairs[0]`, and the CA-PQ is the state's anchor. Nothing is unioned. Empty pairs (revoked) give the typed `GatewayTrustRevoked`, which is terminal. A trust read `Err` aborts through `?` before `identities.load`, so there is no fallback; it is retried as a preparation failure (3 attempts) and then refused. Only `Ok(None)` reaches the settings branch. `read_gateway_trust` returns `None` only when `settings.trust` is none. Tests: `a_revoked_state_refuses_without_dialling_or_falling_back`, `an_unreadable_state_refuses_without_falling_back`, `the_settings_pin_is_never_unioned_with_the_state`, `the_pins_come_from_the_state_when_there_is_one`.
2. Pairs (I-2): OK. `GatewayTrust::from_state` builds the next pair only when `state.next_is_acceptable(now)` holds (not revoked, next epoch present, `activation_at` reached). It uses `unwrap_or(active)` for each half and drops the next pair if it equals the active one. TLS-only, PQ-only and both are tested, with TLS roots deduplicated. `acceptable_pq_fingerprints` was refactored to the same helper without changing behavior.
3. After promotion (I-6): OK. `gateway_trust_after_refresh` runs `store.refresh(now)` (`promote_if_due` plus ledger) and then `from_state`. `from_state` also bails if `retire_active_at <= now` survives, so a retired active leaf cannot be returned from `not_after`. Tests at `not_after - 1`, `not_after` and `not_after + 1`, plus `a_state_read_before_its_due_promotion_is_refused`.
4. CA-PQ anchor: correct. The state's `current_ca_public_key` is authoritative: ROTATION-CERTIFICATS §9.2 allows a CA-PQ rotation, which `promote_ca_if_due` applies to the state (and `refresh` calls it). The profile block is static and stale after such a rotation, so the new source is an improvement, not a regression. A profile without a trust block (`None`) keeps `ca_pq_public_key = None` exactly as before; with a trust block the state is seeded from the profile, so the first run is identical. See I-1 for the overlap gap.
5. Second store opening: acceptable. The trait returns `()` from `prepare_for_profile`, so sharing the opening would have meant changing a trait signature. The cost is one extra unseal per attempt, off the release path. Consistency holds: `refresh` is idempotent and monotonic, the trust read does its own refresh at its own `now`, and the same `now` feeds the roots, the PQ pin and the window. The chain check inside `prepare` takes its own clock; a one-second skew only matters at an exact boundary, and T2 should reuse the `now` passed in.
6. Clock window (I-5): OK. A typed `GatewayRotationWindow` is attached as the outermost context only when a transition is committed and `now < activation_at + 30` (`clock_window_open`, saturating add). Outside the window, terminal as before. `GatewayTrustRevoked` is terminal in every case. The window excuses only the three certificate strings, and the other terminal strings stay terminal (tested). The marker is the outermost context, so `downcast_ref` at the top level works (`prepare_attempt` adds no wrapping). No infinite loop: `KEY_NEGOTIATION_ATTEMPTS = 3` with a fixed delay bounds every window. A committed transition far in the future keeps the window open for its whole pre-activation period, which retries a bad certificate 3 times instead of failing at once. This matches the design literally and is bounded.
7. Release path (M-4): OK. `ReleaseIdentity::gateway_trust` panics and the existing release tests run through it, which proves `gateway_trust` is never called on release. The mutation was not re-run, but the construction is sound.
8. Contract §3.3: text is verbatim from design-v2 §A.4; the diff shows only the §3.3 paragraph changed (8 lines in the doc).
9. Tests: they prove what they claim. The QUIC cases use real loopback handshakes (the next leaf is refused before activation and accepted after; a retired settings pin stays refused). Mutations were reported for the activation check, the marker and the union. All design §C items for T1 are present. T2 items are correctly absent.
10. Quality: naming and English comments are good, with no dead code or TODO. The conventional commits carry the Sonnet trailer and cite D-55/D-42. Scope is T1 only: no targeting, no verify change. `client_endpoint_on_socket` takes a root list and refuses an empty one (tested), and tools/helios was adapted.

## Findings

### Critical
None.

### Important
- I-1 (non-blocking, T2). key_negotiation.rs (`GatewayTrust::from_state`, `ca_pq_public_key`): only `current_ca_public_key` is carried, not `acceptable_anchors(now)`, which adds the next CA-PQ from `ca_activation_at`. During a CA-PQ overlap a gateway leaf issued under the next CA would be refused. This is no regression (the old profile anchor was static, so it refused it too). T2 reworks pair verification and should carry the anchor list. Record it in the D-42/D-55 sheet.

### Minor
- M-1. key_negotiation.rs `from_state`: a state with `retire_active_at <= now` but no next epoch cannot be promoted (`promote_if_due` returns false), so every read bails. It is fail closed and the state is probably unreachable (abort clears both). Mention this in the error text or the sheet.
- M-2. `ProtectedIdentityStore::gateway_trust` does synchronous store I/O and unseal inside an async fn, whereas `load` uses `spawn_blocking`. This is consistent with `prepare_for_profile` but not with `load`; harmless on the connect path.
- M-3. `is_terminal_negotiation_error` still classifies by string matching. The brief allowed this, but "invalid certificate" can also come from a PQ verification message, so the window would also retry that (bounded to 3). A typed TLS marker would be better in a later pass.
- M-4. No test drives `ProtectedIdentityStore::gateway_trust` or `read_gateway_trust` itself (the `settings.trust == None` gives `None` branch, the empty-identity error). Tests cover `gateway_trust_after_refresh` and the provider fakes.
- M-5. Settings `gateway_ca_der` and `gateway_pq_certificate` remain stale after promotion (the report's M-1). Unchanged and documented; nothing in T1 uses them when a state exists.

### ⚠️ Cannot verify from diff
- Windows build (CI only), full `scripts/regression.sh`, and the reported mutation runs; I relied on the report.
- That T1's PQ pin (`pairs[0]`, the active PQ) is not enough once a gateway serves the next PQ before T2 lands. The report flags this: such a gateway is refused at response verification until T2 merges, so T1 must not ship alone to a PQ rotation.
