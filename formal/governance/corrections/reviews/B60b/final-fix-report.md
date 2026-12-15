# B60b final fix report

Commit: 6e77fdbe fix(orion-core): predict the identity the sealed record serves (single commit, branch fix/formal-lot4).

## I-1
presented_after_due_promotion now takes the sealed `IdentitySnapshot` (one `snapshot_at(identity, now)` read) instead of a bundle. A due promotion counts as applied when the record's previous slot carries exactly the signed window (available_from == activation_at, available_until == retire_at; the retired tombstone keeps it too). Applied -> `snapshot.served` (honours serve_previous, so a rollback yields the outgoing identity). Not applied -> candidate. No new state field.
Tests: `a_rollback_selected_during_the_overlap_predicts_the_outgoing_identity`, `a_lapsed_rollback_predicts_the_renewed_identity_again` (pure); `a_rollback_during_the_overlap_triggers_at_most_one_renewal` (controller; fake provider gained a rolled_back flag).
Red: with the applied check disabled the rollback test failed (candidate fingerprint returned instead of outgoing); green after restoring. The controller test passes on both sides because its fake provider encodes the prediction itself; the real logic is covered by the pure test.

## T3 M3
`fingerprint_of_bundle` now base64-decodes then calls `key_negotiation::pq_leaf_fingerprint`, the same helper the receipt uses. Test `the_prediction_and_the_recorded_receipt_fingerprint_a_leaf_alike`.

## m-4
Label is now "changement de l'identité cliente présentée"; variant name kept; doc comment updated; activation.rs assertion updated.

## m-7
`let _ = current_private;` removed (binding replaced by `_`) in key_negotiation/tests/targeting.rs.

## Gates
fmt --check OK; clippy -D warnings orion-core + orion-engine, default and --all-features: exit 0; tests orion-core default 668 pass, --all-features 926 pass; orion-engine pass.
