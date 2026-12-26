//! Regression tests for the client half of the relayed renewal, one file per
//! capability the module exercises.

mod advance_guards;
mod candidate_identity;
mod fixtures;
mod gateway_exchange;
mod gateway_trust;
mod kept_commit;
mod preparation;
mod presented_identity;
mod promotion;
mod renewal_eligibility;
#[cfg(any(windows, feature = "headless"))]
mod sealed_store;
mod stale_stage;
mod trust_store_scoping;
mod trust_store_seeding;
