//! Which grant may take the place of a candidate left pending (spec §7.3).

use aether::certificates::encoding::Id16;
use aether::certificates::state::InstallOutcome;
use aether::certificates::CertificateError;

use super::fixtures::{grant, session, window};
use crate::certificates::{TrustError, TrustState, TrustStore};
use crate::test_domain::{domain, store, NOW};

/// Stages the fixture grant over a leftover of another stage, shaped by `edit`,
/// and returns the outcome with the stage the store then holds.
fn over_a_leftover(
    edit: impl FnOnce(&mut TrustState),
) -> (Result<InstallOutcome, TrustError>, Id16) {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut trust = store(directory.path(), &domain);
    let grant = grant(&domain, &session(&trust, &domain), window());
    trust
        .stage_verified_grant(&grant, NOW)
        .expect("first stage");

    let mut state = trust.state().clone();
    let pending = state.certificates.pending.as_mut().expect("pending");
    pending.stage_id = Id16::new([4; 16]).expect("stage id");
    pending.stage_expires_at = NOW;
    edit(&mut state);
    let mut trust = TrustStore::new(directory.path().join("leftover.json"), state);
    trust.save().expect("leftover state");

    let outcome = trust.stage_verified_grant(&grant, NOW);
    let held = trust.state().certificates.pending.as_ref();
    (outcome, held.expect("pending").stage_id)
}

fn assert_kept(edit: impl FnOnce(&mut TrustState)) {
    let (outcome, held) = over_a_leftover(edit);
    assert!(
        matches!(
            outcome,
            Err(TrustError::Certificate(
                CertificateError::StageAlreadyPresent
            ))
        ),
        "{outcome:?}"
    );
    assert_eq!(held, Id16::new([4; 16]).expect("stage id"));
}

#[test]
fn a_grant_replaces_a_candidate_whose_lease_is_over() {
    let (outcome, held) = over_a_leftover(|_| {});

    assert!(
        matches!(outcome, Ok(InstallOutcome::Installed)),
        "{outcome:?}"
    );
    assert_eq!(held, Id16::new([5; 16]).expect("stage id"));
}

#[test]
fn a_candidate_within_its_lease_is_kept() {
    assert_kept(|state| {
        let pending = state.certificates.pending.as_mut().expect("pending");
        pending.stage_expires_at = NOW + 1;
    });
}

#[test]
fn a_leftover_beside_a_next_generation_is_kept() {
    assert_kept(|state| {
        let pending = state.certificates.pending.as_ref().expect("pending");
        state.certificates.next = Some(pending.candidate.clone());
    });
}

#[test]
fn a_leftover_of_another_generation_is_kept() {
    assert_kept(|state| {
        let pending = state.certificates.pending.as_mut().expect("pending");
        pending.candidate.generation += 1;
    });
}

#[test]
fn a_grant_from_another_active_generation_replaces_nothing() {
    assert_kept(|state| state.certificates.active.generation += 1);
}

/// Another writer filled the slot since this copy was read: the grant is judged
/// on the file, before any key is written.
#[test]
fn the_slot_is_judged_on_what_the_file_holds() {
    let directory = tempfile::tempdir().expect("directory");
    let domain = domain();
    let mut trust = store(directory.path(), &domain);
    trust.save().expect("persisted");
    let grant = grant(&domain, &session(&trust, &domain), window());

    let mut state = trust.state().clone();
    let mut next = state.certificates.active.clone();
    next.generation += 1;
    state.certificates.next = Some(next);
    TrustStore::new(directory.path().join("trust.json"), state)
        .save()
        .expect("the other writer");

    let outcome = trust.check_grant_slot(&grant, NOW);

    assert!(
        matches!(
            outcome,
            Err(TrustError::Certificate(
                CertificateError::StageAlreadyPresent
            ))
        ),
        "{outcome:?}"
    );
}
