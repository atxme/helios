use super::*;
#[cfg(feature = "certificate-signing")]
use aether::certificates::encoding::DerCertificate;
#[cfg(feature = "certificate-signing")]
use aether::key_negotiation::{PqCertificate, PqCertificateRole, PQ_CERTIFICATE_VERSION};

fn generation(index: u64) -> ClientCertificateGeneration {
    ClientCertificateGeneration {
        generation: index,
        ca_tls_epoch: 1,
        tls_ca_certificate_fingerprint: Fingerprint::of(b"tls ca"),
        tls_certificate_fingerprint: Fingerprint::of(&[index as u8, 1]),
        pq_certificate_fingerprint: Fingerprint::of(&[index as u8, 2]),
        not_before: 0,
        not_after: 1_000_000,
    }
}

fn key(seed: u8) -> WireGuardKey {
    WireGuardKey::from_bytes([seed; 32])
}

/// Derived, not drawn: the same inputs always give the same instant, so a
/// restart never moves a renewal that was about to happen.
#[test]
fn the_renewal_instant_is_stable_across_restarts() {
    let generation = generation(4);
    let first = renewal_instant(&generation, &key(1)).expect("instant");
    let second = renewal_instant(&generation, &key(1)).expect("instant");
    assert_eq!(first, second);
}

/// And it is inside the window it belongs to — never before 80 %, never at
/// or after the expiry.
#[test]
fn the_renewal_instant_stays_inside_the_window() {
    let generation = generation(4);
    let validity = generation.validity().expect("validity");
    let renewal_at = validity.renewal_at().expect("renewal");
    for seed in 0..64u8 {
        let instant = renewal_instant(&generation, &key(seed)).expect("instant");
        assert!(instant >= renewal_at, "seed {seed}");
        assert!(instant < validity.not_after, "seed {seed}");
    }
}

/// Every client gets the full remaining 20 % as its retry margin.
#[test]
fn clients_renew_at_the_eighty_percent_threshold() {
    let generation = generation(4);
    let expected = generation
        .validity()
        .expect("validity")
        .renewal_at()
        .expect("renewal");
    for seed in 0..32u8 {
        assert_eq!(
            renewal_instant(&generation, &key(seed)).expect("instant"),
            expected
        );
    }
}

/// A generation with a different validity period gets its own threshold.
#[test]
fn a_new_generation_uses_its_own_validity_period() {
    let mut next = generation(5);
    next.not_before = 1_000_000;
    next.not_after = 2_000_000;
    assert_ne!(
        renewal_instant(&generation(4), &key(1)).expect("instant"),
        renewal_instant(&next, &key(1)).expect("instant")
    );
}

#[test]
fn a_renewal_is_due_only_from_its_own_instant() {
    let generation = generation(4);
    let instant = renewal_instant(&generation, &key(1)).expect("instant");
    assert!(!renewal_is_due(&generation, &key(1), instant - 1).expect("due"));
    assert!(renewal_is_due(&generation, &key(1), instant).expect("due"));
}

#[test]
fn renewal_due_is_inclusive_at_the_threshold_and_refuses_invalid_windows() {
    let active = generation(4);
    let threshold = renewal_instant(&active, &key(7)).expect("threshold");
    assert!(!renewal_is_due(&active, &key(7), threshold - 1).expect("not due"));
    assert!(renewal_is_due(&active, &key(7), threshold).expect("due at threshold"));
    assert!(renewal_is_due(&active, &key(7), active.not_after).expect("due at expiry"));

    let mut invalid = active;
    invalid.not_after = invalid.not_before;
    assert!(matches!(
        renewal_is_due(&invalid, &key(7), threshold),
        Err(CertificateError::InvalidValidityPeriod)
    ));
}

#[cfg(feature = "certificate-signing")]
#[test]
fn trust_store_save_failure_keeps_the_live_state_and_load_rejects_bad_files() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (_, anchor) = aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("anchor");
    let (_, service) =
        aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("service");
    let state = store(
        directory.path().join("missing-parent/trust.json"),
        anchor,
        service,
    )
    .state()
    .clone();
    let trust = TrustStore::new(
        directory.path().join("missing-parent/trust.json"),
        state.clone(),
    );

    assert!(matches!(trust.save(), Err(TrustError::Io(_))));
    assert_eq!(trust.state(), &state);
    assert!(TrustStore::load(&trust.path)
        .expect("missing file is not corrupt")
        .is_none());

    let corrupt_path = directory.path().join("corrupt.json");
    std::fs::write(&corrupt_path, b"{").expect("write corrupt fixture");
    assert!(matches!(
        TrustStore::load(&corrupt_path),
        Err(TrustError::Corrupt(_))
    ));

    let oversized_path = directory.path().join("oversized.json");
    let file = std::fs::File::create(&oversized_path).expect("create oversized fixture");
    file.set_len(MAX_TRUST_STORE_BYTES + 1)
        .expect("size fixture");
    assert!(
        matches!(TrustStore::load(&oversized_path), Err(TrustError::Corrupt(reason)) if reason.contains("size bound"))
    );
}

/// Astra sends a suggested window with every status. It may bring a
/// renewal **forward** — an incident campaign — and can never push one
/// back: a gateway able to delay renewals could manufacture the very
/// expiry the planner exists to prevent (spec §4.3, §14.1).
#[cfg(feature = "certificate-signing")]
#[test]
fn an_astra_window_never_delays_the_local_renewal_instant() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::status::{
        AstraCertificateStatus, CertificateKind, CertificateStatus,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (_, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (service_private, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let active = store.state().certificates.active.clone();
    let client = store.state().client_wg_public_key;
    let validity = active.validity().expect("validity");
    let local_renewal_at = validity.renewal_at().expect("renewal");
    let before = renewal_instant(&active, &client).expect("instant");

    // A status that would have this client wait until the last thousand
    // seconds of the leaf's life.
    let late = AstraCertificateStatus {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        certificate_fingerprint: active.pq_certificate_fingerprint,
        certificate_kind: CertificateKind::ClientPq,
        generation: active.generation,
        status: CertificateStatus::Active,
        suggested_window_start: validity.not_after - 1_000,
        suggested_window_end: validity.not_after + 10_000,
        produced_at: 1_000,
        next_update: 4_600,
        status_epoch: 1,
        astra_service_key_epoch: 1,
        astra_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&service_private)
    .expect("sign");

    store
        .apply(
            &[TrustUpdateObject::CertificateStatus(Box::new(late.clone()))],
            1_000,
        )
        .expect("a correctly signed status about a slot this store holds");

    // The status landed — and moved nothing but its own counter.
    assert_eq!(
        store
            .state()
            .ledger
            .last_status_for(&active.pq_certificate_fingerprint),
        Some((1, 1))
    );
    assert_eq!(
        renewal_instant(&store.state().certificates.active, &client).expect("instant"),
        before,
        "the local instant is derived from the certificate, never from a status"
    );
    assert!(
        renewal_is_due(&store.state().certificates.active, &client, before).expect("due"),
        "the client renews at its own instant, whatever Astra suggested"
    );
    assert_eq!(
        late.clamped_window(local_renewal_at, validity.not_after),
        (local_renewal_at, validity.not_after),
        "both bounds are clamped back to what this client computed"
    );
}

/// A signed gateway leaf: a PQ certificate's fingerprint covers its own
/// signature, so an unsigned placeholder has no fingerprint at all.
#[cfg(feature = "certificate-signing")]
fn gateway_leaf() -> PqCertificate {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;
    use aether::key_negotiation::issue_pq_certificate;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let (ca_private, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, subject_public) = generate_ml_dsa_87_keypair().expect("keygen");
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [1; 16],
            subject: "gateway.example".into(),
            issuer: "CA-PQ".into(),
            role: PqCertificateRole::Gateway,
            wireguard_public_key: key(9).to_base64(),
            ml_dsa_87_public_key: STANDARD.encode(subject_public.as_bytes()),
            not_before_unix: 0,
            not_after_unix: 1_000_000,
            ml_dsa_87_signature: String::new(),
        },
        &ca_private,
    )
    .expect("issue")
}

#[cfg(feature = "certificate-signing")]
fn store(
    path: PathBuf,
    anchor: aether::certificates::encoding::MlDsa87PublicKey,
    service: aether::certificates::encoding::MlDsa87PublicKey,
) -> TrustStore {
    TrustStore::new(
        path,
        TrustState {
            credential_registry: None,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            client_wg_public_key: key(2),
            gateway: GatewayCertificateState {
                trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
                gateway_wg_public_key: key(9),
                server_name: "gateway.example".into(),
                ca_epoch: 1,
                current_ca_public_key: anchor,
                next_ca_public_key: None,
                next_ca_transition_fingerprint: None,
                ca_activation_at: None,
                ca_retire_active_at: None,
                active_gateway_identity_epoch: 1,
                gateway_decision_epoch: 1,
                next_gateway_identity_epoch: None,
                next_transition_fingerprint: None,
                last_aborted_transition: None,
                active_gateway_tls_certificate: DerCertificate::new(vec![1; 64]).expect("der"),
                next_gateway_tls_certificate: None,
                active_gateway_certificate: gateway_leaf(),
                next_gateway_certificate: None,
                activation_at: None,
                retire_active_at: None,
                published: false,
                revoked: false,
                revocation_epoch: 0,
                service_rollback: None,
                awaited_replacement: None,
            },
            client_tls_ca: ClientTlsCaState {
                ca_tls_epoch: 1,
                active_client_tls_ca_certificate: DerCertificate::new(vec![2; 64]).expect("der"),
                next_client_tls_ca_certificate: None,
                next_transition_fingerprint: None,
                activation_at: None,
                retire_active_at: None,
            },
            astra: AstraProfile {
                authority_url: "https://astra.example".into(),
                webauthn_rp_id: "astra.example".into(),
                astra_policy_fingerprint: aether::certificates::approval::AstraPolicyPin::new(
                    Fingerprint::of(b"policy"),
                )
                .expect("policy pin"),
                credential_registry_epoch: 1,
                credential_bindings: Default::default(),
                active_astra_service_public_key: service,
                next_astra_service_public_key: None,
                next_service_key_transition_fingerprint: None,
                astra_service_key_epoch: 1,
                service_key_activation_at: None,
                service_key_retire_active_at: None,
                service_key_revocation_epoch: 0,
                last_emergency_replacement_fingerprint: None,
            },
            issuer_epoch: 1,
            issuer: None,
            certificates: ClientCertificateState::new(generation(4)),
            staged_gateway_transition: None,
            ledger: TrustLedger::default(),
        },
    )
}

/// The immediately preceding complete shape is refused, not silently
/// accepted with an empty tombstone list.
///
/// Nothing that ships has ever written this file, so no such document can
/// exist today — but the failure mode is what matters if one ever does:
/// loud, and on the side of refusing to run.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_trust_store_from_an_earlier_shape_is_refused_rather_than_half_read() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("trust.json");
    let (_, anchor) = generate_ml_dsa_87_keypair().expect("anchor");
    let (_, service) = generate_ml_dsa_87_keypair().expect("service");
    let current = store(path.clone(), anchor, service);
    let mut previous = serde_json::to_value(current.state()).expect("serialize state");
    previous
        .get_mut("ledger")
        .and_then(serde_json::Value::as_object_mut)
        .expect("ledger object")
        .remove("revoked");
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&previous).expect("encode previous shape"),
    )
    .expect("write previous shape");
    assert!(matches!(
        TrustStore::load(&path),
        Err(TrustError::Corrupt(_))
    ));
}

/// The anti-rollback counter is bound even when no delegation is
/// installed. Deriving it from `issuer` would leave it out of the
/// fingerprint in exactly the case where the store has no issuer — and a
/// transaction built before the counter advanced would still match.
#[cfg(feature = "certificate-signing")]
#[test]
fn the_issuer_counter_is_bound_even_with_no_delegation_installed() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (_, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    assert!(store.state().issuer.is_none());

    let before = store.base_state_fingerprint().expect("fingerprint");
    let mut moved = store.state().clone();
    moved.issuer_epoch += 1;
    let store = TrustStore::new(directory.path().join("trust.json"), moved);
    assert_ne!(
        before,
        store.base_state_fingerprint().expect("fingerprint"),
        "the counter moved, so the state a manifest was built against did too"
    );
}

/// The producer and the client meet: what `aether`'s builder emits — the
/// exact call Astra makes — is collected, verified and applied by the real
/// client, with nothing between them but the wire types.
///
/// This is the test the 503 existed for. Every half was covered on its own
/// long before either could talk to the other.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_transaction_built_by_the_authority_is_applied_by_the_client() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };
    use aether::certificates::transport::signing::{build_transaction, TransactionPlan};

    let directory = tempfile::tempdir().expect("temp");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (service_private, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    assert_eq!(store.client_leaf_issuers().len(), 1);
    assert_eq!(
        store
            .renewal_at()
            .expect("active generation renewal instant"),
        store
            .state()
            .certificates
            .active
            .validity()
            .expect("validity")
            .renewal_at()
            .expect("threshold")
    );
    let active = generation(4);

    let revocation = EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Client,
        identity_key: key(2),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls_fingerprint: Some(active.tls_certificate_fingerprint),
        revoked_tls_not_after: Some(active.not_after),
        revoked_pq_fingerprint: None,
        revoked_pq_not_after: None,
        effective_at: 9_000,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("sign");

    // The token the client would have signed into its request, read off
    // the very store the transaction is about to be applied to.
    let base = store.base_state_fingerprint().expect("base state");
    let plan = TransactionPlan {
        transaction_id: Id16::new([5; 16]).expect("id"),
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        gateway_wg_public_key: key(9),
        client_wg_public_key: key(2),
        base_state_fingerprint: base,
        created_at: 1_000,
        expires_at: 5_000,
        minimum_activation_at: 9_000,
        authority_epoch: 1,
        // The **service** key, not `CA-PQ`: §0.6 makes the online manifest
        // a coordination signature. The revocation inside it still carries
        // its own `CA-PQ` proof, which is what actually authorizes it.
        authority_private_key: &service_private,
    };
    let (manifest, chunks) = build_transaction(
        vec![TrustUpdateObject::CertificateRevocation(Box::new(
            revocation,
        ))],
        &plan,
        32 * 1024,
    )
    .expect("built");

    // A signed manifest alone is not enough: the transaction must contain
    // every declared chunk before any state can be applied.
    assert!(matches!(
        store.verify_and_apply_transaction(&manifest, &[], 1_100),
        Err(TrustError::Certificate(
            CertificateError::InvalidTransaction("incomplete transaction")
        ))
    ));

    // The pinned CA may authorize offline documents and objects, but cannot
    // stand in for Astra's per-client online coordination signature.
    let mut ca_authorized = manifest.clone();
    ca_authorized.manifest_authority_kind =
        aether::certificates::transport::ManifestAuthority::CaPq;
    let ca_authorized = ca_authorized
        .sign(&anchor_private)
        .expect("CA-PQ signature");
    assert!(matches!(
        store.verify_and_apply_transaction(&ca_authorized, &chunks, 1_100),
        Err(TrustError::Certificate(
            CertificateError::UnauthorizedIssuer
        ))
    ));

    let applied = store
        .verify_and_apply_transaction(&manifest, &chunks, 1_100)
        .expect("the client applies what the authority built");
    assert_eq!(applied, 1);
    assert_eq!(store.state().ledger.scheduled_revocations.len(), 1);

    // And the store has moved, so the same transaction no longer applies:
    // the compare-and-swap token is the whole point.
    assert!(
        store
            .verify_and_apply_transaction(&manifest, &chunks, 1_100)
            .is_err(),
        "a transaction bound to a state the store has left was applied twice"
    );
}

/// A revocation dated for later is kept, not dropped: its epoch is already
/// consumed, so it would never be delivered again.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_future_revocation_is_held_and_applied_at_its_own_instant() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let active = generation(4);

    let revocation = EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Client,
        identity_key: key(2),
        server_name: None,
        revocation_epoch: 1,
        // Only the TLS half is named, and that is still a revocation: the
        // generation is indivisible.
        revoked_tls_fingerprint: Some(active.tls_certificate_fingerprint),
        revoked_tls_not_after: Some(active.not_after),
        revoked_pq_fingerprint: None,
        revoked_pq_not_after: None,
        effective_at: 9_000,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("sign");

    store
        .apply(
            &[TrustUpdateObject::CertificateRevocation(Box::new(
                revocation,
            ))],
            1_000,
        )
        .expect("revocation accepted");

    assert!(
        !store.state().certificates.revoked,
        "a revocation dated for later is not in force yet"
    );
    assert_eq!(
        store.state().ledger.scheduled_revocations.len(),
        1,
        "and it is kept: its epoch has already been consumed"
    );
    assert_eq!(store.state().certificates.revocation_epoch, 1);

    store.refresh(8_999).expect("refresh");
    assert!(
        !store.state().certificates.revoked,
        "one second before its instant it is still not in force"
    );

    store.refresh(9_000).expect("refresh");
    assert!(
        store.state().certificates.revoked,
        "at its instant it takes effect, even though only the TLS half was named"
    );
    assert!(store.state().ledger.scheduled_revocations.is_empty());
}

/// A gateway revocation must remove the **gateway**, and it must spend the
/// gateway's counter. Reading it against the client's consumes a number
/// the client then needs, and revokes nothing at all.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_gateway_revocation_retires_the_gateway_and_not_the_client() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let served = store
        .state()
        .gateway
        .active_pq_fingerprint()
        .expect("fingerprint");

    let revocation = EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Gateway,
        identity_key: key(9),
        server_name: Some("gateway.example".into()),
        revocation_epoch: 1,
        revoked_tls_fingerprint: None,
        revoked_tls_not_after: None,
        revoked_pq_fingerprint: Some(served),
        revoked_pq_not_after: Some(1_000_000),
        effective_at: 2_000,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("sign");

    store
        .apply(
            &[TrustUpdateObject::CertificateRevocation(Box::new(
                revocation.clone(),
            ))],
            1_000,
        )
        .expect("revocation accepted");

    assert_eq!(store.state().ledger.gateway_revocation_epoch, 1);
    assert_eq!(
        store.state().certificates.revocation_epoch,
        0,
        "a gateway decision must not spend the client's counter"
    );

    store.refresh(2_000).expect("refresh");
    assert!(
        store.state().gateway.revoked,
        "the compromised gateway is retired at its instant"
    );
    assert!(
        store
            .acceptable_gateway_fingerprints(2_000)
            .expect("fingerprints")
            .is_empty(),
        "and no leaf of it is acceptable any more"
    );
    assert!(
        !store.state().certificates.revoked,
        "the client identity is untouched: it was not the one revoked"
    );

    // The client's own counter is still at zero, so its first revocation
    // is still deliverable — which is exactly what a shared counter would
    // have destroyed.
    let client_revocation = EmergencyCertificateRevocation {
        scope: RevocationScope::Client,
        identity_key: key(2),
        server_name: None,
        revoked_pq_fingerprint: Some(generation(4).pq_certificate_fingerprint),
        effective_at: 2_500,
        ca_signature: MlDsa87Signature::placeholder(),
        ..revocation
    }
    .sign(&anchor_private)
    .expect("sign");
    store
        .apply(
            &[TrustUpdateObject::CertificateRevocation(Box::new(
                client_revocation,
            ))],
            2_100,
        )
        .expect("the client's own first revocation still verifies");
    store.refresh(2_500).expect("refresh");
    assert!(store.state().certificates.revoked);
}

/// Two revocations dated for different instants take effect in **clock**
/// order, not counter order. The later decision can therefore land first,
/// and writing its predecessor's number afterwards would make an epoch
/// that has already been consumed deliverable again.
#[cfg(feature = "certificate-signing")]
#[test]
fn applying_revocations_out_of_counter_order_never_moves_the_counter_back() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let active = generation(4);

    let revocation = |epoch: u64, effective_at: u64, fingerprint| {
        EmergencyCertificateRevocation {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            ca_epoch: 1,
            scope: RevocationScope::Client,
            identity_key: key(2),
            server_name: None,
            revocation_epoch: epoch,
            revoked_tls_fingerprint: None,
            revoked_tls_not_after: None,
            revoked_pq_fingerprint: Some(fingerprint),
            revoked_pq_not_after: Some(1_000_000),
            effective_at,
            reason: RevocationReason::KeyCompromise,
            replacement_transition_fingerprint: None,
            ca_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&anchor_private)
        .expect("sign")
    };

    // Epoch 1 is dated for later than epoch 2, so 2 reaches its instant
    // first. Both are accepted in counter order, as they arrive.
    let later = revocation(1, 9_000, Fingerprint::of(b"a leaf this client never held"));
    let sooner = revocation(2, 2_000, active.pq_certificate_fingerprint);
    store
        .apply(
            &[
                TrustUpdateObject::CertificateRevocation(Box::new(later)),
                TrustUpdateObject::CertificateRevocation(Box::new(sooner)),
            ],
            1_000,
        )
        .expect("both accepted");
    assert_eq!(store.state().certificates.revocation_epoch, 2);

    store.refresh(2_000).expect("refresh");
    assert!(store.state().certificates.revoked);
    assert_eq!(store.state().certificates.revocation_epoch, 2);

    store.refresh(9_000).expect("refresh");
    assert_eq!(
        store.state().certificates.revocation_epoch,
        2,
        "applying the older decision must not make epoch 2 deliverable again"
    );
}

/// A revocation naming a leaf the client does not hold yet is remembered,
/// not merely consumed. Otherwise its epoch is spent, the object can never
/// be delivered again, and the next transition carrying that leaf installs
/// it as if nothing had happened.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_revoked_fingerprint_is_remembered_even_when_it_was_never_held() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let unseen = Fingerprint::of(b"a candidate still in flight");

    let revocation = EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Client,
        identity_key: key(2),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls_fingerprint: None,
        revoked_tls_not_after: None,
        revoked_pq_fingerprint: Some(unseen),
        revoked_pq_not_after: Some(1_000_000),
        effective_at: 1_000,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("sign");

    store
        .apply(
            &[TrustUpdateObject::CertificateRevocation(Box::new(
                revocation,
            ))],
            1_000,
        )
        .expect("revocation accepted");

    assert!(
        !store.state().certificates.revoked,
        "it named nothing this client holds, so nothing was withdrawn"
    );
    assert!(
        store.state().ledger.is_revoked(&unseen),
        "but the decision is remembered: its epoch is already spent"
    );
    let tombstone = store
        .state()
        .ledger
        .revoked
        .iter()
        .find(|tombstone| tombstone.fingerprint.matches(&unseen))
        .expect("tombstone");
    assert_eq!(tombstone.revocation_epoch, 1);
    assert_eq!(
        tombstone.expires_at, 1_000_000,
        "the signed revocation supplies the expiry even for an unseen leaf"
    );
    assert!(tombstone.revocation_fingerprint.is_some());
}

/// A revocation naming another machine is refused before its counter is
/// spent: the object is signed, but it is not about this store.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_revocation_naming_another_identity_is_refused() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );

    let stranger = EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Client,
        identity_key: key(77),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls_fingerprint: Some(generation(4).tls_certificate_fingerprint),
        revoked_tls_not_after: Some(generation(4).not_after),
        revoked_pq_fingerprint: None,
        revoked_pq_not_after: None,
        effective_at: 1_000,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("sign");

    assert!(store
        .apply(
            &[TrustUpdateObject::CertificateRevocation(Box::new(stranger))],
            1_000
        )
        .is_err());
    assert_eq!(store.state().certificates.revocation_epoch, 0);
    assert!(!store.state().certificates.revoked);
}

/// A future revocation is checked against a leaf already held before its
/// epoch is consumed. Deferring this check to `effective_at` would persist
/// an impossible decision and make every later refresh fail.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_revocation_with_a_false_cryptographic_expiry_is_never_scheduled() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let active = generation(4);
    let revocation = EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Client,
        identity_key: key(2),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls_fingerprint: Some(active.tls_certificate_fingerprint),
        revoked_tls_not_after: Some(active.not_after + 1),
        revoked_pq_fingerprint: None,
        revoked_pq_not_after: None,
        effective_at: 9_000,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("sign");

    assert!(store
        .apply(
            &[TrustUpdateObject::CertificateRevocation(Box::new(
                revocation
            ))],
            1_000,
        )
        .is_err());
    assert_eq!(store.state().certificates.revocation_epoch, 0);
    assert!(store.state().ledger.scheduled_revocations.is_empty());
}

/// A status must name a slot this store actually holds, of the right
/// family and generation. Taking the expected fingerprint from the status
/// itself makes the binding tautological, and a correctly signed status
/// about another identity is then absorbed as if it were about this one.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_status_about_something_this_store_does_not_hold_is_refused() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::status::{
        AstraCertificateStatus, CertificateKind, CertificateStatus,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (_, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (service_private, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let active = generation(4);

    let status = |fingerprint, kind, generation, status_epoch| {
        AstraCertificateStatus {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
            certificate_fingerprint: fingerprint,
            certificate_kind: kind,
            generation,
            status: CertificateStatus::Active,
            suggested_window_start: 800_000,
            suggested_window_end: 1_000_000,
            produced_at: 1_000,
            next_update: 4_600,
            status_epoch,
            astra_service_key_epoch: 1,
            astra_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&service_private)
        .expect("sign")
    };

    // Perfectly signed, and about a certificate this store never held.
    let stranger = status(
        Fingerprint::of(b"someone else's leaf"),
        CertificateKind::ClientPq,
        4,
        1,
    );
    assert!(store
        .apply(
            &[TrustUpdateObject::CertificateStatus(Box::new(stranger))],
            1_000
        )
        .is_err());

    // The right fingerprint under the wrong family is refused too: the
    // three fields together name a slot, and any one of them alone does
    // not.
    let mislabelled = status(
        active.pq_certificate_fingerprint,
        CertificateKind::GatewayPq,
        4,
        1,
    );
    assert!(store
        .apply(
            &[TrustUpdateObject::CertificateStatus(Box::new(mislabelled))],
            1_000
        )
        .is_err());

    // The genuine one lands, and moves the counter of that target only.
    let genuine = status(
        active.pq_certificate_fingerprint,
        CertificateKind::ClientPq,
        4,
        7,
    );
    store
        .apply(
            &[TrustUpdateObject::CertificateStatus(Box::new(genuine))],
            1_000,
        )
        .expect("a status about a slot this store holds");
    assert_eq!(
        store
            .state()
            .ledger
            .last_status_for(&active.pq_certificate_fingerprint),
        Some((1, 7))
    );
    // …and the TLS half of the same generation is a different target, so
    // it still starts at its own epoch instead of being held back behind
    // the counter of a certificate it has nothing to do with.
    let tls = status(
        active.tls_certificate_fingerprint,
        CertificateKind::ClientTls,
        4,
        1,
    );
    store
        .apply(
            &[TrustUpdateObject::CertificateStatus(Box::new(tls))],
            1_000,
        )
        .expect("counters are per target");
}

/// Status matching spans both client generations and each active/next trust
/// slot. Exercise the optional slots together so a future addition to this
/// target inventory cannot silently skip status ordering for a staged object.
#[cfg(feature = "certificate-signing")]
#[test]
fn signed_statuses_bind_to_every_next_generation_and_authority_slot() {
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::status::{
        AstraCertificateStatus, CertificateKind, CertificateStatus,
    };

    let directory = tempfile::tempdir().expect("temp dir");
    let (_, anchor) = generate_ml_dsa_87_keypair().expect("anchor");
    let (service_private, service_public) = generate_ml_dsa_87_keypair().expect("service");
    let mut state = store(directory.path().join("trust.json"), anchor, service_public)
        .state()
        .clone();

    let client_next = generation(5);
    state.certificates.next = Some(client_next.clone());

    let (_, next_ca) = generate_ml_dsa_87_keypair().expect("next CA");
    state.gateway.next_ca_public_key = Some(next_ca.clone());
    state.client_tls_ca.next_client_tls_ca_certificate =
        Some(DerCertificate::new(vec![3; 64]).expect("next TLS CA"));
    let (_, next_service) = generate_ml_dsa_87_keypair().expect("next service key");
    state.astra.next_astra_service_public_key = Some(next_service.clone());

    state.gateway.next_gateway_identity_epoch = Some(2);
    state.gateway.next_gateway_tls_certificate =
        Some(DerCertificate::new(vec![4; 64]).expect("next gateway TLS"));
    state.gateway.next_gateway_certificate = Some(gateway_leaf());

    let mut store = TrustStore::new(directory.path().join("trust.json"), state.clone());
    let status = |certificate_fingerprint, certificate_kind, generation| {
        AstraCertificateStatus {
            format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
            trust_domain_id: state.trust_domain_id,
            certificate_fingerprint,
            certificate_kind,
            generation,
            status: CertificateStatus::Active,
            suggested_window_start: 800_000,
            suggested_window_end: 1_000_000,
            produced_at: 1_000,
            next_update: 4_600,
            status_epoch: 1,
            astra_service_key_epoch: 1,
            astra_signature: MlDsa87Signature::placeholder(),
        }
        .sign(&service_private)
        .expect("status signature")
    };

    let gateway_next_pq = aether::certificates::gateway::pq_certificate_fingerprint(
        state
            .gateway
            .next_gateway_certificate
            .as_ref()
            .expect("next gateway PQ"),
    )
    .expect("gateway PQ fingerprint");
    let statuses = [
        status(
            client_next.tls_certificate_fingerprint,
            CertificateKind::ClientTls,
            client_next.generation,
        ),
        status(
            client_next.pq_certificate_fingerprint,
            CertificateKind::ClientPq,
            client_next.generation,
        ),
        status(
            state
                .gateway
                .next_gateway_tls_certificate
                .as_ref()
                .expect("next gateway TLS")
                .fingerprint(),
            CertificateKind::GatewayTls,
            2,
        ),
        status(gateway_next_pq, CertificateKind::GatewayPq, 2),
        status(next_ca.authority_fingerprint(), CertificateKind::CaPq, 2),
        status(
            state
                .client_tls_ca
                .next_client_tls_ca_certificate
                .as_ref()
                .expect("next TLS CA")
                .fingerprint(),
            CertificateKind::CaTls,
            2,
        ),
        status(
            next_service.authority_fingerprint(),
            CertificateKind::AstraServiceKey,
            2,
        ),
    ];
    let objects: Vec<_> = statuses
        .iter()
        .cloned()
        .map(|status| TrustUpdateObject::CertificateStatus(Box::new(status)))
        .collect();

    assert_eq!(store.apply(&objects, 1_000).expect("all held targets"), 7);
    for status in statuses {
        assert_eq!(
            store
                .state()
                .ledger
                .last_status_for(&status.certificate_fingerprint),
            Some((1, 1))
        );
    }
}

/// A transaction that fails anywhere leaves the live state untouched —
/// the property that keeps a mixed trust store from ever existing.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_transaction_that_fails_leaves_the_live_state_untouched() {
    use aether::certificates::authority::CaTransition;
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::window::TransitionWindow;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (next_private, next_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public.clone(),
        service_public,
    );
    let before = store.state().clone();

    let valid = CaTransition {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        current_ca_epoch: 1,
        next_ca_epoch: 2,
        current_ca_fingerprint: anchor_public.authority_fingerprint(),
        next_ca_public_key: next_public.clone(),
        next_ca_fingerprint: next_public.authority_fingerprint(),
        window: TransitionWindow::new(1_000, 2_000, 3_000).expect("window"),
        current_ca_signature: MlDsa87Signature::placeholder(),
        next_ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private, &next_private)
    .expect("sign");

    // A **different** second CA transition cannot install: the store
    // already holds a rotation in flight after the first one, and it never
    // holds three anchors. (An identical replay would be idempotent — that
    // is the rule of spec §4.2, and a different one is the conflict.)
    let (other_private, other_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let conflicting = CaTransition {
        next_ca_public_key: other_public.clone(),
        next_ca_fingerprint: other_public.authority_fingerprint(),
        current_ca_signature: MlDsa87Signature::placeholder(),
        next_ca_signature: MlDsa87Signature::placeholder(),
        ..valid.clone()
    }
    .sign(&anchor_private, &other_private)
    .expect("sign");
    let objects = vec![
        TrustUpdateObject::CaTransition(Box::new(valid)),
        TrustUpdateObject::CaTransition(Box::new(conflicting)),
    ];
    assert!(store.apply(&objects, 500).is_err());
    assert_eq!(
        store.state(),
        &before,
        "a failed transaction must not move the live state"
    );
    assert!(
        TrustStore::load(&directory.path().join("trust.json"))
            .expect("load")
            .is_none(),
        "and it must not have written anything at all"
    );
}

/// A client refuses both CA rotations from their activation, as it always
/// has. The gateway's later install window (F14-a) must not reach a client:
/// a workstation that installed a successor past `activation_at` would trust
/// it on a fleet that may never have seen it.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_client_still_refuses_a_ca_rotation_from_activation() {
    use aether::certificates::authority::{CaTransition, ClientTlsCaTransition};
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::test_x509;
    use aether::certificates::window::TransitionWindow;
    use aether::certificates::CERTIFICATE_FORMAT_VERSION;

    let directory = tempfile::tempdir().expect("temp");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (next_private, next_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public.clone(),
        service_public,
    );
    let window = TransitionWindow::new(1_000, 2_000, 3_000).expect("window");

    let ca = CaTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        current_ca_epoch: 1,
        next_ca_epoch: 2,
        current_ca_fingerprint: anchor_public.authority_fingerprint(),
        next_ca_public_key: next_public.clone(),
        next_ca_fingerprint: next_public.authority_fingerprint(),
        window,
        current_ca_signature: MlDsa87Signature::placeholder(),
        next_ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private, &next_private)
    .expect("signed CA-PQ rotation");
    assert!(matches!(
        store.apply(&[TrustUpdateObject::CaTransition(Box::new(ca))], 2_000),
        Err(TrustError::Certificate(
            CertificateError::IllegalStateTransition("CA rotation activates in the past")
        ))
    ));
    assert!(store.state().gateway.next_ca_public_key.is_none());

    let tls = ClientTlsCaTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        current_ca_tls_epoch: 1,
        next_ca_tls_epoch: 2,
        active_client_tls_ca_fingerprint: store
            .state()
            .client_tls_ca
            .active_client_tls_ca_certificate
            .fingerprint(),
        next_client_tls_ca_certificate: test_x509::certificate_authority("CA-TLS new"),
        window,
        ca_pq_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("signed client TLS CA rotation");
    assert!(matches!(
        store.apply(
            &[TrustUpdateObject::ClientTlsCaTransition(Box::new(tls))],
            2_000
        ),
        Err(TrustError::Certificate(
            CertificateError::IllegalStateTransition("TLS CA rotation activates in the past")
        ))
    ));
    assert!(store
        .state()
        .client_tls_ca
        .next_client_tls_ca_certificate
        .is_none());
}

/// An epoch counter at its maximum has no successor: the store is refused, not wrapped.
#[test]
fn an_epoch_at_its_maximum_has_no_successor() {
    assert_eq!(next_epoch(41).ok(), Some(42));
    assert!(next_epoch(u64::MAX).is_err());
}

/// A signed client revocation of generation 4, epoch 1, for `key(2)`.
#[cfg(feature = "certificate-signing")]
fn signed_revocation(
    anchor_private: &[u8],
    effective_at: u64,
) -> aether::certificates::revocation::EmergencyCertificateRevocation {
    use aether::certificates::encoding::MlDsa87Signature;
    use aether::certificates::revocation::{
        EmergencyCertificateRevocation, RevocationReason, RevocationScope,
    };

    let active = generation(4);
    EmergencyCertificateRevocation {
        format_version: aether::certificates::CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        scope: RevocationScope::Client,
        identity_key: key(2),
        server_name: None,
        revocation_epoch: 1,
        revoked_tls_fingerprint: Some(active.tls_certificate_fingerprint),
        revoked_tls_not_after: Some(active.not_after),
        revoked_pq_fingerprint: None,
        revoked_pq_not_after: None,
        effective_at,
        reason: RevocationReason::KeyCompromise,
        replacement_transition_fingerprint: None,
        ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(anchor_private)
    .expect("sign")
}

/// The gateway counterpart of [`signed_revocation`], at `epoch`.
#[cfg(feature = "certificate-signing")]
fn signed_gateway_revocation(
    anchor_private: &[u8],
    epoch: u64,
) -> aether::certificates::revocation::EmergencyCertificateRevocation {
    use aether::certificates::revocation::RevocationScope;

    let mut revocation = signed_revocation(anchor_private, 9_000);
    revocation.scope = RevocationScope::Gateway;
    revocation.identity_key = key(9);
    revocation.server_name = Some("gateway.example".into());
    revocation.revocation_epoch = epoch;
    revocation.revoked_tls_fingerprint = Some(Fingerprint::of(b"a gateway leaf never held"));
    revocation.sign(anchor_private).expect("sign")
}

#[cfg(feature = "certificate-signing")]
fn revocation_object(
    revocation: &aether::certificates::revocation::EmergencyCertificateRevocation,
) -> TrustUpdateObject {
    TrustUpdateObject::CertificateRevocation(Box::new(revocation.clone()))
}

/// Replays `objects` and asserts that nothing moved: neither the live state nor
/// the disk. The file is removed first, so any write would recreate it.
#[cfg(feature = "certificate-signing")]
fn assert_replay_without_effect(
    store: &mut TrustStore,
    objects: &[TrustUpdateObject],
    now_unix: u64,
) {
    let before = store.state().clone();
    let _ = std::fs::remove_file(&store.path);
    let applied = store
        .apply(objects, now_unix)
        .expect("the identical signed object is accepted again");
    assert_eq!(applied, 0);
    assert_eq!(store.state(), &before);
    assert!(!store.path.exists(), "a replay must not write the store");
}

#[cfg(feature = "certificate-signing")]
#[test]
fn an_identical_revocation_replay_has_no_effect() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let client = revocation_object(&signed_revocation(&anchor_private, 9_000));
    let gateway = revocation_object(&signed_gateway_revocation(&anchor_private, 1));
    let objects = [client, gateway];
    assert_eq!(store.apply(&objects, 1_000).expect("first delivery"), 2);

    // Still queued for its instant.
    assert_replay_without_effect(&mut store, &objects, 1_100);

    // In force, and remembered by its tombstone alone.
    store.refresh(9_000).expect("refresh");
    assert!(store.state().certificates.revoked);
    assert!(store.state().ledger.scheduled_revocations.is_empty());
    assert_replay_without_effect(&mut store, &objects, 9_100);
}

/// Astra offers a revocation with every manifest until the leaf expires: the
/// rest of the batch must still land.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_replayed_revocation_does_not_reject_the_rest_of_the_batch() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let client = revocation_object(&signed_revocation(&anchor_private, 9_000));
    store
        .apply(std::slice::from_ref(&client), 1_000)
        .expect("first delivery");

    let gateway = revocation_object(&signed_gateway_revocation(&anchor_private, 1));
    let applied = store
        .apply(&[client, gateway], 1_100)
        .expect("the new decision lands beside the replayed one");

    assert_eq!(applied, 1);
    assert_eq!(store.state().ledger.gateway_revocation_epoch, 1);
    assert_eq!(store.state().ledger.scheduled_revocations.len(), 2);
    let reloaded = TrustStore::load(&store.path)
        .expect("load")
        .expect("written");
    assert_eq!(reloaded.state(), store.state());
}

/// Only the very same signed object is a replay. Each refusal below also drops
/// the fresh object offered beside it.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_revocation_differing_from_the_applied_one_is_still_refused() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;
    use aether::certificates::revocation::RevocationReason;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (stranger_private, stranger_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let applied = signed_revocation(&anchor_private, 9_000);
    store
        .apply(&[revocation_object(&applied)], 1_000)
        .expect("first delivery");
    let before = store.state().clone();
    let fresh = revocation_object(&signed_gateway_revocation(&anchor_private, 1));

    // Other bytes under the same counter.
    let mut other = applied.clone();
    other.reason = RevocationReason::Cessation;
    let other = other.sign(&anchor_private).expect("sign");
    // The same content under a signature that does not come from the anchor.
    let forged = applied.clone().sign(&stranger_private).expect("sign");
    for refused in [other, forged] {
        assert!(matches!(
            store.apply(&[fresh.clone(), revocation_object(&refused)], 1_100),
            Err(TrustError::Certificate(
                CertificateError::GenerationConflict { .. }
            ))
        ));
        assert_eq!(store.state(), &before);
    }

    // The identical bytes are verified like a first delivery: an anchor that
    // no longer matches refuses them.
    store.state.gateway.current_ca_public_key = stranger_public;
    // Persisted: a change is made on what the file holds.
    store.save().expect("persisted");
    assert!(matches!(
        store.apply(&[revocation_object(&applied)], 1_100),
        Err(TrustError::Certificate(CertificateError::InvalidSignature))
    ));
}

#[cfg(feature = "certificate-signing")]
#[test]
fn an_unrecorded_revocation_below_the_counter_is_still_a_rollback() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let first = revocation_object(&signed_gateway_revocation(&anchor_private, 1));
    let second = revocation_object(&signed_gateway_revocation(&anchor_private, 2));
    store.apply(&[first], 1_000).expect("epoch 1");
    store.apply(&[second], 1_000).expect("epoch 2");
    let mut unknown = signed_gateway_revocation(&anchor_private, 1);
    unknown.effective_at = 9_500;
    let unknown = unknown.sign(&anchor_private).expect("sign");

    assert!(matches!(
        store.apply(&[revocation_object(&unknown)], 1_100),
        Err(TrustError::Certificate(
            CertificateError::GenerationRollback { .. }
        ))
    ));
}

/// A batch made only of replays writes nothing, unless a queued revocation
/// reached its instant in the meantime: that change must be kept.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_replay_that_finds_the_revocation_due_applies_and_persists_it() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let client = revocation_object(&signed_revocation(&anchor_private, 9_000));
    store
        .apply(std::slice::from_ref(&client), 1_000)
        .expect("first delivery");
    assert!(!store.state().certificates.revoked);

    assert_eq!(store.apply(&[client], 9_100).expect("replay"), 0);
    assert!(store.state().certificates.revoked);
    let reloaded = TrustStore::load(&store.path)
        .expect("load")
        .expect("written");
    assert!(reloaded.state().certificates.revoked);
}

/// A gateway revocation of one TLS leaf, in force at once.
#[cfg(feature = "certificate-signing")]
fn gateway_revocation_in_force(
    anchor_private: &[u8],
    epoch: u64,
    leaf: &[u8],
) -> aether::certificates::revocation::EmergencyCertificateRevocation {
    let mut revocation = signed_gateway_revocation(anchor_private, epoch);
    revocation.effective_at = 900;
    revocation.revoked_tls_fingerprint = Some(Fingerprint::of(leaf));
    revocation.sign(anchor_private).expect("sign")
}

/// Astra offers every revocation whose leaf has not expired, the superseded
/// one included. The older of two must not reject the batch.
#[cfg(feature = "certificate-signing")]
#[test]
fn an_older_applied_revocation_offered_again_has_no_effect() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let first = revocation_object(&gateway_revocation_in_force(&anchor_private, 1, b"leaf 1"));
    let second = revocation_object(&gateway_revocation_in_force(&anchor_private, 2, b"leaf 2"));
    store
        .apply(std::slice::from_ref(&first), 1_000)
        .expect("epoch 1");
    store
        .apply(std::slice::from_ref(&second), 1_000)
        .expect("epoch 2");
    assert!(store.state().ledger.scheduled_revocations.is_empty());

    assert_replay_without_effect(&mut store, &[first.clone(), second.clone()], 1_100);

    // And the rest of the batch still lands.
    let client = revocation_object(&signed_revocation(&anchor_private, 9_000));
    assert_eq!(
        store.apply(&[first, second, client], 1_200).expect("batch"),
        1
    );
    assert_eq!(store.state().certificates.revocation_epoch, 1);
}

/// The anchor that signed an applied revocation is gone after a CA-PQ
/// rotation, and Astra may still offer the object.
#[cfg(feature = "certificate-signing")]
#[test]
fn an_applied_revocation_of_the_outgoing_anchor_has_no_effect() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, next_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let held = revocation_object(&gateway_revocation_in_force(&anchor_private, 1, b"leaf 1"));
    store
        .apply(std::slice::from_ref(&held), 1_000)
        .expect("first delivery");
    store.state.gateway.current_ca_public_key = next_public;
    store.state.gateway.ca_epoch = 2;

    assert_replay_without_effect(&mut store, std::slice::from_ref(&held), 1_100);

    // An object of the outgoing anchor this store never recorded is refused,
    // under the same counter as above it.
    let before = store.state().clone();
    for unknown in [
        gateway_revocation_in_force(&anchor_private, 1, b"never seen"),
        gateway_revocation_in_force(&anchor_private, 2, b"never seen"),
    ] {
        assert!(matches!(
            store.apply(&[held.clone(), revocation_object(&unknown)], 1_100),
            Err(TrustError::Certificate(
                CertificateError::UnauthorizedIssuer
            ))
        ));
        assert_eq!(store.state(), &before);
    }
}

/// The ledger keeps one decision per leaf: a later revocation naming every leaf
/// of an earlier one replaces its record. The earlier object, still served, is
/// ignored as long as the pinned anchor signed it (ROTATION §4.2).
#[cfg(feature = "certificate-signing")]
#[test]
fn a_revocation_superseded_on_every_leaf_has_no_effect() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (stranger_private, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let superseded = gateway_revocation_in_force(&anchor_private, 1, b"leaf");
    let first = revocation_object(&superseded);
    let second = revocation_object(&gateway_revocation_in_force(&anchor_private, 2, b"leaf"));
    store
        .apply(std::slice::from_ref(&first), 1_000)
        .expect("epoch 1");
    store.apply(&[second], 1_000).expect("epoch 2");

    assert_replay_without_effect(&mut store, std::slice::from_ref(&first), 1_100);
    let client = revocation_object(&signed_revocation(&anchor_private, 9_000));
    assert_eq!(store.apply(&[first, client], 1_200).expect("batch"), 1);

    let before = store.state().clone();
    // No record vouches for it any more: its signature must.
    let forged = superseded.clone().sign(&stranger_private).expect("sign");
    assert!(matches!(
        store.apply(&[revocation_object(&forged)], 1_300),
        Err(TrustError::Certificate(CertificateError::InvalidSignature))
    ));
    // One more leaf, not withdrawn here: the object still decides something.
    let mut wider = superseded;
    wider.revoked_pq_fingerprint = Some(Fingerprint::of(b"another leaf"));
    wider.revoked_pq_not_after = wider.revoked_tls_not_after;
    let wider = wider.sign(&anchor_private).expect("sign");
    assert!(matches!(
        store.apply(&[revocation_object(&wider)], 1_300),
        Err(TrustError::Certificate(
            CertificateError::GenerationRollback { .. }
        ))
    ));
    assert_eq!(store.state(), &before);
}

/// Astra stops serving a revocation once its leaves have expired. A device that
/// was away, or enrolled since, only receives the later ones (ROTATION §4.2).
#[cfg(feature = "certificate-signing")]
#[test]
fn a_device_that_missed_a_revocation_applies_the_next_one() {
    use aether::certificates::encoding::generate_ml_dsa_87_keypair;

    let directory = tempfile::tempdir().expect("temp dir");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (stranger_private, _) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let mut store = store(
        directory.path().join("trust.json"),
        anchor_public,
        service_public,
    );
    let ahead = gateway_revocation_in_force(&anchor_private, 2, b"leaf 2");
    let before = store.state().clone();
    let forged = ahead.clone().sign(&stranger_private).expect("sign");
    assert!(matches!(
        store.apply(&[revocation_object(&forged)], 1_000),
        Err(TrustError::Certificate(CertificateError::InvalidSignature))
    ));
    assert_eq!(store.state(), &before);

    let mut own = signed_revocation(&anchor_private, 900);
    own.revocation_epoch = 3;
    let own = own.sign(&anchor_private).expect("sign");
    let batch = [revocation_object(&ahead), revocation_object(&own)];
    assert_eq!(store.apply(&batch, 1_000).expect("both apply"), 2);
    let state = store.state();
    assert_eq!(state.ledger.gateway_revocation_epoch, 2);
    assert!(state.ledger.is_revoked(&Fingerprint::of(b"leaf 2")));
    assert_eq!(state.certificates.revocation_epoch, 3);
    assert!(state.certificates.revoked);

    assert_replay_without_effect(&mut store, &batch, 1_100);
    // The one it missed names a leaf still unknown here: never applied late.
    let missed = gateway_revocation_in_force(&anchor_private, 1, b"leaf 1");
    assert!(matches!(
        store.apply(&[revocation_object(&missed)], 1_100),
        Err(TrustError::Certificate(
            CertificateError::GenerationRollback { .. }
        ))
    ));
}

/// A store pinning an authority, its file in a temporary directory, and the
/// CA-PQ and client TLS CA rotations that authority prepares (staged at 1 000,
/// activated at 2 000).
#[cfg(feature = "certificate-signing")]
fn preparing_a_rotation() -> (
    tempfile::TempDir,
    TrustStore,
    zeroize::Zeroizing<Vec<u8>>,
    [TrustUpdateObject; 2],
) {
    use aether::certificates::authority::{CaTransition, ClientTlsCaTransition};
    use aether::certificates::encoding::{generate_ml_dsa_87_keypair, MlDsa87Signature};
    use aether::certificates::test_x509;
    use aether::certificates::window::TransitionWindow;
    use aether::certificates::CERTIFICATE_FORMAT_VERSION;

    let directory = tempfile::tempdir().expect("temp");
    let (anchor_private, anchor_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (next_private, next_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let (_, service_public) = generate_ml_dsa_87_keypair().expect("keygen");
    let store = store(
        directory.path().join("trust.json"),
        anchor_public.clone(),
        service_public,
    );
    let window = TransitionWindow::new(1_000, 2_000, 3_000).expect("window");
    let ca = CaTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        current_ca_epoch: 1,
        next_ca_epoch: 2,
        current_ca_fingerprint: anchor_public.authority_fingerprint(),
        next_ca_public_key: next_public.clone(),
        next_ca_fingerprint: next_public.authority_fingerprint(),
        window,
        current_ca_signature: MlDsa87Signature::placeholder(),
        next_ca_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private, &next_private)
    .expect("signed CA-PQ rotation");
    let tls = ClientTlsCaTransition {
        format_version: CERTIFICATE_FORMAT_VERSION,
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain"),
        ca_epoch: 1,
        current_ca_tls_epoch: 1,
        next_ca_tls_epoch: 2,
        active_client_tls_ca_fingerprint: store
            .state()
            .client_tls_ca
            .active_client_tls_ca_certificate
            .fingerprint(),
        next_client_tls_ca_certificate: test_x509::certificate_authority("CA-TLS new"),
        window,
        ca_pq_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&anchor_private)
    .expect("signed client TLS CA rotation");
    let rotations = [
        TrustUpdateObject::CaTransition(Box::new(ca)),
        TrustUpdateObject::ClientTlsCaTransition(Box::new(tls)),
    ];
    (directory, store, anchor_private, rotations)
}

/// A gateway preparing a rotation offers it at each connection, so a client
/// that already staged the successor receives it again, beside whatever else
/// the batch carries.
#[cfg(feature = "certificate-signing")]
#[test]
fn a_staged_ca_rotation_offered_again_does_not_reject_the_batch() {
    let (_directory, mut store, anchor_private, rotations) = preparing_a_rotation();
    assert_eq!(store.apply(&rotations, 1_100).expect("staged"), 2);
    let staged = store.state().clone();

    assert_eq!(store.apply(&rotations, 1_200).expect("offered again"), 0);
    assert_eq!(store.state(), &staged);

    let mut batch = rotations.to_vec();
    batch.push(revocation_object(&signed_revocation(
        &anchor_private,
        9_000,
    )));
    assert_eq!(store.apply(&batch, 1_300).expect("with a revocation"), 1);
    assert_eq!(store.state().certificates.revocation_epoch, 1);
    assert_eq!(store.state().gateway, staged.gateway);
    assert_eq!(store.state().client_tls_ca, staged.client_tls_ca);
}

/// Two readers of one file: what each writes is added to what the other wrote,
/// never over it (the connection, the periodic poll and a renewal in flight
/// each hold their own).
#[cfg(feature = "certificate-signing")]
#[test]
fn a_stale_handle_does_not_erase_what_another_wrote() {
    let (directory, mut first, anchor_private, rotations) = preparing_a_rotation();
    let path = directory.path().join("trust.json");
    first.save().expect("persisted");
    let mut second = TrustStore::load(&path).expect("load").expect("store");

    first.apply(&rotations, 1_100).expect("staged");
    second
        .apply(
            &[revocation_object(&signed_revocation(
                &anchor_private,
                9_000,
            ))],
            1_200,
        )
        .expect("revocation");

    let held = TrustStore::load(&path).expect("load").expect("store");
    assert_eq!(held.state().certificates.revocation_epoch, 1);
    assert_eq!(held.state().gateway, first.state().gateway);
    assert_eq!(held.state().client_tls_ca, first.state().client_tls_ca);
    assert_eq!(second.state(), held.state());
}

/// The same from two threads at once.
#[cfg(feature = "certificate-signing")]
#[test]
fn concurrent_writers_keep_both_changes() {
    for _ in 0..20 {
        let (directory, first, anchor_private, rotations) = preparing_a_rotation();
        let path = directory.path().join("trust.json");
        first.save().expect("persisted");
        let revocation = [revocation_object(&signed_revocation(
            &anchor_private,
            9_000,
        ))];
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for objects in [&rotations[..], &revocation[..]] {
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    let mut handle = TrustStore::load(path).expect("load").expect("store");
                    start.wait();
                    handle.apply(objects, 1_100).expect("applied");
                });
            }
        });
        let held = TrustStore::load(&path).expect("load").expect("store");
        assert_eq!(held.state().certificates.revocation_epoch, 1);
        assert!(held.state().gateway.next_ca_public_key.is_some());
    }
}

/// Seeding and migration write only what is not there yet: a file that
/// appeared meanwhile wins, and the handle takes it.
#[cfg(feature = "certificate-signing")]
#[test]
fn creating_a_store_never_overwrites_an_existing_file() {
    let (directory, mut first, _anchor_private, rotations) = preparing_a_rotation();
    let path = directory.path().join("trust.json");
    let mut late = TrustStore::new(path.clone(), first.state().clone());
    first.create().expect("created");
    first.apply(&rotations, 1_100).expect("staged");
    // The same state in other bytes: a rewrite would not give them back.
    let mut written = std::fs::read(&path).expect("written");
    written.push(b'\n');
    std::fs::write(&path, &written).expect("reformatted");

    late.create().expect("kept");

    assert_eq!(std::fs::read(&path).expect("kept"), written);
    assert_eq!(late.state(), first.state());
}
