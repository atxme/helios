//! Startup refuses stale or incomplete gateway identities before unsealing.

use super::super::*;
use super::fixtures::*;
use aether::certificates::{
    encoding::{DerCertificate, Fingerprint, TrustDomainId, WireGuardKey},
    state::GatewayCertificateState,
};

const BEFORE_ACTIVATION: u64 = 199;
pub(super) const ACTIVATION: u64 = 200;
const RETIRE_ACTIVE_AT: u64 = 300;

pub(super) fn gateway_state() -> GatewayCertificateState {
    let (_, ca_public_key) = generate_ml_dsa_87_keypair().expect("CA key");
    let fixture = pq_fixture();
    GatewayCertificateState {
        trust_domain_id: TrustDomainId::new([1; 16]).expect("domain id"),
        gateway_wg_public_key: WireGuardKey::parse(GATEWAY_KEY).expect("gateway WireGuard key"),
        server_name: "gateway.example".into(),
        ca_epoch: 1,
        current_ca_public_key: aether::certificates::encoding::MlDsa87PublicKey::new(ca_public_key)
            .expect("CA public key"),
        next_ca_public_key: None,
        next_ca_transition_fingerprint: None,
        ca_activation_at: None,
        ca_retire_active_at: None,
        active_gateway_identity_epoch: 1,
        gateway_decision_epoch: 1,
        next_gateway_identity_epoch: None,
        next_transition_fingerprint: None,
        last_aborted_transition: None,
        active_gateway_tls_certificate: DerCertificate::new(vec![1; 64]).expect("TLS leaf"),
        next_gateway_tls_certificate: None,
        active_gateway_certificate: fixture.gateway_certificate,
        next_gateway_certificate: None,
        activation_at: None,
        retire_active_at: None,
        published: false,
        revoked: false,
        revocation_epoch: 0,
        service_rollback: None,
        awaited_replacement: None,
    }
}

fn startup_error(gateway: &GatewayCertificateState, now: u64) -> String {
    match load_served_identity(None, false, GATEWAY_KEY, Some(gateway), now) {
        Ok(_) => panic!("invalid identity state must fail before opening sealed material"),
        Err(error) => format!("{error:#}"),
    }
}

#[test]
fn startup_refuses_a_revoked_gateway_identity_before_unsealing_or_reading_identity_files() {
    let mut gateway = gateway_state();
    gateway.revoked = true;

    let error = startup_error(&gateway, ACTIVATION);

    assert!(error.contains("identity is revoked"), "{error}");
    assert!(!error.contains("TPM secret unavailable"), "{error}");
}

#[test]
fn startup_refuses_an_unpublished_candidate_at_activation_before_unsealing() {
    let mut gateway = gateway_state();
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.activation_at = Some(ACTIVATION);
    gateway.retire_active_at = Some(RETIRE_ACTIVE_AT);
    gateway.published = false;

    let error = startup_error(&gateway, ACTIVATION);

    assert!(error.contains("before publication"), "{error}");
    assert!(!error.contains("TPM secret unavailable"), "{error}");
}

#[test]
fn startup_refuses_an_unpromoted_identity_at_the_end_of_its_overlap() {
    let mut gateway = gateway_state();
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.activation_at = Some(ACTIVATION);
    gateway.retire_active_at = Some(RETIRE_ACTIVE_AT);
    gateway.published = true;

    let error = startup_error(&gateway, RETIRE_ACTIVE_AT);

    assert!(error.contains("without being promoted"), "{error}");
    assert!(!error.contains("TPM secret unavailable"), "{error}");
}

#[test]
fn startup_uses_the_active_identity_before_a_published_candidate_activates() {
    let mut gateway = gateway_state();
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.activation_at = Some(ACTIVATION);
    gateway.retire_active_at = Some(RETIRE_ACTIVE_AT);
    gateway.published = true;

    assert_eq!(
        served_identity_slot(Some(&gateway), BEFORE_ACTIVATION).expect("active slot"),
        ServedIdentitySlot::Active
    );
}

async fn start_with_network(network: NetworkConfig) -> Result<Option<Arc<GatewayHandler>>> {
    let (psk_tx, _psk_rx) = mpsc::channel(1);
    let (handshake_tx, _handshake_rx) = mpsc::channel(1);
    start(
        Arc::new(RwLock::new(network)),
        psk_tx,
        helios_api::AdmissionEpochs::default(),
        handshake_tx,
        Arc::new(RwLock::new(Vec::new())),
        None,
        &BootDecision::Disabled,
        false,
        CeilingFeed::of(&helios_api::ConsoleFeeds::default()),
    )
    .await
}

#[tokio::test]
async fn absent_port_returns_without_loading_an_invalid_gateway_key() {
    let network = NetworkConfig {
        wg_private_key: SecretString::new("not a WireGuard private key"),
        ..NetworkConfig::default()
    };
    assert_eq!(network.key_negotiation_port, None);

    let service = start_with_network(network)
        .await
        .expect("disabled negotiation must not require identity material");

    assert!(service.is_none(), "an absent port starts no service");
}

#[tokio::test]
async fn invalid_gateway_key_refuses_start_with_an_identity_error() {
    let network = NetworkConfig {
        key_negotiation_port: Some(0),
        wg_private_key: SecretString::new("not a WireGuard private key"),
        ..NetworkConfig::default()
    };

    let error = match start_with_network(network).await {
        Ok(_) => panic!("an invalid gateway identity must refuse startup"),
        Err(error) => error,
    };

    assert!(
        format!("{error:#}").contains("gateway WireGuard identity is unavailable"),
        "the refusal must identify the invalid gateway key: {error:#}"
    );
}

/// A published transition that rotates the TLS leaf, the PQ leaf, or both.
pub(super) fn rotating(tls: bool, pq: bool) -> GatewayCertificateState {
    let mut gateway = gateway_state();
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.activation_at = Some(ACTIVATION);
    gateway.retire_active_at = Some(RETIRE_ACTIVE_AT);
    gateway.published = true;
    if tls {
        gateway.next_gateway_tls_certificate =
            Some(DerCertificate::new(vec![2; 64]).expect("next TLS leaf"));
    }
    if pq {
        let mut next = gateway.active_gateway_certificate.clone();
        next.not_after_unix += 1;
        gateway.next_gateway_certificate = Some(next);
    }
    gateway
}

fn promoted(mut gateway: GatewayCertificateState) -> GatewayCertificateState {
    assert!(gateway.promote_if_due(RETIRE_ACTIVE_AT).expect("promotion"));
    gateway
}

/// What the sweep says at `now` to a daemon started at `start` on `at_start`.
pub(super) fn due(
    at_start: &GatewayCertificateState,
    start: u64,
    later: &GatewayCertificateState,
    now: u64,
) -> Option<String> {
    let slot = served_identity_slot(Some(at_start), start).expect("a start");
    let served = ServedLeaves::of_slot(at_start, slot).expect("served leaves");
    restart_reason(&served, later, None, now)
}

/// The promotion does not make the leaves this process serves current again:
/// every later sweep still says that a restart is due.
#[test]
fn a_daemon_started_before_activation_stays_due_after_the_promotion() {
    for (tls, pq, refused) in [
        (
            true,
            true,
            "client certificate renewals are refused, and it still negotiates",
        ),
        (
            false,
            true,
            "client certificate renewals are refused, and it still negotiates",
        ),
        (true, false, "retired: it still negotiates under that leaf"),
    ] {
        let staged = rotating(tls, pq);
        let after = promoted(staged.clone());
        for sweep in [RETIRE_ACTIVE_AT + 60, RETIRE_ACTIVE_AT + 120] {
            let reason = due(&staged, BEFORE_ACTIVATION, &after, sweep)
                .unwrap_or_else(|| panic!("silent at {sweep} (tls {tls}, pq {pq})"));
            assert!(reason.contains(refused), "{reason}");
            assert!(reason.contains("restart"), "{reason}");
        }
    }
}

#[test]
fn a_daemon_started_inside_the_overlap_is_not_due_after_the_promotion() {
    for (tls, pq) in [(true, true), (false, true), (true, false)] {
        let staged = rotating(tls, pq);
        let after = promoted(staged.clone());
        assert_eq!(due(&staged, ACTIVATION, &staged, ACTIVATION + 1), None);
        assert_eq!(
            due(&staged, ACTIVATION, &after, RETIRE_ACTIVE_AT + 60),
            None
        );
    }
}

/// A transition that rotates no leaf this process serves asks for nothing.
#[test]
fn a_transition_that_changes_no_served_leaf_asks_for_no_restart() {
    let staged = rotating(false, false);
    assert_eq!(due(&staged, BEFORE_ACTIVATION, &staged, ACTIVATION), None);
}

/// Only leaves that are revoked, or gone from both slots, may be cut: during a
/// rotation the outgoing leaf is still the one workstations expect.
#[test]
fn only_a_revoked_or_retired_leaf_can_be_cut() {
    let staged = rotating(true, true);
    let outgoing = ServedLeaves::of_slot(&staged, ServedIdentitySlot::Active).expect("leaves");
    let mut revoked = staged.clone();
    revoked.revoked = true;
    assert!(!withdrawn_from(&outgoing, &staged));
    assert!(withdrawn_from(&outgoing, &revoked));
    assert!(withdrawn_from(&outgoing, &promoted(staged.clone())));
    let incoming =
        ServedLeaves::of_slot(&staged, ServedIdentitySlot::Candidate { epoch: 2 }).expect("leaves");
    assert!(!withdrawn_from(&incoming, &staged));
    assert!(!withdrawn_from(&incoming, &promoted(staged)));
}

/// A start that would refuse carries its reason: restarting blind is exactly
/// what must not happen there.
#[test]
fn a_refused_start_is_said_rather_than_a_restart() {
    let staged = rotating(true, true);
    let mut revoked = staged.clone();
    revoked.revoked = true;
    for (later, now, expected) in [
        (&revoked, ACTIVATION, "it is revoked and no replacement"),
        (&staged, RETIRE_ACTIVE_AT, "without being promoted"),
    ] {
        let reason = due(&staged, ACTIVATION, later, now).expect("a restart would refuse");
        // The consoles read these first words to advise no restart.
        assert!(reason.starts_with("a restart would refuse"), "{reason}");
        assert!(reason.contains(expected), "{reason}");
    }
}

/// Spec §10.2: a revoked leaf whose replacement is installed is not an ordinary
/// retirement. The notice asks for the publication before the restart, and gives
/// the delay, then its end.
#[test]
fn a_revoked_leaf_asks_for_the_publication_then_a_restart_in_time() {
    let staged = rotating(true, true);
    let replaced = promoted(staged.clone());
    let mut revoked = staged.clone();
    revoked.revoked = true;
    let mut awaiting = revoked.clone();
    awaiting.awaited_replacement = Some(Fingerprint::of(b"the replacement"));
    let served = ServedLeaves::of_slot(&staged, ServedIdentitySlot::Active).expect("leaves");
    let since = RETIRE_ACTIVE_AT;
    // The consoles read these first words.
    for (gateway, first_words, publish) in [
        (
            &replaced,
            "this process is serving a revoked gateway leaf",
            "First publish the replacement",
        ),
        (
            &awaiting,
            "a restart would refuse",
            "Install then publish the replacement",
        ),
    ] {
        for (elapsed, overdue) in [(0, false), (86_399, false), (86_400, true)] {
            let reason = restart_reason(&served, gateway, Some(since), since + elapsed)
                .expect("a restart is due");
            assert!(reason.starts_with(first_words), "{reason}");
            assert!(reason.contains("still negotiates under"), "{reason}");
            let publish = reason.find(publish).expect("the publication");
            let restart = reason.find("then restart within 24 hours");
            assert!(restart.is_some_and(|at| at > publish), "{reason}");
            assert_eq!(reason.ends_with("OVERDUE"), overdue, "{reason}");
        }
    }
    // Nothing to install, publish or wait for: only the domain can be rebuilt.
    let reason = restart_reason(&served, &revoked, Some(since), since + 86_400).expect("a notice");
    assert!(reason.starts_with("a restart would refuse"), "{reason}");
    assert!(
        reason.contains("do not restart, the trust domain"),
        "{reason}"
    );
    assert!(!reason.contains("ublish the"), "{reason}");
    assert!(!reason.contains("OVERDUE"), "{reason}");
}

/// What a start records is what the comparison derives from the registry for
/// the same leaves: otherwise every sweep would ask for a restart.
#[test]
fn the_leaves_a_start_records_are_those_the_registry_names() {
    for (tls, pq) in [(true, true), (false, true), (true, false)] {
        let gateway = rotating(tls, pq);
        let next_tls = gateway
            .next_gateway_tls_certificate
            .as_ref()
            .unwrap_or(&gateway.active_gateway_tls_certificate);
        let next_pq = gateway
            .next_gateway_certificate
            .as_ref()
            .unwrap_or(&gateway.active_gateway_certificate);
        for (slot, expected_tls, expected_pq) in [
            (
                ServedIdentitySlot::Active,
                &gateway.active_gateway_tls_certificate,
                &gateway.active_gateway_certificate,
            ),
            (
                ServedIdentitySlot::Candidate { epoch: 2 },
                next_tls,
                next_pq,
            ),
        ] {
            let (tls_leaf, pq_leaf) = certificates_of(&gateway, slot);
            assert_eq!((tls_leaf, pq_leaf), (expected_tls, expected_pq), "{slot:?}");
            let stored = StoredPrivateIdentity {
                tls_private_key: "dGxz".into(),
                pq_private_key: "cHE=".into(),
            };
            let identity = decode_loaded_identity(
                stored,
                tls_leaf.as_bytes().to_vec(),
                pq_leaf.clone(),
                false,
            )
            .expect("an identity");

            assert_eq!(
                ServedLeaves::loaded(&identity).expect("served leaves"),
                ServedLeaves::of_slot(&gateway, slot).expect("registry leaves"),
                "{slot:?}"
            );
        }
    }
}

/// From the activation of a published transition, what is served is the
/// candidate throughout: both leaves the registry names next, and the private
/// keys sealed in the candidate slot.
#[test]
fn a_due_candidate_is_loaded_with_its_own_leaves_and_keys() {
    let directory = tempfile::tempdir().expect("temporary identity directory");
    let Some(boot) = super::isolated_boot(directory.path()) else {
        return;
    };
    let secret = boot.secret().expect("fixture secret");
    let keystores = IdentityKeystores {
        active: directory.path().join("active.sealed"),
        candidate: directory.path().join("candidate.sealed"),
    };
    let encode = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
    let seal = |path: &std::path::Path, context: helios_tpm::Context, json: Vec<u8>| {
        SealedKeystore::new(path, helios_tpm::DOMAIN_KEY_NEGOTIATION_IDENTITY)
            .store(secret, &context, &json)
            .expect("seal");
    };
    seal(
        &keystores.active,
        negotiation_identity_context(GATEWAY_KEY),
        serde_json::to_vec(&StoredPrivateIdentity {
            tls_private_key: encode(b"active tls key"),
            pq_private_key: encode(b"active pq key"),
        })
        .expect("active identity"),
    );
    seal(
        &keystores.candidate,
        candidate_identity_context(GATEWAY_KEY, 2),
        serde_json::to_vec(&StoredCandidateIdentity {
            tls_private_key: Some(encode(b"candidate tls key")),
            pq_private_key: encode(b"candidate pq key"),
        })
        .expect("candidate identity"),
    );
    let mut gateway = gateway_state();
    let next_tls = DerCertificate::new(vec![2; 64]).expect("TLS leaf");
    let next_pq = pq_fixture().gateway_certificate;
    gateway.next_gateway_identity_epoch = Some(2);
    gateway.next_gateway_tls_certificate = Some(next_tls.clone());
    gateway.next_gateway_certificate = Some(next_pq.clone());
    gateway.activation_at = Some(ACTIVATION);
    gateway.retire_active_at = Some(RETIRE_ACTIVE_AT);
    gateway.published = true;
    assert_ne!(next_pq, gateway.active_gateway_certificate);

    let loaded = load_served_identity_at(
        Some(secret),
        false,
        GATEWAY_KEY,
        Some(&gateway),
        ACTIVATION,
        &keystores,
    )
    .expect("the candidate is served");

    assert_eq!(
        loaded.tls.certificate_chain,
        vec![next_tls.as_bytes().to_vec()]
    );
    assert_eq!(loaded.pq_certificate, next_pq);
    assert_eq!(loaded.tls.private_key, b"candidate tls key".to_vec());
    assert_eq!(
        loaded.pq_private_key.as_slice(),
        b"candidate pq key".as_slice()
    );
}
