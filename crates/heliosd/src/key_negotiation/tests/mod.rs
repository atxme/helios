//! Tests of the gateway key-negotiation integration, one file per capability.

mod admission_generation;
mod ceiling;
mod fixtures;

/// A client's PQ leaf, for the tests of the console.
pub(crate) fn client_pq_certificate() -> aether::key_negotiation::PqCertificate {
    fixtures::pq_fixture().client_certificate
}
mod generation_limits;
mod identity;
mod interop;
pub(crate) mod journal;
mod reclaimer;
mod registry;
mod renewal;
mod renewal_chain;
mod sequences;
mod server_startup;
mod transaction;
mod transaction_cancellation;
pub(crate) mod wiring;

/// A gateway holding one committed negotiated PSK, for the tests of the
/// orchestrator that publishes the configurations it reads.
pub(crate) struct CommittedGateway {
    handler: std::sync::Arc<super::GatewayHandler>,
    committed: u64,
    plane: fixtures::TestDataPlane,
    fixture: fixtures::PqFixture,
    registry_directory: tempfile::TempDir,
}

impl CommittedGateway {
    pub(crate) async fn new() -> Self {
        Self::commit_over(false).await
    }

    /// The same, for a peer the certificate registry holds a record of.
    pub(crate) async fn with_registry() -> Self {
        Self::commit_over(true).await
    }

    async fn commit_over(registered: bool) -> Self {
        use base64::Engine as _;

        let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let fixture = fixtures::pq_fixture();
        let (mut handler, plane) =
            fixtures::gateway_with(&fixture, &previous_psk, fixtures::ProtectionMode::MlKem);
        let registry_directory = tempfile::tempdir().expect("registry directory");
        if registered {
            let mut state = crate::certificates::tests::state();
            state.peers.insert(
                fixtures::CLIENT_KEY.into(),
                registry::record(&fixture, fixtures::CERTIFICATE_FINGERPRINT),
            );
            let registry = helios_provisioning::certificates::CertificateRegistry::bootstrap(
                registry_directory.path().join("certificates.json"),
                state,
            )
            .expect("registry");
            handler.registry = Some(std::sync::Arc::new(tokio::sync::Mutex::new(registry)));
        }
        fixtures::commit(
            &handler,
            &plane,
            &fixture,
            [48; 16],
            fixtures::PUBLIC_SOURCE,
        )
        .await;
        let committed = handler
            .transactions
            .lock()
            .await
            .slot(fixtures::CLIENT_KEY)
            .generation;
        Self {
            handler: std::sync::Arc::new(handler),
            committed,
            plane,
            fixture,
            registry_directory,
        }
    }

    /// Whether the peer's record, read back from the registry's file, carries
    /// the refused-pins mark.
    pub(crate) async fn record_on_disk_is_marked(&self) -> bool {
        let registry = self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway");
        // Not the state in memory: the file a restart would read.
        let file = registry.lock().await.file().to_path_buf();
        helios_provisioning::certificates::CertificateRegistry::read(&file)
            .expect("readable registry")
            .expect("a registry")
            .state()
            .peers
            .get(fixtures::CLIENT_KEY)
            .expect("the record")
            .pins_refused
    }

    /// The registry moves the peer to its next certificate generation, as a
    /// renewal does: `network.toml` is not written and nothing is published.
    pub(crate) async fn rotate_registry_identity(&self) {
        let mut next = registry::record(&self.fixture, registry::NEXT_TLS);
        next.state.active.generation += 1;
        let mut state = crate::certificates::tests::state();
        state.peers.insert(fixtures::CLIENT_KEY.into(), next);
        let registry = helios_provisioning::certificates::CertificateRegistry::bootstrap(
            self.registry_directory.path().join("renewed.json"),
            state,
        )
        .expect("renewed registry");
        *self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway")
            .lock()
            .await = registry;
    }

    /// The same, the rest of the record, its mark included, being kept.
    pub(crate) async fn renew_the_recorded_identity(&self) {
        let mut registry = self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway")
            .lock()
            .await;
        let mut state = registry.state().clone();
        let record = state
            .peers
            .get_mut(fixtures::CLIENT_KEY)
            .expect("the record");
        record.state.active = registry::record(&self.fixture, registry::NEXT_TLS)
            .state
            .active;
        record.state.active.generation += 1;
        *registry = helios_provisioning::certificates::CertificateRegistry::bootstrap(
            self.registry_directory.path().join("renewed.json"),
            state,
        )
        .expect("renewed registry");
    }

    /// Readmits the peer under another certificate pair, as `peer add` does:
    /// queued for the registry, or already `recorded` there. Returns the pins.
    pub(crate) async fn readmit_on_the_console(&self, recorded: bool) -> (String, String) {
        if !recorded {
            return self.queue_on_the_console(|_| {}).await;
        }
        let tls = aether::certificates::test_x509::client_material("orion").leaf;
        let mut pq = self.fixture.client_certificate.clone();
        pq.serial[0] ^= 1;
        let pins = (tls.fingerprint().to_hex(), pq.fingerprint().expect("pin"));
        let mut registry = self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway")
            .lock()
            .await;
        let mut record = registry::record(&self.fixture, &pins.0);
        record.state.active.pq_certificate_fingerprint =
            aether::certificates::encoding::Fingerprint::parse_hex(&pins.1).expect("pin");
        let mut state = crate::certificates::tests::state();
        state.peers.insert(fixtures::CLIENT_KEY.into(), record);
        *registry = helios_provisioning::certificates::CertificateRegistry::bootstrap(
            self.registry_directory.path().join("readmitted.json"),
            state,
        )
        .expect("readmitted registry");
        pins
    }

    /// Queues an admission as [`Self::readmit_on_the_console`] does, its PQ
    /// leaf changed by `alter`. Returns the pins.
    pub(crate) async fn queue_on_the_console(
        &self,
        alter: impl FnOnce(&mut aether::key_negotiation::PqCertificate),
    ) -> (String, String) {
        use base64::Engine as _;

        let encoder = base64::engine::general_purpose::STANDARD;
        let tls = aether::certificates::test_x509::client_material("orion").leaf;
        let mut pq = self.fixture.client_certificate.clone();
        pq.serial[0] ^= 1;
        alter(&mut pq);
        let pins = (tls.fingerprint().to_hex(), pq.fingerprint().expect("pin"));
        let registry = self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway")
            .lock()
            .await;
        crate::certificates::queue_admission(
            registry.file(),
            &crate::certificates::QueuedAdmission {
                name: "orion".into(),
                client_wg_public_key: fixtures::CLIENT_KEY.into(),
                tls_certificate: encoder.encode(tls.as_bytes()),
                pq_certificate: encoder.encode(serde_json::to_vec(&pq).expect("json")),
            },
        )
        .expect("queued");
        pins
    }

    /// Records another peer holding the TLS leaf `tls`.
    pub(crate) async fn give_to_another_peer(&self, tls: &str) {
        let mut other = registry::record(&self.fixture, tls);
        other.state.active.pq_certificate_fingerprint =
            aether::certificates::encoding::Fingerprint::of(b"the other PQ leaf");
        let mut state = crate::certificates::tests::state();
        state.peers.insert(
            fixtures::CLIENT_KEY.into(),
            registry::record(&self.fixture, fixtures::CERTIFICATE_FINGERPRINT),
        );
        state
            .peers
            .insert("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=".into(), other);
        *self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway")
            .lock()
            .await = helios_provisioning::certificates::CertificateRegistry::bootstrap(
            self.registry_directory.path().join("shared.json"),
            state,
        )
        .expect("registry");
    }

    /// Starts again on `network`, as `heliosd` does before it publishes it: the
    /// registry is read back from its file. Returns the peers still admitted.
    pub(crate) async fn admitted_at_a_start(
        &self,
        network: &aether::NetworkConfig,
        declared: bool,
    ) -> usize {
        let shared = self
            .handler
            .registry
            .as_ref()
            .expect("a registered gateway");
        {
            let mut registry = shared.lock().await;
            let path = registry.file().to_path_buf();
            *registry = helios_provisioning::certificates::CertificateRegistry::load(&path)
                .expect("readable registry")
                .expect("registry");
        }
        let mut network = network.duplicate();
        super::leave_out_refused_peers(shared, &mut network, declared).await;
        network.peers.len()
    }

    /// Negotiates and commits again with the next generation's certificate.
    pub(crate) async fn renew(&self) {
        use aether_key_negotiation::NegotiationHandler as _;

        self.handler
            .prepare(
                registry::NEXT_TLS.into(),
                fixtures::PUBLIC_SOURCE,
                fixtures::request([50; 16], &self.fixture),
            )
            .await
            .expect("prepare under the renewed certificate");
        self.plane.handshake_happens().await;
        self.handler
            .confirm(
                aether::key_negotiation::authenticate_confirmation(
                    fixtures::TEST_CHALLENGE,
                    [50; 16],
                    &self.fixture.client_private_key,
                )
                .expect("confirmation"),
            )
            .await
            .expect("commit under the renewed certificate");
    }

    pub(crate) async fn holds_a_committed_slot(&self) -> bool {
        let mut state = self.handler.transactions.lock().await;
        matches!(
            state.slot(fixtures::CLIENT_KEY).state,
            super::SlotState::Committed { .. }
        )
    }

    pub(crate) async fn caches_a_static_psk(&self) -> bool {
        self.handler
            .static_psks
            .read()
            .await
            .contains_key(fixtures::CLIENT_KEY)
    }

    pub(crate) fn handler(&self) -> &super::GatewayHandler {
        &self.handler
    }

    /// The table the orchestrator under test must share with the handler.
    pub(crate) fn epochs(&self) -> &helios_api::AdmissionEpochs {
        &self.handler.admission_epochs
    }

    /// The configuration the handler reads and the orchestrator publishes.
    pub(crate) fn network(&self) -> std::sync::Arc<tokio::sync::RwLock<aether::NetworkConfig>> {
        std::sync::Arc::clone(&self.handler.network)
    }

    /// Runs the revocation sweep, then tells whether the slot started over.
    pub(crate) async fn sweep_leaves_an_empty_slot(&self) -> bool {
        self.handler.revoke_unadmitted().await;
        let mut state = self.handler.transactions.lock().await;
        let slot = state.slot(fixtures::CLIENT_KEY);
        slot.generation > self.committed && matches!(slot.state, super::SlotState::Empty)
    }
}

/// Raises a peer's floor as a commit does, over the orchestrator's running
/// configuration.
pub(crate) async fn raise_floor_as_a_commit_does(
    running: &std::sync::Arc<tokio::sync::RwLock<aether::NetworkConfig>>,
    public_key: &str,
    mode: fixtures::ProtectionMode,
) -> bool {
    use base64::Engine as _;

    let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let fixture = fixtures::pq_fixture();
    let (mut handler, _plane) =
        fixtures::gateway_with(&fixture, &previous_psk, fixtures::ProtectionMode::MlKem);
    handler.network = std::sync::Arc::clone(running);
    let Ok(file) = handler.floor_lock(public_key, mode).await else {
        return false;
    };
    let pins = handler
        .network
        .read()
        .await
        .peers
        .iter()
        .find(|peer| peer.public_key == public_key)
        .map(super::AdmissionPins::of);
    let Some(pins) = pins else {
        return false;
    };
    handler
        .raise_security_floor(file, public_key, mode, &pins)
        .await
        .is_ok()
}

/// A gateway whose PSK requests the test receives itself, so it can publish
/// configurations between the emission of a request and its application.
pub(crate) struct InterceptedGateway {
    handler: std::sync::Arc<super::GatewayHandler>,
    fixture: std::sync::Arc<fixtures::PqFixture>,
    /// Its write channel is replaced below; it still answers handshake reads.
    plane: fixtures::TestDataPlane,
    pub(crate) installs: tokio::sync::mpsc::Receiver<aether::InstallPskRequest>,
}

impl InterceptedGateway {
    pub(crate) fn new() -> Self {
        use base64::Engine as _;

        let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let fixture = fixtures::pq_fixture();
        let (mut handler, plane) =
            fixtures::gateway_with(&fixture, &previous_psk, fixtures::ProtectionMode::MlKem);
        let (psk_tx, installs) = tokio::sync::mpsc::channel(8);
        handler.psk_tx = psk_tx;
        Self {
            handler: std::sync::Arc::new(handler),
            fixture: std::sync::Arc::new(fixture),
            plane,
            installs,
        }
    }

    pub(crate) fn handler(&self) -> &super::GatewayHandler {
        &self.handler
    }

    /// The table the orchestrator under test must share with the handler.
    pub(crate) fn epochs(&self) -> &helios_api::AdmissionEpochs {
        &self.handler.admission_epochs
    }

    pub(crate) fn network(&self) -> std::sync::Arc<tokio::sync::RwLock<aether::NetworkConfig>> {
        std::sync::Arc::clone(&self.handler.network)
    }

    /// Holds the transaction lock, so that an authenticated preparation waits
    /// before its reservation.
    pub(crate) async fn hold_slots(&self) -> Box<dyn std::any::Any + Send> {
        Box::new(
            std::sync::Arc::clone(&self.handler.transactions)
                .lock_owned()
                .await,
        )
    }

    /// Runs the revocation sweep, then tells whether a new preparation could
    /// reserve the slot.
    pub(crate) async fn sweep_leaves_a_free_slot(&self) -> bool {
        self.handler.revoke_unadmitted().await;
        let mut state = self.handler.transactions.lock().await;
        !state.peers.contains(fixtures::CLIENT_KEY)
            && matches!(
                state.slot(fixtures::CLIENT_KEY).state,
                super::SlotState::Empty
            )
    }

    pub(crate) fn spawn_prepare(&self) -> tokio::task::JoinHandle<bool> {
        use aether_key_negotiation::NegotiationHandler as _;

        let handler = std::sync::Arc::clone(&self.handler);
        let request = fixtures::request([49; 16], &self.fixture);
        tokio::spawn(async move {
            handler
                .prepare(
                    fixtures::CERTIFICATE_FINGERPRINT.into(),
                    fixtures::PUBLIC_SOURCE,
                    request,
                )
                .await
                .is_ok()
        })
    }

    /// Proves a handshake and confirms the candidate of [`Self::spawn_prepare`].
    pub(crate) async fn commit(&self) {
        use aether_key_negotiation::NegotiationHandler as _;

        self.plane.handshake_happens().await;
        self.handler
            .confirm(
                aether::key_negotiation::authenticate_confirmation(
                    fixtures::TEST_CHALLENGE,
                    [49; 16],
                    &self.fixture.client_private_key,
                )
                .expect("confirmation"),
            )
            .await
            .expect("candidate committed");
    }

    /// As [`Self::commit`], left running; tells whether the candidate was
    /// committed.
    pub(crate) async fn spawn_commit(&self) -> tokio::task::JoinHandle<bool> {
        use aether_key_negotiation::NegotiationHandler as _;

        self.plane.handshake_happens().await;
        let handler = std::sync::Arc::clone(&self.handler);
        let confirmation = aether::key_negotiation::authenticate_confirmation(
            fixtures::TEST_CHALLENGE,
            [49; 16],
            &self.fixture.client_private_key,
        )
        .expect("confirmation");
        tokio::spawn(async move { handler.confirm(confirmation).await.is_ok() })
    }

    /// The signed release of the slot committed by [`Self::commit`]; tells
    /// whether the slot was cleared.
    pub(crate) fn spawn_release(&self) -> tokio::task::JoinHandle<bool> {
        let handler = std::sync::Arc::clone(&self.handler);
        tokio::spawn(async move {
            matches!(
                handler
                    .release_owned_slot([49; 16], fixtures::CLIENT_KEY)
                    .await,
                Ok(true)
            )
        })
    }

    pub(crate) fn spawn_rollback(&self) -> tokio::task::JoinHandle<()> {
        use aether_key_negotiation::NegotiationHandler as _;

        let handler = std::sync::Arc::clone(&self.handler);
        tokio::spawn(async move {
            handler
                .rollback(
                    [49; 16],
                    fixtures::TEST_CHALLENGE,
                    None,
                    fixtures::CLIENT_KEY,
                )
                .await;
        })
    }
}

/// The key of the peer these gateways admit.
pub(crate) fn client_key() -> &'static str {
    fixtures::CLIENT_KEY
}

/// Uses the configured software backend without a TPM device or host paths.
pub(crate) fn isolated_boot(directory: &std::path::Path) -> Option<helios_tpm::BootDecision> {
    let path = |name| directory.join(name).to_string_lossy().into_owned();
    #[cfg(feature = "tpm")]
    let device = {
        let Some(simulator) = crate::swtpm::Swtpm::start().expect("start isolated software TPM")
        else {
            eprintln!("[out of scope] missing swtpm or loopback for sealed gateway fixture");
            return None;
        };
        simulator
    };
    #[cfg(feature = "tpm")]
    let tcti = device.tcti().to_owned();
    #[cfg(not(feature = "tpm"))]
    let tcti = path("absent-tpm");

    let settings = helios_tpm::TpmSettings {
        enabled: true,
        allow_provisioning: true,
        device: tcti,
        sealed_blob_path: path("sealed-root"),
        ticket_path: path("reseal-ticket"),
        update_window_marker_path: path("window-marker"),
        simulated_counter_path: path("counter"),
        counter_status_path: path("counter-status"),
        ..helios_tpm::TpmSettings::default()
    };
    Some(helios_tpm::BootController::unlock(&settings).expect("provision test vault root"))
}

/// A commit that cannot have `network.toml` to itself is refused, with the
/// floor in memory and on disk left as they were (D-96).
#[test]
fn a_floor_raise_is_refused_while_another_writer_keeps_the_file() {
    let directory = tempfile::tempdir().expect("temporary configuration directory");
    let path = directory.path().join("network.toml");
    crate::with_network_config_test(&path, || {
        let mut network = aether::NetworkConfig::default();
        let key = client_key();
        network.peers.push(aether::WgPeer {
            name: "client".into(),
            public_key: key.to_string(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: false,
            preshared_key: None,
            key_negotiation_certificate_sha256: Some("a".repeat(64)),
            key_negotiation_pq_certificate_sha256: Some("b".repeat(64)),
            minimum_key_negotiation_mode: Some(fixtures::ProtectionMode::StaticPsk),
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        });
        network.save_redacted().expect("network.toml");
        let written = std::fs::read(&path).expect("read");
        let running = std::sync::Arc::new(tokio::sync::RwLock::new(network));
        let held =
            std::fs::File::create(directory.path().join("network.toml.lock")).expect("lock file");
        // Waits: a process another test starts holds the previous lock for an
        // instant, between its fork and its exec.
        held.lock().expect("ours");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let raised = runtime.block_on(raise_floor_as_a_commit_does(
            &running,
            key,
            fixtures::ProtectionMode::MlKem,
        ));

        assert!(!raised);
        assert_eq!(
            running.blocking_read().peers[0].minimum_key_negotiation_mode,
            Some(fixtures::ProtectionMode::StaticPsk)
        );
        assert_eq!(std::fs::read(&path).expect("read"), written);
    });
}
