//! Tests of the gateway key-negotiation integration, one file per capability.

mod admission_generation;
mod fixtures;
mod generation_limits;
mod identity;
mod interop;
mod reclaimer;
mod registry;
mod renewal;
mod sequences;
mod server_startup;
mod transaction;
mod transaction_cancellation;

/// A gateway holding one committed negotiated PSK, for the tests of the
/// orchestrator that publishes the configurations it reads.
pub(crate) struct CommittedGateway {
    handler: std::sync::Arc<super::GatewayHandler>,
    committed: u64,
}

impl CommittedGateway {
    pub(crate) async fn new() -> Self {
        use base64::Engine as _;

        let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let fixture = fixtures::pq_fixture();
        let (handler, plane) =
            fixtures::gateway_with(&fixture, &previous_psk, fixtures::ProtectionMode::MlKem);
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
        }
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

/// A gateway whose PSK requests the test receives itself, so it can publish
/// configurations between the emission of a request and its application.
pub(crate) struct InterceptedGateway {
    handler: std::sync::Arc<super::GatewayHandler>,
    fixture: std::sync::Arc<fixtures::PqFixture>,
    pub(crate) installs: tokio::sync::mpsc::Receiver<aether::InstallPskRequest>,
}

impl InterceptedGateway {
    pub(crate) fn new() -> Self {
        use base64::Engine as _;

        let previous_psk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let fixture = fixtures::pq_fixture();
        let (mut handler, _plane) =
            fixtures::gateway_with(&fixture, &previous_psk, fixtures::ProtectionMode::MlKem);
        let (psk_tx, installs) = tokio::sync::mpsc::channel(8);
        handler.psk_tx = psk_tx;
        Self {
            handler: std::sync::Arc::new(handler),
            fixture: std::sync::Arc::new(fixture),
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
pub(super) fn isolated_boot(directory: &std::path::Path) -> Option<helios_tpm::BootDecision> {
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
