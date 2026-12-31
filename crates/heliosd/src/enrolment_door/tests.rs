use aether::{
    certificates::encoding::{Id16, MlDsa87PublicKey, MlDsa87Signature},
    key_negotiation::{
        decode_enrolment_export_file, issue_pq_certificate, ENROLLMENT_FORMAT_VERSION,
        ENROLLMENT_PROTOCOL_VERSION, PQ_CERTIFICATE_VERSION,
    },
};

use super::*;

const ISOLATED: &str = "HELIOS_DOOR_SCENARIO";

/// The network and registry paths are process environment: each scenario runs
/// in its own process.
fn run_isolated(name: &str) -> bool {
    if std::env::var(ISOLATED).as_deref() == Ok(name) {
        return false;
    }
    let directory = tempfile::tempdir().expect("temporary directory");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &format!("enrolment_door::tests::{name}")])
        .arg("--nocapture")
        .env(ISOLATED, name)
        .env(
            "HELIOS_NETWORK_CONFIG",
            directory.path().join("network.toml"),
        )
        .env("HELIOS_IDENTITY_DIR", directory.path().join("identity"))
        .env(
            "HELIOS_CERTIFICATE_REGISTRY",
            directory.path().join("certificates.json"),
        )
        .output()
        .expect("isolated scenario starts");
    assert!(
        output.status.success(),
        "isolated {name} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

struct Gateway {
    private: Vec<u8>,
    public: MlDsa87PublicKey,
    leaf: PqCertificate,
}

impl DoorGateway for Gateway {
    fn identity(&self) -> Option<DoorIdentity> {
        None
    }

    fn export_material(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((vec![0x30, 0x00], serde_json::to_vec(&self.leaf)?))
    }

    fn sign(&self, export: String, admission: &SignedAdmission) -> Result<EnrolmentAnswer> {
        EnrolmentAnswer::sign(export, admission, &self.private).map_err(|error| anyhow!("{error}"))
    }
}

struct Domain {
    ca_private: Vec<u8>,
    door: EnrolmentDoor<Gateway>,
    gateway: Arc<Gateway>,
    gateway_key: WireGuardKey,
}

fn keys() -> (Vec<u8>, MlDsa87PublicKey) {
    let (private, public) =
        aether::certificates::encoding::generate_ml_dsa_87_keypair().expect("ml-dsa");
    (private.to_vec(), public)
}

fn leaf(
    role: PqCertificateRole,
    subject: &str,
    wireguard_key: &str,
    public_key: &MlDsa87PublicKey,
    issuer: &[u8],
) -> PqCertificate {
    let start = now_unix().expect("clock") - 3_600;
    issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: [8; 16],
            subject: subject.into(),
            issuer: "test-ca".into(),
            role,
            wireguard_public_key: wireguard_key.into(),
            ml_dsa_87_public_key: STANDARD.encode(public_key.as_bytes()),
            not_before_unix: start,
            not_after_unix: start + 30 * 86_400,
            ml_dsa_87_signature: String::new(),
        },
        issuer,
    )
    .expect("leaf")
}

fn domain() -> Domain {
    let (ca_private, ca_public) = keys();
    let mut state = crate::certificates::tests::state();
    state.gateway.current_ca_public_key = ca_public;
    let gateway_key = state.gateway.gateway_wg_public_key;
    let registry = CertificateRegistry::path();
    CertificateRegistry::bootstrap(registry.clone(), state).expect("registry");
    NetworkConfig {
        key_negotiation_port: Some(51821),
        ..NetworkConfig::default()
    }
    .save()
    .expect("network");

    let (private, public) = keys();
    let gateway = Arc::new(Gateway {
        leaf: leaf(
            PqCertificateRole::Gateway,
            "gateway.example",
            &gateway_key.to_base64(),
            &public,
            &ca_private,
        ),
        public,
        private,
    });
    let mut door = EnrolmentDoor::new(Arc::clone(&gateway), registry);
    door.record_wait = Duration::from_secs(5);
    Domain {
        ca_private,
        door,
        gateway,
        gateway_key,
    }
}

impl Domain {
    fn unsigned(&self, request: u8, name: &str, peer: u8) -> SignedAdmission {
        let key = WireGuardKey::from_bytes([peer; 32]);
        let (_, public) = keys();
        let pq = leaf(
            PqCertificateRole::Client,
            name,
            &key.to_base64(),
            &public,
            &self.ca_private,
        );
        let now = now_unix().expect("clock");
        SignedAdmission {
            format_version: ENROLLMENT_FORMAT_VERSION,
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            trust_domain_id: Id16::new([1; 16]).expect("id"),
            ca_epoch: 1,
            gateway_wg_public_key: self.gateway_key,
            invitation_id: Id16::new([2; 16]).expect("id"),
            request_id: Id16::new([request; 16]).expect("id"),
            peer_name: name.into(),
            peer_wg_public_key: key,
            tls_certificate: aether::certificates::test_x509::client_material("orion").leaf,
            pq_certificate: STANDARD.encode(serde_json::to_vec(&pq).expect("json")),
            allow_readmission: false,
            not_before_unix: now,
            not_after_unix: now + 600,
            operator_signature: MlDsa87Signature::placeholder(),
        }
    }

    fn signed(&self, request: u8, name: &str, peer: u8) -> SignedAdmission {
        self.unsigned(request, name, peer)
            .sign(&self.ca_private)
            .expect("signed")
    }

    /// Stands for the daemon's inbox drain.
    fn spawn_drain(&self) {
        let registry = self.door.registry_path.clone();
        tokio::spawn(async move {
            loop {
                crate::certificates::drain_inbox_for_test(&registry);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }
}

fn peers() -> Vec<aether::WgPeer> {
    NetworkConfig::load().expect("network").peers
}

#[tokio::test]
async fn a_signed_admission_admits_a_plain_peer_and_answers_a_signed_export() {
    if run_isolated("a_signed_admission_admits_a_plain_peer_and_answers_a_signed_export") {
        return;
    }
    let domain = domain();
    domain.spawn_drain();
    let admission = domain.signed(3, "laptop", 7);
    let answer = domain
        .door
        .admit_signed(&admission)
        .await
        .expect("admitted");

    let export = answer
        .verified_export(&admission, &domain.gateway.public)
        .expect("signed by the gateway");
    let export = decode_enrolment_export_file(export).expect("an export");
    assert_eq!(
        export.peer_public_key,
        admission.peer_wg_public_key.to_base64()
    );
    let admitted = peers();
    assert_eq!(admitted.len(), 1);
    assert!(!admitted[0].admin);

    // Sent again after a lost answer: the same export, nothing changed.
    let again = domain.door.admit_signed(&admission).await.expect("again");
    assert_eq!(again.export, answer.export);
    assert_eq!(peers().len(), 1);
}

#[tokio::test]
async fn an_admission_another_ca_signed_changes_nothing() {
    if run_isolated("an_admission_another_ca_signed_changes_nothing") {
        return;
    }
    let domain = domain();
    let (stranger, _) = keys();
    let forged = domain
        .unsigned(3, "laptop", 7)
        .sign(&stranger)
        .expect("signed");
    assert!(domain.door.admit_signed(&forged).await.is_err());
    assert!(peers().is_empty());
    assert!(!domain
        .door
        .registry_path
        .with_file_name(LEDGER_FILE)
        .exists());
}

#[tokio::test]
async fn a_removed_peer_returns_only_under_an_admission_that_allows_it() {
    if run_isolated("a_removed_peer_returns_only_under_an_admission_that_allows_it") {
        return;
    }
    let domain = domain();
    domain.spawn_drain();
    let first = domain.signed(3, "laptop", 7);
    domain.door.admit_signed(&first).await.expect("admitted");
    crate::commands::peer::peer_remove("laptop").expect("removed");

    // The used admission does not bring it back, nor does a fresh ordinary one.
    assert!(domain.door.admit_signed(&first).await.is_err());
    let ordinary = domain.signed(4, "laptop", 7);
    assert!(domain.door.admit_signed(&ordinary).await.is_err());
    assert!(peers().is_empty());

    let mut allowed = domain.unsigned(5, "laptop", 7);
    allowed.allow_readmission = true;
    let allowed = allowed.sign(&domain.ca_private).expect("signed");
    domain
        .door
        .admit_signed(&allowed)
        .await
        .expect("readmitted");
    assert_eq!(peers().len(), 1);
}

/// D-210: the console refuses what the door refuses.
#[tokio::test]
async fn peer_add_brings_a_removed_key_back_only_when_asked_for() {
    if run_isolated("peer_add_brings_a_removed_key_back_only_when_asked_for") {
        return;
    }
    let domain = domain();
    domain.spawn_drain();
    let first = domain.signed(3, "laptop", 7);
    domain.door.admit_signed(&first).await.expect("admitted");
    crate::commands::peer::peer_remove("laptop").expect("removed");

    let directory = domain.door.registry_path.parent().expect("directory");
    let (tls, pq) = (directory.join("tls.der"), directory.join("pq.json"));
    std::fs::write(
        &tls,
        STANDARD
            .decode(first.tls_certificate.to_base64())
            .expect("DER"),
    )
    .expect("TLS leaf");
    std::fs::write(&pq, STANDARD.decode(&first.pq_certificate).expect("JSON")).expect("PQ leaf");
    let add = |allow_readmission| crate::PeerCommand::Add {
        name: "laptop".into(),
        public_key: first.peer_wg_public_key.to_base64(),
        admin: false,
        key_negotiation_certificate_sha256: None,
        key_negotiation_pq_certificate_sha256: None,
        certificate: Some(tls.clone()),
        pq_certificate: Some(pq.clone()),
        minimum_mode: None,
        allow_readmission,
    };

    let refusal = crate::commands::peer::peer_command(add(false)).expect_err("removed");
    assert!(
        refusal.to_string().contains("--allow-readmission"),
        "{refusal}"
    );
    assert!(peers().is_empty());
    crate::commands::peer::peer_command(add(true)).expect("asked for");
    assert_eq!(peers().len(), 1);
}

#[tokio::test]
async fn a_taken_name_and_a_reused_request_id_are_refused() {
    if run_isolated("a_taken_name_and_a_reused_request_id_are_refused") {
        return;
    }
    let domain = domain();
    domain.spawn_drain();
    domain
        .door
        .admit_signed(&domain.signed(3, "laptop", 7))
        .await
        .expect("admitted");
    assert!(domain
        .door
        .admit_signed(&domain.signed(4, "laptop", 8))
        .await
        .is_err());
    assert!(domain
        .door
        .admit_signed(&domain.signed(3, "tablet", 9))
        .await
        .is_err());
    assert_eq!(peers().len(), 1);
}
