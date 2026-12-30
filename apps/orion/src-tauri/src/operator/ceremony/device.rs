//! « Ajouter ce PC » (ADR-010): invitation, request, leaves, admission at the
//! gateway's door and signed document, under one opening of the vault.
//!
//! The enrolment is the file path's, gesture for gesture: the invitation is
//! signed and consumed in the registry, the leaves are kept, and the gateway's
//! export is checked as an offline resumption checks one. Only the transport
//! differs.

use aether::key_negotiation::{
    decode_request_file, encode_invitation_file, SignedAdmission, DEFAULT_ENROLMENT_PORT,
};
use orion_core::enrolment_door::{admit_at_door, door_identity, DoorError, VerifiedDoor};

use super::*;

/// The validity of the leaves of a device added here.
pub(super) const DEVICE_VALIDITY_DAYS: u64 = 365;
/// How long the invitation this gesture signs and consumes itself stays open.
const DEVICE_INVITATION_SECS: u64 = 15 * 60;
/// Attempts at a door that does not answer: sending an admission again is safe.
const DOOR_ATTEMPTS: u8 = 3;

/// Has this device generate its keys for an invitation whose `CA-PQ`
/// fingerprint is the vault's: `(invitation file, fingerprint, name)` to the
/// request file.
pub type DeviceRequest = Box<dyn Fn(&str, &str, &str) -> Result<String, String> + Send>;

/// Runs « Ajouter ce PC » against the vault at `vault_path`, handing the signed
/// document to `deposit`.
pub fn run_add_device(
    session_id: Id16,
    adding: AddDevice,
    presses: Receiver<Press>,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
) -> Result<(), String> {
    let registry = InvitationRegistry::default_location().map_err(|error| format!("{error:#}"));
    let mut ceremony = Ceremony::new(
        session_id,
        OperationLocator {
            kind: OperationKind::AddDevice,
            operation_id: None,
        },
    );
    publish(ceremony.status());
    let registry = match registry {
        Ok(registry) => registry,
        Err(message) => {
            ceremony.refuse(Refusal::VaultUnavailable);
            publish(ceremony.status());
            return Err(message);
        }
    };
    add_device(
        &mut ceremony,
        &presses,
        publish,
        deposit,
        vault_path,
        &registry,
        adding,
        DEFAULT_ENROLMENT_PORT,
        &connect_key,
    )
}

/// What the operator decided, and how this device makes its request.
pub struct AddDevice {
    pub name: String,
    /// The gateway's public WireGuard endpoint, `host:port`.
    pub endpoint: String,
    pub request: DeviceRequest,
}

/// Everything verified before a key is asked for.
pub(super) struct Ready {
    pub(super) vault: AuthorityVault,
    pub(super) ca_tls_certificate: DerCertificate,
    pub(super) ca_pq_public_key: MlDsa87PublicKey,
    pub(super) ca_epoch: u64,
    pub(super) host: String,
    pub(super) door: VerifiedDoor,
}

/// The host of `host:port`, without the brackets of an IPv6 address.
pub(super) fn endpoint_host(endpoint: &str) -> Option<&str> {
    let (host, port) = endpoint.trim().rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some(host)
}

pub(super) fn door_refusal(error: &DoorError) -> Refusal {
    match error {
        DoorError::Unreachable(_) => Refusal::DoorUnreachable,
        DoorError::Refused => Refusal::DoorRefused,
        DoorError::Identity(_) | DoorError::Answer => Refusal::HandoffMismatch,
    }
}

/// The vault, its relay, and the door's identity held to both.
pub(super) fn prepare(
    vault_path: &Path,
    endpoint: &str,
    door_port: u16,
    now: u64,
) -> Result<Ready, (Refusal, String)> {
    let mismatch = |message: String| (Refusal::HandoffMismatch, message);
    let vault = astra_operator::store::load(vault_path)
        .map_err(|error| (Refusal::VaultUnavailable, format!("{error:#}")))?;
    require_relay(vault_path)?;
    let relay = DomainHandoff::beside(vault_path, &vault)
        .map_err(|error| mismatch(format!("{error:#}")))?;
    let ca_tls_certificate = relay.ca_tls_certificate.as_deref().ok_or_else(|| {
        (
            Refusal::CaTlsMissing,
            "le relais de domaine ne porte aucun CA-TLS".to_string(),
        )
    })?;
    let ca_tls_certificate =
        DerCertificate::parse(ca_tls_certificate).map_err(|error| mismatch(error.to_string()))?;
    let (Some(gateway_key), Some(server_name)) = (
        relay.gateway_wg_public_key.as_deref(),
        relay.server_name.as_deref(),
    ) else {
        return Err(mismatch(
            "le relais de domaine ne nomme encore aucune gateway".to_string(),
        ));
    };
    let ca_pq_public_key = MlDsa87PublicKey::parse(&relay.ca_pq_public_key)
        .map_err(|error| mismatch(error.to_string()))?;
    let host = endpoint_host(endpoint).ok_or_else(|| {
        (
            Refusal::ManifestMismatch,
            "l'adresse de la gateway s'écrit hôte:port".to_string(),
        )
    })?;
    let door =
        tauri::async_runtime::block_on(door_identity(host, door_port, &ca_pq_public_key, now))
            .map_err(|error| (door_refusal(&error), error.to_string()))?;
    let leaf = aether::certificates::gateway::pq_certificate_fingerprint(&door.certificate)
        .map_err(|error| mismatch(error.to_string()))?;
    if relay.revoked_gateway_leaves.contains(&leaf) {
        return Err(mismatch(
            "la gateway à cette adresse présente une identité que ce coffre a révoquée".to_string(),
        ));
    }
    let same_key = door.wireguard_public_key.trim() == gateway_key.trim();
    if !same_key || door.server_name != server_name {
        return Err(mismatch(
            "la gateway à cette adresse n'est pas celle que le domaine nomme".to_string(),
        ));
    }
    Ok(Ready {
        vault,
        ca_tls_certificate,
        ca_pq_public_key,
        ca_epoch: relay.ca_epoch_in_force(),
        host: host.to_string(),
        door,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the step takes each collaborator it reaches as its own parameter, as the other ceremonies do"
)]
pub(super) fn add_device(
    ceremony: &mut Ceremony,
    presses: &Receiver<Press>,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
    registry: &InvitationRegistry,
    adding: AddDevice,
    door_port: u16,
    connect: KeyConnector<'_>,
) -> Result<(), String> {
    let now = now_unix();
    let ready = match prepare(vault_path, &adding.endpoint, door_port, now) {
        Ok(ready) => ready,
        Err((refusal, message)) => return stop(ceremony, publish, refusal, message),
    };
    let not_before = now.saturating_sub(LEAF_BACKDATE_SECS);
    let leaf_validity = (
        not_before,
        not_before.saturating_add(DEVICE_VALIDITY_DAYS.saturating_mul(DAY_SECS)),
    );
    let manifest = AstraManifest::DeviceAddition(DeviceAdditionManifest {
        server_name: ready.door.server_name.clone(),
        requested_name: adding.name.clone(),
        endpoint: adding.endpoint.trim().to_string(),
        leaves_not_after_unix: leaf_validity.1,
        ca_pq_fingerprint: ready.ca_pq_public_key.authority_fingerprint(),
    });
    let Some(opened) =
        open_for_delivery(ceremony, presses, publish, &ready.vault, manifest, connect)?
    else {
        return Ok(());
    };

    let signed = (|| -> Result<_, String> {
        let gateway_wg_public_key = WireGuardKey::parse(&ready.door.wireguard_public_key)
            .map_err(|error| error.to_string())?;
        astra_operator::signing::sign_invitation(
            &ready.vault,
            &[&opened],
            &astra_operator::signing::InvitationDraft {
                gateway_certificate: &ready.door.certificate,
                gateway_wg_public_key,
                server_name: &ready.door.server_name,
                not_before_unix: now,
                not_after_unix: now.saturating_add(DEVICE_INVITATION_SECS),
                allow_readmission: false,
            },
            registry,
            now,
        )
        .map_err(|error| format!("{error:#}"))
    })();
    let invitation = match signed {
        Ok(invitation) => invitation,
        Err(message) => return stop(ceremony, publish, Refusal::Internal, message),
    };

    // The fingerprint the device confirms is the vault's own: it cannot be
    // handed an invitation of another authority.
    let fingerprint = ready.ca_pq_public_key.authority_fingerprint().to_string();
    let request = (adding.request)(
        &encode_invitation_file(&invitation),
        &fingerprint,
        &adding.name,
    )
    .and_then(|text| decode_request_file(&text).map_err(|error| error.to_string()));
    let request = match request {
        Ok(request) => request,
        Err(message) => return stop(ceremony, publish, Refusal::Internal, message),
    };
    let delivered = accept_and_deliver(
        ceremony,
        publish,
        deposit,
        vault_path,
        registry,
        &ready,
        door_port,
        &opened,
        &invitation,
        request,
        leaf_validity,
        &adding.endpoint,
    )?;
    if let Some(artifact) = delivered {
        deposit(artifact);
        ceremony.gesture = GestureState::Done;
        publish(ceremony.status());
    }
    Ok(())
}

/// Consume, issue, admit at the door and sign the document, under `opened`.
/// `None` once a refusal has been published without an error to report.
#[expect(
    clippy::too_many_arguments,
    reason = "the step takes each collaborator it reaches as its own parameter, as the other ceremonies do"
)]
pub(super) fn accept_and_deliver(
    ceremony: &mut Ceremony,
    publish: &mut dyn FnMut(OperatorStatus),
    deposit: &mut dyn FnMut(OperatorArtifact),
    vault_path: &Path,
    registry: &InvitationRegistry,
    ready: &Ready,
    door_port: u16,
    opened: &astra_operator::authenticator::Opened,
    invitation: &aether::key_negotiation::EnrollmentInvitation,
    request: aether::key_negotiation::EnrollmentRequest,
    leaf_validity: (u64, u64),
    endpoint: &str,
) -> Result<Option<OperatorArtifact>, String> {
    let leaves = astra_operator::signing::accept_request(
        &ready.vault,
        opened,
        registry,
        &ready.ca_tls_certificate,
        &request,
        leaf_validity,
        now_unix(),
    );
    let accepted = match leaves {
        Ok(leaves) => AcceptedEnrollment {
            request,
            tls_certificate: leaves.tls_certificate,
            pq_certificate: leaves.pq_certificate,
        },
        Err(error) => {
            return stop(ceremony, publish, Refusal::Internal, format!("{error:#}")).map(|()| None);
        }
    };
    keep_leaves(ceremony, publish, deposit, registry, &accepted)?;

    let admission = match astra_operator::signing::sign_admission(
        &ready.vault,
        opened,
        registry,
        &invitation.invitation_id,
        ready.ca_epoch,
        now_unix(),
    ) {
        Ok(admission) => admission,
        Err(error) => {
            return stop(ceremony, publish, Refusal::Internal, format!("{error:#}")).map(|()| None);
        }
    };
    let export = match admit(ready, door_port, &admission) {
        Ok(export) => export,
        Err(error) => {
            return stop(ceremony, publish, door_refusal(&error), error.to_string()).map(|()| None);
        }
    };

    let delivery = Delivery {
        endpoint,
        allowed_ips: None,
        ssh_target: None,
        gateway: None,
    };
    let pin = GatewayPin::of(invitation);
    let delivered = draft_from_export(
        &export,
        &accepted,
        &ready.vault,
        vault_path,
        invitation,
        &pin,
        &delivery,
    )
    .and_then(|draft| sign_artifact(registry, &ready.vault, opened, &accepted, draft));
    match delivered {
        Ok(artifact) => Ok(Some(artifact)),
        Err((refusal, message)) => stop(ceremony, publish, refusal, message).map(|()| None),
    }
}

fn admit(ready: &Ready, port: u16, admission: &SignedAdmission) -> Result<String, DoorError> {
    let once =
        || tauri::async_runtime::block_on(admit_at_door(&ready.host, port, &ready.door, admission));
    let mut answer = once();
    for _ in 1..DOOR_ATTEMPTS {
        if !matches!(answer, Err(DoorError::Unreachable(_))) {
            break;
        }
        answer = once();
    }
    answer
}

/// Publishes a refusal and returns its cause, for the log.
pub(super) fn stop(
    ceremony: &mut Ceremony,
    publish: &mut dyn FnMut(OperatorStatus),
    refusal: Refusal,
    message: String,
) -> Result<(), String> {
    ceremony.refuse_enrolment(refusal, &message);
    publish(ceremony.status());
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::endpoint_host;

    #[test]
    fn the_host_of_an_endpoint_is_read_with_or_without_brackets() {
        assert_eq!(endpoint_host("vpn.example:51820"), Some("vpn.example"));
        assert_eq!(endpoint_host("[2001:db8::1]:51820"), Some("2001:db8::1"));
        assert_eq!(endpoint_host("vpn.example"), None);
        assert_eq!(endpoint_host(":51820"), None);
    }
}
