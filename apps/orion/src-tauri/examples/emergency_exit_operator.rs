//! The operator of `scripts/emergency_exit_trial.py`: Orion's ceremonies, with
//! simulated security keys in place of the touches.
//!
//! Only the keys are simulated. The vault, the signatures and the calls through
//! the tunnel are the code Orion ships. The simulated keys are test fixtures:
//! a dev-dependency, which no shipped build contains.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "trial program: a panic is how it reports a failed step"
)]

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aether::certificates::encoding::{
    DerCertificate, MlDsa87PublicKey, TrustDomainId, WireGuardKey,
};
use aether::key_negotiation::{
    decode_enrolment_export_file, decode_request_file, encode_invitation_file, SignedAdmission,
};
use anyhow::{bail, Context, Result};
use astra_operator::admission::admission_command_line;
use astra_operator::authenticator::Opened;
use astra_operator::enrollment::{AcceptedEnrollment, InvitationRegistry};
use astra_operator::gestures::{open_with_authorized_key, NewAuthority, NewKey};
use astra_operator::operations::fixtures::TestKey;
use astra_operator::operations::gateway_identity::GatewayRefusal;
use astra_operator::operations::gateway_revocation::{carry_revocation, open_gateway_revocation};
use astra_operator::operations::revocation::RevocationReasonChoice;
use astra_operator::signing::{
    accept_request, sign_admission, sign_document, sign_invitation, InvitationDraft,
};
use astra_operator::tunnel::Tunnel;
use astra_operator::vault::SlotRole;
use astra_operator::vault_gestures::{add_key_with, create_first_key, write_relay, RelayUpdate};
use astra_operator::{bootstrap, handoff, store};
use orion_core::enrolment_door::{admit_at_door, door_identity, VerifiedDoor};

const DAY: u64 = 86_400;
const BACKDATE: u64 = 300;

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments.as_slice() {
        ["create", vault, rp_id, url] => create(Path::new(vault), rp_id, url),
        ["bootstrap", vault, request] => bootstrap(Path::new(vault), request),
        ["relay", vault, field] => relay(Path::new(vault), field),
        ["service-key", vault, key] => service_key(Path::new(vault), key),
        ["invite", vault, out] => invite(Path::new(vault), out),
        ["accept", vault, request, out] => accept(Path::new(vault), request, Path::new(out)),
        ["document", vault, request, export, endpoint, allowed_ips, out] => document(
            Path::new(vault),
            request,
            export,
            endpoint,
            allowed_ips,
            out,
        ),
        ["revoke-gateway", vault, heliosd] => revoke_gateway(Path::new(vault), heliosd),
        ["door-invite", vault, host, port, out] => door_invite(Path::new(vault), host, port, out),
        ["door-admission", vault, request, age, out] => {
            door_admission(Path::new(vault), request, age, out)
        }
        ["door-send", vault, host, port, admission, out] => {
            door_send(Path::new(vault), host, port, admission, out)
        }
        _ => bail!("unknown trial step"),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

/// The two keys of the domain. Each process builds them again: what a key
/// answers depends on its serial alone.
fn keys() -> [TestKey; 2] {
    let keys = [TestKey::new(1), TestKey::new(2)];
    keys.iter().for_each(|key| key.registered.set(true));
    keys
}

fn open(vault_path: &Path) -> Result<[Opened; 2]> {
    let vault = store::load(vault_path)?;
    let [first, second] = keys();
    Ok([
        open_with_authorized_key(&first, &vault, "")?,
        open_with_authorized_key(&second, &vault, "")?,
    ])
}

fn registry(vault_path: &Path) -> InvitationRegistry {
    InvitationRegistry::at(vault_path.with_file_name("invitations"))
}

/// « Créer un domaine », then « Ajouter une clé ».
fn create(vault: &Path, rp_id: &str, url: &str) -> Result<()> {
    let [first, second] = [TestKey::new(1), TestKey::new(2)];
    let domain = TrustDomainId::new(aether::random::public_bytes()?)?;
    let authority = NewAuthority {
        rp_id: rp_id.into(),
        trust_domain_id: domain,
        label: "Clé 1".into(),
        role: SlotRole::Primary,
    };
    let opened = create_first_key(vault, &authority, url, &first, "", now())?;
    let request = NewKey {
        label: "Clé 2".into(),
        role: SlotRole::Recovery,
    };
    add_key_with(vault, &opened, &second, &request, "", now())?;
    println!("{}", domain.to_hex());
    Ok(())
}

/// « Amorcer la gateway… »: the leaf is written beside the vault.
fn bootstrap(vault: &Path, request: &str) -> Result<()> {
    let plan = bootstrap::bootstrap_plan(vault, &std::fs::read_to_string(request)?)?;
    let [first, second] = open(vault)?;
    let done = bootstrap::bootstrap_with(vault, &plan, &first, &second, now())?;
    if let bootstrap::Finalization::Failed(error) = done.finalization {
        bail!("the domain is not finished: {error}");
    }
    println!("{}", bootstrap::path_beside(vault).display());
    Ok(())
}

/// One public value of the relay, as `deploy.sh` reads it.
fn relay(vault: &Path, field: &str) -> Result<()> {
    let relay = serde_json::to_value(handoff::load(&handoff::path_beside(vault))?)?;
    let value = relay.get(field).context("field absent from the relay")?;
    println!(
        "{}",
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned)
    );
    Ok(())
}

fn service_key(vault: &Path, key: &str) -> Result<()> {
    write_relay(
        vault,
        &RelayUpdate {
            astra_service_public_key: Some(key.into()),
            astra_service_key_epoch: Some(1),
            ..RelayUpdate::default()
        },
    )?;
    Ok(())
}

/// « Inviter »: pins the leaf the bootstrap wrote.
fn invite(vault_path: &Path, out: &str) -> Result<()> {
    let vault = store::load(vault_path)?;
    let leaf = std::fs::read(bootstrap::path_beside(vault_path))?;
    let certificate = serde_json::from_slice(&leaf)?;
    let identity = handoff::identity_of(&handoff::load(&handoff::path_beside(vault_path))?)?;
    let [first, _] = open(vault_path)?;
    let invitation = sign_invitation(
        &vault,
        &[&first],
        &InvitationDraft {
            gateway_certificate: &certificate,
            gateway_wg_public_key: identity.gateway_wg_public_key,
            server_name: &identity.server_name,
            not_before_unix: now(),
            not_after_unix: now() + DAY,
            allow_readmission: false,
        },
        &registry(vault_path),
        now(),
    )?;
    std::fs::write(out, encode_invitation_file(&invitation))?;
    println!(
        "{}",
        invitation.operator_ca_public_key.authority_fingerprint()
    );
    Ok(())
}

/// « Accepter »: the two leaves, which `heliosd peer add` admits.
fn accept(vault_path: &Path, request: &str, out: &Path) -> Result<()> {
    let vault = store::load(vault_path)?;
    let relay = handoff::load(&handoff::path_beside(vault_path))?;
    let ca_tls = DerCertificate::parse(relay.ca_tls_certificate.as_ref().context("CA-TLS")?)?;
    let request = decode_request_file(&std::fs::read_to_string(request)?)?;
    let registry = registry(vault_path);
    let [first, _] = open(vault_path)?;
    let validity = (now() - BACKDATE, now() + 90 * DAY);
    let leaves = accept_request(
        &vault,
        &first,
        &registry,
        &ca_tls,
        &request,
        validity,
        now(),
    )?;
    std::fs::write(
        out.join("client-tls.der"),
        leaves.tls_certificate.as_bytes(),
    )?;
    std::fs::write(
        out.join("client-pq.json"),
        serde_json::to_vec(&leaves.pq_certificate)?,
    )?;
    println!("{}", request.client_wg_public_key.to_base64());
    println!(
        "{}",
        admission_command_line(
            &request.requested_name,
            &request.client_wg_public_key.to_base64(),
            "client-tls.der",
            "client-pq.json",
            false
        )
    );
    let id = request.invitation_id;
    registry.store_accepted(
        &id,
        &AcceptedEnrollment {
            request,
            tls_certificate: leaves.tls_certificate,
            pq_certificate: leaves.pq_certificate,
        },
    )
}

/// « Reprendre » with the gateway's export: the signed document Orion imports.
fn document(
    vault_path: &Path,
    request: &str,
    export: &str,
    endpoint: &str,
    allowed_ips: &str,
    out: &str,
) -> Result<()> {
    use orion_core::enrollment_draft::{build_draft, resolve_negotiation_endpoint, DraftInput};

    let request = decode_request_file(&std::fs::read_to_string(request)?)?;
    let registry = registry(vault_path);
    let accepted = registry
        .accepted(&request.invitation_id)?
        .context("the request was not accepted")?;
    let export = decode_enrolment_export_file(&std::fs::read_to_string(export)?)?;
    let (material, admission) = orion_core::gateway_admin::material_from_export(&export)?;
    let draft = build_draft(DraftInput {
        request: &accepted.request,
        tls_certificate: accepted.tls_certificate.clone(),
        pq_certificate: &accepted.pq_certificate,
        material: &material,
        admission,
        endpoint,
        negotiation_endpoint: resolve_negotiation_endpoint(
            endpoint,
            None,
            material.negotiation_port,
        )?,
        allowed_ips: Some(allowed_ips),
        ssh_target: None,
        now_unix: now(),
    })?;
    let vault = store::load(vault_path)?;
    let [first, _] = open(vault_path)?;
    let signed = sign_document(&vault, &first, &registry, draft)?;
    std::fs::write(out, signed.to_json()?)?;
    Ok(())
}

/// « Révoquer la gateway » with its replacement: two rounds, two keys each.
fn revoke_gateway(vault: &Path, heliosd: &str) -> Result<()> {
    let tunnel = Tunnel::new(heliosd)?;
    for round in ["replacement", "revocation"] {
        let mut opened = open_gateway_revocation(
            &tunnel,
            vault,
            RevocationReasonChoice::Compromised,
            true,
            now(),
        )?;
        let required = usize::from(opened.required_credentials());
        for key in keys().iter().take(required) {
            opened.approve(key, now())?;
        }
        println!("{round}: approved by {required} keys");
        let signed = opened.sign_and_record(vault, now())?;
        match carry_revocation(&tunnel, vault, signed, now()) {
            Err(GatewayRefusal::RevocationToSign) if round == "replacement" => {}
            Ok(()) if round == "revocation" => {
                println!("revoked, replacement installed and published")
            }
            other => bail!("{round}: unexpected outcome {other:?}"),
        }
    }
    Ok(())
}

/// The door's identity, held to the vault's relay as « Ajouter ce PC » holds it.
fn door(vault_path: &Path, host: &str, port: &str) -> Result<VerifiedDoor> {
    let relay = handoff::load(&handoff::path_beside(vault_path))?;
    let ca_pq = MlDsa87PublicKey::parse(&relay.ca_pq_public_key)?;
    let door = tauri::async_runtime::block_on(door_identity(host, port.parse()?, &ca_pq, now()))?;
    let identity = handoff::identity_of(&relay)?;
    if door.server_name != identity.server_name
        || door.wireguard_public_key.trim() != identity.gateway_wg_public_key.to_base64()
    {
        bail!("the gateway at this address is not the domain's");
    }
    Ok(door)
}

/// The invitation « Ajouter ce PC » signs, pinned to what the door presented.
fn door_invite(vault_path: &Path, host: &str, port: &str, out: &str) -> Result<()> {
    let vault = store::load(vault_path)?;
    let door = door(vault_path, host, port)?;
    let [first, _] = open(vault_path)?;
    let invitation = sign_invitation(
        &vault,
        &[&first],
        &InvitationDraft {
            gateway_certificate: &door.certificate,
            gateway_wg_public_key: WireGuardKey::parse(&door.wireguard_public_key)?,
            server_name: &door.server_name,
            not_before_unix: now(),
            not_after_unix: now() + 15 * 60,
            allow_readmission: false,
        },
        &registry(vault_path),
        now(),
    )?;
    std::fs::write(out, encode_invitation_file(&invitation))?;
    println!(
        "{}",
        invitation.operator_ca_public_key.authority_fingerprint()
    );
    Ok(())
}

/// The leaves, then the admission `age` seconds old.
fn door_admission(vault_path: &Path, request: &str, age: &str, out: &str) -> Result<()> {
    let vault = store::load(vault_path)?;
    let relay = handoff::load(&handoff::path_beside(vault_path))?;
    let ca_tls = DerCertificate::parse(relay.ca_tls_certificate.as_ref().context("CA-TLS")?)?;
    let request = decode_request_file(&std::fs::read_to_string(request)?)?;
    let registry = registry(vault_path);
    let [first, _] = open(vault_path)?;
    let id = request.invitation_id;
    if registry.accepted(&id)?.is_none() {
        let validity = (now() - BACKDATE, now() + 90 * DAY);
        let leaves = accept_request(
            &vault,
            &first,
            &registry,
            &ca_tls,
            &request,
            validity,
            now(),
        )?;
        registry.store_accepted(
            &id,
            &AcceptedEnrollment {
                request,
                tls_certificate: leaves.tls_certificate,
                pq_certificate: leaves.pq_certificate,
            },
        )?;
    }
    let admission = sign_admission(
        &vault,
        &first,
        &registry,
        &id,
        relay.ca_epoch_in_force(),
        now() - age.parse::<u64>()?,
    )?;
    std::fs::write(out, serde_json::to_vec(&admission)?)?;
    Ok(())
}

/// The admission at the door: « admitted », or what Orion says of the refusal.
fn door_send(vault_path: &Path, host: &str, port: &str, admission: &str, out: &str) -> Result<()> {
    let admission: SignedAdmission = serde_json::from_slice(&std::fs::read(admission)?)?;
    let answer = door(vault_path, host, port).and_then(|door| {
        Ok(tauri::async_runtime::block_on(admit_at_door(
            host,
            port.parse()?,
            &door,
            &admission,
        ))?)
    });
    match answer {
        Ok(export) => {
            std::fs::write(out, export)?;
            println!("admitted");
        }
        Err(error) => println!("{error:#}"),
    }
    Ok(())
}
