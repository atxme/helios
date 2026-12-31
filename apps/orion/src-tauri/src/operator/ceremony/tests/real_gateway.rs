//! « Ajouter ce PC » and « Un autre appareil » against a running `heliosd`, the
//! new device being a real engine. Driven by `scripts/device_code_trial.py`,
//! which builds the gateway, the domain and the engine; only the security keys
//! are simulated.
//!
//! The device's request is made outside this process: the invitation is left in
//! a directory of the exchange and the request file is read back from it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::super::code::{authorize_device, join, join_state, open_code, JoinState};
use super::super::device::{add_device, AddDevice, DeviceRequest};
use super::*;

const DOOR_PORT: u16 = 51822;

fn variable(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by the trial"))
}

/// The engine of the new device, reached through the exchange directory.
fn engine_request(exchange: PathBuf) -> DeviceRequest {
    Box::new(move |invitation, fingerprint, name| {
        let directory = exchange.join(name);
        std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        std::fs::write(directory.join("fingerprint"), fingerprint)
            .and_then(|()| std::fs::write(directory.join("invitation.part"), invitation))
            .and_then(|()| {
                std::fs::rename(
                    directory.join("invitation.part"),
                    directory.join("invitation"),
                )
            })
            .map_err(|error| error.to_string())?;
        let request = directory.join("request");
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&request) {
                return Ok(text);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err("the engine made no request".to_string())
    })
}

/// Runs one ceremony step, answering every key prompt.
fn pressed(
    kind: OperationKind,
    step: impl FnOnce(
        &mut Ceremony,
        &std::sync::mpsc::Receiver<Press>,
        &mut dyn FnMut(OperatorStatus),
        &mut dyn FnMut(OperatorArtifact),
    ) -> Result<(), String>,
) -> Vec<OperatorArtifact> {
    let (send, receive) = std::sync::mpsc::channel::<Press>();
    let mut artifacts = Vec::new();
    let mut refusal = None;
    let mut ceremony = Ceremony::new(
        Id16::new([4; 16]).expect("session"),
        OperationLocator {
            kind,
            operation_id: None,
        },
    );
    let outcome = step(
        &mut ceremony,
        &receive,
        &mut |status| {
            if matches!(status.gesture, GestureState::AwaitingKey { .. }) {
                send.send(Press {
                    action: OperatorAction::Continue,
                    revision: status.revision,
                    owner: 1,
                    terms: None,
                })
                .expect("answer the key prompt");
            }
            refusal = status.refusal;
        },
        &mut |artifact| artifacts.push(artifact),
    );
    if let Err(message) = outcome {
        panic!("{kind:?} refused ({refusal:?}): {message}");
    }
    artifacts
}

fn keep(exchange: &Path, name: &str, document: &str) {
    std::fs::write(exchange.join(format!("{name}.orion")), document).expect("keep the document");
}

#[test]
#[ignore = "needs the gateway of scripts/device_code_trial.py"]
fn this_pc_and_another_device_are_added_at_a_running_gateway() {
    let vault = PathBuf::from(variable("HELIOS_TRIAL_VAULT"));
    let endpoint = variable("HELIOS_TRIAL_ENDPOINT");
    let exchange = PathBuf::from(variable("HELIOS_TRIAL_EXCHANGE"));
    let registry = InvitationRegistry::at(exchange.join("registry"));

    let artifacts = pressed(
        OperationKind::AddDevice,
        |ceremony, presses, publish, deposit| {
            add_device(
                ceremony,
                presses,
                publish,
                deposit,
                &vault,
                &registry,
                AddDevice {
                    name: "pc".into(),
                    endpoint: endpoint.clone(),
                    request: engine_request(exchange.clone()),
                },
                DOOR_PORT,
                &|_| Ok(Box::new(enrolled_test_key(1))),
            )
        },
    );
    let document = artifacts
        .iter()
        .find(|artifact| artifact.file_name == "pc.orion")
        .expect("the document of this PC");
    keep(&exchange, "pc", &document.contents);

    let artifacts = pressed(
        OperationKind::OpenCode,
        |ceremony, presses, publish, deposit| {
            open_code(
                ceremony,
                presses,
                publish,
                deposit,
                &vault,
                &registry,
                &endpoint,
                DOOR_PORT,
                &|_| Ok(Box::new(enrolled_test_key(1))),
            )
        },
    );
    let [code] = artifacts.as_slice() else {
        panic!("one code, not {artifacts:?}");
    };
    join(
        &registry,
        &endpoint,
        DOOR_PORT,
        &code.contents,
        "autre",
        engine_request(exchange.clone()),
    )
    .expect("joined with the code");
    pressed(
        OperationKind::AddDevice,
        |ceremony, presses, publish, deposit| {
            authorize_device(
                ceremony,
                presses,
                publish,
                deposit,
                &vault,
                &registry,
                &|_| Ok(Box::new(enrolled_test_key(1))),
            )
        },
    );
    let now = now_unix();
    let Ok(JoinState::Ready { document }) = join_state(&registry, now) else {
        panic!("the new device has its document");
    };
    keep(&exchange, "autre", &document);
}

/// ECA-85: the daemon still serves the identity its operator has just revoked.
/// Driven by `scripts/enrolment_door_trial.py`.
#[test]
#[ignore = "needs the revoked gateway of scripts/enrolment_door_trial.py"]
fn this_pc_is_refused_at_a_running_gateway_whose_identity_was_revoked() {
    let vault = PathBuf::from(variable("HELIOS_TRIAL_VAULT"));
    let registry =
        InvitationRegistry::at(PathBuf::from(variable("HELIOS_TRIAL_EXCHANGE")).join("registry"));
    let (_send, presses) = std::sync::mpsc::channel::<Press>();
    let mut published = Vec::new();
    let outcome = add_device(
        &mut Ceremony::new(
            Id16::new([5; 16]).expect("session"),
            OperationLocator {
                kind: OperationKind::AddDevice,
                operation_id: None,
            },
        ),
        &presses,
        &mut |status| published.push(status),
        &mut |artifact| panic!("nothing is delivered, not {artifact:?}"),
        &vault,
        &registry,
        AddDevice {
            name: "apres".into(),
            endpoint: variable("HELIOS_TRIAL_ENDPOINT"),
            request: Box::new(|_, _, _| panic!("no invitation is handed to the device")),
        },
        DOOR_PORT,
        &|_| panic!("no key is asked for"),
    );
    let message = outcome.expect_err("refused");
    assert!(message.contains("que ce coffre a révoquée"), "{message}");
    assert_eq!(
        published.last().and_then(|status| status.refusal),
        Some(Refusal::HandoffMismatch)
    );
}
