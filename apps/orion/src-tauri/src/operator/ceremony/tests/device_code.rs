//! « Un autre appareil » (ADR-011) against a real door: the operator opens a
//! code, the new device uses it, the operator authorizes, and the device
//! receives its signed document.

use std::sync::mpsc::Receiver;

use super::super::code::{
    authorize_device, code_wait, join, join_state, open_code, CodeWait, JoinState,
};
use super::device::{device_request, serve};
use super::*;

const ENDPOINT: &str = "127.0.0.1:51820";

type Outcome = (
    Result<(), String>,
    Vec<OperatorStatus>,
    Vec<OperatorArtifact>,
);

type Step<'a> = &'a dyn Fn(
    &mut Ceremony,
    &Receiver<Press>,
    &mut dyn FnMut(OperatorStatus),
    &mut dyn FnMut(OperatorArtifact),
) -> Result<(), String>;

/// Runs one ceremony step, answering every key prompt.
fn pressed(kind: OperationKind, step: Step<'_>) -> Outcome {
    let (send, receive) = std::sync::mpsc::channel::<Press>();
    let mut published = Vec::new();
    let mut artifacts = Vec::new();
    let mut ceremony = Ceremony::new(
        Id16::new([3; 16]).expect("session"),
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
            published.push(status);
        },
        &mut |artifact| artifacts.push(artifact),
    );
    (outcome, published, artifacts)
}

/// Opens a code and returns it as the screen shows it.
fn opened_code(domain: &Domain, port: u16) -> String {
    let (outcome, _, artifacts) = pressed(
        OperationKind::OpenCode,
        &|ceremony, presses, publish, deposit| {
            open_code(
                ceremony,
                presses,
                publish,
                deposit,
                &domain.vault_path,
                &domain.registry,
                ENDPOINT,
                port,
                &|_| Ok(Box::new(enrolled_test_key(1))),
            )
        },
    );
    outcome.expect("opened");
    let [code] = artifacts.as_slice() else {
        panic!("one code, not {artifacts:?}");
    };
    code.contents.clone()
}

fn authorize(domain: &Domain) -> Outcome {
    pressed(
        OperationKind::AddDevice,
        &|ceremony, presses, publish, deposit| {
            authorize_device(
                ceremony,
                presses,
                publish,
                deposit,
                &domain.vault_path,
                &domain.registry,
                &|_| Ok(Box::new(enrolled_test_key(1))),
            )
        },
    )
}

fn use_code(domain: &Domain, port: u16, code: &str, name: &str) -> Result<(), String> {
    join(
        &domain.registry,
        ENDPOINT,
        port,
        code,
        name,
        device_request(),
    )
}

#[test]
fn another_device_is_added_with_a_code_and_receives_its_signed_document() {
    let mut domain = Domain::new_with_real_authority("device-code");
    let port = serve(&mut domain, true);
    let code = opened_code(&domain, port);
    assert!(matches!(
        code_wait(&domain.registry, now_unix()),
        Ok(CodeWait::Waiting { .. })
    ));

    use_code(&domain, port, &code, "laptop").expect("joined");
    assert_eq!(
        join_state(&domain.registry, now_unix()),
        Ok(JoinState::Waiting)
    );
    assert_eq!(
        code_wait(&domain.registry, now_unix()),
        Ok(CodeWait::Asked {
            name: "laptop".into()
        })
    );

    let (outcome, published, artifacts) = authorize(&domain);
    outcome.expect("authorized");
    let touches = published
        .iter()
        .filter(|status| matches!(status.gesture, GestureState::AwaitingKey { .. }))
        .count();
    assert_eq!(touches, 1);
    let signed = artifacts
        .iter()
        .find(|artifact| artifact.file_name == "laptop.orion")
        .expect("document");

    let Ok(JoinState::Ready { document }) = join_state(&domain.registry, now_unix()) else {
        panic!("the new device has its document");
    };
    let parsed = |text: &str| {
        aether::key_negotiation::EnrollmentDocument::parse(text).expect("a signed document")
    };
    assert_eq!(parsed(&document), parsed(&signed.contents));
    assert_eq!(
        code_wait(&domain.registry, now_unix()),
        Ok(CodeWait::Closed)
    );
}

#[test]
fn two_devices_on_one_code_cancel_it() {
    let mut domain = Domain::new_with_real_authority("device-code-twice");
    let port = serve(&mut domain, true);
    let code = opened_code(&domain, port);
    use_code(&domain, port, &code, "laptop").expect("joined");
    use_code(&domain, port, &code, "intruder").expect("joined");

    assert_eq!(
        code_wait(&domain.registry, now_unix()),
        Ok(CodeWait::Exposed)
    );
    let (outcome, published, artifacts) = authorize(&domain);
    outcome.expect_err("spent");
    assert_eq!(
        published.last().expect("status").refusal,
        Some(Refusal::WindowExpired)
    );
    assert!(artifacts.is_empty());
}

#[test]
fn a_wrong_code_deposits_nothing() {
    let mut domain = Domain::new_with_real_authority("device-code-wrong");
    let port = serve(&mut domain, true);
    let code = opened_code(&domain, port);
    let wrong = if code == "0000-0000-0000-0000" {
        "1111-1111-1111-1111"
    } else {
        "0000-0000-0000-0000"
    };

    use_code(&domain, port, wrong, "laptop").expect_err("refused");
    assert!(matches!(
        code_wait(&domain.registry, now_unix()),
        Ok(CodeWait::Waiting { .. })
    ));
}
