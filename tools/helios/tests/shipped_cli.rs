//! What the shipped `helios` command offers: built without the `laboratory` feature.
#![cfg(not(feature = "laboratory"))]
#![allow(
    clippy::expect_used,
    reason = "a panic is how a test reports its failure"
)]

use std::process::Command;

/// SRS-ADM-007: the private keys of a client are made on its own machine. No command of the
/// operator's tool makes them.
#[test]
fn no_shipped_command_makes_the_keys_of_a_client() {
    let help = Command::new(env!("CARGO_BIN_EXE_helios"))
        .args(["key-nego", "--help"])
        .output()
        .expect("the command starts");
    let help = String::from_utf8(help.stdout).expect("UTF-8");
    assert!(help.contains("init-client-ca"), "{help}");
    assert!(!help.contains("issue-client"), "{help}");

    let refused = Command::new(env!("CARGO_BIN_EXE_helios"))
        .args(["key-nego", "issue-client", "--name", "portable"])
        .output()
        .expect("the command starts");
    assert!(!refused.status.success());
    let said = String::from_utf8(refused.stderr).expect("UTF-8");
    assert!(said.contains("unrecognized subcommand"), "{said}");
}
