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
    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_helios"))
            .args(arguments)
            .output()
            .expect("the command starts")
    };
    for (command, present, absent, asked) in [
        (
            "key-nego",
            "init-client-ca",
            "issue-client",
            ["issue-client", "--name", "portable"].as_slice(),
        ),
        (
            "campaign",
            "--client-key",
            "--generate-keys",
            ["--generate-keys"].as_slice(),
        ),
    ] {
        let help = String::from_utf8(run(&[command, "--help"]).stdout).expect("UTF-8");
        assert!(help.contains(present), "{help}");
        assert!(!help.contains(absent), "{help}");

        let refused = run(&[&[command], asked].concat());
        assert!(!refused.status.success(), "{command}");
        assert!(refused.stdout.is_empty(), "{command}");
        let said = String::from_utf8(refused.stderr).expect("UTF-8");
        assert!(
            said.contains("unrecognized subcommand") || said.contains("unexpected argument"),
            "{said}"
        );
    }
}
