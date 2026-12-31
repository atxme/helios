use super::*;

#[test]
fn a_shell_word_survives_quotes_and_spaces() {
    assert_eq!(shell_word("laptop-alice"), "laptop-alice");
    assert_eq!(shell_word("poste d'alice"), "'poste d'\\''alice'");
}

#[test]
fn the_command_line_quotes_names() {
    let line = admission_command_line(
        "poste d'alice",
        "Zm9v/+=",
        "/tmp/a b/tls.der",
        "/tmp/pq.json",
        false,
    );
    assert_eq!(
        line,
        "sudo /opt/helios/current/heliosd peer add --name 'poste d'\\''alice' --public-key Zm9v/+= \
         --certificate '/tmp/a b/tls.der' --pq-certificate /tmp/pq.json --minimum-mode ml-kem"
    );
}

#[test]
fn the_line_asks_for_a_readmission_only_when_the_invitation_allows_it() {
    let line = |allow| admission_command_line("laptop", "key", "tls.der", "pq.json", allow);
    assert!(!line(false).contains("--allow-readmission"));
    assert!(line(true).ends_with(" --allow-readmission"));
}
