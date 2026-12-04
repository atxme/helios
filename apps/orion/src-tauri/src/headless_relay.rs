//! Decisions of the Windows relay of `orion --headless`.
//!
//! The relay runs the real engine in a child process and serves its channel
//! on stdin and stdout. This module holds the pure decisions: which options
//! the real engine refuses, how the session ends, which exit code results,
//! and whether another Orion is running. The Win32 code that uses them lives
//! apart from here.

// Until the Win32 relay of task 2 uses every item, Windows builds see them unused.
#![cfg_attr(windows, allow(dead_code))]

use std::time::Duration;

use crate::headless_cli::{HeadlessArgs, HEADLESS_SESSION_BROKEN};

/// How long the relay waits for the engine child to exit after the pilot has
/// closed the session.
#[cfg_attr(not(windows), allow(dead_code))]
pub const ENGINE_EXIT_WAIT: Duration = Duration::from_secs(60);

/// The message that refuses a campaign while another Orion runs.
#[cfg_attr(not(windows), allow(dead_code))]
pub const OTHER_ORION: &str = "un autre Orion tourne sur ce poste : le quitter avant la campagne";

/// The options the real engine refuses on Windows, with the reason. `None`
/// when every option is one the real engine accepts.
pub fn windows_refusal(args: &HeadlessArgs) -> Option<&'static str> {
    if args.dry_run {
        return Some("--dry-run refusé : le moteur réel n'a pas de backend simulé");
    }
    if args.vault.is_some() {
        return Some("--vault-dir refusé : le moteur réel ouvre son propre coffre");
    }
    if args.log.is_some() {
        return Some("--log refusé : le moteur tient son propre journal");
    }
    None
}

/// What ended the relay session first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayEnd {
    /// The pilot closed its end of the channel. `engine_exited` tells whether
    /// the engine child then exited too.
    PilotClosed { engine_exited: bool },
    /// The engine child ended first. `engine_exit` is its exit code, if it
    /// reported one.
    EngineClosed { engine_exit: Option<u32> },
}

/// The exit code of the relay for how its session ended. Only a clean end
/// counts as success: the pilot closed and the engine exited with it, or the
/// engine exited with code 0 on a requested shutdown.
pub fn relay_exit_code(end: RelayEnd) -> i32 {
    match end {
        RelayEnd::PilotClosed {
            engine_exited: true,
        } => 0,
        RelayEnd::PilotClosed {
            engine_exited: false,
        } => HEADLESS_SESSION_BROKEN,
        RelayEnd::EngineClosed {
            engine_exit: Some(0),
        } => 0,
        RelayEnd::EngineClosed { .. } => HEADLESS_SESSION_BROKEN,
    }
}

/// The first process named `orion.exe` (case ignored) other than `own_pid`,
/// among the running processes given as `(pid, image name)`.
pub fn other_orion(own_pid: u32, running: &[(u32, String)]) -> Option<u32> {
    running
        .iter()
        .find(|(pid, name)| *pid != own_pid && name.eq_ignore_ascii_case("orion.exe"))
        .map(|(pid, _)| *pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_real_engine_refuses_test_vault_dry_run_and_log() {
        let parse = |w: &[&str]| {
            HeadlessArgs::parse(&w.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap()
                .unwrap()
        };
        assert_eq!(windows_refusal(&parse(&["--headless"])), None);
        assert!(windows_refusal(&parse(&["--headless", "--dry-run"]))
            .unwrap()
            .contains("--dry-run"));
        assert!(windows_refusal(&parse(&[
            "--headless",
            "--vault-dir",
            "a",
            "--vault-key",
            "b"
        ]))
        .unwrap()
        .contains("--vault-dir"));
        assert!(windows_refusal(&parse(&["--headless", "--log", "x"]))
            .unwrap()
            .contains("--log"));
    }

    #[test]
    fn the_pilot_ending_the_session_is_success_only_if_the_engine_exits() {
        assert_eq!(
            relay_exit_code(RelayEnd::PilotClosed {
                engine_exited: true
            }),
            0
        );
        assert_eq!(
            relay_exit_code(RelayEnd::PilotClosed {
                engine_exited: false
            }),
            HEADLESS_SESSION_BROKEN
        );
    }

    #[test]
    fn the_engine_ending_first_is_success_only_on_a_requested_shutdown() {
        assert_eq!(
            relay_exit_code(RelayEnd::EngineClosed {
                engine_exit: Some(0)
            }),
            0
        );
        assert_eq!(
            relay_exit_code(RelayEnd::EngineClosed {
                engine_exit: Some(1)
            }),
            HEADLESS_SESSION_BROKEN
        );
        assert_eq!(
            relay_exit_code(RelayEnd::EngineClosed { engine_exit: None }),
            HEADLESS_SESSION_BROKEN
        );
    }

    #[test]
    fn another_orion_is_found_by_image_name_but_not_ourselves() {
        let running = vec![
            (4, "System".to_string()),
            (10, "ORION.EXE".to_string()),
            (20, "orion.exe".to_string()),
        ];
        assert_eq!(other_orion(10, &running), Some(20));
        assert_eq!(other_orion(10, &running[..2]), None);
        assert_eq!(
            other_orion(10, &[(30, "orion-essai.exe".to_string())]),
            None
        );
    }
}
