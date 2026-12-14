//! Decisions of the Windows relay of `orion --headless`.
//!
//! The relay runs the real engine in a child process and serves its channel
//! on stdin and stdout. This module holds the pure decisions: which options
//! the real engine refuses, how the session ends, which exit code results,
//! and whether another Orion is running. The Win32 code that uses them lives
//! in the Windows part of this module.

use std::time::Duration;

#[cfg(windows)]
use std::sync::Arc;

#[cfg(windows)]
use orion_engine::lifecycle::BAD_ARGUMENTS;
#[cfg(windows)]
use orion_engine::session::SessionToken;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

#[cfg(windows)]
use crate::engine_launch::{launch_engine, EngineProcess};
#[cfg(windows)]
use crate::headless_cli::HEADLESS_STARTUP_FAILED;
use crate::headless_cli::{HeadlessArgs, HEADLESS_SESSION_BROKEN};

/// How long the relay waits for the engine child to exit after the pilot has
/// closed the session.
#[cfg_attr(
    not(windows),
    allow(
        dead_code,
        reason = "the headless relay runs only on Windows; off Windows the constant is compiled and tested but nothing reads it"
    )
)]
pub const ENGINE_EXIT_WAIT: Duration = Duration::from_secs(60);

/// The message that refuses a campaign while another Orion runs.
#[cfg_attr(
    not(windows),
    allow(
        dead_code,
        reason = "the headless relay runs only on Windows; off Windows the message is compiled and tested but nothing reads it"
    )
)]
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

/// Runs the Windows relay of `orion --headless` and returns its exit code.
///
/// A refused option, another running Orion, or a launch that fails ends
/// before the session, with one line on stderr. Otherwise the engine starts
/// as the window starts it, and the relay copies bytes between stdin/stdout
/// and the engine's pipe until one side ends. stdout carries engine bytes only.
#[cfg(windows)]
pub fn run(args: HeadlessArgs, token: SessionToken) -> i32 {
    if let Some(refusal) = windows_refusal(&args) {
        eprintln!("{refusal}");
        return BAD_ARGUMENTS;
    }
    let running = match running_processes() {
        Ok(running) => running,
        Err(message) => {
            eprintln!("{message}");
            return HEADLESS_STARTUP_FAILED;
        }
    };
    if other_orion(std::process::id(), &running).is_some() {
        eprintln!("{OTHER_ORION}");
        return HEADLESS_STARTUP_FAILED;
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("runtime headless impossible : {error}");
            return HEADLESS_STARTUP_FAILED;
        }
    };
    let code = runtime.block_on(async {
        let (pipe, process) = match launch_engine(&token).await {
            Ok(launched) => launched,
            Err(message) => {
                eprintln!("{message}");
                return HEADLESS_STARTUP_FAILED;
            }
        };
        serve_session(pipe, Arc::new(process)).await
    });
    // A read of stdin may still be pending on a blocking thread: do not wait for it.
    runtime.shutdown_background();
    code
}

/// Which side of the session ended first.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    /// The pilot's input ended. The engine stream was dropped, so the engine
    /// sees its client leave.
    PilotClosed,
    /// The engine's stream ended. Every byte it sent was written to the pilot's
    /// output before this returns.
    EngineClosed,
}

/// Copies the pilot's input to the engine stream and the engine's bytes to the
/// pilot's output, until one side ends, and returns the side that ended first.
///
/// A named pipe cannot be half-closed, so when the pilot's input ends the engine
/// stream is dropped whole: the engine then sees its client leave. The engine's
/// remaining bytes are not waited for, and nothing here waits on the engine.
/// The caller bounds its wait for the engine process.
#[cfg(any(windows, test))]
pub(crate) async fn relay_session<PilotIn, PilotOut, Engine>(
    mut pilot_in: PilotIn,
    mut pilot_out: PilotOut,
    engine: Engine,
) -> SessionEnd
where
    PilotIn: tokio::io::AsyncRead + Unpin,
    PilotOut: tokio::io::AsyncWrite + Unpin,
    Engine: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use std::pin::pin;

    use tokio::io::AsyncWriteExt;

    // The halves drop when this function returns, after the copies below: the
    // engine stream is then closed as a whole.
    let (mut from_engine, mut to_engine) = tokio::io::split(engine);
    let mut pilot_to_engine = pin!(async {
        // An error reading the pilot's input ends the session as its end does.
        let _ = tokio::io::copy(&mut pilot_in, &mut to_engine).await;
    });
    let mut engine_to_pilot = pin!(async {
        let _ = tokio::io::copy(&mut from_engine, &mut pilot_out).await;
        let _ = pilot_out.flush().await;
    });

    let pilot_closed_first = tokio::select! {
        () = pilot_to_engine.as_mut() => true,
        () = engine_to_pilot.as_mut() => false,
    };
    if pilot_closed_first {
        SessionEnd::PilotClosed
    } else {
        SessionEnd::EngineClosed
    }
}

/// Runs the session of the Windows relay: the pilot's stdin and stdout against
/// the engine's pipe, then the bounded wait for the engine process. Returns the
/// exit code of the relay.
#[cfg(windows)]
async fn serve_session(pipe: NamedPipeClient, process: Arc<EngineProcess>) -> i32 {
    let end = relay_session(tokio::io::stdin(), tokio::io::stdout(), pipe).await;
    match end {
        SessionEnd::PilotClosed => {
            let (engine_exited, _) = wait_for_engine(process).await;
            relay_exit_code(RelayEnd::PilotClosed { engine_exited })
        }
        SessionEnd::EngineClosed => {
            let (_, engine_exit) = wait_for_engine(process).await;
            relay_exit_code(RelayEnd::EngineClosed { engine_exit })
        }
    }
}

/// Waits up to [`ENGINE_EXIT_WAIT`] for the engine child to exit, on a
/// blocking thread. Returns whether it exited, and its exit code if readable.
#[cfg(windows)]
async fn wait_for_engine(process: Arc<EngineProcess>) -> (bool, Option<u32>) {
    tokio::task::spawn_blocking(move || {
        let exited = process.wait_for_exit_within(ENGINE_EXIT_WAIT);
        (exited, process.exit_code())
    })
    .await
    .unwrap_or((false, None))
}

/// The running processes as `(pid, image name)`, from a Toolhelp snapshot.
#[cfg(windows)]
fn running_processes() -> Result<Vec<(u32, String)>, String> {
    // SAFETY: the flags and the process id 0 (every process) take no pointer.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(format!(
            "liste des processus indisponible (erreur {})",
            last_error()
        ));
    }
    let listed = list_processes(snapshot);
    // SAFETY: the snapshot is ours, and it is closed once, here.
    unsafe { CloseHandle(snapshot) };
    listed
}

/// Reads every entry of an open process snapshot.
#[cfg(windows)]
fn list_processes(snapshot: HANDLE) -> Result<Vec<(u32, String)>, String> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the assertion in the same block proves the struct size fits in u32"
    )]
    const ENTRY_SIZE: u32 = {
        assert!(std::mem::size_of::<PROCESSENTRY32W>() <= u32::MAX as usize);
        std::mem::size_of::<PROCESSENTRY32W>() as u32
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: ENTRY_SIZE,
        ..Default::default()
    };
    let mut running = Vec::new();
    // SAFETY: `entry` is a valid out-parameter, sized as the call expects.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        // The name ends at the first NUL, or fills the whole buffer.
        let name = entry
            .szExeFile
            .split(|&unit| unit == 0)
            .next()
            .unwrap_or_default();
        running.push((entry.th32ProcessID, String::from_utf16_lossy(name)));
        // SAFETY: as for the first entry.
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // The end of the snapshot is the only way the loop ends with that error.
    match last_error() {
        ERROR_NO_MORE_FILES => Ok(running),
        code => Err(format!("liste des processus interrompue (erreur {code})")),
    }
}

/// The calling thread's last Win32 error.
#[cfg(windows)]
fn last_error() -> u32 {
    // SAFETY: GetLastError reads the thread's last error, with no pointer.
    unsafe { GetLastError() }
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

    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Long enough for a session that must end at once; a hang fails here.
    const PROMPTLY: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn a_pilot_that_closes_its_input_ends_the_session_and_the_engine_sees_it_leave() {
        let (pilot_in_writer, pilot_in) = tokio::io::duplex(64);
        let (pilot_out, _pilot_out_reader) = tokio::io::duplex(64);
        let (mut engine_test, engine) = tokio::io::duplex(64);
        drop(pilot_in_writer);

        let end = tokio::time::timeout(PROMPTLY, relay_session(pilot_in, pilot_out, engine))
            .await
            .expect("the session ends at once");
        assert_eq!(end, SessionEnd::PilotClosed);

        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(PROMPTLY, engine_test.read(&mut byte))
            .await
            .expect("the engine side is not left open");
        assert_eq!(
            read.expect("the engine side reads"),
            0,
            "the engine sees EOF"
        );
    }

    #[tokio::test]
    async fn an_engine_that_closes_first_ends_the_session_after_its_last_bytes_reach_the_pilot() {
        // The pilot stays open: only the engine ends.
        let (_pilot_in_writer, pilot_in) = tokio::io::duplex(64);
        let (pilot_out, mut pilot_out_reader) = tokio::io::duplex(64);
        let (mut engine_test, engine) = tokio::io::duplex(64);
        engine_test
            .write_all(b"last words")
            .await
            .expect("the engine writes");
        drop(engine_test);

        let end = tokio::time::timeout(PROMPTLY, relay_session(pilot_in, pilot_out, engine))
            .await
            .expect("the session ends once the engine has closed");
        assert_eq!(end, SessionEnd::EngineClosed);

        let mut received = Vec::new();
        pilot_out_reader
            .read_to_end(&mut received)
            .await
            .expect("the pilot output ends");
        assert_eq!(received, b"last words");
    }

    #[tokio::test]
    async fn bytes_flow_both_ways_unchanged_until_the_pilot_closes() {
        let (mut pilot_in_writer, pilot_in) = tokio::io::duplex(64);
        let (pilot_out, mut pilot_out_reader) = tokio::io::duplex(64);
        let (mut engine_test, engine) = tokio::io::duplex(64);
        let session = tokio::spawn(relay_session(pilot_in, pilot_out, engine));

        let request: &[u8] = b"to the engine";
        pilot_in_writer
            .write_all(request)
            .await
            .expect("the pilot writes");
        let mut received = vec![0u8; request.len()];
        engine_test
            .read_exact(&mut received)
            .await
            .expect("the engine reads");
        assert_eq!(received, request);

        let answer: &[u8] = b"to the pilot";
        engine_test
            .write_all(answer)
            .await
            .expect("the engine writes");
        let mut back = vec![0u8; answer.len()];
        pilot_out_reader
            .read_exact(&mut back)
            .await
            .expect("the pilot reads");
        assert_eq!(back, answer);

        drop(pilot_in_writer);
        let end = tokio::time::timeout(PROMPTLY, session)
            .await
            .expect("the session ends once the pilot has closed")
            .expect("the session task does not panic");
        assert_eq!(end, SessionEnd::PilotClosed);
    }
}
