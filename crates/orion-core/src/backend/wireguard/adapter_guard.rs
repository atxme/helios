//! The process that gives the machine its network back when the engine dies
//! (ADR-001 §3 bis, rule 4).
//!
//! On Linux the interface belongs to the kernel: it outlives the engine, and
//! its routes go on capturing traffic that nothing carries any more. A killed
//! process runs no cleanup of its own, so another one watches it: started
//! before the interface exists, it reads a pipe that only the engine holds, and
//! removes the interface when that pipe closes. An orderly removal dismisses it
//! first.
//!
//! It is the engine's own executable, for the capability the package puts on
//! that file. It receives no secret: neither a profile nor a key.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{atomic::AtomicBool, atomic::Ordering, mpsc, Arc};
use std::time::Duration;

use defguard_wireguard_rs::WireguardInterfaceApi as _;

use super::{linux_link, routes, sweep_guards, WgApiImpl, DEFAULT_IFNAME};

/// The only argument of the guard.
const FLAG: &str = "--adapter-guard";
/// What the guard says once it watches.
const READY: &str = "adapter guard ready";
/// What the engine writes before it closes the pipe in good order.
const DISMISSED: &[u8] = b"dismissed";
/// How long the engine waits for its guard.
const START: Duration = Duration::from_secs(5);

/// Whether this executable answers [`FLAG`]. Any other one would start itself
/// again instead of a guard.
static ANSWERED: AtomicBool = AtomicBool::new(false);

/// To call first in `main`, with the arguments that follow the program's name.
/// `Some`: this process was the guard, and exits with that code.
pub fn dispatch(arguments: &[String]) -> Option<i32> {
    if arguments == [FLAG] {
        return Some(stand());
    }
    ANSWERED.store(true, Ordering::SeqCst);
    None
}

/// Watches until the pipe closes, and gives the network back unless dismissed.
pub(super) fn stand() -> i32 {
    // Nobody left to read it is the very case the guard is for.
    let mut output = std::io::stdout();
    let _ = writeln!(output, "{READY}").and_then(|()| output.flush());
    let mut said = Vec::new();
    let read = std::io::stdin().lock().take(64).read_to_end(&mut said);
    if read.is_ok() && said == DISMISSED {
        return 0;
    }
    give_back(DEFAULT_IFNAME)
}

/// Removes what the dead engine left: the interface, its DNS settings and its
/// guard routes.
fn give_back(ifname: &str) -> i32 {
    const TRIES: u8 = 5;

    let nobody: super::EventSink = Arc::new(|_| {});
    for _ in 0..TRIES {
        if !linux_link::exists(ifname) {
            break;
        }
        let removed = WgApiImpl::new(ifname.to_owned())
            .and_then(|api| api.remove_interface())
            .map_err(|e| e.to_string());
        if linux_link::finish_removal(ifname, removed, false, &nobody).is_err() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    sweep_guards(&routes::Kernel, None);
    i32::from(linux_link::exists(ifname))
}

/// The engine's side of the guard. Dropped without [`Self::dismiss`], it closes
/// the pipe, as the death of the engine does.
pub(super) struct AdapterGuard {
    process: Child,
    pipe: ChildStdin,
}

impl AdapterGuard {
    /// Starts the guard and waits until it watches.
    pub(super) fn post() -> Result<Self, String> {
        let mut process = command()
            .ok_or("cet exécutable ne sait pas se surveiller")?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // A Ctrl-C or a closed terminal must not take both of them.
            .process_group(0)
            .spawn()
            .map_err(|e| e.to_string())?;
        let (Some(pipe), Some(output)) = (process.stdin.take(), process.stdout.take()) else {
            return Err("tubes absents".into());
        };
        let (ready, answer) = mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(output).lines().map_while(Result::ok);
            if lines.any(|line| line.ends_with(READY)) {
                let _ = ready.send(());
            }
        });
        let guard = Self { process, pipe };
        if answer.recv_timeout(START).is_err() {
            guard.dismiss();
            return Err("aucune réponse".into());
        }
        Ok(guard)
    }

    /// Whether it still watches.
    pub(super) fn stands(&mut self) -> bool {
        matches!(self.process.try_wait(), Ok(None))
    }

    /// Ends the guard: the interface is gone, or was never there.
    pub(super) fn dismiss(mut self) {
        let told = self.pipe.write_all(DISMISSED);
        drop(self.pipe);
        if told.is_err() {
            let _ = self.process.kill();
        }
        let _ = self.process.wait();
    }
}

#[cfg(not(test))]
fn command() -> Option<Command> {
    ANSWERED.load(Ordering::SeqCst).then(|| {
        // The running file itself, even once an update replaced it on disk.
        let mut command = Command::new("/proc/self/exe");
        command.arg(FLAG);
        command
    })
}

#[cfg(test)]
fn command() -> Option<Command> {
    super::tests::guard_command()
}
