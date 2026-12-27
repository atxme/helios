//! The process that gives the machine its network back when the engine dies
//! (ADR-001 §3 bis, rule 4).
//!
//! On Linux the interface belongs to the kernel: it outlives the engine, and
//! its routes go on capturing traffic that nothing carries any more. A killed
//! process runs no cleanup of its own, so another one watches it: started
//! before the interface exists, it waits on a pipe that only the engine holds,
//! and removes the interface when that pipe closes. Once the engine removed the
//! interface itself, it kills its guard.
//!
//! It is the engine's own executable, for the capability the package puts on
//! that file. It receives no secret: neither a profile nor a key.

use std::os::unix::process::CommandExt as _;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use defguard_wireguard_rs::{
    dns::{detect_dns_backend, DnsBackend},
    WireguardInterfaceApi as _,
};

use super::{linux_link, routes, routes::Routing as _, sweep_guards, WgApiImpl, DEFAULT_IFNAME};

/// The only argument of the guard.
const FLAG: &str = "--adapter-guard";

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

/// Waits for the death of the engine, then gives the network back.
pub(super) fn stand() -> i32 {
    // Whoever stops the engine and its guard together still wants the network
    // back: the guard ends by itself right after the engine.
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        // SAFETY: `SIG_IGN` runs no code of this process.
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    // The end of the pipe, or an error on it: nobody holds the other side.
    let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
    give_back(DEFAULT_IFNAME)
}

/// Removes what the dead engine left: the interface, its policy rules, its DNS
/// settings and its guard routes.
fn give_back(ifname: &str) -> i32 {
    const TRIES: u8 = 5;
    const PAUSE: Duration = Duration::from_millis(200);

    let left = || routes::Kernel.link(ifname).map(|link| link.index);
    // The interface of the dead engine, not another that takes its name later.
    // A new engine that connects within these few milliseconds would still
    // adopt this one, and lose it.
    let mut found = left();
    for _ in 1..TRIES {
        if found.is_ok() || !linux_link::exists(ifname) {
            break;
        }
        std::thread::sleep(PAUSE);
        found = left();
    }
    let Ok(index) = found else {
        sweep_guards(&routes::Kernel, None);
        return i32::from(linux_link::exists(ifname));
    };
    // systemd-resolved forgets a link's servers with the link. Asked first, it
    // could wait for a password: without `PATH`, the removal stops before that,
    // its policy rules gone.
    if matches!(detect_dns_backend(), Ok(DnsBackend::SystemdResolved)) {
        // SAFETY: the guard has a single thread ([`dispatch`]).
        unsafe { std::env::remove_var("PATH") };
    }
    let _ = WgApiImpl::new(ifname.to_owned()).and_then(|api| api.remove_interface());
    for _ in 0..TRIES {
        if left().ok() != Some(index) || linux_link::delete_index(index).is_ok() {
            break;
        }
        std::thread::sleep(PAUSE);
    }
    sweep_guards(&routes::Kernel, None);
    i32::from(left().ok() == Some(index))
}

/// The engine's side of the guard. Dropped without [`Self::dismiss`], it closes
/// the pipe, as the death of the engine does.
pub(super) struct AdapterGuard {
    process: Child,
    _pipe: ChildStdin,
}

impl AdapterGuard {
    /// Starts the guard. It needs no answer: one that starts late still finds
    /// the pipe closed.
    pub(super) fn post() -> Result<Self, String> {
        let mut process = command()
            .ok_or("cet exécutable ne sait pas se surveiller")?
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // A Ctrl-C or a closed terminal must not take both of them.
            .process_group(0)
            .spawn()
            .map_err(|e| e.to_string())?;
        let pipe = process.stdin.take().ok_or("tube absent")?;
        Ok(Self {
            process,
            _pipe: pipe,
        })
    }

    /// Whether it still watches.
    pub(super) fn stands(&mut self) -> bool {
        matches!(self.process.try_wait(), Ok(None))
    }

    /// Ends the guard: the interface is gone. Killed before the pipe closes, it
    /// touches nothing.
    pub(super) fn dismiss(mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }

    #[cfg(test)]
    pub(super) fn id(&self) -> u32 {
        self.process.id()
    }
}

#[cfg(not(test))]
fn command() -> Option<Command> {
    ANSWERED.load(Ordering::SeqCst).then(|| {
        // The running file itself, even once an update replaced it on disk.
        let mut command = Command::new("/proc/self/exe");
        command.arg(FLAG).env_clear();
        for kept in ["PATH", "LD_LIBRARY_PATH"] {
            if let Some(value) = std::env::var_os(kept) {
                command.env(kept, value);
            }
        }
        command
    })
}

#[cfg(test)]
fn command() -> Option<Command> {
    super::tests::guard_command()
}
