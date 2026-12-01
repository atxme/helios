//! `orion --headless`: the engine channel served on stdin and stdout.
//!
//! A test-only mode for campaigns on a machine of test (design §5.1-§5.3). It
//! opens no window and starts no Tauri runtime. stdout carries frames and
//! nothing else; the journal goes to a file. The session ends when stdin
//! closes, on SIGTERM or SIGINT, or on a broken frame, and the engine is then
//! taken down before the process exits.

use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
};

use orion_core::backend::{dryrun::DryRunBackend, VpnBackend};
use orion_core::vault::test_root::TestRoot;
use orion_core::{identity_store, protected_root};
use orion_engine::events::EventQueue;
use orion_engine::serve::{serve_until, Engine, ServeOutcome};
use orion_engine::service::{EngineService, LockEvent};
use orion_engine::session::SessionToken;
use orion_engine::EngineCommand;

/// Exit code: the start-up failed before the session (vault, journal, backend).
pub const HEADLESS_STARTUP_FAILED: i32 = 70;

/// Exit code: the session ended on a refused hello, an unreadable or oversized
/// frame, or a client that stopped reading.
pub const HEADLESS_SESSION_BROKEN: i32 = 71;

/// The variable that carries the session token, read before any thread starts.
pub const TOKEN_ENV: &str = "ORION_HEADLESS_TOKEN";

/// Options of `orion --headless`.
#[derive(Debug, PartialEq, Eq)]
pub struct HeadlessArgs {
    /// Persistent test vault: its directory and its key file, given together.
    pub vault: Option<(PathBuf, PathBuf)>,
    /// Simulated backend: no WireGuard and no privilege.
    pub dry_run: bool,
    /// Journal file. Defaults to `orion.log` in the vault directory.
    pub log: Option<PathBuf>,
}

impl HeadlessArgs {
    /// Reads the options after the program name.
    ///
    /// `Ok(None)` when `--headless` is absent: the arguments belong to the
    /// window, which may receive profile paths from the file association.
    pub fn parse(args: &[String]) -> Result<Option<Self>, String> {
        if !args.iter().any(|word| word == "--headless") {
            return Ok(None);
        }
        let mut vault_dir: Option<PathBuf> = None;
        let mut vault_key: Option<PathBuf> = None;
        let mut dry_run = false;
        let mut log: Option<PathBuf> = None;
        let mut words = args.iter();
        while let Some(word) = words.next() {
            match word.as_str() {
                "--headless" => {}
                "--dry-run" => {
                    if dry_run {
                        return Err("--dry-run est donné deux fois".into());
                    }
                    dry_run = true;
                }
                "--vault-dir" => once(&mut vault_dir, word, value(&mut words, word)?)?,
                "--vault-key" => once(&mut vault_key, word, value(&mut words, word)?)?,
                "--log" => once(&mut log, word, value(&mut words, word)?)?,
                other => return Err(format!("option inconnue en mode headless : {other}")),
            }
        }
        let vault = match (vault_dir, vault_key) {
            (None, None) => None,
            (Some(dir), Some(key)) => Some((dir, key)),
            (Some(_), None) => return Err("--vault-dir exige --vault-key".into()),
            (None, Some(_)) => return Err("--vault-key exige --vault-dir".into()),
        };
        Ok(Some(Self {
            vault,
            dry_run,
            log,
        }))
    }
}

/// The path that follows an option, which must be present.
fn value<'a>(
    words: &mut impl Iterator<Item = &'a String>,
    option: &str,
) -> Result<PathBuf, String> {
    words
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("{option} attend une valeur"))
}

/// Stores the value of an option that may be given once only.
fn once(slot: &mut Option<PathBuf>, option: &str, path: PathBuf) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{option} est donné deux fois"));
    }
    *slot = Some(path);
    Ok(())
}

/// Reads the session token from [`TOKEN_ENV`]. The value is never echoed.
pub fn token_from_env() -> Result<SessionToken, String> {
    let text = std::env::var(TOKEN_ENV)
        .map_err(|_| format!("{TOKEN_ENV} absente : le jeton de session est requis"))?;
    SessionToken::parse(&text).map_err(|_| format!("{TOKEN_ENV} invalide"))
}

/// Runs the headless engine until its session ends, and returns the exit code.
pub fn run(args: HeadlessArgs, token: SessionToken) -> i32 {
    // Before anything draws randomness: an unusable provider stops the start.
    let drbg = match aether::random::configure() {
        Ok(drbg) => drbg,
        Err(error) => {
            eprintln!("aléa indisponible pour la négociation : {error}");
            return HEADLESS_STARTUP_FAILED;
        }
    };
    let root = match open_root(&args) {
        Ok(root) => root,
        Err(error) => {
            eprintln!("{error}");
            return HEADLESS_STARTUP_FAILED;
        }
    };
    // The journal goes to a file only: stdout carries frames.
    let log_path = args
        .log
        .clone()
        .unwrap_or_else(|| root.dir().join(crate::LOG_FILE));
    if let Err(error) = init_journal(&log_path) {
        eprintln!("{error}");
        return HEADLESS_STARTUP_FAILED;
    }
    tracing::info!(%drbg, "randomness provider");
    let backend = match backend_for(args.dry_run) {
        Ok(backend) => backend,
        Err(error) => {
            tracing::error!(%error, "backend headless refusé");
            eprintln!("{error}");
            return HEADLESS_STARTUP_FAILED;
        }
    };

    // Process-wide, once: the engine's files and the identities' sealing move
    // to the test vault. `open_headless` installs neither by itself.
    let paths = protected_root::EnginePaths::under_test_vault(root.dir());
    if let Err(error) = protected_root::install(paths) {
        tracing::error!(%error, "racine protégée de test refusée");
        eprintln!("{error}");
        return HEADLESS_STARTUP_FAILED;
    }
    if let Err(error) = identity_store::install_test_sealing(root.identity_key()) {
        tracing::error!(%error, "scellement de test refusé");
        eprintln!("{error}");
        return HEADLESS_STARTUP_FAILED;
    }

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "runtime headless impossible");
            eprintln!("runtime headless impossible : {error}");
            return HEADLESS_STARTUP_FAILED;
        }
    };
    let code = runtime.block_on(async {
        let engine = match EngineService::open_headless(
            &root,
            backend,
            Some(log_path),
            env!("CARGO_PKG_VERSION"),
        ) {
            Ok(engine) => engine,
            Err(error) => {
                tracing::error!(%error, "moteur headless impossible à construire");
                eprintln!("moteur headless impossible à construire : {error}");
                return HEADLESS_STARTUP_FAILED;
            }
        };
        let stop = match shutdown_signal() {
            Ok(stop) => stop,
            Err(error) => {
                tracing::error!(%error, "signaux d'arrêt indisponibles");
                eprintln!("signaux d'arrêt indisponibles : {error}");
                return HEADLESS_STARTUP_FAILED;
            }
        };
        run_session(
            tokio::io::stdin(),
            tokio::io::stdout(),
            &token,
            engine,
            stop,
        )
        .await
    });
    // A read of stdin may still be pending on a blocking thread: do not wait for it.
    runtime.shutdown_background();
    code
}

/// The test vault of this run: persistent when `--vault-dir` names one,
/// ephemeral otherwise. It is erased when it drops, unless it is persistent.
fn open_root(args: &HeadlessArgs) -> Result<TestRoot, String> {
    match &args.vault {
        Some((dir, key)) => TestRoot::persistent(dir, key),
        None => TestRoot::ephemeral(),
    }
    .map_err(|error| format!("coffre de test refusé : {error}"))
}

/// Sends the journal to `path` only. The window's logger also writes stdout,
/// which a headless session must never do.
fn init_journal(path: &Path) -> Result<(), String> {
    let absolute = match std::env::current_dir() {
        Ok(cwd) if path.is_relative() => cwd.join(path),
        _ => path.to_path_buf(),
    };
    let writer = crate::open_log_file(&absolute)
        .ok_or_else(|| format!("journal illisible : {}", path.display()))?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| crate::DEFAULT_LOG_FILTER.into());
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(writer)
        .try_init()
        .map_err(|error| format!("journal déjà installé : {error}"))
}

/// The backend the session drives: simulated with `--dry-run`, else the real
/// one, which only a build with the `wireguard` feature has. Without it the
/// library would fall back to simulation, so that case is refused here.
fn backend_for(dry_run: bool) -> Result<Arc<dyn VpnBackend>, String> {
    if dry_run {
        return Ok(Arc::new(DryRunBackend::default()));
    }
    if !cfg!(feature = "wireguard") {
        return Err(
            "backend WireGuard absent de cette build (feature wireguard) : relancez avec --dry-run"
                .into(),
        );
    }
    orion_core::default_backend()
        .map_err(|error| format!("backend WireGuard indisponible : {error}"))
}

/// Ends the session on SIGTERM or SIGINT. Registered inside the runtime.
fn shutdown_signal() -> std::io::Result<impl Future<Output = ()> + Send> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Serves one session on `reader` and `writer`, then takes the engine down.
///
/// Teardown runs whatever ended the session: `Disconnect`, then the
/// `EngineExit` lock event. Returns [`HEADLESS_SESSION_BROKEN`] when the channel
/// carried something it must not, and 0 otherwise.
pub async fn run_session<R, W>(
    reader: R,
    writer: W,
    token: &SessionToken,
    engine: Arc<EngineService>,
    stop: impl Future<Output = ()> + Send,
) -> i32
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (queue, _events) = EventQueue::new();
    let stream = tokio::io::join(reader, writer);
    let outcome = serve_until(stream, token, Arc::clone(&engine), stop).await;
    let code = match outcome {
        ServeOutcome::ClientLeft | ServeOutcome::ShutdownRequested | ServeOutcome::Stopped => 0,
        ServeOutcome::Refused(_) | ServeOutcome::EventsOverflowed | ServeOutcome::Broken(_) => {
            tracing::error!(?outcome, "session headless interrompue");
            HEADLESS_SESSION_BROKEN
        }
    };
    // Teardown after every exit: the tunnel goes down, then the engine's exit
    // is announced, as closing the window does.
    if let Err(error) = engine.handle(EngineCommand::Disconnect, &queue).await {
        tracing::warn!(%error, "arrêt du tunnel en fin de session");
    }
    engine.on_lock_event(LockEvent::EngineExit, &queue).await;
    code
}

#[cfg(test)]
mod tests;
