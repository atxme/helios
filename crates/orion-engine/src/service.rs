//! The engine's tunnel state, built once at start-up.
//!
//! [`EngineService::open`] assembles what the tunnel needs: the controller with
//! its protected identities, and the vault with the configuration read from it.
//! The shell reaches all of it through its client, never these fields.

use std::{
    path::PathBuf,
    sync::{atomic::AtomicU64, Arc, Mutex as StdMutex},
};

use aether::SecretString;
use orion_core::{
    backend::EventSink, protected_root::EnginePaths, telemetry, vault::PassphraseSource,
    ClientConfig, ClientProfile, ProtectedIdentityStore, VpnBackend, VpnController,
};
use tokio::sync::{watch, Mutex};

use crate::command::{EngineCommand, EngineReply};
use crate::events::EventQueue;
use crate::serve::Engine;

mod app;
pub mod certificates;
mod connection;
pub mod enrollment;
mod lock;
mod nomad;
mod profiles;
pub use app::PROFILE_EXTENSION;
pub use lock::LockEvent;

/// The vault an [`EngineService`] is assembled on.
enum VaultChoice {
    /// The window's vault: the platform's root, the waivers of the local
    /// settings, and a legacy vault relocated before anything reads it.
    /// `relocation_failure` is the message of a migration that failed.
    Platform { relocation_failure: Option<String> },
    /// The headless test vault: its own root, and both waivers, which it
    /// always holds (see [`EngineService::open_headless`]).
    #[cfg(all(feature = "headless", not(windows)))]
    Test(Box<dyn orion_core::vault::RootKeyProvider>),
}

/// The tunnel-side state of the engine, held for the life of the process.
///
/// Fields are private: the shell reaches the engine only through its client.
pub struct EngineService {
    controller: Arc<VpnController>,
    /// Vault-backed store. `config` below is the in-memory view the UI reads;
    /// this is what actually persists, and it never writes a secret in the
    /// clear (ADR-006 §3).
    store: Arc<orion_core::vault::ProfileStore>,
    config: Arc<Mutex<ClientConfig>>,
    telemetry: Arc<TelemetryManager>,
    /// Serializes the expensive benchmark. The UI disables its button, but
    /// the Rust boundary still refuses a second IPC invocation so two tests
    /// cannot divide the same path and both report half of its capacity.
    speedtest: Mutex<()>,
    /// Imported profiles the user has not saved yet, keyed by display name.
    ///
    /// # Why the secret waits here rather than on screen
    ///
    /// An import produces a **draft**: the user reviews the endpoint and the
    /// pinned fingerprint before committing, and a valid file must not silently
    /// replace a profile of the same name. That review used to happen with the
    /// private key sitting in a WebView text field, because the draft was
    /// returned whole to JavaScript.
    ///
    /// The draft still goes to the screen — redacted — and the key it carries
    /// waits here instead, for the one gesture that follows. `save_profile`
    /// takes it; anything else drops it when Orion closes, which loses nothing:
    /// the document can be imported again.
    pending_imports: Arc<Mutex<std::collections::HashMap<String, ClientProfile>>>,
    /// The key the user just generated or pasted, waiting to be saved.
    ///
    /// # The workflow this exists for
    ///
    /// Admission is out of band (ADR-004 §6): the user needs a **public** key
    /// to hand the operator *before* a profile can be completed, since the
    /// gateway must admit it before the first handshake. Producing that key
    /// only at save time made the screen show a dash where the value belonged,
    /// and left no way to copy it.
    ///
    /// So the key is drawn on the spot and its public half returned at once —
    /// visible, copiable, and stable until the profile is saved. The private
    /// half stays here. One slot rather than a map: the screen edits one
    /// profile at a time, and a slot that could hold two keys would eventually
    /// attach the wrong one.
    staged_key: Arc<Mutex<Option<StagedKey>>>,
    /// Static PSK entered on screen, held until the profile is saved.
    ///
    /// Same slot discipline as [`Self::staged_key`] and the same reason: the
    /// secret crosses the IPC once, at an explicit gesture, and never comes
    /// back out. `None` means "no new PSK this session" — whatever the profile
    /// already held is left alone.
    staged_psk: Arc<Mutex<Option<StagedPsk>>>,
    /// Why the vault could not be opened at startup, if it could not.
    ///
    /// Orion keeps running — the screen is more useful than a blank window —
    /// but on an empty profile list, and that emptiness poisons every later
    /// diagnosis. An import then concludes that no key of this machine matches
    /// the admitted one, which is false: the machine's keys were never read.
    /// Carrying the cause lets those messages say so.
    vault_error: Option<String>,
    /// The handshake-inference loop of the current connection, if one runs.
    ///
    /// One at a time, like telemetry, and for the same reason: each connection
    /// starts one, and a connection that failed leaves a loop with nothing left
    /// to infer. Without this slot every attempt piled up another task polling
    /// the adapter every three seconds for the life of the process.
    handshake_poll: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    /// Where this run writes its log, when it writes one.
    ///
    /// A release build has no console (`windows_subsystem = "windows"`), so the
    /// file is the only trace left of a start that went wrong — and a path
    /// nobody can find is a file nobody reads. The About box states it.
    log_path: Option<PathBuf>,
    /// Directory of the sealed identities, read from the protected root.
    identities: PathBuf,
    /// Last certificate action that failed, per profile — the «dernière
    /// erreur» spec §12.2 asks the Certificates surface to display.
    ///
    /// In memory rather than persisted: it describes an attempt made in this
    /// session, and a message surviving a restart would outlive the situation
    /// it described — an identity imported since, a store now available.
    last_certificate_error: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// Renewals opened in this session, by profile name.
    ///
    /// Held in memory and nowhere else, because the session carries the
    /// candidate **private keys**. That is what makes an abandoned renewal
    /// leave nothing behind: closing Orion drops them, the authority's
    /// operation expires on its own, and the active generation was never
    /// touched. The cost is that a restart reopens rather than resumes — the
    /// cheap failure, since nothing was committed.
    renewals: Arc<Mutex<std::collections::HashMap<String, InFlightRenewal>>>,
    /// One automatic renewal timer for the mounted profile. It is cancelled
    /// with the connection so reconnecting cannot leave stale tasks racing a
    /// newer profile.
    certificate_renewal_task: Arc<StdMutex<Option<tokio::task::JoinHandle<()>>>>,
    /// Sends again, from the start of the session, the recovery commits an
    /// earlier process kept (§7.5). Cancelled when the engine is torn down.
    recovery_replay_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    /// The read of the gateway's DNS proposal, started once per connection.
    /// Cancelled with the connection, like the renewal timer above.
    gateway_dns_task: Arc<StdMutex<Option<tokio::task::JoinHandle<()>>>>,
    /// The trust requests of the mounted profile (§8.1.1), until it is
    /// disconnected or another connection starts.
    gateway_trust_task: Arc<StdMutex<Option<tokio::task::JoinHandle<()>>>>,
    /// Which connection may start or end the trust work: changed, under the
    /// lock of the slot above, each time it is stopped.
    trust_generation: Arc<AtomicU64>,
    /// Recoveries of expired identities in progress (§7.5).
    ///
    /// A separate map, for the same reason Astra keeps a separate store: a
    /// recovery reaches past a validity period, and an identifier from one
    /// must never resolve where an ordinary renewal is resumed. Absence
    /// carries the rule; a comparison would only describe it.
    recoveries: Arc<Mutex<std::collections::HashMap<String, InFlightRecovery>>>,
    /// Version of the application the engine runs in, for the About box.
    ///
    /// Passed in by the shell: a crate-level `CARGO_PKG_VERSION` here would
    /// report the engine's own version, not the one the user installed.
    app_version: &'static str,
    /// Where a `nomade` passphrase is asked for. Never read by the engine
    /// itself: the source answers with a buffer, used once and wiped.
    passphrases: Arc<dyn PassphraseSource>,
    /// Moves on every lock event. An unlock whose passphrase dialog was open
    /// while one landed compares the value it read before the dialog with the
    /// one it reads after, and refuses to keep the key when they differ.
    lock_generation: AtomicU64,
    /// The event queue of the UI session being served, when there is one. A
    /// lock event raises its consequences there: they reach the window the
    /// same way every other event does.
    session_events: StdMutex<Option<EventQueue>>,
    /// Test seam: runs just before the controller mounts a tunnel, to stage a
    /// lock that lands between the unlock and the mount.
    #[cfg(test)]
    before_mount: StdMutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Test seam: the sink of the last connection, to drive its transitions.
    #[cfg(test)]
    last_sink: StdMutex<Option<EventSink>>,
}

impl EngineService {
    /// Builds the engine's tunnel state on `paths`.
    ///
    /// Only the protected identity store is still resolved from the current
    /// user; the vault and the configuration live under `paths.vault`. A vault
    /// that cannot be read leaves an empty configuration and records why, for
    /// the messages that would otherwise blame the document. `app_version` is the shell's version,
    /// reported by the About box.
    pub fn open(
        paths: EnginePaths,
        backend: Arc<dyn VpnBackend>,
        log_path: Option<PathBuf>,
        app_version: &'static str,
        passphrases: Arc<dyn PassphraseSource>,
    ) -> Result<Arc<Self>, String> {
        // Before anything reads the vault: an existing vault in the per-user
        // folder is moved under the protected root first (F11, task 12).
        let relocation_failure = relocate_legacy_vault(&paths)?;
        Self::assemble(
            paths,
            backend,
            log_path,
            app_version,
            relocation_failure,
            passphrases,
        )
    }

    /// Builds the engine on a headless test vault (`orion --headless`).
    ///
    /// # Precondition
    ///
    /// The caller has already installed the process-wide test sealing with
    /// `identity_store::install_test_sealing(root.identity_key())` and the
    /// protected root with `protected_root::install(EnginePaths::under_test_vault(root.dir()))`.
    /// This function installs neither: several test vaults can then be opened
    /// in one process. Without the sealing, identities refuse to seal, which
    /// is the intended outcome on an uninstalled process.
    ///
    /// Unlike [`Self::open`], nothing is read from the user's configuration or
    /// per-user folder: every path lies under the test vault, no legacy vault is
    /// relocated, no local setting is read, and both waivers are fixed here.
    /// The posture reports no hardware backing.
    #[cfg(all(feature = "headless", not(windows)))]
    pub fn open_headless(
        root: &orion_core::vault::test_root::TestRoot,
        backend: Arc<dyn VpnBackend>,
        log_path: Option<PathBuf>,
        app_version: &'static str,
    ) -> Result<Arc<Self>, String> {
        let warning = "COFFRE DE TEST : aucune protection des secrets ; machine d'essai seulement";
        if root.is_ephemeral() {
            tracing::warn!("{warning}");
        } else {
            tracing::warn!("{warning} (coffre persistant : {})", root.dir().display());
        }
        Self::assemble_with(
            EnginePaths::under_test_vault(root.dir()),
            backend,
            log_path,
            app_version,
            Arc::new(orion_core::vault::UnavailablePassphraseSource),
            VaultChoice::Test(root.provider()),
        )
    }

    /// Builds the service once the legacy vault has been dealt with.
    ///
    /// `relocation_failure` is the message of a migration that failed: the
    /// store then refuses every root, and the message is what the screen shows.
    fn assemble(
        paths: EnginePaths,
        backend: Arc<dyn VpnBackend>,
        log_path: Option<PathBuf>,
        app_version: &'static str,
        relocation_failure: Option<String>,
        passphrases: Arc<dyn PassphraseSource>,
    ) -> Result<Arc<Self>, String> {
        Self::assemble_with(
            paths,
            backend,
            log_path,
            app_version,
            passphrases,
            VaultChoice::Platform { relocation_failure },
        )
    }

    /// Builds the service on the vault `choice` describes.
    fn assemble_with(
        paths: EnginePaths,
        backend: Arc<dyn VpnBackend>,
        log_path: Option<PathBuf>,
        app_version: &'static str,
        passphrases: Arc<dyn PassphraseSource>,
        choice: VaultChoice,
    ) -> Result<Arc<Self>, String> {
        // Only the platform's vault reads the local settings: a test vault
        // fixes its waivers itself, and says so in its own warning.
        let from_settings = matches!(choice, VaultChoice::Platform { .. });
        let controller = VpnController::new(backend);
        // The identities live under the protected root the shell established
        // (the engine's `paths`), never under a per-user directory of its own.
        let identities = paths.identities;
        let controller = controller.with_key_negotiation_identities(Arc::new(
            ProtectedIdentityStore::at(identities.clone()),
        ));
        let controller = Arc::new(controller);

        // Le stockage des profils passe par le coffre (ADR-006 §3) : `profiles.toml`
        // n'est plus qu'un format d'import. Hors Windows le fournisseur refuse, et
        // c'est le comportement spécifié — écrire la racine en clair offrirait une
        // protection que l'écran promettrait sans la rendre.
        let store_dir = paths.vault;

        // The interactive user's TPM key is a machine key, usable by
        // administrators and SYSTEM only. Without a SID (tests outside the
        // engine), the user scope is the only one available.
        let key_scope = orion_core::vault::windows::tpm::key_scope_for(paths.user_sid.as_deref());
        // In degraded (software) mode no TPM key is used: the slot name written to
        // the bootstrap is still informational, nothing reads it to pick a key.
        let key_slot = key_scope.key_name();

        let (root_provider, waived, bare_volume, relocation_refused) = match choice {
            VaultChoice::Platform { relocation_failure } => {
                // Le contournement matériel est un choix local, lu à chaque démarrage. Un
                // fichier illisible ne l'active jamais : appliquer la valeur permissive
                // parce qu'une lecture a échoué est la façon dont une dégradation arrive
                // sans que personne l'ait décidée.
                let (settings, complaint) = orion_core::vault::LocalSettings::load(&store_dir);
                if let Some(complaint) = complaint {
                    tracing::warn!(%complaint, "réglages locaux du coffre");
                }
                let waived = settings.danger_allow_software_keystore;
                let bare_volume = settings.danger_allow_unencrypted_volume;

                // After a failed migration the store refuses every root: creating one
                // here would orphan the legacy profiles, which are still the only copy.
                let refused = relocation_failure.is_some();
                let root_provider: Box<dyn orion_core::vault::RootKeyProvider> =
                    match relocation_failure {
                        Some(message) => {
                            Box::new(orion_core::vault::relocation::RefusedRoot::new(message))
                        }
                        None => Box::new(
                            orion_core::vault::windows::PlatformRootKeyProvider::new(
                                store_dir.join("device-root"),
                            )
                            .with_scope(key_scope)
                            .allowing_software_keystore(waived),
                        ),
                    };
                (root_provider, waived, bare_volume, refused)
            }
            #[cfg(all(feature = "headless", not(windows)))]
            VaultChoice::Test(root_provider) => (root_provider, true, true, false),
        };
        let store = Arc::new(
            orion_core::vault::ProfileStore::new(store_dir.clone(), root_provider)
                .with_key_slot(key_slot)
                .allowing_software_keystore(waived)
                .allowing_unencrypted_volume(bare_volume),
        );

        // Deux situations opposées, deux messages. Les confondre créditerait
        // l'opérateur d'une décision qu'il n'a pas prise, ou masquerait celle
        // qu'il a prise (ADR-006 §3). A test vault's waivers are its own, named
        // by its warning, not by the settings file.
        if waived && from_settings {
            // À **chaque** démarrage, pas seulement à l'activation : une
            // dégradation qui ne se rappelle plus finit par être oubliée.
            tracing::warn!(
                "SÉCURITÉ MATÉRIELLE DÉSACTIVÉE par danger_allow_software_keystore — \
                 la résistance à la copie inter-machine, au rollback matériel et à un \
                 administrateur de domaine détenant les clés DPAPI n'est plus assurée"
            );
        } else if !waived && !relocation_refused && !store.probe_hardware_root() {
            tracing::error!(
                "aucune racine matérielle sur ce poste et aucun contournement déclaré — \
                 Orion refuse de conserver des secrets. Poser \
                 `danger_allow_software_keystore = true` dans {} l'autorise \
                 explicitement, en retirant les garanties correspondantes",
                store_dir
                    .join(orion_core::vault::settings::SETTINGS_FILE)
                    .display()
            );
        }
        // Une configuration héritée est reprise dans le coffre avant tout usage, et
        // ses profils restent bloqués jusqu'à rotation de clé : le sceller ne
        // rappelle pas les copies déjà parties en sauvegarde.
        //
        // La migration est conditionnée au chiffrement du volume (ADR-006 §3) :
        // elle réécrit le secret ailleurs sur le même disque, et sur un volume nu
        // cela le recopie sans retirer l'ancien. Mieux vaut laisser le fichier
        // hérité en place, visible dans la posture, que produire une seconde copie
        // en croyant l'avoir protégée.
        if bare_volume && from_settings {
            // À chaque démarrage, comme pour le coffre logiciel : une dégradation
            // qui cesse de se rappeler finit par être oubliée.
            tracing::warn!(
                "CHIFFREMENT DE VOLUME NON EXIGÉ par danger_allow_unencrypted_volume — \
                 les anciens blocs disque, le fichier d'échange et celui d'hibernation ne sont \
                 pas couverts"
            );
        }
        if let Err(error) = store.may_write_secrets() {
            tracing::error!(
                %error,
                "migration du fichier hérité suspendue. `danger_allow_unencrypted_volume = true` \
                 dans {} l'autorise explicitement",
                store_dir
                    .join(orion_core::vault::settings::SETTINGS_FILE)
                    .display()
            );
        } else {
            match store.migrate_legacy() {
                Ok(report) if !report.migrated.is_empty() => tracing::warn!(
                    profils = ?report.rotation_required,
                    "profils repris du fichier en clair — rotation de clé obligatoire"
                ),
                Ok(_) => {}
                Err(error) => tracing::error!(%error, "migration du fichier hérité impossible"),
            }
        }
        Ok(Self::build(
            controller,
            store,
            identities,
            log_path,
            app_version,
            passphrases,
        ))
    }

    /// Builds the service around an open store, and reads its configuration.
    ///
    /// A vault that would not open leaves Orion running on an **empty** profile
    /// list, and every later message then reasons from that emptiness: an import
    /// reports that no key of this machine matches the admitted one, when the
    /// truth is that the machine's keys were never read. The cause is recorded
    /// so those messages can name it instead of blaming the document.
    fn build(
        controller: Arc<VpnController>,
        store: Arc<orion_core::vault::ProfileStore>,
        identities: PathBuf,
        log_path: Option<PathBuf>,
        app_version: &'static str,
        passphrases: Arc<dyn PassphraseSource>,
    ) -> Arc<Self> {
        let mut vault_error = None;
        let config = store.load().unwrap_or_else(|error| {
            tracing::error!(%error, "coffre illisible — aucun profil chargé");
            vault_error = Some(error.to_string());
            ClientConfig::default()
        });

        Arc::new(Self {
            controller,
            store,
            config: Arc::new(Mutex::new(config)),
            telemetry: Arc::new(TelemetryManager::default()),
            speedtest: Mutex::new(()),
            pending_imports: Arc::new(Mutex::new(std::collections::HashMap::new())),
            staged_key: Arc::new(Mutex::new(None)),
            staged_psk: Arc::new(Mutex::new(None)),
            handshake_poll: StdMutex::new(None),
            vault_error,
            log_path,
            identities,
            last_certificate_error: Arc::new(Mutex::new(std::collections::HashMap::new())),
            renewals: Arc::new(Mutex::new(std::collections::HashMap::new())),
            certificate_renewal_task: Arc::new(StdMutex::new(None)),
            recovery_replay_task: StdMutex::new(None),
            gateway_dns_task: Arc::new(StdMutex::new(None)),
            gateway_trust_task: Arc::new(StdMutex::new(None)),
            trust_generation: Arc::new(AtomicU64::new(0)),
            recoveries: Arc::new(Mutex::new(std::collections::HashMap::new())),
            app_version,
            passphrases,
            lock_generation: AtomicU64::new(0),
            session_events: StdMutex::new(None),
            #[cfg(test)]
            before_mount: StdMutex::new(None),
            #[cfg(test)]
            last_sink: StdMutex::new(None),
        })
    }

    /// A service on a store the test prepared: its lock watch, its root and
    /// its profiles are the test's to set.
    #[cfg(test)]
    pub(crate) fn on_store(
        store: Arc<orion_core::vault::ProfileStore>,
        backend: Arc<dyn VpnBackend>,
        identities: PathBuf,
        passphrases: Arc<dyn PassphraseSource>,
    ) -> Arc<Self> {
        let controller = VpnController::new(backend).with_key_negotiation_identities(Arc::new(
            ProtectedIdentityStore::at(identities.clone()),
        ));
        Self::build(
            Arc::new(controller),
            store,
            identities,
            None,
            "0.0.0-test",
            passphrases,
        )
    }
}

/// Moves an existing vault from the per-user folder into the protected root.
///
/// Returns the message to show when the migration failed, and the store must
/// then refuse every root. Only the account that owns the per-user folder can
/// read it: an elevated engine under another account leaves it alone. The
/// error is fatal for start-up: a thread still under the user's identity must
/// not carry on.
#[cfg(windows)]
fn relocate_legacy_vault(paths: &EnginePaths) -> Result<Option<String>, String> {
    use orion_core::vault::{relocation::failure_message, VaultError};

    let Some(user_sid) = paths.user_sid.as_deref() else {
        return Ok(None);
    };
    let token_sid = match crate::pipe::process_user_sid(std::process::id()) {
        Ok(sid) => sid,
        Err(cause) => {
            let error =
                VaultError::Relocation(format!("identité du processus illisible : {cause}"));
            tracing::error!(%error, "migration du coffre impossible");
            return Ok(Some(failure_message(&error)));
        }
    };
    if token_sid != user_sid {
        tracing::warn!(
            "l'ancien coffre appartient au compte de l'IHM, inaccessible au moteur élevé sous un autre compte"
        );
        return Ok(None);
    }
    match migrate_legacy_vault(paths, user_sid) {
        Ok((
            orion_core::vault::relocation::Relocation::Moved {
                profiles,
                identities,
            },
            cleanup,
        )) => {
            tracing::warn!(
                profils = profiles,
                identites = identities,
                "ancien coffre repris sous la racine protégée"
            );
            if clean_legacy_vault(cleanup, paths, user_sid)?.is_some() {
                delete_legacy_key();
            }
            Ok(None)
        }
        Ok((orion_core::vault::relocation::Relocation::AlreadyDone { .. }, cleanup)) => {
            if clean_legacy_vault(cleanup, paths, user_sid)?.is_some_and(|removed| removed > 0) {
                delete_legacy_key();
            }
            Ok(None)
        }
        Ok((orion_core::vault::relocation::Relocation::LegacyKept, _)) => {
            tracing::warn!(
                "un ancien coffre subsiste dans le dossier de l'utilisateur, non repris : il n'est ni lu ni supprimé"
            );
            Ok(None)
        }
        Ok(_) => Ok(None),
        Err(error) => {
            tracing::error!(%error, "migration du coffre impossible");
            Ok(Some(failure_message(&error)))
        }
    }
}

/// The legacy vault, moved to the machine key of `user_sid`, and the removal
/// planned for the old copies, which the caller runs as the user.
#[cfg(windows)]
fn migrate_legacy_vault(
    paths: &EnginePaths,
    user_sid: &str,
) -> Result<
    (
        orion_core::vault::relocation::Relocation,
        Option<orion_core::vault::relocation::LegacyCleanup>,
    ),
    orion_core::vault::VaultError,
> {
    use orion_core::vault::{
        relocation::{relocate, LegacyLayout},
        windows::{
            tpm::{key_scope_for, KeyScope},
            MachineTarget, PlatformRootKeyProvider,
        },
        LocalSettings,
    };

    let legacy = LegacyLayout::for_current_user()?;
    // The software-keystore choice is the legacy vault's own, read from where it
    // was written. The new vault gets the same file when it is copied.
    let (settings, complaint) = LocalSettings::load(&legacy.config_dir);
    if let Some(complaint) = complaint {
        tracing::warn!(%complaint, "réglages locaux de l'ancien coffre");
    }
    let waived = settings.danger_allow_software_keystore;
    let legacy_root = PlatformRootKeyProvider::new(legacy.config_dir.join("device-root"))
        .with_scope(KeyScope::User)
        .allowing_software_keystore(waived);
    let target = MachineTarget {
        scope: key_scope_for(Some(user_sid)),
        software_only: waived,
    };
    relocate(&legacy, paths, &legacy_root, &target)
}

/// Runs the planned removal under the user's identity. Returns how many entries
/// were removed, or `None` when the removal could not run: then nothing was
/// removed, and the old vault and the user's key stay where they are.
///
/// An error means the engine could not give its thread back its own identity,
/// and start-up must stop.
#[cfg(windows)]
fn clean_legacy_vault(
    cleanup: Option<orion_core::vault::relocation::LegacyCleanup>,
    paths: &EnginePaths,
    user_sid: &str,
) -> Result<Option<usize>, String> {
    use crate::legacy_cleanup::{run_as_user, CleanupError};

    let Some(cleanup) = cleanup else {
        return Ok(None);
    };
    let Some(ui_pid) = paths.user_process else {
        tracing::warn!(
            "ancien coffre conservé : processus de l'IHM inconnu, suppression impossible sans les droits de l'utilisateur"
        );
        return Ok(None);
    };
    match run_as_user(cleanup, ui_pid, user_sid) {
        Ok(removed) => {
            tracing::info!(
                entrees = removed,
                "ancien coffre nettoyé sous l'identité de l'utilisateur"
            );
            Ok(Some(removed))
        }
        Err(CleanupError::Unavailable(cause)) => {
            tracing::warn!(
                %cause,
                "ancien coffre conservé : suppression impossible sans les droits de l'utilisateur"
            );
            Ok(None)
        }
        Err(CleanupError::RevertFailed(cause)) => Err(format!(
            "identité du moteur non restaurée après le nettoyage de l'ancien coffre : {cause}"
        )),
    }
}

/// Removes the per-user TPM key once its vault has moved and its old copies
/// are gone. A failure is logged: the key is then only a leftover, and the new
/// vault does not use it.
#[cfg(windows)]
fn delete_legacy_key() {
    use orion_core::vault::windows::tpm::{delete_key, KeyScope};

    if let Err(error) = delete_key(&KeyScope::User) {
        tracing::warn!(%error, "clé TPM de l'ancien coffre non supprimée");
    }
}

/// Nothing moves off Windows: the vault stays where the client keeps it.
#[cfg(not(windows))]
fn relocate_legacy_vault(_paths: &EnginePaths) -> Result<Option<String>, String> {
    Ok(None)
}

/// One recovery in progress: the session that drives it, and its profile.
pub(crate) struct InFlightRecovery {
    pub session: orion_core::certificate_recovery::RecoverySession,
    pub settings: orion_core::KeyNegotiationSettings,
}

/// One renewal in progress: what drives it, and the state it writes into.
pub(crate) struct InFlightRenewal {
    pub session: orion_core::certificate_renewal::RenewalSession,
    pub store: orion_core::certificates::TrustStore,
    pub settings: orion_core::KeyNegotiationSettings,
    /// The approval request, once read and verified.
    ///
    /// Held between the read and the deposit so that what is signed is what
    /// was shown: a screen that displayed one manifest and then re-fetched
    /// before touching the key would be asking for a touch on something the
    /// user never saw.
    pub approval: Option<orion_core::certificate_approval::VerifiedApproval>,
}

/// A WireGuard key pair held between its creation and its save.
///
/// Never `Clone`, never `Serialize`: only [`StagedKey::public_key`] is meant to
/// leave this process, and it does so as a plain `String` the caller asks for
/// explicitly (ADR-006 §5).
pub struct StagedKey {
    pub private_key: SecretString,
    pub public_key: String,
}

/// A static PSK held between the moment it is typed and the save.
///
/// Nothing of it is meant to leave this process — not even a public half, for
/// there is none. The screen learns only that a value is waiting.
pub struct StagedPsk {
    pub value: SecretString,
}

#[async_trait::async_trait]
impl Engine for EngineService {
    async fn handle(
        &self,
        command: EngineCommand,
        events: &EventQueue,
    ) -> Result<EngineReply, String> {
        match command {
            EngineCommand::GetState => Ok(EngineReply::State(self.get_state())),
            EngineCommand::BackendKind => Ok(EngineReply::Backend(self.backend_kind().to_string())),
            EngineCommand::AdapterIsUp => Ok(EngineReply::Flag(self.adapter_is_up())),
            EngineCommand::AboutOrion => Ok(EngineReply::About(self.about_orion())),
            EngineCommand::KeyNegotiationSupport => {
                Ok(EngineReply::KeyNegotiation(self.key_negotiation_support()))
            }
            EngineCommand::RunSpeedTest { mode } => self
                .run_speed_test(mode, events)
                .await
                .map(EngineReply::SpeedTest),
            EngineCommand::Connect { name } => self
                .start_connection(events, name)
                .await
                .map(|()| EngineReply::Unit),
            EngineCommand::Disconnect => self
                .stop_connection(events.sink())
                .await
                .map(|()| EngineReply::Unit),
            EngineCommand::RenewPsk => self.renew_psk(events).await.map(|()| EngineReply::Unit),
            EngineCommand::GetConfig => self.get_config().await.map(EngineReply::Config),
            EngineCommand::ImportProfile {
                contents,
                file_name,
            } => self
                .import_profile(contents.expose(), &file_name)
                .await
                .map(EngineReply::Imported),
            EngineCommand::VaultPosture => self.vault_posture().map(EngineReply::VaultPosture),
            EngineCommand::AllowUnencryptedVolume => self
                .allow_unencrypted_volume()
                .map(EngineReply::VaultPosture),
            EngineCommand::SshCommand { name } => {
                self.ssh_command(name).await.map(EngineReply::SshCommand)
            }
            EngineCommand::ValidateProfile { draft } => {
                self.validate_profile(draft).await.map(EngineReply::Issues)
            }
            EngineCommand::GeneratePrivateKey => self
                .generate_private_key()
                .await
                .map(EngineReply::PublicKey),
            EngineCommand::AdoptPrivateKey { private_key } => self
                .adopt_private_key(private_key)
                .await
                .map(EngineReply::PublicKey),
            EngineCommand::DiscardStagedKey => {
                self.discard_staged_key().await.map(|()| EngineReply::Unit)
            }
            EngineCommand::AdoptPresharedKey { preshared_key } => self
                .adopt_preshared_key(preshared_key)
                .await
                .map(|()| EngineReply::Unit),
            EngineCommand::DiscardStagedPsk => {
                self.discard_staged_psk().await.map(|()| EngineReply::Unit)
            }
            EngineCommand::SaveProfile { draft } => {
                self.save_profile(draft).await.map(EngineReply::Config)
            }
            EngineCommand::MakeNomad { name } => {
                self.make_nomad(name).await.map(EngineReply::Config)
            }
            EngineCommand::ChangePassphrase { name } => {
                self.change_passphrase(name).await.map(EngineReply::Config)
            }
            EngineCommand::MakeService { name } => {
                self.make_service(name).await.map(EngineReply::Config)
            }
            EngineCommand::DeleteProfile { name } => self
                .delete_profile(name, events)
                .await
                .map(EngineReply::Config),
            EngineCommand::SelectProfile { name } => {
                self.select_profile(name).await.map(EngineReply::Config)
            }
            EngineCommand::PreviewEnrollmentInvitation { contents } => self
                .preview_enrollment_invitation(&contents)
                .map(EngineReply::InvitationPreview),
            EngineCommand::BeginEnrollment {
                invitation,
                confirmed_ca_fingerprint,
                requested_name,
            } => self
                .begin_enrollment(&invitation, &confirmed_ca_fingerprint, &requested_name)
                .map(EngineReply::EnrollmentStarted),
            EngineCommand::ListPendingEnrollments => self
                .list_pending_enrollments()
                .map(EngineReply::PendingEnrollments),
            EngineCommand::ExportPendingRequest { request_id } => self
                .export_pending_request(&request_id)
                .map(EngineReply::RequestFile),
            EngineCommand::DiscardPendingEnrollment { request_id } => self
                .discard_pending_enrollment(&request_id)
                .map(|()| EngineReply::Unit),
            EngineCommand::CertificateInventory { key_negotiation } => Ok(
                EngineReply::CertificateInventory(self.certificate_inventory(key_negotiation)),
            ),
            EngineCommand::CertificateOverview => self
                .certificate_overview()
                .await
                .map(EngineReply::CertificateOverview),
            EngineCommand::CertificateActions { key_negotiation } => Ok(
                EngineReply::CertificateActions(self.certificate_actions(key_negotiation)),
            ),
            EngineCommand::RunCertificateAction { name, action } => self
                .run_certificate_action(name, action)
                .await
                .map(EngineReply::ActionOutcome),
            EngineCommand::ResumeCertificateRecovery { operation_id } => self
                .resume_certificate_recovery(operation_id)
                .await
                .map(EngineReply::ActionOutcome),
            EngineCommand::LastCertificateError { name } => Ok(EngineReply::LastError(
                self.last_certificate_error(name).await,
            )),
            // Served by the transport before it reaches the engine.
            EngineCommand::Shutdown => Ok(EngineReply::Unit),
            EngineCommand::CertificateApprovalManifest { name } => self
                .certificate_approval_manifest(name)
                .await
                .map(EngineReply::ApprovalManifest),
            EngineCommand::CertificateApprovalMaterial { name } => self
                .certificate_approval_material(name)
                .await
                .map(|material| EngineReply::ApprovalMaterial(Box::new(material))),
            EngineCommand::SubmitCertificateApproval { name, approval } => self
                .submit_certificate_approval(name, approval.into_inner())
                .await
                .map(EngineReply::RenewalProgress),
        }
    }

    /// Disconnects and stops what the connection started. The event side is
    /// discarded: the UI that would have listened has gone. Idempotent.
    fn session_opened(&self, events: &EventQueue) {
        *self
            .session_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(events.clone());
        self.start_recovery_replay();
    }

    async fn teardown(&self) {
        self.stop_recovery_replay();
        self.session_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let discard: EventSink = Arc::new(|_| {});
        if let Err(error) = self.stop_connection(discard).await {
            tracing::warn!(%error, "déconnexion à la fermeture du moteur");
        }
    }
}

/// Manages the telemetry task's lifecycle (only one active at a time).
#[derive(Default)]
pub struct TelemetryManager {
    cancel: StdMutex<Option<watch::Sender<bool>>>,
}

impl TelemetryManager {
    /// Starts a telemetry loop toward `url`, cancelling any previous one.
    pub fn start(&self, url: String, sink: EventSink) {
        self.stop();
        let (tx, rx) = watch::channel(false);
        *self
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
        tokio::spawn(telemetry::run(url, sink, rx));
    }

    /// Cancels the current telemetry loop, if any.
    pub fn stop(&self) {
        if let Some(tx) = self
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
#[cfg(all(feature = "headless", not(windows)))]
mod headless_tests;
#[cfg(test)]
mod tests;
