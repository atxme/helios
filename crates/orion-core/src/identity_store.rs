//! Protected storage of the client key-negotiation identity.
//!
//! The identity is what proves, to the gateway, that this machine is the peer
//! it admitted: an X.509 client certificate for mTLS and an ML-DSA-65
//! certificate that signs the protocol transcript. Both come with a private
//! key, and those two keys are the most sensitive secrets Orion holds after
//! the WireGuard private key — with one difference that decides the design:
//! they are **issued by the operator**, so they travel once, from the
//! operator workstation to this machine.
//!
//! That single transfer is the whole point of this module. The bundle is
//! imported once, sealed to the machine's user account, and the plaintext
//! file is meant to be destroyed. From then on the VPN profile only carries
//! the *name* of the entry — never the material.
//!
//! # Windows: DPAPI, and why not the Credential Manager
//!
//! Sealing goes through DPAPI (`CryptProtectData`), scoped to the current
//! user and bound to an application-specific entropy value, so a blob copied
//! to another account — or read by another program of the same user that does
//! not know the entropy — cannot be opened.
//!
//! The Credential Manager would have been the obvious store, and it is the
//! wrong one here: it caps a credential blob at 2560 bytes, while an ML-DSA-65
//! private key alone is 4032 bytes. The identity would not fit, and splitting
//! it across entries would just rebuild a worse container.
//!
//! # Known limitation: Windows only
//!
//! On every other platform, [`seal`] and [`unseal`] fail with
//! [`IdentityStoreError::UnsupportedPlatform`]. This is deliberate: writing
//! these keys to a plain file on disk would look like it worked while
//! offering none of the protection the screen promises, and Orion's real
//! target is Windows. Unblocking Linux means wiring the Secret Service API
//! (`libsecret`), and macOS the Keychain — each with its own unlock
//! semantics, which is why neither is faked here.
//!
//! With the `headless` feature, a test sealing installed by
//! `install_test_sealing` answers instead, for `orion --headless` on a test
//! machine only. It protects nothing, and it is never part of a shipped build.

use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use aether::{secret::json::SecretJson, SecretString};
use anyhow::{Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Domain separation for the DPAPI entropy.
///
/// It ties a sealed blob to this use: another Helios secret sealed by the
/// same user cannot be opened by this code path, and vice versa.
#[cfg(windows)]
const SEAL_ENTROPY: &[u8] = b"helios-orion-key-negotiation-identity-v1";

/// Sealed file suffix. The extension is deliberately not `.json`: what is on
/// disk is a ciphertext, and nothing should invite opening it as text.
pub(crate) const SEALED_SUFFIX: &str = ".identity";

/// Version of the plaintext record sealed by the platform backend.
const IDENTITY_RECORD_FORMAT_VERSION: u16 = 1;

/// Bound on a sealed identity, checked before decrypting.
///
/// A legitimate bundle is around 10 KB — two certificates and two private
/// keys. The limit exists so a corrupted or substituted file cannot make the
/// client allocate on someone else's terms.
const MAX_SEALED_BYTES: usize = 256 * 1024;

/// Client identity as the operator hands it over, before sealing.
///
/// Everything is base64: the document that carries it is JSON, and these are
/// DER and raw byte strings. The two private halves are **secrets** — `Debug`
/// is masked so an import failure cannot spill them into a log.
/// Generic serialization is deliberately unavailable; use the bounded encoder
/// at the operator exchange boundary:
/// ```compile_fail
/// fn leak(bundle: &orion_core::ClientIdentityBundle) {
///     let _ = serde_json::to_string(bundle);
/// }
/// ```
#[derive(PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIdentityBundle {
    /// Entry name under which this identity is sealed. The VPN profile
    /// stores this name, and only this name.
    pub identity: String,
    /// Client leaf certificate first, then any intermediates (base64 DER).
    pub certificate_chain: Vec<String>,
    /// PKCS#8 client private key (base64 DER). **Secret.**
    pub private_key: SecretString,
    /// ML-DSA-65 client certificate (base64 JSON).
    pub pq_certificate: String,
    /// Raw ML-DSA-65 private key (base64). **Secret.**
    pub pq_private_key: SecretString,
}

/// Whether a retained identity may still be selected for service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviousIdentityPhase {
    NotYetAvailable,
    Available,
    Expired,
}

/// Public facts about the second protected slot. No certificate or key leaves
/// the store through this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousIdentityStatus {
    pub available_from: u64,
    pub available_until: u64,
    pub phase: PreviousIdentityPhase,
    /// True only while the previous bundle is actually being served.
    pub selected: bool,
}

/// One read of the protected record, for inventory callers that need both the
/// served certificates and the bounded previous-slot status.
pub struct IdentitySnapshot {
    pub served: ClientIdentityBundle,
    pub previous: Option<PreviousIdentityStatus>,
}

#[derive(PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousIdentitySlot {
    bundle: ClientIdentityBundle,
    available_from: u64,
    available_until: u64,
}

/// Non-secret tombstone kept after the outgoing private keys are destroyed.
/// It lets the UI distinguish an expired window from a profile that never had
/// a previous identity without retaining any credential material.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredIdentityWindow {
    available_from: u64,
    available_until: u64,
}

/// Plaintext format inside DPAPI. Active and previous move in one sealed file,
/// so replacing the served bundle cannot lose the only rollback copy.
#[derive(PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedIdentityRecord {
    format_version: u16,
    current: ClientIdentityBundle,
    previous: Option<PreviousIdentitySlot>,
    #[serde(default)]
    retired_previous: Option<RetiredIdentityWindow>,
    serve_previous: bool,
}

impl ProtectedIdentityRecord {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = SecretJson::new(MAX_SEALED_BYTES);
        out.append(b"{\"format_version\":")?;
        out.public(&self.format_version)?;
        out.append(b",\"current\":")?;
        self.current.encode_into(&mut out)?;
        out.append(b",\"previous\":")?;
        match &self.previous {
            Some(previous) => {
                out.append(b"{\"bundle\":")?;
                previous.bundle.encode_into(&mut out)?;
                out.append(b",\"available_from\":")?;
                out.public(&previous.available_from)?;
                out.append(b",\"available_until\":")?;
                out.public(&previous.available_until)?;
                out.append(b"}")?;
            }
            None => out.append(b"null")?,
        }
        out.append(b",\"retired_previous\":")?;
        out.public(&self.retired_previous)?;
        out.append(b",\"serve_previous\":")?;
        out.public(&self.serve_previous)?;
        out.append(b"}")?;
        Ok(out.finish())
    }

    fn new(current: ClientIdentityBundle) -> Self {
        Self {
            format_version: IDENTITY_RECORD_FORMAT_VERSION,
            current,
            previous: None,
            retired_previous: None,
            serve_previous: false,
        }
    }

    fn validate(&self, identity: &str) -> Result<()> {
        if self.format_version != IDENTITY_RECORD_FORMAT_VERSION {
            anyhow::bail!(
                "version d'identité protégée non prise en charge : {}",
                self.format_version
            );
        }
        self.current.validate()?;
        if self.current.identity.trim() != identity.trim() {
            anyhow::bail!("l'identité protégée ne correspond pas au nom demandé");
        }
        match &self.previous {
            Some(previous) => {
                previous.bundle.validate()?;
                if previous.bundle.identity.trim() != identity.trim() {
                    anyhow::bail!("l'identité précédente ne correspond pas au nom demandé");
                }
                if previous.available_from >= previous.available_until {
                    anyhow::bail!("la fenêtre de retour à l'identité précédente est vide");
                }
            }
            None if self.serve_previous => {
                anyhow::bail!("le magasin sélectionne une identité précédente absente");
            }
            None => {}
        }
        if let Some(retired) = self.retired_previous {
            if self.previous.is_some() {
                anyhow::bail!("une identité précédente active et son tombstone coexistent");
            }
            if retired.available_from >= retired.available_until {
                anyhow::bail!("la fenêtre retirée de l'identité précédente est vide");
            }
        }
        Ok(())
    }

    fn previous_status(&self, now_unix: u64) -> Option<PreviousIdentityStatus> {
        let (available_from, available_until, selectable) = if let Some(previous) = &self.previous {
            (previous.available_from, previous.available_until, true)
        } else {
            let retired = self.retired_previous?;
            (retired.available_from, retired.available_until, false)
        };
        let phase = if selectable {
            if now_unix < available_from {
                PreviousIdentityPhase::NotYetAvailable
            } else if now_unix < available_until {
                PreviousIdentityPhase::Available
            } else {
                PreviousIdentityPhase::Expired
            }
        } else {
            PreviousIdentityPhase::Expired
        };
        Some(PreviousIdentityStatus {
            available_from,
            available_until,
            phase,
            selected: selectable
                && self.serve_previous
                && phase == PreviousIdentityPhase::Available,
        })
    }

    fn served_at(&self, now_unix: u64) -> &ClientIdentityBundle {
        match (&self.previous, self.previous_status(now_unix)) {
            (Some(previous), Some(status))
                if self.serve_previous && status.phase == PreviousIdentityPhase::Available =>
            {
                &previous.bundle
            }
            _ => &self.current,
        }
    }

    fn promote(
        &mut self,
        candidate: ClientIdentityBundle,
        available_from: u64,
        available_until: u64,
    ) -> Result<bool> {
        if available_from >= available_until {
            anyhow::bail!("la fenêtre de retour à l'identité précédente est vide");
        }
        if self.current == candidate {
            let same_window = self.previous.as_ref().is_some_and(|previous| {
                previous.available_from == available_from
                    && previous.available_until == available_until
            });
            if !same_window {
                anyhow::bail!("le candidat est déjà actif sans la fenêtre précédente attendue");
            }
            return Ok(false);
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|previous| available_from < previous.available_until)
        {
            anyhow::bail!("une identité précédente non expirée occupe déjà le second slot");
        }
        let outgoing = std::mem::replace(&mut self.current, candidate);
        self.previous = Some(PreviousIdentitySlot {
            bundle: outgoing,
            available_from,
            available_until,
        });
        self.retired_previous = None;
        self.serve_previous = false;
        Ok(true)
    }

    fn select_previous(&mut self, now_unix: u64) -> Result<PreviousIdentityStatus> {
        let status = self
            .previous_status(now_unix)
            .ok_or_else(|| anyhow::anyhow!("aucune identité précédente n'est conservée"))?;
        if status.phase != PreviousIdentityPhase::Available {
            anyhow::bail!("l'identité précédente est hors de sa fenêtre de chevauchement");
        }
        self.serve_previous = true;
        Ok(PreviousIdentityStatus {
            selected: true,
            ..status
        })
    }

    fn retire_previous(&mut self, now_unix: u64) -> bool {
        let due = self
            .previous
            .as_ref()
            .is_some_and(|previous| now_unix >= previous.available_until);
        if due {
            self.retired_previous = self.previous.take().map(|previous| RetiredIdentityWindow {
                available_from: previous.available_from,
                available_until: previous.available_until,
            });
            self.serve_previous = false;
        }
        due
    }
}

impl std::fmt::Debug for ClientIdentityBundle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientIdentityBundle")
            .field("identity", &self.identity)
            .field("certificate_chain", &self.certificate_chain.len())
            .field("private_key", &"***")
            .field("pq_certificate", &self.pq_certificate.len())
            .field("pq_private_key", &"***")
            .finish()
    }
}

impl ClientIdentityBundle {
    /// Copies an identity for a separate owned protocol or protected slot.
    /// Every private-key copy stays explicit and is wiped on drop.
    pub fn duplicate(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            certificate_chain: self.certificate_chain.clone(),
            private_key: self.private_key.duplicate(),
            pq_certificate: self.pq_certificate.clone(),
            pq_private_key: self.pq_private_key.duplicate(),
        }
    }

    /// Encodes the operator exchange document without implementing `Serialize`.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut out = SecretJson::new(MAX_SEALED_BYTES);
        self.encode_into(&mut out)?;
        Ok(out.finish())
    }

    fn encode_into(&self, out: &mut SecretJson) -> Result<()> {
        out.append(b"{\"identity\":")?;
        out.public(&self.identity)?;
        out.append(b",\"certificate_chain\":")?;
        out.public(&self.certificate_chain)?;
        out.append(b",\"private_key\":")?;
        out.secret(&self.private_key)?;
        out.append(b",\"pq_certificate\":")?;
        out.public(&self.pq_certificate)?;
        out.append(b",\"pq_private_key\":")?;
        out.secret(&self.pq_private_key)?;
        out.append(b"}")?;
        Ok(())
    }

    /// Checks that the bundle is complete and decodable.
    ///
    /// Run **before** sealing: a bundle that only fails to decode at
    /// connection time would leave the user with a profile that looks
    /// imported and never connects.
    pub fn validate(&self) -> Result<()> {
        if self.identity.trim().is_empty() {
            anyhow::bail!("l'identité protégée doit porter un nom");
        }
        if self.certificate_chain.is_empty() {
            anyhow::bail!("la chaîne de certificats client est vide");
        }
        for certificate in &self.certificate_chain {
            decode(certificate, "certificat client")?;
        }
        let _private_key = Zeroizing::new(decode(self.private_key.expose(), "clé privée client")?);
        let pq_certificate = decode(&self.pq_certificate, "certificat PQ client")?;
        serde_json::from_slice::<serde_json::Value>(&pq_certificate)
            .context("le certificat PQ client n'est pas un document JSON")?;
        let _pq_private_key = Zeroizing::new(decode(
            self.pq_private_key.expose(),
            "clé privée PQ client",
        )?);
        Ok(())
    }
}

fn decode(value: &str, label: &str) -> Result<Vec<u8>> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .with_context(|| format!("{label} : encodage base64 illisible"))?;
    if bytes.is_empty() {
        anyhow::bail!("{label} : valeur vide");
    }
    Ok(bytes)
}

/// Failure modes of the protected store, kept distinct on purpose.
///
/// The user acts differently on each one: an absent identity means importing
/// the operator's bundle, a platform without a store means running Orion on
/// Windows, and a decryption failure means the blob belongs to another
/// account or another machine.
#[derive(Debug, thiserror::Error)]
pub enum IdentityStoreError {
    #[error(
        "aucune identité protégée nommée « {0} » sur ce poste — importer le fichier d'identité fourni par l'opérateur"
    )]
    NotFound(String),
    #[error(
        "le stockage protégé d'identité n'existe que sur Windows (DPAPI) ; sur cette plateforme, Orion refuse de conserver la clé privée du certificat en clair"
    )]
    UnsupportedPlatform,
    #[error("scellement de l'identité refusé par le système : {0}")]
    Seal(String),
    #[error(
        "l'identité protégée est illisible : elle a été scellée pour un autre compte ou une autre machine ({0})"
    )]
    Unseal(String),
}

/// Per-user protected store, backed by a sealed file.
///
/// Under Windows the directory sits in the protected root, whose access list
/// (administrators and SYSTEM only) is the barrier against the unelevated
/// programs of the account and against non-administrator accounts; the other
/// administrators of the machine can open it (spec §7 bis). DPAPI also binds
/// the ciphertext to the account that sealed it.
#[derive(Clone)]
pub struct ProtectedIdentityStore {
    directory: PathBuf,
}

/// Serializes every change of a sealed identity in this process: each reads the
/// record, then writes it whole, so two at once would lose one of them.
static CHANGES: Mutex<()> = Mutex::new(());

pub(crate) fn changing() -> MutexGuard<'static, ()> {
    // The guarded data is the file, written atomically: a panic leaves it whole.
    CHANGES.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProtectedIdentityStore {
    /// Store located in the installed protected root when one is established,
    /// else in the OS's standard per-user data directory.
    ///
    /// `ORION_IDENTITY_DIR` overrides both, in development builds only, for
    /// tests and for a developer who wants to inspect what was written.
    pub fn for_current_user() -> Result<Self> {
        crate::protected_root::select(
            crate::protected_root::path_override("ORION_IDENTITY_DIR", cfg!(debug_assertions)),
            crate::protected_root::installed().map(|paths| paths.identities.clone()),
            || {
                crate::protected_root::platform_dirs()
                    .map(|dirs| dirs.data_dir().join("identities"))
            },
        )
        .map(Self::at)
        .map_err(anyhow::Error::msg)
    }

    pub fn at(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// The directory the sealed identities are written to.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Path of a sealed identity.
    ///
    /// The name is reduced to ordinary characters, which at once removes
    /// separators, `..` and disguised extensions: an identity name comes from
    /// a document the operator wrote, and it must not be able to designate a
    /// file outside this directory.
    fn path_of(&self, identity: &str) -> Result<PathBuf> {
        let sanitized: String = identity
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(96)
            .collect();
        let sanitized = sanitized.trim_matches('.').to_string();
        if sanitized.is_empty() {
            anyhow::bail!("nom d'identité protégée inutilisable : « {identity} »");
        }
        Ok(self.directory.join(format!("{sanitized}{SEALED_SUFFIX}")))
    }

    /// Seals a bundle, replacing any identity of the same name.
    ///
    /// Replacement is the expected case — an identity is reissued when the
    /// certificate expires — and the write is atomic so a failure mid-way
    /// cannot leave a truncated blob where a valid one used to be.
    pub fn store(&self, bundle: &ClientIdentityBundle) -> Result<PathBuf> {
        bundle.validate()?;
        let _changing = changing();
        self.write_record(
            &bundle.identity,
            &ProtectedIdentityRecord::new(bundle.duplicate()),
        )
    }

    /// Opens a sealed identity.
    pub fn load(&self, identity: &str) -> Result<ClientIdentityBundle> {
        self.load_at(identity, unix_now()?)
    }

    /// Opens whichever bundle the local service selector names at this instant.
    pub fn load_at(&self, identity: &str, now_unix: u64) -> Result<ClientIdentityBundle> {
        Ok(self.snapshot_at(identity, now_unix)?.served)
    }

    /// Reads the served bundle and the bounded previous slot with one unseal.
    pub fn snapshot_at(&self, identity: &str, now_unix: u64) -> Result<IdentitySnapshot> {
        let record = self.read_record(identity)?;
        Ok(IdentitySnapshot {
            served: record.served_at(now_unix).duplicate(),
            previous: record.previous_status(now_unix),
        })
    }

    /// Replaces the served identity while retaining the outgoing one in the
    /// same sealed write for exactly the signed overlap window.
    pub(crate) fn promote_with_previous(
        &self,
        identity: &str,
        candidate: &ClientIdentityBundle,
        available_from: u64,
        available_until: u64,
    ) -> Result<bool> {
        let _changing = changing();
        let mut record = self.read_record(identity)?;
        let mut promoted = candidate.duplicate();
        promoted.identity = identity.trim().to_string();
        promoted.validate()?;
        if !record.promote(promoted, available_from, available_until)? {
            return Ok(false);
        }
        record.validate(identity)?;
        self.write_record(identity, &record)?;
        Ok(true)
    }

    /// Selects the outgoing bundle without changing either certificate state
    /// or generation counters.
    ///
    /// `validate` runs on the exact record that will be written. This lets the
    /// lifecycle compare both bundles with its authoritative active/next state
    /// before a restored or substituted file can move the service selector.
    pub(crate) fn select_previous<F>(
        &self,
        identity: &str,
        now_unix: u64,
        validate: F,
    ) -> Result<PreviousIdentityStatus>
    where
        F: FnOnce(&ClientIdentityBundle, &ClientIdentityBundle) -> Result<()>,
    {
        let _changing = changing();
        let mut record = self.read_record(identity)?;
        let previous = record
            .previous
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("aucune identité précédente n'est conservée"))?;
        validate(&record.current, &previous.bundle)?;
        let status = record.select_previous(now_unix)?;
        record.validate(identity)?;
        self.write_record(identity, &record)?;
        Ok(status)
    }

    /// Destroys an outgoing private identity once its overlap has ended.
    pub(crate) fn retire_previous(&self, identity: &str, now_unix: u64) -> Result<bool> {
        let _changing = changing();
        let mut record = self.read_record(identity)?;
        if !record.retire_previous(now_unix) {
            return Ok(false);
        }
        self.write_record(identity, &record)?;
        Ok(true)
    }

    fn read_record(&self, identity: &str) -> Result<ProtectedIdentityRecord> {
        let path = self.path_of(identity)?;
        let sealed =
            read_bounded(&path).map_err(|_| IdentityStoreError::NotFound(identity.to_string()))?;
        let plaintext = unseal(&sealed)?;
        let record = match serde_json::from_slice::<ProtectedIdentityRecord>(&plaintext) {
            Ok(record) => record,
            Err(record_error) => {
                // Compatibility with every identity sealed before the second
                // slot existed. A rewrite migrates it to the envelope; a read
                // never needs a destructive migration merely to connect.
                let bundle: ClientIdentityBundle = serde_json::from_slice(&plaintext).with_context(
                    || {
                        format!(
                            "l'identité descellée n'a ni le format courant ({record_error}) ni le format historique"
                        )
                    },
                )?;
                ProtectedIdentityRecord::new(bundle)
            }
        };
        record.validate(identity)?;
        Ok(record)
    }

    fn write_record(&self, identity: &str, record: &ProtectedIdentityRecord) -> Result<PathBuf> {
        record.validate(identity)?;
        let path = self.path_of(identity)?;
        let plaintext = record
            .encode()
            .context("encodage de l'identité avant scellement")?;
        let sealed = seal(&plaintext)?;
        anyhow::ensure!(
            sealed.len() <= MAX_SEALED_BYTES,
            "l'identité scellée dépasse la taille maximale"
        );

        aether::private_file::create_private_dir(&self.directory)
            .with_context(|| format!("création de {}", self.directory.display()))?;
        aether::private_file::write_private_atomic(&path, &sealed)
            .with_context(|| format!("remplacement atomique de {}", path.display()))?;
        Ok(path)
    }

    /// Seals an arbitrary record under `name`, beside the identities.
    ///
    /// For what must survive a restart under the same protection as an
    /// identity without being one — a pending enrollment holds three private
    /// keys before any certificate exists for them.
    pub(crate) fn seal_named(&self, name: &str, plaintext: &[u8]) -> Result<PathBuf> {
        let path = self.path_of(name)?;
        let sealed = seal(plaintext)?;
        anyhow::ensure!(
            sealed.len() <= MAX_SEALED_BYTES,
            "l'enregistrement scellé dépasse la taille maximale"
        );
        aether::private_file::create_private_dir(&self.directory)
            .with_context(|| format!("création de {}", self.directory.display()))?;
        aether::private_file::write_private_atomic(&path, &sealed)
            .with_context(|| format!("remplacement atomique de {}", path.display()))?;
        Ok(path)
    }

    /// Opens a record sealed by [`Self::seal_named`].
    ///
    /// Only an absent file is [`IdentityStoreError::NotFound`]: the enrollment
    /// completion reads that as "no pending request here", so a permission or
    /// disk error has to reach the user as itself.
    pub(crate) fn open_named(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let path = self.path_of(name)?;
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(IdentityStoreError::NotFound(name.to_string()).into());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("lecture de {}", path.display()));
            }
            Ok(_) => {}
        }
        unseal(&read_bounded(&path)?)
    }

    /// Removes a record sealed by [`Self::seal_named`]. Absent is not an error.
    pub(crate) fn remove_named(&self, name: &str) -> Result<()> {
        let path = self.path_of(name)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("suppression de {}", path.display())),
        }
    }

    /// Names of the sealed records starting with `prefix`, without decrypting.
    pub(crate) fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let entries = match std::fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("lecture de {}", self.directory.display()))
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry =
                entry.with_context(|| format!("lecture de {}", self.directory.display()))?;
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            let file_name = entry.file_name();
            if let Some(name) = file_name
                .to_str()
                .and_then(|name| name.strip_suffix(SEALED_SUFFIX))
                .filter(|name| name.starts_with(prefix))
            {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Is an identity of this name already sealed on this machine?
    ///
    /// Answers without decrypting: the screen needs to know whether the
    /// import still has to happen, and that question must not depend on the
    /// user's session being able to unseal.
    pub fn contains(&self, identity: &str) -> bool {
        self.path_of(identity)
            .is_ok_and(|path| std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file()))
    }
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .context("l'horloge système précède l'époque Unix")
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read as _;

    let file =
        std::fs::File::open(path).with_context(|| format!("ouverture de {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take((MAX_SEALED_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("lecture de {}", path.display()))?;
    if bytes.len() > MAX_SEALED_BYTES {
        anyhow::bail!(
            "identité scellée anormalement volumineuse : {}",
            path.display()
        );
    }
    Ok(bytes)
}

// ─── Platform sealing ────────────────────────────────────────────────────────

/// Seals bytes for the current user.
#[cfg(windows)]
pub fn seal(plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut input = dpapi::DataBlob::over(plaintext).map_err(IdentityStoreError::Seal)?;
    let mut entropy = dpapi::DataBlob::over(SEAL_ENTROPY).map_err(IdentityStoreError::Seal)?;
    let mut output = dpapi::DataBlob::empty();
    // SAFETY: both input blobs point at live slices for the duration of the
    // call, which only reads them; the optional pointers are null; `output` is
    // a valid out-blob.
    let ok = unsafe {
        dpapi::CryptProtectData(
            &mut input,
            std::ptr::null(),
            &mut entropy,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dpapi::CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(IdentityStoreError::Seal(dpapi::last_error()).into());
    }
    // SAFETY: the call succeeded, so `output` was filled in by DPAPI, and it
    // is taken (copied and freed) exactly once.
    Ok(unsafe { output.take() })
}

/// Opens bytes sealed by [`seal`] on this machine, for this user.
#[cfg(windows)]
pub fn unseal(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut input = dpapi::DataBlob::over(sealed).map_err(IdentityStoreError::Unseal)?;
    let mut entropy = dpapi::DataBlob::over(SEAL_ENTROPY).map_err(IdentityStoreError::Unseal)?;
    let mut output = dpapi::DataBlob::empty();
    // SAFETY: both input blobs point at live slices for the duration of the
    // call, which only reads them; the optional pointers are null; `output` is
    // a valid out-blob.
    let ok = unsafe {
        dpapi::CryptUnprotectData(
            &mut input,
            std::ptr::null_mut(),
            &mut entropy,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dpapi::CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(IdentityStoreError::Unseal(dpapi::last_error()).into());
    }
    // SAFETY: the call succeeded, so `output` was filled in by DPAPI, and it
    // is taken (copied and freed) exactly once.
    Ok(Zeroizing::new(unsafe { output.take() }))
}

#[cfg(all(not(windows), not(feature = "headless")))]
pub fn seal(_plaintext: &[u8]) -> Result<Vec<u8>> {
    Err(IdentityStoreError::UnsupportedPlatform.into())
}

#[cfg(all(not(windows), not(feature = "headless")))]
pub fn unseal(_sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Err(IdentityStoreError::UnsupportedPlatform.into())
}

/// Domain of the test sealing. Another use of the vault cannot open these
/// blobs, and these blobs cannot open another use.
#[cfg(all(feature = "headless", not(windows)))]
const TEST_SEAL_DOMAIN: &str = "orion-headless-identity-v1";

/// Key of the test sealing, installed once for this process.
#[cfg(all(feature = "headless", not(windows)))]
static TEST_SEALING: std::sync::OnceLock<Zeroizing<[u8; 32]>> = std::sync::OnceLock::new();

/// Installs the key of the test sealing for this process (`orion --headless`).
///
/// Once per process: a second key would make every blob sealed under the
/// first unreadable, so it is refused.
#[cfg(all(feature = "headless", not(windows)))]
pub fn install_test_sealing(key: Zeroizing<[u8; 32]>) -> Result<(), String> {
    TEST_SEALING
        .set(key)
        .map_err(|_| "scellement de test déjà installé pour ce processus".to_string())
}

#[cfg(all(feature = "headless", not(windows)))]
fn sealing_key() -> Option<&'static [u8; 32]> {
    TEST_SEALING.get().map(|key| &**key)
}

/// Seals under `key` with the test domain.
#[cfg(all(feature = "headless", not(windows)))]
fn seal_with(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    aether_vault::seal(
        TEST_SEAL_DOMAIN,
        &aether_vault::Context::new(),
        &aether_vault::Unlock::Key(key),
        plaintext,
    )
    .context("scellement de test refusé")
}

/// Opens a blob sealed by [`seal_with`] under the same `key`.
#[cfg(all(feature = "headless", not(windows)))]
fn unseal_with(key: &[u8; 32], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    aether_vault::open(
        TEST_SEAL_DOMAIN,
        &aether_vault::Context::new(),
        &aether_vault::Unlock::Key(key),
        sealed,
    )
    .context("ouverture de test refusée")
}

/// The decision behind [`seal`]: the test sealing when a key is installed,
/// and the platform refusal otherwise, unchanged from a build without the
/// feature.
#[cfg(all(feature = "headless", not(windows)))]
fn seal_via(key: Option<&[u8; 32]>, plaintext: &[u8]) -> Result<Vec<u8>> {
    match key {
        Some(key) => seal_with(key, plaintext),
        None => Err(IdentityStoreError::UnsupportedPlatform.into()),
    }
}

/// The decision behind [`unseal`], as [`seal_via`] is for [`seal`].
#[cfg(all(feature = "headless", not(windows)))]
fn unseal_via(key: Option<&[u8; 32]>, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match key {
        Some(key) => unseal_with(key, sealed),
        None => Err(IdentityStoreError::UnsupportedPlatform.into()),
    }
}

/// Seals bytes with the test sealing installed by [`install_test_sealing`].
#[cfg(all(feature = "headless", not(windows)))]
pub fn seal(plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_via(sealing_key(), plaintext)
}

/// Opens bytes sealed by [`seal`] in this process.
#[cfg(all(feature = "headless", not(windows)))]
pub fn unseal(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    unseal_via(sealing_key(), sealed)
}

/// Minimal DPAPI bindings.
///
/// Declared here rather than pulled from `windows-sys`: three stable Win32
/// entry points do not justify a generated dependency, and the ABI of
/// `CryptProtectData` has not moved since Windows 2000. Keeping them local
/// also keeps the `unsafe` surface visible in one screen.
#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;

    /// Do not raise any UI: Orion may be running without an interactive
    /// desktop, and a blocked prompt would look like a hang.
    pub const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    pub struct DataBlob {
        pub cb_data: u32,
        pub pb_data: *mut u8,
    }

    impl DataBlob {
        /// Borrows a slice. The blob must not outlive it.
        ///
        /// Refuses a slice whose length does not fit the `u32` DPAPI counts in.
        pub fn over(bytes: &[u8]) -> Result<Self, String> {
            let cb_data =
                u32::try_from(bytes.len()).map_err(|_| "data too long for DPAPI".to_string())?;
            Ok(Self {
                cb_data,
                pb_data: bytes.as_ptr() as *mut u8,
            })
        }

        pub fn empty() -> Self {
            Self {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            }
        }

        /// Copies the DPAPI-allocated buffer out and frees it.
        ///
        /// # Safety
        /// Only valid on a blob a successful DPAPI call has filled in.
        pub unsafe fn take(&mut self) -> Vec<u8> {
            if self.pb_data.is_null() {
                return Vec::new();
            }
            // SAFETY: on a blob DPAPI filled in, `pb_data` holds `cb_data`
            // readable bytes, checked non-null above.
            let bytes =
                unsafe { std::slice::from_raw_parts(self.pb_data, self.cb_data as usize) }.to_vec();
            // SAFETY: the buffer was allocated by DPAPI with LocalAlloc and is
            // freed once; the pointer is cleared right below.
            unsafe { LocalFree(self.pb_data.cast::<c_void>()) };
            self.pb_data = std::ptr::null_mut();
            self.cb_data = 0;
            bytes
        }
    }

    pub fn last_error() -> String {
        // SAFETY: no arguments, no allocation, always callable.
        format!("code {}", unsafe { GetLastError() })
    }

    // Win32 names are imposed by the ABI: renaming them to snake_case would
    // simply fail to link.
    #[allow(
        non_snake_case,
        reason = "the Win32 entry point names are fixed by the ABI"
    )]
    #[link(name = "crypt32")]
    extern "system" {
        pub fn CryptProtectData(
            data_in: *mut DataBlob,
            description: *const u16,
            optional_entropy: *mut DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;

        pub fn CryptUnprotectData(
            data_in: *mut DataBlob,
            description: *mut *mut u16,
            optional_entropy: *mut DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[allow(
        non_snake_case,
        reason = "the Win32 entry point names are fixed by the ABI"
    )]
    #[link(name = "kernel32")]
    extern "system" {
        pub fn LocalFree(mem: *mut c_void) -> *mut c_void;
        pub fn GetLastError() -> u32;
    }
}

#[cfg(test)]
mod tests;
