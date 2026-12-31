//! Table chiffrée des PSK statiques ([ADR-006](../../../docs/adr/ADR-006-SECRETS-AU-REPOS.md) §4).
//!
//! # Two kinds of PSK, one of which never reaches a disk
//!
//! A **negotiated** PSK is derived from ML-KEM on every connection and stays in
//! memory: nothing here concerns it. A **static** PSK is shared out of band,
//! never rotates, and has to survive a restart — so it must be persisted, and
//! `network.toml` is the one place it must never be.
//!
//! # Why the key comes from the WireGuard identity, not from the TPM secret
//!
//! Sealing this table under the general TPM secret would look natural and be
//! wrong: that secret is **regenerated** on some PCR changes, and the escrow
//! restores only the WireGuard identity. The table would then be permanently
//! unreadable while the gateway itself recovered fine — the worst shape of
//! failure, because everything else would appear to work.
//!
//! The key is therefore derived from the 32 bytes of the gateway's WireGuard
//! private key, with a fresh salt and `info = "helios/static-psk-map/v1"`. The
//! table survives a resealing **if and only if** the identity survives or is
//! restored, which is exactly the property an operator can reason about.
//!
//! This widens nothing: compromising the gateway identity already compromises
//! the authentication of every tunnel. The domain separation stops that key
//! from being usable anywhere else.
//!
//! # Binding to the peers it describes
//!
//! The object context carries the gateway's public key and a canonical
//! fingerprint of the peer table. A blob from another gateway therefore does
//! not open, and neither does one whose peer set has changed — the second is
//! the case that matters: a PSK must stay attached to the exact public key it
//! was agreed with, never slide onto a peer admitted later.
//!
//! # Binding to the admission
//!
//! A public key can be removed and admitted again, so each entry also names the
//! admission it belongs to ([`Admission`]). An entry of another admission is
//! never given to the peer, and never deleted at start either: the file may be
//! an old backup, and nothing could give the PSK back.

use std::collections::BTreeMap;
use std::sync::Arc;

use aether::{file_lock::FileLock, SecretString};
use helios_api::BlockedPsks;
use helios_tpm::Context;
use helios_wireguard::{InterfaceConfig, PeerConfig, PeerStatus, WireguardBackend};
use zeroize::Zeroizing;

/// Vault domain of the table (ADR-006 §2).
const DOMAIN: &str = "helios.peer.static-psk-map";

/// HKDF label separating this derivation from every other use of the identity.
const INFO: &[u8] = b"helios/static-psk-map/v1";

/// Table encoding version. Any value but this one and [`UNBOUND_VERSION`] is
/// refused, never guessed.
const TABLE_VERSION: u8 = 2;

/// The encoding whose entries named no admission: still read, never written.
const UNBOUND_VERSION: u8 = 1;

/// Bound on a decoded table, checked before allocation. Every table the former
/// version could hold still fits, each entry having grown by 33 bytes.
const MAX_TABLE_BYTES: usize = 96 * 1024;

/// Longest single field.
const MAX_FIELD_BYTES: usize = 4 * 1024;

/// Where the table lives, beside the identity it is derived from.
const TABLE_PATH: &str = "/var/lib/helios/static-psk.hvlt";

/// Production location, overridable by `HELIOS_IDENTITY_DIR` like the other
/// identity files, so a test can exercise the real paths.
pub fn default_path() -> std::path::PathBuf {
    match std::env::var_os("HELIOS_IDENTITY_DIR") {
        Some(directory) => std::path::Path::new(&directory).join("static-psk.hvlt"),
        None => std::path::PathBuf::from(TABLE_PATH),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StaticPskError {
    #[error("identité WireGuard de la gateway inutilisable : {0}")]
    Identity(String),
    #[error("table des PSK statiques illisible : {0}")]
    Encoding(String),
    #[error(
        "table des PSK statiques indéchiffrable sous l'identité courante — l'identité a changé \
         sans que la table soit ré-enveloppée. Les pairs concernés restent désactivés jusqu'à \
         rotation de leur PSK ; aucun démarrage sans PSK n'est autorisé"
    )]
    Undecipherable,
    #[error("{path} : {cause}")]
    Io { path: String, cause: String },
    /// No blocking key could be drawn: the start must stop, or a peer would be
    /// posed without the PSK it is refused.
    #[error("drawing a blocking key: {0}")]
    BlockingKey(String),
}

/// One admission of a peer: a digest of its admission identifier and pins.
type Admission = [u8; 32];

fn admission_of(peer: &aether::WgPeer) -> Admission {
    let mut input = Vec::new();
    for field in [
        &peer.admission_id,
        &peer.key_negotiation_certificate_sha256,
        &peer.key_negotiation_pq_certificate_sha256,
    ] {
        // Presence and length first: no two peers share an input. Validated
        // fields are at most 64 bytes long.
        let value = field.as_deref();
        input.push(u8::from(value.is_some()));
        let value = value.unwrap_or_default();
        input.extend_from_slice(&(value.len() as u64).to_be_bytes());
        input.extend_from_slice(value.as_bytes());
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

struct Entry {
    psk: SecretString,
    /// `None`: written before entries named their admission.
    admission: Option<Admission>,
}

impl Entry {
    /// Whether this entry belongs to `peer` as it is admitted now. An unbound
    /// one predates the identifiers: a peer that has one was admitted since.
    fn belongs_to(&self, peer: &aether::WgPeer) -> bool {
        match &self.admission {
            Some(admission) => *admission == admission_of(peer),
            None => peer.admission_id.is_none(),
        }
    }
}

/// Peer public key → static PSK, and the admission it belongs to.
///
/// `BTreeMap` rather than `HashMap`: the fingerprint below must be canonical,
/// and an iteration order that depends on hashing would make it differ between
/// two runs holding the same peers.
#[derive(Default)]
pub struct StaticPskMap(BTreeMap<String, Entry>);

/// Prints how many peers, never a PSK.
///
/// A derived `Debug` would put every static secret into the first log line
/// that formats the map — the leak ADR-006 §5 puts on the **type** rather than
/// on discipline. The peer count is not a secret: `network.toml` lists the
/// peers in the clear.
impl std::fmt::Debug for StaticPskMap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StaticPskMap")
            .field("peers", &self.0.len())
            .field("psks", &"***")
            .finish()
    }
}

impl StaticPskMap {
    pub fn get(&self, public_key: &str) -> Option<&SecretString> {
        self.0.get(public_key).map(|entry| &entry.psk)
    }

    /// An entry that names no admission, as the former version wrote them.
    #[cfg(test)]
    pub fn insert(&mut self, public_key: impl Into<String>, psk: SecretString) {
        self.0.insert(
            public_key.into(),
            Entry {
                psk,
                admission: None,
            },
        );
    }

    /// Records `psk` for the present admission of `peer`.
    pub fn insert_for(&mut self, peer: &aether::WgPeer, psk: SecretString) {
        self.0.insert(
            peer.public_key.clone(),
            Entry {
                psk,
                admission: Some(admission_of(peer)),
            },
        );
    }

    /// Binds the unbound entries of `peers` to their present admission, and
    /// tells whether there was one.
    fn bind(&mut self, peers: &[aether::WgPeer]) -> bool {
        let mut bound = false;
        for peer in peers {
            if let Some(entry) = self.0.get_mut(&peer.public_key) {
                if entry.admission.is_none() && entry.belongs_to(peer) {
                    entry.admission = Some(admission_of(peer));
                    bound = true;
                }
            }
        }
        bound
    }

    #[cfg(test)]
    pub fn remove(&mut self, public_key: &str) -> bool {
        self.0.remove(public_key).is_some()
    }

    /// Drops every entry whose public key `keep` rejects, and names them.
    fn retain(&mut self, keep: impl Fn(&str) -> bool) -> Vec<String> {
        let dropped: Vec<String> = self
            .0
            .keys()
            .filter(|public_key| !keep(public_key))
            .cloned()
            .collect();
        for public_key in &dropped {
            self.0.remove(public_key);
        }
        dropped
    }

    pub fn peers(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Canonical fingerprint of the peer set — public keys only, never a PSK.
    ///
    /// It goes into the object context, so a table cannot be opened after its
    /// peer set has changed. Each key is length-prefixed: without that,
    /// `["ab", "c"]` and `["a", "bc"]` would hash identically and two different
    /// peer sets would share a context.
    fn fingerprint(&self) -> Result<[u8; 32], StaticPskError> {
        let mut input = Vec::new();
        for public_key in self.0.keys() {
            let length = u32::try_from(public_key.len())
                .map_err(|_| StaticPskError::Encoding("clé publique trop longue".into()))?;
            input.extend_from_slice(&length.to_be_bytes());
            input.extend_from_slice(public_key.as_bytes());
        }
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        Ok(out)
    }

    /// The table under the form `network.toml` peers are read in. An earlier
    /// daemon sealed a key as the file spelt it, hexadecimal included. Of two
    /// spellings of one key, the canonical entry wins.
    fn under_canonical_keys(self) -> Self {
        let mut map = BTreeMap::new();
        for (written, psk) in self.0 {
            let public_key = aether::wg::canonical_key(&written);
            if public_key == written {
                map.insert(public_key, psk);
            } else {
                map.entry(public_key).or_insert(psk);
            }
        }
        Self(map)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, StaticPskError> {
        let mut out = Zeroizing::new(Vec::with_capacity(256));
        out.push(TABLE_VERSION);
        let count = u16::try_from(self.0.len())
            .map_err(|_| StaticPskError::Encoding("trop de pairs".into()))?;
        out.extend_from_slice(&count.to_be_bytes());
        for (public_key, entry) in &self.0 {
            put(&mut out, public_key.as_bytes())?;
            put(&mut out, entry.psk.expose().as_bytes())?;
            match &entry.admission {
                None => out.push(0),
                Some(admission) => {
                    out.push(1);
                    out.extend_from_slice(admission);
                }
            }
        }
        if out.len() > MAX_TABLE_BYTES {
            return Err(StaticPskError::Encoding(format!(
                "table de {} octets au-delà de la borne",
                out.len()
            )));
        }
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, StaticPskError> {
        if bytes.len() > MAX_TABLE_BYTES {
            return Err(StaticPskError::Encoding("table au-delà de la borne".into()));
        }
        let mut at = 0usize;
        let mut take = |count: usize| -> Result<&[u8], StaticPskError> {
            let end = at
                .checked_add(count)
                .ok_or_else(|| StaticPskError::Encoding("débordement de longueur".into()))?;
            let slice = bytes.get(at..end).ok_or_else(|| {
                StaticPskError::Encoding(format!(
                    "table tronquée : {count} octets attendus à l'offset {at}"
                ))
            })?;
            at = end;
            Ok(slice)
        };

        let bound = match take(1)? {
            [TABLE_VERSION] => true,
            [UNBOUND_VERSION] => false,
            _ => return Err(StaticPskError::Encoding("version inconnue".into())),
        };
        let count = u16::from_be_bytes(
            take(2)?
                .try_into()
                .map_err(|_| StaticPskError::Encoding("compteur illisible".into()))?,
        ) as usize;

        let mut map = BTreeMap::new();
        for _ in 0..count {
            let public_key = text(&mut take)?;
            let psk = SecretString::new(text(&mut take)?);
            let admission = if bound { admission(&mut take)? } else { None };
            map.insert(public_key, Entry { psk, admission });
        }
        if at != bytes.len() {
            return Err(StaticPskError::Encoding("octets excédentaires".into()));
        }
        Ok(Self(map))
    }
}

fn put(out: &mut Vec<u8>, value: &[u8]) -> Result<(), StaticPskError> {
    if value.len() > MAX_FIELD_BYTES {
        return Err(StaticPskError::Encoding("champ trop long".into()));
    }
    let length = u32::try_from(value.len())
        .map_err(|_| StaticPskError::Encoding("champ trop long".into()))?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn text<'a>(
    take: &mut impl FnMut(usize) -> Result<&'a [u8], StaticPskError>,
) -> Result<String, StaticPskError> {
    let length = u32::from_be_bytes(
        take(4)?
            .try_into()
            .map_err(|_| StaticPskError::Encoding("longueur illisible".into()))?,
    ) as usize;
    if length > MAX_FIELD_BYTES {
        return Err(StaticPskError::Encoding("champ déclaré trop long".into()));
    }
    String::from_utf8(take(length)?.to_vec())
        .map_err(|_| StaticPskError::Encoding("champ non UTF-8".into()))
}

fn admission<'a>(
    take: &mut impl FnMut(usize) -> Result<&'a [u8], StaticPskError>,
) -> Result<Option<Admission>, StaticPskError> {
    match take(1)? {
        [0] => Ok(None),
        [1] => take(32)?
            .try_into()
            .map(Some)
            .map_err(|_| StaticPskError::Encoding("admission illisible".into())),
        _ => Err(StaticPskError::Encoding("admission illisible".into())),
    }
}

/// Input keying material: the raw 32 bytes of the gateway's private key.
///
/// Decoded from base64 rather than hashed from the text form, so the
/// derivation is bound to the key itself and not to one of its encodings.
fn identity_material(gateway_private_key: &str) -> Result<Zeroizing<Vec<u8>>, StaticPskError> {
    use base64::Engine as _;

    let raw = base64::engine::general_purpose::STANDARD
        .decode(gateway_private_key.trim())
        .map_err(|_| {
            StaticPskError::Identity(format!(
                "base64 illisible : encodage invalide, {} caractères",
                gateway_private_key.chars().count()
            ))
        })?;
    if raw.len() != 32 {
        return Err(StaticPskError::Identity(format!(
            "{} octets au lieu de 32",
            raw.len()
        )));
    }
    Ok(Zeroizing::new(raw))
}

fn context_for(gateway_private_key: &str, map: &StaticPskMap) -> Result<Context, StaticPskError> {
    let public = aether::wg::public_from_private(gateway_private_key)
        .map_err(|e| StaticPskError::Identity(format!("clé publique indérivable : {e}")))?;
    Ok(Context::new()
        .field("gateway_public_key", public.as_bytes())
        .field("peer_table", &map.fingerprint()?))
}

/// The lock of the table ([`aether::file_lock`]). Every writer holds it from
/// the read its write is built from to the write: the functions that write take
/// it as their proof. Blocks for at most [`aether::file_lock::LOCK_WAIT`]; a
/// read alone needs none.
pub fn lock(path: &std::path::Path) -> Result<FileLock, StaticPskError> {
    FileLock::acquire(path).map_err(|e| StaticPskError::Io {
        path: path.display().to_string(),
        cause: e.to_string(),
    })
}

/// [`lock`], waited for on a blocking thread.
pub async fn lock_off_the_runtime(path: std::path::PathBuf) -> Result<FileLock, StaticPskError> {
    let shown = path.display().to_string();
    tokio::task::spawn_blocking(move || lock(&path))
        .await
        .map_err(|e| StaticPskError::Io {
            path: shown,
            cause: e.to_string(),
        })?
}

/// Whether there is anything a writer could drop a peer from.
pub fn exists(path: &std::path::Path) -> bool {
    path.exists() || staged_path(path).exists()
}

/// Seals the table under the gateway identity. The caller holds [`lock`].
pub fn store(
    path: &std::path::Path,
    gateway_private_key: &str,
    map: &StaticPskMap,
) -> Result<(), StaticPskError> {
    let ikm = identity_material(gateway_private_key)?;
    let context = context_for(gateway_private_key, map)?;
    let blob = aether_vault::seal(
        DOMAIN,
        &context,
        &aether_vault::Unlock::Derived {
            ikm: &ikm,
            info: INFO,
        },
        &map.encode()?,
    )
    .map_err(|e| StaticPskError::Encoding(e.to_string()))?;

    if let Some(parent) = path.parent() {
        aether::private_file::create_private_dir(parent).map_err(|e| StaticPskError::Io {
            path: parent.display().to_string(),
            cause: e.to_string(),
        })?;
    }
    aether::private_file::write_private_atomic(path, &blob).map_err(|e| StaticPskError::Io {
        path: path.display().to_string(),
        cause: e.to_string(),
    })
}

/// Opens the table sealed under the gateway identity.
///
/// An absent file is an empty table, not an error: a gateway with no static
/// peer has nothing to store, and treating that as a failure would block
/// startup on a perfectly ordinary configuration.
pub fn load(
    path: &std::path::Path,
    gateway_private_key: &str,
) -> Result<StaticPskMap, StaticPskError> {
    if !path.exists() {
        return Ok(StaticPskMap::default());
    }
    let ikm = identity_material(gateway_private_key)?;
    // Bounded on the metadata **before** the allocation, not after: ADR-006 §2
    // is explicit that a `std::fs::read` followed by a length check is not the
    // rule being asked for. The table is read at every start, from a path a
    // local attacker can replace with a sparse file.
    let blob = aether_vault::read_file_bounded(path).map_err(|e| StaticPskError::Io {
        path: path.display().to_string(),
        cause: e.to_string(),
    })?;

    // The context carries the peer-set fingerprint, which cannot be known
    // before decoding. It is read from the blob and handed straight back, so
    // the AEAD is what authenticates it — then checked against what the
    // decoded table actually contains.
    let declared =
        aether_vault::peek_context(&blob).map_err(|e| StaticPskError::Encoding(e.to_string()))?;
    let plaintext = aether_vault::open(
        DOMAIN,
        &Context::from_encoded(declared.clone()),
        &aether_vault::Unlock::Derived {
            ikm: &ikm,
            info: INFO,
        },
        &blob,
    )
    .map_err(|error| match error {
        aether_vault::VaultError::Undecipherable => StaticPskError::Undecipherable,
        other => StaticPskError::Encoding(other.to_string()),
    })?;

    let map = StaticPskMap::decode(&plaintext)?;
    // Recomputed from the decoded table: a context that decrypts but describes
    // another peer set would mean a PSK slid onto a peer it was never agreed
    // with.
    if context_for(gateway_private_key, &map)?.as_bytes() != declared {
        return Err(StaticPskError::Encoding(
            "le contexte ne décrit pas la table qu'il scelle".into(),
        ));
    }
    // After the context check, which covers the keys as they were sealed.
    Ok(map.under_canonical_keys())
}

/// Where a rotation writes the re-wrapped table, beside the table.
fn staged_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".next");
    name.into()
}

/// First half of an identity rotation: writes the table, re-wrapped under the
/// new identity, **beside** the table, which stays readable under the old one.
/// The caller then publishes the identity and calls [`promote_rotation`]. A
/// stop or a failure between the two leaves one of the two files readable under
/// whichever identity is in force, and [`recover`] puts it in place.
///
/// An empty table is re-wrapped like any other: it is sealed under the identity
/// too. `None`, with nothing written: there is no table.
///
/// Verifies the result **before** returning, because the caller publishes the
/// new public key on success.
pub fn stage_rotation(
    lock: &FileLock,
    path: &std::path::Path,
    old_private_key: &str,
    new_private_key: &str,
) -> Result<Option<usize>, StaticPskError> {
    recover(lock, path, old_private_key)?;
    if !path.exists() {
        return Ok(None);
    }
    let map = load(path, old_private_key)?;
    let staged = staged_path(path);
    store(&staged, new_private_key, &map)?;

    let reopened = load(&staged, new_private_key)?;
    if reopened.len() != map.len() || reopened.peers().ne(map.peers()) {
        return Err(StaticPskError::Encoding(
            "la table ré-enveloppée ne correspond pas à l'ancienne".into(),
        ));
    }
    for (peer, before) in &map.0 {
        let Some(after) = reopened.0.get(peer) else {
            return Err(StaticPskError::Encoding("pair perdu à la rotation".into()));
        };
        if before.psk != after.psk || before.admission != after.admission {
            return Err(StaticPskError::Encoding("PSK altéré à la rotation".into()));
        }
    }
    Ok(Some(map.len()))
}

/// Second half of a rotation: the staged table takes the table's place.
pub fn promote_rotation(_lock: &FileLock, path: &std::path::Path) -> Result<(), StaticPskError> {
    std::fs::rename(staged_path(path), path).map_err(|e| StaticPskError::Io {
        path: path.display().to_string(),
        cause: e.to_string(),
    })
}

/// Completes a rotation that stopped after the identity was published: the
/// staged table replaces a table that `gateway_private_key` cannot open, if the
/// key opens the staged one. Any other case changes nothing.
pub fn recover(
    lock: &FileLock,
    path: &std::path::Path,
    gateway_private_key: &str,
) -> Result<(), StaticPskError> {
    let staged = staged_path(path);
    if !staged.exists()
        || !matches!(
            load(path, gateway_private_key),
            Err(StaticPskError::Undecipherable)
        )
        || load(&staged, gateway_private_key).is_err()
    {
        return Ok(());
    }
    promote_rotation(lock, path)
}

/// Removes what a rotation that never published its identity left behind: a
/// staged table beside one that `gateway_private_key` opens. Only the daemon
/// calls it, at start, with the identity it resolved.
fn discard_abandoned_rotation(
    _lock: &FileLock,
    path: &std::path::Path,
    gateway_private_key: &str,
) -> Result<(), StaticPskError> {
    let staged = staged_path(path);
    if !staged.exists() || !path.exists() || load(path, gateway_private_key).is_err() {
        return Ok(());
    }
    std::fs::remove_file(&staged).map_err(|e| StaticPskError::Io {
        path: staged.display().to_string(),
        cause: e.to_string(),
    })
}

/// Drops from the sealed table the peers whose admission ended (spec §11.1).
///
/// `keep` answers for one public key. The table is resealed only when an entry
/// went, and the public keys dropped are returned.
pub fn purge(
    lock: &FileLock,
    path: &std::path::Path,
    gateway_private_key: &str,
    keep: impl Fn(&str) -> bool,
) -> Result<Vec<String>, StaticPskError> {
    recover(lock, path, gateway_private_key)?;
    let mut map = load(path, gateway_private_key)?;
    let dropped = map.retain(keep);
    if !dropped.is_empty() {
        store(path, gateway_private_key, &map)?;
    }
    Ok(dropped)
}

/// Moves any plaintext static PSK out of `network.toml` and into the table,
/// then fills the running config back from it.
///
/// Called once at startup. It is the bridge ADR-006 §4 requires: the file must
/// never carry a PSK, but the data plane still needs one in memory, so the
/// value moves rather than disappears.
///
/// Idempotent. A second call finds nothing to adopt and simply refills the
/// config from the table, which is what every restart after the first does.
///
/// An entry of another admission than the present one is not given to the peer,
/// which gets a blocking key instead ([`fill_missing`]). It stays in the table.
/// The entries of a table that named no admission are bound to the present one.
///
/// `network` was loaded earlier, and `peer remove` may have run since. The file
/// is read again under the table's lock, without taking its own, and a PSK goes
/// into the table only for a peer it still declares under the same admission
/// identity and with the same value: `peer remove` then `peer add` of one key
/// leaves the identity and drops the PSK. A peer left out keeps its PSK in
/// `network` for this run, or until the watcher, which sees the change, takes
/// the peer or its identity off.
///
/// Returns how many PSKs were adopted from the file — a number worth logging,
/// because it is non-zero exactly once per gateway.
pub fn adopt_from_config(
    network: &mut aether::NetworkConfig,
    path: &std::path::Path,
    gateway_private_key: &str,
    blocked: &BlockedPsks,
) -> Result<usize, StaticPskError> {
    // Locked only to write: a start with nothing to adopt waits for nobody.
    let staged = staged_path(path).exists();
    let unbound =
        read_current(path, gateway_private_key).is_ok_and(|mut table| table.bind(&network.peers));
    let writes = staged
        || unbound
        || network.peers.iter().any(|peer| {
            peer.preshared_key
                .as_ref()
                .is_some_and(|psk| !psk.is_empty())
        });
    let prepared = writes.then(|| lock(path)).transpose().and_then(|held| {
        if let Some(held) = held.as_ref().filter(|_| staged) {
            recover(held, path, gateway_private_key)?;
            discard_abandoned_rotation(held, path, gateway_private_key)?;
        }
        Ok(held)
    });
    let mut map = read_current(path, gateway_private_key)?;
    let held = match prepared {
        Ok(held) => held,
        // Nothing may be written, but reading needs no lock: no static peer is
        // left without its PSK over a lock. The file keeps what it holds.
        Err(refused) => {
            fill_missing(network, &map, blocked)?;
            return Err(refused);
        }
    };
    let mut adopted = 0usize;
    let bound = map.bind(&network.peers);

    for peer in &mut network.peers {
        peer.preshared_key = peer.preshared_key.take().filter(|psk| !psk.is_empty());
    }
    let carried = network
        .peers
        .iter()
        .any(|peer| peer.preshared_key.is_some());
    let declared = match carried.then(aether::NetworkConfig::load).transpose() {
        Ok(declared) => declared.unwrap_or_default(),
        // Which peers are still admitted cannot be told: nothing is written.
        Err(error) => {
            fill_missing(network, &map, blocked)?;
            return Err(StaticPskError::Io {
                path: aether::NetworkConfig::path().display().to_string(),
                cause: error.to_string(),
            });
        }
    };
    for peer in &network.peers {
        let Some(psk) = &peer.preshared_key else {
            continue;
        };
        if declared.peers.iter().any(|now| {
            now.public_key == peer.public_key
                && now.same_admission_identity(peer)
                && now.preshared_key.as_ref() == Some(psk)
        }) {
            // The file wins over the table: an operator who edited
            // `network.toml` by hand meant that value, and silently keeping
            // the old one would make the edit look ignored.
            map.insert_for(peer, psk.duplicate());
            // A count of entries in `network.peers`, which cannot reach usize::MAX.
            adopted = adopted.saturating_add(1);
        }
    }
    let written = if adopted > 0 {
        // Sealed table first, file second. The reverse order has a window in
        // which the PSK exists nowhere: a crash between the two would lose it
        // for good, and a static PSK has no recovery channel.
        store(path, gateway_private_key, &map).and_then(|()| {
            // Released first: the two locks are never held together.
            drop(held);
            strip_from_file(&map)
        })
    } else if bound {
        store(path, gateway_private_key, &map)
    } else {
        Ok(())
    };

    // Fill the running config, whether or not the writes succeeded: the data
    // plane reads it, and a peer left without its PSK would be posed without
    // one.
    fill_missing(network, &map, blocked)?;
    written.map(|()| adopted)
}

/// The table as `gateway_private_key` opens it, without writing: the one a
/// rotation left staged when the table itself is under the identity it
/// replaced.
fn read_current(
    path: &std::path::Path,
    gateway_private_key: &str,
) -> Result<StaticPskMap, StaticPskError> {
    match load(path, gateway_private_key) {
        Err(StaticPskError::Undecipherable) => load(&staged_path(path), gateway_private_key)
            .ok()
            .filter(|_| staged_path(path).exists())
            .ok_or(StaticPskError::Undecipherable),
        read => read,
    }
}

/// Gives the table's PSK to the peers that carry none. One whose sealed value
/// is no PSK gets a random key nobody holds, as under [`withhold_unkeyed`].
///
/// So does a peer whose entry belongs to another admission: the old secret must
/// not serve again (spec §11.1), and no key at all would let the WireGuard key
/// alone connect. A PSK negotiated or supplied later replaces it.
fn fill_missing(
    network: &mut aether::NetworkConfig,
    map: &StaticPskMap,
    blocked: &BlockedPsks,
) -> Result<(), StaticPskError> {
    let mut readmitted = Vec::new();
    for peer in &mut network.peers {
        let carries = peer
            .preshared_key
            .as_ref()
            .is_some_and(|psk| !psk.is_empty());
        let Some(entry) = map.0.get(&peer.public_key).filter(|_| !carries) else {
            continue;
        };
        peer.preshared_key = Some(if entry.belongs_to(peer) {
            posable(peer, &entry.psk, blocked)
        } else {
            let key = blocking_key().map_err(|e| StaticPskError::BlockingKey(e.to_string()))?;
            let key = SecretString::new(key.as_str());
            blocked.record(&peer.public_key, &key);
            readmitted.push(peer.name.as_str());
            key
        });
    }
    if !readmitted.is_empty() {
        tracing::error!(
            peers = %readmitted.join(", "),
            "the sealed static PSK of these peers belongs to an earlier admission and is not \
             used: they cannot connect until they negotiate a PSK, or until a new \
             `preshared_key` is written in network.toml and heliosd restarted. To drop the old \
             one, remove the peer and admit it again with --allow-readmission while heliosd runs"
        );
    }
    Ok(())
}

/// The PSK to pose for `peer`, whose sealed value is `sealed`; a blocking key
/// is recorded in `blocked`, for the API to say so.
fn posable(peer: &aether::WgPeer, sealed: &SecretString, blocked: &BlockedPsks) -> SecretString {
    if aether::wg::read_backend_key(sealed.expose()).is_some() {
        return sealed.duplicate();
    }
    match blocking_key() {
        Ok(key) => {
            tracing::error!(
                peer = %peer.name,
                "sealed static PSK is not a WireGuard key: this peer is posed under a \
                 blocking key and cannot connect; write a new one as its preshared_key in \
                 network.toml, then restart heliosd to seal it"
            );
            let key = SecretString::new(key.as_str());
            blocked.record(&peer.public_key, &key);
            key
        }
        // As sealed: the data plane refuses it, and poses nothing without one.
        Err(error) => {
            tracing::error!(peer = %peer.name, %error, "sealed static PSK is not a WireGuard key");
            sealed.duplicate()
        }
    }
}

/// A PSK nobody holds, in base64.
fn blocking_key() -> Result<Zeroizing<String>, aether::random::RandomError> {
    use base64::Engine as _;

    let random = aether::random::secret_bytes::<32>()?;
    Ok(Zeroizing::new(
        base64::engine::general_purpose::STANDARD.encode(random.as_slice()),
    ))
}

/// [`blocking_key`], for a peer the data plane is about to pose.
pub(crate) fn withholding_key() -> helios_wireguard::Result<Zeroizing<String>> {
    blocking_key().map_err(|e| helios_wireguard::WgError::Unavailable(format!("blocking key: {e}")))
}

/// The data plane of a gateway that may not know which peers must have a PSK.
///
/// A static PSK is operator configuration for any peer, and the sealed table
/// alone says which. When a table exists and `gateway_private_key` does not
/// open it, a peer without a PSK is posed under a random key nobody holds
/// instead of the null one, which would let the WireGuard key alone connect
/// (ADR-006 §4). A PSK installed later, negotiated or supplied, replaces it.
/// Decided once, at the start: restarting is what reads a repaired table.
/// `unread` is then set, for the API to publish.
pub fn withhold_unkeyed(
    wg: Arc<dyn WireguardBackend>,
    path: &std::path::Path,
    gateway_private_key: &str,
    network: &aether::NetworkConfig,
    unread: &std::sync::atomic::AtomicBool,
) -> Arc<dyn WireguardBackend> {
    let Err(error) = read_current(path, gateway_private_key) else {
        return wg;
    };
    unread.store(true, std::sync::atomic::Ordering::Release);
    let withheld: Vec<&str> = network
        .peers
        .iter()
        .filter(|peer| peer.preshared_key.as_ref().is_none_or(|psk| psk.is_empty()))
        .map(|peer| peer.name.as_str())
        .collect();
    tracing::error!(
        %error,
        peers = %withheld.join(", "),
        "static PSK table not read: these peers are posed under a blocking key and cannot \
         connect without a PSK; repair the table, then restart"
    );
    Arc::new(Withholding(wg))
}

/// See [`withhold_unkeyed`].
struct Withholding(Arc<dyn WireguardBackend>);

impl Withholding {
    fn keyed(peer: &PeerConfig) -> helios_wireguard::Result<PeerConfig> {
        let psk = match &peer.preshared_key {
            Some(psk) if !psk.trim().is_empty() => Zeroizing::new(psk.to_string()),
            _ => withholding_key()?,
        };
        Ok(PeerConfig {
            public_key: peer.public_key.clone(),
            allowed_ips: peer.allowed_ips.clone(),
            preshared_key: Some(psk),
            persistent_keepalive_secs: peer.persistent_keepalive_secs,
        })
    }

    fn all_keyed(peers: &[PeerConfig]) -> helios_wireguard::Result<Vec<PeerConfig>> {
        peers.iter().map(Self::keyed).collect()
    }
}

#[async_trait::async_trait]
impl WireguardBackend for Withholding {
    async fn up(
        &self,
        config: &InterfaceConfig,
        peers: &[PeerConfig],
    ) -> helios_wireguard::Result<()> {
        self.0.up(config, &Self::all_keyed(peers)?).await
    }

    async fn down(&self) -> helios_wireguard::Result<()> {
        self.0.down().await
    }

    async fn sync_peers(&self, peers: &[PeerConfig]) -> helios_wireguard::Result<()> {
        self.0.sync_peers(&Self::all_keyed(peers)?).await
    }

    async fn configure_peer(&self, peer: &PeerConfig) -> helios_wireguard::Result<()> {
        self.0.configure_peer(&Self::keyed(peer)?).await
    }

    async fn peers(&self) -> helios_wireguard::Result<Vec<PeerStatus>> {
        self.0.peers().await
    }

    fn is_up(&self) -> bool {
        self.0.is_up()
    }

    fn kind(&self) -> &'static str {
        self.0.kind()
    }
}

/// Removes from `network.toml` every `preshared_key` that `sealed` holds, the
/// empty ones too, and nothing else.
///
/// ADR-006 §4 says the file never carries a static PSK. Warning the operator
/// to delete it by hand left the secret on disk for as long as nobody read the
/// log — which is to say, indefinitely.
///
/// It re-reads the file rather than persisting the running configuration, and
/// that is the whole care of this function. By the time it is called the
/// in-memory config holds the **unsealed** gateway private key, which
/// `gateway_key::resolve` put there; saving it would write that key back in the
/// clear. Re-reading touches one field and leaves `wg_private_key` exactly as
/// the file holds it — including the legacy plaintext case, where erasing it
/// would take the gateway's identity away.
fn strip_from_file(sealed: &StaticPskMap) -> Result<(), StaticPskError> {
    let path = aether::NetworkConfig::path();
    if !path.exists() {
        // Nothing on disk to redact: a gateway configured entirely through the
        // API has no file yet, and creating one here would be a surprise.
        return Ok(());
    }
    let failed = |e: aether::HeliosError| StaticPskError::Io {
        path: path.display().to_string(),
        cause: e.to_string(),
    };
    // A value the table does not hold, written since it was read, stays. An
    // empty one is no PSK and goes.
    let redundant = |peer: &aether::WgPeer| {
        peer.preshared_key
            .as_ref()
            .is_some_and(|psk| psk.is_empty() || sealed.get(&peer.public_key) == Some(psk))
    };
    let carries = |config: &aether::NetworkConfig| config.peers.iter().any(redundant);
    // A file with nothing to redact waits for nobody.
    if !carries(&aether::NetworkConfig::load().map_err(failed)?) {
        return Ok(());
    }
    let file = aether::NetworkConfig::lock().map_err(failed)?;
    let on_disk = aether::NetworkConfig::load().map_err(failed)?;
    file.save_redacting_psks(&on_disk, &|public_key, psk| {
        sealed.get(public_key) != Some(psk)
    })
    .map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Static PSKs of the shape `network.toml` accepts.
    const ALICE_PSK: &str = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
    const NEW_PSK: &str = "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=";

    fn identity() -> String {
        aether::wg::generate_keypair()
            .expect("keypair")
            .private_key
            .expose()
            .to_string()
    }

    fn peer() -> String {
        aether::wg::generate_keypair().expect("keypair").public_key
    }

    fn rotate(path: &std::path::Path, old: &str, new: &str) -> Result<usize, StaticPskError> {
        let held = lock(path)?;
        let carried = stage_rotation(&held, path, old, new)?;
        if carried.is_some() {
            promote_rotation(&held, path)?;
        }
        Ok(carried.unwrap_or_default())
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "helios-psk-map-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test directory");
        dir
    }

    /// Points `network.toml` inside `dir` for the duration of a test.
    fn with_network_config<T>(dir: &std::path::Path, body: impl FnOnce() -> T) -> T {
        let path = dir.join("network.toml");
        crate::with_network_config_test(&path, body)
    }

    fn table(peers: &[(&str, &str)]) -> StaticPskMap {
        let mut map = StaticPskMap::default();
        for (public_key, psk) in peers {
            map.insert(*public_key, SecretString::new(*psk));
        }
        map
    }

    #[test]
    fn a_table_round_trips_through_the_vault() {
        let dir = dir("roundtrip");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let alice = peer();
        let map = table(&[(alice.as_str(), ALICE_PSK)]);

        store(&path, &gateway, &map).expect("store");
        let loaded = load(&path, &gateway).expect("load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(&alice).expect("psk").expose(), ALICE_PSK);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The property the whole module exists for.
    #[test]
    fn no_psk_reaches_the_file_in_the_clear() {
        let dir = dir("no-secret");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let secret = "MOTIF-PSK-STATIQUE-A-NE-JAMAIS-ECRIRE";
        store(&path, &gateway, &table(&[(peer().as_str(), secret)])).expect("store");

        let bytes = std::fs::read(&path).expect("read");
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "the PSK is readable in the sealed table"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_absent_file_is_an_empty_table_not_an_error() {
        let dir = dir("absent");
        let loaded = load(&dir.join("nowhere.hvlt"), &identity()).expect("load");
        assert!(loaded.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The table lives and dies with the gateway identity: that is the whole
    /// reason its key is derived from it rather than from the TPM secret.
    #[test]
    fn another_identity_cannot_open_the_table() {
        let dir = dir("foreign");
        let path = dir.join("static-psk.hvlt");
        store(&path, &identity(), &table(&[(peer().as_str(), "cHNr")])).expect("store");

        let error = load(&path, &identity()).expect_err("another identity must not open it");
        assert!(
            matches!(error, StaticPskError::Undecipherable),
            "obtained: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A rotation stopped on either side of the identity's publication: the
    /// next start opens the table under the identity in force (D-103).
    #[test]
    fn a_rotation_stopped_halfway_is_settled_at_the_next_start() {
        for published in [false, true] {
            let dir = dir("halfway");
            let path = dir.join("static-psk.hvlt");
            let (old, new, alice) = (identity(), identity(), peer());
            store(&path, &old, &table(&[(alice.as_str(), "cHNr")])).expect("store");
            stage_rotation(&lock(&path).expect("lock"), &path, &old, &new).expect("stage");
            let in_force = if published { &new } else { &old };

            let mut network = aether::NetworkConfig::default();
            adopt_from_config(&mut network, &path, in_force, &Default::default()).expect("start");

            let loaded = load(&path, in_force).expect("load");
            assert_eq!(loaded.get(&alice).expect("psk").expose(), "cHNr");
            assert!(!staged_path(&path).exists(), "published: {published}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Adoption is a read and a write of the table: with another writer in it,
    /// nothing moves, and the configuration keeps the PSK of the file (D-98).
    #[test]
    fn an_adoption_of_a_locked_table_changes_nothing() {
        let dir = dir("adopt-locked");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let alice = peer();
        store(&path, &gateway, &StaticPskMap::default()).expect("store");
        let before = std::fs::read(&path).expect("table");
        let held = std::fs::File::create(dir.join("static-psk.hvlt.lock")).expect("lock file");
        held.try_lock().expect("free");
        let mut network = aether::NetworkConfig {
            peers: vec![admitted(&alice, Some("cHNr"))],
            ..aether::NetworkConfig::default()
        };

        with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &Default::default())
                .expect_err("the table is locked")
        });

        assert_eq!(std::fs::read(&path).expect("table"), before);
        assert!(network.peers[0].preshared_key.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn admitted(public_key: &str, psk: Option<&str>) -> aether::WgPeer {
        aether::WgPeer {
            name: "alice".into(),
            public_key: public_key.into(),
            address: "100.64.1.2/32".into(),
            address_v6: None,
            admin: false,
            preshared_key: psk.map(SecretString::new),
            key_negotiation_certificate_sha256: None,
            key_negotiation_pq_certificate_sha256: None,
            minimum_key_negotiation_mode: None,
            admission_id: None,
            persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
        }
    }

    fn held_lock(guarded: &std::path::Path) -> std::fs::File {
        let mut name = guarded.as_os_str().to_owned();
        name.push(".lock");
        let file = std::fs::File::create(name).expect("lock file");
        file.try_lock().expect("free");
        file
    }

    fn psk_of<'a>(network: &'a aether::NetworkConfig, public_key: &str) -> Option<&'a str> {
        network
            .peers
            .iter()
            .find(|peer| peer.public_key == public_key)
            .and_then(|peer| peer.preshared_key.as_ref())
            .map(SecretString::expose)
    }

    /// One peer with its PSK still in the file, one with its PSK in the table.
    fn two_static_peers(alice: &str, alice_psk: &str, bob: &str) -> aether::NetworkConfig {
        let mut second = admitted(bob, None);
        second.name = "bob".into();
        second.address = "100.64.1.3/32".into();
        aether::NetworkConfig {
            peers: vec![admitted(alice, Some(alice_psk)), second],
            ..aether::NetworkConfig::default()
        }
    }

    fn write_file(path: &std::path::Path, alice: &str, bob: &str) -> String {
        let content = format!(
            "[[peers]]\nname = \"alice\"\npublic_key = \"{alice}\"\n\
             address = \"100.64.1.2/32\"\npreshared_key = \"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\"\n\
             [[peers]]\nname = \"bob\"\npublic_key = \"{bob}\"\n\
             address = \"100.64.1.3/32\"\n"
        );
        std::fs::write(path, &content).expect("network.toml");
        content
    }

    /// The file cannot be redacted: the table holds the PSK, the file keeps
    /// it, and no static peer is left without it in memory.
    #[test]
    fn an_adoption_that_cannot_redact_the_file_still_fills_every_peer() {
        let dir = dir("adopt-file-locked");
        let path = dir.join("static-psk.hvlt");
        let (gateway, alice, bob) = (identity(), peer(), peer());
        store(
            &path,
            &gateway,
            &table(&[(bob.as_str(), "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=")]),
        )
        .expect("store");
        let file = write_file(&dir.join("network.toml"), &alice, &bob);
        let mut network =
            two_static_peers(&alice, "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=", &bob);
        let _held = held_lock(&dir.join("network.toml"));

        with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &Default::default())
                .expect_err("the file is locked")
        });

        assert_eq!(
            psk_of(&network, &alice),
            Some("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=")
        );
        assert_eq!(
            psk_of(&network, &bob),
            Some("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=")
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("network.toml")).expect("file"),
            file
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Reading the table needs no lock: a refused one keeps the adoption from
    /// writing, not the peers from their PSK.
    #[test]
    fn an_adoption_of_a_locked_table_still_fills_every_peer() {
        for rotation_to_complete in [false, true] {
            let dir = dir("adopt-table-locked");
            let path = dir.join("static-psk.hvlt");
            let (mut gateway, alice, bob) = (identity(), peer(), peer());
            store(
                &path,
                &gateway,
                &table(&[(bob.as_str(), "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=")]),
            )
            .expect("store");
            if rotation_to_complete {
                let new = identity();
                stage_rotation(&lock(&path).expect("lock"), &path, &gateway, &new).expect("stage");
                gateway = new;
            }
            let mut network =
                two_static_peers(&alice, "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=", &bob);
            let _held = held_lock(&path);

            with_network_config(&dir, || {
                adopt_from_config(&mut network, &path, &gateway, &Default::default())
                    .expect_err("the table is locked")
            });

            assert_eq!(
                psk_of(&network, &alice),
                Some("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=")
            );
            assert_eq!(
                psk_of(&network, &bob),
                Some("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="),
                "staged: {rotation_to_complete}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A table that cannot be written changes nothing on disk, and no static
    /// peer is left without its PSK in memory.
    #[test]
    fn an_adoption_that_cannot_write_the_table_still_fills_every_peer() {
        // SAFETY: no arguments, and it cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root writes into a read-only directory");
            return;
        }
        let dir = dir("adopt-unwritable");
        let path = dir.join("static-psk.hvlt");
        let (gateway, alice, bob) = (identity(), peer(), peer());
        store(
            &path,
            &gateway,
            &table(&[(bob.as_str(), "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=")]),
        )
        .expect("store");
        let before = std::fs::read(&path).expect("table");
        write_file(&dir.join("network.toml"), &alice, &bob);
        let mut network = two_static_peers(&alice, ALICE_PSK, &bob);
        // The lock exists already; the replacement of the table is refused.
        drop(lock(&path).expect("lock file"));
        let writable = |mode| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))
                .expect("directory mode");
        };
        writable(0o500);

        with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &Default::default())
                .expect_err("the table refuses it")
        });

        writable(0o700);
        assert_eq!(psk_of(&network, &alice), Some(ALICE_PSK));
        assert_eq!(
            psk_of(&network, &bob),
            Some("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=")
        );
        assert_eq!(std::fs::read(&path).expect("table"), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Which peers are still admitted cannot be told from a file that no
    /// longer loads: nothing is written, and every peer keeps its PSK in
    /// memory.
    #[test]
    fn an_adoption_beside_an_unusable_file_writes_nothing() {
        let dir = dir("adopt-file-invalid");
        let path = dir.join("static-psk.hvlt");
        let (gateway, alice, bob) = (identity(), peer(), peer());
        let bob_psk = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=";
        store(&path, &gateway, &table(&[(bob.as_str(), bob_psk)])).expect("store");
        let before = std::fs::read(&path).expect("table");
        std::fs::write(dir.join("network.toml"), "invalid = [").expect("network.toml");
        let mut network = two_static_peers(&alice, ALICE_PSK, &bob);

        let refused = with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &Default::default())
                .expect_err("the file is unusable")
        });

        assert!(matches!(refused, StaticPskError::Io { .. }), "{refused}");
        assert_eq!(psk_of(&network, &alice), Some(ALICE_PSK));
        assert_eq!(psk_of(&network, &bob), Some(bob_psk));
        assert_eq!(std::fs::read(&path).expect("table"), before);
        assert_eq!(
            std::fs::read_to_string(dir.join("network.toml")).expect("file"),
            "invalid = ["
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The startup window: the configuration was loaded, then the file changed
    /// before the adoption took the table's lock. A revoked PSK must not be
    /// sealed again (D-107).
    #[test]
    fn an_adoption_never_writes_back_a_peer_removed_since_the_load() {
        for case in [
            "removed",
            "readmitted under another identity",
            "readmitted without a PSK",
        ] {
            let dir = dir("adopt-removed");
            let path = dir.join("static-psk.hvlt");
            let (gateway, alice, bob) = (identity(), peer(), peer());
            let mut network =
                two_static_peers(&alice, "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=", &bob);
            network.peers[1].preshared_key =
                Some("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=".into());
            let pin = "c".repeat(64);
            let alice_now = match case {
                "removed" => String::new(),
                // `peer remove` then `peer add` of the same key: the identity
                // is the one that was loaded, the revoked PSK is gone.
                "readmitted without a PSK" => format!(
                    "[[peers]]\nname = \"alice\"\npublic_key = \"{alice}\"\n\
                     address = \"100.64.1.2/32\"\n"
                ),
                _ => format!(
                    "[[peers]]\nname = \"alice\"\npublic_key = \"{alice}\"\n\
                     address = \"100.64.1.2/32\"\n\
                     key_negotiation_certificate_sha256 = \"{pin}\"\n\
                     key_negotiation_pq_certificate_sha256 = \"{pin}\"\n\
                     minimum_key_negotiation_mode = \"static_psk\"\n"
                ),
            };
            std::fs::write(
                dir.join("network.toml"),
                format!(
                    "{alice_now}[[peers]]\nname = \"bob\"\npublic_key = \"{bob}\"\n\
                     address = \"100.64.1.3/32\"\npreshared_key = \"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\"\n"
                ),
            )
            .expect("network.toml");

            let adopted = with_network_config(&dir, || {
                adopt_from_config(&mut network, &path, &gateway, &Default::default())
            })
            .expect("adopt");

            let sealed = load(&path, &gateway).expect("load");
            assert_eq!(sealed.peers().collect::<Vec<_>>(), [bob.as_str()], "{case}");
            assert_eq!(adopted, 1, "{case}");
            // Until the watcher applies the removal, the peer is not posed
            // without the PSK it had.
            assert_eq!(
                psk_of(&network, &alice),
                Some("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="),
                "{case}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A PSK written into the file since the load is in no table yet: the
    /// redaction must leave it where it is.
    #[test]
    fn an_adoption_redacts_only_what_the_table_holds() {
        let dir = dir("adopt-added");
        let path = dir.join("static-psk.hvlt");
        let (gateway, alice, bob) = (identity(), peer(), peer());
        write_file(&dir.join("network.toml"), &alice, &bob);
        let mut network = aether::NetworkConfig {
            peers: vec![admitted(
                &alice,
                Some("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="),
            )],
            ..aether::NetworkConfig::default()
        };
        let added = std::fs::read_to_string(dir.join("network.toml")).expect("file")
            + "preshared_key = \"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\"\n";
        std::fs::write(dir.join("network.toml"), added).expect("network.toml");

        with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &Default::default())
        })
        .expect("adopt");

        let raw = std::fs::read_to_string(dir.join("network.toml")).expect("file");
        assert!(
            !raw.contains("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="),
            "adopted, then removed: {raw}"
        );
        assert!(
            raw.contains("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="),
            "sealed nowhere: {raw}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the data plane was last asked to pose.
    #[derive(Default)]
    struct Posed(std::sync::Mutex<Vec<Option<String>>>);

    impl Posed {
        fn record(&self, peers: &[PeerConfig]) -> helios_wireguard::Result<()> {
            *self.0.lock().expect("posed") = peers
                .iter()
                .map(|peer| peer.preshared_key.as_ref().map(|psk| psk.to_string()))
                .collect();
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl WireguardBackend for Posed {
        async fn up(
            &self,
            _: &helios_wireguard::InterfaceConfig,
            peers: &[PeerConfig],
        ) -> helios_wireguard::Result<()> {
            self.record(peers)
        }

        async fn down(&self) -> helios_wireguard::Result<()> {
            Ok(())
        }

        async fn sync_peers(&self, peers: &[PeerConfig]) -> helios_wireguard::Result<()> {
            self.record(peers)
        }

        async fn configure_peer(&self, peer: &PeerConfig) -> helios_wireguard::Result<()> {
            self.record(std::slice::from_ref(peer))
        }

        async fn peers(&self) -> helios_wireguard::Result<Vec<helios_wireguard::PeerStatus>> {
            Ok(Vec::new())
        }

        fn is_up(&self) -> bool {
            true
        }

        fn kind(&self) -> &'static str {
            "posed"
        }
    }

    /// The PSKs posed by each of the three writes of the data plane, for a
    /// peer without one and a peer with one.
    async fn posed_through(
        table: &std::path::Path,
        gateway: &str,
    ) -> (Vec<Vec<Option<String>>>, bool) {
        let posed = std::sync::Arc::new(Posed::default());
        let network = aether::NetworkConfig {
            wg_private_key: gateway.into(),
            peers: vec![admitted(&peer(), None)],
            ..aether::NetworkConfig::default()
        };
        let unread = std::sync::atomic::AtomicBool::new(false);
        let wg = crate::orchestrator::guarded_wireguard(posed.clone(), &network, table, &unread);
        let config = |psk: Option<&str>| PeerConfig {
            public_key: peer(),
            allowed_ips: vec!["100.64.1.2/32".into()],
            preshared_key: psk.map(|psk| Zeroizing::new(psk.to_owned())),
            persistent_keepalive_secs: 25,
        };
        let peers = [config(None), config(Some("cHNr"))];
        let interface = helios_wireguard::InterfaceConfig {
            name: "wg0".into(),
            private_key: Zeroizing::new(gateway.to_owned()),
            listen_port: 51820,
            addresses: vec!["100.64.0.1/10".into()],
            mtu: None,
        };
        let taken = || posed.0.lock().expect("posed").clone();
        let mut writes = Vec::new();
        wg.up(&interface, &peers).await.expect("up");
        writes.push(taken());
        wg.sync_peers(&peers).await.expect("sync");
        writes.push(taken());
        wg.configure_peer(&peers[0]).await.expect("configure");
        writes.push(taken());
        (writes, unread.into_inner())
    }

    /// D-106: a table that was not read hides which peers must have a PSK, so
    /// none is posed with the null key the data plane uses for "no PSK".
    #[tokio::test]
    async fn an_unread_table_leaves_no_peer_posed_without_a_psk() {
        use base64::Engine as _;

        let dir = dir("unread");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        for case in ["corrupted", "another identity", "no identity"] {
            let (content, key) = match case {
                "corrupted" => (Some(b"not a table".to_vec()), gateway.clone()),
                other => {
                    store(&path, &identity(), &table(&[(peer().as_str(), "cHNr")])).expect("store");
                    let key = if other == "no identity" {
                        String::new()
                    } else {
                        gateway.clone()
                    };
                    (None, key)
                }
            };
            if let Some(content) = content {
                std::fs::write(&path, content).expect("corrupt");
            }

            let (writes, unread) = posed_through(&path, &key).await;
            assert!(unread, "{case}: published");

            for write in &writes {
                let blocking = write[0].as_deref().expect(case);
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(blocking)
                    .expect("base64");
                assert!(raw.len() == 32 && raw != [0; 32], "{case}");
            }
            assert_eq!(writes[0][1].as_deref(), Some("cHNr"), "{case}");
            assert_ne!(writes[0][0], writes[1][0], "{case}: a fresh key each time");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a table, or with one that was read, a peer without a PSK is a
    /// legitimate one.
    #[tokio::test]
    async fn a_read_or_absent_table_poses_peers_as_declared() {
        let dir = dir("read");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        for case in ["absent", "read"] {
            if case == "read" {
                store(&path, &gateway, &table(&[])).expect("store");
            }
            let (writes, unread) = posed_through(&path, &gateway).await;
            assert!(!unread, "{case}");
            for write in writes {
                assert_eq!(write[0], None, "{case}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Neither file opens under an identity that no rotation staged.
    #[test]
    fn a_staged_table_of_another_identity_is_not_promoted() {
        let dir = dir("foreign-staged");
        let path = dir.join("static-psk.hvlt");
        let old = identity();
        store(&path, &old, &table(&[(peer().as_str(), "cHNr")])).expect("store");
        let held = lock(&path).expect("lock");
        stage_rotation(&held, &path, &old, &identity()).expect("stage");

        recover(&held, &path, &identity()).expect("nothing to complete");

        assert!(load(&path, &old).is_ok(), "the table is left as it was");
        assert!(staged_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const SOME_ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";

    /// What a start gives to `peer`, with the file and the table as they stand.
    fn start(
        dir: &std::path::Path,
        path: &std::path::Path,
        gateway: &str,
        peer: &aether::WgPeer,
    ) -> Option<String> {
        let mut network = aether::NetworkConfig {
            peers: vec![peer.duplicate()],
            ..aether::NetworkConfig::default()
        };
        let blocked = BlockedPsks::default();
        with_network_config(dir, || {
            adopt_from_config(&mut network, path, gateway, &blocked)
        })
        .expect("start");
        let running = network.peers[0].preshared_key.as_ref();
        assert_eq!(
            blocked.blocks(&peer.public_key, running),
            running.is_some_and(|psk| ![ALICE_PSK, NEW_PSK].contains(&psk.expose())),
            "a blocked peer is published as one"
        );
        running.map(|psk| psk.expose().to_owned())
    }

    /// The old PSK is refused, and the peer is not left open without one.
    fn assert_blocked(psk: Option<String>, old: &str, case: &str) {
        use base64::Engine as _;

        let psk = psk.expect("a peer refused its PSK is not posed without one");
        assert_ne!(psk, old, "{case}");
        let key = base64::engine::general_purpose::STANDARD
            .decode(psk)
            .expect("a WireGuard key");
        assert_eq!(key.len(), 32, "{case}");
        assert_ne!(key, [0u8; 32], "{case}: not the null key");
    }

    /// ECA-25: a peer removed and admitted again while heliosd was stopped, or
    /// whose pins changed then, never gets its former PSK back. The entry is
    /// kept: the file put back as it was finds it again.
    #[test]
    fn a_start_never_gives_a_psk_to_another_admission() {
        let dir = dir("readmitted");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let mut pinned = admitted(&peer(), None);
        pinned.admission_id = Some(SOME_ID.into());
        pinned.key_negotiation_certificate_sha256 = Some("a".repeat(64));
        pinned.key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
        let mut plain = pinned.duplicate();
        plain.key_negotiation_certificate_sha256 = None;
        plain.key_negotiation_pq_certificate_sha256 = None;
        type Change = fn(&mut aether::WgPeer);
        let changes: [(&str, &aether::WgPeer, Change); 5] = [
            ("admitted again", &pinned, |p| {
                p.admission_id = Some(OTHER_ID.into())
            }),
            ("written again by hand", &pinned, |p| p.admission_id = None),
            ("another TLS pin", &pinned, |p| {
                p.key_negotiation_certificate_sha256 = Some("c".repeat(64));
            }),
            ("another PQ pin", &pinned, |p| {
                p.key_negotiation_pq_certificate_sha256 = Some("c".repeat(64));
            }),
            ("added pins", &plain, |p| {
                p.key_negotiation_certificate_sha256 = Some("a".repeat(64));
                p.key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
            }),
        ];
        for (case, before, change) in changes {
            let mut map = StaticPskMap::default();
            map.insert_for(before, ALICE_PSK.into());
            store(&path, &gateway, &map).expect("store");
            assert_eq!(
                start(&dir, &path, &gateway, before).as_deref(),
                Some(ALICE_PSK)
            );
            let sealed = std::fs::read(&path).expect("table");
            let mut after = before.duplicate();
            change(&mut after);

            assert_blocked(start(&dir, &path, &gateway, &after), ALICE_PSK, case);

            assert_eq!(std::fs::read(&path).expect("table"), sealed, "{case}");
            assert_eq!(
                start(&dir, &path, &gateway, before).as_deref(),
                Some(ALICE_PSK),
                "{case}: the former file finds its PSK"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new PSK written in the file is the way out, and holds from then on.
    #[test]
    fn a_new_psk_in_the_file_replaces_the_one_of_another_admission() {
        let dir = dir("readmitted-new-psk");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let mut alice = admitted(&peer(), None);
        let mut map = StaticPskMap::default();
        map.insert_for(&alice, ALICE_PSK.into());
        store(&path, &gateway, &map).expect("store");
        alice.admission_id = Some(OTHER_ID.into());
        let mut supplied = alice.duplicate();
        supplied.preshared_key = Some(NEW_PSK.into());
        std::fs::write(
            dir.join("network.toml"),
            format!(
                "[[peers]]\nname = \"{}\"\npublic_key = \"{}\"\naddress = \"{}\"\n\
                 admission_id = \"{OTHER_ID}\"\npreshared_key = \"{NEW_PSK}\"\n",
                alice.name, alice.public_key, alice.address
            ),
        )
        .expect("network.toml");

        assert_eq!(
            start(&dir, &path, &gateway, &supplied).as_deref(),
            Some(NEW_PSK)
        );
        assert_eq!(
            start(&dir, &path, &gateway, &alice).as_deref(),
            Some(NEW_PSK)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A table as the former version wrote it, sealed: its entries name no
    /// admission.
    fn store_former(path: &std::path::Path, gateway: &str, map: &StaticPskMap) {
        let mut plaintext = vec![UNBOUND_VERSION];
        plaintext.extend_from_slice(&u16::try_from(map.len()).expect("count").to_be_bytes());
        for (public_key, entry) in &map.0 {
            put(&mut plaintext, public_key.as_bytes()).expect("key");
            put(&mut plaintext, entry.psk.expose().as_bytes()).expect("psk");
        }
        let blob = aether_vault::seal(
            DOMAIN,
            &context_for(gateway, map).expect("context"),
            &aether_vault::Unlock::Derived {
                ikm: &identity_material(gateway).expect("identity"),
                info: INFO,
            },
            &plaintext,
        )
        .expect("seal");
        std::fs::write(path, blob).expect("table");
    }

    /// The first start on a table of the former version loses no PSK, and binds
    /// each one to the admission it finds: a later change is then seen. A peer
    /// with an identifier was admitted after that version, so not under the
    /// admission the entry was written for.
    #[test]
    fn a_table_of_the_former_version_is_bound_at_the_first_start() {
        let dir = dir("former");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let alice = admitted(&peer(), None);
        let mut readmitted = alice.duplicate();
        readmitted.admission_id = Some(SOME_ID.into());
        let former = table(&[(alice.public_key.as_str(), ALICE_PSK)]);

        store_former(&path, &gateway, &former);
        assert_blocked(
            start(&dir, &path, &gateway, &readmitted),
            ALICE_PSK,
            "admitted again before the first start",
        );

        assert_eq!(
            start(&dir, &path, &gateway, &alice).as_deref(),
            Some(ALICE_PSK)
        );
        let bound = load(&path, &gateway).expect("load");
        assert!(bound.0[&alice.public_key].admission.is_some());
        let sealed = std::fs::read(&path).expect("table");
        assert_eq!(
            start(&dir, &path, &gateway, &alice).as_deref(),
            Some(ALICE_PSK)
        );
        assert_eq!(std::fs::read(&path).expect("table"), sealed, "bound once");

        let mut pinned = alice.duplicate();
        pinned.key_negotiation_certificate_sha256 = Some("a".repeat(64));
        pinned.key_negotiation_pq_certificate_sha256 = Some("b".repeat(64));
        assert_blocked(
            start(&dir, &path, &gateway, &pinned),
            ALICE_PSK,
            "added pins",
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An entry whose peer is missing from the file is neither bound nor
    /// deleted: the file may be truncated or an old backup.
    #[test]
    fn the_first_start_keeps_the_entries_of_absent_peers() {
        let dir = dir("former-absent");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let (alice, bob) = (admitted(&peer(), None), peer());
        let former = table(&[
            (alice.public_key.as_str(), ALICE_PSK),
            (bob.as_str(), NEW_PSK),
        ]);
        store_former(&path, &gateway, &former);

        start(&dir, &path, &gateway, &alice);

        let kept = load(&path, &gateway).expect("load");
        assert_eq!(kept.get(&bob).expect("kept").expose(), NEW_PSK);
        assert!(kept.0[&bob].admission.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The binding that cannot be written is reported, and costs no PSK.
    #[test]
    fn a_binding_refused_by_the_lock_still_fills_the_peer() {
        let dir = dir("former-locked");
        let path = dir.join("static-psk.hvlt");
        let (gateway, alice) = (identity(), peer());
        store_former(&path, &gateway, &table(&[(alice.as_str(), ALICE_PSK)]));
        let mut network = aether::NetworkConfig {
            peers: vec![admitted(&alice, None)],
            ..aether::NetworkConfig::default()
        };
        let _held = held_lock(&path);

        with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &BlockedPsks::default())
                .expect_err("the table is locked")
        });

        assert_eq!(psk_of(&network, &alice), Some(ALICE_PSK));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A rotation carries the admission of each entry over, or the former PSK
    /// would come back after it.
    #[test]
    fn a_rotation_keeps_each_entry_bound_to_its_admission() {
        let dir = dir("rotation-bound");
        let path = dir.join("static-psk.hvlt");
        let (old, new) = (identity(), identity());
        let alice = admitted(&peer(), None);
        let mut map = StaticPskMap::default();
        map.insert_for(&alice, ALICE_PSK.into());
        map.insert("unbound", "dW5ib3VuZA==".into());
        store(&path, &old, &map).expect("store");

        rotate(&path, &old, &new).expect("rotation");

        let carried = load(&path, &new).expect("load");
        assert_eq!(
            carried.0[&alice.public_key].admission,
            Some(admission_of(&alice))
        );
        assert!(carried.0["unbound"].admission.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A PSK must stay attached to the exact public key it was agreed with.
    #[test]
    fn the_context_is_bound_to_the_peer_set() {
        let alice = peer();
        let bob = peer();
        let gateway = identity();
        let one = context_for(&gateway, &table(&[(alice.as_str(), "a")])).expect("context");
        let two = context_for(
            &gateway,
            &table(&[(alice.as_str(), "a"), (bob.as_str(), "b")]),
        )
        .expect("context");
        assert_ne!(
            one.as_bytes(),
            two.as_bytes(),
            "adding a peer must change the context"
        );
    }

    /// Length prefixing in the fingerprint: without it, two different peer
    /// sets would hash identically and share a context.
    #[test]
    fn the_fingerprint_cannot_be_confused_by_concatenation() {
        assert_ne!(
            table(&[("ab", "x"), ("c", "y")])
                .fingerprint()
                .expect("fingerprint"),
            table(&[("a", "x"), ("bc", "y")])
                .fingerprint()
                .expect("fingerprint")
        );
    }

    #[test]
    fn the_fingerprint_does_not_depend_on_insertion_order() {
        let alice = peer();
        let bob = peer();
        assert_eq!(
            table(&[(alice.as_str(), "a"), (bob.as_str(), "b")])
                .fingerprint()
                .expect("fingerprint"),
            table(&[(bob.as_str(), "b"), (alice.as_str(), "a")])
                .fingerprint()
                .expect("fingerprint")
        );
    }

    /// Rotation must verify before the caller publishes the new public key.
    #[test]
    fn a_rotation_carries_every_psk_onto_the_new_identity() {
        let dir = dir("rotate");
        let path = dir.join("static-psk.hvlt");
        let old = identity();
        let new = identity();
        let alice = peer();
        let bob = peer();
        store(
            &path,
            &old,
            &table(&[
                (
                    alice.as_str(),
                    "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=",
                ),
                (bob.as_str(), "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="),
            ]),
        )
        .expect("store");

        assert_eq!(rotate(&path, &old, &new).expect("rotate"), 2);
        let loaded = load(&path, &new).expect("load under the new identity");
        assert_eq!(
            loaded.get(&alice).expect("alice").expose(),
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
        );
        assert_eq!(
            loaded.get(&bob).expect("bob").expose(),
            "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="
        );
        // And the old identity no longer opens it.
        assert!(load(&path, &old).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unrecoverable old identity must fail loudly: ADR-006 §4 forbids
    /// starting without the PSK or falling back to classic mode.
    #[test]
    fn a_rotation_from_an_unopenable_identity_fails_rather_than_emptying_the_table() {
        let dir = dir("rotate-lost");
        let path = dir.join("static-psk.hvlt");
        store(&path, &identity(), &table(&[(peer().as_str(), "cHNr")])).expect("store");

        let error = rotate(&path, &identity(), &identity())
            .expect_err("an unopenable identity must not silently produce an empty table");
        assert!(
            matches!(error, StaticPskError::Undecipherable),
            "obtained: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A purge leaves a table with no entry: it is still sealed under the
    /// identity, and has to follow it (D-103).
    #[test]
    fn a_rotation_rewraps_a_table_that_holds_no_entry() {
        let dir = dir("rotate-emptied");
        let path = dir.join("static-psk.hvlt");
        let old = identity();
        let new = identity();
        store(&path, &old, &StaticPskMap::default()).expect("store");

        assert_eq!(rotate(&path, &old, &new).expect("rotate"), 0);

        assert!(load(&path, &new)
            .expect("under the new identity")
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rotation_with_nothing_to_carry_writes_nothing() {
        let dir = dir("rotate-empty");
        let path = dir.join("static-psk.hvlt");
        assert_eq!(rotate(&path, &identity(), &identity()).expect("rotate"), 0);
        assert!(!path.exists(), "an empty rotation must not create a file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unusable_identity_is_named_rather_than_guessed() {
        let dir = dir("bad-identity");
        let path = dir.join("static-psk.hvlt");
        let error = store(&path, "pas-du-base64", &StaticPskMap::default()).expect_err("must fail");
        assert!(matches!(error, StaticPskError::Identity(_)), "{error}");

        let short = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 8]);
        let error = store(&path, &short, &StaticPskMap::default()).expect_err("must fail");
        assert!(matches!(error, StaticPskError::Identity(_)), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_encoding_round_trips_and_refuses_what_it_cannot_read() {
        let alice = peer();
        let map = table(&[(alice.as_str(), "cHNr")]);
        let encoded = map.encode().expect("encode");
        let decoded = StaticPskMap::decode(&encoded).expect("decode");
        assert_eq!(decoded.get(&alice).expect("psk").expose(), "cHNr");

        for cut in 0..encoded.len() {
            assert!(
                StaticPskMap::decode(&encoded[..cut]).is_err(),
                "a truncated table decoded at {cut}"
            );
        }
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(StaticPskMap::decode(&trailing).is_err(), "trailing bytes");

        let mut wrong_version = encoded.to_vec();
        wrong_version[0] = 42;
        assert!(StaticPskMap::decode(&wrong_version).is_err());
    }

    #[test]
    fn a_lying_count_is_refused_without_panicking() {
        let mut encoded = table(&[(peer().as_str(), "cHNr")])
            .encode()
            .expect("encode")
            .to_vec();
        encoded[1..3].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(StaticPskMap::decode(&encoded).is_err());
    }

    /// A `network.toml` declaring `alice` with `psk`, as a start loads it.
    fn declare(dir: &std::path::Path, alice: &str, psk: &str) {
        std::fs::write(
            dir.join("network.toml"),
            format!(
                "[[peers]]\nname = \"alice\"\npublic_key = \"{alice}\"\n\
                 address = \"100.64.1.2/32\"\npreshared_key = \"{psk}\"\n"
            ),
        )
        .expect("network.toml");
    }

    /// The bridge: the file must stop carrying PSKs, and the data plane must
    /// keep having them.
    #[test]
    fn a_plaintext_psk_is_adopted_then_refilled() {
        let dir = dir("adopt");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let alice = peer();

        let mut network = aether::NetworkConfig {
            peers: vec![aether::WgPeer {
                name: "alice".into(),
                public_key: alice.clone(),
                address: "100.64.1.2/32".into(),
                address_v6: None,
                admin: false,
                preshared_key: Some(ALICE_PSK.into()),
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            }],
            ..aether::NetworkConfig::default()
        };

        declare(&dir, &alice, ALICE_PSK);
        assert_eq!(
            with_network_config(&dir, || adopt_from_config(
                &mut network,
                &path,
                &gateway,
                &Default::default()
            ))
            .expect("adopt"),
            1
        );
        // Back in the running config, so the data plane still works…
        assert_eq!(
            network.peers[0]
                .preshared_key
                .as_ref()
                .map(SecretString::expose),
            Some(ALICE_PSK)
        );
        // …and in the sealed table.
        assert_eq!(
            load(&path, &gateway)
                .expect("load")
                .get(&alice)
                .expect("psk")
                .expose(),
            ALICE_PSK
        );

        // Idempotent: a restart adopts nothing and still refills.
        network.peers[0].preshared_key = None;
        assert_eq!(
            with_network_config(&dir, || adopt_from_config(
                &mut network,
                &path,
                &gateway,
                &Default::default()
            ))
            .expect("second adopt"),
            0
        );
        assert_eq!(
            network.peers[0]
                .preshared_key
                .as_ref()
                .map(SecretString::expose),
            Some(ALICE_PSK)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hand edit of `network.toml` must win: silently keeping the stored
    /// value would make the operator's change look ignored.
    #[test]
    fn a_hand_edited_psk_replaces_the_stored_one() {
        let dir = dir("adopt-edit");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let alice = peer();
        store(&path, &gateway, &table(&[(alice.as_str(), "YW5jaWVu")])).expect("store");

        let mut network = aether::NetworkConfig {
            peers: vec![aether::WgPeer {
                name: "alice".into(),
                public_key: alice.clone(),
                address: "100.64.1.2/32".into(),
                address_v6: None,
                admin: false,
                preshared_key: Some(NEW_PSK.into()),
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            }],
            ..aether::NetworkConfig::default()
        };
        declare(&dir, &alice, NEW_PSK);
        with_network_config(&dir, || {
            adopt_from_config(&mut network, &path, &gateway, &Default::default())
        })
        .expect("adopt");
        assert_eq!(
            load(&path, &gateway)
                .expect("load")
                .get(&alice)
                .expect("psk")
                .expose(),
            NEW_PSK
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-006 §4: `network.toml` never carries a static PSK.
    ///
    /// Warning the operator to delete it by hand left the secret on disk for
    /// as long as nobody read the log. The file is redacted in place — and
    /// **only** of its PSKs: `wg_private_key` is left exactly as the file holds
    /// it, because at this point the running config carries the *unsealed* key
    /// and persisting that would write the gateway identity in the clear.
    #[test]
    fn adopting_removes_the_psk_from_the_file_and_leaves_the_identity_alone() {
        let dir = dir("adopt-strip");
        let table_path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let alice = peer();
        const LEGACY_IDENTITY: &str = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";

        let on_disk = aether::NetworkConfig {
            wg_private_key: LEGACY_IDENTITY.into(),
            wg_address: "100.64.0.1/10".into(),
            peers: vec![aether::WgPeer {
                name: "alice".into(),
                public_key: alice.clone(),
                address: "100.64.1.2/32".into(),
                address_v6: None,
                admin: false,
                preshared_key: Some("cHNrLXN0YXRpcXVlLWVuLWNsYWlyLTMyLW9jdGV0cyE=".into()),
                key_negotiation_certificate_sha256: None,
                key_negotiation_pq_certificate_sha256: None,
                minimum_key_negotiation_mode: None,
                admission_id: None,
                persistent_keepalive_secs: aether::config::DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            }],
            ..aether::NetworkConfig::default()
        };

        let network_path = dir.join("network.toml");
        with_network_config(&dir, || {
            let legacy = format!(
                "wg_private_key = \"{LEGACY_IDENTITY}\"\nwg_address = \"100.64.0.1/10\"\n\
                 [[peers]]\nname = \"alice\"\npublic_key = \"{alice}\"\n\
                 address = \"100.64.1.2/32\"\nadmin = false\n\
                 preshared_key = \"cHNrLXN0YXRpcXVlLWVuLWNsYWlyLTMyLW9jdGV0cyE=\"\n"
            );
            std::fs::write(&network_path, legacy).expect("write the legacy file");
            // What the daemon holds by then: the identity already resolved from
            // the sealed vault, not the one the file carries.
            let mut running = aether::NetworkConfig {
                wg_private_key: "REMPLACEE-PAR-LE-COFFRE".into(),
                ..on_disk.duplicate()
            };
            assert_eq!(
                adopt_from_config(&mut running, &table_path, &gateway, &Default::default())
                    .expect("adopt"),
                1
            );
        });

        let raw = std::fs::read_to_string(&network_path).expect("reread");
        assert!(
            !raw.contains("cHNrLXN0YXRpcXVlLWVuLWNsYWlyLTMyLW9jdGV0cyE="),
            "le PSK statique est resté dans network.toml :\n{raw}"
        );
        assert!(
            !raw.contains("REMPLACEE-PAR-LE-COFFRE"),
            "la clé descellée a été persistée dans network.toml :\n{raw}"
        );
        assert!(
            raw.contains(LEGACY_IDENTITY),
            "l'expurgation a emporté l'identité que le fichier portait :\n{raw}"
        );

        // And the PSK is still readable where it now lives.
        assert_eq!(
            load(&table_path, &gateway)
                .expect("load")
                .get(&alice)
                .expect("psk")
                .expose(),
            "cHNrLXN0YXRpcXVlLWVuLWNsYWlyLTMyLW9jdGV0cyE="
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_gateway_without_static_peers_adopts_nothing() {
        let dir = dir("adopt-none");
        let path = dir.join("static-psk.hvlt");
        let mut network = aether::NetworkConfig::default();
        assert_eq!(
            adopt_from_config(&mut network, &path, &identity(), &Default::default())
                .expect("adopt"),
            0
        );
        assert!(!path.exists(), "nothing to store, nothing written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D-117: the two spellings of one peer key, `[0xab; 32]`.
    const HEX_KEY: &str = "abababababababababababababababababababababababababababababababab";

    fn hex_key_in_base64() -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([0xab; 32])
    }

    /// A file that declares the peer in hexadecimal, without its PSK.
    fn hex_declared(dir: &std::path::Path) -> aether::NetworkConfig {
        std::fs::write(
            dir.join("network.toml"),
            format!(
                "[[peers]]\nname = \"alice\"\npublic_key = \"{HEX_KEY}\"\n\
                 address = \"100.64.1.2/32\"\n"
            ),
        )
        .expect("network.toml");
        aether::NetworkConfig::load().expect("an accepted key")
    }

    /// D-117: a table keeps the spelling its writer used. Neither one may leave
    /// the peer to be posed without its PSK.
    #[test]
    fn a_peer_written_in_hexadecimal_gets_the_psk_sealed_under_either_form() {
        let upper = HEX_KEY.to_ascii_uppercase();
        for (tag, sealed_as) in [
            ("b64", hex_key_in_base64()),
            ("hex", HEX_KEY.to_string()),
            ("upper", upper),
        ] {
            let dir = dir(&format!("form-{tag}"));
            let path = dir.join("static-psk.hvlt");
            let gateway = identity();
            store(&path, &gateway, &table(&[(sealed_as.as_str(), ALICE_PSK)])).expect("store");

            let filled = with_network_config(&dir, || {
                let mut network = hex_declared(&dir);
                adopt_from_config(&mut network, &path, &gateway, &Default::default())
                    .expect("adopt");
                network.peers[0]
                    .preshared_key
                    .as_ref()
                    .map(|psk| psk.expose().to_string())
            });
            assert_eq!(filled.as_deref(), Some(ALICE_PSK), "sealed as {tag}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// D-117: the revocation names the canonical key; the entry goes whichever
    /// spelling sealed it.
    #[test]
    fn a_purge_drops_the_entry_sealed_in_hexadecimal() {
        let dir = dir("form-purge");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        store(&path, &gateway, &table(&[(HEX_KEY, ALICE_PSK)])).expect("store");

        let revoked = hex_key_in_base64();
        let held = lock(&path).expect("lock");
        let dropped = purge(&held, &path, &gateway, |key| key != revoked).expect("purge");

        assert_eq!(dropped, [revoked]);
        assert!(load(&path, &gateway).expect("load").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D-117: a table holding both spellings of one peer keeps the value sealed
    /// under the canonical one.
    #[test]
    fn a_table_holding_both_forms_keeps_the_canonical_entry() {
        let dir = dir("form-both");
        let path = dir.join("static-psk.hvlt");
        let gateway = identity();
        let canonical = hex_key_in_base64();
        let upper = HEX_KEY.to_ascii_uppercase();
        // Upper case sorts before the canonical form, lower case after it.
        let map = table(&[
            (upper.as_str(), ALICE_PSK),
            (canonical.as_str(), NEW_PSK),
            (HEX_KEY, ALICE_PSK),
        ]);
        store(&path, &gateway, &map).expect("store");

        let loaded = load(&path, &gateway).expect("load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(&canonical).expect("psk").expose(), NEW_PSK);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D-118: an earlier daemon could seal a value that is no PSK. Given to the
    /// data plane as it stands it stops the whole bring-up; dropped, it would
    /// let the WireGuard key alone connect. The peer gets a key nobody holds.
    #[test]
    fn a_sealed_value_that_is_no_psk_blocks_its_peer_only() {
        for (tag, malformed) in [("short", "cHNr"), ("text", "not a psk"), ("blank", "  ")] {
            let dir = dir(&format!("shape-{tag}"));
            let path = dir.join("static-psk.hvlt");
            let gateway = identity();
            let (alice, bob) = (peer(), peer());
            let sealed = table(&[(alice.as_str(), malformed), (bob.as_str(), ALICE_PSK)]);
            store(&path, &gateway, &sealed).expect("store");
            let mut network = aether::NetworkConfig {
                peers: vec![admitted(&alice, None), admitted(&bob, None)],
                ..aether::NetworkConfig::default()
            };

            let blocked = BlockedPsks::default();

            with_network_config(&dir, || {
                adopt_from_config(&mut network, &path, &gateway, &blocked).expect("adopt");
            });

            // What the API is told (D-141): the blocked peer and no other.
            for (key, expected) in [(&alice, true), (&bob, false)] {
                let peer = network.peers.iter().find(|p| &p.public_key == key);
                let running = peer.and_then(|peer| peer.preshared_key.as_ref());
                assert_eq!(blocked.blocks(key, running), expected, "{tag}");
            }
            let blocking = psk_of(&network, &alice).expect("posed without any PSK");
            assert!(aether::wg::read_backend_key(blocking).is_some(), "{tag}");
            assert_eq!(psk_of(&network, &bob), Some(ALICE_PSK), "{tag}");
            // The table is left for the operator to repair.
            let kept = load(&path, &gateway).expect("load");
            assert_eq!(kept.get(&alice).expect("entry").expose(), malformed);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn removing_a_peer_drops_its_psk() {
        let alice = peer();
        let mut map = table(&[(alice.as_str(), "cHNr")]);
        assert!(map.remove(&alice));
        assert!(!map.remove(&alice));
        assert!(map.is_empty());
    }

    /// The table is read at every start, from a path a local attacker can
    /// replace. A sparse file costs nothing to create and would cost the
    /// gateway its address space if the bound came after the read — which is
    /// precisely what ADR-006 §2 refuses.
    #[test]
    fn a_sparse_table_is_refused_without_being_read() {
        let dir = dir("sparse");
        let path = dir.join("static-psk.hvlt");
        let file = std::fs::File::create(&path).expect("create");
        file.set_len(2 * 1024 * 1024 * 1024).expect("set_len");
        drop(file);

        let error = load(&path, &identity()).expect_err("an oversized table must be refused");
        assert!(
            matches!(error, StaticPskError::Io { .. }),
            "obtenu : {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_identity_gives_no_byte_of_the_key() {
        let error = identity_material("AAAA!AAA").expect_err("not base64");
        for text in [format!("{error}"), format!("{error:?}")] {
            assert!(!text.to_ascii_lowercase().contains("symbol"), "{text}");
            assert!(!text.contains("offset"), "{text}");
            assert!(text.contains("8 caractères"), "{text}");
        }
    }
}
