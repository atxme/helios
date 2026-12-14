//! The gateway's end of the private Astra ↔ Helios veth channel (spec §8.3).
//!
//! [`astra-channel`](::astra_channel) holds the protocol — the four routes, the two TLS
//! configurations, the pinned verifier. This module holds the deployment: where
//! the transport identity lives on this machine, how it is created, and how the
//! listener is started beside the administration API without ever becoming part
//! of it.
//!
//! # One file, and why it is not sealed
//!
//! Everything the channel needs is in a single `0600` document beside
//! `network.toml`: the address to bind, this gateway's certificate and private
//! key, and the exact DER of Astra's certificate. One file because these four
//! values are meaningless apart — a pin without the key it is served beside
//! authenticates nothing — and because a deployment that has to keep four paths
//! in step is a deployment that will not.
//!
//! It is deliberately **not** sealed to the TPM. The key authenticates a
//! process on a link whose two ends the host kernel already owns, so sealing
//! buys nothing against the attacker who matters, while making the lifecycle
//! listener refuse to start on a gateway whose TPM is unavailable — exactly the
//! state `heliosd init-trust-domain` was built to survive. The authorization on
//! this channel is the ML-DSA-87 signature carried by every object, never this
//! key.
//!
//! The record's private fields are [`SecretString`], never generic serialized
//! values. Its explicit JSON encoder writes canonical base64 into a zeroizing
//! buffer bounded at 256 KiB; reading enforces the same document size limit.
//!
//! # Absent means closed, and closed is not broken
//!
//! No file, no listener, and no error: the same rule `key_negotiation_port`
//! follows. A gateway with no authority is a gateway that works — it serves
//! traffic, negotiates PSKs and admits peers — so the absence is reported as
//! one `info` line naming the consequence, not as a startup failure. A file
//! that exists and is unusable **is** reported loudly, because that is an
//! operator error rather than a deployment choice.

use std::io::Read as _;
use std::mem;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use ::astra_channel::{AstraChannelHandler, ChannelHealth, ChannelIdentity, ChannelOutcome};
use aether::certificates::encoding::DerCertificate;
use aether::{secret::json::SecretJson, SecretString};
use anyhow::{Context, Result};
use base64::Engine as _;
use helios_api::supervision::{AstraChannelStatus, AstraChannelView};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Where the channel's configuration and key live.
const ASTRA_CHANNEL_PATH: &str = "/var/lib/helios/astra-channel.json";

/// Bounds both parsing and the fixed-capacity secret encoding buffer.
const MAX_CHANNEL_DOCUMENT_BYTES: usize = 256 * 1024;

/// How long a freshly created transport identity is valid.
///
/// Two years, like the negotiation leaf. It is a service identity (spec §8.3):
/// rotating it re-runs the two `init` commands and touches neither `CA-PQ` nor
/// any client, so a long life costs nothing and a short one would turn a
/// forgotten rotation into a dead authority.
const IDENTITY_VALIDITY_DAYS: i64 = 730;

/// The document `heliosd init-astra-channel` writes.
///
/// `deny_unknown_fields` for the same reason the registry has it: a document
/// this process cannot fully read is a document written by another version, and
/// half-reading it would start a listener whose bounds are not the ones on
/// disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredChannel {
    /// Address of the veth end this gateway listens on.
    ///
    /// Never `0.0.0.0`: the point of the channel is that it exists on one
    /// interface with no default route, and a wildcard bind would publish the
    /// lifecycle API on the WAN and on the tunnel as well.
    bind: SocketAddr,
    /// This gateway's transport certificate, DER, base64. Astra pins it.
    certificate: String,
    /// Its PKCS#8 private key, DER, base64. The reason this file is `0600`.
    private_key: SecretString,
    /// Astra's transport certificate, DER, base64. The only client identity
    /// this listener accepts, byte for byte.
    astra_certificate: String,
    /// Address of Astra's own private listener, on the same veth.
    ///
    /// The direction this gateway **dials**, to relay a client renewal
    /// (spec §8.1.2). Optional because a deployment may have the staging half
    /// and not the renewal half — that is what an older document is — and the
    /// renewal routes then answer `503` rather than the daemon refusing to
    /// start.
    #[serde(default)]
    authority: Option<SocketAddr>,
    /// This gateway's **client** certificate, DER, base64. Astra pins it.
    ///
    /// A second identity from the one served above, because the two are pinned
    /// by different peers under different names and different extended key
    /// usages. One certificate carrying both roles would let either end be
    /// replayed into the other's.
    #[serde(default)]
    client_certificate: Option<String>,
    /// Its PKCS#8 private key, DER, base64.
    #[serde(default)]
    client_private_key: Option<SecretString>,
    /// Astra's **server** certificate, DER, base64. The only authority this
    /// gateway will dial, byte for byte.
    #[serde(default)]
    astra_authority_certificate: Option<String>,
}

impl StoredChannel {
    /// Encodes the deployment record without making the secret type serializable.
    /// Secrets are appended directly to a bounded buffer allocated at its final
    /// capacity, so growth cannot leave an unwiped copy behind.
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        #[derive(Serialize)]
        struct PublicFields<'a> {
            bind: SocketAddr,
            certificate: &'a str,
            astra_certificate: &'a str,
            authority: Option<SocketAddr>,
            client_certificate: Option<&'a str>,
            astra_authority_certificate: Option<&'a str>,
        }

        let public = serde_json::to_vec(&PublicFields {
            bind: self.bind,
            certificate: &self.certificate,
            astra_certificate: &self.astra_certificate,
            authority: self.authority,
            client_certificate: self.client_certificate.as_deref(),
            astra_authority_certificate: self.astra_authority_certificate.as_deref(),
        })
        .context("encoding the public Astra channel fields")?;
        anyhow::ensure!(
            public.len() <= MAX_CHANNEL_DOCUMENT_BYTES
                && self.private_key.expose().len() <= MAX_CHANNEL_DOCUMENT_BYTES
                && self
                    .client_private_key
                    .as_ref()
                    .is_none_or(|key| key.expose().len() <= MAX_CHANNEL_DOCUMENT_BYTES),
            "the Astra channel document is too large"
        );
        for key in std::iter::once(&self.private_key).chain(self.client_private_key.as_ref()) {
            let decoded = Zeroizing::new(decode("the channel private key", key.expose())?);
            anyhow::ensure!(!decoded.is_empty(), "the channel private key is empty");
        }
        let mut encoded = SecretJson::new(MAX_CHANNEL_DOCUMENT_BYTES);
        // Drops the closing brace of the public fields, then splices the
        // private keys in before it.
        let (_closing_brace, public_body) = public
            .split_last()
            .context("the encoded public channel fields are empty")?;
        encoded.append(public_body)?;
        encoded.append(b",\"private_key\":")?;
        encoded.secret(&self.private_key)?;
        encoded.append(b",\"client_private_key\":")?;
        match &self.client_private_key {
            Some(key) => encoded.secret(key)?,
            None => encoded.append(b"null")?,
        }
        encoded.append(b"}")?;
        Ok(encoded.finish())
    }
}

/// A loaded, checked channel: ready to serve.
pub struct AstraChannel {
    pub bind: SocketAddr,
    identity: ChannelIdentity,
    astra_certificate: DerCertificate,
    /// The dialling half, present only when the document carries all three of
    /// its values. Two of three is refused at load: half a pairing is an
    /// operator error, and it would surface as a renewal that never works.
    authority: Option<AuthorityEndpoint>,
}

/// Everything needed to dial Astra's private listener.
struct AuthorityEndpoint {
    address: SocketAddr,
    identity: ChannelIdentity,
    astra_certificate: DerCertificate,
}

fn path() -> PathBuf {
    // Same override as the network configuration and the registry, so a test
    // run never reads or writes the system file.
    std::env::var_os("HELIOS_ASTRA_CHANNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(ASTRA_CHANNEL_PATH))
}

fn decode(field: &str, value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .with_context(|| format!("decoding {field} of the Astra channel document"))
}

impl AstraChannel {
    /// Reads the channel, or reports that this gateway has none.
    ///
    /// `Ok(None)` is a deployment without an authority, which is a supported
    /// state. Every other failure is an error: a document that exists and does
    /// not load means the operator meant to have a channel and does not.
    pub fn load() -> Result<Option<Self>> {
        Self::load_from(&path())
    }

    fn load_from(path: &Path) -> Result<Option<Self>> {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CHANNEL_DOCUMENT_BYTES + 1));
        file.take((MAX_CHANNEL_DOCUMENT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        anyhow::ensure!(
            bytes.len() <= MAX_CHANNEL_DOCUMENT_BYTES,
            "the Astra channel document is too large"
        );
        let stored: StoredChannel = serde_json::from_slice(&bytes)
            .with_context(|| format!("decoding {}", path.display()))?;
        anyhow::ensure!(
            !stored.bind.ip().is_unspecified(),
            "the Astra channel is configured to bind {}, which publishes the lifecycle API on \
             every interface including the WAN and the tunnel; name the gateway's veth address",
            stored.bind
        );
        let astra_certificate =
            DerCertificate::new(decode("the Astra certificate", &stored.astra_certificate)?)
                .map_err(|error| anyhow::anyhow!("pinned Astra certificate: {error}"))?;
        let authority = match (
            stored.authority.as_ref(),
            &stored.client_certificate,
            &stored.client_private_key,
            &stored.astra_authority_certificate,
        ) {
            (Some(address), Some(certificate), Some(key), Some(astra)) => Some(AuthorityEndpoint {
                address: *address,
                identity: ChannelIdentity {
                    certificate_der: decode("the gateway client certificate", certificate)?,
                    private_key_der: decode("the gateway client private key", key.expose())?,
                },
                astra_certificate: DerCertificate::new(decode(
                    "the Astra authority certificate",
                    astra,
                )?)
                .map_err(|error| anyhow::anyhow!("pinned Astra authority certificate: {error}"))?,
            }),
            (None, None, None, None) => None,
            _ => anyhow::bail!(
                "the Astra channel document carries only part of the dialling half: it needs the \
                 authority address, this gateway's client certificate and key, and Astra's \
                 authority certificate — re-run `heliosd init-astra-channel` with --authority \
                 and --astra-authority-certificate"
            ),
        };
        Ok(Some(Self {
            bind: stored.bind,
            identity: ChannelIdentity {
                certificate_der: decode("the gateway certificate", &stored.certificate)?,
                private_key_der: decode("the gateway private key", stored.private_key.expose())?,
            },
            astra_certificate,
            authority,
        }))
    }

    /// The typed client for Astra's private routes, when this gateway has one.
    ///
    /// Built here rather than by the caller so the pin is checked at start-up:
    /// an unusable pairing found at deployment costs a command, and the same
    /// pairing found at 80 % of a leaf's life costs a night.
    pub fn authority_client(&self) -> Result<Option<::astra_channel::AstraLifecycleClient>> {
        let Some(authority) = &self.authority else {
            return Ok(None);
        };
        let tls = ::astra_channel::client_config(&authority.identity, &authority.astra_certificate)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        Ok(Some(
            ::astra_channel::AstraLifecycleClient::new(authority.address, tls)
                .with_health(channel_health()),
        ))
    }

    /// Builds the TLS configuration, refusing a pin that cannot serve.
    fn server_config(&self) -> Result<rustls::ServerConfig> {
        ::astra_channel::server_config(&self.identity, &self.astra_certificate)
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
}

/// The reachability of Astra over this process's private channel, shared by
/// every client built here so the console reads one answer.
///
/// Process-wide because the clients that record into it are built in several
/// places (the renewal relay, the trust-update producer), and each would
/// otherwise keep its own view of a channel that has only one state.
pub fn channel_health() -> Arc<ChannelHealth> {
    static HEALTH: OnceLock<Arc<ChannelHealth>> = OnceLock::new();
    Arc::clone(HEALTH.get_or_init(|| Arc::new(ChannelHealth::default())))
}

/// What the console shows about the private channel.
pub struct GatewayChannelStatus {
    address: String,
    health: Arc<ChannelHealth>,
}

impl AstraChannelStatus for GatewayChannelStatus {
    fn view(&self) -> AstraChannelView {
        let snapshot = self.health.snapshot();
        let (last_outcome, last_exchange_unix) = match snapshot.last_outcome {
            Some(ChannelOutcome::Success) => (Some("success"), snapshot.last_success_unix),
            Some(ChannelOutcome::Failure) => (Some("failure"), snapshot.last_failure_unix),
            None => (None, None),
        };
        AstraChannelView {
            configured: true,
            address: Some(self.address.clone()),
            last_success_unix: snapshot.last_success_unix,
            last_failure_unix: snapshot.last_failure_unix,
            last_failure_class: snapshot.last_failure_class,
            last_outcome,
            last_exchange_unix,
        }
    }
}

/// The console's view of the channel, when this gateway can talk to Astra.
///
/// `None` covers both "no channel" and "unusable channel": a document that
/// does not load is already logged by [`relay`], and reporting it a second
/// time here would be a second failure path for the same fault.
pub fn console_status() -> Option<GatewayChannelStatus> {
    let channel = AstraChannel::load().ok()??;
    let client = channel.authority_client().ok()??;
    Some(GatewayChannelStatus {
        address: client.address().to_string(),
        health: channel_health(),
    })
}

/// Starts the private listener, when this gateway has a channel.
///
/// The listener runs in its own task and its failure is never fatal: the
/// gateway keeps serving traffic, and the certificate lifecycle simply stays on
/// the in-tunnel routes. What is fatal is silence, so both the absence and the
/// failure name their consequence.
pub fn spawn(handler: Arc<dyn AstraChannelHandler>) {
    let channel = match AstraChannel::load() {
        Ok(Some(channel)) => channel,
        Ok(None) => {
            tracing::info!(
                "no Astra channel document: the private lifecycle API stays closed, and the \
                 gateway distributes no pre-signed object"
            );
            return;
        }
        Err(error) => {
            tracing::error!(
                %error,
                "the Astra channel document is unusable — the private lifecycle API stays closed"
            );
            return;
        }
    };
    let config = match channel.server_config() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(
                %error,
                "the Astra channel identity is unusable — the private lifecycle API stays closed"
            );
            return;
        }
    };
    let bind = channel.bind;
    let router = ::astra_channel::router(handler);
    tokio::spawn(async move {
        // The address belongs to the veth, whose host end is created by the
        // container engine — which may well start after `heliosd`. The first
        // binds therefore fail with "Cannot assign requested address", exactly
        // as the administration API's do on the WireGuard address, and for the
        // same reason they are retried rather than treated as final. The bound
        // keeps a genuine misconfiguration visible instead of retrying for
        // ever.
        for attempt in 1..=BIND_ATTEMPTS {
            match ::astra_channel::serve(
                bind,
                config.clone(),
                router.clone(),
                ::astra_channel::INTERNAL_PREFIX,
            )
            .await
            {
                Ok(()) => return,
                Err(error) if attempt < BIND_ATTEMPTS => {
                    tracing::warn!(
                        %bind, %error, attempt,
                        "private Astra listener unavailable; retrying"
                    );
                    tokio::time::sleep(BIND_DELAY).await;
                }
                Err(error) => tracing::error!(
                    %bind, %error,
                    "the private Astra listener never came up; the certificate lifecycle keeps \
                     only its in-tunnel routes"
                ),
            }
        }
    });
}

/// Listen attempts before the private channel is given up on.
///
/// Sixty over half a minute: long enough for a container engine to create the
/// bridge after `heliosd` started, short enough that a wrong address is
/// reported while the operator is still watching the journal.
const BIND_ATTEMPTS: u32 = 60;
const BIND_DELAY: std::time::Duration = std::time::Duration::from_millis(500);

/// Creates the gateway's transport identity and pins Astra's, or reads back
/// the pairing already on disk.
///
/// Idempotent when nothing changed, and only then: an identical `bind` and an
/// identical pin return the certificate already served, so a deployment resumed
/// after an interruption finishes what the first one started. A **different**
/// bind or a **different** pin is refused without `--rotate`, because replacing
/// the served bytes without re-pinning them on the other side stops the two
/// from talking, silently, until the next rotation fails.
///
/// The certificate is printed rather than kept: `deploy.sh` reads it off this
/// output and hands it to the container, which is what keeps an operator from
/// copying base64 between two shells.
pub fn initialize(
    bind: SocketAddr,
    astra_certificate_path: &Path,
    authority: Option<SocketAddr>,
    astra_authority_certificate_path: Option<&Path>,
    rotate: bool,
) -> Result<TransportIdentities> {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

    anyhow::ensure!(
        authority.is_some() == astra_authority_certificate_path.is_some(),
        "the dialling half needs both --authority and --astra-authority-certificate; only one \
         was given, and half a pairing is a renewal that never works"
    );
    let path = path();
    if !rotate {
        if let Some(existing) = AstraChannel::load_from(&path)? {
            let wanted = std::fs::read(astra_certificate_path).with_context(|| {
                format!(
                    "reading Astra's transport certificate {}",
                    astra_certificate_path.display()
                )
            })?;
            // The dialling half is compared too: a second run that named a
            // different authority, or none where one was recorded, would
            // otherwise return the certificate already served and leave the
            // document describing the previous deployment.
            let same_authority = match (&existing.authority, authority) {
                (Some(existing), Some(wanted)) => existing.address == wanted,
                (None, None) => true,
                _ => false,
            };
            anyhow::ensure!(
                existing.bind == bind
                    && existing.astra_certificate.as_bytes() == wanted
                    && same_authority,
                "an Astra channel identity already exists at {} and it pins something else; use \
                 --rotate to replace it explicitly — the gateway's certificate changes with it, \
                 and Astra must be re-pinned in the same breath",
                path.display()
            );
            let client = existing
                .authority
                .as_ref()
                .map(|authority| DerCertificate::new(authority.identity.certificate_der.clone()))
                .transpose()
                .map_err(|error| anyhow::anyhow!("the client channel certificate: {error}"))?;
            return Ok(TransportIdentities {
                served: DerCertificate::new(existing.identity.certificate_der)
                    .map_err(|error| anyhow::anyhow!("the served channel certificate: {error}"))?,
                client,
            });
        }
    }
    anyhow::ensure!(
        !bind.ip().is_unspecified(),
        "refusing to bind {bind}: the private lifecycle API belongs on the gateway's veth \
         address, not on every interface"
    );
    let astra_certificate =
        DerCertificate::new(std::fs::read(astra_certificate_path).with_context(|| {
            format!(
                "reading Astra's transport certificate {}",
                astra_certificate_path.display()
            )
        })?)
        .map_err(|error| anyhow::anyhow!("Astra's transport certificate: {error}"))?;

    let mut params =
        CertificateParams::new(vec![::astra_channel::INTERNAL_SERVER_NAME.to_string()])
            .context("building the channel certificate parameters")?;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now
        .checked_sub(time::Duration::minutes(5))
        .context("the channel certificate's start date is out of range")?;
    params.not_after = now
        .checked_add(time::Duration::days(IDENTITY_VALIDITY_DAYS))
        .context("the channel certificate's expiry date is out of range")?;
    let key_pair = KeyPair::generate().context("generating the Astra channel key")?;
    let certificate = params
        .self_signed(&key_pair)
        .context("creating the Astra channel certificate")?;
    let certificate_der = DerCertificate::new(certificate.der().to_vec())
        .map_err(|error| anyhow::anyhow!("generated channel certificate: {error}"))?;

    // The dialling half, when this deployment has one. A `clientAuth`
    // certificate under a different name: the two ends pin each other in two
    // roles, and one certificate holding both would let each be replayed into
    // the other's.
    let dialling = match astra_authority_certificate_path {
        Some(astra_authority_path) => {
            let astra_authority =
                DerCertificate::new(std::fs::read(astra_authority_path).with_context(|| {
                    format!(
                        "reading Astra's authority certificate {}",
                        astra_authority_path.display()
                    )
                })?)
                .map_err(|error| anyhow::anyhow!("Astra's authority certificate: {error}"))?;
            let mut params = CertificateParams::new(vec![CLIENT_IDENTITY_NAME.to_string()])
                .context("building the client channel certificate parameters")?;
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now
                .checked_sub(time::Duration::minutes(5))
                .context("the client channel certificate's start date is out of range")?;
            params.not_after = now
                .checked_add(time::Duration::days(IDENTITY_VALIDITY_DAYS))
                .context("the client channel certificate's expiry date is out of range")?;
            let key_pair = KeyPair::generate().context("generating the client channel key")?;
            let certificate = params
                .self_signed(&key_pair)
                .context("creating the client channel certificate")?;
            let der = DerCertificate::new(certificate.der().to_vec())
                .map_err(|error| anyhow::anyhow!("generated client certificate: {error}"))?;
            Some((
                der,
                Zeroizing::new(key_pair.serialize_der()),
                astra_authority,
            ))
        }
        None => None,
    };

    let served_private_key_der = Zeroizing::new(key_pair.serialize_der());
    let private_key = base64::engine::general_purpose::STANDARD.encode(&served_private_key_der);
    let stored = StoredChannel {
        bind,
        certificate: certificate_der.to_base64(),
        private_key: SecretString::new(private_key),
        astra_certificate: astra_certificate.to_base64(),
        authority,
        client_certificate: dialling
            .as_ref()
            .map(|(certificate, _, _)| certificate.to_base64()),
        client_private_key: dialling.as_ref().map(|(_, key, _)| {
            SecretString::new(base64::engine::general_purpose::STANDARD.encode(key.as_slice()))
        }),
        astra_authority_certificate: dialling.as_ref().map(|(_, _, astra)| astra.to_base64()),
    };
    if let Some(parent) = path.parent() {
        aether::private_file::create_private_dir(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let encoded = stored.encode()?;
    aether::private_file::write_private_atomic(&path, encoded.as_ref())
        .with_context(|| format!("writing {}", path.display()))?;

    // Built once here so an unusable pairing fails now, at the operator's
    // console, rather than at the first rotation.
    let channel = AstraChannel::load_from(&path)?
        .context("the Astra channel document was written and cannot be read back")?;
    channel.server_config()?;
    channel.authority_client()?;
    mem::drop(served_private_key_der);
    Ok(TransportIdentities {
        served: certificate_der,
        client: dialling.map(|(certificate, _, _)| certificate),
    })
}

/// The name the gateway's client certificate carries.
///
/// Distinct from [`::astra_channel::INTERNAL_SERVER_NAME`], which the
/// served certificate carries: two identities, two names, so a mis-pinned pair
/// cannot look like a working one right up to the pin comparison.
const CLIENT_IDENTITY_NAME: &str = "helios-gateway-client.internal";

/// What `heliosd init-astra-channel` produced, in both directions.
pub struct TransportIdentities {
    /// `serverAuth`. Astra pins it to dial this gateway.
    pub served: DerCertificate,
    /// `clientAuth`, absent when this deployment has no dialling half. Astra
    /// pins it to accept this gateway on its own listener.
    pub client: Option<DerCertificate>,
}

/// The gateway's half of the relayed client renewal (spec §8.1.2).
///
/// # Why this is not a proxy
///
/// Each method takes an identity the API layer **resolved from a source VIP**
/// and an object it deserialized into a named type. Nothing the client chose —
/// method, path, header, redirect — travels: the request that reaches Astra is
/// built here, and `caller_wg_public_key` is this gateway's own resolution
/// rather than a field the peer filled in. Astra compares the object's copy
/// against it and refuses a mismatch, so neither end has to trust the other's
/// word about who is asking.
///
/// # What it does not decide
///
/// Nothing. It holds no registry lock and takes no view on whether a renewal
/// is due, approved or refused: that is the authority's, and the gateway's own
/// registry only learns about it later, when Astra stages the candidate on the
/// other direction of this same veth. Every refusal is relayed as its coarse
/// class, because a finer one on the in-tunnel route would be an oracle about
/// other peers.
pub struct AstraRenewalRelay {
    client: ::astra_channel::AstraLifecycleClient,
}

impl AstraRenewalRelay {
    pub fn new(client: ::astra_channel::AstraLifecycleClient) -> Self {
        Self { client }
    }

    /// The caller, parsed once, before anything is relayed.
    fn caller(
        raw: &str,
    ) -> Result<
        aether::certificates::encoding::WireGuardKey,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        aether::certificates::encoding::WireGuardKey::parse(raw).map_err(|error| {
            tracing::error!(%error, "the resolved caller is not a WireGuard key");
            helios_api::certificates::TrustUpdateRefusal::Internal
        })
    }

    /// A plan refusal keeps Astra's sentence; any other failure is its class.
    fn chain_refusal(
        route: &str,
        error: ::astra_channel::ChannelError,
    ) -> helios_api::certificates::ChainRefusal {
        use helios_api::certificates::ChainRefusal;
        match error {
            ::astra_channel::ChannelError::Plan(reason) => ChainRefusal::Reason(reason),
            error => ChainRefusal::Class(Self::refuse(route, error)),
        }
    }

    /// One channel failure, logged with its reason and answered with a class.
    fn refuse(
        route: &str,
        error: ::astra_channel::ChannelError,
    ) -> helios_api::certificates::TrustUpdateRefusal {
        use ::astra_channel::ChannelError;
        use helios_api::certificates::TrustUpdateRefusal;
        match error {
            // A status the authority chose is relayed as what it means, not as
            // a gateway failure: `403` is a refusal the peer earned, and
            // reporting it as `500` would send an Orion into retrying
            // something that will never succeed.
            ChannelError::Status(status) => {
                tracing::warn!(route, %status, "the authority refused a relayed request");
                match status.as_u16() {
                    400 => TrustUpdateRefusal::Protocol,
                    403 => TrustUpdateRefusal::Rejected,
                    409 => TrustUpdateRefusal::Conflict,
                    412 => TrustUpdateRefusal::Stale,
                    429 => TrustUpdateRefusal::Throttled,
                    501 | 503 => TrustUpdateRefusal::Unavailable,
                    _ => TrustUpdateRefusal::Internal,
                }
            }
            error => {
                // The authority is unreachable, or answered something this
                // client cannot read. Either way the peer is not at fault and
                // retrying later is the right advice.
                tracing::error!(route, %error, "the authority could not be reached");
                TrustUpdateRefusal::Unavailable
            }
        }
    }
}

#[async_trait::async_trait]
impl ::astra_channel::TrustUpdatePreparer for AstraRenewalRelay {
    /// Relays one preparation and hands back whatever the authority built.
    ///
    /// The same coarse-class mapping as every other relayed call: this end
    /// decides nothing, and a finer reason on a route a peer can reach would
    /// be an oracle about the domain's state.
    async fn prepare(
        &self,
        relayed: &::astra_channel::RelayedTrustUpdatePreparation,
    ) -> Result<::astra_channel::PreparedTrustUpdate, helios_api::certificates::TrustUpdateRefusal>
    {
        self.client
            .prepare_trust_update(relayed)
            .await
            .map_err(|error| Self::refuse(::astra_channel::TRUST_UPDATE_PREPARE_PATH, error))
    }
}

#[async_trait::async_trait]
impl helios_api::certificates::OperatorCampaignRelay for AstraRenewalRelay {
    /// Reads one campaign operation on behalf of an administrator.
    ///
    /// No caller key is resolved here, and that is the difference from the
    /// renewal relay above: a campaign belongs to no peer. What bounds who may
    /// make one circulate is `require_admin` on the route; what authorizes it
    /// is the assertion and the `CA-PQ` signatures its objects carry. The
    /// administrator's stable WireGuard identity travels for Astra's
    /// structured service log only.
    async fn pending(
        &self,
        operator: &::astra_channel::OperatorIdentity,
    ) -> Result<::astra_channel::OperatorPendingList, helios_api::certificates::TrustUpdateRefusal>
    {
        self.client
            .operator_pending(&::astra_channel::RelayedOperatorCampaign {
                operator: operator.clone(),
            })
            .await
            .map_err(|error| Self::refuse("operator-pending", error))
    }

    async fn status(
        &self,
        operator: &::astra_channel::OperatorIdentity,
    ) -> Result<
        ::astra_channel::OperatorAuthorityStatus,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        self.client
            .operator_status(&::astra_channel::RelayedOperatorCampaign {
                operator: operator.clone(),
            })
            .await
            .map_err(|error| Self::refuse("operator-status", error))
    }

    async fn operation(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        operation: &aether::certificates::encoding::Id16,
    ) -> Result<::astra_channel::SigningOperationView, helios_api::certificates::TrustUpdateRefusal>
    {
        self.client
            .operator_operation(
                operation,
                &::astra_channel::RelayedOperatorCampaign {
                    operator: operator.clone(),
                },
            )
            .await
            .map_err(|error| Self::refuse("operator-operation", error))
    }

    async fn signer_request(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        operation: &aether::certificates::encoding::Id16,
        capability_token: &str,
    ) -> Result<
        ::astra_channel::OperatorSignerRequestResponse,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        self.client
            .operator_signer_request(
                operation,
                capability_token,
                &::astra_channel::RelayedOperatorCampaign {
                    operator: operator.clone(),
                },
            )
            .await
            .map_err(|error| Self::refuse("operator-signer-request", error))
    }

    async fn encrypted_vault(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        fingerprint: &aether::certificates::encoding::Fingerprint,
        capability_token: &str,
    ) -> Result<Vec<u8>, helios_api::certificates::TrustUpdateRefusal> {
        self.client
            .operator_encrypted_vault(
                fingerprint,
                capability_token,
                &::astra_channel::RelayedOperatorCampaign {
                    operator: operator.clone(),
                },
            )
            .await
            .map_err(|error| Self::refuse("operator-vault", error))
    }

    async fn signer_result(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        operation: &aether::certificates::encoding::Id16,
        capability_token: &str,
        result: Box<aether::certificates::status::AstraSignerResult>,
    ) -> Result<::astra_channel::SigningOperationView, helios_api::certificates::TrustUpdateRefusal>
    {
        self.client
            .operator_signer_result(
                operation,
                capability_token,
                &::astra_channel::RelayedOperatorSignerResult {
                    operator: operator.clone(),
                    result,
                },
            )
            .await
            .map_err(|error| Self::refuse("operator-signer-result", error))
    }

    /// Relays the vault copy to Astra's door, with the administrator it came
    /// through. The content is never logged: only the refusal class is.
    async fn vault_copy(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        copy: ::astra_channel::OperatorVaultCopy,
    ) -> Result<::astra_channel::OperatorVaultCopied, helios_api::certificates::TrustUpdateRefusal>
    {
        self.client
            .operator_vault_copy(&::astra_channel::RelayedOperatorVaultCopy {
                operator: operator.clone(),
                copy,
            })
            .await
            .map_err(|error| Self::refuse("operator-vault-copy", error))
    }

    /// Relays the gateway publication to Astra's door, with the administrator
    /// it came through. The door marks the transition and relays it to the
    /// gateway; this end carries the epoch and maps the answer onto its class.
    async fn publish_gateway_transition(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        request: ::astra_channel::OperatorGatewayPublish,
    ) -> Result<
        ::astra_channel::OperatorGatewayPublished,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        self.client
            .operator_gateway_publish(&::astra_channel::RelayedOperatorGatewayPublish {
                operator: operator.clone(),
                request,
            })
            .await
            .map_err(|error| Self::refuse("operator-gateway-publish", error))
    }

    /// Relays the next chain step to Astra's door, for the administrator it
    /// came through. A plan refusal keeps the sentence Astra gave, which the
    /// operator reads; any other failure is its class.
    async fn chain_next(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        expected_step: Option<usize>,
    ) -> Result<::astra_channel::OperatorChainStep, helios_api::certificates::ChainRefusal> {
        self.client
            .operator_chain_next(&::astra_channel::RelayedChainStep {
                operator: operator.clone(),
                expected_step,
            })
            .await
            .map_err(|error| Self::chain_refusal("operator-chain-next", error))
    }

    /// Relays the reopening of the chain's current step to Astra's door. Its
    /// refusals are read as `chain_next`'s are.
    async fn chain_reopen(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        expected_step: Option<usize>,
    ) -> Result<::astra_channel::OperatorChainStep, helios_api::certificates::ChainRefusal> {
        self.client
            .operator_chain_reopen(&::astra_channel::RelayedChainStep {
                operator: operator.clone(),
                expected_step,
            })
            .await
            .map_err(|error| Self::chain_refusal("operator-chain-reopen", error))
    }

    /// Relays the abandonment of the chain's plan to Astra's door.
    async fn chain_abandon(
        &self,
        operator: &::astra_channel::OperatorIdentity,
    ) -> Result<(), helios_api::certificates::TrustUpdateRefusal> {
        self.client
            .operator_chain_abandon(&::astra_channel::RelayedOperatorCampaign {
                operator: operator.clone(),
            })
            .await
            .map_err(|error| Self::refuse("operator-chain-abandon", error))
    }

    /// Relays an opening to Astra's door, with the administrator it came
    /// through. The door decides what the tunnel may open; this end only
    /// carries the request and maps the answer onto its coarse class.
    async fn open(
        &self,
        operator: &::astra_channel::OperatorIdentity,
        request: ::astra_channel::OperatorOpenRequest,
    ) -> Result<::astra_channel::OperatorOpened, helios_api::certificates::TrustUpdateRefusal> {
        self.client
            .operator_open(&::astra_channel::RelayedOperatorOpen {
                operator: operator.clone(),
                request,
            })
            .await
            .map_err(|error| Self::refuse("operator-open", error))
    }
}

#[async_trait::async_trait]
impl helios_api::certificates::ClientRenewalRelay for AstraRenewalRelay {
    async fn open(
        &self,
        caller_wg_public_key: &str,
        request: Box<aether::certificates::client::ClientCertificateRotationRequest>,
    ) -> Result<
        ::astra_channel::ClientRenewalOperationView,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        let caller = Self::caller(caller_wg_public_key)?;
        self.client
            .request_rotation(&::astra_channel::RelayedRotationRequest {
                caller_wg_public_key: caller,
                request,
            })
            .await
            .map_err(|error| Self::refuse("request", error))
    }

    async fn operation(
        &self,
        caller_wg_public_key: &str,
        operation: &aether::certificates::encoding::Id16,
    ) -> Result<
        ::astra_channel::ClientRenewalOperationView,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        let caller = Self::caller(caller_wg_public_key)?;
        self.client
            .operation(
                operation,
                &::astra_channel::RelayedOperationQuery {
                    caller_wg_public_key: caller,
                },
            )
            .await
            .map_err(|error| Self::refuse("operation", error))
    }

    async fn signer_request(
        &self,
        caller_wg_public_key: &str,
        operation: &aether::certificates::encoding::Id16,
        capability_token: &str,
    ) -> Result<
        ::astra_channel::ClientRenewalSignerRequest,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        let caller = Self::caller(caller_wg_public_key)?;
        self.client
            .signer_request(
                operation,
                capability_token,
                &::astra_channel::RelayedOperationQuery {
                    caller_wg_public_key: caller,
                },
            )
            .await
            .map_err(|error| Self::refuse("signer-request", error))
    }

    async fn signer_result(
        &self,
        caller_wg_public_key: &str,
        operation: &aether::certificates::encoding::Id16,
        capability_token: &str,
        approval: Box<aether::certificates::approval::AstraRenewalApproval>,
    ) -> Result<
        ::astra_channel::ClientRenewalOperationView,
        helios_api::certificates::TrustUpdateRefusal,
    > {
        let caller = Self::caller(caller_wg_public_key)?;
        self.client
            .signer_result(
                operation,
                capability_token,
                &::astra_channel::ClientRenewalSignerResult {
                    caller_wg_public_key: caller,
                    approval,
                },
            )
            .await
            .map_err(|error| Self::refuse("signer-result", error))
    }
}

/// The relay, when this gateway has a dialling half.
///
/// `Ok(None)` is a deployment whose authority only receives — a supported
/// state, and the one every deployment starts in. The renewal routes then
/// answer `503`: the route exists and the client is right to use it; what is
/// missing is the authority behind it.
pub fn relay() -> Option<AstraRenewalRelay> {
    let channel = match AstraChannel::load() {
        Ok(Some(channel)) => channel,
        Ok(None) => return None,
        Err(error) => {
            tracing::error!(%error, "the Astra channel document is unusable — no renewal relay");
            return None;
        }
    };
    match channel.authority_client() {
        Ok(Some(client)) => {
            tracing::info!(
                authority = %client.address(),
                "client renewal relay ready; renewals are relayed on the private veth"
            );
            Some(AstraRenewalRelay::new(client))
        }
        Ok(None) => {
            tracing::info!(
                "no authority address in the Astra channel document: the four renewal routes \
                 answer 503 until `heliosd init-astra-channel --authority` is run"
            );
            None
        }
        Err(error) => {
            tracing::error!(%error, "the renewal relay identity is unusable — the routes stay 503");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn astra_certificate(directory: &Path) -> PathBuf {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
        std::fs::create_dir_all(directory).unwrap();
        let mut params = CertificateParams::new(vec!["astra.internal".to_string()]).unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key_pair = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let path = directory.join("astra.der");
        std::fs::write(&path, certificate.der().as_ref()).unwrap();
        path
    }

    fn astra_authority_certificate(directory: &Path, name: &str) -> PathBuf {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
        std::fs::create_dir_all(directory).unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key_pair = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let path = directory.join("astra-authority.der");
        std::fs::write(&path, certificate.der().as_ref()).unwrap();
        path
    }

    /// `HELIOS_ASTRA_CHANNEL` is process-wide, exactly like
    /// `HELIOS_NETWORK_CONFIG`: without a lock two parallel tests read each
    /// other's file.
    fn isolated(directory: &Path) -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
        std::env::set_var("HELIOS_ASTRA_CHANNEL", directory.join("astra-channel.json"));
        guard
    }

    /// A full store on the authority is a `429`, relayed as such: collapsing
    /// it to `Internal` would show an operator a gateway fault for what is a
    /// queue to drain.
    #[test]
    fn relayed_429_is_throttled_and_not_internal() {
        use helios_api::certificates::TrustUpdateRefusal;
        let refusal = AstraRenewalRelay::refuse(
            "operator-open",
            ::astra_channel::ChannelError::Status(axum::http::StatusCode::TOO_MANY_REQUESTS),
        );
        assert_eq!(refusal, TrustUpdateRefusal::Throttled);
    }

    /// A copy held back is relayed as such: `Internal` would have Orion show a
    /// gateway fault for what passes at the next attempt.
    #[test]
    fn relayed_409_is_a_conflict_and_not_internal() {
        use helios_api::certificates::TrustUpdateRefusal;
        let refusal = AstraRenewalRelay::refuse(
            "operator-vault-copy",
            ::astra_channel::ChannelError::Status(axum::http::StatusCode::CONFLICT),
        );
        assert_eq!(refusal, TrustUpdateRefusal::Conflict);
    }

    /// A vault copy behind or diverging from the one the authority holds is
    /// `412` to the administrator who sent it: collapsing it to `Internal`
    /// would show a gateway fault for a copy that must be re-taken.
    #[test]
    fn relayed_412_is_stale_and_not_internal() {
        use helios_api::certificates::TrustUpdateRefusal;
        let refusal = AstraRenewalRelay::refuse(
            "operator-vault-copy",
            ::astra_channel::ChannelError::Status(axum::http::StatusCode::PRECONDITION_FAILED),
        );
        assert_eq!(refusal, TrustUpdateRefusal::Stale);
    }

    #[test]
    fn authority_statuses_map_to_their_coarse_refusal_classes() {
        use axum::http::StatusCode;
        use helios_api::certificates::TrustUpdateRefusal as Refusal;

        for (status, expected) in [
            (StatusCode::BAD_REQUEST, Refusal::Protocol),
            (StatusCode::FORBIDDEN, Refusal::Rejected),
            (StatusCode::CONFLICT, Refusal::Conflict),
            (StatusCode::PRECONDITION_FAILED, Refusal::Stale),
            (StatusCode::TOO_MANY_REQUESTS, Refusal::Throttled),
            (StatusCode::NOT_IMPLEMENTED, Refusal::Unavailable),
            (StatusCode::SERVICE_UNAVAILABLE, Refusal::Unavailable),
            (StatusCode::UNAUTHORIZED, Refusal::Internal),
            (StatusCode::PAYLOAD_TOO_LARGE, Refusal::Internal),
            (StatusCode::INTERNAL_SERVER_ERROR, Refusal::Internal),
        ] {
            assert_eq!(
                AstraRenewalRelay::refuse(
                    "operator-test",
                    ::astra_channel::ChannelError::Status(status),
                ),
                expected,
                "authority status {status} must remain coarse"
            );
        }
    }

    #[test]
    fn transport_and_response_failures_are_unavailable_to_the_caller() {
        use helios_api::certificates::TrustUpdateRefusal;

        let errors = [
            ::astra_channel::ChannelError::Tls("handshake failed".into()),
            ::astra_channel::ChannelError::Pin("certificate mismatch".into()),
            ::astra_channel::ChannelError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "authority offline",
            )),
            ::astra_channel::ChannelError::Body("invalid response body".into()),
        ];
        for error in errors {
            assert_eq!(
                AstraRenewalRelay::refuse("trust-update", error),
                TrustUpdateRefusal::Unavailable
            );
        }
    }

    #[test]
    fn chain_refusal_preserves_the_authority_plan_sentence_and_coarsens_other_errors() {
        use helios_api::certificates::{ChainRefusal, TrustUpdateRefusal};

        assert_eq!(
            AstraRenewalRelay::chain_refusal(
                "operator-chain-next",
                ::astra_channel::ChannelError::Plan("step still has an open operation".into()),
            ),
            ChainRefusal::Reason("step still has an open operation".into())
        );
        assert_eq!(
            AstraRenewalRelay::chain_refusal(
                "operator-chain-next",
                ::astra_channel::ChannelError::Status(axum::http::StatusCode::CONFLICT),
            ),
            ChainRefusal::Class(TrustUpdateRefusal::Conflict)
        );
        assert_eq!(
            AstraRenewalRelay::chain_refusal(
                "operator-chain-next",
                ::astra_channel::ChannelError::Tls("offline".into()),
            ),
            ChainRefusal::Class(TrustUpdateRefusal::Unavailable)
        );
    }

    #[test]
    fn resolved_renewal_caller_is_parsed_once_and_invalid_identity_is_internal() {
        use aether::certificates::encoding::WireGuardKey;
        use helios_api::certificates::TrustUpdateRefusal;

        let key = WireGuardKey::from_bytes([0x42; 32]);
        assert_eq!(AstraRenewalRelay::caller(&key.to_base64()), Ok(key));
        assert!(matches!(
            AstraRenewalRelay::caller("not a WireGuard key"),
            Err(TrustUpdateRefusal::Internal)
        ));
    }

    /// A gateway with no channel document is a gateway without an authority,
    /// which is a supported state — not an error.
    #[test]
    fn an_absent_document_is_not_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        assert!(AstraChannel::load().unwrap().is_none());
    }

    #[test]
    fn stored_channel_debug_redacts_private_keys_without_changing_json() {
        let stored = StoredChannel {
            bind: "10.88.0.1:8444".parse().unwrap(),
            certificate: "served-certificate".into(),
            private_key: SecretString::new(
                base64::engine::general_purpose::STANDARD.encode(b"served-private-key"),
            ),
            astra_certificate: "astra-certificate".into(),
            authority: Some("10.88.0.2:8444".parse().unwrap()),
            client_certificate: Some("client-certificate".into()),
            client_private_key: Some(SecretString::new(
                base64::engine::general_purpose::STANDARD.encode(b"client-private-key"),
            )),
            astra_authority_certificate: Some("astra-authority-certificate".into()),
        };

        let debug = format!("{stored:?}");
        assert!(debug.contains("served-certificate"));
        assert!(debug.contains("client-certificate"));
        assert!(debug.contains("SecretString(***)"));
        assert!(!debug.contains(stored.private_key.expose()));
        assert!(!debug.contains(stored.client_private_key.as_ref().unwrap().expose()));

        let encoded = stored.encode().unwrap();
        let json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(json["private_key"], stored.private_key.expose());
        assert_eq!(
            json["client_private_key"],
            stored.client_private_key.as_ref().unwrap().expose()
        );
        let decoded: StoredChannel = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.bind, stored.bind);
        assert_eq!(decoded.certificate, stored.certificate);
        assert_eq!(decoded.astra_certificate, stored.astra_certificate);
        assert_eq!(decoded.authority, stored.authority);
        assert_eq!(decoded.client_certificate, stored.client_certificate);
        assert_eq!(
            decoded.astra_authority_certificate,
            stored.astra_authority_certificate
        );
        assert_eq!(decoded.private_key, stored.private_key);
        assert_eq!(decoded.client_private_key, stored.client_private_key);

        let mut invalid = decoded;
        invalid.private_key = SecretString::new("not-base64\"}");
        assert!(invalid.encode().is_err());
        invalid.private_key = SecretString::default();
        assert!(invalid.encode().is_err());
        invalid.private_key = stored.private_key.duplicate();
        invalid.client_private_key = None;
        let encoded = invalid.encode().unwrap();
        let decoded: StoredChannel = serde_json::from_slice(&encoded).unwrap();
        assert!(decoded.client_private_key.is_none());
        invalid.certificate = "a".repeat(MAX_CHANNEL_DOCUMENT_BYTES);
        assert!(invalid
            .encode()
            .unwrap_err()
            .to_string()
            .contains("too large"));
    }

    #[test]
    fn an_oversized_channel_document_is_refused_before_parsing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("astra-channel.json");
        std::fs::write(&path, vec![b' '; MAX_CHANNEL_DOCUMENT_BYTES + 1]).unwrap();
        assert!(AstraChannel::load_from(&path)
            .err()
            .unwrap()
            .to_string()
            .contains("too large"));
    }

    /// The round trip: create, read back, and build a server configuration
    /// that pins exactly the certificate that was handed in.
    #[test]
    fn an_initialized_channel_loads_and_pins_astra() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra = astra_certificate(directory.path());

        let served =
            initialize("10.88.0.1:8444".parse().unwrap(), &astra, None, None, false).unwrap();
        let channel = AstraChannel::load().unwrap().expect("channel");
        assert_eq!(channel.bind, "10.88.0.1:8444".parse().unwrap());
        assert_eq!(channel.identity.certificate_der, served.served.as_bytes());
        assert_eq!(
            channel.astra_certificate.as_bytes(),
            std::fs::read(&astra).unwrap()
        );
        channel.server_config().expect("server configuration");

        // Run again with the same pairing: the same certificate comes back, so
        // a resumed deployment finishes what an interrupted one started.
        let again =
            initialize("10.88.0.1:8444".parse().unwrap(), &astra, None, None, false).unwrap();
        assert_eq!(again.served.as_bytes(), served.served.as_bytes());

        // A different pin, on the other hand, is a replacement — and a
        // replacement the other end has not been told about breaks the link.
        let other = astra_certificate(&directory.path().join("other"));
        assert!(
            initialize("10.88.0.1:8444".parse().unwrap(), &other, None, None, false).is_err(),
            "a changed pin was adopted without --rotate"
        );
        // So is a different address: the pairing includes where it is served.
        assert!(initialize("10.88.0.1:9999".parse().unwrap(), &astra, None, None, false).is_err());

        let rotated =
            initialize("10.88.0.1:8444".parse().unwrap(), &other, None, None, true).unwrap();
        assert_ne!(rotated.served.as_bytes(), served.served.as_bytes());
    }

    #[test]
    fn a_complete_authority_pair_loads_and_builds_the_pinned_client() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());
        let astra_server = astra_authority_certificate(
            directory.path(),
            ::astra_channel::ASTRA_INTERNAL_SERVER_NAME,
        );

        let identities = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&astra_server),
            false,
        )
        .expect("complete dialling pair");

        assert!(identities.client.is_some());
        let channel = AstraChannel::load().unwrap().expect("stored channel");
        assert_eq!(
            channel.authority.as_ref().unwrap().address,
            "10.88.0.2:8444".parse().unwrap()
        );
        assert!(channel
            .authority_client()
            .expect("client TLS configuration")
            .is_some());
    }

    #[test]
    fn changing_the_authority_address_requires_explicit_rotation() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());
        let astra_server = astra_authority_certificate(
            directory.path(),
            ::astra_channel::ASTRA_INTERNAL_SERVER_NAME,
        );
        let initial = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&astra_server),
            false,
        )
        .expect("initial authority pairing");

        let error = match initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.3:8444".parse().unwrap()),
            Some(&astra_server),
            false,
        ) {
            Ok(_) => panic!("changing the remote endpoint changes the pairing"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("pins something else"));

        let rotated = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.3:8444".parse().unwrap()),
            Some(&astra_server),
            true,
        )
        .expect("explicit rotation accepts a changed pairing");
        assert_ne!(rotated.served.as_bytes(), initial.served.as_bytes());
        let channel = AstraChannel::load().unwrap().expect("rotated channel");
        assert_eq!(
            channel.authority.as_ref().unwrap().address,
            "10.88.0.3:8444".parse().unwrap()
        );
    }

    #[test]
    fn every_incomplete_authority_pair_is_refused_when_loaded() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra = astra_certificate(directory.path());
        let astra_server = astra_authority_certificate(
            directory.path(),
            ::astra_channel::ASTRA_INTERNAL_SERVER_NAME,
        );
        initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&astra_server),
            false,
        )
        .unwrap();

        let path = path();
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let fields = [
            "authority",
            "client_certificate",
            "client_private_key",
            "astra_authority_certificate",
        ];
        for mask in 0u8..(1 << fields.len()) {
            let mut candidate = document.clone();
            for (index, field) in fields.iter().enumerate() {
                if mask & (1 << index) == 0 {
                    candidate.as_object_mut().unwrap().remove(*field);
                }
            }
            std::fs::write(&path, serde_json::to_vec(&candidate).unwrap()).unwrap();
            let loaded = AstraChannel::load_from(&path);
            if mask == 0 || mask == (1 << fields.len()) - 1 {
                assert!(loaded.is_ok(), "complete tuple mask {mask:#06b}");
            } else {
                let error = loaded.err().expect("partial tuple must be refused");
                assert!(
                    error.to_string().contains("only part of the dialling half"),
                    "mask {mask:#06b}: {error}"
                );
            }
        }
    }

    #[test]
    fn initialization_requires_both_authority_arguments() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let missing = directory.path().join("not-read-before-argument-check.der");

        for (authority, certificate) in [
            (Some("10.88.0.2:8444".parse().unwrap()), None),
            (None, Some(missing.as_path())),
        ] {
            let error = initialize(
                "10.88.0.1:8444".parse().unwrap(),
                &missing,
                authority,
                certificate,
                false,
            )
            .err()
            .expect("half a dialling configuration must be rejected");
            assert!(error.to_string().contains("needs both"), "{error:#}");
        }
    }

    #[test]
    fn initialization_reports_a_missing_authority_certificate_file() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());
        let missing = directory.path().join("missing-authority.der");

        let error = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&missing),
            false,
        )
        .err()
        .expect("an unreadable authority pin must prevent initialization");

        assert!(
            error
                .to_string()
                .contains("reading Astra's authority certificate"),
            "{error:#}"
        );
    }

    #[test]
    fn initialization_rejects_a_malformed_authority_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());
        let malformed = directory.path().join("malformed-authority.der");
        std::fs::write(&malformed, b"not a DER certificate").unwrap();

        let error = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&malformed),
            false,
        )
        .err()
        .expect("a malformed pin must prevent initialization");

        assert!(
            error.to_string().contains("pinned peer certificate"),
            "{error:#}"
        );
    }

    #[test]
    fn initialization_rejects_an_authority_pin_without_server_auth_usage() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());

        // This valid certificate is suitable for Astra to authenticate the
        // gateway, but not for the gateway to authenticate Astra as server.
        let error = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&astra_client),
            false,
        )
        .err()
        .expect("the authority pin must carry serverAuth");

        assert!(
            error.to_string().contains("Server end can use"),
            "{error:#}"
        );
    }

    #[test]
    fn initialization_accepts_a_pinned_server_certificate_with_another_dns_name() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());
        let wrong_name = astra_authority_certificate(directory.path(), "another-name.internal");

        let result = initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&wrong_name),
            false,
        );

        assert!(
            result.is_ok(),
            "initialization checks the server role and pin bytes, not the certificate DNS name"
        );
    }

    #[test]
    fn loading_a_pair_defers_private_key_parsing_until_client_construction() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra_client = astra_certificate(directory.path());
        let astra_server = astra_authority_certificate(
            directory.path(),
            ::astra_channel::ASTRA_INTERNAL_SERVER_NAME,
        );
        initialize(
            "10.88.0.1:8444".parse().unwrap(),
            &astra_client,
            Some("10.88.0.2:8444".parse().unwrap()),
            Some(&astra_server),
            false,
        )
        .unwrap();

        let path = path();
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        document["client_private_key"] = serde_json::json!(
            base64::engine::general_purpose::STANDARD.encode(b"not a PKCS#8 key")
        );
        std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

        let channel = AstraChannel::load()
            .unwrap()
            .expect("decoded channel document");
        let error = channel
            .authority_client()
            .err()
            .expect("invalid key must not build a TLS client");
        assert!(error.to_string().contains("key"), "{error}");
    }

    /// A wildcard bind publishes the lifecycle API on the WAN and inside the
    /// tunnel. It is refused when the document is written and again when it is
    /// read, because a document may arrive from somewhere other than `init`.
    #[test]
    fn a_wildcard_bind_is_refused_at_both_ends() {
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());
        let astra = astra_certificate(directory.path());

        assert!(initialize("0.0.0.0:8444".parse().unwrap(), &astra, None, None, false).is_err());

        initialize("10.88.0.1:8444".parse().unwrap(), &astra, None, None, true).unwrap();
        let path = path();
        let mut stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        stored["bind"] = serde_json::json!("0.0.0.0:8444");
        std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(
            AstraChannel::load().is_err(),
            "a hand-edited wildcard bind was accepted"
        );
    }

    /// A pin that cannot authenticate a client is refused when the identity is
    /// created, at the operator's console — not at the first rotation.
    #[test]
    fn a_pin_that_cannot_authenticate_a_client_is_refused_at_init() {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
        let directory = tempfile::tempdir().unwrap();
        let _guard = isolated(directory.path());

        let mut params = CertificateParams::new(vec!["astra.internal".to_string()]).unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key_pair = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let wrong = directory.path().join("wrong.der");
        std::fs::write(&wrong, certificate.der().as_ref()).unwrap();

        assert!(initialize("10.88.0.1:8444".parse().unwrap(), &wrong, None, None, false).is_err());
    }

    async fn local_authority(
        router: axum::Router,
    ) -> (
        AstraRenewalRelay,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        use ::astra_channel::ASTRA_INTERNAL_SERVER_NAME;
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

        let identity = |name: &str, usage| {
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate().unwrap();
            ChannelIdentity {
                certificate_der: params.self_signed(&key).unwrap().der().to_vec(),
                private_key_der: key.serialize_der(),
            }
        };
        let authority = identity(
            ASTRA_INTERNAL_SERVER_NAME,
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let gateway = identity(CLIENT_IDENTITY_NAME, ExtendedKeyUsagePurpose::ClientAuth);
        let authority_pin = DerCertificate::new(authority.certificate_der.clone()).unwrap();
        let gateway_pin = DerCertificate::new(gateway.certificate_der.clone()).unwrap();
        let server_tls = ::astra_channel::server_config(&authority, &gateway_pin).unwrap();
        let client_tls = ::astra_channel::client_config(&gateway, &authority_pin).unwrap();

        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let server = tokio::spawn(::astra_channel::serve(
            address,
            server_tls,
            router,
            "/internal/",
        ));
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while tokio::net::TcpStream::connect(address).await.is_err() {
                assert!(!server.is_finished(), "the local authority must start");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the mock authority accepts loopback connections");

        let relay = AstraRenewalRelay::new(::astra_channel::AstraLifecycleClient::new(
            address, client_tls,
        ));
        (relay, server)
    }

    #[tokio::test]
    async fn authority_relays_keep_the_resolved_identity_and_preserve_plan_guidance() {
        use ::astra_channel::{
            OperatorIdentity, RelayedChainStep, RelayedOperationQuery, RelayedOperatorCampaign,
            ASTRA_INTERNAL_PREFIX, OPERATOR_CHAIN_NEXT_ROUTE, OPERATOR_PENDING_ROUTE,
        };
        use aether::certificates::encoding::{Id16, WireGuardKey};
        use axum::{extract::Path as RoutePath, http::StatusCode, routing::post, Json, Router};
        use helios_api::certificates::TrustUpdateRefusal;
        use helios_api::certificates::{ChainRefusal, ClientRenewalRelay, OperatorCampaignRelay};
        let caller = WireGuardKey::from_bytes([0x51; 32]);
        let operator = OperatorIdentity::WireGuard { public_key: caller };
        let operation = Id16::new([0x19; 16]).unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pending = Arc::clone(&seen);
        let chain = Arc::clone(&seen);
        let renewal = Arc::clone(&seen);
        let router = Router::new()
            .route(
                OPERATOR_PENDING_ROUTE,
                post(
                    move |headers: axum::http::HeaderMap,
                          Json(input): Json<RelayedOperatorCampaign>| async move {
                        assert!(!headers.contains_key(axum::http::header::AUTHORIZATION));
                        pending.lock().unwrap().push(("pending", input.operator));
                        StatusCode::FORBIDDEN
                    },
                ),
            )
            .route(
                OPERATOR_CHAIN_NEXT_ROUTE,
                post(move |Json(input): Json<RelayedChainStep>| async move {
                    assert_eq!(input.expected_step, Some(7));
                    chain.lock().unwrap().push(("chain", input.operator));
                    (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({"message": "wait for the activation window"})),
                    )
                }),
            )
            .route(
                &format!("{ASTRA_INTERNAL_PREFIX}operations/{{operation}}"),
                post(
                    move |RoutePath(operation_id): RoutePath<String>,
                          Json(input): Json<RelayedOperationQuery>| async move {
                        assert_eq!(operation_id, operation.to_string());
                        renewal.lock().unwrap().push((
                            "renewal",
                            OperatorIdentity::WireGuard {
                                public_key: input.caller_wg_public_key,
                            },
                        ));
                        StatusCode::SERVICE_UNAVAILABLE
                    },
                ),
            );

        let (relay, server) = local_authority(router).await;
        assert_eq!(
            relay.pending(&operator).await.unwrap_err(),
            TrustUpdateRefusal::Rejected
        );
        assert_eq!(
            relay.chain_next(&operator, Some(7)).await.unwrap_err(),
            ChainRefusal::Reason("wait for the activation window".into())
        );
        assert_eq!(
            ClientRenewalRelay::operation(&relay, &caller.to_base64(), &operation)
                .await
                .unwrap_err(),
            TrustUpdateRefusal::Unavailable
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [
                ("pending", operator.clone()),
                ("chain", operator.clone()),
                ("renewal", operator)
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn operator_relay_carries_campaign_publication_and_vault_results() {
        use ::astra_channel::{
            bearer_token, OperatorGatewayPublish, OperatorGatewayPublished, OperatorIdentity,
            OperatorOpenAction, OperatorOpenRequest, OperatorOpened, OperatorVaultCopied,
            OperatorVaultCopy, RelayedOperatorCampaign, RelayedOperatorGatewayPublish,
            RelayedOperatorOpen, RelayedOperatorVaultCopy, OPERATOR_CHAIN_ABANDON_ROUTE,
            OPERATOR_GATEWAY_PUBLISH_ROUTE, OPERATOR_OPEN_ROUTE, OPERATOR_VAULT_COPY_ROUTE,
            OPERATOR_VAULT_ROUTE,
        };
        use aether::certificates::{
            encoding::{Fingerprint, Id16, WireGuardKey},
            status::CampaignScope,
        };
        use axum::{
            extract::Path as RoutePath,
            http::{HeaderMap, StatusCode},
            routing::post,
            Json, Router,
        };
        use helios_api::certificates::OperatorCampaignRelay;

        let operator = OperatorIdentity::WireGuard {
            public_key: WireGuardKey::from_bytes([0x55; 32]),
        };
        let operation = Id16::new([0x27; 16]).unwrap();
        let campaign = Id16::new([0x28; 16]).unwrap();
        let transition = Fingerprint::of(b"transition fixture");
        let ciphertext = b"opaque encrypted vault fixture";
        let fingerprint = Fingerprint::of(ciphertext);
        let router = Router::new()
            .route(
                OPERATOR_OPEN_ROUTE,
                post({
                    let operator = operator.clone();
                    move |headers: HeaderMap, Json(input): Json<RelayedOperatorOpen>| async move {
                        assert_eq!(input.operator, operator);
                        assert!(bearer_token(&headers).is_none());
                        assert_eq!(input.request.action, OperatorOpenAction::FleetLeafs);
                        assert_eq!(input.request.window_secs, 120);
                        Json(OperatorOpened {
                            operation_id: operation,
                            campaign_id: campaign,
                            campaign_fingerprint: Fingerprint::of(b"campaign fixture"),
                            scope: CampaignScope::FleetLeafs,
                            target_count: 3,
                            required_credentials: 2,
                            expires_at: 240,
                            revocation_expiries: None,
                            delegation_request: None,
                            gateway_certificate: None,
                        })
                    }
                }),
            )
            .route(
                OPERATOR_GATEWAY_PUBLISH_ROUTE,
                post({
                    let operator = operator.clone();
                    move |Json(input): Json<RelayedOperatorGatewayPublish>| async move {
                        assert_eq!(input.operator, operator);
                        assert_eq!(input.request.transition_fingerprint, transition);
                        Json(OperatorGatewayPublished {
                            epoch: input.request.epoch,
                            relayed: true,
                        })
                    }
                }),
            )
            .route(
                OPERATOR_VAULT_COPY_ROUTE,
                post({
                    let operator = operator.clone();
                    move |Json(input): Json<RelayedOperatorVaultCopy>| async move {
                        use base64::Engine as _;
                        assert_eq!(input.operator, operator);
                        assert!(!input.copy.replace_newer);
                        let forwarded = base64::engine::general_purpose::STANDARD
                            .decode(&input.copy.vault_base64)
                            .unwrap();
                        Json(OperatorVaultCopied {
                            fingerprint: Fingerprint::of(&forwarded),
                            credential_registry_epoch: None,
                        })
                    }
                }),
            )
            .route(
                OPERATOR_VAULT_ROUTE,
                post({
                    let operator = operator.clone();
                    move |RoutePath(name): RoutePath<String>,
                          headers: HeaderMap,
                          Json(input): Json<RelayedOperatorCampaign>| async move {
                        assert_eq!(input.operator, operator);
                        assert_eq!(name, fingerprint.to_string());
                        assert_eq!(bearer_token(&headers), Some("vault-test-token"));
                        ciphertext.as_slice()
                    }
                }),
            )
            .route(
                OPERATOR_CHAIN_ABANDON_ROUTE,
                post({
                    let operator = operator.clone();
                    move |Json(input): Json<RelayedOperatorCampaign>| async move {
                        assert_eq!(input.operator, operator);
                        StatusCode::NO_CONTENT
                    }
                }),
            );
        let (relay, server) = local_authority(router).await;

        let opened = OperatorCampaignRelay::open(
            &relay,
            &operator,
            OperatorOpenRequest {
                action: OperatorOpenAction::FleetLeafs,
                reason: "routine certificate renewal".into(),
                requested_by: "fixture operator".into(),
                window_secs: 120,
            },
        )
        .await
        .unwrap();
        assert_eq!(opened.operation_id, operation);
        assert_eq!(opened.campaign_id, campaign);
        assert_eq!(opened.target_count, 3);
        assert_eq!(opened.required_credentials, 2);

        let published = relay
            .publish_gateway_transition(
                &operator,
                OperatorGatewayPublish {
                    epoch: 2,
                    transition_fingerprint: transition,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            published,
            OperatorGatewayPublished {
                epoch: 2,
                relayed: true
            }
        );

        use base64::Engine as _;
        let copied = relay
            .vault_copy(
                &operator,
                OperatorVaultCopy {
                    vault_base64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
                    credentials: None,
                    replace_newer: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(copied.fingerprint, fingerprint);
        assert_eq!(
            relay
                .encrypted_vault(&operator, &fingerprint, "vault-test-token")
                .await
                .unwrap(),
            ciphertext
        );
        relay.chain_abandon(&operator).await.unwrap();
        server.abort();
    }
}
