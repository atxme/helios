#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_in_result,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "test code: a panic or an overflow fails the test and never reaches a shipped binary"
    )
)]

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use aether::sig::{
    ArtifactPayload, BinaryReleasePayload, FirmwareRecoveryPayload, PublisherPublicKeys,
    PublisherSigner, ResealPayload, ResealRequest, SignedEnvelope, WireGuardRecoveryPayload,
    ML_DSA_65_PRIVATE_KEY_LEN,
};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "helios-publisher",
    about = "Off-gateway tool for the publisher's signed keys and artifacts"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generates a new Ed25519 + ML-DSA-65 epoch in a fresh directory.
    Keygen {
        #[arg(long, value_parser = positive_u32)]
        key_epoch: u32,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Signs restoration of a prepared firmware backup, off the gateway.
    FirmwareRecovery {
        #[arg(long)]
        request: PathBuf,
        #[arg(long, value_parser = positive_u32)]
        key_epoch: u32,
        #[arg(long)]
        ed25519_private_key: PathBuf,
        #[arg(long)]
        ml_dsa_65_private_key: PathBuf,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Signs a TPM reseal ticket for a request prepared by the gateway.
    ResealTicket {
        /// `ResealRequest` JSON written by `heliosd tpm prepare-reseal`.
        #[arg(long)]
        request: PathBuf,
        #[arg(long, value_parser = positive_u32)]
        key_epoch: u32,
        #[arg(long, value_parser = parse_digest)]
        expected_pcr_digest: Option<[u8; 32]>,
        #[arg(long)]
        ed25519_private_key: PathBuf,
        #[arg(long)]
        ml_dsa_65_private_key: PathBuf,
        /// Public keyring that will be compiled into the target firmware.
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Signs the restoration of a WireGuard gateway key, off the gateway.
    WgRecovery {
        /// `WireGuardRecoveryPayload` JSON, signed exactly as provided.
        #[arg(long)]
        request: PathBuf,
        #[arg(long, value_parser = positive_u32)]
        key_epoch: u32,
        #[arg(long)]
        ed25519_private_key: PathBuf,
        #[arg(long)]
        ml_dsa_65_private_key: PathBuf,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Signs the manifest of an already-built heliosd binary.
    BinaryRelease {
        #[arg(long, value_parser = positive_u32)]
        key_epoch: u32,
        #[arg(long, value_parser = positive_u64)]
        release_sequence: u64,
        #[arg(long, value_parser = release_channel)]
        channel: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        git_commit: String,
        #[arg(long)]
        target: String,
        #[arg(long, value_delimiter = ',')]
        features: Vec<String>,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        ed25519_private_key: PathBuf,
        #[arg(long)]
        ml_dsa_65_private_key: PathBuf,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Signs the content of an already-assembled installation bundle.
    ///
    /// Writes `manifest.json` at the root of the directory. The manifest
    /// exhaustively enumerates the content: a file added or modified
    /// afterward makes the installation fail.
    Bundle {
        /// Directory assembled by `cargo xtask bundle`.
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, value_parser = positive_u32)]
        key_epoch: u32,
        #[arg(long, value_parser = positive_u64)]
        release_sequence: u64,
        #[arg(long, value_parser = release_channel)]
        channel: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        git_commit: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        ed25519_private_key: PathBuf,
        #[arg(long)]
        ml_dsa_65_private_key: PathBuf,
        #[arg(long)]
        keyring: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen {
            key_epoch,
            output_dir,
        } => keygen(key_epoch, &output_dir),
        Command::FirmwareRecovery {
            request,
            key_epoch,
            ed25519_private_key,
            ml_dsa_65_private_key,
            keyring,
            output,
        } => {
            let payload: FirmwareRecoveryPayload = serde_json::from_slice(&fs::read(&request)?)
                .context("invalid firmware recovery request")?;
            payload.validate().map_err(anyhow::Error::msg)?;
            sign_request(
                payload,
                key_epoch,
                &ed25519_private_key,
                &ml_dsa_65_private_key,
                &keyring,
                &output,
            )?;
            println!(
                "Firmware recovery authorization written to {}",
                output.display()
            );
            Ok(())
        }
        Command::ResealTicket {
            request,
            key_epoch,
            expected_pcr_digest,
            ed25519_private_key,
            ml_dsa_65_private_key,
            keyring,
            output,
        } => {
            let prepared: ResealRequest =
                serde_json::from_slice(&fs::read(&request)?).context("invalid reseal request")?;
            sign_request(
                ResealPayload {
                    counter: prepared.counter,
                    sealed_blob_anchor: prepared.sealed_blob_anchor,
                    expected_pcr_digest,
                },
                key_epoch,
                &ed25519_private_key,
                &ml_dsa_65_private_key,
                &keyring,
                &output,
            )?;
            println!(
                "reseal ticket counter {}, epoch {key_epoch}, written to {}",
                prepared.counter,
                output.display()
            );
            Ok(())
        }
        Command::WgRecovery {
            request,
            key_epoch,
            ed25519_private_key,
            ml_dsa_65_private_key,
            keyring,
            output,
        } => {
            let payload: WireGuardRecoveryPayload = serde_json::from_slice(&fs::read(&request)?)
                .context("invalid WireGuard recovery request")?;
            sign_request(
                payload,
                key_epoch,
                &ed25519_private_key,
                &ml_dsa_65_private_key,
                &keyring,
                &output,
            )?;
            println!(
                "WireGuard recovery authorization written to {}",
                output.display()
            );
            Ok(())
        }
        Command::BinaryRelease {
            key_epoch,
            release_sequence,
            channel,
            version,
            git_commit,
            target,
            features,
            binary,
            ed25519_private_key,
            ml_dsa_65_private_key,
            keyring,
            output,
        } => sign_binary_release(
            key_epoch,
            release_sequence,
            channel,
            version,
            git_commit,
            target,
            features,
            &binary,
            &ed25519_private_key,
            &ml_dsa_65_private_key,
            &keyring,
            &output,
        ),
        Command::Bundle {
            dir,
            key_epoch,
            release_sequence,
            channel,
            version,
            git_commit,
            target,
            ed25519_private_key,
            ml_dsa_65_private_key,
            keyring,
        } => sign_bundle(
            &dir,
            key_epoch,
            release_sequence,
            channel,
            version,
            git_commit,
            target,
            &ed25519_private_key,
            &ml_dsa_65_private_key,
            &keyring,
        ),
    }
}

/// Signs the content of a bundle directory.
///
/// The `heliosd` binary is revalidated as an ELF for the declared target
/// before signing: signing a bundle whose executable does not match its
/// target would produce an authentic yet uninstallable artifact, discovered
/// only on the gateway.
#[expect(
    clippy::too_many_arguments,
    reason = "each release input is its own named argument: a bundling struct would only move the same list into one literal per call site"
)]
fn sign_bundle(
    dir: &Path,
    key_epoch: u32,
    release_sequence: u64,
    channel: String,
    version: String,
    git_commit: String,
    target: String,
    ed25519_path: &Path,
    ml_dsa_65_path: &Path,
    keyring_path: &Path,
) -> Result<()> {
    use helios_update::bundle;

    if version.trim().is_empty() || git_commit.trim().is_empty() || target.trim().is_empty() {
        bail!("version, commit, and target must be provided");
    }
    let signer = load_signer(key_epoch, ed25519_path, ml_dsa_65_path, keyring_path)?;

    let heliosd = dir.join("heliosd");
    if !heliosd.is_file() {
        bail!(
            "{} missing: a gateway bundle always contains the daemon",
            heliosd.display()
        );
    }
    helios_update::verify_elf(&heliosd, &target)
        .with_context(|| format!("ELF validation of {}", heliosd.display()))?;

    let files = bundle::collect(dir).context("listing the bundle's content")?;
    let payload = aether::sig::BundlePayload {
        product: bundle::BUNDLE_PRODUCT.to_string(),
        channel,
        release_sequence,
        version,
        git_commit,
        target,
        minimum_installer_version: helios_update::INSTALLER_VERSION,
        files,
    };
    payload
        .validate()
        .map_err(|e| anyhow::anyhow!("bundle content rejected: {e}"))?;

    let manifest = signer
        .sign(payload)
        .context("hybrid signature of the bundle manifest")?;
    let keyring = load_keyring(keyring_path)?;
    manifest
        .verify(&keyring)
        .context("self-verification of the produced manifest")?;

    let json = serde_json::to_vec_pretty(&manifest).context("serializing the manifest")?;
    let output = dir.join(bundle::BUNDLE_MANIFEST_FILE);
    write_new(&output, &json, false)?;

    println!(
        "bundle {} sequence {}, {} file(s), written to {}",
        manifest.payload.version,
        release_sequence,
        manifest.payload.files.len(),
        output.display()
    );
    for entry in &manifest.payload.files {
        println!("  {} {}", hex::encode(entry.sha256), entry.path);
    }
    Ok(())
}

fn keygen(key_epoch: u32, output_dir: &Path) -> Result<()> {
    create_private_dir(output_dir)?;
    let signer = PublisherSigner::generate(key_epoch).context("generating publisher keys")?;
    let (ed25519, ml_dsa_65) = signer
        .private_key_bytes()
        .context("serializing private keys")?;
    let public = signer.public_keys();

    write_new_secret(&output_dir.join("ed25519-private.pk8"), &ed25519)?;
    write_new_secret(&output_dir.join("ml-dsa-65-private.bin"), &ml_dsa_65)?;
    let json = helios_update::bundle::encode_publisher_keyring(&[public])
        .context("serializing the keyring")?;
    write_new(&output_dir.join("publisher-keyring.json"), &json, false)?;

    println!(
        "epoch {key_epoch} generated in {}; keep both private files offline",
        output_dir.display()
    );
    println!(
        "build the firmware with HELIOS_PUBLISHER_KEYRING_PATH={}",
        output_dir.join("publisher-keyring.json").display()
    );
    Ok(())
}

/// Signs `payload` with both algorithms, checks the envelope against the
/// public keyring, and writes it exclusively to `output`.
fn sign_request<P: ArtifactPayload + Serialize>(
    payload: P,
    key_epoch: u32,
    ed25519_path: &Path,
    ml_dsa_65_path: &Path,
    keyring_path: &Path,
    output: &Path,
) -> Result<SignedEnvelope<P>> {
    let signer = load_signer(key_epoch, ed25519_path, ml_dsa_65_path, keyring_path)?;
    let signed = signer
        .sign(payload)
        .context("hybrid signature of the request")?;
    signed
        .verify(&load_keyring(keyring_path)?)
        .context("self-verification of the produced authorization")?;
    write_new(output, &serde_json::to_vec_pretty(&signed)?, true)?;
    Ok(signed)
}

#[expect(
    clippy::too_many_arguments,
    reason = "each release input is its own named argument: a bundling struct would only move the same list into one literal per call site"
)]
fn sign_binary_release(
    key_epoch: u32,
    release_sequence: u64,
    channel: String,
    version: String,
    git_commit: String,
    target: String,
    mut features: Vec<String>,
    binary: &Path,
    ed25519_path: &Path,
    ml_dsa_65_path: &Path,
    keyring_path: &Path,
    output: &Path,
) -> Result<()> {
    if version.trim().is_empty() || git_commit.trim().is_empty() || target.trim().is_empty() {
        bail!("version, commit, and target must be provided");
    }
    if features.iter().any(|feature| feature.trim().is_empty()) {
        bail!("an empty feature is not allowed");
    }
    features.sort();
    features.dedup();

    let signer = load_signer(key_epoch, ed25519_path, ml_dsa_65_path, keyring_path)?;
    let metadata = fs::metadata(binary)
        .with_context(|| format!("reading metadata of {}", binary.display()))?;
    // The bound is named in the message on purpose: the ordinary cause is
    // signing an unstripped debug build, where 80 % of the bytes are debug
    // information no shipped artifact carries. Without the figure, the reflex
    // is to raise the bound — which protects the update path, and is the one
    // thing that must not move.
    if metadata.len() == 0 || metadata.len() > helios_update::MAX_BINARY_SIZE {
        bail!(
            "binary size out of bounds: {} bytes for a maximum of {} — is this an unstripped \
             debug build?",
            metadata.len(),
            helios_update::MAX_BINARY_SIZE
        );
    }
    helios_update::verify_elf(binary, &target)
        .with_context(|| format!("ELF validation of {}", binary.display()))?;
    let sha256 = helios_update::sha256_file(binary)
        .with_context(|| format!("SHA-256 of {}", binary.display()))?;
    let manifest = signer
        .sign(BinaryReleasePayload {
            product: "heliosd".into(),
            channel,
            release_sequence,
            version,
            git_commit,
            target,
            features,
            binary_size: metadata.len(),
            sha256,
            minimum_installer_version: helios_update::INSTALLER_VERSION,
        })
        .context("hybrid signature of the binary manifest")?;
    let keyring = load_keyring(keyring_path)?;
    manifest
        .verify(&keyring)
        .context("self-verification of the produced manifest")?;
    let json = serde_json::to_vec_pretty(&manifest).context("serializing the manifest")?;
    write_new(output, &json, true)?;
    println!(
        "release {} sequence {}, SHA-256 {}, written to {}",
        manifest.payload.version,
        release_sequence,
        hex::encode(manifest.payload.sha256),
        output.display()
    );
    Ok(())
}

fn load_signer(
    key_epoch: u32,
    ed25519_path: &Path,
    ml_dsa_65_path: &Path,
    keyring_path: &Path,
) -> Result<PublisherSigner> {
    let ed25519 =
        fs::read(ed25519_path).with_context(|| format!("reading {}", ed25519_path.display()))?;
    let ml_dsa_65 = fs::read(ml_dsa_65_path)
        .with_context(|| format!("reading {}", ml_dsa_65_path.display()))?;
    if ml_dsa_65.len() != ML_DSA_65_PRIVATE_KEY_LEN {
        bail!(
            "ML-DSA-65 private key: {} bytes instead of {}",
            ml_dsa_65.len(),
            ML_DSA_65_PRIVATE_KEY_LEN
        );
    }
    let signer = PublisherSigner::from_private_keys(key_epoch, &ed25519, &ml_dsa_65)
        .context("loading publisher private keys")?;
    let keyring = load_keyring(keyring_path)?;
    let expected_keys = keyring
        .iter()
        .find(|keys| keys.key_epoch == key_epoch)
        .with_context(|| format!("epoch {key_epoch} missing from the public keyring"))?;
    let actual_keys = signer.public_keys();
    if expected_keys.ed25519 != actual_keys.ed25519
        || expected_keys.ml_dsa_65 != actual_keys.ml_dsa_65
    {
        bail!("private keys do not match epoch {key_epoch} of the public keyring");
    }
    Ok(signer)
}

fn load_keyring(path: &Path) -> Result<Vec<PublisherPublicKeys>> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    helios_update::bundle::parse_publisher_keyring(&bytes)
        .with_context(|| format!("invalid public keyring {}", path.display()))
}

fn create_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .with_context(|| format!("creating private directory {}", path.display()))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
            .with_context(|| format!("creating private directory {}", path.display()))
    }
}

fn write_new_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    write_new(path, bytes, true)
}

fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("exclusive creation of {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    Ok(())
}

fn positive_u32(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .map_err(|e| e.to_string())
        .and_then(|value| (value != 0).then_some(value).ok_or("must be > 0".into()))
}

fn positive_u64(value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|e| e.to_string())
        .and_then(|value| (value != 0).then_some(value).ok_or("must be > 0".into()))
}

fn parse_digest(value: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{} bytes instead of 32", bytes.len()))
}

fn release_channel(value: &str) -> Result<String, String> {
    match value {
        "testing" | "production" => Ok(value.to_string()),
        _ => Err("expected channel: testing or production".into()),
    }
}
