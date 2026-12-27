//! Issues a client identity from the operator's file CA, for the laboratory.
//!
//! Its private keys are made on the operator's machine, which a shipped tool must never do
//! (SRS-ADM-007): only the `laboratory` feature builds it.

use aether::key_negotiation::{
    issue_pq_certificate, PqCertificateRole, MAX_PQ_CERTIFICATE_LIFETIME_DAYS,
    MAX_PQ_CERTIFICATE_LIFETIME_SECS, PQ_CERTIFICATE_VERSION,
};
use base64::Engine as _;
use rcgen::{ExtendedKeyUsagePurpose, Issuer};
use rustls::pki_types::CertificateDer;

use super::*;

pub(super) const CLIENT_CERTIFICATE_FILE: &str = "orion-client-cert.der";
pub(super) const CLIENT_PRIVATE_KEY_FILE: &str = "orion-client-key.der";
pub(super) const CLIENT_PQ_CERTIFICATE_FILE: &str = "orion-client-pq-cert.json";
pub(super) const CLIENT_PQ_PRIVATE_KEY_FILE: &str = "orion-client-pq-private.bin";
/// The production validity used by the ordinary provisioning path.
pub(super) const DEFAULT_CLIENT_VALIDITY_SECS: u64 = 825 * 24 * 60 * 60;
/// Floor on a client leaf's life, for lifecycle tests only.
///
/// A renewal opens at 80 % of the life, and the leaf is backdated by
/// [`CLOCK_SKEW_BACKDATE_SECS`], so the wait an operator actually sits through
/// is `0.8 * (validity + backdate) - backdate` and the window left to act on
/// the result is `0.2 * (validity + backdate)`. Two minutes of validity leaves
/// under two minutes to act.
///
/// That is deliberately close to the edge: below it, a leaf can expire while
/// the profile is still being admitted, and the test then measures operator
/// typing speed instead of the renewal window it was meant to exercise. The
/// floor is what keeps that failure mode a choice rather than an accident.
pub(super) const MIN_CLIENT_VALIDITY_SECS: u64 = 2 * 60;

/// How far a freshly issued leaf is backdated.
///
/// Not a correction for a badly synchronised clock — it covers the moment when
/// there is no synchronisation yet: a gateway restarted before its first NTP
/// exchange, a workstation whose clock drifted while it was off. A verifier
/// whose clock sits slightly behind the issuer's would otherwise refuse a leaf
/// that is genuinely valid.
pub(super) const CLOCK_SKEW_BACKDATE_SECS: u64 = 300;

/// The four artifacts of a client identity, still in memory.
///
/// Kept as one value because they are only ever useful together: a
/// certificate without its private key authenticates nothing, and a key
/// without its certificate cannot be presented. `issue-client` writes them to
/// four files.
pub(super) struct ClientMaterial {
    pub certificate_der: Vec<u8>,
    pub private_key_der: Zeroizing<Vec<u8>>,
    pub pq_certificate_json: Vec<u8>,
    pub pq_private_key: Zeroizing<Vec<u8>>,
    /// SHA-256 of the DER certificate — declared at admission.
    pub certificate_sha256: String,
    /// SHA-256 of the PQ certificate — declared at admission, and the value
    /// that actually anchors authentication.
    pub pq_certificate_sha256: String,
}

/// Issues a client identity from the operator CA, without touching the disk,
/// with an explicit validity.
///
/// A leaf lasts [`MAX_PQ_CERTIFICATE_LIFETIME_SECS`] at most from `not_before`:
/// a longer request is refused, and one within the backdating of that bound
/// ends at the bound.
///
/// The TLS and PQ leaves receive the same interval. Keeping this test hook in
/// the single issuance helper is important: generating a short PQ leaf while
/// leaving TLS at 825 days would exercise a split-brain certificate state, not
/// the renewal planner.
pub(super) fn issue_client_material_with_validity(
    name: &str,
    wireguard_public_key: &str,
    ca_certificate_path: &Path,
    ca_private_key_path: &Path,
    ca_pq_private_key_path: &Path,
    validity_secs: u64,
) -> Result<ClientMaterial> {
    anyhow::ensure!(
        validity_secs >= MIN_CLIENT_VALIDITY_SECS,
        "client validity must be at least {MIN_CLIENT_VALIDITY_SECS} seconds"
    );
    anyhow::ensure!(
        validity_secs <= MAX_PQ_CERTIFICATE_LIFETIME_SECS,
        "client validity must be at most {MAX_PQ_CERTIFICATE_LIFETIME_SECS} seconds \
         ({MAX_PQ_CERTIFICATE_LIFETIME_DAYS} days)"
    );
    // The backdating counts inside the bound.
    let validity_secs =
        validity_secs.min(MAX_PQ_CERTIFICATE_LIFETIME_SECS - CLOCK_SKEW_BACKDATE_SECS);
    check_private_permissions(ca_private_key_path)?;
    check_private_permissions(ca_pq_private_key_path)?;
    aether::wg::validate_key(wireguard_public_key).context("invalid WireGuard public key")?;
    let ca_certificate =
        aether::certificates::encoding::DerCertificate::new(read(ca_certificate_path)?)
            .context("parsing the client CA certificate")?;
    let ca_facts = aether::certificates::x509::inspect(&ca_certificate)
        .context("parsing the client CA certificate")?;
    anyhow::ensure!(
        ca_facts.is_certificate_authority,
        "issuer certificate is not a CA"
    );
    let ca_key_der = Zeroizing::new(read(ca_private_key_path)?);
    let ca_key = KeyPair::try_from(ca_key_der.as_slice()).context("parsing the client CA key")?;
    let ca = Issuer::from_ca_cert_der(&CertificateDer::from(ca_certificate.as_bytes()), &ca_key)
        .context("reconstructing the client CA issuer")?;

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = distinguished_name(name);
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    set_validity_secs(&mut params, validity_secs)?;
    let key = KeyPair::generate().context("generating the Orion client key")?;
    let certificate = params
        .signed_by(&key, &ca)
        .context("issuing the Orion client certificate")?;

    let ca_pq_private_key = Zeroizing::new(read(ca_pq_private_key_path)?);
    let (client_pq_private_key, client_pq_public_key) =
        generate_ml_dsa_87_keypair().context("generating the Orion PQ identity")?;
    let now = unix_time_now()?;
    let pq_certificate = issue_pq_certificate(
        PqCertificate {
            version: PQ_CERTIFICATE_VERSION,
            serial: random_serial()?,
            subject: name.trim().to_string(),
            issuer: "orion-client-pq-ca".to_string(),
            role: PqCertificateRole::Client,
            wireguard_public_key: wireguard_public_key.trim().to_string(),
            ml_dsa_87_public_key: base64::engine::general_purpose::STANDARD
                .encode(client_pq_public_key),
            not_before_unix: now.saturating_sub(CLOCK_SKEW_BACKDATE_SECS),
            not_after_unix: now
                .checked_add(validity_secs)
                .context("client validity exceeds the Unix timestamp range")?,
            ml_dsa_87_signature: String::new(),
        },
        ca_pq_private_key.as_slice(),
    )
    .context("issuing the Orion PQ certificate")?;

    Ok(ClientMaterial {
        certificate_sha256: aether_key_negotiation::certificate_fingerprint_der(
            certificate.der().as_ref(),
        ),
        pq_certificate_sha256: pq_certificate.fingerprint()?,
        certificate_der: certificate.der().to_vec(),
        private_key_der: Zeroizing::new(key.serialize_der()),
        pq_certificate_json: serde_json::to_vec_pretty(&pq_certificate)
            .context("encoding the Orion PQ certificate")?,
        pq_private_key: client_pq_private_key,
    })
}

/// Reloads an identity already written by `issue-client`, for the tests that
/// check what it wrote.
#[cfg(test)]
pub(super) fn load_client_material(directory: &Path) -> Result<ClientMaterial> {
    let certificate_der = read(&directory.join(CLIENT_CERTIFICATE_FILE))?;
    let pq_certificate_json = read(&directory.join(CLIENT_PQ_CERTIFICATE_FILE))?;
    let pq_certificate: PqCertificate = serde_json::from_slice(&pq_certificate_json)
        .context("the client PQ certificate is not a readable JSON document")?;
    Ok(ClientMaterial {
        certificate_sha256: aether_key_negotiation::certificate_fingerprint_der(&certificate_der),
        pq_certificate_sha256: pq_certificate.fingerprint()?,
        certificate_der,
        private_key_der: Zeroizing::new(read(&directory.join(CLIENT_PRIVATE_KEY_FILE))?),
        pq_certificate_json,
        pq_private_key: Zeroizing::new(read(&directory.join(CLIENT_PQ_PRIVATE_KEY_FILE))?),
    })
}

/// The default-validity wrapper. Only the tests below reach it: the command
/// line always passes a validity, so gating it keeps the binary from carrying
/// a function nothing calls.
#[cfg(test)]
pub(super) fn issue_client(
    name: &str,
    wireguard_public_key: &str,
    ca_certificate_path: &Path,
    ca_private_key_path: &Path,
    ca_pq_private_key_path: &Path,
    output_dir: &Path,
) -> Result<()> {
    issue_client_with_validity(
        name,
        wireguard_public_key,
        ca_certificate_path,
        ca_private_key_path,
        ca_pq_private_key_path,
        output_dir,
        DEFAULT_CLIENT_VALIDITY_SECS,
    )
}

pub(super) fn issue_client_with_validity(
    name: &str,
    wireguard_public_key: &str,
    ca_certificate_path: &Path,
    ca_private_key_path: &Path,
    ca_pq_private_key_path: &Path,
    output_dir: &Path,
    validity_secs: u64,
) -> Result<()> {
    reject_existing(
        output_dir,
        &[
            CLIENT_CERTIFICATE_FILE,
            CLIENT_PRIVATE_KEY_FILE,
            CLIENT_PQ_CERTIFICATE_FILE,
            CLIENT_PQ_PRIVATE_KEY_FILE,
        ],
    )?;
    let material = issue_client_material_with_validity(
        name,
        wireguard_public_key,
        ca_certificate_path,
        ca_private_key_path,
        ca_pq_private_key_path,
        validity_secs,
    )?;

    std::fs::create_dir_all(output_dir)
        .with_context(|| format!("creating {}", output_dir.display()))?;
    write_public(
        &output_dir.join(CLIENT_CERTIFICATE_FILE),
        &material.certificate_der,
    )?;
    write_secret(
        &output_dir.join(CLIENT_PRIVATE_KEY_FILE),
        &material.private_key_der,
    )?;
    write_public(
        &output_dir.join(CLIENT_PQ_CERTIFICATE_FILE),
        &material.pq_certificate_json,
    )?;
    write_secret(
        &output_dir.join(CLIENT_PQ_PRIVATE_KEY_FILE),
        &material.pq_private_key,
    )?;
    println!(
        "certificate: {}",
        output_dir.join(CLIENT_CERTIFICATE_FILE).display()
    );
    println!("sha256: {}", material.certificate_sha256);
    println!("PQ certificate sha256: {}", material.pq_certificate_sha256);
    Ok(())
}

pub(super) fn random_serial() -> Result<[u8; 16]> {
    let mut serial = [0u8; 16];
    aether::random::fill_public(&mut serial)
        .map_err(|error| anyhow::anyhow!("the approved DRBG refused: {error}"))?;
    Ok(serial)
}

pub(super) fn unix_time_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock predates the Unix epoch")?
        .as_secs())
}
