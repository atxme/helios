//! Core logic of the Orion client.
//!
//! This crate depends on neither Tauri nor webkit: it compiles and is tested
//! everywhere, including on WSL2. It carries three things:
//!
//! 1. [`config`] — the **VPN profile**, editable and persisted locally
//!    (gateway endpoint, WireGuard keys, VIP, allowed routes and keepalive).
//! 2. [`backend`] — the `VpnBackend` that **actually mounts the tunnel** via
//!    the OS's WireGuard stack. Only `DryRunBackend` is compiled by default
//!    (testable on WSL2); real backends are behind features, like `netlink`.
//! 3. [`telemetry`] — consumption of heliosd's web API, which is only
//!    reachable **after** the tunnel is mounted (the web server lives
//!    *behind* WireGuard).
//!
//! ## Architecture invariant (never to be violated)
//!
//! A WireGuard client connects to a gateway via its **UDP endpoint**
//! (IP/FQDN), not an HTTP URL. heliosd's web server is only accessible once
//! the tunnel is established — so it is **never** used to bring up the
//! connection, only for post-connection telemetry. This is why
//! [`telemetry::run`] is only started on transition to
//! [`aether::TunnelState::Up`].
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

pub mod backend;
pub mod certificate_actions;
pub mod certificate_approval;
mod certificate_http;
pub mod certificate_inventory;
pub mod certificate_recovery;
pub mod certificate_renewal;
pub mod certificates;
mod commit_outbox;
pub mod config;
mod deadline;
pub mod dns;
pub mod endpoint_resolution;
pub mod enrollment;
pub mod enrollment_draft;
pub mod enrolment_door;
pub mod events;
pub mod gateway_admin;
pub mod identity_store;
pub mod key_negotiation;
pub mod mtu;
pub mod net_pin;
pub mod operator_pending;
pub mod operator_rotations;
pub mod profile_import;
pub mod protected_root;
pub mod provisioning;
pub mod speedtest;
pub mod telemetry;
#[cfg(test)]
#[cfg(feature = "certificate-signing")]
pub(crate) mod test_domain;
pub mod trust_update;
pub mod vault;

pub use backend::{default_backend, EventSink, VpnBackend, VpnController, HANDSHAKE_STALE_AFTER};
pub use certificate_actions::{CertificateAction, CertificateActionBlock, CertificateActionState};
pub use certificate_inventory::{CertificateFacts, CertificateInventory, CertificatePhase};
pub use config::{
    verify_pinned_gateway_certificate, ClientConfig, ClientProfile, KeyNegotiationSettings,
    LockedProfile, ProfileKind, TrustMaterial, DEFAULT_ALLOWED_IPS, DEFAULT_KEEPALIVE_SECS,
};
pub use events::{CaptureCheck, ClientEvent, PskKind};
pub use identity_store::{
    ClientIdentityBundle, IdentityStoreError, PreviousIdentityPhase, PreviousIdentityStatus,
    ProtectedIdentityStore,
};
pub use profile_import::{
    complete_profile_import, inspect_profile, parse_profile_import, read_profile_document,
    read_profile_import_path, CompletedImport, ProfileImport, ProfileIssues,
    MAX_PROFILE_IMPORT_BYTES,
};
pub use provisioning::{provision, ProvisionError, ProvisionOutcome};
pub use speedtest::{
    run as run_speedtest, run_at as run_speedtest_at,
    run_with_progress as run_speedtest_with_progress, SpeedTestError, SpeedTestMode,
    SpeedTestProgress, SpeedTestProgressSink, SpeedTestResult, UdpQuality,
};
