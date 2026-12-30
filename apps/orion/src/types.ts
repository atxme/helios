// Mirror types of Rust structures (orion-core) serialized via Tauri.
// Aligned with web/src/types.ts for the state/telemetry part shared with heliosd.

// WireGuard model (ADR-001). `rekeying` disappeared: WireGuard rekeys
// transparently, there's no observable state. `up` is *inferred* from a
// recent handshake (< 150 s), not received as an event.
export type TunnelState =
  | 'down'
  | 'connecting'
  | 'up'
  | 'failed'
  | 'captive_portal'

/**
 * Protection negotiated **before** the WireGuard handshake, on the gateway's
 * public key-negotiation port (ADR-001, amendment of 24 July 2026).
 *
 * The order is monotonic — `static_psk < ml_kem` — and it is the whole
 * point: a profile carries a floor it can rise above but never fall below.
 * A plain WireGuard profile has no negotiation block, hence no mode at all.
 */
export type ProtectionMode = 'static_psk' | 'ml_kem'

/**
 * Public settings of the key negotiation, as the operator distributes them.
 *
 * **No client secret lives here.** The certificate and its private key stay
 * in the machine's protected store; `identity` is only the name of the entry
 * to look up there.
 */
export interface KeyNegotiationSettings {
  mode: ProtectionMode
  /** Floor below which this profile refuses to negotiate. */
  minimum_mode: ProtectionMode
  /** Gateway's UDP endpoint for the negotiation — normally port 51821. */
  endpoint: string
  /** DNS name authenticated by the gateway certificate. */
  server_name: string
  /** Gateway CA certificate, DER encoded in base64. */
  gateway_ca_der: string
  /** Pinned ML-DSA-87 gateway certificate: base64-encoded JSON. */
  gateway_pq_certificate: string
  /** Opaque lookup name in the protected identity store. */
  identity: string
}

/**
 * What this machine can actually do with the negotiation port.
 *
 * The negotiation itself is not a build option: every Orion carries it. Only
 * the protected identity store is conditional — it is the machine's, and
 * DPAPI exists only on Windows.
 */
export interface KeyNegotiationSupport {
  /** A protected identity store is wired into the client core. */
  identity_store: boolean
}

/**
 * Where a certificate stands on the renewal ladder of the spec's §4.3.
 *
 * Computed in Rust from the lifecycle's own `ValidityPeriod` — 80 %, 90 %,
 * 95 % of the lifetime. The screen renders it; it does not derive it.
 */
export type CertificatePhase =
  | 'not_yet_valid'
  | 'valid'
  | 'renewal_due'
  | 'warning'
  | 'critical'
  | 'expired'

/** One certificate, as the shell reports it. */
export interface CertificateFacts {
  subject: string
  issuer: string
  /** SHA-256, lowercase hex — the value read out to compare. */
  fingerprint: string
  not_before: number
  not_after: number
  /** Instant the renewal window opens: 80 % of the lifetime. */
  renewal_at: number
  phase: CertificatePhase
}

/**
 * The four certificates a connection depends on.
 *
 * Two are pinned by the profile, two live in the protected identity store.
 * An absent slot is an absence — no negotiation block, no protected store —
 * while a slot that exists and could not be read appears in `faults`, named.
 */
/** The four actions spec §12.2 requires the Profiles surface to offer. */
export type CertificateAction =
  | 'renew_now'
  | 'renew_every_profile'
  | 'recover_expired'
  | 'rollback_to_previous'

/**
 * Why an action cannot run.
 *
 * Each variant is a **different** thing for the user to do — import an
 * enrolment file, run on a machine with a protected store, wait for a format
 * migration — which is why they are not one flag.
 */
export type CertificateActionBlockKind =
  | 'no_negotiation'
  | 'no_identity_store'
  | 'identity_missing'
  | 'nothing_expired'
  | 'no_previous_identity'
  | 'previous_identity_expired'
  | 'trust_material_missing'
  | 'operator_credential_required'

/** One action and whether it may run, as the shell decides. */
export interface CertificateActionState {
  action: CertificateAction
  /** Fixed in Rust: §12.2 forbids an ambiguous « Renouveler ». */
  label: string
  blocked_by: { kind: CertificateActionBlockKind } | null
  /** The sentence to show, as-is. `null` when the action may run. */
  message: string | null
}

/**
 * Where a renewal stands after one press (spec §8.1.2).
 *
 * `awaiting_operator` is a step and not a failure: it is where every renewal
 * legitimately waits, sometimes for hours, while a human finds their key.
 *
 * The two recovery steps are the §7.5 path, where the active leaf has already
 * expired. They are separate variants and not a flag on the others, because
 * nothing about them can be done here: no manifest to read, no ceremony to
 * run. Every step the shell can send is named — one it
 * does not know is one the surface renders as nothing at all, which is
 * indistinguishable from a press that did nothing.
 */
export type RenewalProgress =
  | { step: 'awaiting_operator'; operation_id: string }
  | { step: 'issuing'; operation_id: string }
  | { step: 'committed'; generation: number }
  | { step: 'recovery_awaiting_operator'; operation_id: string }
  | { step: 'recovered'; generation: number; activation_at: number }
  | { step: 'rolled_back'; generation: number; available_until: number }

/**
 * What one press produced, per profile.
 *
 * A map and not a single step, because one of the four actions is
 * device-wide: returning the progress of the profile the press started from
 * would attribute every other renewal to it, and hide the approval each of
 * them is waiting for. `refused` is only ever filled by that action — a
 * single-profile press rejects instead.
 */
export interface ActionOutcome {
  progress: Record<string, RenewalProgress>
  refused: Record<string, string>
}

/**
 * What the operator is shown **before** being asked to touch their key.
 *
 * Every field comes from a request verified against what the profile pins, not
 * from the answer's own claims: showing a generation or a peer that nothing
 * vouches for is how a ceremony gets spent on a lie.
 */
export interface ApprovalManifest {
  operation_id: string
  client_wg_public_key: string
  active_generation: number
  requested_generation: number
  /** SHA-256 of the rotation request this approval is bound to. */
  request_fingerprint: string
  expires_at: number
  /** How many of the domain's credentials may answer this request. */
  eligible_credentials: number
}

/** Everything the Certificates screen shows for one profile. */
export interface ProfileCertificates {
  name: string
  /** Protected identity the profile names. Empty when it negotiates nothing. */
  identity: string
  /** The profile carries a key-negotiation block. */
  negotiates: boolean
  inventory: CertificateInventory
  actions: CertificateActionState[]
  last_error: string | null
}

export interface CertificateInventory {
  gateway_pq: CertificateFacts | null
  gateway_ca_tls: CertificateFacts | null
  client_tls: CertificateFacts | null
  client_pq: CertificateFacts | null
  faults: string[]
  identity_sealed: boolean
  previous_identity: {
    available_from: number
    available_until: number
    phase: 'not_yet_available' | 'available' | 'expired'
    selected: boolean
  } | null
  /** Public projection of the locally verified operator registry. */
  operator_credentials: {
    registry_epoch: number
    detail: 'epoch_only' | 'verified'
    credentials: Array<{
      fingerprint: string
      state: 'active' | 'lost' | 'revoked'
      credential_epoch: number
      created_at: number
    }>
  } | null
}

/**
 * Result of importing a document — mirror of the shell's `ImportOutcome`.
 */
export interface ImportOutcome {
  profile: ClientProfile
  /**
   * A signed v5 document completed the pending enrollment it answers, and the
   * identity it yields is sealed.
   */
  identity_sealed: boolean
  /**
   * Why the draft has no private key: a classic invitation no local key
   * completes, or a signed document no pending enrollment of this machine
   * answers. The draft is still shown — with this explanation.
   */
  private_key_missing: string | null
  /**
   * What else the document leaves to fill in.
   *
   * A document is allowed to be partial: the operator sends what they know.
   * The import shows it and names the gap rather than refusing the file — the
   * refusal belongs at Connect, not at the file picker.
   */
  incomplete: string | null
  /**
   * What the document said that Orion read and does **not** apply.
   *
   * A wg-quick file routinely carries `DNS`, `MTU` or `Table`. Refusing the
   * file over them made Orion unable to open an ordinary WireGuard
   * configuration; dropping them without a word would hand back a tunnel that
   * differs from the one the file describes.
   */
  notices: string[]
}

/**
 * What the About box states.
 *
 * Four facts, each of which a support exchange has had to ask for: which
 * version is installed, whether it drives a real adapter or the dry-run
 * backend, what a profile file looks like, and where the log is.
 */
export interface About {
  version: string
  /** `wireguard` or `dry-run` — what the shipped client actually mounts. */
  backend: string
  /** Extension of a profile document, without the dot. */
  profile_extension: string
  /** Absolute path of this run's log, when one could be opened. */
  log_path: string | null
}

// A WireGuard peer: identity = Curve25519 public key, reached via a UDP
// endpoint. No CA, no EAP, no cryptographic proposal — WireGuard has only
// one suite.
//
// **No secret in this type, by construction** (ADR-006 §5). The shell's
// `ProfileView` is the mirror of it, and it carries neither the private key nor
// the static PSK: both stay in Rust, sealed in the vault. Anything that reached
// this interface would have been serialised into a Tauri message, parsed into a
// JavaScript `String` nothing can wipe, and held in a DOM node for as long as
// the screen lives.
//
// What the screen actually needs is the **public** half — the one value meant
// to leave the machine — plus a boolean saying whether each secret is present.
export type ProfileKind = 'classic' | 'helios_key_negotiation'

/**
 * Where a profile is sealed — mirror of the engine's `ProfileView.mode`.
 *
 * `nomade` is opened by a passphrase typed in the platform's protected dialog,
 * and it locks again when the session locks, the machine sleeps, the tunnel
 * drops or the engine exits (ADR-006).
 */
export type ProfileMode = 'service' | 'nomade'

/**
 * A `nomade` profile still sealed in this session — mirror of
 * `LockedProfileView`.
 *
 * Only what the list shows. A locked profile has no endpoint or settings the
 * screen may display until its passphrase opens it.
 */
export interface LockedProfileView {
  name: string
  client_public_key: string
  peer_public_key: string
}

/**
 * How a passphrase gesture ended, when it did not fail.
 *
 * `cancelled` is the user closing the native dialog: a neutral outcome, not an
 * error, and nothing in the configuration changed.
 */
export type PassphraseGesture = 'done' | 'cancelled'

export interface ClientProfile {
  name: string
  /**
   * Where the profile is sealed: `service`, or `nomade` under a passphrase.
   *
   * Resolved by the engine from its registry, never from the stored shape.
   */
  mode: ProfileMode
  /**
   * Which of the two profile shapes this is (spec §19).
   *
   * Resolved by the core, never absent: a profile stored before the
   * discriminant existed still has a kind, and the screen shows what the
   * connection path acts on rather than what the file happens to record.
   */
  profile_type: ProfileKind
  /** Gateway's UDP endpoint: `IP:port` or `FQDN:port`. */
  endpoint: string
  /** Gateway's Curve25519 public key (base64). */
  peer_public_key: string
  /**
   * Public half of the profile's WireGuard key.
   *
   * `null` while the profile has no key yet. This is what the user hands to
   * the operator to be admitted (ADR-004 §6).
   */
  public_key: string | null
  /** A private key is stored. The screen shows the state, never the value. */
  has_private_key: boolean
  /**
   * A **static** PSK is stored.
   *
   * The PQC PSK from ML-KEM never lands here: it isn't persisted and gets
   * renegotiated on every connection. `false` is therefore the normal case
   * for a Helios profile — see `PskKind`.
   */
  has_static_psk: boolean
  /** CGNAT VIP assigned by the gateway at enrollment (e.g. `100.64.1.2/32`). */
  address: string | null
  /**
   * IPv6 VIP assigned by a gateway that has an IPv6 tunnel prefix, one `/128`
   * host (`fd3c:91a2:7e04::2/128`). `null` = IPv4-only tunnel, which is every
   * profile of a gateway without IPv6.
   */
  address_v6: string | null
  /** Traffic routed into the tunnel. Defaults to `0.0.0.0/0, ::/0`. */
  allowed_ips: string
  /**
   * The stored list captures all of IPv4 and lets IPv6 out — the full
   * tunnel as it was before `::/0` joined the default.
   *
   * Decided by `orion-core` (`ClientProfile::ipv6_uncaptured_full_tunnel`)
   * for the **stored** list. The profile editor judges the list being typed
   * with `splitTunnel.leavesIpv6Uncaptured`, which mirrors the same rule.
   */
  ipv6_uncaptured_full_tunnel: boolean
  /** Keepalive in seconds. Defaults to 25. */
  persistent_keepalive: number
  heliosd_url: string | null
  /**
   * SSH destination inside the tunnel, `user@host`.
   *
   * `null` = this profile offers no terminal. Reachable only once the tunnel
   * is up, and only if the gateway sets `allow_ssh_over_tunnel`.
   */
  ssh_target: string | null
  /**
   * Resolvers the tunnel sets, IPv4 only.
   *
   * `null` = no choice written. On a Helios profile that means the gateway's
   * proposal; on a classic one it means no resolver is declared.
   */
  dns: string[] | null
  /**
   * Authenticated negotiation played before WireGuard is mounted.
   *
   * `null` = legacy path: a classic tunnel first, then a PQ PSK over the
   * internal API. That path leaves the **first** handshake unprotected.
   */
  key_negotiation: KeyNegotiationSettings | null
}

export interface ClientConfig {
  profiles: ClientProfile[]
  selected: string | null
  /** `nomade` profiles sealed in this session, which cannot be used until opened. */
  locked: LockedProfileView[]
  /**
   * Why the vault could not be opened at start-up, when it could not. An empty
   * list says nothing about its cause: after a failed migration, this is the
   * message that says the legacy vault was kept, and why.
   */
  vault_error?: string | null
}

/**
 * What the screen sends back on save — mirror of the shell's `ProfileDraft`.
 *
 * Everything the user can edit, and **no secret**. The secret-touching fields
 * are intents rather than values: the interface asks Rust to adopt the key or
 * the PSK it is already holding, it never carries either back.
 *
 * A secret only ever travels *towards* Rust, once, at an explicit gesture —
 * `adoptPrivateKey`, `adoptPresharedKey` — and no path returns one (ADR-006
 * §5). An enrolment document remains the usual way both arrive (ADR-004 §6).
 */
export interface ProfileDraft {
  name: string
  endpoint: string
  peer_public_key: string
  address: string | null
  address_v6: string | null
  allowed_ips: string
  persistent_keepalive: number
  heliosd_url: string | null
  /** SSH destination inside the tunnel, `user@host`. `null` = no terminal. */
  ssh_target: string | null
  /** Resolvers the tunnel sets, IPv4 only. `null` = no choice written. */
  dns: string[] | null
  key_negotiation: KeyNegotiationSettings | null
  /**
   * Adopt the key staged by `generatePrivateKey` or `adoptPrivateKey`.
   *
   * The pair already exists in Rust and its public half is on screen; this
   * only says "keep it". Without it, a save leaves the stored key untouched.
   */
  useStagedKey?: boolean
  /**
   * Seals a **new** profile under a passphrase. Read only when the name is new:
   * on an existing profile the switch is its own gesture.
   */
  nomad?: boolean
  /** Drop the stored static PSK. */
  clearPresharedKey?: boolean
  /**
   * Adopt the PSK staged by `adoptPresharedKey`.
   *
   * Same shape as {@link useStagedKey}: the value waits in Rust, this only
   * says "keep it".
   */
  useStagedPsk?: boolean
}

/**
 * Faulty fields of a profile, reported by `orion-core::inspect_profile`.
 *
 * `null` = nothing to report. An empty field is never reported: while
 * typing, "not filled in yet" is not "impossible".
 */
export interface ProfileIssues {
  name: string | null
  endpoint: string | null
  private_key: string | null
  peer_public_key: string | null
  preshared_key: string | null
  address: string | null
  /** Also judged against `address`: an IPv6 address accompanies an IPv4 one. */
  address_v6: string | null
  allowed_ips: string | null
  persistent_keepalive: string | null
  heliosd_url: string | null
  ssh_target: string | null
  /**
   * Fault of the resolver list, as the engine refuses it: an empty list, or a
   * resolver that is not public, repeated, or a fourth one.
   */
  dns: string | null
  /**
   * Fault of the key-negotiation block as a whole.
   *
   * One message rather than one per sub-field: what makes the block wrong is
   * almost always a relation — a mode under the floor, a PSK contradicting
   * the mode, a certificate pinned to another gateway.
   */
  key_negotiation: string | null
}

/**
 * What occupies the `PresharedKey` slot of the current tunnel — mirror of
 * `orion_core::events::PskKind`.
 *
 * A PSK is not a PQC PSK: both live in the same WireGuard slot, but one was
 * copied by hand and never rotates, the other comes from an ML-KEM-1024
 * exchange replayed on every connection. The profile can't distinguish them,
 * since the latter is never persisted — only the client core knows which
 * one it set.
 */
export type PskKind = 'none' | 'static' | 'ml_kem'

/**
 * What the mounted adapter really captures — mirror of
 * `orion_core::events::CaptureCheck`.
 *
 * The profile states what was asked; the driver may apply less without
 * failing (on Windows, a family the adapter does not carry is dropped). Only
 * the core's read-back knows, and only the real backend sends it: no verdict
 * means nothing was verified, never that everything was.
 */
export type CaptureCheck =
  | { status: 'complete' }
  | {
      status: 'incomplete'
      /** `AllowedIPs` the adapter does not capture. */
      missing: string[]
      /**
       * Profile addresses the driver did not put on the adapter — on Windows,
       * the IPv6 address of an adapter without IPv6. At least one of the two
       * lists is non-empty.
       */
      missing_addresses: string[]
    }
  | { status: 'unverified'; reason: string }

/** Where the applied resolvers came from — mirror of `orion_core::dns::DnsOrigin`. */
export type DnsOrigin = 'gateway' | 'default' | 'custom' | 'profile'

/** Why the system resolvers stay in place — mirror of `orion_core::dns::DnsLeaveReason`. */
export type DnsLeaveReason = 'not_full_tunnel' | 'gateway_declines' | 'no_resolver'

/**
 * What the mounted adapter did about its resolvers — mirror of
 * `orion_core::events::DnsCheck`.
 *
 * `proposal_unread` is not a verdict on the resolvers: the default stays in
 * place and only the gateway's proposal is missing. See {@link DnsState}.
 */
export type DnsCheck =
  | { status: 'applied'; servers: string[]; origin: DnsOrigin }
  | { status: 'left'; reason: DnsLeaveReason }
  | { status: 'failed'; reason: string }
  | { status: 'proposal_unread'; reason: string }

/**
 * The DNS line of the posture panel.
 *
 * `check` is the last verdict: `proposal_unread` never replaces it, it sets
 * `proposalUnread` beside it. Only the tunnel going `down` clears both.
 */
export interface DnsState {
  check: DnsCheck | null
  proposalUnread: boolean
}

// Events pushed by the Rust backend (emit "helios://event").
export type ClientEvent =
  | { type: 'state_changed'; state: TunnelState }
  | { type: 'protection'; psk: PskKind }
  | { type: 'capture'; capture: CaptureCheck }
  | { type: 'dns'; dns: DnsCheck }
  | { type: 'renewal'; in_flight: boolean }
  | { type: 'log'; level: string; message: string }
  | { type: 'telemetry'; iface: string; rx_bps: number; tx_bps: number; rx_pps: number; tx_pps: number }
  | { type: 'error'; message: string }
  | { type: 'config_changed' }

export interface LogLine {
  level: string
  message: string
  ts: string
}

export interface TelemetrySample {
  rx_bps: number
  tx_bps: number
}

export type SpeedTestMode = 'tcp' | 'udp' | 'full'

export type SpeedTestPhase =
  | 'preparing'
  | 'latency'
  | 'tcp_download'
  | 'tcp_upload'
  | 'udp_download'
  | 'udp_upload'
  | 'complete'

/** Progress of the direct TCP/UDP measurement. */
export interface SpeedTestProgress {
  phase: SpeedTestPhase
  fraction: number
  current_mbps: number
  bytes: number
  elapsed_ms: number
  message: string
  /** The ping, once the first step has measured it; repeated on every later frame. */
  latency_ms?: number
}

/** One paced UDP direction. Unconfirmed counters are null. */
export interface UdpQuality {
  offered_mbps: number | null
  received_mbps: number | null
  sent_packets: number | null
  received_packets: number | null
  loss_pct: number | null
  jitter_ms: number | null
}

/** One raw WireGuard data-path measurement. */
export interface SpeedTestResult {
  latency_ms: number
  jitter_ms: number
  latency_p95_ms: number
  mode: SpeedTestMode
  tcp_download_mbps: number | null
  tcp_upload_mbps: number | null
  udp_download_mbps: number | null
  udp_upload_mbps: number | null
  udp_loss_pct: number | null
  udp_jitter_ms: number | null
  udp_download?: UdpQuality
  udp_upload?: UdpQuality
  tcp_streams: number
  test_duration_secs: number
  /** Pings answered and lost by the raw probe; absent from older results. */
  latency_replies?: number
  latency_lost?: number
  /** Compatibility projections used by older log consumers. */
  download_mbps: number
  upload_mbps: number
  download_variation_pct: number
  upload_variation_pct: number
  duration_ms: number
  download_bytes: number
  upload_bytes: number
  parallel_streams: number
  measurement_rounds: number
}

/**
 * What the vault can honestly claim about itself (ADR-006 §3).
 *
 * Every field is **measured**, never assumed. A guarantee that could not be
 * established is reported as absent rather than defaulted to the reassuring
 * answer — a panel that promised what nothing backs is the failure the ADR
 * names, not a cosmetic one.
 */
export interface VaultPosture {
  /** Installation root bound to a TPM key whose properties were verified. */
  hardwareBacked: boolean
  /**
   * `danger_allow_software_keystore` is on. A **downgrade**, not a recovery:
   * resistance to inter-machine copying and to a domain administrator holding
   * DPAPI backup keys is withdrawn with it.
   */
  softwareKeystore: boolean
  /** Volume-encryption posture of the disk holding the profiles. */
  volume: string
  volumeProtected: boolean
  /**
   * The engine receives the session and power notifications that lock a
   * `nomade` profile again. Without them no such profile can be opened.
   */
  lockWatchActive: boolean
  /**
   * The passphrase of a `nomade` profile is typed in the platform's protected
   * dialog. Decided by the engine, never by the configuration.
   */
  nomadAvailable: boolean
  /** `danger_allow_unencrypted_volume` est posé : un refus devenu un choix. */
  unencryptedVolumeWaived: boolean
  /** Secret pages held out of swap and of the hibernation file. */
  memoryLocked: boolean
  memory: string
  /** Secret pages excluded from Windows Error Reporting dumps. */
  dumpsExcluded: boolean
  dumps: string
  /**
   * Profiles whose key once lived in plaintext. Presumed compromised — sealing
   * the file does not recall the copies already in backups — and unconnectable
   * until a new key is admitted.
   */
  rotationRequired: string[]
  /** A plaintext `profiles.toml` is still present and not yet migrated. */
  legacyPresent: boolean
}

/* ─────────────────────────── Cérémonies opérateur ───────────────────────────
 *
 * Protocole 2. Deux machines d'état et non une : une récupération est tenue par
 * deux parties à la fois — Orion détient les clés privées clientes et signe le
 * commit, le processus opérateur détient le coffre et signe le grant. « Attente
 * de la clé » et « mis en scène chez la gateway » sont deux coordonnées, pas
 * deux points d'une ligne.
 *
 * Les manifestes sont typés par opération. Une liste libre `label/valeur`
 * laisserait omettre une génération ou reformuler une opération dangereuse sans
 * que rien ici puisse s'en apercevoir, et §12.2 demande que ce qui est signé
 * soit ce qui a été montré. Les mots affichés sont choisis **ici**, jamais
 * transportés depuis le processus opérateur ou le réseau.
 */

export type OperationKind =
  | 'recover_identity'
  | 'approve_campaign'
  | 'authorize_issuer'
  | 'rotate_client_tls_ca'
  | 'rotate_anchor'
  | 'revoke_certificate'
  | 'verify_key'
  | 'invite_enrollment'
  | 'accept_enrollment'
  | 'add_device'
  | 'open_code'
  | 'create_domain'
  | 'add_key'
  | 'remove_key'
  | 'mark_key'
  | 'finalize_domain'
  | 'issue_gateway_bootstrap'
  | 'gateway_identity'

/** Ce que le WebView a le droit de nommer : un genre, au plus un identifiant. */
export interface OperationLocator {
  kind: OperationKind
  operation_id?: string
}

export type OperatorAction = 'continue' | 'cancel'

/** Où en est la cérémonie **chez l'autorité**. */
export type RemoteState =
  | 'local'
  | 'awaiting_operator'
  | 'prepared'
  | 'deposited'
  | 'staged'
  | 'pending_grant'
  | 'granted'
  | 'committed'
  | { activation_deferred: { activation_at: number } }
  | 'refused'

export type KeyPurpose =
  | 'open_vault'
  | 'approve_campaign'
  | 'second_approval'
  | 'promotion'
  | 'register_key'
  | 'validate_key'

/** Où en est la cérémonie **sur ce poste**. */
export type GestureState =
  | 'verifying'
  | 'idle'
  | { awaiting_key: { index: number; of: number; purpose: KeyPurpose } }
  | { processing_key: { index: number; of: number } }
  | 'signing'
  | 'done'
  | 'cancelled'
  | 'failed'

export type Refusal =
  | { refusal: 'vault_unavailable' }
  | { refusal: 'key_declined' }
  | { refusal: 'foreground_unavailable' }
  | { refusal: 'key_not_enrolled' }
  | { refusal: 'key_repeated' }
  | { refusal: 'window_expired' }
  | { refusal: 'authority_refused'; status: number }
  | { refusal: 'gateway_unavailable' }
  | { refusal: 'invitation_unknown' }
  | { refusal: 'invitation_consumed' }
  | { refusal: 'invitation_expired' }
  | { refusal: 'ca_tls_missing' }
  | { refusal: 'gateway_forbidden' }
  | { refusal: 'gateway_refused'; status: number }
  | { refusal: 'acceptance_not_kept' }
  | { refusal: 'accepted_elsewhere' }
  | { refusal: 'gateway_leaf_unavailable' }
  | { refusal: 'document_not_signed' }
  | { refusal: 'door_unreachable' }
  | { refusal: 'door_refused' }
  | { refusal: 'vault_exists' }
  | { refusal: 'location_unavailable' }
  | { refusal: 'vault_full' }
  | { refusal: 'minimum_keys' }
  | { refusal: 'key_being_removed' }
  | { refusal: 'gateway_identity_missing' }
  | { refusal: 'domain_complete' }
  | { refusal: 'handoff_mismatch' }
  | { refusal: 'export_unreadable' }
  | { refusal: 'export_other_gateway' }
  | { refusal: 'export_other_peer' }
  | { refusal: 'export_other_domain' }
  | { refusal: 'export_leaf_invalid' }
  | { refusal: 'export_incomplete' }
  | { refusal: 'export_relay_unavailable' }
  | { refusal: 'export_relay_rp_id' }
  | { refusal: 'export_relay_ca_tls' }
  | { refusal: 'export_relay_epochs' }
  | { refusal: 'export_relay_service_key' }
  | { refusal: 'export_relay_authority' }
  | { refusal: 'bootstrap_request_invalid' }
  | { refusal: 'delegation_request_invalid' }
  | { refusal: 'delegation_request_mismatch' }
  | { refusal: 'ca_tls_unusable' }
  | { refusal: 'other_gateway' }
  | { refusal: 'domain_changed' }
  | { refusal: 'signer_revoked' }
  | { refusal: 'manifest_mismatch' }
  | { refusal: 'protocol_violation' }
  | { refusal: 'cancelled' }
  | { refusal: 'rotation_expired' }
  | { refusal: 'domain_conflict' }
  | { refusal: 'install_deadline_passed' }
  | { refusal: 'gateway_names_no_anchor' }
  | { refusal: 'rotation_in_flight' }
  | { refusal: 'chain_step_refused' }
  | { refusal: 'campaign_closing'; until: number }
  | { refusal: 'key_not_validated' }
  | { refusal: 'terms_refused' }
  | { refusal: 'nothing_to_finish' }
  | { refusal: 'overlap_running'; until: number }
  | { refusal: 'peer_name_mismatch' }
  | { refusal: 'self_revocation' }
  | { refusal: 'revocation_awaits_deposit' }
  | { refusal: 'revocation_to_sign' }
  | { refusal: 'revocation_not_before'; until: number }
  | { refusal: 'revocation_anchor_unknown' }
  | { refusal: 'credentials_unverified' }
  | { refusal: 'campaign_mismatch' }
  | { refusal: 'peer_already_revoked' }
  | { refusal: 'outgoing_ca_pq_kept'; until: number }
  | { refusal: 'authority_unreachable' }
  | { refusal: 'internal' }

export interface RecoveryManifest {
  operation: 'recovery'
  trust_domain_id: string
  peer_name: string
  client_wg_public_key: string
  expired_generation: number
  next_generation: number
  expired_since_secs: number
  request_fingerprint: string
  ca_epoch: number
  ca_tls_epoch: number
  activation_at: number
  not_after: number
}

export type AffectedCa = 'ca_pq' | 'ca_tls'

export type CampaignScope =
  | 'orion_profile'
  | 'orion_device'
  | 'fleet_leafs'
  | 'full_certificate_chain'
  | 'trust_authorities'
  | 'emergency_revocation'
  | 'gateway_identity'
  | 'issuer_delegation'
  | 'gateway_bootstrap'

export interface CampaignManifest {
  operation: 'campaign'
  campaign: {
    format_version: number
    campaign_id: string
    trust_domain_id: string
    gateway_wg_public_key: string
    server_name: string
    created_at: number
    expires_at: number
    scope: CampaignScope
    targets: Array<{
      certificate_kind:
        | 'gateway_tls'
        | 'gateway_pq'
        | 'client_tls'
        | 'client_pq'
        | 'ca_pq'
        | 'ca_tls'
        | 'astra_issuer'
        | 'astra_service_key'
      identity_key: string
      epoch: number
      generation: number
      active_tls_certificate_fingerprint: string
      active_pq_certificate_fingerprint: string
    }>
    reason: string
    requested_by: string
    policy_fingerprint: string
    required_credentials: number
  }
  fingerprint: string
}

export interface IssuerManifest {
  operation: 'issuer_authorization'
  trust_domain_id: string
  issuer_epoch: number
  not_before: number
  not_after: number
  allowed_usages: string[]
  policy_fingerprint: string
  request_fingerprint: string
  /** Longest leaf the delegated issuer may sign, already capped by the pinned policy. */
  maximum_leaf_lifetime_secs: number
  pq_public_key_fingerprint: string
  tls_public_key_info_fingerprint: string
  /** The campaign the same key approves; absent for the offline form. */
  campaign?: { campaign: CampaignManifest['campaign']; fingerprint: string }
}

export interface CaRotationManifest {
  operation: 'ca_rotation'
  trust_domain_id: string
  affected_ca: AffectedCa
  current_epoch: number
  next_epoch: number
  activation_at: number
  not_after: number
  outgoing_anchor_fingerprint: string
  /** Absent at the touch: the incoming anchor does not exist before the signature. */
  next_anchor_fingerprint?: string
  /** The campaign the keys approve; absent for a rotation signed offline. */
  campaign?: { campaign: CampaignManifest['campaign']; fingerprint: string }
}

export interface RevocationManifest {
  operation: 'revocation'
  trust_domain_id: string
  target: string
  scope: string
  reason: string
  revocation_epoch: number
  effective_at: number
  /** L'empreinte du remplaçant, au second tour d'une révocation avec remplaçant. */
  replacement_transition_fingerprint?: string
}

export interface KeyCheckManifest {
  operation: 'key_check'
  vault_fingerprint: string
}

export interface InvitationManifest {
  operation: 'invitation'
  server_name: string
  gateway_wg_public_key: string
  not_after_unix: number
  allow_readmission: boolean
  ca_pq_fingerprint: string
}

export interface AcceptanceManifest {
  operation: 'enrollment_acceptance'
  invitation_id: string
  request_fingerprint: string
  requested_name: string
  client_wg_public_key: string
  leaves_not_after_unix: number
  endpoint: string
  /** Signés dans le document : montrés avant le toucher quand ils y figurent. */
  allowed_ips?: string
  ssh_target?: string
}

export interface DeviceAdditionManifest {
  operation: 'device_addition'
  server_name: string
  requested_name: string
  endpoint: string
  leaves_not_after_unix: number
  ca_pq_fingerprint: string
}

export interface DeviceCodeManifest {
  operation: 'device_code'
  server_name: string
  endpoint: string
  expires_at_unix: number
  ca_pq_fingerprint: string
}

/** Où en est le code ouvert par ce poste. */
export type CodeWait =
  | { state: 'closed' }
  | { state: 'waiting'; expires_at_unix: number }
  | { state: 'asked'; name: string }
  | { state: 'exposed' }

/** Où en est le nouvel appareil. */
export type JoinState =
  | { state: 'idle' }
  | { state: 'waiting' }
  | { state: 'ready'; document: string }

/** Rôle d'une clé, sous les noms que donne l'aperçu du coffre. */
export type KeyRole = 'principale' | 'recuperation'

export interface DomainCreationManifest {
  operation: 'domain_creation'
  rp_id: string
  authority_url: string
  first_label: string
  second_label: string
}

export interface KeyAdditionManifest {
  operation: 'key_addition'
  vault_fingerprint: string
  label: string
  role: KeyRole
}

export interface KeyRemovalManifest {
  operation: 'key_removal'
  vault_fingerprint: string
  slot_id: string
  label: string
  role: KeyRole
}

export interface KeyMarkingManifest {
  operation: 'key_marking'
  vault_fingerprint: string
  slot_id: string
  label: string
  lost: boolean
}

export interface DomainFinalizationManifest {
  operation: 'domain_finalization'
  vault_fingerprint: string
  server_name: string
  gateway_wg_public_key: string
  issues_ca_tls: boolean
  ca_tls_days: number
  issues_credentials: boolean
}

export interface GatewayBootstrapManifest {
  operation: 'gateway_bootstrap'
  vault_fingerprint: string
  server_name: string
  gateway_wg_public_key: string
  request_fingerprint: string
  leaf_days: number
  issues_ca_tls: boolean
  ca_tls_days: number
  issues_credentials: boolean
}

export type AstraManifest =
  | RecoveryManifest
  | CampaignManifest
  | IssuerManifest
  | CaRotationManifest
  | RevocationManifest
  | KeyCheckManifest
  | InvitationManifest
  | AcceptanceManifest
  | DeviceAdditionManifest
  | DeviceCodeManifest
  | DomainCreationManifest
  | KeyAdditionManifest
  | KeyRemovalManifest
  | KeyMarkingManifest
  | DomainFinalizationManifest
  | GatewayBootstrapManifest

export interface KeySlotLabel {
  slot: string
  label: string
}

export interface OperatorStatus {
  session_id: string
  /** Strictement croissante. Une commande nomme celle à laquelle elle répond. */
  revision: number
  operation: OperationKind
  operation_id?: string
  remote: RemoteState
  gesture: GestureState
  /** Dérivé côté Rust, et vérifié à l'arrivée : un bouton inventé ici ne sert à rien. */
  allowed: OperatorAction[]
  manifest?: AstraManifest
  keys?: KeySlotLabel[]
  refusal?: Refusal
  /** Pourquoi la dernière réponse a été écartée (clé ou durées), tant qu'une autre est attendue. */
  key_retry?: Refusal
  /** Les libellés des clés qui ont approuvé, dans l'ordre : de quoi dire laquelle brancher ensuite. */
  approved?: KeySlotLabel[]
  /** Quand l'attente offerte prend fin d'elle-même (secondes Unix) ; absent hors d'une rotation. */
  idle_until?: number
  /** Ouverte par une montée du tunnel et non par l'opérateur ; ne vient que de la lecture de l'état. */
  automatic?: boolean
  /** Le poste d'une révocation est coupé à sa gateway : toute raison suivante le dit. */
  peer_cut?: boolean
  /** La gateway a coupé le poste mais dit, dans ses mots, ce qui peut défaire ce retrait. */
  cut_warning?: string
  /** La gateway a repris une demande qu'elle avait déjà préparée pour cette époque : dit avant les clés. */
  request_reused?: boolean
  /** La phrase du plan pour une étape de chaîne refusée, avec `chain_step_refused` seul. */
  failure_sentence?: string
}

/** Un geste d'enrôlement (§15.2), fermé : la page ne choisit que parmi ces trois. */
export type EnrollmentGesture =
  | {
      gesture: 'invite'
      /** 1 à 24. */
      valid_for_hours: number
      allow_readmission: boolean
      /** `[A-Za-z0-9._-]{1,64}` ; devient `<name>.helios-invite`. */
      name: string
      /** Contenu du fichier de la feuille PQ de la gateway, si aucune n'est connectée. */
      gateway_pq_certificate?: string
    }
  | {
      gesture: 'accept'
      request: string
      /** 1 à 825 ; 365 par défaut. */
      validity_days?: number
      endpoint: string
      allowed_ips?: string
      ssh_target?: string
    }
  | {
      gesture: 'resume'
      invitation_id: string
      endpoint: string
      allowed_ips?: string
      ssh_target?: string
      /** Contenu du fichier `heliosd export-enrolment`, lu seulement sans tunnel. */
      enrolment_export?: string
    }

/**
 * Delegation of the Astra issuer (§9.5). Only the request text travels, never
 * a path; in a campaign, together with the operation the authority opened.
 */
export type IssuerGesture =
  | { gesture: 'authorize_issuer'; operation_id: string; request: string }
  | { gesture: 'authorize_issuer_offline'; request: string }

/** Un geste de rotation, fermé. Il ne porte aucune valeur : les dates viennent de l'approbation. */
export type RotationGesture =
  | { gesture: 'replace_ca_pq' }
  | { gesture: 'replace_ca_tls' }
  | { gesture: 'finish_ca_tls' }
  | { gesture: 'finish_ca_pq' }
  | { gesture: 'resume' }
  /** Remplacer la CA-PQ d'un domaine sans Astra : aucune campagne, le geste de l'opérateur suffit. */
  | { gesture: 'replace_ca_pq_without_campaign' }

/** Ce que l'écran d'approbation fixe. Public, comme le manifeste qui en découle. */
export interface RotationTerms {
  /** Une campagne déjà ouverte à reprendre, sinon `null`. */
  existing_operation: string | null
  reason: string
  requested_by: string
  prepare_days: number
  overlap_days: number
  validity_days: number
  /** Le pas du plan « Tout renouveler » que l'approbation obtient, sinon absent. */
  chain_step?: ChainStepAsk
}

/** Le pas du plan que Orion prend à l'approbation : `reopen` le rouvre, sinon le suivant. */
export interface ChainStepAsk {
  reopen: boolean
  expected_step: number
}

/** Un fichier produit par la cérémonie, à enregistrer par l'IHM. Contenu public. */
export interface OperatorArtifact {
  file_name: string
  contents: string
  /** `base64` : `contents` est l'encodage d'octets bruts (feuille DER) à décoder avant d'écrire. */
  encoding: 'text' | 'base64'
  /** Empreinte publique à comparer là où le fichier s'installe (feuille d'amorçage) ; absente sinon. */
  fingerprint?: string | null
}

/** La requête de récupération préparée depuis le séquestre : à faire signer, sans clé privée. */
export interface RecoveryPrepared {
  gateway_public_key: string
  counter: number
  /** `escrow_after_ticket` : compteur du séquestre plus un, à vérifier sur la gateway. */
  counter_source: 'given' | 'escrow_after_ticket'
  /** Le fichier `wg-recovery-request.json`. */
  request: OperatorArtifact
}

/** Le fichier de récupération écrit : son nom seul. Le contenu ne quitte jamais Orion. */
export interface RecoveryAssembled {
  file_name: string
}

/** Codes fermés de refus de la récupération ; aucun texte libre ne traverse. */
export type RecoveryRefusalCode =
  | 'escrow_unreadable'
  | 'legacy_escrow'
  | 'escrow_inconsistent'
  | 'counter_unknown'
  | 'authorization_invalid'
  | 'foreign_gateway'
  | 'request_mismatch'
  | 'frame_malformed'
  | 'request_malformed'
  | 'platform_unsupported'

/**
 * Une opération qui attend l'opérateur, telle qu'une liste peut la nommer.
 *
 * Aucun jeton de capacité : ils sont émis pour l'appelant qui va agir, sur
 * l'opération qu'il a nommée. Une liste qui les porterait donnerait à tout
 * lecteur un droit sur toutes les opérations qu'elle contient.
 *
 * Les récupérations en sont **absentes**, et cette absence est leur contrôle
 * d'accès : une récupération est servie sans tunnel — le tunnel est ce qui a
 * expiré — et sa seule revendication est l'identifiant que le client détient.
 * Orion a déjà celui des siennes, puisque c'est lui qui les ouvre.
 */
export interface OperatorPendingOperation {
  operation_id: string
  scope: CampaignScope
  reason: string
  requested_by: string
  target_count: number
  required_credentials: number
  campaign_fingerprint: string
  created_at: number
  expires_at: number
}

/** Une lecture de la gateway : sa valeur, ou la raison pour laquelle il n'y en a pas. */
export type Reach<T> =
  | { state: 'ok'; value: T }
  | { state: 'not_admin' | 'astra_unavailable' | 'unreachable' | 'throttled' }
  /** La gateway répond et refuse (un 404 : gateway plus ancienne, sans la route). */
  | { state: 'refused'; value: number }

/** Ce que l'autorité (Astra) dit de son état : empreintes et époques, aucun jeton. */
export interface OperatorAuthorityStatus {
  ca_epoch: number
  ca_fingerprint: string
  /** Renseignée pendant un recouvrement CA-PQ. */
  next_ca_fingerprint: string | null
  ca_tls_epoch: number
  ca_tls_fingerprint: string | null
  next_ca_tls_fingerprint: string | null
  issuer: {
    recorded_epoch: number
    serving_epoch: number | null
    ca_epoch: number
    ca_tls_epoch: number
    not_after: number
  } | null
  /** Empreinte de la copie du coffre qu'Astra détient. */
  vault_copy_fingerprint: string | null
  /** Révision de la copie du coffre qu'Astra détient ; `null` : aucune copie, ou non lue. */
  vault_copy_revision: number | null
  /** `null` : Astra ne sert aucun document. Ce n'est pas l'époque 0. */
  credential_registry_epoch: number | null
  /** Le plan « Tout renouveler » qu'Astra tient ; `null` : aucun plan. Absent d'un Astra plus ancien. */
  chain?: { steps: CampaignScope[]; current: number; operation_id: string | null } | null
}

/** Le sous-ensemble de `GET /api/certificates` que l'écran lit. */
export interface GatewayDomainRead {
  /** L'horloge de la gateway à sa réponse : celle de l'opérateur ne sert pas. */
  now_unix: number | null
  ca_fingerprint: string
  ca_epoch: number
  ca_tls_epoch: number
  ca_transition_pending: boolean
  ca_retire_active_at: number | null
  next_ca_fingerprint: string | null
  client_tls_ca_transition_pending: boolean
  /** Identité de la gateway (lot 6b) : époque, empreintes et échéances de ses feuilles. */
  gateway_identity_epoch: number
  gateway_tls_fingerprint: string
  gateway_pq_fingerprint: string
  gateway_tls_not_after: number | null
  gateway_pq_not_after: number | null
  gateway_transition_pending: boolean
  /** Passée à `true` une fois la transition distribuée : plus d'annulation possible. */
  gateway_transition_published: boolean
  /** Instant d'activation de la transition staged, `null` sans transition. */
  gateway_activation_at: number | null
  /** Fin du recouvrement : la feuille sortante est retirée à cet instant. */
  gateway_retire_active_at: number | null
  /** Fin d'un retour arrière en vigueur, `null` sans retour arrière. */
  gateway_rollback_expires_at: number | null
  /** Motif du redémarrage de heliosd, `null` quand aucun n'est dû. */
  gateway_restart_due: string | null
  gateway_revoked: boolean
  gateway_awaited_replacement: string | null
  /** Les postes qu'un renouvellement vise : les pairs révoqués n'y figurent pas. */
  peers: { not_after: number }[]
}

/**
 * Le dépôt d'identité de la gateway en attente, lu à côté du coffre. Champs en
 * `snake_case`, comme `GatewayPendingView` côté Rust ; la clé de l'aperçu, elle, est
 * `gatewayPending`.
 */
export interface GatewayPendingView {
  kind: 'decision' | 'revocation'
  /** La gateway détient la transition en attente, ou le remplaçant d'une révocation. */
  installed: boolean
  /** Astra a relayé la transition. Une révocation n'a pas cette étape : toujours `false`. */
  published: boolean
  /** La révocation est parvenue à la gateway. */
  revocation_applied: boolean
  /** `renewal` ou `abort` pour une décision ; `null` pour une révocation. */
  decision_kind: 'renewal' | 'abort' | null
  /** Le remplaçant est déposé et le registre n'a pas de révocation : elle est à signer. */
  revocation_to_sign: boolean
  /** Astra détient peut-être une révocation déjà signée ici, et l'applique d'elle-même. */
  revocation_may_be_held: boolean
  /** La publication de la décision, ou du remplaçant, est refusée pour de bon. Le motif reste côté Rust. */
  publication_refused: boolean
  /** Hex de la transition de remplacement d'une révocation ; `null` pour une décision, et pour une révocation sans remplaçant. */
  replacement_fingerprint: string | null
}

/** Une rotation signée qui n'est pas allée au bout, avec son délai d'installation. */
export interface RotationJournalView {
  kind: 'ca_pq' | 'ca_tls'
  stage: 'signed' | 'accepted' | 'applied' | 'installed'
  /** Passé cet instant, la gateway refuse la transition. */
  activationAt: number
  notAfter: number
  nextFingerprint: string
  /** Sans dépôt d'Orion : une rotation signée hors ligne, que l'ancien `astra-signer` pouvait reprendre. */
  offline: boolean
  /** Signée sans campagne : la reprise se fait sur la gateway seule. Absent des anciens journaux : `false`. */
  withoutCampaign: boolean
}

/** Tout ce que montre l'écran des rotations ; des données d'affichage, ni jeton, ni clé, ni chemin. */
export interface RotationsOverview {
  tunnel: boolean
  pending: Reach<OperatorPendingOperation[]>
  authority: Reach<OperatorAuthorityStatus>
  domain: Reach<GatewayDomainRead>
  /** `vault_path` y est vide : l'emplacement s'affiche par `VaultLocationView`. */
  vault: VaultOverview | null
  /** `illisible` (coffre) ou `emplacement` ; le détail, qui nomme des chemins, reste au journal. */
  vaultError: 'illisible' | 'emplacement' | null
  localVaultFingerprint: string | null
  /** Révision du coffre à côté de ce poste ; `null` quand le coffre est illisible. */
  localVaultRevision: number | null
  localCaEpoch: number | null
  localCaTlsEpoch: number | null
  /** Fin de la CA TLS inscrite au relais du coffre ; `null` si le relais n'en porte pas. */
  localCaTlsNotAfter: number | null
  /**
   * Époque du document de credentials à côté du coffre. En avance sur celle qu'Astra sert
   * après un changement de clé, tant qu'une copie ne l'a pas portée.
   */
  localCredentialRegistryEpoch: number | null
  journal: RotationJournalView | null
  /** Une reprise est à faire : journal, fichier CA-PQ ancien ou enregistrement non adopté. */
  resumable: boolean
  /**
   * Un recouvrement CA-PQ court chez Astra ; un recouvrement CA TLS n'en fait pas partie.
   * `null` : l'autorité n'a pas été lue, ce qui n'est pas « aucun recouvrement » (désactivé).
   */
  caPqOverlap: boolean | null
  caTlsCloseDue: boolean
  /** Quand « Terminer » est dû (fin du recouvrement), échu ou non ; `null` sans rotation à clore. */
  caTlsCloseAt: number | null
  /**
   * Fin de la CA-PQ sortante gardée pour « Terminer la rotation CA-PQ » ; `null` si aucune
   * n'est gardée. Date publique seulement, jamais la clé.
   */
  retainedCaPqNotAfter: number | null
  /** Les postes non révoqués, nom et échéance, pour l'avertissement de « Remplacer la CA-PQ ». */
  workstations: Reach<WorkstationExpiry[]>
  /** Le dépôt d'identité de la gateway en attente à côté du coffre, `null` sans dépôt. */
  gatewayPending: GatewayPendingView | null
  /**
   * Le relais nomme une origine Astra : `false` seulement s'il n'en nomme aucune ; `null` si le
   * relais est illisible.
   */
  relayNamesOrigin: boolean | null
}

/** Un poste non révoqué : son nom et la fin de son certificat. Ni clé ni jeton. */
export interface WorkstationExpiry {
  name: string
  not_after: number
}

/** Un poste tel que le registre de certificats de la gateway le donne, révoqué compris. */
export interface PeerCertificateRead {
  name: string
  wg_public_key: string
  /** Début de validité : sert à distinguer deux postes réenrôlés sous un même nom. */
  not_before: number
  not_after: number
  revoked: boolean
  /** Un renouvellement est en cours (génération candidate ou successeur engagé). */
  renewing: boolean
}

/** Un poste que la gateway admet : son nom d'admission et sa clé WireGuard. */
export interface AdmittedPeer {
  name: string
  wg_public_key: string
}

/** Tout ce que montre l'onglet Postes ; des noms, des clés et des dates, ni jeton ni clé privée. */
export interface PeersOverview {
  certificates: Reach<PeerCertificateRead[]>
  admitted: Reach<AdmittedPeer[]>
  /** Clés révoquées chez Astra. */
  astra_revoked: Reach<string[]>
  /** Clés nommées par une révocation cliente en attente. */
  pending_revocations: Reach<string[]>
  own_key: string | null
  now_unix: number | null
  /** Clé de la décision enregistrée sur ce poste, en attente de dépôt. */
  local_pending: string | null
}

/** Les quatre motifs de révocation, en noms de fil (`RevocationReasonChoice`). */
export type RevocationReasonChoice = 'stolen_or_lost' | 'compromised' | 'no_longer_used' | 'replaced'

/** Les termes d'un renouvellement de l'identité de la gateway, en noms de fil. */
export interface GatewayRenewTerms {
  rotate_tls: boolean
  key_recovery: boolean
  prepare_days: number
  overlap_days: number
  validity_days: number
}

/** Un geste sur l'identité de la gateway (lot 6b), en noms de fil (`GatewayGesture`). */
export type GatewayGesture =
  | ({
      gesture: 'renew'
      /** Sous le plan « Tout renouveler » : la campagne que le plan tient, et non une nouvelle. */
      in_chain?: boolean
    } & GatewayRenewTerms)
  | { gesture: 'abort' }
  | { gesture: 'rollback'; hours: number; reason: string }
  | {
      gesture: 'revoke'
      reason: RevocationReasonChoice
      with_replacement: boolean
      /** La publication du remplaçant est confirmée : Rust refuse un remplaçant sans elle. */
      publication_confirmed: boolean
    }
  | { gesture: 'resume' }
  | { gesture: 'discard' }
  | { gesture: 'force_discard' }

/** Un geste de l'onglet Postes ; la clé WireGuard et le nom viennent de la ligne choisie. */
export type RevocationGesture =
  | { gesture: 'revoke'; peer: string; name: string; reason: RevocationReasonChoice }
  | { gesture: 'resume'; peer: string; reason: RevocationReasonChoice }

/** Ce que les rotations ont laissé à côté du coffre, lu sans tunnel ni coffre ouvert. */
export interface LocalRotationJournal {
  journal: RotationJournalView | null
  resumable: boolean
}

/** La réponse à un envoi manuel de la copie du coffre. « Retenue » n'est pas un échec. */
export type VaultCopyOutcome =
  | {
      state: 'copied'
      fingerprint: string
      /** `null` : Astra ne sert aucun document. */
      credential_registry_epoch: number | null
      /** Le document local reste en avance sur celui qu'Astra sert : un envoi suivant le porte. */
      document_waits: boolean
    }
  | { state: 'held_back' }
  /** Astra holds a newer or diverging vault: nothing is written, only a forced send replaces it. */
  | { state: 'stale' }

/** Une invitation du registre de ce poste, telle que l'écran Enrôlement la liste. */
export interface InvitationView {
  invitation_id: string
  /** Libellé français : émise, consommée, révoquée ou expirée. */
  state: string
  not_after_unix: number
  requested_name: string | null
  /** `null` quand aucune gateway connectée n'a répondu, ou qu'il n'y a pas encore de poste. */
  peer_admitted: boolean | null
  /** Une acceptation conservée ici peut être reprise ; le registre ne dit pas si le document existe. */
  resumable: boolean
}

/** What the screen shows of an enrollment invitation before it is confirmed. */
export interface InvitationPreview {
  server_name: string
  /** `CA-PQ` fingerprint, hexadecimal in groups of four. */
  ca_fingerprint: string
  expires_at_unix: number
  /** The invitation text, sent back when the request is created. */
  invitation_token: string
}

/** An enrollment request this machine sent and still waits an answer for. */
export interface PendingEnrollment {
  invitation_id: string
  request_id: string
  requested_name: string
  server_name: string
  created_at_unix: number
  invitation_expires_at_unix: number
}

/* Le coffre opérateur lu sans clé : aucun matériel chiffré n'y figure. */
export interface SlotView {
  slot_id: string
  label: string
  role: KeyRole
  /** Lu d'un document de credentials qui se vérifie ; absent sinon. */
  state: 'active' | 'lost' | 'revoked' | null
}

export interface DomainView {
  trust_domain_id: string
  rp_id: string
  ca_pq_fingerprint: string
  ca_epoch: number | null
  ca_tls_epoch: number | null
  ca_tls_present: boolean
  server_name: string | null
  gateway_wg_public_key: string | null
  astra_service_public_key: string | null
  astra_service_key_epoch: number | null
  astra_authority_url: string | null
}

export interface VaultOverview {
  vault_path: string
  exists: boolean
  /** Le dossier choisi existe : un coffre peut y être créé s'il n'y en a pas. */
  location_available: boolean
  /** Le coffre porte les clés qu'exige l'amorçage. */
  bootstrapped: boolean
  /** Un document de credentials se vérifie et porte une ligne par clé. */
  credentials_complete: boolean
  vault_fingerprint: string | null
  slots: SlotView[]
  max_slots: number
  domain: DomainView | null
}

/** Un geste de coffre ou de domaine ; le chemin du coffre est lu côté Rust. */
export type VaultGesture =
  | {
      gesture: 'create_domain'
      rp_id: string
      authority_url: string
      first_label: string
      second_label: string
    }
  | { gesture: 'add_key'; label: string; role: KeyRole }
  | { gesture: 'remove_key'; slot_id: string }
  | { gesture: 'mark_key'; slot_id: string; lost: boolean }
  | { gesture: 'finalize_domain' }
  /** Le texte du fichier de demande, jamais son chemin. */
  | { gesture: 'bootstrap_gateway'; request: string }

/** Valeurs inscrites sur le relais du domaine ; un champ absent laisse l'existant. */
export interface RelayUpdate {
  gateway_wg_public_key?: string
  server_name?: string
  astra_service_public_key?: string
  astra_service_key_epoch?: number
  astra_authority_url?: string
}

/**
 * Où est le coffre : un chemin à afficher, jamais à renvoyer. Sans chemin,
 * `error` dit pourquoi (réglage illisible) ; la vue reste servie pour garder
 * « Changer… » et « Emplacement par défaut ».
 */
export interface VaultLocationView {
  path: string | null
  is_default: boolean
  picker_available: boolean
  error: string | null
}

/** Ce dont part le formulaire de création de domaine. */
export interface DomainDefaults {
  rp_id: string | null
}

/** Les actions que l'écran ouvre hors d'une cérémonie de rotation. */
export type OpenCampaignAction = { action: 'fleet_leafs' } | { action: 'issuer_delegation' }

/**
 * Ce que l'ouverture d'une campagne produit : public, sans jeton ni secret. La
 * demande de délégation n'est présente que pour `issuer_delegation`.
 */
export interface OperatorOpened {
  operation_id: string
  campaign_id: string
  campaign_fingerprint: string
  scope: CampaignScope
  target_count: number
  required_credentials: number
  expires_at: number
  revocation_expiries?: { tls_not_after: number | null; pq_not_after: number | null }
  delegation_request?: string
}

/**
 * Ce que rend `operator_chain_next` : la campagne ouverte pour l'étape suivante, ou la fin du
 * plan. Même forme que `OperatorOpened`, avec l'étiquette `outcome`.
 */
export type ChainStepOutcome = ({ outcome: 'opened' } & OperatorOpened) | { outcome: 'finished' }
