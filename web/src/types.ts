export type TunnelState = 'down' | 'connecting' | 'up' | 'failed' | 'captive_portal'

/**
 * Protection a client may negotiate before the WireGuard handshake
 * (ADR-001, amendment of 24 July 2026). The order is monotonic:
 * `static_psk < ml_kem`. A plain WireGuard peer has no mode at all.
 */
export type ProtectionMode = 'static_psk' | 'ml_kem'

/**
 * WireGuard peer admitted by the gateway. The PSK is never exposed.
 *
 * The last four fields are the **runtime**: what the data plane last reported.
 * They are absent — not zeroed — when the interface is down or the peer has
 * never been seen, because "never observed" and "transferred nothing" are
 * different facts and the console shows them differently.
 */
export interface PeerSummary {
  name: string
  public_key: string
  address: string
  /**
   * IPv6 VIP, `…/128`, when the gateway has a tunnel prefix and this peer an
   * address in it (ADRESSAGE-IPV6.md §5.1); `null` otherwise. Configuration,
   * not observation: whether it is actually routed depends on `Status.ipv6`.
   */
  address_v6: string | null
  post_quantum: boolean
  admin: boolean
  /**
   * Floor this peer can no longer fall back below. It rises on its own after
   * each committed negotiation and never comes back down over the network —
   * only a local edit of `network.toml` lowers it. `null` for a plain
   * WireGuard peer: it has no PQ identity and never negotiates.
   */
  minimum_key_negotiation_mode: ProtectionMode | null
  last_handshake_age_seconds: number | null
  /**
   * The gateway's verdict on that handshake, the one its tunnel state follows.
   * Optional: a gateway that does not serve it, or did not judge this peer.
   */
  handshake_fresh?: boolean
  /**
   * The gateway has no usable PSK for this peer and it passes no traffic:
   * posed under a key nobody holds (static-PSK table not read, or a sealed
   * value that is no PSK), or cut at its PSK ceiling. Optional: served while
   * the table is unread, and otherwise only as `true`.
   */
  psk_blocked?: boolean
  endpoint: string | null
  rx_bytes: number | null
  tx_bytes: number | null
  /**
   * The pre-shared key slot this peer is negotiating under. Optional: a gateway
   * older than the supervision views does not serve it.
   */
  psk?: PeerPskView | null
}

/** Where a peer's pre-shared key slot stands (`empty` when nothing is installed). */
export type PskSlotKind = 'empty' | 'static' | 'committed' | 'preparing'

/**
 * A peer's PSK slot as the console shows it. The key itself is never exposed.
 *
 * `age_seconds`, `lifetime_seconds`, `bytes_carried` and `byte_limit` are
 * `null` when the gateway holds no such measure for the slot: "not measured"
 * is a different fact from zero.
 */
export interface PeerPskView {
  slot: PskSlotKind
  generation: number
  age_seconds: number | null
  lifetime_seconds: number | null
  bytes_carried: number | null
  byte_limit: number | null
}

/**
 * Why a configured IPv6 tunnel prefix was not installed
 * (`aether::net::Ipv6Unavailable`, ADRESSAGE-IPV6.md §6.2).
 */
export type Ipv6Unavailable =
  | { reason: 'tunnel_mtu_too_small'; tunnel_mtu: number; minimum: number }
  | { reason: 'disabled_by_kernel'; setting: string }
  | { reason: 'no_kernel_support'; path: string }
  | { reason: 'address_refused'; address: string; detail: string }

/**
 * What the last bring-up did with the IPv6 tunnel prefix
 * (`aether::net::Ipv6TunnelStatus`). `unavailable` is the visible degraded
 * state: the gateway runs IPv4-only.
 */
export type Ipv6TunnelStatus = 'not_configured' | 'installed' | { unavailable: Ipv6Unavailable }

/** Exact contract of GET /api/status. */
export interface Status {
  state: TunnelState
  version: string
  wan_ifaces: string[]
  lan_ifaces: string[]
  /** Static outbound peers (site-to-site), distinct from admitted clients. */
  wg_peers: string[]
  allow_ssh_from: string[]
  peers: PeerSummary[]
  wg_iface: string
  wg_listen_port: number | null
  /** Public UDP port of the key negotiation, `null` if the service is off. */
  key_negotiation_port: number | null
  dry_run: boolean
  /** `false` when the kernel holds no Helios rule: simulation, or a gateway run without its firewall. */
  firewall_enforced: boolean
  split_tunnel_cidrs: string[]
  mss_clamp: number | null
  captive_portal_gateway: string | null
  /**
   * Age past which a handshake no longer proves a peer is there.
   *
   * Read from the daemon rather than hardcoded here: it is the same threshold
   * the orchestrator uses to decide whether the kill-switch lifts, and a
   * console applying its own would eventually show a client as connected after
   * the firewall had already cut it.
   */
  handshake_stale_after_seconds: number
  /** `true` when a sealed static-PSK table exists and was not read at the start; absent otherwise. */
  static_psk_table_unread?: boolean
  /** Observed on the data plane at the last bring-up, not read from the configuration. */
  ipv6: Ipv6TunnelStatus
  /**
   * The MTU the data plane observed, `null` until it has measured one. Optional:
   * a gateway older than this field does not serve it.
   */
  mtu?: MtuObservation | null
  /**
   * Seconds the tunnel has held `state`, measured by the gateway; `null` when
   * it has not seen the transition. Optional: a gateway older than this field
   * does not serve it.
   */
  state_since_seconds?: number | null
}

/** MTU the tunnel settled on, and the MSS clamp derived from it. */
export interface MtuObservation {
  wan_iface: string
  transport_mtu: number
  tunnel_mtu: number
  mss: number
}

/**
 * Request accepted by `POST /api/peers`.
 *
 * No address: the gateway derives the CGNAT VIP from the public key itself
 * (`helios-provisioning`'s IPAM), so an operator never picks one — and cannot
 * pick one already taken.
 */
export interface PeerAdmission {
  name: string
  public_key: string
  admin?: boolean
  key_negotiation_certificate_sha256?: string | null
  key_negotiation_pq_certificate_sha256?: string | null
  minimum_key_negotiation_mode?: ProtectionMode
}

/** An epoch of the publisher keyring. The key is never exposed, only its fingerprint. */
export interface PublisherKey {
  key_epoch: number
  fingerprint: string
}

/**
 * Contract of GET /api/trust — the trust anchor compiled into the binary (ADR-002).
 * Everything here is a compile-time constant: nothing is reconfigured at runtime.
 */
export interface Trust {
  required_algs: string[]
  publisher_keys: PublisherKey[]
  development_keys: boolean
  reseal_domain: string
  reseal_format_version: number
}

/**
 * Sealing posture of the gateway, without the secret behind it.
 *
 * `preserved_vaults: false` is the single most consequential thing this
 * console reports: the sealed WireGuard identity and the negotiation identity
 * no longer open, so the whole fleet has to be re-enrolled.
 */
export interface TpmSummary {
  kind: 'disabled' | 'bypassed' | 'unsealed' | 'provisioned' | 'resealed' | 'window_resealed'
  preserved_vaults: boolean
}

/**
 * Health of the machine carrying the gateway.
 *
 * Every field is independent and optional: a kernel that publishes no thermal
 * zone — every virtual machine, and WSL2 — must cost the other readings
 * nothing.
 */
export interface Health {
  uptime_seconds: number | null
  load: [number, number, number] | null
  cpu_count: number | null
  memory_total_bytes: number | null
  memory_available_bytes: number | null
  temperature_celsius: number | null
  tpm: TpmSummary | null
}

/**
 * A rotation outcome counted over the supervision window. The failed attempts
 * are `rolled_back` and `expired` together: a negotiation that never committed
 * (a refused prepare also rolls back) or a PSK that aged out without renewal.
 */
export interface RotationSummary {
  window_seconds: number
  committed: number
  rolled_back: number
  expired: number
}

/** One refused trust update, by class only: the free-text reason stays in the protected journal. */
export interface TrustRefusalEntry {
  peer: string | null
  public_key: string
  class: string
  at_unix: number
}

/**
 * Trust update refusals over the window. `count` is exact over the window even
 * when `recent` is bounded.
 */
export interface TrustRefusalsView {
  window_seconds: number
  count: number
  recent: TrustRefusalEntry[]
}

/** The Astra channel as last observed. A failure is named by its class only. */
export interface AstraChannelView {
  configured: boolean
  address: string | null
  last_success_unix: number | null
  last_failure_unix: number | null
  last_failure_class: 'tls' | 'pin' | 'io' | null
  /** How the most recent exchange, of either kind, ended. `null` before any. */
  last_outcome: 'success' | 'failure' | null
  /** When that most recent exchange happened. `null` before any. */
  last_exchange_unix: number | null
}

/**
 * Contract of GET /api/supervision. Everything is in memory and starts over at
 * each daemon restart: `since_start_seconds` says how long that has been, and
 * every window carries its real length in `window_seconds`.
 */
export interface Supervision {
  since_start_seconds: number
  trust_refusals: TrustRefusalsView
  /** `null` when this gateway runs no key-negotiation service. */
  rotations: RotationSummary | null
  astra_channel: AstraChannelView
}

/** One minute of traffic on the primary WAN uplink. */
export interface ThroughputPoint {
  minute_unix: number
  rx_bytes: number
  tx_bytes: number
}

/**
 * Contract of GET /api/throughput. Only minutes that carried a sample appear in
 * `points`: a minute without one is absent, not zero, so a chart never joins
 * two distant samples as if they were neighbours.
 */
export interface ThroughputView {
  interval_seconds: number
  iface: string
  points: ThroughputPoint[]
  rx_bytes_total: number
  tx_bytes_total: number
}

export type HeliosEvent =
  | { type: 'state_changed'; state: TunnelState }
  | { type: 'log'; level: string; message: string }
  | { type: 'telemetry'; iface: string; rx_bps: number; tx_bps: number; rx_pps: number; tx_pps: number }
  | { type: 'captive_portal_detected'; gateway: string }
  | { type: 'mtu_discovered'; mtu: number; mss: number }
  | { type: 'split_tunnel_changed'; cidrs: string[] }

export interface TelemetrySample {
  rx_bps: number
  tx_bps: number
  rx_pps: number
  tx_pps: number
}

/** Events displayed in the terminal — excluding telemetry (streamed separately). */
export type DisplayEvent = Exclude<HeliosEvent, { type: 'telemetry' }>

export interface FirewallRules {
  rules: string
  default_verdict: string
  dry_run: boolean
  /** `false`: `rules` is what the policy would give, and none of it is applied. */
  firewall_enforced: boolean
}

/**
 * The network configuration as the console reads it back (`GET /api/network`):
 * the interfaces, the listen port, and what the pairs are given.
 */
export interface NetworkConfigView {
  wan_ifaces: string[]
  wg_iface: string
  wg_listen_port: number
  allow_client_internet: boolean
  /** `null`: the gateway pushes the DNS4EU default. */
  client_dns: string[] | null
}

/**
 * The public key-negotiation material an Orion profile pins
 * (`GET /api/key-negotiation`). Nothing here is secret.
 */
export interface KeyNegotiationView {
  port: number | null
  server_name: string
  pq_certificate_sha256: string
  wireguard_public_key: string
}

export interface CommandResponse {
  ok: boolean
  error?: string
}

export interface FinalizedRelease {
  release_sequence: number
  version: string
  sha256: string
}

export interface UpdateStatus {
  highest_confirmed_sequence: number
  active_version: string | null
  staged: FinalizedRelease[]
  activation_pending: number | null
  channel: string
  target: string
}

/**
 * Where a certificate sits on the renewal ladder of spec §4.3.
 *
 * The rungs are the protocol's own — 80 / 90 / 95 % of the lifetime — computed
 * by the gateway from `aether::certificates::window`. The console never
 * recomputes them: a screen with its own arithmetic eventually disagrees with
 * the planner that actually schedules the renewal.
 */
export type CertificatePhase =
  | 'not_yet_valid'
  | 'valid'
  | 'renewal_due'
  | 'warning'
  | 'critical'
  | 'expired'

/** How far a candidate generation has got between staging and commit. */
export type PendingStageState = 'pending_grant' | 'pending_commit'

export type IssuerLifecycle = 'active' | 'expiring' | 'revoked'

export interface PendingStageView {
  generation: number
  state: PendingStageState
  stage_expires_at: number
}

/** The bounded delegation ordinary renewals are issued under (spec §3.4). */
export interface IssuerView {
  issuer_epoch: number
  lifecycle: IssuerLifecycle
  not_before: number
  not_after: number
  /**
   * Whether it may sign right now, which the lifecycle alone does not say: an
   * `active` delegation past its `not_after` signs nothing.
   */
  usable: boolean
}

export interface PeerCertificateView {
  name: string
  wg_public_key: string
  generation: number
  not_before: number
  not_after: number
  phase: CertificatePhase
  revoked: boolean
  pending: PendingStageView | null
  next_generation: number | null
  activation_at: number | null
  /** Fragments of a signed transaction this peer has not collected yet. */
  distribution_chunks_pending: number
}

/**
 * Contract of GET /api/certificates — the trust domain as an operator reads it.
 *
 * `now_unix` is the **gateway's** clock, and the whole view is drawn against
 * it. A workstation minutes off would otherwise place every leaf on the wrong
 * rung of the ladder, and the operator would trust the screen.
 */
export interface CertificateDomain {
  trust_domain_id: string
  server_name: string
  now_unix: number
  ca_epoch: number
  ca_pq_fingerprint: string
  ca_transition_pending: boolean
  ca_activation_at: number | null
  ca_retire_active_at: number | null
  next_ca_fingerprint: string | null
  client_tls_ca_epoch: number
  client_tls_ca_transition_pending: boolean
  gateway_identity_epoch: number
  gateway_tls_fingerprint: string
  gateway_pq_fingerprint: string
  gateway_transition_pending: boolean
  gateway_activation_at: number | null
  gateway_retire_active_at: number | null
  gateway_transition_published: boolean
  gateway_rollback_expires_at: number | null
  gateway_restart_due: string | null
  gateway_revoked: boolean
  gateway_awaited_replacement: string | null
  astra_authority_url: string
  astra_service_key_epoch: number
  astra_policy_fingerprint: string
  webauthn_rp_id: string
  credential_registry_epoch: number
  credential_bindings: number
  issuer: IssuerView | null
  peers: PeerCertificateView[]
}

/** What the console asks of a gateway renewal (spec §12.2, §11.1 steps 1-2). */
export interface GatewayRenewalRequest {
  rotate_tls: boolean
  new_key: boolean
  key_recovery: boolean
}

/** The exported request, as the operator reads it before carrying it away. */
export interface GatewayRenewalView {
  gateway_identity_epoch: number
  request_id: string
  request_fingerprint: string
  expires_at: number
  candidate_tls_fingerprint: string | null
  reused: boolean
  key_recovery: boolean
}

/** A staged or cancelled decision, as the console displays it back. */
export interface GatewayDecisionView {
  gateway_identity_epoch: number
  fingerprint: string
  already_present: boolean
  activation_at: number | null
  not_after: number | null
}

/** A service rollback, as the console displays it back (§4.4). */
export interface GatewayRollbackView {
  gateway_identity_epoch: number
  selected_certificate_fingerprint: string
  expires_at: number
  already_present: boolean
}

/** A staged anchor rotation, as the console displays it back (§9.1). */
export interface AnchorDecisionView {
  ca_epoch: number
  next_ca_epoch: number
  next_ca_fingerprint: string
  activation_at: number
  not_after: number
  already_present: boolean
}
