/**
 * The ten controls of the overview, and the verdict they add up to.
 *
 * Pure on purpose: the view renders what this module decides, and the rules
 * (what counts as amber, what counts as red, what a missing source reads as)
 * are tested without a DOM. A missing source is `Indisponible` and neutral,
 * never a green by default.
 */

import type { NavId } from '../navigation'
import { formatDuration } from '../format'
import { TUNNEL_STATE } from '../state'
import type {
  CertificateDomain,
  FirewallRules,
  Health,
  NetworkConfigView,
  PeerSummary,
  Status,
  TunnelState,
} from '../types'

export type CheckTone = 'ok' | 'warn' | 'bad' | 'pq' | 'unknown'

export type CheckId =
  | 'tunnel'
  | 'filtering'
  | 'pq'
  | 'rotation'
  | 'trust'
  | 'certificates'
  | 'astra'
  | 'tpm'
  | 'dns'
  | 'mtu'

export interface Check {
  id: CheckId
  label: string
  detail: string
  value: string
  tone: CheckTone
  /** The section where the control is explained and can be acted on. */
  target: NavId
}

export interface CheckInput {
  status: Status | null
  /** Seconds since the tunnel came up, `null` when not observed. */
  tunnelUpSeconds: number | null
  firewall: FirewallRules | null
  domain: CertificateDomain | null
  health: Health | null
  network: NetworkConfigView | null
}

export interface Verdict {
  label: string
  tone: CheckTone
}

const UNAVAILABLE = 'Indisponible'

/**
 * How each tunnel state reads on the overview. A waiting or stopped gateway is
 * neutral, not amber or red: an idle box with no peer is the normal case.
 */
const TUNNEL_TONE: Record<TunnelState, CheckTone> = {
  up: 'ok',
  connecting: 'unknown',
  down: 'unknown',
  captive_portal: 'warn',
  failed: 'bad',
}

/** The DNS4EU resolvers pushed to the pairs when none is configured. */
const DNS4EU_DEFAULT = ['86.54.11.100', '86.54.11.200']

/** A peer counts as connected while its last handshake is younger than the daemon's threshold. */
export function isConnected(peer: PeerSummary, staleAfterSeconds: number): boolean {
  return peer.last_handshake_age_seconds !== null && peer.last_handshake_age_seconds < staleAfterSeconds
}

/** Rules in a `nftables` ruleset: the lines that actually match traffic. */
export function countRules(text: string): number {
  return text
    .split('\n')
    .map(line => line.trim())
    .filter(line => {
      if (line === '') return false
      if (line.startsWith('#')) return false
      if (line.endsWith('{')) return false
      if (line === '}') return false
      if (line.startsWith('type ') || line.startsWith('policy ')) return false
      return true
    }).length
}

/** The tunnel's wording, with the uptime appended once it is up and known. */
function tunnelValue(state: TunnelState, tunnelUpSeconds: number | null): string {
  const { label } = TUNNEL_STATE[state]
  return state === 'up' && tunnelUpSeconds ? `${label} · ${formatDuration(tunnelUpSeconds)}` : label
}

function tunnelCheck(status: Status | null, tunnelUpSeconds: number | null): Check {
  const detail =
    status === null ? 'Interface WireGuard' : `${status.wg_iface} · UDP ${status.wg_listen_port ?? '—'}`
  const base = { id: 'tunnel' as const, label: 'Tunnel', detail, target: 'network' as const }
  if (status === null) return { ...base, value: UNAVAILABLE, tone: 'unknown' }
  return { ...base, value: tunnelValue(status.state, tunnelUpSeconds), tone: TUNNEL_TONE[status.state] }
}

/**
 * The checks with the tunnel uptime shown. Only the tunnel row changes, and only
 * while the tunnel is up; every other case returns `checks` itself, so a caller
 * that memoises on the result is not woken by a tick it does not show.
 */
export function withTunnelUptime(
  checks: Check[],
  status: Status | null,
  tunnelUpSeconds: number | null,
): Check[] {
  if (status?.state !== 'up' || tunnelUpSeconds === null) return checks
  const value = tunnelValue('up', tunnelUpSeconds)
  return checks.map(check => (check.id === 'tunnel' ? { ...check, value } : check))
}

function filteringCheck(firewall: FirewallRules | null): Check {
  const base = { id: 'filtering' as const, label: 'Filtrage', target: 'network' as const }
  if (firewall === null) {
    return { ...base, detail: 'nftables · politique —', value: UNAVAILABLE, tone: 'unknown' }
  }
  const detail = `nftables · politique ${firewall.default_verdict}`
  if (firewall.dry_run) return { ...base, detail, value: 'Dry-run', tone: 'warn' }
  const rules = countRules(firewall.rules)
  // A default that lets traffic through is a choice the operator should see, not a norm.
  const tone = firewall.default_verdict === 'accept' ? 'warn' : 'ok'
  return { ...base, detail, value: rules === 1 ? '1 règle' : `${rules} règles`, tone }
}

function pqCheck(status: Status | null): Check {
  // Plain WireGuard peers are a supported class: they lower the count, never the tone.
  const base = {
    id: 'pq' as const,
    label: 'Négociation PQ',
    detail: 'Plancher ML-KEM / pairs connectés',
    target: 'pq' as const,
  }
  if (status === null) return { ...base, value: UNAVAILABLE, tone: 'unknown' }
  const connected = status.peers.filter(peer => isConnected(peer, status.handshake_stale_after_seconds))
  if (connected.length === 0) return { ...base, value: 'Aucun pair connecté', tone: 'unknown' }
  const floor = connected.filter(peer => peer.minimum_key_negotiation_mode === 'ml_kem').length
  return {
    ...base,
    value: `${floor} / ${connected.length} ML-KEM`,
    tone: floor > 0 ? 'pq' : 'unknown',
  }
}

function certificatesCheck(domain: CertificateDomain | null): Check {
  const base = {
    id: 'certificates' as const,
    label: 'Certificats',
    detail: 'Identité TLS + PQ de la gateway',
    target: 'pki' as const,
  }
  if (domain === null) return { ...base, value: UNAVAILABLE, tone: 'unknown' }
  if (domain.gateway_revoked) return { ...base, value: 'Révoquée', tone: 'bad' }
  if (domain.gateway_transition_pending || domain.ca_transition_pending) {
    return { ...base, value: 'Transition en cours', tone: 'warn' }
  }
  return { ...base, value: `Époque ${domain.gateway_identity_epoch}`, tone: 'ok' }
}

function tpmCheck(health: Health | null): Check {
  const base = { id: 'tpm' as const, label: 'TPM', detail: 'Décision de démarrage', target: 'system' as const }
  const tpm = health?.tpm ?? null
  if (tpm === null) return { ...base, value: UNAVAILABLE, tone: 'unknown' }
  switch (tpm.kind) {
    case 'unsealed':
      return { ...base, value: 'Descellé', tone: 'ok' }
    case 'window_resealed':
      return { ...base, value: 'Fenêtre de mise à jour', tone: 'ok' }
    case 'provisioned':
      return { ...base, value: 'Premier démarrage', tone: 'warn' }
    case 'bypassed':
      return { ...base, value: 'Contourné', tone: 'warn' }
    case 'resealed':
      return { ...base, value: 'Rescellé', tone: 'bad' }
    case 'disabled':
      return { ...base, value: 'Désactivé', tone: 'unknown' }
  }
}

function dnsCheck(network: NetworkConfigView | null): Check {
  const base = { id: 'dns' as const, label: 'DNS client', detail: 'Résolveur poussé aux pairs', target: 'network' as const }
  if (network === null) return { ...base, value: UNAVAILABLE, tone: 'unknown' }
  if (!network.allow_client_internet) return { ...base, value: 'Aucun (pas d’accès Internet)', tone: 'ok' }
  if (network.client_dns === null) {
    return { ...base, value: DNS4EU_DEFAULT.join(', '), detail: 'Défaut DNS4EU poussé aux pairs', tone: 'ok' }
  }
  if (network.client_dns.length === 0) return { ...base, value: 'Aucun', tone: 'ok' }
  return { ...base, value: network.client_dns.join(', '), tone: 'ok' }
}

function mtuCheck(status: Status | null): Check {
  const base = { id: 'mtu' as const, label: 'MTU', target: 'network' as const }
  const clamp = status?.mss_clamp ?? null
  if (clamp === null) return { ...base, detail: 'MSS —', value: UNAVAILABLE, tone: 'unknown' }
  // The tunnel MTU is the clamped MSS plus the 40 bytes of IPv4 (20) and TCP (20) headers.
  return { ...base, detail: `MSS ${clamp}`, value: String(clamp + 40), tone: 'ok' }
}

/** The ten controls, in the order of `CheckId`. */
export function buildChecks(input: CheckInput): Check[] {
  const { status, tunnelUpSeconds, firewall, domain, health, network } = input
  const astraDetail = domain?.astra_authority_url ?? 'Autorité Astra'
  return [
    tunnelCheck(status, tunnelUpSeconds),
    filteringCheck(firewall),
    pqCheck(status),
    { id: 'rotation', label: 'Rotation PSK', detail: '24 h glissantes', value: UNAVAILABLE, tone: 'unknown', target: 'pq' },
    { id: 'trust', label: 'Trust update', detail: 'Refus de mise à jour de confiance', value: UNAVAILABLE, tone: 'unknown', target: 'pki' },
    certificatesCheck(domain),
    { id: 'astra', label: 'Canal Astra', detail: astraDetail, value: UNAVAILABLE, tone: 'unknown', target: 'pki' },
    tpmCheck(health),
    dnsCheck(network),
    mtuCheck(status),
  ]
}

/** The one-line verdict in the header. */
export function verdict(status: Status | null, checks: Check[]): Verdict {
  if (status === null) return { label: 'En attente du démon', tone: 'unknown' }
  if (status.state === 'down') return { label: 'Arrêté', tone: 'bad' }
  if (checks.some(check => check.tone === 'bad')) return { label: 'Dégradé', tone: 'bad' }
  const warnings = checks.filter(check => check.tone === 'warn').length
  if (warnings === 1) return { label: 'Opérationnel · 1 avertissement', tone: 'warn' }
  if (warnings > 1) return { label: `Opérationnel · ${warnings} avertissements`, tone: 'warn' }
  return { label: 'Opérationnel', tone: 'ok' }
}

/** The worst tone of each section: red when a control there is red, amber otherwise. */
export function worstBySection(checks: Check[]): Partial<Record<NavId, 'warn' | 'bad'>> {
  const worst: Partial<Record<NavId, 'warn' | 'bad'>> = {}
  for (const check of checks) {
    if (check.tone === 'bad') worst[check.target] = 'bad'
    else if (check.tone === 'warn' && worst[check.target] !== 'bad') worst[check.target] = 'warn'
  }
  return worst
}

/** Amber and red controls, counted per section of the navigation. */
export function warningsBySection(checks: Check[]): Partial<Record<NavId, number>> {
  const counts: Partial<Record<NavId, number>> = {}
  for (const check of checks) {
    if (check.tone === 'warn' || check.tone === 'bad') {
      counts[check.target] = (counts[check.target] ?? 0) + 1
    }
  }
  return counts
}
