import { describe, expect, it } from 'vitest'
import type {
  CertificateDomain,
  FirewallRules,
  Health,
  NetworkConfigView,
  PeerSummary,
  Status,
  Supervision,
  TpmSummary,
} from '../types'
import {
  buildChecks,
  countRules,
  isConnected,
  verdict,
  warningsBySection,
  withTunnelUptime,
  worstBySection,
  type Check,
  type CheckInput,
} from './checks'

const CHECK_IDS = ['tunnel', 'filtering', 'pq', 'rotation', 'trust', 'certificates', 'astra', 'tpm', 'dns', 'mtu']

function peer(overrides: Partial<PeerSummary> = {}): PeerSummary {
  return {
    name: 'laptop',
    public_key: 'k',
    address: '100.64.0.2/32',
    address_v6: null,
    post_quantum: true,
    admin: false,
    minimum_key_negotiation_mode: 'ml_kem',
    last_handshake_age_seconds: 10,
    endpoint: null,
    rx_bytes: 0,
    tx_bytes: 0,
    ...overrides,
  }
}

function status(overrides: Partial<Status> = {}): Status {
  return {
    state: 'up',
    version: '7.4.0',
    wan_ifaces: ['eth0'],
    lan_ifaces: [],
    wg_peers: [],
    allow_ssh_from: [],
    peers: [],
    wg_iface: 'wg0',
    wg_listen_port: 51820,
    key_negotiation_port: 51821,
    dry_run: false,
    firewall_enforced: true,
    split_tunnel_cidrs: [],
    mss_clamp: 1380,
    captive_portal_gateway: null,
    handshake_stale_after_seconds: 180,
    ipv6: 'not_configured',
    ...overrides,
  }
}

function firewall(overrides: Partial<FirewallRules> = {}): FirewallRules {
  return {
    rules: 'table inet helios {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iif lo accept\n    tcp dport 22 accept\n  }\n}\n',
    default_verdict: 'drop',
    dry_run: false,
    firewall_enforced: true,
    ...overrides,
  }
}

function domain(overrides: Partial<CertificateDomain> = {}): CertificateDomain {
  return {
    trust_domain_id: 'td-1',
    server_name: 'vpn.example.test',
    now_unix: 1_800_000_000,
    ca_epoch: 1,
    ca_pq_fingerprint: 'ca-pq',
    ca_transition_pending: false,
    ca_activation_at: null,
    ca_retire_active_at: null,
    next_ca_fingerprint: null,
    client_tls_ca_epoch: 1,
    client_tls_ca_transition_pending: false,
    gateway_identity_epoch: 4,
    gateway_tls_fingerprint: 'gw-tls',
    gateway_pq_fingerprint: 'gw-pq',
    gateway_transition_pending: false,
    gateway_activation_at: null,
    gateway_retire_active_at: null,
    gateway_transition_published: false,
    gateway_rollback_expires_at: null,
    gateway_restart_due: null,
    gateway_revoked: false,
    gateway_awaited_replacement: null,
    astra_authority_url: 'https://astra.example.test',
    astra_service_key_epoch: 1,
    astra_policy_fingerprint: 'policy',
    webauthn_rp_id: 'vpn.example.test',
    credential_registry_epoch: 1,
    credential_bindings: 0,
    issuer: null,
    peers: [],
    ...overrides,
  }
}

function health(overrides: Partial<Health> = {}): Health {
  return {
    uptime_seconds: 3600,
    load: [0.1, 0.2, 0.3],
    cpu_count: 4,
    memory_total_bytes: 8_000_000_000,
    memory_available_bytes: 4_000_000_000,
    temperature_celsius: null,
    tpm: { kind: 'unsealed', preserved_vaults: true },
    ...overrides,
  }
}

function network(overrides: Partial<NetworkConfigView> = {}): NetworkConfigView {
  return {
    wan_ifaces: ['eth0'],
    wg_iface: 'wg0',
    wg_listen_port: 51820,
    allow_client_internet: true,
    client_dns: null,
    ...overrides,
  }
}

function supervision(overrides: Partial<Supervision> = {}): Supervision {
  return {
    since_start_seconds: 90_000,
    trust_refusals: { window_seconds: 86_400, count: 0, recent: [] },
    rotations: { window_seconds: 86_400, committed: 12, rolled_back: 0, expired: 0 },
    astra_channel: {
      configured: true,
      address: 'astra.example.test:8443',
      last_success_unix: 1_800_000_000,
      last_failure_unix: null,
      last_failure_class: null,
      last_outcome: 'success',
      last_exchange_unix: 1_800_000_000,
    },
    ...overrides,
  }
}

/** A gateway with every source present and every control green. */
function healthy(overrides: Partial<CheckInput> = {}): CheckInput {
  return {
    status: status(),
    nowUnix: NOW,
    tunnelUpSeconds: 3723,
    firewall: firewall(),
    domain: domain(),
    health: health(),
    network: network(),
    supervision: supervision(),
    ...overrides,
  }
}

function find(checks: Check[], id: string): Check {
  const found = checks.find(check => check.id === id)
  if (!found) throw new Error(`no check ${id}`)
  return found
}

/** The reading instant: five minutes after the last Astra exchange in the fixtures. */
const NOW = 1_800_000_300

describe('overview checks', () => {
  it('waits for the daemon before judging anything', () => {
    const checks = buildChecks({
      status: null,
      nowUnix: NOW,
      tunnelUpSeconds: null,
      firewall: null,
      domain: null,
      health: null,
      network: null,
      supervision: null,
    })
    expect(checks.map(c => c.id)).toEqual(CHECK_IDS)
    expect(checks.every(c => c.value === 'Indisponible' && c.tone === 'unknown')).toBe(true)
    expect(verdict(null, checks)).toEqual({ label: 'En attente du démon', tone: 'unknown' })
  })

  it('counts amber checks and leaves unavailable ones neutral', () => {
    const checks = buildChecks(
      healthy({
        domain: domain({ gateway_transition_pending: true }),
        health: health({ tpm: { kind: 'provisioned', preserved_vaults: true } }),
        supervision: null,
      }),
    )
    expect(find(checks, 'certificates')).toMatchObject({ value: 'Transition en cours', tone: 'warn' })
    expect(find(checks, 'tpm')).toMatchObject({ value: 'Premier démarrage', tone: 'warn' })
    expect(find(checks, 'rotation')).toMatchObject({ value: 'Indisponible', tone: 'unknown' })
    expect(verdict(status(), checks)).toEqual({ label: 'Opérationnel · 2 avertissements', tone: 'warn' })
  })

  it('uses the singular for one warning and reports a clean gateway as operational', () => {
    const one = buildChecks(healthy({ health: health({ tpm: { kind: 'bypassed', preserved_vaults: true } }) }))
    expect(verdict(status(), one)).toEqual({ label: 'Opérationnel · 1 avertissement', tone: 'warn' })

    const none = buildChecks(healthy())
    expect(verdict(status(), none)).toEqual({ label: 'Opérationnel', tone: 'ok' })
  })

  it('reports a revoked gateway as degraded', () => {
    const checks = buildChecks(healthy({ domain: domain({ gateway_revoked: true }) }))
    expect(find(checks, 'certificates')).toMatchObject({ value: 'Révoquée', tone: 'bad' })
    expect(verdict(status(), checks)).toEqual({ label: 'Dégradé', tone: 'bad' })
  })

  it('says Arrêté when the tunnel is down', () => {
    const input = healthy({ status: status({ state: 'down' }) })
    const checks = buildChecks(input)
    expect(find(checks, 'tunnel')).toMatchObject({ value: 'Hors ligne', tone: 'unknown', target: 'network' })
    expect(verdict(input.status, checks)).toEqual({ label: 'Arrêté', tone: 'bad' })
  })

  it('counts ML-KEM floors only among connected peers', () => {
    const threshold = 180
    const input = healthy({
      status: status({
        handshake_stale_after_seconds: threshold,
        peers: [
          peer({ name: 'a', last_handshake_age_seconds: 10 }),
          peer({ name: 'b', last_handshake_age_seconds: 20 }),
          peer({ name: 'c', last_handshake_age_seconds: 500 }),
        ],
      }),
    })
    expect(find(buildChecks(input), 'pq')).toMatchObject({
      value: '2 / 2 ML-KEM',
      tone: 'pq',
      detail: 'Plancher ML-KEM / pairs connectés',
      target: 'pq',
    })
  })

  it('does not count a static PSK peer as ML-KEM, even when it is post-quantum', () => {
    const input = healthy({
      status: status({
        handshake_stale_after_seconds: 180,
        peers: [
          peer({ name: 'a', minimum_key_negotiation_mode: 'ml_kem', last_handshake_age_seconds: 10 }),
          peer({ name: 'b', minimum_key_negotiation_mode: 'static_psk', post_quantum: true, last_handshake_age_seconds: 20 }),
          peer({ name: 'c', minimum_key_negotiation_mode: 'ml_kem', last_handshake_age_seconds: 500 }),
        ],
      }),
    })
    expect(find(buildChecks(input), 'pq')).toMatchObject({ value: '1 / 2 ML-KEM', tone: 'pq' })
  })

  it('treats plain WireGuard peers as a supported class, never as a warning', () => {
    const input = healthy({
      status: status({
        handshake_stale_after_seconds: 180,
        peers: [peer({ name: 'a', minimum_key_negotiation_mode: null, post_quantum: false, last_handshake_age_seconds: 10 })],
      }),
    })
    const pq = find(buildChecks(input), 'pq')
    expect(pq).toMatchObject({ value: '0 / 1 ML-KEM', tone: 'unknown' })
    expect(pq.tone).not.toBe('warn')
  })

  it('reports no PQ peer when none is connected', () => {
    const input = healthy({
      status: status({
        peers: [peer({ last_handshake_age_seconds: null })],
      }),
    })
    expect(find(buildChecks(input), 'pq')).toMatchObject({ value: 'Aucun pair connecté', tone: 'unknown' })
  })

  it('derives the tunnel MTU from the clamp', () => {
    const checks = buildChecks(healthy({ status: status({ mss_clamp: 1380 }) }))
    expect(find(checks, 'mtu')).toMatchObject({ value: '1420', detail: 'MSS 1380', tone: 'ok', target: 'network' })
  })

  it('falls back to the DNS4EU default', () => {
    const checks = buildChecks(healthy({ network: network({ client_dns: null }) }))
    expect(find(checks, 'dns')).toMatchObject({
      value: '86.54.11.100, 86.54.11.200',
      detail: 'Défaut DNS4EU poussé aux pairs',
      tone: 'ok',
    })
  })

  it('joins the configured resolvers and says when there is no Internet access', () => {
    const configured = buildChecks(healthy({ network: network({ client_dns: ['10.0.0.1', '10.0.0.2'] }) }))
    expect(find(configured, 'dns')).toMatchObject({
      value: '10.0.0.1, 10.0.0.2',
      detail: 'Résolveur poussé aux pairs',
      tone: 'ok',
    })

    const offline = buildChecks(healthy({ network: network({ allow_client_internet: false }) }))
    expect(find(offline, 'dns')).toMatchObject({ value: 'Aucun (pas d’accès Internet)', tone: 'ok' })
  })

  it('reads the tunnel uptime and falls back to Up when it is unknown', () => {
    const timed = buildChecks(healthy({ tunnelUpSeconds: 3723 }))
    expect(find(timed, 'tunnel')).toMatchObject({
      value: 'Handshake actif · 01:02:03',
      tone: 'ok',
      detail: 'wg0 · UDP 51820',
    })

    for (const tunnelUpSeconds of [null, 0]) {
      const checks = buildChecks(healthy({ tunnelUpSeconds }))
      expect(find(checks, 'tunnel').value).toBe('Handshake actif')
    }
  })

  it('shows an absent WireGuard listen port as an em dash', () => {
    const checks = buildChecks(healthy({ status: status({ wg_listen_port: null }) }))
    expect(find(checks, 'tunnel').detail).toBe('wg0 · UDP —')
  })

  it('names the tunnel states the daemon reports', () => {
    const cases: Array<[Status['state'], string, string]> = [
      ['connecting', 'En attente de pair', 'unknown'],
      ['captive_portal', 'Portail captif', 'warn'],
      ['failed', 'Échec', 'bad'],
    ]
    for (const [state, value, tone] of cases) {
      const checks = buildChecks(healthy({ status: status({ state }) }))
      expect(find(checks, 'tunnel')).toMatchObject({ value, tone })
    }
  })

  it('reads the tunnel state with the wording of the controls, and a waiting gateway as neutral', () => {
    const cases: Array<[Status['state'], string, string]> = [
      ['up', 'Handshake actif', 'ok'],
      ['connecting', 'En attente de pair', 'unknown'],
      ['down', 'Hors ligne', 'unknown'],
      ['captive_portal', 'Portail captif', 'warn'],
      ['failed', 'Échec', 'bad'],
    ]
    for (const [state, value, tone] of cases) {
      const checks = buildChecks(healthy({ status: status({ state }) }))
      expect(find(checks, 'tunnel')).toMatchObject({ value: state === 'up' ? 'Handshake actif · 01:02:03' : value, tone })
    }
  })

  it('shows an accept default as amber, whatever the rules say', () => {
    const accept = buildChecks(healthy({ firewall: firewall({ default_verdict: 'accept' }) }))
    expect(find(accept, 'filtering')).toMatchObject({
      value: '2 règles',
      tone: 'warn',
      detail: 'nftables · politique accept',
    })
  })

  it('shows a gateway run without its firewall as a fault, not as its rules', () => {
    const off = buildChecks(healthy({ firewall: firewall({ firewall_enforced: false }) }))
    expect(find(off, 'filtering')).toMatchObject({
      value: 'Désactivé',
      tone: 'bad',
      detail: 'nftables · aucune règle Helios',
    })
  })

  it('shows dry-run filtering as amber and counts the rules otherwise', () => {
    const dry = buildChecks(healthy({ firewall: firewall({ dry_run: true, firewall_enforced: false }) }))
    expect(find(dry, 'filtering')).toMatchObject({ value: 'Dry-run', tone: 'warn', target: 'network' })

    const live = buildChecks(healthy())
    expect(find(live, 'filtering')).toMatchObject({
      value: '2 règles',
      tone: 'ok',
      detail: 'nftables · politique drop',
    })
  })

  it('uses the singular for one rule and says zero rules plainly', () => {
    const one = buildChecks(healthy({ firewall: firewall({ rules: 'iif lo accept\n' }) }))
    expect(find(one, 'filtering')).toMatchObject({ value: '1 règle', tone: 'ok' })

    const none = buildChecks(healthy({ firewall: firewall({ rules: '' }) }))
    expect(find(none, 'filtering')).toMatchObject({ value: '0 règles', tone: 'ok' })
  })

  it('reads an empty resolver list as no DNS given to the pairs', () => {
    const checks = buildChecks(healthy({ network: network({ client_dns: [] }) }))
    expect(find(checks, 'dns')).toMatchObject({ value: 'Aucun', tone: 'ok' })
  })

  it('names the WireGuard interface while the daemon is absent', () => {
    const checks = buildChecks({
      status: null,
      nowUnix: NOW,
      tunnelUpSeconds: null,
      firewall: null,
      domain: null,
      health: null,
      network: null,
      supervision: null,
    })
    expect(find(checks, 'tunnel')).toMatchObject({
      value: 'Indisponible',
      tone: 'unknown',
      detail: 'Interface WireGuard',
    })
  })

  it('reads the certificate epoch when nothing is pending', () => {
    const checks = buildChecks(healthy())
    expect(find(checks, 'certificates')).toMatchObject({
      value: 'Époque 4',
      tone: 'ok',
      detail: 'Identité TLS + PQ de la gateway',
      target: 'pki',
    })
  })

  it('names the Astra authority from the domain while the supervision view is missing', () => {
    const checks = buildChecks(healthy({ supervision: null }))
    expect(find(checks, 'astra')).toMatchObject({
      value: 'Indisponible',
      tone: 'unknown',
      detail: 'https://astra.example.test',
    })
    expect(find(checks, 'trust')).toMatchObject({
      value: 'Indisponible',
      tone: 'unknown',
      detail: 'Refus de mise à jour de confiance',
    })
    expect(find(checks, 'rotation')).toMatchObject({ detail: '24 h glissantes', target: 'pq' })
  })

  it('shows the TPM decision for each sealing state', () => {
    const cases: Array<[TpmSummary['kind'], string, string]> = [
      ['unsealed', 'Descellé', 'ok'],
      ['window_resealed', 'Fenêtre de mise à jour', 'ok'],
      ['resealed', 'Rescellé', 'bad'],
      ['disabled', 'Désactivé', 'unknown'],
    ]
    for (const [kind, value, tone] of cases) {
      const checks = buildChecks(healthy({ health: health({ tpm: { kind, preserved_vaults: true } }) }))
      expect(find(checks, 'tpm')).toMatchObject({ value, tone, target: 'system' })
    }
  })

  it('keeps the other controls when a single source is missing', () => {
    const checks = buildChecks(healthy({ network: null, health: null }))
    expect(find(checks, 'tpm')).toMatchObject({ value: 'Indisponible', tone: 'unknown' })
    expect(find(checks, 'dns')).toMatchObject({ value: 'Indisponible', tone: 'unknown', detail: 'Résolveur poussé aux pairs' })
    expect(find(checks, 'tunnel')).toMatchObject({ value: 'Handshake actif · 01:02:03', tone: 'ok' })
    expect(find(checks, 'mtu').tone).toBe('ok')
  })

  it('shows an absent MSS clamp as unavailable, with an em dash in the detail', () => {
    const checks = buildChecks(healthy({ status: status({ mss_clamp: null }) }))
    expect(find(checks, 'mtu')).toMatchObject({ value: 'Indisponible', tone: 'unknown', detail: 'MSS —' })
  })

  it('counts rules and nothing else', () => {
    expect(
      countRules(
        'table inet helios {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iif lo accept\n    # ssh\n    tcp dport 22 accept\n  }\n}\n',
      ),
    ).toBe(2)
    expect(countRules('')).toBe(0)
  })

  it('decides whether a peer is connected from its handshake age', () => {
    expect(isConnected(peer({ last_handshake_age_seconds: null }), 180)).toBe(false)
    expect(isConnected(peer({ last_handshake_age_seconds: 179 }), 180)).toBe(true)
    expect(isConnected(peer({ last_handshake_age_seconds: 180 }), 180)).toBe(false)
  })

  it("follows the gateway's verdict over the handshake age", () => {
    expect(isConnected(peer({ last_handshake_age_seconds: 3600, handshake_fresh: true }), 180)).toBe(true)
    expect(isConnected(peer({ last_handshake_age_seconds: 10, handshake_fresh: false }), 180)).toBe(false)
  })

  it('shows the uptime on the tunnel row only, and only while the tunnel is up', () => {
    const checks = buildChecks(healthy({ tunnelUpSeconds: null }))

    const ticked = withTunnelUptime(checks, status(), 3723)
    expect(find(ticked, 'tunnel')).toMatchObject({ value: 'Handshake actif · 01:02:03', tone: 'ok' })
    // Every other row is the same object, so nothing downstream is asked to redraw.
    for (const other of ticked.filter(check => check.id !== 'tunnel')) {
      expect(other).toBe(checks.find(check => check.id === other.id))
    }

    expect(withTunnelUptime(checks, status(), null)).toBe(checks)
    expect(withTunnelUptime(checks, status({ state: 'connecting' }), 3723)).toBe(checks)
    expect(withTunnelUptime(checks, null, 3723)).toBe(checks)
  })

  it('groups warnings by section', () => {
    const checks = buildChecks(
      healthy({
        domain: domain({ ca_transition_pending: true }),
        health: health({ tpm: { kind: 'resealed', preserved_vaults: false } }),
      }),
    )
    expect(warningsBySection(checks)).toEqual({ pki: 1, system: 1 })
  })

  it('tells a failed section from a warned one', () => {
    const checks = buildChecks(
      healthy({
        domain: domain({ ca_transition_pending: true }),
        health: health({ tpm: { kind: 'resealed', preserved_vaults: false } }),
      }),
    )
    expect(worstBySection(checks)).toEqual({ pki: 'warn', system: 'bad' })
    expect(worstBySection(buildChecks(healthy()))).toEqual({})
  })
})

describe('supervision controls', () => {
  /** A local-time instant, so the HH:MM assertions hold in any time zone. */
  const at = (hour: number, minute: number) => new Date(2026, 11, 5, hour, minute).getTime() / 1000

  it('reads the PSK rotation over the window it covers, and says so', () => {
    expect(find(buildChecks(healthy()), 'rotation')).toMatchObject({
      detail: '24 h glissantes',
      value: '12 OK · 0 échecs',
      tone: 'ok',
    })
  })

  it('counts a rolled-back or expired rotation as a failure, singular for one', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          rotations: { window_seconds: 86_400, committed: 3, rolled_back: 1, expired: 0 },
        }),
      }),
    )
    expect(find(checks, 'rotation')).toMatchObject({ value: '3 OK · 1 échec', tone: 'warn' })
  })

  it('counts rolled-back and expired together as failures', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          rotations: { window_seconds: 86_400, committed: 3, rolled_back: 1, expired: 2 },
        }),
      }),
    )
    expect(find(checks, 'rotation')).toMatchObject({ value: '3 OK · 3 échecs', tone: 'warn' })
  })

  it('says since start when the rotation window is shorter than a day', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          rotations: { window_seconds: 600, committed: 1, rolled_back: 0, expired: 0 },
        }),
      }),
    )
    expect(find(checks, 'rotation')).toMatchObject({ detail: 'Depuis le démarrage', value: '1 OK · 0 échecs' })
  })

  it('leaves the rotation unavailable and neutral when no rotation was observed', () => {
    const checks = buildChecks(healthy({ supervision: supervision({ rotations: null }) }))
    expect(find(checks, 'rotation')).toMatchObject({ value: 'Indisponible', tone: 'unknown' })
  })

  it('reads a trust update with no refusal as none, over the window', () => {
    expect(find(buildChecks(healthy()), 'trust')).toMatchObject({
      value: '0 refus',
      detail: 'Aucun refus · 24 h glissantes',
      tone: 'ok',
    })
  })

  it('names the newest refusal by peer, class and local time', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          trust_refusals: {
            window_seconds: 86_400,
            count: 2,
            recent: [
              { peer: 'laptop', public_key: 'AAAAAAAAAAAA', class: 'signature', at_unix: at(14, 6) },
              { peer: 'phone', public_key: 'BBBBBBBBBBBB', class: 'stale', at_unix: at(9, 0) },
            ],
          },
        }),
      }),
    )
    expect(find(checks, 'trust')).toMatchObject({
      value: '2 refus',
      detail: 'laptop · signature · 14:06',
      tone: 'warn',
    })
  })

  it('falls back to the first eight characters of the key for an unknown peer', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          trust_refusals: {
            window_seconds: 86_400,
            count: 1,
            recent: [{ peer: null, public_key: 'kZ8vQ2nR4tLm', class: 'signature', at_unix: at(7, 5) }],
          },
        }),
      }),
    )
    expect(find(checks, 'trust').detail).toBe('kZ8vQ2nR · signature · 07:05')
  })

  it('reads an Astra channel that answered last as reachable', () => {
    expect(find(buildChecks(healthy()), 'astra')).toMatchObject({
      value: 'Joignable',
      detail: 'mTLS astra.example.test:8443 · il y a 5 min',
      tone: 'ok',
    })
  })

  it('reads the state from the last exchange the gateway names, even when both times tie', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          astra_channel: {
            configured: true,
            address: 'astra.example.test:8443',
            last_success_unix: 1_800_000_100,
            last_failure_unix: 1_800_000_100,
            last_failure_class: 'io',
            last_outcome: 'success',
            last_exchange_unix: 1_800_000_100,
          },
        }),
      }),
    )
    expect(find(checks, 'astra')).toMatchObject({ value: 'Joignable', tone: 'ok' })
  })

  it('names the age of the last exchange in the Astra detail', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          astra_channel: {
            configured: true,
            address: 'astra.example.test:8443',
            last_success_unix: null,
            last_failure_unix: null,
            last_failure_class: null,
            last_outcome: null,
            last_exchange_unix: null,
          },
        }),
      }),
    )
    expect(find(checks, 'astra')).toMatchObject({
      value: 'Configuré',
      detail: 'mTLS astra.example.test:8443 · jamais',
    })
  })

  it('reads an Astra channel whose last exchange failed as unreachable', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          astra_channel: {
            configured: true,
            address: 'astra.example.test:8443',
            last_success_unix: 1_800_000_000,
            last_failure_unix: 1_800_000_100,
            last_failure_class: 'tls',
            last_outcome: 'failure',
            last_exchange_unix: 1_800_000_100,
          },
        }),
      }),
    )
    expect(find(checks, 'astra')).toMatchObject({ value: 'Injoignable', tone: 'bad' })
  })

  it('reads a configured Astra channel that was never used as configured, not reachable', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          astra_channel: {
            configured: true,
            address: 'astra.example.test:8443',
            last_success_unix: null,
            last_failure_unix: null,
            last_failure_class: null,
            last_outcome: null,
            last_exchange_unix: null,
          },
        }),
      }),
    )
    expect(find(checks, 'astra')).toMatchObject({ value: 'Configuré', tone: 'unknown' })
  })

  it('reads an unconfigured Astra channel as not configured, under the Astra name', () => {
    const checks = buildChecks(
      healthy({
        supervision: supervision({
          astra_channel: {
            configured: false,
            address: null,
            last_success_unix: null,
            last_failure_unix: null,
            last_failure_class: null,
            last_outcome: null,
            last_exchange_unix: null,
          },
        }),
      }),
    )
    expect(find(checks, 'astra')).toMatchObject({ value: 'Non configuré', detail: 'Autorité Astra', tone: 'unknown' })
  })

  it('shows the three supervision controls as unavailable when the view is missing', () => {
    const checks = buildChecks(healthy({ supervision: null }))
    for (const id of ['rotation', 'trust', 'astra']) {
      expect(find(checks, id)).toMatchObject({ value: 'Indisponible', tone: 'unknown' })
    }
  })

  it('derives the MTU from the observed WAN and tunnel values when the status carries them', () => {
    const checks = buildChecks(
      healthy({
        status: status({
          mss_clamp: 1380,
          mtu: { wan_iface: 'eth0', transport_mtu: 1500, tunnel_mtu: 1420, mss: 1380 },
        }),
      }),
    )
    expect(find(checks, 'mtu')).toMatchObject({
      detail: 'Dérivée du WAN eth0 (1500)',
      value: '1420',
      tone: 'ok',
    })
  })
})
