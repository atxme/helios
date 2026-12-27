// @vitest-environment jsdom

import { ThemeProvider } from '@mui/material/styles'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { heliosTheme } from '../theme'
import { MAX_TELEMETRY } from '../hooks/useHelios'
import type { GatewayFacts } from '../hooks/useGatewayFacts'
import type {
  NetworkConfigView,
  PeerSummary,
  Status,
  Supervision,
  TelemetrySample,
  ThroughputView,
} from '../types'
import { ClientsView } from './Clients'
import { OverviewView } from './Overview'
import { PkiView } from './Pki'
import { NetworkView } from './Network'
import { PqView } from './Pq'
import { SystemView } from './System'
import { buildChecks } from '../overview/checks'

/**
 * Mounts each destination once, against a status shaped exactly like the
 * daemon's contract — filled, and not yet received.
 *
 * A view is mostly declarative markup, so it typechecks whatever it does with
 * a null status and then throws at runtime on the first `.join` of something
 * that was never an array.
 */

function peer(overrides: Partial<PeerSummary> = {}): PeerSummary {
  return {
    name: 'orion-portable',
    public_key: 'kZ8vQ2nR4tLmXpW7yB3cF6hJ1dS5gA0eU9iO2rT4vNc=',
    address: '100.64.0.12',
    address_v6: null,
    post_quantum: true,
    admin: false,
    minimum_key_negotiation_mode: 'ml_kem',
    last_handshake_age_seconds: 20,
    endpoint: '203.0.113.9:51820',
    rx_bytes: 5_242_880,
    tx_bytes: 1_048_576,
    ...overrides,
  }
}

const STATUS: Status = {
  state: 'up',
  version: '0.1.0',
  wan_ifaces: ['eth0'],
  lan_ifaces: ['eth1'],
  wg_peers: ['site-lyon'],
  allow_ssh_from: ['192.168.1.0/24'],
  peers: [
    peer(),
    peer({
      name: 'orion-mobile',
      public_key: 'aQ7wS2eD5rF8tG1yH4jK7lM0nB3vC6xZ9pO2iU5yT8r=',
      address: '100.64.0.27',
      post_quantum: false,
      minimum_key_negotiation_mode: null,
      last_handshake_age_seconds: 4_000,
      rx_bytes: 131_072,
      tx_bytes: 65_536,
    }),
  ],
  wg_iface: 'helios0',
  wg_listen_port: 51820,
  key_negotiation_port: 51821,
  dry_run: false,
  firewall_enforced: true,
  split_tunnel_cidrs: ['10.0.0.0/8'],
  mss_clamp: 1380,
  captive_portal_gateway: null,
  handshake_stale_after_seconds: 150,
  ipv6: 'not_configured',
}

const SAMPLES: TelemetrySample[] = Array.from({ length: 10 }, (_, index) => ({
  rx_bps: 1_000 * index,
  tx_bps: 500 * index,
  rx_pps: 10 * index,
  tx_pps: 5 * index,
}))

function mount(ui: React.ReactNode) {
  return render(<ThemeProvider theme={heliosTheme}>{ui}</ThemeProvider>)
}

/** The CSS blocks that style an element, joined: its emotion class is the key. */
function cssOf(element: Element): string {
  const classes = Array.from(element.classList).filter(name => name.startsWith('css-'))
  const stylesheet = Array.from(document.querySelectorAll('style'))
    .map(node => node.textContent)
    .join('\n')
  return stylesheet
    .split('}')
    .filter(block => classes.some(name => block.includes(name)))
    .join('}')
}

const noop = () => Promise.resolve()

const NETWORK = (overrides: Partial<NetworkConfigView> = {}): NetworkConfigView => ({
  wan_ifaces: ['eth0'],
  wg_iface: 'helios0',
  wg_listen_port: 51820,
  allow_client_internet: true,
  client_dns: null,
  ...overrides,
})

/** Gateway facts with nothing read yet: every source is missing, so every control is unavailable. */
const NO_FACTS: GatewayFacts = { firewall: null, domain: null, health: null, network: null, supervision: null }

/** The checks the shell builds from the same facts, handed to the views that read them. */
function checksOf(status: Status | null, facts: GatewayFacts, tunnelUpSince: Date | null = null) {
  return buildChecks({
    status,
    nowUnix: Math.floor(Date.now() / 1000),
    tunnelUpSeconds: tunnelUpSince ? Math.floor((Date.now() - tunnelUpSince.getTime()) / 1000) : null,
    firewall: facts.firewall,
    domain: facts.domain,
    health: facts.health,
    network: facts.network,
    supervision: facts.supervision,
  })
}

/** A history with one sample per listed minute, as the gateway serves it. */
function history(minutes: number[]): ThroughputView {
  return {
    interval_seconds: 60,
    iface: 'helios0',
    points: minutes.map(minute => ({
      minute_unix: 1_764_900_000 + minute * 60,
      rx_bytes: 1_000_000,
      tx_bytes: 500_000,
    })),
    rx_bytes_total: 5_368_709_120,
    tx_bytes_total: 2_097_152,
  }
}

function minuteRange(first: number, last: number): number[] {
  return Array.from({ length: last - first + 1 }, (_, index) => first + index)
}

let fetchMock: ReturnType<typeof vi.fn>

beforeEach(() => {
  fetchMock = vi.fn((input: string) => {
    // Security mounts the lifecycle panel, which reads the trust domain. A
    // gateway with none answers 404, and the panel says so — which is what
    // this harness wants: the destination must mount without a registry.
    if (input.includes('/api/certificates')) {
      return Promise.resolve(new Response('{}', { status: 404 }))
    }
    const body = input.includes('/key-negotiation')
      ? {
          port: 51821,
          server_name: 'helios.gateway.test',
          pq_certificate_sha256: 'cc'.repeat(32),
          wireguard_public_key: 'ZmFrZS1wdWJsaWMta2V5LWZvci10ZXN0cz0=',
        }
      : input.includes('/trust')
      ? {
          required_algs: ['ed25519', 'ml-dsa-65'],
          publisher_keys: [{ key_epoch: 3, fingerprint: 'ab'.repeat(16) }],
          development_keys: true,
          reseal_domain: 'helios.reseal.v2',
          reseal_format_version: 2,
        }
      : input.includes('/health')
        ? {
            uptime_seconds: 90_000,
            load: [0.42, 0.51, 0.48],
            cpu_count: 4,
            memory_total_bytes: 8_589_934_592,
            memory_available_bytes: 5_368_709_120,
            temperature_celsius: 47.5,
            tpm: { kind: 'unsealed', preserved_vaults: true },
          }
      : input.includes('/update')
        ? {
            highest_confirmed_sequence: 42,
            active_version: '0.1.0',
            staged: [],
            activation_pending: null,
            channel: 'stable',
            target: 'x86_64-unknown-linux-gnu',
          }
        : { ok: true }
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
  })
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('Overview', () => {
  const FACTS: GatewayFacts = { firewall: null, domain: null, health: null, network: null, supervision: null }

  it('survives a status the daemon has not sent yet', () => {
    expect(() =>
      mount(
        <OverviewView
          status={null}
          checks={checksOf(null, FACTS, null)}
          checkedAt={new Date()}
tunnelUpSince={null}
          telemetry={[]}
          throughput={null}
          onNavigate={vi.fn()}
        />,
      ),
    ).not.toThrow()
    expect(screen.getByText('En attente du démon')).toBeTruthy()
  })

  it('counts only the peers that handshook within the daemon threshold', () => {
    mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, new Date(Date.now() - 65_000))}
        checkedAt={new Date()}
tunnelUpSince={new Date(Date.now() - 65_000)}
        telemetry={SAMPLES}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )

    expect(screen.getByText('Handshake actif · 00:01:05')).toBeTruthy()
    // One peer handshaked 20 s ago, the other 4 000 s ago — only the first is
    // within the daemon's 150 s threshold.
    expect(screen.getByText('Pairs connectés · 1 / 2')).toBeTruthy()
  })

  it('ticks the tunnel uptime once a second while the page is visible', () => {
    vi.useFakeTimers()
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
    try {
      const tunnelUpSince = new Date(Date.now() - 65_000)
      mount(
        <OverviewView
          status={STATUS}
          checks={checksOf(STATUS, FACTS)}
          checkedAt={new Date()}
          tunnelUpSince={tunnelUpSince}
          telemetry={[]}
          throughput={null}
          onNavigate={vi.fn()}
        />,
      )
      expect(screen.getByText('Handshake actif · 00:01:05')).toBeTruthy()

      act(() => vi.advanceTimersByTime(1_000))
      expect(screen.getByText('Handshake actif · 00:01:06')).toBeTruthy()
    } finally {
      vi.useRealTimers()
    }
  })

  it('shows a missing traffic counter as a dash, never as zero', () => {
    mount(
      <OverviewView
        status={{
          ...STATUS,
          peers: [peer({ rx_bytes: null, tx_bytes: null, last_handshake_age_seconds: 20 })],
        }}
        checks={checksOf({
          ...STATUS,
          peers: [peer({ rx_bytes: null, tx_bytes: null, last_handshake_age_seconds: 20 })],
        }, FACTS, null)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={[]}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )

    expect(screen.queryByText('0 o')).toBeNull()
    // The received and sent counters are two figures, each a dash of its own.
    expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(2)
  })

  it('opens the section of a check when its row is pressed', () => {
    const onNavigate = vi.fn()
    mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={[]}
        throughput={null}
        onNavigate={onNavigate}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: /Certificats/ }))
    expect(onNavigate).toHaveBeenCalledWith('pki')
  })

  it('says it is waiting for telemetry until the first sample arrives', () => {
    mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={[]}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )
    expect(screen.getByText('En attente de télémétrie')).toBeTruthy()
  })

  it('titles the throughput window by how much history it holds', () => {
    const { unmount } = mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={SAMPLES.slice(0, 3)}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )
    expect(screen.getByText('Débit · depuis l’ouverture')).toBeTruthy()
    unmount()

    mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={Array.from({ length: MAX_TELEMETRY }, () => SAMPLES[0])}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )
    expect(screen.getByText('Débit · dernière heure')).toBeTruthy()
  })

  it('titles the 24-hour window only once the history covers a full day', () => {
    const { unmount } = mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
        tunnelUpSince={null}
        telemetry={SAMPLES}
        throughput={history(minuteRange(0, 29))}
        onNavigate={vi.fn()}
      />,
    )
    expect(screen.getByText('Débit · depuis le démarrage')).toBeTruthy()
    expect(screen.getByText('Cumul')).toBeTruthy()
    unmount()

    mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
        tunnelUpSince={null}
        telemetry={SAMPLES}
        throughput={history(minuteRange(0, 1_439))}
        onNavigate={vi.fn()}
      />,
    )
    expect(screen.getByText('Débit · 24 h')).toBeTruthy()
  })

  it('cuts the history curve where more than two minutes have no sample', () => {
    const { container } = mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
        tunnelUpSince={null}
        telemetry={[]}
        throughput={history([...minuteRange(0, 2), ...minuteRange(10, 12)])}
        onNavigate={vi.fn()}
      />,
    )

    const rx = Array.from(container.querySelectorAll('polyline')).filter(line =>
      (line as SVGElement).style.stroke.includes('traffic-rx'),
    )
    expect(rx).toHaveLength(2)
  })

  it('draws the RX and TX curves in the traffic pigments of the theme', () => {
    const { container } = mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS, null)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={SAMPLES}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )

    const lines = Array.from(container.querySelectorAll('svg polyline'))
    expect(lines).toHaveLength(2)
    expect((lines[0] as SVGElement).style.stroke).toContain('var(--mui-palette-traffic-rx')
    expect((lines[1] as SVGElement).style.stroke).toContain('var(--mui-palette-traffic-tx')
  })
})

describe('Clients', () => {
  it('separates a connected client from one that is merely admitted', () => {
    mount(
      <ClientsView status={STATUS} refresh={noop} admitOpen={false} onAdmitOpenChange={vi.fn()} />,
    )

    expect(screen.getByText('orion-portable')).toBeTruthy()
    expect(screen.getByText('il y a 20 s')).toBeTruthy()
    expect(screen.getByText('il y a 1 h')).toBeTruthy()
    expect(screen.getByText('5.0 Mio')).toBeTruthy()
  })

  it('colours the received and transmitted counters with the traffic pigments', () => {
    mount(
      <ClientsView status={STATUS} refresh={noop} admitOpen={false} onAdmitOpenChange={vi.fn()} />,
    )

    expect(cssOf(screen.getByText('5.0 Mio'))).toContain('traffic-rx')
    expect(cssOf(screen.getByText('1.0 Mio'))).toContain('traffic-tx')
  })

  it('shows the negotiation floor of every client', () => {
    mount(
      <ClientsView status={STATUS} refresh={noop} admitOpen={false} onAdmitOpenChange={vi.fn()} />,
    )

    expect(screen.getByText('ML-KEM-1024')).toBeTruthy()
    expect(screen.getByText('WireGuard')).toBeTruthy()
  })

  it('admits a client without asking for an address', async () => {
    const refresh = vi.fn(noop)
    mount(
      <ClientsView status={STATUS} refresh={refresh} admitOpen onAdmitOpenChange={vi.fn()} />,
    )

    // The VIP is derived by the gateway from the public key: offering the
    // operator an address field would invite a collision the IPAM exists to
    // prevent.
    expect(screen.queryByLabelText(/adresse/i)).toBeNull()

    fireEvent.change(screen.getByLabelText('Nom'), { target: { value: 'poste-atelier' } })
    fireEvent.change(screen.getByLabelText('Clé publique WireGuard'), {
      target: { value: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=' },
    })

    // Both identities, or the admission layer refuses the peer outright: the
    // button stays disabled until each one is there.
    expect(screen.getByRole('button', { name: 'Admettre' }).hasAttribute('disabled')).toBe(true)
    fireEvent.change(screen.getByLabelText('Empreinte du certificat TLS du client'), {
      target: { value: 'aa'.repeat(32) },
    })
    fireEvent.change(screen.getByLabelText('Empreinte du certificat PQ du client'), {
      target: { value: 'bb'.repeat(32) },
    })

    fireEvent.click(screen.getByRole('button', { name: 'Admettre' }))

    await waitFor(() => expect(refresh).toHaveBeenCalled())
    const [url, init] = fetchMock.mock.calls.at(-1)!
    expect(url).toBe('/api/peers')
    expect(JSON.parse((init as RequestInit).body as string)).toMatchObject({
      name: 'poste-atelier',
      public_key: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=',
      admin: false,
      key_negotiation_certificate_sha256: 'aa'.repeat(32),
      key_negotiation_pq_certificate_sha256: 'bb'.repeat(32),
    })
  })

  it('asks before revoking, and names the client it is about to drop', async () => {
    const refresh = vi.fn(noop)
    mount(
      <ClientsView status={STATUS} refresh={refresh} admitOpen={false} onAdmitOpenChange={vi.fn()} />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Révoquer orion-portable' }))
    expect(screen.getByText('Révoquer orion-portable ?')).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Révoquer' }))
    await waitFor(() => expect(refresh).toHaveBeenCalled())
    const [url, init] = fetchMock.mock.calls.at(-1)!
    expect(url).toBe('/api/peers/revoke')
    expect(JSON.parse((init as RequestInit).body as string)).toEqual({ name: 'orion-portable' })
  })

  it('leaves the traffic columns empty rather than showing zeros as measurements', () => {
    mount(
      <ClientsView
        status={{ ...STATUS, peers: [peer({ rx_bytes: null, tx_bytes: null, last_handshake_age_seconds: null })] }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    expect(screen.getByText('jamais')).toBeTruthy()
    expect(screen.getAllByText('—').length).toBeGreaterThan(0)
  })

  it('shows a client IPv6 VIP under its IPv4 one, and its IPv6 endpoint whole', () => {
    const vip = 'fd3c:91a2:7e04:0:8a1f:3b2c:9d40:e517/128'
    const endpoint = '[2001:db8:85a3::8a2e:370:7334]:51820'
    mount(
      <ClientsView
        status={{
          ...STATUS,
          ipv6: 'installed',
          peers: [peer({ address_v6: vip, endpoint }), peer({ name: 'orion-v4', public_key: 'k2' })],
        }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    // Both rows carry their IPv4 VIP; only the first has an IPv6 one.
    expect(screen.getAllByText('100.64.0.12')).toHaveLength(2)
    const shown = screen.getByText(vip)
    expect(shown.getAttribute('aria-label')).toBe('VIP IPv6 du client, dans ses AllowedIPs.')
    expect(screen.getAllByText(/\/128$/)).toHaveLength(1)
    // Wrapped rather than cut with an ellipsis: the tail tells addresses apart.
    const endpointText = screen.getByText(endpoint)
    expect(getComputedStyle(endpointText).textOverflow).not.toBe('ellipsis')
    expect(getComputedStyle(endpointText).wordBreak).toBe('break-all')
  })

  it('says an IPv6 VIP is not routed while the gateway runs IPv4-only', () => {
    const vip = 'fd3c:91a2:7e04:0:8a1f:3b2c:9d40:e517/128'
    mount(
      <ClientsView
        status={{
          ...STATUS,
          ipv6: { unavailable: { reason: 'disabled_by_kernel', setting: 'net.ipv6.conf.all.disable_ipv6' } },
          peers: [peer({ address_v6: vip })],
        }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    expect(screen.getByText(vip).getAttribute('aria-label')).toMatch(
      /^IPv6 indisponible sur la passerelle/,
    )
  })

  it('adds nothing to a client without an IPv6 VIP', () => {
    mount(
      <ClientsView status={STATUS} refresh={noop} admitOpen={false} onAdmitOpenChange={vi.fn()} />,
    )

    expect(screen.queryByText(/\/128$/)).toBeNull()
    expect(screen.queryByText(/IPv6/)).toBeNull()
  })

  it('keeps a revocation warning on screen instead of closing over it', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ ...peer(), warning: 'written without its lock' })),
      ),
    )
    mount(<ClientsView status={STATUS} refresh={vi.fn()} admitOpen={false} onAdmitOpenChange={vi.fn()} />)

    fireEvent.click(screen.getByRole('button', { name: 'Révoquer orion-portable' }))
    fireEvent.click(screen.getByRole('button', { name: 'Révoquer' }))

    expect(await screen.findByText(/written without its lock/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Révoquer' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Fermer' })).toBeTruthy()
  })
})

describe('Table des PSK statiques non lue', () => {
  const unread: Status = {
    ...STATUS,
    static_psk_table_unread: true,
    peers: [peer({ name: 'poste-bloque', post_quantum: false, psk_blocked: true })],
  }

  it('says so, and shows the blocked peer as blocked rather than without a PSK', () => {
    mount(<ClientsView status={unread} refresh={vi.fn()} admitOpen={false} onAdmitOpenChange={vi.fn()} />)

    expect(screen.getByRole('alert').textContent).toContain('Table des PSK statiques non lue')
    expect(screen.getByText('Bloqué')).toBeTruthy()
  })

  it('shows a blocked post-quantum peer as blocked in the post-quantum table', () => {
    const blocked: Status = {
      ...unread,
      peers: [peer({ name: 'poste-bloque', psk_blocked: true, psk: null })],
    }
    mount(<PqView status={blocked} checks={checksOf(blocked, NO_FACTS)} />)

    expect(screen.getAllByText('Bloqué')).toHaveLength(2)
    expect(screen.queryByLabelText('Aucun PSK négocié')).toBeNull()
  })

  it('does not blame the table for a peer blocked beside a table that was read', () => {
    const blocked: Status = {
      ...STATUS,
      peers: [peer({ name: 'poste-bloque', post_quantum: true, psk_blocked: true })],
    }
    mount(<ClientsView status={blocked} refresh={vi.fn()} admitOpen={false} onAdmitOpenChange={vi.fn()} />)

    const why = screen.getByText('Bloqué').getAttribute('aria-label')
    expect(why).toContain('clé que personne ne détient')
    expect(why).toContain('au plafond')
    expect(why).not.toContain('non lue')
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('says nothing of it for a gateway that does not serve the fields', () => {
    mount(<ClientsView status={STATUS} refresh={vi.fn()} admitOpen={false} onAdmitOpenChange={vi.fn()} />)

    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByText('Bloqué')).toBeNull()
  })
})

describe('PKI et confiance', () => {
  it('warns that a development keyring is compiled into this binary', async () => {
    mount(<PkiView status={STATUS} checks={checksOf(STATUS, NO_FACTS)} supervision={null} />)

    await waitFor(() =>
      expect(screen.getByText(/Trousseau de développement compilé/)).toBeTruthy(),
    )
  })

  it('keeps the supervision lines whose source is not yet read as unavailable', async () => {
    mount(<PkiView status={STATUS} checks={checksOf(STATUS, NO_FACTS)} supervision={null} />)

    await waitFor(() => expect(screen.getByText('Refus de trust update')).toBeTruthy())
    expect(screen.getByText('Canal Astra')).toBeTruthy()
    expect(screen.getAllByText('Indisponible').length).toBeGreaterThanOrEqual(2)
  })

  it('lists the two latest trust refusals with their class and local time', () => {
    const supervision: Supervision = {
      since_start_seconds: 3_600,
      trust_refusals: {
        window_seconds: 3_600,
        count: 2,
        recent: [
          { peer: 'site-lyon', public_key: 'kZ8vQ2nR4tLm', class: 'tls', at_unix: 1_764_900_000 },
          { peer: null, public_key: 'aQ7wS2eD5rF8', class: 'io', at_unix: 1_764_899_000 },
        ],
      },
      rotations: null,
      astra_channel: {
        configured: true,
        address: 'astra.example:443',
        last_success_unix: 1_764_900_000,
        last_failure_unix: null,
        last_failure_class: null,
        last_outcome: 'success',
        last_exchange_unix: 1_764_900_000,
      },
    }
    const facts: GatewayFacts = { ...NO_FACTS, supervision }
    mount(<PkiView status={STATUS} checks={checksOf(STATUS, facts)} supervision={supervision} />)

    expect(screen.getByText('site-lyon')).toBeTruthy()
    expect(screen.getByText('aQ7wS2eD')).toBeTruthy()
    expect(screen.getByText(/tls · \d{2}:\d{2}/)).toBeTruthy()
    expect(screen.getByText(/io · \d{2}:\d{2}/)).toBeTruthy()
    expect(screen.getByText('2 refus')).toBeTruthy()
  })

  it('still shows the Astra channel when no certificate domain is registered', async () => {
    // The default harness answers 404 on /api/certificates: no trust domain.
    mount(<PkiView status={null} checks={checksOf(null, NO_FACTS)} supervision={null} />)

    await waitFor(() => expect(screen.getByText('Aucun domaine de confiance sur cette gateway')).toBeTruthy())
    expect(screen.getByText('Canal Astra')).toBeTruthy()
  })

  it('survives a status the daemon has not sent yet', () => {
    expect(() => mount(<PkiView status={null} checks={checksOf(null, NO_FACTS)} supervision={null} />)).not.toThrow()
  })
})

describe('Réseau et filtrage', () => {
  const FACTS: GatewayFacts = { firewall: null, domain: null, health: null, network: null, supervision: null }

  it('reports the kill-switch as a consequence of the tunnel state', () => {
    mount(<NetworkView status={STATUS} facts={FACTS} checks={checksOf(STATUS, FACTS)} currentState="up" onSplitTunnelChange={noop} />)
    expect(screen.getByText('Kill-switch levé')).toBeTruthy()

    cleanup()
    mount(<NetworkView status={STATUS} facts={FACTS} checks={checksOf(STATUS, FACTS)} currentState="failed" onSplitTunnelChange={noop} />)
    expect(screen.getByText('Kill-switch engagé')).toBeTruthy()
  })

  it('draws the traffic curves without scaling their stroke', () => {
    const { container } = mount(
      <OverviewView
        status={STATUS}
        checks={checksOf(STATUS, FACTS)}
        checkedAt={new Date()}
tunnelUpSince={null}
        telemetry={SAMPLES}
        throughput={null}
        onNavigate={vi.fn()}
      />,
    )

    const curves = Array.from(container.querySelectorAll('polyline'))
    expect(curves).toHaveLength(2)
    for (const curve of curves) expect(curve.getAttribute('vector-effect')).toBe('non-scaling-stroke')
  })

  it('shows the default verdict the firewall applies, not a fixed claim', () => {
    const dropFacts: GatewayFacts = {
      ...FACTS,
      firewall: { rules: '', default_verdict: 'drop', dry_run: false, firewall_enforced: true },
    }
    mount(<NetworkView status={STATUS} facts={dropFacts} checks={checksOf(STATUS, dropFacts)} currentState="up" onSplitTunnelChange={noop} />)
    expect(screen.getByText('DROP')).toBeTruthy()
    expect(document.body.innerHTML).toContain('fail-closed')
    expect(screen.queryByText('Mode')).toBeNull()
  })

  it('drops the fail-closed claim when the default verdict is accept', () => {
    const acceptFacts: GatewayFacts = {
      ...FACTS,
      firewall: { rules: '', default_verdict: 'accept', dry_run: false, firewall_enforced: true },
    }
    mount(<NetworkView status={STATUS} facts={acceptFacts} checks={checksOf(STATUS, acceptFacts)} currentState="up" onSplitTunnelChange={noop} />)
    expect(screen.getByText('ACCEPT')).toBeTruthy()
    expect(screen.queryByText('DROP')).toBeNull()
    expect(document.body.innerHTML).not.toContain('fail-closed')
  })

  it('says when the rules are only simulated, in the policy card', () => {
    const dryFacts: GatewayFacts = {
      ...FACTS,
      firewall: { rules: '', default_verdict: 'drop', dry_run: true, firewall_enforced: false },
    }
    mount(<NetworkView status={STATUS} facts={dryFacts} checks={checksOf(STATUS, dryFacts)} currentState="up" onSplitTunnelChange={noop} />)
    expect(screen.getByText('Mode')).toBeTruthy()
    expect(screen.getByText('Dry-run (règles non appliquées)')).toBeTruthy()
  })

  it('claims no kill-switch before the gateway has answered', () => {
    mount(<NetworkView status={null} facts={FACTS} checks={[]} currentState="down" onSplitTunnelChange={noop} />)
    expect(screen.queryByText(/Kill-switch|Pare-feu non appliqué/)).toBeNull()
  })

  it('claims no kill-switch on a gateway run without its firewall', () => {
    for (const state of ['down', 'up'] as const) {
      const status = { ...STATUS, state, firewall_enforced: false }
      mount(<NetworkView status={status} facts={FACTS} checks={checksOf(status, FACTS)} currentState={state} onSplitTunnelChange={noop} />)
      expect(screen.getByText('Pare-feu non appliqué')).toBeTruthy()
      expect(screen.getByText('Sans pare-feu (maintenance)')).toBeTruthy()
      expect(screen.queryByText(/Kill-switch (engagé|levé)/)).toBeNull()
      expect(document.body.innerHTML).not.toContain('fail-closed')
      cleanup()
    }
  })

  it('reads the gateway dry-run flag as well as the firewall one', () => {
    mount(
      <NetworkView
        status={{ ...STATUS, dry_run: true, firewall_enforced: false }}
        facts={FACTS}
        checks={checksOf({ ...STATUS, dry_run: true, firewall_enforced: false }, FACTS)}
        currentState="up"
        onSplitTunnelChange={noop}
      />,
    )
    expect(screen.getByText('Dry-run (règles non appliquées)')).toBeTruthy()
  })

  it('no longer offers a firewall editor that applies nothing', () => {
    mount(<NetworkView status={STATUS} facts={FACTS} checks={checksOf(STATUS, FACTS)} currentState="up" onSplitTunnelChange={noop} />)
    expect(screen.queryByText(/Transmettre/)).toBeNull()
  })

  it('shows the DNS pushed to the clients by default, from the DNS and MTU checks', () => {
    mount(
      <NetworkView
        status={STATUS}
        facts={{ ...FACTS, network: NETWORK({ client_dns: null }) }}
        checks={checksOf(STATUS, { ...FACTS, network: NETWORK({ client_dns: null }) })}
        currentState="up"
        onSplitTunnelChange={noop}
      />,
    )

    expect(screen.getByText('86.54.11.100, 86.54.11.200')).toBeTruthy()
    expect(screen.getByText('1420')).toBeTruthy()
  })

  it('reads the DNS and MTU card as unavailable before the facts arrive', () => {
    mount(<NetworkView status={null} facts={FACTS} checks={checksOf(null, FACTS)} currentState="up" onSplitTunnelChange={noop} />)

    expect(screen.getByText('DNS et MTU')).toBeTruthy()
    expect(screen.getAllByText('Indisponible').length).toBeGreaterThanOrEqual(2)
  })

  it('survives a status and facts the daemon has not sent yet', () => {
    expect(() =>
      mount(<NetworkView status={null} facts={FACTS} checks={checksOf(null, FACTS)} currentState="up" onSplitTunnelChange={noop} />),
    ).not.toThrow()
  })

  it('says discreetly that IPv6 is not configured, and raises no warning', () => {
    mount(<NetworkView status={STATUS} facts={FACTS} checks={checksOf(STATUS, FACTS)} currentState="up" onSplitTunnelChange={noop} />)

    expect(screen.getByText('IPv6 tunnel')).toBeTruthy()
    expect(screen.getByText('non configurée')).toBeTruthy()
    expect(screen.queryByText(/IPv6 indisponible/)).toBeNull()
  })

  it('reports an installed IPv6 tunnel', () => {
    mount(<NetworkView status={{ ...STATUS, ipv6: 'installed' }} facts={FACTS} checks={checksOf({ ...STATUS, ipv6: 'installed' }, FACTS)} currentState="up" onSplitTunnelChange={noop} />)

    expect(screen.getByText('installée')).toBeTruthy()
    expect(screen.queryByText(/IPv6 indisponible/)).toBeNull()
  })

  it('makes the degraded IPv4-only start visible, with the reason in French', () => {
    mount(
      <NetworkView
        status={{
          ...STATUS,
          ipv6: { unavailable: { reason: 'tunnel_mtu_too_small', tunnel_mtu: 1200, minimum: 1280 } },
        }}
        facts={FACTS}
        checks={checksOf({
          ...STATUS,
          ipv6: { unavailable: { reason: 'tunnel_mtu_too_small', tunnel_mtu: 1200, minimum: 1280 } },
        }, FACTS)}
        currentState="up"
        onSplitTunnelChange={noop}
      />,
    )

    expect(screen.getByText('indisponible')).toBeTruthy()
    expect(screen.getByText('IPv6 indisponible — passerelle en IPv4 seule')).toBeTruthy()
    expect(screen.getByText(/Le MTU du tunnel \(1200 octets\) est inférieur aux 1280 octets/)).toBeTruthy()
  })

  it('offers an IPv6 example in the split-tunnel editor', () => {
    mount(<NetworkView status={{ ...STATUS, split_tunnel_cidrs: [] }} facts={FACTS} checks={checksOf({ ...STATUS, split_tunnel_cidrs: [] }, FACTS)} currentState="up" onSplitTunnelChange={noop} />)

    const editor = screen.getByPlaceholderText(/10\.0\.0\.0\/8/)
    expect(editor.getAttribute('placeholder')).toBe('10.0.0.0/8\n192.168.0.0/16\nfd12:3456:789a::/48')
    expect(screen.getByText('Un CIDR par ligne, IPv4 ou IPv6.')).toBeTruthy()
  })

  it('sends IPv6 CIDRs as typed and reports their refusal like an IPv4 one', async () => {
    const onSplitTunnelChange = vi.fn((cidrs: string[]) =>
      Promise.reject(new Error(`invalid IP network \`${cidrs[0]}\``)),
    )

    for (const cidr of ['10.0.0.0/33', 'fd12:3456:789a::/129']) {
      mount(<NetworkView status={STATUS} facts={FACTS} checks={checksOf(STATUS, FACTS)} currentState="up" onSplitTunnelChange={onSplitTunnelChange} />)
      fireEvent.change(screen.getByDisplayValue('10.0.0.0/8'), { target: { value: cidr } })
      fireEvent.click(screen.getByRole('button', { name: 'Appliquer' }))
      await waitFor(() => expect(screen.getByRole('status').textContent).toBe('Échec de la mise à jour.'))
      cleanup()
    }

    // Validation stays on the gateway: the console forwards both untouched.
    expect(onSplitTunnelChange.mock.calls).toEqual([[['10.0.0.0/33']], [['fd12:3456:789a::/129']]])
  })

  it('keeps the warning for a reason this console does not know', () => {
    mount(
      <NetworkView
        status={{
          ...STATUS,
          ipv6: { unavailable: { reason: 'firmware_said_no' } } as unknown as Status['ipv6'],
        }}
        facts={FACTS}
        checks={checksOf({
          ...STATUS,
          ipv6: { unavailable: { reason: 'firmware_said_no' } } as unknown as Status['ipv6'],
        }, FACTS)}
        currentState="up"
        onSplitTunnelChange={noop}
      />,
    )

    expect(screen.getByText('IPv6 indisponible — passerelle en IPv4 seule')).toBeTruthy()
    expect(screen.getByText(/Raison non reconnue par cette interface/)).toBeTruthy()
  })
})

describe('Pairs', () => {
  it('no longer speaks of a classic negotiation or a PSK that never rotates', () => {
    mount(
      <ClientsView
        status={{
          ...STATUS,
          peers: [...STATUS.peers, peer({ name: 'site-lyon', minimum_key_negotiation_mode: 'static_psk' })],
        }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    expect(screen.queryByText(/classique|ne tourne jamais/)).toBeNull()
    expect(screen.queryByLabelText(/classique|ne tourne jamais/)).toBeNull()
    expect(
      screen.getByLabelText(
        'Ce pair utilise un PSK statique : il ne tourne pas. Seule une édition locale de network.toml change ce plancher.',
      ),
    ).toBeTruthy()
    expect(
      screen.getByLabelText(
        'Seule une négociation ML-KEM est acceptée. Seule une édition locale de network.toml peut redescendre ce plancher.',
      ),
    ).toBeTruthy()
  })

  it('shows an absent PSK as a dash that says no PSK is negotiated', () => {
    mount(
      <ClientsView status={STATUS} refresh={noop} admitOpen={false} onAdmitOpenChange={vi.fn()} />,
    )

    expect(screen.getAllByLabelText('Aucun PSK négocié').length).toBeGreaterThan(0)
    expect(screen.queryByLabelText('Disponible avec la télémétrie PSK')).toBeNull()
  })

  it('shows a negotiated PSK by its generation and age, and its ceilings on hover', () => {
    mount(
      <ClientsView
        status={{
          ...STATUS,
          peers: [
            peer({
              name: 'poste-lyon',
              psk: {
                slot: 'committed',
                generation: 12,
                age_seconds: 7_200,
                lifetime_seconds: 14_400,
                bytes_carried: 2_500,
                byte_limit: 10_000,
              },
            }),
          ],
        }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    expect(screen.getByText('g12 · 2 h')).toBeTruthy()
    expect(screen.getByLabelText('Durée de vie 50 % · volume 25 %')).toBeTruthy()
  })

  it('shows a static PSK as static, with no age to speak of', () => {
    mount(
      <ClientsView
        status={{
          ...STATUS,
          peers: [
            peer({
              name: 'site-lyon',
              minimum_key_negotiation_mode: 'static_psk',
              psk: {
                slot: 'static',
                generation: 0,
                age_seconds: null,
                lifetime_seconds: null,
                bytes_carried: null,
                byte_limit: null,
              },
            }),
          ],
        }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    expect(screen.getByText('Statique')).toBeTruthy()
  })

  it('counts a PQ peer that has not handshaked lately as offline', () => {
    mount(
      <ClientsView
        status={{ ...STATUS, peers: [peer({ last_handshake_age_seconds: 4_000 })] }}
        refresh={noop}
        admitOpen={false}
        onAdmitOpenChange={vi.fn()}
      />,
    )

    expect(screen.getByText('Clients admis (1)')).toBeTruthy()
    expect(screen.getByText('dernier handshake')).toBeTruthy()
  })
})

describe('Négociation PQ', () => {
  it('reports a gateway without a negotiation service as such', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(new Response('', { status: 404 })))
    mount(<PqView checks={checksOf(STATUS, NO_FACTS)} status={{ ...STATUS, key_negotiation_port: null }} />)

    await waitFor(() => expect(screen.getByText('Service de négociation désactivé')).toBeTruthy())
    expect(screen.getByText('Désactivé')).toBeTruthy()
  })

  it('shows the negotiation service and its certificate fingerprint', async () => {
    mount(<PqView checks={checksOf(STATUS, NO_FACTS)} status={STATUS} />)

    await waitFor(() => expect(screen.getByText('helios.gateway.test')).toBeTruthy())
    expect(screen.getByText('UDP 51821')).toBeTruthy()
    expect(screen.getByText('cc'.repeat(32))).toBeTruthy()
  })

  it('says the PSK rotation is unavailable', () => {
    mount(<PqView checks={checksOf(STATUS, NO_FACTS)} status={STATUS} />)

    expect(screen.getByText('Rotation PSK')).toBeTruthy()
    expect(screen.getAllByText('Indisponible').length).toBeGreaterThan(0)
  })

  it('reads the PSK rotation from the overview control, not from a placeholder', () => {
    const facts: GatewayFacts = {
      ...NO_FACTS,
      supervision: {
        since_start_seconds: 600,
        trust_refusals: { window_seconds: 600, count: 0, recent: [] },
        rotations: { window_seconds: 600, committed: 2, rolled_back: 1, expired: 0 },
        astra_channel: {
          configured: false,
          address: null,
          last_success_unix: null,
          last_failure_unix: null,
          last_failure_class: null,
          last_outcome: null,
          last_exchange_unix: null,
        },
      },
    }
    mount(<PqView checks={checksOf(STATUS, facts)} status={STATUS} />)

    expect(screen.getByText('2 OK · 1 échec')).toBeTruthy()
  })

  it('shows the PSK generation and age of a negotiated peer in their own columns', async () => {
    mount(
      <PqView
        checks={checksOf(STATUS, NO_FACTS)}
        status={{
          ...STATUS,
          peers: [
            peer({
              name: 'poste-lyon',
              psk: {
                slot: 'committed',
                generation: 12,
                age_seconds: 7_200,
                lifetime_seconds: null,
                bytes_carried: null,
                byte_limit: null,
              },
            }),
          ],
        }}
      />,
    )

    expect(screen.getByText('g12')).toBeTruthy()
    expect(screen.getByText('2 h')).toBeTruthy()
  })

  it('reports a failed fetch as unavailable, not as disabled', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(new Response('boom', { status: 500 })))
    mount(<PqView checks={checksOf(STATUS, NO_FACTS)} status={STATUS} />)

    await waitFor(() => expect(screen.getAllByText('Indisponible').length).toBeGreaterThanOrEqual(3))
    expect(screen.queryByText('Service de négociation désactivé')).toBeNull()
  })

  it('lists the peers with a PQ identity, and marks the silent ones as offline', async () => {
    mount(
      <PqView
        checks={checksOf(STATUS, NO_FACTS)}
        status={{
          ...STATUS,
          peers: [
            peer({ name: 'poste-lyon', last_handshake_age_seconds: 4_000 }),
            peer({ name: 'orion-portable', last_handshake_age_seconds: 20 }),
            peer({ name: 'orion-mobile', post_quantum: false, minimum_key_negotiation_mode: null }),
          ],
        }}
      />,
    )

    await waitFor(() => expect(screen.getByText('Hors ligne')).toBeTruthy())
    expect(screen.getByText('Connecté')).toBeTruthy()
    expect(screen.queryByText('orion-mobile')).toBeNull()
  })

  it('no longer has a Security view: its cards moved to PKI, Network and System', async () => {
    // A variable path keeps the module out of static resolution, so tsc does
    // not need the file and the import fails only at run time.
    const removed = './Security'
    await expect(import(/* @vite-ignore */ removed)).rejects.toThrow()
  })
})

describe('System', () => {
  it('renders the configuration, the update panel and the log', async () => {
    mount(<SystemView status={STATUS} events={[]} />)

    expect(screen.getByText('Mise à jour')).toBeTruthy()
    await waitFor(() => expect(screen.getByText('stable')).toBeTruthy())
  })

  it('reports the health of the machine and its sealing posture', async () => {
    mount(<SystemView status={STATUS} events={[]} />)

    await waitFor(() => expect(screen.getByText('1 j 1 h')).toBeTruthy())
    expect(screen.getByText('47.5 °C')).toBeTruthy()
    expect(screen.getByText('Descellement nominal')).toBeTruthy()
    // MemAvailable, not MemFree: 8 GiB total, 5 GiB available -> 3 GiB used.
    expect(screen.getByText('3.0 Gio / 8.0 Gio')).toBeTruthy()
  })

  it('warns loudly when a boot no longer opens the sealed vaults', async () => {
    fetchMock.mockImplementation((input: string) =>
      Promise.resolve(
        new Response(
          JSON.stringify(
            input.includes('/health')
              ? {
                  uptime_seconds: 100,
                  load: null,
                  cpu_count: 2,
                  memory_total_bytes: null,
                  memory_available_bytes: null,
                  temperature_celsius: null,
                  tpm: { kind: 'resealed', preserved_vaults: false },
                }
              : { ok: true },
          ),
          { status: 200 },
        ),
      ),
    )

    mount(<SystemView status={STATUS} events={[]} />)

    await waitFor(() =>
      expect(screen.getByText(/coffres scellés ne s’ouvrent plus/)).toBeTruthy(),
    )
    // A kernel publishing no thermal zone must not take the other readings down.
    expect(screen.getByText('non relevée')).toBeTruthy()
  })

  it('survives a status the daemon has not sent yet', () => {
    expect(() =>
      mount(<SystemView status={null} events={[]} />),
    ).not.toThrow()
  })
})
