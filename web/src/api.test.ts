import { afterEach, describe, expect, it, vi } from 'vitest'

import {
  createWebSocket,
  fetchKeyNegotiation,
  fetchStatus,
  fetchSupervision,
  fetchThroughput,
  fetchTrust,
  fetchUpdateStatus,
  releaseCaptivePortal,
  setSplitTunnel,
  tunnelStart,
  tunnelStop,
  stageUpdate,
} from './api'

describe('Helios REST client', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('returns the JSON status when the API responds successfully', async () => {
    const status = { state: 'up', version: '0.1.0' }
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(status), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    await expect(fetchStatus()).resolves.toEqual(status)
    expect(fetchMock).toHaveBeenCalledWith('/api/status', undefined)
  })

  it('reports an API error response instead of presenting a stale status', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 503 })))

    await expect(fetchStatus()).rejects.toThrow('HTTP 503')
  })

  it('sends tunnel commands with the expected methods and payloads', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 })),
    )
    vi.stubGlobal('fetch', fetchMock)

    await tunnelStart()
    await tunnelStop()
    await releaseCaptivePortal()
    await setSplitTunnel(['10.0.0.0/8'])

    expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/tunnel/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/tunnel/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })
    expect(fetchMock).toHaveBeenNthCalledWith(3, '/api/captive-portal/release', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })
    expect(fetchMock).toHaveBeenNthCalledWith(4, '/api/split-tunnel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cidrs: ['10.0.0.0/8'] }),
    })
  })

  it('surfaces a command\'s business rejection', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ ok: false, error: 'orchestrateur injoignable' }),
      { status: 200 },
    )))

    await expect(tunnelStart()).rejects.toThrow('orchestrateur injoignable')
  })

  it('reads the compiled trust anchor', async () => {
    const trust = { required_algs: ['ed25519', 'ml-dsa-65'], publisher_keys: [] }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(
      new Response(JSON.stringify(trust), { status: 200 }),
    ))

    await expect(fetchTrust()).resolves.toEqual(trust)
  })

  it('stages a signed manifest only as JSON', async () => {
    const release = { release_sequence: 7, version: '1.2.0', sha256: 'ab'.repeat(32) }
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ release }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const manifest = { payload: { product: 'heliosd' }, signatures: [] }

    await expect(stageUpdate(manifest)).resolves.toEqual(release)
    expect(fetchMock).toHaveBeenCalledWith('/api/update/stage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest }),
    })
  })

  it('reads the key negotiation material, or null while the service is absent', async () => {
    const material = { port: 4433, server_name: 'gw.test', pq_certificate_sha256: 'ab', wireguard_public_key: 'k' }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(material), { status: 200 })))
    await expect(fetchKeyNegotiation()).resolves.toEqual(material)

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('no service', { status: 404 })))
    await expect(fetchKeyNegotiation()).resolves.toBeNull()
  })

  it('reads the supervision view, or null while the gateway does not serve it', async () => {
    const supervision = {
      since_start_seconds: 600,
      trust_refusals: { window_seconds: 600, count: 0, recent: [] },
      rotations: null,
      astra_channel: { configured: false, address: null, last_success_unix: null, last_failure_unix: null, last_failure_class: null },
    }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(supervision), { status: 200 })))
    await expect(fetchSupervision()).resolves.toEqual(supervision)

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('no supervision', { status: 404 })))
    await expect(fetchSupervision()).resolves.toBeNull()
  })

  it('reports a supervision failure other than 404 instead of hiding it', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 500 })))
    await expect(fetchSupervision()).rejects.toThrow('HTTP 500')
  })

  it('reads the throughput history, or null while the gateway does not serve it', async () => {
    const throughput = { interval_seconds: 60, iface: 'wg0', points: [], rx_bytes_total: 0, tx_bytes_total: 0 }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(throughput), { status: 200 })))
    await expect(fetchThroughput()).resolves.toEqual(throughput)

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('no history', { status: 404 })))
    await expect(fetchThroughput()).resolves.toBeNull()
  })

  it('reads the update channel and sequence', async () => {
    const status = { channel: 'testing', highest_confirmed_sequence: 4 }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(status), { status: 200 })))
    await expect(fetchUpdateStatus()).resolves.toEqual(status)
  })

  it('chooses an encrypted WebSocket when the page is served over HTTPS', () => {
    const WebSocketMock = vi.fn()
    vi.stubGlobal('WebSocket', WebSocketMock)
    vi.stubGlobal('window', { location: { protocol: 'https:', host: 'helios.test' } })

    createWebSocket()

    expect(WebSocketMock).toHaveBeenCalledWith('wss://helios.test/ws')
  })
})
