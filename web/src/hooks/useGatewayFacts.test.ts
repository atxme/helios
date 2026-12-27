// @vitest-environment jsdom

import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  fetchCertificateDomain,
  fetchFirewallRules,
  fetchHealth,
  fetchNetwork,
  fetchSupervision,
} from '../api'

/**
 * Periodic reading of the gateway facts.
 *
 * The facts are re-read on a fixed cadence, but only while the page is
 * visible: a hidden tab neither polls nor keeps a timer alive (ECOCONCEPTION).
 * A rejected read costs only its own field.
 */

vi.mock('../api', () => ({
  fetchFirewallRules: vi.fn(),
  fetchCertificateDomain: vi.fn(),
  fetchHealth: vi.fn(),
  fetchNetwork: vi.fn(),
  fetchSupervision: vi.fn(),
}))

const { FACTS_REFRESH_MS, useGatewayFacts } = await import('./useGatewayFacts')

const firewall = { rules: 'accept', default_verdict: 'drop', dry_run: false, firewall_enforced: true }
const domain = { trust_domain_id: 'td-1' }
const health = { uptime_seconds: 42 }
const network = {
  wan_ifaces: ['eth0'],
  wg_iface: 'wg0',
  wg_listen_port: 51820,
  allow_client_internet: true,
  client_dns: null,
}
const supervision = {
  since_start_seconds: 600,
  trust_refusals: { window_seconds: 600, count: 0, recent: [] },
  rotations: null,
  astra_channel: { configured: false, address: null, last_success_unix: null, last_failure_unix: null, last_failure_class: null, last_outcome: null, last_exchange_unix: null },
}

function setVisibility(state: 'visible' | 'hidden') {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })
  document.dispatchEvent(new Event('visibilitychange'))
}

function resolveAll() {
  vi.mocked(fetchFirewallRules).mockResolvedValue(firewall)
  vi.mocked(fetchCertificateDomain).mockResolvedValue(domain as never)
  vi.mocked(fetchHealth).mockResolvedValue(health as never)
  vi.mocked(fetchNetwork).mockResolvedValue(network)
  vi.mocked(fetchSupervision).mockResolvedValue(supervision)
}

function callCount() {
  return vi.mocked(fetchFirewallRules).mock.calls.length
}

describe('useGatewayFacts', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.clearAllMocks()
    setVisibility('visible')
    resolveAll()
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
  })

  it('reads the five facts once on mount', async () => {
    const { result } = renderHook(() => useGatewayFacts())
    await act(async () => {})

    expect(fetchFirewallRules).toHaveBeenCalledTimes(1)
    expect(fetchCertificateDomain).toHaveBeenCalledTimes(1)
    expect(fetchHealth).toHaveBeenCalledTimes(1)
    expect(fetchNetwork).toHaveBeenCalledTimes(1)
    expect(fetchSupervision).toHaveBeenCalledTimes(1)
    expect(result.current).toEqual({ firewall, domain, health, network, supervision })
  })

  it('sets only the rejected field to null', async () => {
    vi.mocked(fetchHealth).mockRejectedValue(new Error('HTTP 503'))
    const { result } = renderHook(() => useGatewayFacts())
    await act(async () => {})

    expect(result.current).toEqual({ firewall, domain, health: null, network, supervision })
  })

  it('clears only the supervision field when its read rejects', async () => {
    vi.mocked(fetchSupervision).mockRejectedValue(new Error('HTTP 500'))
    const { result } = renderHook(() => useGatewayFacts())
    await act(async () => {})

    expect(result.current).toEqual({ firewall, domain, health, network, supervision: null })
  })

  it('clears a field again when a later refresh rejects it', async () => {
    const { result } = renderHook(() => useGatewayFacts())
    await act(async () => {})
    expect(result.current.network).toEqual(network)

    vi.mocked(fetchNetwork).mockRejectedValue(new Error('HTTP 500'))
    await act(async () => {
      vi.advanceTimersByTime(FACTS_REFRESH_MS)
    })

    expect(result.current).toEqual({ firewall, domain, health, network: null, supervision })
  })

  it('re-reads after each refresh interval while the page is visible', async () => {
    renderHook(() => useGatewayFacts())
    await act(async () => {})
    expect(callCount()).toBe(1)

    await act(async () => {
      vi.advanceTimersByTime(FACTS_REFRESH_MS)
    })
    expect(callCount()).toBe(2)

    await act(async () => {
      vi.advanceTimersByTime(FACTS_REFRESH_MS)
    })
    expect(callCount()).toBe(3)
  })

  it('does not re-read on the interval while the page is hidden', async () => {
    renderHook(() => useGatewayFacts())
    await act(async () => {})

    act(() => setVisibility('hidden'))
    await act(async () => {
      vi.advanceTimersByTime(FACTS_REFRESH_MS * 3)
    })

    expect(callCount()).toBe(1)
  })

  it('re-reads immediately when the page becomes visible again', async () => {
    renderHook(() => useGatewayFacts())
    await act(async () => {})
    act(() => setVisibility('hidden'))

    act(() => setVisibility('visible'))
    await act(async () => {})

    expect(callCount()).toBe(2)
  })

  it('keeps a single refresh cadence across visibility changes', async () => {
    renderHook(() => useGatewayFacts())
    await act(async () => {})

    act(() => setVisibility('hidden'))
    act(() => setVisibility('visible'))
    await act(async () => {})
    expect(callCount()).toBe(2)

    await act(async () => {
      vi.advanceTimersByTime(FACTS_REFRESH_MS)
    })
    expect(callCount()).toBe(3)
  })

  it('stops reading after unmount', async () => {
    const { unmount } = renderHook(() => useGatewayFacts())
    await act(async () => {})

    unmount()
    await act(async () => {
      vi.advanceTimersByTime(FACTS_REFRESH_MS * 3)
    })
    act(() => setVisibility('hidden'))
    act(() => setVisibility('visible'))

    expect(callCount()).toBe(1)
  })
})
