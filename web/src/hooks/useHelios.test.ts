// @vitest-environment jsdom

import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reconnection lifecycle of the event WebSocket.
 *
 * The hook reconnects with backoff when the socket drops, but unmounting it
 * must stop that loop for good: a close event delivered after unmount, or by a
 * socket that has since been replaced, must not open a new connection.
 */

class FakeWebSocket {
  static readonly CONNECTING = 0
  static readonly OPEN = 1
  static readonly CLOSING = 2
  static readonly CLOSED = 3

  readyState = FakeWebSocket.CONNECTING
  onopen: (() => void) | null = null
  onmessage: ((message: MessageEvent) => void) | null = null
  onclose: (() => void) | null = null
  onerror: (() => void) | null = null
  close = vi.fn(() => {
    this.readyState = FakeWebSocket.CLOSING
  })

  open() {
    this.readyState = FakeWebSocket.OPEN
    this.onopen?.()
  }

  // The browser delivers the close event asynchronously, after close().
  deliverClose() {
    this.readyState = FakeWebSocket.CLOSED
    this.onclose?.()
  }

  receive(event: object) {
    this.onmessage?.({ data: JSON.stringify(event) } as MessageEvent)
  }
}

function telemetryEvent(index: number) {
  return { type: 'telemetry', iface: 'wg0', rx_bps: index, tx_bps: 0, rx_pps: 0, tx_pps: 0 }
}

const sockets: FakeWebSocket[] = []

vi.mock('../api', () => ({
  createWebSocket: vi.fn(() => {
    const socket = new FakeWebSocket()
    sockets.push(socket)
    return socket
  }),
  fetchStatus: vi.fn(() => Promise.resolve({ state: 'down' })),
  releaseCaptivePortal: vi.fn(),
  setSplitTunnel: vi.fn(),
  tunnelStart: vi.fn(),
  tunnelStop: vi.fn(),
}))

const { MAX_TELEMETRY, useHelios } = await import('./useHelios')
const { FACTS_REFRESH_MS } = await import('./useGatewayFacts')

describe('useHelios WebSocket reconnection', () => {
  beforeEach(() => {
    sockets.length = 0
    vi.useFakeTimers()
    vi.stubGlobal('WebSocket', FakeWebSocket)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('reconnects with backoff after the socket drops while mounted', async () => {
    const { result } = renderHook(() => useHelios())
    expect(sockets).toHaveLength(1)

    act(() => sockets[0].open())
    expect(result.current.wsStatus).toBe('connected')

    act(() => sockets[0].deliverClose())
    expect(result.current.wsStatus).toBe('disconnected')
    expect(sockets).toHaveLength(1)

    await act(() => vi.advanceTimersByTimeAsync(1000))
    expect(sockets).toHaveLength(2)
  })

  it('does not reconnect when the socket closes after unmount', async () => {
    const { unmount } = renderHook(() => useHelios())
    act(() => sockets[0].open())

    unmount()
    expect(sockets[0].close).toHaveBeenCalled()
    sockets[0].deliverClose()

    await vi.advanceTimersByTimeAsync(60_000)
    expect(sockets).toHaveLength(1)
  })

  it('aborts a connection still in progress on unmount without reconnecting', async () => {
    const { unmount } = renderHook(() => useHelios())
    expect(sockets[0].readyState).toBe(FakeWebSocket.CONNECTING)

    unmount()
    expect(sockets[0].close).toHaveBeenCalled()
    sockets[0].deliverClose()

    await vi.advanceTimersByTimeAsync(60_000)
    expect(sockets).toHaveLength(1)
  })

  it('cancels a pending reconnection on unmount', async () => {
    const { unmount } = renderHook(() => useHelios())
    act(() => sockets[0].deliverClose())

    unmount()

    await vi.advanceTimersByTimeAsync(60_000)
    expect(sockets).toHaveLength(1)
  })

  it('ignores the close event of a socket replaced by a remount', async () => {
    const first = renderHook(() => useHelios())
    first.unmount()
    const second = renderHook(() => useHelios())
    expect(sockets).toHaveLength(2)
    act(() => sockets[1].open())

    act(() => sockets[0].deliverClose())

    await act(() => vi.advanceTimersByTimeAsync(60_000))
    expect(sockets).toHaveLength(2)
    expect(second.result.current.wsStatus).toBe('connected')
  })
})

describe('useHelios telemetry batching', () => {
  beforeEach(() => {
    sockets.length = 0
    vi.useFakeTimers({ toFake: ['requestAnimationFrame', 'setTimeout'] })
    vi.stubGlobal('WebSocket', FakeWebSocket)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
  })

  it('keeps an hour of samples and merges each frame of arrivals once', async () => {
    const { result } = renderHook(() => useHelios())
    act(() => sockets[0].open())

    act(() => {
      for (let index = 0; index < 4000; index++) sockets[0].receive(telemetryEvent(index))
    })
    act(() => vi.advanceTimersToNextFrame())

    expect(MAX_TELEMETRY).toBe(3600)
    expect(result.current.telemetry).toHaveLength(3600)
    expect(result.current.telemetry.at(-1)?.rx_bps).toBe(3999)
    expect(result.current.telemetry[0].rx_bps).toBe(400)
  })

  it('buffers telemetry while hidden and flushes it when visible again', async () => {
    const { result } = renderHook(() => useHelios())
    act(() => sockets[0].open())

    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' })
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'))
      for (let index = 0; index < 10; index++) sockets[0].receive(telemetryEvent(index))
    })
    act(() => vi.advanceTimersToNextFrame())
    expect(result.current.telemetry).toHaveLength(0)

    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
    act(() => document.dispatchEvent(new Event('visibilitychange')))
    act(() => vi.advanceTimersToNextFrame())

    expect(result.current.telemetry).toHaveLength(10)
    expect(result.current.telemetry.map(sample => sample.rx_bps)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
  })
})

describe('useHelios status refresh', () => {
  const setVisibility = (state: 'visible' | 'hidden') =>
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })

  const statusReads = async () => {
    const api = await import('../api')
    return vi.mocked(api.fetchStatus)
  }

  beforeEach(() => {
    sockets.length = 0
    vi.useFakeTimers()
    vi.stubGlobal('WebSocket', FakeWebSocket)
    setVisibility('visible')
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    setVisibility('visible')
  })

  it('re-reads the status on the facts cadence while the page is visible', async () => {
    const reads = await statusReads()
    reads.mockClear()
    renderHook(() => useHelios())
    await act(async () => {})
    expect(reads).toHaveBeenCalledTimes(1)

    await act(() => vi.advanceTimersByTimeAsync(FACTS_REFRESH_MS))
    expect(reads).toHaveBeenCalledTimes(2)
  })

  it('does not re-read while hidden, and re-reads at once on return', async () => {
    const reads = await statusReads()
    reads.mockClear()
    renderHook(() => useHelios())
    await act(async () => {})

    setVisibility('hidden')
    act(() => document.dispatchEvent(new Event('visibilitychange')))
    await act(() => vi.advanceTimersByTimeAsync(FACTS_REFRESH_MS * 3))
    expect(reads).toHaveBeenCalledTimes(1)

    setVisibility('visible')
    act(() => document.dispatchEvent(new Event('visibilitychange')))
    await act(async () => {})
    expect(reads).toHaveBeenCalledTimes(2)
  })

  it('keeps the WAN and its transport MTU when an MTU event moves the tunnel figures', async () => {
    const reads = await statusReads()
    reads.mockResolvedValueOnce({
      state: 'up',
      mtu: { wan_iface: 'eth0', transport_mtu: 1500, tunnel_mtu: 1380, mss: 1340 },
    } as never)
    const { result } = renderHook(() => useHelios())
    await act(async () => {})
    act(() => sockets[0].open())

    act(() => sockets[0].receive({ type: 'mtu_discovered', mtu: 1360, mss: 1320 }))

    expect(result.current.status?.mtu).toEqual({
      wan_iface: 'eth0',
      transport_mtu: 1500,
      tunnel_mtu: 1360,
      mss: 1320,
    })
    expect(result.current.status?.mss_clamp).toBe(1320)
  })
})

describe('useHelios tunnel uptime', () => {
  beforeEach(() => {
    sockets.length = 0
    vi.useFakeTimers()
    vi.stubGlobal('WebSocket', FakeWebSocket)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('takes the gateway duration over the browser stamp of a replayed state', async () => {
    const reads = (await import('../api')).fetchStatus
    vi.mocked(reads).mockResolvedValueOnce({ state: 'up', state_since_seconds: 7200 } as never)
    const { result } = renderHook(() => useHelios())
    act(() => sockets[0].open())

    // The WebSocket replays the current state before the status read lands.
    act(() => sockets[0].receive({ type: 'state_changed', state: 'up' }))
    await act(async () => {})

    const twoHoursAgo = Date.now() - 7200 * 1000
    expect(Math.abs((result.current.tunnelUpSince?.getTime() ?? 0) - twoHoursAgo)).toBeLessThan(1000)
  })

  it('keeps the browser stamp when the status carries no duration', async () => {
    const reads = (await import('../api')).fetchStatus
    vi.mocked(reads).mockResolvedValueOnce({ state: 'up' } as never)
    const { result } = renderHook(() => useHelios())
    act(() => sockets[0].open())

    const stampedAt = Date.now()
    act(() => sockets[0].receive({ type: 'state_changed', state: 'up' }))
    await act(async () => {})

    expect(result.current.tunnelUpSince?.getTime()).toBe(stampedAt)
  })

  it('clears the uptime when the status reads another state', async () => {
    const reads = (await import('../api')).fetchStatus
    vi.mocked(reads).mockResolvedValueOnce({ state: 'down', state_since_seconds: 60 } as never)
    const { result } = renderHook(() => useHelios())
    await act(async () => {})

    expect(result.current.tunnelUpSince).toBeNull()
  })
})
