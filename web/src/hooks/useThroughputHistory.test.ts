// @vitest-environment jsdom

import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchThroughput } from '../api'

/**
 * Periodic reading of the throughput history.
 *
 * Same discipline as the gateway facts: read on mount, re-read on a fixed
 * cadence only while the page is visible, and re-read at once on return.
 */

vi.mock('../api', () => ({
  fetchThroughput: vi.fn(),
}))

const { THROUGHPUT_REFRESH_MS, useThroughputHistory } = await import('./useThroughputHistory')

const throughput = {
  interval_seconds: 60,
  iface: 'wg0',
  points: [{ minute_unix: 1_000, rx_bytes: 10, tx_bytes: 20 }],
  rx_bytes_total: 10,
  tx_bytes_total: 20,
}

function setVisibility(state: 'visible' | 'hidden') {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })
  document.dispatchEvent(new Event('visibilitychange'))
}

function callCount() {
  return vi.mocked(fetchThroughput).mock.calls.length
}

describe('useThroughputHistory', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.clearAllMocks()
    setVisibility('visible')
    vi.mocked(fetchThroughput).mockResolvedValue(throughput)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
  })

  it('uses a one-minute cadence', () => {
    expect(THROUGHPUT_REFRESH_MS).toBe(60_000)
  })

  it('reads once on mount and exposes the history', async () => {
    const { result } = renderHook(() => useThroughputHistory())
    await act(async () => {})

    expect(callCount()).toBe(1)
    expect(result.current).toEqual(throughput)
  })

  it('exposes null when the first read fails', async () => {
    vi.mocked(fetchThroughput).mockRejectedValue(new Error('HTTP 500'))
    const { result } = renderHook(() => useThroughputHistory())
    await act(async () => {})

    expect(result.current).toBeNull()
  })

  it('a failed refresh keeps the previous history', async () => {
    const { result } = renderHook(() => useThroughputHistory())
    await act(async () => {})
    expect(result.current).toEqual(throughput)

    vi.mocked(fetchThroughput).mockRejectedValue(new Error('HTTP 500'))
    await act(async () => {
      vi.advanceTimersByTime(THROUGHPUT_REFRESH_MS)
    })

    expect(callCount()).toBe(2)
    expect(result.current).toEqual(throughput)
  })

  it('re-reads after each interval while the page is visible', async () => {
    renderHook(() => useThroughputHistory())
    await act(async () => {})

    await act(async () => {
      vi.advanceTimersByTime(THROUGHPUT_REFRESH_MS)
    })
    expect(callCount()).toBe(2)
  })

  it('does not read on the interval while the page is hidden', async () => {
    renderHook(() => useThroughputHistory())
    await act(async () => {})

    act(() => setVisibility('hidden'))
    await act(async () => {
      vi.advanceTimersByTime(THROUGHPUT_REFRESH_MS * 3)
    })

    expect(callCount()).toBe(1)
  })

  it('does not read at mount while the page is hidden', async () => {
    setVisibility('hidden')
    renderHook(() => useThroughputHistory())
    await act(async () => {
      vi.advanceTimersByTime(THROUGHPUT_REFRESH_MS * 2)
    })

    expect(callCount()).toBe(1)
  })

  it('re-reads immediately when the page becomes visible again', async () => {
    renderHook(() => useThroughputHistory())
    await act(async () => {})
    act(() => setVisibility('hidden'))

    act(() => setVisibility('visible'))
    await act(async () => {})

    expect(callCount()).toBe(2)
  })

  it('stops reading after unmount', async () => {
    const { unmount } = renderHook(() => useThroughputHistory())
    await act(async () => {})

    unmount()
    await act(async () => {
      vi.advanceTimersByTime(THROUGHPUT_REFRESH_MS * 3)
    })
    act(() => setVisibility('hidden'))
    act(() => setVisibility('visible'))

    expect(callCount()).toBe(1)
  })
})
