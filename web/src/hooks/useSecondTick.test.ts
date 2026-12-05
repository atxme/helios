// @vitest-environment jsdom

import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useSecondTick } from './useSecondTick'

/** Simulates a tab being hidden or shown, the way the browser reports it. */
function setVisibility(state: 'visible' | 'hidden') {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })
  document.dispatchEvent(new Event('visibilitychange'))
}

describe('useSecondTick', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setVisibility('visible')
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    setVisibility('visible')
  })

  it('renders once a second while active', () => {
    const renders = vi.fn()
    renderHook(() => {
      useSecondTick(true)
      renders()
    })
    expect(renders).toHaveBeenCalledTimes(1)

    for (let second = 0; second < 3; second++) act(() => vi.advanceTimersByTime(1_000))
    expect(renders).toHaveBeenCalledTimes(4)
  })

  it('does nothing while inactive', () => {
    const renders = vi.fn()
    renderHook(() => {
      useSecondTick(false)
      renders()
    })

    act(() => vi.advanceTimersByTime(5_000))
    expect(renders).toHaveBeenCalledTimes(1)
  })

  it('stops ticking while the page is hidden, then ticks at once when shown', () => {
    const renders = vi.fn()
    renderHook(() => {
      useSecondTick(true)
      renders()
    })
    expect(renders).toHaveBeenCalledTimes(1)

    act(() => setVisibility('hidden'))
    act(() => vi.advanceTimersByTime(10_000))
    expect(renders).toHaveBeenCalledTimes(1)

    act(() => setVisibility('visible'))
    expect(renders).toHaveBeenCalledTimes(2)

    act(() => vi.advanceTimersByTime(1_000))
    expect(renders).toHaveBeenCalledTimes(3)
  })
})
