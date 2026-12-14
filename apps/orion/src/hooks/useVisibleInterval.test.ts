// @vitest-environment jsdom

import { cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useVisibleInterval } from './useVisibleInterval'

let visibility: DocumentVisibilityState = 'visible'

function setVisibility(next: DocumentVisibilityState) {
  visibility = next
  document.dispatchEvent(new Event('visibilitychange'))
}

describe('useVisibleInterval', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    visibility = 'visible'
    vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility)
  })

  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('ticks while visible, pauses while hidden and catches up on return', () => {
    const callback = vi.fn()
    renderHook(() => useVisibleInterval(callback, 1000))

    vi.advanceTimersByTime(3000)
    expect(callback).toHaveBeenCalledTimes(3)

    setVisibility('hidden')
    vi.advanceTimersByTime(60_000)
    expect(callback).toHaveBeenCalledTimes(3)

    setVisibility('visible')
    expect(callback).toHaveBeenCalledTimes(4)
    vi.advanceTimersByTime(1000)
    expect(callback).toHaveBeenCalledTimes(5)
  })

  it('does not start in a hidden window, nor while inactive', () => {
    const callback = vi.fn()
    visibility = 'hidden'
    renderHook(() => useVisibleInterval(callback, 1000))
    renderHook(() => useVisibleInterval(callback, 1000, false))
    vi.advanceTimersByTime(5000)
    expect(callback).not.toHaveBeenCalled()
  })

  it('stops on unmount and always calls the latest callback', () => {
    const first = vi.fn()
    const second = vi.fn()
    const { rerender, unmount } = renderHook(({ callback }) => useVisibleInterval(callback, 1000), {
      initialProps: { callback: first },
    })
    rerender({ callback: second })
    vi.advanceTimersByTime(1000)
    expect(first).not.toHaveBeenCalled()
    expect(second).toHaveBeenCalledTimes(1)

    unmount()
    vi.advanceTimersByTime(5000)
    expect(second).toHaveBeenCalledTimes(1)
  })
})
