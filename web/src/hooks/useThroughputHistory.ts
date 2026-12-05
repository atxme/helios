import { useEffect, useState } from 'react'

import { fetchThroughput } from '../api'
import type { ThroughputView } from '../types'

/**
 * Cadence of the throughput history re-read while the page is visible. The
 * gateway closes one minute at a time, so a shorter cadence would only re-read
 * the same minute.
 */
export const THROUGHPUT_REFRESH_MS = 60_000

const isVisible = () => document.visibilityState === 'visible'

/**
 * The throughput history, re-read on a fixed cadence while the page is visible.
 *
 * Same schedule as `useGatewayFacts`: one read on mount, a single interval that
 * stops while the page is hidden, and an immediate re-read on return. A failed
 * read leaves `null`, the same as an absent view.
 */
export function useThroughputHistory(): ThroughputView | null {
  const [history, setHistory] = useState<ThroughputView | null>(null)

  useEffect(() => {
    let mounted = true
    let timer: ReturnType<typeof setInterval> | undefined

    const read = async () => {
      try {
        const view = await fetchThroughput()
        if (mounted) setHistory(view)
      } catch {
        if (mounted) setHistory(null)
      }
    }

    const stop = () => {
      if (timer !== undefined) clearInterval(timer)
      timer = undefined
    }

    const start = () => {
      stop()
      timer = setInterval(() => {
        if (isVisible()) void read()
      }, THROUGHPUT_REFRESH_MS)
    }

    const onVisibilityChange = () => {
      if (isVisible()) {
        void read()
        start()
      } else {
        stop()
      }
    }

    void read()
    if (isVisible()) start()
    document.addEventListener('visibilitychange', onVisibilityChange)

    return () => {
      mounted = false
      stop()
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }, [])

  return history
}
