import { useEffect, useRef } from 'react'

/**
 * Calls `callback` every `ms` while `active` and the window is visible.
 *
 * Paused while the window is hidden: Orion lives in the tray for most of the
 * day, and a timer that keeps redrawing a screen nobody sees, or keeps asking
 * the engine for a badge nobody reads, spends battery for nothing. Back in
 * view, it runs at once rather than after the next period. Work that must go
 * on unseen — tunnel supervision, critical events — does not belong here.
 */
export function useVisibleInterval(callback: () => void, ms: number, active = true): void {
  const latest = useRef(callback)
  useEffect(() => {
    latest.current = callback
  }, [callback])

  useEffect(() => {
    if (!active) return
    let id: number | undefined
    const run = () => latest.current()
    const stop = () => {
      if (id !== undefined) window.clearInterval(id)
      id = undefined
    }
    const start = () => {
      stop()
      id = window.setInterval(run, ms)
    }
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        run()
        start()
      } else {
        stop()
      }
    }

    if (document.visibilityState === 'visible') start()
    document.addEventListener('visibilitychange', onVisibilityChange)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }, [ms, active])
}
