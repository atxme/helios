import { useEffect, useState } from 'react'

/**
 * Re-renders once a second while `active`, so a counter on screen ticks.
 *
 * Paused while the page is hidden: nothing is drawn for a tab nobody is
 * looking at. A return to view ticks at once rather than after the next second.
 */
export function useSecondTick(active: boolean): void {
  const [, setTick] = useState(0)

  useEffect(() => {
    if (!active) return
    let id: ReturnType<typeof setInterval> | undefined
    const tick = () => setTick(value => value + 1)
    const stop = () => {
      clearInterval(id)
      id = undefined
    }
    const start = () => {
      stop()
      id = setInterval(tick, 1000)
    }
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        tick()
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
  }, [active])
}
