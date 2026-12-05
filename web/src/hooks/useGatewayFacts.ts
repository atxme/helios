import { useEffect, useState } from 'react'

import { fetchCertificateDomain, fetchFirewallRules, fetchHealth, fetchNetwork } from '../api'
import type {
  CertificateDomain,
  FirewallRules,
  Health,
  NetworkConfigView,
} from '../types'

/** Cadence of the gateway facts re-read while the page is visible. */
export const FACTS_REFRESH_MS = 30_000

export interface GatewayFacts {
  firewall: FirewallRules | null
  domain: CertificateDomain | null
  health: Health | null
  network: NetworkConfigView | null
}

const isVisible = () => document.visibilityState === 'visible'

const valueOf = <T>(result: PromiseSettledResult<T>): T | null =>
  result.status === 'fulfilled' ? result.value : null

/**
 * The gateway facts, re-read on a fixed cadence while the page is visible.
 *
 * Each read is independent: a rejected one clears only its own field, on the
 * first read and on every later one. There is at most one refresh interval;
 * it stops when the page is hidden, and a return to visibility re-reads at
 * once rather than waiting for the next tick.
 */
export function useGatewayFacts(): GatewayFacts {
  const [facts, setFacts] = useState<GatewayFacts>({
    firewall: null,
    domain: null,
    health: null,
    network: null,
  })

  useEffect(() => {
    let mounted = true
    let timer: ReturnType<typeof setInterval> | undefined

    const read = async () => {
      const [firewall, domain, health, network] = await Promise.allSettled([
        fetchFirewallRules(),
        fetchCertificateDomain(),
        fetchHealth(),
        fetchNetwork(),
      ])
      if (!mounted) return
      setFacts({
        firewall: valueOf(firewall),
        domain: valueOf(domain),
        health: valueOf(health),
        network: valueOf(network),
      })
    }

    const stop = () => {
      if (timer !== undefined) clearInterval(timer)
      timer = undefined
    }

    const start = () => {
      stop()
      timer = setInterval(() => {
        if (isVisible()) void read()
      }, FACTS_REFRESH_MS)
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

  return facts
}
