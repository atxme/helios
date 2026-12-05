import Box from '@mui/material/Box'
import Stack from '@mui/material/Stack'
import { useEffect, useMemo, useState } from 'react'
import type { GatewayFacts } from '../hooks/useGatewayFacts'
import type { NavId } from '../navigation'
import { ChecksCard } from '../overview/ChecksCard'
import { ConnectedPeersCard } from '../overview/ConnectedPeersCard'
import { ThroughputCard } from '../overview/ThroughputCard'
import { buildChecks, verdict } from '../overview/checks'
import type { Status, TelemetrySample } from '../types'

interface Props {
  status: Status | null
  facts: GatewayFacts
  telemetry: TelemetrySample[]
  tunnelUpSince: Date | null
  onNavigate: (id: NavId) => void
}

/**
 * Re-renders once a second while a tunnel uptime is shown, so the counter in
 * the checks ticks. Skipped while the page is hidden: nothing is drawn for a
 * tab nobody is looking at.
 */
function useSecondTick(active: boolean) {
  const [, tick] = useState(0)
  useEffect(() => {
    if (!active) return
    const id = setInterval(() => {
      if (document.visibilityState === 'visible') tick(value => value + 1)
    }, 1000)
    return () => clearInterval(id)
  }, [active])
}

const clock = (date: Date) =>
  date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })

export function OverviewView({ status, facts, telemetry, tunnelUpSince, onNavigate }: Props) {
  useSecondTick(tunnelUpSince !== null)
  const tunnelUpSeconds = tunnelUpSince
    ? Math.floor((Date.now() - tunnelUpSince.getTime()) / 1000)
    : null

  const checks = useMemo(
    () =>
      buildChecks({
        status,
        tunnelUpSeconds,
        firewall: facts.firewall,
        domain: facts.domain,
        health: facts.health,
        network: facts.network,
      }),
    [status, tunnelUpSeconds, facts],
  )
  const result = useMemo(() => verdict(status, checks), [status, checks])
  // The time of the last change in what the checks read, not of this render.
  const checkedAt = useMemo(() => clock(new Date()), [status, facts])

  return (
    <Box
      sx={{
        display: 'grid',
        gap: 2.5,
        alignItems: 'start',
        gridTemplateColumns: { xs: '1fr', lg: 'minmax(320px, 0.9fr) 1.6fr' },
      }}
    >
      <ChecksCard checks={checks} verdict={result} checkedAt={checkedAt} onNavigate={onNavigate} />
      <Stack spacing={2.5}>
        <ThroughputCard telemetry={telemetry} />
        <ConnectedPeersCard
          peers={status?.peers ?? []}
          staleAfterSeconds={status?.handshake_stale_after_seconds ?? 150}
          onNavigate={onNavigate}
        />
      </Stack>
    </Box>
  )
}
