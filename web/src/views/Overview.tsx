import Box from '@mui/material/Box'
import Stack from '@mui/material/Stack'
import { useMemo } from 'react'
import type { NavId } from '../navigation'
import { ChecksCard } from '../overview/ChecksCard'
import { ConnectedPeersCard } from '../overview/ConnectedPeersCard'
import { ThroughputCard } from '../overview/ThroughputCard'
import { verdict } from '../overview/checks'
import type { Check } from '../overview/checks'
import type { Status, TelemetrySample } from '../types'

interface Props {
  status: Status | null
  /** Built once by the shell, from the same facts as every other view. */
  checks: Check[]
  /** When the checks last changed, as read by the shell. */
  checkedAt: Date
  telemetry: TelemetrySample[]
  onNavigate: (id: NavId) => void
}

const clock = (date: Date) =>
  date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })

export function OverviewView({ status, checks, checkedAt, telemetry, onNavigate }: Props) {
  const result = useMemo(() => verdict(status, checks), [status, checks])
  const checkedClock = useMemo(() => clock(checkedAt), [checkedAt])

  return (
    <Box
      sx={{
        display: 'grid',
        gap: 2.5,
        alignItems: 'start',
        gridTemplateColumns: { xs: '1fr', lg: 'minmax(320px, 0.9fr) 1.6fr' },
      }}
    >
      <ChecksCard checks={checks} verdict={result} checkedAt={checkedClock} onNavigate={onNavigate} />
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
