import Box from '@mui/material/Box'
import { useTheme } from '@mui/material/styles'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { memo } from 'react'
import { SectionCard } from '../components/SectionCard'
import { formatBps } from '../format'
import { MAX_TELEMETRY } from '../hooks/useHelios'
import { MONO_FONT } from '../theme'
import type { TelemetrySample } from '../types'

const VIEW_WIDTH = 600
const VIEW_HEIGHT = 130
const PADDING = 3

interface Props {
  telemetry: TelemetrySample[]
}

/**
 * Curves of RX and TX over the telemetry window, both scaled to the window's
 * own maximum so their shapes compare. The figures beside them are the latest
 * sample, in the same pigments.
 */
function curve(values: number[], max: number): string {
  const step = (VIEW_WIDTH - PADDING * 2) / Math.max(values.length - 1, 1)
  return values
    .map((value, index) => {
      const x = PADDING + index * step
      const y = VIEW_HEIGHT - PADDING - (value / max) * (VIEW_HEIGHT - PADDING * 2)
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
}

function Figure({ label, value, color }: { label: string; value: string; color: string }) {
  return (
    <Box>
      <Typography sx={{ fontFamily: MONO_FONT, fontSize: '1.125rem', fontWeight: 600, color }}>{value}</Typography>
      <Typography variant="body2" sx={{ color: 'text.secondary' }}>
        {label}
      </Typography>
    </Box>
  )
}

export const ThroughputCard = memo(function ThroughputCard({ telemetry }: Props) {
  const theme = useTheme()
  const latest = telemetry.at(-1) ?? null
  const title =
    telemetry.length < MAX_TELEMETRY ? 'Débit · depuis l’ouverture' : 'Débit · dernière heure'

  const rx = telemetry.map(sample => sample.rx_bps)
  const tx = telemetry.map(sample => sample.tx_bps)
  const max = Math.max(1, ...rx, ...tx)

  return (
    <SectionCard
      title={title}
      action={
        <Stack direction="row" spacing={1.75} sx={{ color: 'text.secondary', fontSize: '0.8125rem' }}>
          <Box component="span" sx={{ color: 'traffic.rx', fontWeight: 600 }}>
            — RX
          </Box>
          <Box component="span" sx={{ color: 'traffic.tx', fontWeight: 600 }}>
            — TX
          </Box>
        </Stack>
      }
    >
      <Stack direction="row" spacing={4} sx={{ mb: 2 }}>
        <Figure label="RX instantané" value={latest ? formatBps(latest.rx_bps) : '—'} color="traffic.rx" />
        <Figure label="TX instantané" value={latest ? formatBps(latest.tx_bps) : '—'} color="traffic.tx" />
      </Stack>

      {telemetry.length === 0 ? (
        <Typography variant="body2" sx={{ color: 'text.secondary', py: 6, textAlign: 'center' }}>
          En attente de télémétrie
        </Typography>
      ) : (
        <Box
          component="svg"
          viewBox={`0 0 ${VIEW_WIDTH} ${VIEW_HEIGHT}`}
          preserveAspectRatio="none"
          role="img"
          aria-label="Débit RX et TX sur la fenêtre de télémétrie"
          sx={{ width: '100%', height: 170, display: 'block' }}
        >
          <polyline
            points={curve(rx, max)}
            fill="none"
            strokeWidth="2.2"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
            style={{ stroke: theme.vars.palette.traffic.rx }}
          />
          <polyline
            points={curve(tx, max)}
            fill="none"
            strokeWidth="2.2"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
            style={{ stroke: theme.vars.palette.traffic.tx }}
          />
        </Box>
      )}
    </SectionCard>
  )
})
