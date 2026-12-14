import Box from '@mui/material/Box'
import { useTheme } from '@mui/material/styles'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { memo, useMemo } from 'react'
import { SectionCard } from '../components/SectionCard'
import { formatBps, formatBytes } from '../format'
import { MAX_TELEMETRY } from '../hooks/useHelios'
import { MONO_FONT } from '../theme'
import type { ThroughputView, TelemetrySample } from '../types'

const VIEW_WIDTH = 600
const VIEW_HEIGHT = 130
const PADDING = 3

/** A day of per-minute samples: the window is titled « 24 h » from this many minutes on. */
const DAY_MINUTES = 1_440

/**
 * A gap longer than this between two samples cuts the curve: the minutes in
 * between had no traffic sample, and a line across them would invent one.
 */
const MAX_GAP_SECONDS = 120

interface Props {
  telemetry: TelemetrySample[]
  /** The gateway's per-minute history, `null` until it has been read. */
  throughput: ThroughputView | null
}

interface Curves {
  rx: string[]
  tx: string[]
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

function telemetryCurves(telemetry: TelemetrySample[]): Curves {
  if (telemetry.length === 0) return { rx: [], tx: [] }
  const rx = telemetry.map(sample => sample.rx_bps)
  const tx = telemetry.map(sample => sample.tx_bps)
  const max = Math.max(1, ...rx, ...tx)
  return { rx: [curve(rx, max)], tx: [curve(tx, max)] }
}

/** One minute of a history, in bit/s, by direction. */
interface Sample {
  minute: number
  rx: number
  tx: number
}

/**
 * The history as one polyline per continuous run of minutes, in bit/s. A
 * minute of `bytes` carried is `bytes * 8 / 60` bit/s on average. Points are
 * expected in ascending `minute_unix`, as the gateway serves them.
 */
function historyCurves(view: ThroughputView): Curves {
  const { points } = view
  if (points.length === 0) return { rx: [], tx: [] }

  const first = points[0].minute_unix
  const last = points[points.length - 1].minute_unix
  const span = Math.max(last - first, 1)
  const x = (minute: number) => PADDING + ((minute - first) / span) * (VIEW_WIDTH - PADDING * 2)
  const bps = (bytes: number) => (bytes * 8) / 60
  const max = Math.max(1, ...points.map(p => bps(p.rx_bytes)), ...points.map(p => bps(p.tx_bytes)))
  const y = (value: number) => VIEW_HEIGHT - PADDING - (value / max) * (VIEW_HEIGHT - PADDING * 2)

  const runs: Sample[][] = []
  let run: Sample[] = []
  let previous: number | null = null
  for (const point of points) {
    if (previous !== null && point.minute_unix - previous > MAX_GAP_SECONDS) {
      runs.push(run)
      run = []
    }
    run.push({ minute: point.minute_unix, rx: bps(point.rx_bytes), tx: bps(point.tx_bytes) })
    previous = point.minute_unix
  }
  runs.push(run)

  // A run of one minute has no segment to join. It is drawn as a flat stroke
  // one minute long, so a lone sample after a gap stays visible.
  const line = (run: Sample[], pick: 'rx' | 'tx') => {
    const drawn = run.length === 1 ? [run[0], { ...run[0], minute: run[0].minute + 60 }] : run
    return drawn.map(p => `${x(p.minute).toFixed(1)},${y(p[pick]).toFixed(1)}`).join(' ')
  }
  return { rx: runs.map(r => line(r, 'rx')), tx: runs.map(r => line(r, 'tx')) }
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

/** The span the history covers, in minutes, counting the first and the last minute. */
function spanMinutes(view: ThroughputView): number {
  if (view.points.length === 0) return 0
  const first = view.points[0].minute_unix
  const last = view.points[view.points.length - 1].minute_unix
  return Math.floor((last - first) / 60) + 1
}

/**
 * Curves of RX and TX, the figures beside them, and the cumulated counters once
 * the gateway's history is read. Without it the card keeps the window of the
 * telemetry the page has received since it opened.
 */
export const ThroughputCard = memo(function ThroughputCard({ telemetry, throughput }: Props) {
  const theme = useTheme()
  const latest = telemetry.at(-1) ?? null
  // One minute is not a curve, nor a total worth reading: until the history
  // holds two, the card reads as if the gateway had not answered.
  const history = throughput && throughput.points.length >= 2 ? throughput : null

  // Memoised on the history object: the curves are built once per read, not
  // on every tick of the page.
  const fromHistory = useMemo(() => (history ? historyCurves(history) : null), [history])
  const curves = fromHistory ?? telemetryCurves(telemetry)

  const title = history
    ? spanMinutes(history) >= DAY_MINUTES
      ? 'Débit · 24 h'
      : 'Débit · depuis le démarrage'
    : telemetry.length < MAX_TELEMETRY
      ? 'Débit · depuis l’ouverture'
      : 'Débit · dernière heure'
  const ariaLabel = history
    ? spanMinutes(history) >= DAY_MINUTES
      ? 'Débit RX et TX sur les dernières 24 h'
      : 'Débit RX et TX depuis le démarrage'
    : 'Débit RX et TX sur la fenêtre de télémétrie'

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

      {history && (
        <Stack direction="row" spacing={2} sx={{ alignItems: 'baseline', mb: 2 }}>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Cumul
          </Typography>
          <Box component="span" sx={{ fontFamily: MONO_FONT, color: 'traffic.rx', fontWeight: 600 }}>
            RX {formatBytes(history.rx_bytes_total)}
          </Box>
          <Box component="span" sx={{ fontFamily: MONO_FONT, color: 'traffic.tx', fontWeight: 600 }}>
            TX {formatBytes(history.tx_bytes_total)}
          </Box>
        </Stack>
      )}

      {curves.rx.length === 0 ? (
        <Typography variant="body2" sx={{ color: 'text.secondary', py: 6, textAlign: 'center' }}>
          En attente de télémétrie
        </Typography>
      ) : (
        <Box
          component="svg"
          viewBox={`0 0 ${VIEW_WIDTH} ${VIEW_HEIGHT}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={ariaLabel}
          sx={{ width: '100%', height: 170, display: 'block' }}
        >
          {curves.rx.map((points, index) => (
            <polyline
              key={`rx-${index}`}
              points={points}
              fill="none"
              strokeWidth="2.2"
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
              style={{ stroke: theme.vars.palette.traffic.rx }}
            />
          ))}
          {curves.tx.map((points, index) => (
            <polyline
              key={`tx-${index}`}
              points={points}
              fill="none"
              strokeWidth="2.2"
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
              style={{ stroke: theme.vars.palette.traffic.tx }}
            />
          ))}
        </Box>
      )}
    </SectionCard>
  )
})
