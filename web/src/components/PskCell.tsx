import Box from '@mui/material/Box'
import Tooltip from '@mui/material/Tooltip'
import { formatSpan } from '../format'
import type { PeerPskView } from '../types'

/** Why a peer shows no PSK: the gateway holds none for it, so the cell says so. */
const NO_PSK = 'Aucun PSK négocié'

/** Why a blocked peer passes no traffic: it is not one without a PSK. */
const BLOCKED =
  'Aucun PSK utilisable : clé que personne ne détient, ou clé négociée au plafond non retirée (trafic coupé).'

/** The percentage of a ceiling that has been used, or `null` when either side is unmeasured. */
function share(used: number | null, limit: number | null): number | null {
  if (used === null || limit === null || limit === 0) return null
  return Math.round((used / limit) * 100)
}

/**
 * A peer's PSK slot: its generation and age once negotiated, `Statique` for an
 * operator-set key, and a dash otherwise. The key itself is never shown.
 *
 * The tooltip gives how far the PSK has run towards its two ceilings, lifetime
 * and bytes, and only when both are known: a half-measured ceiling is not shown.
 */
export function PskCell({ psk, blocked }: { psk: PeerPskView | null | undefined; blocked?: boolean }) {
  if (blocked) {
    return (
      <Tooltip title={BLOCKED}>
        <Box component="span" sx={{ color: 'warning.main', fontWeight: 600 }}>
          Bloqué
        </Box>
      </Tooltip>
    )
  }
  if (psk?.slot === 'committed') {
    const text =
      psk.age_seconds === null ? `g${psk.generation}` : `g${psk.generation} · ${formatSpan(psk.age_seconds)}`
    const lifetime = share(psk.age_seconds, psk.lifetime_seconds)
    const volume = share(psk.bytes_carried, psk.byte_limit)
    if (lifetime === null || volume === null) return <span>{text}</span>
    return (
      <Tooltip title={`Durée de vie ${lifetime} % · volume ${volume} %`}>
        <Box component="span">{text}</Box>
      </Tooltip>
    )
  }
  if (psk?.slot === 'static') return <span>Statique</span>
  return (
    <Tooltip title={NO_PSK}>
      <Box component="span" sx={{ color: 'text.disabled' }}>
        —
      </Box>
    </Tooltip>
  )
}
