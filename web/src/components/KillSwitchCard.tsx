import Box from '@mui/material/Box'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { Lock, LockOpen } from 'lucide-react'
import { TUNNEL_STATE, toneColors } from '../state'
import { CARD_RADIUS } from '../theme'
import type { TunnelState } from '../types'

/**
 * The kill-switch, shown as what it is: a consequence, not a setting.
 *
 * Its tone follows the tunnel state rather than a red/green binary. Painting
 * "engaged" red across the board read as a fault even when the gateway was
 * simply stopped, and left no way to tell a deliberate shutdown from a
 * fail-closed after an error — the one distinction that decides whether
 * anybody needs to be woken up.
 *
 * Without the firewall there is no kill-switch, whatever the state: the card
 * says so instead of deducing one from the tunnel.
 */
export function KillSwitchCard({ state, enforced }: { state: TunnelState; enforced: boolean }) {
  const semantics = TUNNEL_STATE[state]
  const tone = toneColors(enforced ? semantics.tone : 'failed')
  const engaged = enforced && semantics.killSwitchEngaged

  return (
    <Paper
      sx={{
        position: 'relative',
        overflow: 'hidden',
        borderRadius: `${CARD_RADIUS}px`,
        bgcolor: 'surfaceContainer.low',
        border: '1px solid',
        borderColor: 'divider',
        boxShadow: 'var(--mui-palette-cardShadow)',
        px: 3,
        py: 2.5,
        '&::before': {
          content: '""',
          position: 'absolute',
          insetBlock: 0,
          left: 0,
          width: '4px',
          bgcolor: tone.main,
        },
      }}
    >
      <Stack direction="row" spacing={2.5} sx={{ alignItems: 'center', pl: 1 }}>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            width: 46,
            height: 46,
            borderRadius: '12px',
            flexShrink: 0,
            bgcolor: tone.container,
            color: tone.main,
          }}
        >
          {engaged ? <Lock size={23} strokeWidth={2} /> : <LockOpen size={23} strokeWidth={2} />}
        </Box>
        <Box sx={{ minWidth: 0 }}>
          <Typography variant="h4">
            {!enforced
              ? 'Pare-feu non appliqué'
              : engaged
                ? 'Kill-switch engagé'
                : 'Kill-switch levé'}
          </Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>
            {!enforced
              ? 'Helios ne bloque ni ne filtre aucun trafic.'
              : !engaged
                ? 'Trafic LAN autorisé à travers l’interface WireGuard.'
                : state === 'captive_portal'
                  ? 'HTTP/HTTPS limité à la passerelle du portail captif.'
                  : 'Trafic LAN bloqué. Seuls WireGuard et les exceptions d’administration passent.'}
          </Typography>
        </Box>
      </Stack>
    </Paper>
  )
}
