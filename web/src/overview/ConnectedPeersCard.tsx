import Box from '@mui/material/Box'
import ButtonBase from '@mui/material/ButtonBase'
import Stack from '@mui/material/Stack'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { memo, useMemo } from 'react'
import { SectionCard } from '../components/SectionCard'
import type { NavId } from '../navigation'
import { formatAge, formatBytes } from '../format'
import { MONO_FONT } from '../theme'
import type { PeerSummary } from '../types'
import { isConnected } from './checks'

interface Props {
  peers: PeerSummary[]
  staleAfterSeconds: number
  onNavigate: (id: NavId) => void
}

function modeLabel(peer: PeerSummary): string {
  if (peer.minimum_key_negotiation_mode === 'ml_kem') return 'ML-KEM'
  if (peer.minimum_key_negotiation_mode === 'static_psk') return 'PSK statique'
  return 'WireGuard'
}

const PeerRow = memo(function PeerRow({ peer }: { peer: PeerSummary }) {
  const pq = peer.minimum_key_negotiation_mode === 'ml_kem'
  return (
    <TableRow>
      <TableCell sx={{ fontWeight: 600 }}>{peer.name}</TableCell>
      <TableCell sx={{ fontFamily: MONO_FONT }}>{peer.address}</TableCell>
      <TableCell sx={{ color: pq ? 'tertiary.main' : undefined, fontWeight: pq ? 600 : undefined }}>
        {modeLabel(peer)}
      </TableCell>
      <TableCell>
        <Tooltip title="Disponible avec la télémétrie PSK">
          <Box component="span" sx={{ color: 'text.disabled' }}>
            —
          </Box>
        </Tooltip>
      </TableCell>
      <TableCell sx={{ fontFamily: MONO_FONT, whiteSpace: 'nowrap' }}>
        <Box component="span" sx={{ color: 'traffic.rx' }}>
          {formatBytes(peer.rx_bytes)}
        </Box>
        {' / '}
        <Box component="span" sx={{ color: 'traffic.tx' }}>
          {formatBytes(peer.tx_bytes)}
        </Box>
      </TableCell>
      <TableCell sx={{ whiteSpace: 'nowrap' }}>
        {peer.last_handshake_age_seconds === null ? '—' : formatAge(peer.last_handshake_age_seconds)}
      </TableCell>
    </TableRow>
  )
})

/** The peers that have handshaked recently, with their negotiation floor and traffic. */
export function ConnectedPeersCard({ peers, staleAfterSeconds, onNavigate }: Props) {
  const connected = useMemo(
    () =>
      peers
        .filter(peer => isConnected(peer, staleAfterSeconds))
        .sort((a, b) => a.name.localeCompare(b.name, 'fr')),
    [peers, staleAfterSeconds],
  )

  return (
    <SectionCard
      title={`Pairs connectés · ${connected.length} / ${peers.length}`}
      action={
        <ButtonBase
          onClick={() => onNavigate('peers')}
          sx={{
            color: 'primary.main',
            fontWeight: 600,
            fontSize: '0.8125rem',
            '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'nav.accent', outlineOffset: -2 },
          }}
        >
          Tous les pairs
        </ButtonBase>
      }
      disableContentPadding
    >
      {peers.length === 0 ? (
        <Stack sx={{ px: 2.5, pb: 2.25 }}>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Aucun pair admis
          </Typography>
        </Stack>
      ) : connected.length === 0 ? (
        <Stack sx={{ px: 2.5, pb: 2.25 }}>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Aucun pair connecté
          </Typography>
        </Stack>
      ) : (
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Pair</TableCell>
                <TableCell>VIP</TableCell>
                <TableCell>Mode</TableCell>
                <TableCell>PSK</TableCell>
                <TableCell>RX / TX</TableCell>
                <TableCell>Handshake</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {connected.map(peer => (
                <PeerRow key={peer.public_key} peer={peer} />
              ))}
            </TableBody>
          </Table>
        </Box>
      )}
    </SectionCard>
  )
}
