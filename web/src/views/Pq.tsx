import Box from '@mui/material/Box'
import Stack from '@mui/material/Stack'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { Fingerprint, KeyRound, Wifi } from 'lucide-react'
import { useEffect, useState } from 'react'
import { fetchKeyNegotiation } from '../api'
import { DataRow } from '../components/DataRow'
import { PskCell } from '../components/PskCell'
import { SectionCard } from '../components/SectionCard'
import { formatAge, formatSpan } from '../format'
import { isConnected } from '../overview/checks'
import type { Check } from '../overview/checks'
import { MONO_FONT } from '../theme'
import type { KeyNegotiationView, PeerPskView, PeerSummary, ProtectionMode, Status } from '../types'

/**
 * The post-quantum side of the gateway: the negotiation service, and the
 * peers that carry a post-quantum identity.
 *
 * The service is read once, on mount: nothing here changes while the console
 * is open, and polling a 404 would only keep a disabled service in the logs.
 */

type Negotiation =
  | { kind: 'loading' }
  | { kind: 'ready'; view: KeyNegotiationView }
  | { kind: 'disabled' }
  | { kind: 'unavailable' }

function useKeyNegotiation(): Negotiation {
  const [negotiation, setNegotiation] = useState<Negotiation>({ kind: 'loading' })

  useEffect(() => {
    let mounted = true
    fetchKeyNegotiation()
      .then(view => {
        if (mounted) setNegotiation(view ? { kind: 'ready', view } : { kind: 'disabled' })
      })
      .catch(() => {
        if (mounted) setNegotiation({ kind: 'unavailable' })
      })
    return () => {
      mounted = false
    }
  }, [])

  return negotiation
}

const FLOOR_LABEL: Record<ProtectionMode, string> = {
  static_psk: 'PSK statique',
  ml_kem: 'ML-KEM-1024',
}

/** Why a peer's PSK columns are empty: the gateway holds no negotiated PSK for it. */
const NO_PSK = 'Aucun PSK négocié'

/** The generation column: `g<n>` for a negotiated PSK, `Statique` for an operator key. */
function pskGeneration(psk: PeerPskView | null | undefined): string | null {
  if (psk?.slot === 'committed') return `g${psk.generation}`
  if (psk?.slot === 'static') return 'Statique'
  return null
}

function NoPsk() {
  return (
    <Tooltip title={NO_PSK}>
      <Box component="span" sx={{ color: 'text.disabled' }}>
        —
      </Box>
    </Tooltip>
  )
}

function ServiceBody({
  negotiation,
  port,
}: {
  negotiation: Negotiation
  port: string | null
}) {
  if (negotiation.kind === 'loading') {
    return <Typography variant="body2" sx={{ color: 'text.secondary' }}>Chargement…</Typography>
  }

  if (negotiation.kind === 'disabled') {
    return (
      <Box>
        <DataRow icon={Wifi} label="Port" value={port} />
        <Typography variant="body2" sx={{ color: 'text.secondary', pt: 1.25 }}>
          Service de négociation désactivé
        </Typography>
      </Box>
    )
  }

  if (negotiation.kind === 'unavailable') {
    return (
      <Box>
        <DataRow icon={Wifi} label="Port" value={port} />
        <DataRow icon={KeyRound} label="Nom de serveur" value="Indisponible" />
        <DataRow icon={Fingerprint} label="Empreinte PQ" value="Indisponible" wrap />
      </Box>
    )
  }

  return (
    <Box>
      <DataRow icon={Wifi} label="Port" value={port} />
      <DataRow icon={KeyRound} label="Nom de serveur" value={negotiation.view.server_name} />
      <DataRow
        icon={Fingerprint}
        label="Empreinte PQ"
        value={negotiation.view.pq_certificate_sha256}
        wrap
      />
    </Box>
  )
}

function PqPeerRow({ peer, staleAfter }: { peer: PeerSummary; staleAfter: number }) {
  const online = isConnected(peer, staleAfter)
  const floor = peer.minimum_key_negotiation_mode
  const generation = pskGeneration(peer.psk)
  // A negotiated PSK whose age is not measured shows a plain dash: "no PSK" would be false here.
  const age =
    peer.psk?.slot === 'committed'
      ? peer.psk.age_seconds === null
        ? '—'
        : formatSpan(peer.psk.age_seconds)
      : null
  return (
    <TableRow>
      <TableCell sx={{ fontWeight: 600 }}>{peer.name}</TableCell>
      <TableCell sx={{ fontFamily: MONO_FONT }}>{floor ? FLOOR_LABEL[floor] : '—'}</TableCell>
      <TableCell sx={{ color: online ? 'state.up.main' : 'text.secondary', fontWeight: online ? 600 : undefined }}>
        {online ? 'Connecté' : 'Hors ligne'}
      </TableCell>
      <TableCell sx={{ whiteSpace: 'nowrap' }}>{formatAge(peer.last_handshake_age_seconds)}</TableCell>
      <TableCell sx={{ whiteSpace: 'nowrap' }}>
        {peer.psk_blocked ? <PskCell psk={null} blocked /> : (generation ?? <NoPsk />)}
      </TableCell>
      <TableCell sx={{ whiteSpace: 'nowrap' }}>
        {peer.psk_blocked ? <PskCell psk={null} blocked /> : (age ?? <NoPsk />)}
      </TableCell>
    </TableRow>
  )
}

export function PqView({ status, checks }: { status: Status | null; checks: Check[] }) {
  const negotiation = useKeyNegotiation()
  // The rotation row is the control of the overview, read here rather than recomputed.
  const rotation = checks.find(check => check.id === 'rotation')?.value ?? 'Indisponible'
  const staleAfter = status?.handshake_stale_after_seconds ?? 150
  const pqPeers = (status?.peers ?? []).filter(peer => peer.minimum_key_negotiation_mode !== null)
  const port =
    status === null ? null : status.key_negotiation_port ? `UDP ${status.key_negotiation_port}` : 'Désactivé'

  return (
    <Stack spacing={2.5}>
      <Box sx={{ display: 'grid', gap: 2.5, gridTemplateColumns: { xs: '1fr', lg: '1fr 1fr' } }}>
        <SectionCard title="Service" icon={Wifi} accent="tertiary.main">
          <Stack>
            <ServiceBody negotiation={negotiation} port={port} />
            <DataRow label="Rotation PSK" value={rotation} />
          </Stack>
        </SectionCard>

        <SectionCard title="Négociation post-quantique" icon={Fingerprint} accent="tertiary.main">
          <Box>
            <DataRow
              label="Authentification"
              value="ML-DSA-87"
              hint="Requête, réponse, confirmation et commit sont signés. TLS 1.3 mutuel reste le transport, il n’est plus l’ancre."
            />
            <DataRow
              label="Secret"
              value="ML-KEM-1024"
              hint="Orion génère la paire éphémère, Helios encapsule. Le PSK est posé sur le plan de données avant d’être annoncé."
            />
            <DataRow
              label="Plancher"
              value="monte seul"
              hint="Chaque négociation aboutie élève le plancher du pair. Aucun message réseau ne peut l’abaisser : seule une édition locale de network.toml le peut."
            />
          </Box>
        </SectionCard>
      </Box>

      <SectionCard
        title={`Pairs à identité PQ (${pqPeers.length})`}
        icon={KeyRound}
        accent="tertiary.main"
        disableContentPadding
      >
        {pqPeers.length === 0 ? (
          <Stack sx={{ px: 2.5, pb: 2.25 }}>
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              Aucun pair à identité post-quantique.
            </Typography>
          </Stack>
        ) : (
          <Box sx={{ overflowX: 'auto' }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Pair</TableCell>
                  <TableCell>Plancher</TableCell>
                  <TableCell>État</TableCell>
                  <TableCell>Handshake</TableCell>
                  <TableCell>Génération PSK</TableCell>
                  <TableCell>Âge PSK</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {pqPeers.map(peer => (
                  <PqPeerRow key={peer.public_key} peer={peer} staleAfter={staleAfter} />
                ))}
              </TableBody>
            </Table>
          </Box>
        )}
      </SectionCard>
    </Stack>
  )
}
