import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import FormControlLabel from '@mui/material/FormControlLabel'
import IconButton from '@mui/material/IconButton'
import Stack from '@mui/material/Stack'
import Switch from '@mui/material/Switch'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { ArrowDownRight, ArrowUpRight, Plus, ShieldAlert, Trash2, UserRound, Wifi } from 'lucide-react'
import { useState } from 'react'
import { admitPeer, revokePeer } from '../api'
import { KnownLimit } from '../components/KnownLimit'
import { Metric } from '../components/Metric'
import { PskCell } from '../components/PskCell'
import { SectionCard } from '../components/SectionCard'
import { formatAge, formatBytes, shortKey } from '../format'
import { describeIpv6 } from '../ipv6'
import { isConnected } from '../overview/checks'
import { MONO_FONT } from '../theme'
import type { PeerSummary, ProtectionMode, Status } from '../types'

/**
 * Who is connected, and what it took to let them in.
 *
 * This is the screen the console exists for, and until now it did not exist:
 * peers were listed from the configuration file, with no way to tell a client
 * that handshaked a minute ago from one that has been gone for a week, and no
 * way to admit or remove one without an SSH session and `helios`.
 */

/**
 * How a negotiation floor reads on screen.
 *
 * The floor is not the mode in use — the gateway keeps none — it is what this
 * peer can no longer fall back below. Saying "ML-KEM-1024" alone would suggest
 * an observed state, so the label says "plancher".
 */
const FLOOR: Record<ProtectionMode, { label: string; hint: string; bg: string; fg: string }> = {
  static_psk: {
    label: 'PSK statique',
    hint: 'Ce pair utilise un PSK statique : il ne tourne pas. Seule une édition locale de network.toml change ce plancher.',
    bg: 'warning.container',
    fg: 'warning.onContainer',
  },
  ml_kem: {
    label: 'ML-KEM-1024',
    hint: 'Seule une négociation ML-KEM est acceptée. Seule une édition locale de network.toml peut redescendre ce plancher.',
    bg: 'tertiary.container',
    fg: 'tertiary.onContainer',
  },
}

/** A plain WireGuard peer: no PQ identity, so no negotiation and no floor. */
const PLAIN_WIREGUARD = {
  label: 'WireGuard',
  hint: 'Pair WireGuard ordinaire : aucune négociation de clé avant le tunnel, donc aucun PSK. Il n’a pas d’identité PQ.',
  bg: 'transparent',
  fg: 'text.secondary',
}

/** Shown on hover of an IPv6 VIP, depending on whether the gateway routes it. */
const VIP_V6_ROUTED = 'VIP IPv6 du client, dans ses AllowedIPs.'
const VIP_V6_NOT_ROUTED =
  'IPv6 indisponible sur la passerelle : cette VIP n’est pas dans les AllowedIPs du client, son trafic IPv6 est jeté.'

function PeerRow({
  peer,
  staleAfter,
  ipv6Routed,
  onRevoke,
}: {
  peer: PeerSummary
  staleAfter: number
  /** Whether the gateway's IPv6 tunnel is installed — the VIP is only routed then. */
  ipv6Routed: boolean
  onRevoke: (peer: PeerSummary) => void
}) {
  const online = isConnected(peer, staleAfter)
  const floor = peer.minimum_key_negotiation_mode
    ? FLOOR[peer.minimum_key_negotiation_mode]
    : PLAIN_WIREGUARD

  return (
    <Box
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '2fr 1.4fr 1.5fr 0.8fr 1.3fr auto' },
        alignItems: 'center',
        gap: 2,
        px: 2.5,
        py: 1.75,
        borderTop: '1px solid',
        borderColor: 'divider',
        '&:hover': { bgcolor: 'surfaceContainer.main' },
      }}
    >
      <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', minWidth: 0 }}>
        <Box
          sx={{
            width: 8,
            height: 8,
            borderRadius: '50%',
            flexShrink: 0,
            bgcolor: online ? 'state.up.main' : 'state.down.main',
          }}
        />
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
            <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>
              {peer.name}
            </Typography>
            {peer.admin && (
              <Chip
                size="small"
                label="admin"
                sx={{ bgcolor: 'primary.container', color: 'primary.onContainer' }}
              />
            )}
          </Stack>
          <Tooltip title={peer.public_key}>
            <Typography
              sx={{ fontFamily: MONO_FONT, fontSize: '0.6875rem', color: 'text.disabled' }}
            >
              {shortKey(peer.public_key)}
            </Typography>
          </Tooltip>
        </Box>
      </Stack>

      <Box sx={{ minWidth: 0 }}>
        <Typography sx={{ fontFamily: MONO_FONT, fontSize: '0.8125rem' }} noWrap>
          {peer.address}
        </Typography>
        {/* An IPv6 VIP or a `[v6]:port` endpoint is wider than this column:
            it wraps, like DataRow's long values, rather than losing its tail
            to an ellipsis — the tail is what tells two addresses apart. */}
        {peer.address_v6 && (
          <Tooltip title={ipv6Routed ? VIP_V6_ROUTED : VIP_V6_NOT_ROUTED}>
            <Typography
              sx={{
                fontFamily: MONO_FONT,
                fontSize: '0.8125rem',
                color: ipv6Routed ? 'text.primary' : 'text.disabled',
                wordBreak: 'break-all',
              }}
            >
              {peer.address_v6}
            </Typography>
          </Tooltip>
        )}
        <Typography
          sx={{
            fontFamily: MONO_FONT,
            fontSize: '0.6875rem',
            color: 'text.disabled',
            wordBreak: 'break-all',
          }}
        >
          {peer.endpoint ?? 'endpoint inconnu'}
        </Typography>
      </Box>

      <Box>
        <Typography
          variant="body2"
          sx={{ color: online ? 'state.up.main' : 'text.secondary', fontWeight: online ? 600 : 400 }}
        >
          {formatAge(peer.last_handshake_age_seconds)}
        </Typography>
        <Typography variant="caption" sx={{ color: 'text.disabled' }}>
          {online ? 'en ligne' : 'dernier handshake'}
        </Typography>
      </Box>

      <PskCell psk={peer.psk} blocked={peer.psk_blocked} />

      <Stack spacing={0.25}>
        <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center', color: 'traffic.rx' }}>
          <ArrowDownRight size={13} strokeWidth={2.2} />
          <Typography sx={{ fontFamily: MONO_FONT, fontSize: '0.75rem', color: 'traffic.rx' }}>
            {formatBytes(peer.rx_bytes)}
          </Typography>
        </Stack>
        <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center', color: 'traffic.tx' }}>
          <ArrowUpRight size={13} strokeWidth={2.2} />
          <Typography sx={{ fontFamily: MONO_FONT, fontSize: '0.75rem', color: 'traffic.tx' }}>
            {formatBytes(peer.tx_bytes)}
          </Typography>
        </Stack>
      </Stack>

      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', justifySelf: 'end' }}>
        <Tooltip title={floor.hint}>
          <Chip
            size="small"
            label={floor.label}
            sx={{
              bgcolor: floor.bg,
              color: floor.fg,
              border: floor.bg === 'transparent' ? '1px solid' : 'none',
              borderColor: 'divider',
              fontFamily: MONO_FONT,
            }}
          />
        </Tooltip>
        <Tooltip title={`Révoquer ${peer.name}`}>
          <IconButton
            size="small"
            onClick={() => onRevoke(peer)}
            aria-label={`Révoquer ${peer.name}`}
            sx={{ color: 'text.disabled', '&:hover': { color: 'error.main' } }}
          >
            <Trash2 size={16} strokeWidth={1.9} />
          </IconButton>
        </Tooltip>
      </Stack>
    </Box>
  )
}

function AdmitDialog({
  open,
  onClose,
  onAdmitted,
}: {
  open: boolean
  onClose: () => void
  onAdmitted: (peer: PeerSummary) => void
}) {
  const [name, setName] = useState('')
  const [publicKey, setPublicKey] = useState('')
  const [tlsFingerprint, setTlsFingerprint] = useState('')
  const [pqFingerprint, setPqFingerprint] = useState('')
  const [admin, setAdmin] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reset = () => {
    setName('')
    setPublicKey('')
    setTlsFingerprint('')
    setPqFingerprint('')
    setAdmin(false)
    setError(null)
  }

  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      const peer = await admitPeer({
        name: name.trim(),
        public_key: publicKey.trim(),
        admin,
        key_negotiation_certificate_sha256: tlsFingerprint.trim(),
        key_negotiation_pq_certificate_sha256: pqFingerprint.trim(),
      })
      onAdmitted(peer)
      reset()
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setBusy(false)
    }
  }

  const complete =
    name.trim().length > 0 &&
    publicKey.trim().length > 0 &&
    tlsFingerprint.trim().length > 0 &&
    pqFingerprint.trim().length > 0

  return (
    <Dialog open={open} onClose={busy ? undefined : onClose} fullWidth maxWidth="sm">
      <DialogTitle sx={{ pb: 1 }}>Admettre un client</DialogTitle>
      <DialogContent>
        <Stack spacing={2.5} sx={{ pt: 1 }}>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            La VIP est dérivée de la clé publique par la passerelle — elle ne se choisit pas et ne
            peut donc pas entrer en collision.
          </Typography>

          <TextField
            label="Nom"
            value={name}
            onChange={event => setName(event.target.value)}
            fullWidth
            autoFocus
            placeholder="portable-atelier"
            helperText="Unique sur la passerelle."
          />

          <TextField
            label="Clé publique WireGuard"
            value={publicKey}
            onChange={event => setPublicKey(event.target.value)}
            fullWidth
            placeholder="base64, 44 caractères"
            slotProps={{ input: { sx: { fontFamily: MONO_FONT, fontSize: '0.8125rem' } } }}
          />

          {/* Both fingerprints, both required: the admission layer refuses a
              peer that carries only one of the two identities, and the floor
              it lands on is `ml_kem` unconditionally. A dialog that sent the
              PQ one alone could only ever be refused. */}
          <TextField
            label="Empreinte du certificat TLS du client"
            value={tlsFingerprint}
            onChange={event => setTlsFingerprint(event.target.value)}
            fullWidth
            placeholder="SHA-256, 64 caractères hexadécimaux"
            slotProps={{ input: { sx: { fontFamily: MONO_FONT, fontSize: '0.8125rem' } } }}
          />

          <TextField
            label="Empreinte du certificat PQ du client"
            value={pqFingerprint}
            onChange={event => setPqFingerprint(event.target.value)}
            fullWidth
            placeholder="SHA-256, 64 caractères hexadécimaux"
            slotProps={{ input: { sx: { fontFamily: MONO_FONT, fontSize: '0.8125rem' } } }}
          />

          <FormControlLabel
            control={<Switch checked={admin} onChange={event => setAdmin(event.target.checked)} />}
            label={
              <Box>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Accès d’administration
                </Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                  Autorise ce client à modifier la configuration et à installer des mises à jour.
                </Typography>
              </Box>
            }
          />

          {error && (
            <KnownLimit register="danger" title="Admission refusée">
              {error}
            </KnownLimit>
          )}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2.5 }}>
        <Button color="inherit" onClick={onClose} disabled={busy} sx={{ color: 'text.secondary' }}>
          Annuler
        </Button>
        <Button variant="contained" onClick={() => void submit()} disabled={!complete || busy}>
          {busy ? 'Admission…' : 'Admettre'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

function RevokeDialog({
  peer,
  onClose,
  onRevoked,
}: {
  peer: PeerSummary | null
  onClose: () => void
  onRevoked: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [warning, setWarning] = useState<string | null>(null)

  // The warning belongs to the peer just revoked: closing clears it.
  const close = () => {
    setWarning(null)
    onClose()
  }

  const submit = async () => {
    if (!peer) return
    setBusy(true)
    setError(null)
    try {
      const removed = await revokePeer(peer.name)
      onRevoked()
      if (removed.warning) setWarning(removed.warning)
      else close()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={peer !== null} onClose={busy ? undefined : close} fullWidth maxWidth="xs">
      <DialogTitle sx={{ pb: 1 }}>Révoquer {peer?.name} ?</DialogTitle>
      <DialogContent>
        <Stack spacing={2}>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Ce client perdra l’accès à son prochain handshake. Ce n’est pas une révocation
            cryptographique : il n’existe pas de liste de révocation, et le pair reste hors ligne
            simplement parce que la passerelle ne le connaît plus.
          </Typography>
          {error && (
            <KnownLimit register="danger" title="Révocation refusée">
              {error}
            </KnownLimit>
          )}
          {warning && (
            <KnownLimit register="danger" title="Retiré, à vérifier">
              {warning}
            </KnownLimit>
          )}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2.5 }}>
        {warning ? (
          <Button variant="contained" onClick={close}>
            Fermer
          </Button>
        ) : (
          <>
            <Button color="inherit" onClick={close} disabled={busy} sx={{ color: 'text.secondary' }}>
              Annuler
            </Button>
            <Button variant="contained" color="error" onClick={() => void submit()} disabled={busy}>
              {busy ? 'Révocation…' : 'Révoquer'}
            </Button>
          </>
        )}
      </DialogActions>
    </Dialog>
  )
}

interface Props {
  status: Status | null
  /** Re-reads the daemon after a mutation. */
  refresh: () => Promise<unknown>
  /** Opened from the header's "Admettre" button. */
  admitOpen: boolean
  onAdmitOpenChange: (open: boolean) => void
}

export function ClientsView({ status, refresh, admitOpen, onAdmitOpenChange }: Props) {
  const [revoking, setRevoking] = useState<PeerSummary | null>(null)
  const peers = status?.peers ?? []
  const staleAfter = status?.handshake_stale_after_seconds ?? 150
  const online = peers.filter(peer => isConnected(peer, staleAfter)).length
  const plain = peers.filter(peer => peer.minimum_key_negotiation_mode === null).length
  const ipv6Routed = describeIpv6(status?.ipv6).kind === 'installed'

  return (
    <Stack spacing={2.5}>
      {status?.static_psk_table_unread && (
        <Alert severity="warning">
          Table des PSK statiques non lue : les pairs sans PSK sont bloqués. Réparer la table puis
          redémarrer heliosd.
        </Alert>
      )}
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: { xs: 'repeat(2, 1fr)', md: 'repeat(4, 1fr)' },
        }}
      >
        <Metric label="Admis" value={String(peers.length)} icon={UserRound} />
        <Metric
          label="En ligne"
          value={String(online)}
          icon={Wifi}
          accent={online > 0 ? 'state.up.main' : undefined}
          hint={`Handshake jugé frais par la passerelle (seuil de ${staleAfter} s), le jugement qui décide de la levée du kill-switch.`}
        />
        <Metric
          label="Trafic reçu"
          icon={ArrowDownRight}
          value={formatBytes(peers.reduce((total, peer) => total + (peer.rx_bytes ?? 0), 0))}
        />
        <Metric
          label="WireGuard simple"
          value={String(plain)}
          icon={ShieldAlert}
          hint="Pairs sans négociation de clé : ni plancher ni PSK. Ils ne sont pas admis avec une identité PQ."
        />
      </Box>

      <SectionCard
        title={`Clients admis (${peers.length})`}
        icon={UserRound}
        action={
          <Button
            variant="contained"
            size="small"
            startIcon={<Plus size={16} />}
            onClick={() => onAdmitOpenChange(true)}
          >
            Admettre
          </Button>
        }
        disableContentPadding
      >
        {peers.length === 0 ? (
          <Box sx={{ px: 2.5, py: 5, textAlign: 'center', borderTop: '1px solid', borderColor: 'divider' }}>
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              Aucun client admis. Ajoutez-en un pour qu’il puisse monter un tunnel.
            </Typography>
          </Box>
        ) : (
          peers.map(peer => (
            <PeerRow
              key={peer.public_key}
              peer={peer}
              staleAfter={staleAfter}
              ipv6Routed={ipv6Routed}
              onRevoke={setRevoking}
            />
          ))
        )}
      </SectionCard>

      <AdmitDialog
        open={admitOpen}
        onClose={() => onAdmitOpenChange(false)}
        onAdmitted={() => void refresh()}
      />
      <RevokeDialog
        peer={revoking}
        onClose={() => setRevoking(null)}
        onRevoked={() => void refresh()}
      />
    </Stack>
  )
}
