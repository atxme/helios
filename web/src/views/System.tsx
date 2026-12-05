import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import LinearProgress from '@mui/material/LinearProgress'
import Skeleton from '@mui/material/Skeleton'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import { CheckCircle2, FileJson, HardDrive, ScrollText, Settings2, Upload } from 'lucide-react'
import { useEffect, useState } from 'react'
import { activateUpdate, fetchUpdateStatus, stageUpdate, uploadUpdateBinary } from '../api'
import { DataRow } from '../components/DataRow'
import { HealthPanel } from '../components/HealthPanel'
import { EventLog } from '../components/EventLog'
import type { TimestampedEvent } from '../components/EventLog'
import { KnownLimit } from '../components/KnownLimit'
import { SectionCard } from '../components/SectionCard'
import type { FinalizedRelease, Status, UpdateStatus } from '../types'
import { MONO_FONT } from '../theme'

/**
 * The box and the daemon: its health, its configuration, the signed update
 * flow, and the full event log.
 *
 * What the tunnel lets through lives in Réseau, and the certificates in PKI.
 */

function FilePicker({
  label,
  accept,
  file,
  icon: Icon,
  onPick,
}: {
  label: string
  accept?: string
  file: File | null
  icon: typeof FileJson
  onPick: (file: File | null) => void
}) {
  return (
    <Stack spacing={0.75}>
      <Typography variant="overline" sx={{ color: 'text.secondary' }}>
        {label}
      </Typography>
      <Button
        component="label"
        variant="outlined"
        color="inherit"
        startIcon={<Icon size={16} />}
        sx={{ justifyContent: 'flex-start', color: 'text.primary' }}
      >
        {file ? file.name : 'Choisir un fichier…'}
        <input type="file" accept={accept} hidden onChange={e => onPick(e.target.files?.[0] ?? null)} />
      </Button>
    </Stack>
  )
}

function UpdatePanel() {
  const [status, setStatus] = useState<UpdateStatus | null>(null)
  const [manifestFile, setManifestFile] = useState<File | null>(null)
  const [binaryFile, setBinaryFile] = useState<File | null>(null)
  const [release, setRelease] = useState<FinalizedRelease | null>(null)
  const [confirmation, setConfirmation] = useState('')
  const [progress, setProgress] = useState(0)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const refresh = async () => {
    try {
      setStatus(await fetchUpdateStatus())
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    }
  }

  useEffect(() => {
    void refresh()
  }, [])

  const upload = async () => {
    if (!manifestFile || !binaryFile) return
    setBusy(true)
    setError(null)
    setMessage(null)
    setProgress(0)
    try {
      const manifest = JSON.parse(await manifestFile.text()) as unknown
      const staged = await stageUpdate(manifest)
      const finalized = await uploadUpdateBinary(staged.release_sequence, binaryFile, (done, total) =>
        setProgress(Math.round((done / total) * 100)),
      )
      setRelease(finalized)
      setMessage('Signature, taille et SHA-256 vérifiés.')
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setBusy(false)
    }
  }

  const activate = async () => {
    if (!release) return
    setBusy(true)
    setError(null)
    try {
      await activateUpdate(release.release_sequence, confirmation)
      setMessage('Activation acceptée. Le tunnel se ferme puis se rétablit.')
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setBusy(false)
    }
  }

  const expected = release ? `INSTALLER ${release.release_sequence}` : ''

  return (
    <SectionCard
      title="Mise à jour"
      icon={Upload}
      accent="secondary.main"
    >
      <Stack spacing={2.5}>
        {status && (
          <Box>
            <DataRow label="Canal" value={status.channel} />
            <DataRow label="Version active" value={status.active_version ?? ''} />
            <DataRow
              label="Séquence"
              value={String(status.highest_confirmed_sequence)}
              hint="L’anti-rollback refuse toute release dont la séquence n’est pas strictement supérieure."
            />
          </Box>
        )}

        <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' } }}>
          <FilePicker
            label="Manifeste .release.json"
            accept="application/json,.json"
            file={manifestFile}
            icon={FileJson}
            onPick={setManifestFile}
          />
          <FilePicker label="Binaire heliosd" file={binaryFile} icon={HardDrive} onPick={setBinaryFile} />
        </Box>

        {busy && progress > 0 && <LinearProgress variant="determinate" value={progress} />}

        <Button
          variant="contained"
          disabled={busy || !manifestFile || !binaryFile}
          onClick={() => void upload()}
          sx={{ alignSelf: 'flex-start' }}
        >
          Vérifier et stager
        </Button>

        {release && (
          <Stack spacing={2} sx={{ pt: 1, borderTop: '1px solid', borderColor: 'divider' }}>
            <Box>
              <DataRow label="Version" value={release.version} />
              <DataRow label="SHA-256" value={release.sha256} wrap />
            </Box>
            <KnownLimit register="caution" title="L’activation coupe le tunnel">
              Tous les clients perdent leur session le temps du redémarrage, et les PSK négociés sont
              libérés.
            </KnownLimit>
            <TextField
              label={`Saisir « ${expected} »`}
              value={confirmation}
              onChange={e => setConfirmation(e.target.value)}
              fullWidth
              slotProps={{ input: { sx: { fontFamily: MONO_FONT } } }}
            />
            <Button
              variant="contained"
              color="error"
              disabled={busy || confirmation !== expected}
              onClick={() => void activate()}
              sx={{ alignSelf: 'flex-start' }}
            >
              Activer et redémarrer
            </Button>
          </Stack>
        )}

        {message && (
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center', color: 'state.up.main' }}>
            <CheckCircle2 size={17} strokeWidth={2} />
            <Typography variant="body2" sx={{ color: 'inherit' }}>
              {message}
            </Typography>
          </Stack>
        )}
        {error && (
          <KnownLimit register="danger" title="Refusé">
            {error}
          </KnownLimit>
        )}
      </Stack>
    </SectionCard>
  )
}

interface Props {
  status: Status | null
  events: TimestampedEvent[]
}

export function SystemView({ status, events }: Props) {
  return (
    <Stack spacing={2.5}>
      <HealthPanel />

      <SectionCard title="Configuration" icon={Settings2}>
        {status ? (
          <Box>
            {/* No icons: five identical glyphs down a column label nothing. */}
            <DataRow label="Interface" value={status.wg_iface} />
            <DataRow
              label="MSS clamp"
              value={status.mss_clamp === null ? '' : `${status.mss_clamp} octets`}
              hint="Découvert par PMTUD et appliqué au trafic sortant du tunnel."
            />
            <DataRow label="Site-à-site" value={status.wg_peers.join(', ')} />
            <DataRow label="Portail captif" value={status.captive_portal_gateway ?? ''} />
            <DataRow label="Version" value={status.version} />
          </Box>
        ) : (
          <Skeleton variant="rounded" height={180} />
        )}
      </SectionCard>

      <UpdatePanel />

      <SectionCard title="Journal complet" icon={ScrollText} disableContentPadding>
        <EventLog events={events} maxHeight={420} />
      </SectionCard>
    </Stack>
  )
}
