import { useEffect, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import TextField from '@mui/material/TextField'
import ToggleButton from '@mui/material/ToggleButton'
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup'
import Typography from '@mui/material/Typography'
import { MonitorSmartphone } from 'lucide-react'

import * as api from '../api'
import { fullAddress, rememberAddress, rememberedAddress, shortAddress } from '../gatewayAddress'
import type { CodeWait, OperatorStatus } from '../types'
import { OperatorCeremonyPanel } from './OperatorCeremony'

const NAME = /^[A-Za-z0-9._-]{1,64}$/
const ENDPOINT = /^\S+:\d{1,5}$/
/** Sixteen characters, however they are grouped. */
const CODE = /^([0-9A-Za-z][-\s]*){16}$/
/** Both devices may share one address at the door, which counts per minute. */
const POLL_MS = 5000

const ended = (status: OperatorStatus) =>
  status.gesture === 'done' || status.gesture === 'failed' || status.gesture === 'cancelled'

/**
 * « Ajouter un appareil » (ADR-010, ADR-011). Where the vault is: this PC with
 * one touch, or another device with a code and two touches. Elsewhere: the
 * address and the code shown by the operator.
 */
export function AddDevicePanel({
  allowed,
  onDocument,
  knownAddress = '',
}: {
  /** Whether this machine may keep a profile; the caller says why when not. */
  allowed: () => Promise<boolean>
  onDocument: (document: File) => Promise<void>
  /** A gateway address a profile of this machine already carries. */
  knownAddress?: string
}) {
  const [vault, setVault] = useState<boolean | null>(null)
  const [open, setOpen] = useState(false)
  const [other, setOther] = useState(false)
  const [name, setName] = useState('')
  const [endpoint, setEndpoint] = useState('')
  const [code, setCode] = useState('')
  const [status, setStatus] = useState<OperatorStatus | null>(null)
  const [shown, setShown] = useState<string | null>(null)
  const [wait, setWait] = useState<CodeWait | null>(null)
  const [joining, setJoining] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const [added, setAdded] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const delivered = useRef<string | null>(null)

  useEffect(() => {
    api
      .operatorOverview()
      .then((overview) => setVault(overview.exists))
      // No readable vault: this device can only join with a code.
      .catch(() => setVault(false))
    api
      .joiningState()
      .then((found) => found.state !== 'idle' && setJoining(true))
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    if (!status || ended(status)) return
    const timer = window.setTimeout(() => {
      api
        .operatorCeremonyStatus()
        .then((found) => {
          if (found && found.revision >= status.revision) setStatus({ ...found })
        })
        .catch((cause) => setError(String(cause)))
    }, 350)
    return () => window.clearTimeout(timer)
  }, [status])

  useEffect(() => {
    if (status?.gesture !== 'done' || delivered.current === status.session_id) return
    delivered.current = status.session_id
    void (async () => {
      try {
        const [artifact] = await api.operatorArtifacts()
        await api.dismissOperatorCeremony()
        setStatus(null)
        if (status.operation === 'open_code') {
          if (!artifact) throw new Error('aucun code reçu')
          setShown(artifact.contents)
          setWait(await api.deviceCodeState())
        } else if (other) {
          // The other device fetches its own document.
          setShown(null)
          setWait(null)
          setAdded(true)
        } else {
          if (!artifact) throw new Error('aucun profil reçu')
          await onDocument(new File([artifact.contents], artifact.file_name))
          setOpen(false)
        }
      } catch (cause) {
        setError(String(cause))
      }
    })()
  }, [status, other, onDocument])

  // The operator waits for the other device.
  useEffect(() => {
    if (!open || wait?.state !== 'waiting') return
    const timer = window.setTimeout(() => {
      api
        .deviceCodeState()
        .then(setWait)
        .catch((cause) => {
          setError(String(cause))
          setWait({ ...wait })
        })
    }, POLL_MS)
    return () => window.clearTimeout(timer)
  }, [open, wait])

  // The new device waits for its document.
  useEffect(() => {
    if (!joining) return
    const timer = window.setTimeout(() => {
      api
        .joiningState()
        .then(async (found) => {
          if (found.state === 'ready') {
            await api.leaveJoining()
            setJoining(false)
            setOpen(false)
            await onDocument(new File([found.document], `${name.trim() || 'profil'}.orion`))
          } else if (found.state === 'idle') {
            setJoining(false)
            setError('le code a expiré')
          } else {
            setAttempt((count) => count + 1)
          }
        })
        .catch((cause) => {
          setError(String(cause))
          setAttempt((count) => count + 1)
        })
    }, POLL_MS)
    return () => window.clearTimeout(timer)
  }, [joining, attempt, name, onDocument])

  const run = async (action: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (cause) {
      setError(String(cause))
    } finally {
      setBusy(false)
    }
  }

  const reset = () => {
    setShown(null)
    setWait(null)
    setAdded(false)
    setError(null)
  }

  const close = async () => {
    if (status) await api.dismissOperatorCeremony().catch(() => undefined)
    if (joining) await api.leaveJoining().catch(() => undefined)
    setStatus(null)
    setJoining(false)
    reset()
    setOpen(false)
  }

  const show = async () => {
    reset()
    setEndpoint((typed) => typed || shortAddress(rememberedAddress() || knownAddress))
    if (vault) {
      // A code still open is picked up where it was.
      const found = await api.deviceCodeState().catch(() => null)
      if (found && found.state !== 'closed') {
        setOther(true)
        setWait(found)
      }
    }
    setOpen(true)
  }

  if (vault === null) return null

  const label = vault ? 'Ajouter un appareil' : 'Ajouter ce PC'
  const joinForm = !vault
  const form = !status && !wait && !added && !joining
  const ready =
    ENDPOINT.test(fullAddress(endpoint)) &&
    ((!joinForm && other) || NAME.test(name.trim())) &&
    (!joinForm || CODE.test(code.trim()))

  const submit = () =>
    run(async () => {
      // Kept from the first time it is entered, not only once it worked.
      rememberAddress(fullAddress(endpoint))
      if (joinForm) {
        if (!(await allowed())) return
        await api.joinWithCode(fullAddress(endpoint), code.trim(), name.trim())
        setCode('')
        setJoining(true)
      } else if (other) {
        setStatus(await api.beginOpenCodeCeremony(fullAddress(endpoint)))
      } else {
        if (!(await allowed())) return
        setStatus(await api.beginAddDeviceCeremony(name.trim(), fullAddress(endpoint)))
      }
    })

  return (
    <>
      <Button
        size="small"
        variant="outlined"
        startIcon={<MonitorSmartphone size={15} aria-hidden />}
        onClick={() => void show()}
      >
        {label}
      </Button>
      <Dialog open={open} fullWidth maxWidth="xs" aria-labelledby="add-device-title">
        <DialogTitle id="add-device-title">{label}</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {status && <OperatorCeremonyPanel status={status} onStatus={setStatus} />}
          {form && vault && (
            <ToggleButtonGroup
              size="small"
              exclusive
              fullWidth
              value={other ? 'other' : 'this'}
              onChange={(_, value) => value && setOther(value === 'other')}
            >
              <ToggleButton value="this">Ce PC</ToggleButton>
              <ToggleButton value="other">Un autre appareil</ToggleButton>
            </ToggleButtonGroup>
          )}
          {form && (joinForm || !other) && (
            <TextField
              size="small"
              margin="dense"
              label="Nom de ce PC"
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          )}
          {form && (
            <TextField
              size="small"
              margin="dense"
              label="Adresse de la gateway"
              placeholder="203.0.113.7"
              value={endpoint}
              onChange={(event) => setEndpoint(event.target.value)}
              slotProps={{ htmlInput: { spellCheck: false, autoComplete: 'off' } }}
            />
          )}
          {form && joinForm && (
            <TextField
              size="small"
              label="Code"
              value={code}
              onChange={(event) => setCode(event.target.value)}
              slotProps={{ htmlInput: { spellCheck: false, autoComplete: 'off' } }}
            />
          )}
          {shown && !status && !added && (
            <Typography variant="h5" component="p" align="center" sx={{ fontFamily: 'monospace' }}>
              {shown}
            </Typography>
          )}
          {!status && (wait?.state === 'waiting' || joining) && (
            <CircularProgress
              size={28}
              sx={{ alignSelf: 'center' }}
              aria-label={joining ? 'En attente d’autorisation' : 'En attente de l’appareil'}
            />
          )}
          {!status && wait?.state === 'asked' && (
            <Typography align="center">« {wait.name} »</Typography>
          )}
          {wait?.state === 'exposed' && (
            <Alert severity="error">Deux appareils ont utilisé ce code : il est annulé.</Alert>
          )}
          {wait?.state === 'closed' && !added && (
            <Alert severity="error">Le code a expiré.</Alert>
          )}
          {added && <Alert severity="success">Appareil ajouté</Alert>}
          {error && <Alert severity="error">{error}</Alert>}
        </DialogContent>
        <DialogActions>
          {(!status || ended(status)) && (
            <Button color="inherit" onClick={() => void close()}>
              Fermer
            </Button>
          )}
          {form && (
            <Button variant="contained" disabled={busy || !ready} onClick={() => void submit()}>
              {joinForm || !other ? 'Ajouter' : 'Afficher un code'}
            </Button>
          )}
          {!status && wait?.state === 'asked' && (
            <Button
              variant="contained"
              disabled={busy}
              onClick={() =>
                void run(async () => setStatus(await api.beginAuthorizeDeviceCeremony()))
              }
            >
              Autoriser
            </Button>
          )}
          {!status && (wait?.state === 'exposed' || wait?.state === 'closed') && (
            <Button variant="contained" onClick={reset}>
              Nouveau code
            </Button>
          )}
        </DialogActions>
      </Dialog>
    </>
  )
}
