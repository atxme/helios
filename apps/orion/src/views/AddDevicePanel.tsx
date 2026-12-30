import { useEffect, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import Button from '@mui/material/Button'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import TextField from '@mui/material/TextField'
import { MonitorSmartphone } from 'lucide-react'

import * as api from '../api'
import type { OperatorStatus } from '../types'
import { OperatorCeremonyPanel } from './OperatorCeremony'

const NAME = /^[A-Za-z0-9._-]{1,64}$/
const ENDPOINT = /^\S+:\d{1,5}$/

const ended = (status: OperatorStatus) =>
  status.gesture === 'done' || status.gesture === 'failed' || status.gesture === 'cancelled'

/**
 * « Ajouter ce PC » (ADR-010): a name, the gateway's address, one touch of the
 * vault key. Shown only where the operator's vault is.
 */
export function AddDevicePanel({
  allowed,
  onDocument,
}: {
  /** Whether this machine may keep a profile; the caller says why when not. */
  allowed: () => Promise<boolean>
  onDocument: (document: File) => Promise<void>
}) {
  const [vault, setVault] = useState(false)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [endpoint, setEndpoint] = useState('')
  const [status, setStatus] = useState<OperatorStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const delivered = useRef<string | null>(null)

  useEffect(() => {
    api
      .operatorOverview()
      .then((overview) => setVault(overview.exists))
      // No readable vault, no button: the file path stays.
      .catch(() => setVault(false))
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

  const close = async () => {
    if (status) await api.dismissOperatorCeremony().catch(() => undefined)
    setStatus(null)
    setError(null)
    setOpen(false)
  }

  useEffect(() => {
    if (status?.gesture !== 'done' || delivered.current === status.session_id) return
    delivered.current = status.session_id
    void (async () => {
      try {
        const [profile] = await api.operatorArtifacts()
        if (!profile) throw new Error('aucun profil reçu')
        await onDocument(new File([profile.contents], profile.file_name))
        await api.dismissOperatorCeremony()
        setStatus(null)
        setOpen(false)
      } catch (cause) {
        setError(String(cause))
      }
    })()
  }, [status, onDocument])

  const add = async () => {
    setBusy(true)
    setError(null)
    try {
      setStatus(await api.beginAddDeviceCeremony(name.trim(), endpoint.trim()))
    } catch (cause) {
      setError(String(cause))
    } finally {
      setBusy(false)
    }
  }

  if (!vault) return null

  const ready = NAME.test(name.trim()) && ENDPOINT.test(endpoint.trim())

  return (
    <>
      <Button
        size="small"
        variant="outlined"
        startIcon={<MonitorSmartphone size={15} aria-hidden />}
        onClick={() => void allowed().then((yes) => yes && setOpen(true))}
      >
        Ajouter ce PC
      </Button>
      <Dialog open={open} fullWidth maxWidth="xs" aria-labelledby="add-device-title">
        <DialogTitle id="add-device-title">Ajouter ce PC</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {status ? (
            <OperatorCeremonyPanel status={status} onStatus={setStatus} />
          ) : (
            <>
              <TextField
                size="small"
                margin="dense"
                label="Nom de ce PC"
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
              <TextField
                size="small"
                label="Adresse de la gateway"
                placeholder="vpn.exemple.fr:51820"
                value={endpoint}
                onChange={(event) => setEndpoint(event.target.value)}
                slotProps={{ htmlInput: { spellCheck: false, autoComplete: 'off' } }}
              />
            </>
          )}
          {error && <Alert severity="error">{error}</Alert>}
        </DialogContent>
        <DialogActions>
          {(!status || ended(status)) && (
            <Button color="inherit" onClick={() => void close()}>
              Fermer
            </Button>
          )}
          {!status && (
            <Button variant="contained" disabled={busy || !ready} onClick={() => void add()}>
              Ajouter
            </Button>
          )}
        </DialogActions>
      </Dialog>
    </>
  )
}
