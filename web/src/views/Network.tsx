import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import Skeleton from '@mui/material/Skeleton'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { Globe, Lock, Network as NetworkIcon, Route, Save, Server, ShieldAlert, ShieldCheck, Terminal, Wifi } from 'lucide-react'
import { useEffect, useState } from 'react'
import { DataRow } from '../components/DataRow'
import { KillSwitchCard } from '../components/KillSwitchCard'
import { KnownLimit } from '../components/KnownLimit'
import { SectionCard } from '../components/SectionCard'
import type { GatewayFacts } from '../hooks/useGatewayFacts'
import { describeIpv6 } from '../ipv6'
import type { Ipv6Kind } from '../ipv6'
import type { Check } from '../overview/checks'
import { MONO_FONT } from '../theme'
import type { Status, TunnelState } from '../types'

/**
 * What the tunnel lets through, and what it does to the traffic of the clients.
 *
 * The firewall's raw nftables editor is gone: it accepted text and never
 * applied it, which invited an operator to believe they had changed the
 * policy. A control that does nothing is worse than an absent one.
 */

/** What each IPv6 tunnel state implies, on hover of its row. */
const IPV6_HINT: Record<Ipv6Kind, string> = {
  installed:
    'Préfixe ULA posé sur l’interface ; la VIP IPv6 de chaque client est dans ses AllowedIPs.',
  not_configured:
    'Aucun wg_address_v6 : la passerelle fonctionne en IPv4 seule, exactement comme sans IPv6.',
  unavailable:
    'Un préfixe est configuré mais n’a pas pu être posé au dernier démarrage de l’interface.',
}

interface Props {
  status: Status | null
  facts: GatewayFacts
  /** Built once by the shell; the DNS and MTU rows are read back from it. */
  checks: Check[]
  currentState: TunnelState
  onSplitTunnelChange: (cidrs: string[]) => Promise<void>
}

function SplitTunnelCard({
  status,
  onSplitTunnelChange,
}: Pick<Props, 'status' | 'onSplitTunnelChange'>) {
  const [routes, setRoutes] = useState('')
  const [saving, setSaving] = useState(false)
  const [feedback, setFeedback] = useState<{ ok: boolean; message: string } | null>(null)

  useEffect(() => {
    setRoutes(status?.split_tunnel_cidrs.join('\n') ?? '')
  }, [status?.split_tunnel_cidrs])

  const save = async () => {
    setSaving(true)
    setFeedback(null)
    const cidrs = routes
      .split(/[\n,]/)
      .map(value => value.trim())
      .filter(Boolean)
    try {
      await onSplitTunnelChange(cidrs)
      setFeedback({ ok: true, message: 'Routes transmises.' })
    } catch {
      setFeedback({ ok: false, message: 'Échec de la mise à jour.' })
    } finally {
      setSaving(false)
    }
  }

  return (
    <SectionCard title="Split-tunneling" icon={Route} accent="state.connecting.main">
      <Stack spacing={2}>
        <TextField
          value={routes}
          onChange={e => setRoutes(e.target.value)}
          multiline
          minRows={4}
          fullWidth
          placeholder={'10.0.0.0/8\n192.168.0.0/16\nfd12:3456:789a::/48'}
          helperText="Un CIDR par ligne, IPv4 ou IPv6."
          spellCheck={false}
          slotProps={{ input: { sx: { fontFamily: MONO_FONT, fontSize: '0.8125rem' } } }}
        />
        <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
          <Button
            variant="contained"
            disabled={saving || !status}
            onClick={() => void save()}
            startIcon={<Save size={16} />}
          >
            {saving ? 'Envoi…' : 'Appliquer'}
          </Button>
          {feedback && (
            <Typography
              variant="body2"
              role="status"
              sx={{ color: feedback.ok ? 'state.up.main' : 'error.main' }}
            >
              {feedback.message}
            </Typography>
          )}
        </Stack>
      </Stack>
    </SectionCard>
  )
}

export function NetworkView({ status, facts, checks, currentState, onSplitTunnelChange }: Props) {
  const sshCidrs = status?.allow_ssh_from ?? []
  const ipv6 = describeIpv6(status?.ipv6)
  const defaultVerdict = facts.firewall?.default_verdict ?? null
  const dryRun = Boolean(facts.firewall?.dry_run || status?.dry_run)
  const enforced =
    !dryRun &&
    status?.firewall_enforced !== false &&
    facts.firewall?.firewall_enforced !== false
  const dns = checks.find(check => check.id === 'dns')
  const mtu = checks.find(check => check.id === 'mtu')

  return (
    <Stack spacing={2.5}>
      {/* Before the gateway has answered, nothing says what it blocks. */}
      {status && <KillSwitchCard state={currentState} enforced={enforced} />}

      <Box sx={{ display: 'grid', gap: 2.5, gridTemplateColumns: { xs: '1fr', lg: '1fr 1fr' } }}>
        <SectionCard title="Politique appliquée" icon={ShieldCheck} accent="state.up.main">
          {status ? (
            <Box>
              <DataRow icon={Globe} label="WAN" value={status.wan_ifaces.join(', ')} />
              <DataRow icon={NetworkIcon} label="LAN protégé" value={status.lan_ifaces.join(', ')} />
              <DataRow
                icon={Wifi}
                label="Écoute WG"
                value={status.wg_listen_port ? `UDP ${status.wg_listen_port}` : 'fermée'}
              />
              <DataRow icon={Server} label="Pairs admis" value={String(status.peers.length)} />
              <DataRow
                icon={Lock}
                label="Défaut"
                value={defaultVerdict === null ? 'Indisponible' : defaultVerdict.toUpperCase()}
                hint={
                  enforced && defaultVerdict === 'drop'
                    ? 'Architecture fail-closed : rien ne passe sans règle explicite.'
                    : undefined
                }
              />
              {!enforced && (
                <DataRow
                  icon={ShieldAlert}
                  label="Mode"
                  value={
                    <Box component="span" sx={{ color: 'state.captivePortal.main', fontWeight: 600 }}>
                      {dryRun ? 'Dry-run (règles non appliquées)' : 'Sans pare-feu (maintenance)'}
                    </Box>
                  }
                />
              )}
            </Box>
          ) : (
            <Skeleton variant="rounded" height={160} />
          )}
        </SectionCard>

        <SectionCard title="SSH d’administration" icon={Terminal} accent="warning.main">
          {sshCidrs.length === 0 ? (
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              Bloqué — défaut sécurisé. Ouvrir un accès demande de renseigner{' '}
              <code>allow_ssh_from</code> dans la configuration.
            </Typography>
          ) : (
            <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', rowGap: 1 }}>
              {sshCidrs.map(cidr => (
                <Tooltip key={cidr} title="Autorisé en permanence, y compris kill-switch engagé.">
                  <Chip
                    size="small"
                    label={`${cidr} · tcp/22`}
                    sx={{
                      bgcolor: 'warning.container',
                      color: 'warning.onContainer',
                      fontFamily: MONO_FONT,
                    }}
                  />
                </Tooltip>
              ))}
            </Stack>
          )}
        </SectionCard>

        <SplitTunnelCard status={status} onSplitTunnelChange={onSplitTunnelChange} />

        <SectionCard title="DNS et MTU" icon={Globe} accent="state.connecting.main">
          <Box>
            <DataRow label={dns?.label ?? 'DNS client'} value={dns?.value ?? 'Indisponible'} hint={dns?.detail} wrap />
            <DataRow label={mtu?.label ?? 'MTU'} value={mtu?.value ?? 'Indisponible'} hint={mtu?.detail} />
          </Box>
        </SectionCard>
      </Box>

      <SectionCard title="IPv6" icon={NetworkIcon} accent="state.connecting.main">
        {status ? (
          <Stack spacing={2}>
            <Box>
              <DataRow label="IPv6 tunnel" value={ipv6.label} hint={IPV6_HINT[ipv6.kind]} />
            </Box>
            {ipv6.kind === 'unavailable' && (
              <KnownLimit register="caution" title="IPv6 indisponible — passerelle en IPv4 seule">
                {ipv6.reason} Les VIP IPv6 des clients ne sont pas dans leurs AllowedIPs :
                WireGuard jette leur trafic IPv6, rien n’est ouvert.
              </KnownLimit>
            )}
          </Stack>
        ) : (
          <Skeleton variant="rounded" height={80} />
        )}
      </SectionCard>
    </Stack>
  )
}
