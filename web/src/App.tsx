import { useState } from 'react'
import { AppShell } from './components/AppShell'
import { TunnelControls } from './components/TunnelControls'
import { useGatewayFacts } from './hooks/useGatewayFacts'
import { useHashNav } from './hooks/useHashNav'
import { useHelios } from './hooks/useHelios'
import { buildChecks, warningsBySection } from './overview/checks'
import { ClientsView } from './views/Clients'
import { OverviewView } from './views/Overview'
import { SecurityView } from './views/Security'
import { SystemView } from './views/System'

export default function App() {
  const [nav, setNav] = useHashNav()
  // Owned here rather than by the Clients view: the button that opens it lives
  // in the shell's header, above the view.
  const [admitOpen, setAdmitOpen] = useState(false)
  const helios = useHelios()
  const facts = useGatewayFacts()

  const tunnelUpSeconds = helios.tunnelUpSince
    ? Math.floor((Date.now() - helios.tunnelUpSince.getTime()) / 1000)
    : null
  const checks = buildChecks({
    status: helios.status,
    tunnelUpSeconds,
    firewall: facts.firewall,
    domain: facts.domain,
    health: facts.health,
    network: facts.network,
  })

  return (
    <AppShell
      nav={nav}
      onNav={setNav}
      status={helios.status}
      wsStatus={helios.wsStatus}
      warnings={warningsBySection(checks)}
      domainId={facts.domain?.trust_domain_id ?? null}
      error={helios.error}
      headerActions={
        <TunnelControls
          state={helios.currentState}
          daemonError={Boolean(helios.error)}
          captiveGateway={helios.status?.captive_portal_gateway ?? null}
          onConnect={helios.connect}
          onDisconnect={helios.disconnect}
          onReleaseCaptivePortal={helios.releaseCaptivePortal}
        />
      }
    >
      {nav === 'overview' && (
        <OverviewView
          status={helios.status}
          currentState={helios.currentState}
          events={helios.events}
          telemetry={helios.telemetry}
          tunnelUpSince={helios.tunnelUpSince}
        />
      )}
      {nav === 'peers' && (
        <ClientsView
          status={helios.status}
          refresh={helios.refresh}
          admitOpen={admitOpen}
          onAdmitOpenChange={setAdmitOpen}
        />
      )}
      {nav === 'pq' && <SecurityView status={helios.status} state={helios.currentState} />}
      {nav === 'pki' && <SecurityView status={helios.status} state={helios.currentState} />}
      {(nav === 'network' || nav === 'system') && (
        <SystemView
          status={helios.status}
          events={helios.events}
          onSplitTunnelChange={helios.updateSplitTunnel}
        />
      )}
    </AppShell>
  )
}
