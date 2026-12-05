import LinearProgress from '@mui/material/LinearProgress'
import { lazy, Suspense, useState } from 'react'
import { AppShell } from './components/AppShell'
import { TunnelControls } from './components/TunnelControls'
import { useGatewayFacts } from './hooks/useGatewayFacts'
import { useHashNav } from './hooks/useHashNav'
import { useHelios } from './hooks/useHelios'
import { buildChecks, warningsBySection } from './overview/checks'
import { OverviewView } from './views/Overview'

// Every destination but the overview is fetched when first opened: the
// overview is what the console shows on arrival, and it should not wait for
// the other five.
const ClientsView = lazy(() => import('./views/Clients').then(m => ({ default: m.ClientsView })))
const PqView = lazy(() => import('./views/Pq').then(m => ({ default: m.PqView })))
const PkiView = lazy(() => import('./views/Pki').then(m => ({ default: m.PkiView })))
const NetworkView = lazy(() => import('./views/Network').then(m => ({ default: m.NetworkView })))
const SystemView = lazy(() => import('./views/System').then(m => ({ default: m.SystemView })))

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
          facts={facts}
          telemetry={helios.telemetry}
          tunnelUpSince={helios.tunnelUpSince}
          onNavigate={setNav}
        />
      )}
      <Suspense fallback={<LinearProgress />}>
        {nav === 'peers' && (
          <ClientsView
            status={helios.status}
            refresh={helios.refresh}
            admitOpen={admitOpen}
            onAdmitOpenChange={setAdmitOpen}
          />
        )}
        {nav === 'pq' && <PqView status={helios.status} />}
        {nav === 'pki' && <PkiView status={helios.status} />}
        {nav === 'network' && (
          <NetworkView
            status={helios.status}
            facts={facts}
            currentState={helios.currentState}
            onSplitTunnelChange={helios.updateSplitTunnel}
          />
        )}
        {nav === 'system' && <SystemView status={helios.status} events={helios.events} />}
      </Suspense>
    </AppShell>
  )
}
