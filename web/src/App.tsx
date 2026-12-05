import LinearProgress from '@mui/material/LinearProgress'
import { lazy, Suspense, useMemo, useState } from 'react'
import { AppShell } from './components/AppShell'
import { ChunkErrorBoundary } from './components/ChunkErrorBoundary'
import { TunnelControls } from './components/TunnelControls'
import { useGatewayFacts } from './hooks/useGatewayFacts'
import { useHashNav } from './hooks/useHashNav'
import { useHelios } from './hooks/useHelios'
import { useSecondTick } from './hooks/useSecondTick'
import { buildChecks, warningsBySection, worstBySection } from './overview/checks'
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

  // The checks are built once here and read by the overview and the network
  // view alike; the uptime they show ticks while the tunnel is up.
  useSecondTick(helios.tunnelUpSince !== null)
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
  // The time of the last change in what the checks read, not of this render.
  const checkedAt = useMemo(() => new Date(), [helios.status, facts])

  return (
    <AppShell
      nav={nav}
      onNav={setNav}
      status={helios.status}
      wsStatus={helios.wsStatus}
      warnings={warningsBySection(checks)}
      worst={worstBySection(checks)}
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
          checks={checks}
          checkedAt={checkedAt}
          telemetry={helios.telemetry}
          onNavigate={setNav}
        />
      )}
      {/* Keyed by section: a reload failure on one view does not outlive a click on another. */}
      <ChunkErrorBoundary key={nav}>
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
              checks={checks}
              currentState={helios.currentState}
              onSplitTunnelChange={helios.updateSplitTunnel}
            />
          )}
          {nav === 'system' && <SystemView status={helios.status} events={helios.events} />}
        </Suspense>
      </ChunkErrorBoundary>
    </AppShell>
  )
}
