import LinearProgress from '@mui/material/LinearProgress'
import { lazy, Suspense, useMemo, useState } from 'react'
import { AppShell } from './components/AppShell'
import { ChunkErrorBoundary } from './components/ChunkErrorBoundary'
import { TunnelControls } from './components/TunnelControls'
import { useGatewayFacts } from './hooks/useGatewayFacts'
import { useHashNav } from './hooks/useHashNav'
import { useHelios } from './hooks/useHelios'
import { useThroughputHistory } from './hooks/useThroughputHistory'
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
  const throughput = useThroughputHistory()

  // Built once per change of status or facts, and read by the shell, the
  // overview and the network view alike. The uptime is not in here: the one
  // view that shows it draws its own tick, so nothing else re-renders each second.
  const checks = useMemo(
    () =>
      buildChecks({
        status: helios.status,
        nowUnix: Math.floor(Date.now() / 1000),
        tunnelUpSeconds: null,
        firewall: facts.firewall,
        domain: facts.domain,
        health: facts.health,
        network: facts.network,
        supervision: facts.supervision,
      }),
    [helios.status, facts],
  )
  const warnings = useMemo(() => warningsBySection(checks), [checks])
  const worst = useMemo(() => worstBySection(checks), [checks])
  // The time of the last change in what the checks read, not of this render.
  const checkedAt = useMemo(() => new Date(), [helios.status, facts])

  return (
    <AppShell
      nav={nav}
      onNav={setNav}
      status={helios.status}
      wsStatus={helios.wsStatus}
      warnings={warnings}
      worst={worst}
      domainId={facts.domain?.trust_domain_id ?? null}
      error={helios.error}
      headerActions={
        <TunnelControls
          state={helios.currentState}
          daemonError={Boolean(helios.error)}
          firewallEnforced={helios.status?.firewall_enforced !== false}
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
          tunnelUpSince={helios.tunnelUpSince}
          telemetry={helios.telemetry}
          throughput={throughput}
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
          {nav === 'pq' && <PqView status={helios.status} checks={checks} />}
          {nav === 'pki' && (
            <PkiView status={helios.status} checks={checks} supervision={facts.supervision} />
          )}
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
