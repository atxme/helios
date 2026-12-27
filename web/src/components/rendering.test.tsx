// @vitest-environment jsdom

import Box from '@mui/material/Box'
import { ThemeProvider } from '@mui/material/styles'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { NAV_ITEMS, navItem } from '../navigation'
import { heliosTheme } from '../theme'
import type { Status } from '../types'
import { AppShell } from './AppShell'
import { EventLog, describeEvent } from './EventLog'
import { TunnelControls } from './TunnelControls'

afterEach(cleanup)

function mount(ui: React.ReactNode) {
  return render(<ThemeProvider theme={heliosTheme}>{ui}</ThemeProvider>)
}

/** The CSS blocks that style an element, joined: its emotion class is the key. */
function cssOf(element: Element): string {
  const classes = Array.from(element.classList).filter(name => name.startsWith('css-'))
  const stylesheet = Array.from(document.querySelectorAll('style'))
    .map(node => node.textContent)
    .join('\n')
  return stylesheet
    .split('}')
    .filter(block => classes.some(name => block.includes(name)))
    .join('}')
}

const STATUS: Status = {
  state: 'up',
  version: '0.1.0',
  wan_ifaces: ['eth0'],
  lan_ifaces: ['eth1'],
  wg_peers: [],
  allow_ssh_from: [],
  peers: [],
  wg_iface: 'helios0',
  wg_listen_port: 51820,
  key_negotiation_port: 51821,
  dry_run: false,
  firewall_enforced: true,
  split_tunnel_cidrs: [],
  mss_clamp: null,
  captive_portal_gateway: null,
  handshake_stale_after_seconds: 150,
  ipv6: 'not_configured',
}

const LONG_DOMAIN = 'abcd' + 'x'.repeat(24) + 'wxyz'

/** The sidebar entry of a destination, found by its label. */
function entry(label: string): HTMLElement {
  // Scoped to the sidebar: the heading of the open view repeats the label.
  return within(screen.getByRole('navigation')).getByText(label).closest('button') as HTMLElement
}

/** The value paired with a footer label such as « Version ». */
function footerValue(label: string): string | null {
  return screen.getByText(label).nextElementSibling?.textContent ?? null
}

describe('custom design tokens', () => {
  /**
   * The interface paints almost every surface with tokens MUI does not ship —
   * `state.*`, `surfaceContainer.*`, the `container` pair on each accent. They
   * are reachable from `sx` only because they are declared inside
   * `colorSchemes`; declared anywhere else they resolve to nothing and the
   * surface silently renders transparent. This asserts they reach the DOM.
   */
  it('resolves the augmented palette paths into CSS variables', () => {
    const { container } = mount(
      <Box
        data-testid="probe"
        sx={{
          bgcolor: 'state.up.container',
          color: 'surfaceContainer.low',
          borderColor: 'tertiary.container',
        }}
      />,
    )

    const probe = container.querySelector('[data-testid="probe"]')!
    const emotionClass = Array.from(probe.classList).find(name => name.startsWith('css-'))
    const stylesheet = Array.from(document.querySelectorAll('style'))
      .map(node => node.textContent)
      .join('\n')
    const rule = stylesheet.split('}').find(block => emotionClass && block.includes(emotionClass))

    expect(rule).toContain('state-up-container')
    expect(rule).toContain('surfaceContainer-low')
    expect(rule).toContain('tertiary-container')
  })
})

describe('TunnelControls', () => {
  it('says the traffic is blocked only where the firewall is applied', () => {
    for (const [enforced, shown, hidden] of [
      [true, 'Trafic bloqué', 'Pare-feu non appliqué'],
      [false, 'Pare-feu non appliqué', 'Trafic bloqué'],
      [null, 'Inconnu', 'Trafic bloqué'],
    ] as const) {
      mount(
        <TunnelControls
          state="down"
          daemonError={false}
          firewallEnforced={enforced}
          captiveGateway={null}
          onConnect={vi.fn()}
          onDisconnect={vi.fn()}
          onReleaseCaptivePortal={vi.fn()}
        />,
      )
      expect(screen.getByText(shown)).toBeTruthy()
      expect(screen.queryByText(hidden)).toBeNull()
      cleanup()
    }
  })
})

describe('AppShell', () => {
  it('counts the warnings of a section, in the tone of its worst check', () => {
    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{ pki: 2, system: 1 }}
        worst={{ pki: 'bad', system: 'warn' }}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    const pki = screen.getByLabelText('2 avertissements')
    expect(pki.textContent).toBe('2')
    expect(cssOf(pki)).toContain('state-failed-main')
    const system = screen.getByLabelText('1 avertissement')
    expect(cssOf(system)).toContain('state-captivePortal-main')
  })

  it('gives the footer its monospace voice from the theme', () => {
    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    expect(cssOf(screen.getByText('Version').closest('dl')!)).toContain('JetBrains Mono')
  })

  it('titles the view from the navigation model rather than from the view', () => {
    mount(
      <AppShell
        nav="pki"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    expect(screen.getByRole('heading', { name: navItem('pki').label })).toBeTruthy()
  })

  it('offers every destination and reports the one that was chosen', () => {
    const onNav = vi.fn()
    mount(
      <AppShell
        nav="overview"
        onNav={onNav}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    // Scoped to the sidebar: a destination label may legitimately repeat as the
    // heading of the view it opens.
    const sidebar = within(screen.getByRole('navigation'))
    const labels = sidebar.getAllByRole('button').map(button => button.textContent)
    expect(labels).toEqual(NAV_ITEMS.map(item => item.label))

    fireEvent.click(sidebar.getByText(navItem('peers').label))
    expect(onNav).toHaveBeenCalledWith('peers')
  })

  it('marks the open destination as the current page', () => {
    mount(
      <AppShell
        nav="peers"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    expect(entry(navItem('peers').label).getAttribute('aria-current')).toBe('page')
    expect(entry(navItem('overview').label).hasAttribute('aria-current')).toBe(false)
  })

  it('counts the warnings of a section beside its entry, and only those', () => {
    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{ pki: 1 }}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    expect(within(entry(navItem('pki').label)).getByText('1')).toBeTruthy()
    expect(within(entry(navItem('peers').label)).queryByText(/\d/)).toBeNull()
  })

  it('shows the domain identifier shortened to its ends', () => {
    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={LONG_DOMAIN}
      >
        <div />
      </AppShell>,
    )

    expect(footerValue('Domaine')).toBe('abcd…wxyz')
  })

  it('shows a short domain identifier unchanged and a missing one as a dash', () => {
    const { unmount } = mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId="short-id"
      >
        <div />
      </AppShell>,
    )
    expect(footerValue('Domaine')).toBe('short-id')
    unmount()

    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )
    expect(footerValue('Domaine')).toBe('—')
  })

  it('shows the version, or a dash while the status is unknown', () => {
    const { unmount } = mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={null}
        wsStatus="connecting"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )
    expect(footerValue('Version')).toBe('—')
    unmount()

    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connecting"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )
    expect(footerValue('Version')).toBe('0.1.0')
  })

  it('places the caller’s header actions beside the event stream indicator', () => {
    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
        headerActions={<button type="button">Monter l’interface</button>}
      >
        <div />
      </AppShell>,
    )

    expect(screen.getByRole('button', { name: 'Monter l’interface' })).toBeTruthy()
  })

  it('reports the event stream in words for each of its states', () => {
    const { unmount } = mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="disconnected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )
    expect(screen.getByText('WebSocket coupé')).toBeTruthy()
    unmount()

    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )
    expect(screen.getByText('WebSocket connecté')).toBeTruthy()
  })

  it('keeps a daemon error readable above the view', () => {
    mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="disconnected"
        warnings={{}}
        domainId={null}
        error="orchestrateur injoignable"
      >
        <div />
      </AppShell>,
    )

    expect(screen.getByRole('alert').textContent).toContain('orchestrateur injoignable')
  })

  it('cycles the color scheme and keeps the current one nameable', () => {
    // Both schemes are first-class, so the control has three positions and
    // must always say which one is active — an unlabelled sun/moon toggle
    // cannot express "follow the system".
    render(
      <ThemeProvider theme={heliosTheme} defaultMode="system">
        <AppShell
          nav="overview"
          onNav={vi.fn()}
          status={STATUS}
          wsStatus="connected"
          warnings={{}}
          domainId={null}
        >
          <div />
        </AppShell>
      </ThemeProvider>,
    )

    expect(screen.getByLabelText('Thème système')).toBeTruthy()
    fireEvent.click(screen.getByLabelText('Thème système'))
    expect(screen.getByLabelText('Thème clair')).toBeTruthy()
    fireEvent.click(screen.getByLabelText('Thème clair'))
    expect(screen.getByLabelText('Thème sombre')).toBeTruthy()
  })

  it('paints the content column with the page wash token', () => {
    const { container } = mount(
      <AppShell
        nav="overview"
        onNav={vi.fn()}
        status={STATUS}
        wsStatus="connected"
        warnings={{}}
        domainId={null}
      >
        <div />
      </AppShell>,
    )

    const header = container.querySelector('header')!
    const column = header.parentElement!
    const emotionClass = Array.from(column.classList).find(name => name.startsWith('css-'))
    const stylesheet = Array.from(document.querySelectorAll('style'))
      .map(node => node.textContent)
      .join('\n')
    const rule = stylesheet.split('}').find(block => emotionClass && block.includes(emotionClass))

    expect(rule).toContain('var(--mui-palette-pageWash)')
  })
})

describe('EventLog', () => {
  it('says it is waiting rather than showing an empty frame', () => {
    mount(<EventLog events={[]} />)
    expect(screen.getByText(/En attente d’événements/)).toBeTruthy()
  })

  it('renders a state change with the label the rest of the console uses', () => {
    mount(<EventLog events={[{ type: 'state_changed', state: 'up', ts: '10:00:00' }]} />)

    expect(screen.getByText('10:00:00')).toBeTruthy()
    expect(screen.getByText('Handshake actif')).toBeTruthy()
  })

  it('colors a line by what it means', () => {
    expect(describeEvent({ type: 'log', level: 'error', message: 'boum', ts: '1' }).color).toBe(
      'error.main',
    )
    expect(describeEvent({ type: 'log', level: 'info', message: 'ok', ts: '1' }).color).toBe(
      'text.secondary',
    )
    expect(describeEvent({ type: 'state_changed', state: 'failed', ts: '1' }).color).toBe(
      'state.failed.main',
    )
    expect(
      describeEvent({ type: 'split_tunnel_changed', cidrs: [], ts: '1' }).text,
    ).toBe('split-tunnel désactivé')
  })
})
