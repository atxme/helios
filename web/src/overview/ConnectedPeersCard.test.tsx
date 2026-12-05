// @vitest-environment jsdom

import { ThemeProvider } from '@mui/material/styles'
import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { heliosTheme } from '../theme'
import type { PeerSummary } from '../types'
import { ConnectedPeersCard } from './ConnectedPeersCard'

afterEach(cleanup)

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

function peer(name: string, lastHandshakeAgeSeconds: number | null): PeerSummary {
  return {
    name,
    public_key: `key-${name}`,
    address: '100.64.0.2/32',
    address_v6: null,
    post_quantum: true,
    admin: false,
    minimum_key_negotiation_mode: 'ml_kem',
    last_handshake_age_seconds: lastHandshakeAgeSeconds,
    endpoint: null,
    rx_bytes: 0,
    tx_bytes: 0,
  }
}

function mount(peers: PeerSummary[]) {
  render(
    <ThemeProvider theme={heliosTheme}>
      <ConnectedPeersCard peers={peers} staleAfterSeconds={180} onNavigate={vi.fn()} />
    </ThemeProvider>,
  )
}

/** The names of the rows of the table, in order. */
function rowNames(): string[] {
  const rows = screen.queryAllByRole('row').slice(1)
  return rows.map(row => within(row).getAllByRole('cell')[0].textContent ?? '')
}

describe('ConnectedPeersCard', () => {
  it('lists only the peers that handshaked recently, sorted by name', () => {
    mount([peer('charlie', 900), peer('bravo', 20), peer('alpha', 10)])

    expect(screen.getByText('Pairs connectés · 2 / 3')).toBeTruthy()
    expect(rowNames()).toEqual(['alpha', 'bravo'])
  })

  it('says so in one line when no peer is connected', () => {
    mount([peer('alpha', null), peer('bravo', 900)])

    expect(screen.getByText('Pairs connectés · 0 / 2')).toBeTruthy()
    expect(screen.getByText('Aucun pair connecté')).toBeTruthy()
    expect(rowNames()).toEqual([])
  })

  it('colours the received and transmitted counters with the traffic pigments', () => {
    mount([{ ...peer('alpha', 10), rx_bytes: 5_242_880, tx_bytes: 1_048_576 }])

    // 5 Mio received, 1 Mio sent: each figure is its own element, in its own colour.
    expect(cssOf(screen.getByText('5.0 Mio'))).toContain('traffic-rx')
    expect(cssOf(screen.getByText('1.0 Mio'))).toContain('traffic-tx')
  })

  it('shows keyboard focus on the link to every peer', () => {
    mount([peer('alpha', 10)])

    const link = screen.getByRole('button', { name: 'Tous les pairs' })
    expect(cssOf(link)).toContain('Mui-focusVisible')
  })

  it('keeps the empty-gateway wording when no peer is admitted', () => {
    mount([])

    expect(screen.getByText('Aucun pair admis')).toBeTruthy()
  })
})
