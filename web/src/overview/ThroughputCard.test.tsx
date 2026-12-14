// @vitest-environment jsdom

import { ThemeProvider } from '@mui/material/styles'
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { heliosTheme } from '../theme'
import type { TelemetrySample, ThroughputView } from '../types'
import { ThroughputCard } from './ThroughputCard'

function sample(bps: number): TelemetrySample {
  return { rx_bps: bps, tx_bps: bps / 2, rx_pps: 0, tx_pps: 0 }
}

function history(minutes: number[]): ThroughputView {
  return {
    interval_seconds: 60,
    iface: 'eth0',
    points: minutes.map(minute_unix => ({ minute_unix, rx_bytes: 6_000, tx_bytes: 3_000 })),
    rx_bytes_total: 6_000 * minutes.length,
    tx_bytes_total: 3_000 * minutes.length,
  }
}

function renderCard(telemetry: TelemetrySample[], throughput: ThroughputView | null) {
  return render(
    <ThemeProvider theme={heliosTheme}>
      <ThroughputCard telemetry={telemetry} throughput={throughput} />
    </ThemeProvider>,
  )
}

/**
 * The RX polylines, by their vertex lists. The card draws RX first and then TX,
 * one polyline per run of minutes in each, so RX is the first half.
 */
function rxLines(container: HTMLElement): string[] {
  const lines = Array.from(container.querySelectorAll('polyline'))
  return lines.slice(0, lines.length / 2).map(line => line.getAttribute('points') ?? '')
}

describe('ThroughputCard', () => {
  afterEach(cleanup)

  it('draws the WebSocket curve when the history holds no more than one minute', () => {
    const { container } = renderCard([sample(100), sample(200)], history([]))

    expect(rxLines(container)).toHaveLength(1)
    expect(screen.queryByText('Cumul')).toBeNull()
    expect(screen.queryByText('En attente de télémétrie')).toBeNull()
    expect(screen.getByText('Débit · depuis l’ouverture')).toBeTruthy()
  })

  it('treats a single-minute history as no history at all', () => {
    const { container } = renderCard([sample(100)], history([120]))

    expect(screen.queryByText('Cumul')).toBeNull()
    expect(screen.getByText('Débit · depuis l’ouverture')).toBeTruthy()
    expect(rxLines(container)).toHaveLength(1)
  })

  it('shows the cumulated counters once the history holds two minutes', () => {
    renderCard([], history([0, 60]))

    expect(screen.getByText('Cumul')).toBeTruthy()
    expect(screen.getByText('Débit · depuis le démarrage')).toBeTruthy()
  })

  it('draws a lone minute after a gap as a visible stroke', () => {
    const { container } = renderCard([], history([0, 60, 600]))

    const lines = rxLines(container)
    expect(lines).toHaveLength(2)
    expect(lines[1].split(' ')).toHaveLength(2)
  })

  it('describes the history in the chart label when the curve comes from it', () => {
    renderCard([], history([0, 60]))

    expect(screen.getByRole('img').getAttribute('aria-label')).toBe('Débit RX et TX depuis le démarrage')
  })
})
