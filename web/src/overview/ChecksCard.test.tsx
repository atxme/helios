// @vitest-environment jsdom

import { ThemeProvider } from '@mui/material/styles'
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { heliosTheme } from '../theme'
import { ChecksCard } from './ChecksCard'
import type { Check } from './checks'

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

const CHECKS: Check[] = [
  { id: 'tpm', label: 'TPM', detail: 'Décision de démarrage', value: 'Contourné', tone: 'warn', target: 'system' },
  { id: 'mtu', label: 'MTU', detail: 'MSS 1380', value: '1420', tone: 'ok', target: 'network' },
]

function mount() {
  render(
    <ThemeProvider theme={heliosTheme}>
      <ChecksCard
        checks={CHECKS}
        verdict={{ label: 'Opérationnel · 1 avertissement', tone: 'warn' }}
        checkedAt="10:00:00"
        onNavigate={vi.fn()}
      />
    </ThemeProvider>,
  )
}

describe('ChecksCard', () => {
  it('fills a row that needs attention with the check-row token', () => {
    mount()

    expect(cssOf(screen.getByText('TPM').closest('button')!)).toContain('rowFill-warn')
    expect(cssOf(screen.getByText('MTU').closest('button')!)).not.toContain('rowFill')
  })

  it('shows keyboard focus on every check row', () => {
    mount()

    for (const label of ['TPM', 'MTU']) {
      expect(cssOf(screen.getByText(label).closest('button')!), label).toContain('Mui-focusVisible')
    }
  })
})
