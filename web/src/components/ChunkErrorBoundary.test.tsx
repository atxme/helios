// @vitest-environment jsdom

import { ThemeProvider } from '@mui/material/styles'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { lazy, Suspense } from 'react'
import type { ComponentType } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { heliosTheme } from '../theme'
import { ChunkErrorBoundary } from './ChunkErrorBoundary'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function mount(view: ComponentType) {
  const View = view
  return render(
    <ThemeProvider theme={heliosTheme}>
      <ChunkErrorBoundary>
        <Suspense fallback={<div>chargement</div>}>
          <View />
        </Suspense>
      </ChunkErrorBoundary>
    </ThemeProvider>,
  )
}

describe('ChunkErrorBoundary', () => {
  it('offers a reload when a lazily loaded view cannot be fetched', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const Broken = lazy(() => Promise.reject(new TypeError('Failed to fetch dynamically imported module: /assets/Pq.js')))
    mount(Broken)

    expect(await screen.findByText('La console a été mise à jour.')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Recharger la console' })).toBeTruthy()
  })

  it('reloads the console when the button is pressed', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
    const Broken = lazy(() => Promise.reject(new TypeError('Failed to fetch dynamically imported module: /assets/Pq.js')))
    mount(Broken)

    fireEvent.click(await screen.findByRole('button', { name: 'Recharger la console' }))
    expect(reload).toHaveBeenCalledTimes(1)
  })
})
