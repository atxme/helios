import Button from '@mui/material/Button'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { Component } from 'react'
import type { ReactNode } from 'react'
import { SectionCard } from './SectionCard'

/**
 * What a browser reports when a lazily loaded chunk cannot be fetched, which
 * is the normal way a console goes stale after an upgrade: the page is old, the
 * chunk it asks for is gone. Each engine words it differently.
 */
export function isChunkLoadError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error)
  return /dynamically imported module|Importing a module script failed|Loading chunk/i.test(message)
}

interface State {
  hasError: boolean
  error: unknown
}

/**
 * Catches the failure of a lazy view to load and offers a reload, instead of a
 * blank pane. Any other error is rethrown: a real render bug must not be
 * mistaken for a stale console.
 */
export class ChunkErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { hasError: false, error: null }

  static getDerivedStateFromError(error: unknown): State {
    return { hasError: true, error }
  }

  render() {
    if (!this.state.hasError) return this.props.children
    if (!isChunkLoadError(this.state.error)) throw this.state.error

    return (
      <SectionCard title="La console a été mise à jour.">
        <Stack spacing={2} sx={{ alignItems: 'flex-start' }}>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Cette page réclame une version qui n’est plus servie. Recharger la console rétablit la vue.
          </Typography>
          <Button variant="contained" onClick={() => window.location.reload()}>
            Recharger la console
          </Button>
        </Stack>
      </SectionCard>
    )
  }
}
