import Box from '@mui/material/Box'
import Tooltip from '@mui/material/Tooltip'
import type { SxProps, Theme } from '@mui/material/styles'
import { Info } from 'lucide-react'

/**
 * An explanation kept off the screen until asked for: a small ⓘ that shows
 * `text` on hover or keyboard focus. The text is also the control's accessible
 * name, so a screen reader reads it without opening anything.
 *
 * For what a control means, not for what just happened: errors, refusals and
 * the reason a button is disabled stay visible.
 */
export function InfoHint({ text, sx }: { text: string; sx?: SxProps<Theme> }) {
  return (
    <Tooltip
      title={text}
      arrow
      placement="top"
      slotProps={{ tooltip: { sx: { fontSize: 11.5, lineHeight: 1.5, maxWidth: 320 } } }}
    >
      <Box
        component="button"
        type="button"
        aria-label={text}
        onClick={(event: React.MouseEvent) => event.stopPropagation()}
        sx={[
          {
            display: 'inline-flex',
            alignItems: 'center',
            flexShrink: 0,
            p: 0.25,
            border: 0,
            borderRadius: '50%',
            bgcolor: 'transparent',
            color: 'text.secondary',
            cursor: 'help',
            '&:hover, &:focus-visible': { color: 'text.primary' },
            '&:focus-visible': { outline: '2px solid', outlineColor: 'primary.main' },
          },
          ...(Array.isArray(sx) ? sx : [sx]),
        ]}
      >
        <Info size={14} aria-hidden />
      </Box>
    </Tooltip>
  )
}
