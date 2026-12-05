import Box from '@mui/material/Box'
import ButtonBase from '@mui/material/ButtonBase'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { ChevronRight } from 'lucide-react'
import { SectionCard } from '../components/SectionCard'
import type { NavId } from '../navigation'
import type { Check, CheckTone, Verdict } from './checks'

/** The pigment of each tone. Meaning lives in `state.ts`; these are the colours the overview spends on it. */
const TONE_COLOR: Record<CheckTone, string> = {
  ok: 'state.up.main',
  warn: 'state.captivePortal.main',
  bad: 'state.failed.main',
  pq: 'tertiary.main',
  unknown: 'state.down.main',
}

interface Props {
  checks: Check[]
  verdict: Verdict
  /** Local clock time of the last change in status, `HH:MM:SS`. */
  checkedAt: string
  onNavigate: (id: NavId) => void
}

/** The left column of the overview: the verdict, then one line per control. */
export function ChecksCard({ checks, verdict, checkedAt, onNavigate }: Props) {
  return (
    <SectionCard disableContentPadding>
      <Stack
        direction="row"
        spacing={1.5}
        sx={{ alignItems: 'center', px: 2.5, py: 2, borderBottom: '1px solid', borderColor: 'divider' }}
      >
        <Box sx={{ width: 12, height: 12, borderRadius: '50%', bgcolor: TONE_COLOR[verdict.tone], flexShrink: 0 }} />
        <Box sx={{ minWidth: 0 }}>
          <Typography variant="h6">{verdict.label}</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Dernier contrôle {checkedAt}
          </Typography>
        </Box>
      </Stack>

      <Box component="ul" sx={{ listStyle: 'none', m: 0, p: 0 }}>
        {checks.map(check => (
          <Box component="li" key={check.id} sx={{ borderBottom: '1px solid', borderColor: 'divider', '&:last-child': { borderBottom: 0 } }}>
            <ButtonBase
              onClick={() => onNavigate(check.target)}
              sx={{
                width: '100%',
                display: 'grid',
                gridTemplateColumns: '12px minmax(0, 1fr) auto 16px',
                gap: 1.5,
                alignItems: 'center',
                px: 2.5,
                py: 1.5,
                textAlign: 'left',
                justifyContent: 'stretch',
                bgcolor: check.tone === 'warn' || check.tone === 'bad' ? `rowFill.${check.tone}` : undefined,
                '&:hover': { bgcolor: 'surfaceContainer.high' },
                '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'nav.accent', outlineOffset: -2 },
              }}
            >
              <Box sx={{ width: 9, height: 9, borderRadius: '50%', bgcolor: TONE_COLOR[check.tone] }} />
              <Box sx={{ minWidth: 0 }}>
                <Typography sx={{ fontWeight: 600 }}>{check.label}</Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary' }} noWrap>
                  {check.detail}
                </Typography>
              </Box>
              <Typography sx={{ fontWeight: 600, whiteSpace: 'nowrap', textAlign: 'right' }}>{check.value}</Typography>
              <ChevronRight size={16} aria-hidden />
            </ButtonBase>
          </Box>
        ))}
      </Box>
    </SectionCard>
  )
}
