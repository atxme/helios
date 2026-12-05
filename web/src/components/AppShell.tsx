import Box from '@mui/material/Box'
import ButtonBase from '@mui/material/ButtonBase'
import Stack from '@mui/material/Stack'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { useColorScheme } from '@mui/material/styles'
import { AlertCircle, Monitor, Moon, Sun } from 'lucide-react'
import type { ReactNode } from 'react'
import type { WsStatus } from '../hooks/useHelios'
import { NAV_ITEMS, navItem } from '../navigation'
import type { NavId, NavItem } from '../navigation'
import { EMPHASIZED, GUTTER, MONO_FONT, SIDEBAR_WIDTH, SUN } from '../theme'
import type { Status } from '../types'
import { HeliosMark } from './HeliosMark'

/**
 * The frame every view is seen through: a dark navigation sidebar, and beside
 * it a header and the content, over the page wash.
 *
 * The sidebar is permanent: six sections never change, and a drawer would
 * trade a permanent 220 px for a permanent extra click. Its footer names the
 * gateway the operator is looking at: host, version, trust domain.
 *
 * The header carries what stays true whichever view is open: whether the
 * event stream is live, the theme choice, and the controls of the tunnel.
 */

const WS_INDICATOR: Record<WsStatus, { color: string; label: string; hint: string }> = {
  connected: {
    color: 'state.up.main',
    label: 'WebSocket connecté',
    hint: 'Le flux d’événements est ouvert : l’affichage suit le démon.',
  },
  connecting: {
    color: 'state.connecting.main',
    label: 'WebSocket : connexion',
    hint: 'Ouverture du flux d’événements.',
  },
  disconnected: {
    color: 'state.failed.main',
    label: 'WebSocket coupé',
    hint: 'Flux fermé : l’affichage peut être périmé. Une reconnexion est tentée automatiquement.',
  },
}

/** The trust domain identifier, shortened to its ends: the middle is noise at a glance. */
function shortenDomainId(id: string): string {
  return id.length > 12 ? `${id.slice(0, 4)}…${id.slice(-4)}` : id
}

function NavEntry({
  item,
  active,
  warnings,
  worst,
  onSelect,
}: {
  item: NavItem
  active: boolean
  warnings: number
  /** The tone of the section's worst check: red beats amber. */
  worst?: 'warn' | 'bad'
  onSelect: () => void
}) {
  return (
    <ButtonBase
      onClick={onSelect}
      aria-current={active ? 'page' : undefined}
      sx={{
        width: '100%',
        justifyContent: 'flex-start',
        gap: 1,
        px: 1.5,
        py: 1,
        borderRadius: '8px',
        // The accent bar is always reserved, so selecting a section does not shift its label.
        borderLeft: '3px solid',
        borderLeftColor: active ? 'nav.accent' : 'transparent',
        color: active ? 'nav.textActive' : 'nav.text',
        bgcolor: active ? 'nav.active' : 'transparent',
        fontWeight: active ? 600 : 500,
        transition: `background-color 200ms ${EMPHASIZED}, color 200ms ${EMPHASIZED}`,
        '&:hover': { bgcolor: 'nav.hover', color: 'nav.textActive' },
        '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'nav.accent', outlineOffset: -2 },
      }}
    >
      <Typography component="span" sx={{ flex: 1, minWidth: 0, fontSize: '0.8125rem', textAlign: 'left', color: 'inherit', fontWeight: 'inherit' }}>
        {item.label}
      </Typography>
      {warnings > 0 && (
        <Typography
          component="span"
          role="img"
          aria-label={`${warnings} avertissement${warnings > 1 ? 's' : ''}`}
          sx={{
            fontSize: '0.6875rem',
            fontWeight: 600,
            color: worst === 'bad' ? 'state.failed.main' : 'state.captivePortal.main',
          }}
        >
          {warnings}
        </Typography>
      )}
    </ButtonBase>
  )
}

function FooterRow({ label, value }: { label: string; value: string }) {
  return (
    <Box sx={{ display: 'grid', gridTemplateColumns: '64px minmax(0, 1fr)', gap: 1, alignItems: 'baseline' }}>
      <Box component="dt" sx={{ m: 0 }}>
        {label}
      </Box>
      <Box
        component="dd"
        sx={{ m: 0, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'nav.textActive' }}
      >
        {value}
      </Box>
    </Box>
  )
}

/** Cycles system → light → dark. Three states, so a toggle would not do. */
function ColorSchemeToggle() {
  const { mode, setMode } = useColorScheme()

  // Before mount MUI has not resolved the stored preference; guessing an icon
  // here would flip it on hydration.
  if (!mode) return <Box sx={{ width: 34, height: 34 }} />

  const next = mode === 'system' ? 'light' : mode === 'light' ? 'dark' : 'system'
  const LABEL = {
    system: { Icon: Monitor, text: 'Thème système' },
    light: { Icon: Sun, text: 'Thème clair' },
    dark: { Icon: Moon, text: 'Thème sombre' },
  } as const
  const { Icon, text } = LABEL[mode]

  return (
    <Tooltip title={`${text} — cliquer pour ${LABEL[next].text.toLowerCase()}`}>
      <ButtonBase
        onClick={() => setMode(next)}
        aria-label={text}
        sx={{
          width: 34,
          height: 34,
          borderRadius: '8px',
          color: 'text.secondary',
          '&:hover': { bgcolor: 'surfaceContainer.high', color: 'text.primary' },
          '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'primary.main', outlineOffset: 2 },
        }}
      >
        <Icon size={17} strokeWidth={1.8} />
      </ButtonBase>
    </Tooltip>
  )
}

interface Props {
  children: ReactNode
  nav: NavId
  onNav: (id: NavId) => void
  status: Status | null
  wsStatus: WsStatus
  /** Open warnings per section, shown as a counter beside its entry. */
  warnings: Partial<Record<NavId, number>>
  /** The worst tone of each section, which colours its counter. */
  worst?: Partial<Record<NavId, 'warn' | 'bad'>>
  /** The trust domain identifier, `null` when not known. */
  domainId: string | null
  /** A daemon error, shown above the view until it clears. */
  error?: string | null
  /** Controls belonging to the whole gateway, shown in the header. */
  headerActions?: ReactNode
}

export function AppShell({
  children,
  nav,
  onNav,
  status,
  wsStatus,
  warnings,
  worst = {},
  domainId,
  error,
  headerActions,
}: Props) {
  const current = navItem(nav)
  const ws = WS_INDICATOR[wsStatus]

  return (
    <Box sx={{ display: 'flex', height: '100%', bgcolor: 'background.default' }}>
      <Box
        component="nav"
        aria-label="Sections de la console"
        sx={{
          width: SIDEBAR_WIDTH,
          flexShrink: 0,
          display: 'flex',
          flexDirection: 'column',
          gap: 0.25,
          px: 1.5,
          py: 2.5,
          bgcolor: 'nav.background',
          color: 'nav.text',
        }}
      >
        <Stack direction="row" spacing={1.25} sx={{ alignItems: 'center', px: 1.25, pb: 2.5, color: 'nav.textActive' }}>
          {/* The sun is spent here, and nowhere else in the interface. */}
          <Box sx={{ color: SUN, display: 'flex' }}>
            <HeliosMark size={22} title="Helios" />
          </Box>
          <Typography sx={{ fontWeight: 700, fontSize: '1.125rem', color: 'inherit' }}>Helios</Typography>
        </Stack>

        {NAV_ITEMS.map(item => (
          <NavEntry
            key={item.id}
            item={item}
            active={item.id === nav}
            warnings={warnings[item.id] ?? 0}
            worst={worst[item.id]}
            onSelect={() => onNav(item.id)}
          />
        ))}

        <Box
          component="dl"
          sx={{
            mt: 'auto',
            mx: 0,
            mb: 0,
            pt: 1.5,
            px: 1.25,
            borderTop: '1px solid',
            borderColor: 'nav.divider',
            color: 'nav.footer',
            fontFamily: MONO_FONT,
            fontSize: '0.75rem',
            lineHeight: 1.9,
          }}
        >
          <FooterRow label="Hôte" value={window.location.hostname} />
          <FooterRow label="Version" value={status?.version ?? '—'} />
          <FooterRow label="Domaine" value={domainId ? shortenDomainId(domainId) : '—'} />
        </Box>
      </Box>

      <Box
        sx={{
          flex: 1,
          minWidth: 0,
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
          background: 'var(--mui-palette-pageWash)',
        }}
      >
        <Stack
          component="header"
          direction="row"
          spacing={2}
          sx={{ alignItems: 'center', px: GUTTER, pt: GUTTER, pb: 2.5, flexWrap: 'wrap', rowGap: 1.5 }}
        >
          <Typography variant="h3" sx={{ flex: 1, minWidth: 0 }}>
            {current.label}
          </Typography>

          <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', flexShrink: 0 }}>
            <Tooltip title={ws.hint}>
              <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center', px: 0.5 }}>
                <Box sx={{ width: 7, height: 7, borderRadius: '50%', bgcolor: ws.color }} />
                <Typography variant="overline" sx={{ color: 'text.secondary' }}>
                  {ws.label}
                </Typography>
              </Stack>
            </Tooltip>
            <ColorSchemeToggle />
            {headerActions}
          </Stack>
        </Stack>

        {error && (
          <Stack
            direction="row"
            spacing={1.5}
            role="alert"
            sx={{
              mx: GUTTER,
              mb: 2,
              px: 2,
              py: 1.5,
              borderRadius: '10px',
              alignItems: 'center',
              bgcolor: 'error.container',
              color: 'error.onContainer',
            }}
          >
            <AlertCircle size={17} strokeWidth={2} />
            <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 500 }}>
              {error}
            </Typography>
          </Stack>
        )}

        <Box component="main" sx={{ flex: 1, overflowY: 'auto', px: GUTTER, pb: 6 }}>
          {children}
        </Box>
      </Box>
    </Box>
  )
}
