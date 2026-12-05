import { describe, expect, it } from 'vitest'
import { CARD_RADIUS, SIDEBAR_WIDTH, heliosTheme } from './theme'
import { TUNNEL_STATE } from './state'
import type { TunnelState } from './types'

/**
 * Guards the one defect a design system fails at silently.
 *
 * A token defined in one color scheme and forgotten in the other does not
 * throw and does not break the build: it renders as an empty value, so the
 * surface falls back to transparent — in exactly one scheme, which is
 * invariably the one nobody had open while working. Every token this
 * interface paints with is therefore asserted in both.
 */

const SCHEMES = ['light', 'dark'] as const

function paletteOf(scheme: (typeof SCHEMES)[number]) {
  const palette = heliosTheme.colorSchemes[scheme]?.palette
  if (!palette) throw new Error(`schéma absent : ${scheme}`)
  return palette
}

/** `#RRGGBB` as its three channels. */
function hexChannels(hex: string): [number, number, number] {
  const value = hex.replace('#', '')
  return [0, 2, 4].map(at => parseInt(value.slice(at, at + 2), 16)) as [number, number, number]
}

/** A colour, `#RRGGBB` or `rgba(r, g, b, a)`, painted over an opaque `#RRGGBB` background. */
function compositeOver(color: string, background: string): string {
  const [br, bg, bb] = hexChannels(background)
  const rgba = color.match(/^rgba\((\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\)$/)
  const [r, g, b, a] = rgba ? [+rgba[1], +rgba[2], +rgba[3], +rgba[4]] : [...hexChannels(color), 1]
  const mix = (fg: number, bgChannel: number) => Math.round(fg * a + bgChannel * (1 - a))
  return `#${[mix(r, br), mix(g, bg), mix(b, bb)].map(v => v.toString(16).padStart(2, '0')).join('')}`
}

/** WCAG 2.x contrast ratio between two opaque `#RRGGBB` colours. */
function contrastRatio(foreground: string, background: string): number {
  const luminance = (hex: string) => {
    const [r, g, b] = hexChannels(hex).map(channel => {
      const c = channel / 255
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
    })
    return 0.2126 * r + 0.7152 * g + 0.0722 * b
  }
  const [light, dark] = [luminance(foreground), luminance(background)].sort((a, b) => b - a)
  return (light + 0.05) / (dark + 0.05)
}

describe('Helios color schemes', () => {
  it('defines both schemes as CSS variables', () => {
    expect(heliosTheme.vars).toBeTruthy()
    expect(heliosTheme.colorSchemes.light).toBeTruthy()
    expect(heliosTheme.colorSchemes.dark).toBeTruthy()
  })

  it.each(SCHEMES)('gives every tunnel state a complete tone in the %s scheme', scheme => {
    const palette = paletteOf(scheme)
    const states = Object.keys(TUNNEL_STATE) as TunnelState[]

    for (const state of states) {
      const tone = palette.state[TUNNEL_STATE[state].tone]
      expect(tone, `état ${state}`).toBeTruthy()
      expect(tone.main, `état ${state} — main`).toMatch(/^#[0-9A-Fa-f]{6}$/)
      expect(tone.container, `état ${state} — container`).toMatch(/^#[0-9A-Fa-f]{6}$/)
      expect(tone.onContainer, `état ${state} — onContainer`).toMatch(/^#[0-9A-Fa-f]{6}$/)
    }
  })

  it.each(SCHEMES)('gives every accent a container pair in the %s scheme', scheme => {
    const palette = paletteOf(scheme)

    for (const name of ['primary', 'secondary', 'success', 'warning', 'error', 'info'] as const) {
      expect(palette[name].container, `${name} — container`).toMatch(/^#[0-9A-Fa-f]{6}$/)
      expect(palette[name].onContainer, `${name} — onContainer`).toMatch(/^#[0-9A-Fa-f]{6}$/)
    }
    expect(palette.tertiary.container).toMatch(/^#[0-9A-Fa-f]{6}$/)
    expect(palette.tertiary.onContainer).toMatch(/^#[0-9A-Fa-f]{6}$/)
  })

  it.each(SCHEMES)('provides the whole surface ladder in the %s scheme', scheme => {
    const { surfaceContainer } = paletteOf(scheme)

    for (const rung of ['lowest', 'low', 'main', 'high', 'highest'] as const) {
      expect(surfaceContainer[rung], `échelon ${rung}`).toMatch(/^#[0-9A-Fa-f]{6}$/)
    }
  })

  it('separates the page from its borders, in both schemes', () => {
    // The first palette failed here: page, card and tile all landed within
    // three percent of one another, so nothing had an edge and the whole
    // console read as one beige field. A light card is white on a white page
    // and is delimited by its border; the border must never vanish into the page.
    for (const scheme of SCHEMES) {
      const palette = paletteOf(scheme)
      expect(palette.divider, scheme).not.toBe(palette.background.default)
    }
  })

  it('keeps the dark cards apart from the navy page', () => {
    const palette = paletteOf('dark')
    expect(palette.surfaceContainer.low).not.toBe(palette.background.default)
  })

  it('paints the cards white in the light scheme and in the mockup navy in the dark one', () => {
    expect(paletteOf('light').surfaceContainer.low).toBe('#FFFFFF')
    const dark = paletteOf('dark')
    expect(dark.surfaceContainer.low).toBe('#111A2E')
    expect(dark.divider).toBe('#1E293B')
    expect(dark.background.default).toBe('#0B1120')
  })

  it('keeps the dark surfaces in the navy family rather than neutral greys', () => {
    const { surfaceContainer } = paletteOf('dark')
    for (const rung of ['lowest', 'low', 'main', 'high', 'highest'] as const) {
      const [red, , blue] = hexChannels(surfaceContainer[rung])
      expect(blue - red, `échelon ${rung}`).toBeGreaterThanOrEqual(12)
    }
  })

  it.each(SCHEMES)('keeps the check-row detail text readable on warn and bad rows in the %s scheme', scheme => {
    const palette = paletteOf(scheme)
    // The rows sit on the card surface; the detail is text.secondary.
    for (const fill of [palette.rowFill.warn, palette.rowFill.bad]) {
      const ratio = contrastRatio(palette.text.secondary, compositeOver(fill, palette.surfaceContainer.low))
      expect(ratio, `${fill} sur ${palette.surfaceContainer.low}`).toBeGreaterThanOrEqual(4.5)
    }
  })

  it('carries the D3 page, the dark menu and the two traffic colours', () => {
    const light = heliosTheme.colorSchemes.light!.palette
    const dark = heliosTheme.colorSchemes.dark!.palette
    expect(light.traffic).toEqual({ rx: '#0EA5E9', tx: '#F43F5E' })
    expect(dark.traffic).toEqual({ rx: '#38BDF8', tx: '#FB7185' })
    expect(light.nav.background).toBe('#0F172A')
    expect(dark.nav.background).toBe('#060A14')
    expect(light.nav.accent).toBe('#818CF8')
    expect(light.background.default).toBe('#FFFFFF')
    expect(dark.background.default).toBe('#0B1120')
    expect(light.pageWash).toBe('linear-gradient(180deg, #EEF2FF 0, #F5F7FF 120px, #FFFFFF 260px)')
    expect(dark.pageWash).toBe('linear-gradient(180deg, #1E1B4B 0, #0B1120 260px)')
    expect(SIDEBAR_WIDTH).toBe(220)
    expect(CARD_RADIUS).toBe(12)
  })

  it('keeps the state family out of the brand family', () => {
    // The two families must never share a pigment: a brand accent that happens
    // to equal the "protected" green would let decoration read as a security
    // claim, which is the confusion `state.ts` exists to prevent.
    for (const scheme of SCHEMES) {
      const palette = paletteOf(scheme)
      const brand = [palette.primary.main, palette.secondary.main, palette.tertiary.main]
      expect(brand).not.toContain(palette.state.up.main)
    }
  })
})
