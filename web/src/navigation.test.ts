import { describe, expect, it } from 'vitest'
import { NAV_ITEMS, hashFor, navFromHash, navItem } from './navigation'

describe('console navigation', () => {
  it('keeps its destinations unique and addressable', () => {
    const ids = NAV_ITEMS.map(item => item.id)
    expect(new Set(ids).size).toBe(ids.length)

    for (const item of NAV_ITEMS) {
      expect(navItem(item.id)).toBe(item)
    }
  })

  it('stays short enough to scan at a glance', () => {
    // An eighth entry is a signal to group sections, not to shrink the labels.
    expect(NAV_ITEMS.length).toBeLessThanOrEqual(7)
  })

  it('fails loudly on a destination it does not know', () => {
    // @ts-expect-error — exactly the call the type system already refuses; the
    // guard exists for the case where NavId and NAV_ITEMS drift apart.
    expect(() => navItem('inexistant')).toThrow(/destination inconnue/)
  })

  it('maps every section to its fragment and back', () => {
    for (const item of NAV_ITEMS) expect(navFromHash(hashFor(item.id))).toBe(item.id)
    expect(NAV_ITEMS.map(i => i.label)).toEqual(['Vue d’ensemble', 'Pairs', 'Négociation PQ', 'PKI & confiance', 'Réseau & filtrage', 'Système'])
  })

  it('lands on the overview for an empty or unknown fragment', () => {
    expect(navFromHash('')).toBe('overview')
    expect(navFromHash('#/foo')).toBe('overview')
  })
})
