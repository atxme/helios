/**
 * The console's six sections.
 *
 * Each section has its own URL fragment, so a link or a reload lands on the
 * section it names. The order is the order of frequency, not of importance:
 * an operator opens this console to check that the tunnel is up, then to see
 * who is connected. Everything else is occasional.
 */
export type NavId = 'overview' | 'peers' | 'pq' | 'pki' | 'network' | 'system'

export interface NavItem {
  id: NavId
  /** The sidebar entry, and the heading of the view. */
  label: string
  /** URL fragment that addresses this section. */
  hash: string
}

export const NAV_ITEMS: NavItem[] = [
  {
    id: 'overview',
    label: 'Vue d’ensemble',
    hash: '#/',
  },
  {
    id: 'peers',
    label: 'Pairs',
    hash: '#/pairs',
  },
  {
    id: 'pq',
    label: 'Négociation PQ',
    hash: '#/pq',
  },
  {
    id: 'pki',
    label: 'PKI & confiance',
    hash: '#/pki',
  },
  {
    id: 'network',
    label: 'Réseau & filtrage',
    hash: '#/reseau',
  },
  {
    id: 'system',
    label: 'Système',
    hash: '#/systeme',
  },
]

export function navItem(id: NavId): NavItem {
  const found = NAV_ITEMS.find(item => item.id === id)
  // Unreachable while `NavId` and `NAV_ITEMS` are edited together — which the
  // type system does not enforce, hence an explicit failure rather than a
  // silent fallback to the first section.
  if (!found) throw new Error(`destination inconnue : ${id}`)
  return found
}

/** The fragment that addresses a section. */
export function hashFor(id: NavId): string {
  return navItem(id).hash
}

/** The section a fragment addresses; the overview for an empty or unknown one. */
export function navFromHash(hash: string): NavId {
  const found = NAV_ITEMS.find(item => item.hash === hash)
  return found ? found.id : 'overview'
}
