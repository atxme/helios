import { Gauge, KeyRound, Network, Server, ShieldCheck, Users } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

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
  /** Under the icon in the rail, and the menu entry. */
  label: string
  /** The heading of the view. */
  title: string
  /** One short line: what this screen is for. */
  description: string
  /** URL fragment that addresses this section. */
  hash: string
  icon: LucideIcon
}

export const NAV_ITEMS: NavItem[] = [
  {
    id: 'overview',
    label: 'Vue d’ensemble',
    title: 'Vue d’ensemble',
    description: 'État de la passerelle, trafic en direct et derniers événements.',
    hash: '#/',
    icon: Gauge,
  },
  {
    id: 'peers',
    label: 'Pairs',
    title: 'Pairs',
    description: 'Qui est connecté, depuis quand, et par quelle protection.',
    hash: '#/pairs',
    icon: Users,
  },
  {
    id: 'pq',
    label: 'Négociation PQ',
    title: 'Négociation PQ',
    description: 'Algorithmes post-quantiques négociés avec chaque pair.',
    hash: '#/pq',
    icon: KeyRound,
  },
  {
    id: 'pki',
    label: 'PKI & confiance',
    title: 'PKI & confiance',
    description: 'Ancre de confiance, certificats et politique appliquée.',
    hash: '#/pki',
    icon: ShieldCheck,
  },
  {
    id: 'network',
    label: 'Réseau & filtrage',
    title: 'Réseau & filtrage',
    description: 'Interfaces, routes, pare-feu et filtrage du trafic.',
    hash: '#/reseau',
    icon: Network,
  },
  {
    id: 'system',
    label: 'Système',
    title: 'Système',
    description: 'Santé de la machine, configuration, mise à jour et journal.',
    hash: '#/systeme',
    icon: Server,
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
