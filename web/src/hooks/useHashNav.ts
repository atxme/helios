import { useCallback, useEffect, useState } from 'react'
import { hashFor, navFromHash } from '../navigation'
import type { NavId } from '../navigation'

/**
 * The current section, kept in the URL fragment so that each section can be
 * linked to and survives a reload. Follows fragment changes made by the
 * browser (back, forward, typed address) as well as those made by the setter.
 */
export function useHashNav(): [NavId, (id: NavId) => void] {
  const [nav, setNav] = useState<NavId>(() => navFromHash(window.location.hash))

  useEffect(() => {
    const onHashChange = () => setNav(navFromHash(window.location.hash))
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  const select = useCallback((id: NavId) => {
    // The state is set here rather than left to the `hashchange` event, which
    // the browser delivers asynchronously.
    setNav(id)
    window.location.hash = hashFor(id)
  }, [])

  return [nav, select]
}
