// @vitest-environment jsdom

import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { useHashNav } from './useHashNav'

afterEach(() => {
  cleanup()
  window.location.hash = ''
})

describe('useHashNav', () => {
  it('reads the section from the current fragment', () => {
    window.location.hash = '#/pki'
    const { result } = renderHook(() => useHashNav())
    expect(result.current[0]).toBe('pki')
  })

  it('writes the fragment when a section is selected', () => {
    const { result } = renderHook(() => useHashNav())
    act(() => result.current[1]('peers'))
    expect(window.location.hash).toBe('#/pairs')
    expect(result.current[0]).toBe('peers')
  })

  it('follows fragment changes made outside the hook', () => {
    const { result } = renderHook(() => useHashNav())
    act(() => {
      window.location.hash = '#/systeme'
      window.dispatchEvent(new HashChangeEvent('hashchange'))
    })
    expect(result.current[0]).toBe('system')
  })
})
