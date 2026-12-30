import { describe, expect, it } from 'vitest'

import { fullAddress, shortAddress } from './gatewayAddress'

describe('gatewayAddress', () => {
  it('a_bare_host_takes_the_default_port_and_shows_without_it', () => {
    expect(fullAddress(' 203.0.113.7 ')).toBe('203.0.113.7:51820')
    expect(fullAddress('vpn.example:443')).toBe('vpn.example:443')
    expect(fullAddress('2001:db8::1')).toBe('[2001:db8::1]:51820')
    expect(fullAddress('[2001:db8::1]:443')).toBe('[2001:db8::1]:443')
    expect(fullAddress('')).toBe('')
    expect(shortAddress('203.0.113.7:51820')).toBe('203.0.113.7')
    expect(shortAddress('[2001:db8::1]:51820')).toBe('2001:db8::1')
    expect(shortAddress('vpn.example:443')).toBe('vpn.example:443')
  })
})
