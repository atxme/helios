/** The gateway's WireGuard port, supplied when only a host is typed. */
const DEFAULT_PORT = '51820'
/** The last address an enrolment succeeded with. Public, not a secret. */
const KEY = 'helios.gateway-address'

/** `host:port` from what was typed: a bare IP or name takes the default port. */
export function fullAddress(typed: string): string {
  const value = typed.trim()
  if (value === '' || /^\[.*\]:\d{1,5}$/.test(value)) return value
  const colons = value.split(':').length - 1
  if (colons === 1) return value
  const host = colons > 1 && !value.startsWith('[') ? `[${value}]` : value
  return `${host}:${DEFAULT_PORT}`
}

/** What the field shows: the default port is left out. */
export function shortAddress(address: string): string {
  const suffix = `:${DEFAULT_PORT}`
  if (!address.endsWith(suffix)) return address
  return address.slice(0, -suffix.length).replace(/^\[(.*)\]$/, '$1')
}

export const rememberedAddress = (): string => window.localStorage.getItem(KEY) ?? ''

export const rememberAddress = (address: string) => window.localStorage.setItem(KEY, address)
