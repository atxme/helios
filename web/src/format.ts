/**
 * Turning machine numbers into something an operator reads at a glance.
 *
 * Every function here is total and pure — `null` in, an em dash out — because
 * the daemon reports plenty of values as "not observed", and a formatter that
 * threw on those would take a whole view down with it.
 */

/** Byte counters, in the units WireGuard tooling uses. */
export function formatBytes(bytes: number | null): string {
  if (bytes === null) return '—'
  if (bytes < 1024) return `${bytes} o`
  const units = ['Kio', 'Mio', 'Gio', 'Tio']
  let value = bytes / 1024
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`
}

/** Throughput, per second. */
export function formatBps(bps: number): string {
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)} Mb/s`
  if (bps >= 1_000) return `${Math.round(bps / 1_000)} kb/s`
  return `${bps} b/s`
}

/**
 * A span of time in its shortest form: `59 s`, `2 min`, `2 h`, `2 j`.
 *
 * Coarse above a minute, for the same reason as `formatAge`: the digits that
 * would change on every refresh are not what an operator acts on.
 */
export function formatSpan(seconds: number): string {
  if (seconds < 60) return `${seconds} s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`
  if (seconds < 86_400) return `${Math.floor(seconds / 3600)} h`
  return `${Math.floor(seconds / 86_400)} j`
}

/**
 * An age, spoken the way someone would say it out loud.
 *
 * Deliberately coarse above a minute: nobody acts differently on "il y a 4 min
 * 12 s" than on "il y a 4 min", and the extra digits make a table flicker on
 * every refresh.
 */
export function formatAge(seconds: number | null): string {
  if (seconds === null) return 'jamais'
  if (seconds < 5) return "à l’instant"
  return `il y a ${formatSpan(seconds)}`
}

/** `hh:mm:ss`, zero-padded, for a counter that ticks on screen. */
export function formatDuration(seconds: number): string {
  const pad = (value: number) => String(value).padStart(2, '0')
  const safe = Math.max(0, Math.floor(seconds))
  return `${pad(Math.floor(safe / 3600))}:${pad(Math.floor((safe / 60) % 60))}:${pad(safe % 60)}`
}

/** A WireGuard key, shortened but still comparable by eye. */
export function shortKey(key: string): string {
  return key.length <= 20 ? key : `${key.slice(0, 8)}…${key.slice(-6)}`
}
