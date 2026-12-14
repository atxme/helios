import { describe, expect, it } from 'vitest'
import { formatAge, formatSpan } from './format'

describe('formatSpan', () => {
  it('spells a span in its largest whole unit, flooring', () => {
    expect(formatSpan(59)).toBe('59 s')
    expect(formatSpan(60)).toBe('1 min')
    expect(formatSpan(3_599)).toBe('59 min')
    expect(formatSpan(7_200)).toBe('2 h')
    expect(formatSpan(86_399)).toBe('23 h')
    expect(formatSpan(172_800)).toBe('2 j')
  })
})

describe('formatAge', () => {
  it('reads an age as a moment ago, relative to now', () => {
    expect(formatAge(null)).toBe('jamais')
    expect(formatAge(3)).toBe("à l’instant")
    expect(formatAge(42)).toBe('il y a 42 s')
    expect(formatAge(300)).toBe('il y a 5 min')
    expect(formatAge(7_200)).toBe('il y a 2 h')
    expect(formatAge(172_800)).toBe('il y a 2 j')
  })
})
