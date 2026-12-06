import assert from 'node:assert/strict'
import { describeIpv6 } from './build/gateway-ipv6.mjs'

export function fuzz(data) {
  let status
  try {
    status = JSON.parse(data.toString('utf8'))
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
    return
  }
  const result = describeIpv6(status)
  assert.equal(result.kind === 'installed', status === 'installed')
  assert.equal(typeof result.label, 'string')
  assert.equal(typeof result.reason === 'string', result.kind === 'unavailable')
}
