import assert from 'node:assert/strict'
import { decodeProfileDocument } from './build/orion-profile-document.mjs'

export function fuzz(data) {
  const bytes = Uint8Array.from(data)
  const decoded = decodeProfileDocument(bytes.buffer)
  const utf8 = new TextEncoder().encode(` ${decoded}`)
  assert.equal(decodeProfileDocument(utf8.buffer), ` ${decoded}`)
}
