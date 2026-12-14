import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { stripTypeScriptTypes } from 'node:module'

const modules = {
  'gateway-ipv6': '../../web/src/ipv6.ts',
  'orion-profile-document': '../../apps/orion/src/profileDocument.ts',
}

const output = new URL('./build/', import.meta.url)
await mkdir(output, { recursive: true })
for (const [name, path] of Object.entries(modules)) {
  const contents = await readFile(new URL(path, import.meta.url), 'utf8')
  await writeFile(new URL(`${name}.mjs`, output), stripTypeScriptTypes(contents))
}
