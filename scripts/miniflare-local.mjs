// Test-only launcher for runners where Wrangler's network-interface probe fails.
// The caller creates the temp D1 and .dev.vars. No remote bindings or tunnels.
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { Miniflare, convertV4MiniflareOptions } from 'miniflare'

const [port, d1State] = process.argv.slice(2)
const model = await readFile('.dev.vars', 'utf8')
const key = /^MASTER_KEY=([A-Za-z0-9+/]{43}=)$/m.exec(model)?.[1]
if (!port || !d1State || !key) throw new Error('Invalid local fixture')
const settings = await readFile('wrangler.toml', 'utf8')
const databaseId = /^database_id = "([a-f0-9-]{36})"$/m.exec(settings)?.[1]
const compatibilityDate = /^compatibility_date = "([0-9-]{10})"$/m.exec(settings)?.[1]
if (!databaseId || !compatibilityDate) throw new Error('Invalid test config')
const mf = new Miniflare(convertV4MiniflareOptions({
  host: '127.0.0.1', port: Number(port), modules: true, scriptPath: './bundle/index.js',
  compatibilityDate, bindings: { MASTER_KEY: key },
  assets: { directory: "./public", routerConfig: { has_user_worker: true }, run_worker_first: ["/health", "/v1/*"] },
  d1Databases: { DB: databaseId }, resourcePersistencePath: join(d1State, 'v3'),
}))
for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, async () => {
  await mf.dispose()
  process.exit(0)
})
await mf.ready
