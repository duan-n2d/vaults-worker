import { decodeUtf8, decrypt, encodeUtf8, encrypt, importMasterKey, sha256Hex } from './crypto'

interface Env { DB: D1Database; MASTER_KEY?: string }
type Token = { id: string; can_write: 0 | 1; vault_id: string }
const vaultIdPattern = /^[a-z0-9][a-z0-9_-]{0,31}$/
const secretTypes = ['generic', 'api_key', 'access_token', 'app_password', 'database_credentials', 'encryption_key'] as const
type SecretType = typeof secretTypes[number]
const isSecretType = (value: unknown): value is SecretType =>
  typeof value === 'string' && (secretTypes as readonly string[]).includes(value)
type Metadata = { name: string; version: number; description: string | null; updated_at: string; type: SecretType }
type BlobValue = number[] | ArrayBuffer
type Secret = Metadata & { ciphertext: BlobValue; iv: BlobValue }
type VersionRow = { version: number; description: string | null; secret_type: SecretType; active: 0 | 1 }
type Action = 'list' | 'read' | 'create' | 'update' | 'delete'
const limit = 64 * 1024
const descriptionLimit = 1024
// JSON may represent each input byte using up to six ASCII bytes of escaping.
const bodyLimit = 6 * (limit + descriptionLimit) + 2048
const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
const json = (body: unknown, status = 200, extra?: HeadersInit) => {
  const h = new Headers(extra)
  for (const [key, value] of Object.entries(headers)) h.set(key, value)
  return Response.json(body, { status, headers: h })
}
const error = (message: string, status: number, extra?: HeadersInit) => json({ error: message }, status, extra)
const methodNotAllowed = (allow: string) => error('method_not_allowed', 405, { Allow: allow })
class InputError extends Error {
  constructor(readonly bodyCode: string, readonly status: number) { super(bodyCode) }
}

async function authenticate(c: Request, db: D1Database): Promise<Token | null> {
  const auth = c.headers.get('Authorization')
  const matched = auth?.match(/^Bearer ([A-Za-z0-9_~-]{43,128})$/i)?.[1]
  if (!matched) return null
  const hash = await sha256Hex(matched)
  return db.prepare('SELECT id, can_write, vault_id FROM vault_tokens WHERE token_hash = ?').bind(hash).first<Token>()
}

function parseName(segment: string) {
  if (!segment || segment.includes('/')) return null
  // WHATWG URLs normalize "."/".." before the Worker receives a Request.
  // The documented transport escape recovers just these two valid names.
  if (/^%252e(?:%252e)?$/i.test(segment)) return segment.length === 5 ? '.' : '..'
  try {
    const name = decodeURIComponent(segment)
    return /^[A-Za-z0-9_.\-/]{1,128}$/.test(name) ? name : null
  } catch { return null }
}

function audit(
  db: D1Database, token: Token, action: Action, name: string | null, ip: string | null, at: string,
  guard?: { sql: string; params: unknown[] },
) {
  const base = 'INSERT INTO audit_log (token_id, action, secret_name, ip, created_at, vault_id) '
  return guard
    ? db.prepare(base + 'SELECT ?, ?, ?, ?, ?, ? WHERE ' + guard.sql)
        .bind(token.id, action, name, ip, at, token.vault_id, ...guard.params)
    : db.prepare(base + 'VALUES (?, ?, ?, ?, ?, ?)').bind(token.id, action, name, ip, at, token.vault_id)
}

async function readLimited(request: Request): Promise<unknown> {
  const size = request.headers.get('Content-Length')
  if (size && /^\d+$/.test(size) && Number(size) > bodyLimit) throw new InputError('request_too_large', 413)
  if (!request.body) throw new InputError('invalid_json', 400)
  const reader = request.body.getReader()
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false })
  let length = 0
  let result = ''
  try {
    for (;;) {
      const chunk = await reader.read()
      if (chunk.done) break
      length += chunk.value.byteLength
      if (length > bodyLimit) throw new InputError('request_too_large', 413)
      result += text.decode(chunk.value, { stream: true })
    }
    return JSON.parse(result + text.decode())
  } catch (cause) {
    if (cause instanceof InputError) throw cause
    throw new InputError('invalid_json', 400)
  } finally {
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}

async function readPut(request: Request) {
  const body = await readLimited(request)
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new InputError('invalid_body', 400)
  const { value, description, type } = body as { value?: unknown; description?: unknown; type?: unknown }
  if (typeof value !== 'string' || (description !== undefined && typeof description !== 'string'))
    throw new InputError('invalid_body', 400)
  if (type !== undefined && !isSecretType(type)) throw new InputError('invalid_secret_type', 400)
  const bytes = encodeUtf8(value)
  if (bytes.byteLength > limit) throw new InputError('value_too_large', 413)
  if (decodeUtf8(bytes) !== value) throw new InputError('invalid_unicode', 400)
  if (description !== undefined) {
    const desc = encodeUtf8(description)
    if (desc.byteLength > descriptionLimit) throw new InputError('description_too_large', 413)
    if (decodeUtf8(desc) !== description) throw new InputError('invalid_unicode', 400)
  }
  return { bytes, description, type }
}

function checked<T>(results: D1Result<T>[]): D1Result<T>[] {
  if (results.some((r) => !r.success)) throw new Error('Database operation failed')
  return results
}

async function put(request: Request, env: Env, token: Token, name: string, ip: string | null) {
  const vault = token.vault_id
  const { bytes, description, type } = await readPut(request)
  const key = await importMasterKey(env.MASTER_KEY)
  try {
    for (let attempt = 0; attempt < 6; attempt++) {
      const old = await env.DB.prepare(
        'SELECT version, description, secret_type, (ciphertext IS NOT NULL) AS active FROM vault_secrets WHERE vault_id = ? AND name = ?',
      ).bind(vault, name).first<VersionRow>()
      const version = (old?.version ?? 0) + 1
      if (!Number.isSafeInteger(version)) throw new Error('Version overflow')
      const { ciphertext, iv } = await encrypt(key, vault, name, version, bytes)
      const at = new Date().toISOString()
      const desc = description ?? old?.description ?? null
      const category = type ?? (old?.active ? old.secret_type : 'generic')
      // Both audit and mutation use the same guard in one D1 transaction.
      // Hidden tombstones keep versions unique even across delete/recreate.
      const guard = old
        ? { sql: 'EXISTS (SELECT 1 FROM vault_secrets WHERE vault_id = ? AND name = ? AND version = ? AND (ciphertext IS NOT NULL) = ?)',
            params: [vault, name, old.version, old.active] }
        : { sql: 'NOT EXISTS (SELECT 1 FROM vault_secrets WHERE vault_id = ? AND name = ?)', params: [vault, name] }
      const mutate = old
        ? env.DB.prepare('UPDATE vault_secrets SET version = ?, ciphertext = ?, iv = ?, description = ?, updated_at = ?, secret_type = ? WHERE vault_id = ? AND name = ? AND version = ? AND (ciphertext IS NOT NULL) = ?')
            .bind(version, ciphertext, iv, desc, at, category, vault, name, old.version, old.active)
        : env.DB.prepare('INSERT INTO vault_secrets (vault_id, name, version, ciphertext, iv, description, updated_at, secret_type) SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM vault_secrets WHERE vault_id = ? AND name = ?)')
            .bind(vault, name, version, ciphertext, iv, desc, at, category, vault, name)
      const [auditResult, change] = checked(await env.DB.batch([
        audit(env.DB, token, old?.active ? 'update' : 'create', name, ip, at, guard),
        mutate,
      ]))
      if (auditResult?.meta.changes !== change?.meta.changes) throw new Error('Audit invariant failed')
      if (change?.meta.changes === 1) return json({ name, version }, old?.active ? 200 : 201)
    }
    return error('write_conflict_retry', 500)
  } finally {
    bytes.fill(0)
  }
}

const toBytes = (blob: BlobValue) => Array.isArray(blob) ? Uint8Array.from(blob) : new Uint8Array(blob)
const LEGACY_ROOT = '/v1/secrets'
function parseRoute(path: string) {
  if (path === LEGACY_ROOT || path.startsWith(LEGACY_ROOT + '/'))
    return { vault: 'default', resource: path.slice(LEGACY_ROOT.length) }
  const scoped = /^\/v1\/vaults\/([^/]+)\/secrets(\/.*)?$/.exec(path)
  return scoped ? { vault: scoped[1]!, resource: scoped[2] ?? '' } : null
}

async function handle(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url)
  const path = url.pathname
  if (path === '/health') return request.method === 'GET' ? json({ ok: true }) : methodNotAllowed('GET')
  const discovery = path === '/v1/vault'
  const route = parseRoute(path)
  if (!discovery && !route) return error('not_found', 404)
  const token = await authenticate(request, env.DB)
  if (!token) return error('unauthorized', 401, { 'WWW-Authenticate': 'Bearer' })
  const vault = token.vault_id
  if (!vaultIdPattern.test(vault)) return error('forbidden', 403)
  if (discovery) {
    return request.method === 'GET' ? json({ vault, can_write: token.can_write === 1 }) : methodNotAllowed('GET')
  }
  if (!route || !vaultIdPattern.test(route.vault)) return error('invalid_vault', 400)
  // Compare authorization before filters, item names, D1 lookups, auditing, or crypto.
  if (route.vault !== vault) return error('forbidden', 403)
  const list = route.resource === ''
  const time = new Date().toISOString()
  const rawIp = request.headers.get('cf-connecting-ip')
  const ip = rawIp && rawIp.length <= 64 ? rawIp : null
  if (list) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    const filters = url.searchParams.getAll('type')
    const type = filters[0]
    if (filters.length > 1 || (type !== undefined && !isSecretType(type)))
      return error('invalid_secret_type', 400)
    const query = 'SELECT name, version, description, updated_at, secret_type AS type FROM vault_secrets WHERE vault_id = ? AND ciphertext IS NOT NULL'
    const [records] = checked(await env.DB.batch<Metadata>([
      type === undefined
        ? env.DB.prepare(query + ' ORDER BY name').bind(vault)
        : env.DB.prepare(query + ' AND secret_type = ? ORDER BY name').bind(vault, type),
      audit(env.DB, token, 'list', null, ip, time),
    ]))
    return json(records?.results ?? [])
  }
  if (!['GET','PUT','DELETE'].includes(request.method)) return methodNotAllowed('GET, PUT, DELETE')
  const name = parseName(route.resource.slice(1))
  if (!name) return error('invalid_name', 400)
  if (request.method !== 'GET' && !token.can_write) return error('forbidden', 403)
  if (request.method === 'PUT') return put(request, env, token, name, ip)
  if (request.method === 'DELETE') {
    const [logged, result] = checked(await env.DB.batch([
      audit(env.DB, token, 'delete', name, ip, time, {
        sql: 'EXISTS (SELECT 1 FROM vault_secrets WHERE vault_id = ? AND name = ? AND ciphertext IS NOT NULL)', params: [vault, name],
      }),
      env.DB.prepare("UPDATE vault_secrets SET ciphertext = NULL, iv = NULL, description = NULL, secret_type = 'generic', updated_at = ? WHERE vault_id = ? AND name = ? AND ciphertext IS NOT NULL").bind(time, vault, name),
    ]))
    if (logged?.meta.changes !== result?.meta.changes) throw new Error('Audit invariant failed')
    return result?.meta.changes === 1 ? new Response(null, { status: 204, headers }) : error('not_found', 404)
  }
  const [rows] = checked(await env.DB.batch<Secret>([
    env.DB.prepare('SELECT name, version, description, updated_at, secret_type AS type, ciphertext, iv FROM vault_secrets WHERE vault_id = ? AND name = ? AND ciphertext IS NOT NULL').bind(vault, name),
    audit(env.DB, token, 'read', name, ip, time, {
      sql: 'EXISTS (SELECT 1 FROM vault_secrets WHERE vault_id = ? AND name = ? AND ciphertext IS NOT NULL)', params: [vault, name],
    }),
  ]))
  const record = rows?.results[0]
  if (!record) return error('not_found', 404)
  const key = await importMasterKey(env.MASTER_KEY)
  const value = await decrypt(key, vault, record.name, record.version, toBytes(record.ciphertext), toBytes(record.iv))
  return json({ name: record.name, value, version: record.version, description: record.description, updated_at: record.updated_at, type: record.type })
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try { return await handle(request, env) }
    catch (cause) {
      if (cause instanceof InputError) return error(cause.bodyCode, cause.status)
      // Do not log exception payload, headers, credentials or plaintext.
      return error('internal_error', 500)
    }
  },
} satisfies ExportedHandler<Env>
