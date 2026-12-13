import { createHash, randomBytes, randomUUID } from 'node:crypto';

function usage() {
  console.error('Usage: npm run token -- [--write] [--local] [--name <label>] [--expires <ISO timestamp with zone or positive days>] [--scope <prefix>]');
  process.exit(1);
}

function expiry(value, now) {
  let ms;
  if (/^[1-9]\d*$/.test(value)) {
    const days = Number(value);
    if (!Number.isSafeInteger(days)) usage();
    ms = now + days * 86_400_000;
  } else {
    const iso = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,3})?)?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
    if (!iso) usage();
    const date = new Date(iso[1] + 'T00:00:00.000Z');
    if (!Number.isFinite(date.valueOf()) || date.toISOString().slice(0, 10) !== iso[1]) usage();
    ms = Date.parse(value);
  }
  if (!Number.isFinite(ms) || ms <= now || ms > Date.parse('9999-12-31T23:59:59.999Z')) usage();
  return new Date(ms).toISOString();
}

const args = process.argv.slice(2);
const now = Date.now();
const flags = new Set();
let name = null;
let expiresAt = null;
let scope = '';
for (let i = 0; i < args.length; i++) {
  const flag = args[i];
  if (!['--write', '--local', '--name', '--expires', '--scope'].includes(flag) || flags.has(flag)) usage();
  flags.add(flag);
  if (flag === '--write' || flag === '--local') continue;
  const value = args[++i];
  if (!value || value.startsWith('--')) usage();
  if (flag === '--name') {
    if (!value.trim() || Buffer.byteLength(value) > 128 || /[\x00-\x1f\x7f]/.test(value)) usage();
    name = value;
  } else if (flag === '--expires') {
    expiresAt = expiry(value, now);
  } else {
    if (!/^[A-Za-z0-9_.\-/]{1,128}$/.test(value)) usage();
    scope = value;
  }
}

const token = 'kv_' + randomBytes(32).toString('base64url');
const hash = createHash('sha256').update(token).digest('hex');
const id = randomUUID();
const permission = flags.has('--write') ? 1 : 0;
const target = flags.has('--local') ? '--local' : '--remote';
// The printed Wrangler command cannot bind parameters. Hex-encode user input
// as SQL text literals so it cannot introduce SQL or shell syntax.
const sqlText = (text) => text === null ? 'NULL' : `CAST(X'${Buffer.from(text, 'utf8').toString('hex')}' AS TEXT)`;
const sql = 'INSERT INTO api_tokens (id, token_hash, can_write, name, created_at, expires_at, revoked_at, last_used_at, scope_prefix) ' +
  `VALUES ('${id}', '${hash}', ${permission}, ${sqlText(name)}, ${sqlText(new Date(now).toISOString())}, ${sqlText(expiresAt)}, NULL, NULL, ${sqlText(scope)});`;
console.log('Token (copy once; keep private): ' + token);
console.log('Register only its hash:');
console.log(`npx wrangler d1 execute DB ${target} --command "${sql}"`);
if (scope) console.error('Prefix is staged only; this Worker rejects the token until prefix authorization is implemented.');
