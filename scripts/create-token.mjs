import { createHash, randomBytes, randomUUID } from 'node:crypto';

const args = process.argv.slice(2);
const flags = new Set();
let vault = 'default';
function usage() {
  console.error('Usage: npm run token -- [--vault <id>] [--write] [--local]');
  process.exit(1);
}
for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (!['--write', '--local', '--vault'].includes(arg) || flags.has(arg)) usage();
  flags.add(arg);
  if (arg === '--vault') {
    vault = args[++i];
    if (!vault || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(vault)) usage();
  }
}
const token = 'kv_' + randomBytes(32).toString('base64url');
const hash = createHash('sha256').update(token).digest('hex');
const id = randomUUID();
const permission = flags.has('--write') ? 1 : 0;
const target = flags.has('--local') ? '--local' : '--remote';
const sql = `INSERT INTO vault_tokens (id, token_hash, can_write, vault_id) VALUES ('${id}', '${hash}', ${permission}, '${vault}');`;
console.log('Token (copy once; keep private): ' + token);
console.log(`Register only its hash in vault "${vault}":`);
console.log(`npx wrangler d1 execute DB ${target} --command "${sql}"`);
