import { createHash, randomBytes, randomUUID } from 'node:crypto';

const args = process.argv.slice(2);
const valid = new Set(['--write', '--local']);
if (args.some(arg => !valid.has(arg)) || new Set(args).size !== args.length) {
  console.error('Usage: npm run token -- [--write] [--local]');
  process.exit(1);
}
const token = 'kv_' + randomBytes(32).toString('base64url');
const hash = createHash('sha256').update(token).digest('hex');
const id = randomUUID();
const permission = args.includes('--write') ? 1 : 0;
const target = args.includes('--local') ? '--local' : '--remote';
const sql = `INSERT INTO api_tokens (id, token_hash, can_write) VALUES ('${id}', '${hash}', ${permission});`;
console.log('Token (copy once; keep private): ' + token);
console.log('Register only its hash:');
console.log(`npx wrangler d1 execute DB ${target} --command "${sql}"`);
