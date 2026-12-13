#!/usr/bin/env bash
# Creates an isolated copy and fake keys; never uses an existing local or remote vault.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
umask 077
work="$(mktemp -d)"
pid=''
stop() {
  if [[ -n "$pid" ]]; then
    kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=''
  fi
}
cleanup() { stop; rm -rf -- "$work"; }
trap cleanup EXIT
mkdir -p "$work/app"
cp -R "$root/src" "$root/migrations" "$root/public" "$root/wrangler.toml" "$root/package.json" "$work/app/"
cp "$root/scripts/miniflare-local.mjs" "$work/app/miniflare-local.mjs"
ln -s "$root/node_modules" "$work/app/node_modules"
cd "$work/app"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export WRANGLER_SEND_METRICS=false WRANGLER_LOG_PATH="$work/wrangler.log" CI=1 NO_PROXY=127.0.0.1,localhost
W=./node_modules/.bin/wrangler
node -e 'process.stdout.write("MASTER_KEY="+require("node:crypto").randomBytes(32).toString("base64")+"\n")' > .dev.vars
# Populate the legacy schema before applying any new migrations.
mkdir "$work/upgrade"
mv migrations/0002_audit_v2.sql migrations/0003_tokens_and_keys.sql migrations/0004_secret_types.sql "$work/upgrade/"
npm run migrate:local -- --persist-to "$work/d1"
legacy_token="$(node -e 'console.log("kv_"+require("node:crypto").randomBytes(32).toString("base64url"))')"
node - "$legacy_token" > "$work/legacy.sql" <<'JS'
const {readFileSync} = require('node:fs')
const {createHash,createCipheriv,randomBytes} = require('node:crypto')
const key=Buffer.from(readFileSync('.dev.vars','utf8').trim().slice('MASTER_KEY='.length),'base64')
const hash=createHash('sha256').update(process.argv[2]).digest('hex')
const iv=randomBytes(12)
const cipher=createCipheriv('aes-256-gcm',key,iv)
cipher.setAAD(Buffer.from('legacy/item|7'))
const blob=Buffer.concat([cipher.update('legacy-fixture'),cipher.final(),cipher.getAuthTag()])
console.log(`
 INSERT INTO api_tokens (id,token_hash,can_write) VALUES ('legacy', '${hash}', 1);
 INSERT INTO secrets (name,version,ciphertext,iv,description,updated_at) VALUES
 ('legacy/item',7,X'${blob.toString('hex')}',X'${iv.toString('hex')}','legacy','2020-01-01T00:00:00.000Z'),
 ('legacy/deleted',4,NULL,NULL,NULL,'2020-01-01T00:00:00.000Z');
 INSERT INTO audit_log (id,token_id,action,secret_name,ip,created_at)
 VALUES (7,'legacy','list',NULL,'203.0.113.8','2020-01-01T00:00:00.000Z');
`)
JS
"$W" d1 execute DB --local --persist-to "$work/d1" --file "$work/legacy.sql" > "$work/seed.log"
legacy_rows_sql="SELECT name,version,hex(ciphertext) AS ciphertext,hex(iv) AS iv,description,updated_at FROM secrets ORDER BY name;"
"$W" d1 execute DB --local --persist-to "$work/d1" --json --command "$legacy_rows_sql" > "$work/legacy-before.json"
mv "$work/upgrade/"*.sql migrations/
npm run migrate:local -- --persist-to "$work/d1"
"$W" d1 execute DB --local --persist-to "$work/d1" --json --command "$legacy_rows_sql" > "$work/legacy-after.json"
node - "$work/legacy-before.json" "$work/legacy-after.json" <<'JS'
const a=require('node:assert/strict'), fs=require('node:fs')
const read=path=>JSON.parse(fs.readFileSync(path,'utf8'))[0].results
a.deepEqual(read(process.argv[2]),read(process.argv[3]))
JS
generate() {
  local label="$1" data token sql
  shift
  data="$(node "$root/scripts/create-token.mjs" --local "$@" 2>"$work/$label.cli.log")"
  token="$(sed -n 's/^Token (copy once; keep private): //p' <<< "$data")"
  sql="$(sed -n 's/^.*--command "\(.*\)"$/\1/p' <<< "$data")"
  test -n "$token" && test -n "$sql"
  node - "$token" "$sql" <<'JS'
const a=require('node:assert/strict'), c=require('node:crypto')
const [t,sql]=process.argv.slice(2)
a.match(t,/^kv_[A-Za-z0-9_-]{43}$/)
a.ok(sql.includes(c.createHash('sha256').update(t).digest('hex')))
a.ok(!sql.includes(t))
JS
  printf '%s\n' "$sql" >> "$work/registrations.sql"
  printf '%s' "$token"
}
write_token="$(generate writer --write --name 'Smoke writer' --expires 2)"
read_token="$(generate reader --name "Tester' s" --expires 2099-01-02T03:04:05+07:00)"
scoped_token="$(generate scoped --scope team/ --write)"
expired_token="$(generate expired --name 'Expired fixture' --write)"
revoked_token="$(generate revoked --name 'Revoked fixture' --write)"
for invalid in 0 -1 tomorrow 2029-02-30T01:02:03Z 2029-01-01T00:00; do
  if node "$root/scripts/create-token.mjs" --local --expires "$invalid" > "$work/bad-token.out" 2>/dev/null || [[ -s "$work/bad-token.out" ]]; then
    echo 'FAIL invalid expiry accepted or produced a token' >&2
    exit 1
  fi
done
"$W" d1 execute DB --local --persist-to "$work/d1" --file "$work/registrations.sql" > "$work/register.log"
"$W" d1 execute DB --local --persist-to "$work/d1" --command "
 UPDATE api_tokens SET expires_at='2000-01-01T00:00:00.000Z' WHERE name='Expired fixture';
 UPDATE api_tokens SET revoked_at='2000-01-01T00:00:00.000Z' WHERE name='Revoked fixture';" > "$work/lifecycle.log"

get_port() {
  node -e 'const s=require("node:net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})'
}
start() {
  port="$(get_port)"
  base="http://127.0.0.1:$port"
  # Group the child processes so the test always tears down its local server.
  set -m
  if [[ "${KEY_VAULT_MINIFLARE:-0}" == 1 ]]; then
    node miniflare-local.mjs "$port" "${state:-$work/d1}" > "$work/worker.log" 2>&1 &
  else
    npm run dev -- --ip 127.0.0.1 --port "$port" --persist-to "${state:-$work/d1}" > "$work/worker.log" 2>&1 &
  fi
  pid=$!
  set +m
  for _ in {1..80}; do
    if curl --noproxy '*' -fsS "$base/health" -o /dev/null 2>/dev/null; then return; fi
    if ! kill -0 "$pid" 2>/dev/null; then cat "$work/worker.log" >&2; return 1; fi
    sleep .25
  done
  cat "$work/worker.log" >&2
  echo 'Local Worker did not become ready.' >&2
  return 1
}
req() {
  local label="$1" want="$2" verb="$3" path="$4" token="${5:-}" out got
  shift 5
  local auth=()
  if [[ -n "$token" ]]; then auth=(-H "Authorization: Bearer $token"); fi
  out="$work/$label.json"
  got="$(curl --noproxy '*' -sS --max-time 20 -o "$out" -D "$work/$label.headers" -w '%{http_code}' \
       -X "$verb" "$base$path" "${auth[@]}" -H 'cf-connecting-ip: 203.0.113.8' "$@")"
  if [[ "$got" != "$want" ]]; then
    printf 'FAIL %s: expected %s, got %s\n' "$label" "$want" "$got" >&2
    return 1
  fi
  printf 'PASS %s → %s\n' "$label" "$got"
}
js() {
  node - "$work" "$@" <<'JS'
const fs=require('node:fs'),a=require('node:assert/strict')
const [d,kind]=process.argv.slice(2)
const data=(label)=>JSON.parse(fs.readFileSync(d+'/'+label+'.json','utf8'))
if(kind==='routes'){
  a.deepEqual(data('health'),{ok:true})
  a.deepEqual(data('anonymous'),{error:'unauthorized'})
  a.deepEqual(data('bad_token'),{error:'unauthorized'})
  a.deepEqual(data('create'),{name:'team/key',version:1})
  a.equal(data('read').value,'example-vault-first')
  a.equal(data('read').description,'first description')
  a.equal(data('read').type,'api_key')
  a.deepEqual(data('update'),{name:'team/key',version:2})
  a.equal(data('updated_read').value,'example-vault-second')
  a.equal(data('updated_read').description,'first description')
  a.equal(data('updated_read').type,'api_key')
  const list=data('list').filter(row=>row.name!=='legacy/item')
  a.equal(list.length,1)
  a.deepEqual(Object.keys(list[0]).sort(),['description','name','type','updated_at','version'])
  a.equal(list[0].version,2)
  a.deepEqual(data('filter_api_key'),list)
  a.deepEqual(data('filter_existing_generic').map(r=>r.name),['legacy/item'])
  for (const label of ['invalid_secret_type','null_secret_type','invalid_filter','duplicate_filter','blank_filter'])
    a.deepEqual(data(label),{error:'invalid_secret_type'})
  a.deepEqual(data('list_after_delete').map(row=>row.name),['legacy/item'])
  a.deepEqual(data('recreate'),{name:'team/key',version:3})
  a.equal(data('recreated_read').type,'generic')
  a.equal(data('read_large').value,'é'.repeat(32768))
  a.equal(data('read_empty').value,'')
  a.equal(data('read_bom').value,'\ufeffsurvives')
  a.equal(data('read_dot').name,'.')
  a.equal(data('read_dotdot').name,'..')
  a.equal(fs.statSync(d+'/delete.json').size,0)
  a.match(fs.readFileSync(d+'/read.headers','utf8'),/^cache-control:\s*no-store/im)
  a.match(fs.readFileSync(d+'/unsupported.headers','utf8'),/^allow:\s*GET, PUT, DELETE/im)
  a.deepEqual([1,2,3,4].map(i=>data('concurrent'+i).version).sort(),[2,3,4,5])
}
JS
}

bundle_source() {
  ./node_modules/.bin/esbuild src/index.ts --bundle --format=esm --outfile=bundle/index.js > "$work/bundle.log" 2>&1
}
if [[ "${KEY_VAULT_MINIFLARE:-0}" == 1 ]]; then
  bundle_source
  echo 'Using Miniflare directly for the local HTTP server (no network-interface listing).'
fi
start
p='/v1/secrets/team%2Fkey'
req health 200 GET /health ''
req swagger 200 GET / ''
grep -q 'Vaults · Swagger UI' "$work/swagger.json"
grep -qi "connect-src 'self'" "$work/swagger.headers"
req openapi 200 GET /openapi.json ''
node - "$work/openapi.json" <<'JS'
const assert = require('node:assert/strict')
const doc = JSON.parse(require('node:fs').readFileSync(process.argv[2], 'utf8'))
assert.deepEqual(doc.security, [{ VaultToken: [] }])
assert.deepEqual(doc.paths['/health'].get.security, [])
assert.equal(doc.components.securitySchemes.VaultToken.scheme, 'bearer')
for (const op of [doc.paths['/v1/secrets'].get, ...['get','put','delete'].map(m=>doc.paths['/v1/secrets/{name}'][m])]) {
  assert.match(op.responses['401'].description,/expired.*revoked/)
  assert.match(op.responses['403'].description,/staged prefix/)
}
JS
req swagger_js 200 GET /swagger-ui-bundle.js ''
req vaults_js 200 GET /vaults.js ''
grep -q 'persistAuthorization: false' "$work/vaults_js.json"
req health_method 405 POST /health ''
req anonymous 401 GET /v1/secrets ''
req bad_token 401 GET /v1/secrets kv_0000000000000000000000000000000000000000000
req expired_token 401 GET /v1/secrets "$expired_token"
req revoked_token 401 PUT /v1/secrets/team%2Fkey "$revoked_token" -d '{"value":"blocked"}'
req scope_pending_list 403 GET /v1/secrets "$scoped_token"
req scope_pending_item 403 PUT /v1/secrets/team%2Fkey "$scoped_token" -d '{"value":"blocked"}'
req invalid_name 400 GET /v1/secrets/bad%24name "$write_token"
req unencoded_slash 400 GET /v1/secrets/team/key "$write_token"
req invalid_percent 400 GET /v1/secrets/%ZZ "$write_token"
req unsupported 405 POST "$p" "$write_token"
req unknown 404 GET /else "$write_token"
req read_only_put 403 PUT "$p" "$read_token" -d '{"value":"should-not-write"}'
req invalid_json 400 PUT "$p" "$write_token" -d '{"value":'
req invalid_type 400 PUT "$p" "$write_token" -d '{"value":12}'
req invalid_unicode 400 PUT "$p" "$write_token" -d '{"value":"\ud800"}'
req invalid_secret_type 400 PUT "$p" "$write_token" -d '{"value":"dummy","type":"unknown"}'
req null_secret_type 400 PUT "$p" "$write_token" -d '{"value":"dummy","type":null}'
req create 201 PUT "$p" "$write_token" -d '{"value":"example-vault-first","description":"first description","type":"api_key"}'
req read 200 GET "$p" "$read_token"
req update 200 PUT "$p" "$write_token" -d '{"value":"example-vault-second"}'
req updated_read 200 GET "$p" "$write_token"
req list 200 GET /v1/secrets "$read_token"
req filter_api_key 200 GET '/v1/secrets?type=api_key' "$read_token"
req filter_existing_generic 200 GET '/v1/secrets?type=generic' "$read_token"
req invalid_filter 400 GET '/v1/secrets?type=unknown' "$read_token"
req duplicate_filter 400 GET '/v1/secrets?type=generic&type=api_key' "$read_token"
req blank_filter 400 GET '/v1/secrets?type=' "$read_token"
req unauthorized_filter 401 GET '/v1/secrets?type=api_key' ''
req read_only_delete 403 DELETE "$p" "$read_token"
req delete 204 DELETE "$p" "$write_token"
req read_missing 404 GET "$p" "$read_token"
req delete_missing 404 DELETE "$p" "$write_token"
req list_after_delete 200 GET /v1/secrets "$read_token"
req recreate 201 PUT "$p" "$write_token" -d '{"value":"example-vault-recreated"}'
req recreated_read 200 GET "$p" "$read_token"
node - "$work" <<'JS'
const fs=require('node:fs'); const dir=process.argv[2]
for(const [name,count] of [['limit',32768],['over',32769]])fs.writeFileSync(dir+'/'+name,JSON.stringify({value:'é'.repeat(count)}))
fs.writeFileSync(dir+'/huge',JSON.stringify({value:'a'.repeat(405000)}))
JS
req write_large 201 PUT /v1/secrets/large "$write_token" --data-binary @"$work/limit"
req read_large 200 GET /v1/secrets/large "$read_token"
req large_rejected 413 PUT /v1/secrets/large "$write_token" --data-binary @"$work/over"
req body_rejected 413 PUT /v1/secrets/large "$write_token" --data-binary @"$work/huge"
name="$(printf 'a%.0s' {1..128})"
req name_128 201 PUT "/v1/secrets/$name" "$write_token" -d '{"value":""}'
req read_empty 200 GET "/v1/secrets/$name" "$read_token"
req name_129 400 GET "/v1/secrets/${name}a" "$read_token"
req write_bom 201 PUT /v1/secrets/bom "$write_token" -d '{"value":"\ufeffsurvives"}'
req read_bom 200 GET /v1/secrets/bom "$read_token"
req create_dot 201 PUT /v1/secrets/%252E "$write_token" -d '{"value":"dot"}'
req read_dot 200 GET /v1/secrets/%252E "$read_token"
req create_dotdot 201 PUT /v1/secrets/%252E%252E "$write_token" -d '{"value":"dotdot"}'
req read_dotdot 200 GET /v1/secrets/%252E%252E "$read_token"
req init_concurrent 201 PUT /v1/secrets/concurrent "$write_token" -d '{"value":"zero"}'
pids=()
for x in {1..4}; do
  req "concurrent$x" 200 PUT /v1/secrets/concurrent "$write_token" -d "{\"value\":\"writer$x\"}" &
  pids+=("$!")
done
for ppid in "${pids[@]}"; do wait "$ppid"; done
req tamper_one 201 PUT /v1/secrets/tamper-one "$write_token" -d '{"value":"synthetic-one"}'
req tamper_two 201 PUT /v1/secrets/tamper-two "$write_token" -d '{"value":"synthetic-two"}'
js routes
if grep -Fq -e "$write_token" -e "$read_token" -e "example-vault-recreated" "$work/worker.log"; then
  echo "FAIL sensitive data in Worker log" >&2; exit 1
fi
stop
"$W" d1 execute DB --local --persist-to "$work/d1" --json --command "
  SELECT name, version, typeof(ciphertext) AS value_type, length(iv) AS iv_len, hex(ciphertext) AS sample_value FROM secrets WHERE name = 'team/key';
  SELECT action, COUNT(*) AS n, COUNT(DISTINCT token_id) AS tokens,
    SUM(ip = '203.0.113.8') AS expected_ip, SUM(created_at LIKE '%Z') AS expected_time
  FROM audit_log GROUP BY action ORDER BY action;
  SELECT COUNT(*) AS n, SUM(length(token_hash)=64) AS hashes FROM api_tokens;" > "$work/d1-inspect.json"
node - "$work/d1-inspect.json" <<'JS'
const fs=require('node:fs'),a=require('node:assert/strict')
const [v,l,t]=JSON.parse(fs.readFileSync(process.argv[2],'utf8'))
a.equal(v.results[0].value_type,'blob');a.equal(v.results[0].iv_len,12)
a.equal(v.results[0].version,3)
a.ok(!v.results[0].sample_value.includes(Buffer.from('example-vault-recreated').toString('hex').toUpperCase()))
a.deepEqual(l.results.map(x=>x.action),['create','delete','list','read','update'])
a.ok(l.results.every(x=>x.n===x.expected_ip&&x.n===x.expected_time))
a.equal(l.results.find(x=>x.action==='update').n,5)
a.equal(l.results.find(x=>x.action==='delete').n,1)
a.equal(l.results.find(x=>x.action==='read').tokens,2)
a.deepEqual(t.results,[{n:6,hashes:6}])
JS
echo 'PASS D1 ciphertext, IV, token hashes, audit fields and concurrent versions'
"$W" d1 execute DB --local --persist-to "$work/d1" --command "
 UPDATE secrets SET ciphertext=(SELECT ciphertext FROM secrets WHERE name='tamper-one'),
 iv=(SELECT iv FROM secrets WHERE name='tamper-one') WHERE name='tamper-two';
 UPDATE secrets SET version=version+1 WHERE name='tamper-one';" > "$work/tamper.log"
start
req tamper_name 500 GET /v1/secrets/tamper-two "$read_token"
req tamper_version 500 GET /v1/secrets/tamper-one "$read_token"
grep -q '"error":"internal_error"' "$work/tamper_name.json"
grep -q '"error":"internal_error"' "$work/tamper_version.json"
echo 'PASS AAD rejects ciphertext swapped by name or version'
req legacy_read 200 GET /v1/secrets/legacy%2Fitem "$legacy_token"
req legacy_recreate 201 PUT /v1/secrets/legacy%2Fdeleted "$legacy_token" -d '{"value":"legacy-recreated"}'
node - "$work" <<'JS'
const a=require('node:assert/strict'), fs=require('node:fs'), dir=process.argv[2]
const read=name=>JSON.parse(fs.readFileSync(dir+'/'+name+'.json','utf8'))
a.deepEqual(read('legacy_read'),{name:'legacy/item',version:7,value:'legacy-fixture',description:'legacy',updated_at:'2020-01-01T00:00:00.000Z',type:'generic'})
a.deepEqual(read('legacy_recreate'),{name:'legacy/deleted',version:5})
JS
stop
d1() { "$W" d1 execute DB --local --persist-to "$work/d1" "$@"; }
d1 --json --command "
 SELECT id,token_id,action,secret_name,ip,created_at,outcome,secret_version,request_id FROM audit_log WHERE id=7;
 SELECT min(id) AS next_id FROM audit_log WHERE id>7;
 SELECT key_id, secret_type FROM secrets WHERE name='legacy/item';
 SELECT name,can_write,created_at,expires_at,revoked_at,last_used_at,scope_prefix FROM api_tokens WHERE id='legacy';
 SELECT name,expires_at FROM api_tokens WHERE name='Tester'' s';
 SELECT COUNT(*) AS denied_rows FROM audit_log WHERE token_id IN (
   SELECT id FROM api_tokens WHERE revoked_at IS NOT NULL OR expires_at<'2001-01-01T00:00:00.000Z' OR scope_prefix<>''
 );" > "$work/upgrade.json"
node - "$work/upgrade.json" <<'JS'
const a=require('node:assert/strict'),fs=require('node:fs')
const [log,next,secret,token,tool,denied]=JSON.parse(fs.readFileSync(process.argv[2],'utf8')).map(r=>r.results[0])
a.deepEqual(log,{id:7,token_id:'legacy',action:'list',secret_name:null,ip:'203.0.113.8',created_at:'2020-01-01T00:00:00.000Z',outcome:'success',secret_version:null,request_id:null})
a.deepEqual(next,{next_id:8})
a.deepEqual(secret,{key_id:'k1',secret_type:'generic'})
a.deepEqual(token,{name:null,can_write:1,created_at:null,expires_at:null,revoked_at:null,last_used_at:null,scope_prefix:''})
a.deepEqual(tool,{name:"Tester' s",expires_at:'2099-01-01T20:04:05.000Z'})
a.deepEqual(denied,{denied_rows:0})
JS
if d1 --command "UPDATE audit_log SET outcome='error' WHERE id=7;" > "$work/guard.log" 2>&1; then
  echo 'FAIL audit update trigger' >&2; exit 1
fi
grep -q 'audit_log update is not allowed' "$work/guard.log"
if d1 --command 'DELETE FROM audit_log WHERE id=8;' > "$work/guard.log" 2>&1; then
  echo 'FAIL audit retention trigger' >&2; exit 1
fi
grep -q 'audit_log row is within retention' "$work/guard.log"
d1 --json --command 'DELETE FROM audit_log WHERE id=7 RETURNING id;' > "$work/old-audit-delete.json"
node - "$work/old-audit-delete.json" <<'JS'
const a=require('node:assert/strict'),fs=require('node:fs')
a.deepEqual(JSON.parse(fs.readFileSync(process.argv[2],'utf8'))[0].results,[{id:7}])
JS
echo 'PASS populated upgrade, token lifecycle, appended audit IDs and retention triggers'
# Simulate separate installations using only temporary local configuration and state.
cp .dev.vars "$work/original.vars"
cp wrangler.toml "$work/original.toml"
stage_id="$(node -p 'require("node:crypto").randomUUID()')"
STAGE_ID="$stage_id" node --input-type=module - <<'JS'
import {readFileSync,writeFileSync} from 'node:fs'
const before=readFileSync('wrangler.toml','utf8')
const after=before.replace(/^database_id = "[a-f0-9-]{36}"$/m,`database_id = "${process.env.STAGE_ID}"`)
if (after===before) throw new Error('Missing isolated D1 configuration')
writeFileSync('wrangler.toml',after)
JS
node -e 'process.stdout.write("MASTER_KEY="+require("node:crypto").randomBytes(32).toString("base64")+"\n")' > .dev.vars
: > "$work/registrations.sql"
stage_token="$(generate staging --write --name 'Staging writer')"
state="$work/staging-d1"
npm run migrate:local -- --persist-to "$state" > "$work/staging-migrations.log"
"$W" d1 execute DB --local --persist-to "$state" --file "$work/registrations.sql" > "$work/staging-registration.log"
start
req staging_rejects_prod 401 GET "$p" "$write_token"
req staging_starts_empty 404 GET "$p" "$stage_token"
req staging_create 201 PUT "$p" "$stage_token" -d '{"value":"staging-only","type":"access_token"}'
req staging_read 200 GET "$p" "$stage_token"
stop
mv "$work/original.vars" .dev.vars
mv "$work/original.toml" wrangler.toml
unset state
start
req prod_rejects_staging 401 GET "$p" "$stage_token"
req prod_retype 200 PUT "$p" "$write_token" -d '{"value":"example-vault-recreated","type":"access_token"}'
req prod_read 200 GET "$p" "$read_token"
req prod_filter 200 GET '/v1/secrets?type=access_token' "$read_token"
node - "$work" <<'JS'
const a=require('node:assert/strict'), fs=require('node:fs'), dir=process.argv[2]
const read=name=>JSON.parse(fs.readFileSync(dir+'/'+name+'.json','utf8'))
a.deepEqual(read('staging_create'),{name:'team/key',version:1})
a.equal(read('staging_read').value,'staging-only')
a.equal(read('staging_read').type,'access_token')
a.deepEqual(read('prod_retype'),{name:'team/key',version:4})
a.equal(read('prod_read').value,'example-vault-recreated')
a.equal(read('prod_read').type,'access_token')
a.deepEqual(read('prod_filter').map(r=>r.name),['team/key'])
JS
stop
echo 'PASS two isolated environments, keys, token sets and independent same-name records'

# Optional: replay the original main Worker against the migrated database.
if [[ -n "${KEY_VAULT_LEGACY_SRC:-}" ]]; then
  cp "$KEY_VAULT_LEGACY_SRC/"{index,crypto}.ts src/
  if [[ "${KEY_VAULT_MINIFLARE:-0}" == 1 ]]; then bundle_source; fi
  start
  req previous_worker_read 200 GET /v1/secrets/legacy%2Fitem "$legacy_token"
  req previous_worker_put 201 PUT /v1/secrets/old-worker-path "$legacy_token" -d '{"value":"synthetic-old-worker"}'
  req previous_worker_delete 204 DELETE /v1/secrets/old-worker-path "$legacy_token"
  stop
  echo 'PASS original Worker read/write/delete after applying the new schema'
fi
echo 'All local Cloudflare Worker + D1 smoke checks passed.'
