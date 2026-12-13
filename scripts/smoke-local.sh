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
# Upgrade a populated, isolated pre-scope database before exercising the new API.
mv migrations/0003_vault_scopes.sql "$work/"
npm run migrate:local -- --persist-to "$work/d1"
node - "$work/legacy-token" <<'JS' > "$work/legacy.sql"
const fs=require('node:fs'), c=require('node:crypto')
const key=Buffer.from(fs.readFileSync('.dev.vars','utf8').trim().slice('MASTER_KEY='.length),'base64')
const token='kv_'+c.randomBytes(32).toString('base64url'), id=c.randomUUID()
const hash=c.createHash('sha256').update(token).digest('hex')
const iv=c.randomBytes(12), cipher=c.createCipheriv('aes-256-gcm',key,iv)
cipher.setAAD(Buffer.from('legacy/key|7'))
const ciphertext=Buffer.concat([cipher.update('legacy-value'),cipher.final(),cipher.getAuthTag()])
fs.writeFileSync(process.argv[2],token,{mode:0o600})
console.log(`INSERT INTO api_tokens (id,token_hash,can_write) VALUES ('${id}','${hash}',0);
INSERT INTO secrets (name,version,ciphertext,iv,description,updated_at,secret_type)
VALUES ('legacy/key',7,X'${ciphertext.toString('hex')}',X'${iv.toString('hex')}','legacy metadata','2026-01-01T00:00:00Z','api_key'),
       ('legacy-deleted',5,NULL,NULL,NULL,'2026-01-01T00:00:00Z','generic');
INSERT INTO audit_log (token_id,action,secret_name,ip,created_at)
VALUES ('${id}','list',NULL,'203.0.113.8','2026-01-01T00:00:00Z');`)
JS
"$W" d1 execute DB --local --persist-to "$work/d1" --file "$work/legacy.sql" > "$work/legacy.log"
mv "$work/0003_vault_scopes.sql" migrations/
npm run migrate:local -- --persist-to "$work/d1"
legacy_token="$(cat "$work/legacy-token")"
write_data="$(node "$root/scripts/create-token.mjs" --write --local)"
read_data="$(node "$root/scripts/create-token.mjs" --local)"
write_token="$(sed -n 's/^Token (copy once; keep private): //p' <<< "$write_data")"
read_token="$(sed -n 's/^Token (copy once; keep private): //p' <<< "$read_data")"
write_sql="$(sed -n 's/^.*--command "\(.*\)"$/\1/p' <<< "$write_data")"
read_sql="$(sed -n 's/^.*--command "\(.*\)"$/\1/p' <<< "$read_data")"
test -n "$write_token" && test -n "$read_token" && test -n "$write_sql" && test -n "$read_sql"
[[ "$write_sql" != *"$write_token"* && "$read_sql" != *"$read_token"* ]]
"$W" d1 execute DB --local --persist-to "$work/d1" --command "$write_sql $read_sql" > "$work/register.log"
node - "$write_token" "$read_token" "$write_sql" "$read_sql" <<'JS'
const a=require('node:assert/strict'), c=require('node:crypto')
const [w,r,ws,rs]=process.argv.slice(2)
a.match(w,/^kv_[A-Za-z0-9_-]{43}$/);a.notEqual(w,r)
for(const [t,sql,p] of [[w,ws,1],[r,rs,0]]) {
  a.ok(sql.includes(c.createHash('sha256').update(t).digest('hex')))
  a.ok(sql.endsWith(", "+p+", 'default');"))
}
JS

get_port() {
  node -e 'const s=require("node:net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})'
}
start() {
  port="$(get_port)"
  base="http://127.0.0.1:$port"
  # Group the child processes so the test always tears down its local server.
  set -m
  if [[ "${KEY_VAULT_MINIFLARE:-0}" == 1 ]]; then
    node miniflare-local.mjs "$port" "$work/d1" > "$work/worker.log" 2>&1 &
  else
    npm run dev -- --ip 127.0.0.1 --port "$port" --persist-to "$work/d1" > "$work/worker.log" 2>&1 &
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
  a.deepEqual(data('legacy_read'),{name:'legacy/key',version:7,description:'legacy metadata',updated_at:'2026-01-01T00:00:00Z',type:'api_key',value:'legacy-value'})
  a.deepEqual(data('legacy_read'),data('legacy_explicit'))
  a.deepEqual(data('legacy_scope'),{vault:'default',can_write:false})
  a.deepEqual(data('update'),{name:'team/key',version:2})
  a.equal(data('updated_read').value,'example-vault-second')
  a.equal(data('updated_read').description,'first description')
  a.equal(data('updated_read').type,'api_key')
  const list=data('list')
  a.deepEqual(list.map(x=>x.name),['legacy/key','team/key'])
  a.ok(list.every(x=>JSON.stringify(Object.keys(x).sort())===JSON.stringify(['description','name','type','updated_at','version'])))
  a.equal(list[1].version,2)
  a.deepEqual(data('filter_api_key'),list)
  a.deepEqual(data('filter_generic_empty'),[])
  for (const label of ['invalid_secret_type', 'null_secret_type', 'invalid_filter', 'duplicate_filter', 'blank_filter'])
    a.deepEqual(data(label),{error:'invalid_secret_type'})
  a.deepEqual(data('list_after_delete').map(x=>x.name),['legacy/key'])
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
if(kind==='retype'){
  a.deepEqual(data('retype'),{name:'team/key',version:4})
  a.equal(data('retyped_read').type,'access_token')
  a.equal(data('retyped_read').value,'example-vault-recreated')
  a.deepEqual(data('filter_access_token').map(x=>x.name),['team/key'])
}
JS
}

if [[ "${KEY_VAULT_MINIFLARE:-0}" == 1 ]]; then
  "$W" deploy --dry-run --outdir bundle > "$work/bundle.log" 2>&1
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
for (const method of ['get', 'put', 'delete']) assert.ok(doc.paths['/v1/secrets/{name}'][method])
for (const method of ['get', 'put', 'delete']) assert.ok(doc.paths['/v1/vaults/{vault}/secrets/{name}'][method])
assert.ok(doc.paths['/v1/vault'].get)
const ids = Object.values(doc.paths).flatMap(path => Object.values(path).map(x => x.operationId).filter(Boolean))
assert.equal(new Set(ids).size, ids.length)
JS
req swagger_js 200 GET /swagger-ui-bundle.js ''
req vaults_js 200 GET /vaults.js ''
grep -q 'persistAuthorization: false' "$work/vaults_js.json"
node - "$work/vaults_js.json" <<'JS'
const a=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm')
let cfg
const SwaggerUIBundle=input=>{cfg=input}
SwaggerUIBundle.presets={apis:{}}
vm.runInNewContext(fs.readFileSync(process.argv[2],'utf8'),{SwaggerUIBundle,URL,window:{location:{origin:'https://vaults.example'}}})
a.equal(cfg.persistAuthorization,false)
a.equal(cfg.validatorUrl,null)
for (const url of ['/openapi.json','/v1/vault','/v1/vaults/dev/secrets','/v1/vaults/dev/secrets/team%2Fkey','/v1/secrets']) {
  const req=cfg.requestInterceptor({url})
  a.equal(req.redirect,'error')
  a.equal(req.credentials,'omit')
}
for (const url of ['https://other.example/v1/vault','/v1/vaults/dev/tokens','/v1/vaults/%64ev/secrets'])
  a.throws(()=>cfg.requestInterceptor({url}))
JS
req health_method 405 POST /health ''
req anonymous 401 GET /v1/secrets ''
req bad_token 401 GET /v1/secrets kv_0000000000000000000000000000000000000000000
req legacy_read 200 GET /v1/secrets/legacy%2Fkey "$legacy_token"
req legacy_explicit 200 GET /v1/vaults/default/secrets/legacy%2Fkey "$legacy_token"
req legacy_scope 200 GET /v1/vault "$legacy_token"
req invalid_name 400 GET /v1/secrets/bad%24name "$write_token"
req unencoded_slash 400 GET /v1/secrets/team/key "$write_token"
req invalid_percent 400 GET /v1/secrets/%ZZ "$write_token"
req unsupported 405 POST "$p" "$write_token"
req unknown 404 GET /else "$write_token"
req read_only_put 403 PUT "$p" "$read_token" -d '{"value":"should-not-write"}'
req invalid_json 400 PUT "$p" "$write_token" -d '{"value":'
req invalid_type 400 PUT "$p" "$write_token" -d '{"value":12}'
req invalid_secret_type 400 PUT "$p" "$write_token" -d '{"value":"dummy","type":"unknown"}'
req null_secret_type 400 PUT "$p" "$write_token" -d '{"value":"dummy","type":null}'
req invalid_unicode 400 PUT "$p" "$write_token" -d '{"value":"\ud800"}'
req create 201 PUT "$p" "$write_token" -d '{"value":"example-vault-first","description":"first description","type":"api_key"}'
req read 200 GET "$p" "$read_token"
req update 200 PUT "$p" "$write_token" -d '{"value":"example-vault-second"}'
req updated_read 200 GET "$p" "$write_token"
req list 200 GET /v1/secrets "$read_token"
req filter_api_key 200 GET '/v1/secrets?type=api_key' "$read_token"
req filter_generic_empty 200 GET '/v1/secrets?type=generic' "$read_token"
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
  SELECT name, version, typeof(ciphertext) AS value_type, length(iv) AS iv_len, hex(ciphertext) AS sample_value FROM vault_secrets WHERE vault_id = 'default' AND name = 'team/key';
  SELECT action, COUNT(*) AS n, COUNT(DISTINCT token_id) AS tokens,
    SUM(ip = '203.0.113.8') AS expected_ip, SUM(created_at LIKE '%Z') AS expected_time
  FROM audit_log GROUP BY action ORDER BY action;
  SELECT COUNT(*) AS n, SUM(length(token_hash)=64) AS hashes FROM vault_tokens;
  SELECT vault_id, version, ciphertext IS NULL AS deleted FROM vault_secrets WHERE name = 'legacy-deleted';
  SELECT vault_id, action FROM audit_log WHERE id=1;
  SELECT COUNT(*) AS n FROM sqlite_schema WHERE type='table' AND name IN ('secrets','api_tokens');" > "$work/d1-inspect.json"
node - "$work/d1-inspect.json" <<'JS'
const fs=require('node:fs'),a=require('node:assert/strict')
const [v,l,t,tomb,audit,oldTables]=JSON.parse(fs.readFileSync(process.argv[2],'utf8'))
a.equal(v.results[0].value_type,'blob');a.equal(v.results[0].iv_len,12)
a.equal(v.results[0].version,3)
a.ok(!v.results[0].sample_value.includes(Buffer.from('example-vault-recreated').toString('hex').toUpperCase()))
a.deepEqual(l.results.map(x=>x.action),['create','delete','list','read','update'])
a.ok(l.results.every(x=>x.n===x.expected_ip&&x.n===x.expected_time))
a.equal(l.results.find(x=>x.action==='update').n,5)
a.equal(l.results.find(x=>x.action==='delete').n,1)
a.equal(l.results.find(x=>x.action==='read').tokens,3)
a.deepEqual(t.results,[{n:3,hashes:3}])
a.deepEqual(tomb.results,[{vault_id:'default',version:5,deleted:1}])
a.deepEqual(audit.results,[{vault_id:'default',action:'list'}])
a.deepEqual(oldTables.results,[{n:0}])
JS
echo 'PASS D1 ciphertext, IV, token hashes, audit fields and concurrent versions'
"$W" d1 execute DB --local --persist-to "$work/d1" --command "
 UPDATE vault_secrets SET ciphertext=(SELECT ciphertext FROM vault_secrets WHERE vault_id='default' AND name='tamper-one'),
 iv=(SELECT iv FROM vault_secrets WHERE vault_id='default' AND name='tamper-one') WHERE vault_id='default' AND name='tamper-two';
 UPDATE vault_secrets SET version=version+1 WHERE vault_id='default' AND name='tamper-one';" > "$work/tamper.log"
start
req tamper_name 500 GET /v1/secrets/tamper-two "$read_token"
req tamper_version 500 GET /v1/secrets/tamper-one "$read_token"
grep -q '"error":"internal_error"' "$work/tamper_name.json"
grep -q '"error":"internal_error"' "$work/tamper_version.json"
echo 'PASS AAD rejects ciphertext swapped by name or version'
req retype 200 PUT "$p" "$write_token" -d '{"value":"example-vault-recreated","type":"access_token"}'
req retyped_read 200 GET "$p" "$read_token"
req filter_access_token 200 GET '/v1/secrets?type=access_token' "$read_token"
js retype

stop
"$W" d1 execute DB --local --persist-to "$work/d1" --command "INSERT INTO vaults (id) VALUES ('dev'), ('prod');" > /dev/null
for args in '--vault' '--vault --write' '--vault Dev' '--vault dev --vault prod'; do
  # Intentionally split the fixture arguments.
  if node "$root/scripts/create-token.mjs" $args > "$work/invalid-token-args" 2>&1; then
    echo 'FAIL invalid token scope accepted' >&2; exit 1
  fi
  if grep -q '^Token ' "$work/invalid-token-args"; then
    echo 'FAIL token generated despite invalid scope' >&2; exit 1
  fi
done
register_test_token() {
  local result sql
  result="$(node "$root/scripts/create-token.mjs" --local "$@")"
  sql="$(sed -n 's/^.*--command "\(.*\)"$/\1/p' <<< "$result")"
  "$W" d1 execute DB --local --persist-to "$work/d1" --command "$sql" > /dev/null
  sed -n 's/^Token (copy once; keep private): //p' <<< "$result"
}
orphan="$(node "$root/scripts/create-token.mjs" --local --vault missing | sed -n 's/^.*--command "\(.*\)"$/\1/p')"
if "$W" d1 execute DB --local --persist-to "$work/d1" --command "$orphan" > "$work/orphan.log" 2>&1; then
  echo 'FAIL token registered in a nonexistent vault' >&2; exit 1
fi
dev_token="$(register_test_token --vault dev --write)"
dev_reader="$(register_test_token --vault dev)"
prod_token="$(register_test_token --vault prod --write)"
dev_path='/v1/vaults/dev/secrets/shared%2Fkey'
prod_path='/v1/vaults/prod/secrets/shared%2Fkey'
start
req dev_scope 200 GET /v1/vault "$dev_token"
req dev_reader_scope 200 GET /v1/vault "$dev_reader"
req discovery_unauth 401 GET /v1/vault ''
req discovery_wrong_method 405 POST /v1/vault "$dev_reader"
req rogue_vault 403 GET /v1/vaults/unknown/secrets "$dev_token"
req bad_vault 400 GET /v1/vaults/DEV/secrets "$dev_token"
req escaped_vault 400 GET /v1/vaults/%64ev/secrets "$dev_token"
req scoped_unauth 401 GET "$dev_path" ''
req dev_default_denied 403 GET /v1/secrets "$dev_token"
req default_dev_denied 403 GET "$dev_path" "$write_token"
req dev_prod_write_denied 403 PUT "$prod_path" "$dev_token" -d '{"invalid":'
req dev_readonly_denied 403 PUT "$dev_path" "$dev_reader" -d '{"value":"inactive"}'
req dev_create 201 PUT "$dev_path" "$dev_token" -d '{"value":"dev-value","type":"api_key"}'
req prod_create 201 PUT "$prod_path" "$prod_token" -d '{"value":"prod-value","type":"access_token"}'
req dev_read 200 GET "$dev_path" "$dev_reader"
req prod_read 200 GET "$prod_path" "$prod_token"
req dev_prod_get_denied 403 GET "$prod_path" "$dev_token"
req dev_prod_delete_denied 403 DELETE "$prod_path" "$dev_token"
req prod_dev_list_denied 403 GET /v1/vaults/dev/secrets "$prod_token"
req dev_list 200 GET '/v1/vaults/dev/secrets?type=api_key' "$dev_reader"
req prod_list 200 GET '/v1/vaults/prod/secrets?type=access_token' "$prod_token"
req dev_list_other_type 200 GET '/v1/vaults/dev/secrets?type=access_token' "$dev_reader"
req dev_update 200 PUT "$dev_path" "$dev_token" -d '{"value":"dev-updated"}'
req dev_delete 204 DELETE "$dev_path" "$dev_token"
req prod_still_present 200 GET "$prod_path" "$prod_token"
req dev_gone 404 GET "$dev_path" "$dev_reader"
req dev_recreate 201 PUT "$dev_path" "$dev_token" -d '{"value":"dev-recreated"}'
node - "$work" <<'JS'
const fs=require('node:fs'),a=require('node:assert/strict'),p=process.argv[2]
const read=l=>JSON.parse(fs.readFileSync(p+'/'+l+'.json','utf8'))
a.deepEqual(read('dev_scope'),{vault:'dev',can_write:true})
a.deepEqual(read('dev_reader_scope'),{vault:'dev',can_write:false})
for(const label of ['dev_prod_write_denied','dev_prod_get_denied','dev_prod_delete_denied','prod_dev_list_denied','rogue_vault','dev_default_denied','default_dev_denied'])
  a.deepEqual(read(label),{error:'forbidden'})
a.deepEqual(read('dev_create'),{name:'shared/key',version:1})
a.deepEqual(read('prod_create'),{name:'shared/key',version:1})
a.equal(read('dev_read').value,'dev-value')
a.equal(read('prod_read').value,'prod-value')
a.deepEqual(read('prod_still_present'),read('prod_read'))
a.equal(read('dev_update').version,2)
a.equal(read('dev_recreate').version,3)
for(const [label,type] of [['dev_list','api_key'],['prod_list','access_token']]){
  const rows=read(label);a.equal(rows.length,1);a.equal(rows[0].name,'shared/key')
  a.equal(rows[0].type,type);a.ok(!('value' in rows[0]))
}
a.deepEqual(read('dev_list_other_type'),[])
JS

# Verify vault ID is authenticated with a synthetic row of the same name/version.
req dev_aad 201 PUT /v1/vaults/dev/secrets/aad "$dev_token" -d '{"value":"dev-fixture"}'
req prod_aad 201 PUT /v1/vaults/prod/secrets/aad "$prod_token" -d '{"value":"prod-fixture"}'
stop
dev_reader_hash="$(node -e 'console.log(require("node:crypto").createHash("sha256").update(process.argv[1]).digest("hex"))' "$dev_reader")"
"$W" d1 execute DB --local --persist-to "$work/d1" --command "
 UPDATE vault_secrets SET ciphertext=(SELECT ciphertext FROM vault_secrets WHERE vault_id='dev' AND name='aad'),
 iv=(SELECT iv FROM vault_secrets WHERE vault_id='dev' AND name='aad') WHERE vault_id='prod' AND name='aad';
 DELETE FROM vault_tokens WHERE token_hash='$dev_reader_hash' AND vault_id='dev';" > "$work/scoped-aad.log"
"$W" d1 execute DB --local --persist-to "$work/d1" --json --command "
 SELECT a.vault_id, a.action, COUNT(*) AS n FROM audit_log AS a
 WHERE a.vault_id IN ('dev','prod') GROUP BY a.vault_id,a.action ORDER BY a.vault_id,a.action;
 SELECT COUNT(*) AS n FROM audit_log a JOIN vault_tokens t ON a.token_id=t.id WHERE a.vault_id<>t.vault_id;" > "$work/scoped-audit.json"
node - "$work/scoped-audit.json" <<'JS'
const a=require('node:assert/strict'),fs=require('node:fs')
const [audit,violations]=JSON.parse(fs.readFileSync(process.argv[2],'utf8'))
a.deepEqual(violations.results,[{n:0}])
a.deepEqual(audit.results,[
 {vault_id:'dev',action:'create',n:3},{vault_id:'dev',action:'delete',n:1},{vault_id:'dev',action:'list',n:2},
 {vault_id:'dev',action:'read',n:1},{vault_id:'dev',action:'update',n:1},
 {vault_id:'prod',action:'create',n:2},{vault_id:'prod',action:'list',n:1},{vault_id:'prod',action:'read',n:2},
])
JS
start
req prod_rejects_other_vault_ciphertext 500 GET /v1/vaults/prod/secrets/aad "$prod_token"
req dev_aad_still_valid 200 GET /v1/vaults/dev/secrets/aad "$dev_token"
req revoked_scoped_token 401 GET "$dev_path" "$dev_reader"
echo 'PASS legacy upgrade, vault segregation, audit attribution and revocation'
echo 'All local Cloudflare Worker + D1 smoke checks passed.'
