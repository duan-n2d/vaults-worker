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
npm run migrate:local -- --persist-to "$work/d1"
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
  a.ok(sql.endsWith(', '+p+');'))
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
  a.deepEqual(data('update'),{name:'team/key',version:2})
  a.equal(data('updated_read').value,'example-vault-second')
  a.equal(data('updated_read').description,'first description')
  a.equal(data('updated_read').type,'api_key')
  const list=data('list')
  a.equal(list.length,1)
  a.deepEqual(Object.keys(list[0]).sort(),['description','name','type','updated_at','version'])
  a.equal(list[0].version,2)
  a.deepEqual(data('filter_api_key'),list)
  a.deepEqual(data('filter_generic_empty'),[])
  for (const label of ['invalid_secret_type', 'null_secret_type', 'invalid_filter', 'duplicate_filter', 'blank_filter'])
    a.deepEqual(data(label),{error:'invalid_secret_type'})
  a.deepEqual(data('list_after_delete'),[])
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
JS
req swagger_js 200 GET /swagger-ui-bundle.js ''
req vaults_js 200 GET /vaults.js ''
grep -q 'persistAuthorization: false' "$work/vaults_js.json"
req health_method 405 POST /health ''
req anonymous 401 GET /v1/secrets ''
req bad_token 401 GET /v1/secrets kv_0000000000000000000000000000000000000000000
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
a.deepEqual(t.results,[{n:2,hashes:2}])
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
req retype 200 PUT "$p" "$write_token" -d '{"value":"example-vault-recreated","type":"access_token"}'
req retyped_read 200 GET "$p" "$read_token"
req filter_access_token 200 GET '/v1/secrets?type=access_token' "$read_token"
js retype
echo 'All local Cloudflare Worker + D1 smoke checks passed.'
