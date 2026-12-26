#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
FIXTURE="$ROOT/tests/fixtures/acme"
PROJECT="keylo-external-acme-$(openssl rand -hex 8)"
RUNTIME="$(mktemp -d /tmp/keylo-external-acme.XXXXXX)"
STARTED=0
compose() {
    docker compose --project-name "$PROJECT" --file "$FIXTURE/compose.yaml" \
        --file "$FIXTURE/external-client-compose.yaml" "$@"
}
cleanup() {
    local status=$? failed=0
    trap - EXIT
    set +e
    if [[ "$STARTED" == 1 ]]; then
        compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || failed=1
        [[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
        [[ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
        [[ -z "$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
    fi
    rm -rf -- "$RUNTIME" || failed=1
    if [[ "$failed" == 1 ]]; then
        printf 'Could not verify cleanup of %s.\n' "$PROJECT" >&2
        status=1
    else
        printf 'External ACME test resources cleaned.\n'
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in cargo docker curl dig openssl python3; do
    command -v "$tool" >/dev/null || { printf 'Missing %s.\n' "$tool" >&2; exit 1; }
done
umask 077
export KEYLO_EXTERNAL_ACME_WEBROOT="$RUNTIME/webroot"
mkdir -p "$KEYLO_EXTERNAL_ACME_WEBROOT/.well-known/acme-challenge" "$RUNTIME/state" "$RUNTIME/output"
chmod 755 "$KEYLO_EXTERNAL_ACME_WEBROOT" "$KEYLO_EXTERNAL_ACME_WEBROOT/.well-known" \
    "$KEYLO_EXTERNAL_ACME_WEBROOT/.well-known/acme-challenge"
chmod 700 "$RUNTIME/state"
compose config --quiet
STARTED=1
compose up -d --wait --wait-timeout 90
PEBBLE="$(compose ps -q pebble)"
DNS="$(compose ps -q challtestsrv)"
WEB="$(compose ps -q webroot)"
PORT="$(compose port pebble 14000 | sed 's/.*://')"
MGMT="$(compose port pebble 15000 | sed 's/.*://')"
DNS_MGMT="$(compose port challtestsrv 8055 | sed 's/.*://')"
DNS_PORT="$(docker port "$DNS" 8053/udp | sed 's/.*://')"
WEB_IP="$(docker inspect "$WEB" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
[[ -n "$PEBBLE" && -n "$DNS" && -n "$WEB_IP" && -n "$PORT" && -n "$MGMT" && -n "$DNS_MGMT" && -n "$DNS_PORT" ]]
docker cp "$PEBBLE:/test/certs/pebble.minica.pem" "$RUNTIME/directory-root.pem" >/dev/null
curl --fail --silent --show-error --retry 8 --retry-connrefused --retry-delay 1 --max-time 5 \
    --cacert "$RUNTIME/directory-root.pem" "https://localhost:$MGMT/roots/0" > "$RUNTIME/issuer-root.pem"
curl --fail --silent --show-error --max-time 5 --data '{"ip":""}' \
    "http://127.0.0.1:$DNS_MGMT/set-default-ipv4" >/dev/null
curl --fail --silent --show-error --max-time 5 \
    --data "{\"host\":\"keylo-acme.test\",\"addresses\":[\"$WEB_IP\"]}" \
    "http://127.0.0.1:$DNS_MGMT/add-a" >/dev/null
[[ "$(dig +short +time=2 +tries=1 @127.0.0.1 -p "$DNS_PORT" keylo-acme.test A)" == "$WEB_IP" ]]
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$RUNTIME/tls.key" -outform DER -out "$RUNTIME/request.der" \
    -subj /CN=keylo-acme.test -addext subjectAltName=DNS:keylo-acme.test >/dev/null 2>&1
python3 - "$RUNTIME" "$PORT" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
config = {
    'directory_url': f'https://localhost:{sys.argv[2]}/dir',
    'dns_names': ['keylo-acme.test'], 'state_dir': str(root / 'state'),
    'webroot': str(root / 'webroot'), 'csr_der': str(root / 'request.der'),
    'chain_pem': str(root / 'output' / 'chain.pem'),
    'directory_ca_pem': str(root / 'directory-root.pem'),
    'issuer_ca_pem': str(root / 'issuer-root.pem'), 'renew_before_seconds': 30,
}
(root / 'config.json').write_text(json.dumps(config))
PY
cd "$ROOT"
cargo build --locked --features external-acme --bin keylo
TARGET_DIR="$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
KEYLO="$TARGET_DIR/debug/keylo"
"$KEYLO" external-acme register "$RUNTIME/config.json" --agree-terms
[[ ! -e "$RUNTIME/state/registration-key.json" ]]
"$KEYLO" external-acme run "$RUNTIME/config.json"
[[ -s "$RUNTIME/output/chain.pem" ]]
compose logs --no-color webroot | grep -E 'GET /\.well-known/acme-challenge/[^ ]+ HTTP/1\.[01]" 200' >/dev/null
cp "$RUNTIME/state/order.json" "$RUNTIME/order-backup.json"
cp "$RUNTIME/output/chain.pem" "$RUNTIME/chain-backup.pem"
"$KEYLO" external-acme run "$RUNTIME/config.json"
cmp "$RUNTIME/state/order.json" "$RUNTIME/order-backup.json"
# Simulate a lost finalization acknowledgement. The same order must be read,
# even when the public output is missing.
python3 - "$RUNTIME/state/order.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
state = json.loads(p.read_text())
state['phase'] = 'finalizing'
p.write_text(json.dumps(state))
PY
rm -- "$RUNTIME/output/chain.pem"
"$KEYLO" external-acme run "$RUNTIME/config.json"
cmp "$RUNTIME/output/chain.pem" "$RUNTIME/chain-backup.pem"
python3 - "$RUNTIME/state/order.json" "$RUNTIME/order-backup.json" <<'PY'
import json, pathlib, sys
a, b = (json.loads(pathlib.Path(p).read_text()) for p in sys.argv[1:])
assert a['order_url'] == b['order_url'] and a['account_id'] == b['account_id']
assert a['phase'] == b['phase'] == 'complete'
PY

# A legacy completed state can recover a still-valid original chain and
# persist the verified expiry without creating a new order.
cp -R "$RUNTIME/state" "$RUNTIME/early-legacy-state"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
state = root / 'early-legacy-state/order.json'
data = json.loads(state.read_text())
del data['not_after']
state.write_text(json.dumps(data))
config = json.loads((root / 'config.json').read_text())
config['state_dir'] = str(root / 'early-legacy-state')
config['chain_pem'] = str(root / 'output/early-legacy-chain.pem')
(root / 'early-legacy-config.json').write_text(json.dumps(config))
PY
"$KEYLO" external-acme run "$RUNTIME/early-legacy-config.json"
cmp "$RUNTIME/output/early-legacy-chain.pem" "$RUNTIME/chain-backup.pem"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
original = json.loads((root / 'order-backup.json').read_text())
migrated = json.loads((root / 'early-legacy-state/order.json').read_text())
assert migrated['order_url'] == original['order_url']
assert migrated['not_after'] == original['not_after']
PY

# Restore a stale challenge left after the complete state was persisted.
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
state_path = root / 'state/order.json'
state = json.loads(state_path.read_text())
token, response = 'a' * 32, 'a' * 32 + '.test'
(root / 'webroot/.well-known/acme-challenge' / token).write_text(response)
state['challenges'] = [{'token': token, 'response': response}]
state_path.write_text(json.dumps(state))
PY
"$KEYLO" external-acme run "$RUNTIME/config.json"
[[ ! -e "$RUNTIME/webroot/.well-known/acme-challenge/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]]

# An unknown creation result must never create another order.
cp "$RUNTIME/state/order.json" "$RUNTIME/complete.json"
python3 - "$RUNTIME/state/order.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
s = json.loads(p.read_text())
s['phase'], s['order_url'] = 'creating', None
p.write_text(json.dumps(s))
PY
cp "$RUNTIME/state/order.json" "$RUNTIME/unknown.json"
if "$KEYLO" external-acme run "$RUNTIME/config.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/state/order.json" "$RUNTIME/unknown.json"
cp "$RUNTIME/complete.json" "$RUNTIME/state/order.json"

# A restored account must not redirect to a different ACME directory.
cp "$RUNTIME/state/account.json" "$RUNTIME/account-backup.json"
python3 - "$RUNTIME/state/account.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
account = json.loads(p.read_text())
account['credentials']['directory'] = 'https://invalid.example.test/directory'
p.write_text(json.dumps(account))
PY
if "$KEYLO" external-acme register "$RUNTIME/config.json" --agree-terms >/dev/null 2>&1; then exit 1; fi
cp "$RUNTIME/account-backup.json" "$RUNTIME/state/account.json"

# Failed validation and an excessive renewal window must preserve the old chain.
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
config = json.loads((root / 'config.json').read_text())
config['issuer_ca_pem'] = str(root / 'directory-root.pem')
(root / 'wrong-root.json').write_text(json.dumps(config))
config['issuer_ca_pem'] = str(root / 'issuer-root.pem')
config['renew_before_seconds'] = 120
(root / 'long-window.json').write_text(json.dumps(config))
PY
if "$KEYLO" external-acme run "$RUNTIME/wrong-root.json" >/dev/null 2>&1; then exit 1; fi
if "$KEYLO" external-acme run "$RUNTIME/long-window.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/output/chain.pem" "$RUNTIME/chain-backup.pem"
# A newly issued certificate with an excessive renewal window must not
# trigger another order on this or the next invocation.
mkdir -m 700 "$RUNTIME/fresh-window-state"
cp "$RUNTIME/state/account.json" "$RUNTIME/fresh-window-state/account.json"
cp "$RUNTIME/chain-backup.pem" "$RUNTIME/output/fresh-window.pem"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
config = json.loads((root / 'long-window.json').read_text())
config['state_dir'] = str(root / 'fresh-window-state')
config['chain_pem'] = str(root / 'output/fresh-window.pem')
(root / 'fresh-window.json').write_text(json.dumps(config))
config['renew_before_seconds'] = 30
(root / 'corrected-window.json').write_text(json.dumps(config))
PY
if "$KEYLO" external-acme run "$RUNTIME/fresh-window.json" >/dev/null 2>&1; then exit 1; fi
cp "$RUNTIME/fresh-window-state/order.json" "$RUNTIME/rejected-order.json"
if "$KEYLO" external-acme run "$RUNTIME/fresh-window.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/fresh-window-state/order.json" "$RUNTIME/rejected-order.json"
cmp "$RUNTIME/output/fresh-window.pem" "$RUNTIME/chain-backup.pem"
"$KEYLO" external-acme run "$RUNTIME/corrected-window.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
rejected = json.loads((root / 'rejected-order.json').read_text())
corrected = json.loads((root / 'fresh-window-state/order.json').read_text())
assert rejected['phase'] == 'rejected' and corrected['phase'] == 'complete'
assert rejected['order_url'] == corrected['order_url']
assert (root / 'output/fresh-window.pem').read_bytes() != (root / 'chain-backup.pem').read_bytes()
PY
# Enter the original certificate's renewal window while it is still valid.
WAIT=$(python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys, time
state = json.loads((pathlib.Path(sys.argv[1]) / 'order-backup.json').read_text())
print(max(0, state['not_after'] - int(time.time()) - 20))
PY
)
sleep "$WAIT"
# A CA may have issued the certificate before the local process saved its
# completion. Preserve two copies of that interrupted state for window/expiry
# recovery checks using the actual original Pebble order.
cp -R "$RUNTIME/state" "$RUNTIME/interrupted-window-state"
cp -R "$RUNTIME/state" "$RUNTIME/interrupted-expired-state"
cp "$RUNTIME/chain-backup.pem" "$RUNTIME/output/interrupted-window.pem"
cp "$RUNTIME/chain-backup.pem" "$RUNTIME/output/interrupted-expired.pem"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
for case in ('window', 'expired'):
    state_dir = root / f'interrupted-{case}-state'
    path = state_dir / 'order.json'
    state = json.loads(path.read_text())
    state.update(phase='finalizing', issued_at=None, not_after=None)
    if case == 'window':
        import time
        original = json.loads((root / 'order-backup.json').read_text())
        assert int(time.time()) < original['not_after'] <= int(time.time()) + 30
        # Older state files did not record when finalization was sent.
        state.pop('finalizing_at', None)
    path.write_text(json.dumps(state))
    config = json.loads((root / 'config.json').read_text())
    config.update(state_dir=str(state_dir), chain_pem=str(root / f'output/interrupted-{case}.pem'))
    (root / f'interrupted-{case}.json').write_text(json.dumps(config))
    if case == 'window':
        config['issuer_ca_pem'] = str(root / 'directory-root.pem')
        (root / 'interrupted-wrong-root.json').write_text(json.dumps(config))
PY
cp "$RUNTIME/interrupted-window-state/order.json" "$RUNTIME/interrupted-original.json"
if "$KEYLO" external-acme run "$RUNTIME/interrupted-wrong-root.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/interrupted-window-state/order.json" "$RUNTIME/interrupted-original.json"
cmp "$RUNTIME/output/interrupted-window.pem" "$RUNTIME/chain-backup.pem"
"$KEYLO" external-acme run "$RUNTIME/interrupted-window.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
old = json.loads((root / 'interrupted-original.json').read_text())
new = json.loads((root / 'interrupted-window-state/order.json').read_text())
assert new['phase'] == 'complete' and new['account_id'] == old['account_id']
assert new['order_url'] != old['order_url'] and new['not_after'] > 0
assert (root / 'output/interrupted-window.pem').read_bytes() != (root / 'chain-backup.pem').read_bytes()
PY
# A failed renewal must leave the existing public chain in place. Use a
# separate copy of the completed state so the missing-output case can run too.
cp -R "$RUNTIME/state" "$RUNTIME/failure-state"
cp "$RUNTIME/output/chain.pem" "$RUNTIME/output/failure-chain.pem"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
config = json.loads((root / 'config.json').read_text())
config['state_dir'] = str(root / 'failure-state')
config['chain_pem'] = str(root / 'output/failure-chain.pem')
(root / 'failure-config.json').write_text(json.dumps(config))
config['issuer_ca_pem'] = str(root / 'directory-root.pem')
(root / 'failure-wrong-root.json').write_text(json.dumps(config))
PY
if "$KEYLO" external-acme run "$RUNTIME/failure-wrong-root.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/output/failure-chain.pem" "$RUNTIME/chain-backup.pem"
cp "$RUNTIME/failure-state/order.json" "$RUNTIME/failure-order.json"
"$KEYLO" external-acme run "$RUNTIME/failure-config.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
failed = json.loads((root / 'failure-order.json').read_text())
recovered = json.loads((root / 'failure-state/order.json').read_text())
assert failed['phase'] == 'finalizing' and recovered['phase'] == 'complete'
assert failed['order_url'] == recovered['order_url']
PY
# A missing output inside the renewal window must create a new order.
rm -- "$RUNTIME/output/chain.pem"
"$KEYLO" external-acme run "$RUNTIME/config.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
old = json.loads((root / 'complete.json').read_text())
new = json.loads((root / 'state/order.json').read_text())
assert new['phase'] == 'complete' and new['account_id'] == old['account_id']
assert new['order_url'] != old['order_url'] and new['csr_sha256'] == old['csr_sha256']
assert (root / 'output/chain.pem').read_bytes() != (root / 'chain-backup.pem').read_bytes()
PY
openssl x509 -in "$RUNTIME/output/chain.pem" -pubkey -noout > "$RUNTIME/leaf-public.pem"
openssl req -inform DER -in "$RUNTIME/request.der" -pubkey -noout > "$RUNTIME/csr-public.pem"
cmp "$RUNTIME/leaf-public.pem" "$RUNTIME/csr-public.pem"

# A damaged completed state must never start a replacement order or alter the
# existing public chain. Restore the original state after the negative check.
cp "$RUNTIME/state/order.json" "$RUNTIME/renewed-order.json"
cp "$RUNTIME/output/chain.pem" "$RUNTIME/renewed-chain.pem"
python3 - "$RUNTIME/state/order.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
state = json.loads(p.read_text())
state['not_after'] = state['issued_at']
p.write_text(json.dumps(state))
PY
cp "$RUNTIME/state/order.json" "$RUNTIME/damaged-order.json"
if "$KEYLO" external-acme run "$RUNTIME/config.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/state/order.json" "$RUNTIME/damaged-order.json"
cmp "$RUNTIME/output/chain.pem" "$RUNTIME/renewed-chain.pem"
cp "$RUNTIME/renewed-order.json" "$RUNTIME/state/order.json"

# Simulate an older installation with no persisted expiry. Both this state
# and the current state must renew after a long outage and a lost output.
cp -R "$RUNTIME/state" "$RUNTIME/legacy-state"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
path = root / 'legacy-state/order.json'
state = json.loads(path.read_text())
del state['not_after']
path.write_text(json.dumps(state))
config = json.loads((root / 'config.json').read_text())
config['state_dir'] = str(root / 'legacy-state')
config['chain_pem'] = str(root / 'output/legacy-chain.pem')
(root / 'legacy-config.json').write_text(json.dumps(config))
PY
sleep 95
# The original interrupted order has now expired. Its chain must only be
# checked historically; the output must be a new, currently valid chain.
"$KEYLO" external-acme run "$RUNTIME/interrupted-expired.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
old = json.loads((root / 'interrupted-original.json').read_text())
new = json.loads((root / 'interrupted-expired-state/order.json').read_text())
assert new['phase'] == 'complete' and new['account_id'] == old['account_id']
assert new['order_url'] != old['order_url'] and new['not_after'] > 0
assert (root / 'output/interrupted-expired.pem').read_bytes() != (root / 'chain-backup.pem').read_bytes()
PY
rm -- "$RUNTIME/output/chain.pem"
"$KEYLO" external-acme run "$RUNTIME/config.json"
# Historical verification failure must preserve both the legacy state and the
# existing output. The correct root can then recover and renew the same order.
cp "$RUNTIME/renewed-chain.pem" "$RUNTIME/output/legacy-chain.pem"
cp "$RUNTIME/legacy-state/order.json" "$RUNTIME/legacy-order-before.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
config = json.loads((root / 'legacy-config.json').read_text())
config['issuer_ca_pem'] = str(root / 'directory-root.pem')
(root / 'legacy-wrong-root.json').write_text(json.dumps(config))
PY
if "$KEYLO" external-acme run "$RUNTIME/legacy-wrong-root.json" >/dev/null 2>&1; then exit 1; fi
cmp "$RUNTIME/legacy-state/order.json" "$RUNTIME/legacy-order-before.json"
cmp "$RUNTIME/output/legacy-chain.pem" "$RUNTIME/renewed-chain.pem"
rm -- "$RUNTIME/output/legacy-chain.pem"
"$KEYLO" external-acme run "$RUNTIME/legacy-config.json"
python3 - "$RUNTIME" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
old = json.loads((root / 'renewed-order.json').read_text())
for folder, chain in [('state', 'chain.pem'), ('legacy-state', 'legacy-chain.pem')]:
    new = json.loads((root / folder / 'order.json').read_text())
    assert new['phase'] == 'complete' and new['account_id'] == old['account_id']
    assert new['order_url'] != old['order_url'] and new['csr_sha256'] == old['csr_sha256']
    assert new['not_after'] > old['not_after']
    assert (root / 'output' / chain).read_bytes() != (root / 'renewed-chain.pem').read_bytes()
PY
printf 'External ACME CLI, HTTP-01 webroot, renewal and order recovery passed.\n'
