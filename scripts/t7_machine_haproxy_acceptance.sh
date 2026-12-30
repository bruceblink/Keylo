#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURE="$ROOT/tests/fixtures/t7/machine-haproxy"
REF="${1:-HEAD}"
RUN_ID="$(openssl rand -hex 6)"
PROJECT="keylo-t7-machine-haproxy-$RUN_ID"
IMAGE="keylo-t7-machine-haproxy:$RUN_ID"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keylo-machine-haproxy.XXXXXX")"
chmod 700 "$WORK_DIR"
export KEYLO_HAPROXY_RUNTIME_DIR="$WORK_DIR/runtime"
export KEYLO_HAPROXY_FIXTURE_DIR="$FIXTURE"
export KEYLO_HAPROXY_CONFIG="$FIXTURE/haproxy.cfg"
export KEYLO_HAPROXY_IMAGE="$IMAGE"
export KEYLO_HAPROXY_DATABASE="keylo_haproxy_$RUN_ID"
STACK_STARTED=0
IMAGE_STARTED=0
OBSERVED_PORTS=""
CANDIDATE="unresolved"

compose() {
    docker compose --project-name "$PROJECT" --file "$FIXTURE/compose.yaml" "$@"
}

cleanup() {
    local result=$? cleanup_error=0
    trap - EXIT
    set +e
    if [[ "$STACK_STARTED" == 1 ]]; then
        if ! compose down --volumes --remove-orphans --timeout 15 >/dev/null 2>&1; then
            printf 'cleanup failed for Compose project %s\n' "$PROJECT" >&2
            cleanup_error=1
        fi
    fi
    for port in $OBSERVED_PORTS; do
        if ! python3 - "$port" <<'PY'
import socket
import sys
import time

port = int(sys.argv[1])
for _ in range(20):
    with socket.socket() as connection:
        connection.settimeout(0.2)
        if connection.connect_ex(("127.0.0.1", port)) != 0:
            break
    time.sleep(0.25)
else:
    raise SystemExit(f"loopback port {port} remains open after cleanup")
PY
        then
            cleanup_error=1
        fi
    done
    if [[ "$IMAGE_STARTED" == 1 ]] && docker image inspect "$IMAGE" >/dev/null 2>&1; then
        if ! docker image rm "$IMAGE" >/dev/null 2>&1; then
            printf 'cleanup failed for image %s\n' "$IMAGE" >&2
            cleanup_error=1
        fi
    fi
    if ! rm -rf -- "$WORK_DIR"; then
        printf 'cleanup failed for temporary runtime directory\n' >&2
        cleanup_error=1
    fi
    if [[ "$result" == 0 && "$cleanup_error" == 0 ]]; then
        printf 'T7 HAProxy machine acceptance and cleanup passed: candidate=%s project=%s\n' "$CANDIDATE" "$PROJECT"
    else
        printf 'T7 HAProxy machine acceptance or cleanup failed: project=%s\n' "$PROJECT" >&2
        result=1
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { printf 'T7 HAProxy machine acceptance failed: %s\n' "$1" >&2; exit 1; }

for command in docker git openssl cargo rustup python3 tar shasum; do
    command -v "$command" >/dev/null 2>&1 || fail "missing command: $command"
done
docker info >/dev/null
docker buildx version >/dev/null
docker compose version >/dev/null
docker image inspect haproxy:3.2-bookworm >/dev/null
docker image inspect postgres:17-alpine >/dev/null
printf 'HAProxy image: %s\n' "$(docker image inspect --format '{{.Id}} {{.Architecture}}' haproxy:3.2-bookworm)"
rustup run stable rustc -Vv
case "$(docker info --format '{{.Architecture}}')" in
    aarch64|arm64) PLATFORM=linux/arm64 ;;
    x86_64|amd64) PLATFORM=linux/amd64 ;;
    *) fail 'unsupported Docker architecture' ;;
esac
CANDIDATE="$(git -C "$ROOT" rev-parse --verify "${REF}^{commit}")"
mkdir -p "$WORK_DIR/source" "$KEYLO_HAPROXY_RUNTIME_DIR"/{keylo,proxy,client}
git -C "$ROOT" archive --format=tar "$CANDIDATE" > "$WORK_DIR/source.tar"
ARCHIVE_SHA="$(shasum -a 256 "$WORK_DIR/source.tar" | awk '{print $1}')"
tar -xf "$WORK_DIR/source.tar" -C "$WORK_DIR/source"
printf 'candidate=%s archive_sha256=%s platform=%s\n' "$CANDIDATE" "$ARCHIVE_SHA" "$PLATFORM"

IMAGE_STARTED=1
docker buildx build --platform "$PLATFORM" --target backend --load --progress plain \
    --tag "$IMAGE" --file "$WORK_DIR/source/Dockerfile" "$WORK_DIR/source"
printf 'Keylo image: %s\n' "$(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$IMAGE")"

openssl rand -hex 32 > "$KEYLO_HAPROXY_RUNTIME_DIR/admin-password"
openssl rand -hex 32 > "$KEYLO_HAPROXY_RUNTIME_DIR/runtime-password"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$KEYLO_HAPROXY_RUNTIME_DIR/keylo/jwt-private.pem" 2>/dev/null
openssl pkey -in "$KEYLO_HAPROXY_RUNTIME_DIR/keylo/jwt-private.pem" -pubout \
    -out "$KEYLO_HAPROXY_RUNTIME_DIR/keylo/jwt-public.pem" 2>/dev/null
# Compose parses all service settings even when starting PostgreSQL alone.
export KEYLO_HAPROXY_PROXY_PIN="$(openssl rand -hex 32)"
read -r KEYLO_HAPROXY_POSTGRES_PORT KEYLO_HAPROXY_PROXY_PORT < <(python3 - <<'PY'
import socket

with socket.socket() as postgres, socket.socket() as proxy:
    postgres.bind(("127.0.0.1", 0))
    proxy.bind(("127.0.0.1", 0))
    print(postgres.getsockname()[1], proxy.getsockname()[1])
PY
)
export KEYLO_HAPROXY_POSTGRES_PORT KEYLO_HAPROXY_PROXY_PORT
compose config --quiet
STACK_STARTED=1
compose up -d --wait --wait-timeout 90 postgres
POSTGRES_BIND="$(compose port postgres 5432)"
[[ "$POSTGRES_BIND" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || fail 'PostgreSQL is not bound to loopback'
POSTGRES_PORT="${BASH_REMATCH[1]}"
OBSERVED_PORTS="$POSTGRES_PORT"
printf 'PostgreSQL: %s on %s\n' "$(compose exec -T postgres postgres --version)" "$POSTGRES_BIND"
export TEST_DATABASE_URL="postgres://keylo_t7:$(< "$KEYLO_HAPROXY_RUNTIME_DIR/admin-password")@127.0.0.1:$POSTGRES_PORT/$KEYLO_HAPROXY_DATABASE"
export KEYLO_HAPROXY_RUNTIME_PASSWORD="$(< "$KEYLO_HAPROXY_RUNTIME_DIR/runtime-password")"

run_stage() {
    KEYLO_HAPROXY_STAGE="$1" cargo test --locked --test machine_trusted_proxy_acceptance \
        haproxy::provision_or_revoke -- --ignored --exact --test-threads=1
}
run_stage seed
export KEYLO_HAPROXY_PROXY_PIN="$(< "$KEYLO_HAPROXY_RUNTIME_DIR/proxy-pin")"
# The HAProxy container runs as its unprivileged image user.
chmod 755 "$KEYLO_HAPROXY_RUNTIME_DIR/proxy"
chmod 444 "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/"*
compose up -d --wait --wait-timeout 180 keylo proxy
compose exec -T proxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg
printf 'HAProxy: %s\n' "$(compose exec -T proxy haproxy -v | head -1)"

KEYLO_ID="$(compose ps -q keylo)"
KEYLO_PORTS="$(docker inspect --format '{{json .HostConfig.PortBindings}}' "$KEYLO_ID")"
[[ "$KEYLO_PORTS" == null || "$KEYLO_PORTS" == '{}' ]] || fail 'Keylo unexpectedly publishes host ports'
ROLE_CHECK="$(compose exec -T postgres psql -U keylo_haproxy_runtime -d "$KEYLO_HAPROXY_DATABASE" -Atqc \
    "SELECT current_user, rolsuper, rolbypassrls, pg_get_userbyid(datdba) <> current_user FROM pg_roles CROSS JOIN pg_database WHERE rolname = current_user AND datname = current_database()")"
[[ "$ROLE_CHECK" == 'keylo_haproxy_runtime|f|f|t' ]] || fail 'Keylo runtime role is not restricted and non-owner'
PROXY_BIND="$(compose port proxy 8443)"
[[ "$PROXY_BIND" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || fail 'HAProxy is not bound to loopback'
PROXY_PORT="${BASH_REMATCH[1]}"
OBSERVED_PORTS="$OBSERVED_PORTS $PROXY_PORT"
printf 'HAProxy: %s; Keylo has no host ports; runtime role is restricted and non-owner\n' "$PROXY_BIND"

probe() {
    python3 "$FIXTURE/probe.py" "$KEYLO_HAPROXY_RUNTIME_DIR/client" "$PROXY_PORT" "$1"
}
probe baseline
probe intermediate

# Omit the chain at the proxy to verify that Keylo requires it independently.
sed '/^[[:space:]]*http-request lua.forward_client_chain$/d' "$KEYLO_HAPROXY_CONFIG" > "$WORK_DIR/without-chain.cfg"
chmod 644 "$WORK_DIR/without-chain.cfg"
export KEYLO_HAPROXY_CONFIG="$WORK_DIR/without-chain.cfg"
compose up -d --wait --wait-timeout 180 --force-recreate proxy
probe chain-missing
export KEYLO_HAPROXY_CONFIG="$FIXTURE/haproxy.cfg"
compose up -d --wait --wait-timeout 180 --force-recreate proxy
probe restored
probe intermediate

cp "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem" "$KEYLO_HAPROXY_RUNTIME_DIR/server-ca-original.pem"
chmod u+w "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem"
cp "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/client-ca.pem" "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem"
chmod 444 "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem"
compose restart proxy
probe backend-trust-rejected
chmod u+w "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem"
cp "$KEYLO_HAPROXY_RUNTIME_DIR/server-ca-original.pem" "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem"
chmod 444 "$KEYLO_HAPROXY_RUNTIME_DIR/proxy/server-ca.pem"
compose restart proxy
probe restored
CORRECT_PIN="$KEYLO_HAPROXY_PROXY_PIN"
export KEYLO_HAPROXY_PROXY_PIN="$(printf '%064d' 0)"
[[ "$KEYLO_HAPROXY_PROXY_PIN" != "$CORRECT_PIN" ]] || fail 'unexpected all-zero proxy pin'
compose up -d --wait --wait-timeout 180 --force-recreate keylo proxy
[[ "$(compose port proxy 8443)" == "$PROXY_BIND" ]] || fail 'HAProxy binding changed'
probe pin-rejected
export KEYLO_HAPROXY_PROXY_PIN="$CORRECT_PIN"
compose up -d --wait --wait-timeout 180 --force-recreate keylo proxy
[[ "$(compose port proxy 8443)" == "$PROXY_BIND" ]] || fail 'HAProxy binding changed'
probe restored
run_stage revoke-client
probe revoked
