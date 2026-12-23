#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURE_DIR="$ROOT/tests/fixtures/t7/proxy-tls"
CANDIDATE_REF="${1:-HEAD}"
RUN_ID="$(openssl rand -hex 6)"
PROJECT="keylo-t7-proxy-tls-$RUN_ID"
IMAGE="keylo-t7-proxy-tls:$RUN_ID"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keylo-t7-proxy-tls.XXXXXX")"
SOURCE_DIR="$WORK_DIR/source"
ARCHIVE="$WORK_DIR/source.tar"
RUNTIME_DIR="$WORK_DIR/runtime"
ENV_FILE="$WORK_DIR/compose.env"
COMPOSE_FILE="$FIXTURE_DIR/compose.yaml"
STACK_STARTED=0
IMAGE_BUILT=0
ARCHIVE_SHA="unavailable"
CANDIDATE_SHA="unresolved"
PROXY_PORT="unavailable"

cleanup() {
    local result=$?
    trap - EXIT

    if [[ "$STACK_STARTED" -eq 1 ]]; then
        if docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
            --file "$COMPOSE_FILE" down --volumes --remove-orphans --timeout 15; then
            printf 'cleanup: isolated Compose project, network, and volume removed (%s)\n' "$PROJECT"
        else
            printf 'cleanup: failed to remove isolated Compose project %s\n' "$PROJECT" >&2
            result=1
        fi
    fi

    if [[ "$IMAGE_BUILT" -eq 1 ]] && docker image inspect "$IMAGE" >/dev/null 2>&1; then
        if docker image rm "$IMAGE" >/dev/null; then
            printf 'cleanup: temporary Keylo image removed (%s)\n' "$IMAGE"
        else
            printf 'cleanup: failed to remove temporary Keylo image %s\n' "$IMAGE" >&2
            result=1
        fi
    fi

    if [[ -d "$WORK_DIR" ]]; then
        if rm -rf -- "$WORK_DIR"; then
            printf 'cleanup: temporary certificate, secret, and archive directory removed\n'
        else
            printf 'cleanup: failed to remove temporary runtime directory\n' >&2
            result=1
        fi
    fi

    if [[ "$result" -eq 0 ]]; then
        printf 'T7 proxy TLS acceptance and cleanup passed; candidate=%s project=%s proxy_port=%s archive_sha256=%s\n' \
            "$CANDIDATE_SHA" "$PROJECT" "$PROXY_PORT" "$ARCHIVE_SHA"
    else
        printf 'T7 proxy TLS acceptance failed or cleanup was incomplete; candidate=%s project=%s proxy_port=%s archive_sha256=%s\n' \
            "$CANDIDATE_SHA" "$PROJECT" "$PROXY_PORT" "$ARCHIVE_SHA" >&2
    fi
    exit "$result"
}
trap cleanup EXIT

fail() {
    printf 'T7 proxy TLS acceptance failed: %s\n' "$1" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "required command is unavailable: $1"
}

wait_for_proxy_code() {
    local expected="$1"
    local path="$2"
    local label="$3"
    local response_code='no response'
    local client_exit=0

    for _ in $(seq 1 30); do
        client_exit=0
        tls_get "$RUNTIME_DIR/roots/proxy-root.pem" "$path" '' \
            "$WORK_DIR/proxy-response" "$WORK_DIR/proxy-probe.stderr" || client_exit=$?
        if [[ "$client_exit" -eq 0 ]]; then
            response_code="$(http_status "$WORK_DIR/proxy-response")"
        else
            response_code='TLS_CLIENT_ERROR'
        fi
        if [[ "$response_code" == "$expected" ]]; then
            return 0
        fi
        sleep 1
    done
    local proxy_id keylo_id proxy_state keylo_state
    proxy_id="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
        --file "$COMPOSE_FILE" ps --quiet proxy)"
    keylo_id="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
        --file "$COMPOSE_FILE" ps --quiet keylo)"
    proxy_state="$(docker inspect --format '{{.State.Running}} {{.State.Status}}' "$proxy_id")"
    keylo_state="$(docker inspect --format '{{.State.Running}} {{.State.Status}}' "$keylo_id")"
    printf 'diagnostic: expected_http=%s observed_http=%s openssl_exit=%s proxy_state=%s keylo_state=%s\n' \
        "$expected" "$response_code" "$client_exit" "$proxy_state" "$keylo_state" >&2
    if [[ -s "$WORK_DIR/proxy-probe.stderr" ]]; then
        cat "$WORK_DIR/proxy-probe.stderr" >&2
    fi
    docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
        --file "$COMPOSE_FILE" logs --tail 10 proxy >&2 || true
    fail "$label expected HTTP $expected, got $response_code"
}

tls_get() {
    local ca_file="$1"
    local path="$2"
    local extra_header="$3"
    local response_file="$4"
    local diagnostic_file="$5"

    {
        printf 'GET %s HTTP/1.1\r\nHost: keylo.test\r\nConnection: close\r\n' "$path"
        if [[ -n "$extra_header" ]]; then
            printf '%s\r\n' "$extra_header"
        fi
        printf '\r\n'
    } | openssl s_client -quiet -connect "127.0.0.1:$PROXY_PORT" \
        -servername keylo.test -verify_hostname keylo.test -verify_return_error \
        -CAfile "$ca_file" -tls1_3 >"$response_file" 2>"$diagnostic_file"
}

http_status() {
    awk 'NR == 1 { sub(/\r$/, "", $0); split($0, fields, " "); print fields[2]; exit }' "$1"
}

for command_name in docker git openssl tar shasum python3; do
    require_command "$command_name"
done

docker buildx version >/dev/null 2>&1 || fail 'Docker Buildx is unavailable'
docker compose version >/dev/null 2>&1 || fail 'Docker Compose is unavailable'
[[ -f "$COMPOSE_FILE" ]] || fail 'T7 proxy TLS Compose fixture is missing'
NGINX_IMAGE_ID="$(docker image inspect --format '{{.Id}}' nginx:1.31.9-alpine 2>/dev/null)" \
    || fail 'the locally available Nginx 1.31.9 image is missing'
POSTGRES_IMAGE_ID="$(docker image inspect --format '{{.Id}}' postgres:17-alpine 2>/dev/null)" \
    || fail 'the locally available PostgreSQL 17 image is missing'
printf 'local dependencies: nginx:1.31.9-alpine=%s postgres:17-alpine=%s\n' \
    "$NGINX_IMAGE_ID" "$POSTGRES_IMAGE_ID"

mkdir -p "$SOURCE_DIR" "$RUNTIME_DIR/keylo" "$RUNTIME_DIR/proxy" "$RUNTIME_DIR/trust" "$RUNTIME_DIR/roots"
chmod 700 "$WORK_DIR" "$RUNTIME_DIR" "$RUNTIME_DIR/keylo" "$RUNTIME_DIR/proxy" \
    "$RUNTIME_DIR/trust" "$RUNTIME_DIR/roots"

if ! CANDIDATE_SHA="$(git -C "$ROOT" rev-parse --verify "${CANDIDATE_REF}^{commit}" 2>/dev/null)"; then
    fail "candidate reference is not a commit: $CANDIDATE_REF"
fi
git -C "$ROOT" archive --format=tar "$CANDIDATE_SHA" > "$ARCHIVE"
ARCHIVE_SHA="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
tar -xf "$ARCHIVE" -C "$SOURCE_DIR"
printf 'candidate: commit=%s archive_sha256=%s platform=linux/arm64\n' "$CANDIDATE_SHA" "$ARCHIVE_SHA"

make_ca() {
    local name="$1"
    local common_name="$2"
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
        -subj "/CN=$common_name" \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$RUNTIME_DIR/roots/$name-key.pem" \
        -out "$RUNTIME_DIR/roots/$name.pem" >/dev/null 2>&1
}

make_server_certificate() {
    local name="$1"
    local common_name="$2"
    local san_name="$3"
    local ca_name="$4"
    local certificate_dir="$5"
    local request_file="$RUNTIME_DIR/$name.csr.pem"
    local extension_file="$RUNTIME_DIR/$name.ext"

    openssl req -new -newkey rsa:2048 -nodes -sha256 \
        -subj "/CN=$common_name" \
        -keyout "$certificate_dir/$name-key.pem" \
        -out "$request_file" >/dev/null 2>&1
    cat > "$extension_file" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=critical,serverAuth
subjectAltName=DNS:$san_name
EOF
    openssl x509 -req -in "$request_file" \
        -CA "$RUNTIME_DIR/roots/$ca_name.pem" \
        -CAkey "$RUNTIME_DIR/roots/$ca_name-key.pem" \
        -CAcreateserial -days 2 -sha256 -extfile "$extension_file" \
        -out "$certificate_dir/$name.pem" >/dev/null 2>&1
}

make_ca keylo-root 'Keylo T7 upstream test root'
make_ca proxy-root 'Keylo T7 public proxy test root'
make_ca unrelated-root 'Keylo T7 unrelated test root'
make_server_certificate keylo keylo keylo keylo-root "$RUNTIME_DIR/keylo"
make_server_certificate proxy keylo.test keylo.test proxy-root "$RUNTIME_DIR/proxy"
cp "$RUNTIME_DIR/roots/keylo-root.pem" "$RUNTIME_DIR/trust/keylo-root.pem"
cp "$RUNTIME_DIR/roots/unrelated-root.pem" "$RUNTIME_DIR/trust/unrelated-root.pem"
chmod 600 "$RUNTIME_DIR"/keylo/* "$RUNTIME_DIR"/proxy/* "$RUNTIME_DIR"/trust/* \
    "$RUNTIME_DIR"/roots/* "$RUNTIME_DIR"/*.csr.pem "$RUNTIME_DIR"/*.ext

openssl verify -CAfile "$RUNTIME_DIR/roots/keylo-root.pem" \
    -verify_hostname keylo "$RUNTIME_DIR/keylo/keylo.pem" >/dev/null
openssl verify -CAfile "$RUNTIME_DIR/roots/proxy-root.pem" \
    -verify_hostname keylo.test "$RUNTIME_DIR/proxy/proxy.pem" >/dev/null

openssl rand -hex 32 > "$RUNTIME_DIR/database-password"
chmod 600 "$RUNTIME_DIR/database-password"
MFA_SECRET="$(openssl rand -base64 32 | tr -d '\n')"
cat > "$ENV_FILE" <<EOF
T7_KEYLO_IMAGE=$IMAGE
T7_RUNTIME_DIR=$RUNTIME_DIR
T7_FIXTURE_DIR=$FIXTURE_DIR
T7_MFA_SECRET_KEY=$MFA_SECRET
EOF
chmod 600 "$ENV_FILE"

IMAGE_BUILT=1
docker buildx build --platform linux/arm64 --load --progress plain \
    --tag "$IMAGE" --file "$SOURCE_DIR/Dockerfile" "$SOURCE_DIR"
IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE")"
IMAGE_PLATFORM="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE")"
[[ "$IMAGE_PLATFORM" == 'linux/arm64' ]] || fail "built image platform is $IMAGE_PLATFORM"
printf 'image: id=%s platform=%s\n' "$IMAGE_ID" "$IMAGE_PLATFORM"

docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" config --quiet
printf 'compose: isolated configuration parsed successfully\n'

STACK_STARTED=1
docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" up --detach --wait --wait-timeout 180

POSTGRES_VERSION="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" exec --no-TTY postgres postgres --version)"
NGINX_VERSION="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" exec --no-TTY proxy nginx -v 2>&1)"
KEYLO_VERSION="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" exec --no-TTY keylo /app/keylo --version)"
[[ "$POSTGRES_VERSION" == *') 17.'* ]] || fail "expected PostgreSQL 17, got: $POSTGRES_VERSION"
[[ "$NGINX_VERSION" == *'nginx/1.31.9'* ]] || fail "expected the local Nginx 1.31.9 image, got: $NGINX_VERSION"
printf 'runtime: %s; %s; %s\n' "$POSTGRES_VERSION" "$NGINX_VERSION" "$KEYLO_VERSION"

KEYLO_ID="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" ps --quiet keylo)"
KEYLO_PORT_BINDINGS="$(docker inspect --format '{{json .HostConfig.PortBindings}}' "$KEYLO_ID")"
[[ "$KEYLO_PORT_BINDINGS" == 'null' || "$KEYLO_PORT_BINDINGS" == '{}' ]] \
    || fail 'Keylo unexpectedly publishes a host port'
printf 'network: Keylo has no host port; proxy, Keylo, and PostgreSQL share the isolated private network\n'

docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" exec --no-TTY proxy sh -ec \
    'cp /run/t7-config/nginx.conf /etc/nginx/conf.d/default.conf && nginx -t && nginx -s reload'

PROXY_ID="$(docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" ps --quiet proxy)"
PROXY_STATE="$(docker inspect --format '{{.State.Running}} {{.State.Status}}' "$PROXY_ID")"
[[ "$PROXY_STATE" == 'true running' ]] || fail "Nginx container is not running: $PROXY_STATE"
PROXY_PORTS="$(docker inspect --format '{{json .NetworkSettings.Ports}}' "$PROXY_ID")"
if ! PROXY_BINDING="$(python3 -c '
import json
import sys

ports = json.load(sys.stdin)
bindings = ports.get("443/tcp")
if not isinstance(bindings, list) or len(bindings) != 1:
    raise SystemExit(1)
binding = bindings[0]
if binding.get("HostIp") != "127.0.0.1":
    raise SystemExit(1)
port = binding.get("HostPort", "")
if not port.isdecimal():
    raise SystemExit(1)
print("{}:{}".format(binding["HostIp"], port))
' <<< "$PROXY_PORTS")"; then
    fail "proxy port is not bound only to IPv4 loopback (inspect ports: $PROXY_PORTS)"
fi
PROXY_PORT="${PROXY_BINDING##*:}"
BASE_URL="https://keylo.test:$PROXY_PORT"
printf 'bind: %s\n' "$PROXY_BINDING"
printf 'endpoint: %s (loopback only)\n' "$BASE_URL"

if ! openssl s_client -connect "127.0.0.1:$PROXY_PORT" \
    -servername keylo.test -verify_hostname keylo.test -verify_return_error \
    -CAfile "$RUNTIME_DIR/roots/proxy-root.pem" -tls1_3 -brief \
    </dev/null >"$WORK_DIR/front-tls.stdout" 2>"$WORK_DIR/front-tls.stderr"; then
    cat "$WORK_DIR/front-tls.stderr" >&2
    fail 'OpenSSL TLS 1.3 client did not verify the proxy test certificate'
fi
if ! grep -q 'Protocol version: TLSv1.3' "$WORK_DIR/front-tls.stdout" \
    && ! grep -q 'Protocol version: TLSv1.3' "$WORK_DIR/front-tls.stderr"; then
    fail 'OpenSSL TLS client did not negotiate TLS 1.3'
fi
if ! grep -q 'Verification: OK' "$WORK_DIR/front-tls.stdout" \
    && ! grep -q 'Verification: OK' "$WORK_DIR/front-tls.stderr"; then
    fail 'OpenSSL TLS client did not verify the proxy certificate chain'
fi
printf 'pass: OpenSSL verified the public proxy certificate and hostname over TLS 1.3\n'

wait_for_proxy_code 200 /readyz 'trusted front client and verified upstream'
printf 'pass: TLS 1.3 client trusted the test root and received Keylo /readyz over verified HTTPS upstream\n'

set +e
tls_get "$RUNTIME_DIR/roots/unrelated-root.pem" /readyz '' \
    "$WORK_DIR/untrusted-root.response" "$WORK_DIR/unrelated-root.stderr"
UNTRUSTED_EXIT=$?
set -e
[[ "$UNTRUSTED_EXIT" -ne 0 ]] || fail 'unrelated public root was unexpectedly accepted'
grep -Eiq 'certificate verify failed|unable to get local issuer certificate|verify error:num=' \
    "$WORK_DIR/unrelated-root.stderr" \
    || fail 'unrelated public root failed for a reason other than certificate verification'
printf 'pass: OpenSSL TLS 1.3 client rejected the public certificate with an unrelated root (verify return error)\n'

docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" exec --no-TTY proxy sh -ec \
    'cp /run/t7-config/nginx-bad-upstream-trust.conf /etc/nginx/conf.d/default.conf && nginx -t && nginx -s reload'
wait_for_proxy_code 502 /readyz 'wrong upstream trust'
printf 'pass: Nginx rejected the Keylo upstream with an unrelated upstream trust root (HTTP 502)\n'

docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    --file "$COMPOSE_FILE" exec --no-TTY proxy sh -ec \
    'cp /run/t7-config/nginx.conf /etc/nginx/conf.d/default.conf && nginx -t && nginx -s reload'
wait_for_proxy_code 200 /readyz 'restored verified upstream'
printf 'pass: Nginx recovered and again received HTTP 200 from Keylo after restoring verified upstream trust\n'

MACHINE_ROUTE='/v1/machine/organizations/t7-org/applications/t7-app/probe'
tls_get "$RUNTIME_DIR/roots/proxy-root.pem" "$MACHINE_ROUTE" '' \
    "$WORK_DIR/machine-route-without-header.response" "$WORK_DIR/machine-route-without-header.stderr" \
    || fail 'OpenSSL client failed on the public machine-route control request'
machine_route_without_header_code="$(http_status "$WORK_DIR/machine-route-without-header.response")"
[[ "$machine_route_without_header_code" == '401' ]] \
    || fail "public machine-route control did not remain unauthorized (HTTP $machine_route_without_header_code)"

tls_get "$RUNTIME_DIR/roots/proxy-root.pem" "$MACHINE_ROUTE" \
    'Client-Cert: t7-ordinary-forwarding-header' \
    "$WORK_DIR/machine-route-with-header.response" "$WORK_DIR/machine-route-with-header.stderr" \
    || fail 'OpenSSL client failed on the ordinary Client-Cert header request'
machine_route_with_header_code="$(http_status "$WORK_DIR/machine-route-with-header.response")"
[[ "$machine_route_with_header_code" == "$machine_route_without_header_code" ]] \
    || fail "ordinary Client-Cert header changed the public machine-route status (HTTP $machine_route_with_header_code)"
printf 'pass: ordinary Client-Cert header did not authorize the public machine-route request (HTTP %s, unchanged)\n' \
    "$machine_route_with_header_code"

printf 'evidence: candidate=%s archive_sha256=%s image_id=%s platform=%s proxy_port=%s\n' \
    "$CANDIDATE_SHA" "$ARCHIVE_SHA" "$IMAGE_ID" "$IMAGE_PLATFORM" "$PROXY_PORT"
