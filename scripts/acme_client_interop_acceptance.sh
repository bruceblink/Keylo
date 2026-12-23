#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$REPOSITORY_ROOT/tests/fixtures/acme/compose.yaml"
PROJECT_NAME="keylo-acme-client-interop-$(date +%Y%m%d%H%M%S)-$$"
RUNTIME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keylo-acme-client-interop.XXXXXX")"
IDENTIFIER="keylo-acme.test"
COMPOSE_STARTED=0

compose() {
  docker compose --project-name "$PROJECT_NAME" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status="$?"
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [[ "$COMPOSE_STARTED" == 1 ]]; then
    if ! compose down --volumes --remove-orphans >/dev/null 2>&1; then
      printf 'ACME fixture cleanup failed while removing its Compose project.\n' >&2
      cleanup_failed=1
    fi
  fi
  if ! rm -rf -- "$RUNTIME_DIR"; then
    printf 'ACME fixture cleanup failed while removing its temporary files.\n' >&2
    cleanup_failed=1
  fi
  if [[ "$cleanup_failed" == 1 ]]; then
    if [[ "$status" == 0 ]]; then
      status=1
    fi
  else
    printf 'ACME fixture cleanup: passed.\n'
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for required_tool in cargo curl dig docker; do
  if ! command -v "$required_tool" >/dev/null 2>&1; then
    printf 'Required local tool is unavailable: %s\n' "$required_tool" >&2
    exit 1
  fi
done

compose config --quiet
COMPOSE_STARTED=1
compose up -d --wait --wait-timeout 60

PEBBLE_CONTAINER="$(compose ps -q pebble)"
CHALLTESTSRV_CONTAINER="$(compose ps -q challtestsrv)"
if [[ -z "$PEBBLE_CONTAINER" || -z "$CHALLTESTSRV_CONTAINER" ]]; then
  printf 'The isolated ACME services did not start.\n' >&2
  exit 1
fi

PEBBLE_PORT="$(compose port pebble 14000 | sed 's/.*://')"
PEBBLE_MANAGEMENT_PORT="$(compose port pebble 15000 | sed 's/.*://')"
CHALLTESTSRV_MANAGEMENT_PORT="$(compose port challtestsrv 8055 | sed 's/.*://')"
CHALLTESTSRV_DNS_PORT="$(docker port "$CHALLTESTSRV_CONTAINER" 8053/udp | sed 's/.*://')"
CHALLTESTSRV_IP="$(docker inspect "$CHALLTESTSRV_CONTAINER" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
if [[ -z "$PEBBLE_PORT" || -z "$PEBBLE_MANAGEMENT_PORT" || -z "$CHALLTESTSRV_MANAGEMENT_PORT" || -z "$CHALLTESTSRV_DNS_PORT" || -z "$CHALLTESTSRV_IP" ]]; then
  printf 'The local ACME fixture did not receive loopback ports and an internal address.\n' >&2
  exit 1
fi
printf 'ACME directory port: %s; Pebble management port: %s; challenge management port: %s; challenge DNS port: %s.\n' \
  "$PEBBLE_PORT" "$PEBBLE_MANAGEMENT_PORT" "$CHALLTESTSRV_MANAGEMENT_PORT" "$CHALLTESTSRV_DNS_PORT"

docker cp "$PEBBLE_CONTAINER:/test/certs/pebble.minica.pem" "$RUNTIME_DIR/pebble-root.pem" >/dev/null

# Restrict the test name to the real HTTP challenge responder in this Compose project.
curl --fail --silent --show-error \
  --max-time 5 \
  --data '{"ip":""}' \
  "http://127.0.0.1:$CHALLTESTSRV_MANAGEMENT_PORT/set-default-ipv4" >/dev/null
curl --fail --silent --show-error \
  --max-time 5 \
  --data "{\"host\":\"$IDENTIFIER\",\"addresses\":[\"$CHALLTESTSRV_IP\"]}" \
  "http://127.0.0.1:$CHALLTESTSRV_MANAGEMENT_PORT/add-a" >/dev/null
DNS_ANSWER="$(dig +short +time=2 +tries=1 @127.0.0.1 -p "$CHALLTESTSRV_DNS_PORT" "$IDENTIFIER" A)"
if [[ "$DNS_ANSWER" != "$CHALLTESTSRV_IP" ]]; then
  printf 'The .test identifier did not resolve to this fixture challenge service.\n' >&2
  exit 1
fi
printf '%s DNS mapping: %s.\n' "$IDENTIFIER" "$CHALLTESTSRV_IP"

# Check the directory over TLS using only Pebble's test root. No TLS bypass is allowed.
curl --fail --silent --show-error --max-time 5 --retry 8 --retry-connrefused \
  --retry-delay 1 --retry-max-time 15 --cacert "$RUNTIME_DIR/pebble-root.pem" \
  "https://localhost:$PEBBLE_PORT/dir" >/dev/null
curl --fail --silent --show-error --max-time 5 --retry 8 --retry-connrefused \
  --retry-delay 1 --retry-max-time 15 --cacert "$RUNTIME_DIR/pebble-root.pem" \
  "https://localhost:$PEBBLE_MANAGEMENT_PORT/roots/0" \
  >"$RUNTIME_DIR/pebble-issuer-root.pem"

export KEYLO_ACME_TEST_DIRECTORY_URL="https://localhost:$PEBBLE_PORT/dir"
export KEYLO_ACME_TEST_CHALLTESTSRV_URL="http://127.0.0.1:$CHALLTESTSRV_MANAGEMENT_PORT"
export KEYLO_ACME_TEST_ROOT_CA="$RUNTIME_DIR/pebble-root.pem"
export KEYLO_ACME_TEST_ISSUER_ROOT="$RUNTIME_DIR/pebble-issuer-root.pem"

printf 'Pebble directory TLS and exact %s DNS mapping passed.\n' "$IDENTIFIER"
cargo test --locked --test acme_client_interop -- --ignored --test-threads=1 --nocapture
