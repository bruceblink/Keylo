#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
COMPOSE_FILE="$ROOT/tests/fixtures/machine-revocation/compose.yaml"
PROJECT="keylo-lifecycle-load-$(openssl rand -hex 8)"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/keylo-lifecycle-load.XXXXXX")"
STARTED=0

compose() { docker compose --project-name "$PROJECT" --file "$COMPOSE_FILE" "$@"; }
cleanup() {
    local result=$? failed=0
    trap - EXIT
    set +e
    if [[ "$STARTED" == 1 ]]; then
        compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || failed=1
        [[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
        [[ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
        [[ -z "$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
    fi
    rm -rf -- "$TMP_ROOT" || failed=1
    if [[ "$failed" == 1 ]]; then
        printf 'Could not verify cleanup of %s.\n' "$PROJECT" >&2
        result=1
    else
        printf 'Dedicated lifecycle load resources cleaned.\n'
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in cargo docker openssl python3 ps; do
    command -v "$tool" >/dev/null || { printf 'Missing %s.\n' "$tool" >&2; exit 1; }
done
umask 077
export KEYLO_TEST_REVOCATION_PASSWORD_FILE="$TMP_ROOT/postgres-password"
openssl rand -hex 32 > "$KEYLO_TEST_REVOCATION_PASSWORD_FILE"
export KEYLO_TEST_REVOCATION_REDIS_PORT
KEYLO_TEST_REVOCATION_REDIS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
compose config --quiet
STARTED=1
compose up -d --wait --wait-timeout 90
binding="$(compose port postgres 5432)"
[[ "$binding" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || { printf 'Expected a loopback PostgreSQL port.\n' >&2; exit 1; }
db_port="${BASH_REMATCH[1]}"
password="$(<"$KEYLO_TEST_REVOCATION_PASSWORD_FILE")"
export TEST_DATABASE_URL="postgres://postgres:$password@127.0.0.1:$db_port/keylo_revocation"
unset password
export REDIS_URL="redis://127.0.0.1:$KEYLO_TEST_REVOCATION_REDIS_PORT/"
export TEST_REDIS_CONTAINER_ID="$(compose ps -q redis)"
export TEST_REDIS_COMPOSE_PROJECT="$PROJECT"
printf 'Local lifecycle diagnostics. PostgreSQL %s, Redis %s.\n' "$db_port" "$KEYLO_TEST_REVOCATION_REDIS_PORT"
cd "$ROOT"
cargo test --locked --test t7_lifecycle_load_acceptance -- --ignored --nocapture --test-threads=1
