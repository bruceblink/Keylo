#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
COMPOSE_FILE="$ROOT/tests/fixtures/machine-revocation/compose.yaml"
RUN_ID="$(openssl rand -hex 8)"
PROJECT="keylo-revocation-outbox-$RUN_ID"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/keylo-revocation-outbox.XXXXXX")"
STARTED=0

compose() {
    docker compose --project-name "$PROJECT" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
    local status=$? failed=0
    trap - EXIT
    set +e
    if [[ "$STARTED" == 1 ]]; then
        compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || failed=1
        if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")" ||
              -n "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ||
              -n "$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]]; then
            failed=1
        fi
    fi
    if [[ -n "$TMP_ROOT" && -d "$TMP_ROOT" ]]; then
        rm -rf -- "$TMP_ROOT" || failed=1
    fi
    if [[ "$failed" == 1 ]]; then
        printf '[ERROR] Could not verify cleanup of %s.\n' "$PROJECT" >&2
        status=1
    else
        printf '[INFO] Removed task-owned Compose resources and temporary credentials.\n'
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

umask 077
export KEYLO_TEST_REVOCATION_PASSWORD_FILE="$TMP_ROOT/postgres-password"
openssl rand -hex 32 > "$KEYLO_TEST_REVOCATION_PASSWORD_FILE"
export KEYLO_TEST_REVOCATION_REDIS_PORT
KEYLO_TEST_REVOCATION_REDIS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
compose config --quiet
STARTED=1
compose up -d --wait --wait-timeout 90
binding="$(compose port postgres 5432)"
[[ "$binding" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || {
    printf '[ERROR] PostgreSQL must use a loopback port.\n' >&2
    exit 1
}
db_port="${BASH_REMATCH[1]}"
password="$(<"$KEYLO_TEST_REVOCATION_PASSWORD_FILE")"
export TEST_DATABASE_URL="postgres://postgres:$password@127.0.0.1:$db_port/keylo_revocation"
export REDIS_URL="redis://127.0.0.1:$KEYLO_TEST_REVOCATION_REDIS_PORT/"
export TEST_REDIS_CONTAINER_ID="$(compose ps -q redis)"
export TEST_REDIS_COMPOSE_PROJECT="$PROJECT"
unset password
printf '[INFO] PostgreSQL port %s, Redis port %s.\n' "$db_port" "$KEYLO_TEST_REVOCATION_REDIS_PORT"
cd "$ROOT"
cargo test --locked --test machine_main_process_acceptance \
    revocation_outbox_cases:: \
    -- --ignored --test-threads=1 --nocapture
