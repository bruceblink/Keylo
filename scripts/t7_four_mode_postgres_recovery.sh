#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
export T7_MODE_RECOVERY_PROJECT="keylo-t7-mode-recovery-$(openssl rand -hex 8)"
export T7_MODE_RECOVERY_COMPOSE_FILE="$ROOT/tests/fixtures/t7/compose.yaml"
export T7_POSTGRES_USER=keylo_t7
export T7_POSTGRES_DB=keylo_t7
export T7_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export T7_POSTGRES_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
export TEST_DATABASE_URL="postgres://$T7_POSTGRES_USER:$T7_POSTGRES_PASSWORD@127.0.0.1:$T7_POSTGRES_PORT/$T7_POSTGRES_DB"

compose() {
    docker compose --project-name "$T7_MODE_RECOVERY_PROJECT" --file "$T7_MODE_RECOVERY_COMPOSE_FILE" "$@"
}

cleanup() {
    local status=$? failed=0
    trap - EXIT
    set +e
    compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || failed=1
    local remaining
    if ! remaining="$(docker container ls -aq --filter "label=com.docker.compose.project=$T7_MODE_RECOVERY_PROJECT")" || [[ -n "$remaining" ]]; then failed=1; fi
    for resource in volume network; do
        if ! remaining="$(docker "$resource" ls -q --filter "label=com.docker.compose.project=$T7_MODE_RECOVERY_PROJECT")" || [[ -n "$remaining" ]]; then failed=1; fi
    done
    if nc -z -w 1 127.0.0.1 "$T7_POSTGRES_PORT" >/dev/null 2>&1; then failed=1; fi
    printf 'Project %s cleanup=%s port=%s\n' "$T7_MODE_RECOVERY_PROJECT" "$failed" "$T7_POSTGRES_PORT"
    if [[ "$failed" != 0 ]]; then status=1; fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$ROOT"
compose config --quiet
compose up -d --wait --wait-timeout 90 postgres
compose port postgres 5432
compose exec -T postgres psql -U "$T7_POSTGRES_USER" -d "$T7_POSTGRES_DB" -Atqc 'SHOW server_version'
cargo test --locked --offline --test t7_four_mode_postgres_recovery -- --ignored --nocapture --test-threads=1
