#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
case "${1:-batch}" in
    batch) TEST_NAME=renewal_worker_batch::renewal_workers_drain_batch_once ;;
    policy) TEST_NAME=renewal_policy_isolation::renewal_workers_respect_distinct_policy_scopes ;;
    load) TEST_NAME=renewal_sustained_load::renewal_workers_handle_sustained_arrivals ;;
    lock-order) TEST_NAME=renewal_claim_lock_order::signer_claim_respects_issuance_lock_order ;;
    *) printf 'Usage: %s [batch|policy|load|lock-order]\n' "$0" >&2; exit 1 ;;
esac
PROJECT="keylo-t7-renewal-batch-$(openssl rand -hex 8)"
COMPOSE_FILE="$ROOT/tests/fixtures/t7/compose.yaml"
STARTED=0

compose() {
    docker compose --project-name "$PROJECT" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
    local result=$? failed=0
    trap - EXIT
    set +e
    if [[ "$STARTED" == 1 ]]; then
        compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || failed=1
        for resource in container volume network; do
            [[ -z "$(docker "$resource" ls -q --filter "label=com.docker.compose.project=$PROJECT")" ]] || failed=1
        done
    fi
    if [[ "$failed" != 0 ]]; then
        printf 'Cleanup failed for %s.\n' "$PROJECT" >&2
        result=1
    else
        printf 'Isolated renewal batch resources cleaned: %s\n' "$PROJECT"
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for command in docker cargo rustup openssl python3; do
    command -v "$command" >/dev/null || { printf 'Missing %s.\n' "$command" >&2; exit 1; }
done
docker info >/dev/null
rustup run stable rustc -Vv
export T7_POSTGRES_USER=keylo_renewal_batch
export T7_POSTGRES_DB=keylo_renewal_batch
export T7_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export T7_POSTGRES_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
compose config --quiet
STARTED=1
compose up -d --wait --wait-timeout 90 postgres
binding="$(compose port postgres 5432)"
[[ "$binding" == "127.0.0.1:$T7_POSTGRES_PORT" ]] || { printf 'Unexpected PostgreSQL binding.\n' >&2; exit 1; }
compose exec -T postgres psql -U "$T7_POSTGRES_USER" -d "$T7_POSTGRES_DB" -Atqc 'SHOW server_version'
printf 'PostgreSQL: %s, project: %s\n' "$binding" "$PROJECT"
export TEST_DATABASE_URL="postgres://${T7_POSTGRES_USER}:${T7_POSTGRES_PASSWORD}@127.0.0.1:${T7_POSTGRES_PORT}/${T7_POSTGRES_DB}"
cd "$ROOT"
cargo test --locked --test private_ca_renewal_runtime_acceptance \
    "$TEST_NAME" -- --ignored --exact --nocapture --test-threads=1
