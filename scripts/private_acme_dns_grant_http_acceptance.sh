#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$REPOSITORY_ROOT/tests/fixtures/acme/state-compose.yaml"
PROJECT_NAME="keylo-private-acme-dns-grant-http-$(date +%Y%m%d%H%M%S)-$$"
KEYLO_PRIVATE_ACME_TEST_DB_PASSWORD=""
COMPOSE_STARTED=0

compose() {
  docker compose --project-name "$PROJECT_NAME" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status="$?"
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [[ "$COMPOSE_STARTED" == 1 ]] && ! compose down --volumes --remove-orphans >/dev/null 2>&1; then
    printf 'Private ACME DNS grant PostgreSQL fixture cleanup failed.\n' >&2
    cleanup_failed=1
  fi
  if [[ "$COMPOSE_STARTED" == 1 ]]; then
    if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT_NAME")" \
       || -n "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME")" \
       || -n "$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME")" ]]; then
      printf 'Private ACME DNS grant fixture left project resources behind.\n' >&2
      cleanup_failed=1
    fi
  fi
  unset KEYLO_PRIVATE_ACME_TEST_DB_PASSWORD
  if [[ "$cleanup_failed" == 1 ]]; then
    if [[ "$status" == 0 ]]; then
      status=1
    fi
  else
    printf 'Private ACME DNS grant PostgreSQL fixture cleanup: passed.\n'
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for required_tool in cargo docker openssl; do
  if ! command -v "$required_tool" >/dev/null 2>&1; then
    printf 'Required local tool is unavailable: %s\n' "$required_tool" >&2
    exit 1
  fi
done

KEYLO_PRIVATE_ACME_TEST_DB_PASSWORD="$(openssl rand -hex 32)"
export KEYLO_PRIVATE_ACME_TEST_DB_PASSWORD
compose config --quiet
COMPOSE_STARTED=1
compose up -d --wait --wait-timeout 60 postgres

port_binding="$(compose port postgres 5432)"
if [[ ! "$port_binding" =~ ^127\.0\.0\.1:([0-9]+)$ ]]; then
  printf 'PostgreSQL did not receive a loopback-only dynamic port.\n' >&2
  exit 1
fi
POSTGRES_PORT="${BASH_REMATCH[1]}"
printf 'Private ACME DNS grant acceptance uses PostgreSQL 17 on dynamic port %s.\n' "$POSTGRES_PORT"

TEST_DATABASE_URL="postgresql://keylo_acme:$KEYLO_PRIVATE_ACME_TEST_DB_PASSWORD@127.0.0.1:$POSTGRES_PORT/keylo_private_acme_acceptance?sslmode=disable" \
  cargo test --locked \
    --test private_acme_dns_grant_http_acceptance \
    --test private_acme_process_acceptance \
    -- --ignored --test-threads=1 --nocapture
