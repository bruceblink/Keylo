#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
run_dir="$(mktemp -d "${TMPDIR:-/tmp}/keylo-t7-tls.XXXXXX")"
compose_project="keylo-t7-tls-$(basename "$run_dir" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')"
compose_file="$run_dir/compose.yml"
target_dir="${T7_CARGO_TARGET_DIR:-$run_dir/cargo-target}"
compose_ready=false
T7_POSTGRES_TEST_PASSWORD=""
case "$target_dir" in
    /*) ;;
    *) printf 'T7_CARGO_TARGET_DIR must be an absolute path.\n' >&2; exit 1 ;;
esac
mkdir -p "$target_dir"

cleanup() {
    local result=$? cleanup_failed=0
    trap - EXIT
    if [[ "$compose_ready" == true ]]; then
        docker compose -p "$compose_project" -f "$compose_file" down --volumes --remove-orphans >/dev/null 2>&1 || cleanup_failed=1
        local remaining_containers remaining_volumes remaining_networks
        remaining_containers="$(docker ps -aq --filter "label=com.docker.compose.project=$compose_project" || true)"
        remaining_volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$compose_project" || true)"
        remaining_networks="$(docker network ls -q --filter "label=com.docker.compose.project=$compose_project" || true)"
        if [[ -n "$remaining_containers" || -n "$remaining_volumes" || -n "$remaining_networks" ]]; then
            printf 'T7 TLS cleanup left resources for its isolated Compose project.\n' >&2
            cleanup_failed=1
        fi
        if [[ "$cleanup_failed" == 1 ]]; then
            result=1
        else
            printf 'T7 TLS Compose cleanup passed: no containers, volumes, or networks remain.\n'
        fi
    fi
    unset T7_POSTGRES_TEST_PASSWORD TEST_DATABASE_URL database_url
    rm -rf "$run_dir"
    exit "$result"
}
trap cleanup EXIT

cd "$project_root"

rust_version="$(rustup run stable rustc -V)"
case "$rust_version" in
    "rustc 1.100.1 "*) ;;
    *) printf 'Required Rust toolchain is rustc 1.100.1; found %s\n' "$rust_version" >&2; exit 1 ;;
esac
go_version="$(GOTOOLCHAIN=go1.27.5 go version)"
case "$go_version" in
    "go version go1.27.5 "*) ;;
    *) printf 'Required Go toolchain is go1.27.5; found %s\n' "$go_version" >&2; exit 1 ;;
esac
java_version="$(java -version 2>&1 | head -n 1)"
case "$java_version" in
    'openjdk version "25.'*) ;;
    *) printf 'Required Java runtime is 25.x; found %s\n' "$java_version" >&2; exit 1 ;;
esac
javac_version="$(javac -version 2>&1)"
case "$javac_version" in
    'javac 25.'*) ;;
    *) printf 'Required Java compiler is 25.x; found %s\n' "$javac_version" >&2; exit 1 ;;
esac
T7_POSTGRES_TEST_PASSWORD="$(openssl rand -hex 24)"
export T7_POSTGRES_TEST_PASSWORD

cat >"$compose_file" <<'YAML'
services:
  postgres:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: postgres
      POSTGRES_USER: keylo_tls_test
      POSTGRES_PASSWORD: "${T7_POSTGRES_TEST_PASSWORD:?T7_POSTGRES_TEST_PASSWORD is required}"
    ports:
      - "127.0.0.1::5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U keylo_tls_test -d postgres"]
      interval: 1s
      timeout: 2s
      retries: 60
    volumes:
      - postgres_data:/var/lib/postgresql/data
volumes:
  postgres_data:
YAML
compose_ready=true

docker compose -p "$compose_project" -f "$compose_file" up -d postgres
container_id="$(docker compose -p "$compose_project" -f "$compose_file" ps -q postgres)"
for attempt in $(seq 1 60); do
    state="$(docker inspect --format '{{.State.Status}}' "$container_id" 2>/dev/null || true)"
    health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$container_id" 2>/dev/null || true)"
    if [[ "$state" == "running" && "$health" == "healthy" ]]; then
        break
    fi
    if [[ "$state" == "exited" || "$state" == "dead" || -z "$container_id" ]]; then
        printf 'Isolated PostgreSQL 17 did not start.\n' >&2
        exit 1
    fi
    sleep 1
done
[[ "$health" == "healthy" ]] || { printf 'Isolated PostgreSQL 17 did not become healthy.\n' >&2; exit 1; }

published="$(docker compose -p "$compose_project" -f "$compose_file" port postgres 5432)"
port="${published##*:}"
[[ "$port" =~ ^[0-9]+$ ]] || { printf 'Could not read the loopback PostgreSQL port.\n' >&2; exit 1; }
postgres_version="$(docker compose -p "$compose_project" -f "$compose_file" exec -T postgres psql -U keylo_tls_test -d postgres -Atc 'SHOW server_version')"
[[ "${postgres_version%%.*}" == "17" ]] || { printf 'Isolated database is not PostgreSQL 17.\n' >&2; exit 1; }
printf 'PostgreSQL %s is healthy on 127.0.0.1:%s.\n' "$postgres_version" "$port"
database_url="postgres://keylo_tls_test:${T7_POSTGRES_TEST_PASSWORD}@127.0.0.1:${port}/postgres?sslmode=disable"
export TEST_DATABASE_URL="$database_url"

export GOTOOLCHAIN=go1.27.5
export CARGO_TARGET_DIR="$target_dir"
rustup run stable cargo fmt --all -- --check
rustup run stable cargo check --locked --workspace --all-targets
rustup run stable cargo clippy --locked --workspace --all-targets -- -D warnings
rustup run stable cargo build --locked --workspace
rustup run stable cargo test --locked --test t7_tls_client_acceptance -- --ignored --nocapture
