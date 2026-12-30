#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
COMPOSE_FILE="$REPO_ROOT/tests/fixtures/t7/compose.yaml"
PROJECT_NAME=""
COMPOSE_STARTED=0

log() { printf '[INFO] %s\n' "$1"; }
die() { printf '[ERROR] %s\n' "$1" >&2; exit 1; }
compose() {
    docker compose --project-name "$PROJECT_NAME" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
    local status=$? cleanup_failed=0
    trap - EXIT INT TERM
    set +e
    if [[ "$status" != 0 && "$COMPOSE_STARTED" == 1 ]]; then
        compose ps -a >&2
        compose logs --no-color --tail=30 postgres >&2
    fi
    if [[ "$COMPOSE_STARTED" == 1 ]] &&
        ! compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1; then
        printf '[ERROR] Could not clean up the isolated T7 Compose project.\n' >&2
        cleanup_failed=1
    fi
    if [[ "$status" == 0 && "$cleanup_failed" == 1 ]]; then status=1; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for command_name in cargo docker nc openssl python3 rustup; do
    command -v "$command_name" >/dev/null 2>&1 || die "Required command not found: $command_name"
done
docker info >/dev/null 2>&1 || die "Docker is unavailable."
STABLE_RUST_VERSION="$(rustup run stable rustc -Vv | awk '/^release: / {version=$2} END {print version}')"
cd "$REPO_ROOT"
PROJECT_RUST_VERSION="$(rustc -V | awk '{print $2}')"
COMPOSE_VERSION="$(docker compose version)"

umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT_NAME="keylo-t7-dual-$RUN_ID"
T7_POSTGRES_USER="keylo_t7"
T7_POSTGRES_PASSWORD="$(openssl rand -hex 24)"
T7_POSTGRES_DB="keylo_t7_$RUN_ID"
T7_POSTGRES_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
export T7_POSTGRES_USER T7_POSTGRES_PASSWORD T7_POSTGRES_DB T7_POSTGRES_PORT
TEST_DATABASE_URL="postgres://${T7_POSTGRES_USER}:${T7_POSTGRES_PASSWORD}@127.0.0.1:${T7_POSTGRES_PORT}/${T7_POSTGRES_DB}"
export TEST_DATABASE_URL

log "Docker daemon: $(docker version --format '{{.Server.Version}}'); $COMPOSE_VERSION; stable Rust $STABLE_RUST_VERSION; repository Rust $PROJECT_RUST_VERSION."
compose config --quiet >/dev/null || die "Isolated PostgreSQL Compose configuration is invalid."
COMPOSE_STARTED=1
log "Starting fresh PostgreSQL 17 on 127.0.0.1:$T7_POSTGRES_PORT."
compose up -d --wait --wait-timeout 90 postgres >/dev/null ||
    die "Isolated PostgreSQL 17 did not become healthy."
compose ps postgres
compose exec -T postgres pg_isready -U "$T7_POSTGRES_USER" -d "$T7_POSTGRES_DB" >/dev/null ||
    die "PostgreSQL 17 did not accept a local database connection."
nc -z -w 2 127.0.0.1 "$T7_POSTGRES_PORT" ||
    die "The randomized PostgreSQL port is not listening on loopback."

log "Running the real two-process Keylo acceptance against the fresh database."
cargo test --locked --test t7_dual_process_acceptance -- --ignored --nocapture --test-threads=1 ||
    die "The T7 dual-process acceptance failed."
log "Running the real two-process Console installation and MFA acceptance."
cargo test --locked --test keylo_console_installation_cluster -- --ignored --nocapture --test-threads=1 ||
    die "The Console dual-process installation acceptance failed."
log "Dual-process acceptance passed; removing the isolated container and volume."
