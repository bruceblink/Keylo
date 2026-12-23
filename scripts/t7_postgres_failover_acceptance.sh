#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)"
BASELINE_REF="${T7_FAILOVER_BASELINE:-b47d12a}"
BASELINE_COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${BASELINE_REF}^{commit}")"
BASELINE_SHORT="$(git -C "$REPO_ROOT" rev-parse --short=7 "$BASELINE_COMMIT")"
TMP_ROOT=""
PROJECT_NAME=""
COMPOSE_FILE=""
COMPOSE_STARTED=0

log() { printf '[INFO] %s\n' "$1"; }
die() { printf '[ERROR] %s\n' "$1" >&2; exit 1; }
compose() {
    docker compose --project-name "$PROJECT_NAME" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
    local status=$? cleanup_failed=0 remaining_containers remaining_volumes remaining_networks
    trap - EXIT INT TERM
    set +e
    if [[ "$status" != 0 && "$COMPOSE_STARTED" == 1 ]]; then
        compose ps -a >&2
        compose logs --no-color --tail=40 primary standby >&2
    fi
    if [[ "$COMPOSE_STARTED" == 1 ]]; then
        if ! compose down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1; then
            printf '[ERROR] Could not clean up the task-owned PostgreSQL Compose project.\n' >&2
            cleanup_failed=1
        fi
        remaining_containers="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT_NAME")"
        remaining_volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME")"
        remaining_networks="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME")"
        if [[ -n "$remaining_containers$remaining_volumes$remaining_networks" ]]; then
            printf '[ERROR] Task-owned containers, volumes, or networks remain after cleanup.\n' >&2
            cleanup_failed=1
        else
            log "Verified removal of task-owned Compose project $PROJECT_NAME containers, volumes, and network."
        fi
    fi
    if [[ -n "$TMP_ROOT" && -d "$TMP_ROOT" ]]; then
        rm -rf -- "$TMP_ROOT"
    fi
    if [[ "$status" == 0 && "$cleanup_failed" == 1 ]]; then status=1; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for command_name in cargo docker git openssl python3 rustup shasum tar; do
    command -v "$command_name" >/dev/null 2>&1 || die "Required command not found: $command_name"
done
docker info >/dev/null 2>&1 || die "Docker is unavailable."
case "$BASELINE_SHORT" in
    e94521e|b47d12a) ;;
    *) die "Use the authorized e94521e or documentation-only b47d12a baseline." ;;
esac

STABLE_RUST_VERSION="$(rustup run stable rustc -Vv | awk '/^release: / {version=$2} END {print version}')"
PROJECT_RUST_VERSION="$(rustc -V | awk '{print $2}')"
COMPOSE_VERSION="$(docker compose version)"
RUN_ID="$(openssl rand -hex 8)"
PROJECT_NAME="keylo-t7-pgfail-$RUN_ID"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/keylo-t7-pgfail-$RUN_ID.XXXXXX")"
ARCHIVE_ROOT="$TMP_ROOT/source"
CARGO_TARGET_DIR="$TMP_ROOT/cargo-target"
SECRETS_DIR="$TMP_ROOT/secrets"
mkdir -p "$ARCHIVE_ROOT" "$SECRETS_DIR"
chmod 700 "$TMP_ROOT" "$SECRETS_DIR"
COMPOSE_FILE="$ARCHIVE_ROOT/tests/fixtures/t7/postgres-failover/compose.yaml"
POSTGRES_PASSWORD_FILE="$SECRETS_DIR/postgres_password"
POSTGRES_PASSWORD="$(openssl rand -hex 32)"
printf '%s\n' "$POSTGRES_PASSWORD" > "$POSTGRES_PASSWORD_FILE"
chmod 600 "$POSTGRES_PASSWORD_FILE"

reserve_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
T7_PRIMARY_PORT="$(reserve_port)"
T7_STANDBY_PORT="$(reserve_port)"
while [[ "$T7_STANDBY_PORT" == "$T7_PRIMARY_PORT" ]]; do T7_STANDBY_PORT="$(reserve_port)"; done
T7_POSTGRES_USER="keylo_t7"
T7_POSTGRES_DB="keylo_t7_$RUN_ID"
export T7_PRIMARY_PORT T7_STANDBY_PORT T7_POSTGRES_USER T7_POSTGRES_DB
export T7_POSTGRES_PASSWORD_FILE="$POSTGRES_PASSWORD_FILE"

log "Preparing clean archive baseline $BASELINE_COMMIT; stable Rust $STABLE_RUST_VERSION, repository Rust $PROJECT_RUST_VERSION; $COMPOSE_VERSION."
git -C "$REPO_ROOT" archive --format=tar "$BASELINE_COMMIT" | tar -xf - -C "$ARCHIVE_ROOT"
for relative_path in \
    scripts/t7_postgres_failover_acceptance.sh \
    tests/t7_postgres_failover_acceptance.rs \
    tests/support/t7_postgres_failover.rs \
    tests/fixtures/t7/postgres-failover/compose.yaml \
    tests/fixtures/t7/postgres-failover/pg_hba.conf \
    tests/fixtures/t7/postgres-failover/standby-entrypoint.sh; do
    mkdir -p "$ARCHIVE_ROOT/$(dirname "$relative_path")"
    cp "$REPO_ROOT/$relative_path" "$ARCHIVE_ROOT/$relative_path"
done
chmod 755 "$ARCHIVE_ROOT/scripts/t7_postgres_failover_acceptance.sh"

cd "$ARCHIVE_ROOT"
export CARGO_TARGET_DIR
export RUSTUP_TOOLCHAIN=stable
compose config --quiet >/dev/null || die "The isolated PostgreSQL Compose configuration is invalid."
COMPOSE_STARTED=1
log "Starting two fresh PostgreSQL 17 containers with independent volumes on loopback ports $T7_PRIMARY_PORT and $T7_STANDBY_PORT."
compose up --pull always --detach --wait --wait-timeout 180 primary standby >/dev/null ||
    die "The isolated PostgreSQL 17 primary and standby did not become healthy."
compose ps primary standby
PRIMARY_VERSION="$(compose exec -T primary psql -U "$T7_POSTGRES_USER" -d "$T7_POSTGRES_DB" -Atqc 'SHOW server_version')"
STANDBY_VERSION="$(compose exec -T standby psql -U "$T7_POSTGRES_USER" -d "$T7_POSTGRES_DB" -Atqc 'SHOW server_version')"
STANDBY_RECOVERY="$(compose exec -T standby psql -U "$T7_POSTGRES_USER" -d "$T7_POSTGRES_DB" -Atqc 'SELECT pg_is_in_recovery()')"
[[ "$PRIMARY_VERSION" == 17.* && "$STANDBY_VERSION" == 17.* ]] ||
    die "The primary and standby must both run PostgreSQL 17."
[[ "$STANDBY_RECOVERY" == t ]] || die "The standby did not start in recovery mode."
log "Fresh PostgreSQL primary=$PRIMARY_VERSION standby=$STANDBY_VERSION; standby is read-only and streaming."

export T7_PRIMARY_DATABASE_URL="postgres://$T7_POSTGRES_USER:$POSTGRES_PASSWORD@127.0.0.1:$T7_PRIMARY_PORT/$T7_POSTGRES_DB"
export T7_STANDBY_DATABASE_URL="postgres://$T7_POSTGRES_USER:$POSTGRES_PASSWORD@127.0.0.1:$T7_STANDBY_PORT/$T7_POSTGRES_DB"
export T7_FAILOVER_PROJECT="$PROJECT_NAME"
export T7_FAILOVER_COMPOSE_FILE="$COMPOSE_FILE"
unset POSTGRES_PASSWORD

log "Running formatting, all-target check, strict Clippy, and workspace all-target build in the clean archive."
cargo fmt --all -- --check || die "Rust formatting check failed."
cargo check --locked --workspace --all-targets || die "Workspace all-target check failed."
cargo clippy --locked --workspace --all-targets -- -D warnings || die "Strict workspace Clippy failed."
cargo build --locked --workspace --all-targets || die "Workspace all-target build failed."

log "Running the real Keylo/PostgreSQL 17 replication, negative-read-only, outage, promotion, and recovery acceptance."
cargo test --locked --test t7_postgres_failover_acceptance -- --ignored --nocapture --test-threads=1 ||
    die "The T7 PostgreSQL failover acceptance failed."

log "SHA-256 for the task-owned acceptance files:"
shasum -a 256 \
    scripts/t7_postgres_failover_acceptance.sh \
    tests/t7_postgres_failover_acceptance.rs \
    tests/support/t7_postgres_failover.rs \
    tests/fixtures/t7/postgres-failover/compose.yaml \
    tests/fixtures/t7/postgres-failover/pg_hba.conf \
    tests/fixtures/t7/postgres-failover/standby-entrypoint.sh
log "All local checks and manual PostgreSQL 17 failover evidence completed."
