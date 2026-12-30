#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)"
if [[ "$#" != 1 || ! "$1" =~ ^[0-9a-f]{40}$ ]]; then
    printf '[ERROR] Usage: %s <full-candidate-sha>\n' "$0" >&2
    exit 64
fi
CANDIDATE_SHA="$1"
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
        compose logs --no-color --tail=40 primary standby replacement >&2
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
RESOLVED_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${CANDIDATE_SHA}^{commit}" 2>/dev/null)" ||
    die "Candidate commit does not exist."
[[ "$RESOLVED_SHA" == "$CANDIDATE_SHA" ]] || die "Candidate must be a full commit SHA."
docker info >/dev/null 2>&1 || die "Docker is unavailable."

STABLE_RUST_VERSION="$(rustup run stable rustc -Vv | awk '/^release: / {version=$2} END {print version}')"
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
T7_REPLACEMENT_PORT="$(reserve_port)"
while [[ "$T7_REPLACEMENT_PORT" == "$T7_PRIMARY_PORT" || "$T7_REPLACEMENT_PORT" == "$T7_STANDBY_PORT" ]]; do
    T7_REPLACEMENT_PORT="$(reserve_port)"
done
T7_POSTGRES_USER="keylo_t7"
T7_POSTGRES_DB="keylo_t7_$RUN_ID"
export T7_PRIMARY_PORT T7_STANDBY_PORT T7_REPLACEMENT_PORT T7_POSTGRES_USER T7_POSTGRES_DB
export T7_POSTGRES_PASSWORD_FILE="$POSTGRES_PASSWORD_FILE"

log "Preparing candidate archive $CANDIDATE_SHA; stable Rust $STABLE_RUST_VERSION; $COMPOSE_VERSION."
git -C "$REPO_ROOT" archive --format=tar --output="$TMP_ROOT/source.tar" "$CANDIDATE_SHA"
ARCHIVE_SHA="$(shasum -a 256 "$TMP_ROOT/source.tar" | awk '{print $1}')"
tar -xf "$TMP_ROOT/source.tar" -C "$ARCHIVE_ROOT"
for relative_path in \
    scripts/t7_postgres_failover_acceptance.sh \
    tests/t7_postgres_failover_acceptance.rs \
    tests/support/t7_postgres_failover.rs \
    tests/support/t7_failover_runtime_role.rs \
    tests/support/keylo_console_config.rs \
    tests/support/t7_console_failover.rs \
    tests/support/keylo_test_process.rs \
    tests/fixtures/t7/postgres-failover/compose.yaml \
    tests/fixtures/t7/postgres-failover/pg_hba.conf \
    tests/fixtures/t7/postgres-failover/standby-entrypoint.sh; do
    [[ -f "$ARCHIVE_ROOT/$relative_path" ]] || die "Candidate archive lacks $relative_path."
done
log "Candidate archive SHA-256: $ARCHIVE_SHA."
PROJECT_TOOLCHAIN="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["toolchain"]["channel"])' "$ARCHIVE_ROOT/rust-toolchain.toml")"
PROJECT_RUST_VERSION="$(rustup run "$PROJECT_TOOLCHAIN" rustc -V | awk '{print $2}')"
log "Candidate Rust toolchain: $PROJECT_TOOLCHAIN, compiler $PROJECT_RUST_VERSION."

cd "$ARCHIVE_ROOT"
export CARGO_TARGET_DIR
export RUSTUP_TOOLCHAIN="$PROJECT_TOOLCHAIN"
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
export T7_REPLACEMENT_DATABASE_URL="postgres://$T7_POSTGRES_USER:$POSTGRES_PASSWORD@127.0.0.1:$T7_REPLACEMENT_PORT/$T7_POSTGRES_DB"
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
    tests/support/t7_failover_runtime_role.rs \
    tests/support/keylo_console_config.rs \
    tests/support/t7_console_failover.rs \
    tests/support/keylo_test_process.rs \
    tests/fixtures/t7/postgres-failover/compose.yaml \
    tests/fixtures/t7/postgres-failover/pg_hba.conf \
    tests/fixtures/t7/postgres-failover/standby-entrypoint.sh
log "All local checks and manual PostgreSQL 17 failover evidence completed for $CANDIDATE_SHA (archive $ARCHIVE_SHA)."
