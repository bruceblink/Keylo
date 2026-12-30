#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
FIXTURE="$ROOT/tests/fixtures/t7/cross-cluster-restore/compose.yaml"
for tool in cargo docker openssl python3; do
    command -v "$tool" >/dev/null || { printf 'Missing %s.\n' "$tool" >&2; exit 1; }
done
docker info >/dev/null 2>&1 || { printf 'Docker is unavailable.\n' >&2; exit 1; }
umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT="keylo-t7-restore-$RUN_ID"
# Keep Unix signer socket paths below the platform limit on macOS.
TMP_ROOT="$(mktemp -d /tmp/keylo-t7.XXXXXX)"
STARTED=0
compose() { docker compose --project-name "$PROJECT" --file "$FIXTURE" "$@"; }
cleanup() {
    local result=$? failed=0
    trap - EXIT INT TERM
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
        printf 'Dedicated restore resources cleaned.\n'
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

reserve_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
export T7_BACKUP_SOURCE_PORT="$(reserve_port)"
export T7_BACKUP_TARGET_PORT="$(reserve_port)"
while [[ "$T7_BACKUP_SOURCE_PORT" == "$T7_BACKUP_TARGET_PORT" ]]; do
    T7_BACKUP_TARGET_PORT="$(reserve_port)"
done
export T7_BACKUP_PASSWORD_FILE="$TMP_ROOT/postgres-password"
export T7_BACKUP_MANIFEST="$TMP_ROOT/manifest.json"
export T7_BACKUP_RUNTIME_DIR="$TMP_ROOT/runtime"
mkdir -m 700 "$T7_BACKUP_RUNTIME_DIR"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$T7_BACKUP_RUNTIME_DIR/jwt-private.pem" 2>/dev/null
openssl pkey -in "$T7_BACKUP_RUNTIME_DIR/jwt-private.pem" -pubout \
    -out "$T7_BACKUP_RUNTIME_DIR/jwt-public.pem" 2>/dev/null
PASSWORD="$(openssl rand -hex 32)"
export T7_BACKUP_TEST_PASSWORD="$(openssl rand -hex 24)"
export T7_BACKUP_MFA_KEY="$(openssl rand -base64 32)"
export T7_BACKUP_TOTP_SEED="$(python3 -c 'import base64, os; print(base64.b32encode(os.urandom(20)).decode())')"
export T7_BACKUP_INSTALL_CREDENTIAL="$(openssl rand -hex 32)"
export T7_BACKUP_REQUIRE_MFA=1
printf '%s\n' "$PASSWORD" > "$T7_BACKUP_PASSWORD_FILE"
compose config --quiet
STARTED=1
compose up --detach --wait --wait-timeout 120 source target >/dev/null

source_id="$(compose exec -T source psql -U postgres -d keylo_test -Atqc 'SELECT system_identifier FROM pg_control_system()')"
target_id="$(compose exec -T target psql -U postgres -d keylo_test -Atqc 'SELECT system_identifier FROM pg_control_system()')"
[[ -n "$source_id" && -n "$target_id" && "$source_id" != "$target_id" ]] || {
    printf 'Source and target must be independent PostgreSQL clusters.\n' >&2; exit 1;
}
printf 'Independent PostgreSQL 17 clusters ready on ports %s and %s.\n' "$T7_BACKUP_SOURCE_PORT" "$T7_BACKUP_TARGET_PORT"

run_stage() {
    local stage="$1" port="$2"
    TEST_DATABASE_URL="postgres://postgres:$PASSWORD@127.0.0.1:$port/keylo_test" \
        T7_BACKUP_STAGE="$stage" cargo test --locked --test t7_cross_cluster_restore_acceptance -- --ignored --nocapture --test-threads=1
}
run_machine_stage() {
    local stage="$1" port="$2"
    TEST_DATABASE_URL="postgres://postgres:$PASSWORD@127.0.0.1:$port/keylo_test" \
        T7_MACHINE_STAGE="$stage" cargo test --locked --test machine_main_process_acceptance -- \
        --ignored --exact revocation_restore::machine_restore_stage --nocapture --test-threads=1
}
cd "$ROOT"
run_stage seed "$T7_BACKUP_SOURCE_PORT"
run_machine_stage seed "$T7_BACKUP_SOURCE_PORT"
# This is a database dump. Cluster roles are not included. Omit ownership and
# ACLs deliberately, then recreate the runtime role and apply Keylo's database
# grants on the target during verification.
compose exec -T source pg_dump -U postgres -d keylo_test --format=custom --no-owner --no-acl > "$TMP_ROOT/snapshot.dump"
[[ -s "$TMP_ROOT/snapshot.dump" ]] || { printf 'The backup is empty.\n' >&2; exit 1; }
run_stage after_snapshot "$T7_BACKUP_SOURCE_PORT"
compose exec -T target pg_restore -U postgres -d keylo_test --exit-on-error --no-owner --no-acl < "$TMP_ROOT/snapshot.dump"
run_machine_stage verify "$T7_BACKUP_TARGET_PORT"
run_stage verify "$T7_BACKUP_TARGET_PORT"
unset PASSWORD
unset T7_BACKUP_TEST_PASSWORD
printf 'Cross-cluster logical backup and restore acceptance passed.\n'
