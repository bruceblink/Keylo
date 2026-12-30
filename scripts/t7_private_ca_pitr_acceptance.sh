#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
FIXTURE="$ROOT/tests/fixtures/t7/private-ca-pitr/compose.yaml"
for tool in cargo docker openssl python3; do
    command -v "$tool" >/dev/null || { printf 'Missing %s.\n' "$tool" >&2; exit 1; }
done
docker info >/dev/null 2>&1 || { printf 'Docker is unavailable.\n' >&2; exit 1; }
umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT="keylo-t7-pitr-$RUN_ID"
# Keep the Unix signer socket path below the macOS limit.
TMP_ROOT="$(mktemp -d /tmp/keylo-pitr.XXXXXX)"
STARTED=0
compose() { docker compose --project-name "$PROJECT" --file "$FIXTURE" "$@"; }

diagnose_startup() {
    compose ps -a >&2 || true
    # Report recognized failure categories without printing SQL or credentials.
    compose logs --no-color --tail 100 source target 2>&1 | python3 -c '
import sys
text = sys.stdin.read().lower()
categories = ("permission denied", "could not open file", "requested wal segment",
              "recovery ended before configured recovery target was reached",
              "invalid checkpoint record", "could not locate a valid checkpoint record",
              "fatal:", "panic:", "error:")
for category in categories:
    count = text.count(category)
    if count:
        print(f"PostgreSQL diagnostic: {category} ({count})", file=sys.stderr)
' || true
}

cleanup() {
    local result=$? failed=0
    trap - EXIT INT TERM
    set +e
    if [[ "$STARTED" == 1 ]]; then
        if [[ "$result" != 0 ]]; then diagnose_startup; fi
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
        printf 'Dedicated PITR resources cleaned.\n'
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
printf '%s\n' "$PASSWORD" > "$T7_BACKUP_PASSWORD_FILE"
compose config --quiet
STARTED=1
compose up --detach --wait --wait-timeout 120 source >/dev/null
compose exec -T --user root source sh -ec 'chown postgres:postgres /backup /archive; chmod 700 /backup /archive'

source_id="$(compose exec -T source psql -U postgres -d keylo_test -Atqc 'SELECT system_identifier FROM pg_control_system()')"
source_timeline="$(compose exec -T source psql -U postgres -d keylo_test -Atqc 'SELECT left(pg_walfile_name(pg_current_wal_lsn()), 8)')"
server_version="$(compose exec -T source psql -U postgres -d keylo_test -Atqc 'SHOW server_version')"
[[ -n "$source_id" && -n "$source_timeline" ]] || { printf 'Missing source identity.\n' >&2; exit 1; }
printf 'PostgreSQL %s source and target loopback ports: %s and %s.\n' \
    "$server_version" "$T7_BACKUP_SOURCE_PORT" "$T7_BACKUP_TARGET_PORT"

run_stage() {
    local stage="$1" port="$2"
    TEST_DATABASE_URL="postgres://postgres:$PASSWORD@127.0.0.1:$port/keylo_test" \
        T7_BACKUP_STAGE="$stage" cargo test --locked --test t7_cross_cluster_restore_acceptance -- \
        --ignored --exact cross_cluster_restore --nocapture --test-threads=1
}
cd "$ROOT"
run_stage seed "$T7_BACKUP_SOURCE_PORT"
compose exec -T --user postgres source pg_basebackup -U postgres -D /backup/base \
    --wal-method=stream --checkpoint=fast --no-password
compose exec -T --user postgres source pg_verifybackup /backup/base
printf 'Physical base backup and its WAL verified.\n'
run_stage after_snapshot "$T7_BACKUP_SOURCE_PORT"

restore_segment="$(compose exec -T source psql -U postgres -d keylo_test -Atqc \
    "SELECT pg_walfile_name(pg_create_restore_point('keylo_pitr_target'))")"
compose exec -T source psql -U postgres -d keylo_test -v ON_ERROR_STOP=1 -qc \
    "CREATE TABLE public.keylo_pitr_after_target (marker text PRIMARY KEY); INSERT INTO public.keylo_pitr_after_target VALUES ('after-target');"
marker_count="$(compose exec -T source psql -U postgres -d keylo_test -Atqc \
    "SELECT count(*) FROM public.keylo_pitr_after_target WHERE marker = 'after-target'")"
[[ "$marker_count" == 1 ]] || { printf 'Source marker was not committed.\n' >&2; exit 1; }
marker_segment="$(compose exec -T source psql -U postgres -d keylo_test -Atqc \
    'SELECT pg_walfile_name(pg_current_wal_insert_lsn())')"
for segment in "$restore_segment" "$marker_segment"; do
    [[ "$segment" =~ ^[0-9A-F]{24}$ ]] || { printf 'Invalid WAL segment name.\n' >&2; exit 1; }
done
compose exec -T source psql -U postgres -d keylo_test -Atqc 'SELECT pg_switch_wal()' >/dev/null
wal_size="$(compose exec -T source psql -U postgres -d keylo_test -Atqc "SELECT pg_size_bytes(current_setting('wal_segment_size'))")"
archived=0
for attempt in {1..120}; do
    if compose exec -T --user postgres source sh -ec \
        'test "$(wc -c < "/archive/$1")" -eq "$3" && test "$(wc -c < "/archive/$2")" -eq "$3"' \
        sh "$restore_segment" "$marker_segment" "$wal_size" 2>/dev/null; then
        archived=1
        break
    fi
    sleep 1
done
[[ "$archived" == 1 ]] || { printf 'Required WAL segments were not archived.\n' >&2; exit 1; }
printf 'Restore point and later marker WAL archived.\n'
compose stop --timeout 20 source >/dev/null
[[ -z "$(compose ps --status running -q source)" ]] || { printf 'Source is still running.\n' >&2; exit 1; }
compose up --detach --wait --wait-timeout 180 target >/dev/null
compose restart --timeout 20 target >/dev/null
compose up --detach --no-recreate --wait --wait-timeout 180 target >/dev/null
[[ -z "$(compose ps --status running -q source)" ]] || { printf 'Source restarted unexpectedly.\n' >&2; exit 1; }
target_id="$(compose exec -T target psql -U postgres -d keylo_test -Atqc 'SELECT system_identifier FROM pg_control_system()')"
target_timeline="$(compose exec -T target psql -U postgres -d keylo_test -Atqc 'SELECT left(pg_walfile_name(pg_current_wal_lsn()), 8)')"
target_state="$(compose exec -T target psql -U postgres -d keylo_test -Atqc \
    "SELECT NOT pg_is_in_recovery() AND to_regclass('public.keylo_pitr_after_target') IS NULL")"
[[ "$target_id" == "$source_id" && "$target_timeline" != "$source_timeline" && "$target_state" == t ]] || {
    printf 'Recovered cluster identity, timeline or target boundary differs.\n' >&2; exit 1;
}
printf 'Physical recovery promoted the original cluster on a new timeline before the marker.\n'
run_stage verify_pitr "$T7_BACKUP_TARGET_PORT"
unset PASSWORD T7_BACKUP_TEST_PASSWORD
printf 'Private CA point-in-time recovery acceptance passed.\n'
