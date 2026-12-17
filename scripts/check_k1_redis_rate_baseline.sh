#!/usr/bin/env bash
# Dedicated local Linux Docker containers only; never reads REDIS_URL or DATABASE_URL.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
profile=()
if [[ $# == 1 && "$1" == --release ]]; then
    profile=(--release)
elif [[ $# != 0 ]]; then
    echo "usage: $0 [--release]" >&2
    exit 2
fi
docker_local() { env -u DOCKER_CONTEXT docker --host unix:///var/run/docker.sock "$@"; }
image='redis:8.6.2-alpine@sha256:c5e375abb885e6b2021c0377879e4890bf76f9065b8922ffc113f2b226b9fc17'
# Host networking also works on isolated Linux daemons without bridge networking.
# Bind only loopback and authenticate with a fresh synthetic password, so even a
# port allocation race cannot cause the test to use an existing Redis service.
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
cid_dir=$(mktemp -d)
cleanup() {
    if [[ -s "$cid_dir/container" ]]; then
        docker_local rm --force "$(cat "$cid_dir/container")" >/dev/null 2>&1 || true
    fi
    if [[ -s "$cid_dir/postgres" ]]; then
        docker_local rm --force "$(cat "$cid_dir/postgres")" >/dev/null 2>&1 || true
    fi
    rm -rf "$cid_dir"
}
trap cleanup EXIT
docker_local run --detach --rm --network host --cidfile "$cid_dir/container" "$image" \
    --bind 127.0.0.1 --port "$port" --requirepass "$password" --save '' --appendonly no >/dev/null
export KEYLO_K1_TEST_REDIS_PORT="$port"
export KEYLO_K1_TEST_REDIS_PASSWORD="$password"
# Probe directly from the host; some isolated daemons disallow docker exec.
ping_redis() {
    python3 - <<'PY'
import os
import socket

port = int(os.environ["KEYLO_K1_TEST_REDIS_PORT"])
password = os.environ["KEYLO_K1_TEST_REDIS_PASSWORD"]
with socket.create_connection(("127.0.0.1", port), timeout=1) as conn:
    with conn.makefile("rb") as replies:
        conn.sendall(f"*2\r\n$4\r\nAUTH\r\n${len(password)}\r\n{password}\r\n".encode())
        if replies.readline() != b"+OK\r\n":
            raise SystemExit("Redis authentication failed")
        conn.sendall(b"*1\r\n$4\r\nPING\r\n")
        if replies.readline() != b"+PONG\r\n":
            raise SystemExit("Redis PING failed")
PY
}
for attempt in {1..50}; do
    if ping_redis 2>/dev/null; then
        break
    fi
    sleep 0.2
done
ping_redis
# LOCK-05 uses a separate freshly initialized PostgreSQL database and never
# connects to the CI service DB or an inherited database URL.
pg_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
pg_password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
pg_image='postgres:17-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67'
docker_local run --detach --rm --network host --cidfile "$cid_dir/postgres" \
    -e POSTGRES_PASSWORD="$pg_password" -e POSTGRES_DB=keylo_lock05 \
    "$pg_image" -c listen_addresses=127.0.0.1 -c "port=$pg_port" >/dev/null
export KEYLO_K1_TEST_PG_PORT="$pg_port"
export KEYLO_K1_TEST_PG_PASSWORD="$pg_password"
cargo test --locked "${profile[@]}" --test k1_redis_rate_baseline -- --ignored --test-threads=1 --nocapture | tee "$cid_dir/integration.log"
# OAuth transaction storage is crate-internal; exercise it in the lib test
# binary on this same disposable server, and reject an empty test filter.
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth01_redis_insert_consume_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth01.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth01.log"
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth02_redis_expiry_boundary_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth02.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth02.log"
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth03_redis_proof_replay_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth03.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth03.log"
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth04_redis_context_replay_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth04.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth04.log"
cargo test --locked "${profile[@]}" --lib routes::oauth::authorization_url_tests::k1_oauth05_redis_structural_query_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth05.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth05.log"
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth06_redis_concurrent_consume_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth06.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth06.log"
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth07_redis_commit_ack_loss_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth07.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth07.log"
cargo test --locked "${profile[@]}" --lib state::tests::k1_oauth08_redis_incompatible_record_baseline -- --ignored --exact --test-threads=1 --nocapture | tee "$cid_dir/oauth08.log"
grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$cid_dir/oauth08.log"
python3 scripts/check_k1_redis_rate_evidence.py \
    --integration-log "$cid_dir/integration.log" \
    --oauth-log "OAUTH-01=$cid_dir/oauth01.log" \
    --oauth-log "OAUTH-02=$cid_dir/oauth02.log" \
    --oauth-log "OAUTH-03=$cid_dir/oauth03.log" \
    --oauth-log "OAUTH-04=$cid_dir/oauth04.log" \
    --oauth-log "OAUTH-05=$cid_dir/oauth05.log" \
    --oauth-log "OAUTH-06=$cid_dir/oauth06.log" \
    --oauth-log "OAUTH-07=$cid_dir/oauth07.log" \
    --oauth-log "OAUTH-08=$cid_dir/oauth08.log"
