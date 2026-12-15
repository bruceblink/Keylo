#!/usr/bin/env bash
# Dedicated local Linux Docker container only; never reads REDIS_URL.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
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
    rm -rf "$cid_dir"
}
trap cleanup EXIT
docker_local run --detach --rm --network host --cidfile "$cid_dir/container" "$image" \
    --bind 127.0.0.1 --port "$port" --requirepass "$password" --save '' --appendonly no >/dev/null
container=$(cat "$cid_dir/container")
ping_redis() {
    docker_local exec -e REDISCLI_AUTH="$password" "$container" redis-cli -p "$port" ping
}
for attempt in {1..50}; do
    if [[ "$(ping_redis 2>/dev/null || true)" == PONG ]]; then
        break
    fi
    sleep 0.2
done
[[ "$(ping_redis)" == PONG ]]
export KEYLO_K1_TEST_REDIS_PORT="$port"
export KEYLO_K1_TEST_REDIS_PASSWORD="$password"
cargo test --locked --release --test k1_redis_rate_baseline -- rate07_shared_bucket_and_command_failure_baseline --ignored --exact --nocapture
