#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
FIXTURE_DIR="$REPO_ROOT/tests/fixtures/spire"
COMPOSE_FILE="$FIXTURE_DIR/compose.yaml"
COMPOSE_OVERLAY="$FIXTURE_DIR/compose.rotation.yaml"
STREAM_CLIENT_DIR="$FIXTURE_DIR/stream-client"
SERVER_SOCKET="/run/spire/server/private/api.sock"
RUNTIME_LINK="$FIXTURE_DIR/.runtime"
WORKLOAD_TTL_SECONDS=300
EVENT_TIMEOUT_SECONDS=30
SVID_ROTATION_TIMEOUT_SECONDS=240
PROJECT_NAME=""
RUNTIME_DIR=""
RUNTIME_LINK_CREATED=0
COMPOSE_STARTED=0
LIVE_TEST_PID=""

log() { printf '[INFO] %s\n' "$1"; }
die() { printf '[ERROR] %s\n' "$1" >&2; exit 1; }
compose() {
    docker compose --project-name "$PROJECT_NAME" \
        --file "$COMPOSE_FILE" --file "$COMPOSE_OVERLAY" "$@"
}
cleanup() {
    local status=$? failed=0
    trap - EXIT INT TERM
    set +e
    if [[ -n "$LIVE_TEST_PID" && -d "$RUNTIME_DIR" ]]; then
        touch "$RUNTIME_DIR/live-stop"
        wait "$LIVE_TEST_PID" 2>/dev/null
    fi
    if [[ "$status" != 0 && "$COMPOSE_STARTED" == 1 ]]; then
        printf '[INFO] Stream event diagnostics:\n' >&2
        if [[ -f "$RUNTIME_DIR/stream-events.log" ]]; then
            sed -n '/^event=/p' "$RUNTIME_DIR/stream-events.log" >&2
        fi
        if [[ -f "$RUNTIME_DIR/errors" ]]; then
            printf '[INFO] Filtered command diagnostics:\n' >&2
            sed -E '/Token:|PRIVATE KEY|BEGIN [A-Z ]+KEY/d' "$RUNTIME_DIR/errors" | tail -n 40 >&2
        fi
        compose ps -a >&2
        compose logs --no-color --tail=30 spire-stream-client >&2
    fi
    if [[ "$COMPOSE_STARTED" == 1 ]] &&
        ! compose down --volumes --remove-orphans >/dev/null 2>&1; then
        printf '[ERROR] Could not clean up the SPIRE Compose project.\n' >&2
        failed=1
    fi
    if [[ "$RUNTIME_LINK_CREATED" == 1 && -L "$RUNTIME_LINK" ]] &&
        ! rm -f -- "$RUNTIME_LINK"; then failed=1; fi
    if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]] &&
        ! rm -rf -- "$RUNTIME_DIR"; then failed=1; fi
    if [[ "$status" == 0 && "$failed" == 1 ]]; then status=1; fi
    exit "$status"
}

wait_for_live_ack() {
    local name=$1 deadline=$((SECONDS + 90))
    while ((SECONDS <= deadline)); do
        [[ -f "$RUNTIME_DIR/ack-$name" ]] && return 0
        if ! kill -0 "$LIVE_TEST_PID" 2>/dev/null; then
            cat "$RUNTIME_DIR/live-listener.log" >&2
            die "Live listener test exited before $name."
        fi
        sleep 1
    done
    die "Live listener did not acknowledge $name."
}

live_phase() {
    local name=$1
    touch "$RUNTIME_DIR/phase-$name"
    wait_for_live_ack "$name"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

issue_leaf() {
    local name=$1 ca_certificate=$2 ca_key=$3 common_name=$4
    local extended_key_usage=$5 subject_alt_name=$6
    local key_file="$RUNTIME_DIR/$name.key" csr_file="$RUNTIME_DIR/$name.csr"
    local certificate_file="$RUNTIME_DIR/$name.crt" extension_file="$RUNTIME_DIR/$name.ext"
    cat >"$extension_file" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=critical,$extended_key_usage
subjectAltName=$subject_alt_name
EOF
    openssl req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$common_name" \
        -keyout "$key_file" -out "$csr_file" >/dev/null 2>>"$RUNTIME_DIR/errors"
    openssl x509 -req -in "$csr_file" -CA "$ca_certificate" -CAkey "$ca_key" \
        -CAcreateserial -days 2 -sha256 -extfile "$extension_file" \
        -out "$certificate_file" >/dev/null 2>>"$RUNTIME_DIR/errors"
    chmod 600 "$key_file" "$certificate_file"
}

event_field() {
    local line=$1 name=$2
    awk -v key="$name=" '{
        for (i = 1; i <= NF; i++) {
            if (index($i, key) == 1) { print substr($i, length(key) + 1); exit }
        }
    }' <<<"$line"
}

latest_update() {
    awk '/^event=[0-9]+ UPDATE / { line = $0 } END { print line }' \
        "$RUNTIME_DIR/stream-events.log"
}

wait_for_update() {
    local kind=$1 baseline=$2 timeout_seconds=$3
    local deadline=$((SECONDS + timeout_seconds)) line value
    while ((SECONDS <= deadline)); do
        line="$(latest_update)"
        if [[ -n "$line" ]]; then
            case "$kind" in
                first) printf '%s\n' "$line"; return 0 ;;
                leaf) value="$(event_field "$line" leaf_sha256)" ;;
                bundle) value="$(event_field "$line" bundle_sha256)" ;;
                *) die "Internal stream event predicate is invalid." ;;
            esac
            if [[ -n "$value" && "$value" != "$baseline" ]]; then
                printf '%s\n' "$line"
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

wait_for_watch_error_after() {
    local baseline=$1 deadline=$((SECONDS + 15)) line event
    while ((SECONDS <= deadline)); do
        line="$(grep '^event=[0-9][0-9]* WATCH_ERROR ' "$RUNTIME_DIR/stream-events.log" | tail -n 1)"
        event="$(event_field "$line" event)"
        if [[ -n "$event" ]] && ((event > baseline)); then
            printf '%s\n' "$line"
            return 0
        fi
        sleep 1
    done
    return 1
}

wait_for_reconnect_update() {
    local error_event=$1 deadline=$((SECONDS + 30)) line update_event
    while ((SECONDS <= deadline)); do
        line="$(latest_update)"
        update_event="$(event_field "$line" event)"
        if [[ -n "$update_event" ]] && ((update_event > error_event)); then
            printf '%s\n' "$line"
            return 0
        fi
        sleep 1
    done
    return 1
}

snapshot_on_host() {
    local path=$1 relative
    [[ "$path" == /run/spire/runtime/* ]] || return 1
    relative="$(sed 's#^/run/spire/runtime##' <<<"$path")"
    printf '%s%s\n' "$RUNTIME_DIR" "$relative"
}

copy_snapshot() {
    local source=$1 destination=$2
    mkdir -m 700 -p "$destination"
    cp -p "$source/svid.pem" "$destination/svid.pem"
    cp -p "$source/svid.key" "$destination/key.pem"
    cp -p "$source/bundle.pem" "$destination/bundle.pem"
    chmod 600 "$destination/svid.pem" "$destination/key.pem" "$destination/bundle.pem"
}

authority_id_for_state() {
    local state=$1 source_file=$2
    python3 - "$source_file" "$state" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    document = json.load(source)
entry = document.get(sys.argv[2].lower())
identifier = entry.get("authority_id") if isinstance(entry, dict) else None
if not identifier:
    raise SystemExit(1)
print(identifier)
PY
}

show_authorities() {
    compose exec -T spire-server /opt/spire/bin/spire-server \
        localauthority x509 show -socketPath "$SERVER_SOCKET" -output json \
        >"$1" 2>>"$RUNTIME_DIR/errors"
}

cd "$FIXTURE_DIR"
for cmd in docker openssl go awk python3 cargo; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done
docker info >/dev/null 2>&1 || die "Docker is unavailable."
[[ ! -e "$RUNTIME_LINK" && ! -L "$RUNTIME_LINK" ]] || die "Fixture runtime link already exists."
GO_VERSION="$(GOTOOLCHAIN=go1.27.5 go version)"
[[ "$GO_VERSION" == "go version go1.27.5 "* ]] || die "Go 1.27.5 is required."
DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
case "$DOCKER_ARCH" in
    arm64|aarch64) GO_ARCH=arm64 ;;
    amd64|x86_64) GO_ARCH=amd64 ;;
    *) die "Unsupported Docker daemon architecture." ;;
esac

umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT_NAME="keylo-spire-rotation-$RUN_ID"
RUNTIME_DIR="$(mktemp -d "$FIXTURE_DIR/.runtime.XXXXXX")"
chmod 700 "$RUNTIME_DIR"
ln -s "$RUNTIME_DIR" "$RUNTIME_LINK"
RUNTIME_LINK_CREATED=1
mkdir -m 700 -p "$RUNTIME_DIR/stream" "$RUNTIME_DIR/captured/initial" \
    "$RUNTIME_DIR/captured/leaf-rotated" "$RUNTIME_DIR/captured/final"
: >"$RUNTIME_DIR/stream-events.log"
chmod 600 "$RUNTIME_DIR/stream-events.log"
: >"$RUNTIME_DIR/errors"
chmod 600 "$RUNTIME_DIR/errors"

log "Building the Go 1.27.5 client for Docker $DOCKER_ARCH."
(cd "$STREAM_CLIENT_DIR" && \
    GOTOOLCHAIN=go1.27.5 GOOS=linux GOARCH="$GO_ARCH" CGO_ENABLED=0 \
        go build -trimpath -o "$RUNTIME_DIR/spire-workloadapi-stream" .) \
    || die "Could not build the stream client."
chmod 700 "$RUNTIME_DIR/spire-workloadapi-stream"
cargo test --locked --test spire_rotation_acceptance --no-run
compose config --quiet >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Compose config failed."

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 7 \
    -subj "/CN=Keylo SPIRE rotation mTLS root" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$RUNTIME_DIR/server_ca.key" -out "$RUNTIME_DIR/server_ca.crt" \
    >/dev/null 2>>"$RUNTIME_DIR/errors"
chmod 600 "$RUNTIME_DIR/server_ca.key" "$RUNTIME_DIR/server_ca.crt"
issue_leaf server "$RUNTIME_DIR/server_ca.crt" "$RUNTIME_DIR/server_ca.key" \
    keylo.test serverAuth "DNS:keylo.test"

log "Starting isolated SPIRE server and agent."
COMPOSE_STARTED=1
compose up -d --wait --wait-timeout 90 spire-server >/dev/null 2>>"$RUNTIME_DIR/errors" \
    || die "SPIRE server startup failed."
compose exec -T spire-server /opt/spire/bin/spire-server bundle show \
    -socketPath "$SERVER_SOCKET" -format pem \
    >"$RUNTIME_DIR/upstream_ca.crt" 2>>"$RUNTIME_DIR/errors" \
    || die "Could not export the initial self-signed SPIRE trust bundle."
chmod 600 "$RUNTIME_DIR/upstream_ca.crt"
[[ "$(grep -c 'BEGIN CERTIFICATE' "$RUNTIME_DIR/upstream_ca.crt")" -ge 1 ]] \
    || die "The initial SPIRE trust bundle is empty."
TOKEN_OUTPUT="$RUNTIME_DIR/token-output"
compose exec -T spire-server /opt/spire/bin/spire-server token generate \
    -socketPath "$SERVER_SOCKET" \
    -spiffeID "spiffe://keylo.test/node/keylo-rotation-$RUN_ID" -ttl 600 \
    >"$TOKEN_OUTPUT" 2>>"$RUNTIME_DIR/errors" || die "Join token generation failed."
JOIN_TOKEN="$(awk -F': ' '$1 == "Token" { print $2; exit }' "$TOKEN_OUTPUT")"
[[ -n "$JOIN_TOKEN" && "$JOIN_TOKEN" != *[[:space:]]* ]] || die "SPIRE returned an invalid join token."
printf '%s\n' "$JOIN_TOKEN" >"$RUNTIME_DIR/join_token"
chmod 600 "$RUNTIME_DIR/join_token"
unset JOIN_TOKEN
rm -f -- "$TOKEN_OUTPUT"
compose exec -T spire-server /opt/spire/bin/spire-server entry create \
    -socketPath "$SERVER_SOCKET" -entryID "keylo-rotation-$RUN_ID" \
    -parentID "spiffe://keylo.test/node/keylo-rotation-$RUN_ID" \
    -spiffeID "spiffe://keylo.test/workload/keylo-rotation" \
    -selector unix:uid:0 -x509SVIDTTL "$WORKLOAD_TTL_SECONDS" \
    >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Workload registration failed."

log "Starting the streaming client sidecar before the agent PID namespace."
compose up -d --wait --wait-timeout 30 spire-stream-client \
    >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Streaming client sidecar failed to start."
compose up -d --wait --wait-timeout 90 spire-agent >/dev/null 2>>"$RUNTIME_DIR/errors" \
    || die "SPIRE agent startup failed."
compose exec -T spire-stream-client /opt/spire/bin/spire-agent healthcheck \
    -socketPath /run/spire/agent/public/api.sock \
    >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Sidecar cannot reach the shared Workload API socket."
if ! INITIAL_LINE="$(wait_for_update first '' 30)"; then
    die "The Workload API gRPC stream did not deliver its initial X.509 context within 30 seconds."
fi
INITIAL_EVENT="$(event_field "$INITIAL_LINE" event)"
INITIAL_LEAF="$(event_field "$INITIAL_LINE" leaf_sha256)"
INITIAL_BUNDLE="$(event_field "$INITIAL_LINE" bundle_sha256)"
INITIAL_SNAPSHOT="$(snapshot_on_host "$(event_field "$INITIAL_LINE" snapshot)")" \
    || die "The initial stream snapshot path is invalid."
copy_snapshot "$INITIAL_SNAPSHOT" "$RUNTIME_DIR/captured/initial"
log "Initial stream update: leaf=$INITIAL_LEAF bundle=$INITIAL_BUNDLE."
KEYLO_SPIRE_LIVE_DIR="$RUNTIME_DIR" \
KEYLO_SPIRE_ROTATION_SERVER_CA="$RUNTIME_DIR/server_ca.crt" \
KEYLO_SPIRE_ROTATION_SERVER_CERT="$RUNTIME_DIR/server.crt" \
KEYLO_SPIRE_ROTATION_SERVER_KEY="$RUNTIME_DIR/server.key" \
    cargo test --locked --test spire_rotation_acceptance \
        live_trust_listener::live_stream_updates_native_listener -- \
        --ignored --exact --nocapture >"$RUNTIME_DIR/live-listener.log" 2>&1 &
LIVE_TEST_PID=$!
wait_for_live_ack ready
STREAM_CONTAINER_ID="$(compose ps -q spire-stream-client)"
[[ -n "$STREAM_CONTAINER_ID" ]] || die "Could not identify the persistent stream sidecar container."
STREAM_RESTARTS_BEFORE="$(docker inspect --format '{{.RestartCount}}' "$STREAM_CONTAINER_ID")"

log "Stopping only the agent for a bounded reconnect check."
compose stop --timeout 1 spire-agent >/dev/null 2>>"$RUNTIME_DIR/errors" \
    || die "Could not stop the SPIRE agent."
sleep 3
if ! WATCH_ERROR_LINE="$(wait_for_watch_error_after "$INITIAL_EVENT")"; then
    die "The same stream client did not report the agent interruption."
fi
WATCH_ERROR_EVENT="$(event_field "$WATCH_ERROR_LINE" event)"
compose up -d --wait --wait-timeout 90 spire-agent >/dev/null 2>>"$RUNTIME_DIR/errors" \
    || die "SPIRE agent did not recover after interruption."
RECONNECT_START_SECONDS=$SECONDS
if ! RECONNECTED_LINE="$(wait_for_reconnect_update "$WATCH_ERROR_EVENT")"; then
    die "The same stream client did not reconnect within 30 seconds."
fi
RECONNECT_ELAPSED_SECONDS=$((SECONDS - RECONNECT_START_SECONDS))
STREAM_CONTAINER_ID_AFTER="$(compose ps -q spire-stream-client)"
STREAM_RESTARTS_AFTER="$(docker inspect --format '{{.RestartCount}}' "$STREAM_CONTAINER_ID_AFTER")"
[[ "$STREAM_CONTAINER_ID_AFTER" == "$STREAM_CONTAINER_ID" && \
   "$STREAM_RESTARTS_AFTER" == "$STREAM_RESTARTS_BEFORE" ]] \
    || die "The persistent stream sidecar container restarted during the agent interruption."
RECONNECTED_LEAF="$(event_field "$RECONNECTED_LINE" leaf_sha256)"
RECONNECTED_BUNDLE="$(event_field "$RECONNECTED_LINE" bundle_sha256)"
RECONNECTED_SNAPSHOT="$(snapshot_on_host "$(event_field "$RECONNECTED_LINE" snapshot)")" \
    || die "The reconnect stream snapshot path is invalid."
[[ "$(event_field "$RECONNECTED_LINE" spiffe_id)" == "spiffe://keylo.test/workload/keylo-rotation" && \
   "$RECONNECTED_BUNDLE" == "$INITIAL_BUNDLE" ]] \
    || die "The stream did not return the current credentials after reconnection."
log "Same sidecar reconnected in ${RECONNECT_ELAPSED_SECONDS}s after agent health; container=$STREAM_CONTAINER_ID restart_count=$STREAM_RESTARTS_AFTER."
live_phase reconnected

LEAF_ROTATED_LINE="$RECONNECTED_LINE"
LEAF_ROTATED="$RECONNECTED_LEAF"
LEAF_ROTATED_BUNDLE="$RECONNECTED_BUNDLE"
LEAF_ROTATED_SNAPSHOT="$(snapshot_on_host "$(event_field "$LEAF_ROTATED_LINE" snapshot)")" \
    || die "The leaf-rotated stream snapshot path is invalid."
[[ "$LEAF_ROTATED_BUNDLE" == "$INITIAL_BUNDLE" && "$LEAF_ROTATED" != "$INITIAL_LEAF" ]] \
    || die "Agent recovery did not produce a distinct SVID leaf under the same trust bundle."
copy_snapshot "$LEAF_ROTATED_SNAPSHOT" "$RUNTIME_DIR/captured/leaf-rotated"
log "Same-bundle leaf rotation observed: initial=$INITIAL_LEAF rotated=$LEAF_ROTATED bundle=$INITIAL_BUNDLE."

log "Preparing a replacement local authority and recording the same-domain bundle update."
show_authorities "$RUNTIME_DIR/authorities-before.json" \
    || die "Could not inspect the current local X.509 authority."
OLD_AUTHORITY_ID="$(authority_id_for_state ACTIVE "$RUNTIME_DIR/authorities-before.json")" \
    || die "Could not identify the active local X.509 authority."
compose exec -T spire-server /opt/spire/bin/spire-server localauthority x509 prepare \
    -socketPath "$SERVER_SOCKET" -output json >/dev/null 2>>"$RUNTIME_DIR/errors" \
    || die "Could not prepare a replacement local X.509 authority."
show_authorities "$RUNTIME_DIR/authorities-prepared.json" \
    || die "Could not inspect the prepared local X.509 authority."
NEW_AUTHORITY_ID="$(authority_id_for_state PREPARED "$RUNTIME_DIR/authorities-prepared.json")" \
    || die "Could not identify the prepared local X.509 authority."
if ! PREPARED_LINE="$(wait_for_update bundle "$INITIAL_BUNDLE" "$EVENT_TIMEOUT_SECONDS")"; then
    die "The stream did not report the same-domain preparation bundle update."
fi
PREPARED_BUNDLE="$(event_field "$PREPARED_LINE" bundle_sha256)"
PREPARED_LEAF="$(event_field "$PREPARED_LINE" leaf_sha256)"
PREPARED_COUNT="$(event_field "$PREPARED_LINE" bundle_authorities)"
[[ "$PREPARED_BUNDLE" != "$INITIAL_BUNDLE" && "$PREPARED_LEAF" == "$LEAF_ROTATED" ]] \
    || die "Authority preparation did not produce a bundle-only stream update."
log "Same-domain bundle update observed: before=$INITIAL_BUNDLE after=$PREPARED_BUNDLE authorities=$PREPARED_COUNT."
live_phase prepared

log "Activating the replacement authority and requesting its workload SVID."
compose exec -T spire-server /opt/spire/bin/spire-server localauthority x509 activate \
    -socketPath "$SERVER_SOCKET" -authorityID "$NEW_AUTHORITY_ID" \
    >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Could not activate the prepared authority."
show_authorities "$RUNTIME_DIR/authorities-active-new.json" \
    || die "Could not verify the active SPIRE X.509 authority."
ACTIVE_AUTHORITY_ID="$(authority_id_for_state ACTIVE "$RUNTIME_DIR/authorities-active-new.json")" \
    || die "Could not identify the active replacement authority."
OLD_AUTHORITY_ID_AFTER="$(authority_id_for_state OLD "$RUNTIME_DIR/authorities-active-new.json")" \
    || die "Could not identify the previous authority after activation."
[[ "$ACTIVE_AUTHORITY_ID" == "$NEW_AUTHORITY_ID" && \
   "$OLD_AUTHORITY_ID_AFTER" == "$OLD_AUTHORITY_ID" ]] \
    || die "SPIRE did not activate the replacement authority as expected."
compose exec -T spire-server /opt/spire/bin/spire-server localauthority x509 taint \
    -socketPath "$SERVER_SOCKET" -authorityID "$OLD_AUTHORITY_ID" \
    >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Could not taint the previous local authority."
if ! NEW_ROOT_LINE="$(wait_for_update leaf "$LEAF_ROTATED" "$SVID_ROTATION_TIMEOUT_SECONDS")"; then
    die "The stream did not report an X.509-SVID from the replacement authority."
fi
NEW_ROOT_LEAF="$(event_field "$NEW_ROOT_LINE" leaf_sha256)"
NEW_ROOT_BUNDLE="$(event_field "$NEW_ROOT_LINE" bundle_sha256)"
NEW_ROOT_COUNT="$(event_field "$NEW_ROOT_LINE" bundle_authorities)"
[[ "$NEW_ROOT_BUNDLE" == "$PREPARED_BUNDLE" && "$NEW_ROOT_COUNT" == "$PREPARED_COUNT" ]] \
    || die "The replacement SVID did not use the overlap trust bundle."
log "Replacement-root SVID observed under overlap bundle: leaf=$NEW_ROOT_LEAF bundle=$NEW_ROOT_BUNDLE authorities=$NEW_ROOT_COUNT."
live_phase newroot

log "Revoking the previous local authority and observing its removal from the bundle."
compose exec -T spire-server /opt/spire/bin/spire-server localauthority x509 revoke \
    -socketPath "$SERVER_SOCKET" -authorityID "$OLD_AUTHORITY_ID" \
    >/dev/null 2>>"$RUNTIME_DIR/errors" || die "Could not revoke the previous authority."
if ! FINAL_LINE="$(wait_for_update bundle "$PREPARED_BUNDLE" "$EVENT_TIMEOUT_SECONDS")"; then
    die "The stream did not report removal of the previous authority."
fi
FINAL_LEAF="$(event_field "$FINAL_LINE" leaf_sha256)"
FINAL_BUNDLE="$(event_field "$FINAL_LINE" bundle_sha256)"
FINAL_COUNT="$(event_field "$FINAL_LINE" bundle_authorities)"
FINAL_SNAPSHOT="$(snapshot_on_host "$(event_field "$FINAL_LINE" snapshot)")" \
    || die "The final stream snapshot path is invalid."
[[ "$FINAL_LEAF" == "$NEW_ROOT_LEAF" && "$FINAL_BUNDLE" != "$PREPARED_BUNDLE" && \
   "$FINAL_COUNT" -lt "$PREPARED_COUNT" ]] \
    || die "The final bundle update changed the current SVID or kept the old authority."
copy_snapshot "$FINAL_SNAPSHOT" "$RUNTIME_DIR/captured/final"
log "Final stream state observed: leaf=$FINAL_LEAF bundle=$FINAL_BUNDLE authorities=$FINAL_COUNT."
live_phase final
if ! wait "$LIVE_TEST_PID"; then
    cat "$RUNTIME_DIR/live-listener.log" >&2
    LIVE_TEST_PID=""
    die "Live SPIRE listener acceptance failed."
fi
LIVE_TEST_PID=""
log "Live SPIRE stream updates and native listener trust changes passed."

log "Checking Keylo's real listener against initial, leaf-rotated, and final material."
KEYLO_SPIRE_ROTATION_ARTIFACTS="$RUNTIME_DIR/captured" \
KEYLO_SPIRE_ROTATION_SERVER_CA="$RUNTIME_DIR/server_ca.crt" \
KEYLO_SPIRE_ROTATION_SERVER_CERT="$RUNTIME_DIR/server.crt" \
KEYLO_SPIRE_ROTATION_SERVER_KEY="$RUNTIME_DIR/server.key" \
    cargo test --locked --test spire_rotation_acceptance \
        spire_leaf_and_root_rotation_changes_future_machine_mtls_handshakes -- \
        --ignored --exact --nocapture

log "SPIRE streaming, same-root leaf rotation, authority rotation, revocation, and reconnect passed."
