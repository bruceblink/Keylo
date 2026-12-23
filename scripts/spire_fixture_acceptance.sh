#!/usr/bin/env bash

# Disposable local SPIRE 1.17.0 smoke acceptance for the tracked fixture.
# The fixture is intentionally external to Keylo's Rust runtime: this script
# only proves server/agent registration and consumption of an X.509-SVID.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
FIXTURE_DIR="$REPO_ROOT/tests/fixtures/spire"
COMPOSE_FILE="$FIXTURE_DIR/compose.yaml"
SERVER_SOCKET="/run/spire/server/private/api.sock"
AGENT_SOCKET="/run/spire/agent/public/api.sock"
NODE_SPIFFE_ID="spiffe://keylo.test/node/keylo-acceptance"
WORKLOAD_SPIFFE_ID="spiffe://keylo.test/workload/keylo-acceptance"
TOKEN_TTL_SECONDS="600"
RUN_ID=""
PROJECT_NAME=""
RUNTIME_DIR=""
RUNTIME_LINK="$FIXTURE_DIR/.runtime"
RUNTIME_LINK_CREATED=0
COMPOSE_STARTED=0
ERROR_FILE=""

log() {
    printf '[INFO] %s\n' "$1"
}

die() {
    printf '[ERROR] %s\n' "$1" >&2
    exit 1
}

compose() {
    docker compose --project-name "$PROJECT_NAME" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
    local exit_status=$?
    local cleanup_failed=0
    trap - EXIT INT TERM
    set +e

    if [[ "$COMPOSE_STARTED" == "1" ]]; then
        if ! compose down --volumes --remove-orphans >/dev/null 2>&1; then
            printf '[ERROR] Could not clean up the SPIRE Compose project.\n' >&2
            cleanup_failed=1
        fi
    fi

    if [[ "$RUNTIME_LINK_CREATED" == "1" && -L "$RUNTIME_LINK" ]]; then
        if ! rm -f -- "$RUNTIME_LINK"; then
            printf '[ERROR] Could not remove the temporary runtime link.\n' >&2
            cleanup_failed=1
        fi
    fi

    if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]]; then
        if ! rm -rf -- "$RUNTIME_DIR"; then
            printf '[ERROR] Could not remove temporary runtime secrets.\n' >&2
            cleanup_failed=1
        fi
    fi

    if [[ "$exit_status" == "0" && "$cleanup_failed" == "1" ]]; then
        exit_status=1
    fi
    exit "$exit_status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$FIXTURE_DIR"
[[ -f "$COMPOSE_FILE" ]] || die "SPIRE Compose fixture is missing."

for command_name in docker openssl awk grep find sort; do
    command -v "$command_name" >/dev/null 2>&1 || die "Required command not found: $command_name"
done
docker info >/dev/null 2>&1 || die "Docker is unavailable. Start Docker and retry."

umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT_NAME="keylo-spire-smoke-${RUN_ID}"

if [[ -e "$RUNTIME_LINK" || -L "$RUNTIME_LINK" ]]; then
    die "The fixture runtime link already exists; remove the stale fixture runtime before retrying."
fi
RUNTIME_DIR="$(mktemp -d "$FIXTURE_DIR/.runtime.XXXXXX")"
chmod 700 "$RUNTIME_DIR"
if ! ln -s "$RUNTIME_DIR" "$RUNTIME_LINK"; then
    die "Could not create the temporary fixture runtime link."
fi
RUNTIME_LINK_CREATED=1
mkdir -p "$RUNTIME_DIR/fetch"
chmod 700 "$RUNTIME_DIR/fetch"
ERROR_FILE="$RUNTIME_DIR/.errors"
: > "$ERROR_FILE"
chmod 600 "$ERROR_FILE"

log "Validating SPIRE Compose configuration."
if ! compose config --quiet >/dev/null 2>>"$ERROR_FILE"; then
    die "SPIRE Compose configuration is invalid."
fi

log "Generating a temporary SPIRE upstream CA."
if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -sha256 -days 7 \
    -subj "/CN=Keylo SPIRE smoke root/O=Keylo" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -keyout "$RUNTIME_DIR/upstream_ca.key" \
    -out "$RUNTIME_DIR/upstream_ca.crt" \
    >/dev/null 2>>"$ERROR_FILE"; then
    die "Could not generate the temporary SPIRE upstream CA."
fi
chmod 600 "$RUNTIME_DIR/upstream_ca.key"
chmod 644 "$RUNTIME_DIR/upstream_ca.crt"

log "Starting the SPIRE server and waiting for its Unix API socket health check."
COMPOSE_STARTED=1
if ! compose up -d --wait --wait-timeout 90 spire-server >/dev/null 2>>"$ERROR_FILE"; then
    die "SPIRE server did not become healthy."
fi
if ! compose exec -T spire-server /opt/spire/bin/spire-server healthcheck \
    -socketPath "$SERVER_SOCKET" >/dev/null 2>>"$ERROR_FILE"; then
    die "SPIRE server Unix API socket health check failed."
fi

log "Creating a single-use SPIRE join token without printing it."
TOKEN_OUTPUT="$RUNTIME_DIR/.join-token-output"
if ! compose exec -T spire-server /opt/spire/bin/spire-server token generate \
    -socketPath "$SERVER_SOCKET" \
    -spiffeID "$NODE_SPIFFE_ID" \
    -ttl "$TOKEN_TTL_SECONDS" \
    >"$TOKEN_OUTPUT" 2>>"$ERROR_FILE"; then
    die "Could not generate the SPIRE join token."
fi
JOIN_TOKEN="$(awk -F': ' '$1 == "Token" { print $2; exit }' "$TOKEN_OUTPUT")"
if [[ -z "$JOIN_TOKEN" || "$JOIN_TOKEN" == *[[:space:]]* ]]; then
    die "SPIRE did not return a usable join token."
fi
printf '%s\n' "$JOIN_TOKEN" > "$RUNTIME_DIR/join_token"
chmod 600 "$RUNTIME_DIR/join_token"
unset JOIN_TOKEN
rm -f -- "$TOKEN_OUTPUT"

log "Starting the SPIRE agent and waiting for its Workload API health check."
if ! compose up -d --wait --wait-timeout 90 spire-agent >/dev/null 2>>"$ERROR_FILE"; then
    die "SPIRE agent did not become healthy."
fi
if ! compose exec -T spire-agent /opt/spire/bin/spire-agent healthcheck \
    -socketPath "$AGENT_SOCKET" >/dev/null 2>>"$ERROR_FILE"; then
    die "SPIRE agent Workload API health check failed."
fi

log "Registering the root workload entry under the attested node."
if ! compose exec -T spire-server /opt/spire/bin/spire-server entry create \
    -socketPath "$SERVER_SOCKET" \
    -parentID "$NODE_SPIFFE_ID" \
    -spiffeID "$WORKLOAD_SPIFFE_ID" \
    -selector unix:uid:0 \
    >/dev/null 2>>"$ERROR_FILE"; then
    die "Could not create the SPIRE workload registration entry."
fi

log "Fetching an X.509-SVID and trust bundle through the agent Unix socket."
FETCH_OK=0
for _ in {1..30}; do
    find "$RUNTIME_DIR/fetch" -mindepth 1 -maxdepth 1 -type f -delete
    if compose exec -T spire-agent /opt/spire/bin/spire-agent api fetch x509 \
        -socketPath "$AGENT_SOCKET" \
        -write /run/spire/runtime/fetch \
        >/dev/null 2>>"$ERROR_FILE"; then
        if [[ -s "$RUNTIME_DIR/fetch/svid.0.pem" &&
            -s "$RUNTIME_DIR/fetch/svid.0.key" &&
            -s "$RUNTIME_DIR/fetch/bundle.0.pem" ]]; then
            FETCH_OK=1
            break
        fi
    fi
    sleep 1
done
[[ "$FETCH_OK" == "1" ]] || die "SPIRE Workload API did not return an X.509-SVID and bundle."

SVID_CERT="$RUNTIME_DIR/fetch/svid.0.pem"
SVID_KEY="$RUNTIME_DIR/fetch/svid.0.key"
BUNDLE_CERT="$RUNTIME_DIR/fetch/bundle.0.pem"
[[ -s "$SVID_CERT" && -s "$SVID_KEY" && -s "$BUNDLE_CERT" ]] || \
    die "SPIRE fetch output is incomplete."

log "Checking the SVID URI SAN and verifying it against the SPIRE trust bundle with OpenSSL."
SAN_OUTPUT="$(openssl x509 -in "$SVID_CERT" -noout -ext subjectAltName 2>>"$ERROR_FILE")" || \
    die "OpenSSL could not parse the SPIRE X.509-SVID."
if ! grep -Fq "URI:${WORKLOAD_SPIFFE_ID}" <<<"$SAN_OUTPUT"; then
    die "The fetched SVID does not contain the expected SPIFFE URI SAN."
fi
if ! openssl verify -CAfile "$BUNDLE_CERT" -untrusted "$SVID_CERT" "$SVID_CERT" \
    >/dev/null 2>>"$ERROR_FILE"; then
    die "OpenSSL could not verify the fetched SVID with the SPIRE trust bundle."
fi
if ! openssl x509 -in "$BUNDLE_CERT" -noout -subject >/dev/null 2>>"$ERROR_FILE"; then
    die "OpenSSL could not parse the fetched SPIRE trust bundle."
fi

log "SPIRE server/agent, registration, SVID URI SAN, and trust-bundle smoke passed."
