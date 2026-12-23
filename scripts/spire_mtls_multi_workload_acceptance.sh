#!/usr/bin/env bash

# Disposable local SPIRE 1.17.0 mTLS acceptance for two workload SVIDs.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
FIXTURE_DIR="$REPO_ROOT/tests/fixtures/spire"
COMPOSE_FILE="$FIXTURE_DIR/compose.yaml"
SERVER_SOCKET="/run/spire/server/private/api.sock"
AGENT_SOCKET="/run/spire/agent/public/api.sock"
NODE_SPIFFE_ID="spiffe://keylo.test/node/keylo-acceptance"
WORKLOAD_A_URI="spiffe://keylo.test/workload/keylo-acceptance-a"
WORKLOAD_B_URI="spiffe://keylo.test/workload/keylo-acceptance-b"
RUNTIME_LINK="$FIXTURE_DIR/.runtime"
PROJECT_NAME=""
RUNTIME_DIR=""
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
    if [[ "$COMPOSE_STARTED" == "1" ]] && ! compose down --volumes --remove-orphans >/dev/null 2>&1; then
        printf '[ERROR] Could not clean up the SPIRE Compose project.\n' >&2
        cleanup_failed=1
    fi
    if [[ "$RUNTIME_LINK_CREATED" == "1" && -L "$RUNTIME_LINK" ]] && ! rm -f -- "$RUNTIME_LINK"; then
        printf '[ERROR] Could not remove the temporary runtime link.\n' >&2
        cleanup_failed=1
    fi
    if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]] && ! rm -rf -- "$RUNTIME_DIR"; then
        printf '[ERROR] Could not remove temporary runtime material.\n' >&2
        cleanup_failed=1
    fi
    if [[ "$exit_status" == "0" && "$cleanup_failed" == "1" ]]; then
        exit_status=1
    fi
    exit "$exit_status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

issue_leaf() {
    local name=$1
    local ca_certificate=$2
    local ca_key=$3
    local common_name=$4
    local extended_key_usage=$5
    local subject_alt_name=$6
    local key_file="$RUNTIME_DIR/${name}.key"
    local csr_file="$RUNTIME_DIR/${name}.csr"
    local certificate_file="$RUNTIME_DIR/${name}.crt"
    local extension_file="$RUNTIME_DIR/${name}.ext"

    cat >"$extension_file" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=critical,$extended_key_usage
subjectAltName=$subject_alt_name
EOF
    openssl req -new -newkey rsa:2048 -nodes -sha256 \
        -subj "/CN=$common_name" -keyout "$key_file" -out "$csr_file" \
        >/dev/null 2>>"$ERROR_FILE"
    openssl x509 -req -in "$csr_file" -CA "$ca_certificate" -CAkey "$ca_key" \
        -CAcreateserial -days 2 -sha256 -extfile "$extension_file" \
        -out "$certificate_file" >/dev/null 2>>"$ERROR_FILE"
    chmod 600 "$key_file"
    chmod 644 "$certificate_file"
}

select_svid() {
    local expected_uri=$1
    local destination=$2
    local certificate_file index san_output
    for certificate_file in "$RUNTIME_DIR/fetch-all"/svid.*.pem; do
        [[ -f "$certificate_file" ]] || continue
        san_output="$(openssl x509 -in "$certificate_file" -noout -ext subjectAltName \
            2>>"$ERROR_FILE")" || continue
        if grep -Fq "URI:$expected_uri" <<<"$san_output"; then
            index="${certificate_file##*/svid.}"
            index="${index%.pem}"
            cp "$certificate_file" "$destination/svid.0.pem"
            cp "$RUNTIME_DIR/fetch-all/svid.$index.key" "$destination/svid.0.key"
            cp "$RUNTIME_DIR/fetch-all/bundle.0.pem" "$destination/bundle.0.pem"
            chmod 600 "$destination/svid.0.key"
            chmod 644 "$destination/svid.0.pem" "$destination/bundle.0.pem"
            return 0
        fi
    done
    return 1
}

cd "$FIXTURE_DIR"
[[ -f "$COMPOSE_FILE" ]] || die "SPIRE Compose fixture is missing."
for command_name in docker openssl awk cargo; do
    command -v "$command_name" >/dev/null 2>&1 || die "Required command not found: $command_name"
done
docker info >/dev/null 2>&1 || die "Docker is unavailable. Start Docker and retry."

umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT_NAME="keylo-spire-mtls-${RUN_ID}"
if [[ -e "$RUNTIME_LINK" || -L "$RUNTIME_LINK" ]]; then
    die "The fixture runtime link already exists; remove the stale fixture runtime before retrying."
fi
RUNTIME_DIR="$(mktemp -d "$FIXTURE_DIR/.runtime.XXXXXX")"
chmod 700 "$RUNTIME_DIR"
ln -s "$RUNTIME_DIR" "$RUNTIME_LINK"
RUNTIME_LINK_CREATED=1
mkdir -p "$RUNTIME_DIR/fetch-all" "$RUNTIME_DIR/fetch-a" "$RUNTIME_DIR/fetch-b"
chmod 700 "$RUNTIME_DIR/fetch-all" "$RUNTIME_DIR/fetch-a" "$RUNTIME_DIR/fetch-b"
ERROR_FILE="$RUNTIME_DIR/.errors"
: >"$ERROR_FILE"
chmod 600 "$ERROR_FILE"

log "Validating SPIRE Compose configuration."
compose config --quiet >/dev/null 2>>"$ERROR_FILE" || die "SPIRE Compose configuration is invalid."

log "Generating temporary SPIRE upstream and mTLS server CAs."
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -sha256 -days 7 -subj "/CN=Keylo SPIRE smoke root/O=Keylo" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -keyout "$RUNTIME_DIR/upstream_ca.key" -out "$RUNTIME_DIR/upstream_ca.crt" \
    >/dev/null 2>>"$ERROR_FILE"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 7 \
    -subj "/CN=Keylo mTLS server root/O=Keylo" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$RUNTIME_DIR/server_ca.key" -out "$RUNTIME_DIR/server_ca.crt" \
    >/dev/null 2>>"$ERROR_FILE"
chmod 600 "$RUNTIME_DIR/upstream_ca.key" "$RUNTIME_DIR/server_ca.key"
chmod 644 "$RUNTIME_DIR/upstream_ca.crt" "$RUNTIME_DIR/server_ca.crt"
issue_leaf server "$RUNTIME_DIR/server_ca.crt" "$RUNTIME_DIR/server_ca.key" \
    "localhost" serverAuth "DNS:localhost"

log "Starting SPIRE server and creating a single-use join token."
COMPOSE_STARTED=1
compose up -d --wait --wait-timeout 90 spire-server >/dev/null 2>>"$ERROR_FILE" \
    || die "SPIRE server did not become healthy."
compose exec -T spire-server /opt/spire/bin/spire-server healthcheck \
    -socketPath "$SERVER_SOCKET" >/dev/null 2>>"$ERROR_FILE" \
    || die "SPIRE server Unix API socket health check failed."
TOKEN_OUTPUT="$RUNTIME_DIR/.join-token-output"
compose exec -T spire-server /opt/spire/bin/spire-server token generate \
    -socketPath "$SERVER_SOCKET" -spiffeID "$NODE_SPIFFE_ID" -ttl 600 \
    >"$TOKEN_OUTPUT" 2>>"$ERROR_FILE" || die "Could not generate the SPIRE join token."
JOIN_TOKEN="$(awk -F': ' '$1 == "Token" { print $2; exit }' "$TOKEN_OUTPUT")"
[[ -n "$JOIN_TOKEN" && "$JOIN_TOKEN" != *[[:space:]]* ]] \
    || die "SPIRE did not return a usable join token."
printf '%s\n' "$JOIN_TOKEN" >"$RUNTIME_DIR/join_token"
chmod 600 "$RUNTIME_DIR/join_token"
unset JOIN_TOKEN
rm -f -- "$TOKEN_OUTPUT"

log "Starting SPIRE agent and registering two workloads."
compose up -d --wait --wait-timeout 90 spire-agent >/dev/null 2>>"$ERROR_FILE" \
    || die "SPIRE agent did not become healthy."
compose exec -T spire-agent /opt/spire/bin/spire-agent healthcheck \
    -socketPath "$AGENT_SOCKET" >/dev/null 2>>"$ERROR_FILE" \
    || die "SPIRE agent Workload API health check failed."
for workload_uri in "$WORKLOAD_A_URI" "$WORKLOAD_B_URI"; do
    compose exec -T spire-server /opt/spire/bin/spire-server entry create \
        -socketPath "$SERVER_SOCKET" -parentID "$NODE_SPIFFE_ID" \
        -spiffeID "$workload_uri" -selector unix:uid:0 \
        >/dev/null 2>>"$ERROR_FILE" || die "Could not register workload."
done

log "Fetching two SPIRE X.509-SVIDs and the trust bundle."
fetched=0
for _ in {1..30}; do
    find "$RUNTIME_DIR/fetch-all" -mindepth 1 -maxdepth 1 -type f -delete
    if compose exec -T spire-agent /opt/spire/bin/spire-agent api fetch x509 \
        -socketPath "$AGENT_SOCKET" -write /run/spire/runtime/fetch-all \
        >/dev/null 2>>"$ERROR_FILE" &&
        select_svid "$WORKLOAD_A_URI" "$RUNTIME_DIR/fetch-a" &&
        select_svid "$WORKLOAD_B_URI" "$RUNTIME_DIR/fetch-b"; then
        fetched=1
        break
    fi
    find "$RUNTIME_DIR/fetch-a" "$RUNTIME_DIR/fetch-b" -mindepth 1 -maxdepth 1 -type f -delete
    sleep 1
done
[[ "$fetched" == "1" ]] || die "Could not fetch distinct workload X.509-SVIDs."

log "Generating invalid client material for rejection checks."
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
    -subj "/CN=Keylo unrelated client root/O=Keylo" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$RUNTIME_DIR/bad_trust_ca.key" -out "$RUNTIME_DIR/bad_trust_ca.crt" \
    >/dev/null 2>>"$ERROR_FILE"
issue_leaf bad_trust "$RUNTIME_DIR/bad_trust_ca.crt" "$RUNTIME_DIR/bad_trust_ca.key" \
    "bad-trust" clientAuth "URI:spiffe://keylo.test/workload/bad-trust"
issue_leaf bad_uri "$RUNTIME_DIR/upstream_ca.crt" "$RUNTIME_DIR/upstream_ca.key" \
    "bad-uri" clientAuth "URI:https://keylo.test/workload/bad-uri"

log "Running the Keylo machine mTLS acceptance for both SPIRE workloads."
KEYLO_SPIRE_MTLS_SERVER_CA="$RUNTIME_DIR/server_ca.crt" \
KEYLO_SPIRE_MTLS_SERVER_CERT="$RUNTIME_DIR/server.crt" \
KEYLO_SPIRE_MTLS_SERVER_KEY="$RUNTIME_DIR/server.key" \
KEYLO_SPIRE_MTLS_BUNDLE="$RUNTIME_DIR/fetch-a/bundle.0.pem" \
KEYLO_SPIRE_MTLS_WORKLOAD_A_CERT="$RUNTIME_DIR/fetch-a/svid.0.pem" \
KEYLO_SPIRE_MTLS_WORKLOAD_A_KEY="$RUNTIME_DIR/fetch-a/svid.0.key" \
KEYLO_SPIRE_MTLS_WORKLOAD_B_CERT="$RUNTIME_DIR/fetch-b/svid.0.pem" \
KEYLO_SPIRE_MTLS_WORKLOAD_B_KEY="$RUNTIME_DIR/fetch-b/svid.0.key" \
KEYLO_SPIRE_MTLS_BAD_TRUST_CERT="$RUNTIME_DIR/bad_trust.crt" \
KEYLO_SPIRE_MTLS_BAD_TRUST_KEY="$RUNTIME_DIR/bad_trust.key" \
KEYLO_SPIRE_MTLS_BAD_URI_CERT="$RUNTIME_DIR/bad_uri.crt" \
KEYLO_SPIRE_MTLS_BAD_URI_KEY="$RUNTIME_DIR/bad_uri.key" \
    cargo test --locked --test spire_mtls_multi_workload_acceptance \
    -- --ignored --nocapture

log "SPIRE dual-workload mTLS, identity separation, and rejection checks passed."
