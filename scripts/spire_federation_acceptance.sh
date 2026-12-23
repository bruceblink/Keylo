#!/usr/bin/env bash

# Disposable two-domain SPIRE 1.17.0 federation and Keylo mTLS acceptance.
set -Eeuo pipefail
shopt -s nullglob

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
FIXTURE_DIR="$REPO_ROOT/tests/fixtures/spire/federation"
COMPOSE_FILE="$FIXTURE_DIR/compose.yaml"
SERVER_SOCKET="/run/spire/server/private/api.sock"
AGENT_SOCKET="/run/spire/agent/public/api.sock"
NODE_KEYLO_ID="spiffe://keylo.test/node/keylo-federation"
NODE_PARTNER_ID="spiffe://partner.test/node/partner-federation"
KEYLO_SERVER_URI="spiffe://keylo.test/workload/keylo-federation"
KEYLO_LOCAL_URI="spiffe://keylo.test/workload/keylo-federation-local"
PARTNER_CLIENT_URI="spiffe://partner.test/workload/partner-federation"
KEYLO_ENDPOINT_URI="spiffe://keylo.test/spire/server"
PARTNER_ENDPOINT_URI="spiffe://partner.test/spire/server"
SERVER_DNS_NAME="keylo.test"
RUN_ID=""
PROJECT_NAME=""
RUNTIME_DIR=""
RUNTIME_LINK="$FIXTURE_DIR/.runtime"
RUNTIME_LINK_CREATED=0
COMPOSE_STARTED=0
ERROR_FILE=""
ARTIFACT_DIR=""
FETCH_OUTPUT_DIR=""

log() { printf '[INFO] %s\n' "$1"; }
die() { printf '[ERROR] %s\n' "$1" >&2; exit 1; }

compose() {
    docker compose --project-name "$PROJECT_NAME" --file "$COMPOSE_FILE" "$@"
}

cleanup() {
    local status=$? failed=0
    trap - EXIT INT TERM
    set +e

    if [[ "$status" != 0 && "$COMPOSE_STARTED" == 1 ]]; then
        compose ps --format table >&2
        if [[ -f "$ERROR_FILE" ]]; then
            printf '[INFO] Filtered federation command errors:\n' >&2
            grep -Ei 'unexpected ID|failed to fetch federated bundle|failed to refresh bundle|bundle not found|federation relationship does not exist' \
                "$ERROR_FILE" | tail -n 20 >&2
        fi
    fi

    if [[ "$COMPOSE_STARTED" == 1 ]] &&
        ! compose down --volumes --remove-orphans >/dev/null 2>&1; then
        printf '[ERROR] Could not clean up the federation Compose project.\n' >&2
        failed=1
    fi
    if [[ "$RUNTIME_LINK_CREATED" == 1 && -L "$RUNTIME_LINK" ]] &&
        ! unlink "$RUNTIME_LINK"; then
        printf '[ERROR] Could not remove the federation runtime link.\n' >&2
        failed=1
    fi
    if [[ -n "$RUNTIME_DIR" && -d "$RUNTIME_DIR" ]] &&
        ! rm -rf -- "$RUNTIME_DIR"; then
        printf '[ERROR] Could not remove temporary federation material.\n' >&2
        failed=1
    fi

    if [[ "$status" == 0 && "$failed" == 1 ]]; then status=1; fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fetch_x509() {
    local service=$1 uid=$2 name=$3 expected_federated_bundle=$4
    local attempt=0 output_dir has_federated_bundle bundle
    while (( attempt < 30 )); do
        attempt=$((attempt + 1))
        output_dir="$RUNTIME_DIR/workload-output/$name-attempt-$attempt"
        mkdir -p "$output_dir"
        chmod 1777 "$output_dir"
        if compose exec --user "$uid" -T "$service" /opt/spire/bin/spire-agent api fetch x509 \
            -socketPath "$AGENT_SOCKET" -write "/run/spire/workload-output/$name-attempt-$attempt" \
            >/dev/null 2>>"$ERROR_FILE" &&
            [[ -s "$output_dir/svid.0.pem" && -s "$output_dir/svid.0.key" && -s "$output_dir/bundle.0.pem" ]]; then
            has_federated_bundle=0
            for bundle in "$output_dir"/federated_bundle.*.pem; do
                if [[ -s "$bundle" ]]; then
                    has_federated_bundle=1
                    break
                fi
            done
            if [[ "$expected_federated_bundle" == "present" && "$has_federated_bundle" == "1" ]] ||
                [[ "$expected_federated_bundle" == "absent" && "$has_federated_bundle" == "0" ]]; then
                FETCH_OUTPUT_DIR="$output_dir"
                return 0
            fi
        fi
        sleep 1
    done
    die "Workload API did not reach the expected federation scope for $name."
}

bundle_fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 2>>"$ERROR_FILE" |
        awk -F= '{print $2}' | tr -d ':' | tr '[:lower:]' '[:upper:]'
}

bundle_certificate_count() {
    grep -c -- '-----BEGIN CERTIFICATE-----' "$1" || true
}

collect_workload_bundle() {
    local source_dir=$1 destination=$2
    local federated_files=("$source_dir"/federated_bundle.*.pem)
    [[ -s "$source_dir/bundle.0.pem" ]] || return 1
    if (( ${#federated_files[@]} == 0 )); then
        cp "$source_dir/bundle.0.pem" "$destination"
    else
        cat "$source_dir/bundle.0.pem" "${federated_files[@]}" >"$destination"
    fi
    chmod 644 "$destination"
}

require_uri_and_dns() {
    local certificate=$1 expected_uri=$2 expected_dns=${3:-}
    local san_output
    san_output="$(openssl x509 -in "$certificate" -noout -ext subjectAltName 2>>"$ERROR_FILE")" || \
        die "Could not parse a fetched X.509-SVID."
    grep -Fq "URI:$expected_uri" <<<"$san_output" || die "A fetched SVID has the wrong SPIFFE URI SAN."
    if [[ -n "$expected_dns" ]]; then
        grep -Fq "DNS:$expected_dns" <<<"$san_output" || die "The server SVID has no expected DNS SAN."
    fi
}

cd "$REPO_ROOT"
for command_name in docker openssl awk grep find sort tr cp cat chmod unlink; do
    command -v "$command_name" >/dev/null 2>&1 || die "Required command not found: $command_name"
done
docker info >/dev/null 2>&1 || die "Docker is unavailable. Start Docker and retry."
[[ -f "$COMPOSE_FILE" ]] || die "The federation Compose fixture is missing."

umask 077
RUN_ID="$(openssl rand -hex 8)"
PROJECT_NAME="keylo-spire-federation-$RUN_ID"
if [[ -e "$RUNTIME_LINK" || -L "$RUNTIME_LINK" ]]; then
    die "A federation runtime link already exists; clear the stale test runtime before retrying."
fi
RUNTIME_DIR="$(mktemp -d "$FIXTURE_DIR/.runtime.XXXXXX")"
chmod 700 "$RUNTIME_DIR"
ln -s "$RUNTIME_DIR" "$RUNTIME_LINK" || die "Could not create the temporary federation runtime link."
RUNTIME_LINK_CREATED=1
mkdir -p "$RUNTIME_DIR/workload-output"
chmod 700 "$RUNTIME_DIR/workload-output"
ERROR_FILE="$RUNTIME_DIR/errors"
: >"$ERROR_FILE"
chmod 600 "$ERROR_FILE"
ARTIFACT_DIR="$RUNTIME_DIR/artifacts"
mkdir -p "$ARTIFACT_DIR/local" "$ARTIFACT_DIR/local-client" "$ARTIFACT_DIR/peer"
chmod 700 "$ARTIFACT_DIR" "$ARTIFACT_DIR/local" "$ARTIFACT_DIR/local-client" "$ARTIFACT_DIR/peer"

log "Validating the isolated two-domain SPIRE Compose fixture."
compose config --quiet >/dev/null 2>>"$ERROR_FILE" || die "Federation Compose configuration is invalid."

log "Generating two independent temporary upstream CAs."
for side in keylo partner; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -sha256 -days 7 -subj "/CN=Keylo SPIRE federation $side root" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" \
        -keyout "$RUNTIME_DIR/${side}_upstream_ca.key" \
        -out "$RUNTIME_DIR/${side}_upstream_ca.crt" \
        >/dev/null 2>>"$ERROR_FILE" || die "Could not generate the $side test CA."
    chmod 600 "$RUNTIME_DIR/${side}_upstream_ca.key"
    chmod 644 "$RUNTIME_DIR/${side}_upstream_ca.crt"
done

log "Starting the two SPIRE servers and checking their API sockets."
COMPOSE_STARTED=1
compose up -d --wait --wait-timeout 120 spire-server-keylo spire-server-partner \
    >/dev/null 2>>"$ERROR_FILE" || die "A SPIRE server did not become healthy."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server healthcheck \
    -socketPath "$SERVER_SOCKET" >/dev/null 2>>"$ERROR_FILE" || die "Keylo SPIRE server health check failed."
compose exec -T spire-server-partner /opt/spire/bin/spire-server healthcheck \
    -socketPath "$SERVER_SOCKET" >/dev/null 2>>"$ERROR_FILE" || die "Partner SPIRE server health check failed."

log "Attesting one agent in each trust domain."
keylo_token_output="$(compose exec -T spire-server-keylo /opt/spire/bin/spire-server token generate \
    -socketPath "$SERVER_SOCKET" -spiffeID "$NODE_KEYLO_ID" -ttl 600 2>>"$ERROR_FILE")" || \
    die "Could not create the Keylo agent join token."
partner_token_output="$(compose exec -T spire-server-partner /opt/spire/bin/spire-server token generate \
    -socketPath "$SERVER_SOCKET" -spiffeID "$NODE_PARTNER_ID" -ttl 600 2>>"$ERROR_FILE")" || \
    die "Could not create the partner agent join token."
keylo_join_token="$(awk -F': ' '$1 == "Token" {print $2; exit}' <<<"$keylo_token_output")"
partner_join_token="$(awk -F': ' '$1 == "Token" {print $2; exit}' <<<"$partner_token_output")"
[[ -n "$keylo_join_token" && "$keylo_join_token" != *[[:space:]]* ]] || die "Keylo join token is invalid."
[[ -n "$partner_join_token" && "$partner_join_token" != *[[:space:]]* ]] || die "Partner join token is invalid."
printf '%s\n' "$keylo_join_token" >"$RUNTIME_DIR/keylo_join_token"
printf '%s\n' "$partner_join_token" >"$RUNTIME_DIR/partner_join_token"
chmod 600 "$RUNTIME_DIR/keylo_join_token" "$RUNTIME_DIR/partner_join_token"
unset keylo_join_token partner_join_token keylo_token_output partner_token_output

compose up -d --wait --wait-timeout 120 spire-agent-keylo spire-agent-partner \
    >/dev/null 2>>"$ERROR_FILE" || die "A SPIRE agent did not become healthy."
compose exec -T spire-agent-keylo /opt/spire/bin/spire-agent healthcheck \
    -socketPath "$AGENT_SOCKET" >/dev/null 2>>"$ERROR_FILE" || die "Keylo Workload API health check failed."
compose exec -T spire-agent-partner /opt/spire/bin/spire-agent healthcheck \
    -socketPath "$AGENT_SOCKET" >/dev/null 2>>"$ERROR_FILE" || die "Partner Workload API health check failed."

log "Exporting both real SPIFFE bundles for federation bootstrap."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server bundle show \
    -socketPath "$SERVER_SOCKET" -format spiffe >"$RUNTIME_DIR/keylo_bundle.spiffe" \
    2>>"$ERROR_FILE" || die "Could not export the Keylo SPIFFE bundle."
compose exec -T spire-server-partner /opt/spire/bin/spire-server bundle show \
    -socketPath "$SERVER_SOCKET" -format spiffe >"$RUNTIME_DIR/partner_bundle.spiffe" \
    2>>"$ERROR_FILE" || die "Could not export the partner SPIFFE bundle."
grep -Fq '"keys"' "$RUNTIME_DIR/keylo_bundle.spiffe" || die "Keylo bundle export is empty."
grep -Fq '"keys"' "$RUNTIME_DIR/partner_bundle.spiffe" || die "Partner bundle export is empty."

log "Rejecting a wrong endpoint SPIFFE ID within the real partner trust domain."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation create \
    -socketPath "$SERVER_SOCKET" -trustDomain partner.test \
    -bundleEndpointURL https://spire-server-partner:8443 \
    -bundleEndpointProfile https_spiffe \
    -endpointSpiffeID spiffe://partner.test/spire/not-server \
    -trustDomainBundlePath /run/spire/runtime/partner_bundle.spiffe \
    -trustDomainBundleFormat spiffe >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not create the negative federation relationship."
if compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation refresh \
    -socketPath "$SERVER_SOCKET" -id spiffe://partner.test \
    >/dev/null 2>>"$ERROR_FILE"; then
    die "SPIRE accepted a wrong endpoint SPIFFE ID for partner.test."
fi
grep -Fq 'unexpected ID "spiffe://partner.test/spire/server"' "$ERROR_FILE" || \
    die "The wrong endpoint failed without the expected SPIFFE identity mismatch."

log "Updating the endpoint identity and proving a valid peer refresh."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation update \
    -socketPath "$SERVER_SOCKET" -trustDomain partner.test \
    -bundleEndpointURL https://spire-server-partner:8443 \
    -bundleEndpointProfile https_spiffe -endpointSpiffeID "$PARTNER_ENDPOINT_URI" \
    >/dev/null 2>>"$ERROR_FILE" || die "Could not correct the partner endpoint identity."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation refresh \
    -socketPath "$SERVER_SOCKET" -id spiffe://partner.test \
    >/dev/null 2>>"$ERROR_FILE" || die "The partner federation refresh failed."
compose exec -T spire-server-partner /opt/spire/bin/spire-server federation create \
    -socketPath "$SERVER_SOCKET" -trustDomain keylo.test \
    -bundleEndpointURL https://spire-server-keylo:8443 \
    -bundleEndpointProfile https_spiffe -endpointSpiffeID "$KEYLO_ENDPOINT_URI" \
    -trustDomainBundlePath /run/spire/runtime/keylo_bundle.spiffe \
    -trustDomainBundleFormat spiffe >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not create the reverse federation relationship."
compose exec -T spire-server-partner /opt/spire/bin/spire-server federation refresh \
    -socketPath "$SERVER_SOCKET" -id spiffe://keylo.test \
    >/dev/null 2>>"$ERROR_FILE" || die "The reverse federation refresh failed."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation show \
    -socketPath "$SERVER_SOCKET" -trustDomain partner.test >"$RUNTIME_DIR/federation-keylo-to-partner.txt" \
    2>>"$ERROR_FILE" || die "Keylo federation relationship is missing."
compose exec -T spire-server-partner /opt/spire/bin/spire-server federation show \
    -socketPath "$SERVER_SOCKET" -trustDomain keylo.test >"$RUNTIME_DIR/federation-partner-to-keylo.txt" \
    2>>"$ERROR_FILE" || die "Partner federation relationship is missing."
grep -Fq "$PARTNER_ENDPOINT_URI" "$RUNTIME_DIR/federation-keylo-to-partner.txt" || \
    die "Keylo federation relationship has the wrong endpoint identity."
grep -Fq "$KEYLO_ENDPOINT_URI" "$RUNTIME_DIR/federation-partner-to-keylo.txt" || \
    die "Partner federation relationship has the wrong endpoint identity."

log "Registering one federated Keylo workload, one local-only workload, and one federated partner workload."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server entry create \
    -socketPath "$SERVER_SOCKET" -entryID keylo-federation \
    -parentID "$NODE_KEYLO_ID" -spiffeID "$KEYLO_SERVER_URI" \
    -selector unix:uid:1001 -dns "$SERVER_DNS_NAME" \
    -federatesWith spiffe://partner.test >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not register the federated Keylo workload."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server entry create \
    -socketPath "$SERVER_SOCKET" -entryID keylo-federation-local \
    -parentID "$NODE_KEYLO_ID" -spiffeID "$KEYLO_LOCAL_URI" \
    -selector unix:uid:1002 >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not register the local-only Keylo workload."
compose exec -T spire-server-partner /opt/spire/bin/spire-server entry create \
    -socketPath "$SERVER_SOCKET" -entryID partner-federation \
    -parentID "$NODE_PARTNER_ID" -spiffeID "$PARTNER_CLIENT_URI" \
    -selector unix:uid:2001 \
    -federatesWith spiffe://keylo.test >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not register the federated partner workload."

compose exec -T spire-server-keylo /opt/spire/bin/spire-server entry show \
    -socketPath "$SERVER_SOCKET" -entryID keylo-federation -output json \
    >"$RUNTIME_DIR/keylo-entry-federated.json" 2>>"$ERROR_FILE"
compose exec -T spire-server-keylo /opt/spire/bin/spire-server entry show \
    -socketPath "$SERVER_SOCKET" -entryID keylo-federation-local -output json \
    >"$RUNTIME_DIR/keylo-entry-local.json" 2>>"$ERROR_FILE"
compose exec -T spire-server-partner /opt/spire/bin/spire-server entry show \
    -socketPath "$SERVER_SOCKET" -entryID partner-federation -output json \
    >"$RUNTIME_DIR/partner-entry-federated.json" 2>>"$ERROR_FILE"
grep -Fq '"federates_with":["partner.test"]' "$RUNTIME_DIR/keylo-entry-federated.json" || \
    die "The Keylo workload did not receive explicit partner federation scope."
grep -Fq '"federates_with":[]' "$RUNTIME_DIR/keylo-entry-local.json" || \
    die "The local-only Keylo workload has an unexpected federation scope."
grep -Fq '"federates_with":["keylo.test"]' "$RUNTIME_DIR/partner-entry-federated.json" || \
    die "The partner workload did not receive explicit Keylo federation scope."

log "Fetching local and federated bundles through each Workload API."
fetch_x509 spire-agent-keylo 1001 keylo-federated present
KEYLO_FEDERATED_DIR="$FETCH_OUTPUT_DIR"
fetch_x509 spire-agent-keylo 1002 keylo-local absent
KEYLO_LOCAL_DIR="$FETCH_OUTPUT_DIR"
fetch_x509 spire-agent-partner 2001 partner-federated present
PARTNER_FEDERATED_DIR="$FETCH_OUTPUT_DIR"
require_uri_and_dns "$KEYLO_FEDERATED_DIR/svid.0.pem" "$KEYLO_SERVER_URI" "$SERVER_DNS_NAME"
require_uri_and_dns "$KEYLO_LOCAL_DIR/svid.0.pem" "$KEYLO_LOCAL_URI"
require_uri_and_dns "$PARTNER_FEDERATED_DIR/svid.0.pem" "$PARTNER_CLIENT_URI"

local_root_fingerprint="$(bundle_fingerprint "$KEYLO_LOCAL_DIR/bundle.0.pem")"
partner_root_fingerprint="$(bundle_fingerprint "$PARTNER_FEDERATED_DIR/bundle.0.pem")"
keylo_foreign_root_fingerprint="$(bundle_fingerprint "$KEYLO_FEDERATED_DIR"/federated_bundle.*.pem)"
partner_foreign_root_fingerprint="$(bundle_fingerprint "$PARTNER_FEDERATED_DIR"/federated_bundle.*.pem)"
[[ "$local_root_fingerprint" == "$partner_foreign_root_fingerprint" ]] || \
    die "The partner workload received a different Keylo trust bundle."
[[ "$partner_root_fingerprint" == "$keylo_foreign_root_fingerprint" ]] || \
    die "The Keylo workload received a different partner trust bundle."
[[ "$local_root_fingerprint" != "$partner_root_fingerprint" ]] || \
    die "The two trust domains do not have distinct trust roots."

log "Writing the exact Workload API artifacts for the Keylo mTLS acceptance."
cp "$KEYLO_FEDERATED_DIR/svid.0.pem" "$ARTIFACT_DIR/local/svid.pem"
cp "$KEYLO_FEDERATED_DIR/svid.0.key" "$ARTIFACT_DIR/local/key.pem"
collect_workload_bundle "$KEYLO_LOCAL_DIR" "$ARTIFACT_DIR/local/bundle.pem" || \
    die "Could not collect the Keylo local-only bundle."
cp "$KEYLO_LOCAL_DIR/svid.0.pem" "$ARTIFACT_DIR/local-client/svid.pem"
cp "$KEYLO_LOCAL_DIR/svid.0.key" "$ARTIFACT_DIR/local-client/key.pem"
collect_workload_bundle "$KEYLO_LOCAL_DIR" \
    "$ARTIFACT_DIR/local-client/bundle.pem" || die "Could not collect the local client bundle."
cp "$PARTNER_FEDERATED_DIR/svid.0.pem" "$ARTIFACT_DIR/peer/svid.pem"
cp "$PARTNER_FEDERATED_DIR/svid.0.key" "$ARTIFACT_DIR/peer/key.pem"
collect_workload_bundle "$PARTNER_FEDERATED_DIR" "$ARTIFACT_DIR/peer/bundle.pem" || \
    die "Could not collect the partner Workload API bundle."
cp "$ARTIFACT_DIR/local/bundle.pem" "$ARTIFACT_DIR/trusted-before.pem"
collect_workload_bundle "$KEYLO_FEDERATED_DIR" \
    "$ARTIFACT_DIR/trusted-federated.pem" || die "Could not collect the federated Keylo bundle."
chmod 600 "$ARTIFACT_DIR/local/key.pem" "$ARTIFACT_DIR/local-client/key.pem" "$ARTIFACT_DIR/peer/key.pem"
chmod 644 "$ARTIFACT_DIR/local/svid.pem" "$ARTIFACT_DIR/local-client/svid.pem" "$ARTIFACT_DIR/peer/svid.pem"

[[ "$(bundle_certificate_count "$ARTIFACT_DIR/local/bundle.pem")" == "1" ]] || \
    die "The local-only bundle does not contain exactly one root certificate."
[[ "$(bundle_certificate_count "$ARTIFACT_DIR/local-client/bundle.pem")" == "1" ]] || \
    die "The local client bundle does not contain exactly one root certificate."
[[ "$(bundle_certificate_count "$ARTIFACT_DIR/peer/bundle.pem")" == "2" ]] || \
    die "The partner Workload API bundle does not contain both trust domains."
[[ "$(bundle_certificate_count "$ARTIFACT_DIR/trusted-federated.pem")" == "2" ]] || \
    die "The authorized Keylo Workload API bundle does not contain both trust domains."

log "Running Keylo mTLS with both trust domains before revocation."
KEYLO_SPIRE_FEDERATION_PHASE=before \
KEYLO_SPIRE_FEDERATION_ARTIFACTS="$ARTIFACT_DIR" \
    cargo test --locked --test spire_federation_acceptance -- --ignored --nocapture

log "Deleting only the Keylo-to-partner server relationship."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation delete \
    -socketPath "$SERVER_SOCKET" -id spiffe://partner.test >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not delete the Keylo-to-partner federation relationship."
if compose exec -T spire-server-keylo /opt/spire/bin/spire-server federation show \
    -socketPath "$SERVER_SOCKET" -trustDomain partner.test >/dev/null 2>>"$ERROR_FILE"; then
    die "The Keylo-to-partner server relationship remained after deletion."
fi
grep -Fq 'federation relationship does not exist' "$ERROR_FILE" || \
    die "The Keylo-to-partner relationship deletion did not return NotFound."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server bundle list \
    -socketPath "$SERVER_SOCKET" -id spiffe://partner.test -format spiffe \
    >"$RUNTIME_DIR/partner-bundle-after-relationship-delete.spiffe" 2>>"$ERROR_FILE" || \
    die "The partner bundle disappeared with its server relationship."
grep -Fq '"keys"' "$RUNTIME_DIR/partner-bundle-after-relationship-delete.spiffe" || \
    die "The partner bundle is not present after server relationship deletion."

log "Removing the stored partner bundle and its registration-entry association."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server bundle delete \
    -socketPath "$SERVER_SOCKET" -id spiffe://partner.test -mode dissociate \
    >/dev/null 2>>"$ERROR_FILE" || die "Could not remove the partner bundle."
if compose exec -T spire-server-keylo /opt/spire/bin/spire-server bundle list \
    -socketPath "$SERVER_SOCKET" -id spiffe://partner.test -format spiffe \
    >/dev/null 2>>"$ERROR_FILE"; then
    die "The partner bundle remained after dissociation."
fi
grep -Fq 'bundle not found' "$ERROR_FILE" || die "The removed partner bundle did not return NotFound."
compose exec -T spire-server-keylo /opt/spire/bin/spire-server entry show \
    -socketPath "$SERVER_SOCKET" -entryID keylo-federation -output json \
    >"$RUNTIME_DIR/keylo-entry-after-dissociation.json" 2>>"$ERROR_FILE" || \
    die "Could not inspect the Keylo registration entry after revocation."
grep -Fq '"federates_with":[]' "$RUNTIME_DIR/keylo-entry-after-dissociation.json" || \
    die "The Keylo registration entry retained the partner bundle association."

log "Fetching the Keylo SVID again and confirming the partner bundle is gone."
fetch_x509 spire-agent-keylo 1001 keylo-after-revocation absent
KEYLO_AFTER_DIR="$FETCH_OUTPUT_DIR"
require_uri_and_dns "$KEYLO_AFTER_DIR/svid.0.pem" \
    "$KEYLO_SERVER_URI" "$SERVER_DNS_NAME"
collect_workload_bundle "$KEYLO_AFTER_DIR" \
    "$ARTIFACT_DIR/trusted-after.pem" || die "Could not collect the post-revocation Keylo bundle."
[[ "$(bundle_certificate_count "$ARTIFACT_DIR/trusted-after.pem")" == "1" ]] || \
    die "The post-revocation Keylo bundle contains a foreign root."
[[ "$(bundle_fingerprint "$ARTIFACT_DIR/trusted-after.pem")" == "$local_root_fingerprint" ]] || \
    die "The post-revocation bundle does not match the local-only trust set."

log "Running Keylo mTLS after revocation; foreign peer must fail and local peer must succeed."
KEYLO_SPIRE_FEDERATION_PHASE=after \
KEYLO_SPIRE_FEDERATION_ARTIFACTS="$ARTIFACT_DIR" \
    cargo test --locked --test spire_federation_acceptance -- --ignored --nocapture

log "Removing the remaining partner-to-Keylo relationship and imported Keylo bundle."
compose exec -T spire-server-partner /opt/spire/bin/spire-server federation delete \
    -socketPath "$SERVER_SOCKET" -id spiffe://keylo.test >/dev/null 2>>"$ERROR_FILE" || \
    die "Could not delete the partner-to-Keylo federation relationship."
if compose exec -T spire-server-partner /opt/spire/bin/spire-server federation show \
    -socketPath "$SERVER_SOCKET" -trustDomain keylo.test >/dev/null 2>>"$ERROR_FILE"; then
    die "The partner-to-Keylo server relationship remained after deletion."
fi
grep -Fq 'federation relationship does not exist' "$ERROR_FILE" || \
    die "The partner-to-Keylo relationship deletion did not return NotFound."
compose exec -T spire-server-partner /opt/spire/bin/spire-server bundle list \
    -socketPath "$SERVER_SOCKET" -id spiffe://keylo.test -format spiffe \
    >"$RUNTIME_DIR/keylo-bundle-after-relationship-delete.spiffe" 2>>"$ERROR_FILE" || \
    die "The Keylo bundle disappeared with its partner-side relationship."
grep -Fq '"keys"' "$RUNTIME_DIR/keylo-bundle-after-relationship-delete.spiffe" || \
    die "The Keylo bundle is not present after partner-side relationship deletion."
compose exec -T spire-server-partner /opt/spire/bin/spire-server bundle delete \
    -socketPath "$SERVER_SOCKET" -id spiffe://keylo.test -mode dissociate \
    >/dev/null 2>>"$ERROR_FILE" || die "Could not remove the imported Keylo bundle from the partner server."
if compose exec -T spire-server-partner /opt/spire/bin/spire-server bundle list \
    -socketPath "$SERVER_SOCKET" -id spiffe://keylo.test -format spiffe \
    >/dev/null 2>>"$ERROR_FILE"; then
    die "The Keylo bundle remained on the partner server after dissociation."
fi
grep -Fq 'bundle not found' "$ERROR_FILE" || \
    die "The removed Keylo bundle did not return NotFound from the partner server."
compose exec -T spire-server-partner /opt/spire/bin/spire-server entry show \
    -socketPath "$SERVER_SOCKET" -entryID partner-federation -output json \
    >"$RUNTIME_DIR/partner-entry-after-dissociation.json" 2>>"$ERROR_FILE" || \
    die "Could not inspect the partner registration entry after revocation."
grep -Fq '"federates_with":[]' "$RUNTIME_DIR/partner-entry-after-dissociation.json" || \
    die "The partner registration entry retained the Keylo bundle association."
fetch_x509 spire-agent-partner 2001 partner-after-revocation absent

log "SPIRE federation scope, endpoint authentication, bundle revocation, and Keylo mTLS acceptance passed."
