# Keylo T6.1 SPIRE fixture

This fixture is a disposable SPIRE 1.17.0 lab. It uses the official GHCR
images, a `join_token` node attestor, the Unix workload attestor, and the Unix
SPIFFE Workload API socket. The smoke script creates a temporary CA and join
token, starts the server and agent, registers one workload, and fetches an
X.509-SVID and bundle. The mTLS acceptance script registers two workloads and
uses their SVIDs with the Keylo machine mTLS listener.

The fixture deliberately stops at consuming an external SPIFFE identity. Keylo
does not implement or expose a SPIFFE Workload API server here. The generated
CA key, join token, SVID key, SPIRE data, and sockets are kept under a temporary
`.runtime` directory or named Docker volumes. The smoke script removes all of
them on success and failure. It does not print the join token or private key.

Run the complete local smoke from the repository root:

```sh
scripts/spire_fixture_acceptance.sh
```

The script validates the Compose file, starts the server and agent with their
Unix API sockets, registers one workload, fetches its X.509-SVID and bundle,
checks the SPIFFE URI SAN, verifies the certificate chain with OpenSSL, and
removes the temporary Compose project and runtime files.

Run the dual workload mTLS acceptance from the repository root:

```sh
scripts/spire_mtls_multi_workload_acceptance.sh
```

The mTLS script registers two workloads, fetches and selects both SVIDs by URI
SAN, performs TLS 1.3 mutual handshakes through `MachineMtlsListener`, checks
bidirectional I/O and distinct connection identities, and rejects an unrelated
client CA and an invalid URI SAN. It removes temporary certificates, runtime
files, containers, and volumes after success or failure.

Run the T6.1-C X.509 stream, rotation, and reconnect acceptance from the
repository root:

```sh
bash -n scripts/spire_rotation_stream_acceptance.sh
docker compose \
  -f tests/fixtures/spire/compose.yaml \
  -f tests/fixtures/spire/compose.rotation.yaml config --quiet
(cd tests/fixtures/spire/stream-client && GOTOOLCHAIN=go1.27.5 go test ./...)
scripts/spire_rotation_stream_acceptance.sh
```

The test builds a Linux binary for the Docker daemon architecture with Go
1.27.5. Its test-only Workload API client uses `github.com/spiffe/go-spiffe/v2`
v2.11.0. The isolated Docker services use
`ghcr.io/spiffe/spire-server:1.17.0` and
`ghcr.io/spiffe/spire-agent:1.17.0`; the persistent client sidecar uses the
same agent image. The server API listens on port 8081 inside the Compose
network. No container port is published to the host. The agent Workload API
uses the shared `/run/spire/agent/public/api.sock` Unix socket.

The rotation overlay uses a separate self-signed SPIRE server configuration
without an upstream CA. The script exports the initial SPIRE bundle to the
temporary runtime directory and uses it to bootstrap the agent. The client
sidecar shares a PID namespace with the agent so the Unix workload attestor
can inspect the caller. The script restarts only the agent. It verifies that
the same sidecar container remains running, then waits up to 30 seconds after
the agent becomes healthy for the existing client to receive and validate a
current X.509 context.

The Workload API stream records the initial SVID and bundle, a different leaf
after agent recovery with the same bundle, a same-domain bundle update after
local authority preparation, a new SVID after authority activation and taint,
and a final bundle update after the previous authority is revoked. The Go
client verifies each current SVID chain against the received bundle. The
script passes `initial`, `leaf-rotated`, and `final` snapshots to the real
Keylo `MachineMtlsListener` acceptance. The Rust test checks that both leaves
work with the unchanged initial bundle, that the old leaf is still within its
validity period when the old trust root is removed, that the old leaf is then
rejected, and that the replacement leaf is accepted with the final bundle.

The script uses a 300-second workload SVID TTL. It stores temporary SVID
private keys under a 0700 runtime directory with 0600 file permissions. On
success or failure, it removes the sidecar, SPIRE containers, Compose volumes,
runtime link, temporary certificates, and stream snapshots. The acceptance
covers one local Docker daemon and one SPIRE trust domain. It does not test
federation, production roots, production credentials, or a Keylo Workload API
server.

Run the PostgreSQL metadata scope acceptance with an isolated PostgreSQL 17
database:

```sh
TEST_DATABASE_URL=postgres://<user>:<password>@127.0.0.1:<port>/<database> \
  cargo test --locked --test spire_metadata_scope_acceptance -- --ignored --nocapture
```

The Rust acceptance stores trust-bundle metadata for platform and two
organizations. It verifies exact platform and organization scope selection,
rejects an incorrect trust domain, organization, or version, and keeps the
current runtime snapshot after each failed selection. It generates temporary
OpenSSL bundles and removes them after the test. The same isolated PostgreSQL
17 database was used for two consecutive successful runs.

Basic fixture inspection commands from this directory:

```sh
docker compose -f compose.yaml config
docker compose -f compose.yaml down --volumes --remove-orphans
```

The ignored Rust target currently provides a lightweight Compose configuration
check. The complete runtime path is covered by the shell script above.

The two-domain federation acceptance runs from `scripts/spire_federation_acceptance.sh`.
It uses a separate Compose project under `tests/fixtures/spire/federation`, verifies
endpoint SPIFFE ID checking and per-entry bundle scope, then removes the server
relationship and the imported bundle in separate steps before checking new mTLS
connections.

```sh
cargo test --locked --test spire_acceptance -- --ignored --nocapture
```
