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

```sh
cargo test --locked --test spire_acceptance -- --ignored --nocapture
```
