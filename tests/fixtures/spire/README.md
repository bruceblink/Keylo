# Keylo T6.1 SPIRE fixture

This fixture is a disposable SPIRE 1.17.0 lab. It uses the official GHCR
images, a `join_token` node attestor, the Unix workload attestor, and the Unix
SPIFFE Workload API socket. The smoke script creates a temporary CA and join
token, starts the server and agent, registers one workload, and fetches an
X.509-SVID and bundle.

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
