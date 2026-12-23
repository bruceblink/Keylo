# Keylo T6.1 SPIRE fixture

This fixture is a disposable SPIRE 1.17.0 lab. It uses the official GHCR
images, a `join_token` node attestor, the Unix workload attestor, and the Unix
SPIFFE Workload API socket. The acceptance target creates a temporary CA and
join token, starts the server and agent, registers one workload, and fetches an
X.509-SVID and bundle.

The fixture deliberately stops at consuming an external SPIFFE identity. Keylo
does not implement or expose a SPIFFE Workload API server here. The generated
CA key, join token, SPIRE data, and sockets are kept under `.runtime` or named
Docker volumes and are removed by the acceptance cleanup.

Manual smoke commands from this directory:

```sh
docker compose -f compose.yaml config
docker compose -f compose.yaml down --volumes --remove-orphans
```

The full start, registration, fetch, strict URI-SAN parsing, and trust-bundle
validation path is the ignored Rust target:

```sh
cargo test --locked --test spire_acceptance -- --ignored --nocapture
```
