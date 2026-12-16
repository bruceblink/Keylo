# K1.1 Redis rate-limit baseline

Baseline under test: `2a5e91d58f5004679a7a4c310aca7e45f9d2e59c`.

## Run in an isolated Linux development environment

```bash
bash scripts/check_k1_redis_rate_baseline.sh
```

Requires local Docker, Python 3, Bash, Rust and the locked Keylo dependencies. The script uses the pinned Redis 8.6.2 Alpine image, local Unix Docker socket, host networking with a loopback-only Redis listener, a free local port and a fresh synthetic password. It removes its own temporary container on exit. It does not use the deployment Redis URL or database. The opt-in test is ignored by ordinary cargo test. The full CI pipeline explicitly invokes this runner after compiling the normal Rust tests, reusing the same coverage-instrumented build profile. A missing prerequisite or failed assertion fails the explicit runner and CI. For a local release build, pass `--release`.

## Assertions and boundaries

- The unchanged RATE-07 fixture supplies the principal, window, limit and expected allowed/denied totals and counter value.
- Two independently initialized production-mode AppState objects share a unique synthetic key prefix and the same actual Redis server. A barrier releases five tasks across both objects. The test checks two allowed responses, three denied responses, a final stored count of five and a positive TTL no greater than the configured window.
- A malformed counter on a separate synthetic key causes a real Redis INCR error. Both objects must deny the request and retain the malformed value. The test does not assert that the accompanying EXPIRE had no side effect.
- The current API uses wall time. The test avoids the bucket boundary and checks that the bucket did not change. This is not the injected timestamp in the frozen fixture.
- The current API returns only a Boolean; it cannot distinguish exhaustion from unavailability. Independent AppState objects are not independent Keylo processes. This baseline does not execute the full RATE-07 contract, verify HTTP status mapping, assert absence of unavailable outcomes, or certify deployed ACLs.
- Keep the frozen fixture and evidence-matrix classifications unchanged. The K0/K1.1 gates remain open; this does not authorize K1.2 or production changes.
