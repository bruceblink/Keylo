#!/usr/bin/env python3
"""Run the isolated SQLx connection failure/cancellation example on a disposable DB."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import tempfile

from check_k0_runtime_baseline import Docker, IMAGES, poll, publish, reserve_ports, run

EXAMPLE = "examples/k0_sqlx_connection_failure_probe.rs"
PROBE = Path(__file__).with_name("k0_sqlx_connection_failure_probe.rs")


def validate_source(source, revision, base):
    if run(["git", "rev-parse", "HEAD"], cwd=source) != revision or run(
            ["git", "status", "--porcelain"], cwd=source):
        raise RuntimeError("probe source must be clean and at expected SHA")
    if run(["git", "rev-list", "--parents", "-n", "1", revision], cwd=source).split() != [revision, base]:
        raise RuntimeError("probe must be one isolated commit on requested base")
    if run(["git", "diff", "--name-status", base, revision], cwd=source) != f"A\t{EXAMPLE}":
        raise RuntimeError("probe source changes files other than isolated example")
    if (source / EXAMPLE).read_bytes() != PROBE.read_bytes():
        raise RuntimeError("example bytes differ from tracked probe")
    return run(["git", "rev-parse", "HEAD^{tree}"], cwd=source)


def verify_results(result):
    if (set(result) != {"max_connections", "acquire_timeout_ms", "trials"}
            or result["max_connections"] != 1 or result["acquire_timeout_ms"] != 500
            or len(result["trials"]) != 5):
        raise RuntimeError("wrong controlled connection probe configuration")
    for i, trial in enumerate(result["trials"], start=1):
        if set(trial) != {"trial", "handshake_timeout", "post_permit_cancellation"} or trial["trial"] != i:
            raise RuntimeError("wrong trial identity")
        for key, expected, duration, minimum in (
            ("handshake_timeout", {"outcome": "PoolTimedOut", "startup_packet_observed": True,
                                   "same_pool_reusable": True}, "elapsed_ms", 500),
            ("post_permit_cancellation", {"outcome": "cancelled", "after_connect_observed": True,
                                          "fresh_backend": True, "same_pool_reusable": True},
             "cancel_join_ms", 0),
        ):
            event = trial[key]
            if (set(event) != set(expected) | {duration}
                    or any(event[k] != v or type(event[k]) is not type(v) for k, v in expected.items())
                    or not isinstance(event[duration], (int, float)) or isinstance(event[duration], bool)
                    or not math.isfinite(event[duration]) or event[duration] < minimum):
                raise RuntimeError("controlled connection probe invariant violated")


def capture(args):
    import psycopg

    src = args.source.resolve()
    tree = validate_source(src, args.expected_sha, args.base_sha)
    target = args.target_dir.resolve() if args.target_dir else src / "target"
    # The build uses Cargo's locked dependency graph; the source is checked before
    # and after compilation. A reusable local target cache is optional.
    run(["cargo", "build", "--locked", "--release", "--example", Path(EXAMPLE).stem],
        cwd=src, env=dict(os.environ, CARGO_TARGET_DIR=str(target)), timeout=1800)
    if validate_source(src, args.expected_sha, args.base_sha) != tree:
        raise RuntimeError("probe source changed while building")
    binary = target / "release/examples" / Path(EXAMPLE).stem
    with binary.open("rb") as file:
        binary_sha = hashlib.file_digest(file, "sha256").hexdigest()
    identity = secrets.token_hex(12)
    docker = Docker(args.docker_sudo, identity)
    docker.call("image", "inspect", IMAGES["postgres"])
    database = f"keylo_k0_pool_{identity}"
    password = secrets.token_urlsafe(32)
    port = reserve_ports()[0]
    conn = dict(host="127.0.0.1", port=port, dbname=database, user="postgres",
                password=password, connect_timeout=2)
    with tempfile.TemporaryDirectory(prefix="keylo-k0-pool-") as directory:
        root = Path(directory)
        envfile = root / "postgres.env"
        envfile.write_text(f"POSTGRES_DB={database}\nPOSTGRES_PASSWORD={password}\n")
        envfile.chmod(0o600)

        def ready():
            try:
                with psycopg.connect(**conn, autocommit=True) as db:
                    return db.execute("select 1").fetchone() == (1,)
            except psycopg.Error:
                return False

        try:
            docker.create(f"keylo-k0-pool-{identity}", "--env-file", str(envfile),
                          IMAGES["postgres"], "postgres", "-c", "listen_addresses=127.0.0.1",
                          "-c", f"port={port}")
            poll(ready)
            probe_env = {"PATH": os.environ["PATH"], "HOME": str(root),
                         "KEYLO_K0_PG_PORT": str(port), "KEYLO_K0_PG_DATABASE": database,
                         "KEYLO_K0_PG_PASSWORD": password}
            data = json.loads(run([str(binary)], env=probe_env, cwd=root, timeout=90))
            verify_results(data)
            with psycopg.connect(**conn, autocommit=True) as db:
                pg_version = db.execute("show server_version").fetchone()[0]
            result = {
                "schema_version": 1, "kind": "isolated_sqlx_connection_failure_probe",
                "base_sha": args.base_sha, "source_sha": args.expected_sha, "source_tree_sha": tree,
                "probe_sha256": hashlib.sha256(PROBE.read_bytes()).hexdigest(),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "cargo_lock_sha256": hashlib.sha256((src / "Cargo.lock").read_bytes()).hexdigest(),
                "runtime_binary_sha256": binary_sha,
                "rustc": run(["rustc", "--version"], cwd=src),
                "postgres_image": IMAGES["postgres"], "postgres_version": pg_version,
                "scope": "isolated SQLx pool, loopback plaintext startup stall and real PostgreSQL after_connect hook; no Keylo HTTP runtime or production credentials",
                "measurement": data,
                "unobserved": ["TLS handshake failure", "server outage during established SQL",
                               "HTTP client disconnect", "production pool configuration",
                               "natural workload attribution"],
            }
        finally:
            docker.cleanup()
        result["fixture_cleanup_confirmed"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--docker-sudo", action="store_true")
    parser.add_argument("--confirm-disposable-local-docker", action="store_true", required=True)
    args = parser.parse_args()
    if args.output.exists() or any(not re.fullmatch(r"[0-9a-f]{40}", x)
                                   for x in (args.expected_sha, args.base_sha)):
        parser.error("require new output path and exact full source/base SHA")
    publish(args.output, capture(args))
    print("K0 connection failure probe complete; five trials and fixture cleanup confirmed")


if __name__ == "__main__":
    main()
