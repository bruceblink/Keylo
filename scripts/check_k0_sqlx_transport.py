#!/usr/bin/env python3
"""Run the isolated established SQL transport-loss probe on a fresh disposable DB."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import tempfile
import subprocess

from check_k0_runtime_baseline import Docker, IMAGES, poll, publish, reserve_ports, run

EXAMPLE = "examples/k0_sqlx_transport_probe.rs"
PROBE = Path(__file__).with_name("k0_sqlx_transport_probe.rs")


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


def verify_results(data):
    if (set(data) != {"max_connections", "acquire_timeout_ms", "trials"}
            or data["max_connections"] != 1 or data["acquire_timeout_ms"] != 3000
            or len(data["trials"]) != 5):
        raise RuntimeError("wrong transport probe configuration")
    expected = {key: True for key in (
        "blocked_before_cut", "original_backend_exited_after_release", "fresh_backend",
        "same_pool_reusable", "uncommitted_marker_absent")}
    for i, trial in enumerate(data["trials"], start=1):
        if set(trial) != {"trial", "result"} or type(trial["trial"]) is not int or trial["trial"] != i:
            raise RuntimeError("wrong transport trial identity")
        result = trial["result"]
        if (set(result) != set(expected) | {"query_error", "error_ms",
                "still_blocked_after_cut_before_release", "proxy_close"}
                or any(result[k] is not True for k in expected)
                or result["query_error"] not in ("IoUnexpectedEof", "IoConnectionReset", "IoBrokenPipe")
                or type(result["still_blocked_after_cut_before_release"]) is not bool
                or result["proxy_close"] not in ("eof", "reset", "broken_pipe")
                or type(result["error_ms"]) not in (float, int)
                or not math.isfinite(result["error_ms"]) or result["error_ms"] < 0):
            raise RuntimeError("transport probe invariant violated")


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
            completed = subprocess.run([str(binary)], env=probe_env, cwd=root,
                                       capture_output=True, text=True, timeout=90, check=False)
            if completed.returncode:
                location = re.search(r"examples/k0_sqlx_transport_probe\.rs:(\d+):\d+", completed.stderr)
                detail = f" at source line {location[1]}" if location else ""
                raise RuntimeError(f"transport probe failed (exit {completed.returncode}){detail}")
            data = json.loads(completed.stdout)
            verify_results(data)
            with psycopg.connect(**conn, autocommit=True) as db:
                pg_version = db.execute("show server_version").fetchone()[0]
            result = {
                "schema_version": 1, "kind": "isolated_sqlx_transport_probe",
                "base_sha": args.base_sha, "source_sha": args.expected_sha, "source_tree_sha": tree,
                "probe_sha256": hashlib.sha256(PROBE.read_bytes()).hexdigest(),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "cargo_lock_sha256": hashlib.sha256((src / "Cargo.lock").read_bytes()).hexdigest(),
                "runtime_binary_sha256": binary_sha,
                "rustc": run(["rustc", "--version"], cwd=src),
                "postgres_image": IMAGES["postgres"], "postgres_version": pg_version,
                "scope": "isolated local plaintext SQLx transport cut during real advisory-lock wait in a transaction with an uncommitted insert; no COMMIT issued",
                "measurement": data,
                "unobserved": ["commit acknowledgement loss", "actual production network or TLS transport",
                               "HTTP handler cancellation", "natural workload attribution"],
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
    print("K0 established SQL transport probe complete; five trials and fixture cleanup confirmed")


if __name__ == "__main__":
    main()
