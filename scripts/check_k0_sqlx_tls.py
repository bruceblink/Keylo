#!/usr/bin/env python3
"""Run the isolated SQLx TLS probe on fresh loopback PostgreSQL with disposable CAs."""
import math
import subprocess
import os
from pathlib import Path

from check_k0_sqlx_connection_failure import (
    argparse, hashlib, json, re, secrets, tempfile, Docker, IMAGES,
    poll, publish, reserve_ports, run,
)

EXAMPLE = "examples/k0_sqlx_tls_probe.rs"
PROBE = Path(__file__).with_name("k0_sqlx_tls_probe.rs")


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
            or data["max_connections"] != 1 or data["acquire_timeout_ms"] != 500
            or len(data["trials"]) != 5):
        raise RuntimeError("wrong TLS probe configuration")
    expected = {key: True for key in (
        "wrong_ca_rejected", "ssl_refusal_rejected", "refusal_no_plaintext",
        "client_hello_observed", "same_pool_verified_tls_reusable", "pg_stat_ssl")}
    expected["stall_outcome"] = "PoolTimedOut"
    expected["wrong_ca_outcome"] = "IoInvalidDataUnknownIssuer"
    for i, trial in enumerate(data["trials"], start=1):
        if set(trial) != {"trial", "result"} or type(trial["trial"]) is not int or trial["trial"] != i:
            raise RuntimeError("wrong TLS trial identity")
        result = trial["result"]
        if (set(result) != set(expected) | {"stall_elapsed_ms", "proxy_close"}
                or any(result[k] != v or type(result[k]) is not type(v) for k, v in expected.items())
                or result["proxy_close"] not in ("eof", "reset", "broken_pipe")
                or type(result["stall_elapsed_ms"]) not in (float, int)
                or not math.isfinite(result["stall_elapsed_ms"]) or result["stall_elapsed_ms"] < 500):
            raise RuntimeError("TLS probe invariant violated")


def create_tls_fixture(root):
    for name in ("ca", "wrong-ca"):
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
             "-days", "2", "-subj", "/CN=Keylo K0 " + name, "-addext",
             "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", str(root / f"{name}.key"), "-out", str(root / f"{name}.crt")])
    run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-subj", "/CN=127.0.0.1", "-keyout", str(root / "server.key"), "-out", str(root / "server.csr")])
    extensions = root / "server.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    run(["openssl", "x509", "-req", "-in", str(root / "server.csr"), "-CA", str(root / "ca.crt"),
         "-CAkey", str(root / "ca.key"), "-CAcreateserial", "-days", "2", "-sha256",
         "-extfile", str(extensions), "-out", str(root / "server.crt")])


def capture(args):
    import psycopg

    src = args.source.resolve()
    tree = validate_source(src, args.expected_sha, args.base_sha)
    target = args.target_dir.resolve() if args.target_dir else src / "target"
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
    with tempfile.TemporaryDirectory(prefix="keylo-k0-tls-") as directory:
        root = Path(directory)
        create_tls_fixture(root)
        envfile = root / "postgres.env"
        envfile.write_text(f"POSTGRES_DB={database}\nPOSTGRES_PASSWORD={password}\n")
        envfile.chmod(0o600)

        def ready(**ssl):
            try:
                with psycopg.connect(**conn, **ssl, autocommit=True) as db:
                    return db.execute("select 1").fetchone() == (1,)
            except psycopg.Error:
                return False

        try:
            # Configure TLS before PostgreSQL starts. The disposable container's
            # root entrypoint installs only the server leaf and key, then
            # delegates to the unmodified official initialization entrypoint.
            # Avoid docker exec (unsupported on some isolated runtimes).
            docker.create(f"keylo-k0-tls-{identity}", "--env-file", str(envfile),
                          "--mount", f"type=bind,src={root / 'server.crt'},dst=/fixture-server.crt,readonly",
                          "--mount", f"type=bind,src={root / 'server.key'},dst=/fixture-server.key,readonly",
                          "--entrypoint", "sh", IMAGES["postgres"], "-ec",
                          'install -o postgres -g postgres -m 644 /fixture-server.crt /tmp/keylo-k0-server.crt; '
                          'install -o postgres -g postgres -m 600 /fixture-server.key /tmp/keylo-k0-server.key; '
                          'exec docker-entrypoint.sh postgres "$@"',
                          "keylo-k0-tls", "-c", "listen_addresses=127.0.0.1", "-c", f"port={port}",
                          "-c", "ssl=on", "-c", "ssl_cert_file=/tmp/keylo-k0-server.crt",
                          "-c", "ssl_key_file=/tmp/keylo-k0-server.key")
            ssl = dict(sslmode="verify-full", sslrootcert=str(root / "ca.crt"))
            poll(lambda: ready(**ssl))
            probe_env = {"PATH": os.environ["PATH"], "HOME": str(root),
                         "KEYLO_K0_PG_PORT": str(port), "KEYLO_K0_PG_DATABASE": database,
                         "KEYLO_K0_PG_PASSWORD": password, "KEYLO_K0_TLS_CA": str(root / "ca.crt"),
                         "KEYLO_K0_TLS_WRONG_CA": str(root / "wrong-ca.crt")}
            completed = subprocess.run([str(binary)], env=probe_env, cwd=root,
                                       capture_output=True, text=True, timeout=90, check=False)
            if completed.returncode:
                # Only expose the isolated probe's panic line, never raw output.
                location = re.search(r"examples/k0_sqlx_tls_probe\.rs:(\d+):\d+", completed.stderr)
                detail = f" at source line {location[1]}" if location else ""
                raise RuntimeError(f"TLS probe failed (exit {completed.returncode}){detail}")
            data = json.loads(completed.stdout)
            verify_results(data)
            with psycopg.connect(**conn, **ssl, autocommit=True) as db:
                pg_version = db.execute("show server_version").fetchone()[0]
            result = {
                "schema_version": 1, "kind": "isolated_sqlx_tls_probe",
                "base_sha": args.base_sha, "source_sha": args.expected_sha, "source_tree_sha": tree,
                "probe_sha256": hashlib.sha256(PROBE.read_bytes()).hexdigest(),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "cargo_lock_sha256": hashlib.sha256((src / "Cargo.lock").read_bytes()).hexdigest(),
                "runtime_binary_sha256": binary_sha, "rustc": run(["rustc", "--version"], cwd=src),
                "postgres_image": IMAGES["postgres"], "postgres_version": pg_version,
                "scope": "loopback only, SQLx VerifyFull, unrelated CA, refused SSLRequest, TLS ClientHello stall, same pool verified recovery; no production credentials",
                "measurement": data,
                "unobserved": ["established SQL disconnect", "actual production TLS policy and configuration",
                               "HTTP handler cancellation or natural workload attribution"],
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
    print("K0 TLS probe complete; five trials and fixture cleanup confirmed")


if __name__ == "__main__":
    main()
