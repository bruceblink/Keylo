#!/usr/bin/env python3
"""Manual K0 Keystone Phoenix catalog verification using only a new local DB.

Requires prepared, locked Mix dependencies and a matching Elixir toolchain,
Python psycopg and the pinned local PostgreSQL image. No production endpoint
or inherited database configuration is accepted. Only catalog metadata and
the Ecto migration ledger versions are returned, after verified cleanup.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import tempfile

from check_k0_runtime_baseline import (
    Docker, IMAGES, collect_catalog, poll, publish, reserve_ports, run,
)


def source_identity(source, expected):
    revision = run(["git", "rev-parse", "HEAD"], cwd=source)
    if revision != expected or run(["git", "status", "--porcelain"], cwd=source):
        raise RuntimeError("Keystone source must be clean at exact requested SHA")
    return run(["git", "rev-parse", "HEAD^{tree}"], cwd=source)


def migration_versions(source):
    tracked = run(["git", "ls-files", "priv/repo/migrations"], cwd=source).splitlines()
    versions = []
    for path in tracked:
        filename = Path(path).name
        if filename == ".formatter.exs":
            continue
        match = re.fullmatch(r"(\d{14})_[a-zA-Z0-9_]+\.exs", filename)
        if not match:
            raise RuntimeError("unrecognized tracked Ecto migration filename")
        versions.append(int(match[1]))
    if not versions or len(versions) != len(set(versions)):
        raise RuntimeError("empty or duplicate Ecto migration versions")
    return sorted(versions)


def migration_env(root, mix_home, hex_home, port, database, password):
    # Do not inherit DATABASE_URL, MIX_TEST_PARTITION, PHX_SERVER, proxies,
    # personal credentials or external database settings.
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(root),
        "MIX_HOME": str(mix_home),
        "HEX_HOME": str(hex_home),
        "HEX_CACERTS_PATH": "/etc/ssl/certs/ca-certificates.crt",
        "GIT_TERMINAL_PROMPT": "0",
        "MIX_ENV": "test",
        "POSTGRES_HOST": "127.0.0.1",
        "POSTGRES_PORT": str(port),
        "POSTGRES_USER": "postgres",
        "POSTGRES_DB": database,
        "POSTGRES_PASSWORD": password,
    }


def verify_ledger(expected, actual):
    if not expected or actual != expected:
        raise RuntimeError("applied Ecto migration ledger differs from tracked source")


def capture(args):
    import psycopg
    from check_k0_database_roles import collect_role_catalog, probe_restricted_role

    source = args.source.resolve()
    mix_home = args.mix_home.resolve()
    hex_home = args.hex_home.resolve()
    if not mix_home.is_dir() or not hex_home.is_dir():
        raise RuntimeError("prepared Mix and Hex directories required")
    tree = source_identity(source, args.expected_sha)
    expected_versions = migration_versions(source)
    lock = source / "mix.lock"
    lock_sha = hashlib.sha256(lock.read_bytes()).hexdigest()
    identity = secrets.token_hex(12)
    database = f"keystone_k0_{identity}"
    password = secrets.token_urlsafe(32)
    port = reserve_ports()[0]
    docker = Docker(args.docker_sudo, identity)
    docker.call("image", "inspect", IMAGES["postgres"])
    with tempfile.TemporaryDirectory(prefix="keylo-k0-keystone-") as directory:
        root = Path(directory)
        env = migration_env(root, mix_home, hex_home, port, database, password)
        # Compile before launching the database; never alter the lock or source.
        run(["mix", "compile", "--warnings-as-errors"], cwd=source, env=env, timeout=900)
        if source_identity(source, args.expected_sha) != tree:
            raise RuntimeError("Keystone source changed during compile")
        elixir = run(["elixir", "--version"], cwd=source, env=env)
        options = dict(host="127.0.0.1", port=port, dbname=database,
                       user="postgres", password=password, connect_timeout=2,
                       application_name="keylo-keystone-schema")
        pg_env = root / "postgres.env"
        pg_env.write_text(f"POSTGRES_USER=postgres\nPOSTGRES_PASSWORD={password}\nPOSTGRES_DB={database}\n")
        pg_env.chmod(0o600)

        def ready():
            try:
                with psycopg.connect(**options, autocommit=True) as conn:
                    return conn.execute("select 1").fetchone() == (1,)
            except psycopg.Error:
                return False

        try:
            docker.create(f"keylo-k0-keystone-{identity}", "--env-file", str(pg_env),
                          IMAGES["postgres"], "postgres", "-c",
                          "listen_addresses=127.0.0.1", "-c", f"port={port}")
            poll(ready)
            # Only Ecto migrations, not application seed scripts or services.
            run(["mix", "ecto.migrate"], cwd=source, env=env, timeout=300)
            if source_identity(source, args.expected_sha) != tree:
                raise RuntimeError("Keystone source changed during migration")
            with psycopg.connect(**options, autocommit=True,
                                 options="-c default_transaction_read_only=on") as conn:
                with conn.transaction():
                    conn.execute("set transaction isolation level repeatable read read only")
                    if (conn.execute("show transaction_read_only").fetchone() != ("on",)
                            or conn.execute("show transaction_isolation").fetchone()
                            != ("repeatable read",)):
                        raise RuntimeError("read-only Keystone catalog snapshot not confirmed")
                    def sql(query):
                        return conn.execute(query).fetchall()
                    actual = [row[0] for row in sql("select version from public.schema_migrations order by version")]
                    verify_ledger(expected_versions, actual)
                    tables = [row[0] for row in sql("select tablename from pg_catalog.pg_tables "
                                                  "where schemaname='public' order by tablename")]
                    catalog = collect_catalog(sql, tables)
                    pg_version = sql("show server_version")[0][0]
                    role_catalog = collect_role_catalog(conn, tables) if args.role_evidence else None
            result = {
                "schema_version": 1, "kind": "disposable_keystone_public_schema_catalog",
                "keystone_sha": args.expected_sha, "source_tree_sha": tree,
                "mix_lock_sha256": lock_sha,
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "catalog_helper_sha256": hashlib.sha256(
                    Path(__file__).with_name("check_k0_runtime_baseline.py").read_bytes()).hexdigest(),
                "elixir_toolchain": elixir, "postgres_version": pg_version,
                "postgres_image": IMAGES["postgres"],
                "migration_versions": actual, "database_migrations": len(actual),
                "public_tables": tables, "catalog": catalog,
                "unobserved": ["production schema or rows", "database role grants",
                               "non-public schemas", "trigger and sequence definitions",
                               "effective permissions under alternate roles", "application seeds"],
            }
            if args.role_evidence:
                with psycopg.connect(**options, autocommit=True) as conn:
                    behavior = probe_restricted_role(conn, "sys_user", "schema_migrations")
                result.pop("catalog")
                result["kind"] = "disposable_keystone_role_evidence"
                result["role_catalog"] = role_catalog
                result["controlled_role_behavior"] = behavior
                result["role_helper_sha256"] = hashlib.sha256(
                    Path(__file__).with_name("check_k0_database_roles.py").read_bytes()).hexdigest()
                result["unobserved"] = ["production roles and grants", "routine privileges",
                                        "non-public schemas", "actual proposed runtime role",
                                        "RLS behavior under tenant policies", "application seeds"]
        finally:
            docker.cleanup()
        result["fixture_cleanup_confirmed"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--mix-home", required=True, type=Path)
    parser.add_argument("--hex-home", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--docker-sudo", action="store_true")
    parser.add_argument("--confirm-disposable-local-docker", action="store_true", required=True)
    parser.add_argument("--role-evidence", action="store_true",
                        help="observe role catalog and rollback-only privilege probes")
    args = parser.parse_args()
    if args.output.exists() or not re.fullmatch(r"[0-9a-f]{40}", args.expected_sha):
        parser.error("require a new output file and full expected SHA")
    result = capture(args)
    publish(args.output, result)
    print("Keystone K0 catalog complete; Ecto ledger and fixture cleanup confirmed")


if __name__ == "__main__":
    main()
