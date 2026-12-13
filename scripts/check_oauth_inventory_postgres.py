#!/usr/bin/env python3
"""Native PostgreSQL acceptance on an explicitly disposable local test server."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import uuid

import oauth_credential_inventory as inventory
import oauth_disposition_preflight as preflight


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable-server", action="store_true", required=True)
    parser.parse_args()
    port = os.environ.get("KEYLO_INVENTORY_FIXTURE_PORT", "")
    password = os.environ.get("KEYLO_INVENTORY_FIXTURE_PASSWORD", "")
    # Only a dedicated synthetic test server with explicit loopback endpoint.
    admin = inventory.connection_env(dict(os.environ, PGHOST="127.0.0.1", PGPORT=port,
                                          PGUSER="postgres", PGDATABASE="postgres",
                                          PGPASSWORD=password, PGPASSFILE=""))
    suffix = uuid.uuid4().hex
    database, reader = f"keylo_inventory_{suffix}", f"inventory_reader_{suffix}"
    reader_password = secrets.token_hex(24)
    owned_database = owned_role = False
    fixture = dict(admin, PGDATABASE=database)
    # The CLI accepts exactly one explicit credential source. The admin
    # subprocess environment uses /dev/null internally to disable ambient files.
    # Do not pass that internal sentinel back as a second credential source.
    fixture.pop("PGPASSFILE", None)

    def sql(env, statement):
        result = subprocess.run(
            ["psql", "-X", "-q", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1"],
            input=statement, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30, check=False,
        )
        check(result.returncode == 0, "Synthetic fixture SQL failed")
        return result.stdout.strip()

    def report_bytes(source):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("oauth_credential_inventory.py")),
             "--confirm-snapshot"], env=source, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=40, check=False,
        )
        check(result.returncode == 0 and not result.stderr, "Inventory command failed")
        return result.stdout

    def report(source):
        return json.loads(report_bytes(source))

    def verify_preflight(raw, expected):
        # Exercise the actual offline CLI on bytes from the native inventory,
        # with synthetic evidence references only. Do not inherit DB credentials.
        with tempfile.TemporaryDirectory(prefix="keylo-inventory-preflight-") as directory:
            root = Path(directory)
            inventory_path, manifest_path = root / "inventory.json", root / "evidence.json"
            inventory_path.write_bytes(raw)
            inventory_path.chmod(0o600)
            manifest = {
                "schema_version": 1,
                "snapshot": {
                    "id": "synthetic-native-fixture",
                    "captured_at_utc": "2026-12-13T00:00:00Z",
                    "code_revision": "a" * 40,
                    "inventory_sha256": hashlib.sha256(raw).hexdigest(),
                },
                "evidence_sha256": dict.fromkeys(preflight.EVIDENCE),
            }
            command = [
                sys.executable, str(Path(__file__).with_name("oauth_disposition_preflight.py").resolve()),
                "--inventory", str(inventory_path), "--evidence", str(manifest_path),
            ]
            env = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}
            for complete, exit_code, status in (
                (False, 2, "blocked_missing_references"),
                (True, 0, "references_present_manual_review_required"),
            ):
                if complete:
                    # A digest is only a reference, not proof of evidence validity.
                    manifest["evidence_sha256"] = dict.fromkeys(preflight.EVIDENCE, "b" * 64)
                manifest_raw = json.dumps(manifest).encode("utf-8")
                manifest_path.write_bytes(manifest_raw)
                manifest_path.chmod(0o600)
                result = subprocess.run(command, env=env, cwd=directory,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=30, check=False)
                check(result.returncode == exit_code and not result.stderr, "Preflight exit mismatch")
                output = json.loads(result.stdout)
                check(output == {
                    "schema_version": 1,
                    "scope": "legacy_upstream_user_oauth_retention",
                    "status": status,
                    "execution_authorized": False,
                    "inventory_sha256": hashlib.sha256(raw).hexdigest(),
                    "evidence_manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
                    "code_revision": "a" * 40,
                    "total_accounts": expected["total_accounts"],
                    "token_value_accounts": expected["with_any_token"],
                    "expiry_metadata_accounts": expected["with_expiry"],
                    "expiry_only_accounts": expected["expiry_without_token"],
                    "potentially_affected_accounts": expected["with_any_token"] + expected["expiry_without_token"],
                    "missing_evidence_references": [] if complete else list(preflight.EVIDENCE),
                }, "Native inventory preflight output mismatch")
                check(inventory_path.read_bytes() == raw
                      and manifest_path.read_bytes() == manifest_raw,
                      "Offline preflight modified its input")
            inventory_path.write_bytes(raw + b" ")
            rejected = subprocess.run(command, env=env, cwd=directory,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      timeout=30, check=False)
            check(rejected.returncode == 1 and not rejected.stdout
                  and b"digest does not match" in rejected.stderr,
                  "Changed inventory bytes must fail closed")

    def rejected(source):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("oauth_credential_inventory.py")),
             "--confirm-snapshot"], env=source, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=40, check=False,
        )
        check(result.returncode != 0 and not result.stdout
              and result.stderr.startswith("OAuth inventory failed:")
              and "synthetic-access" not in result.stderr,
              "Inventory failure did not close safely")

    try:
        sql(admin, f'CREATE DATABASE "{database}" TEMPLATE template0;')
        owned_database = True
        sql(admin, f'CREATE ROLE "{reader}" LOGIN PASSWORD \'{reader_password}\' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;')
        owned_role = True
        sql(fixture, f"""
            CREATE TABLE public.user_oauth_accounts (
              id TEXT PRIMARY KEY, access_token TEXT, refresh_token TEXT,
              token_expires_at TIMESTAMP
            );
            GRANT CONNECT ON DATABASE "{database}" TO "{reader}";
            GRANT USAGE ON SCHEMA public TO "{reader}";
            GRANT SELECT (access_token, refresh_token, token_expires_at)
              ON public.user_oauth_accounts TO "{reader}";
        """)
        source = dict(fixture, PGUSER=reader, PGPASSWORD=reader_password)
        empty = report(source)
        check(empty == {"schema_version": 1, **dict.fromkeys(inventory.FIELDS, 0)}, "Empty table mismatch")
        print("[PASS] empty PostgreSQL table", flush=True)
        sql(fixture, """
            INSERT INTO public.user_oauth_accounts VALUES
              ('a',NULL,NULL,NULL), ('b','synthetic-access',NULL,NULL),
              ('c',NULL,'synthetic-refresh','2020-01-01'),
              ('d','synthetic-access','synthetic-refresh','2030-01-01'),
              ('e','',NULL,NULL), ('f',NULL,'',NULL), ('g','','','2030-01-01'),
              ('h',NULL,NULL,'2020-01-01');
        """)
        expected = {"schema_version": 1, "total_accounts": 8, "with_any_token": 6,
                    "access_only": 2, "refresh_only": 2, "both_tokens": 2, "neither_token": 2,
                    "empty_access_token": 2, "empty_refresh_token": 2, "with_any_empty_token": 3,
                    "with_expiry": 4, "expiry_with_token": 3, "expiry_without_token": 1}
        check(report(source) == expected and report(source) == expected, "Mixed fixture mismatch")
        print("[PASS] exact mixed counts and repeatability", flush=True)
        verify_preflight(report_bytes(source), expected)
        check(report(source) == expected, "Offline preflight changed inventory state")
        print("[PASS] native inventory to offline disposition preflight", flush=True)
        # A superuser and a column-level writer must be rejected.
        rejected(fixture)
        sql(fixture, f'GRANT UPDATE (access_token) ON public.user_oauth_accounts TO "{reader}";')
        rejected(source)
        sql(fixture, f'REVOKE UPDATE (access_token) ON public.user_oauth_accounts FROM "{reader}";')
        print("[PASS] privileged roles rejected", flush=True)
        sql(fixture, "ALTER TABLE public.user_oauth_accounts ENABLE ROW LEVEL SECURITY;")
        rejected(source)
        sql(fixture, "ALTER TABLE public.user_oauth_accounts DISABLE ROW LEVEL SECURITY;")
        print("[PASS] RLS fails closed instead of undercounting", flush=True)
        sql(fixture, f'REVOKE SELECT (refresh_token) ON public.user_oauth_accounts FROM "{reader}";')
        rejected(source)
        sql(fixture, f'GRANT SELECT (refresh_token) ON public.user_oauth_accounts TO "{reader}";')
        check(report(source) == expected, "Fixture changed unexpectedly")
        print("[PASS] missing privileges and unchanged retained data", flush=True)
        sql(fixture, "ALTER TABLE public.user_oauth_accounts DROP COLUMN token_expires_at;")
        rejected(source)
        sql(fixture, "DROP TABLE public.user_oauth_accounts;")
        rejected(source)
        print("[PASS] missing column and relation fail closed", flush=True)
    finally:
        # Drop only resources whose randomized CREATE succeeded in this execution.
        if owned_database:
            sql(admin, f'DROP DATABASE "{database}" WITH (FORCE);')
        if owned_role:
            sql(admin, f'DROP ROLE "{reader}";')
    print("7/7 native PostgreSQL inventory/preflight groups passed; disposable resources removed.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, inventory.InventoryError, OSError, subprocess.TimeoutExpired, ValueError):
        print("Native inventory acceptance failed; inspect the isolated fixture and cleanup status.",
              file=sys.stderr)
        sys.exit(1)
