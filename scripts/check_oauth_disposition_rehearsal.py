#!/usr/bin/env python3
"""Test-only legacy OAuth disposition/restore rehearsal with synthetic records.

Never accepts an existing database name. Creates and owns two randomized
databases and one randomized role on an explicitly disposable loopback server.
No production migration or reusable credential deletion command is provided.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import uuid

import oauth_credential_inventory as inventory

ROOT = Path(__file__).resolve().parents[1]
TABLES = (
    "users", "clients", "oauth_providers", "oauth_provider_credential_policy", "principals",
    "sessions", "refresh_tokens", "refresh_sessions", "refresh_session_tokens",
    "mfa_totp_credentials", "mfa_recovery_codes", "user_oauth_accounts",
)

# Only executed in the randomly created, synthetic source database.
# Include expiry-only and empty-string rows; do not delete account identities.
FIXTURE_CLEAR = """
WITH changed AS (
    UPDATE public.user_oauth_accounts
    SET access_token = NULL, refresh_token = NULL, token_expires_at = NULL
    WHERE access_token IS NOT NULL OR refresh_token IS NOT NULL OR token_expires_at IS NOT NULL
    RETURNING 1
)
SELECT count(*) FROM changed;
"""
FIXTURE_DATA = """
INSERT INTO public.users (id,username,email,password_hash)
VALUES ('fixture-user','fixture-user','fixture@example.test','synthetic-password-hash');
INSERT INTO public.clients (id,secret,name)
VALUES ('fixture-client','synthetic-client-secret','Fixture client');
INSERT INTO public.oauth_providers
    (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url)
VALUES ('fixture-provider','fixture-provider','fixture-upstream','synthetic-provider-secret','plaintext-v0',
        'https://provider.example.test/authorize','https://provider.example.test/token',
        'https://provider.example.test/user','read','https://keylo.example.test/callback');
INSERT INTO public.principals (id,principal_type,subject,ref_id,display_name)
VALUES ('fixture-principal','user','user:fixture-user','fixture-user','Fixture user');
INSERT INTO public.sessions (id,user_id,token_hash,expires_at)
VALUES ('fixture-session','fixture-user','synthetic-session-hash','2035-01-01');
INSERT INTO public.refresh_tokens (id,client_id,token_hash,expires_at)
VALUES ('fixture-refresh','fixture-client','synthetic-refresh-hash','2035-01-01');
INSERT INTO public.refresh_sessions
    (id,principal_id,client_id,current_refresh_token_id,current_access_jti,expires_at)
VALUES ('fixture-refresh-session','fixture-principal','fixture-client',
        'fixture-refresh-token-id','fixture-jti','2035-01-01');
INSERT INTO public.refresh_session_tokens (token_id,session_id,token_hash,expires_at)
VALUES ('fixture-refresh-token-id','fixture-refresh-session','synthetic-keylo-refresh-hash','2035-01-01');
INSERT INTO public.mfa_totp_credentials (user_id,encrypted_seed)
VALUES ('fixture-user','synthetic-encrypted-seed');
INSERT INTO public.mfa_recovery_codes (id,user_id,code_hash)
VALUES ('fixture-recovery','fixture-user','synthetic-recovery-hash');
INSERT INTO public.user_oauth_accounts
    (id,user_id,provider_id,provider_user_id,provider_username,provider_email,
     access_token,refresh_token,token_expires_at,linked_at,last_login_at)
SELECT id,'fixture-user','fixture-provider','upstream-' || id,
       'fixture-' || id,'fixture-' || id || '@example.test',
       a,r,e::timestamp,'2026-01-01'::timestamp,'2026-02-01'::timestamp
FROM (VALUES
    ('a',NULL,NULL,NULL),
    ('b','synthetic-access',NULL,NULL),
    ('c',NULL,'synthetic-refresh','2020-01-01'),
    ('d','synthetic-access','synthetic-refresh','2030-01-01'),
    ('e','',NULL,NULL), ('f',NULL,'',NULL), ('g','','','2030-01-01'),
    ('h',NULL,NULL,'2020-01-01')
) AS fixture(id,a,r,e);
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(command, env, label, *, sql=None, timeout=30, expected_failure=False):
    try:
        result = subprocess.run(
            command, env=env, input=sql, text=True, encoding="utf-8",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise RuntimeError(f"{label}: process unavailable or timed out") from None
    if expected_failure:
        # This negative fixture is meaningful only if the preceding UPDATE
        # actually ran and the intended SQL error was reached.
        require(result.returncode == 3 and "22012" in result.stderr,
                f"{label}: expected the injected division-by-zero failure")
        return ""
    require(result.returncode == 0, f"{label}: command failed")
    return result.stdout.strip()


def psql(env, sql, label, *, expected_failure=False):
    return run(["psql", "-X", "-q", "-A", "-t", "-w", "-v", "ON_ERROR_STOP=1",
                "-v", "VERBOSITY=verbose"], env, label,
               sql=sql, expected_failure=expected_failure)


def fingerprints(env, *, include_legacy_values):
    # Fixed table names from the checked-in schema. The DB contains only our
    # synthetic rows; return hashes, never print fixture row/credential values.
    pairs = []
    for name in TABLES:
        row = "to_jsonb(t)"
        if name == "user_oauth_accounts" and not include_legacy_values:
            row += " - 'access_token' - 'refresh_token' - 'token_expires_at'"
        pairs.append(
            f"'{name}', (SELECT md5(coalesce(jsonb_agg(row ORDER BY row)::text, '[]')) "
            f"FROM (SELECT {row} AS row FROM public.{name} t) s)"
        )
    raw = psql(env, "SELECT jsonb_build_object(" + ", ".join(pairs) + ");",
               "Compare synthetic table fingerprints")
    result = json.loads(raw)
    require(set(result) == set(TABLES), "Fingerprint table set mismatch")
    return result


def grant_inventory(admin_db, reader):
    psql(admin_db, f"""
        GRANT USAGE ON SCHEMA public TO "{reader}";
        GRANT SELECT (access_token, refresh_token, token_expires_at)
          ON public.user_oauth_accounts TO "{reader}";
    """, "Grant synthetic snapshot reader")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable-server", action="store_true", required=True)
    parser.parse_args()
    port = os.environ.get("KEYLO_INVENTORY_FIXTURE_PORT", "")
    password = os.environ.get("KEYLO_INVENTORY_FIXTURE_PASSWORD", "")
    admin = inventory.connection_env(dict(os.environ, PGHOST="127.0.0.1", PGPORT=port,
                                          PGUSER="postgres", PGDATABASE="postgres",
                                          PGPASSWORD=password, PGPASSFILE=""))
    admin["PGOPTIONS"] = "-c statement_timeout=20000 -c lock_timeout=3000"
    suffix = uuid.uuid4().hex
    source_name = f"keylo_disposition_src_{suffix}"
    restore_name = f"keylo_disposition_dst_{suffix}"
    reader = f"disposition_reader_{suffix}"
    reader_password = secrets.token_hex(24)
    owned_databases = []
    owned_role = False
    source, restored = (dict(admin, PGDATABASE=name) for name in (source_name, restore_name))

    def report(db):
        env = dict(db, PGUSER=reader, PGPASSWORD=reader_password)
        # Do not re-submit the connection_env internal PGPASSFILE sentinel.
        env.pop("PGPASSFILE", None)
        return inventory.collect(env)

    def count_clear(transaction_end):
        output = psql(source, "BEGIN;\n" + FIXTURE_CLEAR + transaction_end,
                      "Synthetic disposition transaction")
        return int(output)

    try:
        version = int(psql(admin, "SHOW server_version_num;", "Check PostgreSQL version"))
        require(version >= 170000, "Rehearsal requires PostgreSQL 17 or later")
        # Missing or incompatible backup tools fail the gate (no skipped path).
        for tool in ("pg_dump", "pg_restore"):
            version_output = run([tool, "--version"], admin, f"Check {tool}")
            require(bool(version_output), f"{tool} version missing")

        for name in (source_name, restore_name):
            psql(admin, f'CREATE DATABASE "{name}" TEMPLATE template0;', "Create disposable database")
            owned_databases.append(name)
        psql(admin, f'CREATE ROLE "{reader}" LOGIN PASSWORD \'{reader_password}\' '
             "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;",
             "Create disposable reader")
        owned_role = True

        migrations = sorted((ROOT / "migrations").glob("*.sql"))
        require(bool(migrations), "Checked-in migrations missing")
        for path in migrations:
            psql(source, "BEGIN;\n" + path.read_text(encoding="utf-8") + "\nCOMMIT;",
                 f"Apply fixture migration {path.name}")
        psql(source, "BEGIN;\n" + FIXTURE_DATA + "\nCOMMIT;", "Seed only synthetic data")
        grant_inventory(source, reader)
        baseline = report(source)
        require(baseline["total_accounts"] == 8 and baseline["with_any_token"] == 6
                and baseline["with_expiry"] == 4 and baseline["with_any_empty_token"] == 3,
                "Unexpected synthetic inventory baseline")
        full_before = fingerprints(source, include_legacy_values=True)
        invariant_before = fingerprints(source, include_legacy_values=False)
        print(f"[PASS] all {len(migrations)} checked-in SQL migrations and synthetic baseline", flush=True)

        with tempfile.TemporaryDirectory(prefix="keylo-disposition-rehearsal-") as directory:
            path = Path(directory) / "synthetic.dump"
            # Precreate a private file; pg_dump overwrites only this owned file.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            run(["pg_dump", "--format=custom", "--no-owner", "--no-privileges",
                 "--no-password", "--file", str(path)], source, "Dump synthetic database", timeout=60)
            require(path.stat().st_size > 0 and path.stat().st_mode & 0o077 == 0,
                    "Synthetic backup missing or not private")

            require(count_clear("ROLLBACK;") == 7, "Rollback affected-row mismatch")
            require(fingerprints(source, include_legacy_values=True) == full_before
                    and report(source) == baseline, "Explicit rollback changed fixture data")
            # The UPDATE runs first; the injected error aborts its transaction.
            psql(source, "BEGIN;\n" + FIXTURE_CLEAR + "SELECT 1/0;\nCOMMIT;",
                 "Inject transaction failure", expected_failure=True)
            require(fingerprints(source, include_legacy_values=True) == full_before,
                    "Failed transaction did not restore the synthetic baseline")
            print("[PASS] explicit rollback and transaction failure atomicity", flush=True)

            require(count_clear("COMMIT;") == 7, "Committed affected-row mismatch")
            cleared = {"schema_version": 1, **dict.fromkeys(inventory.FIELDS, 0)}
            cleared.update(total_accounts=8, neither_token=8)
            require(report(source) == cleared, "Logical clearing did not remove fixture retention")
            require(fingerprints(source, include_legacy_values=False) == invariant_before,
                    "Account associations or unrelated authentication rows changed")
            print("[PASS] logical clearing preserves associations, provider configuration, sessions and MFA", flush=True)

            require(count_clear("COMMIT;") == 0, "Repeated logical clearing was not idempotent")
            require(report(source) == cleared
                    and fingerprints(source, include_legacy_values=False) == invariant_before,
                    "Repeated clearing changed fixture data")
            print("[PASS] repeated clearing is idempotent", flush=True)

            # Restore in a different, newly created database, never overwrite
            # the source or any pre-existing database.
            run(["pg_restore", "--exit-on-error", "--single-transaction",
                 "--no-owner", "--no-privileges", "--no-password",
                 "--dbname", restore_name, str(path)], restored,
                "Restore synthetic pre-clear backup", timeout=60)
            grant_inventory(restored, reader)
            require(report(restored) == baseline
                    and fingerprints(restored, include_legacy_values=True) == full_before,
                    "Restored synthetic backup does not match the pre-clear baseline")
            require(report(source) == cleared, "Restore modified the cleared source")
            print("[PASS] native logical backup restores old values only in the isolated target", flush=True)

            # Simulate a pre-R16-B1 write, not execution of the old binary.
            psql(source, """
                UPDATE public.user_oauth_accounts
                SET access_token = 'synthetic-old-writer', refresh_token = '',
                    token_expires_at = '2035-01-01'
                WHERE id = 'a';
            """, "Simulate legacy writer on synthetic source")
            replay = report(source)
            require(replay["with_any_token"] == 1 and replay["both_tokens"] == 1
                    and replay["with_any_empty_token"] == 1 and replay["with_expiry"] == 1
                    and fingerprints(source, include_legacy_values=False) == invariant_before,
                    "Legacy-write risk fixture mismatch")
            require(report(restored) == baseline, "Legacy write crossed the restore boundary")
            print("[PASS] old-writer risk is detectable; no claim that schema prevents it", flush=True)
    finally:
        # Only clean resources whose randomized CREATE succeeded. Always try
        # every owned resource, even if a prior cleanup operation fails.
        failed_cleanup = False
        for name in reversed(owned_databases):
            try:
                psql(admin, f'DROP DATABASE "{name}" WITH (FORCE);', "Remove disposable database")
            except RuntimeError:
                failed_cleanup = True
        if owned_role:
            try:
                psql(admin, f'DROP ROLE "{reader}";', "Remove disposable reader")
            except RuntimeError:
                failed_cleanup = True
        require(not failed_cleanup, "Disposable resource cleanup failed")
    remaining = psql(admin, f"""
        SELECT (SELECT count(*) FROM pg_database WHERE datname IN ('{source_name}','{restore_name}'))
             + (SELECT count(*) FROM pg_roles WHERE rolname = '{reader}');
    """, "Verify fixture catalog cleanup")
    require(remaining == "0", "Disposable resources remain")
    print("6/6 synthetic disposition and native backup/restore groups passed; catalog clean.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, inventory.InventoryError, OSError, ValueError, TypeError):
        print("Synthetic disposition rehearsal failed; check fixture prerequisites and cleanup.",
              file=sys.stderr)
        sys.exit(1)
