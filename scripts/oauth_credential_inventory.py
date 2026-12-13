#!/usr/bin/env python3
"""Aggregate legacy upstream OAuth retention on a dedicated local snapshot."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

FIELDS = frozenset((
    "total_accounts", "with_any_token", "access_only", "refresh_only",
    "both_tokens", "neither_token", "empty_access_token", "empty_refresh_token",
    "with_any_empty_token", "with_expiry", "expiry_with_token", "expiry_without_token",
))
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,62}", re.ASCII)
SQL = """
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
WITH guard AS (
    SELECT coalesce((
        SELECT current_setting('transaction_read_only') = 'on'
            AND c.relkind = 'r'
            AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole
                     OR r.rolreplication OR r.rolbypassrls)
            AND NOT pg_has_role(c.relowner, 'MEMBER')
            AND NOT has_table_privilege(c.oid,
                'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
            AND NOT has_any_column_privilege(c.oid, 'INSERT,UPDATE,REFERENCES')
        FROM pg_class c CROSS JOIN pg_roles r
        WHERE c.oid = 'public.user_oauth_accounts'::regclass
          AND r.rolname = current_user
    ), false) AS allowed
)
SELECT jsonb_build_object(
    'allowed', allowed,
    'counts', CASE WHEN allowed THEN (
        SELECT jsonb_build_object(
            'total_accounts', count(*),
            'with_any_token', count(*) FILTER (WHERE access_token IS NOT NULL OR refresh_token IS NOT NULL),
            'access_only', count(*) FILTER (WHERE access_token IS NOT NULL AND refresh_token IS NULL),
            'refresh_only', count(*) FILTER (WHERE access_token IS NULL AND refresh_token IS NOT NULL),
            'both_tokens', count(*) FILTER (WHERE access_token IS NOT NULL AND refresh_token IS NOT NULL),
            'neither_token', count(*) FILTER (WHERE access_token IS NULL AND refresh_token IS NULL),
            'empty_access_token', count(*) FILTER (WHERE access_token = ''),
            'empty_refresh_token', count(*) FILTER (WHERE refresh_token = ''),
            'with_any_empty_token', count(*) FILTER (WHERE access_token = '' OR refresh_token = ''),
            'with_expiry', count(*) FILTER (WHERE token_expires_at IS NOT NULL),
            'expiry_with_token', count(*) FILTER (WHERE token_expires_at IS NOT NULL AND
                (access_token IS NOT NULL OR refresh_token IS NOT NULL)),
            'expiry_without_token', count(*) FILTER (WHERE token_expires_at IS NOT NULL AND
                access_token IS NULL AND refresh_token IS NULL)
        )
        FROM public.user_oauth_accounts
    ) ELSE NULL END
) FROM guard;
COMMIT;
"""


class InventoryError(Exception):
    """Safe diagnostic; never include database error text or connection data."""


def connection_env(source):
    host, port = source.get("PGHOST", ""), source.get("PGPORT", "")
    user, database = source.get("PGUSER", ""), source.get("PGDATABASE", "")
    if host not in ("127.0.0.1", "::1"):
        raise InventoryError("Explicit loopback snapshot host required")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise InventoryError("Explicit valid snapshot port required")
    if not IDENTIFIER.fullmatch(user) or not IDENTIFIER.fullmatch(database):
        raise InventoryError("Explicit simple database and role names required")
    password, passfile = source.get("PGPASSWORD"), source.get("PGPASSFILE")
    if bool(password) == bool(passfile):
        raise InventoryError("Provide exactly one explicit password or protected passfile")
    env = {"PATH": source.get("PATH", os.defpath), "LC_ALL": "C",
           "PGHOST": host, "PGPORT": port, "PGUSER": user,
           "PGDATABASE": database, "PGCONNECT_TIMEOUT": "5",
           "PGCLIENTENCODING": "UTF8", "PGSSLMODE": "prefer",
           "PGAPPNAME": "keylo_oauth_inventory"}
    if passfile:
        path = Path(passfile)
        try:
            valid = (path.is_absolute() and path.is_file()
                     and not path.stat().st_mode & 0o077)
        except OSError:
            valid = False
        if not valid:
            raise InventoryError("Passfile must be an absolute private regular file")
        env["PGPASSFILE"] = str(path)
    else:
        env["PGPASSWORD"] = password
        env["PGPASSFILE"] = os.devnull
    return env


def validate_report(payload):
    if (not isinstance(payload, dict) or set(payload) != {"allowed", "counts"}
            or payload["allowed"] is not True):
        raise InventoryError("Snapshot role or relation is not eligible")
    c = payload["counts"]
    if (not isinstance(c, dict) or set(c) != FIELDS
            or any(type(v) is not int or v < 0 for v in c.values())):
        raise InventoryError("Invalid inventory output")
    t, a, r, b, n = (c[k] for k in ("total_accounts", "access_only",
                                     "refresh_only", "both_tokens", "neither_token"))
    any_token, expiry = c["with_any_token"], c["with_expiry"]
    ea, er, e = (c[k] for k in ("empty_access_token", "empty_refresh_token",
                                 "with_any_empty_token"))
    if (t != a + r + b + n or any_token != a + r + b
            or ea > a + b or er > r + b
            or not max(ea, er) <= e <= min(ea + er, any_token)
            or ea + er - e > b
            or expiry != c["expiry_with_token"] + c["expiry_without_token"]
            or c["expiry_with_token"] > any_token or c["expiry_without_token"] > n):
        raise InventoryError("Inventory partition invariants failed")
    return {"schema_version": 1, **c}


def collect(source, execute=subprocess.run):
    env = connection_env(source)
    try:
        proc = execute(
            ["psql", "-X", "-q", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1"],
            input=SQL, env=env, text=True, encoding="utf-8",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        raise InventoryError("Snapshot query could not be completed") from None
    if proc.returncode != 0:
        raise InventoryError("Snapshot query failed; check read-only role, schema and connectivity")
    try:
        payload = json.loads(proc.stdout)
    except (ValueError, TypeError):
        raise InventoryError("Snapshot output was not valid JSON") from None
    return validate_report(payload)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-snapshot", action="store_true",
                        help="Confirm that the explicitly configured target is an isolated snapshot")
    args = parser.parse_args(argv)
    if not args.confirm_snapshot:
        parser.error("--confirm-snapshot is required; never target a live production database")
    try:
        result = collect(os.environ)
    except InventoryError as error:
        print(f"OAuth inventory failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
