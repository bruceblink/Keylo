#!/usr/bin/env python3
"""Run the three explicit OAuth acceptance tests in a disposable database.

Requires a dedicated local PostgreSQL test instance, psql, Rust, Python 3,
OpenSSL, Node.js, the locked Playwright dependencies, Chromium and NSS certutil.
The supplied TEST_DATABASE_URL identifies the test server, not a database that
this runner may reset. Only a newly created, randomly named database is dropped.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit, urlunsplit
import uuid


ROOT = Path(__file__).resolve().parents[1]
PREFIX = "routes::oauth::authorization_url_tests::"
CASES = (
    "legacy_oauth_public_callback_persists_user_and_signs_jwt",
    "legacy_oauth_account_link_persists_existing_user",
    "legacy_oauth_browser_https_navigation",
)
DATABASE_PREFIX = "keylo_oauth_acceptance_"
DATABASE_NAME = re.compile(r"keylo_oauth_acceptance_[0-9a-f]{32}")


def parse_local_database_url(value):
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ValueError("TEST_DATABASE_URL must be a valid PostgreSQL URL") from None
    if (parsed.scheme not in ("postgres", "postgresql")
            or parsed.hostname not in ("127.0.0.1", "::1")
            or port is None or port < 1
            or not parsed.username or not parsed.password
            or not parsed.path or parsed.path == "/"
            or parsed.query or parsed.fragment):
        raise ValueError(
            "TEST_DATABASE_URL must identify a dedicated loopback PostgreSQL test "
            "instance with an explicit port, username, password and database; "
            "query options and fragments are not supported"
        )
    return parsed


def execute(command, *, cwd=ROOT, env=None, sql=None, timeout=180):
    return subprocess.run(
        command, cwd=cwd, env=env, input=sql, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout, check=False,
    )


def build_test_binary(test_target=None):
    target_args = ["--test", test_target] if test_target else ["--lib"]
    expected_name = test_target or "keylo"
    expected_kind = "test" if test_target else "lib"
    result = execute(
        ["cargo", "test", "--locked", *target_args, "--no-run", "--message-format=json"],
        timeout=600,
    )
    if result.returncode:
        raise RuntimeError(f"Building the requested OAuth test binary failed (exit {result.returncode})")
    binaries = set()
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if (event.get("reason") == "compiler-artifact"
                and event.get("target", {}).get("name") == expected_name
                and expected_kind in event.get("target", {}).get("kind", [])
                and event.get("profile", {}).get("test")
                and event.get("executable")):
            binaries.add(event["executable"])
    if len(binaries) != 1:
        raise RuntimeError("Cargo did not identify exactly one requested Keylo test binary")
    binary = Path(binaries.pop()).resolve()
    if not binary.is_file():
        raise RuntimeError("The compiled Keylo test binary is missing")
    return binary


def require_exact_test(result, name):
    """A successful process with zero or ignored tests is not acceptance."""
    exact = f"test {name} ... ok"
    completed = re.findall(r"^test (\S+) \.\.\. ok\s*$", result.stdout, re.MULTILINE)
    summaries = re.findall(
        r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;",
        result.stdout, re.MULTILINE,
    )
    if (result.returncode != 0 or completed != [name]
            or exact not in result.stdout or summaries != [("1", "0", "0")]):
        # Do not print raw test output: a failing assertion could contain
        # synthetic credentials or connection information.
        raise RuntimeError(f"{name}: expected exactly one passing test (exit {result.returncode})")


def fixture_environment(directory, database_url):
    # Keep only process/runtime and browser discovery settings. In particular,
    # do not inherit Keylo production configuration, JWT keys or Redis URLs.
    allowed = {
        "PATH", "HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "LANG",
        "LD_LIBRARY_PATH", "FONTCONFIG_FILE", "FONTCONFIG_PATH",
        "PLAYWRIGHT_BROWSERS_PATH", "XDG_CACHE_HOME",
    }
    env = {key: value for key, value in os.environ.items()
           if key in allowed or key.startswith("LC_")}
    env.update(
        ENVIRONMENT="test",
        TEST_DATABASE_URL=database_url,
        DATABASE_URL=database_url,
        JWT_PRIVATE_KEY_PATH=str(directory / "private.pem"),
        JWT_PUBLIC_KEY_PATH=str(directory / "public.pem"),
        JWT_KEY_ID_PATH=str(directory / "key-id"),
        JWT_KEY_ID="oauth-acceptance-fixture",
        MAIL_PROVIDER="disabled",
        LOG_TO_FILE="false",
        RUST_BACKTRACE="0",
    )
    return env


def run_acceptance(parsed, binary, test_names=None, *, restore_snapshots=False):
    if test_names is None:
        test_names = tuple(PREFIX + case for case in CASES)
    if not test_names:
        raise RuntimeError('At least one explicit OAuth acceptance test is required')
    if restore_snapshots and len(test_names) != 1:
        raise RuntimeError("Restore fixtures require exactly one explicit test")
    names = [DATABASE_PREFIX + uuid.uuid4().hex for _ in range(3 if restore_snapshots else 1)]
    if len(set(names)) != len(names) or not all(DATABASE_NAME.fullmatch(name) for name in names):
        raise RuntimeError("Generated database names are invalid")
    database_urls = [urlunsplit(parsed._replace(path="/" + name)) for name in names]
    pg_env = {key: value for key, value in os.environ.items()
              if not key.startswith("PG")}
    pg_env.update(
        PGHOST=parsed.hostname,
        PGPORT=str(parsed.port),
        PGUSER=unquote(parsed.username),
        PGPASSWORD=unquote(parsed.password),
        PGDATABASE="postgres",
        PGCONNECT_TIMEOUT="5",
    )

    def psql(sql, label):
        try:
            result = execute(["psql", "-X", "-q", "-w", "-v", "ON_ERROR_STOP=1"],
                             env=pg_env, sql=sql, timeout=30)
        except subprocess.TimeoutExpired:
            # The server might have completed the command. Do not guess
            # ownership after an ambiguous CREATE; identify the database
            # for inspection on the dedicated test instance.
            raise RuntimeError(f"{label} timed out; outcome unconfirmed") from None
        except (OSError, UnicodeError):
            raise RuntimeError(f"{label}: process unavailable or output unreadable; outcome unconfirmed") from None
        if result.returncode:
            raise RuntimeError(f"{label} failed (exit {result.returncode})")

    created = []
    with tempfile.TemporaryDirectory(prefix="keylo-oauth-acceptance-") as tmp:
        directory = Path(tmp)
        env = fixture_environment(directory, database_urls[0])
        if restore_snapshots:
            env.update(
                KEYLO_OAUTH_RESTORE_PRE_URL=database_urls[1],
                KEYLO_OAUTH_RESTORE_POST_URL=database_urls[2],
            )
        try:
            # A freshly generated name and successful CREATE are required
            # before ownership permits cleanup.
            for name in names:
                psql(f'CREATE DATABASE "{name}" TEMPLATE template0;',
                     f"Create disposable acceptance database {name}")
                created.append(name)
            for full_name in test_names:
                result = execute(
                    [str(binary), "--ignored", "--exact", "--test-threads=1", full_name],
                    cwd=directory, env=env, timeout=180,
                )
                require_exact_test(result, full_name)
                print(f"[PASS] {full_name.rsplit('::', 1)[-1]}", flush=True)
        finally:
            cleanup_failures = []
            for name in reversed(created):
                try:
                    psql(f'DROP DATABASE "{name}" WITH (FORCE);',
                         f"Remove disposable acceptance database {name}")
                except RuntimeError as error:
                    cleanup_failures.append(str(error))
            if cleanup_failures:
                raise RuntimeError("; ".join(cleanup_failures))
            if created:
                owned = ", ".join(f"'{name}'" for name in created)
                psql(
                    "DO $$ BEGIN IF EXISTS (SELECT FROM pg_database WHERE datname IN ("
                    + owned + ")) THEN RAISE EXCEPTION 'Owned fixture databases remain'; END IF; END; $$;",
                    "Verify disposable database cleanup",
                )
    print(f"[PASS] {len(test_names)}/{len(test_names)} explicit OAuth tests; "
          f"{len(names)} disposable database(s) removed.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if not sys.platform.startswith("linux"):
        raise RuntimeError("The real Chromium/NSS acceptance runner requires Linux")
    parsed = parse_local_database_url(os.environ.get("TEST_DATABASE_URL", ""))
    for command in ("cargo", "psql", "openssl", "python3", "node", "certutil"):
        if shutil.which(command) is None:
            raise RuntimeError(f"Required command not found: {command}")
    if not (ROOT / "web/node_modules/@playwright/test/package.json").is_file():
        raise RuntimeError("Install the locked web dependencies with npm ci first")
    run_acceptance(parsed, build_test_binary())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        # In particular, avoid formatting TimeoutExpired/OSError command
        # arguments or environment values in the normal report.
        message = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print(f"[FAIL] {message}", file=sys.stderr)
        sys.exit(1)
