#!/usr/bin/env python3
"""Run actual maintenance CLI acceptance against fresh synthetic databases."""
import argparse
import os
import subprocess
import sys

from check_oauth_acceptance import parse_local_database_url, build_test_binary, run_acceptance

TARGET = "oauth_provider_migration_test"
CASES = (
    "unix::native_migration_is_atomic_verified_and_idempotent",
    "unix::native_empty_migration_explicitly_seals_policy",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable-server", action="store_true", required=True)
    parser.parse_args()
    parsed = parse_local_database_url(os.environ.get("TEST_DATABASE_URL", ""))
    binary = build_test_binary(test_target=TARGET)
    for case in CASES:
        run_acceptance(parsed, binary, test_names=(case,))
    print(f"[PASS] {len(CASES)}/{len(CASES)} provider maintenance CLI acceptance cases.", flush=True)
    run_acceptance(parsed, binary,
                   test_names=("unix::native_rotation_is_atomic_authenticated_and_idempotent",))
    print("[PASS] 1/1 provider rotation acceptance case.", flush=True)
    run_acceptance(parsed, binary,
                   test_names=("unix::native_encrypted_backup_restores_across_rotation",),
                   restore_snapshots=True)
    print("[PASS] 1/1 encrypted backup/restore acceptance case.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        message = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print(f"[FAIL] {message}", file=sys.stderr)
        sys.exit(1)
