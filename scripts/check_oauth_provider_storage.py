#!/usr/bin/env python3
"""Run the encrypted provider upgrade test in a newly allocated loopback DB."""
import argparse
import os
import subprocess
import sys

from check_oauth_acceptance import parse_local_database_url, build_test_binary, run_acceptance

TEST = "db::oauth::provider_storage_tests::encrypted_provider_storage_upgrade_and_no_downgrade"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable-server", action="store_true", required=True)
    parser.parse_args()
    parsed = parse_local_database_url(os.environ.get("TEST_DATABASE_URL", ""))
    run_acceptance(parsed, build_test_binary(), test_names=(TEST,))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        message = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print(f"[FAIL] {message}", file=sys.stderr)
        sys.exit(1)
