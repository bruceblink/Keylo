#!/usr/bin/env python3
"""Audit K1.1 dynamic security-state dependency boundaries without backend access."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Mapping

ROOT = Path(__file__).resolve().parent.parent

DIRECT_REDIS = re.compile(
    r"(?:redis::|get_multiplexed_async_connection|redis_client\b)"
)
SECURITY_CALL = re.compile(
    r"(?:allow_auth_request(?:_pair)?|is_login_locked|record_login_failure|"
    r"clear_login_failures|store_oauth_transaction|consume_oauth_transaction|"
    r"oauth_state_store)"
)
POSTGRES_ADAPTER = re.compile(r"\bPostgresSecurityStateStore\b")

REDIS_OWNERS = frozenset(
    {
        "src/config.rs",
        "src/main.rs",
        "src/startup.rs",
        "src/state.rs",
        "src/handlers/common.rs",
        "src/handlers/setup.rs",
        "src/routes/oauth.rs",
    }
)
SECURITY_CALLERS = frozenset(
    {
        "src/db/security_state.rs",
        "src/state.rs",
        "src/handlers/auth.rs",
        "src/handlers/email.rs",
        "src/handlers/oidc.rs",
        "src/handlers/password_reset.rs",
        "src/handlers/service.rs",
        "src/routes/authorization.rs",
        "src/routes/mfa.rs",
        "src/routes/oauth.rs",
    }
)
TIMEOUT_CONTRACT = {
    "src/db/security_state.rs": {
        "SECURITY_ACQUIRE_TIMEOUT": r"const\s+SECURITY_ACQUIRE_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(1\)",
        "SECURITY_STATEMENT_TIMEOUT": r"const\s+SECURITY_STATEMENT_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(3\)",
        "SECURITY_LOCK_TIMEOUT": r"const\s+SECURITY_LOCK_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(1\)",
    },
    "src/state.rs": {
        "REDIS_LOGIN_LOCKOUT_TIMEOUT": r"const\s+REDIS_LOGIN_LOCKOUT_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(3\)",
        "REDIS_OAUTH_STATE_TIMEOUT": r"const\s+REDIS_OAUTH_STATE_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(3\)",
        "REDIS_RATE_LIMIT_TIMEOUT": r"const\s+REDIS_RATE_LIMIT_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(3\)",
    },
    "src/handlers/common.rs": {
        "READINESS_PROBE_TIMEOUT": r"const\s+READINESS_PROBE_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(2\)",
    },
    "src/handlers/setup.rs": {
        "REDIS_PROBE_TIMEOUT": r"const\s+REDIS_PROBE_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(2\)",
        "DATABASE_CONNECTION_TIMEOUT": r"const\s+DATABASE_CONNECTION_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(5\)",
    },
    "src/db/mod.rs": {
        "DATABASE_CONNECT_TIMEOUT": r"const\s+DATABASE_CONNECT_TIMEOUT\s*:\s*Duration\s*=\s*Duration::from_secs\(5\)",
    },
    "src/startup.rs": {
        "STARTUP_RETRY_ATTEMPTS": r"const\s+STARTUP_RETRY_ATTEMPTS\s*:\s*u32\s*=\s*30",
        "STARTUP_RETRY_DELAY": r"const\s+STARTUP_RETRY_DELAY\s*:\s*Duration\s*=\s*Duration::from_secs\(1\)",
    },
}


def tracked_files(root: Path = ROOT) -> list[str]:
    """Read the tracked file set so ignored local artifacts cannot affect the audit."""
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    return [item.decode("utf-8") for item in result.stdout.split(b"\0") if item]


def read_files(root: Path, paths: list[str]) -> dict[str, str]:
    readable: dict[str, str] = {}
    for path in paths:
        try:
            readable[path] = (root / path).read_text(encoding="utf-8")
        except UnicodeDecodeError:
            # Binary fixtures are tracked evidence, not source dependency inputs.
            continue
    return readable


def matching_paths(files: Mapping[str, str], pattern: re.Pattern[str]) -> dict[str, list[int]]:
    matches: dict[str, list[int]] = {}
    for path, content in files.items():
        lines = [number for number, line in enumerate(content.splitlines(), 1) if pattern.search(line)]
        if lines:
            matches[path] = lines
    return matches


def source_timeout_check(files: Mapping[str, str]) -> dict[str, dict[str, bool]]:
    observed: dict[str, dict[str, bool]] = {}
    for path, expectations in TIMEOUT_CONTRACT.items():
        content = files.get(path, "")
        observed[path] = {
            name: re.search(pattern, content) is not None
            for name, pattern in expectations.items()
        }
    return observed


def audit(files: Mapping[str, str]) -> dict[str, object]:
    """Validate ownership and timeout invariants for the active source tree."""
    source_files = {path: content for path, content in files.items() if path.startswith("src/")}
    redis_matches = matching_paths(source_files, DIRECT_REDIS)
    security_matches = matching_paths(source_files, SECURITY_CALL)
    adapter_matches = matching_paths(source_files, POSTGRES_ADAPTER)

    unexpected_redis = sorted(set(redis_matches) - REDIS_OWNERS)
    unexpected_security = sorted(set(security_matches) - SECURITY_CALLERS)
    runtime_adapter_leaks = sorted(
        path
        for path in adapter_matches
        if path not in {"src/db/security_state.rs", "src/bin/k1_security_state_probe.rs"}
    )
    timeout_contract = source_timeout_check(files)
    missing_timeouts = sorted(
        f"{path}:{name}"
        for path, values in timeout_contract.items()
        for name, present in values.items()
        if not present
    )

    if unexpected_redis:
        raise ValueError(f"unexpected Redis ownership: {unexpected_redis}")
    if unexpected_security:
        raise ValueError(f"unexpected security-state caller: {unexpected_security}")
    if runtime_adapter_leaks:
        raise ValueError(f"PostgreSQL candidate adapter leaked into runtime: {runtime_adapter_leaks}")
    if missing_timeouts:
        raise ValueError(f"timeout contract drift: {missing_timeouts}")

    return {
        "tracked_source_files": len(source_files),
        "redis_owner_files": sorted(redis_matches),
        "security_call_files": sorted(security_matches),
        "postgres_adapter_files": sorted(adapter_matches),
        "timeout_contract": timeout_contract,
        "postgres_runtime_enabled": False,
        "permission_evidence": False,
        "passed": True,
    }


def audit_repository(root: Path = ROOT) -> dict[str, object]:
    paths = tracked_files(root)
    return audit(read_files(root, paths))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    print(json.dumps(audit_repository(args.root), ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
