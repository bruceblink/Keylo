#!/usr/bin/env python3
"""Verify that the K1.1 baseline runner executed every frozen vector once."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Iterable

RATE_IDS = tuple(f"RATE-{index:02d}" for index in range(1, 10))
LOCK_IDS = tuple(f"LOCK-{index:02d}" for index in range(1, 9))
OAUTH_IDS = tuple(f"OAUTH-{index:02d}" for index in range(1, 9))
ALL_IDS = frozenset((*RATE_IDS, *LOCK_IDS, *OAUTH_IDS))

_INTEGRATION_START = re.compile(
    r"^test (?P<name>(?:rate|lock)\d{2}_[A-Za-z0-9_]+) \.\.\..*$"
)
_OAUTH_START = re.compile(
    r"^test (?P<name>(?:(?:state::tests)|(?:routes::oauth::authorization_url_tests))"
    r"::k1_oauth\d{2}_[A-Za-z0-9_]+) \.\.\..*$"
)
_RESULT = re.compile(
    r"^test result: ok\. (?P<passed>\d+) passed; (?P<failed>\d+) failed; "
    r"(?P<ignored>\d+) ignored; \d+ measured; \d+ filtered out; finished in .+$"
)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _lines(text: str) -> list[str]:
    return [_ANSI.sub("", line).rstrip("\r") for line in text.splitlines()]


def _vector_id(test_name: str) -> str:
    match = re.fullmatch(r"(rate|lock)(\d{2})_[A-Za-z0-9_]+", test_name)
    if not match:
        raise ValueError(f"unknown integration test name: {test_name}")
    return f"{match.group(1).upper()}-{match.group(2)}"


def _require_one_successful_result(lines: Iterable[str], expected_passed: int) -> None:
    results = [_RESULT.match(line) for line in lines if line.startswith("test result:")]
    if len(results) != 1:
        raise ValueError(f"expected one test result line, found {len(results)}")
    result = results[0]
    assert result is not None
    if (
        int(result["passed"]) != expected_passed
        or int(result["failed"]) != 0
        or int(result["ignored"]) != 0
    ):
        raise ValueError(
            "unexpected test result: "
            f"passed={result['passed']} failed={result['failed']} "
            f"ignored={result['ignored']}"
        )


def parse_integration_log(text: str) -> dict[str, object]:
    """Validate the 17 rate/lock test names and their one successful batch."""
    lines = _lines(text)
    names = [match["name"] for line in lines if (match := _INTEGRATION_START.match(line))]
    if len(names) != 17:
        raise ValueError(f"expected 17 integration test starts, found {len(names)}")
    vector_ids = [_vector_id(name) for name in names]
    expected = frozenset((*RATE_IDS, *LOCK_IDS))
    if len(set(vector_ids)) != len(vector_ids):
        raise ValueError("duplicate integration vector test")
    observed = frozenset(vector_ids)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        raise ValueError(f"integration vector mismatch: missing={missing} extra={extra}")
    _require_one_successful_result(lines, 17)
    return {"tests": len(names), "vector_ids": sorted(vector_ids)}


_OAUTH_TEST_NAMES = {
    f"OAUTH-{index:02d}": name
    for index, name in enumerate(
        (
            "state::tests::k1_oauth01_redis_insert_consume_baseline",
            "state::tests::k1_oauth02_redis_expiry_boundary_baseline",
            "state::tests::k1_oauth03_redis_proof_replay_baseline",
            "state::tests::k1_oauth04_redis_context_replay_baseline",
            "routes::oauth::authorization_url_tests::k1_oauth05_redis_structural_query_baseline",
            "state::tests::k1_oauth06_redis_concurrent_consume_baseline",
            "state::tests::k1_oauth07_redis_commit_ack_loss_baseline",
            "state::tests::k1_oauth08_redis_incompatible_record_baseline",
        ),
        start=1,
    )
}


def parse_oauth_log(text: str, expected_id: str) -> dict[str, object]:
    """Validate one exact OAuth filter output and its successful result."""
    if expected_id not in OAUTH_IDS:
        raise ValueError(f"unknown OAuth vector id: {expected_id}")
    lines = _lines(text)
    names = [match["name"] for line in lines if (match := _OAUTH_START.match(line))]
    expected_name = _OAUTH_TEST_NAMES[expected_id]
    if names != [expected_name]:
        raise ValueError(
            f"{expected_id}: expected one test {expected_name!r}, found {names!r}"
        )
    _require_one_successful_result(lines, 1)
    return {"tests": 1, "vector_ids": [expected_id]}


def _oauth_arguments(values: list[str]) -> dict[str, Path]:
    parsed: dict[str, Path] = {}
    for value in values:
        vector_id, separator, path = value.partition("=")
        if not separator or vector_id in parsed:
            raise ValueError(f"invalid or duplicate --oauth-log value: {value}")
        parsed[vector_id] = Path(path)
    if set(parsed) != set(OAUTH_IDS):
        raise ValueError(
            "OAuth log set mismatch: "
            f"missing={sorted(set(OAUTH_IDS) - set(parsed))} "
            f"extra={sorted(set(parsed) - set(OAUTH_IDS))}"
        )
    return parsed


def verify_files(integration_log: Path, oauth_logs: dict[str, Path]) -> dict[str, object]:
    integration = parse_integration_log(integration_log.read_text(encoding="utf-8"))
    oauth = {
        vector_id: parse_oauth_log(path.read_text(encoding="utf-8"), vector_id)
        for vector_id, path in sorted(oauth_logs.items())
    }
    observed = frozenset(integration["vector_ids"]) | frozenset(
        vector_id for item in oauth.values() for vector_id in item["vector_ids"]
    )
    if observed != ALL_IDS:
        raise ValueError(f"complete vector set mismatch: {sorted(observed)}")
    return {
        "executed_legacy_vectors": len(observed),
        "integration_tests": integration["tests"],
        "oauth_tests": sum(item["tests"] for item in oauth.values()),
        "vector_ids": sorted(observed),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--integration-log", required=True, type=Path)
    parser.add_argument(
        "--oauth-log",
        action="append",
        default=[],
        metavar="VECTOR_ID=PATH",
        help="one exact OAuth log; repeat for OAUTH-01 through OAUTH-08",
    )
    args = parser.parse_args()
    result = verify_files(args.integration_log, _oauth_arguments(args.oauth_log))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
