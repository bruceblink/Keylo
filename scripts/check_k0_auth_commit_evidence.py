"""Offline acceptance of the actual auth COMMIT aggregate, not production proof.

Supply the original artifact digest from the trusted run, plus the exact scripts
checkout corresponding to that run. This is intentionally separate from the
runtime experiment and does not execute SQL or access services.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re

from check_k0_auth_commit_ack import verify_trials
from check_k0_runtime_baseline import IMAGES
from check_k0_pg_cancel_wire import delta
from check_k0_wire_evidence import BASE, TREE, LOCK

PROVENANCE = {
    "runner_sha256": "check_k0_runtime_baseline.py",
    "helper_sha256": "check_k0_auth_commit_ack.py",
    "heartbeat_helper_sha256": "check_k0_heartbeat.py",
    "patch_sha256": "k0_auth_cancel_observation.patch",
}


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def verify_heartbeat(report, trials):
    if (report["schema_version"] != 1 or report["target_interval_ms"] != 20
            or report["disturbed_interval_ms"] != 250
            or type(report["samples"]) is not int or not 2 <= report["samples"] <= 120000
            or not number(report["heartbeat_cpu_ms"])):
        raise RuntimeError("invalid heartbeat metadata")
    app, child = report["application_affinity"], report["heartbeat_affinity"]
    if (len(app) != 4 or not child or any(type(i) is not int or i < 0 for i in app+child)
            or app != sorted(set(app)) or child != sorted(set(child))
            or report["shares_application_cpus"] is not bool(set(app) & set(child))):
        raise RuntimeError("invalid heartbeat affinity")
    expected = ["all_trials"] + [f"trial_{i}_{suffix}" for i in range(1, len(trials)+1)
                                for suffix in ("fault_http", "recovery")]
    rows = report["windows"]
    if [r["window"] for r in rows] != expected:
        raise RuntimeError("incomplete or unordered heartbeat windows")
    for row in rows:
        count, disturbed = row["intersecting_intervals"], row["disturbed_intervals"]
        gap, overlap, elapsed = (row[k] for k in
            ("max_interval_ms", "max_disturbed_overlap_ms", "elapsed_ms"))
        if (type(count) is not int or not 1 <= count < report["samples"]
                or type(disturbed) is not int or not 0 <= disturbed <= count
                or not all(number(v) for v in (gap, overlap, elapsed)) or elapsed <= 0 or gap <= 0
                or elapsed > count*gap + .001*(count+1)
                or overlap > min(gap, elapsed)
                or row["timing_disturbed"] is not bool(disturbed)
                or (disturbed and (gap < 250 or overlap <= 0))
                or (not disturbed and (overlap or gap > 250))
                or elapsed > rows[0]["elapsed_ms"]):
            raise RuntimeError("inconsistent heartbeat intervals")
    for trial, row in zip(trials, rows[1::2]):
        if trial["http_ms"] > row["elapsed_ms"] + .001:
            raise RuntimeError("HTTP duration exceeds enclosing heartbeat window")
    return all(not row["timing_disturbed"] for row in rows)


def verify(data, scripts):
    if (data["kind"] != "disposable_auth_commit_ack" or data["schema_version"] != 1
            or data["fixture_cleanup_confirmed"] is not True
            or data.get("all_controls_passed", True) is not True
            or "diagnostic" in data
            or data["observation_base_sha"] != BASE or data["source_tree_sha"] != TREE
            or data["cargo_lock_sha256"] != LOCK
            or data["database_migrations"] != 46 or data["database_pool_size"] != 1
            or data["session_policy"] != "multi_session" or data["images"] != IMAGES
            or data["postgres_version"] != "17.12" or data["redis_version"] != "8.6.2"
            or not data["rustc"].startswith("rustc 1.100.1 ")):
        raise RuntimeError("wrong or incomplete auth COMMIT evidence")
    for key, filename in PROVENANCE.items():
        if data[key] != hashlib.sha256((scripts / filename).read_bytes()).hexdigest():
            raise RuntimeError(f"auth COMMIT provenance mismatch: {key}")
    for key, size in (("keylo_sha", 40), ("runtime_binary_sha256", 64)):
        if not re.fullmatch(r"[0-9a-f]{%d}" % size, data[key]):
            raise RuntimeError("invalid auth COMMIT evidence digest")
    trials = data["trials"]
    verify_trials(trials)
    for row in trials:
        if (type(row["trial"]) is not int or type(row["wire"]["inserts"]) is not int
                or type(row["wire"]["commit_forwarded"]) is not bool
                or any(type(row[k]) is not int for k in
                       ("http_status", "readiness", "recovery_status"))
                or any(type(value) is not int or value < 0
                       for key in ("initial", "after_cut", "after_recovery")
                       for value in row[key].values())):
            raise RuntimeError("invalid aggregate count types")
    totals = delta(dict(startup=0, cancel=0, invalid=0, relay_error=0), data["wire_totals"])
    if totals["startup"] < len(trials)+1 or totals["cancel"] != 0:
        raise RuntimeError("proxy counters do not support six reconnect controls")
    clean = verify_heartbeat(data["heartbeat"], trials)
    return dict(complete=True, clean_timing=clean, baseline_state_matched=True,
                trials=len(trials), fixture_cleanup_confirmed=True,
                before_commit_zero_pairs=sum(row["after_cut"]["active_pairs"] == 0
                                             for row in trials if row["arm"] == "before_commit"),
                after_commit_one_pair=sum(row["after_cut"]["active_pairs"] == 1
                                          for row in trials if row["arm"] == "after_commit"))


def verify_raw(raw, expected_sha256, scripts):
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise RuntimeError("raw auth COMMIT evidence digest mismatch")
    return verify(json.loads(raw), scripts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--scripts", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = verify_raw(args.evidence.read_bytes(), args.expected_sha256, args.scripts)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, AttributeError):
        parser.exit(1, "Auth COMMIT evidence rejected; verify the original artifact and exact run sources.\n")
    print(json.dumps(result, sort_keys=True))
    if not result["clean_timing"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
