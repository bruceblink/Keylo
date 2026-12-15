"""Offline acceptance of a published, aggregate K0 wire experiment.

Evidence is a diagnostic, not proof of production cancellation or latency.
The caller must independently associate the source and runner with a trusted
execution (e.g. the exact GitHub Actions run and artifact digest).
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

from check_k0_runtime_baseline import IMAGES, verify_valid_disconnect_trials
from check_k0_pg_cancel_wire import delta, verify_wire_trial
from check_k0_auth_cancel_observation import verify_lifecycle
from check_k0_login_relay_diagnostic import number, verify_response, valid_response, EXPECTED

BASE = "55b7ea758d1892a84533fc4485d16e11a7ebec2f"
TREE = "8d4301be316a1826c6a351708c0b8c8b1deafea6"
LOCK = "a863d3f0c36427eaff4736e25ef3e8413148becc77fb40a299779e0d0d77a6eb"
CONTROL = {"forwarded":{"startup":1,"cancel":1,"invalid":0,"relay_error":0},
           "server_sqlstate":"57014","cleared_while_lock_held":True,"connection_reusable":True}


def verify_heartbeat(report, count):
    expected = ["all_trials"]
    for i in range(1, count+1):
        expected.extend(f"trial_{i}_{suffix}" for suffix in (
            "disconnect_observation", "recovery_login_http", "recovery_login_observation"))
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
    rows = report["windows"]
    if [r["window"] for r in rows] != expected:
        raise RuntimeError("incomplete or unordered heartbeat windows")
    for row in rows:
        cnt, disturbed = row["intersecting_intervals"], row["disturbed_intervals"]
        gap, overlap, elapsed = (row[key] for key in (
            "max_interval_ms", "max_disturbed_overlap_ms", "elapsed_ms"))
        if (type(cnt) is not int or not 1 <= cnt < report["samples"]
                or type(disturbed) is not int or not 0 <= disturbed <= cnt
                or not all(number(v) for v in (gap, overlap, elapsed)) or elapsed <= 0
                or elapsed > cnt*gap + .001*(cnt+1)
                or overlap > min(gap, elapsed)
                or row["timing_disturbed"] is not bool(disturbed)
                or (disturbed and (gap < 250 or overlap <= 0)) or (not disturbed and (overlap or gap > 250))):
            raise RuntimeError("inconsistent heartbeat intervals")
    for idx in range(1, len(rows), 3):
        hold, http, observation = rows[idx:idx+3]
        if (hold["elapsed_ms"] < 1000 or http["elapsed_ms"] > observation["elapsed_ms"]
                or any(r["elapsed_ms"] > rows[0]["elapsed_ms"] for r in (hold,http,observation))):
            raise RuntimeError("inconsistent heartbeat window duration")
    return not rows[0]["timing_disturbed"] and all(not row["timing_disturbed"] for row in rows[1:])


def verify(result, scripts):
    if (result["kind"] != "disposable_auth_cancel_wire_observation"
            or result["schema_version"] != 1 or result["fixture_cleanup_confirmed"] is not True
            or result["observation_base_sha"] != BASE or result["source_tree_sha"] != TREE
            or result["database_migrations"] != 46 or result["database_pool_size"] != 1
            or result["session_policy"] != "multi_session" or result["images"] != IMAGES
            or result["cargo_lock_sha256"] != LOCK
            or not result["rustc"].startswith("rustc 1.100.1 ")):
        raise RuntimeError("wrong or incomplete cancellation evidence")
    for key, path in {
        "runner_sha256":"check_k0_runtime_baseline.py",
        "wire_helper_sha256":"check_k0_pg_cancel_wire.py",
        "heartbeat_helper_sha256":"check_k0_heartbeat.py",
        "patch_sha256":"k0_auth_cancel_observation.patch",
        "helper_sha256":"check_k0_auth_cancel_observation.py",
    }.items():
        if result[key] != hashlib.sha256((scripts/path).read_bytes()).hexdigest():
            raise RuntimeError(f"cancellation evidence provenance mismatch: {key}")
    for key, length in (("keylo_sha",40),("runtime_binary_sha256",64),("cargo_lock_sha256",64)):
        if not re.fullmatch(r"[0-9a-f]{%d}" % length, result[key]):
            raise RuntimeError("invalid evidence digest")
    if result["wire_control_before"] != CONTROL or result["wire_control_after"] != CONTROL:
        raise RuntimeError("cancellation positive control missing or failed")
    totals = delta(dict(startup=0,cancel=0,invalid=0,relay_error=0), result["wire_totals"])
    trials = result["trials"]
    verify_valid_disconnect_trials(trials)
    clean = verify_heartbeat(result["heartbeat"], 6)
    baseline_matches = True
    observed_cancel = 0
    for i, trial in enumerate(trials, 1):
        wire = trial["wire_observation"]
        verify_wire_trial(wire)
        observed_cancel += wire["after_readiness"]["cancel"]
        lifecycle = trial["handler_lifecycle"]
        if lifecycle != verify_lifecycle(trial["stage"], lifecycle["markers_before_lock_release"],
                                        lifecycle["markers_after_lock_release"], lifecycle["positive_control_markers"]):
            raise RuntimeError("handler lifecycle evidence inconsistent")
        control = trial["normal_login_diagnostic"]
        verify_response(control)
        marker_times = [m["observed_ms"] for m in control["markers"]]
        if (not all(number(v) for v in marker_times) or marker_times != sorted(marker_times)):
            raise RuntimeError("invalid lifecycle sample times")
        if (not valid_response(control, True)
                or [m["marker"] for m in control["markers"]] != EXPECTED
                or control["state_counts"] != trial["state_after_positive_control"]
                or type(control["samples"]) is not int or control["samples"] < 1
                or not all(number(control[k]) for k in ("max_sample_gap_ms","process_cpu_ms"))):
            raise RuntimeError("recovery login evidence inconsistent")
        expected = dict(sessions=0, token_rows=0, active_pairs=0, success_audits=0 if i <= 3 else 1)
        baseline_matches &= trial["state_after_disconnect_release"] == expected
    if totals["cancel"] < 2+observed_cancel or totals["startup"] < 3:
        raise RuntimeError("global wire totals cannot account for observed trials and controls")
    return {"complete": True, "clean_timing": clean, "baseline_state_matched": baseline_matches,
            "trials":len(trials), "observed_app_window_cancels":observed_cancel,
            "fixture_cleanup_confirmed":True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    report = verify(json.loads(args.evidence.read_text()), Path(__file__).parent)
    print(json.dumps(report, sort_keys=True))
    if not report["clean_timing"] or not report["baseline_state_matched"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
