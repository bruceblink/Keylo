"""Prospective K0 A/A holdout on the new locked main baseline.

Original failed ratio-only calibrations remain immutable. This independent
holdout tests a *proposed* absolute noise budget for the short rejection path,
not a product SLO or approved optimization threshold.
"""
import argparse
import hashlib
import json
import statistics
import subprocess
import sys
from pathlib import Path

import check_k0_runtime_baseline as baseline
import check_k0_performance_calibration as calibration

BASE = "43b96131ae185ec8b3124c9529afe6575217e568"
ORDER = calibration.ORDER
ABS_MEDIAN_MS = 5.0
ABS_WORST_MS = 20.0
UNKNOWN = "login_unknown_p95"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical_digest(value):
    return hashlib.sha256((json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()).hexdigest()


def evaluate(arms, runner_hash):
    require = calibration.require
    require([(arm["block"], arm["label"]) for arm in arms] ==
            [(block, label) for block, order in enumerate(ORDER, 1) for label in order],
            "incomplete holdout arm order")
    reference, pairs = None, []
    for first, second in zip(arms[::2], arms[1::2]):
        for arm in (first, second):
            result = arm["result"]
            require("profile" not in result and "kind" not in result, "holdout must use standard mixed workload")
            provenance = calibration.validate_arm(result, runner_hash, expected_sha=BASE)
            require(canonical_digest(result) == arm["raw_sha256"], "holdout arm digest mismatch")
            if reference is None:
                reference = provenance
            require(provenance == reference, "holdout fixture provenance mismatch")
        a, b = (first, second) if first["label"] == "A" else (second, first)
        for ta, tb in zip(a["result"]["trials"], b["result"]["trials"]):
            va, vb = calibration.measurements(ta), calibration.measurements(tb)
            ratios = {key: max(vb[key] / va[key], va[key] / vb[key]) for key in calibration.LIMITS}
            pairs.append({"block": a["block"], "seed": ta["seed"], "order": ORDER[a["block"] - 1],
                          "a": va, "b": vb, "b_over_a": {key: vb[key] / va[key] for key in ratios},
                          "symmetric_ratio": ratios, "unknown_p95_absolute_difference_ms": abs(vb[UNKNOWN] - va[UNKNOWN])})
    summary = {}
    for key, limit in calibration.LIMITS.items():
        ratios = [p["symmetric_ratio"][key] for p in pairs]
        median, worst = statistics.median(ratios), max(ratios)
        original_pass = median <= limit and worst <= calibration.WORST_PAIR_LIMIT
        summary[key] = {"median_symmetric_ratio": median, "worst_symmetric_ratio": worst,
                        "original_median_limit": limit, "original_worst_pair_limit": calibration.WORST_PAIR_LIMIT,
                        "within_original_ratio_budget": original_pass}
        if key == UNKNOWN:
            diffs = [p["unknown_p95_absolute_difference_ms"] for p in pairs]
            med_ms, worst_ms = statistics.median(diffs), max(diffs)
            summary[key].update(median_absolute_difference_ms=med_ms, worst_absolute_difference_ms=worst_ms,
                                proposed_median_limit_ms=ABS_MEDIAN_MS, proposed_worst_pair_limit_ms=ABS_WORST_MS,
                                within_proposed_holdout_budget=med_ms <= ABS_MEDIAN_MS and worst_ms <= ABS_WORST_MS)
        else:
            summary[key]["within_proposed_holdout_budget"] = original_pass
    return {"schema_version": 1, "kind": "disposable_new_main_aa_holdout",
            "holdout_script_sha256": sha(__file__),
            "calibration_script_sha256": sha(calibration.__file__),
            "provenance": reference, "arms": arms, "pairs": pairs, "fixture_runs": len(arms),
            "paired_trials": len(pairs), "measured_workload_requests": len(pairs) * 200, "summary": summary,
            "within_original_ratio_budget": all(v["within_original_ratio_budget"] for v in summary.values()),
            "within_proposed_holdout_budget": all(v["within_proposed_holdout_budget"] for v in summary.values()),
            "thresholds_approved": False, "production_slo": False,
            "scope": ["New locked main, identical mixed load and fixture controls in both arms.",
                      "Only the new holdout proposal uses absolute unknown-login p95 differences.",
                      "Original ratio budget reported independently; previous failures remain valid.",
                      "Proposed noise limits are not optimization noninferiority thresholds or capacity guarantees."]}


def verify(directory, expected_sha256):
    path = Path(directory)
    raw = (path / "result.json").read_bytes()
    calibration.require(hashlib.sha256(raw).hexdigest() == expected_sha256,
                        "holdout digest differs from trusted CI log")
    data = json.loads(raw)
    arms, files = [], {"result.json"}
    for block, order in enumerate(ORDER, 1):
        for label in order:
            name = f"block-{block}-{label}.json"
            files.add(name)
            arm = (path / name).read_bytes()
            arms.append({"block": block, "label": label, "raw_sha256": hashlib.sha256(arm).hexdigest(),
                         "result": json.loads(arm)})
    calibration.require({p.name for p in path.glob("*.json")} == files, "unexpected holdout evidence files")
    replay = evaluate(arms, sha(baseline.__file__))
    calibration.require(data == replay, "holdout replay disagrees with raw results")
    return {"evidence_complete": True, "paired_trials": data["paired_trials"], "summary": data["summary"],
            "within_original_ratio_budget": data["within_original_ratio_budget"],
            "within_proposed_holdout_budget": data["within_proposed_holdout_budget"],
            "thresholds_approved": False, "production_slo": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--confirm-disposable-local-docker", action="store_true", required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    runner = Path(baseline.__file__).resolve()
    runner_hash, arms = sha(runner), []
    for block, order in enumerate(ORDER, 1):
        for label in order:
            path = args.output_dir / f"block-{block}-{label}.json"
            print(f"Running new-main holdout block {block} arm {label}", flush=True)
            completed = subprocess.run([sys.executable, str(runner), "--source", str(args.source.resolve()),
                                        "--expected-sha", BASE, "--fixture-startup-timeout", "300",
                                        "--confirm-disposable-local-docker", "--output", str(path)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            calibration.require(completed.returncode == 0, "holdout fixture failed; no acceptance claim")
            raw = path.read_bytes()
            data = json.loads(raw)
            calibration.validate_arm(data, runner_hash, expected_sha=BASE)
            arms.append({"block": block, "label": label, "raw_sha256": hashlib.sha256(raw).hexdigest(),
                         "result": data})
    result = evaluate(arms, runner_hash)
    baseline.publish(args.output_dir / "result.json", result)
    print(json.dumps(result["summary"], sort_keys=True), flush=True)
    if not result["within_proposed_holdout_budget"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
