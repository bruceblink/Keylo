"""Offline verification against the exact measurement checkout and trusted job digest."""
import argparse
import hashlib
import json
from pathlib import Path

import check_k0_performance_calibration as calibration


def verify(directory, expected_sha256, scripts):
    directory, scripts = Path(directory), Path(scripts)
    raw = (directory / "result.json").read_bytes()
    calibration.require(hashlib.sha256(raw).hexdigest() == expected_sha256,
                        "result digest does not match independent job evidence")
    data = json.loads(raw)
    exact_calibration = hashlib.sha256(
        (scripts / "check_k0_performance_calibration.py").read_bytes()).hexdigest()
    exact_runner = hashlib.sha256((scripts / "check_k0_runtime_baseline.py").read_bytes()).hexdigest()
    calibration.require(data["calibration_script_sha256"] == exact_calibration ==
                        hashlib.sha256(Path(calibration.__file__).read_bytes()).hexdigest(),
                        "calibration script differs from measurement checkout")
    calibration.require(exact_runner ==
                        hashlib.sha256(Path(calibration.baseline.__file__).read_bytes()).hexdigest(),
                        "baseline runner differs from measurement checkout")
    arms = []
    expected_files = {"result.json"}
    for block, order in enumerate(calibration.ORDER, 1):
        for label in order:
            name = f"block-{block}-{label}.json"
            expected_files.add(name)
            arm = (directory / name).read_bytes()
            arms.append({"block": block, "label": label,
                         "raw_sha256": hashlib.sha256(arm).hexdigest(), "result": json.loads(arm)})
    calibration.require({p.name for p in directory.glob("*.json")} == expected_files,
                        "unexpected aggregate JSON file")
    recalculated = calibration.evaluate(arms, exact_runner)
    calibration.require(data == recalculated, "published aggregate differs from independent replay")
    return {"evidence_complete": True, "fixture_runs": data["fixture_runs"],
            "paired_trials": data["paired_trials"], "measured_workload_requests": data["measured_workload_requests"],
            "within_proposed_noise_budget": data["within_proposed_noise_budget"],
            "thresholds_approved": False, "production_slo": False, "summary": data["summary"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--scripts", required=True, type=Path)
    args = parser.parse_args()
    verified = verify(args.directory, args.expected_sha256, args.scripts)
    print(json.dumps(verified, sort_keys=True, indent=2))
    if not verified["within_proposed_noise_budget"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
