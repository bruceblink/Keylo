"""Replay archived A/A aggregates using only the exact measurement checkout.

The caller must separately obtain the trusted CI result SHA-256. Archived
aggregates preserve the canonical result and each arm digest after artifact
expiry; this command does not claim that original ZIP bytes are available.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def verify_archive(path, expected_sha256, scripts):
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("archive differs from independently trusted result digest")
    data = json.loads(raw)
    scripts = Path(scripts).resolve()
    calibration_hash = hashlib.sha256((scripts / "check_k0_performance_calibration.py").read_bytes()).hexdigest()
    runner_hash = hashlib.sha256((scripts / "check_k0_runtime_baseline.py").read_bytes()).hexdigest()
    if (data["calibration_script_sha256"] != calibration_hash
            or data["provenance"]["runner_sha256"] != runner_hash):
        raise ValueError("archive does not match exact measurement scripts")
    # Use the original evaluation logic in a separate interpreter, not the
    # newer scripts adjacent to this verifier. Keep the trusted bytes on stdin.
    program = """
import hashlib,json,sys
from pathlib import Path
scripts=Path(sys.argv[1])
sys.path.insert(0,str(scripts))
import check_k0_performance_calibration as c
raw=sys.stdin.read()
data=json.loads(raw)
runner=hashlib.sha256(Path(c.baseline.__file__).read_bytes()).hexdigest()
if runner!=sys.argv[2] or hashlib.sha256(Path(c.__file__).read_bytes()).hexdigest()!=sys.argv[3]:
    raise ValueError("loaded scripts differ")
result=c.evaluate(data["arms"],runner)
if result!=data:
    raise ValueError("archived result replay mismatch")
print(json.dumps({"evidence_complete":True,
                  "fixture_runs":result["fixture_runs"],
                  "paired_trials":result["paired_trials"],
                  "measured_workload_requests":result["measured_workload_requests"],
                  "within_proposed_noise_budget":result["within_proposed_noise_budget"],
                  "thresholds_approved":False,"production_slo":False,
                  "summary":result["summary"]},sort_keys=True))
"""
    process = subprocess.run([sys.executable, "-I", "-c", program, str(scripts), runner_hash,
                              calibration_hash], input=raw, capture_output=True, timeout=60)
    if process.returncode:
        raise ValueError("exact archived calibration replay failed")
    return json.loads(process.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--scripts", required=True, type=Path)
    args = parser.parse_args()
    result = verify_archive(args.archive, args.expected_sha256, args.scripts)
    print(json.dumps(result, sort_keys=True, indent=2))
    if not result["within_proposed_noise_budget"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
