"""Compare matched frozen workloads with and without measured successful login.

This is a diagnostic, not an acceptance or optimization threshold.
"""
import argparse
import hashlib
import json
from decimal import Decimal
import re
import statistics
import subprocess
import sys
from pathlib import Path

import check_k0_runtime_baseline as baseline
import check_k0_performance_calibration as calibration

ORDER = ("AB", "BA", "BA", "AB")
PROFILES = {"A": "mixed", "B": "without_measured_success"}
COUNTS = {
    "mixed": calibration.COUNTS,
    "without_measured_success": {"all": 100, "login_unknown": 20, "readyz": 50, "jwks": 30},
}


def profile_jobs(jobs, profile):
    calibration.require(profile in COUNTS, "unknown diagnostic workload profile")
    calibration.require(len(jobs) == 100 and
                        {kind: sum(j[0] == kind for j in jobs) for kind in
                         ("login_ok", "login_unknown", "readyz", "jwks")} ==
                        {"login_ok": 20, "login_unknown": 20, "readyz": 30, "jwks": 30},
                        "unexpected frozen workload")
    return [("readyz", None, 200) if profile == "without_measured_success" and job[0] == "login_ok"
            else job for job in jobs]


def digest(value):
    return hashlib.sha256((json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()).hexdigest()


def rounded_throughput_consistent(count, elapsed_seconds, throughput_rps):
    """Check existence of a common true duration/rate within published rounding."""
    if type(count) is not int or count <= 0 or not (
            calibration.positive(elapsed_seconds) and calibration.positive(throughput_rps)):
        return False
    elapsed = Decimal(str(elapsed_seconds))
    rate = Decimal(str(throughput_rps))
    # metrics() independently rounds duration to 4 and rate to 3 places.
    # The enclosure is inclusive at ties and is not a performance tolerance.
    duration_half_step = Decimal("0.00005")
    rate_half_step = Decimal("0.0005")
    elapsed_low, elapsed_high = max(Decimal(0), elapsed - duration_half_step), elapsed + duration_half_step
    rate_low, rate_high = max(Decimal(0), rate - rate_half_step), rate + rate_half_step
    return elapsed_low * rate_low <= Decimal(count) <= elapsed_high * rate_high


def validate_profile(result, profile, runner_hash):
    require = calibration.require
    require(result["kind"] == "disposable_unknown_login_profile" and result["profile"] == profile,
            "measurement profile mismatch")
    # Reuse the original metadata/control validation without inventing a
    # login_ok latency for the arm in which successful login is absent.
    require(result["schema_version"] == 1 and "observation" not in result
            and result["keylo_sha"] == calibration.BASE and result["runner_sha256"] == runner_hash,
            "source or runner mismatch")
    require(re.fullmatch("[0-9a-f]{64}", result["runtime_binary_sha256"]), "invalid binary digest")
    require(result["images"] == baseline.IMAGES and result["concurrency"] == 4
            and result["database_pool_size"] == 10 and result["fixture_cleanup_confirmed"] is True,
            "fixture controls or configuration mismatch")
    require(result["lock_probe"]["blocking_observed"] is True
            and result["lock_probe"]["http_status"] == 401, "lock control failed")
    checks = result["security_checks"]
    require(checks["lock_threshold"] == 5 and checks["malformed_counter"] == "denied_then_recovered"
            and checks["redis_outage_requests"] == checks["redis_outage_denied"] == 5
            and checks["redis_recovery"] is True, "Redis controls failed")
    require([trial["seed"] for trial in result["trials"]] == list(baseline.SEEDS), "seed mismatch")
    for trial in result["trials"]:
        require(trial["count"] == 100 and trial["http_status"] == {"200": 80, "401": 20},
                "HTTP outcomes mismatch")
        require(calibration.positive(trial["throughput_rps"]) and calibration.positive(trial["elapsed_seconds"]),
                "invalid throughput")
        require(rounded_throughput_consistent(trial["count"], trial["elapsed_seconds"], trial["throughput_rps"]),
                "throughput inconsistent with published rounding intervals")
        require(("login_ok" in trial) == (profile == "mixed"), "unexpected successful-login measurements")
        for key, count in COUNTS[profile].items():
            group = trial[key]
            values = [group[p] for p in ("p50_ms", "p95_ms", "p99_ms")]
            require(group["count"] == count and all(calibration.positive(v) for v in values)
                    and values == sorted(values), "invalid latency summary")
        samples = trial["unknown_login_samples_ms"]
        require(len(samples) == 20 and all(calibration.positive(value) for value in samples),
                "incomplete unknown login observations")
        require(all(baseline.percentile(samples, p) == trial["login_unknown"][key]
                    for p, key in ((.5, "p50_ms"), (.95, "p95_ms"), (.99, "p99_ms"))),
                "unknown-login percentiles do not replay")
        n, p, m = (trial[key] for key in ("lock_wait_sample_count", "lock_wait_positive_samples",
                                         "lock_wait_max_backends"))
        require(all(type(v) is int for v in (n, p, m)) and 0 <= p <= n and m >= 0
                and (p == 0) == (m == 0), "invalid lock samples")
    return {key: result[key] for key in calibration.PROVENANCE}


def evaluate(arms, runner_hash):
    require = calibration.require
    require([(x["block"], x["label"]) for x in arms] ==
            [(i, label) for i, order in enumerate(ORDER, 1) for label in order],
            "incomplete diagnostic arm order")
    reference, pairs = None, []
    for first, second in zip(arms[::2], arms[1::2]):
        for arm in (first, second):
            provenance = validate_profile(arm["result"], PROFILES[arm["label"]], runner_hash)
            require(arm["raw_sha256"] == digest(arm["result"]), "arm digest mismatch")
            if reference is None:
                reference = provenance
            require(provenance == reference, "arm provenance mismatch")
        a, b = (first, second) if first["label"] == "A" else (second, first)
        for ta, tb in zip(a["result"]["trials"], b["result"]["trials"]):
            ma, mb = ta["login_unknown"]["p95_ms"], tb["login_unknown"]["p95_ms"]
            pairs.append({"block": a["block"], "seed": ta["seed"], "mixed_p95_ms": ma,
                          "without_measured_success_p95_ms": mb, "mixed_minus_control_ms": ma - mb,
                          "mixed_over_control": ma / mb})
    differences = [pair["mixed_minus_control_ms"] for pair in pairs]
    ratios = [pair["mixed_over_control"] for pair in pairs]
    return {"schema_version": 1, "kind": "disposable_unknown_login_mixed_load_diagnostic",
            "diagnostic_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "provenance": reference, "arms": arms, "pairs": pairs,
            "fixture_runs": len(arms), "paired_trials": len(pairs), "measured_workload_requests": 200 * len(pairs),
            "summary": {"median_mixed_minus_control_ms": statistics.median(differences),
                        "min_mixed_minus_control_ms": min(differences), "max_mixed_minus_control_ms": max(differences),
                        "median_mixed_over_control": statistics.median(ratios),
                        "mixed_slower_pairs": sum(v > 0 for v in differences),
                        "control_slower_pairs": sum(v < 0 for v in differences),
                        "equal_pairs": sum(v == 0 for v in differences)},
            "thresholds_approved": False, "production_slo": False,
            "scope": ["Same frozen runtime, fixture controls and seed order.",
                      "Only measured 20 successful logins replaced by 20 readiness requests.",
                      "Warmup and control logins retained in both arms.",
                      "Closed-loop worker arrival rates and endpoint mix differ; no isolated bcrypt attribution.",
                      "All 20 unknown-login durations per seed retained. No pooled percentile or production claim."]}


def verify(directory, expected_sha256):
    directory = Path(directory)
    raw = (directory / "result.json").read_bytes()
    calibration.require(hashlib.sha256(raw).hexdigest() == expected_sha256,
                        "result digest does not match independent job evidence")
    data = json.loads(raw)
    arms = []
    expected_files = {"result.json"}
    for block, order in enumerate(ORDER, 1):
        for label in order:
            name = f"block-{block}-{label}.json"
            expected_files.add(name)
            arm = (directory / name).read_bytes()
            arms.append({"block": block, "label": label, "raw_sha256": hashlib.sha256(arm).hexdigest(),
                         "result": json.loads(arm)})
    calibration.require({p.name for p in directory.glob("*.json")} == expected_files,
                        "unexpected diagnostic JSON file")
    replay = evaluate(arms, hashlib.sha256(Path(baseline.__file__).read_bytes()).hexdigest())
    calibration.require(data == replay, "diagnostic aggregate differs from independent replay")
    return {"evidence_complete": True, "paired_trials": data["paired_trials"],
            "summary": data["summary"], "thresholds_approved": False, "production_slo": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--confirm-disposable-local-docker", action="store_true", required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    runner = Path(baseline.__file__).resolve()
    runner_hash = hashlib.sha256(runner.read_bytes()).hexdigest()
    arms = []
    for block, order in enumerate(ORDER, 1):
        for label in order:
            path = args.output_dir / f"block-{block}-{label}.json"
            print(f"Running profile block {block} arm {label}", flush=True)
            completed = subprocess.run([sys.executable, str(runner), "--source", str(args.source.resolve()),
                                        "--expected-sha", calibration.BASE, "--fixture-startup-timeout", "300",
                                        "--unknown-login-profile", PROFILES[label], "--confirm-disposable-local-docker",
                                        "--output", str(path)], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, check=False)
            calibration.require(completed.returncode == 0, "profile fixture failed; no diagnostic claim")
            result = json.loads(path.read_bytes())
            validate_profile(result, PROFILES[label], runner_hash)
            arms.append({"block": block, "label": label, "raw_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                         "result": result})
    data = evaluate(arms, runner_hash)
    baseline.publish(args.output_dir / "result.json", data)
    print(json.dumps(data["summary"], sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
