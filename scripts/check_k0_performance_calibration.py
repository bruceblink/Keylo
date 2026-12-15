"""Preregistered A/A calibration on the unmodified, disposable K0 baseline."""
import argparse
import hashlib
import json
import math
import re
import statistics
import subprocess
import sys
from pathlib import Path

import check_k0_runtime_baseline as baseline

BASE = "55b7ea758d1892a84533fc4485d16e11a7ebec2f"
ORDER = ("AB", "BA", "BA", "AB")
COUNTS = {"all": 100, "login_ok": 20, "login_unknown": 20, "readyz": 30, "jwks": 30}
PROVENANCE = ("keylo_sha", "runner_sha256", "runtime_binary_sha256", "rustc",
              "docker_version", "images", "postgres_version", "redis_version",
              "database_migrations", "public_tables", "affinity_cpus", "concurrency",
              "database_pool_size")
# Proposed comparison tolerances, not production SLOs or an approved optimization gate.
# A/A noise is symmetric: max(A/B, B/A), without discarding outliers.
LIMITS = {"throughput": 1 / .90, "login_ok_p95": 1.15,
          "login_unknown_p95": 1.15, "mixed_p99": 1.25}
WORST_PAIR_LIMIT = 2.0


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def validate_arm(result, runner_hash, *, expected_sha=BASE):
    require(result["schema_version"] == 1 and "observation" not in result,
            "expected unmodified baseline")
    require(result["keylo_sha"] == expected_sha and result["runner_sha256"] == runner_hash,
            "frozen source or runner mismatch")
    require(re.fullmatch("[0-9a-f]{64}", result["runtime_binary_sha256"]), "invalid binary digest")
    require(result["images"] == baseline.IMAGES and result["concurrency"] == 4
            and result["database_pool_size"] == 10, "fixture configuration mismatch")
    require(result["fixture_cleanup_confirmed"] is True, "fixture cleanup incomplete")
    require(all(key in result for key in PROVENANCE), "missing provenance")
    security = result["security_checks"]
    require(security["lock_threshold"] == 5 and security["malformed_counter"] == "denied_then_recovered"
            and security["redis_outage_requests"] == security["redis_outage_denied"] == 5
            and security["redis_recovery"] is True, "fixture controls failed")
    require(result["lock_probe"]["blocking_observed"] is True
            and result["lock_probe"]["http_status"] == 401, "lock control failed")
    require([trial["seed"] for trial in result["trials"]] == list(baseline.SEEDS), "seed sequence mismatch")
    for trial in result["trials"]:
        require(trial["count"] == 100 and trial["http_status"] == {"200": 80, "401": 20},
                "request count or HTTP status mismatch")
        require(positive(trial["throughput_rps"]) and positive(trial["elapsed_seconds"]),
                "invalid throughput")
        require(math.isclose(trial["throughput_rps"], 100 / trial["elapsed_seconds"], rel_tol=.001),
                "throughput inconsistent with elapsed duration")
        for name, count in COUNTS.items():
            group = trial[name]
            values = [group[p] for p in ("p50_ms", "p95_ms", "p99_ms")]
            require(group["count"] == count and all(positive(v) for v in values)
                    and values == sorted(values), "invalid latency summary")
        n, p, m = (trial[key] for key in ("lock_wait_sample_count", "lock_wait_positive_samples",
                                         "lock_wait_max_backends"))
        require(all(type(v) is int for v in (n, p, m)) and 0 <= p <= n and m >= 0
                and (p == 0) == (m == 0), "invalid lock samples")
    return {key: result[key] for key in PROVENANCE}


def measurements(trial):
    return {"throughput": trial["throughput_rps"], "login_ok_p95": trial["login_ok"]["p95_ms"],
            "login_unknown_p95": trial["login_unknown"]["p95_ms"], "mixed_p99": trial["all"]["p99_ms"]}


def evaluate(arms, runner_hash):
    expected = [(block, label) for block, order in enumerate(ORDER, 1) for label in order]
    require([(arm["block"], arm["label"]) for arm in arms] == expected, "incomplete or incorrect arm order")
    reference = None
    pairs = []
    for first, second in zip(arms[::2], arms[1::2]):
        for arm in (first, second):
            result = arm["result"]
            provenance = validate_arm(result, runner_hash)
            canonical = (json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
            require(hashlib.sha256(canonical).hexdigest() == arm["raw_sha256"], "arm digest mismatch")
            if reference is None:
                reference = provenance
            require(provenance == reference, "arm provenance mismatch")
        a, b = (first, second) if first["label"] == "A" else (second, first)
        for ta, tb in zip(a["result"]["trials"], b["result"]["trials"]):
            va, vb = measurements(ta), measurements(tb)
            pairs.append({"block": a["block"], "seed": ta["seed"], "order": ORDER[a["block"] - 1],
                          "b_over_a": {key: vb[key] / va[key] for key in LIMITS},
                          "symmetric_ratio": {key: max(vb[key] / va[key], va[key] / vb[key])
                                              for key in LIMITS}})
    summary = {}
    for key, limit in LIMITS.items():
        ratios = [pair["symmetric_ratio"][key] for pair in pairs]
        median, worst = statistics.median(ratios), max(ratios)
        summary[key] = {"median_symmetric_ratio": median, "worst_symmetric_ratio": worst,
                        "proposed_median_limit": limit, "proposed_worst_pair_limit": WORST_PAIR_LIMIT,
                        "within_proposed_noise_budget": median <= limit and worst <= WORST_PAIR_LIMIT}
    return {"schema_version": 1, "kind": "disposable_unmodified_aa_calibration",
            "calibration_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "provenance": reference, "fixture_runs": len(arms), "paired_trials": len(pairs),
            "measured_workload_requests": len(pairs) * 200, "arms": arms, "pairs": pairs,
            "summary": summary,
            "within_proposed_noise_budget": all(v["within_proposed_noise_budget"] for v in summary.values()),
            "thresholds_approved": False, "production_slo": False,
            "notes": ["Fresh disposable fixture per arm; both arms use identical frozen binary.",
                      "All within-fixture seed pairs retained, not pooled or independent host replications.",
                      "Nearest-rank endpoint percentiles use 20 requests; mixed p99 uses 100 requests.",
                      "Shared host; no exact resource scheduling attribution or production capacity inference."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--confirm-disposable-local-docker", action="store_true", required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    runner = Path(baseline.__file__).resolve()
    runner_hash = hashlib.sha256(runner.read_bytes()).hexdigest()
    arms = []
    for block, order in enumerate(ORDER, 1):
        for label in order:
            path = output / f"block-{block}-{label}.json"
            print(f"Running block {block} arm {label}", flush=True)
            completed = subprocess.run([sys.executable, str(runner), "--source", str(args.source.resolve()),
                                        "--expected-sha", BASE, "--fixture-startup-timeout", "300",
                                        "--confirm-disposable-local-docker", "--output", str(path)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            require(completed.returncode == 0, f"baseline arm {block}-{label} failed; no calibration claim")
            raw = path.read_bytes()
            result = json.loads(raw)
            validate_arm(result, runner_hash)
            arms.append({"block": block, "label": label, "raw_sha256": hashlib.sha256(raw).hexdigest(),
                         "result": result})
    result = evaluate(arms, runner_hash)
    baseline.publish(output / "result.json", result)
    print(json.dumps(result["summary"], sort_keys=True), flush=True)
    if not result["within_proposed_noise_budget"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
