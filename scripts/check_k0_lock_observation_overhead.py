"""Paired natural-load PostgreSQL log-observation comparison (disposable only)."""
import concurrent.futures
import math
import random
import threading
import time

from check_k0_runtime_baseline import (
    APP_NAME, SEEDS, assert_response, duration_summary, metrics,
    new_log_lines, request, short_lock_durations, usage, workload,
)

PAIR_SEEDS = (*SEEDS, 20261217, 20261218, 20261219)
SAMPLE_INTERVAL_S = .010
GAP_MS = 50


def schedule():
    # Balanced order, same seed and profile inside every pair.
    return [(i, seed, enabled) for i, seed in enumerate(PAIR_SEEDS, 1)
            for enabled in ((False, True) if i % 2 else (True, False))]


def jobs_for(seed, user, label):
    rows = workload(seed, [user])
    return [(kind, (f"{name}-{label}" if kind == "login_unknown" else name), status)
            for kind, name, status in rows]


def set_lock_logging(conn, enabled):
    # Only on the newly created fixture via the runner's bounded local connection.
    conn.execute("alter system set log_lock_waits = 'on'" if enabled else
                 "alter system set log_lock_waits = 'off'")
    conn.execute("select pg_reload_conf()")
    deadline = time.monotonic() + 5
    expected = "on" if enabled else "off"
    while conn.execute("show log_lock_waits").fetchone()[0] != expected:
        if time.monotonic() >= deadline:
            raise RuntimeError("fixture log setting not reloaded")
        time.sleep(.01)
    if conn.execute("show deadlock_timeout").fetchone() != ("1ms",):
        raise RuntimeError("deadlock timeout changed during paired run")
    # Allow session SIGHUP delivery before the warm-up requests.
    time.sleep(.1)


def observe_gaps(stop, started, samples):
    previous = time.monotonic()
    started.set()
    while not stop.wait(SAMPLE_INTERVAL_S):
        now = time.monotonic()
        samples.append((now - previous) * 1000)
        previous = now


def gaps_summary(samples):
    if not samples:
        raise RuntimeError("no observer scheduling samples")
    return {**duration_summary(samples), "interval_target_ms": 10,
            "gaps_at_or_above_50ms": sum(x >= GAP_MS for x in samples)}


def paired_trials(port, docker, pg, db_options, pid, login, password):
    import psycopg

    trials = []
    with psycopg.connect(**db_options, autocommit=True) as monitor:
        for pair, seed, enabled in schedule():
            label = f"paired-{pair}-{'on' if enabled else 'off'}"
            user = label
            set_lock_logging(monitor, enabled)
            assert_response(request(port, "/v1/auth/register", {
                "username": user, "email": user + "@example.test", "password": password}), 200)
            assert_response(login(user, password), 200, credential=True)
            # Warm session connections; these are not part of the measurement.
            for _ in range(4):
                assert_response(request(port, "/readyz"), 200)
            before = docker.logs(pg)
            cpu_before = usage(pid)
            samples = []
            stop, started = threading.Event(), threading.Event()
            sampler = threading.Thread(target=observe_gaps, args=(stop, started, samples))
            sampler.start()
            if not started.wait(5):
                stop.set()
                sampler.join()
                raise RuntimeError("observer did not start")
            def work(job):
                kind, name, expected = job
                if kind.startswith("login"):
                    response = login(name, password if kind == "login_ok" else "wrong-fixture")
                else:
                    response = request(port, "/readyz" if kind == "readyz"
                                       else "/.well-known/jwks.json")
                assert_response(response, expected, credential=kind == "login_ok")
                return kind, response[0], response[2], time.perf_counter()

            try:
                start = time.perf_counter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
                    rows = list(executor.map(work, jobs_for(seed, user, label)))
                elapsed = max(row[3] for row in rows) - start
            finally:
                stop.set()
                sampler.join()
            cpu_after = usage(pid)
            logs = short_lock_durations(new_log_lines(before, docker.logs(pg)))
            if not enabled and (logs["still_waiting_events"] or any(
                    logs[k]["count"] for k in ("completed_below_20_ms", "completed_at_or_above_20_ms"))):
                raise RuntimeError("disabled-log window emitted target lock logs")
            trials.append({"pair": pair, "seed": seed, "log_lock_waits": enabled,
                           "concurrency": 12, **metrics(rows, elapsed),
                           "keylo_cpu_seconds": round(cpu_after["cpu_seconds"] -
                                                      cpu_before["cpu_seconds"], 4),
                           "keylo_peak_rss_kib": cpu_after["peak_rss_kib"],
                           "observer_tick_intervals": gaps_summary(samples),
                           "natural_lock_log_events": logs})
    verify_trials(trials)
    return trials


def verify_trials(trials):
    if len(trials) != len(schedule()):
        raise RuntimeError("wrong paired observation count")
    for trial, (pair, seed, enabled) in zip(trials, schedule(), strict=True):
        if (trial["pair"] != pair or trial["seed"] != seed
                or trial["log_lock_waits"] is not enabled
                or trial["concurrency"] != 12 or trial["count"] != 100
                or trial["http_status"] != {"200": 80, "401": 20}):
            raise RuntimeError("paired workload identity or outcome mismatch")
        for value in (trial["throughput_rps"], trial["all"]["p99_ms"], trial["keylo_cpu_seconds"]):
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise RuntimeError("invalid paired timing")
        gap = trial["observer_tick_intervals"]
        if (gap["interval_target_ms"] != 10 or type(gap["count"]) is not int or gap["count"] < 1
                or type(gap["gaps_at_or_above_50ms"]) is not int
                or not 0 <= gap["gaps_at_or_above_50ms"] <= gap["count"]
                or not 0 <= gap["min_ms"] <= gap["p50_ms"] <= gap["p95_ms"] <= gap["p99_ms"] <= gap["max_ms"] < math.inf):
            raise RuntimeError("invalid observer interval evidence")
        logs = trial["natural_lock_log_events"]
        if not enabled and (logs["still_waiting_events"] or any(
                logs[k]["count"] for k in ("completed_below_20_ms", "completed_at_or_above_20_ms"))):
            raise RuntimeError("disabled-log window contains observed lock logs")
    if not any(t["natural_lock_log_events"]["still_waiting_events"] for t in trials if t["log_lock_waits"]):
        raise RuntimeError("no enabled-log event; comparison did not exercise logging")
