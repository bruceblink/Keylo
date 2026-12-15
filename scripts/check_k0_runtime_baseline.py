#!/usr/bin/env python3
"""Manual, isolated K0 runtime baseline; never point this tool at existing services.

Requires Linux, local Docker, Python with cryptography/psycopg[binary]/redis,
and the pinned Rust toolchain. Builds the exact clean --source checkout.
Outputs only aggregate measurements, after confirmed fixture cleanup.
"""
import argparse
import base64
import concurrent.futures
from collections import Counter
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import random
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

IMAGES = {
    "postgres": "postgres@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67",
    "redis": "redis@sha256:c5e375abb885e6b2021c0377879e4890bf76f9065b8922ffc113f2b226b9fc17",
}
SEEDS = (20261214, 20261215, 20261216)
OBSERVATION_PATCH = Path(__file__).with_name("k0_sqlx_acquire_observation.patch")
LOCK_LOG_THRESHOLD_MS = 20
CONTROLLED_LOCK_HOLDS_MS = (100, 250, 500)
APP_NAME = "keylo-k0-runtime"


def run(args, *, timeout=60, cwd=None, env=None):
    # Do not propagate process output: even local fixture diagnostics can contain secrets.
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True,
                            text=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode})")
    return result.stdout.strip()


def reserve_ports():
    sockets = []
    try:
        for _ in range(3):
            sock = socket.socket()
            sockets.append(sock)
            sock.bind(("127.0.0.1", 0))
        return tuple(sock.getsockname()[1] for sock in sockets)
    finally:
        for sock in sockets:
            sock.close()


def poll(fn, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn():
            return
        time.sleep(.05)
    raise RuntimeError("fixture readiness or controlled interleaving not confirmed")


def percentile(samples, p):
    if not samples or not 0 < p <= 1:
        raise ValueError("invalid percentile input")
    return round(sorted(samples)[math.ceil(len(samples) * p) - 1], 3)


def metrics(rows, elapsed):
    if elapsed <= 0 or not rows:
        raise ValueError("invalid measurement")
    result = {"count": len(rows), "elapsed_seconds": round(elapsed, 4),
              "throughput_rps": round(len(rows) / elapsed, 3),
              "http_status": dict(Counter(str(row[1]) for row in rows))}
    for label, values in [("all", rows)] + [
        (kind, [row for row in rows if row[0] == kind])
        for kind in sorted({row[0] for row in rows})
    ]:
        samples = [row[2] for row in values]
        result[label] = {"count": len(samples), **{
            f"p{int(p * 100)}_ms": percentile(samples, p)
            for p in (.50, .95, .99)}}
    return result


def duration_summary(samples):
    if any(not math.isfinite(value) or value < 0 for value in samples):
        raise ValueError("invalid duration sample")
    return {"count": len(samples), **(
        {"min_ms": round(min(samples), 3), "max_ms": round(max(samples), 3),
         **{f"p{int(p * 100)}_ms": percentile(samples, p) for p in (.50, .95, .99)}}
        if samples else {})}


def acquisition_durations(log):
    # SQLx emits this field only after a successful acquisition, including slow
    # acquisitions. Never export raw logs, SQL, IDs or unrelated numeric fields.
    durations = []
    for line in log.splitlines():
        plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if not re.search(r"(?:^|\s)sqlx::pool::acquire:", plain):
            continue
        match = re.search(r"\bacquired_after_secs=([^\s]+)", plain)
        if match:
            try:
                durations.append(float(match[1]) * 1000)
            except ValueError:
                raise ValueError("invalid SQLx acquisition duration") from None
    return duration_summary(durations)


def lock_durations(lines, expected_pid=None):
    # PostgreSQL logs 'still waiting' after deadlock_timeout and 'acquired'
    # when a waited-for lock is actually acquired. The partial wait is NOT
    # another completed sample. Only this fixture's Keylo sessions qualify.
    pattern = re.compile(
        r"^\d{4}-\d{2}-\d{2} .* \[\d+\] keylo-k0-runtime LOG:\s+"
        r"process (\d+) (acquired|still waiting for) [A-Za-z]+Lock on .+ after ([0-9.]+) ms(?:\s|$)"
    )
    completed = []
    waiting = 0
    for line in lines:
        match = pattern.search(line)
        if match and (expected_pid is None or int(match[1]) == expected_pid):
            if match[2] == "acquired":
                completed.append(float(match[3]))
            else:
                waiting += 1
    return {"completed": duration_summary(completed), "still_waiting_events": waiting}


def new_log_lines(before, after):
    if after[:len(before)] != before:
        raise RuntimeError("fixture log history changed during observation")
    return after[len(before):]


def observe_start(docker, pg, log_path):
    return log_path.stat().st_size, docker.logs(pg)


def observe_end(docker, pg, log_path, start, lock_pid=None):
    offset, pg_before = start
    with log_path.open("rb") as file:
        file.seek(offset)
        acquired = acquisition_durations(file.read().decode("utf-8", errors="replace"))
    locks = lock_durations(new_log_lines(pg_before, docker.logs(pg)), lock_pid)
    if acquired["count"] == 0:
        raise RuntimeError("no successful SQLx acquisition events observed")
    return {"sqlx_successful_acquisition": acquired,
            "postgres_lock_waits_at_or_above_threshold": locks}


def validate_observation_source(source, revision, base):
    if not base or len(base) != 40:
        raise RuntimeError("observation requires the exact full base SHA")
    parents = run(["git", "rev-list", "--parents", "-n", "1", revision], cwd=source).split()
    if parents != [revision, base]:
        raise RuntimeError("observation source must be one isolated patch commit on the requested base")
    diff = run(["git", "diff", "--binary", "--full-index", "--unified=0", "--no-color", "--no-ext-diff",
                "--no-renames", base, revision], cwd=source)
    if diff != OBSERVATION_PATCH.read_text(encoding="utf-8").strip():
        raise RuntimeError("isolated source does not match the tracked observation patch")


def workload(seed, accounts):
    jobs = [("login_ok", accounts[i % len(accounts)], 200) for i in range(20)]
    jobs += [("login_unknown", f"unknown-{seed}-{i}", 401) for i in range(20)]
    jobs += [("readyz", None, 200)] * 30 + [("jwks", None, 200)] * 30
    random.Random(seed).shuffle(jobs)
    return jobs


def assert_response(result, expected, credential=False):
    status, body, _ = result
    if status != expected:
        raise RuntimeError(f"unexpected HTTP status: {status}, expected {expected}")
    if bool(body.get("access_token")) != credential:
        raise RuntimeError("unexpected credential issuance")


def request(port, path, data=None, *, timeout=12):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    start = time.perf_counter_ns()
    try:
        conn.request("GET" if data is None else "POST", path,
                     None if data is None else json.dumps(data),
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        return resp.status, body, (time.perf_counter_ns() - start) / 1e6
    finally:
        conn.close()


def verify_http_pool_denial(result, status, public_error):
    assert_response(result, status)
    _, body, elapsed = result
    if any(key in body for key in ("access_token", "refresh_token", "id_token")):
        raise RuntimeError("credential field present in denial")
    if status == 500:
        if body != {"code": 1006, "error": public_error, "message": "Database error"}:
            raise RuntimeError("authentication database error contract changed")
    elif body.get("error_code") != public_error:
        raise RuntimeError("readiness database error contract changed")
    if not math.isfinite(elapsed) or elapsed < 0:
        raise RuntimeError("invalid HTTP elapsed time")
    return {"http_status": status, "error": public_error,
            "elapsed_ms": round(elapsed, 3), "credential_fields_present": False}


def http_pool_failure_trials(port, db_options, sql, log_path, user, password):
    import psycopg

    trials = []
    for index in range(2):
        offset = log_path.stat().st_size
        with psycopg.connect(**db_options) as blocker:
            blocker_pid = blocker.info.backend_pid
            blocker.execute("lock table users in access exclusive mode")

            def blocked():
                # Exactly one application connection, directly waiting on this
                # transaction. The observer connects independently.
                rows = sql("select pid, %s = any(pg_blocking_pids(pid)) "
                           "from pg_stat_activity where datname=current_database() "
                           "and application_name=%s", (blocker_pid, APP_NAME))
                return len(rows) == 1 and rows[0][1] is True

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                holder = executor.submit(request, port, "/v1/auth/token",
                                         {"client_id": f"pool-holder-{index}",
                                          "client_secret": "wrong-fixture"}, timeout=75)
                try:
                    poll(blocked, timeout=5)
                    ready = verify_http_pool_denial(request(port, "/readyz"), 503,
                                                   "database_not_ready")
                    if ready["elapsed_ms"] < 1900 or not blocked():
                        raise RuntimeError("readiness timeout under confirmed contention missing")
                    assert_response(request(port, "/healthz"), 200)
                    denied = verify_http_pool_denial(
                        request(port, "/v1/auth/token",
                                {"client_id": user, "client_secret": password}, timeout=50),
                        500, "database_error")
                    if not blocked() or holder.done():
                        raise RuntimeError("sole application connection no longer blocked")
                finally:
                    blocker.rollback()
                assert_response(holder.result(timeout=15), 401)
        assert_response(request(port, "/readyz"), 200)
        assert_response(request(port, "/v1/auth/token",
                                {"client_id": user, "client_secret": password}), 200, True)
        with log_path.open("rb") as file:
            file.seek(offset)
            logs = file.read().decode("utf-8", errors="replace")
        pool_timeout_logs = (logs.count("Database error getting user: PoolTimedOut")
                             + logs.count("Database error getting user: pool timed out while waiting for an open connection"))
        if (pool_timeout_logs != 1
                or logs.count("database readiness probe timed out") != 1):
            raise RuntimeError("expected SQLx timeout and readiness timeout diagnostics missing or ambiguous")
        trials.append({"trial": index + 1, "sole_connection_blocked_before_and_after": True,
                       "readiness_denial": ready, "auth_denial": denied,
                       "auth_pool_timeout_log_confirmed": True,
                       "readiness_timeout_log_confirmed": True,
                       "healthz_during_contention": 200, "holder_after_release": 401,
                       "readiness_after_release": 200, "valid_login_after_release": 200})
    return trials


def http_disconnect_trials(port, db_options, sql, user, password):
    import psycopg

    trials = []
    for index in range(3):
        with psycopg.connect(**db_options) as blocker:
            blocker_pid = blocker.info.backend_pid
            blocker.execute("lock table users in access exclusive mode")
            def waiting_pids():
                return [row[0] for row in sql(
                    "select pid from pg_stat_activity where datname=current_database() "
                    "and application_name=%s and %s=any(pg_blocking_pids(pid))",
                    (APP_NAME, blocker_pid))]
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                client.request("POST", "/v1/auth/token", json.dumps({
                    "client_id": f"disconnect-holder-{index}", "client_secret": "wrong-fixture"}),
                    {"Content-Type": "application/json"})
                poll(lambda: len(waiting_pids()) == 1, timeout=5)
                original = waiting_pids()
                if len(original) != 1:
                    raise RuntimeError("expected exactly one blocked application backend")
                # Close both socket directions without receiving any HTTP response.
                client.sock.shutdown(socket.SHUT_RDWR)
                client.close()
                started = time.monotonic()
                samples = 0
                cleared = None
                while time.monotonic() - started < 2:
                    pids = waiting_pids()
                    samples += 1
                    if any(pid != original[0] for pid in pids):
                        raise RuntimeError("unrelated application waiter")
                    if not pids:
                        cleared = (time.monotonic() - started) * 1000
                        break
                    time.sleep(0.05)
                observed_ms = (time.monotonic() - started) * 1000
                # Do not require the historical runtime to cancel: report the
                # actual state while the lock remains held.
                still_waiting = original[0] in waiting_pids()
                if cleared is not None and still_waiting:
                    raise RuntimeError("blocked backend reappeared")
                if cleared is None and not still_waiting:
                    cleared = (time.monotonic() - started) * 1000
                assert_response(request(port, "/healthz"), 200)
            finally:
                client.close()
                blocker.rollback()
        poll(lambda: not waiting_pids(), timeout=5)
        assert_response(request(port, "/readyz"), 200)
        assert_response(request(port, "/v1/auth/token",
                                {"client_id": user, "client_secret": password}), 200, True)
        trials.append({"trial": index + 1, "blocked_before_disconnect": True,
                       "client_socket_closed": True, "samples": samples,
                       "observation_ms": round(observed_ms, 3),
                       "cleared_while_lock_held": cleared is not None,
                       "first_clear_observed_ms": None if cleared is None else round(cleared, 3),
                       "still_waiting_before_release": still_waiting,
                       "healthz_during_lock": 200, "readiness_after_release": 200,
                       "valid_login_after_release": 200})
    verify_http_disconnect_trials(trials)
    return trials


def verify_http_disconnect_trials(trials):
    if len(trials) != 3:
        raise RuntimeError("expected three HTTP disconnect trials")
    for i, trial in enumerate(trials, 1):
        clear = trial["cleared_while_lock_held"]
        elapsed = trial["first_clear_observed_ms"]
        if (trial["trial"] != i or trial["blocked_before_disconnect"] is not True
                or trial["client_socket_closed"] is not True or trial["samples"] < 1
                or type(clear) is not bool or trial["still_waiting_before_release"] is not (not clear)
                or not math.isfinite(trial["observation_ms"]) or trial["observation_ms"] < 0
                or (clear and (elapsed is None or not math.isfinite(elapsed) or elapsed < 0))
                or (not clear and (elapsed is not None or trial["observation_ms"] < 2000))
                or any(trial[key] != 200 for key in ("healthz_during_lock", "readiness_after_release",
                                                      "valid_login_after_release"))):
            raise RuntimeError("invalid HTTP disconnect observation")


def valid_disconnect_counts(conn, user):
    # Counts only. No session IDs, tokens or hashes leave the database.
    sessions, tokens, active_pairs, audits = conn.execute("""
        select
          (select count(*) from refresh_sessions where client_id=%s),
          (select count(*) from refresh_session_tokens t join refresh_sessions s
              on t.session_id=s.id where s.client_id=%s),
          (select count(*) from refresh_session_tokens t join refresh_sessions s
              on t.session_id=s.id where s.client_id=%s and t.token_id=s.current_refresh_token_id
              and s.revoked_at is null and t.revoked_at is null and t.consumed_at is null
              and s.expires_at>now() and t.expires_at>now()),
          (select count(*) from audit_logs where event_type='auth.token.success' and actor=%s)
        """, (f"user:{user}", f"user:{user}", f"user:{user}", user)).fetchone()
    return {"sessions": sessions, "token_rows": tokens, "active_pairs": active_pairs,
            "success_audits": audits}


def verify_valid_disconnect_trials(trials):
    keys = {"sessions", "token_rows", "active_pairs", "success_audits"}
    if len(trials) != 6:
        raise RuntimeError("expected six valid-auth disconnect trials")
    for i, trial in enumerate(trials, 1):
        expected_stage = "before_user_lookup" if i <= 3 else "before_session_insert"
        if (trial["trial"] != i or trial["stage"] != expected_stage
                or trial["blocked_before_disconnect"] is not True
                or trial["client_socket_closed"] is not True
                or type(trial["still_waiting_before_release"]) is not bool
                or trial["audit_before_disconnect"] != (0 if i <= 3 else 1)
                or type(trial["samples"]) is not int or trial["samples"] < 1
                or type(trial["post_release_observation_ms"]) not in (int, float)
                or not math.isfinite(trial["post_release_observation_ms"])
                or trial["post_release_observation_ms"] < 2000
                or trial["healthz_during_lock"] != 200 or trial["readiness_after_release"] != 200
                or trial["positive_control_login"] != 200):
            raise RuntimeError("invalid valid-auth disconnect observation")
        counts = trial["state_after_disconnect_release"]
        control = trial["state_after_positive_control"]
        if (set(counts) != keys or set(control) != keys
                or any(type(counts[k]) is not int or counts[k] not in (0, 1) for k in keys)
                or counts["sessions"] != counts["token_rows"]
                or counts["sessions"] != counts["active_pairs"]
                or any(type(control[k]) is not int or control[k] != counts[k] + 1 for k in keys)):
            raise RuntimeError("unexpected disconnect or positive-control state")


def valid_disconnect_trials(port, db_options, sql, password, lifecycle_log=None, wire=None, process_pid=None, heartbeat=None):
    import psycopg

    if lifecycle_log is not None:
        from check_k0_auth_cancel_observation import read_markers, verify_lifecycle
    trials = []
    for index, stage in enumerate(("before_user_lookup",) * 3 + ("before_session_insert",) * 3, 1):
        user = f"valid-disconnect-{index}"
        assert_response(request(port, "/v1/auth/register", {
            "username": user, "email": user + "@example.test", "password": password}), 200)
        with psycopg.connect(**db_options, autocommit=True) as monitor:
            before = valid_disconnect_counts(monitor, user)
            if any(before.values()):
                raise RuntimeError("new synthetic account already has login state")
            with psycopg.connect(**db_options) as blocker:
                # Fixed SQL, never an external table name.
                blocker.execute("lock table users in access exclusive mode"
                                if stage == "before_user_lookup" else
                                "lock table refresh_sessions in access exclusive mode")
                blocker_pid = blocker.info.backend_pid

                def waiting_pids():
                    return [row[0] for row in monitor.execute(
                        "select pid from pg_stat_activity where datname=current_database() "
                        "and application_name=%s and %s=any(pg_blocking_pids(pid))",
                        (APP_NAME, blocker_pid)).fetchall()]

                client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                offset = lifecycle_log.stat().st_size if lifecycle_log is not None else 0
                wire_before = wire.snapshot() if wire is not None else None
                try:
                    client.request("POST", "/v1/auth/token", json.dumps({
                        "client_id": user, "client_secret": password}),
                        {"Content-Type": "application/json"})
                    poll(lambda: len(waiting_pids()) == 1, timeout=5)
                    original = waiting_pids()
                    if len(original) != 1:
                        raise RuntimeError("expected one original blocked backend")
                    audits = monitor.execute(
                        "select count(*) from audit_logs where event_type='auth.token.success' and actor=%s",
                        (user,)).fetchone()[0]
                    if audits != (0 if stage == "before_user_lookup" else 1):
                        raise RuntimeError("expected authentication stage not confirmed")
                    client.sock.shutdown(socket.SHUT_RDWR)
                    client.close()
                    held_start_ns = time.monotonic_ns()
                    started = time.monotonic()
                    samples = 0
                    while time.monotonic() - started < 1:
                        seen = waiting_pids()
                        if any(p != original[0] for p in seen):
                            raise RuntimeError("unrelated backend blocked")
                        samples += 1
                        time.sleep(.025)
                    still_waiting = original[0] in waiting_pids()
                    assert_response(request(port, "/healthz"), 200)
                    markers_before_release = read_markers(lifecycle_log, offset) if lifecycle_log is not None else None
                    if wire is not None:
                        wire_held = wire.snapshot()
                        held_ms = (time.monotonic() - started) * 1000
                        if heartbeat is not None:
                            heartbeat.mark(f"trial_{index}_disconnect_observation", held_start_ns)
                finally:
                    client.close()
                    blocker.rollback()
            if wire is not None:
                from check_k0_pg_cancel_wire import delta, verify_wire_trial
                # Immediately probe the one-slot pool after releasing the external lock.
                # The HTTP response bounds readiness, not the exact internal permit release.
                ready_status, ready_body, ready_ms = request(port, "/readyz")
                if ready_status != 200 or ready_body.get("checks", {}).get("database") != "ok":
                    raise RuntimeError("database readiness after lock release not confirmed")
                backends = [row[0] for row in monitor.execute(
                    "select pid from pg_stat_activity where datname=current_database() "
                    "and application_name=%s", (APP_NAME,)).fetchall()]
                if len(backends) != 1:
                    raise RuntimeError("expected exactly one runtime backend after readiness")
                wire_trial = {"before_release": delta(wire_before, wire_held),
                              "after_readiness": delta(wire_before, wire.snapshot()),
                              "disconnect_observation_ms": round(held_ms, 3),
                              "readiness_elapsed_ms": round(ready_ms, 3),
                              "same_backend_after_readiness": backends == original,
                              "original_backend_present_after_readiness": original[0] in backends,
                              "ready_status": ready_status}
                verify_wire_trial(wire_trial)
            # Bounded observation after release. Zero is not proof of future
            # absence, and the control request happens only after this window.
            start = time.monotonic()
            while time.monotonic() - start < 2:
                time.sleep(.025)
            observed = valid_disconnect_counts(monitor, user)
            elapsed = (time.monotonic() - start) * 1000
        markers_after_release = read_markers(lifecycle_log, offset) if lifecycle_log is not None else None
        assert_response(request(port, "/readyz"), 200)
        control_offset = lifecycle_log.stat().st_size if lifecycle_log is not None else 0
        control_diagnostic = None
        if wire is not None:
            from check_k0_login_relay_diagnostic import sample_login, valid_response
            with psycopg.connect(**db_options, autocommit=True,
                                 options="-c statement_timeout=2000") as monitor:
                login_start_ns = time.monotonic_ns()
                control_diagnostic = sample_login(port, user, password, lifecycle_log, process_pid, monitor,
                                                  heartbeat, f"trial_{index}_recovery_login")
                if heartbeat is not None:
                    heartbeat.mark(f"trial_{index}_recovery_login_observation", login_start_ns)
            if not valid_response(control_diagnostic, True):
                # Return a separately typed *failed* diagnostic, not a successful
                # six-trial result. No retry with a longer HTTP deadline.
                return {"failed_trial":index, "stage":stage,
                        "completed_trials":trials, "wire_observation":wire_trial,
                        "state_after_disconnect_release":observed,
                        "markers_before_release":markers_before_release,
                        "markers_after_release":markers_after_release,
                        "normal_login_diagnostic":control_diagnostic}
        else:
            assert_response(request(port, "/v1/auth/token", {
                "client_id": user, "client_secret": password}), 200, credential=True)
        with psycopg.connect(**db_options, autocommit=True) as monitor:
            control = valid_disconnect_counts(monitor, user)
        trials.append({"trial": index, "stage": stage, "blocked_before_disconnect": True,
                       "client_socket_closed": True, "audit_before_disconnect": audits,
                       "samples": samples, "still_waiting_before_release": still_waiting,
                       "post_release_observation_ms": round(elapsed, 3),
                       "state_after_disconnect_release": observed,
                       "healthz_during_lock": 200, "readiness_after_release": 200,
                       "positive_control_login": 200, "state_after_positive_control": control})
        if wire is not None:
            trials[-1]["wire_observation"] = wire_trial
            trials[-1]["normal_login_diagnostic"] = control_diagnostic
        if lifecycle_log is not None:
            trials[-1]["handler_lifecycle"] = verify_lifecycle(
                stage, markers_before_release, markers_after_release,
                read_markers(lifecycle_log, control_offset))
    verify_valid_disconnect_trials(trials)
    return trials


# Manual natural short-lock observation on the unmodified frozen runtime.
SHORT_LOCK_LOG_THRESHOLD_MS = 1
SHORT_LOCK_BOUNDARY_MS = 20
CALIBRATION_APP = "keylo-k0-lock-calibration"


def short_lock_durations(lines, application=APP_NAME, expected_pid=None):
    # Only completed heavyweight lock waits reported by PostgreSQL are
    # durations. Do not export identifiers, SQL, partial waits or raw logs.
    pattern = re.compile(
        r"^\d{4}-\d{2}-\d{2} .* \[\d+\] " + re.escape(application) + r" LOG:\s+"
        r"process (\d+) (acquired|still waiting for) [A-Za-z]+Lock on .+ after ([0-9.]+) ms(?:\s|$)"
    )
    short, long = [], []
    waiting = 0
    for line in lines:
        match = pattern.search(line)
        if not match or (expected_pid is not None and int(match[1]) != expected_pid):
            continue
        if match[2] == "still waiting for":
            waiting += 1
            continue
        value = float(match[3])
        if value < 0 or not math.isfinite(value):
            raise RuntimeError("invalid PostgreSQL duration")
        (short if value < SHORT_LOCK_BOUNDARY_MS else long).append(value)
    return {"completed_below_20_ms": duration_summary(short),
            "completed_at_or_above_20_ms": duration_summary(long),
            "still_waiting_events": waiting}


def calibrate_short_lock_logging(docker, pg, db_options):
    import psycopg

    # Separate log window and application tag. No calibration lock is taken
    # during natural HTTP load, and these durations are never pooled with it.
    before = docker.logs(pg)
    with psycopg.connect(**db_options, autocommit=True) as blocker, \
            psycopg.connect(**dict(db_options, application_name=CALIBRATION_APP),
                            autocommit=True) as contender, \
            psycopg.connect(**db_options, autocommit=True) as monitor:
        blocker.execute("select pg_advisory_lock(63920261216)")
        pid = contender.info.backend_pid
        blocker_pid = blocker.info.backend_pid
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(contender.execute, "select pg_advisory_lock(63920261216)")
            try:
                deadline = time.monotonic() + 5
                while not monitor.execute("select %s=any(pg_blocking_pids(%s))",
                                          (blocker_pid, pid)).fetchone()[0]:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("calibration lock not observed")
                    time.sleep(.001)
                time.sleep(.005)
            finally:
                blocker.execute("select pg_advisory_unlock(63920261216)")
            future.result(timeout=5)
        contender.execute("select pg_advisory_unlock(63920261216)")
    observed = short_lock_durations(new_log_lines(before, docker.logs(pg)), CALIBRATION_APP, pid)
    if sum(observed[key]["count"] for key in (
            "completed_below_20_ms", "completed_at_or_above_20_ms")) != 1:
        raise RuntimeError("short-lock log calibration missing completed event")
    return observed


def short_lock_workload(seed, accounts, profile):
    if profile == "mixed":
        return workload(seed, accounts)
    if profile != "hot_account" or len(accounts) != 1:
        raise ValueError("invalid hot-account fixture")
    return workload(seed, accounts)


def natural_short_lock_trials(port, docker, pg, db_options, sql, pid, login, password):
    # Distinct synthetic accounts and unknown-name seeds prevent rate-limit
    # state from conflating configurations. No external locks during the load.
    accounts = [f"short-mixed-{i}" for i in range(8)]
    hot = [f"short-hot-{i}" for i in range(3)]
    for user in accounts + hot:
        assert_response(request(port, "/v1/auth/register", {
            "username": user, "email": user + "@example.test", "password": password}), 200)
        assert_response(login(user, password), 200, credential=True)
    if sql("show deadlock_timeout") != [("1ms",)] or sql("show log_lock_waits") != [("on",)]:
        raise RuntimeError("short-lock observation settings not confirmed")
    calibration = calibrate_short_lock_logging(docker, pg, db_options)
    trials = []
    for index, seed in enumerate(SEEDS):
        for profile, workers, users, actual_seed in (
                ("mixed", 4, accounts, seed),
                ("hot_account", 12, [hot[index]], seed + 100)):
            before = docker.logs(pg)
            cpu_before = usage(pid)
            def work(job):
                kind, user, expected = job
                if kind.startswith("login"):
                    response = login(user, password if kind == "login_ok" else "wrong-fixture")
                else:
                    response = request(port, "/readyz" if kind == "readyz"
                                       else "/.well-known/jwks.json")
                assert_response(response, expected, credential=kind == "login_ok")
                return kind, response[0], response[2], time.perf_counter()

            start = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                rows = list(executor.map(work, short_lock_workload(actual_seed, users, profile)))
            elapsed = max(row[3] for row in rows) - start
            cpu_after = usage(pid)
            # All requests completed. Capture only this log window.
            observed = short_lock_durations(new_log_lines(before, docker.logs(pg)))
            trials.append({"round": index + 1, "profile": profile, "seed": actual_seed,
                           "concurrency": workers, **metrics(rows, elapsed),
                           "keylo_cpu_seconds": round(cpu_after["cpu_seconds"] -
                                                      cpu_before["cpu_seconds"], 4),
                           "keylo_peak_rss_kib": cpu_after["peak_rss_kib"],
                           "natural_lock_observation": observed})
    verify_short_lock_trials(trials)
    return calibration, trials


def verify_short_lock_trials(trials):
    if len(trials) != 6:
        raise RuntimeError("expected six short-lock observation windows")
    for index, seed in enumerate(SEEDS):
        for offset, profile, workers, actual_seed in (
                (0, "mixed", 4, seed), (1, "hot_account", 12, seed + 100)):
            trial = trials[2 * index + offset]
            if (trial["round"], trial["profile"], trial["concurrency"], trial["seed"],
                    trial["count"], trial["http_status"]) != (
                    index + 1, profile, workers, actual_seed, 100, {"200": 80, "401": 20}):
                raise RuntimeError("short-lock workload identity or outcome mismatch")
            observation = trial["natural_lock_observation"]
            if type(observation["still_waiting_events"]) is not int or observation["still_waiting_events"] < 0:
                raise RuntimeError("invalid partial lock events")
            for key, lo, hi in (("completed_below_20_ms", 0, 20),
                                ("completed_at_or_above_20_ms", 20, math.inf)):
                stats = observation[key]
                if type(stats["count"]) is not int or stats["count"] < 0:
                    raise RuntimeError("invalid lock duration count")
                if stats["count"] and not (lo <= stats["min_ms"] <= stats["p50_ms"] <=
                        stats["p95_ms"] <= stats["p99_ms"] <= stats["max_ms"] < hi):
                    raise RuntimeError("invalid lock duration distribution")


def usage(pid):
    status = dict(line.split(":", 1) for line in
                  Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    stat = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()
    return {"cpu_seconds": (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
            "rss_kib": int(status["VmRSS"].split()[0]),
            "peak_rss_kib": int(status["VmHWM"].split()[0])}


class Docker:
    def __init__(self, sudo, identity, command_timeout=60):
        self.command_timeout = command_timeout
        self.prefix = (["sudo", "-n"] if sudo else []) + [
            "docker", "--host", "unix:///var/run/docker.sock"]
        self.label = f"keylo.k0.fixture={identity}"

    def call(self, *args, timeout=None):
        return run(self.prefix + list(args), timeout=self.command_timeout if timeout is None else max(timeout, self.command_timeout))

    def create(self, name, *args):
        # A unique label also locates a partially created fixture after run fails.
        return self.call("run", "-d", "--network", "host", "--label", self.label,
                         "--name", name, *args, timeout=120)

    def logs(self, cid):
        result = subprocess.run(self.prefix + ["logs", cid], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=30, check=False)
        if result.returncode:
            raise RuntimeError("fixture log read failed")
        return result.stdout.splitlines()

    def owned(self):
        return self.call("ps", "-aq", "--filter", f"label={self.label}").splitlines()

    def cleanup(self):
        for cid in self.owned():
            self.call("rm", "-f", "-v", cid)
        if self.owned():
            raise RuntimeError("fixture containers remain")


def publish(path, result):
    # Never replace existing evidence, even if another process races the run.
    # Publish an already complete JSON file; link is atomic and fails if the
    # destination exists. Never leave an apparently valid partial result.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                     dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(result, file, indent=2, sort_keys=True, allow_nan=False)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


# Fixed catalog-only SQL; no application rows or live deployment metadata.
# The caller exclusively supplies the new local disposable fixture connection.
CATALOG_QUERIES = {
    "tables": """
        select c.relname, c.relkind::text, c.relrowsecurity, c.relforcerowsecurity
        from pg_catalog.pg_class c
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public' and c.relkind in ('r', 'p')
        order by c.relname collate "C"
    """,
    "columns": """
        select c.relname, a.attnum, a.attname,
               pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
               a.attidentity::text, a.attgenerated::text,
               pg_catalog.pg_get_expr(d.adbin, d.adrelid)
        from pg_catalog.pg_class c
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        join pg_catalog.pg_attribute a on a.attrelid = c.oid
        left join pg_catalog.pg_attrdef d on d.adrelid = c.oid and d.adnum = a.attnum
        where n.nspname = 'public' and c.relkind in ('r', 'p')
          and a.attnum > 0 and not a.attisdropped
        order by c.relname collate "C", a.attnum
    """,
    "constraints": """
        select c.relname, co.conname, co.contype::text, co.convalidated,
               co.condeferrable, co.condeferred, pg_catalog.pg_get_constraintdef(co.oid)
        from pg_catalog.pg_constraint co
        join pg_catalog.pg_class c on c.oid = co.conrelid
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public' and c.relkind in ('r', 'p')
        order by c.relname collate "C", co.conname collate "C"
    """,
    "indexes": """
        select c.relname, ix.relname, i.indisunique, i.indisprimary, i.indisvalid,
               pg_catalog.pg_get_indexdef(ix.oid)
        from pg_catalog.pg_index i
        join pg_catalog.pg_class c on c.oid = i.indrelid
        join pg_catalog.pg_class ix on ix.oid = i.indexrelid
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public' and c.relkind in ('r', 'p')
        order by c.relname collate "C", ix.relname collate "C"
    """,
    "policies": """
        select tablename, policyname, permissive, cmd, roles, qual, with_check
        from pg_catalog.pg_policies
        where schemaname = 'public'
        order by tablename collate "C", policyname collate "C"
    """,
}
CATALOG_FIELDS = {
    "tables": ("table", "kind", "rls_enabled", "rls_forced"),
    "columns": ("table", "position", "column", "type", "not_null",
                "identity", "generated", "default"),
    "constraints": ("table", "name", "type", "validated", "deferrable",
                    "initially_deferred", "definition"),
    "indexes": ("table", "name", "unique", "primary", "valid", "definition"),
    "policies": ("table", "name", "permissive", "command", "roles", "using", "with_check"),
}


def collect_catalog(sql, expected_tables):
    catalog = {}
    for name, query in CATALOG_QUERIES.items():
        fields = CATALOG_FIELDS[name]
        rows = sql(query)
        if any(len(row) != len(fields) for row in rows):
            raise RuntimeError("catalog row shape mismatch")
        catalog[name] = [dict(zip(fields, row)) for row in rows]
    names = [row["table"] for row in catalog["tables"]]
    if not names or sorted(names) != sorted(expected_tables):
        raise RuntimeError("catalog table set differs from fixture inventory")
    for kind in ("columns", "constraints", "indexes", "policies"):
        if any(row["table"] not in names for row in catalog[kind]):
            raise RuntimeError("catalog object outside fixture inventory")
    if set(row["table"] for row in catalog["columns"]) != set(names):
        raise RuntimeError("catalog missing columns for fixture table")
    return catalog


def verify_cached_http_binary(evidence, revision, tree, binary_hash, rustc):
    if (evidence.get("kind") != "disposable_public_schema_catalog"
            or evidence.get("fixture_cleanup_confirmed") is not True
            or evidence.get("keylo_sha") != revision
            or evidence.get("source_tree_sha") != tree
            or evidence.get("runtime_binary_sha256") != binary_hash
            or evidence.get("rustc") != rustc):
        raise RuntimeError("cached binary does not match prior verified fixture evidence")


def verify_cached_auth_wire_binary(evidence, revision, tree, binary_hash, rustc, base, patch_hash, lock_hash):
    expected = {"kind": "disposable_instrumented_auth_cancel_observation",
                "keylo_sha": revision, "source_tree_sha": tree,
                "runtime_binary_sha256": binary_hash, "rustc": rustc,
                "observation_base_sha": base, "patch_sha256": patch_hash,
                "cargo_lock_sha256": lock_hash, "binary_origin": "locked release build"}
    if (evidence.get("fixture_cleanup_confirmed") is not True
            or any(evidence.get(k) != v for k, v in expected.items())):
        raise RuntimeError("cached isolated binary does not match verified lifecycle evidence")


def benchmark(args):
    import psycopg
    import redis
    from check_k0_database_roles import collect_role_catalog, probe_restricted_role

    source = args.source.resolve()
    revision = run(["git", "rev-parse", "HEAD"], cwd=source)
    if revision != args.expected_sha or run(["git", "status", "--porcelain"], cwd=source):
        raise RuntimeError("source must be clean and at the requested full SHA")
    if args.observe_acquire_locks:
        validate_observation_source(source, revision, args.observation_base_sha)
    if args.auth_cancel_observation:
        from check_k0_auth_cancel_observation import validate_source
        validate_source(source, revision, args.observation_base_sha)
    evidence = None
    cached_rustc = None
    target = args.observation_target_dir.resolve() if args.observation_target_dir else source / "target"
    if args.verified_binary_evidence:
        evidence = args.verified_binary_evidence.read_bytes()
    else:
        build_env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        run(["cargo", "build", "--locked", "--release", "--bin", "keylo"],
            cwd=source, env=build_env, timeout=1800)
    if run(["git", "rev-parse", "HEAD"], cwd=source) != revision or run(
            ["git", "status", "--porcelain"], cwd=source):
        raise RuntimeError("source changed while building")
    binary = target / "release/keylo"
    with binary.open("rb") as file:
        binary_hash = hashlib.file_digest(file, "sha256").hexdigest()
    if evidence is not None:
        tree = run(["git", "rev-parse", "HEAD^{tree}"], cwd=source)
        rustc = run(["rustc", "--version"], cwd=source, timeout=300 if (args.pg_cancel_wire or args.login_relay_diagnostic) else 60)
        cached_rustc = rustc
        if args.pg_cancel_wire or args.login_relay_diagnostic:
            verify_cached_auth_wire_binary(json.loads(evidence), revision, tree, binary_hash, rustc,
                args.observation_base_sha,
                hashlib.sha256(Path(__file__).with_name("k0_auth_cancel_observation.patch").read_bytes()).hexdigest(),
                hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest())
        else:
            verify_cached_http_binary(json.loads(evidence), revision, tree, binary_hash, rustc)
    identity = secrets.token_hex(12)
    docker = Docker(args.docker_sudo, identity, max(60, args.fixture_startup_timeout))
    docker_version = docker.call("info", "--format", "{{.ServerVersion}}")
    available = sorted(os.sched_getaffinity(0))
    if len(available) < 4:
        raise RuntimeError("need at least four allowed CPUs for this baseline")
    # Match four-client concurrency; isolate application and dependency affinity
    # on the first four CPUs. No claim of exclusive physical CPUs.
    cpus = ",".join(str(cpu) for cpu in available[:4])
    for image in IMAGES.values():
        docker.call("image", "inspect", image)
    pg_port, redis_port, http_port = reserve_ports()
    process = None
    wire = None
    with tempfile.TemporaryDirectory(prefix="keylo-k0-") as directory:
        root = Path(directory)
        sec = root / ".secrets"
        sec.mkdir(mode=0o700)
        redis_password = secrets.token_urlsafe(32)
        (sec / ".redis_password").write_text(redis_password, encoding="utf-8")
        run([sys.executable, str(source / "scripts/secret_tool.py"),
             "generate-deployment", "--secret-dir", str(sec), "--keep-database-plain"],
            timeout=max(60, args.fixture_startup_timeout))
        run([sys.executable, str(source / "scripts/secret_tool.py"),
             "generate-rsa", "--out-private", str(root / "private.pem"),
             "--out-public", str(root / "public.pem")],
            timeout=max(60, args.fixture_startup_timeout))
        pg_password = (sec / ".database_password").read_text().strip()
        pg_env = root / "postgres.env"
        pg_env.write_text(f"POSTGRES_PASSWORD={pg_password}\nPOSTGRES_DB=keylo_k0\n")
        pg_env.chmod(0o600)
        acl = sec / ".redis.acl"
        acl.chmod(0o644)
        env = {"PATH": os.environ["PATH"], "HOME": str(root), "ENVIRONMENT": "production",
               "SERVER_ADDR": "127.0.0.1", "SERVER_PORT": str(http_port),
               "DATABASE_URL": f"postgres://postgres@127.0.0.1:{pg_port}/keylo_k0",
               "DATABASE_PASSWORD_ENC_FILE": str(sec / ".database_password.enc"),
               "DATABASE_PASSWORD_KEY_FILE": str(sec / ".database_password.key"),
               "REDIS_HOST": "127.0.0.1", "REDIS_PORT": str(redis_port),
               "REDIS_USERNAME": "keylo", "REDIS_PASSWORD_ENC_FILE": str(sec / ".redis_password.enc"),
               "REDIS_PASSWORD_KEY_FILE": str(sec / ".redis_password.key"),
               "JWT_PRIVATE_KEY_PATH": str(root / "private.pem"),
               "JWT_PUBLIC_KEY_PATH": str(root / "public.pem"),
               "MFA_SECRET_KEY": base64.b64encode(os.urandom(32)).decode(),
               "OIDC_PUBLIC_ISSUER": f"http://127.0.0.1:{http_port}",
               "ALLOW_INSECURE_INTERNAL_HTTP": "true", "ENABLE_SETUP_WIZARD": "false",
               "MAIL_PROVIDER": "disabled", "LOG_TO_FILE": "false", "RUST_LOG": "warn",
               "HTTP_LOG_BODY_MAX_BYTES": "0", "DB_POOL_SIZE": "10",
               "ADMIN_CLIENT_ID": "fixture-admin", "ADMIN_CLIENT_SECRET": secrets.token_urlsafe(32)}
        if args.observe_acquire_locks or args.http_pool_failure or args.http_disconnect or args.natural_short_locks or args.valid_auth_disconnect or args.lock_observation_overhead or args.auth_cancel_observation:
            env["DATABASE_URL"] += f"?application_name={APP_NAME}"
        if args.observe_acquire_locks:
            env.update(KEYLO_K0_OBSERVE="1", RUST_LOG="warn,sqlx::pool::acquire=info")
        if args.http_pool_failure or args.http_disconnect or args.valid_auth_disconnect or args.auth_cancel_observation:
            env["DB_POOL_SIZE"] = "1"
        if args.valid_auth_disconnect or args.lock_observation_overhead or args.auth_cancel_observation:
            env["SESSION_POLICY"] = "multi_session"
        if args.auth_cancel_observation:
            env["KEYLO_K0_AUTH_CANCEL_OBSERVE"] = "1"
        if args.single_session_cancel:
            env["SESSION_POLICY"] = "single_user_session"
        if args.lock_observation_overhead:
            # Hold synthetic auth quota constant across both paired arms.
            env["AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS"] = "2000"
        db_options = dict(host="127.0.0.1", port=pg_port, user="postgres",
                          password=pg_password, dbname="keylo_k0", connect_timeout=2,
                          application_name="keylo-k0-observer")
        def sql(query, parameters=()):
            with psycopg.connect(**db_options, autocommit=True) as conn:
                return conn.execute(query, parameters).fetchall()

        def pg_ready():
            try:
                return sql("select 1") == [(1,)]
            except psycopg.Error:
                return False

        def redis_conn():
            return redis.Redis(host="127.0.0.1", port=redis_port, username="keylo",
                               password=redis_password, decode_responses=True,
                               socket_timeout=2, socket_connect_timeout=2)

        def redis_ready():
            try:
                with redis_conn() as conn:
                    return conn.ping()
            except redis.RedisError:
                return False

        def ready():
            if process.poll() is not None:
                raise RuntimeError("Keylo terminated before readiness")
            try:
                return request(http_port, "/readyz")[0] == 200
            except OSError:
                return False

        def login(user, password):
            return request(http_port, "/v1/auth/token",
                           {"client_id": user, "client_secret": password})

        def db_stats():
            return sql("select row_to_json(s) from (select xact_commit,xact_rollback,"
                       "tup_inserted,tup_updated,tup_deleted,deadlocks,blk_read_time,"
                       "blk_write_time from pg_stat_database where datname=current_database()) s")[0][0]

        log_path = root / "keylo.log"
        pg_observation_flags = (
            ["-c", f"deadlock_timeout={SHORT_LOCK_LOG_THRESHOLD_MS if (args.natural_short_locks or args.lock_observation_overhead) else LOCK_LOG_THRESHOLD_MS}ms", "-c", "log_lock_waits=on",
             "-c", "log_line_prefix=%m [%p] %a ", "-c", "log_parameter_max_length=0",
             "-c", "log_parameter_max_length_on_error=0"]
            if args.observe_acquire_locks or args.natural_short_locks or args.lock_observation_overhead else [])
        if args.lock_observation_overhead:
            # A PostgreSQL command-line GUC overrides ALTER SYSTEM. Leave
            # log_lock_waits reloadable; both paired arms confirm the setting.
            flag = pg_observation_flags.index("log_lock_waits=on")
            del pg_observation_flags[flag - 1:flag + 1]
        schema_result = None
        try:
            pg = docker.create(f"keylo-k0-pg-{identity}", "--cpuset-cpus", cpus,
                               "--env-file", str(pg_env), IMAGES["postgres"], "postgres",
                               "-c", "listen_addresses=127.0.0.1", "-c", f"port={pg_port}",
                               "-c", "track_io_timing=on", *pg_observation_flags)
            red = docker.create(f"keylo-k0-redis-{identity}", "--cpuset-cpus", cpus,
                                "-v", f"{acl}:/tmp/keylo.acl:ro", IMAGES["redis"],
                                "redis-server", "--bind", "127.0.0.1", "--port", str(redis_port),
                                "--aclfile", "/tmp/keylo.acl", "--appendonly", "yes")
            poll(pg_ready, timeout=args.fixture_startup_timeout)
            poll(redis_ready, timeout=args.fixture_startup_timeout)
            if args.auth_commit_ack:
                from check_k0_auth_commit_ack import CommitProxy
                wire = CommitProxy(pg_port)
                env["DATABASE_URL"] = f"postgres://postgres@127.0.0.1:{wire.listen_port}/keylo_k0?application_name={APP_NAME}&sslmode=disable"
            if args.pg_cancel_wire:
                from check_k0_pg_cancel_wire import WireProxy, cancel_control
                wire = WireProxy(pg_port)
                # All application PostgreSQL connections must traverse the proxy.
                env["DATABASE_URL"] = f"postgres://postgres@127.0.0.1:{wire.listen_port}/keylo_k0?application_name={APP_NAME}&sslmode=disable"
                wire_control_before = cancel_control(wire, db_options)
            if args.login_relay_diagnostic:
                from check_k0_pg_cancel_wire import WireProxy, delta
                from check_k0_login_relay_diagnostic import (ORDER, REQUEST_TIMEOUT,
                    capture_request, sample_login, valid_response, verify_trials)
                # Run both arms sequentially on the same DB, Redis and binary;
                # restart Keylo between arms with the same one-slot pool.
                wire = WireProxy(pg_port)
                password = "Synthetic-Fixture9!" + secrets.token_hex(8)
                arms = []
                for index, arm in enumerate(ORDER, 1):
                    db_port = pg_port if arm == "direct" else wire.listen_port
                    env["DATABASE_URL"] = f"postgres://postgres@127.0.0.1:{db_port}/keylo_k0?application_name={APP_NAME}&sslmode=disable"
                    counters = wire.snapshot()
                    started = time.monotonic()
                    with log_path.open("w") as log:
                        process = subprocess.Popen(["taskset", "-c", cpus, str(binary)], cwd=root,
                                                   env=env, stdout=log, stderr=subprocess.STDOUT)
                    poll(ready, timeout=args.fixture_startup_timeout)
                    startup_ms = round((time.monotonic()-started)*1000, 3)
                    migration_count = sql("select count(*) from _sqlx_migrations where success")[0][0]
                    if migration_count != len(list((source / "migrations").glob("*.sql"))):
                        raise RuntimeError("successful migration count differs from source")
                    user = f"relay-diagnostic-{index}"
                    registration = capture_request(http_port, "/v1/auth/register",
                        {"username": user, "email": user+"@example.test", "password": password})
                    with psycopg.connect(**db_options, autocommit=True,
                                         options="-c statement_timeout=2000") as monitor:
                        observed = (sample_login(http_port, user, password, log_path, process.pid, monitor)
                                    if valid_response(registration, False) else None)
                    process.terminate()
                    try:
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=8)
                    process = None
                    # Require no old application connection before next arm.
                    poll(lambda: sql("select count(*) from pg_stat_activity where datname=current_database() and application_name=%s", (APP_NAME,)) == [(0,)], timeout=10)
                    wire_counts = delta(counters, wire.snapshot())
                    if (arm == "direct" and any(wire_counts.values())) or (arm == "relay" and wire_counts["startup"] < 1):
                        raise RuntimeError("arm transport mismatch")
                    arms.append({"trial": index, "arm": arm, "startup_ms": startup_ms,
                                 "registration": registration, "login": observed,
                                 "wire_counts": wire_counts})
                all_passed = verify_trials(arms)
                with redis_conn() as conn:
                    redis_version = conn.info("server")["redis_version"]
                schema_result = {
                    "schema_version": 1, "kind": "disposable_direct_relay_login_diagnostic",
                    "keylo_sha": revision, "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "observation_base_sha": args.observation_base_sha,
                    "runtime_binary_sha256": binary_hash,
                    "binary_origin": "prior verified isolated lifecycle fixture" if evidence is not None else "locked release build",
                    "prior_binary_evidence_sha256": hashlib.sha256(evidence).hexdigest() if evidence is not None else None,
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "helper_sha256": hashlib.sha256(Path(__file__).with_name("check_k0_login_relay_diagnostic.py").read_bytes()).hexdigest(),
                    "wire_helper_sha256": hashlib.sha256(Path(__file__).with_name("check_k0_pg_cancel_wire.py").read_bytes()).hexdigest(),
                    "cargo_lock_sha256": hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                    "rustc": cached_rustc or run(["rustc", "--version"], cwd=source),
                    "postgres_version": sql("show server_version")[0][0],
                    "redis_version": redis_version, "images": IMAGES,
                    "database_migrations": migration_count, "database_pool_size":1,
                    "session_policy":"multi_session", "affinity_cpus":cpus,
                    "request_timeout_seconds":REQUEST_TIMEOUT,
                    "fixture_startup_timeout_seconds":args.fixture_startup_timeout,
                    "all_controls_passed":all_passed, "trials":arms,
                    "scope":"balanced direct/relay normal-login diagnostic; same isolated runtime, DB, Redis; restart each arm; no cancellation or load injection",
                    "unobserved":["exact phase timing", "per-query timing", "hypervisor scheduling", "post-cancellation effects", "production latency threshold"],
                }
                return schema_result
            with log_path.open("w") as log:
                process = subprocess.Popen(["taskset", "-c", cpus, str(binary)], cwd=root,
                                           env=env, stdout=log, stderr=subprocess.STDOUT)
            poll(ready, timeout=args.fixture_startup_timeout)
            with redis_conn() as conn:
                redis_version = conn.info("server")["redis_version"]
            migrations = sql("select count(*) from _sqlx_migrations where success")[0][0]
            tables = [row[0] for row in sql("select tablename from pg_tables where "
                                          "schemaname='public' order by tablename")]
            if args.schema_only:
                # App has executed actual SQLx migrations and is ready. Snapshot
                # only fresh-fixture catalog metadata in a read-only transaction.
                with psycopg.connect(**db_options, autocommit=True,
                                     options="-c default_transaction_read_only=on") as conn:
                    with conn.transaction():
                        conn.execute("set transaction isolation level repeatable read read only")
                        if (conn.execute("show transaction_read_only").fetchone() != ("on",)
                                or conn.execute("show transaction_isolation").fetchone()
                                != ("repeatable read",)):
                            raise RuntimeError("read-only catalog snapshot not confirmed")
                        def catalog_sql(query):
                            return conn.execute(query).fetchall()
                        catalog = collect_catalog(catalog_sql, tables)
                        role_catalog = collect_role_catalog(conn, tables) if args.role_evidence else None
                migration_count = len(list((source / "migrations").glob("*.sql")))
                if migrations != migration_count:
                    raise RuntimeError("successful migration count differs from source")
                schema_result = {
                    "schema_version": 1, "kind": "disposable_public_schema_catalog",
                    "keylo_sha": revision, "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "runtime_binary_sha256": binary_hash,
                    "rustc": run(["rustc", "--version"], cwd=source),
                    "postgres_version": sql("show server_version")[0][0],
                    "redis_version": redis_version, "images": IMAGES,
                    "database_migrations": migrations, "public_tables": tables,
                    "catalog": catalog,
                    "unobserved": ["production schema or rows", "database role grants",
                                   "non-public schemas", "trigger and sequence definitions",
                                   "effective RLS behavior under alternate runtime roles"],
                }
                if args.role_evidence:
                    with psycopg.connect(**db_options, autocommit=True) as conn:
                        behavior = probe_restricted_role(conn, "users", "_sqlx_migrations")
                    schema_result.pop("catalog")
                    schema_result["kind"] = "disposable_keylo_role_evidence"
                    schema_result["role_catalog"] = role_catalog
                    schema_result["controlled_role_behavior"] = behavior
                    schema_result["role_helper_sha256"] = hashlib.sha256(
                        Path(__file__).with_name("check_k0_database_roles.py").read_bytes()).hexdigest()
                    schema_result["prior_binary_evidence_sha256"] = hashlib.sha256(evidence).hexdigest() if evidence is not None else None
                    schema_result["unobserved"] = ["production roles and grants", "routine privileges",
                                                   "non-public schemas", "actual proposed runtime role",
                                                   "RLS behavior under tenant policies"]
                # The finally block must clean successfully before this return
                # completes. Only then is the fixture-cleanup marker populated.
                return schema_result
            password = "Synthetic-Fixture9!" + secrets.token_hex(8)
            if args.lock_observation_overhead:
                from check_k0_lock_observation_overhead import paired_trials
                if migrations != len(list((source / "migrations").glob("*.sql"))):
                    raise RuntimeError("successful migration count differs from source")
                trials = paired_trials(http_port, docker, pg, db_options, process.pid, login, password)
                schema_result = {
                    "schema_version": 1, "kind": "disposable_paired_lock_observation_overhead",
                    "keylo_sha": revision, "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "helper_sha256": hashlib.sha256(Path(__file__).with_name("check_k0_lock_observation_overhead.py").read_bytes()).hexdigest(),
                    "cargo_lock_sha256": hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                    "runtime_binary_sha256": binary_hash, "rustc": cached_rustc or run(["rustc", "--version"], cwd=source),
                    "postgres_version": sql("show server_version")[0][0],
                    "redis_version": redis_version, "images": IMAGES,
                    "database_migrations": migrations, "database_pool_size": 10, "affinity_cpus": cpus,
                    "postgres_deadlock_timeout_ms": 1, "session_policy": "multi_session",
                    "fixture_global_auth_rate_limit": 2000, "trials": trials,
                    "binary_origin": ("prior verified schema fixture" if evidence is not None else "locked release build"),
                    "prior_binary_evidence_sha256": hashlib.sha256(evidence).hexdigest() if evidence is not None else None,
                    "scope": "same disposable fixture, balanced AB/BA paired 12-worker hot-account workload, 1ms deadlock timeout in both arms, only log_lock_waits toggled, disjoint synthetic identities",
                    "unobserved": ["isolated host scheduling and hypervisor pause events", "full observer cost versus default deadlock timeout",
                                   "request-to-lock attribution", "production traffic and thresholds"],
                }
                return schema_result
            if args.auth_commit_ack:
                from check_k0_auth_commit_ack import run_trials
                from check_k0_heartbeat import Heartbeat
                if migrations != len(list((source / "migrations").glob("*.sql"))):
                    raise RuntimeError("successful migration count differs from source")
                with Heartbeat(available[:4]) as heartbeat:
                    trials = run_trials(http_port, db_options, password, log_path, wire, heartbeat)
                schema_result = {
                    "schema_version":1,"kind":"disposable_auth_commit_ack",
                    "keylo_sha":revision,"source_tree_sha":run(["git","rev-parse","HEAD^{tree}"],cwd=source),
                    "observation_base_sha":args.observation_base_sha,
                    "runtime_binary_sha256":binary_hash,"rustc":run(["rustc","--version"],cwd=source),
                    "cargo_lock_sha256":hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                    "runner_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_auth_commit_ack.py").read_bytes()).hexdigest(),
                    "patch_sha256":hashlib.sha256(Path(__file__).with_name("k0_auth_cancel_observation.patch").read_bytes()).hexdigest(),
                    "heartbeat_helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_heartbeat.py").read_bytes()).hexdigest(),
                    "images":IMAGES,"postgres_version":sql("show server_version")[0][0],"redis_version":redis_version,
                    "database_migrations":migrations,"database_pool_size":1,"session_policy":"multi_session",
                    "trials":trials,"heartbeat":heartbeat.report,"wire_totals":wire.snapshot(),
                    "scope":"actual password authentication session creation; paired COMMIT not forwarded or COMMIT acknowledgement not forwarded; no automatic replay",
                    "unobserved":["single-session takeover","refresh rotation","production network and load"],
                }
                if isinstance(trials, dict):
                    schema_result["kind"] = "disposable_failed_auth_commit_ack"
                    schema_result["diagnostic"] = schema_result.pop("trials")
                    schema_result["all_controls_passed"] = False
                return schema_result
            if args.single_session_cancel:
                from check_k0_single_session_cancel import run_trials
                if migrations != len(list((source / "migrations").glob("*.sql"))):
                    raise RuntimeError("successful migration count differs from source")
                from check_k0_heartbeat import Heartbeat
                with Heartbeat(available[:4]) as heartbeat:
                    trials = run_trials(http_port, db_options, password, log_path, heartbeat)
                schema_result = {
                    "schema_version":1,"kind":"disposable_single_user_session_takeover_cancel",
                    "keylo_sha":revision,"source_tree_sha":run(["git","rev-parse","HEAD^{tree}"],cwd=source),
                    "observation_base_sha":args.observation_base_sha,
                    "runtime_binary_sha256":binary_hash,"rustc":run(["rustc","--version"],cwd=source),
                    "cargo_lock_sha256":hashlib.sha256((source/"Cargo.lock").read_bytes()).hexdigest(),
                    "runner_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_single_session_cancel.py").read_bytes()).hexdigest(),
                    "patch_sha256":hashlib.sha256(Path(__file__).with_name("k0_auth_cancel_observation.patch").read_bytes()).hexdigest(),
                    "images":IMAGES,"postgres_version":sql("show server_version")[0][0],"redis_version":redis_version,
                    "database_migrations":migrations,"database_pool_size":1,"session_policy":"single_user_session",
                    "trials":trials,"heartbeat":heartbeat.report,
                    "heartbeat_helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_heartbeat.py").read_bytes()).hexdigest(),
                    "scope":"isolated password user forced takeover before revoke or after revoke before new token insert; old refresh and recovery controls",
                    "unobserved":["other policies and principals","COMMIT acknowledgement loss in actual auth path","production network and load"],
                }
                return schema_result
            if args.valid_auth_disconnect or args.auth_cancel_observation:
                if migrations != len(list((source / "migrations").glob("*.sql"))):
                    raise RuntimeError("successful migration count differs from source")
                heartbeat_result = None
                if wire is not None:
                    from check_k0_heartbeat import Heartbeat
                    with Heartbeat(available[:4]) as heartbeat:
                        trials = valid_disconnect_trials(http_port, db_options, sql, password,
                                                         log_path, wire, process.pid, heartbeat)
                    heartbeat_result = heartbeat.report
                else:
                    trials = valid_disconnect_trials(http_port, db_options, sql, password,
                                                     log_path if args.auth_cancel_observation else None, wire, process.pid)
                if isinstance(trials, dict):
                    from check_k0_pg_cancel_wire import verify_failed_wire_diagnostic
                    verify_failed_wire_diagnostic(trials)
                    schema_result = {
                        "schema_version":1, "kind":"disposable_failed_auth_cancel_wire_diagnostic",
                        "all_controls_passed":False,
                        "keylo_sha":revision, "source_tree_sha":run(["git","rev-parse","HEAD^{tree}"],cwd=source),
                        "observation_base_sha":args.observation_base_sha,
                        "runtime_binary_sha256":binary_hash,
                        "patch_sha256":hashlib.sha256(Path(__file__).with_name("k0_auth_cancel_observation.patch").read_bytes()).hexdigest(),
                        "prior_binary_evidence_sha256":hashlib.sha256(evidence).hexdigest() if evidence is not None else None,
                        "heartbeat":heartbeat_result,
                        "heartbeat_helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_heartbeat.py").read_bytes()).hexdigest(),
                        "runner_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                        "wire_helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_pg_cancel_wire.py").read_bytes()).hexdigest(),
                        "diagnostic_helper_sha256":hashlib.sha256(Path(__file__).with_name("check_k0_login_relay_diagnostic.py").read_bytes()).hexdigest(),
                        "cargo_lock_sha256":hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                        "rustc":cached_rustc or run(["rustc","--version"],cwd=source),
                        "postgres_version":sql("show server_version")[0][0], "redis_version":redis_version,
                        "images":IMAGES, "database_migrations":migrations, "database_pool_size":1,
                        "request_timeout_seconds":12, "wire_control_before":wire_control_before,
                        "post_control_executed":False, "diagnostic":trials,
                        "scope":"failed normal-login control after controlled disconnect; no six-trial acceptance",
                    }
                    return schema_result
                schema_result = {
                    "schema_version": 1, "kind": "disposable_valid_auth_disconnect",
                    "keylo_sha": revision, "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "cargo_lock_sha256": hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                    "runtime_binary_sha256": binary_hash, "rustc": cached_rustc or run(["rustc", "--version"], cwd=source),
                    "postgres_version": sql("show server_version")[0][0],
                    "redis_version": redis_version, "images": IMAGES,
                    "database_migrations": migrations, "database_pool_size": 1,
                    "session_policy": "multi_session", "trials": trials,
                    "binary_origin": ("prior verified schema fixture" if evidence is not None else "locked release build"),
                    "prior_binary_evidence_sha256": hashlib.sha256(evidence).hexdigest() if evidence is not None else None,
                    "scope": "unmodified runtime; valid credentials; socket close before user lookup or before session insert; aggregate state counts after lock release; positive control",
                    "unobserved": ["handler future drop or cancellation signals", "token delivery or replay",
                                   "single-session takeover", "production policy", "other side effects"],
                }
                if args.auth_cancel_observation:
                    schema_result["kind"] = "disposable_instrumented_auth_cancel_observation"
                    schema_result["scope"] = "isolated lifecycle marker patch; not unmodified runtime; six controlled valid-auth disconnects"
                    schema_result["observation_base_sha"] = args.observation_base_sha
                    schema_result["patch_sha256"] = hashlib.sha256(Path(__file__).with_name("k0_auth_cancel_observation.patch").read_bytes()).hexdigest()
                    schema_result["helper_sha256"] = hashlib.sha256(Path(__file__).with_name("check_k0_auth_cancel_observation.py").read_bytes()).hexdigest()
                    schema_result["unobserved"] = ["database cancellation signals", "server backend termination before external lock release",
                                                   "other request paths and single-session takeover", "production runtime and policy",
                                                   "precise cancellation timing and marker overhead"]
                if wire is not None:
                    from check_k0_pg_cancel_wire import cancel_control, delta
                    schema_result["kind"] = "disposable_auth_cancel_wire_observation"
                    schema_result["fixture_startup_timeout_seconds"] = args.fixture_startup_timeout
                    schema_result["binary_origin"] = ("prior verified isolated lifecycle fixture"
                                                      if evidence is not None else "locked release build")
                    schema_result["scope"] = "isolated instrumented runtime; all application DB connections through loopback plaintext startup classifier; positive cancellation controls bracketing six trials"
                    schema_result["wire_helper_sha256"] = hashlib.sha256(Path(__file__).with_name("check_k0_pg_cancel_wire.py").read_bytes()).hexdigest()
                    schema_result["heartbeat"] = heartbeat_result
                    schema_result["heartbeat_helper_sha256"] = hashlib.sha256(Path(__file__).with_name("check_k0_heartbeat.py").read_bytes()).hexdigest()
                    schema_result["wire_control_before"] = wire_control_before
                    schema_result["wire_control_after"] = cancel_control(wire, db_options)
                    schema_result["wire_totals"] = delta({k:0 for k in wire.snapshot()}, wire.snapshot())
                    schema_result["unobserved"] = ["exact SQLx internal permit release time", "TLS cancellation traffic", "other request paths and production policy", "timing without loopback proxy and lifecycle marker"]
                return schema_result
            if args.natural_short_locks:
                if migrations != len(list((source / "migrations").glob("*.sql"))):
                    raise RuntimeError("successful migration count differs from source")
                calibration, trials = natural_short_lock_trials(
                    http_port, docker, pg, db_options, sql, process.pid, login, password)
                schema_result = {
                    "schema_version": 1, "kind": "disposable_natural_short_locks",
                    "keylo_sha": revision, "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "cargo_lock_sha256": hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                    "runtime_binary_sha256": binary_hash, "rustc": cached_rustc or run(["rustc", "--version"], cwd=source),
                    "postgres_version": sql("show server_version")[0][0],
                    "redis_version": redis_version, "images": IMAGES,
                    "database_migrations": migrations, "database_pool_size": 10, "affinity_cpus": cpus,
                    "postgres_log_lock_wait_threshold_ms": SHORT_LOCK_LOG_THRESHOLD_MS,
                    "calibration_separate_window": calibration, "trials": trials,
                    "binary_origin": ("prior verified schema fixture" if evidence is not None else "locked release build"),
                    "prior_binary_evidence_sha256": hashlib.sha256(evidence).hexdigest() if evidence is not None else None,
                    "scope": "unmodified runtime and 1ms PostgreSQL heavyweight lock logs; mixed 4-worker and hot-account 12-worker profiles; no injected lock in workload",
                    "unobserved": ["waits shorter than log threshold", "failed or cancelled lock waits",
                                   "LWLock and other wait types", "exact per-request attribution",
                                   "observer overhead and exclusive host resources", "production workload"],
                }
                return schema_result
            if args.http_pool_failure or args.http_disconnect:
                user = "http-pool-fixture"
                assert_response(request(http_port, "/v1/auth/register", {
                    "username": user, "email": user + "@example.test", "password": password}), 200)
                assert_response(login(user, password), 200, credential=True)
                if migrations != len(list((source / "migrations").glob("*.sql"))):
                    raise RuntimeError("successful migration count differs from source")
                schema_result = {
                    "schema_version": 1, "kind": ("disposable_http_disconnect" if args.http_disconnect
                                                    else "disposable_http_pool_failure"),
                    "keylo_sha": revision, "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "cargo_lock_sha256": hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
                    "runtime_binary_sha256": binary_hash,
                    "rustc": run(["rustc", "--version"], cwd=source),
                    "postgres_version": sql("show server_version")[0][0],
                    "redis_version": redis_version, "images": IMAGES,
                    "database_migrations": migrations, "database_pool_size": 1,
                    "scope": "unmodified runtime with controlled disposable single-connection pool",
                    "binary_origin": ("prior verified schema fixture" if evidence is not None else "locked release build"),
                    "prior_binary_evidence_sha256": hashlib.sha256(evidence).hexdigest() if evidence is not None else None,
                    "trials": (http_disconnect_trials(http_port, db_options, sql, user, password)
                               if args.http_disconnect else
                               http_pool_failure_trials(http_port, db_options, sql, log_path, user, password)),
                    "unobserved": (["HTTP handler cancellation internals", "database cancellation signal",
                                    "valid-auth disconnect side effects", "production configuration",
                                    "natural workload attribution"] if args.http_disconnect else
                                   ["HTTP client disconnect cancellation", "cancel after permit acquisition",
                                    "connection establishment failure", "production pool configuration",
                                    "natural workload attribution"]),
                }
                return schema_result
            accounts = [f"baseline-user-{i}" for i in range(8)]
            for user in accounts:
                assert_response(request(http_port, "/v1/auth/register", {
                    "username": user, "email": user + "@example.test", "password": password}), 200)
                assert_response(login(user, password), 200, credential=True)
            for _ in range(4):
                assert_response(request(http_port, "/readyz"), 200)
                assert_response(request(http_port, "/.well-known/jwks.json"), 200)
            trials = []
            for seed in SEEDS:
                before = usage(process.pid)
                stats_before = db_stats()
                def work(job):
                    kind, user, expected = job
                    if kind.startswith("login"):
                        response = login(user, password if kind == "login_ok" else "wrong-fixture")
                    else:
                        response = request(http_port, "/readyz" if kind == "readyz"
                                           else "/.well-known/jwks.json")
                    assert_response(response, expected, credential=kind == "login_ok")
                    return kind, response[0], response[2], time.perf_counter()

                # Track database lock-wait snapshots during each trial. The sampler
                # records counts, not SQL, IDs, or connection details. Sampling is
                # not a per-request database lock duration distribution.
                snapshots = []
                observation_start = (observe_start(docker, pg, log_path)
                                     if args.observe_acquire_locks else None)
                start = time.perf_counter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
                    jobs = workload(seed, accounts)
                    if args.unknown_login_profile:
                        from check_k0_unknown_login_diagnostic import profile_jobs
                        jobs = profile_jobs(jobs, args.unknown_login_profile)
                    futures = [executor.submit(work, job) for job in jobs]
                    while not all(future.done() for future in futures):
                        snapshots.append(sql("select count(*) from pg_stat_activity where "
                                             "datname=current_database() and backend_type='client backend' "
                                             "and wait_event_type='Lock' and pid <> pg_backend_pid()")[0][0])
                        time.sleep(.02)
                    rows = [future.result() for future in futures]
                elapsed = max(row[3] for row in rows) - start
                after = usage(process.pid)
                observation = (observe_end(docker, pg, log_path, observation_start)
                               if observation_start is not None else None)
                time.sleep(1.1)
                stats_after = db_stats()
                trials.append({"seed": seed, **metrics(rows, elapsed),
                               "keylo_cpu_seconds": round(after["cpu_seconds"] - before["cpu_seconds"], 4),
                               "keylo_peak_rss_kib": after["peak_rss_kib"],
                               "database_stats_delta": {key: round(stats_after[key] - value, 3)
                                                        for key, value in stats_before.items()},
                               "lock_wait_sample_count": len(snapshots),
                               "lock_wait_positive_samples": sum(value > 0 for value in snapshots),
                               "lock_wait_max_backends": max(snapshots, default=0)})
                if args.unknown_login_profile:
                    # Synthetic latency values only; never export users, payloads, or tokens.
                    trials[-1]["unknown_login_samples_ms"] = [round(row[2], 3) for row in rows
                                                              if row[0] == "login_unknown"]
                if observation is not None:
                    trials[-1]["observed_durations"] = observation
            # Controlled blocking is a separate experiment, not natural traffic.
            lock_probes = []
            holds = CONTROLLED_LOCK_HOLDS_MS if args.observe_acquire_locks else (0,)
            for index, hold_ms in enumerate(holds):
                observation_start = (observe_start(docker, pg, log_path)
                                     if args.observe_acquire_locks else None)
                with psycopg.connect(**db_options) as blocker:
                    blocker_pid = blocker.info.backend_pid
                    blocker.execute("lock table users in access exclusive mode")
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                        future = executor.submit(login, f"baseline-lock-probe-{index}",
                                                 "wrong-fixture")
                        try:
                            waiter = []
                            def blocked():
                                rows = sql("select pid from pg_stat_activity where "
                                           "datname=current_database() and "
                                           "%s = any(pg_blocking_pids(pid))", (blocker_pid,))
                                if len(rows) != 1:
                                    return False
                                waiter[:] = [rows[0][0]]
                                return True

                            poll(blocked, timeout=5)
                            detected = time.monotonic()
                            time.sleep(hold_ms / 1000)
                        finally:
                            releasing = time.monotonic()
                            blocker.rollback()
                        response = future.result(timeout=12)
                        completed = time.monotonic()
                        assert_response(response, 401)
                        probe = {"blocking_observed": True, "http_status": response[0],
                                 "request_elapsed_ms": round(response[2], 3),
                                 "hold_after_detection_ms": hold_ms,
                                 "release_to_response_ms_upper_bound":
                                     round((completed - releasing) * 1000, 3),
                                 "detection_to_response_ms_upper_bound":
                                     round((completed - detected) * 1000, 3)}
                if observation_start is not None:
                    observation = observe_end(docker, pg, log_path, observation_start, waiter[0])
                    completed_locks = observation["postgres_lock_waits_at_or_above_threshold"]["completed"]
                    if completed_locks["count"] == 0 or completed_locks["max_ms"] < hold_ms:
                        raise RuntimeError("controlled PostgreSQL lock duration not confirmed")
                    probe["observed_durations"] = observation
                lock_probes.append(probe)
            for _ in range(5):
                assert_response(login("baseline-lock-user", "wrong-fixture"), 401)
            assert_response(login("baseline-lock-user", "wrong-fixture"), 429)
            # Use a controlled key in the current fixed bucket. Reject a boundary
            # crossing rather than treating an unrelated bucket as recovery.
            bucket = int(time.time()) // 60
            key = f"keylo:auth:rate:127.0.0.1:baseline-corrupt:{bucket}"
            with redis_conn() as conn:
                conn.set(key, "not-an-integer", ex=60)
                assert_response(login("baseline-corrupt", "wrong-fixture"), 429)
                if int(time.time()) // 60 != bucket:
                    raise RuntimeError("fixed bucket crossed during corrupt counter probe")
                conn.delete(key)
            assert_response(login("baseline-corrupt", "wrong-fixture"), 401)
            docker.call("stop", "-t", "2", red)
            try:
                failures = [login(f"baseline-outage-{i}", "wrong-fixture") for i in range(5)]
                for failure in failures:
                    assert_response(failure, 429)
            finally:
                docker.call("start", red)
                poll(redis_ready)
            assert_response(login("baseline-recovery", "wrong-fixture"), 401)
            result = {"schema_version": 1, "keylo_sha": revision,
                      "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                      "measurement_notes": [
                          "nearest-rank percentiles; throughput ends at the last response",
                          "PostgreSQL counter deltas include observer connections and asynchronous statistics",
                          "CPU affinity is shared, not an exclusive allocation",
                          "sampled lock counts do not measure every lock duration"],
                      "runtime_binary_sha256": binary_hash,
                      "rustc": run(["rustc", "--version"], cwd=source),
                      "docker_version": docker_version, "images": IMAGES,
                      "postgres_version": sql("show server_version")[0][0],
                      "redis_version": redis_version, "database_migrations": migrations,
                      "public_tables": tables, "affinity_cpus": cpus, "concurrency": 4,
                      "database_pool_size": 10, "trials": trials, "lock_probe": lock_probes[0],
                      "security_checks": {"lock_threshold": 5, "malformed_counter": "denied_then_recovered",
                                          "redis_outage_requests": len(failures),
                                          "redis_outage_denied": sum(f[0] == 429 for f in failures),
                                          "redis_outage_max_ms": round(max(f[2] for f in failures), 3),
                                          "redis_recovery": True},
                      "unobserved": ["actual SQLx acquisition duration distribution",
                                     "database lock duration distribution", "exclusive host resources",
                                     "production traffic", "full vector adapters"]}
            if args.unknown_login_profile:
                result["kind"] = "disposable_unknown_login_profile"
                result["profile"] = args.unknown_login_profile
            if args.observe_acquire_locks:
                result["schema_version"] = 2
                result["observation"] = {
                    "base_sha": args.observation_base_sha,
                    "source_tree_sha": run(["git", "rev-parse", "HEAD^{tree}"], cwd=source),
                    "patch_sha256": hashlib.sha256(OBSERVATION_PATCH.read_bytes()).hexdigest(),
                    "postgres_log_lock_wait_threshold_ms": LOCK_LOG_THRESHOLD_MS,
                    "controlled_lock_probes": lock_probes,
                    "scope": "isolated instrumented build; not unmodified runtime",
                    "method": "SQLx successful acquisitions and PostgreSQL completed lock log events, aggregated within workload/probe windows",
                }
                result["unobserved"] = [
                    "SQLx unsuccessful/cancelled acquisitions and semaphore-only wait",
                    "PostgreSQL lock waits below log threshold or unsuccessful waits",
                    "exact request-to-pool or request-to-lock attribution",
                    "exclusive host resources", "production traffic", "full vector adapters"]
        finally:
            try:
                if process is not None:
                    process.terminate()
                    try:
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=8)
            finally:
                try:
                    if wire is not None:
                        wire.close()
                finally:
                    docker.cleanup()
            if schema_result is not None:
                schema_result["fixture_cleanup_confirmed"] = True
        result["fixture_cleanup_confirmed"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--docker-sudo", action="store_true")
    parser.add_argument("--confirm-disposable-local-docker", action="store_true", required=True)
    parser.add_argument("--observe-acquire-locks", action="store_true")
    parser.add_argument("--observation-base-sha")
    parser.add_argument("--schema-only", action="store_true",
                        help="capture disposable public catalog after actual migrations; no load test")
    parser.add_argument("--http-pool-failure", action="store_true",
                        help="verify HTTP readiness and authentication under controlled pool contention")
    parser.add_argument("--http-disconnect", action="store_true",
                        help="observe PostgreSQL lock waiter after controlled HTTP socket disconnect")
    parser.add_argument("--auth-cancel-observation", action="store_true",
                        help="validate isolated lifecycle patch and observe pending auth handler drop")
    parser.add_argument("--fixture-startup-timeout", type=int, default=45,
                        help="disposable service startup and Docker command timeout only, in seconds")
    parser.add_argument("--login-relay-diagnostic", action="store_true",
                        help="compare normal login via direct and relay DB connections on isolated runtime")
    parser.add_argument("--auth-commit-ack", action="store_true",
                        help="observe actual session creation transaction with isolated COMMIT acknowledgement fault")
    parser.add_argument("--single-session-cancel", action="store_true",
                        help="observe forced single-user takeover before revoke or before new token insertion")
    parser.add_argument("--pg-cancel-wire", action="store_true",
                        help="add loopback plaintext wire observation and recovery probe to auth cancellation mode")
    parser.add_argument("--observation-target-dir", type=Path,
                        help="optional dedicated target cache for isolated auth lifecycle build only")
    parser.add_argument("--lock-observation-overhead", action="store_true",
                        help="paired lock logging on/off measurement, both arms use 1ms deadlock timeout")
    parser.add_argument("--valid-auth-disconnect", action="store_true",
                        help="observe aggregate state after valid login disconnects at two controlled stages")
    parser.add_argument("--natural-short-locks", action="store_true",
                        help="measure natural heavyweight lock completions using 1ms PostgreSQL log threshold")
    parser.add_argument("--verified-binary-evidence", type=Path,
                        help="reuse matching prior schema fixture binary in supported isolated modes")
    parser.add_argument("--role-evidence", action="store_true",
                        help="schema-only mode with actual role catalog and rollback-only privilege probes")
    parser.add_argument("--unknown-login-profile", choices=("mixed", "without_measured_success"),
                        help="independent diagnostic only: replace measured successful logins with readiness")
    args = parser.parse_args()
    if not 45 <= args.fixture_startup_timeout <= 600:
        parser.error("fixture startup timeout must be between 45 and 600 seconds")
    if (args.pg_cancel_wire or args.login_relay_diagnostic) and not args.auth_cancel_observation:
        parser.error("wire observation requires isolated auth cancellation mode")
    if args.auth_commit_ack and (not args.auth_cancel_observation or args.pg_cancel_wire
                                 or args.login_relay_diagnostic or args.single_session_cancel
                                 or args.verified_binary_evidence):
        parser.error("auth COMMIT observation requires its own freshly built lifecycle fixture")
    if args.single_session_cancel and (not args.auth_cancel_observation or args.pg_cancel_wire or args.login_relay_diagnostic):
        parser.error("single-session cancellation requires its own isolated lifecycle observation")
    if args.pg_cancel_wire and args.login_relay_diagnostic:
        parser.error("normal-login diagnostic and cancellation wire experiment are separate")
    if args.role_evidence and not args.schema_only:
        parser.error("role evidence requires schema-only mode")
    if args.verified_binary_evidence and not (args.http_pool_failure or args.http_disconnect or args.role_evidence or args.natural_short_locks or args.valid_auth_disconnect or args.lock_observation_overhead or args.pg_cancel_wire or args.login_relay_diagnostic):
        parser.error("verified binary reuse is limited to HTTP failure, role evidence and supported observation modes")
    if sum((args.http_pool_failure, args.http_disconnect, args.schema_only, args.observe_acquire_locks, args.natural_short_locks, args.valid_auth_disconnect, args.lock_observation_overhead, args.auth_cancel_observation, bool(args.unknown_login_profile))) > 1:
        parser.error("experiment modes are mutually exclusive")
    if (args.observe_acquire_locks or args.auth_cancel_observation) != bool(args.observation_base_sha):
        parser.error("isolated observation requires a matching --observation-base-sha")
    if args.observation_target_dir and not args.auth_cancel_observation:
        parser.error("target cache override is restricted to isolated auth observation")
    if args.schema_only and args.observe_acquire_locks:
        parser.error("schema-only mode is separate from timing observation")
    if args.output.exists() or len(args.expected_sha) != 40:
        parser.error("require a new output file and full expected SHA")
    result = benchmark(args)
    publish(args.output, result)
    if result.get("kind") == "disposable_failed_auth_commit_ack":
        print("K0 auth COMMIT experiment failed: aggregate diagnostic preserved, no acceptance")
        raise SystemExit(1)
    if result.get("kind") == "disposable_failed_auth_cancel_wire_diagnostic":
        print("K0 cancellation experiment failed: diagnostic preserved, no acceptance")
        raise SystemExit(1)
    if args.schema_only:
        print("K0 schema catalog complete; fixture cleanup confirmed")
    elif args.http_pool_failure:
        print("K0 HTTP pool failure complete; two trials and fixture cleanup confirmed")
    elif args.http_disconnect:
        print("K0 HTTP disconnect observation complete; three trials and fixture cleanup confirmed")
    elif args.lock_observation_overhead:
        print("K0 paired log observation complete; 1200 requests and cleanup confirmed")
    elif args.login_relay_diagnostic:
        print("K0 paired normal-login diagnostic recorded; inspect all_controls_passed and fixture cleanup")
    elif args.auth_commit_ack:
        print("K0 auth COMMIT acknowledgement observation complete; six trials and cleanup confirmed")
    elif args.single_session_cancel:
        print("K0 forced single-user takeover cancellation complete; six trials and cleanup confirmed")
    elif args.auth_cancel_observation:
        print("K0 isolated handler lifecycle observation complete; six trials and cleanup confirmed")
    elif args.valid_auth_disconnect:
        print("K0 valid-auth disconnect observation complete; six trials and cleanup confirmed")
    elif args.natural_short_locks:
        print("K0 natural short-lock observation complete; 600 requests and fixture cleanup confirmed")
    elif args.unknown_login_profile:
        print("K0 unknown-login diagnostic profile complete; fixture cleanup confirmed")
    else:
        print("K0 baseline complete; fixture cleanup confirmed; 300 requests measured")


if __name__ == "__main__":
    main()
