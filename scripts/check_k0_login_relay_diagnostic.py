"""Paired direct/proxy login diagnostic in a single disposable database.

Do not treat timeouts as success. Retain static lifecycle markers and elapsed
times only; neither HTTP response bodies nor SQL text reach the evidence.
"""
import concurrent.futures
import math
import time

from check_k0_auth_cancel_observation import PHASES, read_markers
from check_k0_runtime_baseline import request, usage, valid_disconnect_counts

ORDER = ("direct", "relay", "relay", "direct")
REQUEST_TIMEOUT = 12
EXPECTED = [f"phase:{p}" for p in PHASES] + ["drop:returned_success"]


def capture_request(port, path, data):
    started = time.monotonic()
    try:
        status, body, elapsed = request(port, path, data, timeout=REQUEST_TIMEOUT)
        return {"outcome": "response", "status": status, "credential": bool(body.get("access_token")),
                "elapsed_ms": round(elapsed, 3)}
    except TimeoutError:
        return {"outcome": "timeout", "status": None, "credential": None,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    except OSError:
        return {"outcome": "transport_error", "status": None, "credential": None,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}


def sample_login(port, user, password, log, pid, monitor, heartbeat=None, label=None):
    offset = log.stat().st_size
    start = time.monotonic()
    before = usage(pid)["cpu_seconds"]
    events = []
    gap = 0.0
    previous = start
    samples = 0
    states = set()
    def timed_request():
        started_ns = time.monotonic_ns()
        result = capture_request(port, "/v1/auth/token",
                                 {"client_id": user, "client_secret": password})
        return result, started_ns, time.monotonic_ns()

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(timed_request)
        while True:
            now = time.monotonic()
            gap = max(gap, (now - previous) * 1000)
            previous = now
            markers = read_markers(log, offset)
            if markers[:len(events)] != [event["marker"] for event in events]:
                raise RuntimeError("login lifecycle marker history changed")
            events.extend({"marker": marker, "observed_ms": round((now - start) * 1000, 3)}
                          for marker in markers[len(events):])
            # No SQL text, query parameters, backend IDs or client identifiers.
            rows = monitor.execute(
                "select state, wait_event_type from pg_stat_activity "
                "where datname=current_database() and application_name=%s",
                ("keylo-k0-runtime",)).fetchall()
            states.update((state or "none", wait or "none") for state, wait in rows)
            samples += 1
            if future.done():
                result, http_start_ns, http_end_ns = future.result()
                if heartbeat is not None:
                    heartbeat.mark(label + "_http", http_start_ns, http_end_ns)
                break
            time.sleep(.1)
    # One final snapshot after the HTTP exchange; no assertion that a marker
    # timestamp represents the exact handler event time.
    now = time.monotonic()
    markers = read_markers(log, offset)
    if markers[:len(events)] != [event["marker"] for event in events]:
        raise RuntimeError("login lifecycle marker history changed")
    events.extend({"marker": marker, "observed_ms": round((now - start) * 1000, 3)}
                  for marker in markers[len(events):])
    result.update(markers=events, observed_db_states=[list(row) for row in sorted(states)],
                  samples=samples, max_sample_gap_ms=round(max(gap, (now-previous)*1000), 3),
                  process_cpu_ms=round(max(0, usage(pid)["cpu_seconds"]-before)*1000, 3),
                  state_counts=valid_disconnect_counts(monitor, user))
    return result


def valid_response(result, credential):
    return (result["outcome"] == "response" and result["status"] == 200
            and result["credential"] is credential)


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def verify_response(row):
    if (row["outcome"] not in ("response", "timeout", "transport_error")
            or not number(row["elapsed_ms"])):
        raise RuntimeError("invalid HTTP observation")
    if row["outcome"] == "response":
        if type(row["status"]) is not int or not 100 <= row["status"] <= 599 or type(row["credential"]) is not bool:
            raise RuntimeError("invalid HTTP response classification")
    elif row["status"] is not None or row["credential"] is not None:
        raise RuntimeError("failed response cannot imply credential issuance")


def verify_trials(trials):
    if len(trials) != len(ORDER):
        raise RuntimeError("expected balanced paired diagnostic")
    for index, (arm, trial) in enumerate(zip(ORDER, trials), 1):
        if (trial["arm"] != arm or trial["trial"] != index
                or not number(trial["startup_ms"])):
            raise RuntimeError("diagnostic arm mismatch")
        register = trial["registration"]
        verify_response(register)
        login = trial["login"]
        if not valid_response(register, False):
            if login is not None:
                raise RuntimeError("login attempted without verified registration")
            continue
        if login is None:
            raise RuntimeError("missing login diagnostic")
        verify_response(login)
        for key in ("max_sample_gap_ms", "process_cpu_ms"):
            if not number(login[key]):
                raise RuntimeError("invalid diagnostic timing")
        if type(login["samples"]) is not int or login["samples"] < 1:
            raise RuntimeError("missing database observations")
        marker_names = [event["marker"] for event in login["markers"]]
        durations = [event["observed_ms"] for event in login["markers"]]
        if (any(not number(x) for x in durations) or durations != sorted(durations)
                or any(m not in EXPECTED + [f"drop:{p}" for p in PHASES] for m in marker_names)):
            raise RuntimeError("invalid lifecycle observation")
        if valid_response(login, True):
            if marker_names != EXPECTED or login["state_counts"] != {
                    "sessions":1,"token_rows":1,"active_pairs":1,"success_audits":1}:
                raise RuntimeError("normal login control state inconsistent")
        # Failed HTTP results remain explicit observations, not passing controls.
    return all(valid_response(t["registration"], False) and valid_response(t["login"], True)
               for t in trials)
