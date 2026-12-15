"""Disposable loopback-only auth session COMMIT acknowledgement fault experiment.

No SQL, credentials, PostgreSQL identifiers or token bytes are published.
A cut requires the frozen handler marker and two actual INSERT acknowledgements
on the same application connection before its exact Simple Query COMMIT.
"""
import asyncio
import math
import struct
import time

from check_k0_auth_cancel_observation import PHASES, read_markers
from check_k0_pg_cancel_wire import WireProxy, classify_header
from check_k0_runtime_baseline import (
    APP_NAME, assert_response, poll, request, valid_disconnect_counts,
    verify_http_pool_denial,
)

ARMS = ("before_commit", "after_commit") * 3
PENDING = [f"phase:{p}" for p in PHASES[:4]]
SUCCESS = [f"phase:{p}" for p in PHASES] + ["drop:returned_success"]
MAX_FRAME = 16 * 1024 * 1024


async def read_frame(reader):
    header = await reader.readexactly(5)
    size = struct.unpack("!I", header[1:])[0]
    if not 4 <= size <= MAX_FRAME:
        raise ValueError("invalid PostgreSQL fixture frame size")
    return header, await reader.readexactly(size - 4)


class CutState:
    def __init__(self, arm):
        if arm not in ARMS:
            raise ValueError("unknown fault arm")
        self.arm = arm
        self.inserts = 0
        self.commit_forwarded = False
        self.cut = None

    def frontend(self, tag, payload, markers):
        if markers != PENDING or (tag, payload) != (b"Q", b"COMMIT\0"):
            return False
        if self.inserts != 2 or self.cut or self.commit_forwarded:
            raise RuntimeError("unexpected session COMMIT boundary")
        if self.arm == "before_commit":
            self.cut = "commit_not_forwarded"
            return True
        self.commit_forwarded = True
        return False

    def backend(self, tag, payload, markers):
        if markers != PENDING:
            return False
        if (tag, payload) == (b"C", b"INSERT 0 1\0"):
            self.inserts += 1
        if self.commit_forwarded and (tag, payload) == (b"C", b"COMMIT\0"):
            self.cut = "commit_complete_not_forwarded"
            return True
        return False

    def report(self):
        return dict(inserts=self.inserts, commit_forwarded=self.commit_forwarded, cut=self.cut)


class CommitProxy(WireProxy):
    """One armed, sequential HTTP trial at a time; startup is always transparent."""

    def __init__(self, port):
        self.arm_spec = None
        self.state = None
        self.owner = None
        super().__init__(port)

    async def _arm(self, arm, path, offset):
        if self.arm_spec is not None:
            raise RuntimeError("fault already armed")
        self.arm_spec = (path, offset)
        self.state = CutState(arm)
        self.owner = None

    def arm(self, arm, path, offset):
        self.submit(self._arm(arm, path, offset))

    async def _finish(self):
        result = self.state.report()
        self.arm_spec = None
        self.owner = None
        self.state = None
        return result

    def finish(self):
        return self.submit(self._finish())

    def _cut(self, task, direction, tag, payload):
        if self.arm_spec is None or self.state.cut:
            return False
        if not ((direction == "frontend" and tag == b"Q" and payload == b"COMMIT\0")
                or (direction == "backend" and tag == b"C")):
            return False
        markers = read_markers(*self.arm_spec)
        if markers != PENDING:
            return False
        if self.owner is None:
            self.owner = task
        if self.owner is not task:
            raise RuntimeError("multiple application connections in target transaction")
        return getattr(self.state, direction)(tag, payload, markers)

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        back = None
        pumps = []
        try:
            header = await asyncio.wait_for(reader.readexactly(8), 5)
            if classify_header(header) != "startup":
                raise ValueError("expected plaintext startup only")
            length = struct.unpack("!I", header[:4])[0]
            suffix = await asyncio.wait_for(reader.readexactly(length - 8), 5)
            peer, back = await asyncio.open_connection("127.0.0.1", self.port)
            back.write(header + suffix)
            await back.drain()
            del suffix
            self.add("startup")

            async def pump(src, dst, direction):
                while True:
                    try:
                        frame, payload = await read_frame(src)
                    except asyncio.IncompleteReadError as exc:
                        if exc.partial or exc.expected != 5:
                            raise
                        return
                    if self._cut(task, direction, frame[:1], payload):
                        return
                    dst.write(frame + payload)
                    await dst.drain()

            pumps = [asyncio.create_task(pump(reader, back, "frontend")),
                     asyncio.create_task(pump(peer, writer, "backend"))]
            done, _ = await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            for item in done:
                item.result()
        except (ValueError, RuntimeError, OSError, asyncio.IncompleteReadError, TimeoutError):
            self.add("relay_error")
        finally:
            for item in pumps:
                item.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            for dst in (writer, back):
                if dst is not None:
                    dst.close()
            for dst in (writer, back):
                if dst is not None:
                    try:
                        await dst.wait_closed()
                    except OSError:
                        pass
            self.tasks.discard(task)


def state(n, audits):
    return dict(sessions=n, token_rows=n, active_pairs=n, success_audits=audits)


def denial_summary(response):
    """Publish only fixed comparisons, never the actual error or response body."""
    status, body, elapsed = response
    return dict(status=status, code_matches=type(body.get("code")) is int and body["code"] == 1006,
                error_matches=body.get("error") == "database_error",
                message_matches=body.get("message") == "Database error",
                credential_fields_absent=not any(k in body for k in
                    ("access_token", "refresh_token", "id_token")),
                exact_public_body=body == {"code": 1006, "error": "database_error",
                                           "message": "Database error"},
                finite_elapsed=type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0)


def verify_auth_denial(response):
    # Frozen src/errors.rs maps DatabaseError(_) to a redacted public code.
    # "Failed to create refresh session" is an internal diagnostic, not API data.
    verify_http_pool_denial(response, 500, "database_error")
    summary = denial_summary(response)
    if summary["code_matches"] is not True:
        raise RuntimeError("authentication database error code type changed")
    return summary


def verify_trial(row, i, arm):
    before = arm == "before_commit"
    n = 0 if before else 1
    if (row["trial"] != i or row["arm"] != arm
            or row["wire"] != dict(inserts=2, commit_forwarded=not before,
                cut="commit_not_forwarded" if before else "commit_complete_not_forwarded")
            or row["markers"] != PENDING + ["drop:session_insert_pending"]
            or row["initial"] != state(0, 0) or row["after_cut"] != state(n, 1)
            or row["after_recovery"] != state(n+1, 2)
            or row["http_status"] != 500 or row["credential_fields_absent"] is not True
            or row["public_error_contract"] is not True
            or row["old_backend_exited"] is not True or row["new_backend"] is not True
            or row["readiness"] != 200 or row["recovery_status"] != 200
            or row["recovery_markers"] != SUCCESS
            or type(row["http_ms"]) not in (int, float)
            or not math.isfinite(row["http_ms"]) or row["http_ms"] < 0):
        raise RuntimeError("auth COMMIT acknowledgement boundary differs from expected state")


def verify_trials(trials):
    if len(trials) != len(ARMS):
        raise RuntimeError("incomplete auth commit experiment")
    for i, (row, arm) in enumerate(zip(trials, ARMS), 1):
        verify_trial(row, i, arm)


def failed_diagnostic(trials, i, arm, reason, observation):
    # Only call sites with aggregate observations and fixed reason labels.
    return dict(all_controls_passed=False, completed_trials=trials,
                failed_trial=i, arm=arm, reason=reason, observation=observation)


def run_trials(port, db_options, password, log_path, proxy, heartbeat):
    import psycopg

    trials = []
    for i, arm in enumerate(ARMS, 1):
        user = f"auth-commit-{i}"
        payload = {"client_id": user, "client_secret": password}
        assert_response(request(port, "/v1/auth/register", {
            "username": user, "email": user+"@example.test", "password": password}), 200)
        with psycopg.connect(**db_options, autocommit=True,
                             options="-c statement_timeout=2000") as monitor:
            def backends():
                return [r[0] for r in monitor.execute(
                    "select pid from pg_stat_activity where datname=current_database() "
                    "and application_name=%s", (APP_NAME,)).fetchall()]
            initial = valid_disconnect_counts(monitor, user)
            assert_response(request(port, "/readyz"), 200)
            old, = backends()
            offset = log_path.stat().st_size
            counters = proxy.snapshot()
            start = time.monotonic_ns()
            proxy.arm(arm, log_path, offset)
            try:
                response = request(port, "/v1/auth/token", payload)
            finally:
                wire = proxy.finish()
            heartbeat.mark(f"trial_{i}_fault_http", start)
            markers = read_markers(log_path, offset)
            try:
                verify_auth_denial(response)
            except RuntimeError:
                return failed_diagnostic(trials, i, arm, "public_error_contract_mismatch",
                    dict(response=denial_summary(response), wire=wire, markers=markers,
                         proxy_counters=proxy.snapshot()))
            poll(lambda: old not in backends(), timeout=10)
            after = valid_disconnect_counts(monitor, user)
            start = time.monotonic_ns()
            ready = request(port, "/readyz")
            assert_response(ready, 200)
            new, = backends()
            offset = log_path.stat().st_size
            recovered = request(port, "/v1/auth/token", payload)
            assert_response(recovered, 200, credential=True)
            if not recovered[1].get("refresh_token"):
                raise RuntimeError("missing recovery refresh credential")
            recovery_markers = read_markers(log_path, offset)
            final = valid_disconnect_counts(monitor, user)
            heartbeat.mark(f"trial_{i}_recovery", start)
            after_counters = proxy.snapshot()
            row = dict(trial=i, arm=arm, wire=wire, initial=initial, after_cut=after,
                       after_recovery=final, markers=markers, http_status=response[0],
                       http_ms=round(response[2],3), credential_fields_absent=True,
                       public_error_contract=True, old_backend_exited=True,
                       new_backend=new != old, readiness=ready[0],
                       recovery_status=recovered[0], recovery_markers=recovery_markers)
            if any(after_counters[k] != counters[k] for k in ("relay_error","invalid","cancel")):
                return failed_diagnostic(trials, i, arm, "unexpected_proxy_error_or_cancellation",
                    dict(row=row, proxy_counters_before=counters, proxy_counters_after=after_counters))
        try:
            verify_trial(row, i, arm)
        except RuntimeError:
            return failed_diagnostic(trials, i, arm, "trial_invariant_mismatch", row)
        trials.append(row)
    verify_trials(trials)
    return trials
