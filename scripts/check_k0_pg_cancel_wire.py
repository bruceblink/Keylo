"""Loopback-only PostgreSQL startup classifier for a disposable plaintext fixture.

Forward traffic unchanged. Retain counts only; never retain SQL, passwords,
BackendKeyData, or CancelRequest secret keys. Not a general-purpose proxy.
"""
import asyncio
import concurrent.futures
import math
import struct
import threading
import time

from check_k0_runtime_baseline import poll

STARTUP = 196608
CANCEL = 80877102


def classify_header(header):
    if len(header) != 8:
        raise ValueError("invalid startup header length")
    length, code = struct.unpack("!II", header)
    if code == CANCEL and length == 16:
        return "cancel"
    if code == STARTUP and 8 < length <= 10000:
        return "startup"
    raise ValueError("unexpected startup type; fixture requires plaintext PostgreSQL")


class WireProxy:
    def __init__(self, port):
        self.port = port
        self.loop = asyncio.new_event_loop()
        self.lock = threading.Lock()
        self.counts = {"startup": 0, "cancel": 0, "invalid": 0, "relay_error": 0}
        self.tasks = set()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        try:
            self.server = self.submit(asyncio.start_server(self.handle, "127.0.0.1", 0))
            self.listen_port = self.server.sockets[0].getsockname()[1]
        except BaseException:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(5)
            self.loop.close()
            raise

    def submit(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=10)

    def add(self, key):
        with self.lock:
            self.counts[key] += 1

    def snapshot(self):
        with self.lock:
            return dict(self.counts)

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        back = None
        try:
            header = await asyncio.wait_for(reader.readexactly(8), 5)
            try:
                kind = classify_header(header)
            except ValueError:
                self.add("invalid")
                return
            # For cancellation classify only complete startup packets, not a
            # partial header. The eight key bytes are forwarded, never saved.
            suffix = await asyncio.wait_for(reader.readexactly(8), 5) if kind == "cancel" else b""
            peer, back = await asyncio.open_connection("127.0.0.1", self.port)
            back.write(header + suffix)
            await back.drain()
            del suffix
            self.add(kind)
            if kind == "cancel":
                # CancelRequest is a one-shot connection. PostgreSQL returns
                # EOF (no response body), even if the secret is invalid. The
                # caller need not half-close first; never wait on its input
                # after forwarding the complete packet.
                data = await asyncio.wait_for(peer.read(1), 5)
                if data:
                    self.add("invalid")
                return

            async def pump(src, dst):
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
                if dst.can_write_eof():
                    dst.write_eof()

            pumps = [asyncio.create_task(pump(reader, back)), asyncio.create_task(pump(peer, writer))]
            try:
                await asyncio.gather(*pumps)
            finally:
                for item in pumps:
                    item.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except (ConnectionError, asyncio.IncompleteReadError, TimeoutError, OSError):
            self.add("relay_error")
        finally:
            for dst in (writer, back):
                if dst is not None:
                    dst.close()
            for dst in (writer, back):
                if dst is not None:
                    try:
                        await dst.wait_closed()
                    except (OSError, ConnectionError):
                        pass
            self.tasks.discard(task)

    async def shutdown(self):
        self.server.close()
        await self.server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def close(self):
        try:
            self.submit(self.shutdown())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(5)
            if self.thread.is_alive():
                raise RuntimeError("wire proxy did not terminate")
            self.loop.close()


def delta(before, after):
    if set(before) != {"startup", "cancel", "invalid", "relay_error"} or set(after) != set(before):
        raise RuntimeError("invalid proxy counter schema")
    counts = {k: after[k] - before[k] for k in before}
    if any(type(v) is not int or v < 0 for v in counts.values()) or counts["invalid"] or counts["relay_error"]:
        raise RuntimeError("invalid, failed or unsupported proxy traffic")
    return counts


def cancel_control(proxy, db_options):
    """Confirm proxy sees a real, successful CancelRequest, with lock still held."""
    import psycopg
    lock = 6392026121501
    # Only the synthetic positive control gets a server-side watchdog.
    # Cancellation must be independently identified as user-requested, not
    # expiration of this watchdog. Never change the application's SQL timeout.
    through = dict(db_options, port=proxy.listen_port, sslmode="disable",
                   options="-c statement_timeout=15000")
    before = proxy.snapshot()
    with psycopg.connect(**db_options, autocommit=True) as locker, \
            psycopg.connect(**db_options, autocommit=True) as monitor, \
            psycopg.connect(**through, autocommit=True) as waiter:
        locker.execute("select pg_advisory_lock(%s)", (lock,))
        blocker = locker.info.backend_pid
        blocked = waiter.info.backend_pid
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(waiter.execute, "select pg_advisory_lock(%s)", (lock,))
            try:
                poll(lambda: monitor.execute("select %s=any(pg_blocking_pids(%s))",
                                             (blocker, blocked)).fetchone()[0], timeout=5)
                if not psycopg.capabilities.has_cancel_safe():
                    raise RuntimeError("positive control requires bounded libpq cancellation")
                waiter.cancel_safe(timeout=5)
                try:
                    future.result(timeout=5)
                except psycopg.errors.QueryCanceled as err:
                    if (err.sqlstate != "57014"
                            or err.diag.message_primary != "canceling statement due to user request"):
                        raise RuntimeError("positive control did not observe user-requested cancellation")
                else:
                    raise RuntimeError("positive cancellation control returned success")
                poll(lambda: not monitor.execute("select %s=any(pg_blocking_pids(%s))",
                                                 (blocker, blocked)).fetchone()[0], timeout=5)
                if waiter.execute("select 1").fetchone() != (1,):
                    raise RuntimeError("cancelled control connection not reusable")
            finally:
                locker.execute("select pg_advisory_unlock(%s)", (lock,))
    result = delta(before, proxy.snapshot())
    if result != {"startup": 1, "cancel": 1, "invalid": 0, "relay_error": 0}:
        raise RuntimeError("wire cancellation control did not see exactly one forwarded cancel")
    return {"forwarded": result, "server_sqlstate": "57014", "cleared_while_lock_held": True,
            "connection_reusable": True}


def verify_wire_trial(data):
    if set(data) != {"before_release", "after_readiness", "disconnect_observation_ms",
                     "readiness_elapsed_ms", "same_backend_after_readiness",
                     "original_backend_present_after_readiness", "ready_status"}:
        raise RuntimeError("wrong wire trial schema")
    for key in ("before_release", "after_readiness"):
        counts = data[key]
        delta({k:0 for k in ("startup", "cancel", "invalid", "relay_error")}, counts)
    if any(data["after_readiness"][k] < v for k, v in data["before_release"].items()):
        raise RuntimeError("wire counters regressed")
    for key in ("disconnect_observation_ms", "readiness_elapsed_ms"):
        value = data[key]
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise RuntimeError("invalid timing")
    if (data["disconnect_observation_ms"] < 1000 or data["ready_status"] != 200
            or type(data["same_backend_after_readiness"]) is not bool
            or type(data["original_backend_present_after_readiness"]) is not bool
            or (data["same_backend_after_readiness"] and not data["original_backend_present_after_readiness"])):
        raise RuntimeError("invalid connection recovery observation")

def verify_failed_wire_diagnostic(data):
    from check_k0_login_relay_diagnostic import verify_response, valid_response, number
    index = data["failed_trial"]
    if (type(index) is not int or not 1 <= index <= 6
            or len(data["completed_trials"]) != index-1
            or data["stage"] != ("before_user_lookup" if index <= 3 else "before_session_insert")):
        raise RuntimeError("invalid failed trial sequence")
    for i, trial in enumerate(data["completed_trials"], 1):
        if trial["trial"] != i or trial["positive_control_login"] != 200:
            raise RuntimeError("unexpected completed trial identity")
        verify_wire_trial(trial["wire_observation"])
        if not valid_response(trial["normal_login_diagnostic"], True):
            raise RuntimeError("unexpected failed completed control")
    verify_wire_trial(data["wire_observation"])
    control = data["normal_login_diagnostic"]
    verify_response(control)
    if (valid_response(control, True)
            or type(control["samples"]) is not int or control["samples"] < 1
            or not number(control["max_sample_gap_ms"]) or not number(control["process_cpu_ms"])):
        raise RuntimeError("diagnostic must record actual failed control")
