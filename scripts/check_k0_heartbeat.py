"""Independent, bounded, DB-free scheduling heartbeat for disposable K0 trials.

This measures when a separate process gets CPU time, not the host pause
cause or the scheduling of Keylo itself. The child does no DB/log/file I/O
during sampling; its control pipe is used only to stop it.
"""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

INTERVAL_SECONDS = .02
DISTURBED_NS = 250_000_000
MAX_SAMPLES = 120_000
STOP_TIMEOUT = 60


def summarize(samples, windows):
    if (len(samples) < 2 or len(samples) > MAX_SAMPLES
            or any(type(t) is not int or t < 0 for t in samples)
            or any(b <= a for a, b in zip(samples, samples[1:]))):
        raise RuntimeError("invalid independent heartbeat samples")
    results = []
    for label, start, end in windows:
        if not samples[0] <= start < end <= samples[-1]:
            raise RuntimeError("heartbeat does not cover observation window")
        gaps = [(b - a, min(b, end) - max(a, start))
                for a, b in zip(samples, samples[1:]) if a < end and b > start]
        disturbed = [(gap, overlap) for gap, overlap in gaps if gap >= DISTURBED_NS]
        results.append({
            "window": label,
            "elapsed_ms": round((end-start)/1e6, 3),
            "intersecting_intervals": len(gaps),
            "max_interval_ms": round(max(gap for gap, _ in gaps)/1e6, 3),
            "disturbed_intervals": len(disturbed),
            "max_disturbed_overlap_ms": round(max((overlap for _, overlap in disturbed), default=0)/1e6, 3),
            "timing_disturbed": bool(disturbed),
        })
    return results


def child(cpus):
    os.sched_setaffinity(0, cpus)
    samples = [time.monotonic_ns()]
    cpu_start = time.process_time_ns()
    print("ready", flush=True)
    overflow = False
    while True:
        stopped, _, _ = select.select([sys.stdin], [], [], INTERVAL_SECONDS)
        now = time.monotonic_ns()
        if len(samples) >= MAX_SAMPLES:
            overflow = True
        elif now > samples[-1]:
            samples.append(now)
        if stopped:
            break
    print(json.dumps({"samples": samples, "overflow": overflow,
                      "cpu_ns": time.process_time_ns()-cpu_start,
                      "affinity": sorted(os.sched_getaffinity(0))}), flush=True)


class Heartbeat:
    def __init__(self, app_cpus):
        self.app_cpus = sorted(app_cpus)
        spare = sorted(set(os.sched_getaffinity(0)) - set(app_cpus))
        self.cpus = spare[:1] or self.app_cpus
        self.windows = []
        self.report = None

    def __enter__(self):
        self.process = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), ",".join(map(str, self.cpus))],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            if not select.select([self.process.stdout], [], [], STOP_TIMEOUT)[0] or self.process.stdout.readline().strip() != "ready":
                raise RuntimeError("independent heartbeat did not start")
            self.start = time.monotonic_ns()
            return self
        except BaseException:
            self.process.kill()
            self.process.communicate(timeout=STOP_TIMEOUT)
            raise

    def mark(self, label, start, end=None):
        if any(name == label for name, _, _ in self.windows):
            raise RuntimeError("duplicate heartbeat window")
        self.windows.append((label, start, time.monotonic_ns() if end is None else end))

    def __exit__(self, exc_type, exc, traceback):
        end = time.monotonic_ns()
        try:
            output, _ = self.process.communicate(timeout=STOP_TIMEOUT)
        except BaseException:
            self.process.kill()
            self.process.communicate(timeout=STOP_TIMEOUT)
            raise
        if exc_type is not None:
            return False
        if self.process.returncode != 0:
            raise RuntimeError("independent heartbeat failed")
        data = json.loads(output)
        if (data["overflow"] is not False or data["affinity"] != self.cpus
                or type(data["cpu_ns"]) is not int or data["cpu_ns"] < 0):
            raise RuntimeError("incomplete or invalid independent heartbeat")
        rows = summarize(data["samples"], [("all_trials", self.start, end), *self.windows])
        self.report = {
            "schema_version": 1, "target_interval_ms": INTERVAL_SECONDS*1000,
            "disturbed_interval_ms": DISTURBED_NS/1e6,
            "application_affinity": self.app_cpus,
            "heartbeat_affinity": self.cpus,
            "shares_application_cpus": bool(set(self.cpus) & set(self.app_cpus)),
            "heartbeat_cpu_ms": round(data["cpu_ns"]/1e6, 3),
            "samples": len(data["samples"]),
            "windows": rows,
            "scope": "independent process, monotonic timestamps, no DB or log reads; gap intersects window, not exact host pause",
        }


if __name__ == "__main__":
    child([int(cpu) for cpu in sys.argv[1].split(",")])
