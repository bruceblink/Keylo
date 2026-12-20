#!/usr/bin/env python3
"""Offline tests for the loopback runtime candidate probe."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("check_runtime_candidate.py")
SPEC = importlib.util.spec_from_file_location("runtime_candidate", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class CandidateHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def _write(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler protocol
        if self.path == "/healthz":
            self._write(200, b'{"status":"ok","service":"keylo"}')
        elif self.path == "/readyz":
            self._write(200, b'{"status":"ok","service":"keylo","checks":{}}')
        elif self.path == "/metrics":
            self._write(
                200,
                b'# TYPE keylo_http_requests_total counter\n'
                b'keylo_http_requests_total 1\n'
                b'keylo_http_responses_total{status_class="2xx"} 1\n'
                b'keylo_http_request_duration_milliseconds_bucket{le="10"} 1\n',
                "text/plain",
            )
        elif self.path == "/protected":
            self._write(401, b'{"success":false,"error":"Unauthorized"}')
        else:
            self._write(404, b'{"success":false,"error":"not_found"}')

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler protocol
        if self.path == "/v1/auth/token":
            self._write(422, b'{"success":false,"error":"invalid_request"}')
        else:
            self._write(404, b'{"success":false,"error":"not_found"}')


class RuntimeCandidateTests(unittest.TestCase):
    def test_loopback_url_rejects_remote_and_credentials(self) -> None:
        with self.assertRaises(ValueError):
            MODULE.normalize_loopback_url("https://example.test")
        with self.assertRaises(ValueError):
            MODULE.normalize_loopback_url("http://user:pass@127.0.0.1:2345")
        with self.assertRaises(ValueError):
            MODULE.normalize_loopback_url("http://127.0.0.1:2345/base")

    def test_metrics_reject_unapproved_labels(self) -> None:
        good = MODULE.HttpResult(
            200,
            {},
            b'keylo_http_requests_total{status_class="2xx"} 1\n',
            0.1,
        )
        MODULE.validate_metrics(good)
        bad = MODULE.HttpResult(
            200,
            {},
            b'keylo_http_requests_total{username="alice"} 1\n',
            0.1,
        )
        with self.assertRaises(RuntimeError):
            MODULE.validate_metrics(bad)

    def test_latency_budget_requires_samples_and_bounds(self) -> None:
        summary = MODULE.validate_latency_budget([1.0, 2.0, 3.0, 4.0], 4, 10.0, 10.0)
        self.assertEqual(summary["p50_ms"], 2.5)
        with self.assertRaises(RuntimeError):
            MODULE.validate_latency_budget([1.0, 2.0], 4, 10.0, 10.0)
        with self.assertRaises(RuntimeError):
            MODULE.validate_latency_budget([1.0, 20.0, 3.0, 4.0], 4, 10.0, 10.0)

    def test_probe_runs_against_a_loopback_service(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), CandidateHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            report = MODULE.run_probe(
                f"http://127.0.0.1:{server.server_port}",
                requests=10,
                timeout=1.0,
                p95_limit=500.0,
                max_limit=1_000.0,
            )
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
        self.assertEqual(report["result"], "passed")
        self.assertEqual(report["scope"], "isolated-loopback")
        self.assertEqual(report["health_requests"], 10)
        self.assertEqual(report["readiness_status"], 200)
        self.assertEqual(report["safety_checks"]["metrics_cardinality"], "passed")
        json.dumps(report)

    def test_report_write_failure_redacts_target_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sensitive-report.json"
            target.write_text("existing", encoding="utf-8")
            stderr = io.StringIO()
            with (
                mock.patch.object(MODULE, "run_probe", return_value={"result": "passed"}),
                contextlib.redirect_stderr(stderr),
            ):
                result = MODULE.main(
                    ["http://127.0.0.1:2345", "--json", str(target)]
                )
        self.assertEqual(result, 1)
        self.assertIn("FileExistsError", stderr.getvalue())
        self.assertNotIn(str(target), stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
