"""Unit checks for the manual K0 baseline runner; no Docker required."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import check_k0_runtime_baseline as baseline


class BaselineTests(unittest.TestCase):
    def test_workload_is_repeatable_and_has_expected_mix(self):
        accounts = [f"user-{i}" for i in range(8)]
        first = baseline.workload(baseline.SEEDS[0], accounts)
        self.assertEqual(first, baseline.workload(baseline.SEEDS[0], accounts))
        self.assertNotEqual(first, baseline.workload(baseline.SEEDS[1], accounts))
        self.assertEqual(len(first), 100)
        self.assertEqual(baseline.Counter(row[0] for row in first),
                         {"login_ok": 20, "login_unknown": 20, "readyz": 30, "jwks": 30})

    def test_percentiles_and_metrics(self):
        self.assertEqual(baseline.percentile([40, 10, 30, 20], .50), 20)
        self.assertEqual(baseline.percentile([40, 10, 30, 20], .99), 40)
        with self.assertRaises(ValueError):
            baseline.percentile([], .95)
        rows = [("login_ok", 200, 2.0), ("login_unknown", 401, 4.0)]
        result = baseline.metrics(rows, 1.0)
        self.assertEqual(result["throughput_rps"], 2)
        self.assertEqual(result["http_status"], {"200": 1, "401": 1})
        self.assertEqual(result["all"]["p99_ms"], 4)
        with self.assertRaises(ValueError):
            baseline.metrics(rows, 0)

    def test_credential_assertions_fail_closed(self):
        baseline.assert_response((200, {"access_token": "synthetic"}, 1), 200, True)
        baseline.assert_response((401, {}, 1), 401)
        for row, status, credential in [
            ((429, {"access_token": "synthetic"}, 1), 429, False),
            ((200, {}, 1), 200, True),
            ((503, {}, 1), 429, False),
        ]:
            with self.assertRaises(RuntimeError):
                baseline.assert_response(row, status, credential)

    def test_cleanup_only_removes_owned_containers(self):
        docker = baseline.Docker(False, "synthetic")
        docker.call = Mock(side_effect=["owned-a\nowned-b", "", "", ""])
        docker.cleanup()
        self.assertEqual(docker.call.call_args_list, [
            call("ps", "-aq", "--filter", "label=keylo.k0.fixture=synthetic"),
            call("rm", "-f", "-v", "owned-a"),
            call("rm", "-f", "-v", "owned-b"),
            call("ps", "-aq", "--filter", "label=keylo.k0.fixture=synthetic"),
        ])

    def test_cleanup_failure_is_not_suppressed(self):
        docker = baseline.Docker(False, "synthetic")
        docker.owned = Mock(side_effect=[["a"], ["a"]])
        docker.call = Mock()
        with self.assertRaisesRegex(RuntimeError, "remain"):
            docker.cleanup()

    def test_publication_does_not_replace_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "result.json"
            baseline.publish(target, {"complete": True})
            self.assertEqual(json.loads(target.read_text()), {"complete": True})
            with self.assertRaises(FileExistsError):
                baseline.publish(target, {"complete": False})
            self.assertEqual(json.loads(target.read_text()), {"complete": True})
            self.assertEqual(list(Path(directory).iterdir()), [target])

    def test_publication_does_not_leave_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "result.json"
            with self.assertRaises(ValueError):
                baseline.publish(target, {"invalid": float("nan")})
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_ports_are_distinct(self):
        ports = baseline.reserve_ports()
        self.assertEqual(len(set(ports)), 3)
        self.assertTrue(all(0 < port < 65536 for port in ports))

    def test_readiness_timeout_is_an_error(self):
        with patch.object(baseline.time, "monotonic", side_effect=[0, 1]):
            with self.assertRaisesRegex(RuntimeError, "not confirmed"):
                baseline.poll(lambda: False, timeout=.1)

    def test_command_failure_does_not_expose_stderr(self):
        failed = Mock(returncode=7, stdout="", stderr="private-fixture-value")
        with patch.object(baseline.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(RuntimeError, r"fake failed \(exit 7\)") as error:
                baseline.run(["fake"])
        self.assertNotIn("private-fixture-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()
