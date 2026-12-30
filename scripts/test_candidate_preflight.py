#!/usr/bin/env python3
"""Offline tests for the digest-pinned candidate preflight."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("check_candidate_preflight.py")
SPEC = importlib.util.spec_from_file_location("candidate_preflight", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


IMAGE = "ghcr.io/bruceblink/keylo@sha256:" + "a" * 64


class CandidatePreflightTests(unittest.TestCase):
    def test_image_reference_requires_a_digest(self) -> None:
        self.assertEqual(MODULE.validate_image_ref(IMAGE), IMAGE)
        for value in (
            "ghcr.io/bruceblink/keylo:latest",
            "https://ghcr.io/bruceblink/keylo@sha256:" + "a" * 64,
            "ghcr.io/bruceblink/keylo@sha256:" + "A" * 64,
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    MODULE.validate_image_ref(value)

    def test_compose_file_sets_isolation_resource_and_mode_boundaries(self) -> None:
        rendered = MODULE._compose_file(IMAGE, 2346)
        self.assertIn(f"image: {IMAGE}", rendered)
        self.assertIn("platform: linux/amd64", rendered)
        self.assertIn("restart: unless-stopped", rendered)
        self.assertIn("mem_limit: 512m", rendered)
        self.assertIn("cpus: 1.0", rendered)
        self.assertIn("image: postgres:17-alpine", rendered)
        self.assertIn("DATABASE_URL: postgres://keylo:", rendered)
        self.assertIn('RUN_DATABASE_MIGRATIONS: "true"', rendered)
        self.assertIn('"127.0.0.1:2346:2345"', rendered)

    def test_image_inspection_requires_amd64_and_attestation(self) -> None:
        valid = {
            "manifests": [
                {"platform": {"architecture": "amd64", "os": "linux"}},
                {
                    "annotations": {
                        "vnd.docker.reference.type": "attestation-manifest"
                    }
                },
            ]
        }
        completed = subprocess.CompletedProcess([], 0, json.dumps(valid), "")
        with mock.patch.object(MODULE, "_run_command", return_value=completed):
            self.assertEqual(
                MODULE.inspect_image(IMAGE),
                {"platform": "linux/amd64", "attestation": "present"},
            )

        missing_platform = {"manifests": [{"annotations": {}}]}
        completed = subprocess.CompletedProcess([], 0, json.dumps(missing_platform), "")
        with mock.patch.object(MODULE, "_run_command", return_value=completed):
            with self.assertRaises(MODULE.PreflightError):
                MODULE.inspect_image(IMAGE)

    def test_runtime_probe_rejects_non_passed_report(self) -> None:
        completed = subprocess.CompletedProcess([], 0, json.dumps({"result": "failed"}), "")
        with mock.patch.object(MODULE, "_run_command", return_value=completed):
            with self.assertRaisesRegex(MODULE.PreflightError, "did not pass"):
                MODULE._run_runtime_probe("http://127.0.0.1:2346", 10, 1.0, 500.0, 1_000.0)

    def test_report_write_is_exclusive_and_redacts_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            MODULE._write_report(str(path), {"result": "passed"})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["result"], "passed")
            with self.assertRaisesRegex(MODULE.PreflightError, "FileExistsError"):
                MODULE._write_report(str(path), {"result": "passed"})


if __name__ == "__main__":
    unittest.main()
