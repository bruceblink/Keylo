#!/usr/bin/env python3
"""Offline tests for the non-destructive deployment preflight."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("check_deployment_preflight.py")
SPEC = importlib.util.spec_from_file_location("deployment_preflight", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


TAG = "v3.0.0-rc.2"
IMAGE = "ghcr.io/bruceblink/keylo@sha256:" + "a" * 64
COMPOSE = """
services:
  keylo:
    RUN_DATABASE_MIGRATIONS: "false"
    DATABASE_RUNTIME_ROLE: ${DATABASE_RUNTIME_ROLE:-keylo_runtime}
    DATABASE_PASSWORD_ENC_FILE: /run/secrets/.database_runtime_password.enc
    depends_on:
      postgres:
        condition: service_healthy
      keylo-migrate:
        condition: service_completed_successfully
    healthcheck:
      test: ["CMD", "/app/keylo", "healthcheck"]
  keylo-migrate:
    RUN_DATABASE_MIGRATIONS: "true"
    DATABASE_PASSWORD_ENC_FILE: /run/secrets/.database_password.enc
"""
DEPLOYMENT = (
    f"{TAG}\n{IMAGE}\n生产部署未执行\nkeylo_runtime\nkeylo_migrator\n备份\n恢复\n"
)
POLICY = "生产部署另按部署手册验收。完整镜像 digest、GitHub Release、Cosign。"


class DeploymentPreflightTests(unittest.TestCase):
    def test_release_inputs_require_digest_and_valid_tag(self) -> None:
        self.assertEqual(MODULE.validate_tag(TAG), TAG)
        self.assertEqual(MODULE.validate_image(IMAGE), IMAGE)
        for value in ("3.0.0-rc.2", "latest", "ghcr.io/bruceblink/keylo:rc.2"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    MODULE.validate_tag(value) if value == "3.0.0-rc.2" else MODULE.validate_image(value)

    def test_compose_contract_and_overlay_require_role_split(self) -> None:
        self.assertEqual(
            MODULE.validate_compose_contract(COMPOSE),
            {"runtime_role": "keylo_runtime", "migration_role": "keylo_migrator"},
        )
        MODULE.validate_release_overlay(MODULE.render_release_overlay())
        with self.assertRaises(MODULE.PreflightError):
            MODULE.validate_release_overlay("services:\n  keylo:\n    image: keylo-local:dev\n")

    def test_documentation_requires_release_and_operational_boundaries(self) -> None:
        MODULE.validate_documentation(DEPLOYMENT, POLICY, TAG, IMAGE)
        with self.assertRaisesRegex(MODULE.PreflightError, "stale release status"):
            MODULE.validate_documentation(DEPLOYMENT + "尚未创建 Tag 或 GitHub Release", POLICY, TAG, IMAGE)

    def test_compose_config_is_render_only(self) -> None:
        with mock.patch.object(MODULE, "_run_command", return_value=None) as run:
            with tempfile.TemporaryDirectory() as directory:
                compose_path = Path(directory) / "docker-compose.yml"
                compose_path.write_text(COMPOSE, encoding="utf-8")
                MODULE.validate_compose_config(compose_path, IMAGE)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][0:3], ["docker", "compose", "--project-directory"])

    def test_report_write_is_exclusive_and_redacts_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            MODULE._write_report(str(path), {"result": "passed"})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["result"], "passed")
            with self.assertRaisesRegex(MODULE.PreflightError, "FileExistsError"):
                MODULE._write_report(str(path), {"result": "passed"})


if __name__ == "__main__":
    unittest.main()
