#!/usr/bin/env python3
"""Offline tests for the controlled migration window gate."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("check_migration_window.py")
SPEC = importlib.util.spec_from_file_location("migration_window", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


TAG = "v3.0.0-rc.2"
IMAGE = MODULE.APPROVED_RELEASES[TAG]
TARGET = "production-keylo-001"
WINDOW_START = "2026-12-23T00:00:00Z"
WINDOW_END = "2026-12-23T04:00:00Z"
NOW = "2026-12-22T12:00:00Z"


class MigrationWindowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.manifest = {
            "schema": 1,
            "backup_set_id": "backup-set-001",
            "created_at": "2026-12-22T08:00:00Z",
            "verified_at": "2026-12-22T10:00:00Z",
            "items": [
                {
                    "name": "postgres-main",
                    "kind": "postgres",
                    "sha256": "a" * 64,
                    "size_bytes": 100,
                    "created_at": "2026-12-22T08:00:00Z",
                    "verified_at": "2026-12-22T09:00:00Z",
                    "encrypted": True,
                },
                {
                    "name": "redis-main",
                    "kind": "redis",
                    "sha256": "b" * 64,
                    "size_bytes": 200,
                    "created_at": "2026-12-22T08:00:00Z",
                    "verified_at": "2026-12-22T09:10:00Z",
                    "encrypted": True,
                },
                {
                    "name": "secrets-main",
                    "kind": "secrets",
                    "sha256": "c" * 64,
                    "size_bytes": 300,
                    "created_at": "2026-12-22T08:00:00Z",
                    "verified_at": "2026-12-22T09:20:00Z",
                    "encrypted": True,
                },
                {
                    "name": "config-main",
                    "kind": "config",
                    "sha256": "d" * 64,
                    "size_bytes": 400,
                    "created_at": "2026-12-22T08:00:00Z",
                    "verified_at": "2026-12-22T09:30:00Z",
                    "encrypted": True,
                },
            ],
        }
        self._write("backup.json", self.manifest)
        normalized, digest = MODULE.validate_backup_manifest(
            self.manifest,
            window_start=datetime(2026, 12, 23, tzinfo=timezone.utc),
        )
        self.approval = {
            "schema": 1,
            "approval_id": "approval-001",
            "approved_by": "release-manager",
            "approved_at": "2026-12-22T11:00:00Z",
            "expires_at": "2026-12-23T05:00:00Z",
            "scope": MODULE.APPROVAL_SCOPE,
            "target_id": TARGET,
            "tag": TAG,
            "image": IMAGE,
            "backup_manifest_sha256": digest,
            "intent": "dry-run",
            "execute_authorized": False,
        }
        self._write("approval.json", self.approval)
        self.assertEqual(normalized["backup_set_id"], "backup-set-001")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write(self, name: str, value: object) -> Path:
        path = self.directory / name
        path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
        return path

    def _run(self, **changes: object) -> dict[str, object]:
        values: dict[str, object] = {
            "tag": TAG,
            "image": IMAGE,
            "target_id": TARGET,
            "window_start": WINDOW_START,
            "window_end": WINDOW_END,
            "backup_manifest_path": str(self.directory / "backup.json"),
            "recovery_point": "recovery-point-001",
            "rollback_target": "rollback-target-001",
            "approval_path": str(self.directory / "approval.json"),
            "intent": "dry-run",
            "now": NOW,
        }
        values.update(changes)
        return MODULE.run_gate(**values)

    def test_dry_run_is_deterministic_and_has_no_execution_side_effect(self) -> None:
        first = self._run()
        second = self._run()
        self.assertEqual(first, second)
        self.assertEqual(first["result"], "passed")
        self.assertFalse(first["execution_authorized"])
        self.assertFalse(first["execution_performed"])
        self.assertNotIn(str(self.directory), json.dumps(first))

    def test_execute_requires_explicit_approval_but_never_executes(self) -> None:
        approval = copy.deepcopy(self.approval)
        approval["intent"] = "execute"
        approval["execute_authorized"] = True
        self._write("approval.json", approval)
        report = self._run(intent="execute")
        self.assertTrue(report["execution_authorized"])
        self.assertFalse(report["execution_performed"])

        approval["execute_authorized"] = False
        self._write("approval.json", approval)
        with self.assertRaisesRegex(MODULE.GateError, "explicit authorization"):
            self._run(intent="execute")

    def test_release_must_match_approved_digest(self) -> None:
        with self.assertRaisesRegex(MODULE.GateError, "digest-pinned"):
            self._run(image="ghcr.io/bruceblink/keylo:latest")
        with self.assertRaisesRegex(MODULE.GateError, "approved release digest"):
            self._run(image="ghcr.io/bruceblink/keylo@sha256:" + "e" * 64)

    def test_window_must_be_utc_ordered_and_current(self) -> None:
        with self.assertRaisesRegex(MODULE.GateError, "before window end"):
            self._run(window_start=WINDOW_END)
        with self.assertRaisesRegex(MODULE.GateError, "expired"):
            self._run(now="2026-12-24T00:00:00Z")
        with self.assertRaisesRegex(MODULE.GateError, "UTC timestamp"):
            self._run(window_start="2026-12-23T00:00:00+00:00")

    def test_backup_manifest_requires_all_encrypted_kinds_and_matching_approval(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        manifest["items"] = [item for item in manifest["items"] if item["kind"] != "redis"]
        self._write("backup.json", manifest)
        with self.assertRaisesRegex(MODULE.GateError, "required backup kind"):
            self._run()

        self._write("backup.json", self.manifest)
        approval = copy.deepcopy(self.approval)
        approval["backup_manifest_sha256"] = "f" * 64
        self._write("approval.json", approval)
        with self.assertRaisesRegex(MODULE.GateError, "backup manifest"):
            self._run()

    def test_approval_scope_target_and_expiry_are_checked(self) -> None:
        approval = copy.deepcopy(self.approval)
        approval["target_id"] = "another-target"
        self._write("approval.json", approval)
        with self.assertRaisesRegex(MODULE.GateError, "target or release"):
            self._run()

        approval = copy.deepcopy(self.approval)
        approval["expires_at"] = "2026-12-23T03:00:00Z"
        self._write("approval.json", approval)
        with self.assertRaisesRegex(MODULE.GateError, "outside the migration window"):
            self._run()

    def test_errors_do_not_echo_paths_or_payloads_and_report_is_exclusive(self) -> None:
        private_path = str(self.directory / "private-secret-path" / "backup.json")
        with self.assertRaisesRegex(MODULE.GateError, "unavailable") as context:
            self._run(backup_manifest_path=private_path)
        self.assertNotIn(private_path, str(context.exception))

        report_path = self.directory / "gate.json"
        MODULE._write_report(str(report_path), self._run())
        with self.assertRaisesRegex(MODULE.GateError, "FileExistsError"):
            MODULE._write_report(str(report_path), self._run())


if __name__ == "__main__":
    unittest.main()
