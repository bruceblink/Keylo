"""Regression tests for the K1.1 dynamic dependency boundary audit."""

from __future__ import annotations

import copy
import unittest

from check_k1_dynamic_dependencies import (
    ROOT,
    audit,
    audit_repository,
    tracked_files,
    read_files,
)


class DynamicDependencyAuditTests(unittest.TestCase):
    def test_repository_boundary_is_currently_stable(self):
        result = audit_repository(ROOT)
        self.assertTrue(result["passed"])
        self.assertFalse(result["postgres_runtime_enabled"])
        self.assertFalse(result["permission_evidence"])
        self.assertIn("src/state.rs", result["redis_owner_files"])
        self.assertIn("src/handlers/auth.rs", result["security_call_files"])

    def test_unexpected_redis_owner_is_rejected(self):
        files = read_files(ROOT, tracked_files(ROOT))
        mutated = copy.deepcopy(files)
        mutated["src/routes/user.rs"] += "\nlet _ = redis::cmd(\"PING\");\n"
        with self.assertRaisesRegex(ValueError, "unexpected Redis ownership"):
            audit(mutated)

    def test_postgres_adapter_runtime_leak_is_rejected(self):
        files = read_files(ROOT, tracked_files(ROOT))
        mutated = copy.deepcopy(files)
        mutated["src/handlers/auth.rs"] += "\nlet _ = PostgresSecurityStateStore::new(pool);\n"
        with self.assertRaisesRegex(ValueError, "adapter leaked"):
            audit(mutated)

    def test_timeout_drift_is_rejected(self):
        files = read_files(ROOT, tracked_files(ROOT))
        mutated = copy.deepcopy(files)
        mutated["src/db/security_state.rs"] = mutated["src/db/security_state.rs"].replace(
            "const SECURITY_LOCK_TIMEOUT: Duration = Duration::from_secs(1);",
            "const SECURITY_LOCK_TIMEOUT: Duration = Duration::from_secs(9);",
        )
        with self.assertRaisesRegex(ValueError, "timeout contract drift"):
            audit(mutated)


if __name__ == "__main__":
    unittest.main()
