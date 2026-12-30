"""Offline tests for redacted disposable Compose diagnostics."""

from __future__ import annotations

import unittest

from production_compose_diagnostics import classify_service_output


class ProductionComposeDiagnosticsTests(unittest.TestCase):
    def test_migration_and_dependency_errors_become_fixed_categories(self) -> None:
        categories = classify_service_output(
            "keylo-migrate",
            "ERROR sqlx::migrate: permission denied for relation _sqlx_migrations",
            "password authentication failed for user keylo_migrator",
            exit_code=1,
            health="unhealthy",
        )
        self.assertEqual(
            set(categories),
            {"database migration failed", "permission denied", "dependency authentication failed"},
        )

    def test_unknown_failure_uses_service_fallback_without_echoing_input(self) -> None:
        secret_output = (
            "panic: token=do-not-print password=also-do-not-print "
            "/run/secrets/.database_password.enc"
        )
        categories = classify_service_output(
            "keylo-migrate", secret_output, "", exit_code=1, health="unhealthy"
        )
        self.assertEqual(categories, ("database migration failed",))
        rendered = " ".join(categories)
        self.assertNotIn("do-not-print", rendered)
        self.assertNotIn("database_password", rendered)

    def test_permission_failure_keeps_the_service_boundary(self) -> None:
        categories = classify_service_output(
            "keylo-migrate",
            "permission denied for schema public",
            "",
            exit_code=1,
        )
        self.assertEqual(
            categories,
            ("permission denied", "database migration failed"),
        )

    def test_healthy_service_with_unclassified_output_has_no_failure_category(self) -> None:
        categories = classify_service_output(
            "postgres", "ready for connections", "", exit_code=0, health="healthy"
        )
        self.assertEqual(categories, ())

    def test_runtime_and_dependency_fallbacks_are_stable(self) -> None:
        self.assertEqual(
            classify_service_output("keylo", "", "", exit_code=1),
            ("application initialization failed",),
        )
        self.assertEqual(
            classify_service_output("postgres", "", "", health="unhealthy"),
            ("database initialization failed",),
        )


if __name__ == "__main__":
    unittest.main()
