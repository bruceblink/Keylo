"""Offline checks for the PostgreSQL initialization readiness contract."""

from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
INIT_SCRIPT = ROOT / "docker" / "postgres-init" / "01-create-runtime-role.sh"


class PostgreSQLReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compose = COMPOSE.read_text(encoding="utf-8")
        self.init_script = INIT_SCRIPT.read_text(encoding="utf-8")

    def test_healthcheck_waits_for_runtime_role_creation(self) -> None:
        match = re.search(
            r"healthcheck:\n(?P<body>.*?)(?=\n    networks:)",
            self.compose,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        healthcheck = match.group("body")
        self.assertIn("pg_isready", healthcheck)
        self.assertIn("pg_roles", healthcheck)
        self.assertIn("$$POSTGRES_RUNTIME_USER", healthcheck)
        self.assertIn("grep -qx 1", healthcheck)

    def test_healthcheck_does_not_read_password_files(self) -> None:
        match = re.search(
            r"healthcheck:\n(?P<body>.*?)(?=\n    networks:)",
            self.compose,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        self.assertNotIn("POSTGRES_PASSWORD", match.group("body"))
        self.assertNotIn("database_runtime_password", match.group("body"))

    def test_init_script_uses_the_same_runtime_role_variable(self) -> None:
        self.assertIn('runtime_role="${POSTGRES_RUNTIME_USER:-keylo_runtime}"', self.init_script)
        self.assertIn("CREATE ROLE %I LOGIN PASSWORD %L", self.init_script)


if __name__ == "__main__":
    unittest.main()
